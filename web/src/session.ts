import { random, wrap, unwrap, logKey, type Bytes, type Header } from './crypto'
import { VaultLog } from './log'

export type Envelope = { header?: Header; tag: string }
export type Session = { mk: Bytes; log: VaultLog; box: Envelope; signal: AbortSignal }
export function message(e: unknown) {
  return e instanceof Error ? e.message : 'Não foi possível concluir a operação.'
}
export async function request(
  path: string,
  signal: AbortSignal,
  method = 'GET',
  body?: unknown,
  headers: Record<string, string> = {},
) {
  const r = await fetch('/api/v1/' + path, {
    method,
    signal,
    redirect: 'error',
    cache: 'no-store',
    headers: body ? { 'Content-Type': 'application/json', ...headers } : headers,
    body: body ? JSON.stringify(body) : undefined,
  })
  if (r.status === 401)
    throw Error('Sessão do Cloudflare Access ausente ou expirada. Recarregue para entrar novamente.')
  if (r.status === 412)
    throw Error('O cabeçalho mudou em outra sessão. Recarregue a página antes de continuar.')
  if (
    !r.ok &&
    !(path === 'header' && method === 'GET' && r.status === 404 && r.headers.get('ETag') === '"0"')
  )
    throw Error(`Resposta inesperada do servidor (${r.status}).`)
  return r
}
function tag(r: Response) {
  const t = r.headers.get('ETag')
  if (!t) throw Error('Cabeçalho sem ETag. Verifique as regras de cache.')
  return t
}
export async function getBox(signal: AbortSignal): Promise<Envelope> {
  if (!isSecureContext || !crypto.subtle)
    throw Error('Abra o cofre por HTTPS ou localhost para usar a criptografia do navegador.')
  const r = await request('header', signal)
  return { tag: tag(r), header: r.ok ? await r.json() : undefined }
}
async function save(mk: Bytes, password: string, box: Envelope, signal: AbortSignal) {
  const header = await wrap(mk, password)
  signal.throwIfAborted()
  const r = await request('header', signal, 'PUT', header, { 'If-Match': box.tag })
  box.tag = tag(r)
  box.header = header
}
async function check(h: Header, p: string) {
  try {
    return await unwrap(h, p)
  } catch {
    throw Error('Senha incorreta ou cabeçalho inválido.')
  }
}
export async function unlock(box: Envelope, password: string, signal: AbortSignal): Promise<Session> {
  const mk = box.header ? await check(box.header, password) : random(32)
  try {
    signal.throwIfAborted()
    signal.addEventListener('abort', () => mk.fill(0), { once: true })
    if (!box.header) await save(mk, password, box, signal)
    const log = new VaultLog(await logKey(mk), signal)
    await log.sync()
    signal.throwIfAborted()
    return { mk, log, signal, box }
  } catch (e) {
    mk.fill(0)
    throw e
  }
}
export async function rewrap(s: Session, current: string, next: string) {
  const copy = await check(s.box.header!, current)
  const valid = s.mk.every((b, i) => copy[i] === b)
  copy.fill(0)
  s.signal.throwIfAborted()
  if (!valid) throw Error('Chave alterada. Tranque e reabra o cofre.')
  await save(s.mk, next, s.box, s.signal)
}
export function password(form: HTMLFormElement, create: boolean) {
  const p = (form.elements.namedItem('secret') as HTMLInputElement).value
  if (create && (p.length < 12 || p !== (form.elements.namedItem('repeat') as HTMLInputElement).value))
    throw Error('Use pelo menos 12 caracteres e repita a mesma senha.')
  form.reset()
  return p
}
