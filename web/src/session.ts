import { random, wrap, unwrap, validateHeader, logKey, type Bytes, type Header } from './crypto'
import { VaultLog } from './log'

export type Envelope = { header?: Header; tag: string }
export type Session = { mk: Bytes; log: VaultLog; box: Envelope; signal: AbortSignal }
const lanPattern = /^(https?):\/\/([a-zA-Z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?$/
const dnsLabel = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/
const topLabel = /^[a-zA-Z]{1,63}$/

export function validateLanOrigin(value: string): string {
  const trimmed = value.trim().replace(/\/$/, '')
  const match = lanPattern.exec(trimmed)
  const invalid = 'Use HTTPS com IP privado (LAN/Tailscale) ou hostname interno, sem caminho ou credenciais.'
  if (!match) throw Error(invalid)
  const [, scheme, host, portStr] = match
  const https = scheme === 'https'
  const port = portStr ? Number(portStr) : undefined
  if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    throw Error('Porta inválida na origem LAN.')
  }
  const labels = host!.split('.')
  if (topLabel.test(labels[labels.length - 1]!)) {
    if (!https || labels.length < 2 || !labels.every((l) => dnsLabel.test(l))) throw Error(invalid)
  } else {
    if (labels.length !== 4) throw Error(invalid)
    const ip = labels.map((l) => Number(l))
    if (labels.some((l, i) => !/^\d+$/.test(l) || ip[i]! > 255 || String(ip[i]) !== l)) throw Error(invalid)
    const [a, b] = ip as [number, number, number, number]
    const allowedIp =
      a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (https && a === 100 && b >= 64 && b <= 127)
    if (!allowedIp) throw Error(invalid)
  }
  if (!https && port !== 8480) {
    throw Error('HTTP é permitido apenas em builds locais privados na porta 8480; use HTTPS.')
  }
  return new URL(trimmed).origin
}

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
  if (path === 'header' && r.status === 409)
    throw Error('Armazenamento inconsistente. Confira o diretório de dados e a restauração do backup antes de continuar.')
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
  if (!t || !/^"[0-9a-f]{64}"$/.test(t)) throw Error('ETag do cabeçalho inválido. Verifique as regras de cache.')
  return t
}
export async function getBox(signal: AbortSignal): Promise<Envelope> {
  if (!isSecureContext || !crypto.subtle)
    throw Error('Abra o cofre por HTTPS ou localhost para usar a criptografia do navegador.')
  const r = await request('header', signal)
  if (r.status === 404 && r.headers.get('ETag') === '"0"') return { tag: '"0"' }
  const etag = tag(r)
  try {
    if (r.status !== 200) throw Error()
    const header = await r.json()
    validateHeader(header)
    return { tag: etag, header }
  } catch {
    signal.throwIfAborted()
    throw Error('Cabeçalho inválido. Verifique a instalação ou restaure um backup completo.')
  }
}
async function save(mk: Bytes, password: string, box: Envelope, signal: AbortSignal, checkTime?: () => void) {
  const header = await wrap(mk, password)
  checkTime?.()
  signal.throwIfAborted()
  const r = await request('header', signal, 'PUT', header, { 'If-Match': box.tag })
  if (r.status !== 204) throw Error('Gravação do cabeçalho não confirmada. Recarregue a página.')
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
export async function unlock(box: Envelope, password: string, parent: AbortSignal, timeoutMs: number): Promise<Session> {
  parent.throwIfAborted()
  const attempt = new AbortController()
  const signal = AbortSignal.any([parent, attempt.signal])
  const deadline = Date.now() + timeoutMs
  const expire = () => attempt.abort(Error('Tempo para abrir o cofre esgotado. Tente novamente.'))
  const timer = setTimeout(expire, timeoutMs)
  function checkTime() {
    // Timers can be suspended in a background tab. Recheck before committing or exposing a session.
    if (Date.now() >= deadline) expire()
    signal.throwIfAborted()
  }
  try {
    if (box.header === undefined && box.tag !== '"0"') throw Error('Cabeçalho ausente.')
    const mk = box.header === undefined ? random(32) : await check(box.header, password)
    if (signal.aborted) mk.fill(0)
    signal.addEventListener('abort', () => mk.fill(0), { once: true })
    checkTime()
    if (box.header === undefined) await save(mk, password, box, signal, checkTime)
    checkTime()
    const log = new VaultLog(await logKey(mk), signal)
    await log.load()
    checkTime()
    return { mk, log, signal, box }
  } catch (e) {
    attempt.abort(e)
    throw signal.reason
  } finally {
    clearTimeout(timer)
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
