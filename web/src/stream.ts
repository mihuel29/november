import { ENC, PLAIN, decryptChunk } from './crypto'
import type { Item } from './log'

export interface VideoInfo {
  id: string
  size: number
  mime: string
}

interface Session extends VideoInfo {
  key: CryptoKey
  signal: AbortSignal
  ports: Set<MessagePort>
}

const sessions = new Map<string, Session>()
const videoTypes = new Set([
  'video/mp4',
  'video/webm',
  'video/ogg',
  'video/quicktime',
  'video/x-m4v',
  'video/x-matroska',
  'video/mpeg',
  'video/3gpp',
  'video/3gpp2',
])

function validBlob(id: string, size: number): boolean {
  return (
    /^[a-f0-9]{32}$/.test(id) &&
    Number.isSafeInteger(size) &&
    size >= 0 &&
    Math.ceil(size / PLAIN) <= 2 ** 32 &&
    Number.isSafeInteger(encryptedSize(size))
  )
}

export function validVideo(info: VideoInfo): boolean {
  return validBlob(info.id, info.size) && videoTypes.has(info.mime)
}

function encryptedSize(size: number): number {
  return size + Math.max(1, Math.ceil(size / PLAIN)) * (ENC - PLAIN)
}

export interface ByteRange {
  start: number
  end: number
}

// Inclusive, single HTTP byte range. A whole, empty file has end = -1.
export function parseRange(value: string | null, size: number): ByteRange | null {
  if (value === null) return { start: 0, end: size - 1 }
  const parts = /^bytes=(\d*)-(\d*)$/i.exec(value.trim())
  if (!parts || !size || (!parts[1] && !parts[2])) return null
  if (!parts[1]) {
    const suffix = Number(parts[2])
    if (!Number.isSafeInteger(suffix) || !suffix) return null
    return { start: Math.max(0, size - suffix), end: size - 1 }
  }
  const start = Number(parts[1])
  const end = parts[2] ? Number(parts[2]) : size - 1
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= size || end < start) return null
  return { start, end: Math.min(end, size - 1) }
}

// Bound the body even if Content-Length is absent or a proxy reports the wrong size.
export async function readRecord(res: Response, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  const declared = res.headers.get('Content-Length')
  const size = declared === null ? limit : Number(declared)
  if (!res.body || !Number.isSafeInteger(size) || size < 28 || size > limit || limit > ENC) {
    await res.body?.cancel()
    throw new Error('Tamanho cifrado inválido.')
  }
  const data = new Uint8Array(size)
  const reader = res.body.getReader()
  let used = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (used + value.length > size) {
        await reader.cancel()
        throw new Error('Resposta maior que o registro cifrado.')
      }
      data.set(value, used)
      used += value.length
    }
    if (declared !== null && used !== size) throw new Error('Chunk cifrado incompleto.')
    return data.subarray(0, used)
  } finally {
    reader.releaseLock()
  }
}

// Always authenticate the full encrypted chunk before returning any slice.
// Request the key *after* the network read: no key held while the SW is idle.
export async function readChunk(
  id: string,
  size: number,
  index: number,
  getKey: () => Promise<CryptoKey>,
  signal: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  signal.throwIfAborted()
  const total = encryptedSize(size)
  const first = index * ENC
  const last = Math.min(total - 1, first + ENC - 1)
  const range = `${first}-${last}`
  const res = await fetch(`/api/v1/blobs/${id}`, {
    signal,
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
    headers: { Range: `bytes=${range}` },
  })
  const expected = last - first + 1
  if (
    res.status !== 206 ||
    res.headers.get('Content-Range') !== `bytes ${range}/${total}` ||
    (res.headers.has('Content-Length') && Number(res.headers.get('Content-Length')) !== expected)
  ) {
    await res.body?.cancel()
    throw new Error('Intervalo cifrado inválido.')
  }
  const data = await readRecord(res, expected)
  if (data.length !== expected) throw new Error('Chunk cifrado incompleto.')
  signal.throwIfAborted()
  const key = await getKey()
  signal.throwIfAborted()
  const plain = await decryptChunk(key, id, index, last === total - 1, data)
  signal.throwIfAborted()
  if (plain.length !== expected - (ENC - PLAIN)) throw new Error('Tamanho decifrado inválido.')
  return plain
}

export async function* readBlob(
  id: string,
  size: number,
  key: CryptoKey,
  signal: AbortSignal,
): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  if (!validBlob(id, size)) throw new Error('Blob inválido.')
  // Even a zero-length file has one authenticated nonce + tag.
  for (let index = 0; index < Math.max(1, Math.ceil(size / PLAIN)); index++) {
    const chunk = await readChunk(id, size, index, async () => key, signal)
    if (chunk.length) yield chunk
  }
}

// A fresh channel is bound to the requesting tab on every fetch. Closing the
// session invalidates future requests and interrupts all outstanding ranges.
function onWorkerMessage(event: MessageEvent): void {
  if (event.source !== navigator.serviceWorker.controller || event.data?.type !== 'vault-open') return
  const port = event.ports[0]
  if (!port) return
  const session = sessions.get(event.data.token)
  if (!session || session.id !== event.data.id || session.signal.aborted) {
    port.postMessage('stop')
    port.close()
    return
  }
  const { id, size, mime, ports } = session
  ports.add(port)
  port.onmessage = ({ data }) => {
    if (data === 'key' && !session.signal.aborted) {
      port.postMessage(session.key)
    } else {
      ports.delete(port)
      port.close()
    }
  }
  port.postMessage({ id, size, mime })
}

let registering: Promise<void> | undefined

async function install(): Promise<void> {
  const sw = navigator.serviceWorker
  if (!sw) throw new Error('O player requer Service Worker em HTTPS ou localhost.')
  sw.addEventListener('message', onWorkerMessage)
  await sw.register('/sw.js', { scope: '/', updateViaCache: 'none' })
  const expected = new URL('/sw.js', location.origin).href
  if (sw.controller?.scriptURL === expected) return
  await new Promise<void>((resolve, reject) => {
    function finish() {
      sw.removeEventListener('controllerchange', check)
      clearTimeout(timer)
    }
    function check() {
      if (sw.controller?.scriptURL === expected) {
        finish()
        resolve()
      }
    }
    const timer = setTimeout(() => {
      finish()
      reject(new Error('Service Worker indisponível. Recarregue a página.'))
    }, 15000)
    sw.addEventListener('controllerchange', check)
    check()
  })
}

export async function registerStream(): Promise<void> {
  registering ??= install().catch((error) => {
    registering = undefined
    throw error
  })
  await registering
}

export async function videoURL(item: Item, key: CryptoKey, signal: AbortSignal): Promise<string> {
  signal.throwIfAborted()
  const info = { id: item.blob_id ?? '', size: item.plain_size ?? -1, mime: item.mime?.toLowerCase() ?? '' }
  if (!validVideo(info)) throw new Error('Tipo de vídeo ou metadados inválidos.')
  await registerStream()
  signal.throwIfAborted()
  const token = crypto.randomUUID()
  const ports = new Set<MessagePort>()
  sessions.set(token, { ...info, key, signal, ports })
  signal.addEventListener(
    'abort',
    () => {
      sessions.delete(token)
      for (const port of ports) {
        port.postMessage('stop')
        port.onmessage = null
        port.close()
      }
      ports.clear()
    },
    { once: true },
  )
  return `/sw-stream/${info.id}?session=${token}`
}
