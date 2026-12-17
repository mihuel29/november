import { PLAIN } from './crypto'
import { parseRange, readChunk, validVideo, type VideoInfo } from './stream'

// Only the Service Worker APIs used here; no conflicting DOM/WebWorker globals.
interface Page {
  type: string
  postMessage(data: unknown, transfer: Transferable[]): void
}
interface Lifetime {
  waitUntil(work: Promise<unknown>): void
}
interface WorkerScope {
  skipWaiting(): Promise<void>
  clients: { claim(): Promise<void>; get(id: string): Promise<Page | undefined> }
  addEventListener(name: 'install' | 'activate', listener: (event: Lifetime) => void): void
  addEventListener(
    name: 'fetch',
    listener: (event: {
      clientId: string
      request: Request
      respondWith(response: Promise<Response>): void
    }) => void,
  ): void
}
const worker = globalThis as unknown as WorkerScope
worker.addEventListener('install', (event) => event.waitUntil(worker.skipWaiting()))
worker.addEventListener('activate', (event) => event.waitUntil(worker.clients.claim()))

const privateHeaders = {
  'Cache-Control': 'private, no-store',
  'X-Content-Type-Options': 'nosniff',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'none'; sandbox",
}

function denied(): Response {
  return new Response(null, { status: 403, headers: privateHeaders })
}

// One channel per request, including after a worker restart. Never broadcast
// or look up a key by URL alone, and never keep keys in a global worker map.
function connect(page: Page, id: string, token: string, request: Request) {
  const { port1: port, port2 } = new MessageChannel()
  const lifetime = new AbortController()
  const { signal } = lifetime
  let pending: ((value: unknown) => void) | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  function close() {
    if (signal.aborted) return
    request.signal.removeEventListener('abort', close)
    clearTimeout(timer)
    lifetime.abort()
    pending?.(null)
    pending = undefined
    port.postMessage('done')
    port.close()
  }
  port.onmessage = ({ data }) => {
    if (data === 'stop' || !pending) return close()
    const resolve = pending
    pending = undefined
    clearTimeout(timer)
    resolve(data)
  }
  port.onmessageerror = close
  request.signal.addEventListener('abort', close, { once: true })
  if (request.signal.aborted) close()

  function receive(): Promise<unknown> {
    signal.throwIfAborted()
    return new Promise((resolve) => {
      pending = resolve
      timer = setTimeout(close, 10000)
    })
  }
  async function open(): Promise<VideoInfo> {
    const reply = receive()
    page.postMessage({ type: 'vault-open', id, token }, [port2])
    const info = (await reply) as VideoInfo | null
    if (!info || info.id !== id || !validVideo(info)) throw new Error('Invalid session')
    return info
  }
  async function getKey(): Promise<CryptoKey> {
    const reply = receive()
    port.postMessage('key')
    const key = await reply
    if (!(key instanceof CryptoKey)) throw new Error('Session closed')
    return key
  }
  return { signal, close, open, getKey }
}

async function serve(request: Request, clientId: string, blob: string, token: string): Promise<Response> {
  if (
    !clientId ||
    request.destination !== 'video' ||
    request.mode === 'navigate' ||
    !['GET', 'HEAD'].includes(request.method) ||
    !/^[a-f0-9]{32}$/.test(blob) ||
    !/^[a-f0-9-]{36}$/.test(token)
  )
    return denied()
  const page = await worker.clients.get(clientId)
  if (!page || page.type !== 'window') return denied()
  const session = connect(page, blob, token, request)
  try {
    const { id, size, mime } = await session.open()
    const raw = request.headers.get('Range')
    const range = parseRange(raw, size)
    const headers = new Headers(privateHeaders)
    headers.set('Accept-Ranges', 'bytes')
    if (!range) {
      session.close()
      headers.set('Content-Range', `bytes */${size}`)
      return new Response(null, { status: 416, headers })
    }
    const { start, end } = range
    headers.set('Content-Type', mime)
    headers.set('Content-Length', String(end - start + 1))
    if (raw !== null) headers.set('Content-Range', `bytes ${start}-${end}/${size}`)
    const init = { status: raw === null ? 200 : 206, headers }
    if (request.method === 'HEAD') {
      session.close()
      return new Response(null, init)
    }
    let index = Math.floor(start / PLAIN)
    const finalIndex = Math.max(0, Math.floor(end / PLAIN))
    let finished = false
    const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        session.signal.addEventListener(
          'abort',
          () => {
            if (!finished) controller.error(session.signal.reason)
          },
          { once: true },
        )
      },
      async pull(controller) {
        try {
          const base = index * PLAIN
          const chunk = await readChunk(id, size, index, session.getKey, session.signal)
          session.signal.throwIfAborted()
          if (size) controller.enqueue(chunk.slice(Math.max(0, start - base), end - base + 1))
          if (index++ === finalIndex) {
            finished = true
            controller.close()
            session.close()
          }
        } catch (error) {
          controller.error(error)
          session.close()
        }
      },
      cancel: session.close,
    })
    return new Response(body, init)
  } catch {
    session.close()
    return denied()
  }
}

worker.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url)
  const prefix = '/sw-stream/'
  if (url.origin !== location.origin || !url.pathname.startsWith(prefix)) return
  const id = url.pathname.slice(prefix.length)
  const token = url.searchParams.get('session') ?? ''
  event.respondWith(serve(event.request, event.clientId, id, token).catch(denied))
})
