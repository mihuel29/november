import { afterEach, expect, test, vi } from 'vitest'
import { blobKey, ENC, encryptChunk, PLAIN, type Bytes } from '../src/crypto'
import { parseRange, readBlob, readRecord, validVideo, videoURL } from '../src/stream'

const id = '12'.repeat(16)
const makeKey = () => blobKey(new Uint8Array(32), id)
afterEach(() => {
  vi.unstubAllGlobals()
})

test('single byte ranges: inclusive bounds, suffix, clamp, overflow, empty file', () => {
  expect(parseRange(null, 0)).toEqual({ start: 0, end: -1 })
  expect(parseRange('bytes=0-0', 0)).toBeNull()
  expect(parseRange('bytes=4-4', 5)).toEqual({ start: 4, end: 4 })
  expect(parseRange('bytes=-3', 5)).toEqual({ start: 2, end: 4 })
  expect(parseRange('bytes=-50', 5)).toEqual({ start: 0, end: 4 })
  expect(parseRange('bytes=3-', 5)).toEqual({ start: 3, end: 4 })
  expect(parseRange('bytes=2-12', 5)).toEqual({ start: 2, end: 4 })
  for (const value of [
    'bytes=-',
    'bytes=-0',
    'bytes=4-3',
    'bytes=5-',
    'bytes=0-1,3-4',
    'items=1-3',
    'bytes=9007199254740992-',
  ]) {
    expect(parseRange(value, 5)).toBeNull()
  }
  for (const mime of ['text/html', 'video/svg+xml', 'video/mp4; charset=UTF-8']) {
    expect(validVideo({ id, size: 1, mime })).toBe(false)
  }
})

function backend(chunks: Bytes[]) {
  const size = chunks.reduce((total, chunk) => total + chunk.length, 0)
  const requests: string[] = []
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    expect(path).toBe(`/api/v1/blobs/${id}`)
    expect(init.cache).toBe('no-store')
    const range = new Headers(init.headers).get('Range')!
    requests.push(range)
    const start = Number(range.slice(6).split('-')[0])
    const data = chunks[start / ENC]
    return new Response(data, {
      status: 206,
      headers: {
        'Content-Range': `bytes ${start}-${start + data.length - 1}/${size}`,
      },
    })
  })
  return requests
}

test('downloads verify empty ciphertext, reject tampering and respect cancellation', async () => {
  const key = await makeKey()
  const lock = new AbortController()
  const encrypted = await encryptChunk(key, id, 0, true, new Uint8Array(0))
  const requests = backend([encrypted])
  expect((await readBlob(id, 0, key, lock.signal).next()).done).toBe(true)
  expect(requests).toEqual(['bytes=0-27'])
  encrypted[27] ^= 1
  await expect(readBlob(id, 0, key, lock.signal).next()).rejects.toThrow()
  lock.abort()
  await expect(readBlob(id, 0, key, lock.signal).next()).rejects.toMatchObject({ name: 'AbortError' })
  expect(requests).toHaveLength(2)
})

test('downloads reject full responses, shifted ranges and truncated chunks', async () => {
  const key = await makeKey()
  const encrypted = await encryptChunk(key, id, 0, true, Uint8Array.of(42))
  const signal = new AbortController().signal
  for (const res of [
    new Response(encrypted),
    new Response(encrypted, { status: 206, headers: { 'Content-Range': 'bytes 1-29/30' } }),
    new Response(encrypted.slice(1), { status: 206, headers: { 'Content-Range': 'bytes 0-28/29' } }),
  ]) {
    vi.stubGlobal('fetch', async () => res)
    await expect(readBlob(id, 1, key, signal).next()).rejects.toThrow()
  }
})

test('readRecord caps body length even when Content-Length is omitted', async () => {
  const validStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(20).fill(1))
      controller.enqueue(new Uint8Array(20).fill(2))
      controller.close()
    },
  })
  const ok = await readRecord(new Response(validStream, { status: 200 }), 40)
  expect(ok).toHaveLength(40)

  const oversized = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(30))
      controller.enqueue(new Uint8Array(15))
      controller.close()
    },
  })
  await expect(readRecord(new Response(oversized, { status: 200 }), 40)).rejects.toThrow(/maior/)
  await expect(
    readRecord(new Response(new Uint8Array(20), { status: 200, headers: { 'Content-Length': '40' } }), 40),
  ).rejects.toThrow(/incompleto/)
  await expect(
    readRecord(new Response(new Uint8Array(27), { status: 200, headers: { 'Content-Length': '27' } }), 40),
  ).rejects.toThrow(/inválido/)
})

test('worker authorizes a video per tab, seeks across chunks and fails closed after lock', async () => {
  const origin = 'https://vault.test'
  const controller = { scriptURL: `${origin}/sw.js` }
  let onMessage!: (event: unknown) => void
  let onFetch!: (event: unknown) => void
  vi.stubGlobal('location', { origin })
  vi.stubGlobal('navigator', {
    serviceWorker: {
      register: vi.fn(),
      controller,
      addEventListener(type: string, cb: typeof onMessage) {
        if (type === 'message') onMessage = cb
      },
    },
  })
  vi.stubGlobal('addEventListener', (type: string, cb: typeof onFetch) => {
    if (type === 'fetch') onFetch = cb
  })
  vi.stubGlobal('clients', {
    get: async (client: string) => ({
      type: 'window',
      postMessage(data: unknown, ports: MessagePort[]) {
        if (client === 'owner') onMessage({ source: controller, data, ports })
        else {
          ports[0].postMessage('stop')
          ports[0].close()
        }
      },
    }),
  })
  await import('../src/sw')
  const key = await makeKey()
  const first = new Uint8Array(PLAIN).fill(7)
  const last = Uint8Array.of(8, 9, 10)
  const chunks = [await encryptChunk(key, id, 0, false, first), await encryptChunk(key, id, 1, true, last)]
  const requests = backend(chunks)
  const lock = new AbortController()
  const path = await videoURL(
    {
      node_id: 'n',
      parent_id: 'root',
      name: 'v',
      kind: 'file',
      mime: 'video/mp4',
      blob_id: id,
      plain_size: PLAIN + 3,
    },
    key,
    lock.signal,
  )
  expect(new URL(path, origin).pathname).toBe(`/sw-stream/${id}`)
  function seek(range: string, clientId = 'owner', destination = 'video') {
    const request = new Request(origin + path, { headers: { Range: range } })
    Object.defineProperty(request, 'destination', { value: destination })
    return new Promise<Response>((respondWith) => onFetch({ clientId, request, respondWith }))
  }
  try {
    expect((await seek('bytes=0-', 'owner', 'document')).status).toBe(403)
    expect((await seek('bytes=0-', 'other')).status).toBe(403)
    const invalid = await seek(`bytes=${PLAIN + 3}-`)
    expect(invalid.status).toBe(416)
    expect(invalid.headers.get('Content-Range')).toBe(`bytes */${PLAIN + 3}`)
    const res = await seek(`bytes=${PLAIN - 2}-${PLAIN + 1}`)
    expect(res.status).toBe(206)
    expect(res.headers.get('Cache-Control')).toContain('no-store')
    expect(res.headers.get('Content-Length')).toBe('4')
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(Uint8Array.of(7, 7, 8, 9))
    expect(requests).toEqual([`bytes=0-${ENC - 1}`, `bytes=${ENC}-${ENC + 30}`])
    chunks[1][0] ^= 1
    const corrupt = await seek('bytes=-1')
    await expect(corrupt.arrayBuffer()).rejects.toThrow()
  } finally {
    lock.abort()
  }
  expect((await seek('bytes=0-')).status).toBe(403)
})
