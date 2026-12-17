import { afterEach, describe, expect, it, vi } from 'vitest'
import { blobKey, decryptChunk, ENC, PLAIN, random, type Bytes } from '../src/crypto'
import type { VaultLog } from '../src/log'
import { fromDrop, fromFiles, upload, type Progress } from '../src/upload'

function setup() {
  const controller = new AbortController()
  const mk = random(32)
  const publish = vi.fn(async (_op: string, _payload: Record<string, unknown>) => {})
  const log = { publish } as unknown as VaultLog
  const rows: Progress[] = []
  const record = (row: Progress) => rows.push(row)
  return { mk, log, publish, rows, record, controller, signal: controller.signal }
}

const success = () => new Response(null, { status: 204 })
afterEach(() => {
  vi.unstubAllGlobals()
})

describe('encrypted uploads', () => {
  it.each([0, PLAIN, PLAIN + 1])('commits %i bytes only after the last authenticated chunk', async (size) => {
    const { mk, log, publish, rows, signal, record } = setup()
    const file = new File([new Uint8Array(size).fill(87)], 'private.bin')
    const count = size <= PLAIN ? 1 : 2
    const chunks = new Map<number, Bytes>()
    let committed = ''
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
      expect(init.signal).toBe(signal)
      expect(init.redirect).toBe('error')
      expect(url).toMatch(/^\/api\/v1\/blobs\/[a-f0-9]{32}\/(chunks\/\d+|commit)$/)
      expect(publish).not.toHaveBeenCalled()
      if (init.method === 'PUT') {
        const enc = init.body as Bytes
        expect(enc.length).toBeLessThanOrEqual(ENC)
        chunks.set(Number(url.split('/').pop()), enc)
      } else {
        expect(init.method).toBe('POST')
        expect(chunks.size).toBe(count)
        expect(JSON.parse(String(init.body))).toEqual({ chunks: count, enc_size: size + 28 * count })
        committed = url.split('/')[4]
      }
      return success()
    })
    await upload([{ path: [file.name], file }], 'root', mk, log, signal, record)
    expect(publish).toHaveBeenCalledWith(
      'FILE_CREATE',
      expect.objectContaining({
        blob_id: committed,
        parent_id: 'root',
        name: file.name,
        plain_size: size,
      }),
    )
    const key = await blobKey(mk, committed)
    for (let i = 0; i < count; i++) {
      const plain = await decryptChunk(key, committed, i, i === count - 1, chunks.get(i)!)
      expect(plain.length).toBe(Math.min(PLAIN, size - i * PLAIN))
      expect(plain.every((byte) => byte === 87)).toBe(true)
    }
    expect(rows[0].state).toBe('queued')
    expect(rows.at(-1)).toMatchObject({ loaded: size, total: size, state: 'done' })
  })

  it('bounds all concurrent requests to three and preserves empty folders and duplicate names', async () => {
    const { mk, log, publish, signal, record } = setup()
    let active = 0,
      peak = 0
    let release!: () => void
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    vi.stubGlobal('fetch', async () => {
      peak = Math.max(peak, ++active)
      if (active === 3) release()
      await gate
      active--
      return success()
    })
    const file = new File(['x'], 'nested')
    await upload(
      [{ path: ['A', 'empty'] }, ...Array.from({ length: 6 }, () => ({ file, path: ['A', file.name] }))],
      'destination',
      mk,
      log,
      signal,
      record,
    )
    expect(peak).toBe(3)
    const calls = publish.mock.calls
    expect(calls).toHaveLength(8)
    expect(calls[0]).toEqual([
      'FOLDER_CREATE',
      expect.objectContaining({ name: 'A', parent_id: 'destination' }),
    ])
    expect(calls[1]).toEqual([
      'FOLDER_CREATE',
      expect.objectContaining({ name: 'empty', parent_id: calls[0][1].node_id }),
    ])
    expect(new Set(calls.slice(2).map(([, p]) => p.node_id)).size).toBe(6)
    expect(
      calls.slice(2).every(([op, p]) => op === 'FILE_CREATE' && p.parent_id === calls[0][1].node_id),
    ).toBe(true)
  })

  it('publishes only after committing both the original and a separate JPEG thumbnail', async () => {
    const { mk, log, publish, signal, record } = setup()
    const close = vi.fn()
    vi.stubGlobal('createImageBitmap', async () => ({ width: 2048, height: 512, close }))
    const canvas = {
      width: 0,
      height: 0,
      getContext: () => ({ drawImage: vi.fn() }),
      toBlob: (cb: BlobCallback, type: string) => cb(new Blob(['preview'], { type })),
    }
    vi.stubGlobal('document', { createElement: () => canvas })
    const committed: string[] = []
    vi.stubGlobal('fetch', async (url: string) => {
      expect(publish).not.toHaveBeenCalled()
      if (url.endsWith('/commit')) committed.push(url.split('/')[4])
      return success()
    })
    const file = new File(['picture'], 'photo.png', { type: 'image/png' })
    await upload([{ path: [file.name], file }], 'root', mk, log, signal, record)
    expect(close).toHaveBeenCalledOnce()
    expect([canvas.width, canvas.height]).toEqual([320, 80])
    expect(new Set(committed).size).toBe(2)
    expect(publish).toHaveBeenCalledWith(
      'FILE_CREATE',
      expect.objectContaining({ blob_id: committed[0], thumb_blob_id: committed[1] }),
    )
  })

  it('never publishes a failed commit and does not skip unrelated files', async () => {
    const { mk, log, publish, rows, signal, record } = setup()
    let failed = false
    vi.stubGlobal('fetch', async (url: string) => {
      if (!failed && url.endsWith('/commit')) {
        failed = true
        return new Response(null, { status: 409 })
      }
      return success()
    })
    const files = ['a', 'b'].map((name) => ({ file: new File(['x'], name), path: [name] }))
    await expect(upload(files, 'root', mk, log, signal, record)).rejects.toBeInstanceOf(AggregateError)
    expect(publish).toHaveBeenCalledOnce()
    expect(rows.filter((row) => row.state === 'error')).toHaveLength(1)
    expect(rows.filter((row) => row.state === 'done')).toHaveLength(1)
  })

  it('does not publish after cancellation, even if fetch resolves', async () => {
    const { mk, log, publish, controller, signal, record } = setup()
    vi.stubGlobal('fetch', async () => {
      controller.abort()
      return success()
    })
    const file = new File(['x'], 'cancel')
    await expect(
      upload([{ path: [file.name], file }], 'root', mk, log, signal, record),
    ).rejects.toMatchObject({ name: 'AbortError' })
    expect(publish).not.toHaveBeenCalled()
  })
})

describe('folder input', () => {
  it('captures drag entries before yielding and reads multiple directory batches', async () => {
    const file = new File(['x'], 'a')
    const leaf = { isFile: true, name: 'a', file: (cb: (f: File) => void) => cb(file) }
    function folder(name: string, batches: unknown[][]) {
      return {
        name,
        isFile: false,
        isDirectory: true,
        createReader: () => ({
          readEntries: (cb: (items: unknown[]) => void) => cb(batches.shift() ?? []),
        }),
      }
    }
    const roots = [folder('dir', [[folder('empty', [])], [leaf]]), leaf]
    let captured = 0
    const items = roots.map((root) => ({
      kind: 'file',
      webkitGetAsEntry: () => {
        captured++
        return root
      },
    }))
    const promise = fromDrop({ items } as unknown as DataTransfer)
    expect(captured).toBe(2)
    expect(await promise).toEqual([
      { path: ['dir'] },
      { path: ['dir', 'empty'] },
      { path: ['dir', 'a'], file },
      { path: ['a'], file },
    ])
    Object.defineProperty(file, 'webkitRelativePath', { value: 'dir/a' })
    expect(fromFiles([file] as unknown as FileList)).toEqual([{ path: ['dir', 'a'], file }])
  })
})
