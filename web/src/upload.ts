import { PLAIN, ENC, blobKey, encryptChunk, hex, random, type Bytes } from './crypto'
import type { VaultLog } from './log'

export type Entry = { path: string[]; file?: File }
export type Progress = {
  id: string
  name: string
  loaded: number
  total: number
  state: 'queued' | 'sending' | 'done' | 'error'
  error?: string
}

export function fromFiles(files: FileList): Entry[] {
  return Array.from(files, (file) => ({
    path: file.webkitRelativePath ? file.webkitRelativePath.split('/') : [file.name],
    file,
  }))
}

export async function fromDrop(data: DataTransfer): Promise<Entry[]> {
  // Browsers revoke access to the drag data store as soon as the drop handler yields.
  const roots: (FileSystemEntry | File)[] = []
  for (const item of Array.from(data.items)) {
    if (item.kind !== 'file') continue
    const root = item.webkitGetAsEntry?.() ?? item.getAsFile()
    if (root) roots.push(root)
  }
  if (!roots.length) return fromFiles(data.files)

  const entries: Entry[] = []
  async function walk(node: FileSystemEntry, parent: string[]): Promise<void> {
    const path = [...parent, node.name]
    if (node.isFile) {
      const file = await new Promise<File>((ok, fail) => (node as FileSystemFileEntry).file(ok, fail))
      entries.push({ path, file })
    } else if (node.isDirectory) {
      entries.push({ path })
      const reader = (node as FileSystemDirectoryEntry).createReader()
      // Chromium returns directories in batches, not necessarily all at once.
      for (;;) {
        const batch = await new Promise<FileSystemEntry[]>((ok, fail) => reader.readEntries(ok, fail))
        if (!batch.length) break
        for (const child of batch) await walk(child, path)
      }
    }
  }
  for (const root of roots) {
    if ('isFile' in root) await walk(root, [])
    else entries.push({ path: [root.name], file: root })
  }
  return entries
}

function jpeg(source: CanvasImageSource, width: number, height: number): Promise<Blob | null> {
  if (!width || !height) return Promise.resolve(null)
  const scale = Math.min(1, 320 / Math.max(width, height))
  const canvas = document.createElement('canvas')
  canvas.width = Math.max(1, Math.round(width * scale))
  canvas.height = Math.max(1, Math.round(height * scale))
  const ctx = canvas.getContext('2d')
  if (!ctx) return Promise.resolve(null)
  ctx.drawImage(source, 0, 0, canvas.width, canvas.height)
  return new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.8))
}

async function videoFrame(file: File, signal: AbortSignal): Promise<Blob | null> {
  // Only local MP4/WebM containers, never a playlist with external URLs.
  const bytes = new Uint8Array(await file.slice(0, 12).arrayBuffer())
  const signature = new DataView(bytes.buffer)
  if (bytes.length < 12 || (signature.getUint32(4) !== 0x66747970 && signature.getUint32(0) !== 0x1a45dfa3))
    return null
  signal.throwIfAborted()
  const video = document.createElement('video')
  video.muted = true
  video.playsInline = true
  video.preload = 'auto'
  const url = URL.createObjectURL(file)
  try {
    const ready = await new Promise<boolean>((resolve) => {
      const finish = (ok: boolean) => {
        clearTimeout(timer)
        signal.removeEventListener('abort', cancel)
        video.onloadeddata = video.onerror = null
        resolve(ok)
      }
      const cancel = () => finish(false)
      const timer = setTimeout(cancel, 8000)
      signal.addEventListener('abort', cancel, { once: true })
      video.onloadeddata = () => finish(true)
      video.onerror = cancel
      video.src = url
    })
    return ready ? await jpeg(video, video.videoWidth, video.videoHeight) : null
  } finally {
    video.removeAttribute('src')
    video.load()
    URL.revokeObjectURL(url)
  }
}

async function thumbnail(file: File, signal: AbortSignal): Promise<Blob | null> {
  if (typeof document === 'undefined') return null
  let result: Blob | null = null
  try {
    if (/^image\/(jpeg|png|gif|webp|avif|bmp)$/.test(file.type)) {
      const bitmap = await createImageBitmap(file)
      try {
        signal.throwIfAborted()
        result = await jpeg(bitmap, bitmap.width, bitmap.height)
      } finally {
        bitmap.close()
      }
    } else if (/^video\/(mp4|webm|quicktime)$/.test(file.type)) {
      result = await videoFrame(file, signal)
    }
  } catch {
    // A missing codec must not block storage of the original.
    signal.throwIfAborted()
  }
  return result?.type === 'image/jpeg' && result.size > 0 && result.size <= PLAIN ? result : null
}

const concurrency = 3

// Limit the entire read/encrypt/send operation, not just fetch. Only three
// chunks are in flight even when several files are being processed together.
function transferSlots() {
  let available = concurrency
  const queue: (() => void)[] = []
  return async (work: () => Promise<void>) => {
    if (available) available--
    else await new Promise<void>((resolve) => queue.push(resolve))
    try {
      await work()
    } finally {
      const next = queue.shift()
      if (next) next()
      else available++
    }
  }
}

async function workers(count: number, work: (index: number) => Promise<void>): Promise<void> {
  let next = 0
  async function run() {
    while (next < count) {
      const index = next++
      try {
        await work(index)
      } catch (err) {
        next = count
        throw err
      }
    }
  }
  const results = await Promise.allSettled(Array.from({ length: Math.min(count, concurrency) }, run))
  for (const result of results) if (result.status === 'rejected') throw result.reason
}

export async function upload(
  entries: Entry[],
  parent: string,
  mk: Bytes,
  log: VaultLog,
  signal: AbortSignal,
  progress: (p: Progress) => void,
): Promise<void> {
  signal.throwIfAborted()
  const folders = new Map<string, string>([['[]', parent]])
  const files: { file: File; parentId: string; row: Progress }[] = []
  for (const { path, file } of entries) {
    if (!path.length || path.some((name) => !name)) throw new Error('Caminho vazio')
    let parentId = parent
    for (let i = 0; i < path.length - (file ? 1 : 0); i++) {
      const key = JSON.stringify(path.slice(0, i + 1))
      let id = folders.get(key)
      if (!id) {
        signal.throwIfAborted()
        id = crypto.randomUUID()
        await log.publish('FOLDER_CREATE', { node_id: id, parent_id: parentId, name: path[i] })
        folders.set(key, id)
      }
      parentId = id
    }
    if (file) {
      const row: Progress = {
        id: crypto.randomUUID(),
        name: path[path.length - 1]!,
        loaded: 0,
        total: file.size,
        state: 'queued',
      }
      files.push({ file, parentId, row })
    }
  }
  signal.throwIfAborted()
  for (const { row } of files) progress({ ...row })

  const slot = transferSlots()
  async function send(path: string, init: RequestInit) {
    signal.throwIfAborted()
    const res = await fetch(`/api/v1/blobs/${path}`, { ...init, signal, redirect: 'error' })
    if (res.status !== 204) throw new Error(`Falha no envio (HTTP ${res.status})`)
  }
  async function store(blob: Blob, onChunk?: (size: number) => void) {
    signal.throwIfAborted()
    const chunks = Math.max(1, Math.ceil(blob.size / PLAIN))
    if (chunks > 2 ** 32) throw new Error('Arquivo excede o limite de chunks')
    const id = hex(random(16))
    const key = await blobKey(mk, id)
    await workers(chunks, (index) =>
      slot(async () => {
        signal.throwIfAborted()
        const part = blob.slice(index * PLAIN, (index + 1) * PLAIN)
        const data = new Uint8Array(await part.arrayBuffer())
        try {
          signal.throwIfAborted()
          const body = await encryptChunk(key, id, index, index === chunks - 1, data)
          await send(`${id}/chunks/${index}`, { method: 'PUT', body })
          onChunk?.(part.size)
        } finally {
          data.fill(0)
        }
      }),
    )
    await slot(() =>
      send(`${id}/commit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chunks, enc_size: blob.size + chunks * (ENC - PLAIN) }),
      }),
    )
    return id
  }

  const failures: unknown[] = []
  await workers(files.length, async (index) => {
    signal.throwIfAborted()
    const { file, parentId, row } = files[index]!
    row.state = 'sending'
    progress({ ...row })
    try {
      const blobId = await store(file, (size) => {
        row.loaded += size
        progress({ ...row })
      })
      signal.throwIfAborted()
      const preview = await thumbnail(file, signal)
      const thumbId = preview ? await store(preview) : null
      signal.throwIfAborted()
      await log.publish('FILE_CREATE', {
        node_id: row.id,
        parent_id: parentId,
        name: row.name,
        mime: file.type || 'application/octet-stream',
        plain_size: file.size,
        blob_id: blobId,
        media_ts_ms: file.lastModified,
        ...(thumbId ? { thumb_blob_id: thumbId } : {}),
      })
      row.state = 'done'
    } catch (err) {
      signal.throwIfAborted()
      failures.push(err)
      row.state = 'error'
      row.error = err instanceof Error ? err.message : 'Falha no envio'
    }
    progress({ ...row })
  })
  signal.throwIfAborted()
  if (failures.length) throw new AggregateError(failures, `${failures.length} arquivo(s) não enviado(s)`)
}
