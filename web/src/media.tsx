import { useEffect, useRef, useState } from 'react'
import { Download, FileText, Film, ImageIcon, Play } from 'lucide-react'
import { blobKey, decryptChunk, ENC } from './crypto'
import type { Item } from './log'
import { readBlob, readRecord, videoURL } from './stream'
import { message, request, type Session } from './session'

export function size(n = 0) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const i = Math.max(0, Math.min(5, Math.floor(Math.log(n) / Math.log(1024))))
  return (n / 1024 ** i).toLocaleString('pt-BR', { maximumFractionDigits: 1 }) + ' ' + u[i]
}
const picture = (i: Item) => /^image\/(jpeg|png|gif|avif|webp|bmp)$/.test(i.mime || '')
const video = (i: Item) => i.mime?.startsWith('video/')
async function collect(s: Session, i: Item, signal: AbortSignal, preview = false) {
  const parts: BlobPart[] = []
  const key = await blobKey(s.mk, i.blob_id!)
  for await (const b of readBlob(i.blob_id!, i.plain_size!, key, signal)) parts.push(b)
  signal.throwIfAborted()
  return new Blob(parts, { type: preview && picture(i) ? i.mime : 'application/octet-stream' })
}
export async function download(s: Session, i: Item) {
  const name = i.name.replace(/[\\/\u0000-\u001f]/g, '_')
  const picker = (
    window as Window & {
      showSaveFilePicker?: (opts: { suggestedName: string }) => Promise<FileSystemFileHandle>
    }
  ).showSaveFilePicker
  if (picker) {
    const handle = await picker.call(window, { suggestedName: name })
    s.signal.throwIfAborted()
    const out = await handle.createWritable()
    try {
      const key = await blobKey(s.mk, i.blob_id!)
      for await (const chunk of readBlob(i.blob_id!, i.plain_size!, key, s.signal)) await out.write(chunk)
      s.signal.throwIfAborted()
      await out.close()
    } catch (e) {
      await out.abort().catch(() => {})
      throw e
    }
    return
  }
  const file = await collect(s, i, s.signal)
  s.signal.throwIfAborted()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(file)
  a.download = name
  a.click()
  const release = () => {
    URL.revokeObjectURL(a.href)
    s.signal.removeEventListener('abort', release)
    clearTimeout(t)
  }
  const t = setTimeout(release, 30000)
  s.signal.addEventListener('abort', release, { once: true })
}
export function Thumb({ s, i }: { s: Session; i: Item }) {
  const [src, show] = useState(''),
    ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const id = i.thumb_blob_id
    if (!id) return
    let url = '',
      controller: AbortController | undefined
    function cancel() {
      controller?.abort()
      if (url) URL.revokeObjectURL(url)
      url = ''
      show('')
    }
    const obs = new IntersectionObserver(
      (entries) => {
        if (!entries.at(-1)?.isIntersecting) {
          cancel()
          return
        }
        const c = (controller = new AbortController())
        const signal = AbortSignal.any([s.signal, c.signal])
        void (async () => {
          const key = await blobKey(s.mk, id)
          const r = await request('blobs/' + id, signal)
          if (r.status !== 200) {
            await r.body?.cancel()
            throw Error('Miniatura inválida')
          }
          const bytes = await decryptChunk(key, id, 0, true, await readRecord(r, ENC))
          signal.throwIfAborted()
          url = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }))
          show(url)
        })().catch(() => {})
      },
      { rootMargin: '120px' },
    )
    obs.observe(ref.current!)
    return () => {
      obs.disconnect()
      cancel()
    }
  }, [s, i.thumb_blob_id])
  const Icon = video(i) ? Film : picture(i) ? ImageIcon : FileText
  return (
    <div ref={ref} className="thumb">
      {src ? <img alt="" src={src} /> : <Icon size={40} strokeWidth={1.4} />}
      {video(i) && src && (
        <span className="play">
          <Play size={17} fill="currentColor" />
        </span>
      )}
    </div>
  )
}
export function Viewer({ i, s }: { i: Item; s: Session }) {
  const [src, show] = useState(''),
    [err, warn] = useState('')
  useEffect(() => {
    let url = ''
    const c = new AbortController(),
      signal = AbortSignal.any([s.signal, c.signal])
    void (async () => {
      if (video(i)) url = await videoURL(i, await blobKey(s.mk, i.blob_id!), signal)
      else if (picture(i)) {
        const data = await collect(s, i, signal, true)
        signal.throwIfAborted()
        url = URL.createObjectURL(data)
      } else throw Error('Pré-visualização indisponível para este formato.')
      signal.throwIfAborted()
      show(url)
    })().catch((e) => {
      if (!signal.aborted) warn(message(e))
    })
    return () => {
      c.abort()
      if (url.startsWith('blob:')) URL.revokeObjectURL(url)
    }
  }, [s, i])
  const bad = () => warn('Não foi possível reproduzir este arquivo. Verifique a conexão ou baixe o original.')
  return (
    <>
      <div className="preview">
        {err ? (
          <p>{err}</p>
        ) : !src ? (
          'Decifrando…'
        ) : video(i) ? (
          <video src={src} controls autoPlay playsInline onError={bad} />
        ) : (
          <img src={src} alt={i.name} onError={bad} />
        )}
      </div>
      <footer>
        <small>{size(i.plain_size)}</small>
        <button
          onClick={() =>
            download(s, i).catch((e) => {
              if (e.name !== 'AbortError') warn(message(e))
            })
          }
        >
          <Download />
          Baixar
        </button>
      </footer>
    </>
  )
}
