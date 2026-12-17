import { useEffect, useRef, useState, type ReactNode } from 'react'
import { X, ShieldCheck } from 'lucide-react'
import { b64 } from './crypto'
import { request, message, type Session } from './session'
import QRCode from 'qrcode'

export function Brand() {
  return (
    <div className="brand">
      <svg width="35" height="38" viewBox="0 0 36 40" fill="none" aria-hidden="true">
        <path
          d="M18 2 34 10v12L18 38 2 22V10Z"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinejoin="round"
        />
        <path d="M10 13v7l8 8 8-8v-7l-8 8z" fill="currentColor" />
      </svg>
      November
    </div>
  )
}
export function Passwords({ create }: { create: boolean }) {
  return (
    <>
      <label>
        {create ? 'Nova senha mestra' : 'Senha mestra'}
        <input
          name="secret"
          type="password"
          autoFocus
          required
          autoComplete="off"
          placeholder={create ? 'Mínimo de 12 caracteres' : 'Digite sua senha'}
        />
      </label>
      {create && (
        <label>
          Confirmar senha
          <input name="repeat" type="password" required autoComplete="off" placeholder="Repita a senha" />
        </label>
      )}
    </>
  )
}
export function Modal({
  title,
  close,
  children,
  wide = false,
}: {
  title: string
  close: () => void
  children: ReactNode
  wide?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    return () => d.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      className={wide ? 'wide' : ''}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
    >
      <header>
        <h2>{title}</h2>
        <button className="icon" aria-label="Fechar" onClick={close}>
          <X />
        </button>
      </header>
      {children}
    </dialog>
  )
}
function lan(value: string) {
  const url = new URL(value)
  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  )
    throw Error('Use apenas a origem LAN, com protocolo e porta.')
  return url.origin
}
export function Pair({ s }: { s: Session }) {
  const canvas = useRef<HTMLCanvasElement>(null),
    [id, setId] = useState(''),
    [seconds, tick] = useState(0),
    [notice, say] = useState(''),
    [busy, work] = useState(false),
    alive = useRef(true)
  const expires = useRef(0)
  function clear() {
    expires.current = 0
    if (canvas.current) canvas.current.width = 0
    tick(0)
  }
  useEffect(() => {
    const el = canvas.current!
    const timer = setInterval(() => {
      if (expires.current) {
        const n = Math.ceil((expires.current - Date.now()) / 1000)
        if (n <= 0) {
          clear()
          say('QR expirado. Revogue o dispositivo se não concluiu o pareamento.')
        } else tick(n)
      }
    }, 250)
    const wipe = () => {
      alive.current = false
      el.width = 0
      clearInterval(timer)
    }
    s.signal.addEventListener('abort', wipe)
    return () => {
      wipe()
      s.signal.removeEventListener('abort', wipe)
    }
  }, [s])
  async function run(fn: () => Promise<void>) {
    work(true)
    say('')
    try {
      await fn()
    } catch (e) {
      say(message(e))
    } finally {
      work(false)
    }
  }
  return (
    <>
      <form
        hidden={seconds > 0}
        onSubmit={(e) => {
          e.preventDefault()
          const values = new FormData(e.currentTarget)
          void run(async () => {
            const lan_url = lan(String(values.get('lan')))
            const r = await request('devices', s.signal, 'POST', { label: values.get('label') })
            const { device_id, device_token } = await r.json()
            if (!alive.current) {
              await request('devices/' + device_id, s.signal, 'DELETE')
              return
            }
            setId(device_id)
            s.signal.throwIfAborted()
            const payload = JSON.stringify({ v: 1, lan_url, device_id, device_token, mk_b64: b64(s.mk) })
            await QRCode.toCanvas(canvas.current!, payload, {
              width: 304,
              margin: 4,
              errorCorrectionLevel: 'M',
            })
            if (!alive.current) return
            expires.current = Date.now() + 120000
            tick(120)
          })
        }}
      >
        <p>O QR contém a chave do cofre. Mostre apenas ao seu aparelho, em uma rede confiável.</p>
        <label>
          Nome do aparelho
          <input name="label" required maxLength={64} placeholder="Meu celular" />
        </label>
        <label>
          URL da rede local
          <input name="lan" type="url" required placeholder="https://192.168.1.10" />
        </label>
        <button className="primary full" disabled={busy}>
          Gerar QR Code
        </button>
      </form>
      <section hidden={!seconds} className="qr">
        <canvas ref={canvas} />
        <p>
          Leia em até {Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, '0')} · Não tire capturas
          de tela.
        </p>
        <button onClick={clear}>Ocultar QR</button>
      </section>
      <hr />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void run(async () => {
            if (!/^dev_[a-f0-9]{32}$/.test(id)) throw Error('ID inválido.')
            await request('devices/' + id, s.signal, 'DELETE')
            clear()
            setId('')
            say('Acesso revogado.')
          })
        }}
      >
        <label>
          ID do dispositivo
          <input value={id} required onChange={(e) => setId(e.target.value.trim())} placeholder="dev_…" />
        </label>
        <button disabled={busy} className="danger">
          Revogar acesso
        </button>
      </form>
      {notice && <p role="status">{notice}</p>}
    </>
  )
}
export function Safety() {
  return (
    <span className="secure">
      <ShieldCheck size={17} /> Criptografia ativa
    </span>
  )
}
