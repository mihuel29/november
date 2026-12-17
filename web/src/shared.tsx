import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { X, ShieldCheck } from 'lucide-react'
import { b64 } from './crypto'
import { request, message, validateLanOrigin, type Session } from './session'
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
  const [nonNfc, setNonNfc] = useState(false)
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
          onChange={create ? (e) => setNonNfc(e.target.value !== e.target.value.normalize('NFC')) : undefined}
        />
      </label>
      {create && nonNfc && (
        <p className="notice" role="status">
          Aviso: esta senha possui caracteres fora da forma Unicode NFC. O cofre usa os bytes UTF-8 exatos
          digitados, o que pode divergir entre teclados ou sistemas.
        </p>
      )}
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
type DeviceStatus = 'active' | 'pending' | 'expired' | 'revoked'
type Device = {
  device_id: string
  label: string
  created_at: number
  revoked_at: number | null
  expires_at: number | null
  status: DeviceStatus
}
const statusLabels: Record<DeviceStatus, string> = {
  active: 'Ativo',
  pending: 'Pendente',
  expired: 'Expirado',
  revoked: 'Revogado',
}

export function Pair({ s }: { s: Session }) {
  const canvas = useRef<HTMLCanvasElement>(null),
    [id, setId] = useState(''),
    [seconds, tick] = useState(0),
    [inviteExpires, setInviteExpires] = useState(0),
    [devices, setDevices] = useState<Device[]>([]),
    [loadingList, setLoadingList] = useState(false),
    [notice, say] = useState(''),
    [busy, work] = useState(false),
    alive = useRef(true)
  const expires = useRef(0)
  function clear() {
    expires.current = 0
    if (canvas.current) canvas.current.width = 0
    tick(0)
  }
  const loadDevices = useCallback(async () => {
    setLoadingList(true)
    try {
      const r = await request('devices', s.signal)
      const data = await r.json()
      if (!alive.current) return
      setDevices(Array.isArray(data?.devices) ? data.devices : [])
    } catch (e) {
      if (alive.current && !s.signal.aborted) say(message(e))
    } finally {
      if (alive.current) setLoadingList(false)
    }
  }, [s])
  useEffect(() => {
    alive.current = true
    const el = canvas.current!
    const timer = setInterval(() => {
      if (expires.current) {
        const n = Math.ceil((expires.current - Date.now()) / 1000)
        if (n <= 0) {
          clear()
          say('QR expirado da tela. O convite no servidor expira automaticamente ou pode ser revogado abaixo.')
        } else tick(n)
      }
    }, 250)
    const wipe = () => {
      alive.current = false
      el.width = 0
      clearInterval(timer)
    }
    s.signal.addEventListener('abort', wipe)
    void loadDevices()
    return () => {
      wipe()
      s.signal.removeEventListener('abort', wipe)
    }
  }, [s, loadDevices])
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
  async function revokeDevice(deviceId: string) {
    if (!/^dev_[a-f0-9]{32}$/.test(deviceId)) throw Error('ID inválido.')
    await request('devices/' + deviceId, s.signal, 'DELETE')
    if (deviceId === id) {
      clear()
      setId('')
      setInviteExpires(0)
    }
    await loadDevices()
    say('Acesso revogado.')
  }
  return (
    <>
      <form
        hidden={seconds > 0}
        onSubmit={(e) => {
          e.preventDefault()
          const values = new FormData(e.currentTarget)
          void run(async () => {
            const lan_url = validateLanOrigin(String(values.get('lan')))
            const r = await request('devices', s.signal, 'POST', { label: values.get('label') })
            const { device_id, device_token, expires_at } = await r.json()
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
            const now = Date.now()
            const serverExpiry = typeof expires_at === 'number' ? expires_at : now + 600000
            const displayMs = Math.min(120000, Math.max(0, serverExpiry - now))
            expires.current = now + displayMs
            setInviteExpires(serverExpiry)
            tick(Math.ceil(displayMs / 1000))
            void loadDevices()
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
          {inviteExpires > 0 && (
            <>
              <br />
              Convite válido no servidor até{' '}
              {new Date(inviteExpires).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.
            </>
          )}
        </p>
        <button onClick={clear}>Ocultar QR</button>
      </section>
      <hr />
      <div className="deviceHead">
        <h3>Dispositivos pareados</h3>
        <button type="button" disabled={busy || loadingList} onClick={() => void loadDevices()}>
          {loadingList ? 'Atualizando…' : 'Atualizar'}
        </button>
      </div>
      {devices.length ? (
        <ul className="deviceList">
          {devices.map((d) => (
            <li key={d.device_id} className="deviceRow">
              <div className="deviceMeta">
                <div className="deviceTitle">
                  <strong>{d.label}</strong>
                  <span className={`badge ${d.status}`}>{statusLabels[d.status] ?? d.status}</span>
                </div>
                <code>{d.device_id}</code>
                <small>
                  Criado em {new Date(d.created_at).toLocaleString()}
                  {d.status === 'pending' && d.expires_at
                    ? ` · Expira às ${new Date(d.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
                    : d.revoked_at
                      ? ` · Revogado em ${new Date(d.revoked_at).toLocaleString()}`
                      : ''}
                </small>
              </div>
              {(d.status === 'active' || d.status === 'pending') && (
                <button
                  type="button"
                  disabled={busy}
                  className="danger"
                  onClick={() => void run(() => revokeDevice(d.device_id))}
                >
                  Revogar
                </button>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p>{loadingList ? 'Carregando dispositivos…' : 'Nenhum dispositivo registrado.'}</p>
      )}
      <hr />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void run(() => revokeDevice(id))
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
