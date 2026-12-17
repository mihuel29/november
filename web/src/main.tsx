import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { ArrowRight, LockKeyhole, ShieldCheck } from 'lucide-react'
import { getBox, unlock, message, password, type Envelope, type Session } from './session'
import { Home } from './Home'
import { Brand, Passwords } from './shared'
import './style.css'

function App() {
  const [s, set] = useState<Session>(),
    [box, load] = useState<Envelope>(),
    [error, warn] = useState(''),
    [busy, work] = useState(false),
    [minutes, timeout] = useState(15)
  const active = useRef<AbortController | null>(null),
    last = useRef(Date.now())
  function lock() {
    active.current?.abort()
    active.current = null
    set(undefined)
    load(undefined)
    work(false)
    warn('')
    start()
  }
  function start() {
    const c = new AbortController()
    active.current = c
    getBox(c.signal)
      .then((x) => {
        if (!c.signal.aborted) load(x)
      })
      .catch((e) => {
        if (!c.signal.aborted) warn(message(e))
      })
  }
  useEffect(() => {
    start()
    const hide = () => {
      active.current?.abort()
      set(undefined)
      load(undefined)
    }
    const show = (e: PageTransitionEvent) => {
      if (e.persisted) lock()
    }
    window.addEventListener('pagehide', hide)
    window.addEventListener('pageshow', show)
    return () => {
      hide()
      window.removeEventListener('pagehide', hide)
      window.removeEventListener('pageshow', show)
    }
  }, [])
  useEffect(() => {
    if (!s) return
    const check = () => {
      if (Date.now() - last.current >= minutes * 60000) {
        lock()
        return false
      }
      return true
    }
    const activity = () => {
      if (check()) last.current = Date.now()
    }
    const events = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']
    events.forEach((n) => window.addEventListener(n, activity, true))
    document.addEventListener('visibilitychange', check)
    window.addEventListener('focus', check)
    const t = setInterval(check, 1000)
    return () => {
      clearInterval(t)
      events.forEach((n) => window.removeEventListener(n, activity, true))
      document.removeEventListener('visibilitychange', check)
      window.removeEventListener('focus', check)
    }
  }, [s, minutes])
  if (s) return <Home s={s} lock={lock} minutes={minutes} timeout={timeout} />
  const setup = box?.tag === '"0"' && box.header === undefined
  return (
    <main className="gate">
      <div className="gateBrand">
        <Brand />
      </div>
      <form
        className="login"
        autoComplete="off"
        onSubmit={async (e) => {
          e.preventDefault()
          if (!box || busy) return
          const c = active.current!
          warn('')
          work(true)
          try {
            const pass = password(e.currentTarget, setup)
            last.current = Date.now()
            const session = await unlock(box, pass, c.signal, minutes * 60000)
            if (!session.signal.aborted) set(session)
          } catch (e) {
            if (!c.signal.aborted) warn(message(e))
          } finally {
            if (!c.signal.aborted) work(false)
          }
        }}
      >
        <div className="seal">
          <LockKeyhole size={36} strokeWidth={1.6} />
        </div>
        <div className="eyebrow">COFRE PESSOAL</div>
        <h1>
          {setup ? 'Crie seu cofre' : box ? 'Abra seu cofre' : error ? 'Acesso indisponível' : 'Conectando…'}
        </h1>
        {box && (
          <>
            <p>
              {setup
                ? 'Escolha uma senha mestra de pelo menos 12 caracteres. Sem ela, não há recuperação dos arquivos.'
                : 'Sua senha mestra desbloqueia os arquivos apenas neste dispositivo.'}
            </p>
            <Passwords create={setup} />
          </>
        )}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {box ? (
          <button className="primary full" disabled={busy}>
            {busy ? 'Verificando…' : setup ? 'Criar cofre' : 'Destrancar'} <ArrowRight size={18} />
          </button>
        ) : (
          error && (
            <button type="button" onClick={lock}>
              Tentar novamente
            </button>
          )
        )}
        {busy && <button className="cancel-open" type="button" onClick={lock}>Cancelar</button>}
        <small className="secure">
          <ShieldCheck size={16} /> Criptografia de ponta a ponta
        </small>
      </form>
    </main>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
