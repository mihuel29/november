import { useEffect, useRef, useState } from 'react'
import {
  Archive,
  ChevronRight,
  CloudUpload,
  Download,
  Ellipsis,
  Folder,
  FolderInput,
  FolderPlus,
  FolderUp,
  HardDrive,
  KeyRound,
  LockKeyhole,
  Pen,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  Smartphone,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { Brand, Modal, Passwords, Pair, Safety } from './shared'
import { message, password, rewrap, type Session } from './session'
import { Thumb, Viewer, download, size } from './media'
import { fromDrop, fromFiles, upload, type Entry, type Progress } from './upload'
import type { Item } from './log'

type Props = { s: Session; lock: () => void; minutes: number; timeout: (n: number) => void }
type Mode =
  | 'new'
  | 'rename'
  | 'move'
  | 'actions'
  | 'view'
  | 'pair'
  | 'settings'
  | 'password'
  | 'purge'
  | 'empty'
  | 'expired'
  | 'add'
const titles = {
  new: 'Nova pasta',
  rename: 'Renomear',
  move: 'Mover para',
  pair: 'Parear Android',
  settings: 'Preferências',
  password: 'Trocar senha mestra',
  purge: 'Excluir definitivamente?',
  empty: 'Esvaziar Lixeira?',
  expired: 'Excluir itens vencidos?',
  add: 'Adicionar ao cofre',
}
const day = 86400000
function path(items: Map<string, Item>, id: string) {
  const result: Item[] = []
  let it = items.get(id)
  while (it) {
    result.unshift(it)
    it = items.get(it.parent_id)
  }
  return result
}
function Transfers({ rows, close, running }: { rows: Progress[]; close: () => void; running: boolean }) {
  const total = rows.reduce((n, r) => n + r.total, 0),
    loaded = rows.reduce((n, r) => n + r.loaded, 0)
  const done = rows.filter((r) => r.state === 'done').length
  return (
    <aside className="transfers">
      <header>
        <b>
          {running ? 'Enviando' : 'Envios'} · {done}/{rows.length}
        </b>
        {!running && (
          <button className="icon" aria-label="Dispensar envios" onClick={close}>
            <X />
          </button>
        )}
      </header>
      <progress
        aria-label="Progresso total"
        max={total || 1}
        value={total ? loaded : done === rows.length ? 1 : 0}
      />
      <div>
        {rows.map((r) => (
          <section key={r.id}>
            <small>{r.name}</small>
            <small>
              {r.error ??
                (r.state === 'done'
                  ? 'Concluído'
                  : r.state === 'queued'
                    ? 'Na fila'
                    : size(r.loaded) + ' / ' + size(r.total))}
            </small>
            <progress max={r.total || 1} value={r.state === 'done' ? r.total || 1 : r.loaded} />
          </section>
        ))}
      </div>
    </aside>
  )
}
export function Home({ s, lock, minutes, timeout }: Props) {
  const { log } = s,
    [folder, go] = useState('root'),
    [trash, bin] = useState(false),
    [query, search] = useState(''),
    [mode, modal] = useState<Mode>(),
    [selected, select] = useState<Item>(),
    [error, warn] = useState(''),
    [busy, work] = useState(false),
    [drag, hover] = useState(false),
    [running, run] = useState(false),
    [rows, progress] = useState<Progress[]>([]),
    [, render] = useState(0)
  const files = useRef<HTMLInputElement>(null),
    dirs = useRef<HTMLInputElement>(null),
    uploading = useRef(false)
  const refresh = () => render((n) => n + 1)
  const items = log.items,
    all = [...items.values()],
    ancestry = path(items, folder),
    current = ancestry.at(-1),
    target = current?.node_id || 'root'
  const hidden = (i: Item) => path(items, i.node_id).some((n) => n.trashed_at_ms !== undefined)
  const deleted = all.filter((i) => i.trashed_at_ms !== undefined),
    expired = deleted.filter((i) => Date.now() - i.trashed_at_ms! > 30 * day)
  const visible = (trash ? deleted : all.filter((i) => i.parent_id === target && !hidden(i)))
    .filter((i) => i.name.toLowerCase().includes(query.toLowerCase()))
    .sort((a, b) => a.name.localeCompare(b.name, 'pt-BR', { numeric: true }))
  const folders = visible.filter((i) => i.kind === 'folder'),
    docs = visible.filter((i) => i.kind === 'file')
  const chosen = selected!,
    node_id = chosen?.node_id
  function open(m?: Mode, item?: Item) {
    warn('')
    select(item)
    modal(m)
  }
  function navigate(id = 'root', deleted = false) {
    go(id)
    bin(deleted)
    search('')
    open()
  }
  function report(e: unknown) {
    if (!s.signal.aborted && !(e instanceof DOMException && e.name === 'AbortError')) warn(message(e))
  }
  async function action(fn: () => Promise<void>) {
    if (busy) return
    work(true)
    warn('')
    try {
      await fn()
      open()
    } catch (e) {
      report(e)
    } finally {
      work(false)
      refresh()
    }
  }
  useEffect(() => {
    void log.retryCleanup().then(refresh).catch(report)
    const sync = () => {
      if (!document.hidden) void log.sync().then(refresh).catch(report)
    }
    const interval = setInterval(sync, 60000)
    window.addEventListener('focus', sync)
    return () => {
      clearInterval(interval)
      window.removeEventListener('focus', sync)
    }
  }, [s])
  useEffect(() => {
    if (folder !== 'root' && (!items.has(folder) || ancestry.some((i) => i.trashed_at_ms !== undefined)))
      navigate()
  }, [items, folder])
  async function send(entries: Promise<Entry[]> | Entry[]) {
    if (trash || uploading.current) return
    uploading.current = true
    run(true)
    progress([])
    open()
    const map = new Map<string, Progress>()
    let frame = 0
    try {
      await upload(await entries, target, s.mk, log, s.signal, (row) => {
        map.set(row.id, row)
        if (!frame)
          frame = requestAnimationFrame(() => {
            frame = 0
            progress([...map.values()])
            refresh()
          })
      })
    } catch (e) {
      report(e)
    } finally {
      cancelAnimationFrame(frame)
      progress([...map.values()])
      uploading.current = false
      run(false)
      refresh()
    }
  }
  function card(i: Item) {
    const dir = i.kind === 'folder'
    return (
      <article className={dir ? 'folder' : 'file'} key={i.node_id}>
        <button
          className="tile"
          title={i.name}
          onClick={() => (trash ? open('actions', i) : dir ? navigate(i.node_id) : open('view', i))}
        >
          {dir ? (
            <Folder className="folderIcon" fill="currentColor" strokeWidth={1} />
          ) : (
            <Thumb i={i} s={s} />
          )}
          <div className="meta">
            <b>{i.name}</b>
            {trash ? (
              <small>
                {Math.max(0, Math.ceil(30 - (Date.now() - i.trashed_at_ms!) / day))} dias restantes
              </small>
            ) : (
              !dir && <small>{size(i.plain_size)}</small>
            )}
          </div>
        </button>
        <button className="icon more" aria-label={'Opções de ' + i.name} onClick={() => open('actions', i)}>
          <Ellipsis />
        </button>
      </article>
    )
  }
  const alert = error && (
    <div role="alert" className="error">
      {error}
      <button className="icon" aria-label="Dispensar" onClick={() => warn('')}>
        <X />
      </button>
    </div>
  )
  const add = (
    <>
      <button onClick={() => open('new')}>
        <FolderPlus />
        Nova pasta
      </button>
      <button disabled={running} onClick={() => files.current?.click()}>
        <Upload />
        Enviar arquivos
      </button>
      <button disabled={running} onClick={() => dirs.current?.click()}>
        <FolderUp />
        Enviar pasta
      </button>
    </>
  )
  return (
    <div
      className="app"
      onDragOver={(e) => {
        e.preventDefault()
        if (!trash && !running && !mode) hover(true)
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) hover(false)
      }}
      onDrop={(e) => {
        e.preventDefault()
        hover(false)
        if (!trash && !running && !mode) void send(fromDrop(e.dataTransfer))
      }}
    >
      <input
        hidden
        multiple
        type="file"
        ref={files}
        onChange={(e) => {
          void send(fromFiles(e.target.files!))
          e.target.value = ''
        }}
      />
      <input
        hidden
        multiple
        type="file"
        ref={(el) => {
          dirs.current = el
          el?.setAttribute('webkitdirectory', '')
        }}
        onChange={(e) => {
          void send(fromFiles(e.target.files!))
          e.target.value = ''
        }}
      />
      <aside className="side">
        <Brand />
        <button className="primary" onClick={() => open('add')} disabled={trash}>
          <Plus />
          Adicionar
        </button>
        <nav>
          <button className={!trash ? 'active' : ''} onClick={() => navigate()}>
            <HardDrive />
            Meu cofre
          </button>
          <button className={trash ? 'active' : ''} onClick={() => navigate('root', true)}>
            <Trash2 />
            Lixeira{deleted.length > 0 && <small>{deleted.length}</small>}
          </button>
        </nav>
        <div className="bottom">
          <button onClick={() => open('pair')}>
            <Smartphone />
            Parear Android
          </button>
          <button onClick={() => open('settings')}>
            <Settings2 />
            Preferências
          </button>
          <hr />
          <Safety />
        </div>
      </aside>
      <main className="workspace">
        <header className="toolbar">
          <div className="search">
            <Search />
            <input
              type="search"
              aria-label="Buscar"
              value={query}
              placeholder={trash ? 'Buscar na Lixeira' : 'Buscar nesta pasta'}
              onChange={(e) => search(e.target.value)}
            />
          </div>
          <button
            className="icon"
            aria-label="Sincronizar"
            title="Sincronizar"
            disabled={busy}
            onClick={() => action(() => log.sync())}
          >
            <RefreshCw />
          </button>
          <button className="lock" onClick={lock}>
            <LockKeyhole />
            Trancar
          </button>
        </header>
        <div className="content">
          <header className="heading">
            <div>
              <div className="eyebrow">{trash ? 'ITENS EXCLUÍDOS' : 'ESPAÇO PRIVADO'}</div>
              <h1>{trash ? 'Lixeira' : current?.name || 'Meu cofre'}</h1>
            </div>
            {trash ? (
              <button className="danger" disabled={!deleted.length} onClick={() => open('empty')}>
                <Trash2 />
                Esvaziar Lixeira
              </button>
            ) : (
              <div className="tools">{add}</div>
            )}
          </header>
          {!trash && current && (
            <div className="crumbs">
              <button onClick={() => navigate()}>Meu cofre</button>
              {ancestry.map((i) => (
                <span key={i.node_id}>
                  <ChevronRight size={16} />
                  <button onClick={() => navigate(i.node_id)}>{i.name}</button>
                </span>
              ))}
            </div>
          )}
          {trash && (
            <p>
              Os itens ficam na Lixeira por 30 dias. Confirme a limpeza dos itens vencidos para apagá-los do
              disco.
            </p>
          )}
          {!!expired.length && (
            <button className="notice" onClick={() => open('expired')}>
              <Trash2 />
              {expired.length} item(ns) há mais de 30 dias · Revisar limpeza
            </button>
          )}
          {!mode && alert}
          {log.cleanupWarning && <p className="notice" role="status">{log.cleanupWarning}</p>}
          {log.clockWarning && <p className="notice" role="status">{log.clockWarning}</p>}
          {!!folders.length && (
            <>
              <h3>
                Pastas <small>{folders.length}</small>
              </h3>
              <div className="grid">{folders.map(card)}</div>
            </>
          )}
          {!!docs.length && (
            <>
              <h3>
                Arquivos <small>{docs.length}</small>
              </h3>
              <div className="grid">{docs.map(card)}</div>
            </>
          )}
          {!visible.length && (
            <div className="empty">
              {query ? <Search /> : trash ? <Archive /> : <CloudUpload />}
              <h2>{query ? 'Nenhum resultado' : trash ? 'Lixeira vazia' : 'Seu espaço está pronto'}</h2>
              <p>
                {query
                  ? 'Tente outro nome.'
                  : trash
                    ? 'Os itens removidos aparecerão aqui.'
                    : 'Arraste arquivos e pastas ou selecione no dispositivo. Tudo é cifrado antes do envio.'}
              </p>
              {!query && !trash && (
                <button disabled={running} className="primary" onClick={() => files.current?.click()}>
                  <Upload />
                  Selecionar arquivos
                </button>
              )}
            </div>
          )}
        </div>
      </main>
      {drag && (
        <div className="drop">
          <CloudUpload size={48} />
          Solte para cifrar e enviar
        </div>
      )}
      {(running || !!rows.length) && <Transfers rows={rows} running={running} close={() => progress([])} />}
      {mode && (
        <Modal
          key={mode}
          title={mode === 'actions' || mode === 'view' ? chosen.name : titles[mode]}
          close={() => open()}
          wide={mode === 'view'}
        >
          {alert}
          {mode === 'view' && <Viewer i={chosen} s={s} />}
          {mode === 'pair' && <Pair s={s} />}
          {mode === 'add' && <div className="menu">{add}</div>}
          {mode === 'settings' && (
            <div className="menu">
              <label>
                Trancar por inatividade
                <select value={minutes} onChange={(e) => timeout(Number(e.target.value))}>
                  {[1, 5, 10, 15, 30, 60].map((n) => (
                    <option key={n} value={n}>
                      {n} minutos
                    </option>
                  ))}
                </select>
              </label>
              <button onClick={() => open('password')}>
                <KeyRound />
                Trocar senha mestra
              </button>
              <button onClick={() => open('pair')}>
                <Smartphone />
                Parear Android
              </button>
            </div>
          )}
          {mode === 'password' && (
            <form
              autoComplete="off"
              onSubmit={(e) => {
                e.preventDefault()
                const f = e.currentTarget
                void action(async () => {
                  const old = (f.elements.namedItem('old') as HTMLInputElement).value
                  await rewrap(s, old, password(f, true))
                })
              }}
            >
              <p>Apenas o envelope da chave será atualizado. Não há recuperação da senha.</p>
              <label>
                Senha atual
                <input type="password" name="old" required autoComplete="off" />
              </label>
              <Passwords create />
              <button disabled={busy} className="primary full">
                Salvar nova senha
              </button>
            </form>
          )}
          {mode === 'actions' && (
            <div className="menu">
              {trash ? (
                <>
                  <button onClick={() => action(() => log.publish('NODE_RESTORE', { node_id }))}>
                    <RotateCcw />
                    Restaurar
                  </button>
                  <button className="danger" onClick={() => open('purge', chosen)}>
                    <Trash2 />
                    Excluir definitivamente
                  </button>
                </>
              ) : (
                <>
                  <button onClick={() => open('rename', chosen)}>
                    <Pen />
                    Renomear
                  </button>
                  <button onClick={() => open('move', chosen)}>
                    <FolderInput />
                    Mover
                  </button>
                  {chosen.kind === 'file' && (
                    <button onClick={() => action(() => download(s, chosen))}>
                      <Download />
                      Baixar
                    </button>
                  )}
                  <button
                    className="danger"
                    onClick={() =>
                      action(() => log.publish('NODE_TRASH', { node_id, trashed_at_ms: Date.now() }))
                    }
                  >
                    <Trash2 />
                    Mover para Lixeira
                  </button>
                </>
              )}
            </div>
          )}
          {(mode === 'new' || mode === 'rename') && (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                const name = String(new FormData(e.currentTarget).get('name')).trim()
                if (!name) return warn('Digite um nome.')
                void action(() =>
                  mode === 'new'
                    ? log.publish('FOLDER_CREATE', { node_id: crypto.randomUUID(), parent_id: target, name })
                    : log.publish('NODE_UPDATE', { node_id, name }),
                )
              }}
            >
              <label>
                Nome
                <input name="name" defaultValue={chosen?.name} maxLength={255} autoFocus required />
              </label>
              <button className="primary full" disabled={busy}>
                {mode === 'new' ? 'Criar pasta' : 'Salvar'}
              </button>
            </form>
          )}
          {mode === 'move' && (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                const parent_id = new FormData(e.currentTarget).get('parent')
                void action(() => log.publish('NODE_UPDATE', { node_id, parent_id }))
              }}
            >
              <label>
                Pasta de destino
                <select name="parent" defaultValue={chosen.parent_id}>
                  <option value="root">Meu cofre</option>
                  {all
                    .filter(
                      (i) =>
                        i.kind === 'folder' &&
                        !hidden(i) &&
                        !path(items, i.node_id).some((n) => n.node_id === node_id),
                    )
                    .map((i) => (
                      <option key={i.node_id} value={i.node_id}>
                        Meu cofre /{' '}
                        {path(items, i.node_id)
                          .map((n) => n.name)
                          .join(' / ')}
                      </option>
                    ))}
                </select>
              </label>
              <button className="primary full" disabled={busy}>
                Mover aqui
              </button>
            </form>
          )}
          {['empty', 'purge', 'expired'].includes(mode) && (
            <>
              <p>
                {mode === 'purge'
                  ? `“${chosen.name}”`
                  : mode === 'expired'
                    ? expired.map((i) => i.name).join(', ')
                    : 'Todo o conteúdo da Lixeira'}{' '}
                será apagado, incluindo subpastas e arquivos. Esta ação não pode ser desfeita.
              </p>
              <button
                disabled={busy}
                className="danger full"
                onClick={() =>
                  action(() =>
                    log.purge(
                      mode === 'purge'
                        ? [node_id]
                        : (mode === 'expired' ? expired : deleted).map((i) => i.node_id),
                    ),
                  )
                }
              >
                Confirmar exclusão definitiva
              </button>
            </>
          )}
        </Modal>
      )}
    </div>
  )
}
