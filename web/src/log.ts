import { open, seal } from './crypto'

export type Item = {
  node_id: string
  parent_id: string
  name: string
  kind: 'file' | 'folder'
  blob_id?: string
  thumb_blob_id?: string
  mime?: string
  plain_size?: number
  media_ts_ms?: number
  trashed_at_ms?: number
}

const operations = [
  'FOLDER_CREATE',
  'FILE_CREATE',
  'NODE_UPDATE',
  'NODE_TRASH',
  'NODE_RESTORE',
  'NODE_PURGE',
] as const
export type Op = (typeof operations)[number]
export type VaultEvent = {
  event_id: string
  ts_ms: number
  op: Op
  payload: Record<string, unknown>
}
type Row = { seq: number; event_id: string; nonce_b64: string; ciphertext_b64: string }

function compare(a: VaultEvent, b: VaultEvent): number {
  // Code-unit order for ASCII UUIDs, independent of the user's locale.
  return a.ts_ms - b.ts_ms || (a.event_id < b.event_id ? -1 : a.event_id > b.event_id ? 1 : 0)
}

function canMove(items: Map<string, Item>, id: string, parent: string): boolean {
  while (parent !== 'root') {
    if (parent === id) return false
    const ancestor = items.get(parent)
    if (ancestor?.kind !== 'folder') return false
    parent = ancestor.parent_id
  }
  return true
}

function blobs(item: Item): string[] {
  return [item.blob_id, item.thumb_blob_id].filter((id): id is string => !!id)
}

export function merge(events: VaultEvent[]): Map<string, Item> {
  const items = new Map<string, Item>()
  const ordered = [...events].sort(compare)
  // Register every creation first: client clocks may put a child before its parent.
  for (const { op, payload: p } of ordered) {
    if (op !== 'FOLDER_CREATE' && op !== 'FILE_CREATE') continue
    const id = p.node_id
    if (typeof id !== 'string' || id === 'root' || items.has(id) || typeof p.name !== 'string') continue
    const item: Item = {
      node_id: id,
      parent_id: 'root',
      name: p.name,
      kind: op === 'FILE_CREATE' ? 'file' : 'folder',
    }
    if (item.kind === 'file') {
      for (const key of ['blob_id', 'thumb_blob_id', 'mime'] as const) {
        if (typeof p[key] === 'string') item[key] = p[key]
      }
      for (const key of ['plain_size', 'media_ts_ms'] as const) {
        if (typeof p[key] === 'number') item[key] = p[key]
      }
    }
    items.set(id, item)
  }
  const initialized = new Set<string>()
  for (const { op, payload: p, ts_ms } of ordered) {
    if (typeof p.node_id !== 'string') continue
    const item = items.get(p.node_id)
    if (!item) continue
    switch (op) {
      case 'FILE_CREATE':
      case 'FOLDER_CREATE':
        if (initialized.has(item.node_id)) break
        initialized.add(item.node_id)
        if (typeof p.parent_id === 'string' && canMove(items, item.node_id, p.parent_id))
          item.parent_id = p.parent_id
        break
      case 'NODE_UPDATE':
        if (typeof p.name === 'string') item.name = p.name
        if (typeof p.parent_id === 'string' && canMove(items, item.node_id, p.parent_id))
          item.parent_id = p.parent_id
        break
      case 'NODE_TRASH':
        item.trashed_at_ms = typeof p.trashed_at_ms === 'number' ? p.trashed_at_ms : ts_ms
        break
      case 'NODE_RESTORE':
        delete item.trashed_at_ms
        break
      case 'NODE_PURGE':
        items.delete(item.node_id)
        break
    }
  }
  // A concurrent creation or move into a purged folder must stay reachable.
  for (const item of items.values()) {
    if (item.parent_id !== 'root' && !items.has(item.parent_id)) item.parent_id = 'root'
  }
  return items
}

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const blobId = /^[0-9a-f]{32}$/
const eventId = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

// Never expose JSON parser messages, decrypted fields or arbitrary wire values to the UI.
function invalidRow(row: Row, reason: string): Error {
  const seq = Number.isSafeInteger(row?.seq) ? `seq ${row.seq}` : 'sem sequência válida'
  const id = typeof row?.event_id === 'string' && eventId.test(row.event_id) ? `, ${row.event_id}` : ''
  return new Error(`Evento inválido (${seq}${id}): ${reason}. Sincronização interrompida. Consulte o guia de recuperação do November.`)
}

async function decodeEvent(key: CryptoKey, row: Row): Promise<VaultEvent> {
  let bytes
  try {
    bytes = await open(key, row)
  } catch (e) {
    throw invalidRow(row, e instanceof Error && e.name === 'OperationError' ? 'falha de autenticação GCM' : 'envelope inválido')
  }
  let event: VaultEvent
  try {
    event = JSON.parse(decoder.decode(bytes))
  } catch {
    throw invalidRow(row, 'UTF-8 ou JSON inválido')
  } finally {
    bytes.fill(0)
  }
  if (typeof event?.event_id !== 'string' || !event.event_id || event.event_id !== row.event_id)
    throw invalidRow(row, 'ID divergente')
  if (!Number.isSafeInteger(event.ts_ms) || !operations.includes(event.op) || typeof event.payload?.node_id !== 'string')
    throw invalidRow(row, 'campos inválidos')
  return event
}

export class VaultLog {
  items = new Map<string, Item>()
  private readonly key: CryptoKey
  private readonly signal: AbortSignal
  private readonly history = new Map<string, VaultEvent>()
  private readonly removed = new Set<string>()
  private readonly unconfirmedPurges = new Set<string>()
  cleanupWarning = ''
  private cursor = 0
  private tail = Promise.resolve()
  private clock = 0

  get clockWarning(): string {
    if (this.clock >= Number.MAX_SAFE_INTEGER) return 'Limite do relógio atingido. Não é possível salvar alterações.'
    return this.clock > Date.now() + 86400000
      ? 'O histórico está mais de 24 horas à frente deste aparelho. Confira os relógios antes de editar.'
      : ''
  }

  constructor(key: CryptoKey, signal: AbortSignal) {
    this.key = key
    this.signal = signal
    signal.addEventListener(
      'abort',
      () => {
        this.items.clear()
        this.history.clear()
        this.removed.clear()
        this.unconfirmedPurges.clear()
      },
      { once: true },
    )
  }

  private queue(work: () => Promise<void>): Promise<void> {
    const result = this.tail.then(() => {
      this.signal.throwIfAborted()
      return work()
    })
    this.tail = result.catch(() => {})
    return result
  }

  private async request(path: string, body?: unknown): Promise<Response> {
    this.signal.throwIfAborted()
    const response = await fetch('/api/v1/' + path, {
      signal: path === 'blobs/purge' ? AbortSignal.any([this.signal, AbortSignal.timeout(30000)]) : this.signal,
      redirect: 'error',
      cache: 'no-store',
      ...(body === undefined
        ? {}
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          }),
    })
    if (!response.ok) throw new Error(`Falha na sincronização do cofre (HTTP ${response.status})`)
    return response
  }

  private remember(events: VaultEvent[]): void {
    this.signal.throwIfAborted()
    for (const event of events) {
      this.history.set(event.event_id, event)
      this.clock = Math.max(this.clock, event.ts_ms)
    }
    this.items = merge([...this.history.values()])
  }

  private async pull(): Promise<void> {
    for (;;) {
      const response = await this.request(`events?since=${this.cursor}&limit=500`)
      const events: Row[] = (await response.json().catch(() => null))?.events
      this.signal.throwIfAborted()
      if (response.status !== 200 || !Array.isArray(events) || events.length > 500)
        throw new Error('Página de eventos inválida')
      let next = this.cursor
      for (const row of events) {
        if (!Number.isSafeInteger(row?.seq) || row.seq <= next)
          throw invalidRow(row, 'sequência fora de ordem')
        next = row.seq
      }
      const page = await Promise.all(events.map((row) => decodeEvent(this.key, row)))
      // Do not skip a page if authentication or decoding failed halfway through.
      if (page.length) this.remember(page)
      for (const event of page) this.unconfirmedPurges.delete(event.event_id)
      this.cursor = next
      if (page.length < 500) return
    }
  }

  private create(op: Op, payload: Record<string, unknown>): VaultEvent {
    const next = Math.max(Date.now(), this.clock + 1)
    if (!Number.isSafeInteger(next)) throw new Error('Limite do relógio atingido. O evento não foi enviado.')
    this.clock = next
    return { event_id: crypto.randomUUID(), ts_ms: this.clock, op, payload }
  }

  private async append(events: VaultEvent[]): Promise<void> {
    const rows = await Promise.all(
      events.map(async (event) => ({
        event_id: event.event_id,
        ...(await seal(this.key, encoder.encode(JSON.stringify(event)))),
      })),
    )
    const response = await this.request('events', { events: rows })
    const seqs = (await response.json().catch(() => null))?.seqs
    this.signal.throwIfAborted()
    if (response.status !== 200 || !Array.isArray(seqs) || seqs.length !== rows.length ||
        seqs.some((seq) => !Number.isSafeInteger(seq) || seq <= 0) || new Set(seqs).size !== rows.length)
      throw new Error('Confirmação de gravação inválida. Sincronize antes de tentar novamente.')
    // POST seqs are not a cursor: another client may have appended in between.
    this.remember(events)
    for (const event of events) if (event.op === 'NODE_PURGE') this.unconfirmedPurges.add(event.event_id)
  }

  private async clean(): Promise<void> {
    // The durable encrypted tombstones double as a retry queue, including after reload.
    const pending = new Set<string>()
    this.cleanupWarning = ''
    if (this.unconfirmedPurges.size) {
      this.cleanupWarning = 'Limpeza pendente: exclusão ainda não confirmada no histórico. Sincronize novamente.'
      return
    }
    for (const { op, payload } of this.history.values()) {
      if (op !== 'NODE_PURGE') continue
      if (!Array.isArray(payload.blob_ids)) {
        this.cleanupWarning = 'A limpeza ignorou referências inválidas no histórico.'
        continue
      }
      for (const id of payload.blob_ids) {
        if (typeof id !== 'string' || !blobId.test(id)) this.cleanupWarning = 'A limpeza ignorou referências inválidas no histórico.'
        else if (!this.removed.has(id)) pending.add(id)
      }
    }
    if (!pending.size) return
    for (const item of this.items.values()) for (const id of blobs(item)) pending.delete(id)
    const ids = [...pending]
    for (let i = 0; i < ids.length; i += 500) {
      const batch = ids.slice(i, i + 500)
      try {
        const response = await this.request('blobs/purge', { blob_ids: batch })
        if (response.status !== 204) throw new Error('Confirmação de limpeza inválida')
      } catch {
        this.signal.throwIfAborted()
        this.cleanupWarning = 'Limpeza pendente no servidor. A próxima sincronização tentará liberar o espaço.'
        return
      }
      this.signal.throwIfAborted()
      for (const id of batch) this.removed.add(id)
    }
  }

  // Initial replay is mandatory. Run storage maintenance only after the UI is unlocked.
  load(): Promise<void> {
    return this.queue(() => this.pull())
  }

  retryCleanup(): Promise<void> {
    return this.queue(() => this.clean())
  }

  sync(): Promise<void> {
    return this.queue(async () => {
      await this.pull()
      await this.clean()
    })
  }

  publish(op: Op, payload: Record<string, unknown>): Promise<void> {
    const copy = structuredClone(payload)
    return this.queue(async () => {
      if (typeof copy.node_id !== 'string' || copy.node_id === 'root')
        throw new Error('Identificador de nó inválido')
      await this.append([this.create(op, copy)])
      if (op === 'NODE_PURGE') {
        await this.pull()
        await this.clean()
      }
    })
  }

  purge(ids: string[]): Promise<void> {
    const roots = new Set(ids)
    return this.queue(async () => {
      await this.pull()
      const children = new Map<string, string[]>()
      for (const item of this.items.values()) {
        const list = children.get(item.parent_id) ?? []
        list.push(item.node_id)
        children.set(item.parent_id, list)
      }
      // Iterative postorder keeps unprocessed roots in the trash on partial failure.
      const order: Item[] = []
      const visited = new Set<string>()
      const stack = [...roots]
        .filter((id) => this.items.get(id)?.trashed_at_ms !== undefined)
        .map((id) => ({ id, done: false }))
      while (stack.length) {
        const { id, done } = stack.pop()!
        if (done) {
          order.push(this.items.get(id)!)
          continue
        }
        if (visited.has(id)) continue
        visited.add(id)
        stack.push({ id, done: true })
        for (const child of children.get(id) ?? []) stack.push({ id: child, done: false })
      }
      for (let i = 0; i < order.length; i += 500) {
        await this.append(
          order.slice(i, i + 500).map((item) =>
            this.create('NODE_PURGE', {
              node_id: item.node_id,
              blob_ids: blobs(item),
            }),
          ),
        )
      }
      if (order.length) await this.pull()
      await this.clean()
    })
  }
}
