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

export class VaultLog {
  items = new Map<string, Item>()
  private readonly key: CryptoKey
  private readonly signal: AbortSignal
  private readonly history = new Map<string, VaultEvent>()
  private readonly removed = new Set<string>()
  private cursor = 0
  private tail = Promise.resolve()
  private clock = 0

  constructor(key: CryptoKey, signal: AbortSignal) {
    this.key = key
    this.signal = signal
    signal.addEventListener(
      'abort',
      () => {
        this.items.clear()
        this.history.clear()
        this.removed.clear()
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
      signal: this.signal,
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
      const { events }: { events: Row[] } = await response.json()
      if (!Array.isArray(events) || events.length > 500) throw new Error('Página de eventos inválida')
      let next = this.cursor
      for (const row of events) {
        if (!Number.isSafeInteger(row.seq) || row.seq <= next)
          throw new Error('Sequência de eventos inválida')
        next = row.seq
      }
      const page = await Promise.all(
        events.map(async (row) => {
          const event: VaultEvent = JSON.parse(decoder.decode(await open(this.key, row)))
          if (
            !event ||
            !event.event_id ||
            event.event_id !== row.event_id ||
            !Number.isSafeInteger(event.ts_ms) ||
            !operations.includes(event.op) ||
            typeof event.payload?.node_id !== 'string'
          ) {
            throw new Error('Evento inválido ou divergente')
          }
          return event
        }),
      )
      // Do not skip a page if authentication or decoding failed halfway through.
      if (page.length) this.remember(page)
      this.cursor = next
      if (page.length < 500) return
    }
  }

  private create(op: Op, payload: Record<string, unknown>): VaultEvent {
    this.clock = Math.max(Date.now(), this.clock + 1)
    return { event_id: crypto.randomUUID(), ts_ms: this.clock, op, payload }
  }

  private async append(events: VaultEvent[]): Promise<void> {
    const rows = await Promise.all(
      events.map(async (event) => ({
        event_id: event.event_id,
        ...(await seal(this.key, encoder.encode(JSON.stringify(event)))),
      })),
    )
    await this.request('events', { events: rows })
    // POST seqs are not a cursor: another client may have appended in between.
    this.remember(events)
  }

  private async clean(): Promise<void> {
    // The durable encrypted tombstones double as a retry queue, including after reload.
    const pending = new Set<string>()
    for (const { op, payload } of this.history.values()) {
      if (op !== 'NODE_PURGE' || !Array.isArray(payload.blob_ids)) continue
      for (const id of payload.blob_ids) {
        if (typeof id === 'string' && !this.removed.has(id)) pending.add(id)
      }
    }
    if (!pending.size) return
    for (const item of this.items.values()) for (const id of blobs(item)) pending.delete(id)
    const ids = [...pending]
    for (let i = 0; i < ids.length; i += 500) {
      const batch = ids.slice(i, i + 500)
      await this.request('blobs/purge', { blob_ids: batch })
      this.signal.throwIfAborted()
      for (const id of batch) this.removed.add(id)
    }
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
      if (op === 'NODE_PURGE') await this.clean()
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
      await this.clean()
    })
  }
}
