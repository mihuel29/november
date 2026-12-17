import { afterEach, describe, expect, it, vi } from 'vitest'
import { seal } from '../src/crypto'
import { merge, VaultLog, type Op, type VaultEvent } from '../src/log'

function event(event_id: string, ts_ms: number, op: Op, node_id: string, fields = {}): VaultEvent {
  return { event_id, ts_ms, op, payload: { node_id, ...fields } }
}
const folder = (id: string, parent_id = 'root') =>
  event(id, 1, 'FOLDER_CREATE', id, { parent_id, name: 'mesmo' })

describe('merge', () => {
  it('preserva homônimos, ignora ciclos e desempata por ID independentemente da ordem', () => {
    const history = [
      folder('a'),
      folder('b'),
      event('c', 2, 'NODE_UPDATE', 'a', { parent_id: 'b' }),
      event('d', 2, 'NODE_UPDATE', 'b', { parent_id: 'a' }),
      event('e', 3, 'NODE_UPDATE', 'a', { name: 'antes' }),
      event('f', 3, 'NODE_UPDATE', 'a', { name: 'depois' }),
      event('g', 4, 'NODE_TRASH', 'a'),
      event('h', 4, 'NODE_RESTORE', 'a'),
    ]
    const result = merge(history)
    expect(result).toEqual(merge(history.reverse()))
    expect(result.size).toBe(2)
    expect(result.get('a')).toMatchObject({ name: 'depois', parent_id: 'b' })
    expect(result.get('a')?.trashed_at_ms).toBeUndefined()
    expect(result.get('b')?.parent_id).toBe('root')
  })

  it('não ressuscita um nó expurgado nem oculta filhos concorrentes', () => {
    const items = merge([
      folder('a', 'b'),
      folder('b'),
      event('x', 2, 'NODE_PURGE', 'b'),
      event('y', 3, 'NODE_RESTORE', 'b'),
    ])
    expect(items.has('b')).toBe(false)
    expect(items.get('a')?.parent_id).toBe('root')
  })
})

async function fixture(initial: VaultEvent[]) {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const controller = new AbortController()
  const rows = await Promise.all(
    initial.map(async (e, i) => ({
      seq: i + 1,
      event_id: e.event_id,
      ...(await seal(key, new TextEncoder().encode(JSON.stringify(e)))),
    })),
  )
  const cursors: number[] = []
  const purges: string[][] = []
  let fail = true
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    expect(init.signal).toBe(controller.signal)
    expect(init.redirect).toBe('error')
    const path = new URL(url, 'https://vault.test')
    if (path.pathname === '/api/v1/blobs/purge') {
      purges.push(JSON.parse(String(init.body)).blob_ids)
      const status = fail ? 503 : 204
      fail = false
      return new Response(null, { status })
    }
    expect(path.pathname).toBe('/api/v1/events')
    if (init.method === 'POST') {
      const { events } = JSON.parse(String(init.body))
      for (const box of events) {
        expect(Object.keys(box).sort()).toEqual(['ciphertext_b64', 'event_id', 'nonce_b64'])
        rows.push({ ...box, seq: rows.length + 1 })
      }
      return Response.json({ seqs: [rows.length] })
    }
    const since = Number(path.searchParams.get('since'))
    expect(path.searchParams.get('limit')).toBe('500')
    cursors.push(since)
    return Response.json({ events: rows.filter((r) => r.seq > since).slice(0, 500) })
  })
  const create = () => new VaultLog(key, controller.signal)
  return { log: create(), create, controller, cursors, purges, rows }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('VaultLog', () => {
  it('pagina, serializa chamadas concorrentes e limpa a memória ao trancar', async () => {
    const { log, controller, cursors } = await fixture(
      Array.from({ length: 501 }, (_, i) => folder(String(i))),
    )
    await Promise.all([log.sync(), log.publish('NODE_UPDATE', { node_id: '500', name: 'novo' }), log.sync()])
    expect(cursors).toEqual([0, 500, 501])
    expect(log.items.size).toBe(501)
    expect(log.items.get('500')?.name).toBe('novo')
    controller.abort()
    expect(log.items.size).toBe(0)
    await expect(log.sync()).rejects.toThrow()
  })

  it('não avança o cursor com ID externo divergente', async () => {
    const { log, rows, cursors } = await fixture([folder('a'), folder('b')])
    rows[1]!.event_id = 'outro'
    await expect(log.sync()).rejects.toThrow()
    expect(log.items.size).toBe(0)
    rows[1]!.event_id = 'b'
    await log.sync()
    expect(cursors).toEqual([0, 0])
  })

  it('expurga a subárvore e a miniatura, repetindo apenas a limpeza física após falha', async () => {
    const blob = 'a'.repeat(32),
      thumb = 'b'.repeat(32)
    const { log, create, purges, rows } = await fixture([
      folder('dir'),
      folder('sub', 'dir'),
      folder('keep'),
      event('file', 2, 'FILE_CREATE', 'f', {
        name: 'foto',
        parent_id: 'sub',
        blob_id: blob,
        thumb_blob_id: thumb,
      }),
      event('trash', 3, 'NODE_TRASH', 'dir'),
    ])
    await expect(log.purge(['dir', 'keep'])).rejects.toThrow(/503/)
    expect([...log.items.keys()]).toEqual(['keep'])
    const reloaded = create()
    await reloaded.sync()
    await reloaded.sync()
    expect([...reloaded.items.keys()]).toEqual(['keep'])
    expect(purges).toEqual([
      [blob, thumb],
      [blob, thumb],
    ])
    expect(rows).toHaveLength(8)
  })
})
