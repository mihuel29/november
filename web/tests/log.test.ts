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
    const path = new URL(url, 'https://vault.test')
    if (path.pathname === '/api/v1/blobs/purge') {
      expect(init.signal).toBeDefined()
      expect(init.signal?.aborted).toBe(controller.signal.aborted)
      expect(init.redirect).toBe('error')
      purges.push(JSON.parse(String(init.body)).blob_ids)
      const status = fail ? 503 : 204
      fail = false
      return new Response(null, { status })
    }
    expect(init.signal).toBe(controller.signal)
    expect(init.redirect).toBe('error')
    expect(path.pathname).toBe('/api/v1/events')
    if (init.method === 'POST') {
      const { events } = JSON.parse(String(init.body))
      const seqs: number[] = []
      for (const box of events) {
        expect(Object.keys(box).sort()).toEqual(['ciphertext_b64', 'event_id', 'nonce_b64'])
        const seq = rows.length + 1
        rows.push({ ...box, seq })
        seqs.push(seq)
      }
      return Response.json({ seqs })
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
    await log.purge(['dir', 'keep'])
    expect(log.cleanupWarning).toContain('Limpeza pendente')
    expect([...log.items.keys()]).toEqual(['keep'])
    const reloaded = create()
    await reloaded.sync()
    expect(reloaded.cleanupWarning).toBe('')
    await reloaded.sync()
    expect([...reloaded.items.keys()]).toEqual(['keep'])
    expect(purges).toEqual([
      [blob, thumb],
      [blob, thumb],
    ])
    expect(rows).toHaveLength(8)
  })

  it('separa load de retryCleanup e alerta referências inválidas sem travar a sessão', async () => {
    const valid = 'c'.repeat(32)
    const { log, purges } = await fixture([
      event('bad-purge', 2, 'NODE_PURGE', 'gone', { blob_ids: ['../secret', valid] }),
    ])
    await log.load()
    expect(purges).toEqual([])
    await log.retryCleanup()
    expect(log.cleanupWarning).toContain('Limpeza pendente')
    await log.retryCleanup()
    expect(log.cleanupWarning).toContain('referências inválidas')
    expect(purges).toEqual([[valid], [valid]])
  })

  it('rejeita confirmação inválida de POST /events sem aceitar ou purgar', async () => {
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const controller = new AbortController()
    const cases: Array<() => Response> = [
      () => new Response(null, { status: 204 }),
      () => Response.json({ seqs: [1, 2] }),
      () => Response.json({ seqs: [0] }),
      () => Response.json({ seqs: [1, 1] }),
    ]
    for (const makeRes of cases) {
      const calls: string[] = []
      vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
        calls.push(`${init.method ?? 'GET'} ${url}`)
        if (init.method === 'POST') return makeRes()
        return Response.json({ events: [] })
      })
      const log = new VaultLog(key, controller.signal)
      await expect(
        log.publish('NODE_PURGE', { node_id: 'n1', blob_ids: ['a'.repeat(32)] }),
      ).rejects.toThrow(/Confirmação de gravação inválida/)
      expect(calls).toEqual(['POST /api/v1/events'])
    }
  })

  it('diagnostica falha GCM com seq e event_id sem vazar plaintext', async () => {
    const secretText = 'segredo-super-confidencial'
    const id = '11223344-5566-4788-99aa-bbccddeeff00'
    const { log, rows } = await fixture([event(id, 2, 'FOLDER_CREATE', 'f1', { name: secretText })])
    const bytes = Uint8Array.from(atob(rows[0]!.ciphertext_b64), (c) => c.charCodeAt(0))
    bytes[0] ^= 1
    rows[0]!.ciphertext_b64 = btoa(String.fromCharCode(...bytes))
    await expect(log.load()).rejects.toThrow(
      `Evento inválido (seq 1, ${id}): falha de autenticação GCM. Sincronização interrompida.`,
    )
    await expect(log.load()).rejects.not.toThrow(secretText)
  })

  it('alerta relógio adiantado e recusa escrita ao atingir MAX_SAFE_INTEGER', async () => {
    const ahead = Date.now() + 2 * 86_400_000
    const { log } = await fixture([event('e1', ahead, 'FOLDER_CREATE', 'f1', { name: 'a' })])
    await log.load()
    expect(log.clockWarning).toContain('24 horas')

    const { log: maxed } = await fixture([
      event('e2', Number.MAX_SAFE_INTEGER, 'FOLDER_CREATE', 'f2', { name: 'b' }),
    ])
    await maxed.load()
    expect(maxed.clockWarning).toContain('Limite do relógio')
    await expect(maxed.publish('FOLDER_CREATE', { node_id: 'f3', name: 'c' })).rejects.toThrow(
      /Limite do relógio/,
    )
  })
})
