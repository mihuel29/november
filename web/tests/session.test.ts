import { afterEach, describe, expect, it, vi } from 'vitest'
import vectors from '../spec-vectors.json'
import { logKey, seal, unb64, type Header } from '../src/crypto'
import { getBox, unlock, validateLanOrigin } from '../src/session'

const header = vectors.header as Header
const mk = unb64(vectors.mk_b64)
const password = vectors.password

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('validateLanOrigin', () => {
  it('aceita origens privadas HTTPS, CGNAT, DNS interno e exceção HTTP:8480', () => {
    expect(validateLanOrigin('https://192.168.1.10/')).toBe('https://192.168.1.10')
    expect(validateLanOrigin('https://10.0.0.5:8443')).toBe('https://10.0.0.5:8443')
    expect(validateLanOrigin('https://172.16.0.1')).toBe('https://172.16.0.1')
    expect(validateLanOrigin('https://100.64.0.1')).toBe('https://100.64.0.1')
    expect(validateLanOrigin('https://100.127.255.254:8443')).toBe('https://100.127.255.254:8443')
    expect(validateLanOrigin('https://vault.lan')).toBe('https://vault.lan')
    expect(validateLanOrigin('https://box.tailnet.ts.net')).toBe('https://box.tailnet.ts.net')
    expect(validateLanOrigin('http://192.168.1.10:8480')).toBe('http://192.168.1.10:8480')
  })

  it('rejeita HTTP fora de 8480, HTTP DNS/CGNAT, loopback, IP público e confusão de URL', () => {
    for (const bad of [
      'http://192.168.1.10',
      'http://192.168.1.10:8080',
      'http://100.64.0.1:8480',
      'http://vault.lan:8480',
      'https://127.0.0.1',
      'https://localhost',
      'https://8.8.8.8',
      'https://100.63.255.255',
      'https://100.128.0.0',
      'https://010.0.0.1',
      'https://user@192.168.1.10',
      'https://192.168.1.10/path',
      'https://192.168.1.10?q=1',
      'https://192.168.1.10#frag',
    ]) {
      expect(() => validateLanOrigin(bad)).toThrow()
    }
  })
})

describe('getBox', () => {
  it('exige 404 com ETag "0" para cofre novo, rejeita JSON inválido em 200 e alerta conflito 409', async () => {
    vi.stubGlobal('isSecureContext', true)
    const ac = new AbortController()

    vi.stubGlobal('fetch', async () => new Response(null, { status: 404, headers: { ETag: '"0"' } }))
    expect(await getBox(ac.signal)).toEqual({ tag: '"0"' })

    vi.stubGlobal('fetch', async () => new Response(null, { status: 404 }))
    await expect(getBox(ac.signal)).rejects.toThrow()

    const tag = '"' + 'a'.repeat(64) + '"'
    vi.stubGlobal('fetch', async () => Response.json(null, { status: 200, headers: { ETag: tag } }))
    await expect(getBox(ac.signal)).rejects.toThrow(/Cabeçalho inválido/)

    vi.stubGlobal('fetch', async () => Response.json(header, { status: 200, headers: { ETag: tag } }))
    expect(await getBox(ac.signal)).toEqual({ tag, header })

    vi.stubGlobal('fetch', async () => new Response(null, { status: 409 }))
    await expect(getBox(ac.signal)).rejects.toThrow(/Armazenamento inconsistente/)
  })
})

describe('unlock', () => {
  const tag = '"' + 'b'.repeat(64) + '"'

  it('aborta tentativa, zera MK e limpa log se a segunda página falhar sem abortar o controlador pai', async () => {
    const lKey = await logKey(mk)
    const page1 = await Promise.all(
      Array.from({ length: 500 }, async (_, i) => {
        const event_id = `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`
        const plain = new TextEncoder().encode(
          JSON.stringify({ event_id, ts_ms: i + 1, op: 'FOLDER_CREATE', payload: { node_id: `n${i}`, name: 'p' } }),
        )
        return { seq: i + 1, event_id, ...(await seal(lKey, plain)) }
      }),
    )

    let capturedMk: Uint8Array | undefined
    const origImport = crypto.subtle.importKey.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation((...args: Parameters<SubtleCrypto['importKey']>) => {
      if (args[2] === 'HKDF' && args[1] instanceof Uint8Array) {
        capturedMk = args[1]
      }
      return origImport(...args)
    })

    const fetchSignals: AbortSignal[] = []
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
      fetchSignals.push(init.signal!)
      if (String(url).includes('since=0')) return Response.json({ events: page1 })
      return new Response(null, { status: 500 })
    })

    const parent = new AbortController()
    await expect(unlock({ tag, header }, password, parent.signal, 15000)).rejects.toThrow(/HTTP 500/)
    expect(parent.signal.aborted).toBe(false)
    expect(fetchSignals).toHaveLength(2)
    expect(fetchSignals[0]?.aborted).toBe(true)
    expect(capturedMk).toBeDefined()
    expect(capturedMk!.every((b) => b === 0)).toBe(true)
  }, 20000)

  it('expira quando o prazo de abertura estoura e não chama blobs/purge ao destrancar', async () => {
    const parent = new AbortController()
    vi.stubGlobal(
      'fetch',
      (_url: string, init: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true })
        }),
    )
    await expect(unlock({ tag, header }, password, parent.signal, 20)).rejects.toThrow(/esgotado/)
    expect(parent.signal.aborted).toBe(false)

    const called: string[] = []
    const lKey = await logKey(mk)
    const purgeBox = await seal(
      lKey,
      new TextEncoder().encode(
        JSON.stringify({
          event_id: '00000000-0000-4000-8000-000000000001',
          ts_ms: 1,
          op: 'NODE_PURGE',
          payload: { node_id: 'x', blob_ids: ['a'.repeat(32)] },
        }),
      ),
    )
    vi.stubGlobal('fetch', async (url: string) => {
      called.push(String(url))
      return Response.json({
        events: [{ seq: 1, event_id: '00000000-0000-4000-8000-000000000001', ...purgeBox }],
      })
    })
    const session = await unlock({ tag, header }, password, parent.signal, 15000)
    expect(called).toEqual(['/api/v1/events?since=0&limit=500'])
    expect(session.log.items.size).toBe(0)
    parent.abort()
  }, 20000)
})
