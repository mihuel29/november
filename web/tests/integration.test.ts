// @vitest-environment node
import { expect, it, vi } from 'vitest'
import { blobKey, logKey, random, unwrap, wrap } from '../src/crypto'
import { VaultLog } from '../src/log'
import { readBlob } from '../src/stream'
import { upload } from '../src/upload'

const origin = 'http://127.0.0.1:8480'

it.skipIf(process.env.VAULT_TEST_ORIGIN !== origin)(
  'cofre isolado: troca de senha, log, arquivos, lixeira e dispositivos',
  async () => {
    const originalFetch = globalThis.fetch
    const localFetch: typeof fetch = (resource, init) => {
      const request = resource instanceof Request ? resource : new URL(String(resource), origin)
      const url = request instanceof Request ? new URL(request.url) : request
      if (url.origin !== origin) throw new Error('Origem externa proibida no teste local')
      return originalFetch(request, { ...init, redirect: 'error' })
    }
    vi.stubGlobal('fetch', localFetch)
    const controller = new AbortController()
    const { signal } = controller
    const api = (path: string, options?: RequestInit) => fetch(`/api/v1/${path}`, { signal, ...options })
    const putHeader = (header: Awaited<ReturnType<typeof wrap>>, etag: string) =>
      api('header', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'If-Match': etag },
        body: JSON.stringify(header),
      })
    try {
      const initial = await api('header')
      expect(initial.status).toBe(404)
      expect(initial.headers.get('etag')).toBe('"0"')
      const mk = random(32)
      const first = await wrap(mk, 'inicial 🗝️')
      expect((await putHeader(first, '"0"')).status).toBe(204)
      const current = await api('header')
      expect(current.status).toBe(200)
      const etag = current.headers.get('etag')!
      expect(etag).not.toBe('"0"')
      const unlocked = await unwrap(await current.json(), 'inicial 🗝️')
      expect(unlocked).toEqual(mk)

      const log = new VaultLog(await logKey(unlocked), signal)
      await log.sync()
      expect(log.items.size).toBe(0)
      // Two full chunks and a short final chunk; avoid a media decoder in Node.
      const bytes = new Uint8Array(2 * 2097152 + 37)
      for (let i = 0; i < bytes.length; i++) bytes[i] = i % 251
      const file = new File([bytes], 'segredo-único.bin', { type: 'application/octet-stream' })
      const progress: number[] = []
      await upload([{ path: ['privado', file.name], file }], 'root', unlocked, log, signal, (p) => {
        if (p.state === 'sending') progress.push(p.loaded)
      })
      expect(progress.some((loaded) => loaded > 0 && loaded < file.size)).toBe(true)
      expect(progress.at(-1)).toBe(file.size)
      const wire = await (await api('events?since=0&limit=500')).text()
      expect(JSON.parse(wire).events.length).toBeGreaterThanOrEqual(2)
      expect(wire).not.toContain(file.name)
      expect(wire).not.toContain('privado')

      const second = await wrap(unlocked, 'nova senha 🔐')
      expect((await putHeader(second, etag)).status).toBe(204)
      expect((await putHeader(first, etag)).status).toBe(412)
      const saved = await api('header')
      expect(saved.headers.get('etag')).not.toBe(etag)
      const envelope = await saved.json()
      await expect(unwrap(envelope, 'inicial 🗝️')).rejects.toThrow()
      const reopened = await unwrap(envelope, 'nova senha 🔐')
      expect(reopened).toEqual(mk)
      const mirror = new VaultLog(await logKey(reopened), signal)
      await mirror.sync()
      const items = [...mirror.items.values()]
      const folder = items.find((i) => i.kind === 'folder' && i.name === 'privado')!
      const item = items.find((i) => i.kind === 'file' && i.name === file.name)!
      expect(folder.parent_id).toBe('root')
      expect(item.parent_id).toBe(folder.node_id)
      expect(item.plain_size).toBe(bytes.length)
      const id = item.blob_id!
      expect(id).toMatch(/^[a-f0-9]{32}$/)
      const range = await api(`blobs/${id}`, { headers: { Range: 'bytes=2097178-2097181' } })
      expect(range.status).toBe(206)
      expect(range.headers.get('content-range')).toBe(`bytes 2097178-2097181/${bytes.length + 3 * 28}`)
      expect((await range.arrayBuffer()).byteLength).toBe(4)
      const downloaded = new Uint8Array(bytes.length)
      let offset = 0
      for await (const chunk of readBlob(id, bytes.length, await blobKey(reopened, id), signal)) {
        downloaded.set(chunk, offset)
        offset += chunk.byteLength
      }
      expect(offset).toBe(bytes.length)
      expect(downloaded.every((value, i) => value === bytes[i])).toBe(true)

      await mirror.publish('NODE_UPDATE', { node_id: item.node_id, name: 'renomeado.bin' })
      await log.sync()
      expect(log.items.get(item.node_id)?.name).toBe('renomeado.bin')
      const trash = () => mirror.publish('NODE_TRASH', { node_id: folder.node_id, trashed_at_ms: Date.now() })
      await trash()
      await log.sync()
      expect(log.items.get(folder.node_id)?.trashed_at_ms).toBeTruthy()
      expect((await api(`blobs/${id}`, { method: 'HEAD' })).status).toBe(200)
      await mirror.publish('NODE_RESTORE', { node_id: folder.node_id })
      await log.sync()
      expect(log.items.get(folder.node_id)?.trashed_at_ms).toBeFalsy()
      await trash()
      await mirror.purge([folder.node_id])
      await log.sync()
      expect(log.items.has(item.node_id)).toBe(false)
      expect(log.items.has(folder.node_id)).toBe(false)
      expect((await api(`blobs/${id}`)).status).toBe(404)

      const pair = await api('devices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: 'Emulador' }),
      })
      expect(pair.status).toBe(201)
      const { device_id, device_token, expires_at } = await pair.json()
      expect(device_id).toMatch(/^dev_[0-9a-f]{32}$/)
      expect(device_token).toMatch(/^[0-9a-f]{64}$/)
      expect(expires_at).toBeGreaterThan(Date.now())
      const invitation = { Authorization: `Bearer ${device_token}`, 'Content-Type': 'application/json' }
      const devices = async () => (await (await api('devices')).json()).devices
      const pending = await devices()
      expect(pending).toMatchObject([{ device_id, status: 'pending', label: 'Emulador' }])
      expect(JSON.stringify(pending)).not.toContain('token')
      expect((await api('header', { headers: invitation })).status).toBe(403)
      expect((await api('events', { headers: invitation })).status).toBe(403)
      expect((await api('events?since=0&limit=1', { headers: invitation })).status).toBe(200)
      expect(await (await api('devices/me', { headers: invitation })).json()).toMatchObject({ device_id, status: 'pending' })
      const activated = await api('devices/activate', { method: 'POST', headers: invitation, body: '{}' })
      expect(activated.status).toBe(200)
      const active = await activated.json()
      expect(active.device_id).toBe(device_id)
      expect(active.device_token).not.toBe(device_token)
      expect((await api('devices/me', { headers: invitation })).status).toBe(401)
      const headers = { Authorization: `Bearer ${active.device_token}` }
      expect((await devices())[0].status).toBe('active')
      expect((await api('header', { headers })).status).toBe(200)
      expect((await api('header', { method: 'PUT', headers })).status).toBe(403)
      expect((await api('blobs/purge', { method: 'POST', headers })).status).toBe(403)
      expect((await api('devices', { headers })).status).toBe(403)
      expect((await api('devices', { method: 'POST', headers })).status).toBe(403)
      expect((await api(`devices/${device_id}`, { method: 'DELETE', headers })).status).toBe(204)
      expect((await api('header', { headers })).status).toBe(401)
      expect((await devices())[0].status).toBe('revoked')
    } finally {
      controller.abort()
      vi.unstubAllGlobals()
    }
  },
  120_000,
)
