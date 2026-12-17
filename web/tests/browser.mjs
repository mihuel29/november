import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
const origin = process.env.VAULT_TEST_ORIGIN
assert.equal(origin, 'http://127.0.0.1:8480')
const browser = await chromium.launch({ channel: 'msedge', headless: true })
const page = await browser.newPage({ viewport: { width: 1366, height: 840 } })
page.setDefaultTimeout(12000)
const btn = (name) => page.getByRole('button', { name, exact: true }).click()
const fill = (name, text) => page.locator(`input[name="${name}"]`).fill(text)
const pass = crypto.randomUUID(),
  next = crypto.randomUUID(),
  errors = []
let ranges = 0,
  uploads = 0
page.on('pageerror', (e) => errors.push(e.message))
page.on('console', (m) => {
  if (m.type() === 'error') console.error(m.text().slice(0, 180))
})
page.on('response', (r) => {
  if (r.url().includes('/sw-stream/')) {
    console.log('SW video', r.status(), r.headers()['content-range'])
    if (r.fromServiceWorker() && r.status() === 206) ranges++
  }
})
page.on('request', (r) => {
  if (r.url().startsWith(origin + '/api/')) {
    if (r.method() === 'PUT' && r.url().includes('/chunks/')) uploads++
    else if (
      [pass, next, 'mk_b64', 'cena.webm', 'grande.bin', 'foto.png'].some((x) => r.postData()?.includes(x))
    )
      errors.push('plaintext in request')
  }
})
try {
  await page.goto(origin)
  await fill('secret', pass)
  await fill('repeat', pass)
  await btn('Criar cofre')
  await page.locator('.empty').waitFor()
  console.log('create OK')
  await btn('Nova pasta')
  await fill('name', 'Viagens')
  await btn('Criar pasta')
  await page.getByTitle('Viagens', { exact: true }).waitFor()
  await page.evaluate(async () => {
    const canvas = document.createElement('canvas')
    canvas.width = 320
    canvas.height = 200
    const ctx = canvas.getContext('2d')
    ctx.fillStyle = '#0481aa'
    ctx.fillRect(0, 0, 320, 200)
    const png = await new Promise((resolve) => canvas.toBlob(resolve))
    const stream = canvas.captureStream(25),
      recorder = new MediaRecorder(stream, { mimeType: 'video/webm;codecs=vp8' }),
      parts = []
    recorder.ondataavailable = (e) => parts.push(e.data)
    const stop = new Promise((ok) => (recorder.onstop = ok))
    recorder.start()
    for (let i = 0; i < 30; i++) {
      ctx.fillStyle = '#f3ca22'
      ctx.fillRect(i * 10, 50, 10, 90)
      await new Promise((r) => setTimeout(r, 42))
    }
    recorder.stop()
    await stop
    stream.getTracks().forEach((t) => t.stop())
    const data = new DataTransfer()
    data.items.add(new File([png], 'foto.png', { type: 'image/png' }))
    data.items.add(new File(parts, 'cena.webm', { type: 'video/webm' }))
    data.items.add(new File([new Uint8Array(101 * 1024 * 1024 + 17)], 'grande.bin'))
    const input = document.querySelector('input[type=file]')
    input.files = data.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  })
  await page.getByTitle('grande.bin', { exact: true }).waitFor({ timeout: 90000 })
  await page.waitForFunction(() => document.querySelectorAll('.thumb img').length === 2)
  assert.equal(uploads, 55)
  console.log('101 MiB + 17, image/video thumbs, chunks', uploads)
  await btn('Dispensar envios')
  await page.screenshot({ path: '../build/home.png' })
  await page.getByTitle('foto.png', { exact: true }).click()
  await page.waitForFunction(() => document.querySelector('.preview img')?.naturalWidth === 320)
  await btn('Fechar')
  await page.getByTitle('cena.webm', { exact: true }).click()
  await page.waitForFunction(() => document.querySelector('.preview video')?.readyState >= 2)
  assert(ranges > 0)
  await btn('Fechar')
  console.log('video OK')
  await btn('Parear Android')
  await fill('label', 'Teste')
  await fill('lan', 'https://192.168.1.10')
  await btn('Gerar QR Code')
  await page.locator('canvas').waitFor()
  await page.evaluate(() => {
    const now = Date.now
    Date.now = () => now() + 121000
  })
  await page.getByText(/QR expirado/).waitFor()
  assert.equal(await page.locator('canvas').evaluate((c) => c.width), 0)
  await btn('Revogar acesso')
  await page.getByText('Acesso revogado.').waitFor()
  await btn('Fechar')
  console.log('pair + expiry OK')
  await btn('Preferências')
  await btn('Trocar senha mestra')
  await fill('old', pass)
  await fill('secret', next)
  await fill('repeat', next)
  await btn('Salvar nova senha')
  await page.locator('dialog').waitFor({ state: 'detached' })
  await btn('Trancar')
  await fill('secret', next)
  await btn('Destrancar')
  await page.getByTitle('foto.png', { exact: true }).waitFor()
  await btn('Opções de foto.png')
  await btn('Mover para Lixeira')
  await page.locator('dialog').waitFor({ state: 'detached' })
  await page.locator('nav button').last().click()
  await btn('Esvaziar Lixeira')
  await btn('Confirmar exclusão definitiva')
  await page.getByText('Lixeira vazia').waitFor()
  await btn('Meu cofre')
  await page.setViewportSize({ width: 390, height: 844 })
  await page.screenshot({ path: '../build/mobile.png' })
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await btn('Preferências')
  await page.locator('select').selectOption('1')
  await btn('Fechar')
  await page.evaluate(() => {
    const now = Date.now
    Date.now = () => now() + 61000
  })
  await page.getByText('Abra seu cofre').waitFor()
  await page.screenshot({ path: '../build/gate.png' })
  assert(
    await page.evaluate(
      async () =>
        !localStorage.length &&
        !sessionStorage.length &&
        !document.cookie &&
        !(await indexedDB.databases()).length &&
        !(await caches.keys()).length,
    ),
  )
  assert.deepEqual(errors, [])
  console.log('rotation, lock, reopen, trash, mobile, no storage OK')
} catch (e) {
  console.error((await page.locator('body').innerText()).slice(0, 500), errors)
  throw e
} finally {
  await browser.close()
}
