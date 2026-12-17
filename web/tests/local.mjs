import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm, realpath } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const web = fileURLToPath(new URL('../', import.meta.url))
const origin = 'http://127.0.0.1:8480'
const browser = process.argv[2] === 'browser'
if (process.argv.length > (browser ? 3 : 2)) throw new Error('Uso: node tests/local.mjs [browser]')

// Never attach a destructive test to a vault already listening on this machine.
const probe = createServer()
probe.listen({ host: '127.0.0.1', port: 8480, exclusive: true })
await once(probe, 'listening')
await new Promise((resolve) => probe.close(resolve))

function launch(command, args, env) {
  const child = spawn(command, args, { cwd: web, env, stdio: 'inherit', windowsHide: true })
  const closed = new Promise((resolve) => child.once('close', resolve))
  child.on('error', (error) => console.error(error.message))
  return { child, closed }
}

const prefix = join(await realpath(tmpdir()), 'vault-local-')
const data = await mkdtemp(prefix)
let server, runner
let interrupted = false
function stop() {
  interrupted = true
  runner?.child.kill()
  server?.child.kill()
}
process.once('SIGINT', stop)
process.once('SIGTERM', stop)
try {
  // Always compile from source and isolate the disposable vault on loopback.
  const binary = join(data, 'vault-test.exe')
  const compiled = launch(
    process.env.GO_BIN || 'go',
    ['-C', resolve(web, '../server'), 'build', '-o', binary, '.'],
    { ...process.env, CGO_ENABLED: '0', GOOS: process.platform === 'win32' ? 'windows' : process.platform },
  )
  if ((await compiled.closed) !== 0 || interrupted) throw Error('Falha ao compilar Go local')
  server = launch(binary, [], {
    ...process.env,
    VAULT_DATA_DIR: data,
    VAULT_WEB_DIST: resolve(web, 'dist'),
    VAULT_LISTEN_ADDR: '127.0.0.1:8480',
    AUTH_MODE: 'none',
  })
  await once(server.child, 'spawn')
  const deadline = Date.now() + 15000
  while (true) {
    if (interrupted || server.child.exitCode !== null || Date.now() >= deadline) {
      throw new Error('O cofre temporário não iniciou')
    }
    const health = await fetch(`${origin}/api/v1/health`, {
      redirect: 'error',
      signal: AbortSignal.timeout(1000),
    }).catch(() => null)
    if (health?.ok && (await health.json()).status === 'ok') break
    await delay(100)
  }
  const args = browser
    ? ['tests/browser.mjs']
    : ['node_modules/vitest/vitest.mjs', 'run', 'tests/integration.test.ts']
  runner = launch(process.execPath, args, { ...process.env, VAULT_TEST_ORIGIN: origin })
  const result = await Promise.race([runner.closed, server.closed.then(() => null)])
  process.exitCode = interrupted ? 130 : (result ?? 1)
} finally {
  stop()
  await Promise.all([runner?.closed, server?.closed])
  if ((await realpath(data)) === resolve(data) && data.startsWith(prefix))
    await rm(data, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 })
}
