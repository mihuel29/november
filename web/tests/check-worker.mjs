import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { Script } from 'node:vm'

const source = readFileSync(new URL('../dist/sw.js', import.meta.url), 'utf8')
assert.match(source.trim(), /^\(function\(\)\{[\s\S]*\}\)\(\);?$/, 'Expected a single classic IIFE')
assert.doesNotMatch(source, /\b(?:import|export|importScripts)\b|\.\/assets\//)
// Client.type === 'window' is a string check, not a DOM global.
assert.doesNotMatch(source, /(?<!['"])\b(?:window|document)\b/)
assert.match(source, /credentials:\s*['"]same-origin['"]/)
const listeners = new Set()
new Script(source, { filename: 'sw.js' }).runInNewContext({
  addEventListener: (name) => listeners.add(name),
  TextEncoder, TextDecoder,
})
assert.deepEqual(listeners, new Set(['install', 'activate', 'fetch']))
console.log('Classic worker evaluated without DOM or external scripts; same-origin credentials verified.')
