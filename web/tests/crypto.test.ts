import { expect, test } from 'vitest'
import vectors from '../spec-vectors.json'
import {
  b64,
  blobKey,
  decryptChunk,
  encryptChunk,
  ENC,
  hex,
  logKey,
  open,
  PLAIN,
  random,
  seal,
  unb64,
  unwrap,
  wrap,
  type Header,
} from '../src/crypto'

const mk = unb64(vectors.mk_b64)
const { blob, password, log } = vectors
const header = vectors.header as Header
const { id } = blob

function flip(s: string): string {
  const data = unb64(s)
  data[0] = data[0]! ^ 1
  return b64(data)
}

test('native Argon2id/AES-GCM vector with a UTF-8 password; authentication is mandatory', async () => {
  expect(await unwrap(header, password)).toEqual(mk)
  await expect(unwrap(header, password + ' ')).rejects.toThrow()
  const tampered = structuredClone(header)
  tampered.wrap.ciphertext_b64 = flip(header.wrap.ciphertext_b64)
  await expect(unwrap(tampered, password)).rejects.toThrow()
}, 20000)

test('envelopes have fresh salts and nonces, validate parameters and round-trip', async () => {
  const first = await wrap(mk, password)
  const second = await wrap(mk, password)
  expect(first.kdf.salt_b64).not.toBe(second.kdf.salt_b64)
  expect(first.wrap.nonce_b64).not.toBe(second.wrap.nonce_b64)
  expect(unb64(first.wrap.ciphertext_b64)).toHaveLength(48)
  expect(await unwrap(first, password)).toEqual(mk)
  for (const invalid of [
    { ...first, version: 2 },
    { ...first, kdf: { ...first.kdf, m_kib: 32 } },
    { ...first, kdf: { ...first.kdf, t: 1 } },
    { ...first, kdf: { ...first.kdf, p: 2 } },
    { ...first, kdf: { ...first.kdf, salt_b64: b64(random(15)) } },
    { ...first, wrap: { ...first.wrap, ciphertext_b64: b64(random(47)) } },
  ])
    await expect(unwrap(invalid as Header, password)).rejects.toThrow()
  await expect(wrap(random(31), password)).rejects.toThrow()
  await expect(wrap(mk, '')).rejects.toThrow()
}, 20000)

test('log HKDF vector, domain separation, tamper rejection and fresh nonces', async () => {
  const key = await logKey(mk)
  expect(key.extractable).toBe(false)
  const plain = new TextEncoder().encode(log.plaintext_utf8)
  expect(await open(key, log)).toEqual(plain)
  await expect(open(await blobKey(mk, id), log)).rejects.toThrow()
  await expect(open(key, { ...log, nonce_b64: flip(log.nonce_b64) })).rejects.toThrow()
  await expect(open(key, { ...log, ciphertext_b64: flip(log.ciphertext_b64) })).rejects.toThrow()
  const a = await seal(key, plain)
  expect(a.nonce_b64).not.toBe((await seal(key, plain)).nonce_b64)
  expect(await open(key, a)).toEqual(plain)
})

test('native chunk vector binds binary blob id, uint32 big-endian index, nonce, ciphertext and tag', async () => {
  const key = await blobKey(mk, id)
  expect(key.extractable).toBe(false)
  const chunk = unb64(blob.chunk_b64)
  const other = '0'.repeat(32)
  expect(blob.aad_hex).toBe(`6368756e6b2d7631${id}0102030401`)
  expect(await decryptChunk(key, id, blob.index, true, chunk)).toEqual(unb64(blob.plaintext_b64))
  await expect(decryptChunk(key, other, blob.index, true, chunk)).rejects.toThrow()
  await expect(decryptChunk(await blobKey(mk, other), id, blob.index, true, chunk)).rejects.toThrow()
  await expect(decryptChunk(key, id, blob.index + 1, true, chunk)).rejects.toThrow()
  for (const i of [0, 12, chunk.length - 1]) {
    const modified = chunk.slice()
    modified[i] = modified[i]! ^ 128
    await expect(decryptChunk(key, id, blob.index, true, modified)).rejects.toThrow()
  }
})

test('full chunk has the exact stride and cannot be relabeled as last; empty final chunk is valid', async () => {
  const key = await blobKey(mk, id)
  const full = random(PLAIN)
  const encrypted = await encryptChunk(key, id, 0, false, full)
  expect(encrypted.length).toBe(2_097_180)
  const actual = await decryptChunk(key, id, 0, false, encrypted)
  expect(actual.length === full.length && actual.every((v, i) => v === full[i])).toBe(true)
  await expect(decryptChunk(key, id, 0, true, encrypted)).rejects.toThrow()
  const empty = await encryptChunk(key, id, 0xffffffff, true, new Uint8Array())
  expect(empty).toHaveLength(28)
  expect(await decryptChunk(key, id, 0xffffffff, true, empty)).toHaveLength(0)
})

test('invalid lengths, indexes and non-canonical encodings are rejected', async () => {
  const key = await blobKey(mk, id)
  for (const invalid of ['../a', id.toUpperCase(), id.slice(1), id + '0', 'g'.repeat(32)]) {
    await expect(blobKey(mk, invalid)).rejects.toThrow()
  }
  for (const i of [-1, 0.25, 2 ** 32, NaN]) {
    await expect(encryptChunk(key, id, i, true, mk)).rejects.toThrow()
  }
  await expect(encryptChunk(key, id, 0, false, mk)).rejects.toThrow()
  await expect(encryptChunk(key, id, 0, true, new Uint8Array(PLAIN + 1))).rejects.toThrow()
  await expect(decryptChunk(key, id, 0, true, new Uint8Array(ENC + 1))).rejects.toThrow()
  await expect(decryptChunk(key, id, 0, true, random(27))).rejects.toThrow()
  expect(hex(Uint8Array.of(0, 10, 255))).toBe('000aff')
  for (const s of ['AA', 'A A==', 'AB==', '%']) expect(() => unb64(s)).toThrow()
})
