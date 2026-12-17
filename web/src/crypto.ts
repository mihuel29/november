import { argon2id } from 'hash-wasm'

export type Bytes = Uint8Array<ArrayBuffer>
export type Header = {
  version: 1
  kdf: { alg: 'argon2id'; m_kib: 65536; t: 3; p: 1; salt_b64: string }
  wrap: Box & { alg: 'aes-256-gcm' }
}
type Box = { nonce_b64: string; ciphertext_b64: string }

export const PLAIN = 2_097_152
export const ENC = PLAIN + 28
const utf8 = new TextEncoder()

function check(condition: boolean): asserts condition {
  if (!condition) throw new Error('Formato criptográfico inválido')
}

export function random(n: number): Bytes {
  check(Number.isSafeInteger(n) && n >= 0)
  const out = new Uint8Array(n)
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, i + 65536))
  return out
}

export function hex(b: Bytes): string {
  return Array.from(b, (v) => v.toString(16).padStart(2, '0')).join('')
}

export function b64(b: Bytes): string {
  let s = ''
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192))
  return btoa(s)
}

export function unb64(s: string): Bytes {
  check(typeof s === 'string')
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
  check(b64(b) === s)
  return b
}

function idBytes(id: string): Bytes {
  check(typeof id === 'string' && /^[0-9a-f]{32}$/.test(id))
  return Uint8Array.from({ length: 16 }, (_, i) => parseInt(id.slice(2 * i, 2 * i + 2), 16))
}

async function passwordKey(password: string, salt: Bytes): Promise<CryptoKey> {
  check(salt.length === 16 && typeof password === 'string' && password.length > 0)
  const input = utf8.encode(password)
  try {
    const derived = await argon2id({
      password: input,
      salt,
      memorySize: 65536,
      iterations: 3,
      parallelism: 1,
      hashLength: 32,
      outputType: 'binary',
    })
    try {
      check(derived.buffer instanceof ArrayBuffer)
      return await crypto.subtle.importKey('raw', derived as Bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
    } finally {
      derived.fill(0)
    }
  } finally {
    input.fill(0)
  }
}

export async function wrap(mk: Bytes, password: string): Promise<Header> {
  check(mk.length === 32)
  const salt = random(16)
  const key = await passwordKey(password, salt)
  return {
    version: 1,
    kdf: { alg: 'argon2id', m_kib: 65536, t: 3, p: 1, salt_b64: b64(salt) },
    wrap: { alg: 'aes-256-gcm', ...(await seal(key, mk)) },
  }
}

export function validateHeader(header: Header): void {
  const { kdf, wrap } = header
  // Never let an untrusted header control the work factor or memory use.
  check(
    header.version === 1 &&
      kdf.alg === 'argon2id' &&
      kdf.m_kib === 65536 &&
      kdf.t === 3 &&
      kdf.p === 1 &&
      wrap.alg === 'aes-256-gcm',
  )
  check(unb64(kdf.salt_b64).length === 16 && unb64(wrap.nonce_b64).length === 12 && unb64(wrap.ciphertext_b64).length === 48)
}

export async function unwrap(header: Header, password: string): Promise<Bytes> {
  validateHeader(header)
  return open(await passwordKey(password, unb64(header.kdf.salt_b64)), header.wrap)
}

async function subkey(mk: Bytes, salt: Bytes, info: string): Promise<CryptoKey> {
  check(mk.length === 32)
  const ikm = await crypto.subtle.importKey('raw', mk, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode(info) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function logKey(mk: Bytes): Promise<CryptoKey> {
  return subkey(mk, new Uint8Array(0), 'vault-v1-log')
}

export async function blobKey(mk: Bytes, id: string): Promise<CryptoKey> {
  return subkey(mk, idBytes(id), 'vault-v1-blob')
}

export async function seal(key: CryptoKey, data: Bytes): Promise<Box> {
  const iv = random(12)
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, data)
  return { nonce_b64: b64(iv), ciphertext_b64: b64(new Uint8Array(encrypted)) }
}

export async function open(key: CryptoKey, box: Box): Promise<Bytes> {
  const iv = unb64(box.nonce_b64)
  const encrypted = unb64(box.ciphertext_b64)
  check(iv.length === 12 && encrypted.length >= 16)
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, encrypted))
}

function chunkAAD(id: string, index: number, last: boolean): Bytes {
  check(Number.isInteger(index) && index >= 0 && index <= 0xffff_ffff && typeof last === 'boolean')
  const aad = new Uint8Array(29)
  aad.set(utf8.encode('chunk-v1'))
  aad.set(idBytes(id), 8)
  new DataView(aad.buffer).setUint32(24, index, false)
  aad[28] = last ? 1 : 0
  return aad
}

export async function encryptChunk(
  key: CryptoKey,
  id: string,
  index: number,
  last: boolean,
  data: Bytes,
): Promise<Bytes> {
  check(last ? data.length <= PLAIN : data.length === PLAIN)
  const iv = random(12)
  const additionalData = chunkAAD(id, index, last)
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData, tagLength: 128 },
    key,
    data,
  )
  const out = new Uint8Array(data.length + 28)
  out.set(iv)
  out.set(new Uint8Array(encrypted), 12)
  return out
}

export async function decryptChunk(
  key: CryptoKey,
  id: string,
  index: number,
  last: boolean,
  data: Bytes,
): Promise<Bytes> {
  check(last ? data.length >= 28 && data.length <= ENC : data.length === ENC)
  const iv = data.subarray(0, 12)
  const additionalData = chunkAAD(id, index, last)
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData, tagLength: 128 },
      key,
      data.subarray(12),
    ),
  )
}
