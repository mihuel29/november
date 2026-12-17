// Node >= 24.7. Independent reference using native Argon2, HKDF and AES-GCM.
// All secrets and nonces here are fixed test fixtures. Never use for a real vault.
import { argon2Sync, createCipheriv, hkdfSync } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const seq = (start, length) => Buffer.from(Array.from({ length }, (_, i) => start + i))
const b64 = (b) => b.toString('base64')
const hex = (b) => b.toString('hex')
const password = 'Cofre — açúcar 🔑'
const mk = seq(0, 32)
const salt = seq(32, 16)
const id = seq(128, 16)
const kek = argon2Sync('argon2id', {
  message: Buffer.from(password),
  nonce: salt,
  parallelism: 1,
  passes: 3,
  memory: 65536,
  tagLength: 32,
})
const logKey = Buffer.from(hkdfSync('sha256', mk, Buffer.alloc(0), 'vault-v1-log', 32))
const blobKey = Buffer.from(hkdfSync('sha256', mk, id, 'vault-v1-blob', 32))
function seal(key, iv, data, aad) {
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  if (aad) cipher.setAAD(aad)
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()])
}
const event = Buffer.from(
  JSON.stringify({
    event_id: '11223344-5566-4788-99aa-bbccddeeff00',
    ts_ms: 1765820000000,
    op: 'NODE_RESTORE',
    payload: { node_id: 'c735e188-0181-42ca-a7ca-c9259f165fcc' },
  }),
)
const index = 0x01020304
const idx = Buffer.alloc(4)
idx.writeUInt32BE(index)
const aad = Buffer.concat([Buffer.from('chunk-v1'), id, idx, Buffer.of(1)])
const chunk = seq(210, 37)
export const vectors = {
  password,
  mk_b64: b64(mk),
  kek_hex: hex(kek),
  header: {
    version: 1,
    kdf: { alg: 'argon2id', m_kib: 65536, t: 3, p: 1, salt_b64: b64(salt) },
    wrap: {
      alg: 'aes-256-gcm',
      nonce_b64: b64(seq(48, 12)),
      ciphertext_b64: b64(seal(kek, seq(48, 12), mk)),
    },
  },
  log: {
    key_hex: hex(logKey),
    plaintext_utf8: event.toString(),
    nonce_b64: b64(seq(60, 12)),
    ciphertext_b64: b64(seal(logKey, seq(60, 12), event)),
  },
  blob: {
    id: hex(id),
    key_hex: hex(blobKey),
    index,
    last: true,
    aad_hex: hex(aad),
    plaintext_b64: b64(chunk),
    chunk_b64: b64(Buffer.concat([seq(72, 12), seal(blobKey, seq(72, 12), chunk, aad)])),
  },
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  writeFileSync(new URL('../spec-vectors.json', import.meta.url), JSON.stringify(vectors, null, 2) + '\n')
