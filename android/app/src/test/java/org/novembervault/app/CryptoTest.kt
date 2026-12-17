package org.novembervault.app

import java.io.File
import java.util.Base64
import javax.crypto.AEADBadTagException
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CryptoTest {
    private val vectors = JSONObject(File(requireNotNull(System.getProperty("vectors"))).readText())
    private fun JSONObject.bytes(field: String): ByteArray = Base64.getDecoder().decode(getString(field))
    private val mk = vectors.bytes("mk_b64")
    private val blob = vectors.getJSONObject("blob")
    private val id = blob.getString("id")

    @Test fun headerAndArgon2id() {
        val header = vectors.getJSONObject("header")
        val kdf = header.getJSONObject("kdf")
        val salt = kdf.bytes("salt_b64")
        assertEquals(1, header.getInt("version"))
        assertEquals("argon2id", kdf.getString("alg"))
        assertEquals(65536, kdf.getInt("m_kib"))
        assertEquals(3, kdf.getInt("t"))
        assertEquals(1, kdf.getInt("p"))
        assertEquals(16, salt.size)

        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(kdf.getInt("m_kib"))
            .withIterations(kdf.getInt("t"))
            .withParallelism(kdf.getInt("p"))
            .withSalt(salt)
            .build()
        val kek = ByteArray(32)
        Argon2BytesGenerator().apply {
            init(params)
            generateBytes(vectors.getString("password").toByteArray(), kek)
        }
        assertEquals(vectors.getString("kek_hex"), Crypto.hex(kek))
        val wrap = header.getJSONObject("wrap")
        assertEquals("aes-256-gcm", wrap.getString("alg"))
        assertEquals(32, mk.size)
        checkBox(wrap, kek, mk)
    }

    private fun checkBox(box: JSONObject, key: ByteArray, plain: ByteArray) {
        val nonce = box.bytes("nonce_b64")
        val cipher = box.bytes("ciphertext_b64")
        assertArrayEquals(cipher, Crypto.seal(key, nonce, plain))
        assertArrayEquals(plain, Crypto.open(key, nonce, cipher))
        cipher[0] = (cipher[0].toInt() xor 1).toByte()
        assertThrows(AEADBadTagException::class.java) { Crypto.open(key, nonce, cipher) }
    }

    @Test fun logEvent() {
        val log = vectors.getJSONObject("log")
        val key = Crypto.logKey(mk)
        assertEquals(log.getString("key_hex"), Crypto.hex(key))
        checkBox(log, key, log.getString("plaintext_utf8").toByteArray())
    }

    @Test fun blobChunk() {
        val key = Crypto.blobKey(mk, id)
        val index = blob.getLong("index")
        val last = blob.getBoolean("last")
        val plain = blob.bytes("plaintext_b64")
        val chunk = blob.bytes("chunk_b64")
        assertEquals(blob.getString("key_hex"), Crypto.hex(key))
        assertEquals(blob.getString("aad_hex"), Crypto.hex(Crypto.chunkAad(id, index, last)))
        assertArrayEquals(chunk, Crypto.encryptChunk(key, id, index, last, plain, chunk.copyOf(12)))
        assertArrayEquals(plain, Crypto.decryptChunk(key, id, index, last, chunk))
        assertThrows(AEADBadTagException::class.java) { Crypto.decryptChunk(key, id, index + 1, last, chunk) }
        assertThrows(AEADBadTagException::class.java) { Crypto.decryptChunk(key, "0".repeat(32), index, last, chunk) }
        chunk[chunk.lastIndex] = (chunk.last().toInt() xor 1).toByte()
        assertThrows(AEADBadTagException::class.java) { Crypto.decryptChunk(key, id, index, last, chunk) }
    }

    @Test fun fullChunkAuthenticatesLastFlag() {
        assertEquals(2_097_152, Crypto.PLAIN)
        assertEquals(2_097_180, Crypto.ENC)
        val key = Crypto.blobKey(mk, id)
        val plain = ByteArray(Crypto.PLAIN)
        val chunk = Crypto.encryptChunk(key, id, 0, false, plain)
        assertEquals(Crypto.ENC, chunk.size)
        assertArrayEquals(plain, Crypto.decryptChunk(key, id, 0, false, chunk))
        assertThrows(AEADBadTagException::class.java) { Crypto.decryptChunk(key, id, 0, true, chunk) }
    }

    @Test fun emptyFinalChunkAndInvalidInputs() {
        val key = Crypto.blobKey(mk, id)
        val empty = ByteArray(0)
        val chunk = Crypto.encryptChunk(key, id, 0xffff_ffffL, true, empty)
        assertEquals(28, chunk.size)
        assertArrayEquals(empty, Crypto.decryptChunk(key, id, 0xffff_ffffL, true, chunk))
        assertThrows(IllegalArgumentException::class.java) { Crypto.encryptChunk(key, id, 0, false, empty) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.decryptChunk(key, id, 0, false, chunk) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.decryptChunk(key, id, 0, true, ByteArray(27)) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.chunkAad(id, -1, true) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.chunkAad(id, 0x1_0000_0000L, true) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.blobKey(mk, id.uppercase()) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.logKey(ByteArray(16)) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.seal(ByteArray(16), ByteArray(12), empty) }
        assertThrows(IllegalArgumentException::class.java) { Crypto.seal(key, ByteArray(11), empty) }
    }
}
