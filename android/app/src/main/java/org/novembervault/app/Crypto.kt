package org.novembervault.app

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object Crypto {
    const val PLAIN = 2_097_152
    private const val NONCE = 12
    private const val TAG = 16
    const val ENC = PLAIN + NONCE + TAG
    private const val HEX = "0123456789abcdef"
    private val rng = SecureRandom()

    fun random(n: Int): ByteArray {
        require(n >= 0)
        return ByteArray(n).also { rng.nextBytes(it) }
    }

    fun hex(b: ByteArray): String = buildString(b.size * 2) {
        for (byte in b) {
            val value = byte.toInt() and 0xff
            append(HEX[value ushr 4])
            append(HEX[value and 15])
        }
    }

    private fun idBytes(id: String): ByteArray {
        require(id.length == 32 && id.all { it in HEX })
        return ByteArray(16) { i ->
            (id[2 * i].digitToInt(16) * 16 + id[2 * i + 1].digitToInt(16)).toByte()
        }
    }

    // RFC 5869: empty salt means 32 zero bytes; one expand block yields 256 bits.
    private fun subkey(mk: ByteArray, salt: ByteArray, info: String): ByteArray {
        require(mk.size == 32)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(mk)
        try {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(info.toByteArray())
            mac.update(1.toByte())
            return mac.doFinal()
        } finally {
            prk.fill(0)
        }
    }

    fun logKey(mk: ByteArray): ByteArray = subkey(mk, ByteArray(32), "vault-v1-log")

    fun blobKey(mk: ByteArray, id: String): ByteArray = subkey(mk, idBytes(id), "vault-v1-blob")

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray): Cipher {
        require(key.size == 32 && nonce.size == NONCE)
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, nonce))
        }
    }

    fun seal(key: ByteArray, nonce: ByteArray, plain: ByteArray): ByteArray =
        gcm(Cipher.ENCRYPT_MODE, key, nonce).doFinal(plain)

    fun open(key: ByteArray, nonce: ByteArray, cipher: ByteArray): ByteArray {
        require(cipher.size >= TAG)
        return gcm(Cipher.DECRYPT_MODE, key, nonce).doFinal(cipher)
    }

    internal fun chunkAad(id: String, index: Long, last: Boolean): ByteArray {
        require(index in 0L..0xffff_ffffL)
        return ByteBuffer.allocate(29)
            .put("chunk-v1".toByteArray())
            .put(idBytes(id))
            .putInt(index.toInt()) // ByteBuffer defaults to big-endian.
            .put(if (last) 1.toByte() else 0.toByte())
            .array()
    }

    fun encryptChunk(
        key: ByteArray, id: String, index: Long, last: Boolean, plain: ByteArray,
        nonce: ByteArray = random(NONCE),
    ): ByteArray {
        require(if (last) plain.size <= PLAIN else plain.size == PLAIN)
        val cipher = gcm(Cipher.ENCRYPT_MODE, key, nonce)
        cipher.updateAAD(chunkAad(id, index, last))
        val chunk = ByteArray(NONCE + plain.size + TAG)
        nonce.copyInto(chunk)
        cipher.doFinal(plain, 0, plain.size, chunk, NONCE)
        return chunk
    }

    fun decryptChunk(
        key: ByteArray, id: String, index: Long, last: Boolean, chunk: ByteArray,
    ): ByteArray {
        require(if (last) chunk.size in (NONCE + TAG)..ENC else chunk.size == ENC)
        val cipher = gcm(Cipher.DECRYPT_MODE, key, chunk.copyOf(NONCE))
        cipher.updateAAD(chunkAad(id, index, last))
        return cipher.doFinal(chunk, NONCE, chunk.size - NONCE)
    }
}
