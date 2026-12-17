package org.novembervault.app

import java.io.EOFException
import java.io.IOException
import java.io.InputStream

/** Plaintext offsets map directly to independently authenticated records. */
internal class ChunkLayout(val size: Long, val plain: Int, val encrypted: Int) {
    init {
        require(plain > 0 && encrypted > plain && size in 0..(plain.toLong() shl 32))
    }

    // Even the empty file has a final, authenticated record.
    val count = if (size == 0L) 1L else (size - 1) / plain + 1
    val total = size + count * (encrypted - plain)

    fun range(index: Long): LongRange {
        require(index in 0 until count)
        val start = index * encrypted
        return start until minOf(total, start + encrypted)
    }
}

/** One consumer, with concurrent close allowed. Takes ownership of each loaded array. */
internal class ChunkReader(
    private val size: Long,
    private val chunkSize: Int,
    private val onClose: (ChunkReader) -> Unit = {},
    private val load: (Long) -> ByteArray,
) : InputStream() {
    init { require(size >= 0 && chunkSize > 0) }

    private var position = 0L
    private var end = size
    private var cachedIndex = -1L
    private var cached = ByteArray(0)
    private var closed = false

    private fun checkOpen() {
        if (closed) throw IOException("Leitor fechado")
    }

    @Synchronized
    fun seek(start: Long, length: Long = -1L): Long {
        checkOpen()
        if (start !in 0..size || length < -1) throw EOFException("Intervalo inválido")
        position = start
        end = if (length == -1L) size else start + minOf(length, size - start)
        return end - start
    }

    override fun read(): Int {
        val byte = ByteArray(1)
        return if (read(byte, 0, 1) < 0) -1 else byte[0].toInt() and 255
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (offset < 0 || length < 0 || offset > buffer.size - length) throw IndexOutOfBoundsException()
        val wanted = synchronized(this) {
            checkOpen()
            if (length == 0) return 0
            if (position == end) return -1
            minOf(length.toLong(), end - position).toInt()
        }
        var copied = 0
        while (copied < wanted) {
            val index = position / chunkSize
            val within = (position % chunkSize).toInt()
            val miss = synchronized(this) {
                checkOpen()
                cachedIndex != index
            }
            // A lock must never wait on network I/O or decryption.
            val next = if (miss) load(index) else null
            synchronized(this) {
                if (next != null) {
                    val expected = minOf(chunkSize.toLong(), size - index * chunkSize)
                    if (closed || next.size.toLong() != expected) {
                        next.fill(0)
                        throw IOException("Leitor fechado ou chunk inválido")
                    }
                    cached.fill(0)
                    cached = next
                    cachedIndex = index
                }
                checkOpen()
                val n = minOf(wanted - copied, cached.size - within)
                cached.copyInto(buffer, offset + copied, within, within + n)
                position += n
                copied += n
            }
        }
        return copied
    }

    override fun close() {
        synchronized(this) {
            if (closed) return
            closed = true
            cached.fill(0)
            cached = ByteArray(0)
        }
        onClose(this)
    }
}
