package org.novembervault.app

import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ChunkReaderTest {
    private val data = ByteArray(11) { it.toByte() }
    private val loads = mutableListOf<Long>()
    private fun reader() = ChunkReader(data.size.toLong(), 4) { i ->
        loads.add(i)
        val start = i.toInt() * 4
        data.copyOfRange(start, minOf(start + 4, data.size))
    }

    @Test fun crossesChunksAndClipsBothEnds() {
        reader().use { r ->
            assertEquals(7L, r.seek(3, 7))
            val buffer = ByteArray(10) { -1 }
            assertEquals(7, r.read(buffer, 1, 9))
            assertArrayEquals(byteArrayOf(-1, 3, 4, 5, 6, 7, 8, 9, -1, -1), buffer)
            assertEquals(-1, r.read())
            assertEquals(0, r.read(buffer, 10, 0))
            assertEquals(listOf(0L, 1L, 2L), loads)
        }
    }

    @Test fun seekBackwardAndReuseCache() {
        reader().use { r ->
            assertEquals(3L, r.seek(8, Long.MAX_VALUE))
            assertArrayEquals(byteArrayOf(8, 9, 10), r.readBytes())
            r.seek(10)
            assertEquals(10, r.read())
            r.seek(4, 4)
            assertArrayEquals(byteArrayOf(4, 5, 6, 7), r.readBytes())
            assertEquals(listOf(2L, 1L), loads)
        }
    }

    @Test fun emptyAndInvalidIntervalsDoNotLoad() {
        reader().use { r ->
            assertEquals(0L, r.seek(11))
            assertEquals(-1, r.read())
            assertEquals(0L, r.seek(2, 0))
            assertEquals(-1, r.read())
            assertThrows(IOException::class.java) { r.seek(12) }
            assertThrows(IOException::class.java) { r.seek(-1) }
            assertThrows(IOException::class.java) { r.seek(0, -2) }
            assertEquals(0, loads.size)
        }
        ChunkReader(0, 4) { error("unexpected load") }.use { assertEquals(-1, it.read()) }
    }

    @Test fun rejectsWrongLengthAndErasesOnLock() {
        val bytes = byteArrayOf(1, 2, 3, 4)
        val r = ChunkReader(4, 4) { bytes }
        assertEquals(1, r.read())
        r.close()
        assertArrayEquals(ByteArray(4), bytes)
        assertThrows(IOException::class.java) { r.read() }
        ChunkReader(3, 4) { ByteArray(2) }.use { bad ->
            assertThrows(IOException::class.java) { bad.read() }
        }
    }

    @Test fun lockDuringFetchRejectsAndWipesLateResult() {
        val bytes = byteArrayOf(1, 2, 3, 4)
        lateinit var reader: ChunkReader
        reader = ChunkReader(4, 4) { reader.close(); bytes }
        val output = ByteArray(4)
        assertThrows(IOException::class.java) { reader.read(output) }
        assertArrayEquals(ByteArray(4), output)
        assertArrayEquals(ByteArray(4), bytes)
    }

    @Test fun cipherRangesIncludeNonceAndTagEvenForEmptyFiles() {
        assertEquals(0L..27L, ChunkLayout(0, 4, 32).range(0))
        assertEquals(32L..63L, ChunkLayout(8, 4, 32).range(1))
        assertEquals(64L..94L, ChunkLayout(11, 4, 32).range(2))
        val huge = ChunkLayout(1L shl 36, 2097152, 2097180)
        assertEquals(huge.total - 1, huge.range(32767).last)
    }
}
