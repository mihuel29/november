package org.novembervault.app

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.BadPaddingException

class SecurityLogicTest {
    @Test fun countedUnwrapReservesBeforeDecryptAndWipesOnFifthFailure() {
        val saved = mutableListOf<Int>()
        var destroyed = false
        val mk = ByteArray(32) { 7 }

        // Success resets counter after reserving errors + 1.
        val ok = countedUnwrap(2, { saved.add(it) }, { destroyed = true }, { mk })
        assertArrayEquals(mk, ok)
        assertEquals(listOf(3, 0), saved)
        assertFalse(destroyed)

        // Wrong PIN (BadPaddingException) before 5th attempt leaves counter incremented.
        saved.clear()
        assertThrows(IllegalArgumentException::class.java) {
            countedUnwrap(3, { saved.add(it) }, { destroyed = true }, { throw BadPaddingException("bad") })
        }
        assertEquals(listOf(4), saved)
        assertFalse(destroyed)

        // 5th consecutive failure triggers destroy() and returns null.
        saved.clear()
        val wiped = countedUnwrap(4, { saved.add(it) }, { destroyed = true }, { throw BadPaddingException("bad") })
        assertNull(wiped)
        assertEquals(listOf(5), saved)
        assertTrue(destroyed)

        // Non-BadPadding error restores previous count without wiping.
        saved.clear()
        destroyed = false
        assertThrows(IllegalStateException::class.java) {
            countedUnwrap(2, { saved.add(it) }, { destroyed = true }, { throw IllegalStateException("io") })
        }
        assertEquals(listOf(3, 2), saved)
        assertFalse(destroyed)

        // Storage reservation failure fails closed before calling unwrap.
        var unwrapped = false
        assertThrows(AttemptStorageException::class.java) {
            countedUnwrap(0, { error("disk full") }, { destroyed = true }, { unwrapped = true; mk })
        }
        assertFalse(unwrapped)
        assertFalse(destroyed)

        // Out-of-range error count fails closed without wiping.
        assertThrows(AttemptStorageException::class.java) {
            countedUnwrap(5, { saved.add(it) }, { destroyed = true }, { mk })
        }
        assertFalse(destroyed)
    }

    @Test fun vaultSessionsCoordinateOwnersWipeAndActivationRollback() = runBlocking {
        val sessions = VaultSessions()
        var firstLocked = 0
        var secondLocked = 0
        val lockFirst: () -> Unit = { firstLocked++ }
        val lockSecond: () -> Unit = { secondLocked++ }

        assertTrue(sessions.claim(lockFirst))
        assertTrue(sessions.claim(lockSecond))
        assertEquals(1, firstLocked)

        // beginWipe locks current owner and blocks new claims until endWipe.
        assertFalse(sessions.beginWipe(lockFirst))
        assertTrue(sessions.beginWipe(lockSecond))
        assertEquals(1, secondLocked)
        assertFalse(sessions.claim(lockFirst))
        sessions.endWipe()
        assertTrue(sessions.claim(lockFirst))

        // activateAndStore revokes if store() fails after activate() succeeded.
        var revoked = 0
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                sessions.activateAndStore({ true }, activate = {}, store = { error("disk") }, revoke = { revoked++ })
            }
        }
        assertEquals(1, revoked)

        // Does not revoke when activate() itself fails.
        revoked = 0
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                sessions.activateAndStore({ true }, activate = { error("net") }, store = {}, revoke = { revoked++ })
            }
        }
        assertEquals(0, revoked)

        // Does not revoke when both succeed.
        sessions.activateAndStore({ true }, activate = {}, store = {}, revoke = { revoked++ })
        assertEquals(0, revoked)

        // Revokes if active() turns false between activate() and store().
        var isActive = true
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                sessions.activateAndStore(
                    active = { isActive },
                    activate = { isActive = false },
                    store = {},
                    revoke = { revoked++ }
                )
            }
        }
        assertEquals(1, revoked)
    }
}
