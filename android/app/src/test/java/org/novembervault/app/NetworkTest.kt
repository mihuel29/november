package org.novembervault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class NetworkTest {
    private val origin = "https://192.168.1.10"
    private val device = "dev_" + "ab".repeat(16)
    private val token = "0123456789abcdef".repeat(4)
    private val mk = ByteArray(32) { (255 - it).toByte() }
    private val key = Base64.getEncoder().encodeToString(mk)
    private val qr = """{"v":1,"lan_url":"$origin","device_id":"$device","device_token":"$token","mk_b64":"$key"}"""

    @Test fun webQrPreservesAsciiTokenAndClearsSecrets() {
        val pair = Pairing.parse(qr)
        assertEquals(origin, pair.url)
        assertEquals(device, pair.deviceId)
        assertArrayEquals(token.toByteArray(Charsets.US_ASCII), pair.token)
        assertArrayEquals(mk, pair.mk)
        assertFalse(pair.toString().contains(token))
        assertFalse(pair.toString().contains(key))
        pair.clear()
        assertArrayEquals(ByteArray(64), pair.token)
        assertArrayEquals(ByteArray(32), pair.mk)
    }

    @Test fun privateHttpsOriginsAndExplicitOverride() {
        for (url in listOf(origin, "https://10.0.0.1", "https://172.16.0.1:1", "https://172.31.255.254:65535", "https://192.168.1.1")) {
            assertEquals(url, Pairing.parse(qr.replace(origin, "$url/")).url)
            assertEquals(url, Pairing.parse(qr, url).url)
        }
    }

    @Test fun deniesOtherCleartextOriginsPublicHostsAndUrlConfusion() {
        for (url in listOf(
            "", "http://192.168.1.10", "http://192.168.1.10:8481", "http://192.168.1.10:8480",
            "http://10.1.2.3:8480", "$origin@evil.test", "$origin/path", "$origin?secret", "$origin#frag",
            "https://example.test", "https://192.168.1.1.example.test", "https://10.0.0.1@8.8.8.8",
            "https://127.0.0.1", "https://[::1]", "https://169.254.1.1", "https://172.15.1.1",
            "https://172.32.1.1", "https://192.169.1.1", "https://010.0.0.1", "https://10.0.0.256",
            "https://10.0.0.1:0", "https://10.0.0.1:65536", "https://10.0.0.1//", "https://10.0.0.1\n"
        )) {
            assertThrows(IllegalArgumentException::class.java) { Pairing.parse(qr.replace(origin, url)) }
            assertThrows(IllegalArgumentException::class.java) { Pairing.parse(qr, url) }
        }
    }

    @Test fun invalidQrDoesNotLeakCredentialsThroughErrors() {
        for (raw in listOf(
            qr.replace("\"v\":1", "\"v\":2"), qr.replace("\"v\":1", "\"v\":\"1\""),
            qr.replace(device, device.uppercase()), qr.replace(device, device.dropLast(1)),
            qr.replace(token, token.dropLast(1)), qr.replace(token, "g".repeat(64)),
            qr.replace(key, key.dropLast(1)), qr.replace(key, "!!!!"),
            qr.replace(key, Base64.getEncoder().encodeToString(ByteArray(31))),
            qr.replace("device_token", "device_id"), qr.dropLast(1), "$qr{}", "{}"
        )) {
            val error = assertThrows(IllegalArgumentException::class.java) { Pairing.parse(raw) }
            assertNull(error.cause)
            assertFalse(error.toString().contains(token))
            assertFalse(error.toString().contains(key))
        }
    }

    @Test fun closedApiRejectsRequestsAndInvalidRangesLocally() {
        val api = VaultApi(Pairing.parse(qr))
        api.close()
        val id = "a".repeat(32)
        assertEquals(0, assertThrows(ApiException::class.java) { api.check() }.status)
        assertThrows(IllegalArgumentException::class.java) { api.json("/events") }
        assertThrows(IllegalArgumentException::class.java) { api.json("../devices") }
        assertThrows(IllegalArgumentException::class.java) { api.json("devices/$device", "DELETE") }
        assertThrows(IllegalArgumentException::class.java) { api.range(id, -1, 1, 2) }
        assertThrows(IllegalArgumentException::class.java) { api.range(id, 0, 2, 2) }
        assertThrows(IllegalArgumentException::class.java) { api.range(id, 0, 2_097_180, 2_097_181) }
    }
}
