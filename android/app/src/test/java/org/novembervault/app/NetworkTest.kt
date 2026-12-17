package org.novembervault.app

import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException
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
        for (url in listOf(
            origin,
            "https://10.0.0.1",
            "https://172.16.0.1:1",
            "https://172.31.255.254:65535",
            "https://192.168.1.1",
            "https://100.64.0.1",
            "https://100.127.255.254:8443",
            "https://vault.lan",
            "https://box.tailnet.ts.net",
        )) {
            assertEquals(url, Pairing.parse(qr.replace(origin, "$url/")).url)
            assertEquals(url, Pairing.parse(qr, url).url)
        }
    }

    @Test fun deniesOtherCleartextOriginsPublicHostsAndUrlConfusion() {
        for (url in listOf(
            "", "http://192.168.1.10", "http://192.168.1.10:8481", "http://192.168.1.10:8480",
            "http://10.1.2.3:8480", "http://100.64.0.1:8480", "http://vault.lan:8480",
            "$origin@evil.test", "$origin/path", "$origin?secret", "$origin#frag",
            "https://localhost", "https://10.0.0.1@8.8.8.8", "https://8.8.8.8",
            "https://127.0.0.1", "https://[::1]", "https://169.254.1.1", "https://172.15.1.1",
            "https://172.32.1.1", "https://192.169.1.1", "https://100.63.255.255", "https://100.128.0.0",
            "https://010.0.0.1", "https://10.0.0.256",
            "https://10.0.0.1:0", "https://10.0.0.1:65536", "https://10.0.0.1//", "https://10.0.0.1\n"
        )) {
            assertThrows(IllegalArgumentException::class.java) { Pairing.parse(qr.replace(origin, url)) }
            assertThrows(IllegalArgumentException::class.java) { Pairing.parse(qr, url) }
        }
    }

    @Test fun lanDnsFiltersToPrivateAndCgnatIpv4Only() {
        val lanIp = InetAddress.getByAddress("vault.lan", byteArrayOf(192.toByte(), 168.toByte(), 1, 10))
        val cgnatIp = InetAddress.getByAddress("box.ts.net", byteArrayOf(100, 64, 0, 1))
        val pubIp = InetAddress.getByAddress("vault.lan", byteArrayOf(8, 8, 8, 8))
        val loopback = InetAddress.getByAddress("vault.lan", byteArrayOf(127, 0, 0, 1))
        val ipv6 = InetAddress.getByAddress("vault.lan", ByteArray(16).apply { this[15] = 1 })

        val mixed = LanDns(object : Dns {
            override fun lookup(hostname: String) = listOf(pubIp, loopback, ipv6, lanIp, cgnatIp)
        }).lookup("vault.lan")
        assertEquals(listOf(lanIp, cgnatIp), mixed)

        val blocked = LanDns(object : Dns {
            override fun lookup(hostname: String) = listOf(pubIp, loopback, ipv6)
        })
        assertThrows(UnknownHostException::class.java) { blocked.lookup("example.test") }
    }

    @Test fun verifyPairingEventAndApiCheckAndActivate() {
        val b64 = Base64.getEncoder()
        val id = "11223344-5566-4788-99aa-bbccddeeff00"
        val secretName = "pasta-secreta-teste"
        val plain = JSONObject().put("event_id", id).put("ts_ms", 10L).put("op", "FOLDER_CREATE")
            .put("payload", JSONObject().put("node_id", "n1").put("name", secretName))
        val nonce = Crypto.random(12)
        val cipher = Crypto.seal(Crypto.logKey(mk), nonce, plain.toString().toByteArray())
        val validRow = JSONObject().put("seq", 1).put("event_id", id)
            .put("nonce_b64", b64.encodeToString(nonce))
            .put("ciphertext_b64", b64.encodeToString(cipher))

        verifyPairingEvent(validRow, mk)

        val wrongMk = ByteArray(32) { 1 }
        val gcmErr = assertThrows(LogDiagnosticException::class.java) { verifyPairingEvent(validRow, wrongMk) }
        assertTrue(gcmErr.message!!.contains("seq 1"))
        assertTrue(gcmErr.message!!.contains(id))
        assertFalse(gcmErr.message!!.contains(secretName))

        val badSeq = JSONObject(validRow.toString()).put("seq", 0)
        assertThrows(LogDiagnosticException::class.java) { verifyPairingEvent(badSeq, mk) }

        val badId = JSONObject(validRow.toString()).put("event_id", "00000000-0000-4000-8000-000000000000")
        assertThrows(LogDiagnosticException::class.java) { verifyPairingEvent(badId, mk) }

        val rotatedToken = "fedcba9876543210".repeat(4)
        var eventsResponse = JSONObject().put("events", JSONArray().put(validRow))
        val pair = Pairing.parse(qr)
        VaultApi(pair) { chain ->
            val req = chain.request()
            val path = req.url.encodedPath
            val json = when (path) {
                "/api/v1/devices/me" -> JSONObject().put("device_id", device).put("status", "pending")
                "/api/v1/events" -> eventsResponse
                "/api/v1/devices/activate" -> JSONObject().put("device_id", device).put("device_token", rotatedToken)
                else -> error("unexpected $path")
            }
            Response.Builder()
                .request(req)
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .body(json.toString().toResponseBody("application/json".toMediaType()))
                .build()
        }.use { api ->
            assertTrue(api.check())
            eventsResponse = JSONObject().put("events", JSONArray())
            assertFalse(api.check())
            api.activate()
            assertEquals(rotatedToken, pair.token.toString(Charsets.US_ASCII))
            // Re-activating with identical token is rejected.
            assertThrows(ApiException::class.java) { api.activate() }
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
