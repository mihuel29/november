package org.novembervault.app

import android.security.NetworkSecurityPolicy
import okhttp3.Call
import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.Base64
import java.util.concurrent.TimeUnit

private const val MAX_CHUNK = 2_097_180
private val devicePattern = Regex("dev_[0-9a-f]{32}")
private val blobPattern = Regex("[0-9a-f]{32}")
private val tokenPattern = Regex("[0-9a-f]{64}")
private val apiPath = Regex("""[a-zA-Z0-9_/-]+(?:\?[a-zA-Z0-9_=&-]+)?""")
private val privateOrigin = Regex("""https?://([a-zA-Z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?""")
private val dnsLabel = Regex("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
private val topLabel = Regex("[a-zA-Z]{1,63}")
private val commitPath = Regex("blobs/[0-9a-f]{32}/commit")

private fun lanAddress(first: Int, second: Int, https: Boolean) =
    first == 10 || first == 172 && second in 16..31 || first == 192 && second == 168 ||
        https && first == 100 && second in 64..127

// Filter the actual socket candidates on every lookup, not a separate preflight lookup.
// TLS still authenticates the original hostname. HTTP only permits RFC1918 literals below.
internal class LanDns(private val resolver: Dns = Dns.SYSTEM) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val allowed = resolver.lookup(hostname).filter {
            val ip = it.address
            ip.size == 4 && lanAddress(ip[0].toInt() and 255, ip[1].toInt() and 255, https = true)
        }
        if (allowed.isEmpty()) throw UnknownHostException("Nenhum endereço LAN permitido.")
        return allowed
    }
}

// Check the literal input before any URL parser can normalize aliases, paths or userinfo.
private fun lanOrigin(value: String): String {
    val origin = value.removeSuffix("/")
    val match = requireNotNull(privateOrigin.matchEntire(origin))
    val host = match.groupValues[1]
    val labels = host.split('.')
    val https = origin.startsWith("https:")
    if (topLabel.matches(labels.last())) {
        require(https && labels.size >= 2 && labels.all { dnsLabel.matches(it) })
    } else {
        require(labels.size == 4)
        val ip = labels.map {
            val n = it.toInt()
            require(n in 0..255 && n.toString() == it)
            n
        }
        require(lanAddress(ip[0], ip[1], https))
    }
    match.groups[2]?.let { require(it.value.toInt() <= 65535) }
    if (!https) {
        // Only a host explicitly allowed by this build's network security XML.
        require(match.groupValues[2] == "8480")
        require(NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host))
    }
    return origin
}

class Pairing(val url: String, val deviceId: String, val token: ByteArray, val mk: ByteArray) {
    fun clear() {
        token.fill(0)
        mk.fill(0)
    }

    companion object {
        // Android's JSONObject alone accepts comments, duplicate keys and trailing data.
        // The Web QR has exactly five flat fields and only literal ASCII values.
        private const val FIELD = """"[a-z0-9_]+"\s*:\s*(?:1|"[a-zA-Z0-9_./:+=-]*")"""
        private val qr = Regex("""\s*\{\s*$FIELD(?:\s*,\s*$FIELD){4}\s*\}\s*""")

        fun parse(raw: String, overrideUrl: String? = null): Pairing {
            try {
                require(raw.length <= 2048 && qr.matches(raw))
                val obj = JSONObject(raw)
                require(obj.get("v") == 1)
                val lan = obj.get("lan_url") as String
                val url = lanOrigin(overrideUrl ?: lan)
                val id = obj.get("device_id") as String
                val token = obj.get("device_token") as String
                val key = obj.get("mk_b64") as String
                require(devicePattern.matches(id) && tokenPattern.matches(token))
                val mk = Base64.getDecoder().decode(key)
                if (mk.size != 32 || Base64.getEncoder().encodeToString(mk) != key) {
                    mk.fill(0)
                    throw IllegalArgumentException()
                }
                return Pairing(url, id, token.toByteArray(Charsets.US_ASCII), mk)
            } catch (_: Exception) {
                // JSON and decoding exceptions may contain the entire QR payload.
                throw IllegalArgumentException("QR ou endereço LAN inválido.")
            }
        }
    }
}

class ApiException(val status: Int) : IOException(
    if (status == 0) "Falha de conexão ou resposta inválida." else "Falha na API (HTTP $status)."
)

class VaultApi internal constructor(private val pair: Pairing, interceptor: Interceptor? = null) : Closeable {
    private val base = lanOrigin(pair.url) + "/api/v1/"
    private val client = OkHttpClient.Builder()
        .dns(LanDns())
        .apply { if (interceptor != null) addInterceptor(interceptor) }
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .cache(null)
        .callTimeout(60, TimeUnit.SECONDS)
        .build()
    private val active = mutableSetOf<Call>()
    private var closed = false

    private fun request(path: String): Request.Builder {
        require(apiPath.matches(path) && !path.startsWith('/'))
        val token = pair.token.toString(Charsets.US_ASCII)
        if (!tokenPattern.matches(token)) throw ApiException(0)
        return Request.Builder().url(base + path)
            .header("Authorization", "Bearer $token")
            .header("Cache-Control", "no-store")
            .header("Accept-Encoding", "identity")
    }

    private fun <T> execute(builder: Request.Builder, read: (Response) -> T): T {
        val call = client.newCall(builder.build())
        synchronized(active) {
            if (closed) throw ApiException(0)
            active.add(call)
        }
        try {
            return call.execute().use {
                if (!it.isSuccessful) throw ApiException(it.code)
                read(it)
            }
        } catch (e: ApiException) {
            throw e
        } catch (_: IOException) {
            throw ApiException(0)
        } catch (_: JSONException) {
            throw ApiException(0)
        } finally {
            synchronized(active) { active.remove(call) }
        }
    }

    private fun Response.bytes(limit: Int): ByteArray {
        val body = body ?: throw ApiException(0)
        if (body.contentLength() > limit) throw ApiException(0)
        val source = body.source()
        if (source.request(limit + 1L)) throw ApiException(0)
        return source.readByteArray()
    }

    fun json(path: String, method: String = "GET", body: JSONObject? = null): JSONObject {
        require(method == "GET" || method == "POST" || method == "PUT")
        val payload = body?.toString()?.toRequestBody("application/json".toMediaType())
        return execute(request(path).method(method, payload)) {
            if (method == "POST" && commitPath.matches(path)) {
                if (it.code != 204) throw ApiException(0)
                return@execute JSONObject()
            }
            if (it.code != 200) throw ApiException(0)
            // A full page can include up to 500 base64-encoded 64 KiB events.
            val limit = if (path.startsWith("events?") && path != "events?since=0&limit=1") 48 * 1024 * 1024 else 128 * 1024
            val bytes = it.bytes(limit)
            val tokener = try {
                JSONTokener(bytes.decodeToString(throwOnInvalidSequence = true))
            } finally {
                bytes.fill(0)
            }
            val result = JSONObject(tokener)
            if (tokener.nextClean() != '\u0000') throw ApiException(0)
            result
        }
    }

    fun putChunk(id: String, index: Long, bytes: ByteArray) {
        require(blobPattern.matches(id) && index in 0L..0xffff_ffffL && bytes.size in 28..MAX_CHUNK)
        val body = bytes.toRequestBody("application/octet-stream".toMediaType())
        execute(request("blobs/$id/chunks/$index").put(body)) {
            if (it.code != 204) throw ApiException(0)
        }
    }

    fun range(id: String, start: Long, end: Long, total: Long): ByteArray {
        require(blobPattern.matches(id) && start >= 0 && end >= start && end < total && end - start < MAX_CHUNK)
        val size = (end - start + 1).toInt()
        return execute(request("blobs/$id").header("Range", "bytes=$start-$end")) {
            if (it.code != 206 || it.headers("Content-Range") != listOf("bytes $start-$end/$total")) {
                throw ApiException(0)
            }
            it.bytes(size).also { data -> if (data.size != size) throw ApiException(0) }
        }
    }

    fun thumb(id: String): ByteArray {
        require(blobPattern.matches(id))
        return execute(request("blobs/$id")) {
            if (it.code != 200) throw ApiException(0)
            it.bytes(MAX_CHUNK).also { data -> if (data.size < 28) throw ApiException(0) }
        }
    }

    /** True only if an existing event authenticated the MK. An empty vault has no proof. */
    fun check(): Boolean {
        val me = json("devices/me")
        if (me.opt("device_id") != pair.deviceId || me.opt("status") != "pending") throw ApiException(0)
        val events = json("events?since=0&limit=1").optJSONArray("events") ?: throw ApiException(0)
        if (events.length() == 0) return false
        if (events.length() != 1) throw ApiException(0)
        verifyPairingEvent(events.optJSONObject(0) ?: throw ApiException(0), pair.mk)
        return true
    }

    /** The one-time invite must never be persisted as the device's credential. */
    fun activate() {
        val reply = json("devices/activate", "POST", JSONObject())
        val token = reply.opt("device_token") as? String ?: throw ApiException(0)
        if (reply.opt("device_id") != pair.deviceId || !tokenPattern.matches(token)) throw ApiException(0)
        val replacement = token.toByteArray(Charsets.US_ASCII)
        try {
            synchronized(active) {
                if (closed || replacement.contentEquals(pair.token)) throw ApiException(0)
                replacement.copyInto(pair.token)
            }
        } finally {
            replacement.fill(0)
        }
    }

    fun revoke() {
        require(devicePattern.matches(pair.deviceId))
        execute(request("devices/${pair.deviceId}").delete()) {
            if (it.code != 204) throw ApiException(0)
        }
    }

    override fun close() {
        // Keep calls registered through body reads, even after execute() has returned headers.
        val calls = synchronized(active) {
            closed = true
            active.toList()
        }
        calls.forEach { it.cancel() }
        client.connectionPool.evictAll()
    }
}
