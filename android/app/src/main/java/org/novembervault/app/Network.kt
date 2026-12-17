package org.novembervault.app

import android.security.NetworkSecurityPolicy
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONException
import org.json.JSONObject
import java.io.Closeable
import java.io.IOException
import java.net.Proxy
import java.util.Base64
import java.util.concurrent.TimeUnit

private const val MAX_CHUNK = 2_097_180
private val devicePattern = Regex("dev_[0-9a-f]{32}")
private val blobPattern = Regex("[0-9a-f]{32}")
private val tokenPattern = Regex("[0-9a-f]{64}")
private val apiPath = Regex("""[a-zA-Z0-9_/-]+(?:\?[a-zA-Z0-9_=&-]+)?""")
private val privateOrigin = Regex("""https?://([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?::([1-9][0-9]{0,4}))?""")

// Check the literal input before any URL parser can normalize aliases, paths or userinfo.
private fun lanOrigin(value: String): String {
    val origin = value.removeSuffix("/")
    val match = requireNotNull(privateOrigin.matchEntire(origin))
    val ip = match.groupValues[1].split('.').map {
        val n = it.toInt()
        require(n <= 255 && n.toString() == it)
        n
    }
    require(ip[0] == 10 || ip[0] == 172 && ip[1] in 16..31 || ip[0] == 192 && ip[1] == 168)
    match.groups[2]?.let { require(it.value.toInt() <= 65535) }
    if (origin.startsWith("http:")) {
        // Only a host explicitly allowed by this build's network security XML.
        require(match.groupValues[2] == "8480")
        require(NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(match.groupValues[1]))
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

class VaultApi(private val pair: Pairing) : Closeable {
    private val base = lanOrigin(pair.url) + "/api/v1/"
    private val client = OkHttpClient.Builder()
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
            // A page can include up to 500 base64-encoded 64 KiB events.
            if (it.code == 204) JSONObject() else JSONObject(it.bytes(48 * 1024 * 1024).toString(Charsets.UTF_8))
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

    fun check() {
        if (json("health").opt("status") != "ok") throw ApiException(0)
        if (json("events?since=0&limit=1").optJSONArray("events") == null) throw ApiException(0)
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
