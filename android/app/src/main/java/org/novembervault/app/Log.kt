package org.novembervault.app

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.security.GeneralSecurityException
import java.util.Base64
import java.util.UUID

data class Item(
    val id: String, val parent: String, val name: String, val folder: Boolean,
    val blob: String? = null, val thumb: String? = null, val mime: String? = null,
    val size: Long = 0, val trashed: Long? = null
)

private const val PAGE = 500
private const val MAX_SAFE = 9007199254740991L
private val blobId = Regex("[0-9a-f]{32}")
private val eventId = Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
private val operations = setOf(
    "FOLDER_CREATE", "FILE_CREATE", "NODE_UPDATE", "NODE_TRASH", "NODE_RESTORE", "NODE_PURGE"
)

private fun JSONObject.text(key: String) = opt(key) as? String
private fun Any?.safeInteger(): Long? {
    if (this !is Number) return null
    val n = toLong()
    return n.takeIf { it in -MAX_SAFE..MAX_SAFE && it.toDouble() == toDouble() }
}

// UI-safe; never attach exceptions that might quote a decrypted payload or credentials.
class LogDiagnosticException(message: String) : IOException(message)

private data class LogEvent(val id: String, val ts: Long, val op: String, val payload: JSONObject) {
    val node = requireNotNull(payload.text("node_id"))
    init {
        require(id.isNotEmpty() && ts in -MAX_SAFE..MAX_SAFE && op in operations)
    }
}

private fun JSONObject.sequenceAfter(previous: Long): Long {
    val seq = opt("seq").safeInteger()
    if (seq == null || seq <= previous) throw LogDiagnosticException("Sequência inválida após $previous.")
    return seq
}

private fun decodeEvent(row: JSONObject, key: ByteArray): LogEvent {
    try {
        val decoder = Base64.getDecoder()
        val nonce = decoder.decode(requireNotNull(row.text("nonce_b64")))
        val cipher = decoder.decode(requireNotNull(row.text("ciphertext_b64")))
        require(nonce.size == 12 && cipher.size in 16..65536)
        val bytes = Crypto.open(key, nonce, cipher)
        val json = try {
            val tokener = JSONTokener(bytes.decodeToString(throwOnInvalidSequence = true))
            JSONObject(tokener).also { require(tokener.nextClean() == '\u0000') }
        } finally {
            bytes.fill(0)
        }
        val id = requireNotNull(json.text("event_id"))
        require(id == row.text("event_id"))
        return LogEvent(id, requireNotNull(json.opt("ts_ms").safeInteger()),
            requireNotNull(json.text("op")), json.getJSONObject("payload"))
    } catch (error: Exception) {
        val reason = if (error is GeneralSecurityException) "Falha de autenticação GCM" else "Evento inválido"
        val seq = row.opt("seq").safeInteger()?.let { "seq $it" } ?: "registro local"
        val id = row.text("event_id")?.takeIf { eventId.matches(it) }?.let { ", $it" }.orEmpty()
        throw LogDiagnosticException("$reason ($seq$id). Confira a chave ou restaure um backup íntegro.")
    }
}

internal fun verifyPairingEvent(row: JSONObject, mk: ByteArray) {
    row.sequenceAfter(0)
    val key = Crypto.logKey(mk)
    try { decodeEvent(row, key) } finally { key.fill(0) }
}

private fun merge(events: Collection<LogEvent>): Map<String, Item> {
    val ordered = events.sortedWith(compareBy(LogEvent::ts, LogEvent::id))
    val items = linkedMapOf<String, Item>()
    // A child can predate its parent on a different device's clock.
    for (event in ordered) {
        val id = event.node
        val p = event.payload
        if (id == "root" || id in items) continue
        val name = p.text("name") ?: continue
        when (event.op) {
            "FOLDER_CREATE" -> items[id] = Item(id, "root", name, true)
            "FILE_CREATE" -> items[id] = Item(
                id, "root", name, false, p.text("blob_id"), p.text("thumb_blob_id"),
                p.text("mime"), (p.opt("plain_size") as? Number)?.toLong() ?: 0L
            )
        }
    }
    fun Item.move(parent: String?): Item {
        var ancestor = parent ?: return this
        while (ancestor != "root") {
            if (ancestor == id) return this
            val folder = items[ancestor] ?: return this
            if (!folder.folder) return this
            ancestor = folder.parent
        }
        return copy(parent = parent)
    }
    val initialized = mutableSetOf<String>()
    for (event in ordered) {
        val id = event.node
        val item = items[id] ?: continue
        val p = event.payload
        when (event.op) {
            "FILE_CREATE", "FOLDER_CREATE" -> if (initialized.add(id)) items[id] = item.move(p.text("parent_id"))
            "NODE_UPDATE" -> items[id] = item.copy(name = p.text("name") ?: item.name).move(p.text("parent_id"))
            "NODE_TRASH" -> items[id] = item.copy(trashed = (p.opt("trashed_at_ms") as? Number)?.toLong() ?: event.ts)
            "NODE_RESTORE" -> items[id] = item.copy(trashed = null)
            "NODE_PURGE" -> items.remove(id)
        }
    }
    // Concurrent children of deleted folders must remain reachable.
    for (entry in items.entries) {
        val item = entry.value
        if (item.parent != "root" && item.parent !in items) entry.setValue(item.copy(parent = "root"))
    }
    return items
}

private fun Item.blobs() = listOfNotNull(blob, thumb).filter { blobId.matches(it) }

private fun purgeOrder(items: Map<String, Item>, roots: List<String>): List<Item> {
    val children = items.values.groupBy { it.parent }
    val visited = mutableSetOf<String>()
    val stack = ArrayDeque<Pair<Item, Boolean>>()
    for (id in roots.distinct()) {
        val item = items[id] ?: continue
        if (item.trashed != null) stack.addLast(item to false)
    }
    // Postorder: a failed batch leaves the unfinished roots in the trash.
    val result = mutableListOf<Item>()
    while (stack.isNotEmpty()) {
        val (item, done) = stack.removeLast()
        if (done) result.add(item)
        else if (visited.add(item.id)) {
            stack.addLast(item to true)
            for (child in children[item.id].orEmpty()) stack.addLast(child to false)
        }
    }
    return result
}

class VaultLog internal constructor(
    dir: File, mk: ByteArray, private val request: (String, String, JSONObject?) -> JSONObject
) {
    constructor(dir: File, api: VaultApi, mk: ByteArray) : this(dir, mk, api::json)

    private val journal = File(dir, "events")
    private val blobs = File(dir, "blobs")
    private val key = Crypto.logKey(mk)
    private val removed = mutableSetOf<String>()
    @Volatile private var clock = 0L
    private var cursor = 0L
    private var segment = 0L
    private var loaded = false
    @Volatile private var needsSync = false
    @Volatile var cleanupPending = false
        private set
    val clockAhead: Boolean get() = clock > System.currentTimeMillis() + 86_400_000L
    val writeBlocked: Boolean get() = needsSync || clock >= MAX_SAFE

    // Detach plaintext immediately on lock, even while a serialized request is in flight.
    private class State {
        val history = linkedMapOf<String, LogEvent>()
        @Volatile var items: Map<String, Item> = emptyMap()
    }
    @Volatile private var state: State? = State()
    val items: Map<String, Item> get() = state?.items.orEmpty()
    private fun active() = checkNotNull(state) { "Cofre trancado" }

    fun close() {
        state = null
        key.fill(0)
    }

    private fun writable() {
        if (needsSync) throw LogDiagnosticException("Histórico incompleto. Sincronize antes de fazer alterações.")
        if (clock >= MAX_SAFE) throw LogDiagnosticException("Limite do relógio do cofre atingido. Somente leitura.")
    }

    private fun encode(event: LogEvent): JSONObject {
        active()
        val bytes = JSONObject().put("event_id", event.id).put("ts_ms", event.ts)
            .put("op", event.op).put("payload", event.payload).toString().toByteArray()
        val nonce = Crypto.random(12)
        val cipher = try { Crypto.seal(key, nonce, bytes) } finally { bytes.fill(0) }
        val encoder = Base64.getEncoder()
        return JSONObject().put("event_id", event.id).put("nonce_b64", encoder.encodeToString(nonce))
            .put("ciphertext_b64", encoder.encodeToString(cipher))
    }

    // Each atomic segment is a page of encrypted envelopes. Only GET pages advance
    // the cursor: other clients may have posted between our last GET and a POST.
    private fun accept(rows: JSONArray, pulled: Boolean, replay: Boolean = false) {
        if (rows.length() !in 1..PAGE) throw LogDiagnosticException("Tamanho de página inválido após $cursor.")
        var next = cursor
        val boxes = JSONArray()
        val events = List(rows.length()) { i ->
            active()
            val row = rows.optJSONObject(i) ?: throw LogDiagnosticException("Registro inválido após $next.")
            if (pulled) next = row.sequenceAfter(next)
            val event = decodeEvent(row, key)
            if (!replay) {
                val box = JSONObject().put("event_id", event.id).put("nonce_b64", row.getString("nonce_b64"))
                    .put("ciphertext_b64", row.getString("ciphertext_b64"))
                if (pulled) box.put("seq", next)
                boxes.put(box)
            }
            event
        }
        val current = active()
        if (!replay) {
            val temp = File(journal, "pending")
            temp.outputStream().use {
                it.write(boxes.toString().toByteArray())
                it.fd.sync()
            }
            active()
            Files.move(temp.toPath(), File(journal, (segment + 1).toString()).toPath(), ATOMIC_MOVE)
        }
        for (event in events) {
            current.history[event.id] = event
            clock = maxOf(clock, event.ts)
        }
        cursor = next
        segment++
        if (!replay) current.items = merge(current.history.values)
    }

    @Synchronized fun load() {
        val current = active()
        if (loaded) return
        check(journal.isDirectory || journal.mkdirs())
        val files = checkNotNull(journal.listFiles()).filter { it.name != "pending" }.sortedBy { it.name.toLongOrNull() }
        try {
            for (file in files.drop(segment.toInt())) {
                if (file.name != (segment + 1).toString()) throw LogDiagnosticException("Falta o segmento local ${segment + 1}.")
                val rows = try { JSONArray(file.readText()) } catch (_: JSONException) {
                    throw LogDiagnosticException("Segmento local ${segment + 1} inválido.")
                }
                accept(rows, rows.optJSONObject(0)?.has("seq") == true, replay = true)
            }
        } catch (error: LogDiagnosticException) {
            needsSync = true
            current.items = merge(current.history.values)
            throw error
        }
        current.items = merge(current.history.values)
        clean()
        loaded = true
    }

    private fun pull() {
        load()
        while (true) {
            active()
            val result = request("events?since=$cursor&limit=$PAGE", "GET", null)
            active()
            val rows = try {
                val page = result.optJSONArray("events") ?: throw LogDiagnosticException("Página inválida após $cursor.")
                if (page.length() > 0) accept(page, pulled = true)
                page
            } catch (error: LogDiagnosticException) {
                needsSync = true
                throw error
            }
            if (rows.length() < PAGE) return
        }
    }

    private fun create(op: String, payload: JSONObject): LogEvent {
        writable()
        val next = maxOf(System.currentTimeMillis(), clock + 1)
        if (next > MAX_SAFE) throw LogDiagnosticException("Relógio inválido. Verifique a data do aparelho.")
        clock = next
        return LogEvent(UUID.randomUUID().toString(), clock, op, payload)
    }

    private fun append(events: List<LogEvent>) {
        val rows = JSONArray(events.map(::encode))
        active()
        val reply = request("events", "POST", JSONObject().put("events", rows))
        active()
        val seqs = reply.optJSONArray("seqs")
        if (seqs == null || seqs.length() != events.size || events.indices.any { (seqs.opt(it).safeInteger() ?: 0L) <= 0 }) {
            needsSync = true
            throw LogDiagnosticException("Confirmação de gravação inválida. Sincronize antes de tentar novamente.")
        }
        accept(rows, pulled = false)
    }

    // Tombstones drive local retries only. Physical deletion on the server belongs to Web.
    private fun clean() {
        val current = active()
        val pending = linkedSetOf<String>()
        for (event in current.history.values) {
            if (event.op != "NODE_PURGE") continue
            val ids = event.payload.optJSONArray("blob_ids") ?: continue
            for (i in 0 until ids.length()) {
                val id = ids.opt(i) as? String ?: continue
                if (blobId.matches(id) && id !in removed) pending.add(id)
            }
        }
        cleanupPending = false
        if (pending.isEmpty()) return
        for (item in current.items.values) {
            item.blob?.let(pending::remove)
            item.thumb?.let(pending::remove)
        }
        for (id in pending) {
            active()
            try {
                Files.deleteIfExists(File(blobs, id).toPath())
                Files.deleteIfExists(File(blobs, "$id.part").toPath())
                removed.add(id)
            } catch (_: IOException) {
                cleanupPending = true
            } catch (_: SecurityException) {
                cleanupPending = true
            }
        }
    }

    @Synchronized fun sync() {
        pull()
        needsSync = false
        clean()
    }

    @Synchronized fun publish(op: String, payload: JSONObject) {
        load()
        val event = create(op, JSONObject(payload.toString()))
        require(event.node != "root")
        append(listOf(event))
        if (op == "NODE_PURGE") clean()
    }

    @Synchronized fun purge(ids: List<String>) {
        writable()
        pull()
        for (batch in purgeOrder(items, ids).chunked(PAGE)) {
            append(batch.map { item ->
                create("NODE_PURGE", JSONObject().put("node_id", item.id).put("blob_ids", JSONArray(item.blobs())))
            })
        }
        clean()
    }
}
