package org.novembervault.app

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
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
private val operations = setOf(
    "FOLDER_CREATE", "FILE_CREATE", "NODE_UPDATE", "NODE_TRASH", "NODE_RESTORE", "NODE_PURGE"
)

private fun JSONObject.text(key: String) = opt(key) as? String
private fun JSONObject.integer(key: String): Long {
    val number = get(key) as Number
    val n = number.toLong()
    require(n in -MAX_SAFE..MAX_SAFE && n.toDouble() == number.toDouble())
    return n
}

private data class LogEvent(val id: String, val ts: Long, val op: String, val payload: JSONObject) {
    val node = requireNotNull(payload.text("node_id"))
    init {
        require(id.isNotEmpty() && ts in -MAX_SAFE..MAX_SAFE && op in operations)
    }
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
    private var clock = 0L
    private var cursor = 0L
    private var segment = 0L
    private var loaded = false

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

    private fun decode(row: JSONObject): LogEvent {
        active()
        val decoder = Base64.getDecoder()
        val nonce = decoder.decode(row.getString("nonce_b64"))
        val cipher = decoder.decode(row.getString("ciphertext_b64"))
        require(nonce.size == 12 && cipher.size in 16..65536)
        val bytes = Crypto.open(key, nonce, cipher)
        val json = try {
            JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        } finally {
            bytes.fill(0)
        }
        val id = requireNotNull(json.text("event_id"))
        require(id == row.text("event_id"))
        return LogEvent(id, json.integer("ts_ms"), requireNotNull(json.text("op")), json.getJSONObject("payload"))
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
        require(rows.length() in 1..PAGE)
        var next = cursor
        val boxes = JSONArray()
        val events = List(rows.length()) { i ->
            val row = rows.getJSONObject(i)
            val event = decode(row)
            if (pulled) {
                val seq = row.integer("seq")
                require(seq > next)
                next = seq
            }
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
        val files = checkNotNull(journal.listFiles()).filter { it.name != "pending" }.sortedBy { it.name.toLong() }
        for (file in files.drop(segment.toInt())) {
            require(file.name == (segment + 1).toString())
            val rows = JSONArray(file.readText())
            accept(rows, rows.getJSONObject(0).has("seq"), replay = true)
        }
        current.items = merge(current.history.values)
        clean(remote = false)
        loaded = true
    }

    private fun pull() {
        load()
        while (true) {
            active()
            val rows = request("events?since=$cursor&limit=$PAGE", "GET", null).getJSONArray("events")
            if (rows.length() > 0) accept(rows, pulled = true)
            if (rows.length() < PAGE) return
        }
    }

    private fun create(op: String, payload: JSONObject): LogEvent {
        clock = maxOf(System.currentTimeMillis(), clock + 1)
        return LogEvent(UUID.randomUUID().toString(), clock, op, payload)
    }

    private fun append(events: List<LogEvent>) {
        val rows = JSONArray(events.map(::encode))
        active()
        request("events", "POST", JSONObject().put("events", rows))
        accept(rows, pulled = false)
    }

    // Tombstones are also the durable retry queue for interrupted cleanup.
    private fun clean(remote: Boolean) {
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
        if (pending.isEmpty()) return
        for (item in current.items.values) {
            item.blob?.let(pending::remove)
            item.thumb?.let(pending::remove)
        }
        for (id in pending) {
            Files.deleteIfExists(File(blobs, id).toPath())
            Files.deleteIfExists(File(blobs, "$id.part").toPath())
        }
        if (remote) for (batch in pending.chunked(PAGE)) {
            active()
            request("blobs/purge", "POST", JSONObject().put("blob_ids", JSONArray(batch)))
            removed.addAll(batch)
        }
    }

    @Synchronized fun sync() {
        pull()
        clean(remote = true)
    }

    @Synchronized fun publish(op: String, payload: JSONObject) {
        load()
        val event = create(op, JSONObject(payload.toString()))
        require(event.node != "root")
        append(listOf(event))
        if (op == "NODE_PURGE") clean(remote = true)
    }

    @Synchronized fun purge(ids: List<String>) {
        pull()
        for (batch in purgeOrder(items, ids).chunked(PAGE)) {
            append(batch.map { item ->
                create("NODE_PURGE", JSONObject().put("node_id", item.id).put("blob_ids", JSONArray(item.blobs())))
            })
        }
        clean(remote = true)
    }
}
