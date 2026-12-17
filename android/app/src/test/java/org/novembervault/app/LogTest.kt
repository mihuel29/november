package org.novembervault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.Base64

class LogTest {
    @get:Rule val temp = TemporaryFolder()
    private val mk = ByteArray(32) { it.toByte() }
    private val rows = mutableListOf<JSONObject>()
    private val cursors = mutableListOf<Long>()
    private val purges = mutableListOf<List<String>>()
    private var failPost = false
    private var failPurge = false

    private fun log(dir: File = temp.root) = VaultLog(dir, mk) { path, method, body ->
        when {
            path == "blobs/purge" -> {
                assertEquals("POST", method)
                val ids = body!!.getJSONArray("blob_ids")
                purges.add(List(ids.length()) { ids.getString(it) })
                if (failPurge) throw IOException()
                JSONObject()
            }
            path == "events" -> {
                assertEquals("POST", method)
                if (failPost) throw IOException()
                val boxes = body!!.getJSONArray("events")
                val seqs = JSONArray()
                for (i in 0 until boxes.length()) {
                    val row = JSONObject(boxes.getJSONObject(i).toString())
                    assertEquals(setOf("event_id", "nonce_b64", "ciphertext_b64"), row.keys().asSequence().toSet())
                    val seq = (rows.size + 1) * 2
                    rows.add(row.put("seq", seq))
                    seqs.put(seq)
                }
                JSONObject().put("seqs", seqs)
            }
            else -> {
                assertEquals("GET", method)
                val since = path.substringAfter("since=").substringBefore('&').toLong()
                assertEquals("events?since=$since&limit=500", path)
                cursors.add(since)
                JSONObject().put("events", JSONArray(rows.filter { it.getLong("seq") > since }.take(500)))
            }
        }
    }

    private fun event(id: String, ts: Long, op: String, node: String, vararg fields: Pair<String, Any>) {
        val p = JSONObject().put("node_id", node)
        for ((k, v) in fields) p.put(k, v)
        val plain = JSONObject().put("event_id", id).put("ts_ms", ts).put("op", op).put("payload", p)
        val nonce = Crypto.random(12)
        val cipher = Crypto.seal(Crypto.logKey(mk), nonce, plain.toString().toByteArray())
        val b64 = Base64.getEncoder()
        rows.add(JSONObject().put("seq", (rows.size + 1) * 2).put("event_id", id)
            .put("nonce_b64", b64.encodeToString(nonce)).put("ciphertext_b64", b64.encodeToString(cipher)))
    }

    private fun folder(id: String, parent: String = "root") =
        event(id, 1, "FOLDER_CREATE", id, "parent_id" to parent, "name" to "mesmo")

    @Test fun lwwCyclesTrashAndRestoreIgnoreArrivalOrder() {
        folder("a")
        folder("b")
        event("d", 2, "NODE_UPDATE", "b", "parent_id" to "a")
        event("c", 2, "NODE_UPDATE", "a", "parent_id" to "b")
        event("f", 3, "NODE_UPDATE", "a", "name" to "depois")
        event("e", 3, "NODE_UPDATE", "a", "name" to "antes")
        event("h", 4, "NODE_RESTORE", "a")
        event("g", 4, "NODE_TRASH", "a")
        event("i", 5, "NODE_TRASH", "b", "trashed_at_ms" to 123L)
        val first = log(temp.newFolder()).apply { sync() }.items
        assertEquals(2, first.size)
        assertEquals("depois", first.getValue("a").name)
        assertEquals("b", first.getValue("a").parent)
        assertNull(first.getValue("a").trashed)
        assertEquals("root", first.getValue("b").parent)
        assertEquals(123L, first.getValue("b").trashed)
        rows.reverse()
        rows.forEachIndexed { i, row -> row.put("seq", i + 1) }
        assertEquals(first, log(temp.newFolder()).apply { sync() }.items)
    }

    @Test fun concurrentChildrenSurviveButPurgedParentsDoNot() {
        folder("a", "b")
        folder("b")
        event("x", 2, "NODE_PURGE", "b")
        event("y", 3, "NODE_RESTORE", "b")
        val result = log().apply { sync() }.items
        assertEquals(setOf("a"), result.keys)
        assertEquals("root", result.getValue("a").parent)
    }

    @Test fun failedPostDoesNotCommitAndSuccessfulPostDoesNotSkipConcurrentRows() {
        val log = log()
        val payload = JSONObject().put("node_id", "local").put("name", "nome secreto")
        failPost = true
        assertThrows(IOException::class.java) { log.publish("FOLDER_CREATE", payload) }
        assertTrue(log.items.isEmpty())
        failPost = false
        folder("remote")
        log.publish("FOLDER_CREATE", payload)
        log.close()
        assertTrue(log.items.isEmpty())
        assertThrows(IllegalStateException::class.java) { log.sync() }
        val journal = File(temp.root, "events")
        assertFalse(journal.listFiles()!!.single().readText().contains("nome secreto"))
        File(journal, "pending").writeText("[")
        val offline = log().apply { load() }
        assertEquals("nome secreto", offline.items.getValue("local").name)
        assertTrue(cursors.isEmpty())
        offline.sync()
        assertEquals(listOf(0L), cursors)
        assertEquals(setOf("local", "remote"), offline.items.keys)
    }

    @Test fun lockDuringRequestDiscardsResponse() {
        folder("x")
        lateinit var log: VaultLog
        log = VaultLog(temp.root, mk) { _, _, _ ->
            log.close()
            JSONObject().put("events", JSONArray(rows))
        }
        assertThrows(IllegalStateException::class.java) { log.sync() }
        assertTrue(log.items.isEmpty())
        assertTrue(File(temp.root, "events").listFiles()!!.isEmpty())
    }

    @Test fun invalidEnvelopeRejectsWholePageAndCursorResumesAcrossRestart() {
        repeat(501) { folder(it.toString()) }
        val log = log()
        rows[1].put("event_id", "wrong")
        val err = assertThrows(LogDiagnosticException::class.java) { log.sync() }
        assertTrue(err.message!!.contains("seq 4"))
        assertFalse(err.message!!.contains("mesmo"))
        assertTrue(log.items.isEmpty())
        rows[1].put("event_id", "1")
        log.sync()
        assertEquals(501, log.items.size)
        log.close()
        log().sync()
        assertEquals(listOf(0L, 0L, 1000L, 1002L), cursors)
    }

    @Test fun recursivePurgeCleansLocalMirrorAndProtectsLiveReferencesAndPaths() {
        val blob = "a".repeat(32)
        val thumb = "b".repeat(32)
        val shared = "c".repeat(32)
        val dir = temp.newFolder("blobs")
        val sentinel = temp.newFile("sentinel")
        val files = listOf(blob, thumb, "$blob.part", "$thumb.part").map { File(dir, it).apply { createNewFile() } }
        val keep = File(dir, shared).apply { createNewFile() }
        folder("dir")
        folder("sub", "dir")
        event("file", 2, "FILE_CREATE", "f", "name" to "foto", "parent_id" to "sub",
            "blob_id" to blob, "thumb_blob_id" to thumb)
        event("keep", 2, "FILE_CREATE", "keep", "name" to "foto", "blob_id" to shared)
        event("past", 3, "NODE_PURGE", "old", "blob_ids" to JSONArray(listOf(shared, "../sentinel")))
        event("trash", 4, "NODE_TRASH", "dir")
        val log = log()
        log.purge(listOf("dir", "keep"))
        assertEquals(setOf("keep"), log.items.keys)
        assertTrue(files.none { it.exists() })
        assertTrue(sentinel.exists() && keep.exists())
        assertTrue(purges.isEmpty())
        log.close()
        val reloaded = log()
        reloaded.sync()
        assertEquals(setOf("keep"), reloaded.items.keys)
        assertTrue(purges.isEmpty())
        assertEquals(9, rows.size)
    }

    @Test fun invalidAckBlocksWritesUntilSyncAndClockGuardsWork() {
        val badAckLog = VaultLog(temp.newFolder(), mk) { path, method, _ ->
            if (method == "POST" && path == "events") JSONObject().put("seqs", JSONArray())
            else JSONObject().put("events", JSONArray())
        }
        assertThrows(LogDiagnosticException::class.java) {
            badAckLog.publish("FOLDER_CREATE", JSONObject().put("node_id", "f1").put("name", "ok"))
        }
        assertTrue(badAckLog.writeBlocked)
        assertThrows(LogDiagnosticException::class.java) {
            badAckLog.publish("FOLDER_CREATE", JSONObject().put("node_id", "f2").put("name", "ok2"))
        }
        badAckLog.sync()
        assertFalse(badAckLog.writeBlocked)

        event("ahead", System.currentTimeMillis() + 2 * 86_400_000L, "FOLDER_CREATE", "a1", "name" to "futuro")
        val aheadLog = log(temp.newFolder()).apply { sync() }
        assertTrue(aheadLog.clockAhead)
        assertFalse(aheadLog.writeBlocked)

        event("max", 9007199254740991L, "FOLDER_CREATE", "m1", "name" to "teto")
        val maxLog = log(temp.newFolder()).apply { sync() }
        assertTrue(maxLog.writeBlocked)
        assertThrows(LogDiagnosticException::class.java) {
            maxLog.publish("FOLDER_CREATE", JSONObject().put("node_id", "m2").put("name", "x"))
        }
    }
}
