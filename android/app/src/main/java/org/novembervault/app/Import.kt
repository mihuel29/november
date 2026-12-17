package org.novembervault.app

import android.content.ContentResolver
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract.Document
import android.provider.MediaStore.MediaColumns
import android.provider.OpenableColumns
import androidx.core.graphics.scale
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.UUID

/** Blocking IO. A negative progress total means that SAF hasn't supplied a size. */
fun importDocument(
    context: Context, uri: Uri, parent: String, mk: ByteArray,
    api: VaultApi, log: VaultLog, progress: (Long, Long) -> Unit
) {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT)
    val resolver = context.contentResolver
    var name = "Arquivo"
    var size = -1L
    var modified = System.currentTimeMillis()
    resolver.query(uri, null, null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            fun value(column: String): String? = cursor.getColumnIndex(column)
                .takeIf { it >= 0 && !cursor.isNull(it) }?.let { cursor.getString(it) }
            name = value(OpenableColumns.DISPLAY_NAME)?.takeIf { it.isNotBlank() } ?: name
            size = value(OpenableColumns.SIZE)?.toLongOrNull()?.takeIf { it >= 0 } ?: -1L
            val docModified = value(Document.COLUMN_LAST_MODIFIED)?.toLongOrNull()?.takeIf { it > 0 }
            val dateTaken = value(MediaColumns.DATE_TAKEN)?.toLongOrNull()?.takeIf { it > 0 }
            val dateModified = value(MediaColumns.DATE_MODIFIED)?.toLongOrNull()?.takeIf { it > 0 }
                ?.let { if (it < 100_000_000_000L) it * 1000L else it }
            modified = docModified ?: dateTaken ?: dateModified ?: modified
        }
    }
    val mime = resolver.getType(uri)?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
    progress(0, size)
    val input = resolver.openInputStream(uri) ?: throw IOException("Não foi possível abrir o documento")
    val (id, actualSize) = input.use { uploadStream(it, size, mk, api, progress) }
    val payload = JSONObject()
        .put("node_id", UUID.randomUUID().toString())
        .put("parent_id", parent).put("name", name).put("mime", mime)
        .put("plain_size", actualSize).put("blob_id", id).put("media_ts_ms", modified)

    thumbnail(resolver, uri, mime)?.let { jpeg ->
        try {
            val (thumbId, _) = uploadStream(jpeg.inputStream(), jpeg.size.toLong(), mk, api) { _, _ -> }
            payload.put("thumb_blob_id", thumbId)
        } finally {
            jpeg.fill(0)
        }
    }
    log.publish("FILE_CREATE", payload)
}

private fun uploadStream(
    input: InputStream, expected: Long, mk: ByteArray, api: VaultApi,
    progress: (Long, Long) -> Unit
): Pair<String, Long> {
    val id = Crypto.hex(Crypto.random(16))
    val buffer = ByteArray(Crypto.PLAIN)
    val key = Crypto.blobKey(mk, id)
    var chunks = 0L
    var size = 0L
    try {
        var used = 0
        while (true) {
            while (used < buffer.size) {
                val n = input.read(buffer, used, buffer.size - used)
                if (n < 0) break
                if (n == 0) throw IOException("Leitura interrompida")
                used += n
            }
            // One-byte lookahead authenticates even a full final chunk as last.
            // Empty documents still produce one authenticated chunk.
            val next = if (used == buffer.size) input.read() else -1
            val last = next < 0
            size += used
            if (expected >= 0 && (size > expected || (last && size != expected))) {
                throw IOException("Tamanho do documento mudou durante a importação")
            }
            require(chunks <= 0xffff_ffffL) { "Arquivo excede o limite de chunks" }
            val plain = if (used == buffer.size) buffer else buffer.copyOf(used)
            val encrypted = try {
                Crypto.encryptChunk(key, id, chunks, last, plain)
            } finally {
                plain.fill(0)
            }
            api.putChunk(id, chunks, encrypted)
            chunks++
            progress(size, if (last) size else expected)
            if (last) break
            buffer[0] = next.toByte()
            used = 1
        }
    } finally {
        buffer.fill(0)
        key.fill(0)
    }
    val encryptedSize = size + chunks * (Crypto.ENC - Crypto.PLAIN)
    api.json("blobs/$id/commit", "POST", JSONObject().put("chunks", chunks).put("enc_size", encryptedSize))
    return id to size
}

private const val PREVIEW_EDGE = 320

private fun thumbnail(resolver: ContentResolver, uri: Uri, mime: String): ByteArray? {
    try {
        val bitmap = when {
            mime.startsWith("image/") -> sampledImage(resolver, uri)
            mime.startsWith("video/") -> videoFrame(resolver, uri)
            else -> null
        } ?: return null
        try {
            val scale = minOf(1.0, PREVIEW_EDGE.toDouble() / maxOf(bitmap.width, bitmap.height))
            val scaled = bitmap.scale(maxOf(1, (bitmap.width * scale).toInt()),
                maxOf(1, (bitmap.height * scale).toInt()), true)
            try {
                val output = ByteArrayOutputStream()
                if (!scaled.compress(Bitmap.CompressFormat.JPEG, 80, output)) return null
                return if (output.size() in 1..Crypto.PLAIN) output.toByteArray() else null
            } finally {
                if (scaled !== bitmap) scaled.recycle()
            }
        } finally {
            bitmap.recycle()
        }
    } catch (_: IOException) {
        // A provider may not support reopening the original.
        return null
    } catch (_: RuntimeException) {
        // A missing codec or an unseekable video must not prevent the import.
        return null
    }
}

private fun sampledImage(resolver: ContentResolver, uri: Uri): Bitmap? {
    val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
    if (options.outWidth <= 0 || options.outHeight <= 0) return null
    options.inJustDecodeBounds = false
    options.inSampleSize = 1
    val edge = maxOf(options.outWidth, options.outHeight)
    while (edge / options.inSampleSize >= PREVIEW_EDGE * 2) options.inSampleSize *= 2
    return resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
}

private fun videoFrame(resolver: ContentResolver, uri: Uri): Bitmap? {
    val retriever = MediaMetadataRetriever()
    try {
        val asset = resolver.openAssetFileDescriptor(uri, "r") ?: return null
        asset.use {
            if (it.declaredLength < 0) retriever.setDataSource(it.fileDescriptor)
            else retriever.setDataSource(it.fileDescriptor, it.startOffset, it.declaredLength)
        }
        val sync = MediaMetadataRetriever.OPTION_CLOSEST_SYNC
        if (Build.VERSION.SDK_INT >= 27) {
            return retriever.getScaledFrameAtTime(0L, sync, PREVIEW_EDGE, PREVIEW_EDGE)
        }
        // API 26 has no scaled extraction. Avoid allocating an unbounded full frame.
        val width = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull()
        val height = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull()
        if (width == null || height == null || width.toLong() * height !in 1L..8_847_360L) return null
        return retriever.getFrameAtTime(0L, sync)
    } finally {
        retriever.release()
    }
}
