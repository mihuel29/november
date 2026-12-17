package org.novembervault.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.drawable.BitmapDrawable
import androidx.exifinterface.media.ExifInterface
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.BackHandler
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import coil.ImageLoader
import coil.memory.MemoryCache
import coil.request.CachePolicy
import coil.request.ImageRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.GeneralSecurityException

private val mediaId = Regex("[0-9a-f]{32}")

class VaultMedia(context: Context, dir: File, private val api: VaultApi, mk: ByteArray) : Closeable {
    private val app = context.applicationContext
    private val blobs = File(dir, "blobs")
    private val master = mk.copyOf()
    private val readers = mutableSetOf<ChunkReader>()
    private val players = mutableSetOf<() -> Unit>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val loader = ImageLoader.Builder(app).diskCache(null).build()
    private val permits = Semaphore(3)
    @Volatile private var closed = false

    private fun active() {
        if (closed || Thread.currentThread().isInterrupted) throw IOException("Cofre trancado")
    }

    private fun file(id: String): File {
        active()
        if (!mediaId.matches(id)) throw IOException("Identificador inválido")
        return File(blobs, id)
    }

    private fun decrypt(id: String, index: Long, last: Boolean, bytes: ByteArray): ByteArray {
        val key = synchronized(readers) {
            active()
            Crypto.blobKey(master, id)
        }
        try {
            val plain = Crypto.decryptChunk(key, id, index, last, bytes)
            if (closed || plain.size != bytes.size - (Crypto.ENC - Crypto.PLAIN)) {
                plain.fill(0)
                throw IOException("Chunk indisponível")
            }
            return plain
        } catch (e: GeneralSecurityException) {
            throw IOException("Falha de autenticação", e)
        } finally {
            key.fill(0)
        }
    }

    // Only mirror can persist a record, and only after its tag has been checked.
    // Open before releasing the session guard: a wiped directory cannot be recreated later.
    private fun persist(target: File, start: Long, bytes: ByteArray, last: Boolean) {
        synchronized(readers) {
            active()
            blobs.mkdirs()
            RandomAccessFile(target, "rw")
        }.use {
            active()
            it.seek(start)
            it.write(bytes)
            if (last) it.setLength(start + bytes.size)
        }
    }

    private fun chunk(id: String, layout: ChunkLayout?, index: Long, save: Boolean): ByteArray {
        val target = file(id)
        val range = layout?.range(index)
        val start = range?.first ?: 0L
        val last = layout == null || index == layout.count - 1
        val length = target.length()
        val stop = range?.last?.plus(1) ?: length
        if (length >= stop && (!last || length == stop) &&
            stop - start in (Crypto.ENC - Crypto.PLAIN).toLong()..Crypto.ENC.toLong()) {
            try {
                val local = ByteArray((stop - start).toInt())
                RandomAccessFile(target, "r").use { it.seek(start); it.readFully(local) }
                return decrypt(id, index, last, local)
            } catch (_: IOException) {
                // Incomplete write or damaged local record: require a fresh authenticated copy.
                active()
            }
        }
        active()
        val remote = if (layout == null) api.thumb(id) else api.range(id, start, stop - 1, layout.total)
        val plain = decrypt(id, index, last, remote)
        try {
            if (save) persist(target, start, remote, last)
            return plain
        } catch (e: Exception) {
            plain.fill(0)
            throw e
        }
    }

    fun mirror(items: List<Item>, progress: (Int, Int) -> Unit) {
        active()
        val files = items.filter { !it.folder && it.blob != null }
        progress(0, files.size)
        files.forEachIndexed { n, item ->
            val id = requireNotNull(item.blob)
            val layout = ChunkLayout(item.size, Crypto.PLAIN, Crypto.ENC)
            // Completed records are checked again on consumption. On resume authenticate
            // the prefix, then append only missing records (including a short final one).
            if (file(id).length() != layout.total) {
                for (i in 0 until layout.count) chunk(id, layout, i, save = true).fill(0)
            }
            item.thumb?.let { chunk(it, null, 0, save = true).fill(0) }
            active()
            progress(n + 1, files.size)
        }
    }

    internal fun reader(item: Item): ChunkReader {
        val id = item.blob ?: throw IOException("Sem arquivo")
        val layout = ChunkLayout(item.size, Crypto.PLAIN, Crypto.ENC)
        return synchronized(readers) {
            active()
            ChunkReader(item.size, Crypto.PLAIN, { synchronized(readers) { readers.remove(it) } }) {
                chunk(id, layout, it, save = false)
            }.also { readers.add(it) }
        }
    }

    fun export(item: Item, out: OutputStream) {
        val id = requireNotNull(item.blob)
        val layout = ChunkLayout(item.size, Crypto.PLAIN, Crypto.ENC)
        for (i in 0 until layout.count) {
            val bytes = chunk(id, layout, i, save = false)
            try {
                active()
                out.write(bytes)
            } finally {
                bytes.fill(0)
            }
        }
    }

    internal suspend fun thumbnail(id: String): Bitmap? = permits.withPermit {
        active()
        val key = MemoryCache.Key(id)
        loader.memoryCache?.get(key)?.bitmap?.let { return@withPermit it }
        val bytes = chunk(id, null, 0, save = false)
        try {
            val request = ImageRequest.Builder(app).data(bytes).size(384, 384)
                .diskCachePolicy(CachePolicy.DISABLED).memoryCachePolicy(CachePolicy.DISABLED)
                .networkCachePolicy(CachePolicy.DISABLED).build()
            val bitmap = (loader.execute(request).drawable as? BitmapDrawable)?.bitmap
            synchronized(readers) {
                active()
                if (bitmap != null) loader.memoryCache?.set(key, MemoryCache.Value(bitmap))
            }
            bitmap
        } finally {
            bytes.fill(0)
        }
    }

    internal fun registerPlayer(stop: () -> Unit): () -> Unit {
        val stopNow = synchronized(readers) {
            if (closed) true else {
                players.add(stop)
                false
            }
        }
        if (stopNow) {
            if (Looper.myLooper() == Looper.getMainLooper()) stop() else mainHandler.post(stop)
            return {}
        }
        return { synchronized(readers) { players.remove(stop) } }
    }

    override fun close() {
        val (open, activePlayers) = synchronized(readers) {
            if (closed) return
            closed = true
            master.fill(0)
            readers.toList() to players.toList().also { players.clear() }
        }
        open.forEach { it.close() }
        if (activePlayers.isNotEmpty()) {
            val halt = Runnable { activePlayers.forEach { runCatching { it() } } }
            if (Looper.myLooper() == Looper.getMainLooper()) halt.run() else mainHandler.post(halt)
        }
        loader.memoryCache?.clear()
        loader.shutdown()
        api.close()
    }
}

@UnstableApi
class VaultChunkDataSource(private val media: VaultMedia, private val item: Item) : BaseDataSource(false) {
    private var input: ChunkReader? = null
    private var uri: Uri? = null

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        val stream = media.reader(item)
        val remaining = try {
            stream.seek(dataSpec.position, dataSpec.length)
        } catch (e: IOException) {
            stream.close()
            throw e
        }
        input = stream
        uri = dataSpec.uri
        transferStarted(dataSpec)
        return remaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        val n = input?.read(buffer, offset, length) ?: throw IOException("Fonte fechada")
        if (n > 0) bytesTransferred(n)
        return n
    }

    override fun getUri(): Uri? = uri

    override fun close() {
        val stream = input ?: return
        input = null
        uri = null
        stream.close()
        transferEnded()
    }
}

@Composable
fun Thumb(media: VaultMedia, item: Item, modifier: Modifier) {
    val id = item.thumb
    key(media, id) {
        val bitmap by produceState<Bitmap?>(null) {
            if (id != null) {
                value = try {
                    withContext(Dispatchers.IO) { media.thumbnail(id) }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) { null }
            }
        }
        Box(modifier, contentAlignment = Alignment.Center) {
            val preview = bitmap
            if (preview != null) {
                Image(preview.asImageBitmap(), null, Modifier.fillMaxSize(), contentScale = ContentScale.Crop)
            } else {
                Text(if (item.folder) "Pasta" else item.mime?.substringBefore('/') ?: "Arquivo",
                    style = MaterialTheme.typography.labelSmall, maxLines = 1)
            }
        }
    }
}

@Composable
fun Viewer(media: VaultMedia, item: Item, onClose: () -> Unit) {
    BackHandler(onBack = onClose)
    // Remain inside the secure activity window, not a separate dialog window.
    key(media, item.blob) {
        Box(Modifier.fillMaxSize().background(Color.Black).clickable { }, contentAlignment = Alignment.Center) {
            when (item.mime?.substringBefore('/')) {
                "video", "audio" -> PlayerContent(media, item)
                "image" -> PhotoContent(media, item)
                else -> Text("Sem pré-visualização para este formato", color = Color.White)
            }
            Button(onClick = onClose, modifier = Modifier.align(Alignment.TopStart).statusBarsPadding().padding(12.dp)) {
                Text("Fechar")
            }
        }
    }
}

@androidx.annotation.OptIn(UnstableApi::class)
@Composable
private fun PlayerContent(media: VaultMedia, item: Item) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var failed by remember { mutableStateOf(false) }
    val exo = remember { ExoPlayer.Builder(context).build() }
    DisposableEffect(media, exo, lifecycle) {
        val factory = DataSource.Factory { VaultChunkDataSource(media, item) }
        val source = ProgressiveMediaSource.Factory(factory)
            .createMediaSource(MediaItem.fromUri("vault://local/media"))
        exo.addListener(object : Player.Listener {
            override fun onPlayerError(error: PlaybackException) { failed = true }
        })
        var released = false
        var stopped = false
        val stopPlayer = {
            stopped = true
            if (!released) {
                exo.playWhenReady = false
                exo.stop()
                exo.clearMediaItems()
            }
        }
        val unregister = media.registerPlayer(stopPlayer)
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) stopPlayer()
        }
        lifecycle.addObserver(observer)
        if (!stopped) {
            exo.setMediaSource(source)
            exo.prepare()
            exo.playWhenReady = true
        }
        onDispose {
            released = true
            lifecycle.removeObserver(observer)
            unregister()
            exo.release()
        }
    }
    AndroidView(
        factory = { PlayerView(it).apply { useController = true; player = exo } },
        modifier = Modifier.fillMaxSize().navigationBarsPadding(),
        onReset = null,
        onRelease = { it.player = null },
    )
    if (failed) Text("Não foi possível reproduzir a mídia", color = Color.White)
}

private data class Photo(val bitmap: Bitmap, val orientation: Int)

private fun decodePhoto(media: VaultMedia, item: Item): Photo = media.reader(item).use { input ->
    val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeStream(input, null, options)
    if (options.outHeight <= 0 || options.outWidth <= 0) throw IOException("Imagem inválida")
    val orientation = if (options.outMimeType == "image/jpeg") {
        input.seek(0)
        try {
            ExifInterface(input).getAttributeInt(ExifInterface.TAG_ORIENTATION, 1)
        } catch (_: IOException) { 1 }
    } else 1
    options.inJustDecodeBounds = false
    options.inSampleSize = 1
    while (maxOf(options.outHeight, options.outWidth) / options.inSampleSize > 3072) {
        options.inSampleSize *= 2
    }
    input.seek(0)
    val bitmap = BitmapFactory.decodeStream(input, null, options) ?: throw IOException("Imagem inválida")
    Photo(bitmap, orientation)
}

@Composable
private fun PhotoContent(media: VaultMedia, item: Item) {
    var failed by remember { mutableStateOf(false) }
    val photo by produceState<Photo?>(null) {
        try {
            value = withContext(Dispatchers.IO) { decodePhoto(media, item) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) { failed = true }
    }
    val current = photo
    if (failed) Text("Não foi possível abrir a imagem", color = Color.White)
    else if (current == null) CircularProgressIndicator()
    else {
        var zoom by remember { mutableFloatStateOf(1f) }
        var pan by remember { mutableStateOf(Offset.Zero) }
        val orientation = current.orientation
        Image(current.bitmap.asImageBitmap(), item.name,
            modifier = Modifier.fillMaxSize().pointerInput(Unit) {
                detectTransformGestures { _, delta, factor, _ ->
                    zoom = (zoom * factor).coerceIn(1f, 8f)
                    val limitX = size.width * (zoom - 1) / 2
                    val limitY = size.height * (zoom - 1) / 2
                    pan = Offset((pan.x + delta.x).coerceIn(-limitX, limitX),
                        (pan.y + delta.y).coerceIn(-limitY, limitY))
                }
            }.graphicsLayer {
                translationX = pan.x
                translationY = pan.y
                val image = current.bitmap
                val fit = minOf(size.width / image.width, size.height / image.height)
                val rotated = minOf(size.width / image.height, size.height / image.width)
                val scale = zoom * if (orientation in 5..8 && fit > 0) rotated / fit else 1f
                scaleX = if (orientation in listOf(2, 4, 5, 7)) -scale else scale
                scaleY = scale
                rotationZ = when (orientation) {
                    3, 4 -> 180f
                    6, 7 -> 90f
                    5, 8 -> -90f
                    else -> 0f
                }
            }, contentScale = ContentScale.Fit)
    }
}
