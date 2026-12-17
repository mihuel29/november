package org.novembervault.app

import android.content.*
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// Ownership changes on the UI thread. A replacement Activity must first lock
// the previous owner, then wait off-thread for any old journal writer to exit.
internal class VaultSessions {
    private var owner: (() -> Unit)? = null
    private var wiping = false
    private val writer = Mutex()

    fun claim(lock: () -> Unit): Boolean {
        if (wiping) return false
        if (owner !== lock) owner?.invoke()
        owner = lock
        return true
    }

    fun release(lock: () -> Unit) {
        if (owner === lock) owner = null
    }

    fun beginWipe(lock: () -> Unit): Boolean {
        if (wiping || owner !== lock) return false
        wiping = true
        lock()
        return true
    }

    fun endWipe() { wiping = false }

    suspend fun <T> write(task: () -> T): T = withContext(Dispatchers.IO) {
        writer.withLock {
            ensureActive()
            task()
        }
    }

    suspend fun activateAndStore(
        active: () -> Boolean, activate: () -> Unit, store: () -> Unit, revoke: () -> Unit
    ) {
        // Record each completed side effect before dispatching back to the UI:
        // cancellation can drop a successful withContext return value.
        var activated = false
        var stored = false
        try {
            withContext(Dispatchers.IO) {
                check(active())
                activate()
                activated = true
            }
            write {
                check(active())
                store()
                stored = true
            }
        } finally {
            if (activated && !stored) withContext(NonCancellable + Dispatchers.IO) {
                runCatching { revoke() }
            }
        }
    }
}

private val sessions = VaultSessions()

private class Session(context: Context, security: Security, val pair: Pairing) {
    val api = VaultApi(pair)
    val log = VaultLog(security.dir, api, pair.mk)
    val media = VaultMedia(context.applicationContext, security.dir, api, pair.mk)
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    var items by mutableStateOf<Map<String,Item>>(emptyMap())
    var busy by mutableStateOf(false)
    var status by mutableStateOf("")
    var viewing by mutableStateOf<Item?>(null)
    var settings by mutableStateOf(false)
    var folder by mutableStateOf("root")
    var trash by mutableStateOf(false)

    fun close() {
        scope.cancel()
        pair.clear()
        api.close()
        media.close()
        log.close()
        items = emptyMap()
        viewing = null
    }
}

class MainActivity : FragmentActivity() {
    private lateinit var security: Security
    private var session by mutableStateOf<Session?>(null)
    private var paired by mutableStateOf(false)
    private var error by mutableStateOf("")
    private var working by mutableStateOf(false)
    private var minutes by mutableIntStateOf(15)
    private var pendingPair by mutableStateOf<Pairing?>(null)
    private var emptyVault by mutableStateOf(false)
    private var lastActivity = 0L
    @Volatile private var attempt = 0
    private val lockSession: () -> Unit = { lock() }
    private var targetParent: String? = null
    private var targetExport: String? = null
    private var incoming = emptyList<Uri>()
    private var outgoing: Uri? = null
    private var deleting = false
    private var picking = false
    private var checkingQr: VaultApi? = null
    private var awaitingCredential = false
    private var gateEpoch by mutableIntStateOf(0)
    private val mediaPicker = registerForActivityResult(ActivityResultContracts.PickMultipleVisualMedia()) {
        onPickedDocuments(it)
    }
    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
        onPickedDocuments(it)
    }
    private val destination = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (!picking || targetExport == null) return@registerForActivityResult
        picking = false
        if (expired()) {
            lock()
            return@registerForActivityResult
        }
        lastActivity = SystemClock.elapsedRealtime()
        if (uri == null) {
            targetExport = null
            return@registerForActivityResult
        }
        outgoing = uri
        session?.let(::processSelection)
    }
    private val screen = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) { lock() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        security = Security(this)
        paired = security.paired
        minutes = getSharedPreferences("display", MODE_PRIVATE).getInt("minutes",15).coerceIn(1,60)
        ContextCompat.registerReceiver(this, screen, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        lifecycleScope.launch {
            while (isActive) {
                delay(1000)
                if (expired()) lock()
            }
        }
        setContent {
            NovemberTheme {
                val s = session
                if (s == null) key(gateEpoch) {
                    Gate(paired, pendingPair != null, working, error, ::scan, ::resetPair, ::authenticate, emptyVault)
                } else key(s) { Vault(s) }
            }
        }
    }

    private fun expired() = (session != null || pendingPair != null) && SystemClock.elapsedRealtime() - lastActivity >= minutes * 60000L
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (expired()) lock()
        lastActivity = SystemClock.elapsedRealtime()
        return super.dispatchTouchEvent(ev)
    }
    override fun onUserInteraction() {
        if (expired()) lock()
        lastActivity = SystemClock.elapsedRealtime()
    }
    override fun onResume() {
        super.onResume()
        if (expired()) {
            lock()
            return
        }
        if (picking) discardSelection()
    }
    override fun onStop() {
        // A system credential prompt on API 26–29 or an active media/file picker temporarily covers the app.
        if (!awaitingCredential && !deleting && !picking) lock()
        super.onStop()
    }
    override fun onDestroy() {
        unregisterReceiver(screen)
        lock()
        super.onDestroy()
    }
    private fun resetPendingSecrets() { pendingPair?.clear(); pendingPair = null; emptyVault = false }
    private fun resetPair() { resetPendingSecrets(); error = "" }
    private fun lock() {
        ++attempt
        ++gateEpoch
        sessions.release(lockSession)
        if (awaitingCredential) security.abandonPrompt()
        awaitingCredential = false
        checkingQr?.close()
        checkingQr = null
        session?.close()
        session = null
        resetPair()
        working = deleting
        paired = security.paired
        discardSelection()
    }
    private fun discardSelection() {
        incoming = emptyList(); outgoing = null; targetParent = null; targetExport = null; picking = false
    }
    private fun onPickedDocuments(uris: List<Uri>) {
        if (!picking || targetParent == null) return
        picking = false
        if (expired()) {
            lock()
            return
        }
        lastActivity = SystemClock.elapsedRealtime()
        if (uris.isEmpty()) {
            targetParent = null
            return
        }
        incoming = uris
        session?.let(::processSelection)
    }
    private fun launchPicker(s: Session, parent: String? = null, exportId: String? = null, open: () -> Unit) {
        if (s.busy || session !== s || picking) return
        targetParent = parent
        targetExport = exportId
        picking = true
        lastActivity = SystemClock.elapsedRealtime()
        try {
            open()
        } catch (_: ActivityNotFoundException) {
            discardSelection()
            s.status = "Seletor indisponível neste aparelho."
        }
    }

    private fun claim(): Boolean {
        if (working || session != null || !lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return false
        if (!sessions.claim(lockSession)) {
            error = "Despareamento em andamento. Aguarde e tente novamente."
            return false
        }
        if (paired != security.paired) {
            lock()
            error = "O pareamento mudou. Confira os dados e tente novamente."
            return false
        }
        return true
    }

    private fun scan(raw: String, overrideUrl: String?) {
        if (!claim() || paired) return
        val candidate = runCatching { Pairing.parse(raw, overrideUrl) }.getOrElse {
            error = "QR inválido ou endereço não permitido. Confira o pareamento na Web."; return
        }
        working = true
        error = ""
        val id = ++attempt
        val api = VaultApi(candidate)
        checkingQr = api
        lifecycleScope.launch {
            try {
                val verified = withContext(Dispatchers.IO) { api.check() }
                if (id == attempt && lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                    lastActivity = SystemClock.elapsedRealtime()
                    emptyVault = !verified
                    pendingPair = candidate
                }
            } catch (e: Exception) {
                if (id == attempt) error = when {
                    e is LogDiagnosticException -> e.message.orEmpty()
                    e is ApiException && e.status in listOf(404,405) -> "Confira se o servidor e o aplicativo estão atualizados."
                    else -> "Servidor inacessível ou convite inválido. Confira a rede e gere outro QR na Web."
                }
            } finally {
                api.close()
                if (checkingQr === api) checkingQr = null
                if (pendingPair !== candidate) candidate.clear()
                if (id == attempt) working = false
            }
        }
    }

    private fun authenticate(pattern: String, pin: String, panic: String) {
        if (!claim() || (!paired && pendingPair == null)) return
        val id = ++attempt
        working = true
        error = ""
        awaitingCredential = true
        security.authenticate({
            if (attempt == id) lifecycleScope.launch {
                awaitingCredential = false
                if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                    lock()
                    return@launch
                }
                val active = { attempt == id }
                // Lock immediately clears the QR's arrays. Only this copy can be
                // upgraded to a permanent credential and handed to the session.
                val setup = pendingPair?.let { Pairing(it.url,it.deviceId,it.token.copyOf(),it.mk.copyOf()) }
                var result = setup
                try {
                    if (setup != null) {
                        val api = VaultApi(setup)
                        checkingQr = api
                        try {
                            sessions.activateAndStore(active,
                                activate = { api.activate() },
                                store = { security.store(setup,pattern,pin,panic,active) },
                                revoke = {
                                    setup.mk.fill(0)
                                    VaultApi(setup).use { it.revoke() }
                                })
                        } finally {
                            api.close()
                            if (checkingQr === api) checkingQr = null
                        }
                    } else {
                        sessions.write { result = security.unlock(pattern,pin,active) }
                    }
                    if (attempt != id || !lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return@launch
                    val pair = result ?: run { discardSelection(); paired = false; return@launch }
                    val s = Session(this@MainActivity, security, pair)
                    resetPair()
                    session = s
                    paired = true
                    lastActivity = SystemClock.elapsedRealtime()
                    result = null
                    sync(s, initial = true)
                } catch (e: Exception) {
                    if (attempt == id) error = when {
                        setup != null -> {
                            resetPendingSecrets()
                            "Ativação incompleta. Revogue o cadastro na Web e gere outro QR."
                        }
                        e is AttemptStorageException -> "Não foi possível registrar a tentativa com segurança. Confira o armazenamento e o pareamento."
                        else -> "Falha ao abrir. Verifique a autenticação, o padrão e o PIN."
                    }
                } finally {
                    result?.clear()
                    if (attempt == id) {
                        working = false
                        paired = security.paired
                        if (paired) resetPendingSecrets()
                    }
                }
            }
        }, { if (attempt == id) { awaitingCredential = false; working = false; error = it } })
    }

    private fun update(s: Session, text: String) {
        s.scope.launch { s.status = text }
    }
    private fun job(s: Session, title: String, task: () -> String) {
        if (s.busy || session !== s) return
        s.busy = true
        s.status = title
        s.scope.launch {
            try { s.status = withContext(Dispatchers.IO) { task() } }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                s.status = when {
                    e is LogDiagnosticException -> e.message.orEmpty()
                    e is ApiException && e.status == 401 -> "Token revogado. Verifique o pareamento."
                    else -> "Operação incompleta. Verifique a LAN e sincronize novamente."
                }
            } finally {
                if (session === s) { s.items = s.log.items.toMap(); s.busy = false }
            }
        }
    }
    private fun sync(s: Session, initial: Boolean = false) {
        if (s.busy) return
        s.busy = true
        s.status = "Abrindo espelho…"
        s.scope.launch {
            try {
                if (initial) withContext(Dispatchers.IO) { s.log.load() }
                s.items = s.log.items.toMap()
                s.status = "Sincronizando eventos…"
                withContext(Dispatchers.IO) { s.log.sync() }
                s.items = s.log.items.toMap()
                withContext(Dispatchers.IO) {
                    s.media.mirror(s.items.values.toList()) { n, total -> update(s,"Espelho cifrado · $n / $total") }
                }
                s.status = "Espelho atualizado"
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                s.status = when {
                    e is LogDiagnosticException -> e.message.orEmpty()
                    e is ApiException && e.status == 401 -> "Token revogado. Apenas conteúdo local."
                    else -> "Espelho incompleto · confira a LAN e sincronize novamente."
                }
            } finally {
                if (session === s) { s.items = s.log.items.toMap(); s.busy = false }
            }
        }
    }

    private fun processSelection(s: Session) {
        val parent = targetParent ?: "root"
        val docs = incoming
        val file = targetExport?.let { s.items[it] }
        val uri = outgoing
        discardSelection()
        if (file != null && uri != null) job(s,"Exportando…") {
            val out = contentResolver.openOutputStream(uri,"wt") ?: error("Destino indisponível")
            out.use { s.media.export(file,it) }
            "Arquivo exportado em claro"
        } else if (docs.isNotEmpty()) job(s,"Importando…") {
            require(parent == "root" || s.items[parent]?.folder == true)
            docs.forEachIndexed { index, doc ->
                importDocument(this, doc, parent, s.pair.mk, s.api, s.log) { loaded,total ->
                    val pct = if (total > 0) "${loaded * 100 / total}%" else "${loaded / 1024} KiB"
                    update(s, "Arquivo ${index+1} de ${docs.size} · $pct")
                }
            }
            // Mirror and authenticate the offline copy immediately after import.
            s.media.mirror(s.log.items.values.toList()) { n,total -> update(s,"Espelho cifrado · $n / $total") }
            "Importação concluída"
        }
    }

    private fun unpair(s: Session) {
        if (deleting) return
        val revoke = Pairing(s.pair.url, s.pair.deviceId, s.pair.token.copyOf(), ByteArray(32))
        if (!sessions.beginWipe(lockSession)) {
            revoke.clear()
            return
        }
        deleting = true
        working = true
        lifecycleScope.launch {
            var wiped = false
            var revoked = false
            try {
                withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        sessions.write { security.wipe() }
                        wiped = true
                    } catch (_: Exception) {
                    } finally {
                        val api = VaultApi(revoke)
                        try {
                            revoked = runCatching { api.revoke() }.isSuccess
                        } finally {
                            api.close()
                            revoke.clear()
                        }
                    }
                }
                if (!wiped) {
                    error = if (revoked) "Token revogado na Web, mas não foi possível concluir a limpeza local."
                    else "Não foi possível concluir a limpeza local nem revogar na Web. Verifique o pareamento."
                } else if (!revoked) {
                    error = "Limpeza local concluída. Revogue o ID do aparelho na Web."
                }
            } finally {
                paired = security.paired
                deleting = false
                working = false
                sessions.endWipe()
            }
        }
    }

    @Composable private fun Vault(s: Session) {
        val view = s.viewing
        if (view != null) {
            Viewer(s.media, view) { s.viewing = null }
            return
        }
        if (s.settings) {
            Preferences(s.pair.url,s.pair.deviceId,minutes,{
                minutes = it; getSharedPreferences("display",MODE_PRIVATE).edit { putInt("minutes",minutes) }
            },{ s.settings = false },{ lock() },{ unpair(s) })
            return
        }
        BackHandler { lock() }
        Column(Modifier.fillMaxSize()) {
            if (s.log.clockAhead) Surface(
                color = palette.errorContainer,
                contentColor = palette.onErrorContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    "O histórico está mais de 24 horas à frente deste aparelho. Confira a data antes de editar.",
                    Modifier.padding(horizontal = 18.dp, vertical = 8.dp),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            if (s.log.writeBlocked) Surface(color = palette.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
                Text(
                    "Sincronização pendente ou limite de relógio atingido. Sincronize antes de editar.",
                    Modifier.padding(horizontal = 18.dp, vertical = 8.dp),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Box(Modifier.weight(1f)) {
                Gallery(s.items,s.media,s.busy,s.folder,s.trash,{s.folder=it},{s.trash=it},
                    { op,body -> job(s,"Salvando…") { s.log.publish(op,body); "Alteração salva" } },
                    { ids -> job(s,"Excluindo…") { s.log.purge(ids); "Exclusão concluída" } },
                    { parent, source ->
                        launchPicker(s, parent = parent) {
                            when (source) {
                                ImportSource.MEDIA -> mediaPicker.launch(
                                    PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                                )
                                ImportSource.FILES -> filePicker.launch(arrayOf("*/*"))
                            }
                        }
                    },
                    { item -> launchPicker(s, exportId = item.id) { destination.launch(item.name) } },
                    { s.viewing = it },{ s.settings = true },{ lock() },{ sync(s) })
            }
            if (s.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            Text(s.status,Modifier.padding(horizontal=18.dp,vertical=8.dp),style=MaterialTheme.typography.bodySmall,color=palette.onSurfaceVariant)
        }
    }
}
