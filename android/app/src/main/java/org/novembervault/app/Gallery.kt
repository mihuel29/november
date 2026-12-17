package org.novembervault.app

import android.text.format.Formatter
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.json.JSONObject
import java.util.UUID

private const val ROOT = "root"
private const val DAY = 86_400_000L
private const val RETENTION = 30 * DAY

enum class ImportSource { MEDIA, FILES }

private sealed interface GalleryDialog {
    data class Name(val item: Item?) : GalleryDialog
    data class Move(val item: Item) : GalleryDialog
    data class Actions(val item: Item) : GalleryDialog
    data class Purge(val title: String, val targets: List<Item>) : GalleryDialog
    data object Import : GalleryDialog
}

// Only a complete chain of live folders is navigable or a valid move destination.
private fun Map<String, Item>.folderPath(id: String): List<Item>? {
    val path = mutableListOf<Item>()
    var current = id
    while (current != ROOT) {
        val folder = this[current] ?: return null
        if (!folder.folder || folder.trashed != null || path.size >= size) return null
        path.add(folder)
        current = folder.parent
    }
    return path.asReversed()
}

private fun node(id: String) = JSONObject().put("node_id", id)

@Composable
fun Gallery(
    items: Map<String, Item>,
    media: VaultMedia,
    busy: Boolean,
    folder: String,
    trash: Boolean,
    setFolder: (String) -> Unit,
    setTrash: (Boolean) -> Unit,
    onPublish: (String, JSONObject) -> Unit,
    onPurge: (List<String>) -> Unit,
    onImport: (String, ImportSource) -> Unit,
    onExport: (Item) -> Unit,
    onView: (Item) -> Unit,
    onSettings: () -> Unit,
    onLock: () -> Unit,
    onSync: () -> Unit,
) {
    val path = remember(items, folder) { items.folderPath(folder).orEmpty() }
    val parent = path.lastOrNull()?.id ?: ROOT
    LaunchedEffect(folder, parent) { if (folder != parent) setFolder(parent) }
    var dialog by remember(items, parent, trash) { mutableStateOf<GalleryDialog?>(null) }
    val deleted = remember(items) { items.values.filter { it.trashed != null }.sortedByDescending { it.trashed } }
    val visible = remember(items, parent, trash) {
        if (trash) deleted else items.values.filter { it.parent == parent && it.trashed == null }
            .sortedWith(compareByDescending<Item> { it.folder }.thenBy(String.CASE_INSENSITIVE_ORDER) { it.name })
    }
    val now by produceState(System.currentTimeMillis(), deleted) {
        value = System.currentTimeMillis()
        while (deleted.isNotEmpty()) {
            delay(60_000L)
            value = System.currentTimeMillis()
        }
    }
    val expired = remember(deleted, now / 60_000) { deleted.filter { it.trashed!! < now - RETENTION } }
    val back = {
        if (trash) setTrash(false) else setFolder(path.lastOrNull()?.parent ?: ROOT)
    }
    BackHandler(enabled = trash || parent != ROOT, onBack = back)
    val colors = MaterialTheme.colorScheme
    val type = MaterialTheme.typography
    val dismiss = { dialog = null }

    // Keep names, selection and navigation out of Android's saved instance state.
    CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
        Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("November", Modifier.weight(1f), color = colors.primary, style = type.titleLarge,
                    fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                IconButton(onClick = onSync, enabled = !busy) { Icon(Icons.Default.Refresh, "Sincronizar") }
                IconButton(onClick = onSettings, enabled = !busy) { Icon(Icons.Default.Settings, "Preferências") }
                IconButton(onClick = onLock) { Icon(Icons.Default.Lock, "Trancar cofre") }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (trash || parent != ROOT) {
                    IconButton(onClick = back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Voltar") }
                }
                if (trash) {
                    Text("Lixeira", Modifier.weight(1f), style = type.titleLarge)
                    TextButton(enabled = !busy && deleted.isNotEmpty(), onClick = {
                        dialog = GalleryDialog.Purge("Esvaziar Lixeira?", deleted)
                    }) { Text("Esvaziar", color = if (deleted.isEmpty() || busy) colors.outline else colors.error) }
                } else {
                    key(parent) {
                        Row(Modifier.weight(1f).horizontalScroll(rememberScrollState(), reverseScrolling = true),
                            verticalAlignment = Alignment.CenterVertically) {
                            TextButton(onClick = { setFolder(ROOT) }) { Text("Meu cofre") }
                            path.forEach { part ->
                                Text("/", color = colors.outline)
                                TextButton(onClick = { setFolder(part.id) }) {
                                    Text(part.name, Modifier.widthIn(max = 170.dp), maxLines = 1,
                                        overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                    TextButton(onClick = { setTrash(true) }) {
                        Icon(Icons.Default.Delete, null, Modifier.size(18.dp))
                        Text(if (deleted.isEmpty()) " Lixeira" else " Lixeira · ${deleted.size}")
                    }
                }
            }
            key(parent, trash) {
                LazyVerticalGrid(
                    columns = GridCells.Adaptive(138.dp), modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (expired.isNotEmpty()) {
                        item(span = { GridItemSpan(maxLineSpan) }) {
                            Surface(onClick = { dialog = GalleryDialog.Purge("Excluir itens vencidos?", expired) },
                                enabled = !busy, shape = RoundedCornerShape(16.dp),
                                color = colors.errorContainer, contentColor = colors.onErrorContainer) {
                                Text("Há mais de 30 dias na Lixeira: ${expired.size} · Revisar exclusão",
                                    Modifier.padding(14.dp), style = type.labelLarge)
                            }
                        }
                    }
                    if (visible.isEmpty()) {
                        item(span = { GridItemSpan(maxLineSpan) }) {
                            Column(Modifier.fillMaxWidth().padding(vertical = 40.dp),
                                horizontalAlignment = Alignment.CenterHorizontally) {
                                if (busy) CircularProgressIndicator(Modifier.size(38.dp))
                                else if (trash) Icon(Icons.Default.Delete, null, Modifier.size(46.dp), tint = colors.primary)
                                else FolderGlyph()
                                Spacer(Modifier.height(14.dp))
                                Text(when {
                                    busy -> "Atualizando cofre…"
                                    trash -> "Lixeira vazia"
                                    parent == ROOT -> "Seu cofre está vazio"
                                    else -> "Pasta vazia"
                                }, style = type.titleMedium)
                                if (!trash && !busy) Text("Importe fotos e vídeos ou crie uma pasta.",
                                    style = type.bodySmall, color = colors.onSurfaceVariant)
                            }
                        }
                    }
                    items(visible, key = { it.id }) { entry ->
                        val actions = { dialog = GalleryDialog.Actions(entry) }
                        GalleryTile(entry, media, now, !busy, actions) {
                            when {
                                trash -> actions()
                                entry.folder -> setFolder(entry.id)
                                else -> onView(entry)
                            }
                        }
                    }
                }
            }
            if (!trash) {
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(onClick = { dialog = GalleryDialog.Name(null) }, enabled = !busy,
                        modifier = Modifier.weight(1f), contentPadding = PaddingValues(8.dp)) { Text("Nova pasta") }
                    Button(onClick = { dialog = GalleryDialog.Import }, enabled = !busy, modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(8.dp)) {
                        Icon(Icons.Default.Add, null)
                        Text(" Importar")
                    }
                }
            }
        }
        when (val open = dialog) {
            null -> Unit
            is GalleryDialog.Actions -> {
                val entry = open.item
                AlertDialog(onDismissRequest = dismiss, title = {
                    Text(entry.name, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }, text = {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        if (trash) {
                            val canRestore = items.folderPath(entry.parent) != null
                            if (!canRestore) Text("Restaure primeiro a pasta que contém este item.")
                            TextButton(enabled = !busy && canRestore, onClick = {
                                dismiss()
                                onPublish("NODE_RESTORE", node(entry.id))
                            }) { Text("Restaurar") }
                            TextButton(enabled = !busy, onClick = {
                                dialog = GalleryDialog.Purge("Excluir definitivamente?", listOf(entry))
                            }) { Text("Excluir definitivamente", color = colors.error) }
                        } else {
                            TextButton(enabled = !busy, onClick = { dialog = GalleryDialog.Name(entry) }) { Text("Renomear") }
                            TextButton(enabled = !busy, onClick = { dialog = GalleryDialog.Move(entry) }) { Text("Mover") }
                            if (!entry.folder) {
                                TextButton(enabled = !busy, onClick = { dismiss(); onExport(entry) }) {
                                    Text("Exportar cópia fora do cofre")
                                }
                            }
                            TextButton(enabled = !busy, onClick = {
                                dismiss()
                                onPublish("NODE_TRASH", node(entry.id).put("trashed_at_ms", System.currentTimeMillis()))
                            }) { Text("Mover para a Lixeira", color = colors.error) }
                        }
                    }
                }, confirmButton = { TextButton(onClick = dismiss) { Text("Fechar") } })
            }
            is GalleryDialog.Name -> {
                val entry = open.item
                var name by remember(entry) { mutableStateOf(entry?.name.orEmpty()) }
                AlertDialog(onDismissRequest = dismiss,
                    title = { Text(if (entry == null) "Nova pasta" else "Renomear") },
                    text = {
                        OutlinedTextField(value = name, onValueChange = { if (it.length <= 255) name = it },
                            singleLine = true, label = { Text("Nome") }, modifier = Modifier.fillMaxWidth())
                    }, dismissButton = { TextButton(onClick = dismiss) { Text("Cancelar") } },
                    confirmButton = {
                        Button(enabled = !busy && name.isNotBlank() && name.trim() != entry?.name, onClick = {
                            dismiss()
                            if (entry == null) {
                                onPublish("FOLDER_CREATE", node(UUID.randomUUID().toString())
                                    .put("parent_id", parent).put("name", name.trim()))
                            } else onPublish("NODE_UPDATE", node(entry.id).put("name", name.trim()))
                        }) { Text(if (entry == null) "Criar pasta" else "Salvar") }
                    })
            }
            is GalleryDialog.Move -> MoveDialog(open.item, items, busy, dismiss) { destination ->
                dismiss()
                onPublish("NODE_UPDATE", node(open.item.id).put("parent_id", destination))
            }
            is GalleryDialog.Purge -> AlertDialog(onDismissRequest = dismiss,
                title = { Text(open.title) }, text = {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        Text(open.targets.joinToString("\n", limit = 5, truncated = "…") { it.name },
                            maxLines = 6, overflow = TextOverflow.Ellipsis, style = type.titleSmall)
                        Spacer(Modifier.height(12.dp))
                        Text("Seleção: ${open.targets.size}. A exclusão inclui todas as subpastas e arquivos, mesmo os mais recentes. Não é possível desfazer.")
                    }
                }, dismissButton = { TextButton(onClick = dismiss) { Text("Cancelar") } },
                confirmButton = {
                    Button(enabled = !busy, colors = ButtonDefaults.buttonColors(containerColor = colors.error,
                        contentColor = colors.onError), onClick = {
                        dismiss()
                        onPurge(open.targets.map { it.id })
                    }) { Text("Excluir definitivamente") }
                })
            is GalleryDialog.Import -> AlertDialog(
                onDismissRequest = dismiss,
                title = { Text("Importar") },
                text = {
                    Column {
                        TextButton(enabled = !busy, onClick = { dismiss(); onImport(parent, ImportSource.MEDIA) }) {
                            Text("Fotos e vídeos (Galeria)")
                        }
                        TextButton(enabled = !busy, onClick = { dismiss(); onImport(parent, ImportSource.FILES) }) {
                            Text("Outros arquivos")
                        }
                    }
                },
                confirmButton = { TextButton(onClick = dismiss) { Text("Cancelar") } },
            )
        }
    }
}

@Composable
private fun MoveDialog(entry: Item, items: Map<String, Item>, busy: Boolean, dismiss: () -> Unit, move: (String) -> Unit) {
    var destination by remember(entry) { mutableStateOf(entry.parent) }
    val path = remember(items, destination) { items.folderPath(destination) }
    // Starting in the current parent and never entering the source excludes its entire subtree.
    val folders = remember(items, destination, entry) {
        items.values.filter { it.folder && it.parent == destination && it.trashed == null && it.id != entry.id }
            .sortedBy { it.name.lowercase() }
    }
    AlertDialog(onDismissRequest = dismiss, title = { Text("Mover para…") }, text = {
        LazyColumn(Modifier.fillMaxWidth().heightIn(max = 340.dp)) {
            item {
                Text("Meu cofre" + path.orEmpty().joinToString("") { " / ${it.name}" },
                    style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(vertical = 8.dp))
                if (destination != ROOT) {
                    TextButton(onClick = { destination = path?.lastOrNull()?.parent ?: ROOT }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                        Text(" Pasta acima")
                    }
                }
                if (folders.isEmpty()) Text("Sem outras pastas aqui.", style = MaterialTheme.typography.bodySmall)
            }
            items(folders, key = { it.id }) { folder ->
                Row(Modifier.fillMaxWidth().clickable { destination = folder.id }.padding(vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    FolderGlyph(Modifier.size(26.dp))
                    Text(folder.name, Modifier.padding(start = 12.dp))
                }
            }
        }
    }, dismissButton = { TextButton(onClick = dismiss) { Text("Cancelar") } }, confirmButton = {
        Button(enabled = !busy && destination != entry.parent && path != null && path.none { it.id == entry.id },
            onClick = { move(destination) }) { Text("Mover aqui") }
    })
}

@Composable
private fun GalleryTile(entry: Item, media: VaultMedia, now: Long, enabled: Boolean, actions: () -> Unit, open: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(onClick = open, shape = RoundedCornerShape(18.dp), color = colors.surfaceVariant,
        contentColor = colors.onSurface) {
        Column {
            Box(Modifier.fillMaxWidth().aspectRatio(1.35f), contentAlignment = Alignment.Center) {
                if (entry.folder) FolderGlyph() else Thumb(media, entry, Modifier.fillMaxSize())
                if (entry.mime?.startsWith("video/") == true) {
                    Surface(shape = RoundedCornerShape(24.dp), color = colors.scrim.copy(alpha = .62f)) {
                        Icon(Icons.Default.PlayArrow, "Vídeo", Modifier.padding(6.dp), tint = androidx.compose.ui.graphics.Color.White)
                    }
                }
            }
            Row(Modifier.padding(start = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).padding(vertical = 10.dp)) {
                    Text(entry.name, style = MaterialTheme.typography.titleSmall, maxLines = 1,
                        overflow = TextOverflow.Ellipsis, color = colors.onSurface)
                    val deletedAt = entry.trashed
                    val detail = when {
                        deletedAt != null -> {
                            val days = ((now - deletedAt) / DAY).coerceAtLeast(0)
                            if (days == 1L) "Há 1 dia" else if (days == 0L) "Hoje" else "Há $days dias"
                        }
                        entry.folder -> "Pasta"
                        else -> Formatter.formatShortFileSize(LocalContext.current, entry.size)
                    }
                    Text(detail, style = MaterialTheme.typography.labelSmall, maxLines = 1, color = colors.onSurfaceVariant)
                }
                IconButton(onClick = actions, enabled = enabled) { Icon(Icons.Default.MoreVert, "Ações de ${entry.name}") }
            }
        }
    }
}

@Composable
private fun FolderGlyph(modifier: Modifier = Modifier) {
    val mint = MaterialTheme.colorScheme.primary
    Canvas(modifier.size(54.dp)) {
        val w = size.minDimension
        val radius = CornerRadius(w * .09f)
        drawRoundRect(mint.copy(alpha = .55f), Offset(0f, w * .13f), Size(w * .47f, w * .43f), radius)
        drawRoundRect(mint, Offset(0f, w * .26f), Size(w, w * .61f), radius)
    }
}
