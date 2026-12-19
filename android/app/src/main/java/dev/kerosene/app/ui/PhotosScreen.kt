package dev.kerosene.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyGridState
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.FavoriteBorder
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TriStateCheckbox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.kerosene.app.backup.CameraBackupService
import dev.kerosene.app.media.ThumbHash
import dev.kerosene.app.media.formatDuration
import dev.kerosene.app.security.RamThumbnailCache
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneIcons
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneSurface
import dev.kerosene.app.ui.theme.KeroseneSurfaceHigh
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.AlbumInfo
import uniffi.kerosene_mobile.MobileVault
import uniffi.kerosene_mobile.NodeItem
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// Photos: the timeline (by month, then day) and albums (FORMAT.md 15).
// Albums, their contents and favorites are sealed records like everything
// else; the Rust core applies the rules and the same quick filters as the
// web app (kerosene_client::photos).

private enum class PhotoSection { PHOTOS, ALBUMS }

private data class PhotoFilter(val key: String, val label: String)

private val FILTERS = listOf(
    PhotoFilter("", "All"),
    PhotoFilter("favorites", "Favorites"),
    PhotoFilter("videos", "Videos"),
    PhotoFilter("raw", "RAW"),
    PhotoFilter("screenshots", "Screenshots"),
    PhotoFilter("panoramas", "Panoramas"),
)

private sealed interface AlbumDialog {
    data class Add(val ids: List<String>) : AlbumDialog
    data object New : AlbumDialog
    data class Rename(val album: AlbumInfo) : AlbumDialog
    data class Delete(val album: AlbumInfo) : AlbumDialog
}

private class DayGroup(val key: String, val label: String, val items: List<NodeItem>)
private class MonthGroup(val key: String, val label: String, val days: List<DayGroup>) {
    val items: List<NodeItem> get() = days.flatMap { it.items }
}

private val UTC: TimeZone = TimeZone.getTimeZone("UTC")
private fun fmt(pattern: String) = SimpleDateFormat(pattern, Locale.getDefault()).apply { timeZone = UTC }

/** Groups a newest-first timeline into months and days (UTC, as taken). */
private fun groupTimeline(items: List<NodeItem>): List<MonthGroup> {
    val monthKey = SimpleDateFormat("yyyy-MM", Locale.US).apply { timeZone = UTC }
    val dayKey = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = UTC }
    val monthLabel = fmt("LLLL yyyy")
    val dayLabel = fmt("EEE, d MMM")
    val dayYearLabel = fmt("EEE, d MMM yyyy")
    val thisYear = Calendar.getInstance().get(Calendar.YEAR).toString()
    val months = LinkedHashMap<String, LinkedHashMap<String, MutableList<NodeItem>>>()
    for (item in items) {
        val d = Date(item.takenMs ?: item.modifiedMs)
        months.getOrPut(monthKey.format(d)) { LinkedHashMap() }
            .getOrPut(dayKey.format(d)) { mutableListOf() }
            .add(item)
    }
    return months.map { (m, days) ->
        val first = Date(days.values.first().first().let { it.takenMs ?: it.modifiedMs })
        MonthGroup(
            key = m,
            label = monthLabel.format(first).replaceFirstChar { it.titlecase(Locale.getDefault()) },
            days = days.map { (d, list) ->
                val at = Date(list.first().let { it.takenMs ?: it.modifiedMs })
                DayGroup(d, (if (d.startsWith(thisYear)) dayLabel else dayYearLabel).format(at), list)
            },
        )
    }
}

private fun count(n: Int) = if (n == 1) "1 item" else "$n items"

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PhotosScreen(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    reloadKey: Int,
    onOpenMedia: (List<NodeItem>, Int) -> Unit,
    onRefresh: () -> Unit,
    onUploadPhotos: () -> Unit,
    onExportSingle: (NodeItem) -> Unit,
    onExportZip: (List<String>, String) -> Unit,
    onExportAlbum: (AlbumInfo) -> Unit,
    onMoveToFiles: (List<String>) -> Unit,
    onTrash: (List<String>) -> Unit,
    onMessage: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val backupState by CameraBackupService.state.collectAsState()
    var section by remember { mutableStateOf(PhotoSection.PHOTOS) }
    var openAlbum by remember { mutableStateOf<AlbumInfo?>(null) }
    var pendingOpenId by remember { mutableStateOf<String?>(null) }
    var filter by remember { mutableStateOf("") }
    var items by remember { mutableStateOf<List<NodeItem>>(emptyList()) }
    var albums by remember { mutableStateOf<List<AlbumInfo>>(emptyList()) }
    var loaded by remember { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    var selectedIds by remember { mutableStateOf(setOf<String>()) }
    var dialog by remember { mutableStateOf<AlbumDialog?>(null) }
    var menuOpen by remember { mutableStateOf(false) }
    val photosGridState = rememberLazyGridState()
    val albumsGridState = rememberLazyGridState()
    val albumGridStates = remember { mutableMapOf<String, LazyGridState>() }

    LaunchedEffect(reloadKey, tick, openAlbum?.id, filter) {
        val albumId = openAlbum?.id
        val res = withContext(Dispatchers.IO) {
            runCatching { vault.listPhotos(albumId, filter) to vault.listAlbums() }
        }
        res.onSuccess { (p, a) ->
            items = p
            albums = a
            loaded = true
            pendingOpenId?.let { id ->
                a.find { it.id == id }?.let {
                    openAlbum = it
                    section = PhotoSection.ALBUMS
                }
                pendingOpenId = null
            }
            openAlbum?.let { cur -> openAlbum = a.find { it.id == cur.id } }
            val live = p.mapTo(HashSet()) { it.id }
            if (selectedIds.any { it !in live }) selectedIds = selectedIds.filterTo(HashSet()) { it in live }
        }.onFailure { onMessage(it.message ?: "Could not load photos") }
    }

    /** Runs a vault change off the main thread, then reloads. */
    fun change(block: () -> String) {
        scope.launch {
            val res = withContext(Dispatchers.IO) { runCatching { block() } }
            res.onSuccess { onMessage(it) }.onFailure { onMessage(it.message ?: "Failed") }
            tick++
        }
    }

    BackHandler(enabled = selectedIds.isNotEmpty() || openAlbum != null || section != PhotoSection.PHOTOS) {
        when {
            selectedIds.isNotEmpty() -> selectedIds = emptySet()
            openAlbum != null -> openAlbum = null
            else -> section = PhotoSection.PHOTOS
        }
    }

    val inTimeline = section == PhotoSection.PHOTOS || openAlbum != null
    val groups = remember(items) { groupTimeline(items) }
    val selectedItems = items.filter { it.id in selectedIds }
    val allFavorite = selectedItems.isNotEmpty() && selectedItems.all { it.favorite }

    fun stateOf(list: List<NodeItem>): ToggleableState {
        val n = list.count { it.id in selectedIds }
        return when (n) {
            0 -> ToggleableState.Off
            list.size -> ToggleableState.On
            else -> ToggleableState.Indeterminate
        }
    }
    fun toggleAll(list: List<NodeItem>) {
        val ids = list.map { it.id }
        selectedIds = if (ids.all { it in selectedIds }) selectedIds - ids.toSet() else selectedIds + ids
    }
    fun toggle(id: String) {
        selectedIds = if (id in selectedIds) selectedIds - id else selectedIds + id
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // ---- top bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val album = openAlbum
                if (selectedIds.isNotEmpty() && inTimeline) {
                    val ids = selectedIds.toList()
                    IconButton(onClick = { selectedIds = emptySet() }) {
                        Icon(Icons.Default.Close, contentDescription = "Clear selection")
                    }
                    Text(
                        "${ids.size} selected",
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = {
                        val fav = !allFavorite
                        change {
                            vault.setFavorite(ids, fav)
                            if (fav) "Added ${count(ids.size)} to favorites" else "Removed ${count(ids.size)} from favorites"
                        }
                    }) {
                        Icon(
                            if (allFavorite) Icons.Default.Favorite else Icons.Default.FavoriteBorder,
                            contentDescription = if (allFavorite) "Remove from favorites" else "Add to favorites",
                            tint = if (allFavorite) KeroseneAmber else MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    IconButton(onClick = {
                        val sel = selectedItems
                        selectedIds = emptySet()
                        if (sel.size == 1) {
                            onExportSingle(sel[0])
                        } else if (sel.size > 1) {
                            onExportZip(sel.map { it.id }, "Kerosene.zip")
                        }
                    }) {
                        Icon(
                            KeroseneIcons.Download,
                            contentDescription = if (selectedItems.size == 1) "Download" else "Save as ZIP",
                        )
                    }
                    IconButton(onClick = { dialog = AlbumDialog.Add(ids) }) {
                        Icon(KeroseneIcons.LibraryAdd, contentDescription = "Add to album")
                    }
                    if (album != null) {
                        IconButton(onClick = {
                            selectedIds = emptySet()
                            change {
                                val n = vault.albumRemove(album.id, ids)
                                "Removed ${count(n.toInt())} from ${album.name}"
                            }
                        }) {
                            Icon(KeroseneIcons.LibraryRemove, contentDescription = "Remove from album")
                        }
                    }
                    IconButton(onClick = {
                        selectedIds = emptySet()
                        onTrash(ids)
                    }) {
                        Icon(Icons.Default.Delete, contentDescription = "Move to Trash")
                    }
                    Box {
                        IconButton(onClick = { menuOpen = true }) {
                            Icon(Icons.Default.MoreVert, contentDescription = "More")
                        }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            if (album != null && ids.size == 1) {
                                DropdownMenuItem(text = { Text("Use as album cover") }, onClick = {
                                    menuOpen = false
                                    selectedIds = emptySet()
                                    change {
                                        vault.setAlbumCover(album.id, ids[0])
                                        "Album cover changed"
                                    }
                                })
                            }
                            DropdownMenuItem(text = { Text("Move to Files") }, onClick = {
                                menuOpen = false
                                selectedIds = emptySet()
                                onMoveToFiles(ids)
                            })
                        }
                    }
                } else if (album != null) {
                    IconButton(onClick = { openAlbum = null }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Albums")
                    }
                    Text(
                        album.name,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (album.count > 0u) {
                        IconButton(onClick = { onExportAlbum(album) }) {
                            Icon(KeroseneIcons.Download, contentDescription = "Download album")
                        }
                    }
                    Box {
                        IconButton(onClick = { menuOpen = true }) {
                            Icon(Icons.Default.MoreVert, contentDescription = "Album options")
                        }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            if (album.count > 0u) {
                                DropdownMenuItem(text = { Text("Download album") }, onClick = {
                                    menuOpen = false
                                    onExportAlbum(album)
                                })
                            }
                            DropdownMenuItem(text = { Text("Rename album") }, onClick = {
                                menuOpen = false
                                dialog = AlbumDialog.Rename(album)
                            })
                            if (album.chosenCoverId != null) {
                                DropdownMenuItem(text = { Text("Use the newest photo as cover") }, onClick = {
                                    menuOpen = false
                                    change {
                                        vault.setAlbumCover(album.id, null)
                                        "Album cover changed"
                                    }
                                })
                            }
                            DropdownMenuItem(text = { Text("Delete album", color = KeroseneDanger) }, onClick = {
                                menuOpen = false
                                dialog = AlbumDialog.Delete(album)
                            })
                        }
                    }
                } else {
                    SectionTab("Photos", section == PhotoSection.PHOTOS) { section = PhotoSection.PHOTOS }
                    SectionTab("Albums", section == PhotoSection.ALBUMS) {
                        section = PhotoSection.ALBUMS
                        selectedIds = emptySet()
                    }
                    Spacer(Modifier.weight(1f))
                    if (section == PhotoSection.ALBUMS) {
                        IconButton(onClick = { dialog = AlbumDialog.New }) {
                            Icon(Icons.Default.Add, contentDescription = "New album")
                        }
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                }
            }

            if (backupState.running && section == PhotoSection.PHOTOS) {
                Surface(
                    color = KeroseneSurface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                        .clip(RoundedCornerShape(10.dp)),
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(KeroseneIcons.CloudUpload, contentDescription = null, tint = KeroseneAmber)
                        Text(
                            backupState.message ?: "Backing up camera roll…",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            if (!inTimeline) {
                AlbumGrid(
                    vault = vault,
                    thumbCache = thumbCache,
                    albums = albums,
                    loaded = loaded,
                    gridState = albumsGridState,
                    onOpen = { openAlbum = it },
                    onNew = { dialog = AlbumDialog.New },
                    onDownload = onExportAlbum,
                    onRename = { dialog = AlbumDialog.Rename(it) },
                    onDelete = { dialog = AlbumDialog.Delete(it) },
                )
            } else {
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    items(FILTERS, key = { it.key }) { f ->
                        FilterChip(
                            selected = filter == f.key,
                            onClick = {
                                filter = f.key
                                selectedIds = emptySet()
                            },
                            label = { Text(f.label) },
                            leadingIcon = if (filter == f.key) {
                                { Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp)) }
                            } else {
                                null
                            },
                        )
                    }
                }

                if (loaded && items.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                        Text(
                            when {
                                filter == "favorites" -> "No favorites yet.\nSelect photos and tap the heart."
                                filter.isNotEmpty() -> "Nothing here."
                                openAlbum != null -> "This album is empty.\nSelect photos in Photos and tap Add to album."
                                else -> "No photos or videos yet.\nTap + to upload or enable Camera-Roll Backup in Settings."
                            },
                            color = KeroseneMuted,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                } else {
                    val activeGridState = openAlbum?.let { a ->
                        albumGridStates.getOrPut(a.id) { LazyGridState() }
                    } ?: photosGridState
                    LazyVerticalGrid(
                        state = activeGridState,
                        columns = GridCells.Fixed(3),
                        contentPadding = PaddingValues(start = 4.dp, end = 4.dp, bottom = 96.dp),
                        horizontalArrangement = Arrangement.spacedBy(3.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        groups.forEach { month ->
                            item(span = { GridItemSpan(3) }, key = "m:${month.key}") {
                                val all = month.items
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(top = 10.dp),
                                ) {
                                    TriStateCheckbox(state = stateOf(all), onClick = { toggleAll(all) })
                                    Text(
                                        month.label,
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "  ${count(all.size)}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = KeroseneMuted,
                                    )
                                }
                            }
                            month.days.forEach { day ->
                                item(span = { GridItemSpan(3) }, key = "d:${day.key}") {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        TriStateCheckbox(
                                            state = stateOf(day.items),
                                            onClick = { toggleAll(day.items) },
                                            modifier = Modifier.size(40.dp),
                                        )
                                        Text(
                                            day.label,
                                            style = MaterialTheme.typography.labelLarge,
                                            color = KeroseneMuted,
                                        )
                                        Text(
                                            "  ${count(day.items.size)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = KeroseneMuted,
                                        )
                                    }
                                }
                                items(day.items, key = { it.id }) { media ->
                                    PhotoTile(
                                        vault = vault,
                                        thumbCache = thumbCache,
                                        item = media,
                                        selected = media.id in selectedIds,
                                        onClick = {
                                            if (selectedIds.isNotEmpty()) {
                                                toggle(media.id)
                                            } else {
                                                onOpenMedia(items, items.indexOfFirst { it.id == media.id }.coerceAtLeast(0))
                                            }
                                        },
                                        onLongClick = { toggle(media.id) },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        if (section == PhotoSection.PHOTOS && openAlbum == null && selectedIds.isEmpty()) {
            FloatingActionButton(
                onClick = onUploadPhotos,
                containerColor = KeroseneAmber,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(16.dp),
            ) {
                Icon(KeroseneIcons.AddPhotoAlternate, contentDescription = "Upload photos")
            }
        }
    }

    // ---- dialogs
    when (val d = dialog) {
        is AlbumDialog.Add -> AddToAlbumDialog(
            vault = vault,
            thumbCache = thumbCache,
            count = d.ids.size,
            albums = albums,
            onPick = { album ->
                dialog = null
                selectedIds = emptySet()
                change {
                    val n = vault.albumAdd(album.id, d.ids).toInt()
                    if (n == 0) "Already in ${album.name}" else "Added ${count(n)} to ${album.name}"
                }
            },
            onCreate = { name ->
                dialog = null
                selectedIds = emptySet()
                change {
                    vault.createAlbum(name, d.ids)
                    "Created $name with ${count(d.ids.size)}"
                }
            },
            onDismiss = { dialog = null },
        )
        AlbumDialog.New -> NameDialog(
            title = "New album",
            initial = "",
            confirm = "Create",
            onConfirm = { name ->
                dialog = null
                scope.launch {
                    val res = withContext(Dispatchers.IO) { runCatching { vault.createAlbum(name, emptyList()) } }
                    res.onSuccess {
                        pendingOpenId = it
                        onMessage("Created $name")
                    }.onFailure { onMessage(it.message ?: "Could not create the album") }
                    tick++
                }
            },
            onDismiss = { dialog = null },
        )
        is AlbumDialog.Rename -> NameDialog(
            title = "Rename album",
            initial = d.album.name,
            confirm = "Save",
            onConfirm = { name ->
                dialog = null
                change {
                    vault.renameAlbum(d.album.id, name)
                    "Renamed to $name"
                }
            },
            onDismiss = { dialog = null },
        )
        is AlbumDialog.Delete -> AlertDialog(
            onDismissRequest = { dialog = null },
            title = { Text("Delete “${d.album.name}”?") },
            text = { Text("The album goes away. Its photos and videos stay in Photos.") },
            confirmButton = {
                TextButton(onClick = {
                    dialog = null
                    if (openAlbum?.id == d.album.id) openAlbum = null
                    change {
                        vault.deleteAlbum(d.album.id)
                        "Deleted ${d.album.name}"
                    }
                }) { Text("Delete album", color = KeroseneDanger) }
            },
            dismissButton = { TextButton(onClick = { dialog = null }) { Text("Cancel") } },
        )
        null -> {}
    }
}

@Composable
private fun SectionTab(label: String, selected: Boolean, onClick: () -> Unit) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = if (selected) MaterialTheme.colorScheme.onSurface else KeroseneMuted,
        )
        Box(
            modifier = Modifier
                .padding(top = 3.dp)
                .width(28.dp)
                .size(width = 28.dp, height = 2.dp)
                .background(if (selected) KeroseneAmber else Color.Transparent),
        )
    }
}

@Composable
private fun NameDialog(
    title: String,
    initial: String,
    confirm: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                placeholder = { Text("Album name") },
                singleLine = true,
            )
        },
        confirmButton = {
            TextButton(
                enabled = name.isNotBlank() && name.trim() != initial,
                onClick = { onConfirm(name.trim()) },
            ) { Text(confirm) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun AddToAlbumDialog(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    count: Int,
    albums: List<AlbumInfo>,
    onPick: (AlbumInfo) -> Unit,
    onCreate: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add ${count(count)} to an album") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        placeholder = { Text("New album name") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(enabled = name.isNotBlank(), onClick = { onCreate(name.trim()) }) { Text("Create") }
                }
                if (albums.isNotEmpty()) {
                    LazyColumn(modifier = Modifier.heightIn(max = 320.dp)) {
                        items(albums, key = { it.id }) { a ->
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { onPick(a) }
                                    .padding(6.dp),
                            ) {
                                AlbumCover(vault, thumbCache, a, Modifier.size(44.dp).clip(RoundedCornerShape(8.dp)))
                                Column {
                                    Text(a.name, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(count(a.count.toInt()), style = MaterialTheme.typography.labelSmall, color = KeroseneMuted)
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun AlbumGrid(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    albums: List<AlbumInfo>,
    loaded: Boolean,
    gridState: LazyGridState,
    onOpen: (AlbumInfo) -> Unit,
    onNew: () -> Unit,
    onDownload: (AlbumInfo) -> Unit,
    onRename: (AlbumInfo) -> Unit,
    onDelete: (AlbumInfo) -> Unit,
) {
    if (loaded && albums.isEmpty()) {
        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Icon(KeroseneIcons.PhotoAlbum, contentDescription = null, tint = KeroseneMuted, modifier = Modifier.size(48.dp))
            Text("No albums yet", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp))
            Text(
                "Create one, or select photos in the timeline and tap Add to album.",
                color = KeroseneMuted,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = 4.dp, bottom = 16.dp),
            )
            OutlinedButton(onClick = onNew) { Text("New album") }
        }
        return
    }
    val span = remember { fmt("MMM yyyy") }
    LazyVerticalGrid(
        state = gridState,
        columns = GridCells.Adaptive(150.dp),
        contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 4.dp, bottom = 32.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        items(albums, key = { it.id }) { a ->
            var menu by remember { mutableStateOf(false) }
            Column(
                modifier = Modifier.combinedClickable(onClick = { onOpen(a) }, onLongClick = { menu = true }),
            ) {
                AlbumCover(
                    vault,
                    thumbCache,
                    a,
                    Modifier
                        .fillMaxWidth()
                        .aspectRatio(4f / 3f)
                        .clip(RoundedCornerShape(10.dp)),
                )
                Row(verticalAlignment = Alignment.Top) {
                    Column(modifier = Modifier.weight(1f).padding(top = 6.dp)) {
                        Text(a.name, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val dates = listOfNotNull(a.oldestMs, a.newestMs).map { span.format(Date(it)) }.distinct()
                        Text(
                            (listOf(count(a.count.toInt())) + dates.joinToString(" – ").ifEmpty { null }).filterNotNull().joinToString(" · "),
                            style = MaterialTheme.typography.labelSmall,
                            color = KeroseneMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Box {
                        IconButton(onClick = { menu = true }) {
                            Icon(Icons.Default.MoreVert, contentDescription = "Album options", tint = KeroseneMuted)
                        }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            if (a.count > 0u) {
                                DropdownMenuItem(text = { Text("Download album") }, onClick = {
                                    menu = false
                                    onDownload(a)
                                })
                            }
                            DropdownMenuItem(text = { Text("Rename album") }, onClick = {
                                menu = false
                                onRename(a)
                            })
                            DropdownMenuItem(text = { Text("Delete album", color = KeroseneDanger) }, onClick = {
                                menu = false
                                onDelete(a)
                            })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AlbumCover(vault: MobileVault, thumbCache: RamThumbnailCache, album: AlbumInfo, modifier: Modifier) {
    val coverId = album.coverId
    var thumb by remember(coverId) { mutableStateOf(coverId?.let { thumbCache.get(it, false) }) }
    val placeholder = remember(coverId, album.coverThumbhash) {
        album.coverThumbhash?.let { ThumbHash.decodeToBitmap(it)?.asImageBitmap() }
    }
    LaunchedEffect(coverId, album.coverHasThumb) {
        if (coverId != null && album.coverHasThumb && thumb == null) {
            thumb = thumbCache.load(vault, coverId, preview = false)
        }
    }
    Box(modifier = modifier.background(KeroseneSurfaceHigh), contentAlignment = Alignment.Center) {
        val shown = thumb ?: placeholder
        if (shown != null) {
            Image(bitmap = shown, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        } else {
            Icon(KeroseneIcons.PhotoAlbum, contentDescription = null, tint = KeroseneMuted)
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PhotoTile(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    item: NodeItem,
    selected: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
) {
    var thumb by remember(item.id) { mutableStateOf<ImageBitmap?>(thumbCache.get(item.id, false)) }
    val placeholder = remember(item.id, item.thumbhash) {
        item.thumbhash?.let { ThumbHash.decodeToBitmap(it)?.asImageBitmap() }
    }

    LaunchedEffect(item.id, item.hasThumb) {
        if (item.hasThumb && thumb == null) {
            thumb = thumbCache.load(vault, item.id, preview = false)
        }
    }

    Box(
        modifier = Modifier
            .aspectRatio(1f)
            .background(KeroseneSurfaceHigh)
            .combinedClickable(onClick = onClick, onLongClick = onLongClick),
    ) {
        val shown = thumb ?: placeholder
        if (shown != null) {
            Image(
                bitmap = shown,
                contentDescription = item.name,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        }

        if (item.mediaKind == 2.toUByte()) {
            Row(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(4.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(Color.Black.copy(alpha = 0.65f))
                    .padding(horizontal = 4.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    Icons.Default.PlayArrow,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(12.dp),
                )
                item.durationMs?.let { dur ->
                    Text(
                        formatDuration(dur.toLong()),
                        color = Color.White,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
        }

        if (item.favorite) {
            Icon(
                Icons.Default.Favorite,
                contentDescription = "Favorite",
                tint = Color.White,
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(5.dp)
                    .size(16.dp),
            )
        }

        if (selected) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(KeroseneAmber.copy(alpha = 0.35f)),
                contentAlignment = Alignment.TopEnd,
            ) {
                Icon(
                    Icons.Default.CheckCircle,
                    contentDescription = "Selected",
                    tint = KeroseneAmber,
                    modifier = Modifier.padding(6.dp),
                )
            }
        }
    }
}
