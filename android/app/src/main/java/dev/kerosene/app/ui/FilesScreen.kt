package dev.kerosene.app.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyGridState
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.kerosene.app.media.formatBytes
import dev.kerosene.app.media.formatDateTime
import dev.kerosene.app.security.RamThumbnailCache
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneSurface
import dev.kerosene.app.ui.theme.KeroseneSurfaceHigh
import uniffi.kerosene_mobile.Breadcrumb
import uniffi.kerosene_mobile.MobileVault
import uniffi.kerosene_mobile.NodeItem

enum class SortMode(val label: String) {
    NAME("Name"),
    MODIFIED("Modified"),
    SIZE("Size"),
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun FilesScreen(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    currentFolderId: String,
    breadcrumbs: List<Breadcrumb>,
    items: List<NodeItem>,
    searchQuery: String,
    searchResults: List<NodeItem>,
    onSearchQueryChange: (String) -> Unit,
    onOpenFolder: (String) -> Unit,
    onOpenFile: (NodeItem) -> Unit,
    onRefresh: () -> Unit,
    onCreateFolder: (String) -> Unit,
    onRename: (NodeItem, String) -> Unit,
    onRequestMove: (List<String>) -> Unit,
    onTrash: (List<String>) -> Unit,
    onExport: (NodeItem) -> Unit,
    onRequestUpload: (String) -> Unit,
    onVersions: (NodeItem) -> Unit = {},
) {
    var gridMode by remember { mutableStateOf(false) }
    var sortMode by remember { mutableStateOf(SortMode.NAME) }
    var showSortMenu by remember { mutableStateOf(false) }
    var selectedIds by remember(currentFolderId) { mutableStateOf(setOf<String>()) }
    var showNewFolder by remember { mutableStateOf(false) }
    var renameTarget by remember { mutableStateOf<NodeItem?>(null) }
    val listStates = remember { mutableMapOf<String, LazyListState>() }
    val gridStates = remember { mutableMapOf<String, LazyGridState>() }
    val scrollKey = if (searchQuery.isNotBlank()) "search:$searchQuery" else currentFolderId

    val displayed = remember(items, searchQuery, searchResults, sortMode) {
        val base = if (searchQuery.isNotBlank()) searchResults else items
        when (sortMode) {
            SortMode.NAME -> base.sortedWith(
                compareByDescending<NodeItem> { it.isFolder }.thenBy { it.name.lowercase() }
            )
            SortMode.MODIFIED -> base.sortedWith(
                compareByDescending<NodeItem> { it.isFolder }.thenByDescending { it.modifiedMs }
            )
            SortMode.SIZE -> base.sortedWith(
                compareByDescending<NodeItem> { it.isFolder }.thenByDescending { it.size }
            )
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Search + actions bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (selectedIds.isNotEmpty()) {
                    IconButton(onClick = { selectedIds = emptySet() }) {
                        Icon(Icons.Default.Close, contentDescription = "Clear selection")
                    }
                    Text(
                        "${selectedIds.size} selected",
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = {
                        onRequestMove(selectedIds.toList())
                        selectedIds = emptySet()
                    }) {
                        Icon(KeroseneIcons.DriveFileMove, contentDescription = "Move")
                    }
                    IconButton(onClick = {
                        onTrash(selectedIds.toList())
                        selectedIds = emptySet()
                    }) {
                        Icon(Icons.Default.Delete, contentDescription = "Trash")
                    }
                } else {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = onSearchQueryChange,
                        placeholder = { Text("Search encrypted vault…") },
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        trailingIcon = {
                            if (searchQuery.isNotEmpty()) {
                                IconButton(onClick = { onSearchQueryChange("") }) {
                                    Icon(Icons.Default.Close, contentDescription = "Clear")
                                }
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                    )
                    IconButton(onClick = { gridMode = !gridMode }) {
                        Icon(
                            if (gridMode) KeroseneIcons.ViewList else KeroseneIcons.GridView,
                            contentDescription = "Toggle view",
                        )
                    }
                    Box {
                        IconButton(onClick = { showSortMenu = true }) {
                            Icon(KeroseneIcons.Sort, contentDescription = "Sort")
                        }
                        DropdownMenu(
                            expanded = showSortMenu,
                            onDismissRequest = { showSortMenu = false },
                        ) {
                            SortMode.entries.forEach { m ->
                                DropdownMenuItem(
                                    text = { Text(m.label + if (m == sortMode) " ✓" else "") },
                                    onClick = {
                                        sortMode = m
                                        showSortMenu = false
                                    },
                                )
                            }
                        }
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                }
            }

            // Breadcrumbs
            if (searchQuery.isBlank() && breadcrumbs.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 12.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    breadcrumbs.forEachIndexed { idx, crumb ->
                        if (idx > 0) {
                            Text(" / ", color = KeroseneMuted, style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton(
                            onClick = { onOpenFolder(crumb.id) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp),
                        ) {
                            Text(
                                crumb.name,
                                fontWeight = if (idx == breadcrumbs.lastIndex) FontWeight.Bold else FontWeight.Normal,
                                color = if (idx == breadcrumbs.lastIndex) KeroseneAmber else KeroseneMuted,
                            )
                        }
                    }
                }
            }

            if (displayed.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        if (searchQuery.isNotBlank()) "No matches for \"$searchQuery\""
                        else "This folder is empty",
                        color = KeroseneMuted,
                    )
                }
            } else if (gridMode) {
                val gridState = gridStates.getOrPut(scrollKey) { LazyGridState() }
                LazyVerticalGrid(
                    state = gridState,
                    columns = GridCells.Adaptive(140.dp),
                    contentPadding = PaddingValues(12.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    items(displayed, key = { it.id }) { item ->
                        FileGridCard(
                            vault = vault,
                            thumbCache = thumbCache,
                            item = item,
                            selected = item.id in selectedIds,
                            onClick = {
                                if (selectedIds.isNotEmpty()) {
                                    selectedIds = toggle(selectedIds, item.id)
                                } else if (item.isFolder) {
                                    onOpenFolder(item.id)
                                } else {
                                    onOpenFile(item)
                                }
                            },
                            onLongClick = { selectedIds = toggle(selectedIds, item.id) },
                        )
                    }
                }
            } else {
                val listState = listStates.getOrPut(scrollKey) { LazyListState() }
                LazyColumn(
                    state = listState,
                    contentPadding = PaddingValues(bottom = 96.dp),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    items(displayed, key = { it.id }) { item ->
                        FileListRow(
                            vault = vault,
                            thumbCache = thumbCache,
                            item = item,
                            selected = item.id in selectedIds,
                            showPath = searchQuery.isNotBlank(),
                            onClick = {
                                if (selectedIds.isNotEmpty()) {
                                    selectedIds = toggle(selectedIds, item.id)
                                } else if (item.isFolder) {
                                    onOpenFolder(item.id)
                                } else {
                                    onOpenFile(item)
                                }
                            },
                            onLongClick = { selectedIds = toggle(selectedIds, item.id) },
                            onRename = { renameTarget = item },
                            onMove = { onRequestMove(listOf(item.id)) },
                            onExport = { onExport(item) },
                            onTrash = { onTrash(listOf(item.id)) },
                            onVersions = { onVersions(item) },
                        )
                    }
                }
            }
        }

        // FAB cluster: New Folder + Upload
        if (searchQuery.isBlank()) {
            Column(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalAlignment = Alignment.End,
            ) {
                FloatingActionButton(
                    onClick = { showNewFolder = true },
                    containerColor = KeroseneSurfaceHigh,
                ) {
                    Icon(KeroseneIcons.CreateNewFolder, contentDescription = "New folder", tint = KeroseneAmber)
                }
                FloatingActionButton(
                    onClick = { onRequestUpload(currentFolderId) },
                    containerColor = KeroseneAmber,
                ) {
                    Icon(KeroseneIcons.UploadFile, contentDescription = "Upload files")
                }
            }
        }
    }

    if (showNewFolder) {
        NamePromptDialog(
            title = "New folder",
            initial = "",
            confirmLabel = "Create",
            onDismiss = { showNewFolder = false },
            onConfirm = { name ->
                showNewFolder = false
                onCreateFolder(name)
            },
        )
    }

    renameTarget?.let { target ->
        NamePromptDialog(
            title = "Rename",
            initial = target.name,
            confirmLabel = "Rename",
            onDismiss = { renameTarget = null },
            onConfirm = { newName ->
                renameTarget = null
                onRename(target, newName)
            },
        )
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FileListRow(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    item: NodeItem,
    selected: Boolean,
    showPath: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    onRename: () -> Unit,
    onMove: () -> Unit,
    onExport: () -> Unit,
    onTrash: () -> Unit,
    onVersions: () -> Unit = {},
) {
    var menuOpen by remember { mutableStateOf(false) }
    var thumb by remember(item.id) { mutableStateOf(thumbCache.get(item.id, preview = false)) }

    LaunchedEffect(item.id, item.hasThumb) {
        if (item.hasThumb && thumb == null) {
            thumb = thumbCache.load(vault, item.id, preview = false)
        }
    }

    Surface(
        color = if (selected) KeroseneAmber.copy(alpha = 0.16f) else KeroseneSurface.copy(alpha = 0f),
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(onClick = onClick, onLongClick = onLongClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(KeroseneSurfaceHigh),
                contentAlignment = Alignment.Center,
            ) {
                when {
                    selected -> Icon(Icons.Default.CheckCircle, contentDescription = null, tint = KeroseneAmber)
                    thumb != null -> Image(
                        bitmap = thumb!!,
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize(),
                    )
                    else -> NodeIcon(item)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    item.name,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyLarge,
                )
                val subtitle = buildString {
                    if (showPath) {
                        append(item.pathDisplay)
                        append(" • ")
                    }
                    if (!item.isFolder) {
                        append(formatBytes(item.size.toLong()))
                        append(" • ")
                    }
                    append(formatDateTime(item.modifiedMs))
                }
                Text(
                    subtitle,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    color = KeroseneMuted,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(Icons.Default.MoreVert, contentDescription = "Options")
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    DropdownMenuItem(
                        text = { Text("Rename") },
                        leadingIcon = { Icon(KeroseneIcons.DriveFileRenameOutline, null) },
                        onClick = { menuOpen = false; onRename() },
                    )
                    DropdownMenuItem(
                        text = { Text("Move") },
                        leadingIcon = { Icon(KeroseneIcons.DriveFileMove, null) },
                        onClick = { menuOpen = false; onMove() },
                    )
                    if (!item.isFolder) {
                        DropdownMenuItem(
                            text = { Text("Save copy…") },
                            leadingIcon = { Icon(KeroseneIcons.Download, null) },
                            onClick = { menuOpen = false; onExport() },
                        )
                        DropdownMenuItem(
                            text = { Text("Versions") },
                            leadingIcon = { Icon(KeroseneIcons.History, null) },
                            onClick = { menuOpen = false; onVersions() },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text("Move to Trash") },
                        leadingIcon = { Icon(Icons.Default.Delete, null) },
                        onClick = { menuOpen = false; onTrash() },
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FileGridCard(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    item: NodeItem,
    selected: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
) {
    var thumb by remember(item.id) { mutableStateOf<ImageBitmap?>(thumbCache.get(item.id, false)) }
    LaunchedEffect(item.id, item.hasThumb) {
        if (item.hasThumb && thumb == null) {
            thumb = thumbCache.load(vault, item.id, preview = false)
        }
    }

    Surface(
        color = if (selected) KeroseneAmber.copy(alpha = 0.2f) else KeroseneSurface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(onClick = onClick, onLongClick = onLongClick),
    ) {
        Column(modifier = Modifier.padding(8.dp)) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(1.2f)
                    .clip(RoundedCornerShape(8.dp))
                    .background(KeroseneSurfaceHigh),
                contentAlignment = Alignment.Center,
            ) {
                if (thumb != null) {
                    Image(
                        bitmap = thumb!!,
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize(),
                    )
                } else {
                    NodeIcon(item)
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                item.name,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun NodeIcon(item: NodeItem) {
    val icon = when {
        item.isFolder -> KeroseneIcons.Folder
        item.mediaKind == 1.toUByte() || item.mime.startsWith("image/") -> KeroseneIcons.Image
        item.mediaKind == 2.toUByte() || item.mime.startsWith("video/") -> KeroseneIcons.VideoFile
        item.mime.startsWith("audio/") -> KeroseneIcons.AudioFile
        else -> KeroseneIcons.InsertDriveFile
    }
    Icon(
        icon,
        contentDescription = null,
        tint = if (item.isFolder) KeroseneAmber else KeroseneMuted,
    )
}

@Composable
fun NamePromptDialog(
    title: String,
    initial: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var text by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(
                onClick = { if (text.isNotBlank()) onConfirm(text.trim()) },
                enabled = text.isNotBlank(),
            ) {
                Text(confirmLabel)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

private fun toggle(set: Set<String>, id: String): Set<String> =
    if (id in set) set - id else set + id
