package dev.kerosene.app.ui

import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Alignment
import dev.kerosene.app.media.formatBytes
import dev.kerosene.app.media.formatDateTime
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Settings
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.kerosene.app.KeroseneApp
import dev.kerosene.app.media.NativeMedia
import dev.kerosene.app.media.RamFileViewerDialog
import dev.kerosene.app.media.streamZipToOutput
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneSurface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.PanicTarget
import uniffi.kerosene_mobile.Breadcrumb
import uniffi.kerosene_mobile.NodeItem
import uniffi.kerosene_mobile.PairedServer
import uniffi.kerosene_mobile.VaultRoots

private enum class Tab(val label: String) {
    FILES("Files"),
    PHOTOS("Photos"),
    TRASH("Trash"),
    SETTINGS("Settings"),
}

private sealed interface PendingZipExport {
    val fileName: String
    data class Selection(val ids: List<String>, override val fileName: String) : PendingZipExport
    data class Album(val albumId: String, override val fileName: String) : PendingZipExport
}

@Composable
fun VaultShell(
    activity: FragmentActivity,
    app: KeroseneApp,
    paired: PairedServer,
    roots: VaultRoots,
    onLock: () -> Unit,
    onUnpair: () -> Unit,
    onPanic: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    var tab by remember { mutableStateOf(Tab.FILES) }
    var currentFolderId by remember(roots) { mutableStateOf(roots.filesRootId) }
    var breadcrumbs by remember { mutableStateOf<List<Breadcrumb>>(emptyList()) }
    var folderItems by remember { mutableStateOf<List<NodeItem>>(emptyList()) }
    var trashItems by remember { mutableStateOf<List<NodeItem>>(emptyList()) }
    var searchQuery by remember { mutableStateOf("") }
    var searchResults by remember { mutableStateOf<List<NodeItem>>(emptyList()) }

    var viewingList by remember { mutableStateOf<Pair<List<NodeItem>, Int>?>(null) }
    var pendingUploadFolderId by remember { mutableStateOf(roots.filesRootId) }
    var pendingExportItem by remember { mutableStateOf<NodeItem?>(null) }
    var pendingZipExport by remember { mutableStateOf<PendingZipExport?>(null) }
    var pendingMoveIds by remember { mutableStateOf<List<String>?>(null) }
    var transferStatus by remember { mutableStateOf<String?>(null) }
    var reloadTrigger by remember { mutableIntStateOf(0) }
    var failedUnlocks by remember(roots) { mutableStateOf(0uL) }
    var blocked by remember(roots) { mutableStateOf<List<PanicTarget>>(emptyList()) }
    var revokeBlocked by remember { mutableStateOf<PanicTarget?>(null) }
    var versionsOf by remember { mutableStateOf<NodeItem?>(null) }
    var revokePassword by remember { mutableStateOf("") }
    var openActivity by remember { mutableStateOf(false) }

    fun showMessage(msg: String) {
        scope.launch { snackbar.showSnackbar(msg) }
    }

    fun reloadAll(syncServer: Boolean = false) {
        scope.launch {
            val err = withContext(Dispatchers.IO) {
                runCatching {
                    if (syncServer) app.vault.refresh()
                    folderItems = app.vault.listFolder(currentFolderId)
                    breadcrumbs = app.vault.breadcrumbs(currentFolderId)
                    trashItems = app.vault.listTrash()
                    if (searchQuery.isNotBlank()) {
                        searchResults = app.vault.search(searchQuery, 200u)
                    }
                }.exceptionOrNull()
            }
            if (err != null) showMessage(err.message ?: "Sync failed")
        }
    }

    LaunchedEffect(currentFolderId, reloadTrigger) { reloadAll(syncServer = false) }

    // Take in the server's sealed drop items (failed unlocks, locks, restarts)
    // once per unlock; warn when someone tried to guess the password.
    LaunchedEffect(roots) {
        val n = withContext(Dispatchers.IO) { runCatching { app.vault.ingestDrop() }.getOrDefault(0uL) }
        if (n > 0uL) failedUnlocks = n
        blocked = withContext(Dispatchers.IO) { runCatching { app.vault.blockedDevices() }.getOrDefault(emptyList()) }
        // Version retention runs on clients, once per unlock (FORMAT.md 15.4).
        withContext(Dispatchers.IO) { runCatching { app.vault.pruneVersions() } }
    }

    LaunchedEffect(searchQuery) {
        if (searchQuery.isBlank()) {
            searchResults = emptyList()
        } else {
            val q = searchQuery
            searchResults = withContext(Dispatchers.IO) {
                runCatching { app.vault.search(q, 200u) }.getOrDefault(emptyList())
            }
        }
    }

    // SAF multi-file upload launcher (streams straight through Rust MobileUploader — zero temp copies)
    val uploadPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        val targetFolder = pendingUploadFolderId
        scope.launch {
            var ok = 0
            for ((idx, uri) in uris.withIndex()) {
                val info = queryUriMeta(activity, uri)
                transferStatus = "Encrypting & uploading ${info.name} (${idx + 1}/${uris.size})…"
                val res = withContext(Dispatchers.IO) {
                    runCatching {
                        val media = NativeMedia.extractForUri(activity.contentResolver, uri, info.name)
                        val uploader = app.vault.beginUpload(
                            parentId = targetFolder,
                            name = info.name,
                            totalSize = info.size.toULong(),
                            modifiedMs = System.currentTimeMillis(),
                        )
                        activity.contentResolver.openInputStream(uri)?.use { stream ->
                            val buf = ByteArray(256 * 1024)
                            while (true) {
                                val n = stream.read(buf)
                                if (n <= 0) break
                                val slice = if (n == buf.size) buf.copyOf() else buf.copyOf(n)
                                uploader.writeChunk(slice)
                            }
                            buf.fill(0)
                        } ?: error("Cannot open selected file")
                        uploader.finish(media)
                    }
                }
                if (res.isSuccess) ok++ else showMessage("Upload failed (${info.name}): ${res.exceptionOrNull()?.message}")
            }
            transferStatus = null
            if (ok > 0) {
                showMessage("Uploaded $ok file${if (ok == 1) "" else "s"}")
                reloadTrigger++
            }
        }
    }

    // SAF export launcher (deliberate user-initiated plaintext export via Android storage)
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { destUri: Uri? ->
        val item = pendingExportItem ?: return@rememberLauncherForActivityResult
        pendingExportItem = null
        if (destUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            transferStatus = "Decrypting & saving ${item.name}…"
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    activity.contentResolver.openOutputStream(destUri)?.use { out ->
                        val total = item.size.toLong()
                        var off = 0L
                        while (off < total) {
                            val want = minOf(256L * 1024L, total - off).toUInt()
                            val chunk = app.vault.readFileRange(item.id, off.toULong(), want)
                            if (chunk.isEmpty()) break
                            try {
                                out.write(chunk)
                                off += chunk.size
                            } finally {
                                chunk.fill(0)
                            }
                        }
                        out.flush()
                    } ?: error("Cannot open destination")
                }
            }
            transferStatus = null
            res.onSuccess { showMessage("Saved ${item.name}") }
                .onFailure { showMessage("Export failed: ${it.message}") }
        }
    }

    fun startExport(item: NodeItem) {
        pendingExportItem = item
        exportLauncher.launch(item.name)
    }

    // SAF ZIP export launcher: streams decrypted ZIP bytes directly from Rust into
    // the user-picked OutputStream without buffering in RAM or touching temp files.
    val zipExportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip")
    ) { destUri: Uri? ->
        val req = pendingZipExport ?: return@rememberLauncherForActivityResult
        pendingZipExport = null
        if (destUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            transferStatus = "Preparing ${req.fileName}…"
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val zip = when (req) {
                        is PendingZipExport.Selection -> app.vault.beginZip(req.ids)
                        is PendingZipExport.Album -> app.vault.beginAlbumZip(req.albumId)
                    }
                    zip.use { stream ->
                        activity.contentResolver.openOutputStream(destUri)?.use { out ->
                            streamZipToOutput(stream, out) { done, total ->
                                scope.launch { transferStatus = "Saving ${req.fileName} ($done / $total)…" }
                            }
                        } ?: error("Cannot open destination")
                    }
                }
            }
            transferStatus = null
            res.onSuccess { showMessage("Saved ${req.fileName}") }
                .onFailure { showMessage("Export failed: ${it.message}") }
        }
    }

    fun startZipExport(req: PendingZipExport) {
        pendingZipExport = req
        zipExportLauncher.launch(req.fileName)
    }

    // Handle Android system back gesture cleanly instead of immediately exiting the app.
    val canGoBackInShell = pendingMoveIds != null ||
        (tab == Tab.FILES && (searchQuery.isNotEmpty() || breadcrumbs.size > 1)) ||
        tab != Tab.FILES

    BackHandler(enabled = viewingList == null && canGoBackInShell) {
        when {
            pendingMoveIds != null -> pendingMoveIds = null
            tab == Tab.FILES && searchQuery.isNotEmpty() -> searchQuery = ""
            tab == Tab.FILES && breadcrumbs.size > 1 -> {
                currentFolderId = breadcrumbs[breadcrumbs.lastIndex - 1].id
            }
            tab != Tab.FILES -> tab = Tab.FILES
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            NavigationBar(containerColor = KeroseneSurface) {
                NavigationBarItem(
                    selected = tab == Tab.FILES,
                    onClick = { tab = Tab.FILES },
                    icon = { Icon(KeroseneIcons.Folder, null) },
                    label = { Text("Files") },
                )
                NavigationBarItem(
                    selected = tab == Tab.PHOTOS,
                    onClick = { tab = Tab.PHOTOS },
                    icon = { Icon(KeroseneIcons.PhotoLibrary, null) },
                    label = { Text("Photos") },
                )
                NavigationBarItem(
                    selected = tab == Tab.TRASH,
                    onClick = { tab = Tab.TRASH },
                    icon = { Icon(Icons.Default.Delete, null) },
                    label = { Text("Trash") },
                )
                NavigationBarItem(
                    selected = tab == Tab.SETTINGS,
                    onClick = { tab = Tab.SETTINGS },
                    icon = { Icon(Icons.Default.Settings, null) },
                    label = { Text("Settings") },
                )
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            transferStatus?.let { msg ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                ) {
                    Text(msg)
                    LinearProgressIndicator(
                        color = KeroseneAmber,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            blocked.forEach { b ->
                val label = b.name.ifEmpty { "an unknown device (${b.deviceId.take(8)}…)" }
                Card(
                    colors = CardDefaults.cardColors(containerColor = KeroseneSurface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            "A panic blocked $label. It cannot unlock until you revoke or keep it.",
                            color = KeroseneDanger,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = {
                                revokePassword = ""
                                revokeBlocked = b
                            }) { Text("Revoke", color = KeroseneDanger) }
                            TextButton(onClick = {
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching { app.vault.keepDevice(b.deviceId) }
                                    }
                                    res.onSuccess {
                                        blocked = blocked.filter { it.deviceId != b.deviceId }
                                        showMessage("$label can unlock again.")
                                    }.onFailure { e -> showMessage(e.message ?: "Keep failed") }
                                }
                            }) { Text("Keep") }
                        }
                    }
                }
            }

            if (failedUnlocks > 0uL) {
                val n = failedUnlocks
                Card(
                    colors = CardDefaults.cardColors(containerColor = KeroseneSurface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            "$n failed unlock ${if (n == 1uL) "attempt" else "attempts"} since your last unlock",
                            color = KeroseneDanger,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = {
                                failedUnlocks = 0uL
                                openActivity = true
                                tab = Tab.SETTINGS
                            }) { Text("View activity") }
                            TextButton(onClick = { failedUnlocks = 0uL }) { Text("Dismiss") }
                        }
                    }
                }
            }

            Box(modifier = Modifier.weight(1f)) {
                when (tab) {
                    Tab.FILES -> FilesScreen(
                        vault = app.vault,
                        thumbCache = app.thumbCache,
                        currentFolderId = currentFolderId,
                        breadcrumbs = breadcrumbs,
                        items = folderItems,
                        searchQuery = searchQuery,
                        searchResults = searchResults,
                        onSearchQueryChange = { searchQuery = it },
                        onOpenFolder = { currentFolderId = it },
                        onOpenFile = { clicked ->
                            val sourceList = if (searchQuery.isNotBlank()) searchResults else folderItems
                            val filesOnly = sourceList.filter { !it.isFolder }
                            val idx = filesOnly.indexOfFirst { it.id == clicked.id }.coerceAtLeast(0)
                            viewingList = if (filesOnly.isNotEmpty()) filesOnly to idx else listOf(clicked) to 0
                        },
                        onRefresh = { reloadAll(syncServer = true) },
                        onCreateFolder = { name ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.createFolder(currentFolderId, name) }
                                }
                                res.onSuccess { reloadTrigger++ }
                                    .onFailure { showMessage(it.message ?: "Could not create folder") }
                            }
                        },
                        onRename = { item, newName ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.renameNode(item.id, newName) }
                                }
                                res.onSuccess { reloadTrigger++ }
                                    .onFailure { showMessage(it.message ?: "Rename failed") }
                            }
                        },
                        onRequestMove = { ids -> pendingMoveIds = ids },
                        onTrash = { ids ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.trashNodes(ids) }
                                }
                                res.onSuccess {
                                    showMessage("Moved to Trash")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Trash failed") }
                            }
                        },
                        onExport = ::startExport,
                        onVersions = { versionsOf = it },
                        onRequestUpload = { folderId ->
                            pendingUploadFolderId = folderId
                            uploadPicker.launch(arrayOf("*/*"))
                        },
                    )

                    Tab.PHOTOS -> PhotosScreen(
                        vault = app.vault,
                        thumbCache = app.thumbCache,
                        reloadKey = reloadTrigger,
                        onOpenMedia = { list, idx -> viewingList = list to idx },
                        onMessage = ::showMessage,
                        onRefresh = { reloadAll(syncServer = true) },
                        onUploadPhotos = {
                            pendingUploadFolderId = roots.photosRootId
                            uploadPicker.launch(arrayOf("image/*", "video/*"))
                        },
                        onExportSingle = ::startExport,
                        onExportZip = { ids, fileName ->
                            startZipExport(PendingZipExport.Selection(ids, fileName))
                        },
                        onExportAlbum = { album ->
                            startZipExport(PendingZipExport.Album(album.id, "${album.name}.zip"))
                        },
                        onMoveToFiles = { ids ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.moveNodes(ids, roots.filesRootId) }
                                }
                                res.onSuccess {
                                    showMessage("Moved to Files")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Move failed") }
                            }
                        },
                        onTrash = { ids ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.trashNodes(ids) }
                                }
                                res.onSuccess {
                                    showMessage("Moved to Trash")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Trash failed") }
                            }
                        },
                    )

                    Tab.TRASH -> TrashScreen(
                        items = trashItems,
                        onRestore = { ids ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.restoreNodes(ids) }
                                }
                                res.onSuccess {
                                    showMessage("Restored")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Restore failed") }
                            }
                        },
                        onPurge = { ids ->
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.purgeNodes(ids) }
                                }
                                res.onSuccess {
                                    showMessage("Deleted permanently")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Delete failed") }
                            }
                        },
                        onEmptyTrash = {
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { app.vault.emptyTrash() }
                                }
                                res.onSuccess {
                                    showMessage("Trash emptied")
                                    reloadTrigger++
                                }.onFailure { showMessage(it.message ?: "Empty trash failed") }
                            }
                        },
                    )

                    Tab.SETTINGS -> SettingsScreen(
                        activity = activity,
                        app = app,
                        paired = paired,
                        onLock = onLock,
                        onUnpair = onUnpair,
                        onMessage = ::showMessage,
                        openActivity = openActivity,
                        onActivityOpened = { openActivity = false },
                        onPanic = onPanic,
                    )
                }
            }
        }
    }

    // Fullscreen RAM-only viewer overlay rendered ON TOP of Scaffold so closing it
    // preserves PhotosScreen / FilesScreen scroll positions and state.
    viewingList?.let { (list, idx) ->
        RamFileViewerDialog(
            vault = app.vault,
            thumbCache = app.thumbCache,
            items = list,
            initialIndex = idx,
            onDismiss = { viewingList = null },
            onExport = ::startExport,
            onTrash = { item ->
                scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { app.vault.trashNodes(listOf(item.id)) }
                    }
                    res.onSuccess {
                        showMessage("Moved to Trash")
                        reloadTrigger++
                        // Drop it from the open viewer; the pager shows the next item.
                        val (cur, curIdx) = viewingList ?: return@onSuccess
                        val pos = cur.indexOfFirst { it.id == item.id }
                        val rest = cur.filterNot { it.id == item.id }
                        viewingList = if (rest.isEmpty()) null
                        else rest to (if (pos >= 0) pos else curIdx).coerceIn(0, rest.lastIndex)
                    }.onFailure { showMessage(it.message ?: "Trash failed") }
                }
            },
        )
    }
    }

    pendingMoveIds?.let { ids ->
        val destinations = remember(folderItems, roots) {
            buildList {
                add(roots.filesRootId to "Files (root)")
                add(roots.photosRootId to "Photos")
                folderItems.filter { it.isFolder && it.id !in ids }.forEach {
                    add(it.id to it.name)
                }
            }
        }
        AlertDialog(
            onDismissRequest = { pendingMoveIds = null },
            title = { Text("Move ${ids.size} item(s) to…") },
            text = {
                Column {
                    destinations.forEach { (destId, label) ->
                        TextButton(
                            onClick = {
                                pendingMoveIds = null
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching { app.vault.moveNodes(ids, destId) }
                                    }
                                    res.onSuccess {
                                        showMessage("Moved to $label")
                                        reloadTrigger++
                                    }.onFailure { showMessage(it.message ?: "Move failed") }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(label)
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { pendingMoveIds = null }) { Text("Cancel") } },
        )
    }

    versionsOf?.let { file ->
        VersionsDialog(
            app = app,
            file = file,
            onDismiss = { versionsOf = null },
            onDownload = { v -> startExport(v) },
            onRestored = {
                versionsOf = null
                reloadTrigger++
                showMessage("Restored. The content it replaced is now a version.")
            },
            onError = { showMessage(it) },
        )
    }

    revokeBlocked?.let { b ->
        val label = b.name.ifEmpty { b.deviceId.take(8) }
        AlertDialog(
            onDismissRequest = { revokeBlocked = null; revokePassword = "" },
            title = { Text("Revoke $label?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("$label loses its unlock key for good. Enter your vault password to confirm.")
                    OutlinedTextField(
                        value = revokePassword,
                        onValueChange = { revokePassword = it },
                        label = { Text("Vault password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = revokePassword.isNotEmpty(),
                    onClick = {
                        val pw = revokePassword
                        revokePassword = ""
                        revokeBlocked = null
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching { app.vault.revokeDevice(pw, b.deviceId) }
                            }
                            res.onSuccess {
                                blocked = blocked.filter { it.deviceId != b.deviceId }
                                showMessage("Revoked $label")
                            }.onFailure { e -> showMessage("Revoke failed: ${e.message}") }
                        }
                    },
                ) { Text("Revoke", color = KeroseneDanger) }
            },
            dismissButton = { TextButton(onClick = { revokeBlocked = null; revokePassword = "" }) { Text("Cancel") } },
        )
    }
}

private data class PickedMeta(val name: String, val size: Long)

private fun queryUriMeta(activity: FragmentActivity, uri: Uri): PickedMeta {
    var name = "upload.bin"
    var size = 0L
    activity.contentResolver.query(uri, null, null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
            if (nameIdx >= 0) c.getString(nameIdx)?.let { if (it.isNotBlank()) name = it }
            if (sizeIdx >= 0) size = c.getLong(sizeIdx)
        }
    }
    if (size <= 0L) {
        activity.contentResolver.openAssetFileDescriptor(uri, "r")?.use { afd ->
            if (afd.length > 0) size = afd.length
        }
    }
    return PickedMeta(name, size)
}

@Composable
private fun VersionsDialog(
    app: KeroseneApp,
    file: NodeItem,
    onDismiss: () -> Unit,
    onDownload: (NodeItem) -> Unit,
    onRestored: () -> Unit,
    onError: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var list by remember(file.id) { mutableStateOf<List<NodeItem>?>(null) }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(file.id) {
        list = withContext(Dispatchers.IO) { runCatching { app.vault.listVersions(file.id) }.getOrDefault(emptyList()) }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Versions of ${file.name}") },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val l = list
                when {
                    l == null -> Text("Loading…")
                    l.isEmpty() -> Text("No earlier versions. Replacing the file keeps the old one here.")
                    else -> l.forEach { v ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(formatDateTime(v.createdMs), style = MaterialTheme.typography.bodyMedium)
                                Text(formatBytes(v.size.toLong()), style = MaterialTheme.typography.labelSmall)
                            }
                            TextButton(onClick = { onDownload(v) }, enabled = !busy) { Text("Save") }
                            TextButton(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            runCatching { app.vault.restoreVersion(v.id) }
                                        }
                                        busy = false
                                        res.onSuccess { onRestored() }
                                            .onFailure { onError(it.message ?: "Restore failed") }
                                    }
                                },
                            ) { Text("Restore") }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}
