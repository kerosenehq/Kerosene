package dev.kerosene.app.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color as AndroidColor
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.activity.compose.BackHandler
import androidx.annotation.OptIn
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Info
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import dev.kerosene.app.security.RamThumbnailCache
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneObsidian
import dev.kerosene.app.ui.theme.KeroseneSurface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.MobileVault
import uniffi.kerosene_mobile.NodeItem
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val MAX_RAM_PDF_BYTES = 64L * 1024L * 1024L

@kotlin.OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RamFileViewerDialog(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    items: List<NodeItem>,
    initialIndex: Int,
    onDismiss: () -> Unit,
    onExport: (NodeItem) -> Unit,
    onTrash: ((NodeItem) -> Unit)? = null,
) {
    if (items.isEmpty()) {
        onDismiss()
        return
    }
    val safeStart = initialIndex.coerceIn(0, items.lastIndex)
    val pagerState = rememberPagerState(initialPage = safeStart, pageCount = { items.size })
    var showInfo by remember { mutableStateOf(false) }
    var currentZoomed by remember { mutableStateOf(false) }

    val currentItem = items[pagerState.currentPage.coerceIn(0, items.lastIndex)]

    LaunchedEffect(pagerState.currentPage) {
        currentZoomed = false
    }

    BackHandler {
        if (showInfo) {
            showInfo = false
        } else {
            onDismiss()
        }
    }

    Scaffold(
        containerColor = Color.Black,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = KeroseneObsidian.copy(alpha = 0.92f),
                ),
                navigationIcon = {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Close")
                    }
                },
                title = {
                    Column {
                        Text(
                            currentItem.name,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.titleMedium,
                        )
                        if (items.size > 1) {
                            Text(
                                "${pagerState.currentPage + 1} / ${items.size}",
                                style = MaterialTheme.typography.labelSmall,
                                color = KeroseneMuted,
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = { showInfo = true }) {
                        Icon(Icons.Default.Info, contentDescription = "Details")
                    }
                    IconButton(onClick = { onExport(currentItem) }) {
                        Icon(KeroseneIcons.Download, contentDescription = "Save copy")
                    }
                    if (onTrash != null) {
                        IconButton(onClick = { onTrash(currentItem) }) {
                            Icon(Icons.Default.Delete, contentDescription = "Move to Trash")
                        }
                    }
                },
            )
        },
    ) { padding ->
        HorizontalPager(
            state = pagerState,
            userScrollEnabled = !currentZoomed,
            beyondViewportPageCount = 1,
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) { page ->
            val item = items[page]
            val isActive = page == pagerState.currentPage
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center,
            ) {
                when {
                    item.mime.startsWith("image/") || item.mediaKind == 1.toUByte() -> {
                        RamImageViewer(
                            vault = vault,
                            thumbCache = thumbCache,
                            item = item,
                            onZoomChanged = { zoomed ->
                                if (isActive) currentZoomed = zoomed
                            },
                        )
                    }
                    item.mime.startsWith("video/") || item.mime.startsWith("audio/") || item.mediaKind == 2.toUByte() -> {
                        RamExoMediaPlayer(vault = vault, item = item, isActive = isActive)
                    }
                    item.mime == "application/pdf" || item.name.endsWith(".pdf", ignoreCase = true) -> {
                        RamPdfViewer(vault = vault, item = item)
                    }
                    item.mime.startsWith("text/") || item.mime == "application/json" -> {
                        RamTextViewer(vault = vault, item = item)
                    }
                    else -> {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.padding(24.dp),
                        ) {
                            Text(item.name, style = MaterialTheme.typography.titleMedium)
                            Text(
                                "${formatBytes(item.size.toLong())} • ${item.mime}",
                                color = KeroseneMuted,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text(
                                "In-app preview is available for images, video, audio, PDF, and text. " +
                                    "Tap the download icon above to export a copy via Android storage.",
                                color = KeroseneMuted,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }
            }
        }
    }

    if (showInfo) {
        ModalBottomSheet(
            onDismissRequest = { showInfo = false },
            containerColor = KeroseneSurface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("File details", style = MaterialTheme.typography.titleMedium)
                InfoRow("Name", currentItem.name)
                InfoRow("Size", formatBytes(currentItem.size.toLong()))
                InfoRow("Type", currentItem.mime)
                InfoRow("Path", currentItem.pathDisplay)
                InfoRow("Modified", formatDateTime(currentItem.modifiedMs))
                currentItem.takenMs?.let { InfoRow("Taken", formatDateTime(it)) }
                if (currentItem.width != null && currentItem.height != null) {
                    InfoRow("Dimensions", "${currentItem.width} × ${currentItem.height}")
                }
                currentItem.camera?.let { InfoRow("Camera", it) }
                currentItem.durationMs?.let { InfoRow("Duration", formatDuration(it.toLong())) }
                if (currentItem.latE7 != null && currentItem.lonE7 != null) {
                    val lat = currentItem.latE7!! / 1e7
                    val lon = currentItem.lonE7!! / 1e7
                    InfoRow("GPS", String.format(Locale.US, "%.5f, %.5f", lat, lon))
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun RamImageViewer(
    vault: MobileVault,
    thumbCache: RamThumbnailCache,
    item: NodeItem,
    onZoomChanged: (Boolean) -> Unit,
) {
    var bitmap by remember(item.id) { mutableStateOf<ImageBitmap?>(null) }
    var error by remember(item.id) { mutableStateOf<String?>(null) }
    var scale by remember(item.id) { mutableFloatStateOf(1f) }
    var offset by remember(item.id) { mutableStateOf(Offset.Zero) }

    LaunchedEffect(item.id) {
        error = null
        if (item.hasPreview) {
            thumbCache.load(vault, item.id, preview = true)?.let { bitmap = it }
        } else if (item.hasThumb) {
            thumbCache.load(vault, item.id, preview = false)?.let { bitmap = it }
        }
        if (bitmap == null) {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val maxLen = minOf(item.size.toLong(), 16L * 1024L * 1024L).toUInt()
                    val bytes = vault.readFileRange(item.id, 0u, maxLen)
                    try {
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                    } finally {
                        bytes.fill(0)
                    }
                }
            }
            res.onSuccess { bmp ->
                if (bmp != null) bitmap = bmp else error = "Unable to decode image"
            }.onFailure {
                error = it.message ?: "Failed to decrypt image"
            }
        }
    }

    when {
        bitmap != null -> {
            Image(
                bitmap = bitmap!!,
                contentDescription = item.name,
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .pointerInput(item.id) {
                        detectTapGestures(
                            onDoubleTap = {
                                if (scale > 1.05f) {
                                    scale = 1f
                                    offset = Offset.Zero
                                    onZoomChanged(false)
                                } else {
                                    scale = 2.5f
                                    onZoomChanged(true)
                                }
                            },
                        )
                    }
                    .pointerInput(item.id) {
                        awaitEachGesture {
                            awaitFirstDown(requireUnconsumed = false)
                            do {
                                val event = awaitPointerEvent()
                                val pointerCount = event.changes.count { it.pressed }
                                val zoomChange = event.calculateZoom()
                                val panChange = event.calculatePan()
                                // Only consume gestures when pinching (2+ fingers) or already zoomed in;
                                // single-finger drags at 1x pass straight through to HorizontalPager.
                                if (pointerCount >= 2 || scale > 1.02f) {
                                    val nextScale = (scale * zoomChange).coerceIn(1f, 5f)
                                    val zoomed = nextScale > 1.02f
                                    scale = nextScale
                                    offset = if (zoomed) offset + panChange else Offset.Zero
                                    onZoomChanged(zoomed)
                                    event.changes.forEach { if (it.pressed) it.consume() }
                                }
                            } while (event.changes.any { it.pressed })
                        }
                    }
                    .graphicsLayer(
                        scaleX = scale,
                        scaleY = scale,
                        translationX = offset.x,
                        translationY = offset.y,
                    ),
            )
        }
        error != null -> Text(error!!, color = MaterialTheme.colorScheme.error)
        else -> CircularProgressIndicator(color = KeroseneAmber)
    }
}

@OptIn(UnstableApi::class)
@Composable
private fun RamExoMediaPlayer(
    vault: MobileVault,
    item: NodeItem,
    isActive: Boolean,
) {
    val context = LocalContext.current
    val player = remember(item.id) {
        ExoPlayer.Builder(context).build().apply {
            val factory = KeroseneStreamDataSource.Factory(
                vault = vault,
                nodeId = item.id,
                totalSize = item.size.toLong(),
            )
            val mediaItem = MediaItem.Builder()
                .setUri(Uri.parse("kerosene://blob/${item.id}/${Uri.encode(item.name)}"))
                .setMimeType(item.mime)
                .build()
            val source = ProgressiveMediaSource.Factory(factory).createMediaSource(mediaItem)
            setMediaSource(source)
            prepare()
            playWhenReady = isActive
        }
    }

    LaunchedEffect(isActive) {
        if (isActive) {
            player.playWhenReady = true
        } else {
            player.playWhenReady = false
            player.pause()
        }
    }

    DisposableEffect(player) {
        onDispose {
            player.release()
        }
    }

    AndroidView(
        modifier = Modifier.fillMaxSize(),
        factory = { ctx ->
            PlayerView(ctx).apply {
                this.player = player
                useController = true
            }
        },
        update = { it.player = player },
    )
}

/**
 * Strictly RAM-only PDF viewer backed by Rust `openRamFd` (`memfd_create`) +
 * Android's native `PdfRenderer`. Zero bytes ever touch flash or cacheDir, and
 * closing the viewer immediately releases the anonymous memfd.
 */
@Composable
private fun RamPdfViewer(
    vault: MobileVault,
    item: NodeItem,
) {
    class PdfSession(
        val pfd: ParcelFileDescriptor,
        val renderer: PdfRenderer,
        val mutex: Mutex = Mutex(),
    ) {
        fun close() {
            runCatching { renderer.close() }
            runCatching { pfd.close() }
        }
    }

    var session by remember(item.id) { mutableStateOf<PdfSession?>(null) }
    var error by remember(item.id) { mutableStateOf<String?>(null) }

    LaunchedEffect(item.id) {
        error = null
        val res = withContext(Dispatchers.IO) {
            runCatching {
                val fd = vault.openRamFd(item.id, MAX_RAM_PDF_BYTES.toULong())
                val pfd = ParcelFileDescriptor.adoptFd(fd)
                try {
                    val renderer = PdfRenderer(pfd)
                    PdfSession(pfd, renderer)
                } catch (e: Throwable) {
                    runCatching { pfd.close() }
                    throw e
                }
            }
        }
        res.onSuccess { session = it }
            .onFailure { error = it.message ?: "Unable to open PDF in RAM" }
    }

    DisposableEffect(session) {
        val current = session
        onDispose {
            current?.close()
        }
    }

    when {
        session != null -> {
            val s = session!!
            val pageCount = s.renderer.pageCount
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .background(KeroseneObsidian),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                items(pageCount, key = { it }) { pageIdx ->
                    PdfPageCard(
                        renderer = s.renderer,
                        mutex = s.mutex,
                        pageIndex = pageIdx,
                        pageCount = pageCount,
                    )
                }
            }
        }
        error != null -> {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(24.dp),
            ) {
                Text(error!!, color = MaterialTheme.colorScheme.error)
                Text(
                    "Tap the download icon above to save a copy via Android storage.",
                    color = KeroseneMuted,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        else -> CircularProgressIndicator(color = KeroseneAmber)
    }
}

@Composable
private fun PdfPageCard(
    renderer: PdfRenderer,
    mutex: Mutex,
    pageIndex: Int,
    pageCount: Int,
) {
    var pageBmp by remember(renderer, pageIndex) { mutableStateOf<Bitmap?>(null) }
    var aspect by remember(renderer, pageIndex) { mutableFloatStateOf(0.75f) }

    LaunchedEffect(renderer, pageIndex) {
        val rendered = withContext(Dispatchers.IO) {
            mutex.withLock {
                runCatching {
                    renderer.openPage(pageIndex).use { page ->
                        val targetW = 1440
                        val scale = targetW.toFloat() / page.width.coerceAtLeast(1).toFloat()
                        val targetH = (page.height * scale).toInt().coerceIn(1, 3200)
                        val bmp = Bitmap.createBitmap(targetW, targetH, Bitmap.Config.ARGB_8888)
                        bmp.eraseColor(AndroidColor.WHITE)
                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        Pair(bmp, page.width.toFloat() / page.height.coerceAtLeast(1).toFloat())
                    }
                }.getOrNull()
            }
        }
        rendered?.let { (bmp, ratio) ->
            aspect = ratio.coerceIn(0.4f, 2.5f)
            pageBmp = bmp
        }
    }

    DisposableEffect(pageBmp) {
        val bmp = pageBmp
        onDispose {
            bmp?.recycle()
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Surface(
            color = Color.White,
            shape = RoundedCornerShape(6.dp),
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(aspect)
                .clip(RoundedCornerShape(6.dp)),
        ) {
            if (pageBmp != null && !pageBmp!!.isRecycled) {
                Image(
                    bitmap = pageBmp!!.asImageBitmap(),
                    contentDescription = "Page ${pageIndex + 1}",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxSize(),
                )
            } else {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = KeroseneAmber)
                }
            }
        }
        Text(
            "Page ${pageIndex + 1} of $pageCount",
            color = KeroseneMuted,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.align(Alignment.End),
        )
    }
}

@Composable
private fun RamTextViewer(
    vault: MobileVault,
    item: NodeItem,
) {
    var content by remember(item.id) { mutableStateOf<String?>(null) }
    var error by remember(item.id) { mutableStateOf<String?>(null) }

    LaunchedEffect(item.id) {
        val res = withContext(Dispatchers.IO) {
            runCatching {
                val maxLen = minOf(item.size.toLong(), 2L * 1024L * 1024L).toUInt()
                val bytes = vault.readFileRange(item.id, 0u, maxLen)
                try {
                    val str = bytes.toString(Charsets.UTF_8)
                    if (item.size.toLong() > maxLen.toLong()) {
                        "$str\n\n— truncated preview at 2 MiB; export to read full file —"
                    } else {
                        str
                    }
                } finally {
                    bytes.fill(0)
                }
            }
        }
        res.onSuccess { content = it }
            .onFailure { error = it.message ?: "Failed to decrypt text" }
    }

    when {
        content != null -> {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(KeroseneObsidian)
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
            ) {
                Text(
                    text = content!!,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        error != null -> Text(error!!, color = MaterialTheme.colorScheme.error)
        else -> CircularProgressIndicator(color = KeroseneAmber)
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, color = KeroseneMuted, style = MaterialTheme.typography.bodySmall)
        Text(value, style = MaterialTheme.typography.bodySmall)
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = arrayOf("KiB", "MiB", "GiB", "TiB")
    var v = bytes.toDouble()
    var i = -1
    while (v >= 1024.0 && i < units.lastIndex) {
        v /= 1024.0
        i++
    }
    return String.format(Locale.US, "%.1f %s", v, units[i])
}

fun formatDateTime(ms: Long): String {
    val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
    return fmt.format(Date(ms))
}

fun formatDuration(ms: Long): String {
    val totalSec = (ms / 1000).coerceAtLeast(0)
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return if (h > 0) String.format(Locale.US, "%d:%02d:%02d", h, m, s)
    else String.format(Locale.US, "%d:%02d", m, s)
}
