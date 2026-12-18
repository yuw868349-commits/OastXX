package dev.oastxx.app.ui

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import dev.oastxx.app.BuildConfig
import dev.oastxx.engine.app.ApkArchiveStore
import dev.oastxx.engine.app.AppRepository
import dev.oastxx.engine.app.InstalledApp
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.takeCodePoints
import dev.oastxx.engine.slot.SlotId
import dev.oastxx.engine.slot.SlotProfile
import dev.oastxx.engine.slot.SlotStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class AppsState(
    val loading: Boolean = true,
    val apps: List<InstalledApp> = emptyList(),
    val error: String? = null,
)

@Composable
fun HomeScreen() {
    val context = LocalContext.current
    val repository = remember(context) { AppRepository(context) }
    val apkStore = remember(context) { ApkArchiveStore(context) }
    val store = remember(context) { SlotStore(context) }
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    var slots by remember { mutableStateOf<List<SlotProfile>>(emptyList()) }
    var slotsLoaded by remember { mutableStateOf(false) }
    var appsState by remember { mutableStateOf(AppsState()) }
    var importedApps by remember { mutableStateOf<Map<String, InstalledApp>>(emptyMap()) }
    var importing by remember { mutableStateOf(false) }
    var reloadToken by remember { mutableIntStateOf(0) }

    var pickerOpen by remember { mutableStateOf(false) }
    var settingsOpen by remember { mutableStateOf(false) }
    var renameTarget by remember { mutableStateOf<SlotProfile?>(null) }
    var deleteTarget by remember { mutableStateOf<SlotProfile?>(null) }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            runCatching {
                val list = store.list()
                val metas = list.asSequence()
                    .mapNotNull { it.apkSha256 }
                    .distinct()
                    .mapNotNull { apkStore.inspect(it) }
                    .associate { it.packageName to InstalledApp(it.packageName, it.label, it.icon) }
                list to metas
            }.getOrNull()
        }
        slots = loaded?.first ?: emptyList()
        importedApps = loaded?.second ?: emptyMap()
        slotsLoaded = true
    }

    LaunchedEffect(reloadToken) {
        appsState = AppsState(loading = true)
        appsState = withContext(Dispatchers.IO) {
            runCatching { repository.load() }.fold(
                onSuccess = { AppsState(loading = false, apps = it) },
                onFailure = { AppsState(loading = false, error = it.message ?: "读不到应用列表") },
            )
        }
    }

    val createSlot: (InstalledApp) -> Unit = { app ->
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { store.create(app.packageName, app.label) }
            }
            val created = result.getOrElse { error ->
                snackbar.showSnackbar("建分身失败：${error.message ?: "未知错误"}")
                return@launch
            }
            if (created == null) {
                snackbar.showSnackbar("分身已满 ${SlotId.MAX} 个，先删一个")
                return@launch
            }
            slots = withContext(Dispatchers.IO) {
                runCatching { store.list() }.getOrDefault(slots + created)
            }
            pickerOpen = false
            snackbar.showSnackbar("已创建：${created.label} · 分身 ${created.id.raw.toString().padStart(2, '0')}")
        }
    }

    val importApk: (Uri) -> Unit = { uri ->
        scope.launch {
            importing = true
            val result = try {
                withContext(Dispatchers.IO) { runCatching { apkStore.import(uri) } }
            } finally {
                importing = false
            }
            val imported = result.getOrElse { error ->
                snackbar.showSnackbar("导入失败：${error.message ?: "读不了这个文件"}")
                return@launch
            }
            val created = withContext(Dispatchers.IO) {
                runCatching { store.create(imported.packageName, imported.label, imported.sha256) }
            }.getOrElse { error ->
                withContext(Dispatchers.IO) {
                    val stillUsed = runCatching {
                        store.list().any { it.apkSha256 == imported.sha256 }
                    }.getOrDefault(false)
                    if (!stillUsed) apkStore.delete(imported.sha256)
                }
                snackbar.showSnackbar("建分身失败：${error.message ?: "未知错误"}")
                return@launch
            }
            if (created == null) {
                withContext(Dispatchers.IO) {
                    val stillUsed = runCatching {
                        store.list().any { it.apkSha256 == imported.sha256 }
                    }.getOrDefault(false)
                    if (!stillUsed) apkStore.delete(imported.sha256)
                }
                snackbar.showSnackbar("分身已满 ${SlotId.MAX} 个，先删一个")
                return@launch
            }
            importedApps = importedApps + (
                imported.packageName to InstalledApp(imported.packageName, imported.label, imported.icon)
            )
            slots = withContext(Dispatchers.IO) {
                runCatching { store.list() }.getOrDefault(slots + created)
            }
            pickerOpen = false
            snackbar.showSnackbar("已导入：${created.label} · 分身 ${created.id.raw.toString().padStart(2, '0')}")
        }
    }

    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importApk(uri)
    }

    val launchSlot: (SlotProfile) -> Unit = { slot ->
        scope.launch {
            val prepared = withContext(Dispatchers.IO) {
                runCatching { VirtualLauncher.prepare(context, slot) }
            }
            prepared.fold(
                onSuccess = { spec ->
                    val started = runCatching { VirtualLauncher.start(context, spec) }
                    if (started.isFailure) {
                        snackbar.showSnackbar("打不开：${started.exceptionOrNull()?.message ?: "启动失败"}")
                    }
                },
                onFailure = { error ->
                    snackbar.showSnackbar("打不开：${error.message ?: "启动失败"}")
                },
            )
        }
    }

    val appsByPackage = remember(appsState.apps, importedApps) {
        appsState.apps.associateBy { it.packageName } + importedApps
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(
                        MaterialTheme.colorScheme.background,
                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                    ),
                ),
            ),
    ) {
        Scaffold(
            containerColor = Color.Transparent,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbar) },
        ) { innerPadding ->
            LazyVerticalGrid(
                columns = GridCells.Fixed(4),
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 36.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    Header(onAdd = { pickerOpen = true }, onSettings = { settingsOpen = true })
                }

                item(span = { GridItemSpan(maxLineSpan) }) {
                    SlotsSection(
                        slots = slots,
                        appsByPackage = appsByPackage,
                        loaded = slotsLoaded,
                        onLaunch = launchSlot,
                        onRename = { renameTarget = it },
                        onDelete = { deleteTarget = it },
                    )
                }

                item(span = { GridItemSpan(maxLineSpan) }) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "手机里的应用",
                            style = MaterialTheme.typography.titleLarge,
                            modifier = Modifier.weight(1f),
                        )
                        if (!appsState.loading && appsState.error == null) {
                            Text(
                                text = "${appsState.apps.size} 个",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                when {
                    appsState.loading -> {
                        item(span = { GridItemSpan(maxLineSpan) }) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 42.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                CircularProgressIndicator(
                                    strokeWidth = 2.dp,
                                    modifier = Modifier.size(28.dp),
                                )
                            }
                        }
                    }

                    appsState.error != null -> {
                        item(span = { GridItemSpan(maxLineSpan) }) {
                            ErrorPanel(
                                message = appsState.error ?: "",
                                onRetry = { reloadToken += 1 },
                            )
                        }
                    }

                    appsState.apps.isEmpty() -> {
                        item(span = { GridItemSpan(maxLineSpan) }) {
                            Text(
                                text = "手机里没找到能点开的应用。",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    else -> {
                        items(appsState.apps, key = { it.packageName }) { app ->
                            AppTile(app = app, onClick = { createSlot(app) })
                        }
                    }
                }
            }
        }
    }

    if (pickerOpen) {
        PickerSheet(
            state = appsState,
            importing = importing,
            onDismiss = { if (!importing) pickerOpen = false },
            onPick = createSlot,
            onPickApk = {
                apkPicker.launch(
                    arrayOf(
                        "application/vnd.android.package-archive",
                        "application/octet-stream",
                        "application/zip",
                    ),
                )
            },
        )
    }

    if (settingsOpen) {
        SettingsDialog(onDismiss = { settingsOpen = false })
    }

    renameTarget?.let { target ->
        RenameDialog(
            target = target,
            onDismiss = { renameTarget = null },
            onConfirm = { newName ->
                scope.launch {
                    val ok = withContext(Dispatchers.IO) {
                        runCatching { store.rename(target.id, newName) }.getOrDefault(false)
                    }
                    renameTarget = null
                    if (ok) {
                        slots = withContext(Dispatchers.IO) {
                            runCatching { store.list() }.getOrDefault(slots)
                        }
                        snackbar.showSnackbar("改好了")
                    } else {
                        snackbar.showSnackbar("名字没改成")
                    }
                }
            },
        )
    }

    deleteTarget?.let { target ->
        DeleteDialog(
            target = target,
            onDismiss = { deleteTarget = null },
            onConfirm = {
                scope.launch {
                    val ok = withContext(Dispatchers.IO) {
                        runCatching { store.remove(target.id) }.getOrDefault(false)
                    }
                    deleteTarget = null
                    if (ok) {
                        val remaining = withContext(Dispatchers.IO) {
                            runCatching {
                                val list = store.list()
                                val sha = target.apkSha256
                                if (sha != null && list.none { it.apkSha256 == sha }) {
                                    apkStore.delete(sha)
                                }
                                list
                            }.getOrDefault(slots.filterNot { it.id == target.id })
                        }
                        slots = remaining
                        importedApps = importedApps.filterKeys { pkg -> remaining.any { it.packageName == pkg } }
                        snackbar.showSnackbar("删掉了：${target.label}")
                    } else {
                        snackbar.showSnackbar("没找到这个分身")
                    }
                }
            },
        )
    }
}

@Composable
private fun Header(onAdd: () -> Unit, onSettings: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "OastXX",
                style = MaterialTheme.typography.titleLarge,
                fontFamily = FontFamily.Serif,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                onClick = onSettings,
                modifier = Modifier
                    .size(42.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.8f)),
            ) {
                Icon(
                    imageVector = Icons.Default.Settings,
                    contentDescription = "设置",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }
        }

        Spacer(Modifier.height(18.dp))

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(32.dp))
                .background(
                    Brush.linearGradient(
                        listOf(
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.82f),
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.72f),
                        ),
                    ),
                )
                .padding(horizontal = 22.dp, vertical = 22.dp),
        ) {
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.72f),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.secondary),
                    )
                    Spacer(Modifier.width(7.dp))
                    Text(
                        text = "本地运行 · 免 root",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Spacer(Modifier.height(16.dp))

            Text(
                text = "一个应用，\n几个分身。",
                style = MaterialTheme.typography.displaySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )

            Spacer(Modifier.height(10.dp))

            Text(
                text = "数据分开存，伪装各自一套。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Spacer(Modifier.height(20.dp))

            Button(
                onClick = onAdd,
                shape = RoundedCornerShape(18.dp),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 0.dp),
                modifier = Modifier.height(48.dp),
            ) {
                Icon(
                    imageVector = Icons.Default.Add,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("添加应用")
            }
        }
    }
}

@Composable
private fun SlotsSection(
    slots: List<SlotProfile>,
    appsByPackage: Map<String, InstalledApp>,
    loaded: Boolean,
    onLaunch: (SlotProfile) -> Unit,
    onRename: (SlotProfile) -> Unit,
    onDelete: (SlotProfile) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = "我的分身",
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(12.dp))

        if (!loaded) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(96.dp),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(24.dp))
            }
            return@Column
        }

        if (slots.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.78f),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(24.dp)),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 18.dp, vertical = 18.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.surfaceVariant),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Default.Add,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Spacer(Modifier.width(14.dp))
                    Column {
                        Text(
                            text = "还没分身",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "从下面挑个应用，点一下建一个。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                contentPadding = PaddingValues(end = 8.dp),
            ) {
                items(slots, key = { it.id.raw }) { slot ->
                    SlotCard(
                        slot = slot,
                        app = appsByPackage[slot.packageName],
                        onLaunch = { onLaunch(slot) },
                        onRename = { onRename(slot) },
                        onDelete = { onDelete(slot) },
                    )
                }
            }
        }
    }
}

@Composable
private fun SlotCard(
    slot: SlotProfile,
    app: InstalledApp?,
    onLaunch: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }

    Surface(
        shape = RoundedCornerShape(26.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
        modifier = Modifier
            .width(166.dp)
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(26.dp))
            .clickable(onClick = onLaunch),
    ) {
        Column(modifier = Modifier.padding(start = 16.dp, end = 10.dp, top = 14.dp, bottom = 16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                AppIcon(bitmap = app?.icon, label = slot.label, size = 48.dp)
                Spacer(Modifier.weight(1f))
                Box {
                    IconButton(
                        onClick = { menuOpen = true },
                        modifier = Modifier.size(32.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.MoreVert,
                            contentDescription = "管理分身",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text("重命名") },
                            leadingIcon = {
                                Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            onClick = {
                                menuOpen = false
                                onRename()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("删除") },
                            leadingIcon = {
                                Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            onClick = {
                                menuOpen = false
                                onDelete()
                            },
                        )
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            Text(
                text = slot.label,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text = "分身 ${slot.id.raw.toString().padStart(2, '0')}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun AppTile(app: InstalledApp, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(top = 4.dp, bottom = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box {
            AppIcon(bitmap = app.icon, label = app.label, size = 56.dp)
            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .offset(x = 2.dp, y = 2.dp)
                    .size(20.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Default.Add,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.size(13.dp),
                )
            }
        }
        Spacer(Modifier.height(7.dp))
        Text(
            text = app.label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun AppIcon(bitmap: Bitmap?, label: String, size: Dp) {
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.26f))
            .background(MaterialTheme.colorScheme.surfaceVariant),
        contentAlignment = Alignment.Center,
    ) {
        if (bitmap != null) {
            Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = label,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text(
                text = label.trim().firstOrNull()?.uppercase() ?: "?",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ErrorPanel(message: String, onRetry: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(22.dp)),
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("应用列表没读出来", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(2.dp))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = onRetry) { Text("再试") }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PickerSheet(
    state: AppsState,
    importing: Boolean,
    onDismiss: () -> Unit,
    onPick: (InstalledApp) -> Unit,
    onPickApk: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var query by remember { mutableStateOf("") }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
        dragHandle = { BottomSheetDefaults.DragHandle(color = MaterialTheme.colorScheme.outline) },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "选个应用",
                    style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onDismiss) {
                    Icon(Icons.Default.Close, contentDescription = "关闭")
                }
            }

            Spacer(Modifier.height(10.dp))

            Button(
                onClick = onPickApk,
                enabled = !importing,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
            ) {
                if (importing) {
                    CircularProgressIndicator(
                        strokeWidth = 2.dp,
                        modifier = Modifier.size(16.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Icon(
                        imageVector = Icons.Default.Add,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(if (importing) "正在导入…" else "选个 APK 文件")
            }

            Spacer(Modifier.height(12.dp))

            OutlinedTextField(
                value = query,
                onValueChange = { query = it.takeCodePoints(40) },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("搜手机里的应用") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                shape = RoundedCornerShape(18.dp),
            )

            Spacer(Modifier.height(14.dp))

            val keyword = query.trim()
            val filtered = remember(state.apps, keyword) {
                if (keyword.isEmpty()) {
                    state.apps
                } else {
                    state.apps.filter {
                        it.label.contains(keyword, ignoreCase = true) ||
                            it.packageName.contains(keyword, ignoreCase = true)
                    }
                }
            }

            when {
                state.loading -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(180.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(26.dp))
                    }
                }

                state.error != null -> {
                    Text(
                        text = state.error,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 24.dp),
                    )
                }

                filtered.isEmpty() -> {
                    Text(
                        text = "没找到。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 24.dp),
                    )
                }

                else -> {
                    LazyVerticalGrid(
                        columns = GridCells.Fixed(4),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 430.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                        contentPadding = PaddingValues(bottom = 8.dp),
                    ) {
                        items(filtered, key = { it.packageName }) { app ->
                            AppTile(app = app, onClick = { onPick(app) })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RenameDialog(
    target: SlotProfile,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var name by remember(target.id) { mutableStateOf(target.label) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("改个名字") },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.takeCodePoints(32) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(name) },
                enabled = name.isNotBlank(),
            ) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("算了") }
        },
    )
}

@Composable
private fun DeleteDialog(
    target: SlotProfile,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("删掉这个分身？") },
        text = { Text("「${target.label}」的档案会被删掉。这一步收不回来。") },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
            ) {
                Text("删除")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("留着") }
        },
    )
}

@Composable
private fun SettingsDialog(onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(modifier = Modifier.padding(24.dp)) {
                Text(
                    text = "OastXX",
                    style = MaterialTheme.typography.headlineSmall,
                    fontFamily = FontFamily.Serif,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "版本 ${BuildConfig.VERSION_NAME}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Spacer(Modifier.height(18.dp))

                InfoRow("运行环境", "Android 15 / 16 · arm64")
                InfoRow("许可", "GPL-3.0")

                Spacer(Modifier.height(14.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onDismiss) {
                        Text("知道了", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(86.dp),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}