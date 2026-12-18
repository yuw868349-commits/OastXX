package dev.oastxx.engine.pool

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import dev.oastxx.engine.slot.SlotProfile
import dev.oastxx.engine.slot.SlotStore
import java.io.File
import java.util.UUID

class LaunchException(message: String) : Exception(message)

/** 主进程里的启动入口：备好安装包路径和租约，再点起对应的占位 Activity。 */
object VirtualLauncher {
    const val EXTRA_TOKEN = "oast.token"
    const val EXTRA_SLOT = "oast.slot"
    const val EXTRA_POOL = "oast.pool"
    const val EXTRA_LABEL = "oast.label"

    fun prepare(context: Context, slot: SlotProfile): LaunchSpec {
        val app = context.applicationContext
        if (!slot.enabled) throw LaunchException("这个分身已经停用")

        val slots = SlotStore(app)
        slots.ensureWorld(slot)
        val source = resolveApk(app, slot)

        val request = LaunchSpec(
            token = UUID.randomUUID().toString(),
            pool = 0,
            slotId = slot.id.raw,
            packageName = slot.packageName,
            label = slot.label,
            hostPackage = app.packageName,
            apkPath = source.path,
            apkImported = source.imported,
            splitPaths = source.splits,
            virtualProcess = slot.packageName,
            launchedAtMs = System.currentTimeMillis(),
        )
        return PoolStore(app).allocate(request)
    }

    fun start(context: Context, spec: LaunchSpec) {
        val intent = Intent().apply {
            setClassName(
                spec.hostPackage,
                PoolLayout.activityStubClass(spec.hostPackage, spec.pool, spec.slotId),
            )
            putExtra(EXTRA_TOKEN, spec.token)
            putExtra(EXTRA_SLOT, spec.slotId)
            putExtra(EXTRA_POOL, spec.pool)
            putExtra(EXTRA_LABEL, spec.label)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    private data class ApkSource(
        val path: String,
        val imported: Boolean,
        val splits: List<String>,
    )

    private fun resolveApk(context: Context, slot: SlotProfile): ApkSource {
        val sha = slot.apkSha256
        if (sha != null) {
            val file = File(context.filesDir, "oast/apks/$sha.apk")
            if (!file.isFile) throw LaunchException("安装包不在了，重新导入一次")
            return ApkSource(file.absolutePath, true, emptyList())
        }

        val info = try {
            context.packageManager.getApplicationInfo(
                slot.packageName,
                PackageManager.ApplicationInfoFlags.of(0),
            )
        } catch (_: PackageManager.NameNotFoundException) {
            throw LaunchException("手机里找不到 ${slot.packageName}")
        }
        val path = info.sourceDir ?: throw LaunchException("这个应用没有安装包路径")
        if (!File(path).isFile) throw LaunchException("这个应用的安装包读不到")
        val splits = info.splitSourceDirs
            ?.filter { !it.isNullOrEmpty() && File(it).isFile }
            ?: emptyList()
        return ApkSource(path, false, splits)
    }
}
