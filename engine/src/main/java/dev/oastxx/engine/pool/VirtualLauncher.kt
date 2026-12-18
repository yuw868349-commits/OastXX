package dev.oastxx.engine.pool

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import dev.oastxx.engine.app.ApkManifest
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
    const val EXTRA_SERVICE = "oast.service"
    const val EXTRA_INTENT = "oast.intent"
    const val EXTRA_TARGET = "oast.target"

    fun prepare(context: Context, slot: SlotProfile): LaunchSpec {
        val app = context.applicationContext
        if (!slot.enabled) throw LaunchException("这个分身已经停用")

        val slots = SlotStore(app)
        slots.ensureWorld(slot)
        val source = resolveApk(app, slot)
        val launch = resolveLaunch(app, slot, source)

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
            launchActivity = launch.activity,
            launchTheme = launch.theme,
            appTheme = launch.appTheme,
            appClass = launch.appClass,
            softInputMode = launch.softInputMode,
            versionName = launch.versionName,
            versionCode = launch.versionCode,
            targetSdk = launch.targetSdk,
            preloadNativeLib = launch.preloadNativeLib,
            providers = launch.providers,
            appMetaData = launch.appMetaData,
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

    /** 虚拟界面自己跳转时，交给池里占位 Activity 的那张票。 */
    fun proxyActivityIntent(spec: LaunchSpec, targetClass: String, original: Intent): Intent =
        Intent().apply {
            setClassName(
                spec.hostPackage,
                PoolLayout.activityStubClass(spec.hostPackage, spec.pool, spec.slotId),
            )
            putExtra(EXTRA_TOKEN, spec.token)
            putExtra(EXTRA_SLOT, spec.slotId)
            putExtra(EXTRA_POOL, spec.pool)
            putExtra(EXTRA_LABEL, spec.label)
            putExtra(EXTRA_TARGET, targetClass)
            putExtra(EXTRA_INTENT, original)
        }

    /** 虚拟 Service 要起、要绑或者要停时，交给同池占位 Service 的那张票。 */
    fun proxyServiceIntent(spec: LaunchSpec, targetClass: String, original: Intent): Intent =
        Intent().apply {
            setClassName(
                spec.hostPackage,
                PoolLayout.serviceStubClass(spec.hostPackage, spec.pool, spec.slotId, targetClass),
            )
            putExtra(EXTRA_TOKEN, spec.token)
            putExtra(EXTRA_SLOT, spec.slotId)
            putExtra(EXTRA_POOL, spec.pool)
            putExtra(EXTRA_LABEL, spec.label)
            putExtra(EXTRA_SERVICE, targetClass)
            putExtra(EXTRA_INTENT, original)
        }

    private data class ApkSource(
        val path: String,
        val imported: Boolean,
        val splits: List<String>,
    )

    private data class LaunchTarget(
        val activity: String,
        val theme: Int,
        val appTheme: Int,
        val appClass: String,
        val softInputMode: Int,
        val versionName: String,
        val versionCode: Long,
        val targetSdk: Int,
        val preloadNativeLib: String,
        val providers: List<ProviderSpec>,
        val appMetaData: List<MetaEntry>,
    )

    private fun resolveLaunch(context: Context, slot: SlotProfile, source: ApkSource): LaunchTarget {
        if (source.imported) {
            val manifest = try {
                ApkManifest.read(File(source.path))
            } catch (e: Exception) {
                throw LaunchException("读不了安装包清单：${e.message ?: "格式不对"}")
            }
            return LaunchTarget(
                activity = manifest.launchActivity,
                theme = manifest.launchTheme,
                appTheme = manifest.appTheme,
                appClass = manifest.appClass,
                softInputMode = manifest.launchSoftInputMode,
                versionName = manifest.versionName,
                versionCode = manifest.versionCode,
                targetSdk = manifest.targetSdk,
                preloadNativeLib = manifest.preloadNativeLib,
                providers = manifest.providers.map { provider ->
                    ProviderSpec(
                        name = provider.name,
                        authorities = provider.authorities,
                        exported = provider.exported,
                        readPermission = provider.readPermission,
                        writePermission = provider.writePermission,
                        grantUriPermissions = provider.grantUriPermissions,
                        metaData = provider.metaData.map { (key, value) ->
                            MetaEntry(key, value.text, value.number)
                        },
                        initOrder = provider.initOrder,
                    )
                },
                appMetaData = manifest.appMetaData.map { (key, value) ->
                    MetaEntry(key, value.text, value.number)
                },
            )
        }

        val pm = context.packageManager
        val pkg = slot.packageName
        val launchClass = try {
            pm.getLaunchIntentForPackage(pkg)?.component?.className
                ?: Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg)
                    .let { pm.queryIntentActivities(it, PackageManager.ResolveInfoFlags.of(0)) }
                    .firstOrNull { it.activityInfo?.packageName == pkg }
                    ?.activityInfo?.name
        } catch (e: Exception) {
            throw LaunchException("查不到 ${slot.label} 的入口界面：${e.message ?: "读取失败"}")
        } ?: throw LaunchException("${slot.label} 没有能打开的入口界面")

        return try {
            val activityInfo = pm.getActivityInfo(ComponentName(pkg, launchClass), 0)
            val appInfo = pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
            val pkgInfo = pm.getPackageInfo(
                pkg,
                PackageManager.GET_PROVIDERS or PackageManager.GET_META_DATA,
            )
            // 入口常挂在 activity-alias 上，真正能实例化的是 targetActivity。
            val realActivity = activityInfo.targetActivity?.takeIf { it.isNotEmpty() } ?: launchClass
            val preloadNativeLib = runCatching {
                ApkManifest.read(File(source.path)).preloadNativeLib
            }.getOrDefault("")
            val providers = pkgInfo.providers.orEmpty().mapNotNull { provider ->
                val name = provider.name.orEmpty()
                val authorities = provider.authority.orEmpty()
                    .split(';').map { it.trim() }.filter { it.isNotEmpty() }
                if (!provider.enabled || name.isEmpty() || authorities.isEmpty()) {
                    null
                } else {
                    ProviderSpec(
                        name = name,
                        authorities = authorities,
                        exported = provider.exported,
                        readPermission = provider.readPermission.orEmpty(),
                        writePermission = provider.writePermission.orEmpty(),
                        grantUriPermissions = provider.grantUriPermissions,
                        metaData = metaOf(provider.metaData),
                        initOrder = provider.initOrder,
                    )
                }
            }
            LaunchTarget(
                activity = realActivity,
                theme = activityInfo.theme,
                appTheme = appInfo.theme,
                appClass = appInfo.className.orEmpty(),
                softInputMode = activityInfo.softInputMode,
                versionName = pkgInfo.versionName.orEmpty(),
                versionCode = pkgInfo.longVersionCode,
                targetSdk = appInfo.targetSdkVersion,
                preloadNativeLib = preloadNativeLib,
                providers = providers,
                appMetaData = metaOf(appInfo.metaData),
            )
        } catch (e: PackageManager.NameNotFoundException) {
            throw LaunchException("应用信息读不到，可能刚被卸载")
        } catch (e: Exception) {
            throw LaunchException("读入口信息失败：${e.message ?: "未知错误"}")
        }
    }

    private fun metaOf(bundle: Bundle?): List<MetaEntry> {
        if (bundle == null) return emptyList()
        val out = ArrayList<MetaEntry>()
        for (key in bundle.keySet()) {
            when (val value = bundle.get(key)) {
                is Int -> out += MetaEntry(key, null, value)
                is Boolean -> out += MetaEntry(key, null, if (value) 1 else 0)
                is String -> out += MetaEntry(key, value, null)
            }
        }
        return out
    }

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
