package dev.oastxx.engine.vm

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.AssetManager
import android.content.res.Configuration
import android.content.res.Resources
import android.util.DisplayMetrics
import dalvik.system.InMemoryDexClassLoader
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.pool.WorkerState
import java.io.File
import java.nio.ByteBuffer
import java.util.zip.ZipFile

class VirtualLoadException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * 一个槽位的虚拟运行环境：资源、类加载器、Application 和虚拟 Context。
 *
 * 所有文件路径都走 VFS 眼里的虚拟路径；宿主私有目录在过滤器装上后已经碰不到了。
 */
class VirtualEnvironment private constructor(
    val spec: LaunchSpec,
    val resources: Resources,
    val classLoader: ClassLoader,
    val context: VirtualContext,
    val application: Application,
    val activityInfo: ActivityInfo,
    val instrumentation: Instrumentation,
) {
    companion object {
        @Volatile
        private var live: VirtualEnvironment? = null

        /** 已经搭到一半或完全搭好的环境；Application.onCreate 里回头查自己的 Provider 时靠它。 */
        internal fun current(spec: LaunchSpec): VirtualEnvironment? =
            live?.takeIf { it.spec.token == spec.token }

        internal fun open(host: Context, spec: LaunchSpec): VirtualEnvironment {
            if (spec.launchActivity.isEmpty()) {
                throw VirtualLoadException("清单里没找到入口 Activity")
            }
            val hiddenOk = HiddenApi.ensureOpen()
            if (!hiddenOk) {
                throw VirtualLoadException(HiddenApi.failureMessage())
            }
            ActivityTaskRouter.install(spec)
            ActivityManagerRouter.install(spec, host)
            val apk = WorkerState.apk ?: throw VirtualLoadException("安装包还没落到槽位里")
            val apkPath = apk.basePath
            val splits = apk.splitPaths
            val assetManager = loadAssets(listOf(apkPath) + splits)
            val metrics = DisplayMetrics().also { it.setTo(host.resources.displayMetrics) }
            val config = Configuration(host.resources.configuration)
            val resources = Resources(assetManager, metrics, config)
            val loader = loadClasses(apkPath, splits, spec.packageName, apk.libraryDir)
            // 先让加载器真正定义一次类，ART 才会给它挂上分配器，后面才能绑定原生库。
            loader.loadClass(spec.launchActivity)
            if (spec.preloadNativeLib.isNotEmpty()) {
                preloadNative(loader, spec.preloadNativeLib)
            }

            val hostInfo = host.applicationInfo
            val dataDir = "/data/user/0/${spec.packageName}"
            val realInfo = if (spec.apkImported) {
                null
            } else {
                runCatching {
                    host.packageManager.getApplicationInfo(
                        spec.packageName,
                        PackageManager.GET_META_DATA,
                    )
                }.getOrNull()
            }
            val appInfo = ApplicationInfo(hostInfo).apply {
                packageName = spec.packageName
                sourceDir = apkPath
                publicSourceDir = apkPath
                splitSourceDirs = splits.takeIf { it.isNotEmpty() }?.toTypedArray()
                splitPublicSourceDirs = splits.takeIf { it.isNotEmpty() }?.toTypedArray()
                this.dataDir = dataDir
                deviceProtectedDataDir = dataDir
                nativeLibraryDir = ensureDir("$dataDir/lib")
                className = spec.appClass.takeIf { it.isNotEmpty() }
                    ?: realInfo?.className?.takeIf { it.isNotEmpty() }
                nonLocalizedLabel = spec.label
                theme = spec.appTheme
                uid = hostInfo.uid
                processName = spec.virtualProcess
                enabled = true
                targetSdkVersion = when {
                    spec.targetSdk > 0 -> spec.targetSdk
                    realInfo != null -> realInfo.targetSdkVersion
                    else -> hostInfo.targetSdkVersion
                }
                metaData = VirtualProviders.metaBundle(spec.appMetaData) ?: realInfo?.metaData
            }
            val activityInfo = ActivityInfo().apply {
                packageName = spec.packageName
                name = spec.launchActivity
                applicationInfo = appInfo
                theme = spec.launchTheme
                softInputMode = spec.softInputMode
                enabled = true
                exported = true
                taskAffinity = spec.packageName
            }
            val packageManager = VirtualPackageManager(
                host.packageManager,
                spec.packageName,
                host.packageName,
                spec.label,
                spec.launchActivity,
                spec.versionName.ifEmpty { "1.0" },
                spec.versionCode,
                appInfo,
                activityInfo,
                resources,
                VirtualProviders.infos(spec, appInfo),
            )
            val context = VirtualContext(
                host,
                spec,
                resources,
                loader,
                packageManager,
                appInfo,
                apkPath,
            )

            val instrumentation = currentInstrumentation()
            val appClassName = spec.appClass.ifEmpty { "android.app.Application" }
            val application = try {
                instrumentation.newApplication(loader, appClassName, context)
            } catch (t: Throwable) {
                throw VirtualLoadException(
                    "Application 起不来：${spec.appClass.ifEmpty { "android.app.Application" }}（${brief(t)}）",
                    t,
                )
            }
            context.virtualApplication = application
            val environment = VirtualEnvironment(
                spec = spec,
                resources = resources,
                classLoader = loader,
                context = context,
                application = application,
                activityInfo = activityInfo,
                instrumentation = instrumentation,
            )
            // 先把环境挂出来再建 Provider：Provider.onCreate 里查自己的 Provider 能拿回这份。
            live = environment
            try {
                VirtualProviders.startAll(spec, environment)
            } catch (t: Throwable) {
                live = null
                throw VirtualLoadException("Provider 起不来（${brief(t)}）", t)
            }
            try {
                instrumentation.callApplicationOnCreate(application)
            } catch (t: Throwable) {
                live = null
                throw VirtualLoadException("Application.onCreate 出错（${brief(t)}）", t)
            }
            return environment
        }

        private fun currentInstrumentation(): Instrumentation {
            val threadClass = Class.forName("android.app.ActivityThread")
            val thread = HiddenApi.method(threadClass, "currentActivityThread").invoke(null)
                ?: throw VirtualLoadException("拿不到 ActivityThread")
            return HiddenApi.method(threadClass, "getInstrumentation").invoke(thread) as? Instrumentation
                ?: throw VirtualLoadException("拿不到 Instrumentation")
        }

        private fun preloadNative(loader: ClassLoader, name: String) {
            val runtimeClass = Class.forName("java.lang.Runtime")
            val runtime = HiddenApi.method(runtimeClass, "getRuntime").invoke(null)
            val loadLibrary = HiddenApi.method(
                runtimeClass,
                "loadLibrary0",
                ClassLoader::class.java,
                String::class.java,
            )
            try {
                loadLibrary.invoke(runtime, loader, name)
            } catch (t: Throwable) {
                val cause = (t as? java.lang.reflect.InvocationTargetException)?.targetException ?: t
                throw VirtualLoadException("原生库预加载失败：lib$name.so（${brief(cause)}）", cause)
            }
        }

        private fun loadAssets(paths: List<String>): AssetManager {
            val manager = try {
                HiddenApi.constructor(AssetManager::class.java).newInstance() as AssetManager
            } catch (t: Throwable) {
                throw VirtualLoadException("建不了 AssetManager（${brief(t)}）", t)
            }
            val addPath = HiddenApi.method(AssetManager::class.java, "addAssetPath", String::class.java)
            for (path in paths) {
                val cookie = try {
                    addPath.invoke(manager, path) as? Int ?: 0
                } catch (t: Throwable) {
                    throw VirtualLoadException("装资源失败（${brief(t)}）", t)
                }
                if (cookie == 0) {
                    throw VirtualLoadException("资源路径装不上：$path")
                }
            }
            return manager
        }

        private fun loadClasses(apkPath: String, splits: List<String>, packageName: String, libraryDir: String): ClassLoader {
            val parent = Activity::class.java.classLoader ?: ClassLoader.getSystemClassLoader().parent
            // 原生库搜索路径必须是宿主看得见的真实目录，链接器的命名空间才肯放行。
            val libPath = libraryDir.ifEmpty { ensureDir("/data/user/0/$packageName/lib") }
            val dexBuffers = readDexBuffers(listOf(apkPath) + splits)
            if (dexBuffers.isNotEmpty()) {
                try {
                    return InMemoryDexClassLoader(dexBuffers.toTypedArray(), libPath, parent)
                } catch (_: Throwable) {
                    // 内存 dex 不吃的话，退到普通的 DexClassLoader。
                }
            }
            ensureDir("/data/user/0/$packageName/code_cache")
            val dexPath = (listOf(apkPath) + splits).joinToString(File.pathSeparator)
            return try {
                dalvik.system.DexClassLoader(
                    dexPath,
                    "/data/user/0/$packageName/code_cache",
                    libPath,
                    parent,
                )
            } catch (t: Throwable) {
                throw VirtualLoadException("类加载器建不起来（${brief(t)}）", t)
            }
        }

        private fun readDexBuffers(paths: List<String>): List<ByteBuffer> {
            val out = ArrayList<ByteBuffer>()
            val dexName = Regex("^classes(\\d*)\\.dex$")
            for (path in paths) {
                val file = File(path)
                if (!file.isFile) throw VirtualLoadException("安装包不在了：$path")
                try {
                    ZipFile(file).use { zip ->
                        val entries = zip.entries().asSequence()
                            .mapNotNull { entry ->
                                val match = dexName.matchEntire(entry.name) ?: return@mapNotNull null
                                val index = match.groupValues[1].toIntOrNull() ?: 1
                                entry to index
                            }
                            .sortedBy { it.second }
                            .toList()
                        for ((entry, _) in entries) {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val buffer = ByteBuffer.allocateDirect(bytes.size)
                            buffer.put(bytes)
                            buffer.position(0)
                            out += buffer
                        }
                    }
                } catch (t: Throwable) {
                    if (out.isNotEmpty()) {
                        // 拆分包读不到就先用已经拿到的，主包有问题才报。
                        if (path == paths.first()) throw VirtualLoadException("读安装包失败（${brief(t)}）", t)
                        continue
                    }
                    throw VirtualLoadException("读安装包失败（${brief(t)}）", t)
                }
            }
            return out
        }

        private fun ensureDir(path: String): String {
            val dir = File(path)
            if (!dir.isDirectory) runCatching { dir.mkdirs() }
            return path
        }

        private fun brief(t: Throwable): String =
            "${t.javaClass.simpleName}: ${t.message.orEmpty().take(120)}"
    }
}