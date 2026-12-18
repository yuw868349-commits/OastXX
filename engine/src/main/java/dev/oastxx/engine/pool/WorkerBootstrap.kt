package dev.oastxx.engine.pool

import android.content.Context
import android.os.Process
import android.system.Os
import dev.oastxx.engine.jni.OastNative
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** 装完过滤器后还能看的只有内存，APK 路径也提前定好。 */
data class VirtualApkFiles(
    val basePath: String,
    val splitPaths: List<String>,
    val libraryDir: String,
)

object WorkerState {
    @Volatile
    var ready: Boolean = false
        internal set

    @Volatile
    var spec: LaunchSpec? = null
        internal set

    @Volatile
    var apk: VirtualApkFiles? = null
        internal set

    @Volatile
    var error: String? = null
        internal set
}

/**
 * 工人进程的起跑线。
 *
 * 顺序卡得很死：读租约、把导入的 APK 放进槽位私有目录、写回 pid，
 * 最后才装系统调用运行时；装完之后这里不再碰宿主的文件。
 */
object WorkerBootstrap {
    @Synchronized
    fun bringUp(context: Context, pool: Int): Boolean {
        if (WorkerState.ready) return true
        if (WorkerState.error != null) return false

        val app = context.applicationContext
        val store = PoolStore(app)
        val spec = store.read(pool)
        if (spec == null) return fail("进程池 $pool 没找到启动任务")
        if (spec.pool != pool || spec.hostPackage != app.packageName) {
            return fail("进程池启动说明和当前进程对不上")
        }

        val filesDir = app.filesDir
        val db = File(filesDir, "oast/state.db")
        if (!db.isFile) return fail("状态库还没准备好")

        val slotDir = File(filesDir, "oast/slots/${spec.slotId}")
        val dataRoot = File(slotDir, "data")
        val externalRoot = app.getExternalFilesDir(null)
            ?.let { File(it, "oast/slots/${spec.slotId}/external") }
            ?: File(slotDir, "external")
        val sdcard = File(externalRoot, "sdcard")
        if (!dataRoot.isDirectory && !dataRoot.mkdirs()) return fail("建不了槽位数据目录")
        if (!sdcard.isDirectory && !sdcard.mkdirs()) return fail("建不了槽位外部目录")
        val libDir = File(dataRoot, "lib")
        if (!libDir.isDirectory && !libDir.mkdirs()) return fail("建不了槽位原生库目录")

        val basePath: String
        if (spec.apkImported) {
            val source = File(spec.apkPath)
            if (!source.isFile) return fail("导入的安装包不在了，重新导入一次")
            val target = File(dataRoot, "base.apk")
            try {
                stageFile(source, target)
            } catch (t: Throwable) {
                return fail("安装包搬不进槽位：${t.message ?: t.javaClass.simpleName}")
            }
            basePath = "/data/user/0/${spec.packageName}/base.apk"
        } else {
            if (!File(spec.apkPath).isFile) return fail("手机里找不到这个安装包")
            basePath = spec.apkPath
        }
        for (split in spec.splitPaths) {
            if (!File(split).isFile) return fail("拆分包文件不全")
        }
        try {
            extractNativeLibs(libDir, listOf(spec.apkPath) + spec.splitPaths)
        } catch (t: Throwable) {
            return fail("原生库解不出来：${t.message ?: t.javaClass.simpleName}")
        }

        val claimed = try {
            store.markBooted(pool, spec.token, Process.myPid(), System.currentTimeMillis())
        } catch (t: Throwable) {
            return fail("进程池租约写不进去：${t.message ?: t.javaClass.simpleName}")
        }
        if (!claimed) return fail("这次启动已经被取消或顶掉了")

        try {
            OastNative.nativeInstallRuntime(
                db.absolutePath,
                dataRoot.absolutePath,
                externalRoot.absolutePath,
                app.packageName,
                spec.slotId,
            )
        } catch (t: Throwable) {
            return fail(t.message ?: "系统调用运行时没装上")
        }

        WorkerState.spec = spec
        WorkerState.apk = VirtualApkFiles(basePath, spec.splitPaths, libDir.absolutePath)
        WorkerState.ready = true
        return true
    }

    private fun fail(message: String): Boolean {
        WorkerState.error = message
        return false
    }

    private fun stageFile(source: File, target: File) {
        if (target.isFile && target.length() == source.length()) return
        val parent = target.parentFile
            ?: throw IllegalStateException("槽位目录不对")
        if (!parent.isDirectory && !parent.mkdirs()) {
            throw IllegalStateException("建不了槽位目录")
        }
        val temp = File(parent, "base.apk.tmp")
        if (temp.exists() && !temp.delete()) throw IllegalStateException("旧的临时文件删不掉")
        try {
            try {
                Os.link(source.absolutePath, temp.absolutePath)
            } catch (_: Throwable) {
                copyFile(source, temp)
            }
            try {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    private fun extractNativeLibs(dest: File, apkPaths: List<String>) {
        val prefix = "lib/arm64-v8a/"
        for (path in apkPaths) {
            val apk = File(path)
            if (!apk.isFile) continue
            java.util.zip.ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    if (!name.startsWith(prefix) || !name.endsWith(".so")) continue
                    val fileName = name.substring(prefix.length)
                    if (fileName.isEmpty() || fileName.contains('/')) continue
                    val target = File(dest, fileName)
                    if (entry.size > 0 && target.isFile && target.length() == entry.size) continue
                    val temp = File(dest, "$fileName.tmp")
                    if (temp.exists()) temp.delete()
                    try {
                        zip.getInputStream(entry).use { input ->
                            FileOutputStream(temp).use { output ->
                                val buffer = ByteArray(256 * 1024)
                                while (true) {
                                    val read = input.read(buffer)
                                    if (read < 0) break
                                    output.write(buffer, 0, read)
                                }
                                output.fd.sync()
                            }
                        }
                        if (!temp.renameTo(target)) {
                            Files.move(
                                temp.toPath(),
                                target.toPath(),
                                StandardCopyOption.REPLACE_EXISTING,
                            )
                        }
                    } finally {
                        if (temp.exists()) temp.delete()
                    }
                }
            }
        }
    }

    private fun copyFile(source: File, target: File) {
        FileInputStream(source).use { input ->
            FileOutputStream(target).use { output ->
                val buffer = ByteArray(256 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    output.write(buffer, 0, read)
                }
                output.fd.sync()
            }
        }
    }
}
