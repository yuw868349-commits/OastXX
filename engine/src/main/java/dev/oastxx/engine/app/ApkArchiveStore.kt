package dev.oastxx.engine.app

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import androidx.core.graphics.drawable.toBitmap
import dev.oastxx.engine.takeCodePoints
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.UUID

/** 从外面拖进来的 APK，落盘后留下的那点信息。 */
data class ImportedApk(
    val sha256: String,
    val packageName: String,
    val label: String,
    val icon: Bitmap?,
    val sizeBytes: Long,
)

class ApkImportException(message: String) : Exception(message)

/**
 * APK 收件箱。
 *
 * 按内容的 SHA-256 存一份，重名的看内容，不看文件名。
 * 先写临时文件，验完包再搬到 apks 目录，半截东西不会留下来。
 */
class ApkArchiveStore(context: Context) {
    private val appContext = context.applicationContext
    private val pm = appContext.packageManager
    private val root = File(appContext.filesDir, "oast")
    private val apksDir = File(root, "apks")
    private val tmpDir = File(root, "tmp")
    private val gate = Any()

    fun import(uri: Uri): ImportedApk {
        if (!tmpDir.isDirectory && !tmpDir.mkdirs()) {
            throw ApkImportException("建不了临时目录")
        }
        val temp = File(tmpDir, "in-${UUID.randomUUID()}.apk")
        var moved = false
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            var total = 0L
            val input = appContext.contentResolver.openInputStream(uri)
                ?: throw ApkImportException("这个文件打不开")
            input.use { source ->
                temp.outputStream().use { target ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = source.read(buffer)
                        if (read < 0) break
                        total += read
                        if (total > MAX_APK_BYTES) {
                            throw ApkImportException("APK 超过 2GB，先把里面的东西删干净再装")
                        }
                        digest.update(buffer, 0, read)
                        target.write(buffer, 0, read)
                    }
                }
            }
            if (total == 0L) throw ApkImportException("空文件，装不了")
            val sha256 = digest.digest().toHex()

            val archive = inspectFile(temp, sha256, total)
                ?: throw ApkImportException("这不像个能装的 APK")
            if (archive.packageName == appContext.packageName) {
                throw ApkImportException("自己不能套自己")
            }

            if (!apksDir.isDirectory && !apksDir.mkdirs()) {
                throw ApkImportException("建不了 APK 目录")
            }
            val target = File(apksDir, "$sha256.apk")
            synchronized(gate) {
                if (!target.isFile) {
                    try {
                        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
                    } catch (_: AtomicMoveNotSupportedException) {
                        try {
                            Files.move(temp.toPath(), target.toPath())
                        } catch (_: FileAlreadyExistsException) {
                            // 另一个线程先搬完了，用它的。
                        }
                    } catch (_: FileAlreadyExistsException) {
                        // 同上。
                    }
                    moved = target.isFile && !temp.exists()
                }
            }
            if (!target.isFile) throw ApkImportException("APK 落盘失败")
            return archive
        } catch (e: FileNotFoundException) {
            throw ApkImportException("文件不在了")
        } catch (e: IOException) {
            throw ApkImportException("读文件出错：${e.message ?: "io"}")
        } finally {
            if (!moved && temp.exists()) temp.delete()
        }
    }

    /** 已落盘 APK 的信息。文件不在或坏了就返回 null。 */
    fun inspect(sha256: String): ImportedApk? {
        if (!SHA256_PATTERN.matches(sha256)) return null
        val file = File(apksDir, "$sha256.apk")
        if (!file.isFile) return null
        return runCatching { inspectFile(file, sha256, file.length()) }.getOrNull()
    }

    fun delete(sha256: String): Boolean {
        if (!SHA256_PATTERN.matches(sha256)) return false
        return synchronized(gate) { File(apksDir, "$sha256.apk").delete() }
    }

    private fun inspectFile(file: File, sha256: String, sizeBytes: Long): ImportedApk? {
        val info = pm.getPackageArchiveInfo(
            file.absolutePath,
            PackageManager.PackageInfoFlags.of(0),
        ) ?: return null
        val appInfo = info.applicationInfo ?: return null
        val packageName = info.packageName.orEmpty()
        if (packageName.isEmpty()) return null
        if (!info.splitNames.isNullOrEmpty()) {
            throw ApkImportException("这是拆分包，合不成完整 APK 的话先别装")
        }

        val minSdk = appInfo.minSdkVersion
        if (minSdk > 0 && minSdk > Build.VERSION.SDK_INT) {
            throw ApkImportException("这个 APK 要 API $minSdk，这台机器只有 ${Build.VERSION.SDK_INT}")
        }

        appInfo.sourceDir = file.absolutePath
        appInfo.publicSourceDir = file.absolutePath
        val label = runCatching { appInfo.loadLabel(pm).toString() }
            .getOrNull()
            ?.trim()
            .orEmpty()
            .ifEmpty { packageName }
        val icon = runCatching {
            appInfo.loadIcon(pm).toBitmap(width = 96, height = 96, config = Bitmap.Config.ARGB_8888)
        }.getOrNull()

        return ImportedApk(
            sha256 = sha256,
            packageName = packageName,
            label = label.takeCodePoints(64),
            icon = icon,
            sizeBytes = sizeBytes,
        )
    }

    companion object {
        private const val MAX_APK_BYTES = 2L * 1024 * 1024 * 1024
        private val SHA256_PATTERN = Regex("^[0-9a-f]{64}$")
    }
}

private fun ByteArray.toHex(): String {
    val out = StringBuilder(size * 2)
    for (byte in this) {
        val value = byte.toInt() and 0xff
        out.append(HEX[value ushr 4])
        out.append(HEX[value and 0x0f])
    }
    return out.toString()
}

private const val HEX = "0123456789abcdef"
