package dev.oastxx.engine.pool

import android.app.ActivityManager
import android.content.Context
import android.os.Process
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * 进程池租约。
 *
 * 一个 `:pN` 同一时刻只跑一个槽位的一套虚拟进程；主进程启动前写租约，
 * 工人进程启动时认领并把 pid 写回。租约文件放宿主私有目录，装过滤器前读写。
 */
class PoolStore(context: Context) {
    private val appContext = context.applicationContext
    private val root = File(appContext.filesDir, "oast/run")
    private val lockFile = File(root, "pool.lock")
    private val activityManager =
        appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager

    fun read(pool: Int): LaunchSpec? {
        if (pool !in 0 until PoolLayout.COUNT) return null
        return readUnlocked(pool)
    }

    /** 给一次启动挑池：同槽同进程优先复用还活着的池，否则找空闲的。 */
    fun allocate(base: LaunchSpec): LaunchSpec = locked {
        val now = base.launchedAtMs
        val current = (0 until PoolLayout.COUNT).mapNotNull { readUnlocked(it) }

        val same = current.firstOrNull {
            it.slotId == base.slotId &&
                it.virtualProcess == base.virtualProcess &&
                isLive(it, now)
        }
        if (same != null) {
            val kept = base.copy(
                pool = same.pool,
                token = same.token,
                pid = same.pid,
                bootedAtMs = same.bootedAtMs,
            )
            writeUnlocked(kept)
            return@locked kept
        }

        val occupied = current.filter { isLive(it, now) }.mapTo(HashSet()) { it.pool }
        val preferred = PoolLayout.preferredPool(base.slotId, base.virtualProcess)
        val pool = when {
            preferred !in occupied -> preferred
            else -> (0 until PoolLayout.COUNT).firstOrNull { it !in occupied }
                ?: throw PoolFullException("分身进程池满了（${PoolLayout.COUNT} 个），先关掉几个在跑的分身")
        }
        val chosen = base.copy(pool = pool, pid = 0, bootedAtMs = 0L)
        writeUnlocked(chosen)
        chosen
    }

    /** 工人进程认领租约，装过滤器之前调用。返回 false 说明租约已经被换掉或删了。 */
    fun markBooted(pool: Int, token: String, pid: Int, bootedAtMs: Long): Boolean = locked {
        val current = readUnlocked(pool) ?: return@locked false
        if (current.token != token) return@locked false
        writeUnlocked(current.copy(pid = pid, bootedAtMs = bootedAtMs))
        true
    }

    /** 删分身时收走它的租约，顺手掐掉还活着的工人进程。 */
    fun releaseSlot(slotId: Int) {
        locked {
            for (pool in 0 until PoolLayout.COUNT) {
                val spec = readUnlocked(pool) ?: continue
                if (spec.slotId != slotId) continue
                fileFor(pool).delete()
                val expected = PoolLayout.processName(spec.hostPackage, pool)
                if (spec.pid > 0 && spec.pid != Process.myPid() && matchesProcess(spec.pid, expected)) {
                    runCatching { Process.killProcess(spec.pid) }
                }
            }
        }
    }

    private fun readUnlocked(pool: Int): LaunchSpec? {
        val file = fileFor(pool)
        if (!file.isFile) return null
        val text = runCatching { file.readText() }.getOrNull() ?: return null
        val spec = runCatching { LaunchSpec.fromJson(text) }.getOrNull() ?: return null
        return spec.takeIf { it.pool == pool }
    }

    private fun writeUnlocked(spec: LaunchSpec) {
        if (!root.isDirectory && !root.mkdirs()) {
            throw IllegalStateException("建不了进程池目录：${root.absolutePath}")
        }
        val target = fileFor(spec.pool)
        val temp = File(root, "pool-${spec.pool}.json.tmp")
        val bytes = spec.toJson().toByteArray(Charsets.UTF_8)
        try {
            FileOutputStream(temp).use { out ->
                out.write(bytes)
                out.fd.sync()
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

    private fun isLive(spec: LaunchSpec, nowMs: Long): Boolean {
        if (spec.pid > 0) {
            val expected = PoolLayout.processName(spec.hostPackage, spec.pool)
            return matchesProcess(spec.pid, expected)
        }
        val age = nowMs - spec.launchedAtMs
        return age in 0..START_GRACE_MS
    }

    private fun matchesProcess(pid: Int, expected: String): Boolean {
        val listed = runCatching { activityManager?.runningAppProcesses }
            .getOrNull()
            ?.firstOrNull { it.pid == pid }
        if (listed != null) return listed.processName == expected
        val cmdline = runCatching {
            val raw = File("/proc/$pid/cmdline").readBytes()
            val end = raw.indexOf(0.toByte()).let { if (it < 0) raw.size else it }
            String(raw, 0, end, Charsets.UTF_8)
        }.getOrNull() ?: return false
        return cmdline == expected
    }

    private fun <T> locked(block: () -> T): T = synchronized(localLock) {
        if (!root.isDirectory && !root.mkdirs()) {
            throw IllegalStateException("建不了进程池目录：${root.absolutePath}")
        }
        RandomAccessFile(lockFile, "rw").use { raf ->
            raf.channel.use { channel ->
                val lock = channel.lock()
                try {
                    block()
                } finally {
                    lock.release()
                }
            }
        }
    }

    private fun fileFor(pool: Int): File = File(root, "pool-$pool.json")

    private companion object {
        const val START_GRACE_MS = 20_000L
        val localLock = Any()
    }
}
