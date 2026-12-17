package dev.oastxx.engine.slot

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * 分身档案的落盘处。
 *
 * 只有一份 JSON，写入走临时文件加原子改名，半截文件不会顶掉旧档。
 */
class SlotStore(context: Context) {
    private val dir = File(context.filesDir, "oast")
    private val file = File(dir, "slots.json")
    private val lock = Any()

    fun list(): List<SlotProfile> = synchronized(lock) { readLocked() }

    fun create(
        packageName: String,
        label: String,
        apkSha256: String? = null,
        nowMs: Long = System.currentTimeMillis(),
    ): SlotProfile? = synchronized(lock) {
        if (apkSha256 != null) {
            require(SHA256_PATTERN.matches(apkSha256)) { "APK 指纹不对" }
        }
        val current = readLocked()
        val used = current.mapTo(HashSet()) { it.id.raw }
        val next = (1..SlotId.MAX).firstOrNull { it !in used } ?: return@synchronized null
        val cleanLabel = label.trim().take(64).ifEmpty { packageName }
        val profile = SlotProfile(
            id = SlotId(next),
            packageName = packageName,
            label = cleanLabel,
            createdAtMs = nowMs,
            apkSha256 = apkSha256,
        )
        writeLocked(current + profile)
        profile
    }

    fun rename(id: SlotId, label: String): Boolean = synchronized(lock) {
        val cleanLabel = label.trim().take(64)
        if (cleanLabel.isEmpty()) return@synchronized false
        val current = readLocked()
        var changed = false
        val next = current.map {
            if (it.id == id && it.label != cleanLabel) {
                changed = true
                it.copy(label = cleanLabel)
            } else {
                it
            }
        }
        if (changed) writeLocked(next)
        changed
    }

    fun remove(id: SlotId): Boolean = synchronized(lock) {
        val current = readLocked()
        val next = current.filterNot { it.id == id }
        if (next.size == current.size) {
            false
        } else {
            writeLocked(next)
            true
        }
    }

    private fun readLocked(): List<SlotProfile> {
        if (!file.isFile) return emptyList()
        val text = runCatching { file.readText() }.getOrNull() ?: return emptyList()
        val array = runCatching { JSONArray(text) }.getOrNull() ?: return emptyList()

        val out = ArrayList<SlotProfile>(array.length())
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val rawId = obj.optInt("id", -1)
            val pkg = obj.optString("package", "")
            if (rawId !in 1..SlotId.MAX || pkg.isEmpty()) continue
            out += SlotProfile(
                id = SlotId(rawId),
                packageName = pkg,
                label = obj.optString("label", pkg).ifEmpty { pkg },
                createdAtMs = obj.optLong("createdAtMs", 0L),
                enabled = obj.optBoolean("enabled", true),
                apkSha256 = obj.optString("apkSha256", "")
                    .takeIf { SHA256_PATTERN.matches(it) },
            )
        }
        return out.sortedBy { it.id.raw }
    }

    private fun writeLocked(slots: List<SlotProfile>) {
        if (!dir.isDirectory && !dir.mkdirs()) {
            throw IllegalStateException("建不了数据目录：${dir.absolutePath}")
        }
        val array = JSONArray()
        for (slot in slots) {
            array.put(
                JSONObject()
                    .put("id", slot.id.raw)
                    .put("package", slot.packageName)
                    .put("label", slot.label)
                    .put("createdAtMs", slot.createdAtMs)
                    .put("enabled", slot.enabled)
                    .apply {
                        slot.apkSha256?.let { put("apkSha256", it) }
                    },
            )
        }
        val temp = File(dir, "slots.json.tmp")
        temp.writeText(array.toString())
        try {
            Files.move(
                temp.toPath(),
                file.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private companion object {
        val SHA256_PATTERN = Regex("^[0-9a-f]{64}$")
    }
}
