package dev.oastxx.engine.slot

import android.content.Context
import dev.oastxx.engine.jni.NativeStateStore
import dev.oastxx.engine.jni.OastNative
import dev.oastxx.engine.pool.PoolStore
import dev.oastxx.engine.takeCodePoints
import org.json.JSONArray
import java.io.File

/**
 * 分身档案的落盘处。
 *
 * 真正的表在 state.db，由 Rust 的 oast-store 管；这里只是 JNI 外面的薄薄一层。
 * 建档时顺手把 World State 一起备好，启动时不用再补。
 */
class SlotStore(context: Context) {
    private val appContext = context.applicationContext

    private fun handle(): Long = NativeStateStore.handle(appContext)

    fun list(): List<SlotProfile> {
        val text = OastNative.nativeListSlots(handle())
        return parseSlots(text)
    }

    fun create(
        packageName: String,
        label: String,
        apkSha256: String? = null,
        nowMs: Long = System.currentTimeMillis(),
    ): SlotProfile? {
        if (apkSha256 != null) {
            require(SHA256_PATTERN.matches(apkSha256)) { "APK 指纹不对" }
        }
        val cleanLabel = label.trim().takeCodePoints(64).ifEmpty { packageName }
        val rawId = OastNative.nativeCreateSlot(
            handle(),
            packageName,
            cleanLabel,
            apkSha256 ?: "",
            nowMs,
        )
        if (rawId == 0) return null

        try {
            clearSlotFiles(appContext, rawId)
            ensureWorldRaw(rawId, nowMs)
        } catch (t: Throwable) {
            runCatching { OastNative.nativeRemoveSlot(handle(), rawId) }
            throw t
        }
        return SlotProfile(
            id = SlotId(rawId),
            packageName = packageName,
            label = cleanLabel,
            createdAtMs = nowMs,
            apkSha256 = apkSha256,
        )
    }

    /** 老槽位缺世界档案时补一份；已经有了就原样读回。 */
    fun ensureWorld(slot: SlotProfile, nowMs: Long = System.currentTimeMillis()) {
        ensureWorldRaw(slot.id.raw, nowMs)
    }

    private fun ensureWorldRaw(slotId: Int, nowMs: Long) {
        val host = HostProfile.json(appContext)
        val seed = IdentitySeedStore.seed(appContext)
        OastNative.nativeEnsureWorld(handle(), slotId, host, seed, nowMs)
    }

    fun rename(id: SlotId, label: String): Boolean {
        val cleanLabel = label.trim().takeCodePoints(64)
        if (cleanLabel.isEmpty()) return false
        return OastNative.nativeRenameSlot(handle(), id.raw, cleanLabel)
    }

    fun setEnabled(id: SlotId, enabled: Boolean): Boolean =
        OastNative.nativeSetSlotEnabled(handle(), id.raw, enabled)

    fun remove(id: SlotId): Boolean {
        if (!OastNative.nativeRemoveSlot(handle(), id.raw)) return false
        runCatching { PoolStore(appContext).releaseSlot(id.raw) }
        runCatching { clearSlotFiles(appContext, id.raw) }
        return true
    }

    private fun clearSlotFiles(context: Context, slotId: Int) {
        val slotRoot = File(context.filesDir, "oast/slots/$slotId")
        if (slotRoot.exists() && !slotRoot.deleteRecursively()) {
            throw IllegalStateException("分身 $slotId 的旧数据清不掉")
        }
        val externalBase = context.getExternalFilesDir(null) ?: return
        val external = File(externalBase, "oast/slots/$slotId")
        if (external.exists() && !external.deleteRecursively()) {
            throw IllegalStateException("分身 $slotId 的外部数据清不掉")
        }
    }

    private fun parseSlots(text: String): List<SlotProfile> {
        val array = JSONArray(text)
        val out = ArrayList<SlotProfile>(array.length())
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val rawId = obj.optInt("id", -1)
            val pkg = obj.optString("package", "")
            if (rawId !in 1..SlotId.MAX || pkg.isEmpty()) continue
            val sha = if (obj.isNull("apk_sha256")) {
                null
            } else {
                obj.optString("apk_sha256", "").takeIf { SHA256_PATTERN.matches(it) }
            }
            out += SlotProfile(
                id = SlotId(rawId),
                packageName = pkg,
                label = obj.optString("label", pkg).ifEmpty { pkg },
                createdAtMs = obj.optLong("created_at_ms", 0L),
                enabled = obj.optBoolean("enabled", true),
                apkSha256 = sha,
            )
        }
        return out.sortedBy { it.id.raw }
    }

    private companion object {
        val SHA256_PATTERN = Regex("^[0-9a-f]{64}$")
    }
}
