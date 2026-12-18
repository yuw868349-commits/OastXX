package dev.oastxx.engine.pool

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** 主进程交给进程池的一次启动说明。 */
data class LaunchSpec(
    val token: String,
    val pool: Int,
    val slotId: Int,
    val packageName: String,
    val label: String,
    val hostPackage: String,
    val apkPath: String,
    val apkImported: Boolean,
    val splitPaths: List<String>,
    val virtualProcess: String,
    val launchedAtMs: Long,
    val pid: Int = 0,
    val bootedAtMs: Long = 0L,
) {
    fun toJson(): String = JSONObject()
        .put("token", token)
        .put("pool", pool)
        .put("slot_id", slotId)
        .put("package", packageName)
        .put("label", label)
        .put("host_package", hostPackage)
        .put("apk_path", apkPath)
        .put("apk_imported", apkImported)
        .put("split_paths", JSONArray(splitPaths))
        .put("virtual_process", virtualProcess)
        .put("launched_at_ms", launchedAtMs)
        .put("pid", pid)
        .put("booted_at_ms", bootedAtMs)
        .toString()

    companion object {
        fun fromJson(text: String): LaunchSpec {
            val obj = try {
                JSONObject(text)
            } catch (e: JSONException) {
                throw IllegalArgumentException("启动说明不是合法 JSON", e)
            }
            val pool = obj.optInt("pool", -1)
            val slot = obj.optInt("slot_id", -1)
            val token = obj.optString("token", "")
            val host = obj.optString("host_package", "")
            val pkg = obj.optString("package", "")
            val apk = obj.optString("apk_path", "")
            if (pool !in 0 until PoolLayout.COUNT || slot !in 1..64 ||
                token.isEmpty() || host.isEmpty() || pkg.isEmpty() || apk.isEmpty()
            ) {
                throw IllegalArgumentException("启动说明缺字段")
            }
            val splits = ArrayList<String>()
            val rawSplits = obj.optJSONArray("split_paths")
            if (rawSplits != null) {
                for (i in 0 until rawSplits.length()) {
                    val path = rawSplits.optString(i, "")
                    if (path.isNotEmpty()) splits += path
                }
            }
            return LaunchSpec(
                token = token,
                pool = pool,
                slotId = slot,
                packageName = pkg,
                label = obj.optString("label", pkg).ifEmpty { pkg },
                hostPackage = host,
                apkPath = apk,
                apkImported = obj.optBoolean("apk_imported", false),
                splitPaths = splits,
                virtualProcess = obj.optString("virtual_process", pkg).ifEmpty { pkg },
                launchedAtMs = obj.optLong("launched_at_ms", 0L),
                pid = obj.optInt("pid", 0),
                bootedAtMs = obj.optLong("booted_at_ms", 0L),
            )
        }
    }
}

class PoolFullException(message: String) : Exception(message)
