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
    val launchActivity: String = "",
    val launchTheme: Int = 0,
    val appTheme: Int = 0,
    val appClass: String = "",
    val softInputMode: Int = 0,
    val versionName: String = "",
    val versionCode: Long = 0L,
    val targetSdk: Int = 0,
    val preloadNativeLib: String = "",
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
        .put("launch_activity", launchActivity)
        .put("launch_theme", launchTheme)
        .put("app_theme", appTheme)
        .put("app_class", appClass)
        .put("soft_input_mode", softInputMode)
        .put("version_name", versionName)
        .put("version_code", versionCode)
        .put("target_sdk", targetSdk)
        .put("preload_native_lib", preloadNativeLib)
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
                launchActivity = obj.optString("launch_activity", ""),
                launchTheme = obj.optInt("launch_theme", 0),
                appTheme = obj.optInt("app_theme", 0),
                appClass = obj.optString("app_class", ""),
                softInputMode = obj.optInt("soft_input_mode", 0),
                versionName = obj.optString("version_name", ""),
                versionCode = obj.optLong("version_code", 0L),
                targetSdk = obj.optInt("target_sdk", 0),
                preloadNativeLib = obj.optString("preload_native_lib", ""),
            )
        }
    }
}

class PoolFullException(message: String) : Exception(message)
