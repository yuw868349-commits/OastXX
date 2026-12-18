package dev.oastxx.engine.pool

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** 清单里声明的 ContentProvider，工人进程里照着它现建实例。 */
data class ProviderSpec(
    val name: String,
    val authorities: List<String>,
    val exported: Boolean = false,
    val readPermission: String = "",
    val writePermission: String = "",
    val grantUriPermissions: Boolean = false,
    val metaData: List<MetaEntry> = emptyList(),
    val initOrder: Int = 0,
)

/** manifest 里 meta-data 的条目：整数或资源 id 放 number，字符串放 text。 */
data class MetaEntry(val name: String, val text: String? = null, val number: Int? = null)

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
    val providers: List<ProviderSpec> = emptyList(),
    val appMetaData: List<MetaEntry> = emptyList(),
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
        .put("providers", JSONArray().apply { for (provider in providers) put(providerJson(provider)) })
        .put("app_meta", JSONArray().apply { for (meta in appMetaData) put(metaJson(meta)) })
        .toString()

    private fun providerJson(provider: ProviderSpec): JSONObject = JSONObject()
        .put("name", provider.name)
        .put("authorities", JSONArray(provider.authorities))
        .put("exported", provider.exported)
        .put("read_permission", provider.readPermission)
        .put("write_permission", provider.writePermission)
        .put("grant_uri_permissions", provider.grantUriPermissions)
        .put("init_order", provider.initOrder)
        .put(
            "meta",
            JSONArray().apply { for (meta in provider.metaData) put(metaJson(meta)) },
        )

    private fun metaJson(meta: MetaEntry): JSONObject = JSONObject().apply {
        put("name", meta.name)
        meta.text?.let { put("text", it) }
        meta.number?.let { put("number", it) }
    }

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
                providers = readProviders(obj.optJSONArray("providers")),
                appMetaData = readMeta(obj.optJSONArray("app_meta")),
            )
        }
    }
}

class PoolFullException(message: String) : Exception(message)

private fun readProviders(raw: JSONArray?): List<ProviderSpec> {
    if (raw == null) return emptyList()
    val out = ArrayList<ProviderSpec>()
    for (i in 0 until raw.length()) {
        val obj = raw.optJSONObject(i) ?: continue
        val name = obj.optString("name", "")
        if (name.isEmpty()) continue
        val authorities = ArrayList<String>()
        val rawAuthorities = obj.optJSONArray("authorities")
        if (rawAuthorities != null) {
            for (j in 0 until rawAuthorities.length()) {
                val authority = rawAuthorities.optString(j, "")
                if (authority.isNotEmpty()) authorities += authority
            }
        }
        if (authorities.isEmpty()) continue
        out += ProviderSpec(
            name = name,
            authorities = authorities,
            exported = obj.optBoolean("exported", false),
            readPermission = obj.optString("read_permission", ""),
            writePermission = obj.optString("write_permission", ""),
            grantUriPermissions = obj.optBoolean("grant_uri_permissions", false),
            metaData = readMeta(obj.optJSONArray("meta")),
            initOrder = obj.optInt("init_order", 0),
        )
    }
    return out
}

private fun readMeta(raw: JSONArray?): List<MetaEntry> {
    if (raw == null) return emptyList()
    val out = ArrayList<MetaEntry>()
    for (i in 0 until raw.length()) {
        val meta = raw.optJSONObject(i) ?: continue
        val key = meta.optString("name", "")
        if (key.isEmpty()) continue
        out += MetaEntry(
            name = key,
            text = if (meta.has("text")) meta.optString("text", "") else null,
            number = if (meta.has("number")) meta.optInt("number", 0) else null,
        )
    }
    return out
}
