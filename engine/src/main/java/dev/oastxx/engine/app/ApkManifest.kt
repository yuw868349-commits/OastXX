package dev.oastxx.engine.app

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/** 从 APK 清单里挑出来的启动信息。只认跟打开第一个界面有关的那点东西。 */
data class ArchivedManifest(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val appClass: String,
    val appTheme: Int,
    val targetSdk: Int,
    val launchActivity: String,
    val launchTheme: Int,
    val launchSoftInputMode: Int,
    val preloadNativeLib: String = "",
    val providers: List<ArchivedProvider> = emptyList(),
    val appMetaData: Map<String, ArchivedMeta> = emptyMap(),
)

/** 清单里 <provider> 的声明，连同它肚子里的 meta-data。 */
data class ArchivedProvider(
    val name: String,
    val authorities: List<String>,
    val exported: Boolean,
    val readPermission: String,
    val writePermission: String,
    val grantUriPermissions: Boolean,
    val metaData: Map<String, ArchivedMeta> = emptyMap(),
    val initOrder: Int = 0,
)

/** meta-data 的值：整数或资源 id 记在 number，字符串记在 text。 */
data class ArchivedMeta(val text: String?, val number: Int?)

class ManifestParseException(message: String) : Exception(message)

/**
 * 二进制 AndroidManifest.xml 的小阅读器。
 *
 * 手机的 PackageManager 不会替我们解析还没安装的包，这里自己把入口 Activity、
 * 主题和 Application 类名抠出来。只读清单顶层那几层，不碰权限和 Intent 细活。
 */
object ApkManifest {
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val CHUNK_END_ELEMENT = 0x0103
    private const val UTF8_FLAG = 0x100
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val MAX_MANIFEST_BYTES = 8 * 1024 * 1024

    fun read(apk: File): ArchivedManifest {
        val bytes = ZipFile(apk).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml")
                ?: throw ManifestParseException("APK 里没有 AndroidManifest.xml")
            if (entry.size > MAX_MANIFEST_BYTES) {
                throw ManifestParseException("清单大得离谱，不像是正常 APK")
            }
            zip.getInputStream(entry).use { input ->
                val data = input.readBytes()
                if (data.size > MAX_MANIFEST_BYTES) throw ManifestParseException("清单太大")
                data
            }
        }
        return Parser(bytes).parse()
    }

    private class Parser(private val data: ByteArray) {
        private val buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        private var strings: Array<String> = emptyArray()

        fun parse(): ArchivedManifest {
            if (data.size < 8 || u16(0) != 0x0003) {
                throw ManifestParseException("不是二进制 AndroidManifest.xml")
            }
            val total = i32(4)
            if (total <= 0 || total > data.size) throw ManifestParseException("清单长度不对")

            var pkg = ""
            var versionName = ""
            var versionCode = 0L
            var appClass = ""
            var appTheme = 0
            var targetSdk = 0
            var preloadNativeLib = ""
            val activities = ArrayList<ActivityEntry>()
            val providers = ArrayList<ArchivedProvider>()
            val applicationMeta = LinkedHashMap<String, ArchivedMeta>()
            var current: ActivityEntry? = null
            var currentProvider: ProviderEntry? = null
            var inFilter = false
            var depth = 0
            var applicationDepth = 0
            var providerDepth = 0

            var offset = u16(2)
            while (offset + 8 <= total) {
                val type = u16(offset)
                val headerSize = u16(offset + 2)
                val size = i32(offset + 4)
                if (size < 8 || offset + size > total) break
                when (type) {
                    CHUNK_STRING_POOL -> strings = readStringPool(offset, headerSize, size)
                    CHUNK_START_ELEMENT -> {
                        val element = readStartElement(offset)
                        val tag = element.name
                        val attrs = element.attrs
                        depth += 1
                        when (tag) {
                            "manifest" -> {
                                pkg = attrs["package"]?.text.orEmpty()
                                versionName = attrs["android:versionName"]?.text.orEmpty()
                                versionCode = (attrs["android:versionCode"]?.intValue ?: 0).toLong() and 0xffffffffL
                            }
                            "uses-sdk" -> {
                                targetSdk = attrs["android:targetSdkVersion"]?.intValue ?: 0
                            }
                            "application" -> {
                                applicationDepth = depth
                                appClass = resolveClass(pkg, attrs["android:name"]?.text.orEmpty())
                                appTheme = attrs["android:theme"]?.intValue ?: 0
                                preloadNativeLib = libraryName(attrs["android:zygotePreloadNativeLib"]?.text.orEmpty())
                            }
                            "provider" -> {
                                providerDepth = depth
                                currentProvider = ProviderEntry(
                                    name = resolveClass(pkg, attrs["android:name"]?.text.orEmpty()),
                                    authorities = attrs["android:authorities"]?.text.orEmpty()
                                        .split(';').map { it.trim() }.filter { it.isNotEmpty() },
                                    exported = boolOf(attrs["android:exported"]),
                                    readPermission = attrs["android:readPermission"]?.text.orEmpty(),
                                    writePermission = attrs["android:writePermission"]?.text.orEmpty(),
                                    grantUriPermissions = boolOf(attrs["android:grantUriPermissions"]),
                                    enabled = attrs["android:enabled"]?.let { boolOf(it) } ?: true,
                                    initOrder = attrs["android:initOrder"]?.intValue ?: 0,
                                )
                                inFilter = false
                            }
                            "meta-data" -> {
                                val key = attrs["android:name"]?.text.orEmpty()
                                if (key.isNotEmpty()) {
                                    val res = attrs["android:resource"]
                                    val value = attrs["android:value"]
                                    val meta = when {
                                        res?.intValue != null -> ArchivedMeta(null, res.intValue)
                                        value?.intValue != null -> ArchivedMeta(null, value.intValue)
                                        value?.text != null -> ArchivedMeta(value.text, null)
                                        else -> null
                                    }
                                    val provider = currentProvider
                                    if (meta != null) {
                                        if (provider != null && depth == providerDepth + 1) {
                                            provider.metaData[key] = meta
                                        } else if (applicationDepth > 0 && depth == applicationDepth + 1) {
                                            applicationMeta[key] = meta
                                        }
                                    }
                                }
                            }
                            "activity", "activity-alias" -> {
                                val name = resolveClass(pkg, attrs["android:name"]?.text.orEmpty())
                                val target = resolveClass(pkg, attrs["android:targetActivity"]?.text.orEmpty())
                                current = ActivityEntry(
                                    name = name,
                                    target = target,
                                    theme = attrs["android:theme"]?.intValue ?: 0,
                                    softInputMode = attrs["android:windowSoftInputMode"]?.intValue ?: 0,
                                    isAlias = tag == "activity-alias",
                                )
                                inFilter = false
                            }
                            "intent-filter" -> if (current != null) inFilter = true
                            "action" -> {
                                val entry = current
                                if (entry != null && inFilter &&
                                    attrs["android:name"]?.text == "android.intent.action.MAIN"
                                ) {
                                    entry.hasMain = true
                                }
                            }
                            "category" -> {
                                val entry = current
                                if (entry != null && inFilter &&
                                    attrs["android:name"]?.text == "android.intent.category.LAUNCHER"
                                ) {
                                    entry.hasLauncher = true
                                }
                            }
                        }
                    }
                    CHUNK_END_ELEMENT -> {
                        val name = strings.getOrNull(i32(offset + 20)) ?: ""
                        if (name == "intent-filter") inFilter = false
                        if (name == "provider") {
                            currentProvider?.let { entry ->
                                if (entry.enabled && entry.name.isNotEmpty() && entry.authorities.isNotEmpty()) {
                                    providers += entry.build()
                                }
                            }
                            currentProvider = null
                        }
                        if (name == "activity" || name == "activity-alias") {
                            current?.let { activities += it }
                            current = null
                        }
                        depth -= 1
                    }
                }
                offset += size
            }

            if (pkg.isEmpty()) throw ManifestParseException("清单里没有包名")
            val chosen = activities.firstOrNull { it.hasMain && it.hasLauncher && it.launchClass().isNotEmpty() }
                ?: activities.firstOrNull { it.launchClass().isNotEmpty() }
                ?: throw ManifestParseException("APK 里没有能打开的 Activity")
            val launchTarget = if (chosen.isAlias) {
                activities.firstOrNull { !it.isAlias && it.name == chosen.launchClass() } ?: chosen
            } else {
                chosen
            }
            return ArchivedManifest(
                packageName = pkg,
                versionName = versionName.ifEmpty { "1.0" },
                versionCode = versionCode,
                appClass = appClass,
                appTheme = appTheme,
                targetSdk = targetSdk,
                launchActivity = chosen.launchClass(),
                launchTheme = if (chosen.theme != 0) chosen.theme else launchTarget.theme,
                launchSoftInputMode = if (chosen.softInputMode != 0) chosen.softInputMode else launchTarget.softInputMode,
                preloadNativeLib = preloadNativeLib,
                providers = providers,
                appMetaData = applicationMeta.toMap(),
            )
        }

        private class ProviderEntry(
            val name: String,
            val authorities: List<String>,
            val exported: Boolean,
            val readPermission: String,
            val writePermission: String,
            val grantUriPermissions: Boolean,
            val enabled: Boolean,
            val initOrder: Int,
        ) {
            val metaData = LinkedHashMap<String, ArchivedMeta>()

            fun build(): ArchivedProvider = ArchivedProvider(
                name = name,
                authorities = authorities,
                exported = exported,
                readPermission = readPermission,
                writePermission = writePermission,
                grantUriPermissions = grantUriPermissions,
                metaData = metaData.toMap(),
                initOrder = initOrder,
            )
        }

        private data class ActivityEntry(
            val name: String,
            val target: String,
            val theme: Int,
            val softInputMode: Int,
            val isAlias: Boolean,
            var hasMain: Boolean = false,
            var hasLauncher: Boolean = false,
        ) {
            fun launchClass(): String = if (isAlias && target.isNotEmpty()) target else name
        }

        private data class AttrValue(val text: String?, val intValue: Int?)

        private data class Element(val name: String, val attrs: Map<String, AttrValue>)

        private fun readStringPool(offset: Int, headerSize: Int, size: Int): Array<String> {
            if (headerSize < 28) throw ManifestParseException("字符串池头不完整")
            val count = i32(offset + 8)
            val flags = i32(offset + 16)
            val stringsStart = i32(offset + 20)
            if (count < 0 || count > 1_000_000) throw ManifestParseException("字符串池数量不对")
            val utf8 = flags and UTF8_FLAG != 0
            val base = offset + stringsStart
            val out = Array(count) { "" }
            for (i in 0 until count) {
                val pos = offset + headerSize + i * 4
                if (pos + 4 > offset + size) throw ManifestParseException("字符串偏移越界")
                val start = base + i32(pos)
                if (start < offset || start >= offset + size) throw ManifestParseException("字符串数据越界")
                out[i] = if (utf8) readUtf8(start, offset + size) else readUtf16(start, offset + size)
            }
            return out
        }

        private fun readUtf8(start: Int, end: Int): String {
            var p = start
            fun length(): Int {
                if (p >= end) throw ManifestParseException("字符串长度读超了")
                var value = data[p++].toInt() and 0xff
                if (value and 0x80 != 0) {
                    if (p >= end) throw ManifestParseException("字符串长度读超了")
                    value = ((value and 0x7f) shl 8) or (data[p++].toInt() and 0xff)
                }
                return value
            }
            length()
            val bytes = length()
            if (bytes < 0 || p + bytes > end) throw ManifestParseException("字符串内容越界")
            return String(data, p, bytes, Charsets.UTF_8)
        }

        private fun readUtf16(start: Int, end: Int): String {
            var p = start
            if (p + 2 > end) throw ManifestParseException("字符串长度读超了")
            var chars = u16(p)
            p += 2
            if (chars and 0x8000 != 0) {
                if (p + 2 > end) throw ManifestParseException("字符串长度读超了")
                chars = ((chars and 0x7fff) shl 16) or u16(p)
                p += 2
            }
            val bytes = chars * 2
            if (bytes < 0 || p + bytes > end) throw ManifestParseException("字符串内容越界")
            return String(data, p, bytes, Charsets.UTF_16LE)
        }

        private fun readStartElement(offset: Int): Element {
            val nsIndex = i32(offset + 16)
            val nameIndex = i32(offset + 20)
            val attrStart = offset + 16 + u16(offset + 24)
            val attrSize = u16(offset + 26)
            val attrCount = u16(offset + 28)
            val name = strings.getOrNull(nameIndex) ?: ""
            if (attrSize < 20) throw ManifestParseException("属性尺寸不对")
            val attrs = LinkedHashMap<String, AttrValue>(attrCount)
            for (i in 0 until attrCount) {
                val at = attrStart + i * attrSize
                if (at + 20 > data.size) throw ManifestParseException("属性越界")
                val ns = strings.getOrNull(i32(at)) ?: ""
                val local = strings.getOrNull(i32(at + 4)) ?: ""
                val raw = i32(at + 8)
                val dataType = data[at + 15].toInt() and 0xff
                val value = i32(at + 16)
                val key = when {
                    ns == ANDROID_NS -> "android:$local"
                    nsIndex == -1 || ns.isEmpty() -> local
                    else -> local
                }
                val parsed = when {
                    raw >= 0 -> AttrValue(strings.getOrNull(raw), null)
                    dataType == TYPE_STRING -> AttrValue(strings.getOrNull(value), null)
                    dataType == TYPE_REFERENCE -> AttrValue(null, value)
                    dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX -> AttrValue(null, value)
                    dataType == TYPE_INT_BOOLEAN -> AttrValue(null, if (value != 0) 1 else 0)
                    else -> AttrValue(null, null)
                }
                attrs[key] = parsed
            }
            if (name.isEmpty()) throw ManifestParseException("空元素名")
            return Element(name, attrs)
        }

        private fun boolOf(value: AttrValue?): Boolean =
            if (value == null) false else value.intValue?.let { it != 0 } ?: (value.text == "true")

        private fun resolveClass(pkg: String, name: String): String {
            if (name.isEmpty()) return ""
            return when {
                name.startsWith(".") -> pkg + name
                '.' in name -> name
                pkg.isEmpty() -> name
                else -> "$pkg.$name"
            }
        }

        private fun libraryName(raw: String): String {
            if (raw.isEmpty()) return ""
            return if (raw.startsWith("lib") && raw.endsWith(".so") && raw.length > 5) {
                raw.substring(3, raw.length - 3)
            } else {
                raw.removeSuffix(".so")
            }
        }

        private fun u16(at: Int): Int {
            if (at < 0 || at + 2 > data.size) throw ManifestParseException("清单读越界")
            return buffer.getShort(at).toInt() and 0xffff
        }

        private fun i32(at: Int): Int {
            if (at < 0 || at + 4 > data.size) throw ManifestParseException("清单读越界")
            return buffer.getInt(at)
        }
    }
}