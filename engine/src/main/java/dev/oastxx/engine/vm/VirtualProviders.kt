package dev.oastxx.engine.vm

import android.content.ContentProvider
import android.content.pm.ApplicationInfo
import android.content.pm.ProviderInfo
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.pool.MetaEntry
import dev.oastxx.engine.pool.ProviderSpec
import java.lang.reflect.Constructor
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.util.concurrent.ConcurrentHashMap

/**
 * 工人进程里的虚拟 ContentProvider 登记处。
 *
 * 虚拟应用访问自己包里的 authority 时不问系统：照着清单里声明的 provider 现建实例、
 * attachInfo 跑一遍 onCreate，再把它的 IContentProvider 塞进 ContentProviderHolder
 * 交还 ContentResolver。调用方和被调方同一个 uid，权限检查天然放行；
 * connection 是本地假 Binder，系统那边永远见不到它。
 */
object VirtualProviders {
    private const val TAG = "OastXX"
    private const val HOLDER_CLASS = "android.app.ContentProviderHolder"

    private val lock = Any()
    private val byAuthority = HashMap<String, Entry>()
    private val creating = HashSet<String>()
    private val connections: MutableSet<IBinder> = ConcurrentHashMap.newKeySet()

    private val getTransport: Method by lazy {
        HiddenApi.method(ContentProvider::class.java, "getIContentProvider")
    }
    private val holderClass: Class<*> by lazy { Class.forName(HOLDER_CLASS) }
    private val holderCtor: Constructor<*> by lazy {
        HiddenApi.constructor(holderClass, ProviderInfo::class.java)
    }
    private val providerField: Field by lazy { HiddenApi.field(holderClass, "provider") }
    private val connectionField: Field by lazy { HiddenApi.field(holderClass, "connection") }
    private val noReleaseField: Field by lazy { HiddenApi.field(holderClass, "noReleaseNeeded") }

    private class Entry(
        val info: ProviderInfo,
        val provider: ContentProvider,
        val transport: Any,
        val connection: IBinder,
    )

    /** 清单里的 provider 声明转成 ProviderInfo；包管理器和运行时共用这一份。 */
    fun infos(spec: LaunchSpec, appInfo: ApplicationInfo): List<ProviderInfo> =
        spec.providers.mapNotNull { declared -> toInfo(spec, appInfo, declared) }

    /** 这个 authority 归不归虚拟应用管。带自己包名前缀的也算。 */
    fun owns(spec: LaunchSpec, authority: String): Boolean {
        if (spec.providers.any { authority in it.authorities }) return true
        return authority == spec.packageName || authority.startsWith(spec.packageName + ".")
    }

    /** 给 ActivityManager 代理用：取（必要时现建）authority 对应的 ContentProviderHolder。 */
    fun holder(spec: LaunchSpec, environment: VirtualEnvironment, authority: String): Any? {
        synchronized(lock) {
            byAuthority[authority]?.let { return buildHolder(it) }
            // 同一个 Provider 的 onCreate 里回头查自己，和系统一样等不到结果，直接回空。
            if (authority in creating) return null
            val info = resolveInfo(spec, environment, authority) ?: return null
            val names = info.authority.orEmpty().split(';').filter { it.isNotEmpty() }
            creating += names
            creating += authority
            try {
                val created = create(environment, info)
                val entry = Entry(info, created.first, created.second, Binder())
                for (auth in names) {
                    if (!byAuthority.containsKey(auth)) byAuthority[auth] = entry
                }
                byAuthority[authority] = entry
                connections += entry.connection
                return buildHolder(entry)
            } finally {
                creating -= names
                creating -= authority
            }
        }
    }

    /** 像真系统一样，在 Application.onCreate 之前按 initOrder 从大到小把 Provider 全建好。 */
    fun startAll(spec: LaunchSpec, environment: VirtualEnvironment) {
        for (declared in spec.providers.sortedByDescending { it.initOrder }) {
            val first = declared.authorities.firstOrNull() ?: continue
            holder(spec, environment, first)
        }
    }

    /** 这条 connection 是不是我们自己发的假 Binder。 */
    fun isOwnConnection(connection: Any?): Boolean =
        connection is IBinder && connections.contains(connection)

    private fun resolveInfo(
        spec: LaunchSpec,
        environment: VirtualEnvironment,
        authority: String,
    ): ProviderInfo? {
        val appInfo = environment.activityInfo.applicationInfo
        val declared = spec.providers.firstOrNull { authority in it.authorities }
        if (declared != null) return toInfo(spec, appInfo, declared)
        // 旧租约没带 provider 表时，向系统查一次已装应用的清单兜底。
        if (spec.apkImported) return null
        val pm = environment.context.baseContext.packageManager
        val real = runCatching { pm.resolveContentProvider(authority, 0) }.getOrNull() ?: return null
        if (real.packageName != spec.packageName) return null
        val copy = ProviderInfo(real)
        copy.packageName = spec.packageName
        copy.applicationInfo = appInfo
        copy.enabled = true
        return copy
    }

    private fun toInfo(
        spec: LaunchSpec,
        appInfo: ApplicationInfo,
        declared: ProviderSpec,
    ): ProviderInfo? {
        if (declared.name.isEmpty() || declared.authorities.isEmpty()) return null
        return ProviderInfo().apply {
            name = declared.name
            authority = declared.authorities.joinToString(";")
            packageName = spec.packageName
            applicationInfo = appInfo
            exported = declared.exported
            readPermission = declared.readPermission.takeIf { it.isNotEmpty() }
            writePermission = declared.writePermission.takeIf { it.isNotEmpty() }
            grantUriPermissions = declared.grantUriPermissions
            initOrder = declared.initOrder
            enabled = true
            metaData = metaBundle(declared.metaData)
        }
    }

    internal fun metaBundle(entries: List<MetaEntry>): Bundle? {
        if (entries.isEmpty()) return null
        val bundle = Bundle()
        for (meta in entries) {
            val number = meta.number
            if (number != null) {
                bundle.putInt(meta.name, number)
            } else {
                meta.text?.let { bundle.putString(meta.name, it) }
            }
        }
        return bundle
    }

    private fun create(
        environment: VirtualEnvironment,
        info: ProviderInfo,
    ): Pair<ContentProvider, Any> {
        try {
            val clazz = environment.classLoader.loadClass(info.name)
            if (!ContentProvider::class.java.isAssignableFrom(clazz)) {
                throw IllegalStateException("清单里的 ${info.name} 不是 ContentProvider")
            }
            val ctor = clazz.getDeclaredConstructor()
            ctor.isAccessible = true
            val provider = ctor.newInstance() as ContentProvider
            provider.attachInfo(environment.context, info)
            val transport = getTransport.invoke(provider)
                ?: throw IllegalStateException("${info.name} 没拿到 Transport")
            return Pair(provider, transport)
        } catch (t: Throwable) {
            val cause = (t as? java.lang.reflect.InvocationTargetException)?.targetException ?: t
            Log.e(TAG, "虚拟 Provider 起不来：${info.name}", cause)
            throw RuntimeException("Unable to get provider ${info.name}: $cause", cause)
        }
    }

    private fun buildHolder(entry: Entry): Any {
        val holder = holderCtor.newInstance(entry.info)
        providerField.set(holder, entry.transport)
        connectionField.set(holder, entry.connection)
        noReleaseField.setBoolean(holder, true)
        return holder
    }
}