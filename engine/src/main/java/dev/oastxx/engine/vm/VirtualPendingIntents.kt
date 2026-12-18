package dev.oastxx.engine.vm

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.IBinder
import android.os.Process
import android.util.Log
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.pool.VirtualLauncher
import java.lang.reflect.Field
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.util.concurrent.ConcurrentHashMap

/**
 * 工人进程里的虚拟 PendingIntent 花名册。
 *
 * 系统那边照旧按宿主包名建一条真记录，客户端拿到的 target binder 原样进 Parcel；
 * 创建参数自己留一份，cancel、send、查询都从这里过。
 * 发出去的动作留在虚拟世界里：广播进进程内广播中心，Service 落到同池占位 Service，
 * Activity 落到占位 Activity；外部包名或外面建出来的 PendingIntent 原样交给系统。
 */
object VirtualPendingIntents {
    private const val TAG = "OastXX"
    private const val FLAG_ONE_SHOT = 1 shl 30
    private const val FLAG_CANCEL_CURRENT = 1 shl 28
    private const val FLAG_UPDATE_CURRENT = 1 shl 27
    private const val FLAG_IMMUTABLE = 1 shl 26
    private const val START_SUCCESS = 0
    private const val START_CANCELED = -96
    private const val TYPE_BROADCAST = 1
    private const val TYPE_ACTIVITY = 2
    private const val TYPE_ACTIVITY_RESULT = 3
    private const val TYPE_SERVICE = 4
    private const val TYPE_FOREGROUND_SERVICE = 5

    class Record(
        val type: Int,
        val packageName: String,
        val requestCode: Int,
        var intents: List<Intent>,
        var flags: Int,
        val userId: Int,
        val target: Any?,
    ) {
        @Volatile
        var canceled = false
        val cancelListeners = ArrayList<Any>()
    }

    private val records = ConcurrentHashMap<IBinder, Record>()

    @Volatile
    private var spec: LaunchSpec? = null

    @Volatile
    private var host: Context? = null

    @Volatile
    private var originalManager: Any? = null

    private val targetField: Field by lazy { HiddenApi.field(PendingIntent::class.java, "mTarget") }
    private val iInterface: Class<*> by lazy { Class.forName("android.os.IInterface") }
    private val asBinderMethod: Method by lazy { HiddenApi.method(iInterface, "asBinder") }
    private val resultReceiverSend: Method by lazy {
        HiddenApi.method(
            Class.forName("com.android.internal.os.IResultReceiver"),
            "send",
            Int::class.javaPrimitiveType!!,
            Bundle::class.java,
        )
    }
    private val receiverPerformReceive: Method by lazy {
        HiddenApi.method(
            Class.forName("android.content.IIntentReceiver"),
            "performReceive",
            Intent::class.java,
            Int::class.javaPrimitiveType!!,
            String::class.java,
            Bundle::class.java,
            Boolean::class.javaPrimitiveType!!,
            Boolean::class.javaPrimitiveType!!,
            Int::class.javaPrimitiveType!!,
        )
    }
    private val cancelSenderMethod: Method by lazy {
        HiddenApi.method(
            Class.forName("android.app.IActivityManager"),
            "cancelIntentSender",
            Class.forName("android.content.IIntentSender"),
        )
    }
    private val infoCtor by lazy {
        HiddenApi.constructor(
            Class.forName("android.app.ActivityManager\$PendingIntentInfo"),
            String::class.java,
            Int::class.javaPrimitiveType!!,
            Boolean::class.javaPrimitiveType!!,
            Int::class.javaPrimitiveType!!,
        )
    }

    fun bind(spec: LaunchSpec, context: Context) {
        this.spec = spec
        host = context.applicationContext
    }

    fun bindOriginal(manager: Any) {
        originalManager = manager
    }

    fun senderBinder(sender: Any?): IBinder? = sender?.let {
        runCatching { asBinderMethod.invoke(it) as? IBinder }.getOrNull()
    }

    fun binderOf(pendingIntent: PendingIntent?): IBinder? {
        val target = pendingIntent?.let { runCatching { targetField.get(it) }.getOrNull() } ?: return null
        return senderBinder(target)
    }

    fun recordFor(pendingIntent: PendingIntent?): Record? = binderOf(pendingIntent)?.let { records[it] }

    /** IActivityManager.getIntentSender 系列的入口。 */
    fun create(spec: LaunchSpec, original: Any, method: Method, raw: Array<out Any?>): Any? {
        val withFeature = method.name == "getIntentSenderWithFeature"
        val pkgAt = 1
        val requestAt = if (withFeature) 5 else 4
        val intentsAt = if (withFeature) 6 else 5
        val flagsAt = if (withFeature) 8 else 7
        val userIdAt = if (withFeature) 10 else 9
        val packageName = raw.getOrNull(pkgAt) as? String ?: return invokeOriginal(original, method, raw)
        if (packageName != spec.packageName) return invokeOriginal(original, method, raw)
        val flags = raw.getOrNull(flagsAt) as? Int ?: 0
        val type = raw.getOrNull(0) as? Int ?: 0
        val requestCode = raw.getOrNull(requestAt) as? Int ?: 0
        val userId = raw.getOrNull(userIdAt) as? Int ?: 0
        val intents = (raw.getOrNull(intentsAt) as? Array<*>)?.mapNotNull { it as? Intent } ?: emptyList()
        val copy = Array<Any?>(raw.size) { raw[it] }
        copy[pkgAt] = spec.hostPackage
        val sender = invokeOriginal(original, method, copy)
        val binder = senderBinder(sender) ?: return sender
        val intentsCopy = intents.map { Intent(it) }
        val existing = records[binder]
        if (existing == null) {
            if (flags and FLAG_CANCEL_CURRENT != 0) {
                cancelMatching(type, requestCode, intentsCopy, binder)
            }
            records[binder] = Record(type, packageName, requestCode, intentsCopy, flags, userId, sender)
        } else if (flags and FLAG_UPDATE_CURRENT != 0 && intentsCopy.isNotEmpty()) {
            existing.intents = intentsCopy
            existing.flags = flags
        }
        return sender
    }

    /** IActivityManager.cancelIntentSender。 */
    fun cancel(original: Any, method: Method, raw: Array<out Any?>): Any? {
        val sender = raw.getOrNull(0)
        val record = senderBinder(sender)?.let { records[it] }
        if (record != null) markCanceled(record)
        return invokeOriginal(original, method, raw)
    }

    /** IActivityManager.sendIntentSender：自己发的留在进程内派发。 */
    fun send(spec: LaunchSpec, original: Any, method: Method, raw: Array<out Any?>): Any? {
        val target = raw.getOrNull(1)
        val record = senderBinder(target)?.let { records[it] }
            ?: return invokeOriginal(original, method, raw)
        if (record.canceled) return START_CANCELED
        val code = raw.getOrNull(3) as? Int ?: 0
        val fill = raw.getOrNull(4) as? Intent
        val receiver = raw.getOrNull(6)
        val intent = buildIntent(record, fill)
        dispatch(spec, record, intent, code, receiver)
        if (record.flags and FLAG_ONE_SHOT != 0) {
            markCanceled(record)
            cancelSystem(record.target)
        }
        return START_SUCCESS
    }

    /** 闹钟到点替应用发的 PendingIntent。 */
    fun fire(spec: LaunchSpec, record: Record): Boolean {
        if (record.canceled) return false
        val intent = buildIntent(record, null)
        dispatch(spec, record, intent, 0, null)
        if (record.flags and FLAG_ONE_SHOT != 0) {
            markCanceled(record)
            cancelSystem(record.target)
        }
        return true
    }

    /** IActivityManager.getInfoForIntentSender：创建者包名、uid 报虚拟世界自己的。 */
    fun info(original: Any, method: Method, raw: Array<out Any?>): Any? {
        val record = senderBinder(raw.getOrNull(0))?.let { records[it] }
            ?: return invokeOriginal(original, method, raw)
        return infoCtor.newInstance(
            record.packageName,
            Process.myUid(),
            record.flags and FLAG_IMMUTABLE != 0,
            record.type,
        )
    }

    fun registerCancelListener(original: Any, method: Method, raw: Array<out Any?>): Any? {
        val record = senderBinder(raw.getOrNull(0))?.let { records[it] }
            ?: return invokeOriginal(original, method, raw)
        if (record.canceled) return false
        val receiver = raw.getOrNull(1) ?: return true
        synchronized(record.cancelListeners) {
            if (record.cancelListeners.none { it === receiver }) record.cancelListeners += receiver
        }
        return true
    }

    fun unregisterCancelListener(original: Any, method: Method, raw: Array<out Any?>): Any? {
        val record = senderBinder(raw.getOrNull(0))?.let { records[it] }
            ?: return invokeOriginal(original, method, raw)
        val receiver = raw.getOrNull(1)
        if (receiver != null) {
            synchronized(record.cancelListeners) {
                record.cancelListeners.removeAll { it === receiver }
            }
        }
        return null
    }

    private fun cancelMatching(type: Int, requestCode: Int, intents: List<Intent>, newBinder: IBinder) {
        for ((binder, record) in records.entries.toList()) {
            if (binder == newBinder || record.canceled) continue
            if (record.type != type || record.requestCode != requestCode) continue
            if (!sameIntents(record.intents, intents)) continue
            markCanceled(record)
        }
    }

    private fun sameIntents(a: List<Intent>, b: List<Intent>): Boolean {
        if (a.size != b.size) return false
        for (i in a.indices) {
            if (!a[i].filterEquals(b[i])) return false
        }
        return true
    }

    private fun markCanceled(record: Record) {
        if (record.canceled) return
        record.canceled = true
        val listeners = synchronized(record.cancelListeners) {
            val copy = ArrayList(record.cancelListeners)
            record.cancelListeners.clear()
            copy
        }
        for (receiver in listeners) {
            runCatching { resultReceiverSend.invoke(receiver, 0, null) }
        }
    }

    private fun cancelSystem(target: Any?) {
        val manager = originalManager ?: return
        if (target == null) return
        runCatching { cancelSenderMethod.invoke(manager, target) }
    }

    private fun buildIntent(record: Record, fill: Intent?): Intent {
        val base = record.intents.lastOrNull()?.let { Intent(it) } ?: Intent()
        if (fill != null && record.flags and FLAG_IMMUTABLE == 0) {
            base.fillIn(fill, record.flags)
        }
        return base
    }

    private fun dispatch(
        spec: LaunchSpec,
        record: Record,
        intent: Intent,
        code: Int,
        receiver: Any?,
    ): Boolean {
        val context = host ?: return false
        return try {
            when (record.type) {
                TYPE_BROADCAST -> {
                    VirtualBroadcastCenter.broadcast(
                        spec, intent, receiver, code, null, null,
                        ordered = false, sticky = false, excludePermissions = null, excludePackages = null,
                    )
                    true
                }
                TYPE_SERVICE,
                TYPE_FOREGROUND_SERVICE -> {
                    var started = false
                    val component = intent.component
                    if (component != null && component.packageName == spec.packageName && component.className.isNotEmpty()) {
                        val proxy = VirtualLauncher.proxyServiceIntent(spec, component.className, intent)
                        started = runCatching { context.startService(proxy) != null }.getOrDefault(false)
                    }
                    if (receiver != null) notifyReceiver(receiver, intent, code)
                    started
                }
                TYPE_ACTIVITY,
                TYPE_ACTIVITY_RESULT -> {
                    var started = false
                    if (record.intents.size > 1) {
                        // getActivities 的一摞意图从底往上依次起，最后一张才吃 send 时补的字段。
                        val lastIndex = record.intents.lastIndex
                        for (index in record.intents.indices) {
                            val item = if (index == lastIndex) intent else Intent(record.intents[index])
                            if (!startActivity(spec, context, item)) break
                            started = true
                        }
                    } else {
                        started = startActivity(spec, context, intent)
                    }
                    if (receiver != null) notifyReceiver(receiver, intent, code)
                    started
                }
                else -> false
            }
        } catch (t: Throwable) {
            Log.w(TAG, "虚拟 PendingIntent 没发出去：${record.type}", t)
            false
        }
    }

    private fun startActivity(spec: LaunchSpec, context: Context, intent: Intent): Boolean {
        val component = intent.component
        val targetClass = when {
            component != null && component.packageName == spec.packageName &&
                component.className.isNotEmpty() -> component.className
            component == null && intent.`package` == spec.packageName ->
                resolveVirtualActivity(spec, intent)
            else -> null
        }
        if (targetClass != null) {
            val proxy = VirtualLauncher.proxyActivityIntent(spec, targetClass, intent)
            proxy.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            return runCatching { context.startActivity(proxy); true }.getOrDefault(false)
        }
        if (!component?.packageName.isNullOrEmpty() && component?.packageName != spec.hostPackage) {
            return runCatching {
                context.startActivity(Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                true
            }.getOrDefault(false)
        }
        return false
    }

    private fun resolveVirtualActivity(spec: LaunchSpec, intent: Intent): String? {
        val environment = VirtualEnvironment.current(spec) ?: return null
        val resolved = runCatching {
            environment.context.packageManager.resolveActivity(intent, 0)
        }.getOrNull()
        val info = resolved?.activityInfo ?: return null
        return if (info.packageName == spec.packageName) info.name else null
    }

    private fun notifyReceiver(receiver: Any, intent: Intent, code: Int) {
        runCatching {
            receiverPerformReceive.invoke(receiver, intent, code, null, null, false, false, 0)
        }
    }

    private fun invokeOriginal(original: Any, method: Method, args: Array<out Any?>): Any? = try {
        method.invoke(original, *args)
    } catch (e: InvocationTargetException) {
        throw e.targetException ?: e
    }
}