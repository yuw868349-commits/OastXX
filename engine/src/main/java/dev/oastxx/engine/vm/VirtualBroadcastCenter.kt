package dev.oastxx.engine.vm

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Bundle
import dev.oastxx.engine.pool.LaunchSpec
import java.lang.reflect.Method
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * 工人进程里的进程内广播中心。
 *
 * 虚拟应用注册的动态接收器照常报给系统，系统广播能进来；它自己发的广播不再往系统递，
 * 免得落到真身应用或者别的 App 那里，全在这里按 IntentFilter 匹配后直接派给接收器。
 * 有序广播按队列一个个来，接收器调完 finishReceiver 再放下一个。
 */
object VirtualBroadcastCenter {
    private const val TAG = "OastXX"

    private class Registration(
        val receiver: Any,
        val filter: IntentFilter,
        val permission: String?,
    )

    private class Ordered(
        val intent: Intent,
        var resultCode: Int,
        var resultData: String?,
        var resultExtras: Bundle?,
        val resultTo: Any?,
        val receivers: List<Registration>,
        var next: Int = 0,
        var aborted: Boolean = false,
    )

    private val registrations = CopyOnWriteArrayList<Registration>()
    private val stickies = ConcurrentHashMap<String, Intent>()
    private val lock = Any()
    private val queue = ArrayDeque<Ordered>()
    private var active: Ordered? = null

    @Volatile
    private var host: Context? = null

    private val performReceive: Method by lazy {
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

    // 安卓 15 起系统走 IApplicationThread.scheduleRegisteredReceiver，直接调 InnerReceiver
    // 的十参重载；绕开接口上的七参版本，省得它打一条“raw IIntentReceiver”的 wtf 日志。
    private val innerPerformReceive: Method? by lazy {
        runCatching {
            val inner = Class.forName("android.app.LoadedApk\$ReceiverDispatcher\$InnerReceiver")
            val method = inner.getDeclaredMethod(
                "performReceive",
                Intent::class.java,
                Int::class.javaPrimitiveType!!,
                String::class.java,
                Bundle::class.java,
                Boolean::class.javaPrimitiveType!!,
                Boolean::class.javaPrimitiveType!!,
                Boolean::class.javaPrimitiveType!!,
                Int::class.javaPrimitiveType!!,
                Int::class.javaPrimitiveType!!,
                String::class.java,
            )
            method.isAccessible = true
            method
        }.getOrNull()
    }

    fun bind(context: Context) {
        host = context.applicationContext
    }

    fun register(receiver: Any, filter: IntentFilter, permission: String?) {
        registrations += Registration(receiver, filter, permission)
    }

    fun unregister(receiver: Any) {
        for (entry in registrations.toList()) {
            if (entry.receiver === receiver) registrations.remove(entry)
        }
    }

    fun filtersOf(receiver: Any): ArrayList<IntentFilter>? {
        var found: ArrayList<IntentFilter>? = null
        for (entry in registrations) {
            if (entry.receiver === receiver) {
                val list = found ?: ArrayList<IntentFilter>().also { found = it }
                list.add(entry.filter)
            }
        }
        return found
    }

    /** 注册时如果有自家发过的粘性广播对得上，交回一份副本。 */
    fun stickyFor(filter: IntentFilter): Intent? {
        for (intent in stickies.values) {
            if (matches(filter, intent)) return Intent(intent)
        }
        return null
    }

    fun removeSticky(intent: Intent): Boolean {
        val action = intent.action ?: return false
        return stickies.remove(action) != null
    }

    fun broadcast(
        spec: LaunchSpec,
        intent: Intent,
        resultTo: Any?,
        resultCode: Int,
        resultData: String?,
        resultExtras: Bundle?,
        ordered: Boolean,
        sticky: Boolean,
        excludePermissions: Array<*>?,
        excludePackages: Array<*>?,
    ): Int {
        if (sticky) stickies[intent.action.orEmpty()] = Intent(intent)
        if (excludePackages != null && excludePackages.any { it == spec.packageName }) {
            if (resultTo != null) deliver(resultTo, intent, resultCode, resultData, resultExtras, false)
            return 0
        }

        val targets = ArrayList<Registration>()
        for (entry in registrations) {
            if (targets.any { it.receiver === entry.receiver }) continue
            if (excludePermissions != null && entry.permission != null &&
                excludePermissions.any { it == entry.permission }
            ) {
                continue
            }
            if (!senderAllowed(spec, entry)) continue
            if (!matches(entry.filter, intent)) continue
            targets += entry
        }

        if (!ordered) {
            for (entry in targets) {
                deliver(entry.receiver, intent, resultCode, resultData, resultExtras, false)
            }
            if (resultTo != null) {
                deliver(resultTo, intent, resultCode, resultData, resultExtras, false)
            }
            return targets.size
        }

        val job = Ordered(Intent(intent), resultCode, resultData, resultExtras, resultTo, targets)
        synchronized(lock) {
            queue.addLast(job)
            if (active == null) advanceLocked()
        }
        return targets.size
    }

    /** 有序广播的接收器收尾了，接着投下一个；没有本地有序广播在跑就返回 false 交还系统。 */
    fun consumeFinish(resultCode: Int, resultData: String?, resultExtras: Bundle?, aborted: Boolean): Boolean {
        synchronized(lock) {
            val job = active ?: return false
            job.resultCode = resultCode
            job.resultData = resultData
            job.resultExtras = resultExtras
            if (aborted) job.aborted = true
            advanceLocked()
            return true
        }
    }

    private fun advanceLocked() {
        while (true) {
            val job = active ?: queue.removeFirstOrNull()?.also { active = it } ?: return
            if (job.aborted || job.next >= job.receivers.size) {
                active = null
                val target = job.resultTo
                if (target != null) {
                    deliver(target, job.intent, job.resultCode, job.resultData, job.resultExtras, false)
                }
                continue
            }
            val entry = job.receivers[job.next++]
            val sent = deliver(
                entry.receiver,
                job.intent,
                job.resultCode,
                job.resultData,
                job.resultExtras,
                true,
            )
            if (sent) return
        }
    }

    private fun deliver(
        receiver: Any,
        intent: Intent,
        resultCode: Int,
        resultData: String?,
        resultExtras: Bundle?,
        ordered: Boolean,
    ): Boolean = runCatching {
        val inner = innerPerformReceive
        if (inner != null && inner.declaringClass.isInstance(receiver)) {
            val args = arrayOf<Any?>(
                intent, resultCode, resultData, resultExtras, ordered, false, !ordered, 0, -1, null,
            )
            inner.invoke(receiver, *args)
        } else {
            val args = arrayOf<Any?>(intent, resultCode, resultData, resultExtras, ordered, false, 0)
            performReceive.invoke(receiver, *args)
        }
    }.isSuccess

    private fun senderAllowed(spec: LaunchSpec, entry: Registration): Boolean {
        val permission = entry.permission ?: return true
        // 虚拟应用自己声明的权限，自己天然持有。
        if (permission.startsWith(spec.packageName)) return true
        val context = host ?: return true
        return context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    }

    private fun matches(filter: IntentFilter, intent: Intent): Boolean {
        val resolver = host?.contentResolver
        val resolved = if (resolver == null) {
            null
        } else {
            runCatching { intent.resolveTypeIfNeeded(resolver) }.getOrNull()
        }
        val type = resolved ?: intent.type
        return filter.match(intent.action, type, intent.scheme, intent.data, intent.categories, TAG) >= 0
    }
}