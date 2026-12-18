package dev.oastxx.engine.vm

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import dev.oastxx.engine.pool.LaunchSpec
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * 虚拟进程里的 AlarmManager。
 *
 * 造一个真 AlarmManager 壳塞给虚拟 Context，背后接这个代理：
 * 指向虚拟 PendingIntent 或 OnAlarmListener 的闹钟留在进程内，用主线程 Handler 计时，
 * 到点广播送进广播中心、Service 落占位 Service、Activity 落占位 Activity；
 * 外面来的或系统状态类调用把包名换回宿主，照常交给系统。
 */
object VirtualAlarmManager {
    private const val TAG = "OastXX"

    private class Alarm(
        val id: Long,
        val type: Int,
        var nextAt: Long,
        val interval: Long,
        val listener: Any?,
        val operation: PendingIntent?,
        val operationBinder: IBinder?,
        val pendingRecord: VirtualPendingIntents.Record?,
        val packageName: String,
        val alarmClock: AlarmManager.AlarmClockInfo?,
    ) {
        val rtc: Boolean get() = type == AlarmManager.RTC || type == AlarmManager.RTC_WAKEUP

        fun elapsed(): Long = if (rtc) {
            SystemClock.elapsedRealtime() + (nextAt - System.currentTimeMillis())
        } else {
            nextAt
        }
    }

    private val lock = Any()
    private val alarms = ArrayList<Alarm>()
    private var nextId = 1L
    private var handler: Handler? = null
    private val scanRunnable = Runnable { scan() }

    @Volatile
    private var spec: LaunchSpec? = null

    @Volatile
    private var original: Any? = null

    private val alarmInterface: Class<*> by lazy { Class.forName("android.app.IAlarmManager") }
    private val listenerInterface: Class<*> by lazy { Class.forName("android.app.IAlarmListener") }
    private val completionInterface: Class<*> by lazy { Class.forName("android.app.IAlarmCompleteListener") }
    private val alarmMethods: Map<String, Method> by lazy { alarmInterface.methods.associateBy { it.name } }

    /** 造一个挂在虚拟 Context 上的 AlarmManager。 */
    fun create(spec: LaunchSpec, context: Context): AlarmManager {
        this.spec = spec
        original = runCatching {
            val serviceManager = Class.forName("android.os.ServiceManager")
            val binder = HiddenApi.method(serviceManager, "getService", String::class.java)
                .invoke(null, Context.ALARM_SERVICE) as? IBinder ?: return@runCatching null
            val stub = Class.forName("android.app.IAlarmManager\$Stub")
            HiddenApi.method(stub, "asInterface", IBinder::class.java).invoke(null, binder)
        }.getOrNull()
        val proxy = Proxy.newProxyInstance(alarmInterface.classLoader, arrayOf(alarmInterface)) { _, method, args ->
            when {
                method.declaringClass == Any::class.java -> objectMethod(method.name, args)
                args == null -> invokeOriginal(method.name, emptyArray())
                else -> route(method.name, args)
            }
        }
        val constructor = HiddenApi.constructor(AlarmManager::class.java, alarmInterface, Context::class.java)
        return constructor.newInstance(proxy, context) as AlarmManager
    }

    private fun objectMethod(name: String, args: Array<out Any?>?): Any? = when (name) {
        "toString" -> "OastXX-AlarmManager"
        "hashCode" -> System.identityHashCode(this)
        "equals" -> args?.getOrNull(0) === this
        else -> null
    }

    private fun route(name: String, raw: Array<out Any?>): Any? = when (name) {
        "set" -> handleSet(raw)
        "remove" -> handleRemove(raw)
        "removeAll" -> handleRemoveAll(raw)
        "getNextAlarmClock" -> handleNextAlarmClock(raw)
        "canScheduleExactAlarms" -> handleCanExact(raw, name)
        "hasScheduleExactAlarm" -> handleHasExact(raw, name)
        else -> forward(name, raw)
    }

    private fun handleSet(raw: Array<out Any?>): Any? {
        if (raw.size < 11) return forward("set", raw)
        val currentSpec = spec ?: return forward("set", raw)
        val packageName = raw[0] as? String ?: currentSpec.packageName
        val type = raw[1] as? Int ?: AlarmManager.ELAPSED_REALTIME
        val triggerAt = raw[2] as? Long ?: 0L
        val interval = (raw[4] as? Long ?: 0L).coerceAtLeast(0L)
        val operation = raw[6] as? PendingIntent
        val listener = raw[7]
        val alarmClock = raw[10] as? AlarmManager.AlarmClockInfo
        if (listener != null) {
            addAlarm(
                Alarm(
                    nextId++, type, triggerAt, interval, listener,
                    null, null, null, packageName, alarmClock,
                ),
            )
            return null
        }
        if (operation != null) {
            val record = VirtualPendingIntents.recordFor(operation)
            if (record != null) {
                addAlarm(
                    Alarm(
                        nextId++, type, triggerAt, interval, null,
                        operation, VirtualPendingIntents.binderOf(operation), record, packageName, alarmClock,
                    ),
                )
                return null
            }
        }
        return forward("set", raw)
    }

    private fun handleRemove(raw: Array<out Any?>): Any? {
        val operation = raw.getOrNull(0) as? PendingIntent
        val listener = raw.getOrNull(1)
        if (listener != null) {
            val removed = synchronized(lock) { alarms.removeAll { it.listener === listener } }
            if (removed) {
                synchronized(lock) { rescheduleLocked() }
                return null
            }
        }
        if (operation != null) {
            val record = VirtualPendingIntents.recordFor(operation)
            val binder = VirtualPendingIntents.binderOf(operation)
            if (record != null || binder != null) {
                val removed = synchronized(lock) {
                    alarms.removeAll {
                        it.operation === operation || (binder != null && it.operationBinder == binder)
                    }
                }
                if (removed || record != null) {
                    synchronized(lock) { rescheduleLocked() }
                    return null
                }
            }
        }
        return forward("remove", raw)
    }

    private fun handleRemoveAll(raw: Array<out Any?>): Any? {
        val packageName = raw.getOrNull(0) as? String
        val currentSpec = spec
        if (currentSpec != null && packageName == currentSpec.packageName) {
            synchronized(lock) {
                alarms.removeAll { it.packageName == packageName }
                rescheduleLocked()
            }
            return null
        }
        return forward("removeAll", raw)
    }

    private fun handleCanExact(raw: Array<out Any?>, name: String): Any? {
        val packageName = raw.getOrNull(0) as? String
        if (packageName != null && packageName == spec?.packageName) return true
        return forward(name, raw)
    }

    private fun handleHasExact(raw: Array<out Any?>, name: String): Any? {
        val packageName = raw.getOrNull(0) as? String
        if (packageName != null && packageName == spec?.packageName) return true
        return forward(name, raw)
    }

    private fun handleNextAlarmClock(raw: Array<out Any?>): Any? {
        val local = synchronized(lock) {
            alarms.asSequence()
                .mapNotNull { it.alarmClock }
                .minByOrNull { it.triggerTime }
        }
        return local ?: forward("getNextAlarmClock", raw)
    }

    private fun addAlarm(alarm: Alarm) {
        synchronized(lock) {
            alarms += alarm
            if (handler == null) handler = Handler(Looper.getMainLooper())
            rescheduleLocked()
        }
    }

    private fun rescheduleLocked() {
        val h = handler ?: return
        h.removeCallbacks(scanRunnable)
        val next = alarms.minOfOrNull { it.elapsed() } ?: return
        val delay = (next - SystemClock.elapsedRealtime()).coerceAtLeast(0L)
        h.postDelayed(scanRunnable, delay)
    }

    private fun scan() {
        val currentSpec = spec ?: return
        val now = SystemClock.elapsedRealtime()
        val due = ArrayList<Alarm>()
        synchronized(lock) {
            val iterator = alarms.iterator()
            while (iterator.hasNext()) {
                val alarm = iterator.next()
                if (alarm.elapsed() > now) continue
                due += alarm
                if (alarm.interval > 0) {
                    val base = if (alarm.rtc) System.currentTimeMillis() else now
                    var next = alarm.nextAt + alarm.interval
                    if (next <= base) {
                        val steps = (base - next) / alarm.interval + 1
                        next += steps * alarm.interval
                    }
                    alarm.nextAt = next
                } else {
                    iterator.remove()
                }
            }
            rescheduleLocked()
        }
        for (alarm in due) fire(currentSpec, alarm)
    }

    private fun fire(currentSpec: LaunchSpec, alarm: Alarm) {
        if (alarm.listener != null) {
            fireListener(alarm.listener)
            return
        }
        val record = alarm.pendingRecord ?: return
        VirtualPendingIntents.fire(currentSpec, record)
    }

    private fun fireListener(listener: Any) {
        val completion = Proxy.newProxyInstance(
            completionInterface.classLoader,
            arrayOf(completionInterface),
        ) { _, method, _ -> if (method.name == "asBinder") null else null }
        runCatching {
            val doAlarm = HiddenApi.method(listenerInterface, "doAlarm", completionInterface)
            doAlarm.invoke(listener, completion)
        }.onFailure { Log.w(TAG, "虚拟闹钟的 OnAlarmListener 没叫醒", it) }
    }

    private fun forward(name: String, raw: Array<out Any?>): Any? {
        val target = original ?: return zeroOf(alarmMethods[name]?.returnType)
        val method = alarmMethods[name] ?: return null
        val args = Array<Any?>(raw.size) { raw[it] }
        val currentSpec = spec
        if (name == "set" && currentSpec != null && args.getOrNull(0) == currentSpec.packageName) {
            args[0] = currentSpec.hostPackage
        }
        return invoke(target, method, args)
    }

    private fun invokeOriginal(name: String, args: Array<out Any?>): Any? {
        val method = alarmMethods[name] ?: return null
        return forward(name, args)
    }

    private fun invoke(target: Any, method: Method, args: Array<out Any?>): Any? = try {
        method.invoke(target, *args)
    } catch (e: InvocationTargetException) {
        throw e.targetException ?: e
    }

    private fun zeroOf(type: Class<*>?): Any? = when (type) {
        Boolean::class.javaPrimitiveType -> false
        Int::class.javaPrimitiveType -> 0
        Long::class.javaPrimitiveType -> 0L
        else -> null
    }
}