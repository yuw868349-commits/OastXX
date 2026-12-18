package dev.oastxx.engine.vm

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.pool.VirtualLauncher
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * 虚拟进程里的 ActivityManager 代理。
 *
 * 虚拟应用眼里的 Service、广播、ContentProvider、前台服务通知都从这里过一遍：
 * 指向自己包里的 Service 换成同池的占位 Service，发包名改成宿主包名；
 * 自己发的广播留在进程内派发；自己包里的 authority 交给虚拟 Provider 现建；
 * 外面来的调用只把包名换回宿主，照常交给系统。
 */
object ActivityManagerRouter {
    private const val TAG = "OastXX"

    private object Pass
    private class Answer(val value: Any?)

    @Volatile
    private var installed = false

    @Volatile
    private var hostContext: Context? = null

    @Synchronized
    fun install(spec: LaunchSpec, host: Context) {
        if (installed) return
        try {
            hostContext = host.applicationContext
            val managerClass = Class.forName("android.app.ActivityManager")
            val original = HiddenApi.method(managerClass, "getService").invoke(null) ?: return
            val iface = Class.forName("android.app.IActivityManager")
            if (!iface.isInstance(original)) return
            VirtualBroadcastCenter.bind(host)
            VirtualPendingIntents.bind(spec, host.applicationContext)
            VirtualPendingIntents.bindOriginal(original)
            val proxy = Proxy.newProxyInstance(iface.classLoader, arrayOf(iface)) { _, method, args ->
                if (args == null) {
                    invoke(original, method, emptyArray())
                } else {
                    when (val outcome = route(spec, original, method, args)) {
                        Pass -> invoke(original, method, args)
                        is Answer -> outcome.value
                        else -> null
                    }
                }
            }
            HiddenApi.singletonInstanceField(managerClass, "IActivityManagerSingleton").set(null, proxy)
            installed = true
        } catch (t: Throwable) {
            Log.w(TAG, "ActivityManager 代理没装上", t)
        }
    }

    private fun route(spec: LaunchSpec, original: Any, method: Method, raw: Array<out Any?>): Any =
        when (method.name) {
            "startService" -> handleStartService(spec, original, method, raw)
            "stopService" -> handleStopService(spec, original, method, raw)
            "bindService", "bindServiceInstance" -> handleBindService(spec, original, method, raw)
            "stopServiceToken" -> handleStopServiceToken(spec, original, method, raw)
            "setServiceForeground" -> handleSetServiceForeground(spec, original, method, raw)
            "getForegroundServiceType" -> handleGetForegroundServiceType(spec, original, method, raw)
            "peekService" -> handlePeekService(spec, original, method, raw)
            "registerReceiver", "registerReceiverWithFeature" ->
                handleRegisterReceiver(spec, original, method, raw)
            "unregisterReceiver" -> handleUnregisterReceiver(spec, original, method, raw)
            "getRegisteredIntentFilters" -> handleGetRegisteredIntentFilters(spec, original, method, raw)
            "broadcastIntent", "broadcastIntentWithFeature" ->
                handleBroadcast(spec, original, method, raw)
            "unbroadcastIntent" -> handleUnbroadcast(spec, original, method, raw)
            "finishReceiver" -> handleFinishReceiver(original, method, raw)
            "getContentProvider" -> handleGetContentProvider(spec, original, method, raw)
            "refContentProvider" -> handleRefContentProvider(raw)
            "removeContentProvider" -> handleRemoveContentProvider(raw)
            "appNotRespondingViaProvider" -> handleAppNotRespondingViaProvider(raw)
            "getIntentSender", "getIntentSenderWithFeature" ->
                Answer(VirtualPendingIntents.create(spec, original, method, raw))
            "cancelIntentSender" -> Answer(VirtualPendingIntents.cancel(original, method, raw))
            "sendIntentSender" -> Answer(VirtualPendingIntents.send(spec, original, method, raw))
            "getInfoForIntentSender" -> Answer(VirtualPendingIntents.info(original, method, raw))
            "registerIntentSenderCancelListenerEx" ->
                Answer(VirtualPendingIntents.registerCancelListener(original, method, raw))
            "unregisterIntentSenderCancelListener" ->
                Answer(VirtualPendingIntents.unregisterCancelListener(original, method, raw))
            else -> Pass
        }

    // ---- Service ----

    private fun handleStartService(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 7) return Pass
        val intent = raw[1] as? Intent ?: return Pass
        val component = intent.component
        if (component == null) {
            if (intent.`package` == spec.packageName) return Answer(rejectStart())
            return rewriteCaller(spec, original, method, raw, 4, 5)
        }
        if (component.packageName != spec.packageName) {
            return rewriteCaller(spec, original, method, raw, 4, 5)
        }
        val copy = copyOf(raw)
        copy[1] = VirtualLauncher.proxyServiceIntent(spec, component.className, intent)
        copy[3] = false
        copy[4] = spec.hostPackage
        copy[5] = null
        val result = invoke(original, method, copy)
        if (result is ComponentName && result.packageName == spec.hostPackage) {
            return Answer(ComponentName(spec.packageName, component.className))
        }
        return Answer(result)
    }

    private fun handleStopService(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 4) return Pass
        val intent = raw[1] as? Intent ?: return Pass
        val component = intent.component
        if (component == null) {
            return if (intent.`package` == spec.packageName) Answer(0) else Pass
        }
        if (component.packageName != spec.packageName) return Pass
        val copy = copyOf(raw)
        copy[1] = VirtualLauncher.proxyServiceIntent(spec, component.className, intent)
        return Answer(invoke(original, method, copy))
    }

    private fun handleBindService(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val pkgAt = if (method.name == "bindServiceInstance") 7 else 6
        if (raw.size <= pkgAt) return Pass
        val intent = raw[2] as? Intent ?: return Pass
        val component = intent.component
        if (component == null) {
            if (intent.`package` == spec.packageName) return Answer(-1)
            return rewriteCaller(spec, original, method, raw, pkgAt, -1)
        }
        if (component.packageName != spec.packageName) {
            return rewriteCaller(spec, original, method, raw, pkgAt, -1)
        }
        val copy = copyOf(raw)
        copy[2] = VirtualLauncher.proxyServiceIntent(spec, component.className, intent)
        if (raw[pkgAt] == spec.packageName) copy[pkgAt] = spec.hostPackage
        return Answer(invoke(original, method, copy))
    }

    private fun handleStopServiceToken(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 3) return Pass
        val component = raw[0] as? ComponentName ?: return Pass
        if (component.packageName != spec.packageName) return Pass
        val host = VirtualServiceRegistry.byToken(raw[1] as? IBinder) ?: return Answer(false)
        host.requestStop(raw[2] as? Int ?: -1)
        return Answer(true)
    }

    private fun handleSetServiceForeground(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 6) return Pass
        val component = raw[0] as? ComponentName
        val host = VirtualServiceRegistry.byToken(raw[1] as? IBinder)
        if (host == null && (component == null || component.packageName != spec.packageName)) return Pass
        // 前台服务只记个类型，不真的弹通知占着宿主的通知栏。
        if (host != null) {
            val id = raw[2] as? Int ?: 0
            val notification = raw[3]
            val type = (raw[5] as? Int ?: 0).let { if (it < 0) 0 else it }
            host.foregroundType = if (notification == null && id == 0) 0 else type
        }
        return Answer(null)
    }

    private fun handleGetForegroundServiceType(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val component = raw.getOrNull(0) as? ComponentName ?: return Pass
        val host = VirtualServiceRegistry.byToken(raw.getOrNull(1) as? IBinder)
        if (host == null && component.packageName != spec.packageName) return Pass
        return Answer(host?.foregroundType ?: 0)
    }

    private fun handlePeekService(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val intent = raw.getOrNull(0) as? Intent ?: return Pass
        val component = intent.component ?: return Pass
        if (component.packageName != spec.packageName) return Pass
        val host = VirtualServiceRegistry.byClass(component.className) ?: return Answer(null)
        return Answer(runCatching { host.onBind(intent) }.getOrNull())
    }

    // ---- 广播 ----

    private fun handleRegisterReceiver(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val withFeature = method.name == "registerReceiverWithFeature"
        val receiverAt = if (withFeature) 4 else 2
        val filterAt = if (withFeature) 5 else 3
        val permissionAt = if (withFeature) 6 else 4
        val filter = raw.getOrNull(filterAt) as? IntentFilter ?: return Pass
        val receiver = raw.getOrNull(receiverAt)
        if (receiver == null) {
            // 只查粘性广播：自家有就不用去问系统。
            val local = VirtualBroadcastCenter.stickyFor(filter)
            if (local != null) return Answer(local)
            return Pass
        }
        val permission = raw.getOrNull(permissionAt) as? String
        val system = invoke(original, method, raw)
        VirtualBroadcastCenter.register(receiver, filter, permission?.takeIf { it.isNotEmpty() })
        val local = VirtualBroadcastCenter.stickyFor(filter)
        return Answer(if (local != null) local else system)
    }

    private fun handleUnregisterReceiver(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val receiver = raw.getOrNull(0) ?: return Pass
        VirtualBroadcastCenter.unregister(receiver)
        return Answer(invoke(original, method, raw))
    }

    private fun handleGetRegisteredIntentFilters(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val receiver = raw.getOrNull(0) ?: return Pass
        val filters = VirtualBroadcastCenter.filtersOf(receiver) ?: return Pass
        return Answer(filters)
    }

    private fun handleBroadcast(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val withFeature = method.name == "broadcastIntentWithFeature"
        val base = if (withFeature) 2 else 1
        val serializedAt = base + if (withFeature) 11 else 9
        val stickyAt = serializedAt + 1
        if (raw.size <= stickyAt) return Pass
        val intent = raw.getOrNull(base) as? Intent ?: return Pass
        val serialized = raw[serializedAt] as? Boolean ?: return Pass
        val sticky = raw[stickyAt] as? Boolean ?: return Pass

        val component = intent.component
        val pkg = intent.`package`
        val external = if (component != null) {
            component.packageName != spec.packageName
        } else {
            !pkg.isNullOrEmpty() && pkg != spec.packageName
        }
        if (external) {
            // 发给外面或别的包的广播照常出去，只把归属标签抹掉。
            if (!withFeature || raw[1] == null) return Pass
            val copy = copyOf(raw)
            copy[1] = null
            return Answer(invoke(original, method, copy))
        }

        val resultTo = raw.getOrNull(base + 2)
        val resultCode = raw.getOrNull(base + 3) as? Int ?: 0
        val resultData = raw.getOrNull(base + 4) as? String
        val resultExtras = raw.getOrNull(base + 5) as? Bundle
        val excludePermissions = if (withFeature) raw.getOrNull(base + 7) as? Array<*> else null
        val excludePackages = if (withFeature) raw.getOrNull(base + 8) as? Array<*> else null
        val count = VirtualBroadcastCenter.broadcast(
            spec = spec,
            intent = intent,
            resultTo = resultTo,
            resultCode = resultCode,
            resultData = resultData,
            resultExtras = resultExtras,
            ordered = serialized,
            sticky = sticky,
            excludePermissions = excludePermissions,
            excludePackages = excludePackages,
        )
        return Answer(count)
    }

    private fun handleUnbroadcast(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        val intent = raw.getOrNull(1) as? Intent ?: return Pass
        if (!VirtualBroadcastCenter.removeSticky(intent)) return Pass
        return Answer(null)
    }

    private fun handleFinishReceiver(
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 5) return Pass
        val code = raw[1] as? Int ?: return Pass
        val data = raw[2] as? String
        val extras = raw[3] as? Bundle
        val aborted = raw[4] as? Boolean ?: false
        if (!VirtualBroadcastCenter.consumeFinish(code, data, extras, aborted)) return Pass
        return Answer(null)
    }

    // ---- ContentProvider ----

    private fun handleGetContentProvider(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
    ): Any {
        if (raw.size < 3) return Pass
        val authority = raw[2] as? String ?: return Pass
        if (!VirtualProviders.owns(spec, authority)) {
            return rewriteCaller(spec, original, method, raw, 1, -1)
        }
        val host = hostContext ?: return Answer(null)
        val environment = try {
            VirtualProcess.environment(host)
        } catch (t: Throwable) {
            Log.e(TAG, "取虚拟 Provider 前环境没起来：$authority", t)
            throw IllegalStateException(
                "虚拟环境起不来：${t.message ?: t.javaClass.simpleName}",
                t,
            )
        }
        return Answer(VirtualProviders.holder(spec, environment, authority))
    }

    private fun handleRefContentProvider(raw: Array<out Any?>): Any {
        if (VirtualProviders.isOwnConnection(raw.getOrNull(0))) return Answer(true)
        return Pass
    }

    private fun handleRemoveContentProvider(raw: Array<out Any?>): Any {
        if (VirtualProviders.isOwnConnection(raw.getOrNull(0))) return Answer(null)
        return Pass
    }

    private fun handleAppNotRespondingViaProvider(raw: Array<out Any?>): Any {
        if (VirtualProviders.isOwnConnection(raw.getOrNull(0))) return Answer(null)
        return Pass
    }

    // ---- 工具 ----

    private fun rejectStart(): ComponentName =
        ComponentName("!!", "虚拟应用的 Service 要写明组件名")

    private fun rewriteCaller(
        spec: LaunchSpec,
        original: Any,
        method: Method,
        raw: Array<out Any?>,
        pkgAt: Int,
        featureAt: Int,
    ): Any {
        if (raw.getOrNull(pkgAt) != spec.packageName) return Answer(invoke(original, method, raw))
        val copy = copyOf(raw)
        copy[pkgAt] = spec.hostPackage
        if (featureAt in copy.indices) copy[featureAt] = null
        return Answer(invoke(original, method, copy))
    }

    private fun copyOf(raw: Array<out Any?>): Array<Any?> = Array(raw.size) { raw[it] }

    private fun invoke(original: Any, method: Method, args: Array<out Any?>): Any? = try {
        method.invoke(original, *args)
    } catch (t: InvocationTargetException) {
        throw t.targetException ?: t
    }
}