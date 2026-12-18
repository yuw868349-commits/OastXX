package dev.oastxx.engine.vm

import android.content.Intent
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.pool.VirtualLauncher
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy

/**
 * 虚拟进程里的 ActivityTaskManager 代理。
 *
 * AMS 会按调用包名核对 uid，虚拟包名递上去只会吃一发 SecurityException。
 * 这里把落在自己包里的意图换成占位界面，把 callingPackage 换成宿主包名再交给系统；
 * 指向外面的意图只换包名，照常放出去。
 */
object ActivityTaskRouter {
    @Volatile
    private var installed = false

    @Synchronized
    fun install(spec: LaunchSpec) {
        if (installed) return
        val managerClass = Class.forName("android.app.ActivityTaskManager")
        val original = HiddenApi.method(managerClass, "getService").invoke(null) ?: return
        val iface = Class.forName("android.app.IActivityTaskManager")
        if (!iface.isInstance(original)) return
        val proxy = Proxy.newProxyInstance(iface.classLoader, arrayOf(iface)) { _, method, args ->
            val routed = route(spec, method.name, args)
            try {
                if (routed == null) {
                    method.invoke(original)
                } else {
                    method.invoke(original, *routed)
                }
            } catch (t: InvocationTargetException) {
                throw t.targetException ?: t
            }
        }
        val singleton = HiddenApi.field(managerClass, "IActivityTaskManagerSingleton").get(null) ?: return
        instanceField(singleton, "mInstance").set(singleton, proxy)
        installed = true
    }

    private fun route(spec: LaunchSpec, name: String, args: Array<out Any?>?): Array<out Any?>? {
        if (args == null || !name.startsWith("startActivity")) return args
        var intentAt = -1
        var arrayAt = -1
        var packageAt = -1
        for (i in args.indices) {
            val value = args[i]
            if (value is Intent && intentAt < 0) intentAt = i
            if (value is Array<*> && arrayAt < 0 && value.isNotEmpty() && value[0] is Intent) arrayAt = i
            if (value is String && packageAt < 0 && i > 0) packageAt = i
        }
        if (intentAt < 0 && arrayAt < 0) return args

        val copy = arrayOfNulls<Any?>(args.size)
        for (i in args.indices) copy[i] = args[i]
        var touched = false

        if (intentAt >= 0) {
            val intent = args[intentAt] as Intent
            val target = virtualTarget(spec, intent)
            if (target != null) {
                copy[intentAt] = VirtualLauncher.proxyActivityIntent(spec, target, intent)
                touched = true
            }
        }
        if (arrayAt >= 0) {
            @Suppress("UNCHECKED_CAST")
            val items = args[arrayAt] as Array<Intent?>
            val routed = arrayOfNulls<Intent>(items.size)
            for (i in items.indices) {
                val item = items[i]
                val target = item?.let { virtualTarget(spec, it) }
                if (item != null && target != null) {
                    routed[i] = VirtualLauncher.proxyActivityIntent(spec, target, item)
                    touched = true
                } else {
                    routed[i] = item
                }
            }
            if (touched) copy[arrayAt] = routed
        }

        var packageChanged = false
        if (packageAt >= 0 && (args[packageAt] == spec.packageName || touched)) {
            if (args[packageAt] != spec.hostPackage) {
                copy[packageAt] = spec.hostPackage
                if (packageAt + 1 < args.size && args[packageAt + 1] is String) {
                    copy[packageAt + 1] = null
                }
                packageChanged = true
            }
        }
        if (!touched && !packageChanged) return args
        return copy
    }

    private fun virtualTarget(spec: LaunchSpec, intent: Intent): String? {
        val component = intent.component ?: return null
        return if (component.packageName == spec.packageName) component.className else null
    }

    private fun instanceField(owner: Any, name: String): java.lang.reflect.Field {
        var type: Class<*>? = owner.javaClass
        while (type != null) {
            try {
                val field = type.getDeclaredField(name)
                field.isAccessible = true
                return field
            } catch (_: NoSuchFieldException) {
                type = type.superclass
            }
        }
        throw NoSuchFieldException(name)
    }
}
