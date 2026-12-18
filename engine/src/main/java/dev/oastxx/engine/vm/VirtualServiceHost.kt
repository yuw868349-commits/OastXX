package dev.oastxx.engine.vm

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import dev.oastxx.engine.pool.LaunchSpec
import java.lang.reflect.InvocationTargetException

/**
 * 虚拟 Service 的宿主：建实例、接上框架、走生命周期。
 *
 * 环境和 Application 都来自槽位自己的那一套；onBind 原样交给虚拟 Service，
 * 它自己调 stopSelf 时会顺着宿主进程的 ActivityManager 回到系统。
 */
class VirtualServiceHost private constructor(
    private val environment: VirtualEnvironment,
    private val service: Service,
) {
    private var created = false
    private var destroyed = false

    fun onCreate() {
        if (created || destroyed) return
        created = true
        service.onCreate()
    }

    fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (destroyed) return Service.START_NOT_STICKY
        if (!created) onCreate()
        return service.onStartCommand(intent, flags, startId)
    }

    fun onBind(intent: Intent?): IBinder? {
        if (destroyed || !created) return null
        return service.onBind(intent)
    }

    fun destroy() {
        if (destroyed) return
        destroyed = true
        if (created) runCatching { service.onDestroy() }
    }

    companion object {
        internal fun instantiate(environment: VirtualEnvironment, className: String): Service {
            val clazz = try {
                environment.classLoader.loadClass(className)
            } catch (t: Throwable) {
                throw VirtualLoadException("找不到 Service：$className", t)
            }
            if (!Service::class.java.isAssignableFrom(clazz)) {
                throw VirtualLoadException("$className 不是 Service")
            }
            return try {
                val ctor = clazz.getDeclaredConstructor()
                ctor.isAccessible = true
                ctor.newInstance() as Service
            } catch (t: Throwable) {
                throw VirtualLoadException("Service 建不出来（${brief(t)}）", t)
            }
        }

        internal fun attach(environment: VirtualEnvironment, className: String, service: Service) {
            val threadClass = Class.forName("android.app.ActivityThread")
            val thread = HiddenApi.method(threadClass, "currentActivityThread").invoke(null)
                ?: throw VirtualLoadException("拿不到 ActivityThread")
            val manager = runCatching {
                HiddenApi.method(android.app.ActivityManager::class.java, "getService").invoke(null)
            }.getOrNull()
            val types = arrayOf<Class<*>>(
                Context::class.java,
                threadClass,
                String::class.java,
                IBinder::class.java,
                android.app.Application::class.java,
                Any::class.java,
            )
            val args = arrayOf<Any?>(
                environment.context,
                thread,
                className,
                Binder(),
                environment.application,
                manager,
            )
            try {
                HiddenApi.method(Service::class.java, "attach", *types).invoke(service, *args)
            } catch (t: InvocationTargetException) {
                throw t.targetException ?: t
            }
        }

        internal fun wrap(environment: VirtualEnvironment, service: Service): VirtualServiceHost =
            VirtualServiceHost(environment, service)

        private fun brief(t: Throwable): String =
            "${t.javaClass.simpleName}: ${t.message.orEmpty().take(140)}"
    }
}
