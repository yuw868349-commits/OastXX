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
 * 环境和 Application 都来自槽位自己的那一套；虚拟 Service 拿到的 ActivityManager
 * 已经被换成代理，stopSelf、startForeground 会顺着代理回到这里再落到占位 Service 上。
 */
class VirtualServiceHost private constructor(
    private val environment: VirtualEnvironment,
    private val service: Service,
    val token: IBinder,
    private val stopHost: (Int) -> Unit,
) {
    private var created = false
    private var destroyed = false

    @Volatile
    var foregroundType: Int = 0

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

    fun onUnbind(intent: Intent?): Boolean {
        if (destroyed || !created) return false
        return service.onUnbind(intent)
    }

    fun onRebind(intent: Intent?) {
        if (destroyed || !created) return
        service.onRebind(intent)
    }

    /** 虚拟 Service 调了 stopSelf，转告占位 Service 去把自己停掉。 */
    fun requestStop(startId: Int) {
        if (destroyed) return
        stopHost(startId)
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

        /** 接上框架，返回虚拟 Service 的 token，花名册靠它认人。 */
        internal fun attach(environment: VirtualEnvironment, className: String, service: Service): IBinder {
            val threadClass = Class.forName("android.app.ActivityThread")
            val thread = HiddenApi.method(threadClass, "currentActivityThread").invoke(null)
                ?: throw VirtualLoadException("拿不到 ActivityThread")
            val manager = runCatching {
                HiddenApi.method(android.app.ActivityManager::class.java, "getService").invoke(null)
            }.getOrNull()
            val token = Binder()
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
                token,
                environment.application,
                manager,
            )
            try {
                HiddenApi.method(Service::class.java, "attach", *types).invoke(service, *args)
            } catch (t: InvocationTargetException) {
                throw t.targetException ?: t
            }
            return token
        }

        internal fun wrap(
            environment: VirtualEnvironment,
            service: Service,
            token: IBinder,
            stopHost: (Int) -> Unit,
        ): VirtualServiceHost = VirtualServiceHost(environment, service, token, stopHost)

        private fun brief(t: Throwable): String =
            "${t.javaClass.simpleName}: ${t.message.orEmpty().take(140)}"
    }
}