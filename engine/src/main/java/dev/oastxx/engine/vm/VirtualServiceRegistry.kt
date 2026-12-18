package dev.oastxx.engine.vm

import android.os.IBinder
import java.util.concurrent.ConcurrentHashMap

/**
 * 工人进程里跑着的虚拟 Service 花名册。
 *
 * Service 自己调 stopSelf/startForeground 时只带着 attach 给它的那个 token 和虚拟类名，
 * 得靠这里找回对应的宿主，才能把动作落到占位 Service 身上。
 */
object VirtualServiceRegistry {
    private val byToken = ConcurrentHashMap<IBinder, VirtualServiceHost>()
    private val byClass = ConcurrentHashMap<String, VirtualServiceHost>()

    fun register(className: String, host: VirtualServiceHost) {
        byToken[host.token] = host
        byClass[className] = host
    }

    fun unregister(className: String, host: VirtualServiceHost) {
        byToken.remove(host.token, host)
        byClass.remove(className, host)
    }

    fun byToken(token: IBinder?): VirtualServiceHost? = token?.let { byToken[it] }

    fun byClass(className: String): VirtualServiceHost? = byClass[className]
}