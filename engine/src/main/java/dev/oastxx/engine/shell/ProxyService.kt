package dev.oastxx.engine.shell

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.pool.WorkerState
import dev.oastxx.engine.vm.VirtualProcess
import dev.oastxx.engine.vm.VirtualServiceHost
import dev.oastxx.engine.vm.VirtualServiceRegistry

/**
 * 占位 Service 的基类，虚拟 Service 的窗口。
 *
 * 一个占位 Service 可能同时接待同一个槽位里撞到同一个占位类的几个虚拟 Service，
 * 按类名分账，各有各的宿主和 token；校验会话不过就直接收工。
 */
open class ProxyService : Service() {
    private val hosts = HashMap<String, VirtualServiceHost>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val className = intent?.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        val host = ensureHost(intent)
        if (host == null || className.isEmpty()) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        return try {
            host.onStartCommand(virtualIntent(intent), flags, startId)
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 Service 跑 onStartCommand 出错：$className", t)
            teardown(className)
            stopSelf(startId)
            START_NOT_STICKY
        }
    }

    override fun onBind(intent: Intent?): IBinder? {
        val className = intent?.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        val host = ensureHost(intent) ?: return null
        return try {
            host.onBind(virtualIntent(intent))
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 Service 跑 onBind 出错：$className", t)
            teardown(className)
            null
        }
    }

    override fun onUnbind(intent: Intent?): Boolean {
        val className = intent?.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        val host = hosts[className] ?: return false
        return try {
            host.onUnbind(virtualIntent(intent))
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 Service 跑 onUnbind 出错：$className", t)
            false
        }
    }

    override fun onRebind(intent: Intent?) {
        val className = intent?.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        val host = hosts[className] ?: return
        runCatching { host.onRebind(virtualIntent(intent)) }
            .onFailure { Log.e(TAG, "虚拟 Service 跑 onRebind 出错：$className", it) }
    }

    override fun onDestroy() {
        for ((className, host) in hosts) {
            VirtualServiceRegistry.unregister(className, host)
            runCatching { host.destroy() }
        }
        hosts.clear()
        super.onDestroy()
    }

    private fun ensureHost(intent: Intent?): VirtualServiceHost? {
        val spec = WorkerState.spec ?: return null
        val token = intent?.getStringExtra(VirtualLauncher.EXTRA_TOKEN)
        val slot = intent?.getIntExtra(VirtualLauncher.EXTRA_SLOT, -1) ?: -1
        val pool = intent?.getIntExtra(VirtualLauncher.EXTRA_POOL, -1) ?: -1
        if (token != spec.token || slot != spec.slotId || pool != spec.pool) return null
        val className = intent?.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        if (className.isEmpty()) return null
        hosts[className]?.let { return it }
        return try {
            val environment = VirtualProcess.environment(this)
            val service = VirtualServiceHost.instantiate(environment, className)
            val serviceToken = VirtualServiceHost.attach(environment, className, service)
            val host = VirtualServiceHost.wrap(environment, service, serviceToken) { startId ->
                if (startId < 0) stopSelf() else stopSelf(startId)
            }
            VirtualServiceRegistry.register(className, host)
            hosts[className] = host
            host.onCreate()
            host
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 Service 没起来：$className", t)
            teardown(className)
            null
        }
    }

    private fun teardown(className: String) {
        val host = hosts.remove(className) ?: return
        VirtualServiceRegistry.unregister(className, host)
        runCatching { host.destroy() }
    }

    private fun virtualIntent(intent: Intent?): Intent? =
        intent?.getParcelableExtra(VirtualLauncher.EXTRA_INTENT, Intent::class.java)

    private companion object {
        const val TAG = "OastXX"
    }
}
