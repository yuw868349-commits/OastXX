package dev.oastxx.engine.shell

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.pool.WorkerState
import dev.oastxx.engine.vm.VirtualProcess
import dev.oastxx.engine.vm.VirtualServiceHost

/**
 * 占位 Service 的基类，虚拟 Service 的窗口。
 *
 * 校验会话后把目标 Service 接进槽位环境里跑；会话不对就直接收工。
 */
open class ProxyService : Service() {
    private var host: VirtualServiceHost? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val spec = WorkerState.spec
        val token = intent?.getStringExtra(VirtualLauncher.EXTRA_TOKEN)
        val slot = intent?.getIntExtra(VirtualLauncher.EXTRA_SLOT, -1) ?: -1
        val pool = intent?.getIntExtra(VirtualLauncher.EXTRA_POOL, -1) ?: -1
        if (spec == null || token != spec.token || slot != spec.slotId || pool != spec.pool) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val className = intent.getStringExtra(VirtualLauncher.EXTRA_SERVICE).orEmpty()
        if (className.isEmpty()) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        host?.let { return it.onStartCommand(virtualIntent(intent), 0, startId) }
        return try {
            val environment = VirtualProcess.environment(this)
            val service = VirtualServiceHost.instantiate(environment, className)
            VirtualServiceHost.attach(environment, className, service)
            val started = VirtualServiceHost.wrap(environment, service)
            host = started
            started.onCreate()
            started.onStartCommand(virtualIntent(intent), 0, startId)
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 Service 没起来", t)
            runCatching { host?.destroy() }
            host = null
            stopSelf(startId)
            START_NOT_STICKY
        }
    }

    override fun onBind(intent: Intent?): IBinder? {
        val running = host ?: return null
        return running.onBind(virtualIntent(intent))
    }

    override fun onDestroy() {
        runCatching { host?.destroy() }
        host = null
        super.onDestroy()
    }

    private fun virtualIntent(intent: Intent?): Intent? =
        intent?.getParcelableExtra(VirtualLauncher.EXTRA_INTENT, Intent::class.java)

    private companion object {
        const val TAG = "OastXX"
    }
}
