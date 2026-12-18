package dev.oastxx.engine.shell

import android.app.Service
import android.content.Intent
import android.os.IBinder
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.pool.WorkerState

/** 占位 Service 的基类，虚拟 Service 调度还没接，先验会话就收工。 */
open class ProxyService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val spec = WorkerState.spec
        val token = intent?.getStringExtra(VirtualLauncher.EXTRA_TOKEN)
        if (spec == null || token != spec.token) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        stopSelf(startId)
        return START_NOT_STICKY
    }
}
