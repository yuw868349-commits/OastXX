package dev.oastxx.app

import android.app.Application
import android.util.Log
import dev.oastxx.engine.pool.PoolLayout
import dev.oastxx.engine.pool.WorkerBootstrap
import dev.oastxx.engine.pool.WorkerState

class OastApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val pool = PoolLayout.poolOfProcess(Application.getProcessName(), packageName) ?: return
        if (!WorkerBootstrap.bringUp(this, pool)) {
            Log.w("OastXX", "进程池 $pool 没起来：${WorkerState.error ?: "未知原因"}")
        }
    }
}
