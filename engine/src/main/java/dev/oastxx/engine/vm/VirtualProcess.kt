package dev.oastxx.engine.vm

import android.content.Context
import dev.oastxx.engine.pool.WorkerState

/**
 * 工人进程里的虚拟环境，只开一份。
 *
 * 一个工人进程就代表一个虚拟进程：Application、类加载器、资源都只能有一套，
 * 界面和 Service 谁先用谁把它打开，之后都拿这份，直到进程退出。
 */
object VirtualProcess {
    @Volatile
    private var opened: VirtualEnvironment? = null

    @Synchronized
    fun environment(context: Context): VirtualEnvironment {
        val spec = WorkerState.spec ?: throw VirtualLoadException("分身进程还没准备好")
        val current = opened
        if (current != null && current.spec.token == spec.token) return current
        val fresh = VirtualEnvironment.open(context.applicationContext, spec)
        opened = fresh
        return fresh
    }
}
