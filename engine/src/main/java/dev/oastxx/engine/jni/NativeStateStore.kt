package dev.oastxx.engine.jni

import android.content.Context
import java.io.File

/**
 * 宿主进程里的唯一状态库句柄。
 *
 * state.db 只能开一份，重复开会白白拖慢 WAL 检查点；这里跟着进程活到结束。
 */
internal object NativeStateStore {
    @Volatile
    private var handle: Long = 0L

    @Synchronized
    fun handle(context: Context): Long {
        val current = handle
        if (current != 0L) return current

        val db = File(context.applicationContext.filesDir, "oast/state.db")
        val parent = db.parentFile
        if (parent != null && !parent.isDirectory && !parent.mkdirs()) {
            throw IllegalStateException("建不了状态库目录：${parent.absolutePath}")
        }
        val opened = try {
            OastNative.nativeOpenStore(db.absolutePath)
        } catch (e: IllegalStateException) {
            throw e
        } catch (t: LinkageError) {
            throw IllegalStateException("原生库没加载上：${t.message ?: t.javaClass.simpleName}", t)
        }
        if (opened == 0L) throw IllegalStateException("状态库打不开")
        handle = opened
        return opened
    }
}
