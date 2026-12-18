package dev.oastxx.engine.vm

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.os.Bundle
import android.os.IBinder
import android.view.View
import android.view.ViewGroup
import android.view.Window
import dev.oastxx.engine.pool.LaunchSpec
import dev.oastxx.engine.shell.ProxyActivity
import java.lang.reflect.InvocationTargetException

/**
 * 把目标 APK 的 Activity 接进壳 Activity 的窗口里。
 *
 * 目标 Activity 走的是框架里的那套 attach、主题和生命周期调用；
 * 它的窗口根视图被搬到宿主的内容区，弹窗还是借宿主的 Activity token 往 WindowManager 加。
 */
class VirtualActivityHost private constructor(
    private val host: ProxyActivity,
    private val environment: VirtualEnvironment,
    private val activity: Activity,
) {
    private var pendingState: Bundle? = null
    private var restored = false
    private var postCreated = false
    private var started = false
    private var stopped = false
    private var resumed = false
    private var focused: Boolean? = null
    private var destroyed = false

    fun onStart() {
        if (destroyed || started) return
        if (stopped) {
            invokeActivity("performRestart", arrayOf(java.lang.Boolean.TYPE), arrayOf(true))
            stopped = false
        } else {
            invokeActivity("performStart", arrayOf(String::class.java), arrayOf("oast"))
        }
        started = true
        val state = pendingState
        if (state != null && !restored) {
            restored = true
            pendingState = null
            runCatching {
                environment.instrumentation.callActivityOnRestoreInstanceState(activity, state)
            }
        }
        if (!postCreated) {
            postCreated = true
            callInstrumentation(
                "callActivityOnPostCreate",
                arrayOf(Activity::class.java, Bundle::class.java),
                arrayOf(activity, state),
            )
        }
    }

    fun onResume() {
        if (destroyed || resumed) return
        if (!started) onStart()
        invokeActivity(
            "performResume",
            arrayOf(java.lang.Boolean.TYPE, String::class.java),
            arrayOf(false, "oast"),
        )
        resumed = true
    }

    fun onPause() {
        if (destroyed || !resumed) return
        environment.instrumentation.callActivityOnPause(activity)
        resumed = false
    }

    fun onStop() {
        if (destroyed || !started) return
        if (resumed) onPause()
        invokeActivity(
            "performStop",
            arrayOf(java.lang.Boolean.TYPE, String::class.java),
            arrayOf(true, "oast"),
        )
        started = false
        stopped = true
    }

    fun onSaveInstanceState(outState: Bundle) {
        if (destroyed) return
        runCatching {
            environment.instrumentation.callActivityOnSaveInstanceState(activity, outState)
        }
    }

    fun onWindowFocusChanged(hasFocus: Boolean) {
        if (destroyed) return
        focused = hasFocus
        activity.onWindowFocusChanged(hasFocus)
    }

    /** 虚拟界面自己调了 finish，宿主也该跟着退。 */
    fun isFinished(): Boolean = destroyed || activity.isFinishing

    /** 返回 true 表示这次返回键交给虚拟 Activity 消化了。 */
    fun onBackPressed(): Boolean {
        if (destroyed) return false
        activity.onBackPressed()
        if (activity.isFinishing) host.finish()
        return true
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (destroyed) return
        runCatching {
            HiddenApi.method(
                Activity::class.java,
                "dispatchActivityResult",
                String::class.java,
                Int::class.javaPrimitiveType!!,
                Int::class.javaPrimitiveType!!,
                Intent::class.java,
                String::class.java,
            ).invoke(activity, null, requestCode, resultCode, data, "oast")
        }
    }

    fun destroy() {
        if (destroyed) return
        destroyed = true
        runCatching {
            if (resumed) environment.instrumentation.callActivityOnPause(activity)
            if (started) {
                invokeActivity(
                    "performStop",
                    arrayOf(java.lang.Boolean.TYPE, String::class.java),
                    arrayOf(true, "oast"),
                )
            }
            invokeActivity("performDestroy", emptyArray(), emptyArray())
        }
    }

    private fun invokeActivity(name: String, types: Array<Class<*>>, args: Array<Any?>) {
        try {
            HiddenApi.method(Activity::class.java, name, *types).invoke(activity, *args)
        } catch (t: InvocationTargetException) {
            throw t.targetException ?: t
        }
    }

    private fun callInstrumentation(name: String, types: Array<Class<*>>, args: Array<Any?>) {
        try {
            HiddenApi.method(Instrumentation::class.java, name, *types)
                .invoke(environment.instrumentation, *args)
        } catch (t: InvocationTargetException) {
            throw t.targetException ?: t
        }
    }

    companion object {
        internal fun environment(host: ProxyActivity): VirtualEnvironment =
            VirtualProcess.environment(host)

        internal fun instantiate(environment: VirtualEnvironment, spec: LaunchSpec): Activity {
            val clazz = try {
                environment.classLoader.loadClass(spec.launchActivity)
            } catch (t: Throwable) {
                throw VirtualLoadException("找不到入口界面：${spec.launchActivity}", t)
            }
            if (!Activity::class.java.isAssignableFrom(clazz)) {
                throw VirtualLoadException("${spec.launchActivity} 不是 Activity")
            }
            return try {
                val ctor = clazz.getDeclaredConstructor()
                ctor.isAccessible = true
                ctor.newInstance() as Activity
            } catch (t: Throwable) {
                throw VirtualLoadException("入口界面建不出来（${brief(t)}）", t)
            }
        }

        internal fun attach(
            host: ProxyActivity,
            environment: VirtualEnvironment,
            spec: LaunchSpec,
            activity: Activity,
            launchIntent: Intent,
        ) {
            val threadClass = Class.forName("android.app.ActivityThread")
            val thread = HiddenApi.method(threadClass, "currentActivityThread").invoke(null)
                ?: throw VirtualLoadException("拿不到 ActivityThread")
            val hostToken = runCatching {
                HiddenApi.method(Activity::class.java, "getActivityToken").invoke(host) as? IBinder
            }.getOrNull() ?: HiddenApi.field(Activity::class.java, "mToken").get(host) as? IBinder
                ?: throw VirtualLoadException("拿不到宿主的 Activity token")
            val nciClass = Class.forName("android.app.Activity\$NonConfigurationInstances")
            val voiceClass = Class.forName("com.android.internal.app.IVoiceInteractor")
            val callbackClass = Class.forName("android.view.ViewRootImpl\$ActivityConfigCallback")
            val types = arrayOf<Class<*>>(
                Context::class.java,
                threadClass,
                Instrumentation::class.java,
                IBinder::class.java,
                Int::class.javaPrimitiveType!!,
                Application::class.java,
                Intent::class.java,
                ActivityInfo::class.java,
                CharSequence::class.java,
                Activity::class.java,
                String::class.java,
                nciClass,
                Configuration::class.java,
                String::class.java,
                voiceClass,
                Window::class.java,
                callbackClass,
                IBinder::class.java,
                IBinder::class.java,
            )
            val args = arrayOf<Any?>(
                environment.context,
                thread,
                environment.instrumentation,
                hostToken,
                0,
                environment.application,
                launchIntent,
                environment.activityInfo,
                spec.label,
                null,
                null,
                null,
                Configuration(environment.resources.configuration),
                null,
                null,
                null,
                null,
                null,
                null,
            )
            try {
                HiddenApi.method(Activity::class.java, "attach", *types).invoke(activity, *args)
            } catch (t: InvocationTargetException) {
                throw t.targetException ?: t
            }
        }

        internal fun create(
            environment: VirtualEnvironment,
            spec: LaunchSpec,
            activity: Activity,
            savedState: Bundle?,
        ) {
            val theme = if (spec.launchTheme != 0) spec.launchTheme else spec.appTheme
            if (theme != 0) activity.setTheme(theme)
            try {
                environment.instrumentation.callActivityOnCreate(activity, savedState)
            } catch (t: Throwable) {
                throw VirtualLoadException("入口界面 onCreate 出错（${brief(t)}）", t)
            }
        }

        internal fun mount(host: ProxyActivity, activity: Activity) {
            val decor = activity.window?.decorView
                ?: throw VirtualLoadException("入口界面没建出窗口")
            (decor.parent as? ViewGroup)?.removeView(decor)
            decor.visibility = View.VISIBLE
            val content = host.findViewById<ViewGroup>(android.R.id.content)
                ?: throw VirtualLoadException("宿主内容区不在了")
            content.removeAllViews()
            content.addView(
                decor,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ),
            )
        }

        internal fun wrap(
            host: ProxyActivity,
            environment: VirtualEnvironment,
            activity: Activity,
            savedState: Bundle?,
        ): VirtualActivityHost = VirtualActivityHost(host, environment, activity).also {
            it.pendingState = savedState
        }

        private fun brief(t: Throwable): String =
            "${t.javaClass.simpleName}: ${t.message.orEmpty().take(140)}"
    }
}