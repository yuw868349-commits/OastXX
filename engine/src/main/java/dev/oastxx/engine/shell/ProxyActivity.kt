package dev.oastxx.engine.shell

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.pool.WorkerState
import dev.oastxx.engine.vm.VirtualActivityHost

/**
 * 占位 Activity 的基类，也是虚拟 Activity 的窗口宿主。
 *
 * 环境打开后把目标界面接进来，再把它的窗口根视图搬进这里的内容区；
 * 接不上就在屏上说明原因，不让整个进程跟着炸。
 */
open class ProxyActivity : Activity() {
    private var virtualHost: VirtualActivityHost? = null
    private var broken = false
    private var label = "OastXX"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val spec = WorkerState.spec
        if (spec == null) {
            showPage("OastXX", WorkerState.error ?: "分身进程还没准备好")
            return
        }
        val token = intent?.getStringExtra(VirtualLauncher.EXTRA_TOKEN)
        val slot = intent?.getIntExtra(VirtualLauncher.EXTRA_SLOT, -1) ?: -1
        val pool = intent?.getIntExtra(VirtualLauncher.EXTRA_POOL, -1) ?: -1
        if (token != spec.token || slot != spec.slotId || pool != spec.pool) {
            finish()
            return
        }
        label = intent?.getStringExtra(VirtualLauncher.EXTRA_LABEL)
            ?.takeIf { it.isNotBlank() }
            ?: spec.label
        title = label
        val target = intent?.getStringExtra(VirtualLauncher.EXTRA_TARGET)
            ?.takeIf { it.isNotEmpty() }
            ?: spec.launchActivity
        val launch = intent?.getParcelableExtra(VirtualLauncher.EXTRA_INTENT, Intent::class.java)
            ?: Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        if (launch.component == null) launch.setClassName(spec.packageName, target)
        val runSpec = if (target == spec.launchActivity) spec else spec.copy(launchActivity = target)

        val opened = try {
            VirtualActivityHost.environment(this)
        } catch (t: Throwable) {
            Log.e(TAG, "$label 的环境没起来", t)
            broken = true
            showPage("$label 打不开", describe(t))
            return
        }
        try {
            val activity = VirtualActivityHost.instantiate(opened, runSpec)
            VirtualActivityHost.attach(this, opened, runSpec, activity, launch)
            VirtualActivityHost.create(opened, runSpec, activity, savedInstanceState)
            VirtualActivityHost.mount(this, activity)
            virtualHost = VirtualActivityHost.wrap(this, opened, activity, savedInstanceState)
        } catch (t: Throwable) {
            Log.e(TAG, "$label 没接上", t)
            broken = true
            showPage("$label 打不开", describe(t))
        }
    }

    override fun onStart() {
        super.onStart()
        forward { virtualHost?.onStart() }
    }

    override fun onResume() {
        super.onResume()
        forward { virtualHost?.onResume() }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        forward { virtualHost?.onWindowFocusChanged(hasFocus) }
    }

    override fun onPause() {
        forward { virtualHost?.onPause() }
        super.onPause()
    }

    override fun onStop() {
        forward { virtualHost?.onStop() }
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        virtualHost?.onSaveInstanceState(outState)
        super.onSaveInstanceState(outState)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        virtualHost?.onActivityResult(requestCode, resultCode, data)
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onDestroy() {
        runCatching { virtualHost?.destroy() }
        virtualHost = null
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        val host = virtualHost
        if (host != null) {
            val handled = runCatching { host.onBackPressed() }.getOrDefault(false)
            if (handled) return
        }
        @Suppress("DEPRECATION")
        super.onBackPressed()
    }

    private inline fun forward(action: () -> Unit) {
        if (broken) return
        try {
            action()
            if (virtualHost?.isFinished() == true && !isFinishing) finish()
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟界面生命周期出错", t)
            if (broken) return
            broken = true
            val old = virtualHost
            virtualHost = null
            runCatching { old?.destroy() }
            showPage("$label 出错了", "运行出错：${describe(t)}")
        }
    }

    private fun describe(t: Throwable): String {
        val root = generateSequence(t) { it.cause }.last()
        val message = root.message?.trim().orEmpty()
        return if (message.isEmpty()) {
            root.javaClass.simpleName
        } else {
            "$message（${root.javaClass.simpleName}）"
        }
    }

    private fun showPage(heading: String, detail: String) {
        val background = themeColor(android.R.attr.colorBackground, Color.rgb(11, 12, 15))
        val foreground = themeColor(android.R.attr.textColorPrimary, Color.rgb(244, 241, 234))
        val secondary = themeColor(android.R.attr.textColorSecondary, Color.rgb(183, 178, 168))

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(28), dp(28), dp(28), dp(28))
            setBackgroundColor(background)
        }
        val titleView = TextView(this).apply {
            text = heading
            textSize = 24f
            gravity = Gravity.CENTER
            setTextColor(foreground)
        }
        val detailView = TextView(this).apply {
            text = detail
            textSize = 14f
            gravity = Gravity.CENTER
            setTextColor(secondary)
            setPadding(0, dp(10), 0, 0)
        }
        layout.addView(titleView)
        layout.addView(detailView)
        setContentView(layout)
    }

    private fun themeColor(attr: Int, fallback: Int): Int {
        val value = TypedValue()
        if (!theme.resolveAttribute(attr, value, true)) return fallback
        return if (value.resourceId != 0) getColor(value.resourceId) else value.data
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density + 0.5f).toInt()

    private companion object {
        const val TAG = "OastXX"
    }
}
