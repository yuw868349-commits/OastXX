package dev.oastxx.engine.shell

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView
import dev.oastxx.engine.pool.VirtualLauncher
import dev.oastxx.engine.pool.WorkerState

/**
 * 占位 Activity 的基类。
 *
 * 现在只验会话并把壳页铺出来；等虚拟 Activity 的注入和资源装载接上，
 * 这里会变成真正承载虚拟 Activity 生命周期的入口。
 */
open class ProxyActivity : Activity() {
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

        val label = intent?.getStringExtra(VirtualLauncher.EXTRA_LABEL)
            ?.takeIf { it.isNotBlank() }
            ?: spec.label
        title = label
        showPage(
            label,
            "分身 ${spec.slotId.toString().padStart(2, '0')} · 进程池 ${spec.pool}",
        )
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
}
