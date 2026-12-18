package dev.oastxx.engine.slot

import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Build
import android.provider.Settings
import android.view.Display
import dev.oastxx.engine.takeCodePoints
import org.json.JSONObject
import java.util.Locale
import java.util.TimeZone

/**
 * 把宿主机的真实档案抄一份给 Rust。
 *
 * 型号、屏幕、ABI 照实抄，不做假；能区分人的号由 Rust 按槽位种子另算。
 */
internal object HostProfile {
    @Volatile
    private var cached: String? = null

    fun json(context: Context): String {
        cached?.let { return it }
        return synchronized(this) {
            cached ?: build(context.applicationContext).also { cached = it }
        }
    }

    private fun build(context: Context): String {
        val metrics = context.resources.displayMetrics
        val dpi = metrics.densityDpi.takeIf { it > 0 } ?: 420
        val width = metrics.widthPixels.takeIf { it > 0 } ?: 1080
        val height = metrics.heightPixels.takeIf { it > 0 } ?: 2400

        val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
        val refreshHz = runCatching {
            displayManager?.getDisplay(Display.DEFAULT_DISPLAY)?.mode?.refreshRate
        }.getOrNull() ?: 60f
        val refreshMillihz = (refreshHz * 1000f).toInt().takeIf { it > 0 } ?: 60_000

        val rawAndroidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull()
        val androidId = rawAndroidId
            ?.takeIf { HEX16.matches(it) }
            ?: "0000000000000000"

        val locale = runCatching {
            context.resources.configuration.locales[0]?.toLanguageTag()
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: Locale.getDefault().toLanguageTag()
        val timezone = runCatching { TimeZone.getDefault().id }.getOrNull().orEmpty()

        return JSONObject()
            .put("manufacturer", clean(Build.MANUFACTURER, "unknown"))
            .put("brand", clean(Build.BRAND, "unknown"))
            .put("model", clean(Build.MODEL, "unknown"))
            .put("device", clean(Build.DEVICE, "unknown"))
            .put("product", clean(Build.PRODUCT, "unknown"))
            .put("board", clean(Build.BOARD, "unknown"))
            .put("hardware", clean(Build.HARDWARE, "unknown"))
            .put("fingerprint", clean(Build.FINGERPRINT, "unknown"))
            .put("bootloader", clean(Build.BOOTLOADER, "unknown"))
            .put("serial", "unknown")
            .put("android_id", androidId)
            .put("sdk_int", Build.VERSION.SDK_INT)
            .put("abi", clean(Build.SUPPORTED_ABIS.firstOrNull(), "arm64-v8a"))
            .put("density_dpi", dpi)
            .put("width_px", width)
            .put("height_px", height)
            .put("refresh_millihz", refreshMillihz)
            .put("locale", clean(locale, "en-US"))
            .put("timezone", clean(timezone, "UTC"))
            .toString()
    }

    private fun clean(value: String?, fallback: String): String {
        val cleaned = value
            ?.filterNot { it.isISOControl() }
            ?.trim()
            ?.takeCodePoints(200)
            .orEmpty()
        return cleaned.ifEmpty { fallback }
    }

    private val HEX16 = Regex("^[0-9a-fA-F]{16}$")
}
