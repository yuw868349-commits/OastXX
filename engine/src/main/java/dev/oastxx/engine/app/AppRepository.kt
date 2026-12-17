package dev.oastxx.engine.app

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import androidx.core.graphics.drawable.toBitmap

data class InstalledApp(
    val packageName: String,
    val label: String,
    val icon: Bitmap?,
)

/** 读手机里能点开的应用。不缓存，点开列表时现查。 */
class AppRepository(context: Context) {
    private val appContext = context.applicationContext
    private val pm = appContext.packageManager

    fun load(): List<InstalledApp> {
        val intent = Intent(Intent.ACTION_MAIN, null).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0))

        val byPackage = LinkedHashMap<String, InstalledApp>()
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg == appContext.packageName || byPackage.containsKey(pkg)) continue

            val label = runCatching { info.loadLabel(pm).toString() }.getOrNull().orEmpty().ifEmpty { pkg }
            val icon = runCatching {
                info.loadIcon(pm).toBitmap(width = 96, height = 96, config = Bitmap.Config.ARGB_8888)
            }.getOrNull()

            byPackage[pkg] = InstalledApp(pkg, label, icon)
        }

        return byPackage.values.sortedWith { a, b ->
            String.CASE_INSENSITIVE_ORDER.compare(a.label, b.label)
        }
    }
}