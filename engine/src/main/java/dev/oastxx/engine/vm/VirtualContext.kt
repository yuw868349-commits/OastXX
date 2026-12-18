package dev.oastxx.engine.vm

import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.AssetManager
import android.content.res.Resources
import android.database.DatabaseErrorHandler
import android.database.sqlite.SQLiteDatabase
import android.os.Handler
import android.util.Log
import android.view.LayoutInflater
import dev.oastxx.engine.pool.LaunchSpec
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap

/**
 * 虚拟应用的 Context。
 *
 * 资源、类加载器、包信息和私有目录都换成槽位自己的；
 * 窗口、输入法这些系统服务仍然借宿主 Activity 的，界面才能真的接上窗口。
 */
class VirtualContext(
    private val host: Context,
    private val spec: LaunchSpec,
    private val virtualResources: Resources,
    private val virtualClassLoader: ClassLoader,
    private val virtualPackageManager: PackageManager,
    private val virtualAppInfo: ApplicationInfo,
    private val basePath: String,
) : ContextWrapper(host) {
    var virtualApplication: Context? = null

    private val dataRoot = File("/data/user/0/${spec.packageName}")
    private val filesRoot = File(dataRoot, "files")
    private val cacheRoot = File(dataRoot, "cache")
    private val codeCacheRoot = File(dataRoot, "code_cache")
    private val noBackupRoot = File(dataRoot, "no_backup")
    private val prefsRoot = File(dataRoot, "shared_prefs")
    private val databaseRoot = File(dataRoot, "databases")
    private val prefsCache = ConcurrentHashMap<String, VirtualSharedPreferences>()
    private val virtualTheme: Resources.Theme = virtualResources.newTheme().apply {
        if (spec.appTheme != 0) {
            applyStyle(spec.appTheme, true)
        } else {
            applyStyle(android.R.style.Theme_DeviceDefault, true)
        }
    }
    private val virtualInflater: LayoutInflater by lazy {
        LayoutInflater.from(host).cloneInContext(this)
    }
    private val virtualAlarmManager: Any? by lazy {
        runCatching { VirtualAlarmManager.create(spec, this) }
            .onFailure { Log.w("OastXX", "虚拟 AlarmManager 没建起来", it) }
            .getOrNull()
    }
    private val virtualJobScheduler: Any? by lazy {
        runCatching { VirtualJobScheduler.create(spec, this, host.applicationContext) }
            .onFailure { Log.w("OastXX", "虚拟 JobScheduler 没建起来", it) }
            .getOrNull()
    }

    // 别把 getBaseContext 指回自己：ContextImpl.getImpl 会顺着 ContextWrapper 往下找，
    // 指回自己就是一个死循环。底座老老实实留给宿主 Activity。

    override fun getApplicationContext(): Context = virtualApplication ?: this

    override fun getPackageName(): String = spec.packageName

    override fun getOpPackageName(): String = spec.packageName

    override fun getResources(): Resources = virtualResources

    override fun getAssets(): AssetManager = virtualResources.assets

    override fun getClassLoader(): ClassLoader = virtualClassLoader

    override fun getPackageManager(): PackageManager = virtualPackageManager

    override fun getApplicationInfo(): ApplicationInfo = virtualAppInfo

    override fun getPackageCodePath(): String = basePath

    override fun getPackageResourcePath(): String = basePath

    override fun getTheme(): Resources.Theme = virtualTheme

    override fun setTheme(resid: Int) {
        if (resid != 0) virtualTheme.applyStyle(resid, true)
    }

    override fun getSystemService(name: String): Any? = when (name) {
        Context.LAYOUT_INFLATER_SERVICE -> virtualInflater
        Context.WINDOW_SERVICE -> host.getSystemService(name)
        Context.ALARM_SERVICE -> virtualAlarmManager ?: super.getSystemService(name)
        Context.JOB_SCHEDULER_SERVICE -> virtualJobScheduler ?: super.getSystemService(name)
        else -> super.getSystemService(name)
    }

    override fun checkSelfPermission(permission: String): Int =
        virtualPackageManager.checkPermission(permission, spec.packageName)

    override fun createPackageContext(packageName: String, flags: Int): Context {
        if (packageName == spec.packageName) return this
        return super.createPackageContext(packageName, flags)
    }

    override fun getDataDir(): File = ensureDir(dataRoot)

    override fun getFilesDir(): File = ensureDir(filesRoot)

    override fun getCacheDir(): File = ensureDir(cacheRoot)

    override fun getCodeCacheDir(): File = ensureDir(codeCacheRoot)

    override fun getNoBackupFilesDir(): File = ensureDir(noBackupRoot)

    override fun getDir(name: String, mode: Int): File = ensureDir(File(dataRoot, "app_$name"))

    override fun getDatabasePath(name: String): File = File(databaseRoot, name)

    override fun openFileInput(name: String): FileInputStream = FileInputStream(File(filesRoot, name))

    override fun openFileOutput(name: String, mode: Int): FileOutputStream {
        ensureDir(filesRoot)
        val append = mode and Context.MODE_APPEND != 0
        return FileOutputStream(File(filesRoot, name), append)
    }

    override fun deleteFile(name: String): Boolean = File(filesRoot, name).delete()

    override fun fileList(): Array<String> = filesRoot.list() ?: emptyArray()

    override fun openOrCreateDatabase(
        name: String,
        mode: Int,
        factory: SQLiteDatabase.CursorFactory?,
    ): SQLiteDatabase = openDatabase(File(ensureDir(databaseRoot), name), mode, factory, null)

    override fun openOrCreateDatabase(
        name: String,
        mode: Int,
        factory: SQLiteDatabase.CursorFactory?,
        errorHandler: DatabaseErrorHandler?,
    ): SQLiteDatabase = openDatabase(File(ensureDir(databaseRoot), name), mode, factory, errorHandler)

    override fun deleteDatabase(name: String): Boolean {
        val file = File(databaseRoot, name)
        return SQLiteDatabase.deleteDatabase(file)
    }

    override fun databaseList(): Array<String> = databaseRoot.list() ?: emptyArray()

    override fun getSharedPreferences(name: String, mode: Int): SharedPreferences {
        val safe = name.replace('/', '_')
        return prefsCache.computeIfAbsent(safe) {
            VirtualSharedPreferences(File(prefsRoot, "$safe.json"))
        }
    }

    override fun deleteSharedPreferences(name: String): Boolean {
        val safe = name.replace('/', '_')
        prefsCache.remove(safe)
        val file = File(prefsRoot, "$safe.json")
        val temp = File(prefsRoot, "$safe.json.tmp")
        if (temp.exists()) temp.delete()
        return file.delete()
    }

    override fun moveSharedPreferencesFrom(sourceContext: Context, name: String): Boolean = false

    override fun getExternalFilesDir(type: String?): File {
        val root = File("$EXTERNAL/Android/data/${spec.packageName}/files")
        return ensureDir(if (type.isNullOrEmpty()) root else File(root, type))
    }

    override fun getExternalFilesDirs(type: String?): Array<File> = arrayOf(getExternalFilesDir(type))

    override fun getExternalCacheDir(): File =
        ensureDir(File("$EXTERNAL/Android/data/${spec.packageName}/cache"))

    override fun getExternalCacheDirs(): Array<File> = arrayOf(getExternalCacheDir())

    override fun getExternalMediaDirs(): Array<File> =
        arrayOf(ensureDir(File("$EXTERNAL/Android/media/${spec.packageName}")))

    override fun getObbDir(): File = ensureDir(File("$EXTERNAL/Android/obb/${spec.packageName}"))

    override fun getObbDirs(): Array<File> = arrayOf(getObbDir())

    private fun openDatabase(
        file: File,
        mode: Int,
        factory: SQLiteDatabase.CursorFactory?,
        errorHandler: DatabaseErrorHandler?,
    ): SQLiteDatabase {
        val db = if (errorHandler == null) {
            SQLiteDatabase.openOrCreateDatabase(file.absolutePath, factory)
        } else {
            SQLiteDatabase.openOrCreateDatabase(file.absolutePath, factory, errorHandler)
        }
        if (mode and Context.MODE_ENABLE_WRITE_AHEAD_LOGGING != 0 && !db.isReadOnly) {
            db.enableWriteAheadLogging()
        }
        return db
    }

    private fun ensureDir(dir: File): File {
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return dir
        return dir
    }

    private val relayLock = Any()
    private val relays = java.util.IdentityHashMap<BroadcastReceiver, RelayReceiver>()

    // 宿主的 ContextImpl 注册接收器时，交到 onReceive 手里的会是宿主 Context；
    // 套一层中转接收器，把虚拟 Context 还给虚拟应用自己的 BroadcastReceiver。
    override fun registerReceiver(receiver: BroadcastReceiver?, filter: IntentFilter?): Intent? {
        if (receiver == null) return super.registerReceiver(null, filter)
        return super.registerReceiver(relayFor(receiver), filter)
    }

    override fun registerReceiver(
        receiver: BroadcastReceiver?,
        filter: IntentFilter?,
        flags: Int,
    ): Intent? {
        if (receiver == null) return super.registerReceiver(null, filter, flags)
        return super.registerReceiver(relayFor(receiver), filter, flags)
    }

    override fun registerReceiver(
        receiver: BroadcastReceiver?,
        filter: IntentFilter?,
        broadcastPermission: String?,
        scheduler: Handler?,
    ): Intent? {
        if (receiver == null) return super.registerReceiver(null, filter, broadcastPermission, scheduler)
        return super.registerReceiver(relayFor(receiver), filter, broadcastPermission, scheduler)
    }

    override fun registerReceiver(
        receiver: BroadcastReceiver?,
        filter: IntentFilter?,
        broadcastPermission: String?,
        scheduler: Handler?,
        flags: Int,
    ): Intent? {
        if (receiver == null) {
            return super.registerReceiver(null, filter, broadcastPermission, scheduler, flags)
        }
        return super.registerReceiver(relayFor(receiver), filter, broadcastPermission, scheduler, flags)
    }

    override fun unregisterReceiver(receiver: BroadcastReceiver?) {
        if (receiver == null) {
            super.unregisterReceiver(null)
            return
        }
        val relay = synchronized(relayLock) { relays.remove(receiver) }
        super.unregisterReceiver(relay ?: receiver)
    }

    private fun relayFor(receiver: BroadcastReceiver): BroadcastReceiver = synchronized(relayLock) {
        relays.getOrPut(receiver) { RelayReceiver(this, receiver) }
    }

    private class RelayReceiver(
        private val virtualContext: Context,
        private val original: BroadcastReceiver,
    ) : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pending = runCatching { getPending.invoke(this) }.getOrNull()
            setPending.invoke(original, *arrayOf<Any?>(pending))
            try {
                original.onReceive(virtualContext, intent)
            } finally {
                setPending.invoke(original, *arrayOf<Any?>(null))
            }
        }
    }

    private companion object {
        const val EXTERNAL = "/storage/emulated/0"

        val getPending: java.lang.reflect.Method by lazy {
            HiddenApi.method(BroadcastReceiver::class.java, "getPendingResult")
        }
        val setPending: java.lang.reflect.Method by lazy {
            HiddenApi.method(
                BroadcastReceiver::class.java,
                "setPendingResult",
                BroadcastReceiver.PendingResult::class.java,
            )
        }
    }
}