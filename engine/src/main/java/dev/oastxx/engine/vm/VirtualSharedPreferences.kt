package dev.oastxx.engine.vm

import android.content.SharedPreferences
import android.content.SharedPreferences.OnSharedPreferenceChangeListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.CopyOnWriteArraySet

/** 槽位自己的 SharedPreferences。宿主 ContextImpl 的路径不能用，落盘走虚拟数据目录。 */
class VirtualSharedPreferences(private val file: File) : SharedPreferences {
    private val gate = Any()
    private val values = HashMap<String, Any>()
    private val listeners = CopyOnWriteArraySet<OnSharedPreferenceChangeListener>()
    private var loaded = false

    override fun getAll(): Map<String, *> = synchronized(gate) {
        ensureLoaded()
        HashMap(values)
    }

    override fun getString(key: String, defValue: String?): String? = synchronized(gate) {
        ensureLoaded()
        (values[key] as? String) ?: defValue
    }

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String, defValues: Set<String>?): Set<String>? = synchronized(gate) {
        ensureLoaded()
        val value = values[key] ?: return defValues
        (value as Set<String>).toHashSet()
    }

    override fun getInt(key: String, defValue: Int): Int = synchronized(gate) {
        ensureLoaded()
        (values[key] as? Int) ?: defValue
    }

    override fun getLong(key: String, defValue: Long): Long = synchronized(gate) {
        ensureLoaded()
        (values[key] as? Long) ?: defValue
    }

    override fun getFloat(key: String, defValue: Float): Float = synchronized(gate) {
        ensureLoaded()
        (values[key] as? Float) ?: defValue
    }

    override fun getBoolean(key: String, defValue: Boolean): Boolean = synchronized(gate) {
        ensureLoaded()
        (values[key] as? Boolean) ?: defValue
    }

    override fun contains(key: String): Boolean = synchronized(gate) {
        ensureLoaded()
        values.containsKey(key)
    }

    override fun edit(): SharedPreferences.Editor = Editor()

    override fun registerOnSharedPreferenceChangeListener(
        listener: OnSharedPreferenceChangeListener?,
    ) {
        if (listener != null) listeners.add(listener)
    }

    override fun unregisterOnSharedPreferenceChangeListener(
        listener: OnSharedPreferenceChangeListener?,
    ) {
        if (listener != null) listeners.remove(listener)
    }

    private fun ensureLoaded() {
        if (loaded) return
        loaded = true
        if (!file.isFile) return
        val root = runCatching { JSONObject(file.readText(Charsets.UTF_8)) }.getOrNull() ?: return
        val keys = root.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            when (val raw = root.opt(key)) {
                null, JSONObject.NULL -> Unit
                is Boolean -> values[key] = raw
                is Int -> values[key] = raw
                is Long -> values[key] = raw
                is Double -> values[key] = raw.toFloat()
                is String -> values[key] = raw
                is JSONArray -> {
                    val set = LinkedHashSet<String>(raw.length())
                    for (i in 0 until raw.length()) {
                        val item = raw.optString(i, "")
                        set += item
                    }
                    values[key] = set
                }
            }
        }
    }

    private fun saveLocked() {
        val parent = file.parentFile ?: return
        if (!parent.isDirectory && !parent.mkdirs()) {
            throw IllegalStateException("建不了偏好设置目录")
        }
        val root = JSONObject()
        for ((key, value) in values) {
            when (value) {
                is Set<*> -> root.put(key, JSONArray(value.toList()))
                else -> root.put(key, value)
            }
        }
        val temp = File(parent, "${file.name}.tmp")
        temp.writeText(root.toString(), Charsets.UTF_8)
        try {
            Files.move(
                temp.toPath(),
                file.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    private inner class Editor : SharedPreferences.Editor {
        private val pending = LinkedHashMap<String, Any?>()
        private var clear = false

        override fun putString(key: String, value: String?): SharedPreferences.Editor = put(key, value)

        override fun putStringSet(key: String, values: Set<String>?): SharedPreferences.Editor =
            put(key, values?.toHashSet())

        override fun putInt(key: String, value: Int): SharedPreferences.Editor = put(key, value)

        override fun putLong(key: String, value: Long): SharedPreferences.Editor = put(key, value)

        override fun putFloat(key: String, value: Float): SharedPreferences.Editor = put(key, value)

        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = put(key, value)

        override fun remove(key: String): SharedPreferences.Editor {
            pending[key] = REMOVED
            return this
        }

        override fun clear(): SharedPreferences.Editor {
            clear = true
            pending.clear()
            return this
        }

        override fun commit(): Boolean {
            val changed: List<String>
            synchronized(gate) {
                ensureLoaded()
                val keys = ArrayList<String>()
                if (clear) {
                    keys.addAll(values.keys)
                    values.clear()
                    clear = false
                }
                for ((key, value) in pending) {
                    val old = values[key]
                    if (value === REMOVED || value == null) {
                        if (values.remove(key) != null) keys += key
                    } else if (old != value) {
                        values[key] = value
                        keys += key
                    }
                }
                pending.clear()
                if (keys.isEmpty()) return true
                saveLocked()
                changed = keys
            }
            for (listener in listeners) {
                for (key in changed) listener.onSharedPreferenceChanged(this@VirtualSharedPreferences, key)
            }
            return true
        }

        override fun apply() {
            commit()
        }

        private fun put(key: String, value: Any?): SharedPreferences.Editor {
            pending[key] = value
            return this
        }
    }

    private companion object {
        val REMOVED = Any()
    }
}