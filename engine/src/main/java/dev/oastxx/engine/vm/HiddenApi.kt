package dev.oastxx.engine.vm

import java.lang.reflect.Field
import java.lang.reflect.Method

/**
 * 非 SDK 接口的钥匙。
 *
 * 先把 VMRuntime 的隐藏 API 豁免打开；打不开就退到原生侧再试一次。
 * 后面的反射都默认在这把钥匙之后才用。
 */
object HiddenApi {
    @Volatile
    private var inspected = false

    @Volatile
    private var opened = false

    @Volatile
    private var failure: String? = null

    @Synchronized
    fun ensureOpen(): Boolean {
        if (inspected) return opened
        inspected = true
        val javaError = runCatching { exemptFromJava() }.exceptionOrNull()
        if (javaError == null) {
            opened = true
            return true
        }
        val nativeOk = runCatching { dev.oastxx.engine.jni.OastNative.nativeOpenHiddenApi() }
            .getOrDefault(false)
        opened = nativeOk
        failure = if (nativeOk) {
            null
        } else {
            "隐藏 API 豁免没打开：${javaError.javaClass.simpleName}: ${javaError.message.orEmpty()}"
        }
        return nativeOk
    }

    fun failureMessage(): String = failure ?: "隐藏 API 豁免没打开"

    fun method(clazz: Class<*>, name: String, vararg parameters: Class<*>): Method {
        val method = clazz.getDeclaredMethod(name, *parameters)
        method.isAccessible = true
        return method
    }

    fun field(clazz: Class<*>, name: String): Field =
        clazz.getDeclaredField(name).also { it.isAccessible = true }

    fun constructor(clazz: Class<*>, vararg parameters: Class<*>) =
        clazz.getDeclaredConstructor(*parameters).also { it.isAccessible = true }

    /** 顺着类继承链找实例字段，框架里的字段常藏在父类。 */
    fun instanceField(owner: Any, name: String): Field {
        var type: Class<*>? = owner.javaClass
        while (type != null) {
            try {
                val field = type.getDeclaredField(name)
                field.isAccessible = true
                return field
            } catch (_: NoSuchFieldException) {
                type = type.superclass
            }
        }
        throw NoSuchFieldException(name)
    }

    /** 系统 `Singleton` 壳里的 mInstance 字段，拿到后 set(null, 新对象) 就能换掉单例。 */
    fun singletonInstanceField(owner: Class<*>, name: String): Field {
        val singleton = field(owner, name).get(null) ?: throw NoSuchFieldException(name)
        return instanceField(singleton, "mInstance")
    }

    private fun exemptFromJava() {
        val forName = Class::class.java.getDeclaredMethod("forName", String::class.java)
        val classArray = java.lang.reflect.Array.newInstance(Class::class.java, 0).javaClass
        val getDeclaredMethod = Class::class.java.getDeclaredMethod(
            "getDeclaredMethod",
            String::class.java,
            classArray,
        )
        val vmRuntime = forName.invoke(null, "dalvik.system.VMRuntime") as Class<*>
        val getRuntime = getDeclaredMethod.invoke(
            vmRuntime,
            "getRuntime",
            emptyArray<Class<*>>(),
        ) as Method
        val setExemptions = getDeclaredMethod.invoke(
            vmRuntime,
            "setHiddenApiExemptions",
            arrayOf<Class<*>>(Array<String>::class.java),
        ) as Method
        val runtime = getRuntime.invoke(null)
        val prefixes: Any = arrayOf("L")
        setExemptions.invoke(runtime, prefixes)
    }
}