package dev.oastxx.engine.jni

/** JNI 入口。方法名和 Rust 那边的导出符号一一对应，别随手改名。 */
object OastNative {
    init {
        System.loadLibrary("oastxx")
    }

    external fun nativeOpenStore(path: String): Long

    external fun nativeCloseStore(handle: Long)

    external fun nativeListSlots(handle: Long): String

    external fun nativeCreateSlot(
        handle: Long,
        packageName: String,
        label: String,
        apkSha256: String,
        nowMs: Long,
    ): Int

    external fun nativeRenameSlot(handle: Long, slotId: Int, label: String): Boolean

    external fun nativeRemoveSlot(handle: Long, slotId: Int): Boolean

    external fun nativeSetSlotEnabled(handle: Long, slotId: Int, enabled: Boolean): Boolean

    external fun nativeEnsureWorld(
        handle: Long,
        slotId: Int,
        hostProfileJson: String,
        seed: ByteArray,
        nowMs: Long,
    ): String

    external fun nativeInstallRuntime(
        dbPath: String,
        dataRoot: String,
        externalRoot: String,
        hostPackage: String,
        slotId: Int,
    ): String

    external fun nativeOpenHiddenApi(): Boolean
}
