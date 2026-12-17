package dev.oastxx.engine.slot

@JvmInline
value class SlotId(val raw: Int) {
    init {
        require(raw in 1..MAX) { "槽位编号必须在 1 到 $MAX 之间，收到 $raw" }
    }

    companion object {
        const val MAX = 64
    }
}

data class SlotProfile(
    val id: SlotId,
    val packageName: String,
    val label: String,
    val createdAtMs: Long,
    val enabled: Boolean = true,
    /** 从 APK 建的分身记下文件指纹；从手机里直接拿的为 null。 */
    val apkSha256: String? = null,
)
