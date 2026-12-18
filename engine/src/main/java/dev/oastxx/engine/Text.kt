package dev.oastxx.engine

/** 按 Unicode 码点截断，别把 emoji 从中间劈开。 */
fun String.takeCodePoints(limit: Int): String {
    if (limit <= 0) return ""
    var index = 0
    var count = 0
    while (index < length && count < limit) {
        index += Character.charCount(Character.codePointAt(this, index))
        count++
    }
    return if (index >= length) this else substring(0, index)
}