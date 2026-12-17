//! JNI 边上的小工具。
//!
//! Kotlin 和 Rust 之间只递普通数据类型，不共享对象引用。

use jni::JNIEnv;
use jni::errors::Error as JniError;
use jni::objects::JString;

pub fn read_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Result<String, JniError> {
    let text = env.get_string(value)?;
    Ok(text.into())
}

pub fn new_string<'local>(
    env: &mut JNIEnv<'local>,
    value: &str,
) -> Result<JString<'local>, JniError> {
    env.new_string(value)
}

/// 把一段字节数组还给 Java 侧。调用方负责用完释放。
pub fn new_byte_array<'local>(
    env: &mut JNIEnv<'local>,
    value: &[i8],
) -> Result<jni::objects::JByteArray<'local>, JniError> {
    env.new_byte_array(value.len() as i32).and_then(|array| {
        env.set_byte_array_region(&array, 0, value)?;
        Ok(array)
    })
}
