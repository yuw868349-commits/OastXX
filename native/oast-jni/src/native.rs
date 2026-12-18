//! 导出的 JNI 入口。
//!
//! 每个入口都包一层 catch_unwind，Rust 里漏出来的 panic 不能穿过 FFI 边界。
//! Java 侧通过 IllegalStateException 拿到能看懂的错误，拿到 0、false 或空串就按失败处理。

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni::objects::{JByteArray, JObject, JString, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, JNI_VERSION_1_6, jboolean, jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use oast_core::{
    DeviceProfile, IdentitySeed, MAX_SLOTS, SlotId, SlotProfile, provision_world, validate_package,
};
use oast_store::{StateStore, StoreError};
use oast_sys::{SyscallRuntime, install_runtime};
use oast_vfs::SlotFsSpec;

struct StoreTable {
    next: AtomicU64,
    map: Mutex<HashMap<u64, Arc<StateStore>>>,
}

fn stores() -> &'static StoreTable {
    static TABLE: OnceLock<StoreTable> = OnceLock::new();
    TABLE.get_or_init(|| StoreTable {
        next: AtomicU64::new(1),
        map: Mutex::new(HashMap::new()),
    })
}

fn store_lock() -> &'static Mutex<HashMap<u64, Arc<StateStore>>> {
    &stores().map
}

fn get_store(handle: jlong) -> Result<Arc<StateStore>, String> {
    if handle <= 0 {
        return Err("状态库句柄不对".to_owned());
    }
    let raw = u64::try_from(handle).map_err(|_| "状态库句柄不对".to_owned())?;
    let guard = store_lock()
        .lock()
        .map_err(|_| "状态库表锁坏了".to_owned())?;
    guard
        .get(&raw)
        .cloned()
        .ok_or_else(|| "状态库已经关了".to_owned())
}

fn parse_slot(raw: jint) -> Result<SlotId, String> {
    let value = u16::try_from(raw).map_err(|_| format!("槽位编号不对：{raw}"))?;
    SlotId::new(value).map_err(|err| err.to_string())
}

fn jstring_value(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Result<String, String> {
    env.get_string(value)
        .map(Into::into)
        .map_err(|err| format!("读 Java 字符串失败：{err}"))
}

fn new_jstring(env: &mut JNIEnv<'_>, value: &str) -> Result<jstring, String> {
    env.new_string(value)
        .map(JString::into_raw)
        .map_err(|err| format!("回 Java 字符串失败：{err}"))
}

fn guard<T>(
    env: &mut JNIEnv<'_>,
    fallback: T,
    work: impl FnOnce(&mut JNIEnv<'_>) -> Result<T, String>,
) -> T {
    match catch_unwind(AssertUnwindSafe(|| work(env))) {
        Ok(Ok(value)) => value,
        Ok(Err(message)) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            fallback
        }
        Err(_) => {
            let _ = env.throw_new("java/lang/InternalError", "原生桥出了没兜住的错");
            fallback
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeOpenStore<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    path: JString<'local>,
) -> jlong {
    guard(&mut env, 0, |env| {
        let path = jstring_value(env, &path)?;
        if path.is_empty() {
            return Err("数据库路径不能空着".to_owned());
        }
        let store = StateStore::open(&path).map_err(|err| format!("打开状态库失败：{err}"))?;
        let handle = stores().next.fetch_add(1, Ordering::Relaxed);
        let mut guard = store_lock()
            .lock()
            .map_err(|_| "状态库表锁坏了".to_owned())?;
        guard.insert(handle, Arc::new(store));
        jlong::try_from(handle).map_err(|_| "状态库句柄超范围".to_owned())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeCloseStore<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
) {
    guard(&mut env, (), |_| {
        if handle <= 0 {
            return Ok(());
        }
        let raw = u64::try_from(handle).map_err(|_| "状态库句柄不对".to_owned())?;
        let mut guard = store_lock()
            .lock()
            .map_err(|_| "状态库表锁坏了".to_owned())?;
        guard.remove(&raw);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeListSlots<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let store = get_store(handle)?;
        let slots = store
            .list_slots()
            .map_err(|err| format!("读槽位失败：{err}"))?;
        let text =
            serde_json::to_string(&slots).map_err(|err| format!("槽位转 JSON 失败：{err}"))?;
        new_jstring(env, &text)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeCreateSlot<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
    package: JString<'local>,
    label: JString<'local>,
    apk_sha256: JString<'local>,
    now_ms: jlong,
) -> jint {
    guard(&mut env, 0, |env| {
        let store = get_store(handle)?;
        let package = jstring_value(env, &package)?;
        let label = jstring_value(env, &label)?;
        let sha = jstring_value(env, &apk_sha256)?;
        validate_package(&package).map_err(|err| err.to_string())?;
        let clean_label = label.trim();
        let clean_label = if clean_label.is_empty() {
            package.as_str()
        } else {
            clean_label
        };
        if clean_label.chars().count() > 64 {
            return Err("名字别超过 64 个字".to_owned());
        }
        if !sha.is_empty() && !valid_sha256(&sha) {
            return Err("APK 指纹必须是 64 位小写十六进制".to_owned());
        }
        let now = u64::try_from(now_ms).map_err(|_| "时间不能是负数".to_owned())?;
        let apk_sha256 = if sha.is_empty() { None } else { Some(sha) };

        let used: Vec<bool> = {
            let current = store
                .list_slots()
                .map_err(|err| format!("读槽位失败：{err}"))?;
            let mut used = vec![false; usize::from(MAX_SLOTS) + 1];
            for slot in current {
                if let Some(cell) = used.get_mut(usize::from(slot.id.get())) {
                    *cell = true;
                }
            }
            used
        };

        for raw in 1..=MAX_SLOTS {
            if used.get(usize::from(raw)).copied().unwrap_or(false) {
                continue;
            }
            let id = SlotId::new(raw).map_err(|err| err.to_string())?;
            let mut profile =
                SlotProfile::new(id, &package, clean_label, now).map_err(|err| err.to_string())?;
            profile.apk_sha256.clone_from(&apk_sha256);
            match store.create_slot(&profile) {
                Ok(()) => return Ok(jint::from(raw)),
                Err(StoreError::SlotExists(_)) => continue,
                Err(err) => return Err(format!("建槽位失败：{err}")),
            }
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeRenameSlot<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
    slot_id: jint,
    label: JString<'local>,
) -> jboolean {
    guard(&mut env, JNI_FALSE, |env| {
        let store = get_store(handle)?;
        let id = parse_slot(slot_id)?;
        let label = jstring_value(env, &label)?;
        let changed = store
            .rename_slot(id, &label)
            .map_err(|err| format!("改名失败：{err}"))?;
        Ok(if changed { JNI_TRUE } else { JNI_FALSE })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeRemoveSlot<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
    slot_id: jint,
) -> jboolean {
    guard(&mut env, JNI_FALSE, |_env| {
        let store = get_store(handle)?;
        let id = parse_slot(slot_id)?;
        let removed = store
            .remove_slot(id)
            .map_err(|err| format!("删槽位失败：{err}"))?;
        Ok(if removed { JNI_TRUE } else { JNI_FALSE })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeSetSlotEnabled<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
    slot_id: jint,
    enabled: jboolean,
) -> jboolean {
    guard(&mut env, JNI_FALSE, |_env| {
        let store = get_store(handle)?;
        let id = parse_slot(slot_id)?;
        let changed = store
            .set_slot_enabled(id, enabled != JNI_FALSE)
            .map_err(|err| format!("改槽位状态失败：{err}"))?;
        Ok(if changed { JNI_TRUE } else { JNI_FALSE })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeEnsureWorld<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    handle: jlong,
    slot_id: jint,
    host_json: JString<'local>,
    seed: JByteArray<'local>,
    now_ms: jlong,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let store = get_store(handle)?;
        let id = parse_slot(slot_id)?;
        if let Some(world) = store
            .load_world(id)
            .map_err(|err| format!("读世界档案失败：{err}"))?
        {
            let text = serde_json::to_string(&world)
                .map_err(|err| format!("世界档案转 JSON 失败：{err}"))?;
            return new_jstring(env, &text);
        }
        let host_json = jstring_value(env, &host_json)?;
        let host: DeviceProfile = serde_json::from_str(&host_json)
            .map_err(|err| format!("宿主设备档案格式不对：{err}"))?;
        let seed_bytes = env
            .convert_byte_array(&seed)
            .map_err(|err| format!("读种子失败：{err}"))?;
        let seed_len = seed_bytes.len();
        let seed_array: [u8; 32] = seed_bytes
            .try_into()
            .map_err(|_| format!("种子长度是 {seed_len}，得是 32 字节"))?;
        let seed = IdentitySeed::from_bytes(seed_array);
        let now = u64::try_from(now_ms).map_err(|_| "时间不能是负数".to_owned())?;

        let slot = store
            .get_slot(id)
            .map_err(|err| format!("读槽位失败：{err}"))?
            .ok_or_else(|| "找不到这个槽位".to_owned())?;
        let world = provision_world(slot.id, &slot.package, &host, &seed)
            .map_err(|err| format!("生成世界档案失败：{err}"))?;
        store
            .save_world(&world, now)
            .map_err(|err| format!("保存世界档案失败：{err}"))?;
        let text =
            serde_json::to_string(&world).map_err(|err| format!("世界档案转 JSON 失败：{err}"))?;
        new_jstring(env, &text)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeInstallRuntime<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    db_path: JString<'local>,
    data_root: JString<'local>,
    external_root: JString<'local>,
    host_package: JString<'local>,
    slot_id: jint,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let db_path = jstring_value(env, &db_path)?;
        let data_root = jstring_value(env, &data_root)?;
        let external_root = jstring_value(env, &external_root)?;
        let host_package = jstring_value(env, &host_package)?;
        validate_package(&host_package).map_err(|err| err.to_string())?;
        let id = parse_slot(slot_id)?;

        let store = StateStore::open(&db_path).map_err(|err| format!("打开状态库失败：{err}"))?;
        let slot = store
            .get_slot(id)
            .map_err(|err| format!("读槽位失败：{err}"))?
            .ok_or_else(|| "找不到这个槽位".to_owned())?;
        if !slot.enabled {
            return Err("这个分身已经停用".to_owned());
        }
        let world = store
            .load_world(id)
            .map_err(|err| format!("读世界档案失败：{err}"))?
            .ok_or_else(|| "这个分身还没有世界档案".to_owned())?;
        // 先把数据库连接关掉，装完过滤器后就没法再碰宿主的数据目录。
        drop(store);

        let spec = SlotFsSpec {
            package: &slot.package,
            host_package: &host_package,
            data_root: &data_root,
            external_root: &external_root,
            world: &world,
        };
        let runtime = SyscallRuntime::build_slot(&spec)
            .map_err(|err| format!("建系统调用运行时失败：{err}"))?;
        install_runtime(runtime).map_err(|err| format!("安装系统调用运行时失败：{err}"))?;
        new_jstring(env, &slot.package)
    })
}

fn exempt_hidden_api(env: &mut JNIEnv<'_>) -> jni::errors::Result<()> {
    let vm_runtime = env.find_class("dalvik/system/VMRuntime")?;
    let runtime = env
        .call_static_method(
            &vm_runtime,
            "getRuntime",
            "()Ldalvik/system/VMRuntime;",
            &[],
        )?
        .l()?;
    let prefix = env.new_string("L")?;
    let array = env.new_object_array(1, "java/lang/String", &prefix)?;
    env.call_method(
        &runtime,
        "setHiddenApiExemptions",
        "([Ljava/lang/String;)V",
        &[JValue::Object(&array)],
    )?;
    Ok(())
}

/// 库一加载就把豁免打开。这里的调用栈挂在 java.lang.Runtime 下面，
/// 算系统调用方，安卓 15 也不会把 setHiddenApiExemptions 拦下来。
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    if let Ok(mut env) = vm.get_env() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _ = exempt_hidden_api(&mut env);
        }));
        let _ = env.exception_clear();
    }
    JNI_VERSION_1_6
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_oastxx_engine_jni_OastNative_nativeOpenHiddenApi<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| exempt_hidden_api(&mut env)));
    match outcome {
        Ok(Ok(())) => JNI_TRUE,
        _ => {
            let _ = env.exception_clear();
            JNI_FALSE
        }
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
