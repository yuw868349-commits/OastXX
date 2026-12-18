//! 一个槽位看到的文件世界。
//!
//! 私有目录归自己，外部存储也归自己。宿主的数据目录整片挡掉，
//! 只留一条精确的洞给这个包名用——Linux 的 `..` 已经被归一化，钻不出去。

use oast_core::{WorldState, validate_package};

use crate::{VfsError, VirtualFs, install_world_view, normalize_path};

/// 拼一个槽位文件视图要的东西。路径都是真机上的绝对路径。
#[derive(Debug, Clone, Copy)]
pub struct SlotFsSpec<'a> {
    pub package: &'a str,
    pub host_package: &'a str,
    pub data_root: &'a str,
    pub external_root: &'a str,
    pub world: &'a WorldState,
}

/// 建好一个槽位的完整 VirtualFs：身份文件、私有目录、外部存储。
pub fn build_slot_view(spec: &SlotFsSpec<'_>) -> Result<VirtualFs, VfsError> {
    validate_package(spec.package)?;
    validate_package(spec.host_package)?;
    if spec.package == spec.host_package {
        return Err(VfsError::BadSpec("槽位不能和宿主同名"));
    }
    let data = normalize_path(spec.data_root)?;
    let external = normalize_path(spec.external_root)?;
    if data == "/" || external == "/" {
        return Err(VfsError::BadSpec("真目录不能是根"));
    }

    let mut fs = VirtualFs::new();
    install_world_view(&mut fs, spec.package, spec.world)?;

    // /data 整片关门，只留已安装 APK 和这个包名的私有目录。
    // 最长前缀会选中更具体的那条，两层的 .. 也钻不进别的目录。
    fs.add_deny("/data")?;
    // 链接器建命名空间时会 stat /data，挡太死会把 /data 从许可表里丢掉。
    fs.add_visible_self("/data")?;
    fs.add_redirect("/data/app", "/data/app")?;

    fs.add_redirect(&format!("/data/user/0/{}", spec.package), &data)?;
    fs.add_redirect(&format!("/data/data/{}", spec.package), &data)?;

    // 宿主槽位里的原生库目录开一格给类加载器，路径两种写法都认。
    let lib_dir = format!("{data}/lib");
    fs.add_redirect(&lib_dir, &lib_dir)?;
    let alt_lib = if let Some(rest) = data.strip_prefix("/data/user/0/") {
        Some(format!("/data/data/{rest}/lib"))
    } else if let Some(rest) = data.strip_prefix("/data/data/") {
        Some(format!("/data/user/0/{rest}/lib"))
    } else {
        None
    };
    if let Some(alt) = alt_lib {
        fs.add_redirect(&alt, &lib_dir)?;
    }

    let sdcard = format!("{external}/sdcard");
    fs.add_redirect("/storage/emulated/0", &sdcard)?;
    fs.add_redirect("/sdcard", &sdcard)?;
    fs.add_redirect("/mnt/sdcard", &sdcard)?;
    fs.add_redirect("/storage/self/primary", &sdcard)?;

    Ok(fs)
}
