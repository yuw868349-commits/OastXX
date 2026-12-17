//! 把 World State 铺成虚拟文件和 sysfs。
//!
//! 真机上的 /proc、/sys 和 build.prop 会漏出宿主的底。这里只合成跟身份有关的几份，
//! 剩下的路径不归我们管，原样交给内核。

use std::fmt::Write as _;

use oast_core::{WorldState, validate_package};

use crate::{SyntheticFile, VfsError, VirtualFs};

/// 往文件表里装一个槽位的系统文件面。
pub fn install_world_view(
    fs: &mut VirtualFs,
    package: &str,
    world: &WorldState,
) -> Result<(), VfsError> {
    validate_package(package)?;
    world.validate()?;

    let device = &world.device;
    let mut build_prop = String::new();
    let _ = writeln!(build_prop, "ro.product.brand={}", device.brand);
    let _ = writeln!(
        build_prop,
        "ro.product.manufacturer={}",
        device.manufacturer
    );
    let _ = writeln!(build_prop, "ro.product.model={}", device.model);
    let _ = writeln!(build_prop, "ro.product.device={}", device.device);
    let _ = writeln!(build_prop, "ro.product.name={}", device.product);
    let _ = writeln!(build_prop, "ro.product.board={}", device.board);
    let _ = writeln!(build_prop, "ro.product.hardware={}", device.hardware);
    let _ = writeln!(build_prop, "ro.build.fingerprint={}", device.fingerprint);
    let _ = writeln!(build_prop, "ro.bootloader={}", device.bootloader);
    let _ = writeln!(build_prop, "ro.build.version.sdk={}", device.sdk_int);
    let _ = writeln!(build_prop, "ro.product.cpu.abi={}", device.abi);
    let _ = writeln!(build_prop, "ro.product.locale={}", device.locale);
    let _ = writeln!(build_prop, "persist.sys.locale={}", device.locale);
    let _ = writeln!(build_prop, "ro.sf.lcd_density={}", device.density_dpi);
    let _ = writeln!(build_prop, "ro.sys.timezone={}", device.timezone);
    fs.add_file("/system/build.prop", SyntheticFile::text(build_prop, 0o644))?;

    let mut vendor_prop = String::new();
    let _ = writeln!(vendor_prop, "ro.product.vendor.brand={}", device.brand);
    let _ = writeln!(
        vendor_prop,
        "ro.product.vendor.manufacturer={}",
        device.manufacturer
    );
    let _ = writeln!(vendor_prop, "ro.product.vendor.model={}", device.model);
    let _ = writeln!(vendor_prop, "ro.product.vendor.device={}", device.device);
    let _ = writeln!(vendor_prop, "ro.product.vendor.name={}", device.product);
    let _ = writeln!(
        vendor_prop,
        "ro.vendor.build.fingerprint={}",
        device.fingerprint
    );
    fs.add_file(
        "/vendor/build.prop",
        SyntheticFile::text(vendor_prop, 0o644),
    )?;

    let mut cmdline = Vec::with_capacity(package.len() + 1);
    cmdline.extend_from_slice(package.as_bytes());
    cmdline.push(0);
    fs.add_file("/proc/self/cmdline", SyntheticFile::bytes(cmdline, 0o444))?;
    let comm: String = package.chars().take(15).collect();
    fs.add_file(
        "/proc/self/comm",
        SyntheticFile::text(format!("{comm}\n"), 0o444),
    )?;

    let network = &world.network;
    if network.wifi_enabled {
        let Some(mac) = network.mac_address.as_deref() else {
            return Err(VfsError::IncompleteWorld("mac_address"));
        };
        let Some(bssid) = network.bssid.as_deref() else {
            return Err(VfsError::IncompleteWorld("bssid"));
        };
        let Some(dns1) = network.dns1.as_deref() else {
            return Err(VfsError::IncompleteWorld("dns1"));
        };

        fs.add_file(
            "/sys/class/net/wlan0/address",
            SyntheticFile::text(format!("{}\n", mac.to_ascii_lowercase()), 0o444),
        )?;

        let arp = format!(
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             {dns1:<16} 0x1         0x2         {bssid:<21} *        wlan0\n",
            bssid = bssid.to_ascii_lowercase()
        );
        fs.add_file("/proc/net/arp", SyntheticFile::text(arp, 0o444))?;
    } else {
        // 没开 WiFi 就别让宿主那张网卡露出来。
        fs.add_deny("/sys/class/net/wlan0")?;
        fs.add_deny("/proc/net/arp")?;
    }

    Ok(())
}
