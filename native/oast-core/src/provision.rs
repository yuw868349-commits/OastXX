//! 给新槽位捏一套身份。
//!
//! 机型、屏幕、ABI 这些照宿主抄，不乱编，编了只会跟系统对不上。
//! 真正能区分人的东西——android_id、序列号、WiFi 三件套——按种子单独派生。
//! 同一个种子和槽位算出来永远一样，换台机器搬家也认得自己。

use std::fmt;

use sha2::{Digest, Sha256};

use crate::{
    DeviceProfile, LocationProfile, NetworkProfile, Result, SlotId, WorldState, validate_package,
};

/// 32 字节的身份种子。调用方从安全随机源取，别拿时间戳凑数。
#[derive(Clone)]
pub struct IdentitySeed([u8; 32]);

impl IdentitySeed {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for IdentitySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentitySeed(<32 bytes>)")
    }
}

/// 按宿主档案和种子给槽位配一套 World State。定位先用默认值，要改再覆盖。
pub fn provision_world(
    slot: SlotId,
    package: &str,
    host: &DeviceProfile,
    seed: &IdentitySeed,
) -> Result<WorldState> {
    provision_world_with(slot, package, host, seed, LocationProfile::default())
}

/// 和 [`provision_world`] 一样，只是顺手把定位塞进去。
pub fn provision_world_with(
    slot: SlotId,
    package: &str,
    host: &DeviceProfile,
    seed: &IdentitySeed,
    location: LocationProfile,
) -> Result<WorldState> {
    validate_package(package)?;
    host.validate()?;

    let mut device = host.clone();
    device.android_id = hex_lower(&expand(seed, slot, package, b"android-id")[..8]);
    device.serial = serial_from(&expand(seed, slot, package, b"serial")[..12]);

    let mac = local_mac(&expand(seed, slot, package, b"wifi-mac"));
    let mut bssid = local_mac(&expand(seed, slot, package, b"wifi-bssid"));
    if bssid == mac {
        bssid[5] ^= 0x01;
    }

    let subnet_bytes = expand(seed, slot, package, b"wifi-subnet");
    let subnet = 1 + u16::from(subnet_bytes[0]) % 254;
    let host_octet = 2 + u16::from(subnet_bytes[1]) % 253;
    let ipv4 = format!("192.168.{subnet}.{host_octet}");
    let gateway = format!("192.168.{subnet}.1");

    let ssid_bytes = expand(seed, slot, package, b"wifi-ssid");
    let ssid = format!("Home-{:02X}{:02X}", ssid_bytes[0], ssid_bytes[1]);

    let network = NetworkProfile {
        wifi_enabled: true,
        ssid: Some(ssid),
        bssid: Some(format_mac(&bssid)),
        mac_address: Some(format_mac(&mac)),
        ipv4: Some(ipv4),
        dns1: Some(gateway),
        operator: None,
        sim_country: None,
    };

    let world = WorldState {
        slot,
        device,
        location,
        network,
    };
    world.validate()?;
    Ok(world)
}

fn expand(seed: &IdentitySeed, slot: SlotId, package: &str, label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"OastXX/world/v1");
    hasher.update(seed.0);
    hasher.update(slot.get().to_be_bytes());
    hasher.update((package.len() as u32).to_be_bytes());
    hasher.update(package.as_bytes());
    hasher.update((label.len() as u16).to_be_bytes());
    hasher.update(label);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn serial_from(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        out.push(char::from(ALPHABET[usize::from(byte & 0x1f)]));
    }
    out
}

fn local_mac(bytes: &[u8; 32]) -> [u8; 6] {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bytes[..6]);
    // 本地管理地址，单播。别撞真实厂商的 OUI。
    mac[0] = (mac[0] & 0xfe) | 0x02;
    mac
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}
