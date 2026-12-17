//! 槽位的公共语言。
//!
//! 这里只放数据和校验，不碰系统调用，也不认识安卓的类。

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

mod provision;

pub use provision::{IdentitySeed, provision_world, provision_world_with};

/// 同一台设备上最多开多少个槽位。
pub const MAX_SLOTS: u16 = 64;

/// 宿主数据目录里给 OastXX 留的那一层。
pub const HOME_DIR: &str = "oast";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("槽位编号必须在 1 到 {MAX_SLOTS} 之间，收到 {0}")]
    BadSlotId(u16),

    #[error("包名不合法：{0}")]
    BadPackage(String),

    #[error("定位超出范围：{0}")]
    BadLocation(&'static str),

    #[error("网络档案不合法：{0}")]
    BadNetwork(&'static str),

    #[error("设备档案缺字段：{0}")]
    BadDevice(&'static str),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// 槽位编号。0 留给「没选中」。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct SlotId(u16);

impl SlotId {
    pub fn new(raw: u16) -> Result<Self> {
        if raw == 0 || raw > MAX_SLOTS {
            return Err(CoreError::BadSlotId(raw));
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<u16> for SlotId {
    type Error = CoreError;

    fn try_from(value: u16) -> Result<Self> {
        Self::new(value)
    }
}

impl From<SlotId> for u16 {
    fn from(value: SlotId) -> u16 {
        value.0
    }
}

/// 一个分身的基本档案。路径和 World State 不在这里，存在各自的表里。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotProfile {
    pub id: SlotId,
    pub package: String,
    pub label: String,
    /// Unix 毫秒。
    pub created_at_ms: u64,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// 从 APK 建的分身记下文件指纹；从手机里直接拿的为空。
    #[serde(default)]
    pub apk_sha256: Option<String>,
}

impl SlotProfile {
    pub fn new(
        id: SlotId,
        package: impl Into<String>,
        label: impl Into<String>,
        now_ms: u64,
    ) -> Result<Self> {
        let package = package.into();
        validate_package(&package)?;
        let label = label.into();
        let label = if label.trim().is_empty() {
            package.clone()
        } else {
            label
        };
        Ok(Self {
            id,
            package,
            label,
            created_at_ms: now_ms,
            enabled: true,
            apk_sha256: None,
        })
    }
}

const fn yes() -> bool {
    true
}

/// 包名得像个包名：至少两段，每段字母开头，只带字母数字下划线。
pub fn validate_package(package: &str) -> Result<()> {
    if package.is_empty() || package.len() > 255 {
        return Err(CoreError::BadPackage(package.to_owned()));
    }

    let mut segments = package.split('.');
    let mut count = 0usize;
    for segment in &mut segments {
        count += 1;
        let bytes = segment.as_bytes();
        let Some(first) = bytes.first() else {
            return Err(CoreError::BadPackage(package.to_owned()));
        };
        let first_ok = first.is_ascii_alphabetic() || *first == b'_';
        let rest_ok = bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if !first_ok || !rest_ok {
            return Err(CoreError::BadPackage(package.to_owned()));
        }
    }

    if count < 2 {
        return Err(CoreError::BadPackage(package.to_owned()));
    }
    Ok(())
}

/// 设备档案。每槽一份，安装时生成，之后可以手动改。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub manufacturer: String,
    pub brand: String,
    pub model: String,
    pub device: String,
    pub product: String,
    pub board: String,
    pub hardware: String,
    pub fingerprint: String,
    pub bootloader: String,
    pub serial: String,
    pub android_id: String,
    pub sdk_int: u32,
    pub abi: String,
    pub density_dpi: u32,
    pub width_px: u32,
    pub height_px: u32,
    pub refresh_millihz: u32,
    pub locale: String,
    pub timezone: String,
}

impl DeviceProfile {
    pub fn validate(&self) -> Result<()> {
        let required = [
            ("manufacturer", &self.manufacturer),
            ("brand", &self.brand),
            ("model", &self.model),
            ("device", &self.device),
            ("product", &self.product),
            ("board", &self.board),
            ("hardware", &self.hardware),
            ("fingerprint", &self.fingerprint),
            ("android_id", &self.android_id),
            ("abi", &self.abi),
            ("locale", &self.locale),
            ("timezone", &self.timezone),
        ];
        for (name, value) in required {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err(CoreError::BadDevice(name));
            }
        }
        for (name, value) in [("bootloader", &self.bootloader), ("serial", &self.serial)] {
            if value.chars().any(char::is_control) {
                return Err(CoreError::BadDevice(name));
            }
        }
        if self.sdk_int < 35 {
            return Err(CoreError::BadDevice("sdk_int"));
        }
        if self.width_px == 0 || self.height_px == 0 {
            return Err(CoreError::BadDevice("screen"));
        }
        if self.density_dpi == 0 || self.refresh_millihz == 0 {
            return Err(CoreError::BadDevice("display"));
        }
        if self.android_id.len() != 16 || !self.android_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::BadDevice("android_id"));
        }
        Ok(())
    }
}

/// 定位档案。经纬度用度，海拔用米。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationProfile {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: f64,
    pub accuracy_m: f32,
    pub speed_mps: f32,
    pub bearing_deg: f32,
}

impl Default for LocationProfile {
    fn default() -> Self {
        // 默认在赤道本初子午线，海平面，零速正北。没配定位时不撒谎。
        Self {
            latitude: 0.0,
            longitude: 0.0,
            altitude_m: 0.0,
            accuracy_m: 5.0,
            speed_mps: 0.0,
            bearing_deg: 0.0,
        }
    }
}

impl LocationProfile {
    pub fn validate(&self) -> Result<()> {
        if !self.latitude.is_finite() || !(-90.0..=90.0).contains(&self.latitude) {
            return Err(CoreError::BadLocation("latitude"));
        }
        if !self.longitude.is_finite() || !(-180.0..=180.0).contains(&self.longitude) {
            return Err(CoreError::BadLocation("longitude"));
        }
        if !self.altitude_m.is_finite() {
            return Err(CoreError::BadLocation("altitude_m"));
        }
        if !self.accuracy_m.is_finite() || self.accuracy_m <= 0.0 {
            return Err(CoreError::BadLocation("accuracy_m"));
        }
        if !self.speed_mps.is_finite() || self.speed_mps < 0.0 {
            return Err(CoreError::BadLocation("speed_mps"));
        }
        if !self.bearing_deg.is_finite() || !(0.0..360.0).contains(&self.bearing_deg) {
            return Err(CoreError::BadLocation("bearing_deg"));
        }
        Ok(())
    }
}

/// WiFi 和移动网络档案。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub wifi_enabled: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub mac_address: Option<String>,
    pub ipv4: Option<String>,
    pub dns1: Option<String>,
    pub operator: Option<String>,
    pub sim_country: Option<String>,
}

impl NetworkProfile {
    pub fn validate(&self) -> Result<()> {
        if self.wifi_enabled && self.ssid.as_deref().is_none_or(str::is_empty) {
            return Err(CoreError::BadNetwork("ssid"));
        }
        if let Some(bssid) = &self.bssid {
            if !is_colon_hex(bssid, 6) {
                return Err(CoreError::BadNetwork("bssid"));
            }
        }
        if let Some(mac) = &self.mac_address {
            if !is_colon_hex(mac, 6) {
                return Err(CoreError::BadNetwork("mac_address"));
            }
        }
        for (name, addr) in [("ipv4", &self.ipv4), ("dns1", &self.dns1)] {
            if let Some(addr) = addr {
                if Ipv4Addr::from_str(addr).is_err() {
                    return Err(CoreError::BadNetwork(name));
                }
            }
        }
        Ok(())
    }
}

fn is_colon_hex(value: &str, groups: usize) -> bool {
    let parts: Vec<_> = value.split(':').collect();
    parts.len() == groups
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 某个槽位眼里的世界。所有层只读这一份。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldState {
    pub slot: SlotId,
    pub device: DeviceProfile,
    pub location: LocationProfile,
    pub network: NetworkProfile,
}

impl WorldState {
    pub fn validate(&self) -> Result<()> {
        self.device.validate()?;
        self.location.validate()?;
        self.network.validate()?;
        Ok(())
    }
}
