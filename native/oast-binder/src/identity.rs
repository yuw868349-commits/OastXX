//! 包名、组件名、authority、进程名和 URI 里的身份替换。
//!
//! 只认整串或带固定边界的匹配，不做子串替换，免得把权限名或普通文本改坏。

use std::ops::{BitAnd, BitOr};

use oast_core::validate_package;

use crate::BinderError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdentityMode(u8);

impl IdentityMode {
    const EXACT_BIT: u8 = 1 << 0;
    const COMPONENT_BIT: u8 = 1 << 1;
    const AUTHORITY_BIT: u8 = 1 << 2;
    const PROCESS_BIT: u8 = 1 << 3;
    const URI_BIT: u8 = 1 << 4;
    const ALL_BITS: u8 = Self::EXACT_BIT
        | Self::COMPONENT_BIT
        | Self::AUTHORITY_BIT
        | Self::PROCESS_BIT
        | Self::URI_BIT;

    pub const NONE: Self = Self(0);
    pub const PACKAGE: Self = Self(Self::EXACT_BIT);
    pub const COMPONENT: Self = Self(Self::COMPONENT_BIT);
    pub const AUTHORITY: Self = Self(Self::AUTHORITY_BIT);
    pub const PROCESS: Self = Self(Self::PROCESS_BIT);
    pub const URI: Self = Self(Self::URI_BIT);
    /// 默认集合：不碰裸 `包名.xxx`，那串东西可能是 authority，也可能是类名或权限名。
    pub const SAFE: Self =
        Self(Self::EXACT_BIT | Self::COMPONENT_BIT | Self::PROCESS_BIT | Self::URI_BIT);
    pub const ALL: Self = Self(Self::ALL_BITS);

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::ALL_BITS == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for IdentityMode {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for IdentityMode {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    virtual_pkg: String,
    host_pkg: String,
}

impl Identity {
    pub(crate) fn new(virtual_pkg: &str, host_pkg: &str) -> Result<Self, BinderError> {
        validate_package(virtual_pkg)?;
        validate_package(host_pkg)?;
        Ok(Self {
            virtual_pkg: virtual_pkg.to_owned(),
            host_pkg: host_pkg.to_owned(),
        })
    }

    #[must_use]
    pub(crate) fn virtual_package(&self) -> &str {
        &self.virtual_pkg
    }

    #[must_use]
    pub(crate) fn host_package(&self) -> &str {
        &self.host_pkg
    }

    /// 出站把虚拟包名翻成宿主包名，回包再翻回来。
    pub(crate) fn sides(&self, direction: Direction) -> (&[u8], &[u8]) {
        match direction {
            Direction::Outgoing => (self.virtual_pkg.as_bytes(), self.host_pkg.as_bytes()),
            Direction::Incoming => (self.host_pkg.as_bytes(), self.virtual_pkg.as_bytes()),
        }
    }

    pub(crate) fn replacement(
        &self,
        direction: Direction,
        payload: &[u8],
        units: usize,
        mode: IdentityMode,
    ) -> Option<(usize, usize)> {
        let (from, to) = self.sides(direction);
        if from == to || units == 0 || from.is_empty() {
            return None;
        }
        if mode.contains(IdentityMode::PACKAGE)
            && units == to.len()
            && prefix_matches(payload, 0, to)
        {
            return None;
        }
        if mode.contains(IdentityMode::PACKAGE)
            && units == from.len()
            && prefix_matches(payload, 0, from)
        {
            return Some((0, from.len()));
        }
        let hit = find_match(payload, units, from, mode)?;
        if find_match(payload, units, to, mode).is_some() {
            return None;
        }
        Some(hit)
    }
}

fn find_match(
    payload: &[u8],
    units: usize,
    pkg: &[u8],
    mode: IdentityMode,
) -> Option<(usize, usize)> {
    if units > pkg.len() && prefix_matches(payload, 0, pkg) {
        let next = unit_at(payload, pkg.len())?;
        if mode.contains(IdentityMode::COMPONENT) && next == u16::from(b'/') {
            return Some((0, pkg.len()));
        }
        if mode.contains(IdentityMode::AUTHORITY) && next == u16::from(b'.') {
            return Some((0, pkg.len()));
        }
        if mode.contains(IdentityMode::PROCESS) && next == u16::from(b':') {
            return Some((0, pkg.len()));
        }
    }
    if mode.contains(IdentityMode::URI) {
        if let Some(hit) = match_uri(payload, units, pkg) {
            return Some(hit);
        }
    }
    None
}

fn unit_at(payload: &[u8], index: usize) -> Option<u16> {
    let off = index.checked_mul(2)?;
    let bytes = payload.get(off..off + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn prefix_matches(payload: &[u8], at: usize, ascii: &[u8]) -> bool {
    for (i, byte) in ascii.iter().enumerate() {
        match unit_at(payload, at + i) {
            Some(unit) if unit == u16::from(*byte) => {}
            _ => return false,
        }
    }
    true
}

fn authority_end(payload: &[u8], start: usize, units: usize) -> usize {
    let mut end = start;
    while end < units {
        match unit_at(payload, end) {
            Some(unit)
                if unit == u16::from(b'/')
                    || unit == u16::from(b'?')
                    || unit == u16::from(b'#') =>
            {
                break;
            }
            Some(_) => end += 1,
            None => break,
        }
    }
    end
}

fn match_uri(payload: &[u8], units: usize, from: &[u8]) -> Option<(usize, usize)> {
    for (scheme, allow_dot) in [
        (&b"content://"[..], true),
        (&b"android.resource://"[..], true),
        (&b"package:"[..], false),
    ] {
        if units < scheme.len() || !prefix_matches(payload, 0, scheme) {
            continue;
        }
        let start = scheme.len();
        let end = authority_end(payload, start, units);
        let len = end - start;
        if len == from.len() && prefix_matches(payload, start, from) {
            return Some((start, from.len()));
        }
        if allow_dot
            && len > from.len()
            && prefix_matches(payload, start, from)
            && unit_at(payload, start + from.len()) == Some(u16::from(b'.'))
        {
            return Some((start, from.len()));
        }
    }
    None
}
