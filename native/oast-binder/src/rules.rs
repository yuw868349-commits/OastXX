//! 按接口描述符和事务号决定怎么改 Parcel。
//!
//! 规则只读，建好以后热路径里只做线性比较，不加锁也不分配。

use crate::BinderError;
use crate::INTERFACE_TRANSACTION;
use crate::identity::IdentityMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodRule {
    pub name: String,
    pub code: u32,
    pub oneway: bool,
    pub mode: Option<IdentityMode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceRule {
    pub descriptor: String,
    pub mode: Option<IdentityMode>,
    pub methods: Vec<MethodRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTable {
    fallback: IdentityMode,
    interfaces: Vec<InterfaceRule>,
}

impl Default for RuleTable {
    fn default() -> Self {
        Self::new(IdentityMode::SAFE)
    }
}

impl RuleTable {
    #[must_use]
    pub fn new(fallback: IdentityMode) -> Self {
        Self {
            fallback,
            interfaces: Vec::new(),
        }
    }

    #[must_use]
    pub fn fallback(&self) -> IdentityMode {
        self.fallback
    }

    #[must_use]
    pub fn interfaces(&self) -> &[InterfaceRule] {
        &self.interfaces
    }

    pub fn add_interface(
        &mut self,
        descriptor: &str,
        mode: Option<IdentityMode>,
    ) -> Result<&mut InterfaceRule, BinderError> {
        if !valid_descriptor(descriptor) {
            return Err(BinderError::BadDescriptor);
        }
        if let Some(index) = self
            .interfaces
            .iter()
            .position(|rule| rule.descriptor == descriptor)
        {
            let rule = &mut self.interfaces[index];
            if mode.is_some() {
                rule.mode = mode;
            }
            return Ok(rule);
        }
        self.interfaces.push(InterfaceRule {
            descriptor: descriptor.to_owned(),
            mode,
            methods: Vec::new(),
        });
        match self.interfaces.last_mut() {
            Some(rule) => Ok(rule),
            None => Err(BinderError::BadDescriptor),
        }
    }

    pub fn add_method(
        &mut self,
        descriptor: &str,
        name: &str,
        code: u32,
        oneway: bool,
        mode: Option<IdentityMode>,
    ) -> Result<(), BinderError> {
        check_code(code)?;
        let rule = self.add_interface(descriptor, None)?;
        if rule.methods.iter().any(|method| method.code == code) {
            return Err(BinderError::DuplicateCode {
                descriptor: descriptor.to_owned(),
                code,
            });
        }
        rule.methods.push(MethodRule {
            name: name.to_owned(),
            code,
            oneway,
            mode,
        });
        Ok(())
    }

    /// 把 oast-aidlgen 吐出来的常量表塞进来。先整批验完再落表，失败不留半截。
    pub fn add_generated(
        &mut self,
        descriptor: &str,
        methods: &[(&str, u32, bool)],
        mode: Option<IdentityMode>,
    ) -> Result<(), BinderError> {
        if !valid_descriptor(descriptor) {
            return Err(BinderError::BadDescriptor);
        }
        for (index, &(_, code, _)) in methods.iter().enumerate() {
            check_code(code)?;
            if methods[..index].iter().any(|&(_, prev, _)| prev == code) {
                return Err(BinderError::DuplicateCode {
                    descriptor: descriptor.to_owned(),
                    code,
                });
            }
        }
        if let Some(rule) = self
            .interfaces
            .iter()
            .find(|rule| rule.descriptor == descriptor)
        {
            for &(_, code, _) in methods {
                if rule.methods.iter().any(|method| method.code == code) {
                    return Err(BinderError::DuplicateCode {
                        descriptor: descriptor.to_owned(),
                        code,
                    });
                }
            }
        }
        let rule = self.add_interface(descriptor, mode)?;
        for &(name, code, oneway) in methods {
            rule.methods.push(MethodRule {
                name: name.to_owned(),
                code,
                oneway,
                mode: None,
            });
        }
        Ok(())
    }

    pub(crate) fn mode_for(&self, descriptor: Option<Descriptor<'_>>, code: u32) -> IdentityMode {
        let Some(descriptor) = descriptor else {
            return self.fallback;
        };
        for rule in &self.interfaces {
            if !descriptor_matches(descriptor, rule.descriptor.as_bytes()) {
                continue;
            }
            for method in &rule.methods {
                if method.code == code {
                    return method.mode.or(rule.mode).unwrap_or(self.fallback);
                }
            }
            return rule.mode.unwrap_or(self.fallback);
        }
        self.fallback
    }
}

fn valid_descriptor(descriptor: &str) -> bool {
    !descriptor.is_empty() && descriptor.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn check_code(code: u32) -> Result<(), BinderError> {
    if code == 0 || code >= INTERFACE_TRANSACTION {
        Err(BinderError::BadCode(code))
    } else {
        Ok(())
    }
}

/// Parcel 开头的接口名，已经是去掉长度和结尾 NUL 的 UTF-16 小端字节。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Descriptor<'a> {
    bytes: &'a [u8],
    units: usize,
}

impl<'a> Descriptor<'a> {
    pub(crate) fn new(bytes: &'a [u8], units: usize) -> Self {
        Self { bytes, units }
    }
}

fn descriptor_matches(descriptor: Descriptor<'_>, ascii: &[u8]) -> bool {
    if descriptor.units != ascii.len() || descriptor.bytes.len() < descriptor.units * 2 {
        return false;
    }
    ascii.iter().enumerate().all(|(i, &byte)| {
        u16::from_le_bytes([descriptor.bytes[i * 2], descriptor.bytes[i * 2 + 1]])
            == u16::from(byte)
    })
}
