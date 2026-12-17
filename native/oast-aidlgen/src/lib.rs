//! 把抓下来的接口事务表编成 Rust 常量。
//!
//! 输入是 JSON，不直接啃 AIDL 源码：版本之间的差异在抓表那一步处理，
//! 这里只管验重、验号段、出声明的代码。生成结果不带时间戳，重复跑字节一致。

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FIRST_CALL_TRANSACTION: u32 = 1;
pub const INTERFACE_TRANSACTION: u32 = 0x00ff_ffff;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodRule {
    pub name: String,
    pub code: u32,
    #[serde(default)]
    pub oneway: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceRule {
    pub descriptor: String,
    pub methods: Vec<MethodRule>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AidlError {
    #[error("JSON 读不进来：{0}")]
    BadJson(String),

    #[error("描述符不合法或重复：{0}")]
    BadDescriptor(String),

    #[error("{descriptor} 里方法名不合法：{name}")]
    BadMethodName { descriptor: String, name: String },

    #[error("{descriptor} 里方法名重复：{name}")]
    DuplicateMethod { descriptor: String, name: String },

    #[error("{descriptor} 里事务号重复：{code}")]
    DuplicateCode { descriptor: String, code: u32 },

    #[error("{descriptor} 里方法 {name} 的事务号越界：{code}")]
    BadCode {
        descriptor: String,
        name: String,
        code: u32,
    },
}

impl InterfaceRule {
    pub fn validate(&self) -> Result<(), AidlError> {
        validate_descriptor(&self.descriptor)?;
        let mut names = BTreeSet::new();
        let mut codes = BTreeSet::new();
        for method in &self.methods {
            if method.name.is_empty()
                || !method
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
            {
                return Err(AidlError::BadMethodName {
                    descriptor: self.descriptor.clone(),
                    name: method.name.clone(),
                });
            }
            if !names.insert(method.name.as_str()) {
                return Err(AidlError::DuplicateMethod {
                    descriptor: self.descriptor.clone(),
                    name: method.name.clone(),
                });
            }
            if method.code < FIRST_CALL_TRANSACTION || method.code >= INTERFACE_TRANSACTION {
                return Err(AidlError::BadCode {
                    descriptor: self.descriptor.clone(),
                    name: method.name.clone(),
                    code: method.code,
                });
            }
            if !codes.insert(method.code) {
                return Err(AidlError::DuplicateCode {
                    descriptor: self.descriptor.clone(),
                    code: method.code,
                });
            }
        }
        Ok(())
    }
}

fn validate_descriptor(descriptor: &str) -> Result<(), AidlError> {
    if descriptor.is_empty() || descriptor.len() > 300 {
        return Err(AidlError::BadDescriptor(descriptor.to_owned()));
    }
    let inner = descriptor
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(descriptor);
    let ok = inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$' | b'/'));
    if !ok || inner.starts_with('.') || inner.ends_with('.') {
        return Err(AidlError::BadDescriptor(descriptor.to_owned()));
    }
    Ok(())
}

pub fn parse_rules(json: &str) -> Result<Vec<InterfaceRule>, AidlError> {
    let rules: Vec<InterfaceRule> =
        serde_json::from_str(json).map_err(|e| AidlError::BadJson(e.to_string()))?;
    for rule in &rules {
        rule.validate()?;
    }
    let mut seen = BTreeSet::new();
    for rule in &rules {
        if !seen.insert(rule.descriptor.as_str()) {
            return Err(AidlError::BadDescriptor(rule.descriptor.clone()));
        }
    }
    Ok(rules)
}

/// 只输出常量，不生成动作代码。怎么处理事务由 oast-binder 自己决定。
pub fn emit_rust(rules: &[InterfaceRule]) -> Result<String, AidlError> {
    for rule in rules {
        rule.validate()?;
    }

    let mut out = String::with_capacity(4096);
    out.push_str("// 由 oast-aidlgen 生成，别手改。\n\n");

    let mut used_names = BTreeSet::new();
    for rule in rules {
        let name = const_name(&rule.descriptor);
        if !used_names.insert(name.clone()) {
            return Err(AidlError::BadDescriptor(rule.descriptor.clone()));
        }
        let _ = writeln!(out, "pub mod {} {{", name.to_ascii_lowercase());
        let _ = writeln!(
            out,
            "    pub const DESCRIPTOR: &str = {:?};",
            rule.descriptor
        );
        let _ = writeln!(out, "    pub const METHODS: &[(&str, u32, bool)] = &[");
        for method in &rule.methods {
            let _ = writeln!(
                out,
                "        ({:?}, {}, {}),",
                method.name, method.code, method.oneway
            );
        }
        out.push_str("    ];\n}\n\n");
    }
    Ok(out)
}

fn const_name(descriptor: &str) -> String {
    let bare = descriptor
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(descriptor);
    let last = bare.rsplit(['.', '/']).next().unwrap_or(bare);
    let mut name = String::with_capacity(last.len() + 2);
    name.push_str("TX_");
    for c in last.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            name.push(c.to_ascii_uppercase());
        } else {
            name.push('_');
        }
    }
    name
}
