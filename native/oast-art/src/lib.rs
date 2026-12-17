//! ART 方法钩子的门面。
//!
//! 两种模块 API 最后都落到这里：给一个类、方法名、签名和替换入口。
//! 内存布局、ArtMethod 偏移这些脏活归 LSPlant 处理，不在这里猜。

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ArtError {
    #[error("类名不合法：{0}")]
    BadClass(String),

    #[error("方法名不能为空")]
    EmptyMethod,

    #[error("方法签名不合法：{0}")]
    BadSignature(String),

    #[error("目标方法没找到：{class}->{method}{signature}")]
    NotFound {
        class: String,
        method: String,
        signature: String,
    },

    #[error("已经挂过：{class}->{method}{signature}")]
    AlreadyHooked {
        class: String,
        method: String,
        signature: String,
    },

    #[error("底层拒绝，错误码 {0}")]
    Backend(i32),
}

/// 模块用的是哪套 API。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleApi {
    /// 老的 `de.robv.android.xposed`。
    LegacyXposed,
    /// `io.github.libxposed.api` 102。
    LibXposed102,
}

/// 一个要挂的方法。构造时就验格式，别等到 JNI 里再炸。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodTarget {
    class_name: String,
    method_name: String,
    signature: String,
}

impl MethodTarget {
    pub fn new(
        class_name: impl Into<String>,
        method_name: impl Into<String>,
        signature: impl Into<String>,
    ) -> Result<Self, ArtError> {
        let class_name = class_name.into();
        let method_name = method_name.into();
        let signature = signature.into();

        if !valid_class(&class_name) {
            return Err(ArtError::BadClass(class_name));
        }
        if method_name.is_empty() || method_name.contains(['(', ')', ';', '/']) {
            return Err(ArtError::EmptyMethod);
        }
        if !valid_signature(&signature) {
            return Err(ArtError::BadSignature(signature));
        }

        Ok(Self {
            class_name,
            method_name,
            signature,
        })
    }

    #[must_use]
    pub fn class_name(&self) -> &str {
        &self.class_name
    }

    #[must_use]
    pub fn method_name(&self) -> &str {
        &self.method_name
    }

    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }
}

/// Java 类名可以是 `com.foo.Bar`，也可以是描述符 `Lcom/foo/Bar;`。
fn valid_class(name: &str) -> bool {
    if name.is_empty() || name.len() > 512 {
        return false;
    }
    if let Some(inner) = name.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'/'));
    }
    let mut parts = name.split('.');
    parts.all(|part| {
        let mut chars = part.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    })
}

/// JVM 签名只做括号配对和字符表检查，够挡住手滑写出来的东西。
fn valid_signature(sig: &str) -> bool {
    let Some(open) = sig.find('(') else {
        return false;
    };
    let Some(close) = sig.find(')') else {
        return false;
    };
    if open != 0 || close < open {
        return false;
    }
    sig.bytes().all(|b| {
        matches!(b, b'(' | b')' | b'[' | b';' | b'/' | b'_' | b'$') || b.is_ascii_alphanumeric()
    })
}

/// Java 侧钩子后端。返回的 token 用来解锁。
pub trait ArtHooks: Send + Sync {
    fn hook_method(&self, target: &MethodTarget, replacement: usize) -> Result<u64, ArtError>;
    fn unhook(&self, token: u64) -> bool;
}
