//! native 钩子的门面。
//!
//! 上层只认这个 trait；底下接 ShadowHook 还是别的东西，这里不关心。
//! 替换函数必须是裸函数指针，写错了后果自负，所以入口只收 `usize`。

/// 一次挂钩的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    /// 挂上了，原函数地址在这里。
    Installed { original: usize },
    /// 之前已经挂过，返回的还是原函数地址。
    AlreadyHooked { original: usize },
    /// 库或符号没找到。
    NotFound,
    /// 系统不让挂。
    Denied,
    /// 底层报错，带原始错误码。
    Failed(i32),
}

impl HookStatus {
    #[must_use]
    pub fn original(self) -> Option<usize> {
        match self {
            Self::Installed { original } | Self::AlreadyHooked { original } => Some(original),
            Self::NotFound | Self::Denied | Self::Failed(_) => None,
        }
    }

    #[must_use]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Installed { .. } | Self::AlreadyHooked { .. })
    }
}

/// 符号级钩子后端。
pub trait SymbolHooker: Send + Sync {
    /// `image` 为 `None` 表示主程序或所有已加载库。
    fn hook_symbol(&self, image: Option<&str>, symbol: &str, replacement: usize) -> HookStatus;

    /// 按替换函数地址摘钩。
    fn unhook(&self, replacement: usize) -> bool;
}
