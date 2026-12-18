//! binder 事务层：Parcel 编解码、接口规则、Parcel 原地改写、句柄和缓冲对象池。
//!
//! 对外只暴露给系统调用运行时用的几样东西：`BinderRuntime` 接住
//! `BINDER_WRITE_READ`，把出站和回包里的包名、组件名、authority、
//! 进程名和 URI 身份翻过来，同时把代理句柄藏进独立编号空间。

mod error;
mod identity;
mod opaque;
mod parcel;
mod pool;
mod rules;
mod runtime;
mod wire;

pub use error::BinderError;
pub use identity::IdentityMode;
pub use parcel::*;
pub use rules::{InterfaceRule, MethodRule, RuleTable};
pub use runtime::{BinderIo, BinderOutcome, BinderRuntime, BinderStats};
pub use wire::{TransactionData, WriteRead};
