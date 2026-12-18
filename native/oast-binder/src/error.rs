use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BinderError {
    #[error(transparent)]
    Core(#[from] oast_core::CoreError),

    #[error("接口描述符为空或含非法字符")]
    BadDescriptor,

    #[error("binder 事务号越界：{0:#x}")]
    BadCode(u32),

    #[error("接口 {descriptor} 里事务号 {code:#x} 重复")]
    DuplicateCode { descriptor: String, code: u32 },
}
