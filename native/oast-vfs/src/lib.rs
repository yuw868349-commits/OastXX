//! 合成文件面和路径归位。
//!
//! 内核只看见一个绝对路径。这里决定它到底是：真的去磁盘、读一份假的、还是直接拒。
//! 规则只存归一化后的绝对路径，查的时候取最长前缀。

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use oast_core::CoreError;
use thiserror::Error;

mod slot;
mod world;

pub use slot::{SlotFsSpec, build_slot_view};
pub use world::install_world_view;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VfsError {
    #[error("路径必须绝对、不能带 NUL：{0:?}")]
    BadPath(String),

    #[error("重定向目标必须绝对：{0:?}")]
    BadTarget(String),

    #[error("世界档案不合法：{0}")]
    BadWorld(#[from] CoreError),

    #[error("世界档案缺字段，不能放行：{0}")]
    IncompleteWorld(&'static str),

    #[error("槽位文件视图不合法：{0}")]
    BadSpec(&'static str),
}

/// 内存里拼出来的一份只读文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticFile {
    pub content: Vec<u8>,
    pub mode: u32,
}

impl SyntheticFile {
    #[must_use]
    pub fn text(content: impl Into<String>, mode: u32) -> Self {
        Self {
            content: content.into().into_bytes(),
            mode,
        }
    }

    #[must_use]
    pub fn bytes(content: Vec<u8>, mode: u32) -> Self {
        Self { content, mode }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrefixAction {
    Redirect(PathBuf),
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved<'a> {
    /// 改写到真实路径。
    Path(PathBuf),
    /// Pages 由内存直接给。
    Synthetic(&'a SyntheticFile),
    /// 这个槽位不许碰。
    Deny,
}

/// 热路径上的查询结果。路径片段直接借表里的字节，不分配。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsMatch<'a, 'p> {
    /// 合成文件。
    Synthetic(&'a SyntheticFile),
    /// 改写到真目录；`rest` 是去掉前导斜杠后的剩余部分，可能为空。
    Redirect { target: &'a [u8], rest: &'p [u8] },
    /// 这个槽位不许碰。
    Deny,
}

/// 路径规则表。构建完是只读的，可以在热路径里共享。
#[derive(Debug, Clone, Default)]
pub struct VirtualFs {
    exact: BTreeMap<String, SyntheticFile>,
    visible: BTreeSet<String>,
    prefixes: BTreeMap<String, PrefixAction>,
}

impl VirtualFs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 放一份合成文件。同一个路径再放就覆盖。
    pub fn add_file(&mut self, virtual_path: &str, file: SyntheticFile) -> Result<(), VfsError> {
        let path = normalize_path(virtual_path)?;
        self.exact.insert(path, file);
        Ok(())
    }

    /// 让这个路径本身能被看见，但下面的东西照旧按规则拦。
    pub fn add_visible_self(&mut self, path: &str) -> Result<(), VfsError> {
        self.visible.insert(normalize_path(path)?);
        Ok(())
    }

    /// 把整棵子树挪到真目录下面。
    pub fn add_redirect(
        &mut self,
        virtual_prefix: &str,
        real_target: &str,
    ) -> Result<(), VfsError> {
        let prefix = normalize_path(virtual_prefix)?;
        let target = normalize_path(real_target)?;
        if target == "/" {
            return Err(VfsError::BadTarget(real_target.to_owned()));
        }
        self.prefixes
            .insert(prefix, PrefixAction::Redirect(PathBuf::from(target)));
        Ok(())
    }

    /// 树底挖空，谁来都拒。
    pub fn add_deny(&mut self, virtual_prefix: &str) -> Result<(), VfsError> {
        let prefix = normalize_path(virtual_prefix)?;
        self.prefixes.insert(prefix, PrefixAction::Deny);
        Ok(())
    }

    /// 查一个已经归一化的字节路径。信号处理里也走这条，不分配。
    #[must_use]
    pub fn match_bytes<'a, 'p>(&'a self, normalized: &'p [u8]) -> Option<FsMatch<'a, 'p>> {
        for (path, file) in &self.exact {
            if path.as_bytes() == normalized {
                return Some(FsMatch::Synthetic(file));
            }
        }
        if self.visible.iter().any(|path| path.as_bytes() == normalized) {
            return None;
        }

        let mut best: Option<(&str, &PrefixAction)> = None;
        for (prefix, action) in &self.prefixes {
            if !covers_bytes(prefix, normalized) {
                continue;
            }
            if best.is_none_or(|(old, _)| prefix.len() > old.len()) {
                best = Some((prefix.as_str(), action));
            }
        }

        let (prefix, action) = best?;
        match action {
            PrefixAction::Deny => Some(FsMatch::Deny),
            PrefixAction::Redirect(target) => {
                let rest = normalized.get(prefix.len()..).unwrap_or_default();
                let rest = rest.strip_prefix(b"/").unwrap_or(rest);
                Some(FsMatch::Redirect {
                    target: target.as_os_str().as_encoded_bytes(),
                    rest,
                })
            }
        }
    }

    /// 查一个路径。`None` 表示不归我们管，原样交给内核。
    #[must_use]
    pub fn resolve(&self, path: &str) -> Option<Resolved<'_>> {
        let normalized = normalize_path(path).ok()?;
        if let Some(file) = self.exact.get(&normalized) {
            return Some(Resolved::Synthetic(file));
        }
        if self.visible.contains(&normalized) {
            return None;
        }

        let mut best: Option<(&str, &PrefixAction)> = None;
        for (prefix, action) in &self.prefixes {
            if !covers(prefix, &normalized) {
                continue;
            }
            if best.is_none_or(|(old, _)| prefix.len() > old.len()) {
                best = Some((prefix.as_str(), action));
            }
        }

        let (prefix, action) = best?;
        match action {
            PrefixAction::Deny => Some(Resolved::Deny),
            PrefixAction::Redirect(target) => {
                let rest = &normalized[prefix.len()..];
                let rest = rest.strip_prefix('/').unwrap_or(rest);
                let real = if rest.is_empty() {
                    target.clone()
                } else {
                    target.join(rest)
                };
                Some(Resolved::Path(real))
            }
        }
    }

    #[must_use]
    pub fn file_count(&self) -> usize {
        self.exact.len()
    }

    #[must_use]
    pub fn prefix_count(&self) -> usize {
        self.prefixes.len()
    }
}

/// 归一化绝对路径：去掉 `.`、重复斜杠，`..` 往回消，但不许越过根。
pub fn normalize_path(path: &str) -> Result<String, VfsError> {
    let mut out = vec![0u8; path.len().max(1)];
    let Some(len) = normalize_in_place(path.as_bytes(), &mut out) else {
        return Err(VfsError::BadPath(path.to_owned()));
    };
    out.truncate(len);
    String::from_utf8(out).map_err(|_| VfsError::BadPath(path.to_owned()))
}

/// 把绝对路径归一化写进 `out`，返回写入长度。
///
/// 不分配。路径必须以 `/` 开头、不含 NUL，缓冲至少和输入一样长。
/// 非法路径或缓冲不够时返回 `None`。
#[must_use]
pub fn normalize_in_place(path: &[u8], out: &mut [u8]) -> Option<usize> {
    if path.first() != Some(&b'/') || path.contains(&0) || out.is_empty() {
        return None;
    }

    out[0] = b'/';
    let mut len = 1usize;
    let mut at = 1usize;
    while at < path.len() {
        while at < path.len() && path[at] == b'/' {
            at += 1;
        }
        if at >= path.len() {
            break;
        }
        let start = at;
        while at < path.len() && path[at] != b'/' {
            at += 1;
        }
        let segment = &path[start..at];
        match segment {
            b"." => {}
            b".." => {
                if len > 1 {
                    len = match out
                        .get(1..len)
                        .and_then(|tail| tail.iter().rposition(|&b| b == b'/'))
                    {
                        Some(pos) => pos + 1,
                        None => 1,
                    };
                }
            }
            _ => {
                let slash = usize::from(len > 1);
                let need = len.checked_add(slash)?.checked_add(segment.len())?;
                if need > out.len() {
                    return None;
                }
                if slash == 1 {
                    out[len] = b'/';
                    len += 1;
                }
                out.get_mut(len..len + segment.len())?
                    .copy_from_slice(segment);
                len += segment.len();
            }
        }
    }
    Some(len)
}

fn covers(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn covers_bytes(prefix: &str, path: &[u8]) -> bool {
    let prefix = prefix.as_bytes();
    if prefix == b"/" {
        return path.first() == Some(&b'/');
    }
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/')
}
