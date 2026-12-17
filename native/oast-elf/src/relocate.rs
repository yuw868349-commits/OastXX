//! AArch64 静态重定位写入。
//!
//! 符号从镜像自己的动态符号表里取，未定义的交给外部解析器。
//! TLS 和 ifunc 不猜 ABI，留给装载器回调，这里只负责把结果写对位置。

use std::collections::HashMap;

use crate::{ElfError, ElfImage, Linkage, MappedImage, PF_X, RelocKind, Relocation, Symbol};

const SHN_ABS: u16 = 0xfff1;
const STB_WEAK: u8 = 2;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const MAX_COPY_BYTES: u64 = 64 * 1024 * 1024;

/// 重定位需要外援的地方：外部符号、ifunc、TLS 和跨镜像读。
pub trait RelocationContext {
    /// 找未定义符号的运行期地址。找不到返回 `None`。
    fn resolve_symbol(&self, name: &str) -> Option<u64>;

    /// 调 ifunc 解析函数，返回最终地址。默认拒绝。
    fn resolve_ifunc(&mut self, resolver: u64) -> Result<u64, ElfError> {
        let _ = resolver;
        Err(ElfError::BadRelocation("没提供 ifunc 解析器"))
    }

    /// 找未定义 TLS 符号在 TLS 块里的偏移。找不到返回 `None`。
    fn resolve_tls_offset(&self, _name: &str) -> Option<u64> {
        None
    }

    /// 算 TLS 重定位最终写入的值。`symbol_value` 是 TLS 符号的块内偏移。
    fn resolve_tls(
        &mut self,
        relocation: &Relocation,
        symbol_value: Option<u64>,
    ) -> Result<u64, ElfError> {
        let _ = (relocation, symbol_value);
        Err(ElfError::BadRelocation("没提供 TLS 解析器"))
    }

    /// 算 TLSDESC 的两字描述符：解析函数地址和参数。默认拒绝。
    fn resolve_tls_desc(
        &mut self,
        relocation: &Relocation,
        symbol_value: Option<u64>,
    ) -> Result<(u64, u64), ElfError> {
        let _ = (relocation, symbol_value);
        Err(ElfError::BadRelocation("没提供 TLSDESC 解析器"))
    }

    /// 从别的镜像读 `out.len()` 字节到 `out`，读得到返回 `true`。
    fn read_external(&self, _address: u64, _out: &mut [u8]) -> bool {
        false
    }
}

/// 一次重定位跑完的计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelocateReport {
    pub applied: usize,
    pub ifunc: usize,
    pub tls: usize,
}

impl MappedImage {
    /// 把镜像里的重定位全部写进映射。必须在 `protect` 之前调用。
    pub fn relocate(
        &mut self,
        image: &ElfImage<'_>,
        context: &mut dyn RelocationContext,
    ) -> Result<RelocateReport, ElfError> {
        if self.is_protected() {
            return Err(ElfError::BadLayout("镜像已经收过权限"));
        }
        let plan = image.plan(self.page_size())?;
        if !self.matches_plan(&plan) {
            return Err(ElfError::BadLayout("镜像和映射布局对不上"));
        }
        let linkage = image.linkage()?;
        let mut report = RelocateReport::default();
        let mut cache = HashMap::new();
        let mut deferred = Vec::new();

        for relocation in &linkage.relocations {
            if is_ifunc_relocation(&linkage, relocation)? {
                deferred.push(relocation);
                continue;
            }
            apply_one(self, &linkage, relocation, context, &mut cache, &mut report)?;
            report.applied += 1;
        }

        if !deferred.is_empty() {
            let needs_write = deferred
                .iter()
                .any(|relocation| self.target_is_executable(relocation));
            if let Err(err) = self.make_executable(needs_write) {
                let _ = self.restore_initial_permissions();
                return Err(err);
            }
            // 解析器要跑镜像里的代码，先把代码页放开；普通重定位已经落完。
            let applied = (|| -> Result<(), ElfError> {
                for relocation in deferred {
                    apply_one(self, &linkage, relocation, context, &mut cache, &mut report)?;
                    report.applied += 1;
                }
                Ok(())
            })();
            let restored = self.restore_initial_permissions();
            applied?;
            restored?;
        }
        Ok(report)
    }

    fn target_is_executable(&self, relocation: &Relocation) -> bool {
        let is_exec = |vaddr: u64| {
            self.segment_for(vaddr, 1)
                .is_ok_and(|seg| seg.flags() & PF_X != 0)
        };
        if is_exec(relocation.offset) {
            return true;
        }
        relocation.kind == RelocKind::TlsDesc
            && relocation.offset.checked_add(8).is_some_and(is_exec)
    }
}

fn is_ifunc_relocation(linkage: &Linkage<'_>, relocation: &Relocation) -> Result<bool, ElfError> {
    if relocation.kind == RelocKind::IRelative {
        return Ok(true);
    }
    if relocation.symbol == 0 {
        return Ok(false);
    }
    let symbol = linkage.symbol(relocation.symbol as usize)?;
    Ok(symbol.is_defined() && symbol.kind() == STT_GNU_IFUNC)
}

fn apply_one(
    mapped: &mut MappedImage,
    linkage: &Linkage<'_>,
    relocation: &Relocation,
    context: &mut dyn RelocationContext,
    cache: &mut HashMap<u32, u64>,
    report: &mut RelocateReport,
) -> Result<(), ElfError> {
    let bias = mapped.bias();
    match relocation.kind {
        RelocKind::Relative => {
            let value = bias.wrapping_add(relocation.addend as u64);
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::IRelative => {
            let resolver_vaddr = u64::try_from(relocation.addend)
                .map_err(|_| ElfError::BadRelocation("ifunc 解析器地址"))?;
            let seg = mapped
                .segment_for(resolver_vaddr, 1)
                .map_err(|_| ElfError::BadRelocation("ifunc 解析器不在段里"))?;
            if seg.flags() & PF_X == 0 {
                return Err(ElfError::BadRelocation("ifunc 解析器段不可执行"));
            }
            let resolver = bias.checked_add(resolver_vaddr).ok_or(ElfError::Overflow)?;
            let value = context.resolve_ifunc(resolver)?;
            report.ifunc += 1;
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::Abs64 | RelocKind::GlobDat => {
            let symbol =
                resolve_symbol_value(mapped, linkage, relocation.symbol, context, cache, report)?;
            let value = symbol.wrapping_add(relocation.addend as u64);
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::Abs32 => {
            let symbol =
                resolve_symbol_value(mapped, linkage, relocation.symbol, context, cache, report)?;
            let value = symbol.wrapping_add(relocation.addend as u64);
            if value > u64::from(u32::MAX) {
                return Err(ElfError::BadRelocation("ABS32 溢出"));
            }
            write_u32(mapped, relocation.offset, value as u32)
        }
        RelocKind::JumpSlot => {
            let symbol =
                resolve_symbol_value(mapped, linkage, relocation.symbol, context, cache, report)?;
            write_u64(mapped, relocation.offset, symbol)
        }
        RelocKind::Copy => apply_copy(mapped, linkage, relocation, context, cache, report),
        RelocKind::TlsDtpMod64 | RelocKind::TlsDtpOff64 | RelocKind::TlsTpOff64 => {
            let symbol_value = resolve_tls_symbol(linkage, relocation, context)?;
            let value = context.resolve_tls(relocation, symbol_value)?;
            report.tls += 1;
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::TlsDesc => {
            let symbol_value = resolve_tls_symbol(linkage, relocation, context)?;
            let (resolver, argument) = context.resolve_tls_desc(relocation, symbol_value)?;
            report.tls += 1;
            let second = relocation.offset.checked_add(8).ok_or(ElfError::Overflow)?;
            write_u64(mapped, relocation.offset, resolver)?;
            write_u64(mapped, second, argument)
        }
        RelocKind::Unknown(raw) => Err(ElfError::UnsupportedRelocation(raw)),
    }
}

fn apply_copy(
    mapped: &mut MappedImage,
    linkage: &Linkage<'_>,
    relocation: &Relocation,
    context: &mut dyn RelocationContext,
    cache: &mut HashMap<u32, u64>,
    report: &mut RelocateReport,
) -> Result<(), ElfError> {
    if relocation.symbol == 0 {
        return Err(ElfError::BadRelocation("COPY 缺符号"));
    }
    let symbol = linkage.symbol(relocation.symbol as usize)?;
    if symbol.size > MAX_COPY_BYTES {
        return Err(ElfError::BadRelocation("COPY 太大"));
    }
    let size = usize::try_from(symbol.size).map_err(|_| ElfError::Overflow)?;
    if size == 0 {
        return Ok(());
    }
    let address = resolve_symbol_value(mapped, linkage, relocation.symbol, context, cache, report)?;
    let bias = mapped.bias();
    let local = address
        .checked_sub(bias)
        .and_then(|vaddr| mapped.read(vaddr, size).ok())
        .map(<[u8]>::to_vec);
    let data = match local {
        Some(bytes) => bytes,
        None => {
            let mut bytes = vec![0u8; size];
            if !context.read_external(address, &mut bytes) {
                return Err(ElfError::BadRelocation("COPY 源读不到"));
            }
            bytes
        }
    };
    mapped.write(relocation.offset, &data)
}

fn resolve_symbol_value(
    mapped: &mut MappedImage,
    linkage: &Linkage<'_>,
    symbol_index: u32,
    context: &mut dyn RelocationContext,
    cache: &mut HashMap<u32, u64>,
    report: &mut RelocateReport,
) -> Result<u64, ElfError> {
    if symbol_index == 0 {
        return Err(ElfError::BadRelocation("重定位缺符号"));
    }
    if let Some(&value) = cache.get(&symbol_index) {
        return Ok(value);
    }
    let symbol = linkage.symbol(symbol_index as usize)?;
    let value = if symbol.is_defined() {
        defined_symbol_value(mapped, symbol, context, report)?
    } else {
        let resolved = context.resolve_symbol(symbol.name);
        match resolved {
            Some(value) => value,
            None if symbol.binding() == STB_WEAK => 0,
            None => return Err(ElfError::UnresolvedSymbol(symbol.name.to_owned())),
        }
    };
    cache.insert(symbol_index, value);
    Ok(value)
}

fn defined_symbol_value(
    mapped: &mut MappedImage,
    symbol: Symbol<'_>,
    context: &mut dyn RelocationContext,
    report: &mut RelocateReport,
) -> Result<u64, ElfError> {
    if symbol.kind() == STT_TLS {
        return Err(ElfError::BadRelocation("普通重定位指向 TLS 符号"));
    }
    if symbol.shndx == SHN_ABS {
        return Ok(symbol.value);
    }
    let bias = mapped.bias();
    if symbol.kind() == STT_GNU_IFUNC {
        let seg = mapped
            .segment_for(symbol.value, 1)
            .map_err(|_| ElfError::BadRelocation("ifunc 符号不在段里"))?;
        if seg.flags() & PF_X == 0 {
            return Err(ElfError::BadRelocation("ifunc 符号段不可执行"));
        }
        let resolver = bias.checked_add(symbol.value).ok_or(ElfError::Overflow)?;
        let value = context.resolve_ifunc(resolver)?;
        report.ifunc += 1;
        return Ok(value);
    }
    bias.checked_add(symbol.value).ok_or(ElfError::Overflow)
}

fn resolve_tls_symbol(
    linkage: &Linkage<'_>,
    relocation: &Relocation,
    context: &mut dyn RelocationContext,
) -> Result<Option<u64>, ElfError> {
    if relocation.symbol == 0 {
        return Ok(None);
    }
    let symbol = linkage.symbol(relocation.symbol as usize)?;
    if symbol.is_defined() {
        if symbol.kind() != STT_TLS {
            return Err(ElfError::BadRelocation("TLS 重定位指向非 TLS 符号"));
        }
        return Ok(Some(symbol.value));
    }
    match context.resolve_tls_offset(symbol.name) {
        Some(value) => Ok(Some(value)),
        None if symbol.binding() == STB_WEAK => Ok(Some(0)),
        None => Err(ElfError::UnresolvedSymbol(symbol.name.to_owned())),
    }
}

fn write_u64(mapped: &mut MappedImage, vaddr: u64, value: u64) -> Result<(), ElfError> {
    mapped.write(vaddr, &value.to_le_bytes())
}

fn write_u32(mapped: &mut MappedImage, vaddr: u64, value: u32) -> Result<(), ElfError> {
    mapped.write(vaddr, &value.to_le_bytes())
}
