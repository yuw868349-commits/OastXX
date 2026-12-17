//! AArch64 静态重定位写入。
//!
//! 符号从镜像自己的动态符号表里取，未定义的交给外部解析器。
//! ifunc 分两步走：普通重定位先全部落完，再统一调解析函数，免得某个库的
//! 解析函数踩到还没重定位的 GOT。TLS 和跨镜像读也走回调，这里只把值写对位置。

use std::collections::HashMap;

use crate::{ElfError, ElfImage, Linkage, MappedImage, PF_X, RelocKind, Relocation, Symbol};

const SHN_ABS: u16 = 0xfff1;
const STB_WEAK: u8 = 2;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const MAX_COPY_BYTES: u64 = 64 * 1024 * 1024;

/// 一次符号解析的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolValue {
    /// 已经能直接用的地址。
    Address(u64),
    /// 解析函数地址；要等所有普通重定位落完再调。
    Ifunc(u64),
}

/// 重定位需要外援的地方：外部符号、ifunc、TLS 和跨镜像读。
pub trait RelocationContext {
    /// 找未定义符号的运行期地址。找不到返回 `None`。
    fn resolve_symbol(&self, name: &str) -> Option<u64>;

    /// 分阶段解析用。默认直接走 `resolve_symbol`。
    fn resolve_symbol_staged(&self, name: &str) -> Result<Option<SymbolValue>, ElfError> {
        Ok(self.resolve_symbol(name).map(SymbolValue::Address))
    }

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

    /// 定义在本镜像里的符号，也可能被更靠前的镜像抢走。
    ///
    /// `binding` 是 ELF 的绑定值，`visibility` 是 `st_other & 3`。
    /// 只有默认可见性的全局/弱符号才会被抢；默认不抢。
    fn preempt_symbol(&mut self, _name: &str, _binding: u8, _visibility: u8) -> Option<u64> {
        None
    }

    /// 分阶段抢占。默认包一层 `preempt_symbol`。
    fn preempt_symbol_staged(
        &mut self,
        name: &str,
        binding: u8,
        visibility: u8,
    ) -> Option<SymbolValue> {
        self.preempt_symbol(name, binding, visibility)
            .map(SymbolValue::Address)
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

pub(crate) struct PendingRelocation {
    relocation: Relocation,
    resolver: u64,
    copy_size: u64,
}

#[derive(Debug, Clone, Copy)]
enum StagedSymbol {
    Value(u64),
    Defer(u64),
}

impl MappedImage {
    /// 把镜像里的重定位全部写进映射。必须在 `protect` 之前调用。
    pub fn relocate(
        &mut self,
        image: &ElfImage<'_>,
        context: &mut dyn RelocationContext,
    ) -> Result<RelocateReport, ElfError> {
        let (mut report, pending) = self.relocate_prepare(image, context)?;
        if !pending.is_empty() {
            if let Err(err) = self.make_executable(true) {
                let _ = self.restore_initial_permissions();
                return Err(err);
            }
            // 解析器要跑镜像里的代码，先把代码页放开；普通重定位已经落完。
            let applied = self.relocate_pending(&pending, context);
            let restored = self.restore_initial_permissions();
            match applied {
                Ok(extra) => {
                    report.applied += extra.applied;
                    report.ifunc += extra.ifunc;
                    report.tls += extra.tls;
                }
                Err(err) => {
                    let _ = restored;
                    return Err(err);
                }
            }
            restored?;
        }
        Ok(report)
    }

    /// 只落普通重定位，把 ifunc 攒起来交给 `relocate_pending`。
    pub(crate) fn relocate_prepare(
        &mut self,
        image: &ElfImage<'_>,
        context: &mut dyn RelocationContext,
    ) -> Result<(RelocateReport, Vec<PendingRelocation>), ElfError> {
        if self.is_protected() {
            return Err(ElfError::BadLayout("镜像已经收过权限"));
        }
        let plan = image.plan(self.page_size())?;
        if !self.matches_plan(&plan) {
            return Err(ElfError::BadLayout("镜像和映射布局对不上"));
        }
        let linkage = image.linkage()?;
        let mut report = RelocateReport::default();
        let mut pending = Vec::new();
        let mut cache = HashMap::new();

        for relocation in &linkage.relocations {
            match relocation.kind {
                RelocKind::Relative => {
                    let value = self.bias().wrapping_add(relocation.addend as u64);
                    write_u64(self, relocation.offset, value)?;
                    report.applied += 1;
                }
                RelocKind::IRelative => {
                    let resolver_vaddr = u64::try_from(relocation.addend)
                        .map_err(|_| ElfError::BadRelocation("ifunc 解析器地址"))?;
                    let seg = self
                        .segment_for(resolver_vaddr, 1)
                        .map_err(|_| ElfError::BadRelocation("ifunc 解析器不在段里"))?;
                    if seg.flags() & PF_X == 0 {
                        return Err(ElfError::BadRelocation("ifunc 解析器段不可执行"));
                    }
                    let resolver = self
                        .bias()
                        .checked_add(resolver_vaddr)
                        .ok_or(ElfError::Overflow)?;
                    pending.push(PendingRelocation {
                        relocation: *relocation,
                        resolver,
                        copy_size: 0,
                    });
                }
                RelocKind::TlsDtpMod64 | RelocKind::TlsDtpOff64 | RelocKind::TlsTpOff64 => {
                    let symbol_value = resolve_tls_symbol(&linkage, relocation, context)?;
                    let value = context.resolve_tls(relocation, symbol_value)?;
                    write_u64(self, relocation.offset, value)?;
                    report.tls += 1;
                    report.applied += 1;
                }
                RelocKind::TlsDesc => {
                    let symbol_value = resolve_tls_symbol(&linkage, relocation, context)?;
                    let (resolver, argument) =
                        context.resolve_tls_desc(relocation, symbol_value)?;
                    let second = relocation.offset.checked_add(8).ok_or(ElfError::Overflow)?;
                    write_u64(self, relocation.offset, resolver)?;
                    write_u64(self, second, argument)?;
                    report.tls += 1;
                    report.applied += 1;
                }
                RelocKind::Unknown(raw) => return Err(ElfError::UnsupportedRelocation(raw)),
                _ => {
                    let staged = resolve_symbol_staged(
                        self,
                        &linkage,
                        relocation.symbol,
                        context,
                        &mut cache,
                    )?;
                    match staged {
                        StagedSymbol::Value(value) => {
                            let copy_size = if relocation.kind == RelocKind::Copy {
                                linkage.symbol(relocation.symbol as usize)?.size
                            } else {
                                0
                            };
                            apply_resolved(self, relocation, value, copy_size, context)?;
                            report.applied += 1;
                        }
                        StagedSymbol::Defer(resolver) => {
                            let copy_size = if relocation.kind == RelocKind::Copy {
                                linkage.symbol(relocation.symbol as usize)?.size
                            } else {
                                0
                            };
                            pending.push(PendingRelocation {
                                relocation: *relocation,
                                resolver,
                                copy_size,
                            });
                        }
                    }
                }
            }
        }

        Ok((report, pending))
    }

    /// 调完攒下的 ifunc 解析函数，把结果写回去。
    pub(crate) fn relocate_pending(
        &mut self,
        pending: &[PendingRelocation],
        context: &mut dyn RelocationContext,
    ) -> Result<RelocateReport, ElfError> {
        if self.is_protected() {
            return Err(ElfError::BadLayout("镜像已经收过权限"));
        }
        let mut report = RelocateReport::default();
        let mut cache = HashMap::new();
        for item in pending {
            let target = match cache.get(&item.resolver) {
                Some(&value) => value,
                None => {
                    let value = context.resolve_ifunc(item.resolver)?;
                    cache.insert(item.resolver, value);
                    report.ifunc += 1;
                    value
                }
            };
            apply_pending(self, item, target, context)?;
            report.applied += 1;
        }
        Ok(report)
    }
}

fn resolve_symbol_staged(
    mapped: &MappedImage,
    linkage: &Linkage<'_>,
    symbol_index: u32,
    context: &mut dyn RelocationContext,
    cache: &mut HashMap<u32, StagedSymbol>,
) -> Result<StagedSymbol, ElfError> {
    if symbol_index == 0 {
        return Err(ElfError::BadRelocation("重定位缺符号"));
    }
    if let Some(&value) = cache.get(&symbol_index) {
        return Ok(value);
    }
    let symbol = linkage.symbol(symbol_index as usize)?;
    let staged = resolve_one_symbol(mapped, symbol, context)?;
    cache.insert(symbol_index, staged);
    Ok(staged)
}

fn resolve_one_symbol(
    mapped: &MappedImage,
    symbol: Symbol<'_>,
    context: &mut dyn RelocationContext,
) -> Result<StagedSymbol, ElfError> {
    if symbol.is_defined() {
        if symbol.kind() == STT_TLS {
            return Err(ElfError::BadRelocation("普通重定位指向 TLS 符号"));
        }
        if symbol.shndx == SHN_ABS {
            return Ok(StagedSymbol::Value(symbol.value));
        }
        if let Some(value) =
            context.preempt_symbol_staged(symbol.name, symbol.binding(), symbol.other & 0x3)
        {
            return Ok(match value {
                SymbolValue::Address(address) => StagedSymbol::Value(address),
                SymbolValue::Ifunc(resolver) => StagedSymbol::Defer(resolver),
            });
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
            return Ok(StagedSymbol::Defer(resolver));
        }
        return Ok(StagedSymbol::Value(
            bias.checked_add(symbol.value).ok_or(ElfError::Overflow)?,
        ));
    }

    match context.resolve_symbol_staged(symbol.name)? {
        Some(SymbolValue::Address(value)) => Ok(StagedSymbol::Value(value)),
        Some(SymbolValue::Ifunc(resolver)) => Ok(StagedSymbol::Defer(resolver)),
        None if symbol.binding() == STB_WEAK => Ok(StagedSymbol::Value(0)),
        None => Err(ElfError::UnresolvedSymbol(symbol.name.to_owned())),
    }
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

fn apply_resolved(
    mapped: &mut MappedImage,
    relocation: &Relocation,
    symbol_value: u64,
    copy_size: u64,
    context: &mut dyn RelocationContext,
) -> Result<(), ElfError> {
    match relocation.kind {
        RelocKind::Abs64 | RelocKind::GlobDat => {
            let value = symbol_value.wrapping_add(relocation.addend as u64);
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::Abs32 => {
            let value = symbol_value.wrapping_add(relocation.addend as u64);
            if value > u64::from(u32::MAX) {
                return Err(ElfError::BadRelocation("ABS32 溢出"));
            }
            write_u32(mapped, relocation.offset, value as u32)
        }
        RelocKind::JumpSlot => write_u64(mapped, relocation.offset, symbol_value),
        RelocKind::Copy => apply_copy(mapped, relocation, symbol_value, copy_size, context),
        _ => Err(ElfError::BadRelocation("符号重定位类型不对")),
    }
}

fn apply_pending(
    mapped: &mut MappedImage,
    pending: &PendingRelocation,
    target: u64,
    context: &mut dyn RelocationContext,
) -> Result<(), ElfError> {
    let relocation = &pending.relocation;
    match relocation.kind {
        RelocKind::IRelative => write_u64(mapped, relocation.offset, target),
        RelocKind::Abs64 | RelocKind::GlobDat => {
            let value = target.wrapping_add(relocation.addend as u64);
            write_u64(mapped, relocation.offset, value)
        }
        RelocKind::Abs32 => {
            let value = target.wrapping_add(relocation.addend as u64);
            if value > u64::from(u32::MAX) {
                return Err(ElfError::BadRelocation("ABS32 溢出"));
            }
            write_u32(mapped, relocation.offset, value as u32)
        }
        RelocKind::JumpSlot => write_u64(mapped, relocation.offset, target),
        RelocKind::Copy => apply_copy(mapped, relocation, target, pending.copy_size, context),
        _ => Err(ElfError::BadRelocation("ifunc 重定位类型不对")),
    }
}

fn apply_copy(
    mapped: &mut MappedImage,
    relocation: &Relocation,
    address: u64,
    size: u64,
    context: &mut dyn RelocationContext,
) -> Result<(), ElfError> {
    if size > MAX_COPY_BYTES {
        return Err(ElfError::BadRelocation("COPY 太大"));
    }
    let size = usize::try_from(size).map_err(|_| ElfError::Overflow)?;
    if size == 0 {
        return Ok(());
    }
    let local = address
        .checked_sub(mapped.bias())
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

fn write_u64(mapped: &mut MappedImage, vaddr: u64, value: u64) -> Result<(), ElfError> {
    mapped.write(vaddr, &value.to_le_bytes())
}

fn write_u32(mapped: &mut MappedImage, vaddr: u64, value: u32) -> Result<(), ElfError> {
    mapped.write(vaddr, &value.to_le_bytes())
}
