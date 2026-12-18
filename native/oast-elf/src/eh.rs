//! C++ 异常表：LSDA、人格判定和落地。
//!
//! 不走宿主 libc++abi 的 `_Unwind_Context`，它认不得我们自己的镜像。
//! 这里按 Itanium ABI 直接解调用点表、动作链和类型表，自己做两阶段判定；
//! 类型比较交给回调，最后把寄存器切到 landing pad。

use crate::stack::{Registers, StackMemory};
use crate::unwind::{FrameRow, slice_from_vaddr};
use crate::{ElfError, ProgramHeader};

const DW_EH_PE_OMIT: u8 = 0xff;
const DW_EH_PE_PCREL: u8 = 0x10;
const DW_EH_PE_TEXTREL: u8 = 0x20;
const DW_EH_PE_DATAREL: u8 = 0x30;
const DW_EH_PE_FUNCREL: u8 = 0x40;
const DW_EH_PE_INDIRECT: u8 = 0x80;

const MAX_CALL_SITES: usize = 1_000_000;
const MAX_ACTIONS: usize = 256;
const MAX_TYPE_LIST: usize = 512;

/// 调用点表里的一条。范围是镜像里的虚拟地址，不含装载偏移。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSite {
    pub start: u64,
    pub end: u64,
    /// landing pad 的镜像内地址；0 表示这里没东西接。
    pub landing_pad: Option<u64>,
    /// 动作表里的字节偏移，0 基；没有动作链就是 `None`。
    pub action: Option<usize>,
}

/// 动作链上的一项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Cleanup,
    Catch { index: usize },
    ExceptionSpec { offset: i64 },
}

/// 类型表的位置和解码方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TypeTable {
    encoding: u8,
    base_vaddr: u64,
    entry_size: u64,
}

/// 一个函数的语言相关数据区。借用镜像字节，不拷贝。
#[derive(Debug, Clone)]
pub struct Lsda<'a> {
    lp_start: u64,
    func_start: u64,
    sites: Vec<CallSite>,
    action_bytes: &'a [u8],
    type_table: Option<TypeTable>,
    tail: &'a [u8],
    tail_vaddr: u64,
}

struct DecodeBases {
    text_base: u64,
    func_base: Option<u64>,
}

/// 给类型表解指针用的运行期信息。
pub struct TypeContext<'a> {
    pub bias: u64,
    /// 文本段运行期首址，等于 `bias + UnwindTable::text_base()`。
    pub text_base: u64,
    /// `datarel` 的运行期基址；没有就用不了这种编码。
    pub data_base: Option<u64>,
    pub memory: &'a dyn StackMemory,
}

/// 正在抛的异常。两个地址都是运行期地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrownException {
    pub pointer: u64,
    pub type_info: u64,
}

/// 判断 catch 子句的类型能不能接住抛出来的异常。运行时接 RTTI。
pub trait TypeMatcher {
    fn matches(&mut self, catch_type: u64, thrown: &ThrownException) -> bool;
}

/// 选中的落地信息。`address` 是镜像内虚拟地址，跳之前要加装载偏移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandingPad {
    pub address: u64,
    pub selector: i64,
}

impl LandingPad {
    pub fn runtime_address(&self, bias: u64) -> Result<u64, ElfError> {
        bias.checked_add(self.address).ok_or(ElfError::Overflow)
    }
}

/// 解 LSDA 头、调用点表和类型表位置。
pub(crate) fn parse_lsda<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    lsda_vaddr: u64,
    text_base: u64,
    row: &FrameRow,
) -> Result<Option<Lsda<'a>>, ElfError> {
    if row.lsda != Some(lsda_vaddr) {
        return Err(ElfError::BadUnwind("LSDA 地址和 FDE 对不上"));
    }
    let tail = slice_from_vaddr(bytes, phdrs, lsda_vaddr)?;
    let bases = DecodeBases {
        text_base,
        func_base: Some(row.initial_location),
    };
    let mut pos = 0usize;

    let lpstart_encoding = take_u8(tail, &mut pos)?;
    let lp_start = if lpstart_encoding == DW_EH_PE_OMIT {
        row.initial_location
    } else {
        match decode_slice_pointer(tail, &mut pos, lpstart_encoding, lsda_vaddr, &bases)? {
            Some((value, false)) => value,
            Some((_, true)) => return Err(ElfError::BadUnwind("LPStart 不能间接")),
            None => return Err(ElfError::BadUnwind("缺 LPStart")),
        }
    };

    let ttype_encoding = take_u8(tail, &mut pos)?;
    let type_table_start = if ttype_encoding == DW_EH_PE_OMIT {
        None
    } else {
        let offset = read_uleb(tail, &mut pos)?;
        let after_uleb_vaddr = lsda_vaddr
            .checked_add(u64::try_from(pos).map_err(|_| ElfError::Overflow)?)
            .ok_or(ElfError::Overflow)?;
        let base_vaddr = after_uleb_vaddr
            .checked_add(offset)
            .ok_or(ElfError::Overflow)?;
        some_type_table(ttype_encoding, base_vaddr)?
    };

    let call_site_encoding = take_u8(tail, &mut pos)?;
    if call_site_encoding == DW_EH_PE_OMIT || call_site_encoding & 0x70 != 0 {
        return Err(ElfError::BadUnwind("调用点编码不对"));
    }
    let site_len = usize::try_from(read_uleb(tail, &mut pos)?)
        .map_err(|_| ElfError::BadUnwind("调用点表太长"))?;
    let site_start = pos;
    let site_end = site_start.checked_add(site_len).ok_or(ElfError::Overflow)?;
    let action_start = site_end;
    if site_end > tail.len() {
        return Err(ElfError::BadUnwind("调用点表越界"));
    }

    let (type_table, action_end) = match type_table_start {
        Some(table) => {
            let base_rel = table
                .base_vaddr
                .checked_sub(lsda_vaddr)
                .ok_or(ElfError::BadUnwind("类型表在 LSDA 前面"))?;
            let base_rel = usize::try_from(base_rel).map_err(|_| ElfError::Overflow)?;
            if base_rel < action_start || base_rel > tail.len() {
                return Err(ElfError::BadUnwind("类型表压到动作表上"));
            }
            (Some(table), base_rel)
        }
        None => (None, tail.len()),
    };
    let action_bytes = tail
        .get(action_start..action_end)
        .ok_or(ElfError::BadUnwind("动作表越界"))?;

    let mut sites = Vec::new();
    let mut p = site_start;
    let mut previous_end = None;
    while p < site_end {
        let start_offset = read_call_site_value(tail, &mut p, call_site_encoding)?;
        let length = read_call_site_value(tail, &mut p, call_site_encoding)?;
        let pad_offset = read_call_site_value(tail, &mut p, call_site_encoding)?;
        let action_raw = read_uleb(tail, &mut p)?;
        if p > site_end {
            return Err(ElfError::BadUnwind("调用点条目跨过表尾"));
        }
        let start = row
            .initial_location
            .checked_add(start_offset)
            .ok_or(ElfError::Overflow)?;
        let end = start.checked_add(length).ok_or(ElfError::Overflow)?;
        if let Some(prev_end) = previous_end
            && start < prev_end
        {
            return Err(ElfError::BadUnwind("调用点重叠或没排序"));
        }
        previous_end = Some(end);
        let landing_pad = if pad_offset == 0 {
            None
        } else {
            Some(lp_start.checked_add(pad_offset).ok_or(ElfError::Overflow)?)
        };
        let action = if action_raw == 0 {
            None
        } else {
            let offset =
                usize::try_from(action_raw - 1).map_err(|_| ElfError::BadUnwind("动作偏移太大"))?;
            if offset >= action_bytes.len() {
                return Err(ElfError::BadUnwind("动作偏移越界"));
            }
            Some(offset)
        };
        if sites.len() >= MAX_CALL_SITES {
            return Err(ElfError::BadUnwind("调用点太多"));
        }
        sites.push(CallSite {
            start,
            end,
            landing_pad,
            action,
        });
    }
    if p != site_end {
        return Err(ElfError::BadUnwind("调用点表尾不齐"));
    }

    Ok(Some(Lsda {
        lp_start,
        func_start: row.initial_location,
        sites,
        action_bytes,
        type_table,
        tail,
        tail_vaddr: lsda_vaddr,
    }))
}

fn some_type_table(encoding: u8, base_vaddr: u64) -> Result<Option<TypeTable>, ElfError> {
    match encoding & 0x70 {
        0x00 | DW_EH_PE_PCREL | DW_EH_PE_TEXTREL | DW_EH_PE_DATAREL | DW_EH_PE_FUNCREL => {}
        _ => return Err(ElfError::BadUnwind("类型表编码应用方式")),
    }
    let format = encoding & 0x0f;
    let entry_size = match format {
        0x00 | 0x04 | 0x0c => 8,
        0x02 | 0x0a => 2,
        0x03 | 0x0b => 4,
        _ => return Err(ElfError::UnsupportedUnwind("类型表用了变长编码")),
    };
    Ok(Some(TypeTable {
        encoding,
        base_vaddr,
        entry_size,
    }))
}

fn read_call_site_value(slice: &[u8], pos: &mut usize, encoding: u8) -> Result<u64, ElfError> {
    match encoding & 0x0f {
        0x00 | 0x04 => take_u64(slice, pos),
        0x01 => read_uleb(slice, pos),
        0x02 => Ok(u64::from(take_u16(slice, pos)?)),
        0x03 => Ok(u64::from(take_u32(slice, pos)?)),
        0x09 => signed_value(read_sleb(slice, pos)?),
        0x0a => signed_value(i64::from(take_u16(slice, pos)? as i16)),
        0x0b => signed_value(i64::from(take_u32(slice, pos)? as i32)),
        0x0c => signed_value(read_sleb_u64(slice, pos)?),
        _ => Err(ElfError::BadUnwind("调用点取值方式不对")),
    }
}

fn signed_value(value: i64) -> Result<u64, ElfError> {
    u64::try_from(value).map_err(|_| ElfError::BadUnwind("调用点偏移是负数"))
}

fn read_sleb_u64(slice: &[u8], pos: &mut usize) -> Result<i64, ElfError> {
    let end = pos.checked_add(8).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("展开数据截断"))?;
    *pos = end;
    Ok(i64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("调用点数据"))?,
    ))
}

fn decode_slice_pointer(
    slice: &[u8],
    pos: &mut usize,
    encoding: u8,
    slice_vaddr: u64,
    bases: &DecodeBases,
) -> Result<Option<(u64, bool)>, ElfError> {
    let format = encoding & 0x0f;
    if format == 0x0f {
        return Ok(None);
    }
    let start = *pos;
    let raw = match format {
        0x00 | 0x04 => take_u64(slice, pos)?,
        0x01 => read_uleb(slice, pos)?,
        0x02 => u64::from(take_u16(slice, pos)?),
        0x03 => u64::from(take_u32(slice, pos)?),
        0x09 => read_sleb(slice, pos)? as u64,
        0x0a => i64::from(take_u16(slice, pos)? as i16) as u64,
        0x0b => i64::from(take_u32(slice, pos)? as i32) as u64,
        0x0c => read_sleb_u64(slice, pos)? as u64,
        _ => return Err(ElfError::BadUnwind("LSDA 指针编码格式")),
    };
    let field_vaddr = slice_vaddr
        .checked_add(u64::try_from(start).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    let value = if raw == 0 {
        0
    } else {
        match encoding & 0x70 {
            0x00 => raw,
            DW_EH_PE_PCREL => field_vaddr.wrapping_add(raw),
            DW_EH_PE_TEXTREL => bases.text_base.wrapping_add(raw),
            DW_EH_PE_DATAREL => return Err(ElfError::BadUnwind("LSDA 头没有数据基址")),
            DW_EH_PE_FUNCREL => bases
                .func_base
                .ok_or(ElfError::BadUnwind("funcrel 没有函数基址"))?
                .wrapping_add(raw),
            _ => return Err(ElfError::BadUnwind("LSDA 指针应用方式")),
        }
    };
    let indirect = value != 0 && encoding & DW_EH_PE_INDIRECT != 0;
    Ok(Some((value, indirect)))
}

impl<'a> Lsda<'a> {
    #[must_use]
    pub fn lp_start(&self) -> u64 {
        self.lp_start
    }

    #[must_use]
    pub fn sites(&self) -> &[CallSite] {
        &self.sites
    }

    #[must_use]
    pub fn type_encoding(&self) -> Option<u8> {
        self.type_table.map(|table| table.encoding)
    }

    /// 找 pc 落在哪条调用点里。pc 是镜像内虚拟地址。
    #[must_use]
    pub fn find_site(&self, pc: u64) -> Option<&CallSite> {
        self.sites
            .iter()
            .find(|site| pc >= site.start && pc < site.end)
    }

    /// 解调用点关联的整条动作链，顺序就是源码里的 catch 顺序。
    pub fn action_chain(&self, offset: usize) -> Result<Vec<Action>, ElfError> {
        if offset >= self.action_bytes.len() {
            return Err(ElfError::BadUnwind("动作偏移越界"));
        }
        let mut actions = Vec::new();
        let mut seen: Vec<usize> = Vec::new();
        let mut current = offset;
        loop {
            if actions.len() >= MAX_ACTIONS {
                return Err(ElfError::BadUnwind("动作链太长"));
            }
            if seen.contains(&current) {
                return Err(ElfError::BadUnwind("动作链打转"));
            }
            seen.push(current);
            let mut cursor = current;
            let filter = read_sleb(self.action_bytes, &mut cursor)?;
            let next_field = cursor;
            let next_offset = read_sleb(self.action_bytes, &mut cursor)?;
            let action = match filter {
                0 => Action::Cleanup,
                value if value > 0 => Action::Catch {
                    index: usize::try_from(value)
                        .map_err(|_| ElfError::BadUnwind("类型索引太大"))?,
                },
                value => Action::ExceptionSpec { offset: value },
            };
            actions.push(action);
            if next_offset == 0 {
                return Ok(actions);
            }
            let target = i128::try_from(next_field)
                .ok()
                .and_then(|field| field.checked_add(i128::from(next_offset)))
                .ok_or(ElfError::Overflow)?;
            if target < 0 || target >= self.action_bytes.len() as i128 {
                return Err(ElfError::BadUnwind("下一条动作越界"));
            }
            current = usize::try_from(target).map_err(|_| ElfError::BadUnwind("动作偏移不对"))?;
        }
    }

    /// 按 1 基索引拿 catch 类型的 `type_info*`。返回 0 表示 `catch(...)`。
    pub fn type_pointer(&self, index: usize, types: &TypeContext<'_>) -> Result<u64, ElfError> {
        if index == 0 {
            return Err(ElfError::BadUnwind("类型索引从 1 开始"));
        }
        let table = self.type_table.ok_or(ElfError::BadUnwind("没有类型表"))?;
        let index = u64::try_from(index).map_err(|_| ElfError::BadUnwind("类型索引太大"))?;
        let delta = index
            .checked_mul(table.entry_size)
            .ok_or(ElfError::Overflow)?;
        let field_vaddr = table
            .base_vaddr
            .checked_sub(delta)
            .ok_or(ElfError::BadUnwind("类型表索引越界"))?;
        let size = usize::try_from(table.entry_size).map_err(|_| ElfError::Overflow)?;
        let field_rel = field_vaddr
            .checked_sub(self.tail_vaddr)
            .ok_or(ElfError::BadUnwind("类型表条目在 LSDA 前面"))?;
        let field_rel = usize::try_from(field_rel).map_err(|_| ElfError::Overflow)?;
        if field_rel
            .checked_add(size)
            .is_none_or(|end| end > self.tail.len())
        {
            return Err(ElfError::BadUnwind("类型表条目越界"));
        }
        let field_runtime = types
            .bias
            .checked_add(field_vaddr)
            .ok_or(ElfError::Overflow)?;
        let format = table.encoding & 0x0f;
        let mut buf = [0u8; 8];
        if !types.memory.read_memory(field_runtime, &mut buf[..size]) {
            return Err(ElfError::BadUnwind("读类型表失败"));
        }
        let raw = match format {
            0x00 | 0x04 => u64::from_le_bytes(buf),
            0x0c => i64::from_le_bytes(buf) as u64,
            0x02 => u64::from(u16::from_le_bytes([buf[0], buf[1]])),
            0x0a => i64::from(i16::from_le_bytes([buf[0], buf[1]])) as u64,
            0x03 => u64::from(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])),
            0x0b => i64::from(i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])) as u64,
            _ => return Err(ElfError::UnsupportedUnwind("类型表编码格式")),
        };
        if raw == 0 {
            return Ok(0);
        }
        let func_base = types
            .bias
            .checked_add(self.func_start)
            .ok_or(ElfError::Overflow)?;
        let value = match table.encoding & 0x70 {
            0x00 => raw,
            DW_EH_PE_PCREL => field_runtime.wrapping_add(raw),
            DW_EH_PE_TEXTREL => types.text_base.wrapping_add(raw),
            DW_EH_PE_DATAREL => types
                .data_base
                .ok_or(ElfError::BadUnwind("datarel 没有基址"))?
                .wrapping_add(raw),
            DW_EH_PE_FUNCREL => func_base.wrapping_add(raw),
            _ => return Err(ElfError::BadUnwind("类型表指针应用方式")),
        };
        if value == 0 {
            return Ok(0);
        }
        if table.encoding & DW_EH_PE_INDIRECT == 0 {
            return Ok(value);
        }
        let mut pointer = [0u8; 8];
        if !types.memory.read_memory(value, &mut pointer) {
            return Err(ElfError::BadUnwind("读间接类型指针失败"));
        }
        Ok(u64::from_le_bytes(pointer))
    }

    /// 异常规格列表：列表里有一个能接住，这个规格就不算接住。
    fn exception_spec_catches(
        &self,
        filter: i64,
        thrown: &ThrownException,
        matcher: &mut dyn TypeMatcher,
        types: &TypeContext<'_>,
    ) -> Result<bool, ElfError> {
        let table = self
            .type_table
            .ok_or(ElfError::BadUnwind("异常规格没有类型表"))?;
        let distance = filter
            .checked_neg()
            .and_then(|value| value.checked_sub(1))
            .ok_or(ElfError::BadUnwind("异常规格偏移不对"))?;
        let distance =
            u64::try_from(distance).map_err(|_| ElfError::BadUnwind("异常规格偏移不对"))?;
        let list_vaddr = table
            .base_vaddr
            .checked_add(distance)
            .ok_or(ElfError::Overflow)?;
        let list_offset = usize::try_from(
            list_vaddr
                .checked_sub(self.tail_vaddr)
                .ok_or(ElfError::BadUnwind("异常规格在 LSDA 前面"))?,
        )
        .map_err(|_| ElfError::Overflow)?;
        let slice = self
            .tail
            .get(list_offset..)
            .ok_or(ElfError::BadUnwind("异常规格列表越界"))?;
        let mut pos = 0usize;
        let mut count = 0usize;
        loop {
            count += 1;
            if count > MAX_TYPE_LIST {
                return Err(ElfError::BadUnwind("异常规格列表太长"));
            }
            let index = read_uleb(slice, &mut pos)?;
            if index == 0 {
                return Ok(true);
            }
            let index =
                usize::try_from(index).map_err(|_| ElfError::BadUnwind("异常规格类型索引太大"))?;
            let pointer = self.type_pointer(index, types)?;
            if pointer == 0 || matcher.matches(pointer, thrown) {
                return Ok(false);
            }
        }
    }
}

/// 一帧在某个 pc 上的人格判定入口。pc 是镜像内虚拟地址。
pub struct Personality<'a, 'data> {
    lsda: &'a Lsda<'data>,
    pc: u64,
}

impl<'a, 'data> Personality<'a, 'data> {
    #[must_use]
    pub fn new(lsda: &'a Lsda<'data>, pc: u64) -> Self {
        Self { lsda, pc }
    }

    /// 第一阶段和清理帧的查找：只找 catch 或异常规格，不碰 cleanup。
    pub fn search(
        &self,
        thrown: &ThrownException,
        matcher: &mut dyn TypeMatcher,
        types: &TypeContext<'_>,
    ) -> Result<Option<LandingPad>, ElfError> {
        let Some(site) = self.lsda.find_site(self.pc) else {
            return Ok(None);
        };
        let Some(landing_pad) = site.landing_pad else {
            return Ok(None);
        };
        let Some(action_offset) = site.action else {
            return Ok(None);
        };
        for action in self.lsda.action_chain(action_offset)? {
            match action {
                Action::Cleanup => {}
                Action::Catch { index } => {
                    let catch_type = self.lsda.type_pointer(index, types)?;
                    if catch_type == 0 || matcher.matches(catch_type, thrown) {
                        return Ok(Some(LandingPad {
                            address: landing_pad,
                            selector: i64::try_from(index)
                                .map_err(|_| ElfError::BadUnwind("类型索引太大"))?,
                        }));
                    }
                }
                Action::ExceptionSpec { offset } => {
                    if self
                        .lsda
                        .exception_spec_catches(offset, thrown, matcher, types)?
                    {
                        return Ok(Some(LandingPad {
                            address: landing_pad,
                            selector: offset,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// 清理阶段：找这帧有没有 cleanup。有就返回，选择器固定 0。
    pub fn cleanup(&self) -> Result<Option<LandingPad>, ElfError> {
        let Some(site) = self.lsda.find_site(self.pc) else {
            return Ok(None);
        };
        let Some(landing_pad) = site.landing_pad else {
            return Ok(None);
        };
        let Some(action_offset) = site.action else {
            return Ok(Some(LandingPad {
                address: landing_pad,
                selector: 0,
            }));
        };
        for action in self.lsda.action_chain(action_offset)? {
            if action == Action::Cleanup {
                return Ok(Some(LandingPad {
                    address: landing_pad,
                    selector: 0,
                }));
            }
        }
        Ok(None)
    }
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<JumpContext>() == 264);
    assert!(offset_of!(JumpContext, x) == 0);
    assert!(offset_of!(JumpContext, sp) == 248);
    assert!(offset_of!(JumpContext, pc) == 256);
};

/// 切进 landing pad 前摆好的寄存器布局。布局和裸汇编里的偏移绑死，别动字段顺序。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JumpContext {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
}

impl JumpContext {
    /// 摆好 `x0 = exception`、`x1 = selector`，其余按当前帧恢复。
    pub fn new(
        registers: &Registers,
        runtime_pad: u64,
        exception: u64,
        selector: i64,
    ) -> Result<Self, ElfError> {
        if runtime_pad == 0 || runtime_pad & 3 != 0 {
            return Err(ElfError::BadUnwind("landing pad 地址没对齐"));
        }
        let mut x = registers.x;
        x[0] = exception;
        x[1] = selector as u64;
        Ok(Self {
            x,
            sp: registers.sp,
            pc: runtime_pad,
        })
    }
}

/// 把当前帧交给 landing pad。成功的话永远不返回。
///
/// 安全性由调用方保证：`registers` 必须是当前帧在调用点的上下文，
/// `runtime_pad` 必须落在仍在运行的可执行段里，且满足 Itanium ABI 的落点约定。
pub fn enter_landing_pad(
    registers: &Registers,
    runtime_pad: u64,
    exception: u64,
    selector: i64,
) -> Result<core::convert::Infallible, ElfError> {
    let context = JumpContext::new(registers, runtime_pad, exception, selector)?;
    #[cfg(target_arch = "aarch64")]
    {
        // 安全性：上下文已校验，调用方按 ABI 备好落点和异常对象；此函数不返回。
        unsafe { resume_context(&context) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = context;
        Err(ElfError::UnsupportedUnwind(
            "只有 AArch64 能切进 landing pad",
        ))
    }
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn resume_context(_context: *const JumpContext) -> ! {
    core::arch::naked_asm!(
        "ldr x19, [x0, #152]",
        "ldr x20, [x0, #160]",
        "ldr x21, [x0, #168]",
        "ldr x22, [x0, #176]",
        "ldr x23, [x0, #184]",
        "ldr x24, [x0, #192]",
        "ldr x25, [x0, #200]",
        "ldr x26, [x0, #208]",
        "ldr x27, [x0, #216]",
        "ldr x28, [x0, #224]",
        "ldr x29, [x0, #232]",
        "ldr x30, [x0, #240]",
        "ldr x16, [x0, #248]",
        "ldr x17, [x0, #256]",
        "ldr x1, [x0, #8]",
        "ldr x0, [x0, #0]",
        "mov sp, x16",
        "br x17",
    );
}

fn take_u8(slice: &[u8], pos: &mut usize) -> Result<u8, ElfError> {
    let value = *slice.get(*pos).ok_or(ElfError::BadUnwind("LSDA 截断"))?;
    *pos += 1;
    Ok(value)
}

fn take_u16(slice: &[u8], pos: &mut usize) -> Result<u16, ElfError> {
    let end = pos.checked_add(2).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("LSDA 截断"))?;
    *pos = end;
    Ok(u16::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("LSDA 数据"))?,
    ))
}

fn take_u32(slice: &[u8], pos: &mut usize) -> Result<u32, ElfError> {
    let end = pos.checked_add(4).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("LSDA 截断"))?;
    *pos = end;
    Ok(u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("LSDA 数据"))?,
    ))
}

fn take_u64(slice: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    let end = pos.checked_add(8).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("LSDA 截断"))?;
    *pos = end;
    Ok(u64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("LSDA 数据"))?,
    ))
}

fn read_uleb(slice: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = take_u8(slice, pos)?;
        let low = u64::from(byte & 0x7f);
        if shift == 63 {
            if byte & 0x80 != 0 || low > 1 {
                return Err(ElfError::BadUnwind("ULEB 溢出"));
            }
            return Ok(result | (low << 63));
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ElfError::BadUnwind("ULEB 太长"))
}

fn read_sleb(slice: &[u8], pos: &mut usize) -> Result<i64, ElfError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = take_u8(slice, pos)?;
        let low = u64::from(byte & 0x7f);
        if shift == 63 {
            if byte & 0x80 != 0 || (low != 0 && low != 0x7f) {
                return Err(ElfError::BadUnwind("SLEB 溢出"));
            }
            result |= (low & 1) << 63;
            return Ok(result as i64);
        }
        result |= low << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if byte & 0x40 != 0 {
                result |= u64::MAX << shift;
            }
            return Ok(result as i64);
        }
    }
    Err(ElfError::BadUnwind("SLEB 太长"))
}
