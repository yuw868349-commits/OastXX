//! `.eh_frame_hdr` 和 `.eh_frame`：AArch64 的展开信息。
//!
//! 解 CIE、FDE、CFI 指令，算出某个 pc 对应的 CFA 和寄存器规则。
//! DWARF 表达式只解释 CFI 里常见的栈机指令，够把规则算成真实地址。

use std::collections::BTreeMap;

use crate::{ElfError, ElfImage, PF_X, PT_GNU_EH_FRAME, ProgramHeader};

const MAX_FDES: usize = 2_000_000;
const MAX_CFI_DEPTH: usize = 16;
const MAX_EXPR_STEPS: usize = 1024;
const MAX_EXPR_STACK: usize = 64;
const MAX_CIE_REGISTER: u64 = u16::MAX as u64;

const DW_EH_PE_OMIT: u8 = 0x0f;
const DW_EH_PE_ABSPTR: u8 = 0x00;
const DW_EH_PE_PCREL: u8 = 0x10;
const DW_EH_PE_TEXTREL: u8 = 0x20;
const DW_EH_PE_DATAREL: u8 = 0x30;
const DW_EH_PE_FUNCREL: u8 = 0x40;
const DW_EH_PE_INDIRECT: u8 = 0x80;

const DW_CFA_NOP: u8 = 0x00;
const DW_CFA_SET_LOC: u8 = 0x01;
const DW_CFA_ADVANCE_LOC1: u8 = 0x02;
const DW_CFA_ADVANCE_LOC2: u8 = 0x03;
const DW_CFA_ADVANCE_LOC4: u8 = 0x04;
const DW_CFA_OFFSET_EXTENDED: u8 = 0x05;
const DW_CFA_RESTORE_EXTENDED: u8 = 0x06;
const DW_CFA_UNDEFINED: u8 = 0x07;
const DW_CFA_SAME_VALUE: u8 = 0x08;
const DW_CFA_REGISTER: u8 = 0x09;
const DW_CFA_REMEMBER_STATE: u8 = 0x0a;
const DW_CFA_RESTORE_STATE: u8 = 0x0b;
const DW_CFA_DEF_CFA: u8 = 0x0c;
const DW_CFA_DEF_CFA_REGISTER: u8 = 0x0d;
const DW_CFA_DEF_CFA_OFFSET: u8 = 0x0e;
const DW_CFA_DEF_CFA_EXPRESSION: u8 = 0x0f;
const DW_CFA_EXPRESSION: u8 = 0x10;
const DW_CFA_OFFSET_EXTENDED_SF: u8 = 0x11;
const DW_CFA_DEF_CFA_SF: u8 = 0x12;
const DW_CFA_DEF_CFA_OFFSET_SF: u8 = 0x13;
const DW_CFA_VAL_OFFSET: u8 = 0x14;
const DW_CFA_VAL_OFFSET_SF: u8 = 0x15;
const DW_CFA_VAL_EXPRESSION: u8 = 0x16;
const DW_CFA_AARCH64_NEGATE_RA_STATE: u8 = 0x2d;
const DW_CFA_GNU_ARGS_SIZE: u8 = 0x2e;
const DW_CFA_GNU_NEGATIVE_OFFSET_EXTENDED: u8 = 0x2f;

/// 计算 CFA 的规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfaRule {
    Undefined,
    RegisterOffset { register: u16, offset: i64 },
    Expression(Vec<u8>),
}

/// 某个寄存器在调用者里的保存规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterRule {
    SameValue,
    Offset(i64),
    ValOffset(i64),
    Register(u16),
    Expression { deref: bool, bytes: Vec<u8> },
}

/// 算规则时要用到的寄存器和内存。
pub trait UnwindContext {
    /// 读当前帧的寄存器，AArch64 里 31 是 SP，30 是 LR。
    fn register(&self, index: u16) -> Option<u64>;

    /// 从地址读一段字节到 `out`，读不到返回 `false`。
    fn read_memory(&self, address: u64, out: &mut [u8]) -> bool;
}

/// CIE 里记的人格函数位置。`indirect` 为真时那个地址放的是函数指针；
/// `func_relative` 为真时 `location` 是相对 FDE 起始地址的原始偏移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonalityRef {
    pub location: u64,
    pub indirect: bool,
    pub func_relative: bool,
}

/// 某个 pc 落在 FDE 里的那一行展开规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRow {
    pub initial_location: u64,
    pub address_range: u64,
    pub lsda: Option<u64>,
    pub personality: Option<PersonalityRef>,
    pub return_register: u16,
    pub ra_signed: bool,
    pub cfa: CfaRule,
    pub registers: BTreeMap<u16, RegisterRule>,
}

impl FrameRow {
    #[must_use]
    pub fn register_rule(&self, register: u16) -> Option<&RegisterRule> {
        self.registers.get(&register)
    }

    /// 算 CFA。规则没有定义时返回 `None`。
    pub fn cfa_address(&self, context: &dyn UnwindContext) -> Result<Option<u64>, ElfError> {
        match &self.cfa {
            CfaRule::Undefined => Ok(None),
            CfaRule::RegisterOffset { register, offset } => {
                let base = context
                    .register(*register)
                    .ok_or(ElfError::BadUnwind("CFA 寄存器没有值"))?;
                Ok(Some(base.wrapping_add(*offset as u64)))
            }
            CfaRule::Expression(bytes) => Ok(Some(eval_expression(bytes, context)?)),
        }
    }

    /// 算某个寄存器在上一帧里的值。规则没写返回 `None`。
    pub fn register_value(
        &self,
        register: u16,
        context: &dyn UnwindContext,
    ) -> Result<Option<u64>, ElfError> {
        let Some(rule) = self.registers.get(&register) else {
            return Ok(None);
        };
        match rule {
            RegisterRule::SameValue => {
                let value = context
                    .register(register)
                    .ok_or(ElfError::BadUnwind("寄存器没有值"))?;
                Ok(Some(value))
            }
            RegisterRule::Offset(offset) => {
                let cfa = self
                    .cfa_address(context)?
                    .ok_or(ElfError::BadUnwind("CFA 没有定义"))?;
                Ok(Some(read_memory_u64(
                    context,
                    cfa.wrapping_add(*offset as u64),
                )?))
            }
            RegisterRule::ValOffset(offset) => {
                let cfa = self
                    .cfa_address(context)?
                    .ok_or(ElfError::BadUnwind("CFA 没有定义"))?;
                Ok(Some(cfa.wrapping_add(*offset as u64)))
            }
            RegisterRule::Register(other) => {
                let value = context
                    .register(*other)
                    .ok_or(ElfError::BadUnwind("寄存器没有值"))?;
                Ok(Some(value))
            }
            RegisterRule::Expression { deref, bytes } => {
                let value = eval_expression(bytes, context)?;
                if *deref {
                    Ok(Some(read_memory_u64(context, value)?))
                } else {
                    Ok(Some(value))
                }
            }
        }
    }
}

/// 一个镜像的展开表。借用原始 ELF 字节，只在需要时解 FDE。
pub struct UnwindTable<'a> {
    bytes: &'a [u8],
    phdrs: Vec<ProgramHeader>,
    hdr_vaddr: u64,
    eh_frame_vaddr: u64,
    text_base: u64,
    vaddr_start: u64,
    vaddr_end: u64,
    entries: Vec<FdeIndex>,
}

#[derive(Debug, Clone, Copy)]
struct FdeIndex {
    pc: u64,
    fde: u64,
}

#[derive(Debug, Clone)]
struct Cie {
    code_align: u64,
    data_align: i64,
    return_register: u16,
    fde_encoding: u8,
    lsda_encoding: Option<u8>,
    personality: Option<PersonalityRef>,
    has_z: bool,
    initial: CfiState,
}

#[derive(Debug, Clone)]
struct CfiState {
    cfa: CfaRule,
    registers: BTreeMap<u16, RegisterRule>,
    ra_signed: bool,
}

impl Default for CfiState {
    fn default() -> Self {
        Self {
            cfa: CfaRule::Undefined,
            registers: BTreeMap::new(),
            ra_signed: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bases {
    hdr_vaddr: Option<u64>,
    text_base: u64,
    func_base: Option<u64>,
}

impl<'a> UnwindTable<'a> {
    /// 从镜像的 `PT_GNU_EH_FRAME` 建表。没有这个段就报 `NoUnwindInfo`。
    pub fn parse(image: &ElfImage<'a>) -> Result<Self, ElfError> {
        let bytes = image.bytes();
        let phdrs = image.program_headers().to_vec();
        let text_base = image
            .load_segments()
            .filter(|ph| ph.flags & PF_X != 0)
            .map(|ph| ph.vaddr)
            .min()
            .or_else(|| image.load_segments().map(|ph| ph.vaddr).min())
            .unwrap_or(0);
        let mut header = None;
        for ph in &phdrs {
            if ph.p_type == PT_GNU_EH_FRAME {
                if header.is_some() {
                    return Err(ElfError::BadUnwind("多个 PT_GNU_EH_FRAME"));
                }
                header = Some(ph);
            }
        }
        let Some(header) = header else {
            return Err(ElfError::NoUnwindInfo);
        };
        if header.filesz < 4 {
            return Err(ElfError::BadUnwind("eh_frame_hdr 太短"));
        }
        let start = usize::try_from(header.offset).map_err(|_| ElfError::Overflow)?;
        let len = usize::try_from(header.filesz).map_err(|_| ElfError::Overflow)?;
        let end = start.checked_add(len).ok_or(ElfError::Overflow)?;
        let hdr_slice = bytes
            .get(start..end)
            .ok_or(ElfError::BadUnwind("eh_frame_hdr 越界"))?;
        if hdr_slice[0] != 1 {
            return Err(ElfError::BadUnwind("eh_frame_hdr 版本"));
        }
        let eh_frame_ptr_enc = hdr_slice[1];
        let fde_count_enc = hdr_slice[2];
        let table_enc = hdr_slice[3];
        let hdr_vaddr = header.vaddr;
        let mut vaddr_start = u64::MAX;
        let mut vaddr_end = 0u64;
        for ph in image.load_segments() {
            vaddr_start = vaddr_start.min(ph.vaddr);
            let end = ph.vaddr.checked_add(ph.memsz).ok_or(ElfError::Overflow)?;
            vaddr_end = vaddr_end.max(end);
        }
        if vaddr_start == u64::MAX {
            return Err(ElfError::BadUnwind("没有可装载段"));
        }
        let bases = Bases {
            hdr_vaddr: Some(hdr_vaddr),
            text_base,
            func_base: None,
        };
        let mut pos = 4usize;

        let eh_frame_vaddr =
            match decode_pointer(hdr_slice, &mut pos, eh_frame_ptr_enc, hdr_vaddr, &bases)? {
                Some((value, false)) => value,
                Some((_, true)) => return Err(ElfError::BadUnwind("eh_frame_ptr 不能间接")),
                None => return Err(ElfError::BadUnwind("缺 eh_frame_ptr")),
            };
        let _ = slice_from_vaddr(bytes, &phdrs, eh_frame_vaddr)?;

        let count = match decode_pointer(hdr_slice, &mut pos, fde_count_enc, hdr_vaddr, &bases)? {
            Some((value, false)) => value,
            Some((_, true)) => return Err(ElfError::BadUnwind("FDE 数量不能间接")),
            None => 0,
        };
        if count > MAX_FDES as u64 {
            return Err(ElfError::BadUnwind("FDE 太多"));
        }
        let mut entries = Vec::with_capacity(count as usize);
        let mut last_pc = None;
        for _ in 0..count {
            let pc = match decode_pointer(hdr_slice, &mut pos, table_enc, hdr_vaddr, &bases)? {
                Some((value, false)) => value,
                Some((_, true)) => return Err(ElfError::BadUnwind("FDE 地址不能间接")),
                None => return Err(ElfError::BadUnwind("FDE 表缺地址")),
            };
            let fde = match decode_pointer(hdr_slice, &mut pos, table_enc, hdr_vaddr, &bases)? {
                Some((value, false)) => value,
                Some((_, true)) => return Err(ElfError::BadUnwind("FDE 地址不能间接")),
                None => return Err(ElfError::BadUnwind("FDE 表缺指针")),
            };
            if let Some(previous) = last_pc
                && pc < previous
            {
                return Err(ElfError::BadUnwind("FDE 表没排序"));
            }
            last_pc = Some(pc);
            entries.push(FdeIndex { pc, fde });
        }

        Ok(Self {
            bytes,
            phdrs,
            hdr_vaddr,
            eh_frame_vaddr,
            text_base,
            vaddr_start,
            vaddr_end,
            entries,
        })
    }

    #[must_use]
    pub fn fde_count(&self) -> usize {
        self.entries.len()
    }

    /// 镜像虚拟地址范围（[start, end)）。
    #[must_use]
    pub fn vaddr_range(&self) -> (u64, u64) {
        (self.vaddr_start, self.vaddr_end)
    }

    /// 这个虚拟地址是不是真落在可执行段里，不把段之间的空洞算进来。
    #[must_use]
    pub fn contains_code(&self, vaddr: u64) -> bool {
        self.phdrs.iter().any(|ph| {
            ph.is_load() && ph.is_executable() && vaddr >= ph.vaddr && vaddr - ph.vaddr < ph.memsz
        })
    }

    #[must_use]
    pub fn text_base(&self) -> u64 {
        self.text_base
    }

    /// 读镜像里某个虚拟地址的头 4 个字节，用来看 BTI 落点。
    pub fn first_instruction(&self, vaddr: u64) -> Result<u32, ElfError> {
        let slice = slice_from_vaddr(self.bytes, &self.phdrs, vaddr)?;
        let bytes = slice
            .get(..4)
            .ok_or(ElfError::BadUnwind("代码不够一条指令"))?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// 解这一帧的 LSDA；没有 LSDA 返回 `None`。
    pub fn parse_lsda(&self, row: &FrameRow) -> Result<Option<crate::eh::Lsda<'a>>, ElfError> {
        let Some(vaddr) = row.lsda else {
            return Ok(None);
        };
        crate::eh::parse_lsda(self.bytes, &self.phdrs, vaddr, self.text_base, row)
    }

    /// 找 `pc` 那行的规则。`pc` 是镜像里的虚拟地址，不减装载偏移。
    pub fn row_for_pc(&self, pc: u64) -> Result<Option<FrameRow>, ElfError> {
        let index = self.entries.partition_point(|entry| entry.pc <= pc);
        if index == 0 {
            return Ok(None);
        }
        let fde_vaddr = self.entries[index - 1].fde;
        self.parse_fde_row(pc, fde_vaddr)
    }

    fn parse_fde_row(&self, pc: u64, fde_vaddr: u64) -> Result<Option<FrameRow>, ElfError> {
        if fde_vaddr < self.eh_frame_vaddr {
            return Err(ElfError::BadUnwind("FDE 在 .eh_frame 外面"));
        }
        let tail = slice_from_vaddr(self.bytes, &self.phdrs, fde_vaddr)?;
        let (record_end, id) = record_meta(tail)?;
        if id == 0 {
            return Err(ElfError::BadUnwind("这里应该是 FDE"));
        }
        let id_vaddr = fde_vaddr.checked_add(4).ok_or(ElfError::Overflow)?;
        let cie_offset = u64::from(id);
        if cie_offset == 0 || cie_offset > id_vaddr {
            return Err(ElfError::BadUnwind("CIE 指针不对"));
        }
        let cie_vaddr = id_vaddr - cie_offset;
        let mut bases = Bases {
            hdr_vaddr: Some(self.hdr_vaddr),
            text_base: self.text_base,
            func_base: None,
        };
        let cie = parse_cie(self.bytes, &self.phdrs, cie_vaddr, &bases)?;

        let mut pos = 8usize;
        let (initial_location, indirect) =
            decode_pointer(tail, &mut pos, cie.fde_encoding, fde_vaddr, &bases)?
                .ok_or(ElfError::BadUnwind("FDE 缺起始地址"))?;
        if indirect {
            return Err(ElfError::BadUnwind("FDE 起始地址不能间接"));
        }
        bases.func_base = Some(initial_location);
        let range = decode_range(tail, &mut pos, cie.fde_encoding & 0x0f)?;
        let range_end = initial_location
            .checked_add(range)
            .ok_or(ElfError::Overflow)?;
        if pc < initial_location || pc >= range_end {
            return Ok(None);
        }

        let mut lsda = None;
        if cie.has_z {
            let aug_len = read_uleb(tail, &mut pos)?;
            let aug_len_usize =
                usize::try_from(aug_len).map_err(|_| ElfError::BadUnwind("FDE 增强段太长"))?;
            let aug_end = pos.checked_add(aug_len_usize).ok_or(ElfError::Overflow)?;
            if aug_end > record_end {
                return Err(ElfError::BadUnwind("FDE 增强段越界"));
            }
            if aug_len_usize > 0
                && let Some(encoding) = cie.lsda_encoding
            {
                match decode_pointer(tail, &mut pos, encoding, fde_vaddr, &bases)? {
                    Some((_, true)) => {
                        return Err(ElfError::BadUnwind("LSDA 指针不能间接"));
                    }
                    Some((0, false)) | None => {}
                    Some((value, false)) => lsda = Some(value),
                }
            }
            pos = aug_end;
        }

        let instructions = tail
            .get(pos..record_end)
            .ok_or(ElfError::BadUnwind("FDE 指令越界"))?;
        let insn_vaddr = fde_vaddr
            .checked_add(pos as u64)
            .ok_or(ElfError::Overflow)?;
        let mut state = cie.initial.clone();
        run_cfi(
            instructions,
            insn_vaddr,
            &cie,
            &cie.initial.registers,
            &mut state,
            initial_location,
            Some(pc),
            &bases,
        )?;

        Ok(Some(FrameRow {
            initial_location,
            address_range: range,
            lsda,
            personality: cie.personality,
            return_register: cie.return_register,
            ra_signed: state.ra_signed,
            cfa: state.cfa,
            registers: state.registers,
        }))
    }
}

fn parse_cie(
    bytes: &[u8],
    phdrs: &[ProgramHeader],
    cie_vaddr: u64,
    bases: &Bases,
) -> Result<Cie, ElfError> {
    let tail = slice_from_vaddr(bytes, phdrs, cie_vaddr)?;
    let (record_end, id) = record_meta(tail)?;
    if id != 0 {
        return Err(ElfError::BadUnwind("不是 CIE"));
    }
    let mut pos = 8usize;
    let version = take_u8(tail, &mut pos)?;
    match version {
        1 | 3 => {}
        4 => {
            let address_size = take_u8(tail, &mut pos)?;
            let segment_size = take_u8(tail, &mut pos)?;
            if address_size != 8 || segment_size != 0 {
                return Err(ElfError::UnsupportedUnwind("CIE 地址大小"));
            }
        }
        _ => return Err(ElfError::BadUnwind("CIE 版本")),
    }

    let aug_start = pos;
    let aug_len = tail
        .get(aug_start..record_end)
        .ok_or(ElfError::BadUnwind("CIE 增强段越界"))?
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(ElfError::BadUnwind("CIE 增强串没结尾"))?;
    let augmentation = tail
        .get(aug_start..aug_start + aug_len)
        .ok_or(ElfError::BadUnwind("CIE 增强串越界"))?;
    pos = aug_start
        .checked_add(aug_len)
        .and_then(|value| value.checked_add(1))
        .ok_or(ElfError::Overflow)?;
    if pos > record_end {
        return Err(ElfError::BadUnwind("CIE 增强串越界"));
    }

    let code_align = read_uleb(tail, &mut pos)?;
    if code_align == 0 {
        return Err(ElfError::BadUnwind("CIE 代码对齐是 0"));
    }
    let data_align = read_sleb(tail, &mut pos)?;
    let return_register = if version == 1 {
        u16::from(take_u8(tail, &mut pos)?)
    } else {
        let value = read_uleb(tail, &mut pos)?;
        if value > MAX_CIE_REGISTER {
            return Err(ElfError::BadUnwind("CIE 返回寄存器太大"));
        }
        value as u16
    };

    let has_z = augmentation.first() == Some(&b'z');
    let mut fde_encoding = DW_EH_PE_ABSPTR;
    let mut lsda_encoding = None;
    let mut personality = None;
    if has_z {
        let data_len = read_uleb(tail, &mut pos)?;
        let data_len =
            usize::try_from(data_len).map_err(|_| ElfError::BadUnwind("CIE 增强数据太长"))?;
        let data_start = pos;
        let data_end = data_start.checked_add(data_len).ok_or(ElfError::Overflow)?;
        if data_end > record_end {
            return Err(ElfError::BadUnwind("CIE 增强数据越界"));
        }
        let data = tail
            .get(data_start..data_end)
            .ok_or(ElfError::BadUnwind("CIE 增强数据越界"))?;
        let data_vaddr = cie_vaddr
            .checked_add(data_start as u64)
            .ok_or(ElfError::Overflow)?;
        let mut at = 0usize;
        for &ch in &augmentation[1..] {
            match ch {
                b'L' => {
                    let byte = take_u8(data, &mut at)?;
                    lsda_encoding = if byte == DW_EH_PE_OMIT {
                        None
                    } else {
                        Some(byte)
                    };
                }
                b'R' => {
                    fde_encoding = take_u8(data, &mut at)?;
                    if fde_encoding & 0x0f == DW_EH_PE_OMIT {
                        return Err(ElfError::BadUnwind("FDE 地址编码是 omit"));
                    }
                }
                b'P' => {
                    let encoding = take_u8(data, &mut at)?;
                    if let Some((location, indirect)) =
                        decode_personality(data, &mut at, encoding, data_vaddr, bases)?
                        && location != 0
                    {
                        personality = Some(PersonalityRef {
                            location,
                            indirect,
                            func_relative: encoding & 0x70 == DW_EH_PE_FUNCREL,
                        });
                    }
                }
                b'S' => {}
                _ => return Err(ElfError::UnsupportedUnwind("CIE 增强字符")),
            }
        }
        pos = data_end;
    } else if !augmentation.is_empty() {
        return Err(ElfError::UnsupportedUnwind("老式 CIE 增强段"));
    }

    if pos > record_end {
        return Err(ElfError::BadUnwind("CIE 头越界"));
    }
    let instructions = tail
        .get(pos..record_end)
        .ok_or(ElfError::BadUnwind("CIE 指令越界"))?;
    let insn_vaddr = cie_vaddr
        .checked_add(pos as u64)
        .ok_or(ElfError::Overflow)?;
    let mut initial = CfiState::default();
    let empty = BTreeMap::new();
    let cie = Cie {
        code_align,
        data_align,
        return_register,
        fde_encoding,
        lsda_encoding,
        personality,
        has_z,
        initial: CfiState::default(),
    };
    run_cfi(
        instructions,
        insn_vaddr,
        &cie,
        &empty,
        &mut initial,
        0,
        None,
        bases,
    )?;
    if matches!(initial.cfa, CfaRule::Undefined) {
        return Err(ElfError::BadUnwind("CIE 没有定义 CFA"));
    }
    Ok(Cie { initial, ..cie })
}

#[allow(clippy::too_many_arguments)]
fn run_cfi(
    instructions: &[u8],
    insn_vaddr: u64,
    cie: &Cie,
    initial_registers: &BTreeMap<u16, RegisterRule>,
    state: &mut CfiState,
    start_loc: u64,
    target: Option<u64>,
    bases: &Bases,
) -> Result<(), ElfError> {
    let mut pos = 0usize;
    let mut loc = start_loc;
    let mut saved: Vec<CfiState> = Vec::new();

    while pos < instructions.len() {
        let op = instructions[pos];
        pos += 1;
        let high = op & 0xc0;
        if high == 0x40 {
            let delta = ((op & 0x3f) as u64)
                .checked_mul(cie.code_align)
                .ok_or(ElfError::Overflow)?;
            if advance_location(&mut loc, delta, target)? {
                return Ok(());
            }
        } else if high == 0x80 {
            let register = u16::from(op & 0x3f);
            let factor = read_uleb(instructions, &mut pos)?;
            let offset = scaled(cie.data_align, factor, false)?;
            state
                .registers
                .insert(register, RegisterRule::Offset(offset));
        } else if high == 0xc0 {
            let register = u16::from(op & 0x3f);
            restore_register(&mut state.registers, initial_registers, register);
        } else {
            match op {
                DW_CFA_NOP => {}
                DW_CFA_SET_LOC => {
                    let (new_loc, indirect) = decode_pointer(
                        instructions,
                        &mut pos,
                        cie.fde_encoding,
                        insn_vaddr,
                        bases,
                    )?
                    .ok_or(ElfError::BadUnwind("set_loc 缺地址"))?;
                    if indirect {
                        return Err(ElfError::BadUnwind("set_loc 不能间接"));
                    }
                    if let Some(pc) = target
                        && pc < new_loc
                    {
                        return Ok(());
                    }
                    loc = new_loc;
                }
                DW_CFA_ADVANCE_LOC1 => {
                    let delta = u64::from(take_u8(instructions, &mut pos)?)
                        .checked_mul(cie.code_align)
                        .ok_or(ElfError::Overflow)?;
                    if advance_location(&mut loc, delta, target)? {
                        return Ok(());
                    }
                }
                DW_CFA_ADVANCE_LOC2 => {
                    let delta = u64::from(take_u16(instructions, &mut pos)?)
                        .checked_mul(cie.code_align)
                        .ok_or(ElfError::Overflow)?;
                    if advance_location(&mut loc, delta, target)? {
                        return Ok(());
                    }
                }
                DW_CFA_ADVANCE_LOC4 => {
                    let delta = u64::from(take_u32(instructions, &mut pos)?)
                        .checked_mul(cie.code_align)
                        .ok_or(ElfError::Overflow)?;
                    if advance_location(&mut loc, delta, target)? {
                        return Ok(());
                    }
                }
                DW_CFA_OFFSET_EXTENDED => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_uleb(instructions, &mut pos)?;
                    let offset = scaled(cie.data_align, factor, false)?;
                    state
                        .registers
                        .insert(register, RegisterRule::Offset(offset));
                }
                DW_CFA_RESTORE_EXTENDED => {
                    let register = read_register(instructions, &mut pos)?;
                    restore_register(&mut state.registers, initial_registers, register);
                }
                DW_CFA_UNDEFINED => {
                    let register = read_register(instructions, &mut pos)?;
                    state.registers.remove(&register);
                }
                DW_CFA_SAME_VALUE => {
                    let register = read_register(instructions, &mut pos)?;
                    state.registers.insert(register, RegisterRule::SameValue);
                }
                DW_CFA_REGISTER => {
                    let register = read_register(instructions, &mut pos)?;
                    let other = read_register(instructions, &mut pos)?;
                    state
                        .registers
                        .insert(register, RegisterRule::Register(other));
                }
                DW_CFA_REMEMBER_STATE => {
                    if saved.len() >= MAX_CFI_DEPTH {
                        return Err(ElfError::BadUnwind("CFI 状态栈太深"));
                    }
                    saved.push(state.clone());
                }
                DW_CFA_RESTORE_STATE => {
                    let previous = saved.pop().ok_or(ElfError::BadUnwind("CFI 状态栈是空的"))?;
                    *state = previous;
                }
                DW_CFA_DEF_CFA => {
                    let register = read_register(instructions, &mut pos)?;
                    let offset = read_uleb(instructions, &mut pos)?;
                    let offset =
                        i64::try_from(offset).map_err(|_| ElfError::BadUnwind("CFA 偏移太大"))?;
                    state.cfa = CfaRule::RegisterOffset { register, offset };
                }
                DW_CFA_DEF_CFA_REGISTER => {
                    let register = read_register(instructions, &mut pos)?;
                    match &mut state.cfa {
                        CfaRule::RegisterOffset {
                            register: current, ..
                        } => *current = register,
                        _ => return Err(ElfError::BadUnwind("CFA 不是寄存器偏移")),
                    }
                }
                DW_CFA_DEF_CFA_OFFSET => {
                    let offset = read_uleb(instructions, &mut pos)?;
                    let offset =
                        i64::try_from(offset).map_err(|_| ElfError::BadUnwind("CFA 偏移太大"))?;
                    match &mut state.cfa {
                        CfaRule::RegisterOffset {
                            offset: current, ..
                        } => *current = offset,
                        _ => return Err(ElfError::BadUnwind("CFA 不是寄存器偏移")),
                    }
                }
                DW_CFA_DEF_CFA_EXPRESSION => {
                    let bytes = read_bytes(instructions, &mut pos)?;
                    state.cfa = CfaRule::Expression(bytes.to_vec());
                }
                DW_CFA_EXPRESSION => {
                    let register = read_register(instructions, &mut pos)?;
                    let bytes = read_bytes(instructions, &mut pos)?;
                    state.registers.insert(
                        register,
                        RegisterRule::Expression {
                            deref: true,
                            bytes: bytes.to_vec(),
                        },
                    );
                }
                DW_CFA_OFFSET_EXTENDED_SF => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_sleb(instructions, &mut pos)?;
                    let offset = scaled_signed(cie.data_align, factor, false)?;
                    state
                        .registers
                        .insert(register, RegisterRule::Offset(offset));
                }
                DW_CFA_DEF_CFA_SF => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_sleb(instructions, &mut pos)?;
                    let offset = scaled_signed(cie.data_align, factor, false)?;
                    state.cfa = CfaRule::RegisterOffset { register, offset };
                }
                DW_CFA_DEF_CFA_OFFSET_SF => {
                    let factor = read_sleb(instructions, &mut pos)?;
                    let offset = scaled_signed(cie.data_align, factor, false)?;
                    match &mut state.cfa {
                        CfaRule::RegisterOffset {
                            offset: current, ..
                        } => *current = offset,
                        _ => return Err(ElfError::BadUnwind("CFA 不是寄存器偏移")),
                    }
                }
                DW_CFA_VAL_OFFSET => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_uleb(instructions, &mut pos)?;
                    let offset = scaled(cie.data_align, factor, false)?;
                    state
                        .registers
                        .insert(register, RegisterRule::ValOffset(offset));
                }
                DW_CFA_VAL_OFFSET_SF => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_sleb(instructions, &mut pos)?;
                    let offset = scaled_signed(cie.data_align, factor, false)?;
                    state
                        .registers
                        .insert(register, RegisterRule::ValOffset(offset));
                }
                DW_CFA_VAL_EXPRESSION => {
                    let register = read_register(instructions, &mut pos)?;
                    let bytes = read_bytes(instructions, &mut pos)?;
                    state.registers.insert(
                        register,
                        RegisterRule::Expression {
                            deref: false,
                            bytes: bytes.to_vec(),
                        },
                    );
                }
                DW_CFA_AARCH64_NEGATE_RA_STATE => {
                    state.ra_signed = !state.ra_signed;
                }
                DW_CFA_GNU_ARGS_SIZE => {
                    let _ = read_uleb(instructions, &mut pos)?;
                }
                DW_CFA_GNU_NEGATIVE_OFFSET_EXTENDED => {
                    let register = read_register(instructions, &mut pos)?;
                    let factor = read_uleb(instructions, &mut pos)?;
                    let offset = scaled(cie.data_align, factor, true)?;
                    state
                        .registers
                        .insert(register, RegisterRule::Offset(offset));
                }
                _ => return Err(ElfError::UnsupportedUnwind("CFI 指令")),
            }
        }
    }
    Ok(())
}

fn advance_location(loc: &mut u64, delta: u64, target: Option<u64>) -> Result<bool, ElfError> {
    let new_loc = loc.checked_add(delta).ok_or(ElfError::Overflow)?;
    if let Some(pc) = target
        && pc < new_loc
    {
        return Ok(true);
    }
    *loc = new_loc;
    Ok(false)
}

fn restore_register(
    registers: &mut BTreeMap<u16, RegisterRule>,
    initial: &BTreeMap<u16, RegisterRule>,
    register: u16,
) {
    if let Some(rule) = initial.get(&register) {
        registers.insert(register, rule.clone());
    } else {
        registers.remove(&register);
    }
}

fn scaled(data_align: i64, factor: u64, negate: bool) -> Result<i64, ElfError> {
    let factor = i64::try_from(factor).map_err(|_| ElfError::BadUnwind("偏移因子太大"))?;
    scaled_signed(data_align, factor, negate)
}

fn scaled_signed(data_align: i64, factor: i64, negate: bool) -> Result<i64, ElfError> {
    let value = data_align
        .checked_mul(factor)
        .ok_or(ElfError::BadUnwind("偏移溢出"))?;
    if negate {
        value.checked_neg().ok_or(ElfError::BadUnwind("偏移溢出"))
    } else {
        Ok(value)
    }
}

fn read_register(bytes: &[u8], pos: &mut usize) -> Result<u16, ElfError> {
    let value = read_uleb(bytes, pos)?;
    if value > MAX_CIE_REGISTER {
        return Err(ElfError::BadUnwind("寄存器号太大"));
    }
    Ok(value as u16)
}

fn record_meta(tail: &[u8]) -> Result<(usize, u32), ElfError> {
    if tail.len() < 8 {
        return Err(ElfError::BadUnwind("展开记录太短"));
    }
    let length = u32::from_le_bytes(
        tail[0..4]
            .try_into()
            .map_err(|_| ElfError::BadUnwind("记录头"))?,
    );
    if length == 0 {
        return Err(ElfError::BadUnwind("展开记录长度是 0"));
    }
    if length == u32::MAX {
        return Err(ElfError::UnsupportedUnwind("64 位展开记录"));
    }
    if length < 4 {
        return Err(ElfError::BadUnwind("展开记录太短"));
    }
    let end = 4usize
        .checked_add(usize::try_from(length).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    if end > tail.len() {
        return Err(ElfError::BadUnwind("展开记录越界"));
    }
    let id = u32::from_le_bytes(
        tail[4..8]
            .try_into()
            .map_err(|_| ElfError::BadUnwind("记录头"))?,
    );
    Ok((end, id))
}

fn decode_range(slice: &[u8], pos: &mut usize, format: u8) -> Result<u64, ElfError> {
    let signed = |value: i64| -> Result<u64, ElfError> {
        if value < 0 {
            Err(ElfError::BadUnwind("FDE 范围是负数"))
        } else {
            Ok(value as u64)
        }
    };
    match format {
        0x00 | 0x04 => take_u64(slice, pos),
        0x01 => read_uleb(slice, pos),
        0x02 => Ok(u64::from(take_u16(slice, pos)?)),
        0x03 => Ok(u64::from(take_u32(slice, pos)?)),
        0x09 => signed(read_sleb(slice, pos)?),
        0x0a => signed(i64::from(take_u16(slice, pos)? as i16)),
        0x0b => signed(i64::from(take_u32(slice, pos)? as i32)),
        0x0c => signed(take_u64(slice, pos)? as i64),
        _ => Err(ElfError::BadUnwind("FDE 范围编码")),
    }
}

fn decode_personality(
    slice: &[u8],
    pos: &mut usize,
    encoding: u8,
    section_vaddr: u64,
    bases: &Bases,
) -> Result<Option<(u64, bool)>, ElfError> {
    if encoding & 0x70 == DW_EH_PE_FUNCREL {
        // CIE 在 FDE 之前解，函数基址还没拿到，先留原始偏移。
        let zero_base = Bases {
            func_base: Some(0),
            ..*bases
        };
        decode_pointer(slice, pos, encoding, section_vaddr, &zero_base)
    } else {
        decode_pointer(slice, pos, encoding, section_vaddr, bases)
    }
}

fn decode_pointer(
    slice: &[u8],
    pos: &mut usize,
    encoding: u8,
    slice_vaddr: u64,
    bases: &Bases,
) -> Result<Option<(u64, bool)>, ElfError> {
    let format = encoding & 0x0f;
    if format == DW_EH_PE_OMIT {
        return Ok(None);
    }
    let start = *pos;
    let raw = match format {
        0x00 => take_u64(slice, pos)?,
        0x01 => read_uleb(slice, pos)?,
        0x02 => u64::from(take_u16(slice, pos)?),
        0x03 => u64::from(take_u32(slice, pos)?),
        0x04 => take_u64(slice, pos)?,
        0x09 => read_sleb(slice, pos)? as u64,
        0x0a => i64::from(take_u16(slice, pos)? as i16) as u64,
        0x0b => i64::from(take_u32(slice, pos)? as i32) as u64,
        0x0c => take_u64(slice, pos)?,
        _ => return Err(ElfError::BadUnwind("指针编码格式")),
    };
    let field_vaddr = slice_vaddr
        .checked_add(u64::try_from(start).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    // 空指针就是空指针，别拿它去加基址。
    let value = if raw == 0 {
        0
    } else {
        match encoding & 0x70 {
            0x00 => raw,
            DW_EH_PE_PCREL => field_vaddr.wrapping_add(raw),
            DW_EH_PE_TEXTREL => bases.text_base.wrapping_add(raw),
            DW_EH_PE_DATAREL => bases
                .hdr_vaddr
                .ok_or(ElfError::BadUnwind("datarel 没有基址"))?
                .wrapping_add(raw),
            DW_EH_PE_FUNCREL => bases
                .func_base
                .ok_or(ElfError::BadUnwind("funcrel 没有函数基址"))?
                .wrapping_add(raw),
            _ => return Err(ElfError::BadUnwind("指针应用方式")),
        }
    };
    let indirect = value != 0 && encoding & DW_EH_PE_INDIRECT != 0;
    Ok(Some((value, indirect)))
}

pub(crate) fn slice_from_vaddr<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    vaddr: u64,
) -> Result<&'a [u8], ElfError> {
    let segment = phdrs
        .iter()
        .find(|ph| ph.p_type == crate::PT_LOAD && vaddr >= ph.vaddr && vaddr - ph.vaddr < ph.filesz)
        .ok_or(ElfError::BadUnwind("地址不在文件段里"))?;
    let delta = vaddr - segment.vaddr;
    let start = segment
        .offset
        .checked_add(delta)
        .ok_or(ElfError::Overflow)?;
    let end = segment
        .offset
        .checked_add(segment.filesz)
        .ok_or(ElfError::Overflow)?;
    let start = usize::try_from(start).map_err(|_| ElfError::Overflow)?;
    let end = usize::try_from(end).map_err(|_| ElfError::Overflow)?;
    bytes
        .get(start..end)
        .ok_or(ElfError::BadUnwind("展开数据越界"))
}

fn take_u8(slice: &[u8], pos: &mut usize) -> Result<u8, ElfError> {
    let value = *slice.get(*pos).ok_or(ElfError::BadUnwind("展开数据截断"))?;
    *pos += 1;
    Ok(value)
}

fn take_u16(slice: &[u8], pos: &mut usize) -> Result<u16, ElfError> {
    let end = pos.checked_add(2).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("展开数据截断"))?;
    *pos = end;
    Ok(u16::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("展开数据"))?,
    ))
}

fn take_u32(slice: &[u8], pos: &mut usize) -> Result<u32, ElfError> {
    let end = pos.checked_add(4).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("展开数据截断"))?;
    *pos = end;
    Ok(u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("展开数据"))?,
    ))
}

fn take_u64(slice: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    let end = pos.checked_add(8).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("展开数据截断"))?;
    *pos = end;
    Ok(u64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ElfError::BadUnwind("展开数据"))?,
    ))
}

fn read_bytes<'a>(slice: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ElfError> {
    let len = read_uleb(slice, pos)?;
    let len = usize::try_from(len).map_err(|_| ElfError::BadUnwind("指令长度太大"))?;
    let end = pos.checked_add(len).ok_or(ElfError::Overflow)?;
    let bytes = slice
        .get(*pos..end)
        .ok_or(ElfError::BadUnwind("指令数据越界"))?;
    *pos = end;
    Ok(bytes)
}

fn read_uleb128(slice: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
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

fn read_sleb128(slice: &[u8], pos: &mut usize) -> Result<i64, ElfError> {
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

fn read_uleb(slice: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    read_uleb128(slice, pos)
}

fn read_sleb(slice: &[u8], pos: &mut usize) -> Result<i64, ElfError> {
    read_sleb128(slice, pos)
}

fn read_memory_u64(context: &dyn UnwindContext, address: u64) -> Result<u64, ElfError> {
    let mut bytes = [0u8; 8];
    if !context.read_memory(address, &mut bytes) {
        return Err(ElfError::BadUnwind("展开读内存失败"));
    }
    Ok(u64::from_le_bytes(bytes))
}

fn eval_expression(bytes: &[u8], context: &dyn UnwindContext) -> Result<u64, ElfError> {
    let mut stack: Vec<u64> = Vec::new();
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < bytes.len() {
        steps += 1;
        if steps > MAX_EXPR_STEPS {
            return Err(ElfError::BadUnwind("表达式太复杂"));
        }
        let op = take_u8(bytes, &mut pos)?;
        match op {
            0x03 => {
                let value = take_u64(bytes, &mut pos)?;
                push(&mut stack, value)?;
            }
            0x06 => {
                let address = pop(&mut stack)?;
                push(&mut stack, read_memory_u64(context, address)?)?;
            }
            0x08 => {
                let value = u64::from(take_u8(bytes, &mut pos)?);
                push(&mut stack, value)?;
            }
            0x09 => {
                let value = i64::from(take_u8(bytes, &mut pos)? as i8) as u64;
                push(&mut stack, value)?;
            }
            0x0a => {
                let value = u64::from(take_u16(bytes, &mut pos)?);
                push(&mut stack, value)?;
            }
            0x0b => {
                let value = i64::from(take_u16(bytes, &mut pos)? as i16) as u64;
                push(&mut stack, value)?;
            }
            0x0c => {
                let value = u64::from(take_u32(bytes, &mut pos)?);
                push(&mut stack, value)?;
            }
            0x0d => {
                let value = i64::from(take_u32(bytes, &mut pos)? as i32) as u64;
                push(&mut stack, value)?;
            }
            0x0e => {
                let value = take_u64(bytes, &mut pos)?;
                push(&mut stack, value)?;
            }
            0x0f => {
                let value = take_u64(bytes, &mut pos)?;
                push(&mut stack, value)?;
            }
            0x10 => {
                let value = read_uleb(bytes, &mut pos)?;
                push(&mut stack, value)?;
            }
            0x11 => {
                let value = read_sleb(bytes, &mut pos)? as u64;
                push(&mut stack, value)?;
            }
            0x12 => {
                let value = *stack.last().ok_or(ElfError::BadUnwind("表达式栈不够"))?;
                push(&mut stack, value)?;
            }
            0x13 => {
                pop(&mut stack)?;
            }
            0x14 => {
                if stack.len() < 2 {
                    return Err(ElfError::BadUnwind("表达式栈不够"));
                }
                let value = stack[stack.len() - 2];
                push(&mut stack, value)?;
            }
            0x15 => {
                let index = usize::from(take_u8(bytes, &mut pos)?);
                if index >= stack.len() {
                    return Err(ElfError::BadUnwind("表达式 pick 越界"));
                }
                let value = stack[stack.len() - 1 - index];
                push(&mut stack, value)?;
            }
            0x16 => {
                if stack.len() < 2 {
                    return Err(ElfError::BadUnwind("表达式栈不够"));
                }
                let len = stack.len();
                stack.swap(len - 1, len - 2);
            }
            0x17 => {
                if stack.len() < 3 {
                    return Err(ElfError::BadUnwind("表达式栈不够"));
                }
                let len = stack.len();
                let third = stack[len - 3];
                let second = stack[len - 2];
                let top = stack[len - 1];
                stack[len - 3] = top;
                stack[len - 2] = third;
                stack[len - 1] = second;
            }
            0x19 => {
                let value = pop(&mut stack)?;
                push(&mut stack, (value as i64).wrapping_abs() as u64)?;
            }
            0x1a => binary(&mut stack, |a, b| Ok(a & b))?,
            0x1b => binary(&mut stack, |a, b| {
                let a = a as i64;
                let b = b as i64;
                if b == 0 {
                    return Err(ElfError::BadUnwind("表达式除以 0"));
                }
                a.checked_div(b)
                    .map(|value| value as u64)
                    .ok_or(ElfError::BadUnwind("表达式除法溢出"))
            })?,
            0x1c => binary(&mut stack, |a, b| Ok(a.wrapping_sub(b)))?,
            0x1d => binary(&mut stack, |a, b| {
                let a = a as i64;
                let b = b as i64;
                if b == 0 {
                    return Err(ElfError::BadUnwind("表达式对 0 取余"));
                }
                a.checked_rem(b)
                    .map(|value| value as u64)
                    .ok_or(ElfError::BadUnwind("表达式取余溢出"))
            })?,
            0x1e => binary(&mut stack, |a, b| Ok(a.wrapping_mul(b)))?,
            0x1f => {
                let value = pop(&mut stack)?;
                push(&mut stack, value.wrapping_neg())?;
            }
            0x20 => {
                let value = pop(&mut stack)?;
                push(&mut stack, !value)?;
            }
            0x21 => binary(&mut stack, |a, b| Ok(a | b))?,
            0x22 => binary(&mut stack, |a, b| Ok(a.wrapping_add(b)))?,
            0x23 => {
                let add = read_uleb(bytes, &mut pos)?;
                let value = pop(&mut stack)?;
                push(&mut stack, value.wrapping_add(add))?;
            }
            0x24 => binary(&mut stack, |a, b| Ok(a.wrapping_shl((b & 63) as u32)))?,
            0x25 => binary(&mut stack, |a, b| Ok(a.wrapping_shr((b & 63) as u32)))?,
            0x26 => binary(&mut stack, |a, b| {
                Ok(((a as i64).wrapping_shr((b & 63) as u32)) as u64)
            })?,
            0x27 => binary(&mut stack, |a, b| Ok(a ^ b))?,
            0x28 => {
                let offset = take_u16(bytes, &mut pos)? as i16;
                let condition = pop(&mut stack)?;
                if condition != 0 {
                    pos = jump(bytes, pos, offset)?;
                }
            }
            0x29 => binary(&mut stack, |a, b| Ok(u64::from(a == b)))?,
            0x2a => binary(&mut stack, |a, b| Ok(u64::from((a as i64) >= (b as i64))))?,
            0x2b => binary(&mut stack, |a, b| Ok(u64::from((a as i64) > (b as i64))))?,
            0x2c => binary(&mut stack, |a, b| Ok(u64::from((a as i64) <= (b as i64))))?,
            0x2d => binary(&mut stack, |a, b| Ok(u64::from((a as i64) < (b as i64))))?,
            0x2e => binary(&mut stack, |a, b| Ok(u64::from(a != b)))?,
            0x2f => {
                let offset = take_u16(bytes, &mut pos)? as i16;
                pos = jump(bytes, pos, offset)?;
            }
            0x30..=0x4f => {
                push(&mut stack, u64::from(op - 0x30))?;
            }
            0x50..=0x6f => {
                let register = u16::from(op - 0x50);
                let value = context
                    .register(register)
                    .ok_or(ElfError::BadUnwind("表达式寄存器没有值"))?;
                push(&mut stack, value)?;
            }
            0x70..=0x8f => {
                let register = u16::from(op - 0x70);
                let offset = read_sleb(bytes, &mut pos)?;
                let base = context
                    .register(register)
                    .ok_or(ElfError::BadUnwind("表达式寄存器没有值"))?;
                push(&mut stack, base.wrapping_add(offset as u64))?;
            }
            0x90 => {
                let register = read_uleb(bytes, &mut pos)?;
                let register = u16::try_from(register)
                    .map_err(|_| ElfError::BadUnwind("表达式寄存器号太大"))?;
                let value = context
                    .register(register)
                    .ok_or(ElfError::BadUnwind("表达式寄存器没有值"))?;
                push(&mut stack, value)?;
            }
            0x92 => {
                let register = read_uleb(bytes, &mut pos)?;
                let register = u16::try_from(register)
                    .map_err(|_| ElfError::BadUnwind("表达式寄存器号太大"))?;
                let offset = read_sleb(bytes, &mut pos)?;
                let base = context
                    .register(register)
                    .ok_or(ElfError::BadUnwind("表达式寄存器没有值"))?;
                push(&mut stack, base.wrapping_add(offset as u64))?;
            }
            0x96 => {}
            _ => return Err(ElfError::UnsupportedUnwind("DWARF 表达式")),
        }
    }
    if stack.len() != 1 {
        return Err(ElfError::BadUnwind("表达式结果不对"));
    }
    stack.pop().ok_or(ElfError::BadUnwind("表达式结果不对"))
}

fn push(stack: &mut Vec<u64>, value: u64) -> Result<(), ElfError> {
    if stack.len() >= MAX_EXPR_STACK {
        return Err(ElfError::BadUnwind("表达式栈太深"));
    }
    stack.push(value);
    Ok(())
}

fn pop(stack: &mut Vec<u64>) -> Result<u64, ElfError> {
    stack.pop().ok_or(ElfError::BadUnwind("表达式栈不够"))
}

fn binary(
    stack: &mut Vec<u64>,
    operation: impl FnOnce(u64, u64) -> Result<u64, ElfError>,
) -> Result<(), ElfError> {
    let top = pop(stack)?;
    let below = pop(stack)?;
    push(stack, operation(below, top)?)
}

fn jump(bytes: &[u8], pos: usize, offset: i16) -> Result<usize, ElfError> {
    let target = pos as isize + isize::from(offset);
    if target < 0 || target as usize > bytes.len() {
        return Err(ElfError::BadUnwind("表达式跳转越界"));
    }
    Ok(target as usize)
}
