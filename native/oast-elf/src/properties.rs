//! GNU 属性段和 AArch64 分支保护位。
//!
//! 只认 `GNU_PROPERTY_AARCH64_FEATURE_1_AND`，解出 BTI、PAC、GCS 三个位，
//! 再配一个间接跳转目标检查，给链接器和展开器用。

use crate::{ElfError, ElfImage};

const PT_NOTE: u32 = 4;
pub(crate) const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const FEATURE_BTI: u32 = 1;
const FEATURE_PAC: u32 = 2;
const FEATURE_GCS: u32 = 4;

const BTI_C: u32 = 0xd503_245f;
const BTI_J: u32 = 0xd503_249f;
const BTI_JC: u32 = 0xd503_24df;
const PACIASP: u32 = 0xd503_233f;
const PACIBSP: u32 = 0xd503_237f;

/// 镜像声明的 AArch64 分支保护能力。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ElfProperties {
    pub aarch64_bti: bool,
    pub aarch64_pac: bool,
    pub aarch64_gcs: bool,
}

impl ElfProperties {
    #[must_use]
    pub const fn branch_protected(&self) -> bool {
        self.aarch64_bti || self.aarch64_pac
    }
}

/// 间接分支的种类。调用要求 `bti c`，跳转要求 `bti j`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchKind {
    Call,
    Jump,
}

/// 看目标首条指令像不像合法的 BTI 落点。
///
/// `paciasp`/`pacibsp` 是函数入口的隐式调用落点；跳转只认 `bti j` 或 `bti jc`。
#[must_use]
pub fn bti_target_ok(instruction: u32, kind: BranchKind) -> bool {
    match instruction {
        BTI_JC => true,
        BTI_C | PACIASP | PACIBSP => kind == BranchKind::Call,
        BTI_J => kind == BranchKind::Jump,
        _ => false,
    }
}

impl ElfImage<'_> {
    /// 读 `.note.gnu.property`。没属性段就是全关。
    pub fn aarch64_properties(&self) -> Result<ElfProperties, ElfError> {
        let mut features: Option<u32> = None;
        for ph in self.program_headers() {
            if ph.p_type != PT_GNU_PROPERTY && ph.p_type != PT_NOTE {
                continue;
            }
            let start = usize::try_from(ph.offset).map_err(|_| ElfError::Overflow)?;
            let len = usize::try_from(ph.filesz).map_err(|_| ElfError::Overflow)?;
            let end = start.checked_add(len).ok_or(ElfError::Overflow)?;
            let slice = self
                .bytes()
                .get(start..end)
                .ok_or(ElfError::BadLayout("GNU 属性段越界"))?;
            parse_notes(slice, &mut features)?;
        }
        let value = features.unwrap_or(0);
        Ok(ElfProperties {
            aarch64_bti: value & FEATURE_BTI != 0,
            aarch64_pac: value & FEATURE_PAC != 0,
            aarch64_gcs: value & FEATURE_GCS != 0,
        })
    }
}

fn parse_notes(slice: &[u8], features: &mut Option<u32>) -> Result<(), ElfError> {
    let mut pos = 0usize;
    while pos < slice.len() {
        if slice[pos..].iter().all(|&byte| byte == 0) {
            break;
        }
        let header_end = pos.checked_add(12).ok_or(ElfError::Overflow)?;
        let header = slice
            .get(pos..header_end)
            .ok_or(ElfError::BadLayout("GNU note 头不完整"))?;
        let namesz = le32(header, 0) as usize;
        let descsz = le32(header, 4) as usize;
        let note_type = le32(header, 8);
        let name_start = header_end;
        let name_end = name_start.checked_add(namesz).ok_or(ElfError::Overflow)?;
        let desc_start = align4(name_end).ok_or(ElfError::Overflow)?;
        let desc_end = desc_start.checked_add(descsz).ok_or(ElfError::Overflow)?;
        let next = align4(desc_end).ok_or(ElfError::Overflow)?;
        if next > slice.len() {
            return Err(ElfError::BadLayout("GNU note 越界"));
        }
        let name = slice
            .get(name_start..name_end)
            .ok_or(ElfError::BadLayout("GNU note 名字越界"))?;
        let name = match name.split_last() {
            Some((&0, head)) => head,
            _ => name,
        };
        if name == b"GNU" && note_type == NT_GNU_PROPERTY_TYPE_0 {
            let desc = slice
                .get(desc_start..desc_end)
                .ok_or(ElfError::BadLayout("GNU note 内容越界"))?;
            parse_properties(desc, features)?;
        }
        pos = next;
    }
    Ok(())
}

fn parse_properties(desc: &[u8], features: &mut Option<u32>) -> Result<(), ElfError> {
    let mut pos = 0usize;
    while pos < desc.len() {
        if desc[pos..].iter().all(|&byte| byte == 0) {
            break;
        }
        let header_end = pos.checked_add(8).ok_or(ElfError::Overflow)?;
        let header = desc
            .get(pos..header_end)
            .ok_or(ElfError::BadLayout("GNU 属性头不完整"))?;
        let property_type = le32(header, 0);
        let data_size = le32(header, 4) as usize;
        let data_start = header_end;
        let data_end = data_start
            .checked_add(data_size)
            .ok_or(ElfError::Overflow)?;
        let next = align8(data_end).ok_or(ElfError::Overflow)?;
        if next > desc.len() {
            return Err(ElfError::BadLayout("GNU 属性越界"));
        }
        if property_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND {
            let data = desc
                .get(data_start..data_end)
                .ok_or(ElfError::BadLayout("GNU 属性数据越界"))?;
            if data.len() != 4 {
                return Err(ElfError::BadLayout("AArch64 属性长度不对"));
            }
            let value = le32(data, 0);
            *features = Some(match *features {
                Some(old) => old & value,
                None => value,
            });
        }
        pos = next;
    }
    Ok(())
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

fn align8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|value| value & !7)
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    let mut out = [0u8; 4];
    if let Some(slice) = bytes.get(at..at + 4) {
        out.copy_from_slice(slice);
    }
    u32::from_le_bytes(out)
}
