//! 自己读 ELF，自己算装载计划。
//!
//! 这里只做两件事：把文件头验干净，把 PT_LOAD 排成能 mmap 的页区间。
//! 不动 dlopen，不依赖 linker，所以 maps 和 dl_iterate_phdr 都看不见我们。

use thiserror::Error;

mod eh;
mod linkage;
mod linker;
mod mapper;
mod properties;
mod relocate;
mod stack;
mod tls;
mod unwind;

pub use eh::{
    Action, CallSite, JumpContext, LandingPad, Lsda, Personality, ThrownException, TypeContext,
    TypeMatcher, enter_landing_pad,
};
pub use linkage::{Linkage, RelocKind, Relocation, Symbol, TlsInfo};
pub use linker::{
    HostSymbol, HostSymbols, ImageId, ImageInfo, LibrarySource, LinkError, Linker, RunReport,
};
pub use mapper::MappedImage;
pub use properties::{BranchKind, ElfProperties, bti_target_ok};
pub use relocate::{RelocateReport, RelocationContext, SymbolValue};
pub use stack::{
    Frame, REG_LR, REG_PC, REG_SP, Registers, StackMemory, StackWalker, UnwindImage,
    strip_pointer_auth,
};
pub use tls::{TlsLayout, TlsModule};
pub use unwind::{CfaRule, FrameRow, PersonalityRef, RegisterRule, UnwindContext, UnwindTable};

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ElfError {
    #[error("文件太小，连头都不够")]
    TooShort,

    #[error("不是 ELF")]
    BadMagic,

    #[error("只收 64 位小端 ELF")]
    UnsupportedFormat,

    #[error("不是共享对象（e_type={0}）")]
    NotSharedObject(u16),

    #[error("不支持的架构（e_machine={0}）")]
    UnsupportedMachine(u16),

    #[error("程序头表越界")]
    ProgramHeadersOutOfBounds,

    #[error("程序头条目大小不对（{0}）")]
    BadProgramHeaderSize(u16),

    #[error("段 {index} 不合法：{reason}")]
    BadSegment { index: usize, reason: &'static str },

    #[error("一个 PT_LOAD 都没有")]
    NoLoadSegments,

    #[error("页大小不合法：{0}")]
    BadPageSize(u64),

    #[error("地址或长度溢出")]
    Overflow,

    #[error("入口 {entry:#x} 不在可执行段里")]
    BadEntry { entry: u64 },

    #[error("没有 PT_DYNAMIC")]
    NoDynamic,

    #[error("动态段不合法：{0}")]
    BadDynamic(&'static str),

    #[error("动态字符串不合法")]
    BadString,

    #[error("动态符号索引越界：{0}")]
    BadSymbol(usize),

    #[error("重定位不合法：{0}")]
    BadRelocation(&'static str),

    #[error("不支持的动态标签 {0:#x}，不能直接装")]
    UnsupportedDynamic(u64),

    #[error("没有可用的符号哈希表")]
    NoSymbolHash,

    #[error("{op} 失败，errno={errno}")]
    System { op: &'static str, errno: i32 },

    #[error("装载布局不合法：{0}")]
    BadLayout(&'static str),

    #[error("地址不在镜像段里：{0:#x}")]
    BadAddress(u64),

    #[error("符号没找到：{0}")]
    UnresolvedSymbol(String),

    #[error("还不支持这种重定位：{0}")]
    UnsupportedRelocation(u32),

    #[error("没有异常展开信息")]
    NoUnwindInfo,

    #[error("异常展开信息不合法：{0}")]
    BadUnwind(&'static str),

    #[error("还不支持这种展开写法：{0}")]
    UnsupportedUnwind(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl ProgramHeader {
    #[must_use]
    pub fn is_load(&self) -> bool {
        self.p_type == PT_LOAD
    }

    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.flags & PF_X != 0
    }
}

/// 已经验过的 ELF 镜像。借用原始字节，不拷贝。
#[derive(Debug, Clone)]
pub struct ElfImage<'a> {
    bytes: &'a [u8],
    entry: u64,
    phdrs: Vec<ProgramHeader>,
}

impl<'a> ElfImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.len() < 64 {
            return Err(ElfError::TooShort);
        }
        if &bytes[..4] != b"\x7fELF" {
            return Err(ElfError::BadMagic);
        }
        if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB || bytes[6] != 1 {
            return Err(ElfError::UnsupportedFormat);
        }
        if le32(bytes, 20)? != 1 {
            return Err(ElfError::UnsupportedFormat);
        }

        let e_type = le16(bytes, 16)?;
        if e_type != ET_DYN {
            return Err(ElfError::NotSharedObject(e_type));
        }
        let e_machine = le16(bytes, 18)?;
        if e_machine != EM_AARCH64 {
            return Err(ElfError::UnsupportedMachine(e_machine));
        }
        let e_entry = le64(bytes, 24)?;
        let e_phoff = le64(bytes, 32)?;
        let e_phentsize = le16(bytes, 54)?;
        let e_phnum = le16(bytes, 56)?;

        if e_phentsize as usize != 56 {
            return Err(ElfError::BadProgramHeaderSize(e_phentsize));
        }
        if e_phnum == 0 || e_phnum == 0xffff {
            return Err(ElfError::NoLoadSegments);
        }

        let table_bytes = (e_phnum as u64)
            .checked_mul(56)
            .ok_or(ElfError::ProgramHeadersOutOfBounds)?;
        let table_end = e_phoff
            .checked_add(table_bytes)
            .ok_or(ElfError::ProgramHeadersOutOfBounds)?;
        if table_end > bytes.len() as u64 {
            return Err(ElfError::ProgramHeadersOutOfBounds);
        }

        let mut phdrs = Vec::with_capacity(e_phnum as usize);
        for index in 0..e_phnum as usize {
            let base = e_phoff as usize + index * 56;
            let ph = ProgramHeader {
                p_type: le32(bytes, base)?,
                flags: le32(bytes, base + 4)?,
                offset: le64(bytes, base + 8)?,
                vaddr: le64(bytes, base + 16)?,
                paddr: le64(bytes, base + 24)?,
                filesz: le64(bytes, base + 32)?,
                memsz: le64(bytes, base + 40)?,
                align: le64(bytes, base + 48)?,
            };
            validate_segment(bytes.len() as u64, index, &ph)?;
            phdrs.push(ph);
        }

        if !phdrs.iter().any(ProgramHeader::is_load) {
            return Err(ElfError::NoLoadSegments);
        }

        Ok(Self {
            bytes,
            entry: e_entry,
            phdrs,
        })
    }

    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[must_use]
    pub fn entry(&self) -> u64 {
        self.entry
    }

    #[must_use]
    pub fn program_headers(&self) -> &[ProgramHeader] {
        &self.phdrs
    }

    pub fn load_segments(&self) -> impl Iterator<Item = &ProgramHeader> {
        self.phdrs.iter().filter(|ph| ph.is_load())
    }

    /// 排一份页对齐的装载计划。`page_size` 传 4096、16384 或 65536。
    pub fn plan(&self, page_size: u64) -> Result<LoadPlan, ElfError> {
        if !page_size.is_power_of_two() || !(4096..=65536).contains(&page_size) {
            return Err(ElfError::BadPageSize(page_size));
        }

        let mut segments = Vec::new();
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;

        for ph in self.load_segments() {
            let map_start = align_down(ph.vaddr, page_size);
            let raw_end = ph.vaddr.checked_add(ph.memsz).ok_or(ElfError::Overflow)?;
            let map_end = align_up(raw_end, page_size)?;
            let map_size = map_end - map_start;
            if map_size == 0 {
                return Err(ElfError::BadSegment {
                    index: segments.len(),
                    reason: "空段",
                });
            }
            min_vaddr = min_vaddr.min(map_start);
            max_vaddr = max_vaddr.max(map_end);
            segments.push(PlannedSegment {
                vaddr: ph.vaddr,
                map_vaddr: map_start,
                map_size,
                file_offset: ph.offset,
                file_size: ph.filesz,
                mem_size: ph.memsz,
                flags: ph.flags,
            });
        }

        if segments.is_empty() {
            return Err(ElfError::NoLoadSegments);
        }

        for (index, seg) in segments.iter().enumerate() {
            let seg_end = seg.map_vaddr + seg.map_size;
            for (other_index, other) in segments.iter().enumerate() {
                if index != other_index
                    && seg.map_vaddr < other.map_vaddr + other.map_size
                    && other.map_vaddr < seg_end
                {
                    return Err(ElfError::BadSegment {
                        index,
                        reason: "装载页重叠",
                    });
                }
            }
        }

        if self.entry != 0 {
            let entry_ok = segments.iter().any(|seg| {
                let file_end = seg.vaddr.saturating_add(seg.file_size);
                seg.flags & PF_X != 0 && self.entry >= seg.vaddr && self.entry < file_end
            });
            if !entry_ok {
                return Err(ElfError::BadEntry { entry: self.entry });
            }
        }

        Ok(LoadPlan {
            page_size,
            min_vaddr,
            max_vaddr,
            total_size: max_vaddr - min_vaddr,
            entry: self.entry,
            segments,
        })
    }

    /// 解开 PT_DYNAMIC：依赖、符号表、哈希表、重定位、初始化数组和 TLS。
    pub fn linkage(&self) -> Result<Linkage<'a>, ElfError> {
        linkage::parse_linkage(self.bytes, &self.phdrs)
    }

    /// 把文件偏移换成虚拟地址。表里找不到就返回 `None`。
    #[must_use]
    pub fn vaddr_of_offset(&self, offset: u64) -> Option<u64> {
        self.load_segments().find_map(|ph| {
            if offset >= ph.offset && offset < ph.offset.checked_add(ph.filesz)? {
                ph.vaddr.checked_add(offset - ph.offset)
            } else {
                None
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedSegment {
    pub vaddr: u64,
    pub map_vaddr: u64,
    pub map_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    pub page_size: u64,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub total_size: u64,
    pub entry: u64,
    pub segments: Vec<PlannedSegment>,
}

impl LoadPlan {
    #[must_use]
    pub fn relocatable(&self, bias: u64) -> Option<Vec<PlannedSegment>> {
        let mut out = Vec::with_capacity(self.segments.len());
        for seg in &self.segments {
            let vaddr = seg.vaddr.checked_add(bias)?;
            let map_vaddr = seg.map_vaddr.checked_add(bias)?;
            map_vaddr.checked_add(seg.map_size)?;
            out.push(PlannedSegment {
                vaddr,
                map_vaddr,
                ..*seg
            });
        }
        Some(out)
    }
}

fn validate_segment(file_len: u64, index: usize, ph: &ProgramHeader) -> Result<(), ElfError> {
    let end = ph.offset.checked_add(ph.filesz).ok_or(ElfError::Overflow)?;
    if end > file_len {
        return Err(ElfError::BadSegment {
            index,
            reason: "段越出文件",
        });
    }
    if ph.is_load() {
        if ph.memsz == 0 {
            return Err(ElfError::BadSegment {
                index,
                reason: "PT_LOAD 的 memsz 是 0",
            });
        }
        if ph.filesz > ph.memsz {
            return Err(ElfError::BadSegment {
                index,
                reason: "filesz 比 memsz 大",
            });
        }
        if ph.align != 0 && !ph.align.is_power_of_two() {
            return Err(ElfError::BadSegment {
                index,
                reason: "p_align 不是 2 的幂",
            });
        }
        ph.vaddr.checked_add(ph.memsz).ok_or(ElfError::Overflow)?;
    } else if ph.align != 0 && !ph.align.is_power_of_two() {
        return Err(ElfError::BadSegment {
            index,
            reason: "p_align 不是 2 的幂",
        });
    }
    Ok(())
}

/// 常用页大小。16KB 页设备直接传 16384。
pub const PAGE_4K: u64 = 4096;
pub const PAGE_16K: u64 = 16 * 1024;

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

fn align_up(value: u64, align: u64) -> Result<u64, ElfError> {
    let mask = align - 1;
    let rem = value & mask;
    if rem == 0 {
        Ok(value)
    } else {
        value.checked_add(align - rem).ok_or(ElfError::Overflow)
    }
}

fn le16(bytes: &[u8], at: usize) -> Result<u16, ElfError> {
    let b = bytes.get(at..at + 2).ok_or(ElfError::TooShort)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn le32(bytes: &[u8], at: usize) -> Result<u32, ElfError> {
    let b = bytes.get(at..at + 4).ok_or(ElfError::TooShort)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le64(bytes: &[u8], at: usize) -> Result<u64, ElfError> {
    let b = bytes.get(at..at + 8).ok_or(ElfError::TooShort)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(b);
    Ok(u64::from_le_bytes(buf))
}
