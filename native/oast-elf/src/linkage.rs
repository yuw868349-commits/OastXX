//! 动态段、符号表、哈希表和重定位表。
//!
//! 只读文件和算地址，不映射内存。真正装载之前，先把要干的事盘清楚。

use std::ops::Range;

use crate::{ElfError, PF_X, PT_DYNAMIC, PT_GNU_RELRO, PT_LOAD, PT_TLS, ProgramHeader};

const SYM_ENTRY_SIZE: u64 = 24;
const RELA_ENTRY_SIZE: u64 = 24;
const RELR_ENTRY_SIZE: u64 = 8;
const MAX_SYMBOLS: usize = 2_000_000;
const MAX_RELOCATIONS: usize = 2_000_000;
const MAX_DYNAMIC_BYTES: u64 = 1024 * 1024;
const MAX_STRING_TABLE: u64 = 32 * 1024 * 1024;
const MAX_NEEDED: usize = 512;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_HASH: u64 = 4;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_INIT: u64 = 12;
const DT_FINI: u64 = 13;
const DT_SONAME: u64 = 14;
const DT_PLTREL: u64 = 20;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_BIND_NOW: u64 = 24;
const DT_INIT_ARRAY: u64 = 25;
const DT_FINI_ARRAY: u64 = 26;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_FINI_ARRAYSZ: u64 = 28;
const DT_FLAGS: u64 = 30;
const DT_PREINIT_ARRAY: u64 = 32;
const DT_PREINIT_ARRAYSZ: u64 = 33;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DT_REL: u64 = 17;
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
const DT_ANDROID_RELR: u64 = 0x6ffe_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6ffe_e001;
const DT_ANDROID_RELRENT: u64 = 0x6ffe_e003;
const DF_TEXTREL: u64 = 0x4;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

const APS2_MAGIC: &[u8; 4] = b"APS2";
const GROUPED_BY_INFO: u64 = 1;
const GROUPED_BY_OFFSET_DELTA: u64 = 2;
const GROUPED_BY_ADDEND: u64 = 4;
const GROUP_HAS_ADDEND: u64 = 8;

/// 一条 `Elf64_Rela`，已经按 AArch64 规则解开了类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    pub kind: RelocKind,
    pub symbol: u32,
    pub addend: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    Abs64,
    Abs32,
    Copy,
    GlobDat,
    JumpSlot,
    Relative,
    TlsDtpMod64,
    TlsDtpOff64,
    TlsTpOff64,
    TlsDesc,
    IRelative,
    Unknown(u32),
}

impl RelocKind {
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            257 => Self::Abs64,
            258 => Self::Abs32,
            1024 => Self::Copy,
            1025 => Self::GlobDat,
            1026 => Self::JumpSlot,
            1027 => Self::Relative,
            1028 => Self::TlsDtpMod64,
            1029 => Self::TlsDtpOff64,
            1030 => Self::TlsTpOff64,
            1031 => Self::TlsDesc,
            1032 => Self::IRelative,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub const fn needs_symbol(self) -> bool {
        matches!(
            self,
            Self::Abs64
                | Self::Abs32
                | Self::Copy
                | Self::GlobDat
                | Self::JumpSlot
                | Self::TlsDtpMod64
                | Self::TlsDtpOff64
                | Self::TlsTpOff64
                | Self::TlsDesc
        )
    }
}

/// 动态符号表里的一个符号。`name` 借用文件里的字符串表。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol<'a> {
    pub name: &'a str,
    pub value: u64,
    pub size: u64,
    pub info: u8,
    pub other: u8,
    pub shndx: u16,
}

impl Symbol<'_> {
    #[must_use]
    pub const fn binding(self) -> u8 {
        self.info >> 4
    }

    #[must_use]
    pub const fn kind(self) -> u8 {
        self.info & 0x0f
    }

    #[must_use]
    pub const fn is_defined(self) -> bool {
        self.shndx != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsInfo {
    pub offset: u64,
    pub vaddr: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

struct GnuHash<'a> {
    bloom: &'a [u8],
    buckets: &'a [u8],
    chains: &'a [u8],
    bloom_size: usize,
    bloom_shift: u32,
    nbuckets: usize,
    symoffset: u32,
}

struct SysvHash<'a> {
    buckets: &'a [u8],
    chains: &'a [u8],
    nbucket: usize,
    nchain: usize,
}

/// 一个 ELF 的动态链接信息。表都借用原文件字节，不复制。
pub struct Linkage<'a> {
    strtab: &'a [u8],
    symtab: &'a [u8],
    sym_count: usize,
    gnu_hash: Option<GnuHash<'a>>,
    sysv_hash: Option<SysvHash<'a>>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub relocations: Vec<Relocation>,
    /// RELR 里的相对重定位地址，加数在目标页内存里。
    pub relr: Vec<u64>,
    pub init: Option<u64>,
    pub fini: Option<u64>,
    pub init_array: Option<Range<u64>>,
    pub fini_array: Option<Range<u64>>,
    pub preinit_array: Option<Range<u64>>,
    pub relro: Option<Range<u64>>,
    pub tls: Option<TlsInfo>,
    pub flags: u64,
    pub flags_1: u64,
    pub bind_now: bool,
    pub has_text_relocations: bool,
}

impl<'a> Linkage<'a> {
    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.sym_count
    }

    pub fn symbol(&self, index: usize) -> Result<Symbol<'a>, ElfError> {
        if index >= self.sym_count {
            return Err(ElfError::BadSymbol(index));
        }
        let start = index
            .checked_mul(SYM_ENTRY_SIZE as usize)
            .ok_or(ElfError::BadSymbol(index))?;
        let entry = self
            .symtab
            .get(start..start + SYM_ENTRY_SIZE as usize)
            .ok_or(ElfError::BadSymbol(index))?;
        let name_off = u32_at(entry, 0).ok_or(ElfError::BadString)?;
        let name = string_at(self.strtab, u64::from(name_off))?;
        let info = *entry.get(4).ok_or(ElfError::BadSymbol(index))?;
        let other = *entry.get(5).ok_or(ElfError::BadSymbol(index))?;
        let shndx = u16_at(entry, 6).ok_or(ElfError::BadSymbol(index))?;
        Ok(Symbol {
            name,
            info,
            other,
            shndx,
            value: u64_at(entry, 8).ok_or(ElfError::BadSymbol(index))?,
            size: u64_at(entry, 16).ok_or(ElfError::BadSymbol(index))?,
        })
    }

    pub fn find_symbol(&self, name: &str) -> Result<Option<Symbol<'a>>, ElfError> {
        if let Some(hash) = &self.gnu_hash {
            return self.find_gnu(name, hash);
        }
        if let Some(hash) = &self.sysv_hash {
            return self.find_sysv(name, hash);
        }
        Err(ElfError::NoSymbolHash)
    }

    fn find_gnu(&self, name: &str, hash: &GnuHash<'a>) -> Result<Option<Symbol<'a>>, ElfError> {
        let value = gnu_hash(name.as_bytes());
        let bloom_index = ((value / 64) as usize) % hash.bloom_size;
        let word = u64_at(hash.bloom, bloom_index * 8).ok_or(ElfError::BadDynamic("GNU bloom"))?;
        let bit1 = 1u64 << (value % 64);
        let bit2 = 1u64 << ((value >> hash.bloom_shift) % 64);
        if word & (bit1 | bit2) != (bit1 | bit2) {
            return Ok(None);
        }

        let bucket_index = value as usize % hash.nbuckets;
        let bucket =
            u32_at(hash.buckets, bucket_index * 4).ok_or(ElfError::BadDynamic("GNU bucket"))?;
        if bucket == 0 || bucket < hash.symoffset {
            return Ok(None);
        }
        let mut chain_index = (bucket - hash.symoffset) as usize;
        let mut symbol_index = bucket as usize;
        loop {
            let word =
                u32_at(hash.chains, chain_index * 4).ok_or(ElfError::BadDynamic("GNU chain"))?;
            if (value | 1) == (word | 1) && symbol_index < self.sym_count {
                let symbol = self.symbol(symbol_index)?;
                if symbol.name == name && symbol.is_defined() {
                    return Ok(Some(symbol));
                }
            }
            if word & 1 != 0 {
                return Ok(None);
            }
            chain_index += 1;
            symbol_index += 1;
            if symbol_index >= self.sym_count {
                return Ok(None);
            }
        }
    }

    fn find_sysv(&self, name: &str, hash: &SysvHash<'a>) -> Result<Option<Symbol<'a>>, ElfError> {
        if hash.nbucket == 0 {
            return Err(ElfError::BadDynamic("SysV nbucket"));
        }
        let index = (elf_hash(name.as_bytes()) as usize) % hash.nbucket;
        let mut symbol =
            u32_at(hash.buckets, index * 4).ok_or(ElfError::BadDynamic("SysV bucket"))?;
        let mut steps = 0usize;
        while symbol != 0 {
            let symbol_index = symbol as usize;
            if symbol_index >= hash.nchain || symbol_index >= self.sym_count {
                return Err(ElfError::BadDynamic("SysV chain"));
            }
            let item = self.symbol(symbol_index)?;
            if item.name == name && item.is_defined() {
                return Ok(Some(item));
            }
            symbol =
                u32_at(hash.chains, symbol_index * 4).ok_or(ElfError::BadDynamic("SysV chain"))?;
            steps += 1;
            if steps > hash.nchain {
                return Err(ElfError::BadDynamic("SysV cycle"));
            }
        }
        Ok(None)
    }
}

struct DynamicRaw {
    needed: Vec<u64>,
    soname: Option<u64>,
    strtab: Option<u64>,
    strsz: Option<u64>,
    symtab: Option<u64>,
    syment: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
    rela: Option<u64>,
    relasz: Option<u64>,
    relaent: Option<u64>,
    android_rela: Option<u64>,
    android_relasz: Option<u64>,
    jmprel: Option<u64>,
    pltrelsz: Option<u64>,
    pltrel: Option<u64>,
    relr: Option<u64>,
    relrsz: Option<u64>,
    relrent: Option<u64>,
    init: Option<u64>,
    fini: Option<u64>,
    init_array: Option<u64>,
    init_array_sz: Option<u64>,
    fini_array: Option<u64>,
    fini_array_sz: Option<u64>,
    preinit_array: Option<u64>,
    preinit_array_sz: Option<u64>,
    flags: Option<u64>,
    flags_1: Option<u64>,
    bind_now: bool,
    textrel: bool,
}

impl DynamicRaw {
    fn new() -> Self {
        Self {
            needed: Vec::new(),
            soname: None,
            strtab: None,
            strsz: None,
            symtab: None,
            syment: None,
            hash: None,
            gnu_hash: None,
            rela: None,
            relasz: None,
            relaent: None,
            android_rela: None,
            android_relasz: None,
            jmprel: None,
            pltrelsz: None,
            pltrel: None,
            relr: None,
            relrsz: None,
            relrent: None,
            init: None,
            fini: None,
            init_array: None,
            init_array_sz: None,
            fini_array: None,
            fini_array_sz: None,
            preinit_array: None,
            preinit_array_sz: None,
            flags: None,
            flags_1: None,
            bind_now: false,
            textrel: false,
        }
    }
}

pub(crate) fn parse_linkage<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
) -> Result<Linkage<'a>, ElfError> {
    let dynamic =
        single_segment(phdrs, PT_DYNAMIC, "多个 PT_DYNAMIC")?.ok_or(ElfError::NoDynamic)?;
    if dynamic.filesz == 0 || dynamic.filesz > MAX_DYNAMIC_BYTES || dynamic.filesz % 16 != 0 {
        return Err(ElfError::BadDynamic("动态段大小"));
    }
    let dyn_start = usize::try_from(dynamic.offset).map_err(|_| ElfError::Overflow)?;
    let dyn_len = usize::try_from(dynamic.filesz).map_err(|_| ElfError::Overflow)?;
    let dyn_bytes = bytes
        .get(dyn_start..dyn_start.checked_add(dyn_len).ok_or(ElfError::Overflow)?)
        .ok_or(ElfError::BadDynamic("动态段越界"))?;

    let raw = parse_dynamic_entries(dyn_bytes)?;

    let strtab = match (raw.strtab, raw.strsz) {
        (Some(vaddr), Some(size)) if size > 0 && size <= MAX_STRING_TABLE => {
            vaddr_slice(bytes, phdrs, vaddr, size)?
        }
        _ => return Err(ElfError::BadDynamic("缺字符串表")),
    };

    let mut needed = Vec::with_capacity(raw.needed.len());
    if raw.needed.len() > MAX_NEEDED {
        return Err(ElfError::BadDynamic("依赖太多"));
    }
    for &offset in &raw.needed {
        needed.push(string_at(strtab, offset)?.to_owned());
    }
    let soname = match raw.soname {
        Some(offset) => {
            let text = string_at(strtab, offset)?;
            if text.is_empty() {
                None
            } else {
                Some(text.to_owned())
            }
        }
        None => None,
    };

    if raw.syment != Some(SYM_ENTRY_SIZE) {
        return Err(ElfError::BadDynamic("DT_SYMENT"));
    }
    let symtab_vaddr = raw.symtab.ok_or(ElfError::BadDynamic("缺符号表"))?;

    let (gnu_hash, gnu_count) = match raw.gnu_hash {
        Some(vaddr) => {
            let (hash, count) = parse_gnu_hash(bytes, phdrs, vaddr)?;
            (Some(hash), count)
        }
        None => (None, 0),
    };
    let (sysv_hash, sysv_count) = match raw.hash {
        Some(vaddr) => {
            let (hash, count) = parse_sysv_hash(bytes, phdrs, vaddr)?;
            (Some(hash), count)
        }
        None => (None, 0),
    };

    let sym_count = sysv_count.max(gnu_count);
    if sym_count > MAX_SYMBOLS {
        return Err(ElfError::BadDynamic("符号太多"));
    }
    let symtab_len = (sym_count as u64)
        .checked_mul(SYM_ENTRY_SIZE)
        .ok_or(ElfError::Overflow)?;
    let symtab = if symtab_len == 0 {
        &[][..]
    } else {
        vaddr_slice(bytes, phdrs, symtab_vaddr, symtab_len)?
    };

    let mut relocations = Vec::new();
    let packed = raw.android_rela.is_some() || raw.android_relasz.is_some();
    if packed {
        if raw.rela.is_some() || raw.relasz.is_some() {
            return Err(ElfError::BadDynamic("RELA 和 ANDROID_RELA 同时存在"));
        }
        if let Some(ent) = raw.relaent {
            if ent != RELA_ENTRY_SIZE {
                return Err(ElfError::BadDynamic("DT_RELAENT"));
            }
        }
        parse_android_rela(
            bytes,
            phdrs,
            raw.android_rela,
            raw.android_relasz,
            sym_count,
            &mut relocations,
        )?;
    } else {
        parse_rela_entries(
            bytes,
            phdrs,
            raw.rela,
            raw.relasz,
            raw.relaent,
            sym_count,
            &mut relocations,
        )?;
    }

    if let Some(size) = raw.pltrelsz.filter(|size| *size > 0) {
        if raw.pltrel != Some(DT_RELA) {
            return Err(ElfError::BadDynamic("DT_PLTREL 不是 RELA"));
        }
        let jmprel = raw.jmprel.ok_or(ElfError::BadDynamic("缺 DT_JMPREL"))?;
        let main_rela = if packed {
            raw.android_rela
                .map(|addr| (addr, raw.android_relasz.unwrap_or(0)))
        } else {
            raw.rela.map(|addr| (addr, raw.relasz.unwrap_or(0)))
        };
        if let Some((rela, rela_size)) = main_rela.filter(|(_, size)| *size > 0) {
            let rela_end = rela.checked_add(rela_size).ok_or(ElfError::Overflow)?;
            let plt_end = jmprel.checked_add(size).ok_or(ElfError::Overflow)?;
            if rela < plt_end && jmprel < rela_end {
                return Err(ElfError::BadRelocation("RELA 和 JMPREL 重叠"));
            }
        }
        parse_rela_entries(
            bytes,
            phdrs,
            Some(jmprel),
            Some(size),
            raw.relaent,
            sym_count,
            &mut relocations,
        )?;
    } else if raw.pltrelsz.is_none() && raw.jmprel.is_some() {
        return Err(ElfError::BadDynamic("JMPREL 和大小不配对"));
    }

    if relocations.len() > MAX_RELOCATIONS {
        return Err(ElfError::BadRelocation("重定位太多"));
    }

    let relr = parse_relr(bytes, phdrs, &raw)?;

    let init = validate_code_optional(phdrs, raw.init)?;
    let fini = validate_code_optional(phdrs, raw.fini)?;
    let init_array = parse_array_range(
        bytes,
        phdrs,
        raw.init_array,
        raw.init_array_sz,
        "init_array",
    )?;
    let fini_array = parse_array_range(
        bytes,
        phdrs,
        raw.fini_array,
        raw.fini_array_sz,
        "fini_array",
    )?;
    let preinit_array = parse_array_range(
        bytes,
        phdrs,
        raw.preinit_array,
        raw.preinit_array_sz,
        "preinit_array",
    )?;

    let relro = match single_segment(phdrs, PT_GNU_RELRO, "多个 PT_GNU_RELRO")? {
        Some(seg) => {
            if seg.memsz == 0 {
                return Err(ElfError::BadDynamic("PT_GNU_RELRO 大小"));
            }
            let end = seg.vaddr.checked_add(seg.memsz).ok_or(ElfError::Overflow)?;
            Some(seg.vaddr..end)
        }
        None => None,
    };

    let tls = match single_segment(phdrs, PT_TLS, "多个 PT_TLS")? {
        Some(seg) => {
            if seg.memsz == 0
                || seg.filesz > seg.memsz
                || seg
                    .offset
                    .checked_add(seg.filesz)
                    .ok_or(ElfError::Overflow)?
                    > bytes.len() as u64
                || (seg.align != 0 && !seg.align.is_power_of_two())
            {
                return Err(ElfError::BadDynamic("PT_TLS 不合法"));
            }
            Some(TlsInfo {
                offset: seg.offset,
                vaddr: seg.vaddr,
                file_size: seg.filesz,
                mem_size: seg.memsz,
                align: seg.align,
            })
        }
        None => None,
    };

    let flags = raw.flags.unwrap_or(0);
    let flags_1 = raw.flags_1.unwrap_or(0);
    let bind_now = raw.bind_now || flags & DF_BIND_NOW != 0 || flags_1 & DF_1_NOW != 0;
    let has_text_relocations = raw.textrel || flags & DF_TEXTREL != 0;

    Ok(Linkage {
        strtab,
        symtab,
        sym_count,
        gnu_hash,
        sysv_hash,
        soname,
        needed,
        relocations,
        relr,
        init,
        fini,
        init_array,
        fini_array,
        preinit_array,
        relro,
        tls,
        flags,
        flags_1,
        bind_now,
        has_text_relocations,
    })
}

fn parse_dynamic_entries(bytes: &[u8]) -> Result<DynamicRaw, ElfError> {
    let mut raw = DynamicRaw::new();
    let mut saw_null = false;
    let count = bytes.len() / 16;
    for index in 0..count {
        let base = index * 16;
        let tag = u64_at(bytes, base).ok_or(ElfError::BadDynamic("动态项截断"))?;
        let value = u64_at(bytes, base + 8).ok_or(ElfError::BadDynamic("动态项截断"))?;
        if tag == DT_NULL {
            saw_null = true;
            break;
        }
        match tag {
            DT_NEEDED => raw.needed.push(value),
            DT_SONAME => fill(&mut raw.soname, value, "DT_SONAME")?,
            DT_STRTAB => fill(&mut raw.strtab, value, "DT_STRTAB")?,
            DT_STRSZ => fill(&mut raw.strsz, value, "DT_STRSZ")?,
            DT_SYMTAB => fill(&mut raw.symtab, value, "DT_SYMTAB")?,
            DT_SYMENT => fill(&mut raw.syment, value, "DT_SYMENT")?,
            DT_HASH => fill(&mut raw.hash, value, "DT_HASH")?,
            DT_GNU_HASH => fill(&mut raw.gnu_hash, value, "DT_GNU_HASH")?,
            DT_RELA => fill(&mut raw.rela, value, "DT_RELA")?,
            DT_RELASZ => fill(&mut raw.relasz, value, "DT_RELASZ")?,
            DT_RELAENT => fill(&mut raw.relaent, value, "DT_RELAENT")?,
            DT_ANDROID_RELA => fill(&mut raw.android_rela, value, "DT_ANDROID_RELA")?,
            DT_ANDROID_RELASZ => fill(&mut raw.android_relasz, value, "DT_ANDROID_RELASZ")?,
            DT_JMPREL => fill(&mut raw.jmprel, value, "DT_JMPREL")?,
            DT_PLTRELSZ => fill(&mut raw.pltrelsz, value, "DT_PLTRELSZ")?,
            DT_PLTREL => fill(&mut raw.pltrel, value, "DT_PLTREL")?,
            DT_RELR | DT_ANDROID_RELR => fill(&mut raw.relr, value, "DT_RELR")?,
            DT_RELRSZ | DT_ANDROID_RELRSZ => fill(&mut raw.relrsz, value, "DT_RELRSZ")?,
            DT_RELRENT | DT_ANDROID_RELRENT => fill(&mut raw.relrent, value, "DT_RELRENT")?,
            DT_INIT => fill(&mut raw.init, value, "DT_INIT")?,
            DT_FINI => fill(&mut raw.fini, value, "DT_FINI")?,
            DT_INIT_ARRAY => fill(&mut raw.init_array, value, "DT_INIT_ARRAY")?,
            DT_INIT_ARRAYSZ => fill(&mut raw.init_array_sz, value, "DT_INIT_ARRAYSZ")?,
            DT_FINI_ARRAY => fill(&mut raw.fini_array, value, "DT_FINI_ARRAY")?,
            DT_FINI_ARRAYSZ => fill(&mut raw.fini_array_sz, value, "DT_FINI_ARRAYSZ")?,
            DT_PREINIT_ARRAY => fill(&mut raw.preinit_array, value, "DT_PREINIT_ARRAY")?,
            DT_PREINIT_ARRAYSZ => fill(&mut raw.preinit_array_sz, value, "DT_PREINIT_ARRAYSZ")?,
            DT_FLAGS => fill(&mut raw.flags, value, "DT_FLAGS")?,
            DT_FLAGS_1 => fill(&mut raw.flags_1, value, "DT_FLAGS_1")?,
            DT_BIND_NOW => raw.bind_now = true,
            DT_TEXTREL => raw.textrel = true,
            DT_REL | DT_ANDROID_REL | DT_ANDROID_RELSZ => {
                return Err(ElfError::UnsupportedDynamic(tag));
            }
            _ => {}
        }
    }
    if !saw_null {
        return Err(ElfError::BadDynamic("动态段没有 DT_NULL"));
    }
    Ok(raw)
}

fn fill(slot: &mut Option<u64>, value: u64, name: &'static str) -> Result<(), ElfError> {
    if slot.replace(value).is_some() {
        return Err(ElfError::BadDynamic(name));
    }
    Ok(())
}

fn parse_gnu_hash<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    vaddr: u64,
) -> Result<(GnuHash<'a>, usize), ElfError> {
    let tail = vaddr_tail(bytes, phdrs, vaddr)?;
    if tail.len() < 16 {
        return Err(ElfError::BadDynamic("GNU 哈希表头"));
    }
    let nbuckets = u32_at(tail, 0).ok_or(ElfError::BadDynamic("GNU 头"))? as usize;
    let symoffset = u32_at(tail, 4).ok_or(ElfError::BadDynamic("GNU 头"))?;
    let bloom_size = u32_at(tail, 8).ok_or(ElfError::BadDynamic("GNU 头"))? as usize;
    let bloom_shift = u32_at(tail, 12).ok_or(ElfError::BadDynamic("GNU 头"))?;
    if nbuckets == 0 || bloom_size == 0 || bloom_size > MAX_SYMBOLS || nbuckets > MAX_SYMBOLS {
        return Err(ElfError::BadDynamic("GNU 哈希尺寸"));
    }
    if bloom_shift >= 64 || symoffset as usize > MAX_SYMBOLS {
        return Err(ElfError::BadDynamic("GNU 哈希参数"));
    }

    let bloom_len = bloom_size.checked_mul(8).ok_or(ElfError::Overflow)?;
    let buckets_len = nbuckets.checked_mul(4).ok_or(ElfError::Overflow)?;
    let buckets_start = 16usize.checked_add(bloom_len).ok_or(ElfError::Overflow)?;
    let chains_start = buckets_start
        .checked_add(buckets_len)
        .ok_or(ElfError::Overflow)?;
    let bloom = tail
        .get(16..buckets_start)
        .ok_or(ElfError::BadDynamic("GNU bloom 越界"))?;
    let buckets = tail
        .get(buckets_start..chains_start)
        .ok_or(ElfError::BadDynamic("GNU bucket 越界"))?;
    let chain_tail = tail
        .get(chains_start..)
        .ok_or(ElfError::BadDynamic("GNU chain 越界"))?;

    let mut max_bucket = 0u32;
    for index in 0..nbuckets {
        let bucket = u32_at(buckets, index * 4).ok_or(ElfError::BadDynamic("GNU bucket"))?;
        max_bucket = max_bucket.max(bucket);
    }

    let chain_used = if max_bucket == 0 {
        0usize
    } else {
        if max_bucket < symoffset || max_bucket as usize > MAX_SYMBOLS {
            return Err(ElfError::BadDynamic("GNU bucket 值"));
        }
        let mut chain_index = (max_bucket - symoffset) as usize;
        loop {
            let word = u32_at(chain_tail, chain_index * 4)
                .ok_or(ElfError::BadDynamic("GNU chain 越界"))?;
            chain_index += 1;
            if chain_index > MAX_SYMBOLS {
                return Err(ElfError::BadDynamic("GNU 链太长"));
            }
            if word & 1 != 0 {
                break chain_index;
            }
        }
    };
    let chain_len = chain_used.checked_mul(4).ok_or(ElfError::Overflow)?;
    let chains = chain_tail
        .get(..chain_len)
        .ok_or(ElfError::BadDynamic("GNU chains 截断"))?;
    let count = (symoffset as usize)
        .checked_add(chain_used)
        .ok_or(ElfError::Overflow)?;
    if count > MAX_SYMBOLS {
        return Err(ElfError::BadDynamic("符号太多"));
    }
    Ok((
        GnuHash {
            bloom,
            buckets,
            chains,
            bloom_size,
            bloom_shift,
            nbuckets,
            symoffset,
        },
        count,
    ))
}

fn parse_sysv_hash<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    vaddr: u64,
) -> Result<(SysvHash<'a>, usize), ElfError> {
    let tail = vaddr_tail(bytes, phdrs, vaddr)?;
    let nbucket = u32_at(tail, 0).ok_or(ElfError::BadDynamic("SysV 头"))? as usize;
    let nchain = u32_at(tail, 4).ok_or(ElfError::BadDynamic("SysV 头"))? as usize;
    if nbucket == 0 || nchain > MAX_SYMBOLS {
        return Err(ElfError::BadDynamic("SysV 尺寸"));
    }
    let buckets_len = nbucket.checked_mul(4).ok_or(ElfError::Overflow)?;
    let chains_len = nchain.checked_mul(4).ok_or(ElfError::Overflow)?;
    let chains_at = 8usize.checked_add(buckets_len).ok_or(ElfError::Overflow)?;
    let end = chains_at
        .checked_add(chains_len)
        .ok_or(ElfError::Overflow)?;
    let pairs = tail
        .get(8..end)
        .ok_or(ElfError::BadDynamic("SysV 表越界"))?;
    let (buckets, chains) = pairs.split_at(buckets_len);
    Ok((
        SysvHash {
            buckets,
            chains,
            nbucket,
            nchain,
        },
        nchain,
    ))
}

fn parse_rela_entries(
    bytes: &[u8],
    phdrs: &[ProgramHeader],
    vaddr: Option<u64>,
    size: Option<u64>,
    ent: Option<u64>,
    sym_count: usize,
    out: &mut Vec<Relocation>,
) -> Result<(), ElfError> {
    let (vaddr, size) = match (vaddr, size) {
        (None, None) | (_, Some(0)) => return Ok(()),
        (Some(vaddr), Some(size)) => (vaddr, size),
        _ => return Err(ElfError::BadDynamic("RELA 地址和大小不配对")),
    };
    if let Some(ent) = ent {
        if ent != RELA_ENTRY_SIZE {
            return Err(ElfError::BadDynamic("DT_RELAENT"));
        }
    }
    if size % RELA_ENTRY_SIZE != 0 {
        return Err(ElfError::BadRelocation("RELA 大小"));
    }
    let slice = vaddr_slice(bytes, phdrs, vaddr, size)?;
    let count = (size / RELA_ENTRY_SIZE) as usize;
    if out.len().saturating_add(count) > MAX_RELOCATIONS {
        return Err(ElfError::BadRelocation("重定位太多"));
    }
    for read in 0..count {
        let base = read * RELA_ENTRY_SIZE as usize;
        let offset = u64_at(slice, base).ok_or(ElfError::BadRelocation("截断"))?;
        let info = u64_at(slice, base + 8).ok_or(ElfError::BadRelocation("截断"))?;
        let addend = i64_at(slice, base + 16).ok_or(ElfError::BadRelocation("截断"))?;
        push_relocation(offset, info, addend, sym_count, out)?;
    }
    Ok(())
}

fn push_relocation(
    offset: u64,
    info: u64,
    addend: i64,
    sym_count: usize,
    out: &mut Vec<Relocation>,
) -> Result<(), ElfError> {
    let raw_kind = (info & 0xffff_ffff) as u32;
    let kind = RelocKind::from_raw(raw_kind);
    let symbol = (info >> 32) as u32;
    let symbol_index = symbol as usize;
    if symbol_index != 0 && symbol_index >= sym_count {
        return Err(ElfError::BadRelocation("符号索引越界"));
    }
    if matches!(kind, RelocKind::Relative | RelocKind::IRelative) && symbol != 0 {
        return Err(ElfError::BadRelocation("相对重定位带了符号"));
    }
    out.push(Relocation {
        offset,
        kind,
        symbol,
        addend,
    });
    Ok(())
}

fn parse_android_rela(
    bytes: &[u8],
    phdrs: &[ProgramHeader],
    vaddr: Option<u64>,
    size: Option<u64>,
    sym_count: usize,
    out: &mut Vec<Relocation>,
) -> Result<(), ElfError> {
    let (vaddr, size) = match (vaddr, size) {
        (None, None) | (_, Some(0)) => return Ok(()),
        (Some(vaddr), Some(size)) => (vaddr, size),
        _ => return Err(ElfError::BadDynamic("ANDROID_RELA 地址和大小不配对")),
    };
    let slice = vaddr_slice(bytes, phdrs, vaddr, size)?;
    if slice.get(..4) != Some(APS2_MAGIC.as_slice()) {
        return Err(ElfError::BadRelocation("APS2 头"));
    }
    let mut pos = 4usize;
    let total = read_sleb128(slice, &mut pos)?;
    if total > MAX_RELOCATIONS as u64 || out.len().saturating_add(total as usize) > MAX_RELOCATIONS
    {
        return Err(ElfError::BadRelocation("重定位太多"));
    }
    let mut offset = read_sleb128(slice, &mut pos)?;
    let mut addend = 0u64;
    let mut remaining = total;
    let mut groups = 0u64;

    while remaining > 0 {
        groups += 1;
        if groups > total {
            return Err(ElfError::BadRelocation("APS2 组数"));
        }
        let group_count = read_sleb128(slice, &mut pos)?;
        if group_count == 0 || group_count > remaining {
            return Err(ElfError::BadRelocation("APS2 组大小"));
        }
        remaining -= group_count;

        let flags = read_sleb128(slice, &mut pos)?;
        if flags
            & !(GROUPED_BY_INFO | GROUPED_BY_OFFSET_DELTA | GROUPED_BY_ADDEND | GROUP_HAS_ADDEND)
            != 0
        {
            return Err(ElfError::BadRelocation("APS2 组标志"));
        }
        let grouped_by_info = flags & GROUPED_BY_INFO != 0;
        let grouped_by_offset = flags & GROUPED_BY_OFFSET_DELTA != 0;
        let grouped_by_addend = flags & GROUPED_BY_ADDEND != 0;
        let has_addend = flags & GROUP_HAS_ADDEND != 0;

        let group_offset = if grouped_by_offset {
            read_sleb128(slice, &mut pos)?
        } else {
            0
        };
        let group_info = if grouped_by_info {
            read_sleb128(slice, &mut pos)?
        } else {
            0
        };
        if grouped_by_addend && has_addend {
            addend = addend.wrapping_add(read_sleb128(slice, &mut pos)?);
        }
        if !has_addend {
            addend = 0;
        }

        for _ in 0..group_count {
            let delta = if grouped_by_offset {
                group_offset
            } else {
                read_sleb128(slice, &mut pos)?
            };
            offset = offset.wrapping_add(delta);
            let info = if grouped_by_info {
                group_info
            } else {
                read_sleb128(slice, &mut pos)?
            };
            if has_addend && !grouped_by_addend {
                addend = addend.wrapping_add(read_sleb128(slice, &mut pos)?);
            }
            push_relocation(offset, info, addend as i64, sym_count, out)?;
        }
    }

    if slice[pos..].iter().any(|&byte| byte != 0) {
        return Err(ElfError::BadRelocation("APS2 尾部多余数据"));
    }
    Ok(())
}

/// 读取有符号 LEB128，返回按 64 位补码解释的位模式。
fn read_sleb128(bytes: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes
            .get(*pos)
            .ok_or(ElfError::BadRelocation("APS2 截断"))?;
        *pos += 1;
        let low = u64::from(byte & 0x7f);
        if shift == 63 {
            let ok = if byte & 0x80 != 0 {
                false
            } else {
                low == 0 || low == 0x7f
            };
            if !ok {
                return Err(ElfError::BadRelocation("APS2 SLEB 溢出"));
            }
            result |= (low & 1) << 63;
            return Ok(result);
        }
        result |= low << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if byte & 0x40 != 0 {
                result |= u64::MAX << shift;
            }
            return Ok(result);
        }
    }
    Err(ElfError::BadRelocation("APS2 SLEB 太长"))
}

fn parse_relr(
    bytes: &[u8],
    phdrs: &[ProgramHeader],
    raw: &DynamicRaw,
) -> Result<Vec<u64>, ElfError> {
    if raw.relrsz.is_none() && raw.relr.is_some() {
        return Err(ElfError::BadDynamic("RELR 地址和大小不配对"));
    }
    let size = raw.relrsz.unwrap_or(0);
    if size == 0 {
        return Ok(Vec::new());
    }
    let vaddr = raw.relr.ok_or(ElfError::BadDynamic("缺 DT_RELR"))?;
    if let Some(ent) = raw.relrent {
        if ent != RELR_ENTRY_SIZE {
            return Err(ElfError::BadDynamic("DT_RELRENT"));
        }
    }
    if size % RELR_ENTRY_SIZE != 0 {
        return Err(ElfError::BadRelocation("RELR 大小"));
    }
    let slice = vaddr_slice(bytes, phdrs, vaddr, size)?;
    let count = (size / RELR_ENTRY_SIZE) as usize;
    let mut out = Vec::new();
    let mut where_next: Option<u64> = None;
    for index in 0..count {
        let entry = u64_at(slice, index * 8).ok_or(ElfError::BadRelocation("RELR 截断"))?;
        if entry & 1 == 0 {
            out.push(entry);
            where_next = Some(entry.checked_add(8).ok_or(ElfError::Overflow)?);
            if out.len() > MAX_RELOCATIONS {
                return Err(ElfError::BadRelocation("重定位太多"));
            }
        } else {
            let base = where_next.ok_or(ElfError::BadRelocation("RELR 开头是位图"))?;
            let mut bits = entry >> 1;
            let mut bit = 0u64;
            while bits != 0 {
                if bits & 1 != 0 {
                    let addr = base
                        .checked_add(bit.checked_mul(8).ok_or(ElfError::Overflow)?)
                        .ok_or(ElfError::Overflow)?;
                    out.push(addr);
                    if out.len() > MAX_RELOCATIONS {
                        return Err(ElfError::BadRelocation("重定位太多"));
                    }
                }
                bits >>= 1;
                bit += 1;
            }
            where_next = Some(base.checked_add(63 * 8).ok_or(ElfError::Overflow)?);
        }
    }
    Ok(out)
}

fn validate_code_optional(
    phdrs: &[ProgramHeader],
    vaddr: Option<u64>,
) -> Result<Option<u64>, ElfError> {
    let Some(vaddr) = vaddr else {
        return Ok(None);
    };
    let ok = phdrs.iter().any(|ph| {
        ph.p_type == PT_LOAD
            && ph.flags & PF_X != 0
            && vaddr >= ph.vaddr
            && vaddr < ph.vaddr.saturating_add(ph.filesz)
    });
    if !ok {
        return Err(ElfError::BadDynamic("入口函数不在可执行段"));
    }
    Ok(Some(vaddr))
}

fn parse_array_range(
    bytes: &[u8],
    phdrs: &[ProgramHeader],
    vaddr: Option<u64>,
    size: Option<u64>,
    _name: &'static str,
) -> Result<Option<Range<u64>>, ElfError> {
    match (vaddr, size) {
        (None, None) | (_, Some(0)) => Ok(None),
        (Some(vaddr), Some(size)) => {
            if size % 8 != 0 {
                return Err(ElfError::BadDynamic("数组大小不是 8 的倍数"));
            }
            let _ = vaddr_slice(bytes, phdrs, vaddr, size)?;
            let end = vaddr.checked_add(size).ok_or(ElfError::Overflow)?;
            Ok(Some(vaddr..end))
        }
        _ => Err(ElfError::BadDynamic("数组地址和大小不配对")),
    }
}

fn single_segment<'a>(
    phdrs: &'a [ProgramHeader],
    kind: u32,
    duplicate: &'static str,
) -> Result<Option<&'a ProgramHeader>, ElfError> {
    let mut found = None;
    for ph in phdrs {
        if ph.p_type == kind {
            if found.is_some() {
                return Err(ElfError::BadDynamic(duplicate));
            }
            found = Some(ph);
        }
    }
    Ok(found)
}

fn vaddr_slice<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    vaddr: u64,
    len: u64,
) -> Result<&'a [u8], ElfError> {
    if len == 0 {
        return Ok(&[]);
    }
    let end_vaddr = vaddr.checked_add(len).ok_or(ElfError::Overflow)?;
    let seg = phdrs
        .iter()
        .find(|ph| {
            if ph.p_type != PT_LOAD {
                return false;
            }
            let Some(file_end) = ph.vaddr.checked_add(ph.filesz) else {
                return false;
            };
            vaddr >= ph.vaddr && end_vaddr <= file_end
        })
        .ok_or(ElfError::BadDynamic("地址不在文件段里"))?;
    let delta = vaddr - seg.vaddr;
    let start = seg.offset.checked_add(delta).ok_or(ElfError::Overflow)?;
    let start = usize::try_from(start).map_err(|_| ElfError::Overflow)?;
    let len_usize = usize::try_from(len).map_err(|_| ElfError::Overflow)?;
    let end = start.checked_add(len_usize).ok_or(ElfError::Overflow)?;
    bytes
        .get(start..end)
        .ok_or(ElfError::BadDynamic("文件段越界"))
}

fn vaddr_tail<'a>(
    bytes: &'a [u8],
    phdrs: &[ProgramHeader],
    vaddr: u64,
) -> Result<&'a [u8], ElfError> {
    let seg = phdrs
        .iter()
        .find(|ph| {
            if ph.p_type != PT_LOAD {
                return false;
            }
            let Some(file_end) = ph.vaddr.checked_add(ph.filesz) else {
                return false;
            };
            vaddr >= ph.vaddr && vaddr < file_end
        })
        .ok_or(ElfError::BadDynamic("表地址不在文件段里"))?;
    let delta = vaddr - seg.vaddr;
    let start = seg.offset.checked_add(delta).ok_or(ElfError::Overflow)?;
    let start = usize::try_from(start).map_err(|_| ElfError::Overflow)?;
    let seg_end = seg
        .offset
        .checked_add(seg.filesz)
        .ok_or(ElfError::Overflow)?;
    let end = usize::try_from(seg_end).map_err(|_| ElfError::Overflow)?;
    bytes
        .get(start..end)
        .ok_or(ElfError::BadDynamic("文件段越界"))
}

fn string_at(bytes: &[u8], offset: u64) -> Result<&str, ElfError> {
    let offset = usize::try_from(offset).map_err(|_| ElfError::BadString)?;
    let rest = bytes.get(offset..).ok_or(ElfError::BadString)?;
    let end = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or(ElfError::BadString)?;
    std::str::from_utf8(&rest[..end]).map_err(|_| ElfError::BadString)
}

fn gnu_hash(name: &[u8]) -> u32 {
    let mut hash = 5381u32;
    for &byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(byte));
    }
    hash
}

fn elf_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &byte in name {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn i64_at(bytes: &[u8], at: usize) -> Option<i64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    Some(i64::from_le_bytes(slice.try_into().ok()?))
}
