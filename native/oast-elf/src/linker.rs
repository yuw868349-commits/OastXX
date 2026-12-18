//! 把一组共享库串起来装进内存。
//!
//! 从入口库的 `DT_NEEDED` 往下找，先排依赖图，再统一映射、重定位、收权限，
//! 最后按依赖顺序跑构造函数。符号查找走自己这条链，不经过系统 linker。
//!
//! 入口库可以是 APK 里带进来的主 so；系统库交给 `LibrarySource` 返回 `None`，
//! 符号再从 `HostSymbols` 找。所有镜像都还在 `Linker` 手里，析构时一起 `munmap`。

use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use thiserror::Error;

use super::tls::{TlsInput, TlsLayout, TlsModule, TlsResolverStub};
use crate::properties::{BranchKind, ElfProperties, bti_target_ok};
use crate::relocate::SymbolValue;
use crate::{
    ElfError, ElfImage, Linkage, MappedImage, PF_X, RelocKind, RelocateReport, Relocation,
    RelocationContext,
};

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;
const MAX_IMAGES: usize = 512;
const MAX_NAME_LEN: usize = 4096;

/// 镜像编号，和 `Linker::add_root` 的顺序及依赖发现顺序一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageId(usize);

impl ImageId {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// 宿主命名空间里找到的符号。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSymbol {
    pub address: u64,
    /// 宿主那边是弱符号时标上，方便以后按需放开抢占。
    pub weak: bool,
}

/// 宿主符号表。一般包一层 `dlsym`。
pub trait HostSymbols {
    fn resolve(&mut self, name: &str) -> Option<HostSymbol>;
}

impl<F> HostSymbols for F
where
    F: FnMut(&str) -> Option<HostSymbol>,
{
    fn resolve(&mut self, name: &str) -> Option<HostSymbol> {
        self(name)
    }
}

/// 给 `DT_NEEDED` 找字节。
///
/// 返回 `Ok(None)` 表示这个库由宿主进程提供，不映射，只在 `HostSymbols` 里找符号。
/// 真找不到就返回 `Err`，别拿 `None` 糊弄，免得缺库被当成系统库。
pub trait LibrarySource {
    type Error: fmt::Display;

    fn open(&mut self, name: &str) -> Result<Option<Vec<u8>>, Self::Error>;
}

impl<F, E> LibrarySource for F
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, E>,
    E: fmt::Display,
{
    type Error = E;

    fn open(&mut self, name: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        self(name)
    }
}

#[derive(Debug, Error)]
pub enum LinkError {
    #[error("{0}")]
    Elf(#[from] ElfError),

    #[error("还没放入口库")]
    NoRoots,

    #[error("现在不能做这件事：{0}")]
    BadState(&'static str),

    #[error("库名不合法：{0}")]
    BadName(String),

    #[error("同名库出现两次：{0}")]
    Duplicate(String),

    #[error("库太多了，上限 {0} 个")]
    TooManyImages(usize),

    #[error("依赖 {name} 打不开：{reason}")]
    Source { name: String, reason: String },

    #[error("找不到镜像：{0}")]
    BadImage(usize),

    #[error("TLS 符号没有现成的线程内地址：{0}")]
    TlsSymbol(String),

    #[error("初始化或收尾函数不对：{0}")]
    BadHook(&'static str),

    #[error("TLS 块太小：要 {need} 字节，只有 {have} 字节")]
    TlsBlockTooSmall { need: usize, have: usize },
}

/// 一组镜像的对外档案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub id: ImageId,
    /// 有 soname 就用 soname，没有就用入口名。
    pub name: String,
    pub soname: Option<String>,
    /// 能拿来查这个镜像的所有名字。
    pub aliases: Vec<String>,
    pub needed: Vec<String>,
    pub bias: u64,
    pub size: usize,
    pub tls: Option<TlsModule>,
    pub initialized: bool,
    pub finalized: bool,
}

/// 一轮构造或析构干了多少活。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunReport {
    pub images: usize,
    pub calls: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Collecting,
    Resolved,
    Protected,
    Initialized,
    Finalized,
    Poisoned,
}

struct RootInput {
    name: String,
    bytes: Arc<Vec<u8>>,
}

struct LibMeta {
    soname: Option<String>,
    needed: Vec<String>,
}

struct RawImage {
    name: String,
    soname: Option<String>,
    aliases: Vec<String>,
    needed: Vec<String>,
    bytes: Arc<Vec<u8>>,
}

enum Dep {
    Image(ImageId),
    Host,
}

struct Discovered {
    raws: Vec<RawImage>,
    names: HashMap<String, ImageId>,
    deps: Vec<Vec<Dep>>,
    host_deps: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct Export {
    value: u64,
    binding: u8,
    kind: u8,
    shndx: u16,
}

type SymbolTables = (HashMap<String, Export>, HashMap<String, Export>);

struct SlotImage {
    name: String,
    soname: Option<String>,
    aliases: Vec<String>,
    needed: Vec<String>,
    bytes: Arc<Vec<u8>>,
    mapped: Option<MappedImage>,
    bias: u64,
    entry: Option<u64>,
    exec_ranges: Vec<(u64, u64)>,
    exports: HashMap<String, Export>,
    tls_exports: HashMap<String, Export>,
    init: Option<u64>,
    fini: Option<u64>,
    init_array: Option<Range<u64>>,
    fini_array: Option<Range<u64>>,
    tls: Option<TlsModule>,
    properties: ElfProperties,
    needs_tls_desc: bool,
    initialized: bool,
    finalized: bool,
    report: RelocateReport,
}

/// 一组已经装好、能查符号、能跑构造函数的镜像。
pub struct Linker {
    page_size: u64,
    tp_bias: u64,
    phase: Phase,
    roots: Vec<RootInput>,
    images: Vec<SlotImage>,
    names: HashMap<String, ImageId>,
    init_order: Vec<ImageId>,
    host_deps: Vec<String>,
    tls: TlsLayout,
    stub: Option<TlsResolverStub>,
}

impl Linker {
    /// 页大小传 4096、16384 或 65536。
    pub fn new(page_size: u64) -> Result<Self, LinkError> {
        if !page_size.is_power_of_two() || !(4096..=65536).contains(&page_size) {
            return Err(ElfError::BadPageSize(page_size).into());
        }
        Ok(Self {
            page_size,
            tp_bias: 0,
            phase: Phase::Collecting,
            roots: Vec::new(),
            images: Vec::new(),
            names: HashMap::new(),
            init_order: Vec::new(),
            host_deps: Vec::new(),
            tls: TlsLayout::default(),
            stub: None,
        })
    }

    /// 静态 TLS 块起点相对线程指针的偏移。默认 0。
    ///
    /// 要在 `resolve` 之前设。真机上如果线程指针后面先放自己的 TCB，就把那段长度填进来。
    pub fn set_tls_tp_bias(&mut self, bias: u64) -> Result<(), LinkError> {
        if self.phase != Phase::Collecting {
            return Err(LinkError::BadState("解析之后不能改 TLS 偏置"));
        }
        self.tp_bias = bias;
        Ok(())
    }

    /// 放一个入口库。可以放多个，先放的排在符号查找前面。
    pub fn add_root(&mut self, name: impl Into<String>, bytes: Vec<u8>) -> Result<(), LinkError> {
        if self.phase != Phase::Collecting {
            return Err(LinkError::BadState("解析之后不能再加入口库"));
        }
        let name = name.into();
        if !valid_name(&name) {
            return Err(LinkError::BadName(name));
        }
        if self.roots.iter().any(|root| root.name == name) {
            return Err(LinkError::Duplicate(name));
        }
        if self.roots.len() >= MAX_IMAGES {
            return Err(LinkError::TooManyImages(MAX_IMAGES));
        }
        self.roots.push(RootInput {
            name,
            bytes: Arc::new(bytes),
        });
        Ok(())
    }

    /// 补全依赖图，映射并重定位全部镜像。
    ///
    /// 失败时这一轮装出来的映射会全部丢掉，原有入口库还在，可以换参数再来。
    pub fn resolve<S: LibrarySource, H: HostSymbols>(
        &mut self,
        source: &mut S,
        host: &mut H,
    ) -> Result<(), LinkError> {
        if self.phase != Phase::Collecting {
            return Err(LinkError::BadState("已经解析过了"));
        }
        if self.roots.is_empty() {
            return Err(LinkError::NoRoots);
        }

        let root_count = self.roots.len();
        let Discovered {
            raws,
            names,
            deps,
            host_deps,
        } = discover(&self.roots, source)?;
        let init_order = build_init_order(raws.len(), root_count, &deps);
        let (mut slots, tls) = map_images(raws, self.page_size, self.tp_bias)?;

        let stub = if slots.iter().any(|slot| slot.needs_tls_desc) {
            Some(TlsResolverStub::new(self.page_size)?)
        } else {
            None
        };
        let stub_address = stub.as_ref().map(TlsResolverStub::address);
        let scope: Vec<ImageId> = (0..slots.len()).map(ImageId).collect();
        let cache = RefCell::new(HashMap::new());
        let host_cell = RefCell::new(host);

        // ifunc 解析器可能在别的镜像里，也可能互相调用；整个重定位期先让代码页可执行。
        for slot in &mut slots {
            let mapped = slot
                .mapped
                .as_mut()
                .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
            mapped.make_executable(true)?;
        }

        let mut pending_batches = Vec::with_capacity(init_order.len());
        for &id in &init_order {
            let mut mapped = slots[id.0]
                .mapped
                .take()
                .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
            let result = {
                let elf = ElfImage::parse(&slots[id.0].bytes)?;
                let linkage = elf.linkage()?;
                let mut ctx = ResolveCtx {
                    slots: &slots,
                    scope: &scope,
                    requester: id,
                    current: &linkage,
                    host: &host_cell,
                    tls: &tls,
                    stub: stub_address,
                    cache: &cache,
                };
                mapped.relocate_prepare(&elf, &mut ctx)
            };
            match result {
                Ok((report, pending)) => {
                    slots[id.0].report = report;
                    slots[id.0].mapped = Some(mapped);
                    pending_batches.push((id, pending));
                }
                Err(err) => return Err(err.into()),
            }
        }

        // 所有普通重定位都落完了，现在才轮到解析函数；此时哪个镜像的 GOT 都是齐的。
        for (id, pending) in pending_batches {
            if pending.is_empty() {
                continue;
            }
            let mut mapped = slots[id.0]
                .mapped
                .take()
                .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
            let result = {
                let mut ctx = PendingCtx {
                    slots: &slots,
                    cache: &cache,
                };
                mapped.relocate_pending(&pending, &mut ctx)
            };
            let extra = result?;
            let report = &mut slots[id.0].report;
            report.applied += extra.applied;
            report.ifunc += extra.ifunc;
            report.tls += extra.tls;
            slots[id.0].mapped = Some(mapped);
        }

        for slot in &mut slots {
            let mapped = slot
                .mapped
                .as_ref()
                .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
            mapped.restore_initial_permissions()?;
        }

        self.images = slots;
        self.names = names;
        self.init_order = init_order;
        self.host_deps = host_deps;
        self.tls = tls;
        self.stub = stub;
        self.roots.clear();
        self.phase = Phase::Resolved;
        Ok(())
    }

    /// 按段权限收掉写权限，打开 RELRO。构造成员之前必须先走这一步。
    pub fn protect(&mut self) -> Result<(), LinkError> {
        match self.phase {
            Phase::Protected | Phase::Initialized | Phase::Finalized => return Ok(()),
            Phase::Poisoned => return Err(LinkError::BadState("上一轮收权限把镜像弄坏了")),
            Phase::Collecting | Phase::Resolved => {}
        }
        if self.phase != Phase::Resolved {
            return Err(LinkError::BadState("先 resolve"));
        }
        for slot in &mut self.images {
            let Some(mapped) = slot.mapped.as_mut() else {
                self.phase = Phase::Poisoned;
                return Err(LinkError::Elf(ElfError::BadLayout("映射丢了")));
            };
            if let Err(err) = mapped.protect() {
                self.phase = Phase::Poisoned;
                return Err(err.into());
            }
        }
        self.phase = Phase::Protected;
        Ok(())
    }

    /// 按依赖顺序跑构造函数：`DT_INIT` 在前，`init_array` 正序在后。
    ///
    /// 先把所有函数指针验一遍，再开跑，免得跑到一半才发现指针是坏的。
    pub fn run_init(&mut self) -> Result<RunReport, LinkError> {
        match self.phase {
            Phase::Protected | Phase::Initialized => {}
            Phase::Collecting | Phase::Resolved => {
                return Err(LinkError::BadState("先 resolve 并 protect"));
            }
            Phase::Finalized => return Err(LinkError::BadState("已经析构过了，不能再初始化")),
            Phase::Poisoned => return Err(LinkError::BadState("这组镜像已经作废")),
        }

        let mut batch = Vec::new();
        for &id in &self.init_order {
            if self.images[id.0].initialized {
                continue;
            }
            batch.push((id, self.hook_calls(id, true)?));
        }

        let mut report = RunReport::default();
        for (id, calls) in batch {
            for address in calls {
                call_code(address);
                report.calls += 1;
            }
            let slot = &mut self.images[id.0];
            slot.initialized = true;
            report.images += 1;
        }
        self.phase = Phase::Initialized;
        Ok(report)
    }

    /// 按依赖的反序跑析构：`fini_array` 倒序在前，`DT_FINI` 在后。
    pub fn run_fini(&mut self) -> Result<RunReport, LinkError> {
        match self.phase {
            Phase::Initialized | Phase::Finalized => {}
            Phase::Collecting | Phase::Resolved | Phase::Protected => {
                return Err(LinkError::BadState("先跑过 run_init"));
            }
            Phase::Poisoned => return Err(LinkError::BadState("这组镜像已经作废")),
        }

        let mut batch = Vec::new();
        for &id in self.init_order.iter().rev() {
            let slot = &self.images[id.0];
            if !slot.initialized || slot.finalized {
                continue;
            }
            batch.push((id, self.hook_calls(id, false)?));
        }

        let mut report = RunReport::default();
        for (id, calls) in batch {
            for address in calls {
                call_code(address);
                report.calls += 1;
            }
            let slot = &mut self.images[id.0];
            slot.finalized = true;
            report.images += 1;
        }
        self.phase = Phase::Finalized;
        Ok(report)
    }

    #[must_use]
    pub fn find_image(&self, name: &str) -> Option<ImageId> {
        self.names.get(name).copied()
    }

    #[must_use]
    pub fn image_count(&self) -> usize {
        self.images.len()
    }

    pub fn info(&self, id: ImageId) -> Result<ImageInfo, LinkError> {
        let slot = self.image_slot(id)?;
        let mapped = slot
            .mapped
            .as_ref()
            .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
        Ok(ImageInfo {
            id,
            name: slot.name.clone(),
            soname: slot.soname.clone(),
            aliases: slot.aliases.clone(),
            needed: slot.needed.clone(),
            bias: slot.bias,
            size: mapped.size(),
            tls: slot.tls,
            initialized: slot.initialized,
            finalized: slot.finalized,
        })
    }

    pub fn entry_address(&self, id: ImageId) -> Result<Option<u64>, LinkError> {
        Ok(self.image_slot(id)?.entry)
    }

    /// 镜像声明的 AArch64 分支保护属性。
    pub fn image_properties(&self, id: ImageId) -> Result<ElfProperties, LinkError> {
        Ok(self.image_slot(id)?.properties)
    }

    pub fn relocate_report(&self, id: ImageId) -> Result<RelocateReport, LinkError> {
        Ok(self.image_slot(id)?.report)
    }

    /// 在全局查找顺序里找非 TLS 符号。
    ///
    /// 找到 ifunc 就地调一次解析函数，得先 `protect` 再查；TLS 符号直接报错。
    pub fn lookup(&self, name: &str) -> Result<Option<u64>, LinkError> {
        match self.phase {
            Phase::Collecting | Phase::Poisoned => {
                return Err(LinkError::BadState("镜像还没准备好"));
            }
            _ => {}
        }
        for (index, slot) in self.images.iter().enumerate() {
            if let Some(export) = slot.exports.get(name).copied() {
                if export.kind == STT_GNU_IFUNC && self.phase == Phase::Resolved {
                    return Err(LinkError::BadState("先 protect 再查 ifunc 符号"));
                }
                return Ok(Some(self.resolved_export_address(ImageId(index), &export)?));
            }
            if slot.tls_exports.contains_key(name) {
                return Err(LinkError::TlsSymbol(name.to_owned()));
            }
        }
        Ok(None)
    }

    #[must_use]
    pub fn tls(&self) -> &TlsLayout {
        &self.tls
    }

    #[must_use]
    pub fn host_dependencies(&self) -> &[String] {
        &self.host_deps
    }

    #[must_use]
    pub fn init_order(&self) -> &[ImageId] {
        &self.init_order
    }

    fn image_slot(&self, id: ImageId) -> Result<&SlotImage, LinkError> {
        self.images.get(id.0).ok_or(LinkError::BadImage(id.0))
    }

    fn hook_calls(&self, id: ImageId, init: bool) -> Result<Vec<u64>, LinkError> {
        let slot = self.image_slot(id)?;
        let mapped = slot
            .mapped
            .as_ref()
            .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
        let mut calls = Vec::new();
        if init {
            if let Some(vaddr) = slot.init {
                calls.push(self.code_address(mapped, vaddr)?);
            }
            if let Some(range) = &slot.init_array {
                calls.extend(self.array_entries(mapped, range)?);
            }
        } else {
            if let Some(range) = &slot.fini_array {
                let mut entries = self.array_entries(mapped, range)?;
                entries.reverse();
                calls.extend(entries);
            }
            if let Some(vaddr) = slot.fini {
                calls.push(self.code_address(mapped, vaddr)?);
            }
        }
        if slot.properties.aarch64_bti {
            for &address in &calls {
                self.check_bti_target(id, mapped, address)?;
            }
        }
        Ok(calls)
    }

    fn check_bti_target(
        &self,
        id: ImageId,
        mapped: &MappedImage,
        address: u64,
    ) -> Result<(), LinkError> {
        let slot = self.image_slot(id)?;
        let vaddr = address
            .checked_sub(slot.bias)
            .ok_or(LinkError::BadHook("BTI 入口不在镜像里"))?;
        let bytes = mapped.read(vaddr, 4)?;
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if bti_target_ok(word, BranchKind::Call) {
            Ok(())
        } else {
            Err(LinkError::BadHook("BTI 入口首条指令不对"))
        }
    }

    fn code_address(&self, mapped: &MappedImage, vaddr: u64) -> Result<u64, LinkError> {
        let address = mapped
            .address(vaddr)
            .ok_or(LinkError::BadHook("入口地址越界"))?;
        if !self.is_executable_runtime(address) {
            return Err(LinkError::BadHook("入口不在可执行段"));
        }
        Ok(address)
    }

    fn array_entries(
        &self,
        mapped: &MappedImage,
        range: &Range<u64>,
    ) -> Result<Vec<u64>, LinkError> {
        let bytes_len = range
            .end
            .checked_sub(range.start)
            .ok_or(LinkError::BadHook("数组范围反了"))?;
        let len = usize::try_from(bytes_len).map_err(|_| ElfError::Overflow)?;
        if len % 8 != 0 {
            return Err(LinkError::BadHook("数组长度不是 8 的倍数"));
        }
        let bytes = mapped.read(range.start, len)?;
        let mut out = Vec::new();
        for chunk in bytes.as_chunks::<8>().0 {
            let value = u64::from_le_bytes(*chunk);
            if value == 0 {
                continue;
            }
            if !self.is_executable_runtime(value) {
                return Err(LinkError::BadHook("数组里有不是可执行地址的项"));
            }
            out.push(value);
        }
        Ok(out)
    }

    fn is_executable_runtime(&self, address: u64) -> bool {
        self.images.iter().any(|slot| {
            slot.exec_ranges
                .iter()
                .any(|(start, end)| address >= *start && address < *end)
        })
    }

    fn resolved_export_address(&self, id: ImageId, export: &Export) -> Result<u64, LinkError> {
        if export.shndx == SHN_ABS {
            return Ok(export.value);
        }
        let slot = self.image_slot(id)?;
        let address = slot
            .bias
            .checked_add(export.value)
            .ok_or(ElfError::Overflow)?;
        if export.kind == STT_GNU_IFUNC {
            if !self.is_executable_runtime(address) {
                return Err(ElfError::BadRelocation("ifunc 解析器不在可执行段").into());
            }
            if slot.properties.aarch64_bti {
                let mapped = slot
                    .mapped
                    .as_ref()
                    .ok_or(LinkError::Elf(ElfError::BadLayout("映射丢了")))?;
                self.check_bti_target(id, mapped, address)?;
            }
            // 安全性：地址落在存活镜像的可执行段，ifunc 解析函数按 void *(*)(void) 调用。
            let value = unsafe {
                let resolve: extern "C" fn() -> u64 =
                    std::mem::transmute::<u64, extern "C" fn() -> u64>(address);
                resolve()
            };
            return Ok(value);
        }
        Ok(address)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_LEN && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn inspect(bytes: &[u8]) -> Result<LibMeta, ElfError> {
    let image = ElfImage::parse(bytes)?;
    let linkage = image.linkage()?;
    for name in &linkage.needed {
        if !valid_name(name) {
            return Err(ElfError::BadDynamic("DT_NEEDED 名字不合法"));
        }
    }
    if let Some(soname) = &linkage.soname
        && !valid_name(soname)
    {
        return Err(ElfError::BadDynamic("soname 不合法"));
    }
    Ok(LibMeta {
        soname: linkage.soname.clone(),
        needed: linkage.needed.clone(),
    })
}

fn discover<S: LibrarySource>(
    roots: &[RootInput],
    source: &mut S,
) -> Result<Discovered, LinkError> {
    let mut raws: Vec<RawImage> = Vec::new();
    let mut names: HashMap<String, ImageId> = HashMap::new();
    let mut deps: Vec<Vec<Dep>> = Vec::new();
    let mut host_deps = Vec::new();
    let mut host_set: HashSet<String> = HashSet::new();

    for root in roots {
        if raws.len() >= MAX_IMAGES {
            return Err(LinkError::TooManyImages(MAX_IMAGES));
        }
        let meta = inspect(&root.bytes)?;
        if names.contains_key(&root.name)
            || meta
                .soname
                .as_ref()
                .is_some_and(|soname| names.contains_key(soname))
        {
            return Err(LinkError::Duplicate(root.name.clone()));
        }
        let id = ImageId(raws.len());
        let mut aliases = vec![root.name.clone()];
        if let Some(soname) = &meta.soname
            && soname != &root.name
        {
            aliases.push(soname.clone());
        }
        for alias in &aliases {
            names.insert(alias.clone(), id);
        }
        let name = meta.soname.clone().unwrap_or_else(|| root.name.clone());
        raws.push(RawImage {
            name,
            soname: meta.soname,
            aliases,
            needed: meta.needed,
            bytes: root.bytes.clone(),
        });
        deps.push(Vec::new());
    }

    let mut queue: VecDeque<usize> = (0..roots.len()).collect();
    while let Some(index) = queue.pop_front() {
        let needed_list = raws[index].needed.clone();
        for needed in needed_list {
            if let Some(&existing) = names.get(&needed) {
                deps[index].push(Dep::Image(existing));
                continue;
            }
            if host_set.contains(&needed) {
                deps[index].push(Dep::Host);
                continue;
            }
            let opened = source.open(&needed).map_err(|err| LinkError::Source {
                name: needed.clone(),
                reason: err.to_string(),
            })?;
            let Some(bytes) = opened else {
                host_set.insert(needed.clone());
                host_deps.push(needed);
                deps[index].push(Dep::Host);
                continue;
            };
            let bytes = Arc::new(bytes);
            let meta = inspect(&bytes)?;
            if let Some(soname) = &meta.soname
                && let Some(&existing) = names.get(soname)
            {
                let raw = &mut raws[existing.0];
                if !raw.aliases.iter().any(|alias| alias == &needed) {
                    raw.aliases.push(needed.clone());
                }
                names.insert(needed, existing);
                deps[index].push(Dep::Image(existing));
                continue;
            }
            if meta
                .soname
                .as_ref()
                .is_some_and(|soname| host_set.contains(soname))
            {
                return Err(LinkError::Duplicate(needed));
            }
            if raws.len() >= MAX_IMAGES {
                return Err(LinkError::TooManyImages(MAX_IMAGES));
            }
            let id = ImageId(raws.len());
            let mut aliases = vec![needed.clone()];
            if let Some(soname) = &meta.soname
                && soname != &needed
            {
                aliases.push(soname.clone());
            }
            for alias in &aliases {
                if names.insert(alias.clone(), id).is_some() {
                    return Err(LinkError::Duplicate(alias.clone()));
                }
            }
            let name = meta.soname.clone().unwrap_or_else(|| needed.clone());
            raws.push(RawImage {
                name,
                soname: meta.soname,
                aliases,
                needed: meta.needed,
                bytes,
            });
            deps.push(Vec::new());
            queue.push_back(id.0);
            deps[index].push(Dep::Image(id));
        }
    }

    Ok(Discovered {
        raws,
        names,
        deps,
        host_deps,
    })
}

fn build_init_order(count: usize, roots: usize, deps: &[Vec<Dep>]) -> Vec<ImageId> {
    fn visit(index: usize, deps: &[Vec<Dep>], state: &mut [u8], out: &mut Vec<ImageId>) {
        if state[index] != 0 {
            return;
        }
        state[index] = 1;
        for dep in &deps[index] {
            if let Dep::Image(id) = dep {
                visit(id.0, deps, state, out);
            }
        }
        state[index] = 2;
        out.push(ImageId(index));
    }

    let mut state = vec![0u8; count];
    let mut out = Vec::with_capacity(count);
    for index in 0..roots.min(count) {
        visit(index, deps, &mut state, &mut out);
    }
    for index in 0..count {
        visit(index, deps, &mut state, &mut out);
    }
    out
}

fn map_images(
    raws: Vec<RawImage>,
    page_size: u64,
    tp_bias: u64,
) -> Result<(Vec<SlotImage>, TlsLayout), LinkError> {
    let mut slots = Vec::with_capacity(raws.len());
    let mut tls_inputs = Vec::new();

    for (index, raw) in raws.into_iter().enumerate() {
        let elf = ElfImage::parse(&raw.bytes)?;
        let properties = elf.aarch64_properties()?;
        let linkage = elf.linkage()?;
        let mapped = MappedImage::map(&elf, page_size)?;
        let bias = mapped.bias();
        let entry = mapped.entry_address();
        let (exports, tls_exports) = collect_exports(&linkage)?;
        let mut exec_ranges = Vec::new();
        for ph in elf.load_segments() {
            if ph.flags & PF_X == 0 {
                continue;
            }
            let start = bias.checked_add(ph.vaddr).ok_or(ElfError::Overflow)?;
            let end = start.checked_add(ph.memsz).ok_or(ElfError::Overflow)?;
            exec_ranges.push((start, end));
        }
        let tls_init = match &linkage.tls {
            Some(info) if info.file_size > 0 => {
                let len = usize::try_from(info.file_size).map_err(|_| ElfError::Overflow)?;
                mapped.read(info.vaddr, len)?.to_vec()
            }
            _ => Vec::new(),
        };
        if let Some(info) = &linkage.tls {
            tls_inputs.push(TlsInput {
                image: ImageId(index),
                file_size: info.file_size,
                mem_size: info.mem_size,
                align: info.align,
                init: tls_init,
            });
        }
        let needs_tls_desc = linkage
            .relocations
            .iter()
            .any(|relocation| relocation.kind == RelocKind::TlsDesc);
        let init = linkage.init;
        let fini = linkage.fini;
        let init_array = linkage.init_array.clone();
        let fini_array = linkage.fini_array.clone();
        drop(linkage);
        drop(elf);

        slots.push(SlotImage {
            name: raw.name,
            soname: raw.soname,
            aliases: raw.aliases,
            needed: raw.needed,
            bytes: raw.bytes,
            mapped: Some(mapped),
            bias,
            entry,
            exec_ranges,
            exports,
            tls_exports,
            init,
            fini,
            init_array,
            fini_array,
            tls: None,
            properties,
            needs_tls_desc,
            initialized: false,
            finalized: false,
            report: RelocateReport::default(),
        });
    }

    let tls = TlsLayout::build(tls_inputs, tp_bias)?;
    for module in tls.modules() {
        slots[module.image.0].tls = Some(*module);
    }
    Ok((slots, tls))
}

fn collect_exports(linkage: &Linkage<'_>) -> Result<SymbolTables, ElfError> {
    let mut exports = HashMap::new();
    let mut tls_exports = HashMap::new();

    for index in 1..linkage.symbol_count() {
        let symbol = linkage.symbol(index)?;
        if !symbol.is_defined() || symbol.name.is_empty() {
            continue;
        }
        let binding = symbol.binding();
        if !matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE) {
            continue;
        }
        let visibility = symbol.other & 0x3;
        if visibility == 1 || visibility == 2 {
            continue;
        }
        if symbol.shndx == SHN_COMMON {
            continue;
        }
        let export = Export {
            value: symbol.value,
            binding,
            kind: symbol.kind(),
            shndx: symbol.shndx,
        };
        let table = if export.kind == STT_TLS {
            &mut tls_exports
        } else {
            &mut exports
        };
        match table.entry(symbol.name.to_owned()) {
            Entry::Vacant(slot) => {
                slot.insert(export);
            }
            Entry::Occupied(mut slot) => {
                if slot.get().binding == STB_WEAK && binding != STB_WEAK {
                    slot.insert(export);
                }
            }
        }
    }
    Ok((exports, tls_exports))
}

enum TlsTarget {
    Module { module_id: u32, offset: u64 },
    WeakMissing,
}

struct ResolveCtx<'slots, 'link, 'host, 'host_ref, H: HostSymbols> {
    slots: &'slots [SlotImage],
    scope: &'slots [ImageId],
    requester: ImageId,
    current: &'link Linkage<'slots>,
    host: &'host RefCell<&'host_ref mut H>,
    tls: &'slots TlsLayout,
    stub: Option<u64>,
    cache: &'slots RefCell<HashMap<u64, u64>>,
}

impl<H: HostSymbols> ResolveCtx<'_, '_, '_, '_, H> {
    fn staged_address(&self, owner: ImageId, export: &Export) -> Result<SymbolValue, ElfError> {
        if export.shndx == SHN_ABS {
            return Ok(SymbolValue::Address(export.value));
        }
        let slot = &self.slots[owner.0];
        let address = slot
            .bias
            .checked_add(export.value)
            .ok_or(ElfError::Overflow)?;
        if export.kind == STT_GNU_IFUNC {
            Ok(SymbolValue::Ifunc(address))
        } else {
            Ok(SymbolValue::Address(address))
        }
    }

    fn export_address(&self, owner: ImageId, export: &Export) -> Result<u64, ElfError> {
        match self.staged_address(owner, export)? {
            SymbolValue::Address(address) => Ok(address),
            SymbolValue::Ifunc(resolver) => call_ifunc_in(self.slots, self.cache, resolver),
        }
    }

    fn first_export(&self, name: &str) -> Option<(ImageId, Export)> {
        for &id in self.scope {
            if let Some(export) = self.slots[id.0].exports.get(name) {
                return Some((id, *export));
            }
        }
        None
    }

    fn first_tls_export(&self, name: &str) -> Option<(ImageId, Export)> {
        for &id in self.scope {
            if let Some(export) = self.slots[id.0].tls_exports.get(name) {
                return Some((id, *export));
            }
        }
        None
    }

    fn requester_module(&self) -> Result<&TlsModule, ElfError> {
        self.slots[self.requester.0]
            .tls
            .as_ref()
            .ok_or(ElfError::BadRelocation("镜像没有 TLS 段"))
    }

    fn tls_target_from(&self, owner: ImageId, export: &Export) -> Result<TlsTarget, ElfError> {
        let module = self.slots[owner.0]
            .tls
            .as_ref()
            .ok_or(ElfError::BadRelocation("TLS 符号落在没有 TLS 段的镜像里"))?;
        Ok(TlsTarget::Module {
            module_id: module.module_id,
            offset: export.value,
        })
    }

    fn tls_target(&self, relocation: &Relocation) -> Result<TlsTarget, ElfError> {
        if relocation.symbol == 0 {
            let module = self.requester_module()?;
            return Ok(TlsTarget::Module {
                module_id: module.module_id,
                offset: 0,
            });
        }
        let symbol = self.current.symbol(relocation.symbol as usize)?;
        if symbol.is_defined() {
            if symbol.kind() != STT_TLS {
                return Err(ElfError::BadRelocation("TLS 重定位指向非 TLS 符号"));
            }
            let binding = symbol.binding();
            let can_preempt = symbol.other & 0x3 == 0
                && matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE);
            if can_preempt
                && let Some((owner, export)) = self.first_tls_export(symbol.name)
                && owner != self.requester
            {
                return self.tls_target_from(owner, &export);
            }
            let module = self.requester_module()?;
            return Ok(TlsTarget::Module {
                module_id: module.module_id,
                offset: symbol.value,
            });
        }
        if let Some((owner, export)) = self.first_tls_export(symbol.name) {
            return self.tls_target_from(owner, &export);
        }
        if symbol.binding() == STB_WEAK {
            return Ok(TlsTarget::WeakMissing);
        }
        Err(ElfError::UnresolvedSymbol(symbol.name.to_owned()))
    }
}

impl<H: HostSymbols> RelocationContext for ResolveCtx<'_, '_, '_, '_, H> {
    fn resolve_symbol(&self, name: &str) -> Option<u64> {
        if let Some((owner, export)) = self.first_export(name) {
            return self.export_address(owner, &export).ok();
        }
        self.host.borrow_mut().resolve(name).map(|sym| sym.address)
    }

    fn resolve_symbol_staged(&self, name: &str) -> Result<Option<SymbolValue>, ElfError> {
        if let Some((owner, export)) = self.first_export(name) {
            return Ok(Some(self.staged_address(owner, &export)?));
        }
        Ok(self
            .host
            .borrow_mut()
            .resolve(name)
            .map(|sym| SymbolValue::Address(sym.address)))
    }

    fn resolve_ifunc(&mut self, resolver: u64) -> Result<u64, ElfError> {
        call_ifunc_in(self.slots, self.cache, resolver)
    }

    fn resolve_tls_offset(&self, name: &str) -> Option<u64> {
        self.first_tls_export(name).map(|(_, export)| export.value)
    }

    fn resolve_tls(
        &mut self,
        relocation: &Relocation,
        _symbol_value: Option<u64>,
    ) -> Result<u64, ElfError> {
        match self.tls_target(relocation)? {
            TlsTarget::WeakMissing => Ok(match relocation.kind {
                RelocKind::TlsDtpMod64 => 0,
                _ => relocation.addend as u64,
            }),
            TlsTarget::Module { module_id, offset } => match relocation.kind {
                RelocKind::TlsDtpMod64 => Ok(u64::from(module_id)),
                RelocKind::TlsDtpOff64 => Ok(offset.wrapping_add(relocation.addend as u64)),
                RelocKind::TlsTpOff64 => {
                    let base = self
                        .tls
                        .tp_offset(module_id, offset)
                        .ok_or(ElfError::Overflow)?;
                    Ok(base.wrapping_add(relocation.addend as u64))
                }
                _ => Err(ElfError::BadRelocation("TLS 重定位类型不对")),
            },
        }
    }

    fn resolve_tls_desc(
        &mut self,
        relocation: &Relocation,
        _symbol_value: Option<u64>,
    ) -> Result<(u64, u64), ElfError> {
        let stub = self
            .stub
            .ok_or(ElfError::BadRelocation("没准备 TLSDESC 静态解析器"))?;
        match self.tls_target(relocation)? {
            TlsTarget::WeakMissing => Err(ElfError::BadRelocation("弱 TLS 符号没有静态偏移")),
            TlsTarget::Module { module_id, offset } => {
                let base = self
                    .tls
                    .tp_offset(module_id, offset)
                    .ok_or(ElfError::Overflow)?;
                Ok((stub, base.wrapping_add(relocation.addend as u64)))
            }
        }
    }

    fn preempt_symbol(&mut self, name: &str, binding: u8, visibility: u8) -> Option<u64> {
        if binding == STB_LOCAL || visibility != 0 {
            return None;
        }
        let (owner, export) = self.first_export(name)?;
        if owner == self.requester {
            return None;
        }
        self.export_address(owner, &export).ok()
    }

    fn preempt_symbol_staged(
        &mut self,
        name: &str,
        binding: u8,
        visibility: u8,
    ) -> Option<SymbolValue> {
        if binding == STB_LOCAL || visibility != 0 {
            return None;
        }
        let (owner, export) = self.first_export(name)?;
        if owner == self.requester {
            return None;
        }
        self.staged_address(owner, &export).ok()
    }

    fn read_external(&self, address: u64, out: &mut [u8]) -> bool {
        read_external_in(self.slots, address, out)
    }
}

struct PendingCtx<'slots> {
    slots: &'slots [SlotImage],
    cache: &'slots RefCell<HashMap<u64, u64>>,
}

impl RelocationContext for PendingCtx<'_> {
    fn resolve_symbol(&self, _name: &str) -> Option<u64> {
        None
    }

    fn resolve_ifunc(&mut self, resolver: u64) -> Result<u64, ElfError> {
        call_ifunc_in(self.slots, self.cache, resolver)
    }

    fn read_external(&self, address: u64, out: &mut [u8]) -> bool {
        read_external_in(self.slots, address, out)
    }
}

/// 读镜像里某个虚拟地址的头 4 个字节。重定位时当前镜像的映射可能临时拿在手里，
/// 这时退回原始文件字节；代码页正常不会有文字重定位。
fn code_word_in(slot: &SlotImage, vaddr: u64) -> Result<u32, ElfError> {
    if let Some(mapped) = slot.mapped.as_ref() {
        let bytes = mapped.read(vaddr, 4)?;
        return Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let elf = ElfImage::parse(&slot.bytes)?;
    let ph = elf
        .load_segments()
        .find(|ph| ph.is_executable() && vaddr >= ph.vaddr && vaddr - ph.vaddr < ph.filesz)
        .ok_or(ElfError::BadAddress(vaddr))?;
    let offset = ph
        .offset
        .checked_add(vaddr - ph.vaddr)
        .ok_or(ElfError::Overflow)?;
    let start = usize::try_from(offset).map_err(|_| ElfError::Overflow)?;
    let bytes = slot
        .bytes
        .get(start..start + 4)
        .ok_or(ElfError::BadAddress(vaddr))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn call_ifunc_in(
    slots: &[SlotImage],
    cache: &RefCell<HashMap<u64, u64>>,
    resolver: u64,
) -> Result<u64, ElfError> {
    if let Some(&cached) = cache.borrow().get(&resolver) {
        return Ok(cached);
    }
    let owner = slots
        .iter()
        .find(|slot| {
            slot.exec_ranges
                .iter()
                .any(|(start, end)| resolver >= *start && resolver < *end)
        })
        .ok_or(ElfError::BadRelocation("ifunc 解析器不在可执行段"))?;
    if owner.properties.aarch64_bti {
        let vaddr = resolver
            .checked_sub(owner.bias)
            .ok_or(ElfError::BadRelocation("ifunc 解析器不在镜像里"))?;
        let word = code_word_in(owner, vaddr)?;
        if !bti_target_ok(word, BranchKind::Call) {
            return Err(ElfError::BadRelocation("ifunc 解析器不是 BTI 落点"));
        }
    }
    // 安全性：resolver 落在当前存活镜像的可执行段，按 void *(*)(void) 调用。
    let value = unsafe {
        let resolve: extern "C" fn() -> u64 =
            std::mem::transmute::<u64, extern "C" fn() -> u64>(resolver);
        resolve()
    };
    cache.borrow_mut().insert(resolver, value);
    Ok(value)
}

fn read_external_in(slots: &[SlotImage], address: u64, out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    for slot in slots {
        let Some(mapped) = slot.mapped.as_ref() else {
            continue;
        };
        let Some(offset) = address.checked_sub(mapped.base()) else {
            continue;
        };
        let Some(end) = offset.checked_add(out.len() as u64) else {
            continue;
        };
        if end > mapped.size() as u64 {
            continue;
        }
        let Some(vaddr) = address.checked_sub(slot.bias) else {
            continue;
        };
        if let Ok(bytes) = mapped.read(vaddr, out.len()) {
            out.copy_from_slice(bytes);
            return true;
        }
    }
    false
}

fn call_code(address: u64) {
    // 安全性：地址已经验过落在存活镜像的可执行段，按 void (*)(void) 调用。
    unsafe {
        let entry: extern "C" fn() = std::mem::transmute::<u64, extern "C" fn()>(address);
        entry();
    }
}
