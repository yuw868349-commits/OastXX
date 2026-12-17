//! 把 ELF 段装进匿名内存。
//!
//! 不走文件映射，`/proc/self/maps` 里看不到 APK 或 so 的路径。
//! 装完先是可写态，重定位跑完再调 `protect` 收权限。

use std::ops::Range;
use std::ptr::NonNull;

use crate::{ElfError, ElfImage, LoadPlan, PF_R, PF_W, PF_X, PlannedSegment};

const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const PT_GNU_RELRO: u32 = 0x6474_e552;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MappedSegment {
    vaddr: u64,
    mem_size: u64,
    map_vaddr: u64,
    map_size: u64,
    flags: u32,
}

impl MappedSegment {
    fn from_plan(seg: &PlannedSegment) -> Self {
        Self {
            vaddr: seg.vaddr,
            mem_size: seg.mem_size,
            map_vaddr: seg.map_vaddr,
            map_size: seg.map_size,
            flags: seg.flags,
        }
    }

    pub(crate) fn flags(&self) -> u32 {
        self.flags
    }
}

/// 一份匿名映射好的 ELF 镜像。析构时自动 `munmap`。
pub struct MappedImage {
    mapping: NonNull<u8>,
    size: usize,
    bias: u64,
    page_size: u64,
    min_vaddr: u64,
    max_vaddr: u64,
    entry: u64,
    segments: Vec<MappedSegment>,
    relro: Option<Range<u64>>,
    protected: bool,
}

// 安全性：映射由本结构体独占，所有权转移时不会留下别名指针。
unsafe impl Send for MappedImage {}

impl MappedImage {
    /// 按镜像自己的段表映射，页大小传 4096 或 16384。
    pub fn map(image: &ElfImage<'_>, page_size: u64) -> Result<Self, ElfError> {
        let plan = image.plan(page_size)?;
        let relro = find_relro(image, &plan)?;
        if plan.total_size == 0 || plan.total_size > MAX_IMAGE_BYTES {
            return Err(ElfError::BadLayout("镜像大小不合法"));
        }
        let size = usize::try_from(plan.total_size).map_err(|_| ElfError::Overflow)?;

        // 安全性：匿名私有映射不共享，失败返回 MAP_FAILED。
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(system_error("mmap"));
        }
        let Some(mapping) = NonNull::new(raw.cast::<u8>()) else {
            // 安全性：raw 不是 MAP_FAILED，也不是空指针；这里只是兜底解除映射。
            let _ = unsafe { libc::munmap(raw, size) };
            return Err(system_error("mmap"));
        };
        let base = mapping.as_ptr() as usize as u64;
        let Some(bias) = base.checked_sub(plan.min_vaddr) else {
            // 安全性：映射刚建立，还没有别的所有者。
            let _ = unsafe { libc::munmap(mapping.as_ptr().cast(), size) };
            return Err(ElfError::BadLayout("映射地址低于镜像基址"));
        };

        // 先挂上 Drop，后面任何一步失败都会自动解除映射。
        let mapped = Self {
            mapping,
            size,
            bias,
            page_size,
            min_vaddr: plan.min_vaddr,
            max_vaddr: plan.max_vaddr,
            entry: plan.entry,
            segments: plan.segments.iter().map(MappedSegment::from_plan).collect(),
            relro,
            protected: false,
        };

        for seg in &plan.segments {
            let file_size = usize::try_from(seg.file_size).map_err(|_| ElfError::Overflow)?;
            if file_size == 0 {
                continue;
            }
            let file_start = usize::try_from(seg.file_offset).map_err(|_| ElfError::Overflow)?;
            let file_end = file_start
                .checked_add(file_size)
                .ok_or(ElfError::Overflow)?;
            let source = image
                .bytes()
                .get(file_start..file_end)
                .ok_or(ElfError::BadLayout("段文件内容越界"))?;
            let offset = seg
                .vaddr
                .checked_sub(plan.min_vaddr)
                .ok_or(ElfError::BadLayout("段地址低于镜像基址"))?;
            let offset = usize::try_from(offset).map_err(|_| ElfError::Overflow)?;
            let end = offset.checked_add(file_size).ok_or(ElfError::Overflow)?;
            if end > mapped.size {
                return Err(ElfError::BadLayout("段内容超出映射"));
            }
            // 安全性：目标和源区间都校验过，源来自只读字节切片，区间不重叠。
            unsafe {
                std::ptr::copy_nonoverlapping(
                    source.as_ptr(),
                    mapped.mapping.as_ptr().add(offset),
                    file_size,
                );
            }
        }

        // 安全性：映射有效，madvise 失败不影响可用性。
        let _ = unsafe { libc::madvise(mapped.mapping.as_ptr().cast(), size, libc::MADV_DONTDUMP) };
        Ok(mapped)
    }

    /// 运行期地址 = `bias + ELF 虚拟地址`。
    #[must_use]
    pub fn bias(&self) -> u64 {
        self.bias
    }

    /// 映射起始地址，对应 `min_vaddr`。
    #[must_use]
    pub fn base(&self) -> u64 {
        self.bias.wrapping_add(self.min_vaddr)
    }

    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    #[must_use]
    pub fn page_size(&self) -> u64 {
        self.page_size
    }

    /// 入口点运行期地址；没有入口就是 `None`。
    #[must_use]
    pub fn entry_address(&self) -> Option<u64> {
        if self.entry == 0 {
            None
        } else {
            self.address(self.entry)
        }
    }

    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.protected
    }

    /// 把 ELF 虚拟地址换成运行期地址。只认映射范围内。
    #[must_use]
    pub fn address(&self, vaddr: u64) -> Option<u64> {
        if vaddr < self.min_vaddr || vaddr >= self.max_vaddr {
            return None;
        }
        self.bias.checked_add(vaddr)
    }

    /// 读镜像里的一段字节。只允许落在 PT_LOAD 的有效范围里。
    pub fn read(&self, vaddr: u64, len: usize) -> Result<&[u8], ElfError> {
        if len == 0 {
            if vaddr < self.min_vaddr || vaddr > self.max_vaddr {
                return Err(ElfError::BadAddress(vaddr));
            }
            return Ok(&[]);
        }
        let seg = self.segment_for(vaddr, len)?;
        if self.protected && seg.flags & PF_R == 0 {
            return Err(ElfError::BadAddress(vaddr));
        }
        let offset = usize::try_from(vaddr - self.min_vaddr).map_err(|_| ElfError::Overflow)?;
        let end = offset.checked_add(len).ok_or(ElfError::Overflow)?;
        if end > self.size {
            return Err(ElfError::BadAddress(vaddr));
        }
        // 安全性：区间已确认在仍映射且可读的段内，切片不会活过 self。
        Ok(unsafe { std::slice::from_raw_parts(self.mapping.as_ptr().add(offset), len) })
    }

    /// 在保护前改写镜像字节，重定位和装载期补丁用。
    pub fn write(&mut self, vaddr: u64, data: &[u8]) -> Result<(), ElfError> {
        if self.protected {
            return Err(ElfError::BadLayout("镜像已经收过权限"));
        }
        if data.is_empty() {
            return Ok(());
        }
        let _ = self.segment_for(vaddr, data.len())?;
        let offset = usize::try_from(vaddr - self.min_vaddr).map_err(|_| ElfError::Overflow)?;
        let end = offset.checked_add(data.len()).ok_or(ElfError::Overflow)?;
        if end > self.size {
            return Err(ElfError::BadAddress(vaddr));
        }
        // 安全性：区间已确认在可写映射内，data 和映射不重叠。
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.mapping.as_ptr().add(offset),
                data.len(),
            );
        }
        Ok(())
    }

    /// 按段权限收掉写权限，空白页设 PROT_NONE，最后把 RELRO 设成只读。
    ///
    /// 重复调用没有副作用。重定位必须在调用之前做完。
    pub fn protect(&mut self) -> Result<(), ElfError> {
        if self.protected {
            return Ok(());
        }
        // 先从可写态撤掉；中途 mprotect 失败也不能再当没动过继续写。
        self.protected = true;

        let mut ranges: Vec<(u64, u64)> = self
            .segments
            .iter()
            .map(|seg| (seg.map_vaddr, seg.map_vaddr + seg.map_size))
            .collect();
        ranges.sort_unstable();

        let mut cursor = self.min_vaddr;
        for (start, end) in &ranges {
            if *start > cursor {
                mprotect_range(self.bias, cursor, *start, libc::PROT_NONE)?;
            }
            if *end > cursor {
                cursor = *end;
            }
        }
        if cursor < self.max_vaddr {
            mprotect_range(self.bias, cursor, self.max_vaddr, libc::PROT_NONE)?;
        }

        for seg in &self.segments {
            let prot = prot_from_flags(seg.flags);
            mprotect_range(self.bias, seg.map_vaddr, seg.map_vaddr + seg.map_size, prot)?;
        }

        if let Some(relro) = &self.relro {
            if relro.start < self.min_vaddr || relro.end > self.max_vaddr {
                return Err(ElfError::BadLayout("RELRO 越界"));
            }
            mprotect_range(self.bias, relro.start, relro.end, libc::PROT_READ)?;
        }

        Ok(())
    }

    /// ifunc 解析前临时放开代码执行；解析完用 `restore_initial_permissions` 收回。
    pub(crate) fn make_executable(&self, writable: bool) -> Result<(), ElfError> {
        for seg in &self.segments {
            if seg.flags & PF_X == 0 {
                continue;
            }
            let mut prot = prot_from_flags(seg.flags) | libc::PROT_READ | libc::PROT_EXEC;
            if writable {
                prot |= libc::PROT_WRITE;
            }
            mprotect_range(self.bias, seg.map_vaddr, seg.map_vaddr + seg.map_size, prot)?;
        }
        Ok(())
    }

    pub(crate) fn restore_initial_permissions(&self) -> Result<(), ElfError> {
        for seg in &self.segments {
            if seg.flags & PF_X == 0 {
                continue;
            }
            mprotect_range(
                self.bias,
                seg.map_vaddr,
                seg.map_vaddr + seg.map_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )?;
        }
        Ok(())
    }

    pub(crate) fn matches_plan(&self, plan: &LoadPlan) -> bool {
        plan.page_size == self.page_size
            && plan.min_vaddr == self.min_vaddr
            && plan.max_vaddr == self.max_vaddr
            && plan.entry == self.entry
            && plan.segments.len() == self.segments.len()
            && plan.segments.iter().zip(&self.segments).all(|(a, b)| {
                a.vaddr == b.vaddr
                    && a.mem_size == b.mem_size
                    && a.map_vaddr == b.map_vaddr
                    && a.map_size == b.map_size
                    && a.flags == b.flags
            })
    }

    pub(crate) fn segment_for(&self, vaddr: u64, len: usize) -> Result<&MappedSegment, ElfError> {
        let len = u64::try_from(len).map_err(|_| ElfError::Overflow)?;
        let end = vaddr.checked_add(len).ok_or(ElfError::Overflow)?;
        self.segments
            .iter()
            .find(|seg| {
                let seg_end = seg.vaddr.checked_add(seg.mem_size);
                vaddr >= seg.vaddr && seg_end.is_some_and(|seg_end| end <= seg_end)
            })
            .ok_or(ElfError::BadAddress(vaddr))
    }
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        // 安全性：指针和长度就是 mmap 返回的那一份，只解除一次。
        let _ = unsafe { libc::munmap(self.mapping.as_ptr().cast(), self.size) };
    }
}

fn find_relro(image: &ElfImage<'_>, plan: &LoadPlan) -> Result<Option<Range<u64>>, ElfError> {
    let mut relro = None;
    for ph in image
        .program_headers()
        .iter()
        .filter(|ph| ph.p_type == PT_GNU_RELRO)
    {
        if relro.is_some() {
            return Err(ElfError::BadLayout("多个 PT_GNU_RELRO"));
        }
        if ph.memsz == 0 {
            return Err(ElfError::BadLayout("PT_GNU_RELRO 大小是 0"));
        }
        let end = ph.vaddr.checked_add(ph.memsz).ok_or(ElfError::Overflow)?;
        if ph.vaddr < plan.min_vaddr || end > plan.max_vaddr {
            return Err(ElfError::BadLayout("RELRO 越界"));
        }
        let aligned_start = align_down(ph.vaddr, plan.page_size);
        let aligned_end = align_up(end, plan.page_size)?;
        let covered = plan.segments.iter().any(|seg| {
            let seg_end = seg.vaddr.saturating_add(seg.mem_size);
            let map_end = seg.map_vaddr.saturating_add(seg.map_size);
            ph.vaddr >= seg.vaddr
                && end <= seg_end
                && seg.flags & PF_X == 0
                && aligned_start >= seg.map_vaddr
                && aligned_end <= map_end
        });
        if !covered {
            return Err(ElfError::BadLayout("RELRO 不在可写数据段里"));
        }
        relro = Some(aligned_start..aligned_end);
    }
    Ok(relro)
}

fn prot_from_flags(flags: u32) -> libc::c_int {
    let mut prot = 0;
    if flags & PF_R != 0 {
        prot |= libc::PROT_READ;
    }
    if flags & PF_W != 0 {
        prot |= libc::PROT_WRITE;
    }
    if flags & PF_X != 0 {
        prot |= libc::PROT_EXEC;
    }
    prot
}

fn mprotect_range(
    bias: u64,
    start_vaddr: u64,
    end_vaddr: u64,
    prot: libc::c_int,
) -> Result<(), ElfError> {
    if start_vaddr >= end_vaddr {
        return Ok(());
    }
    let start = bias.checked_add(start_vaddr).ok_or(ElfError::Overflow)?;
    let len = end_vaddr
        .checked_sub(start_vaddr)
        .ok_or(ElfError::Overflow)?;
    let len = usize::try_from(len).map_err(|_| ElfError::Overflow)?;
    // 安全性：区间来自当前映射，start 已按页对齐，len 是页的整数倍。
    let rc = unsafe { libc::mprotect(start as *mut libc::c_void, len, prot) };
    if rc != 0 {
        return Err(system_error("mprotect"));
    }
    Ok(())
}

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

fn system_error(op: &'static str) -> ElfError {
    ElfError::System {
        op,
        errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    }
}
