//! 一组镜像共用的静态 TLS 账本。
//!
//! 这里只排模块号、块内偏移和初始字节，不碰线程指针。
//! 真正给线程装块的时候，拿 `init_block` 灌一份就行。

use std::ptr::NonNull;

use super::linker::{ImageId, LinkError};
use crate::ElfError;

const MAX_TLS_ALIGN: u64 = 1 << 24;

/// 一个 TLS 模块在静态块里的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsModule {
    pub image: ImageId,
    /// DTV 用的模块号，从 1 开始。
    pub module_id: u32,
    /// 相对静态块起点的偏移。
    pub offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

pub(crate) struct TlsInput {
    pub image: ImageId,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
    pub init: Vec<u8>,
}

/// 所有镜像的 TLS 布局。空布局也合法，只是块大小为 0。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsLayout {
    modules: Vec<TlsModule>,
    init: Vec<Vec<u8>>,
    block_size: u64,
    alignment: u64,
    tp_bias: u64,
}

impl Default for TlsLayout {
    fn default() -> Self {
        Self {
            modules: Vec::new(),
            init: Vec::new(),
            block_size: 0,
            alignment: 1,
            tp_bias: 0,
        }
    }
}

impl TlsLayout {
    pub(crate) fn build(inputs: Vec<TlsInput>, tp_bias: u64) -> Result<Self, ElfError> {
        let mut modules = Vec::with_capacity(inputs.len());
        let mut init = Vec::with_capacity(inputs.len());
        let mut cursor = 0u64;
        let mut alignment = 1u64;

        for input in inputs {
            if input.file_size > input.mem_size
                || input.mem_size == 0
                || input.init.len() as u64 != input.file_size
            {
                return Err(ElfError::BadDynamic("PT_TLS 数据和大小对不上"));
            }
            let align = if input.align == 0 { 1 } else { input.align };
            if !align.is_power_of_two() || align > MAX_TLS_ALIGN {
                return Err(ElfError::BadLayout("TLS 对齐不合法"));
            }
            cursor = align_up(cursor, align)?;
            let module = TlsModule {
                image: input.image,
                module_id: u32::try_from(modules.len() + 1).map_err(|_| ElfError::Overflow)?,
                offset: cursor,
                file_size: input.file_size,
                mem_size: input.mem_size,
                align,
            };
            cursor = cursor
                .checked_add(input.mem_size)
                .ok_or(ElfError::Overflow)?;
            alignment = alignment.max(align);
            modules.push(module);
            init.push(input.init);
        }

        let block_size = align_up(cursor, alignment)?;
        Ok(Self {
            modules,
            init,
            block_size,
            alignment,
            tp_bias,
        })
    }

    #[must_use]
    pub fn modules(&self) -> &[TlsModule] {
        &self.modules
    }

    #[must_use]
    pub fn module(&self, module_id: u32) -> Option<&TlsModule> {
        let index = usize::try_from(module_id).ok()?.checked_sub(1)?;
        self.modules.get(index)
    }

    #[must_use]
    pub fn for_image(&self, image: ImageId) -> Option<&TlsModule> {
        self.modules.iter().find(|module| module.image == image)
    }

    #[must_use]
    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    #[must_use]
    pub fn alignment(&self) -> u64 {
        self.alignment
    }

    /// 静态块起点相对线程指针的偏移。默认 0，就是块起点即 TP。
    #[must_use]
    pub fn tp_bias(&self) -> u64 {
        self.tp_bias
    }

    /// 符号在线程指针下的偏移：块偏置 + 模块偏移 + 符号偏移。
    #[must_use]
    pub fn tp_offset(&self, module_id: u32, symbol_offset: u64) -> Option<u64> {
        let module = self.module(module_id)?;
        self.tp_bias
            .checked_add(module.offset)?
            .checked_add(symbol_offset)
    }

    /// 把初始字节铺进一块至少有 `block_size` 那么大的内存。
    ///
    /// 块起点要按 `alignment()` 对齐。会先把块的前 `block_size` 字节清零，
    /// 再抄各模块的初始化数据。
    pub fn init_block(&self, block: &mut [u8]) -> Result<(), LinkError> {
        let need = usize::try_from(self.block_size).map_err(|_| ElfError::Overflow)?;
        if block.len() < need {
            return Err(LinkError::TlsBlockTooSmall {
                need,
                have: block.len(),
            });
        }
        block[..need].fill(0);
        for (module, init) in self.modules.iter().zip(&self.init) {
            let start = usize::try_from(module.offset).map_err(|_| ElfError::Overflow)?;
            let end = start.checked_add(init.len()).ok_or(ElfError::Overflow)?;
            let target = block
                .get_mut(start..end)
                .ok_or(ElfError::BadLayout("TLS 初始数据越界"))?;
            target.copy_from_slice(init);
        }
        Ok(())
    }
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

/// 静态 TLSDESC 解析器的一小段机器码：把描述符里的偏移原样返回。
///
/// AArch64 是 `bti c; ldr x0, [x0, #8]; ret`，x86-64 是
/// `mov rax, [rdi + 8]; ret`。只给已经排进静态块、不会卸载的模块用。
pub(crate) struct TlsResolverStub {
    mapping: NonNull<u8>,
    size: usize,
}

// 安全性：这块内存只由本结构体持有，转移所有权不会留下别名写指针。
unsafe impl Send for TlsResolverStub {}

impl TlsResolverStub {
    pub(crate) fn new(page_size: u64) -> Result<Self, ElfError> {
        let code: &[u8] = if cfg!(target_arch = "aarch64") {
            &[
                0x5f, 0x24, 0x03, 0xd5, // bti c
                0x00, 0x04, 0x40, 0xf9, // ldr x0, [x0, #8]
                0xc0, 0x03, 0x5f, 0xd6, // ret
            ]
        } else if cfg!(target_arch = "x86_64") {
            &[
                0x48, 0x8b, 0x47, 0x08, // mov rax, qword ptr [rdi + 8]
                0xc3, // ret
            ]
        } else {
            return Err(ElfError::UnsupportedRelocation(1031));
        };

        let system_page = system_page_size();
        let size = page_size.max(system_page);
        if !size.is_power_of_two() {
            return Err(ElfError::BadPageSize(page_size));
        }
        let size = usize::try_from(size).map_err(|_| ElfError::Overflow)?;

        // 安全性：匿名私有映射，大小为系统页的整数倍。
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
            // 安全性：raw 不是 MAP_FAILED，解除这一份映射。
            let _ = unsafe { libc::munmap(raw, size) };
            return Err(system_error("mmap"));
        };

        // 安全性：目标区间已映射可写，代码比一页小得多。
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), mapping.as_ptr(), code.len());
        }
        // 安全性：映射有效，DONTDUMP 只是别让 core 把它带走。
        let _ = unsafe { libc::madvise(mapping.as_ptr().cast(), size, libc::MADV_DONTDUMP) };
        // 安全性：地址和长度都按页对齐，写入已经结束，收成只读可执行。
        let rc = unsafe {
            libc::mprotect(
                mapping.as_ptr().cast(),
                size,
                libc::PROT_READ | libc::PROT_EXEC,
            )
        };
        if rc != 0 {
            let err = system_error("mprotect");
            // 安全性：映射只有这一份所有者，失败时释放。
            let _ = unsafe { libc::munmap(mapping.as_ptr().cast(), size) };
            return Err(err);
        }
        Ok(Self { mapping, size })
    }

    pub(crate) fn address(&self) -> u64 {
        self.mapping.as_ptr() as usize as u64
    }
}

impl Drop for TlsResolverStub {
    fn drop(&mut self) {
        // 安全性：指针和长度就是 mmap 返回的那一份，只解除一次。
        let _ = unsafe { libc::munmap(self.mapping.as_ptr().cast(), self.size) };
    }
}

fn system_page_size() -> u64 {
    // 安全性：sysconf 只读系统参数，失败返回 -1。
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if value > 0 { value as u64 } else { 4096 }
}

fn system_error(op: &'static str) -> ElfError {
    ElfError::System {
        op,
        errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    }
}
