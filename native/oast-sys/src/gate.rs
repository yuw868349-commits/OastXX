//! 门页。
//!
//! SIGSYS 处理函数要自己调内核，可调用发生在同一线程，会再次落到 seccomp 过滤规则里。
//! 这里留一块只读可执行的普通页，里面只有几条机器码：把第七个参数搬进系统调用号寄存器，
//! 执行 `svc`，然后返回。过滤规则认页不认号，从这页发出去的系统调用直接放行。

use std::ptr::NonNull;

use crate::{GateRange, RuntimeError};

/// 一块只读可执行的门页，进程里共享，用完随进程结束。
#[derive(Debug)]
pub struct GatePage {
    mapping: NonNull<u8>,
    size: usize,
    address: u64,
}

// 页映射在一生里地址不变、内容不变，可以跨线程借。
unsafe impl Send for GatePage {}
unsafe impl Sync for GatePage {}

#[cfg(target_arch = "aarch64")]
const GATE_CODE: &[u8] = &[
    0x5f, 0x24, 0x03, 0xd5, // bti c
    0xe8, 0x03, 0x06, 0xaa, // mov x8, x6
    0x01, 0x00, 0x00, 0xd4, // svc #0
    0xc0, 0x03, 0x5f, 0xd6, // ret
];

#[cfg(target_arch = "x86_64")]
const GATE_CODE: &[u8] = &[
    0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
    0x49, 0x89, 0xca, // mov r10, rcx
    0x0f, 0x05, // syscall
    0xc3, // ret
];

impl GatePage {
    /// 申请一页、写码、封成只读可执行。
    pub fn map() -> Result<Self, RuntimeError> {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            return Err(RuntimeError::UnsupportedArch("门页还不认识这个架构"));
        }

        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        {
            let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if raw <= 0 {
                return Err(RuntimeError::Os {
                    op: "读取页大小",
                    errno: libc::EIO,
                });
            }
            let size = usize::try_from(raw).map_err(|_| RuntimeError::Os {
                op: "读取页大小",
                errno: libc::EINVAL,
            })?;
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED || ptr.is_null() {
                return Err(RuntimeError::Os {
                    op: "映射门页",
                    errno: std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::ENOMEM),
                });
            }
            // 映射刚拿到，地址非空；后面每步失败都自己收拾。
            let mut page = Self {
                mapping: unsafe { NonNull::new_unchecked(ptr.cast::<u8>()) },
                size,
                address: ptr as usize as u64,
            };
            if GATE_CODE.len() > size {
                return Err(RuntimeError::Os {
                    op: "门页放不下机器码",
                    errno: libc::E2BIG,
                });
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    GATE_CODE.as_ptr(),
                    page.mapping.as_ptr(),
                    GATE_CODE.len(),
                );
            }
            let _ =
                unsafe { libc::madvise(page.mapping.as_ptr().cast(), size, libc::MADV_DONTDUMP) };
            let rc = unsafe {
                libc::mprotect(
                    page.mapping.as_ptr().cast(),
                    size,
                    libc::PROT_READ | libc::PROT_EXEC,
                )
            };
            if rc != 0 {
                return Err(RuntimeError::Os {
                    op: "封门页权限",
                    errno: std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EPERM),
                });
            }
            // 内核 6.10 起能封住重映射；老内核没这个号，返回 ENOSYS 就算了。
            const SYS_MSEAL: libc::c_long = 462;
            let _ = unsafe { libc::syscall(SYS_MSEAL, page.mapping.as_ptr(), size, 0usize) };
            // 提前验一遍范围，省得后面再错。
            let _ = GateRange::new(page.address, size as u64)?;
            page.size = size;
            Ok(page)
        }
    }

    /// 门页起止，交给过滤器用。
    pub fn range(&self) -> GateRange {
        GateRange {
            start: self.address,
            len: self.size as u64,
        }
    }

    /// 起点地址。
    #[must_use]
    pub const fn address(&self) -> u64 {
        self.address
    }

    /// 从门页发一个真实系统调用。
    ///
    /// 前六个参数照系统调用顺序给，第七个参数是系统调用号（按平台约定放寄存器）。
    /// 返回值是内核原始返回值，出错时是 `-errno`。
    #[must_use]
    pub fn call(&self, number: u32, args: [u64; 6]) -> i64 {
        type GateFn = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> i64;
        // 地址指向我们自己刚写好的机器码，权限只读可执行。
        let gate: GateFn = unsafe { std::mem::transmute(self.address as usize as *const ()) };
        unsafe {
            gate(
                args[0],
                args[1],
                args[2],
                args[3],
                args[4],
                args[5],
                u64::from(number),
            )
        }
    }
}

impl Drop for GatePage {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.mapping.as_ptr().cast(), self.size);
        }
    }
}
