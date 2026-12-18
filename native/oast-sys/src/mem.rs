//! 用户内存访问和真实系统调用后端。
//!
//! 信号处理里不能信应用递进来的指针，读写下错地址不能把整个进程带走。
//! 所有拷贝都从门页走 `process_vm_readv` / `process_vm_writev`，坏指针只换回 `-EFAULT`。

use std::sync::atomic::{AtomicU32, Ordering};

use crate::GatePage;
use crate::nr;

const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;

/// 读写应用地址空间。实现里不许分配、不许加锁。
pub trait UserMemory {
    /// 尽量读一段，返回实际读到的字节数；一个字节都读不到算错。
    fn read_partial(&self, address: u64, dst: &mut [u8]) -> Result<usize, i64>;

    /// 把一段字节完整写回应用地址空间。
    fn write_user(&self, address: u64, src: &[u8]) -> Result<(), i64>;

    /// 读满整个缓冲。
    fn copy_from_user(&self, address: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mut done = 0usize;
        while done < dst.len() {
            let Some(rest) = dst.get_mut(done..) else {
                return Err(-i64::from(libc::EFAULT));
            };
            let n = self.read_partial(address.wrapping_add(done as u64), rest)?;
            if n == 0 {
                return Err(-i64::from(libc::EFAULT));
            }
            done += n.min(rest.len());
        }
        Ok(())
    }

    /// 读一个以 NUL 结尾的字符串，返回去掉 NUL 后的长度。
    fn read_cstring(&self, address: u64, dst: &mut [u8]) -> Result<usize, i64> {
        let mut done = 0usize;
        while done < dst.len() {
            let Some(rest) = dst.get_mut(done..) else {
                return Err(-i64::from(libc::EFAULT));
            };
            let n = self.read_partial(address.wrapping_add(done as u64), rest)?;
            if n == 0 {
                return Err(-i64::from(libc::EFAULT));
            }
            let n = n.min(rest.len());
            let Some(chunk) = dst.get(done..done + n) else {
                return Err(-i64::from(libc::EFAULT));
            };
            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                return Ok(done + pos);
            }
            done += n;
        }
        Err(-i64::from(libc::ENAMETOOLONG))
    }
}

/// 走门页的真实内存访问。只在 AArch64 安卓进程里实际使用。
#[derive(Debug, Clone, Copy)]
pub struct GateMemory<'a> {
    gate: &'a GatePage,
    pid: u64,
}

impl<'a> GateMemory<'a> {
    #[must_use]
    pub const fn new(gate: &'a GatePage, pid: u64) -> Self {
        Self { gate, pid }
    }
}

impl UserMemory for GateMemory<'_> {
    fn read_partial(&self, address: u64, dst: &mut [u8]) -> Result<usize, i64> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut local = libc::iovec {
            iov_base: dst.as_mut_ptr().cast(),
            iov_len: dst.len(),
        };
        let mut remote = libc::iovec {
            iov_base: address as usize as *mut libc::c_void,
            iov_len: dst.len(),
        };
        let rc = self.gate.call(
            nr::PROCESS_VM_READV,
            [
                self.pid,
                (&raw mut local) as usize as u64,
                1,
                (&raw mut remote) as usize as u64,
                1,
                0,
            ],
        );
        if rc < 0 {
            return Err(rc);
        }
        Ok(usize::try_from(rc).unwrap_or(0))
    }

    fn write_user(&self, address: u64, src: &[u8]) -> Result<(), i64> {
        if src.is_empty() {
            return Ok(());
        }
        let mut local = libc::iovec {
            iov_base: src.as_ptr().cast_mut().cast(),
            iov_len: src.len(),
        };
        let mut remote = libc::iovec {
            iov_base: address as usize as *mut libc::c_void,
            iov_len: src.len(),
        };
        let rc = self.gate.call(
            nr::PROCESS_VM_WRITEV,
            [
                self.pid,
                (&raw mut local) as usize as u64,
                1,
                (&raw mut remote) as usize as u64,
                1,
                0,
            ],
        );
        if rc < 0 {
            return Err(rc);
        }
        if usize::try_from(rc).ok() == Some(src.len()) {
            Ok(())
        } else {
            Err(-i64::from(libc::EFAULT))
        }
    }
}

/// 一次系统调用要的东西：怎么调内核，怎么碰用户内存，以及 exec 走哪条通道。
pub trait SyscallBackend {
    /// 真实系统调用，或者测试里的假内核。
    fn call(&self, number: u32, args: [u64; 6]) -> i64;

    /// 用户内存访问器。
    fn memory(&self) -> &dyn UserMemory;

    /// exec 帮手的通道 fd。没有帮手时返回 `None`。
    fn exec_channel(&self) -> Option<i32> {
        None
    }

    /// 进 exec 事务前占住通道。同一时刻只放一个 exec 过去。
    fn lock_exec(&self) {}

    /// 放掉 exec 通道。
    fn unlock_exec(&self) {}

    /// 帮手已经跑完，结束当前进程。真实后端不会返回。
    fn exit_process(&self, status: i32) -> i64 {
        let _ = status;
        -i64::from(libc::ENOSYS)
    }
}

/// 接真实内核的后端。所有调用都从门页出去。
#[derive(Debug)]
pub struct GateBackend<'a> {
    gate: &'a GatePage,
    memory: GateMemory<'a>,
    exec_fd: Option<i32>,
    exec_lock: Option<&'a AtomicU32>,
}

impl<'a> GateBackend<'a> {
    #[must_use]
    pub const fn new(gate: &'a GatePage, pid: u64) -> Self {
        Self {
            gate,
            memory: GateMemory::new(gate, pid),
            exec_fd: None,
            exec_lock: None,
        }
    }

    /// 带上 exec 帮手通道和独占锁的后端。
    #[must_use]
    pub const fn with_exec(
        gate: &'a GatePage,
        pid: u64,
        exec_fd: Option<i32>,
        exec_lock: &'a AtomicU32,
    ) -> Self {
        Self {
            gate,
            memory: GateMemory::new(gate, pid),
            exec_fd,
            exec_lock: Some(exec_lock),
        }
    }
}

impl SyscallBackend for GateBackend<'_> {
    fn call(&self, number: u32, args: [u64; 6]) -> i64 {
        self.gate.call(number, args)
    }

    fn memory(&self) -> &dyn UserMemory {
        &self.memory
    }

    fn exec_channel(&self) -> Option<i32> {
        self.exec_fd
    }

    fn lock_exec(&self) {
        let Some(lock) = self.exec_lock else {
            return;
        };
        if lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        // 0 空闲，1 占用无等待者，2 占用且可能有人等。xchg 到 2 保住唤醒不丢。
        let mut seen = lock.swap(2, Ordering::Acquire);
        loop {
            if seen == 0 {
                return;
            }
            let address = std::ptr::from_ref(lock) as usize as u64;
            let _ = self
                .gate
                .call(nr::FUTEX, [address, FUTEX_WAIT_PRIVATE, 2, 0, 0, 0]);
            seen = lock.swap(2, Ordering::Acquire);
        }
    }

    fn unlock_exec(&self) {
        let Some(lock) = self.exec_lock else {
            return;
        };
        if lock.swap(0, Ordering::Release) == 2 {
            let address = std::ptr::from_ref(lock) as usize as u64;
            let _ = self
                .gate
                .call(nr::FUTEX, [address, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0]);
        }
    }

    fn exit_process(&self, status: i32) -> i64 {
        self.gate
            .call(nr::EXIT_GROUP, [status as u64, 0, 0, 0, 0, 0])
    }
}
