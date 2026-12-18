//! seccomp 过滤器。
//!
//! 只拦点名的号，其余直通。架构不对就杀进程，不给 32 位兼容入口留后门。
//! 程序构建完是普通数据，安装交给 oast-sys 的安卓后端。

use thiserror::Error;

mod exec;
mod gate;
mod ledger;
mod mem;
mod runtime;
mod trap;

pub use exec::ExecHelper;
pub use gate::GatePage;
pub use mem::{GateBackend, SyscallBackend, UserMemory};
pub use runtime::{RuntimeError, RuntimeStats, SyscallRuntime};
pub use trap::install_runtime;

/// `AUDIT_ARCH_AARCH64`，小端。
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_IP_LO: u32 = 8;
const OFF_IP_HI: u32 = 12;

/// Linux `struct sock_filter`。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `struct sock_fprog` 的内容部分。指针只在安装那一刻借出去。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SeccompError {
    #[error("过滤器太长：{0} 条，上限 {max} 条", max = 4096)]
    TooLong(usize),

    #[error("ERRNO 动作的 errno 必须是正数且小于 4096，收到 {0}")]
    BadErrno(u16),

    #[error("这套过滤器只认 AArch64，当前是 {0}")]
    UnsupportedArch(&'static str),

    #[error("内核没收这条过滤规则，errno={0}")]
    Os(i32),

    #[error("门页范围不对：起点 {start:#x}，长度 {len:#x}")]
    BadGate { start: u64, len: u64 },
}

/// 允许直接进内核的那块门页。过滤规则按指令地址认它，不认系统调用号。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateRange {
    pub start: u64,
    pub len: u64,
}

impl GateRange {
    /// 门页必须页对齐、长度为 2 的幂，且在 4 KiB 到 64 KiB 之间。
    pub fn new(start: u64, len: u64) -> Result<Self, SeccompError> {
        let valid = (4096..=65536).contains(&len)
            && len.is_power_of_two()
            && start != 0
            && start & (len - 1) == 0
            && start.checked_add(len).is_some();
        if !valid {
            return Err(SeccompError::BadGate { start, len });
        }
        Ok(Self { start, len })
    }
}

/// 命中之后系统怎么对待这个线程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitAction {
    /// 发 SIGSYS，交给同线程的处理函数。
    Trap,
    /// 直接杀整个进程。只用于兜底。
    KillProcess,
    /// 交给监听 fd，留给过渡方案。
    UserNotify,
    /// 返回指定的 errno。
    Errno(u16),
}

impl HitAction {
    fn ret_value(self) -> Result<u32, SeccompError> {
        Ok(match self {
            Self::Trap => SECCOMP_RET_TRAP,
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::UserNotify => SECCOMP_RET_USER_NOTIF,
            Self::Errno(errno) => {
                if errno == 0 || errno >= 4096 {
                    return Err(SeccompError::BadErrno(errno));
                }
                SECCOMP_RET_ERRNO | u32::from(errno)
            }
        })
    }
}

/// 一份编好的 BPF。只认 AArch64。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompProgram {
    instructions: Vec<SockFilter>,
}

impl SeccompProgram {
    /// 拦住 `syscalls` 里的号，命中后走 `action`，其余放行。
    ///
    /// 先验架构：不是 AArch64 直接杀，免得 compat 入口绕过号表。
    pub fn build(syscalls: &[u32], action: HitAction) -> Result<Self, SeccompError> {
        Self::assemble(syscalls, action, None)
    }

    /// 和 [`build`](Self::build) 一样，但从 `gate` 里发出的系统调用直接放行。
    ///
    /// SIGSYS 处理函数要靠这块门页把活交回内核；不豁免它就会被自己的规则再拦一次。
    pub fn build_with_gate(
        syscalls: &[u32],
        action: HitAction,
        gate: GateRange,
    ) -> Result<Self, SeccompError> {
        Self::assemble(syscalls, action, Some(gate))
    }

    fn assemble(
        syscalls: &[u32],
        action: HitAction,
        gate: Option<GateRange>,
    ) -> Result<Self, SeccompError> {
        let gate = gate
            .map(|range| GateRange::new(range.start, range.len))
            .transpose()?;
        let hit = action.ret_value()?;
        let gate_len = if gate.is_some() { 6usize } else { 0usize };
        let total = 4usize
            .checked_add(gate_len)
            .and_then(|n| n.checked_add(syscalls.len().saturating_mul(2)))
            .ok_or(SeccompError::TooLong(usize::MAX))?;
        if total > 4096 {
            return Err(SeccompError::TooLong(total));
        }

        let mut ins = Vec::with_capacity(total);
        // 问架构。对，就跳过杀掉那条；不对，直接杀。
        ins.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        });
        ins.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_AARCH64,
        });
        ins.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });

        if let Some(gate) = gate {
            // 高 32 位先对；不对就跨过下面四条，直接去查系统调用号。
            let hi = (gate.start >> 32) as u32;
            let mask = !((gate.len - 1) as u32);
            let lo = (gate.start as u32) & mask;
            ins.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: OFF_IP_HI,
            });
            ins.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 4,
                k: hi,
            });
            // 低 32 位只看页号，页内哪条指令都算门页。
            ins.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: OFF_IP_LO,
            });
            ins.push(SockFilter {
                code: BPF_ALU_AND_K,
                jt: 0,
                jf: 0,
                k: mask,
            });
            ins.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 1,
                k: lo,
            });
            ins.push(SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
        }

        // 拿系统调用号。
        ins.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        });

        for &nr in syscalls {
            // 等于就落到下一跳（命中），不等于跳过命中那条。
            ins.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            ins.push(SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: hit,
            });
        }

        ins.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });

        Ok(Self { instructions: ins })
    }

    #[must_use]
    pub fn instructions(&self) -> &[SockFilter] {
        &self.instructions
    }

    /// 借出一个 `sock_fprog` 给 `seccomp(2)` 用。别把它带出作用域。
    #[must_use]
    pub fn as_fprog(&self) -> Option<SockFprog> {
        let len = u16::try_from(self.instructions.len()).ok()?;
        Some(SockFprog {
            len,
            filter: self.instructions.as_ptr(),
        })
    }
}

/// `seccomp(SECCOMP_SET_MODE_FILTER)` 的 mode。
pub const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
/// 把同一份过滤器同步到进程里所有线程。
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;

/// 把编好的过滤器装到当前线程上。装完就生效，撤不掉。
///
/// 只给 AArch64 用；宿主跑测试时架构不对会直接报错，不会真往内核里塞。
pub fn install_current_thread(
    program: &SeccompProgram,
    no_new_privs: bool,
) -> Result<(), SeccompError> {
    install_filter(program, no_new_privs, 0)
}

/// 装到整个进程，所有线程一起生效。
///
/// 已有线程身上挂着别的过滤器时内核会拒绝，这种时候返回错误，不偷偷降级。
pub fn install_process(program: &SeccompProgram, no_new_privs: bool) -> Result<(), SeccompError> {
    install_filter(program, no_new_privs, SECCOMP_FILTER_FLAG_TSYNC)
}

fn install_filter(
    program: &SeccompProgram,
    no_new_privs: bool,
    flags: u32,
) -> Result<(), SeccompError> {
    if !cfg!(target_arch = "aarch64") {
        return Err(SeccompError::UnsupportedArch(std::env::consts::ARCH));
    }
    let Some(fprog) = program.as_fprog() else {
        return Err(SeccompError::TooLong(program.instructions().len()));
    };

    if no_new_privs {
        // 先立 no_new_privs，不然没权限装过滤器；这步不改别的状态。
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(last_os_error());
        }
    }

    // fprog 指向的内存还活着，内核只在这次调用里读它。
    let rc = unsafe {
        libc::syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            flags as usize,
            &raw const fprog,
        )
    };
    if rc != 0 {
        return Err(last_os_error());
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
const SYS_SECCOMP: libc::c_long = 277;
#[cfg(target_arch = "x86_64")]
const SYS_SECCOMP: libc::c_long = 317;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("还没给这个架构配 seccomp 号");

fn last_os_error() -> SeccompError {
    SeccompError::Os(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

/// arm64 通用系统调用号。只列我们真正会拦或会答的。
pub mod nr {
    pub const GETCWD: u32 = 17;
    pub const FCNTL: u32 = 25;
    pub const IOCTL: u32 = 29;
    pub const MKDIRAT: u32 = 34;
    pub const UNLINKAT: u32 = 35;
    pub const SYMLINKAT: u32 = 36;
    pub const LINKAT: u32 = 37;
    pub const RENAMEAT: u32 = 38;
    pub const FACCESSAT: u32 = 48;
    pub const CHDIR: u32 = 49;
    pub const FCHMOD: u32 = 52;
    pub const FCHMODAT: u32 = 53;
    pub const FCHOWNAT: u32 = 54;
    pub const OPENAT: u32 = 56;
    pub const CLOSE: u32 = 57;
    pub const GETDENTS64: u32 = 61;
    pub const LSEEK: u32 = 62;
    pub const READ: u32 = 63;
    pub const WRITE: u32 = 64;
    pub const READLINKAT: u32 = 78;
    pub const NEWFSTATAT: u32 = 79;
    pub const FSTAT: u32 = 80;
    pub const UTIMENSAT: u32 = 88;
    pub const FUTEX: u32 = 98;
    pub const EXIT_GROUP: u32 = 94;
    pub const PTRACE: u32 = 117;
    pub const KILL: u32 = 129;
    pub const TKILL: u32 = 130;
    pub const TGKILL: u32 = 131;
    pub const UNAME: u32 = 160;
    pub const PRCTL: u32 = 167;
    pub const GETPID: u32 = 172;
    pub const GETPPID: u32 = 173;
    pub const GETUID: u32 = 174;
    pub const GETEUID: u32 = 175;
    pub const GETGID: u32 = 176;
    pub const GETEGID: u32 = 177;
    pub const GETTID: u32 = 178;
    pub const SOCKET: u32 = 198;
    pub const BIND: u32 = 200;
    pub const LISTEN: u32 = 201;
    pub const ACCEPT: u32 = 202;
    pub const CONNECT: u32 = 203;
    pub const GETSOCKNAME: u32 = 204;
    pub const GETPEERNAME: u32 = 205;
    pub const SENDTO: u32 = 206;
    pub const RECVFROM: u32 = 207;
    pub const SETSOCKOPT: u32 = 208;
    pub const GETSOCKOPT: u32 = 209;
    pub const SENDMSG: u32 = 211;
    pub const RECVMSG: u32 = 212;
    pub const EXECVE: u32 = 221;
    pub const MUNMAP: u32 = 215;
    pub const MMAP: u32 = 222;
    pub const ACCEPT4: u32 = 242;
    pub const PROCESS_VM_READV: u32 = 270;
    pub const PROCESS_VM_WRITEV: u32 = 271;
    pub const RENAMEAT2: u32 = 276;
    pub const SECCOMP: u32 = 277;
    pub const GETRANDOM: u32 = 278;
    pub const MEMFD_CREATE: u32 = 279;
    pub const EXECVEAT: u32 = 281;
    pub const STATX: u32 = 291;
    pub const OPENAT2: u32 = 437;
    pub const FACCESSAT2: u32 = 439;
}
