//! 系统调用分发表。
//!
//! 一路在信号处理里跑，所以这里不分配、不加锁、不格式化字符串。
//! 路径先归一化再查表：合成文件当场造个 memfd 给应用，重定向的路径换成真实路径交回内核，
//! 拒绝的直接回 `-EACCES`。不认识的号原样放行，只在账本上记一笔。

use oast_binder::{BinderIo, BinderOutcome, BinderRuntime, BinderStats, RuleTable};
use oast_core::{CoreError, WorldState, validate_package};
use oast_vfs::{
    FsMatch, SlotFsSpec, SyntheticFile, VfsError, VirtualFs, build_slot_view, normalize_in_place,
};
use thiserror::Error;

use crate::exec;
pub use crate::ledger::RuntimeStats;
use crate::ledger::{Ledger, Stat};
use crate::mem::{SyscallBackend, UserMemory};
use crate::{SeccompError, nr};

/// Linux 路径缓冲上限，含结尾 NUL。
const PATH_BUF: usize = 4096;
const MFD_CLOEXEC: u64 = 1;
const OPEN_HOW_MIN_SIZE: u64 = 24;
const AT_EMPTY_PATH: u64 = 0x1000;
const IFREQ_SIZE: usize = 40;
const IFNAMSIZ: usize = 16;
const ARPHRD_ETHER: u16 = 1;
const AF_INET: u16 = 2;
const WLAN_FLAGS: u16 = 0x0001 | 0x0002 | 0x0040 | 0x1000;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFHWADDR: u64 = 0x8927;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Vfs(#[from] VfsError),

    #[error(transparent)]
    Seccomp(#[from] SeccompError),

    #[error(transparent)]
    Binder(#[from] oast_binder::BinderError),

    #[error("{op} 失败，errno={errno}")]
    Os { op: &'static str, errno: i32 },

    #[error("{0}")]
    UnsupportedArch(&'static str),

    #[error("运行时已经装过了")]
    AlreadyInstalled,

    #[error("信号处理装不上，errno={0}")]
    Signal(i32),
}

/// 运行时管得着的系统调用号。过滤器只拦这些，其余直通。
const TRAPPED: &[u32] = &[
    nr::IOCTL,
    nr::MKDIRAT,
    nr::UNLINKAT,
    nr::SYMLINKAT,
    nr::LINKAT,
    nr::RENAMEAT,
    nr::FACCESSAT,
    nr::CHDIR,
    nr::FCHMODAT,
    nr::FCHOWNAT,
    nr::OPENAT,
    nr::READLINKAT,
    nr::NEWFSTATAT,
    nr::UTIMENSAT,
    nr::RENAMEAT2,
    nr::STATX,
    nr::OPENAT2,
    nr::FACCESSAT2,
    nr::EXECVE,
    nr::EXECVEAT,
    nr::SECCOMP,
];

/// 一个槽位眼里的系统调用世界。建好之后只读，多个线程一起用。
#[derive(Debug)]
pub struct SyscallRuntime {
    package: String,
    world: WorldState,
    fs: VirtualFs,
    binder: BinderRuntime,
    ledger: Ledger,
}

#[derive(Debug, Clone, Copy)]
enum PathDecision<'a> {
    Pass,
    Rewrite,
    Synthetic(&'a SyntheticFile),
    Deny,
    Fault(i64),
}

#[repr(C, align(8))]
struct ControlBuf([u8; 64]);

enum ExecOutcome {
    Ran(i64),
    Failed(i64),
    Lost(i64),
}

impl SyscallRuntime {
    /// 用现成的文件视图起一套运行时。没给宿主包名时身份翻译先关着。
    pub fn new(
        package: impl Into<String>,
        world: WorldState,
        fs: VirtualFs,
    ) -> Result<Self, RuntimeError> {
        let package = package.into();
        Self::new_with_binder(package.clone(), package, world, fs, RuleTable::default())
    }

    /// 连 binder 身份和事务规则一起配好的入口。
    pub fn new_with_binder(
        package: impl Into<String>,
        host_package: impl Into<String>,
        world: WorldState,
        fs: VirtualFs,
        rules: RuleTable,
    ) -> Result<Self, RuntimeError> {
        let package = package.into();
        validate_package(&package)?;
        world.validate()?;
        let binder = BinderRuntime::new(&package, &host_package.into(), rules)?;
        Ok(Self {
            package,
            world,
            fs,
            binder,
            ledger: Ledger::new(),
        })
    }

    /// 按槽位规格把文件视图和 binder 身份一并建好。
    pub fn build_slot(spec: &SlotFsSpec<'_>) -> Result<Self, RuntimeError> {
        let fs = build_slot_view(spec)?;
        Self::new_with_binder(
            spec.package,
            spec.host_package,
            spec.world.clone(),
            fs,
            RuleTable::default(),
        )
    }

    /// 这套运行时拦哪些系统调用号。
    #[must_use]
    pub const fn trapped_syscalls() -> &'static [u32] {
        TRAPPED
    }

    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    #[must_use]
    pub fn world(&self) -> &WorldState {
        &self.world
    }

    #[must_use]
    pub fn fs(&self) -> &VirtualFs {
        &self.fs
    }

    #[must_use]
    pub fn binder(&self) -> &BinderRuntime {
        &self.binder
    }

    #[must_use]
    pub fn binder_stats(&self) -> BinderStats {
        self.binder.stats()
    }

    /// 当前计数快照。
    #[must_use]
    pub fn stats(&self) -> RuntimeStats {
        self.ledger.snapshot()
    }

    /// 不认识的系统调用号及次数，按号排好序。给诊断台用，热路径不调。
    #[must_use]
    pub fn unknown_syscalls(&self) -> Vec<(u32, u64)> {
        self.ledger.unknown_list()
    }

    /// 处理一次被拦下的系统调用，返回内核原始返回值（负数是 `-errno`）。
    pub fn dispatch(&self, backend: &dyn SyscallBackend, number: u32, args: [u64; 6]) -> i64 {
        self.ledger.bump(Stat::Total);
        match number {
            nr::OPENAT => self.handle_openat(backend, args),
            nr::OPENAT2 => self.handle_openat2(backend, args),
            nr::NEWFSTATAT => self.handle_newfstatat(backend, args),
            nr::STATX => self.handle_statx(backend, args),
            nr::FACCESSAT | nr::FACCESSAT2 => self.handle_faccessat(backend, number, args),
            nr::READLINKAT => self.handle_readlinkat(backend, args),
            nr::CHDIR => self.handle_chdir(backend, args),
            nr::MKDIRAT | nr::UNLINKAT | nr::FCHMODAT | nr::FCHOWNAT => {
                self.handle_mutation(backend, number, args, 1, neg(libc::EROFS))
            }
            nr::SYMLINKAT => self.handle_mutation(backend, number, args, 2, neg(libc::EROFS)),
            nr::UTIMENSAT => {
                if args[1] == 0 {
                    self.pass(backend, number, args)
                } else {
                    self.handle_mutation(backend, number, args, 1, neg(libc::EROFS))
                }
            }
            nr::LINKAT | nr::RENAMEAT | nr::RENAMEAT2 => self.handle_pair(backend, number, args),
            nr::IOCTL => self.handle_ioctl(backend, args),
            nr::EXECVE | nr::EXECVEAT => self.handle_exec(backend, number, args),
            // 虚拟应用不许给自己叠过滤器：它加的规则会绕过整个视图，还会把我们挡在外面。
            nr::SECCOMP => self.faulted(neg(libc::EPERM)),
            _ => {
                self.ledger.bump(Stat::Unknown);
                self.ledger.record_unknown(number);
                // 我们自己的过滤表不拦这个号，能进到这里说明是安卓自带的策略拒了它。
                // 再从门页发一次只会再吃一发 SIGSYS 把进程带走，按内核缺号处理。
                self.faulted(neg(libc::ENOSYS))
            }
        }
    }

    fn classify<'a>(
        &'a self,
        memory: &dyn UserMemory,
        ptr: u64,
        raw: &mut [u8],
        norm: &mut [u8],
        out: &mut [u8],
    ) -> PathDecision<'a> {
        if ptr == 0 {
            return PathDecision::Fault(neg(libc::EFAULT));
        }
        let len = match memory.read_cstring(ptr, raw) {
            Ok(len) => len,
            Err(err) => return PathDecision::Fault(err),
        };
        if len == 0 || raw.first() != Some(&b'/') {
            return PathDecision::Pass;
        }
        let Some(nlen) = normalize_in_place(raw.get(..len).unwrap_or_default(), norm) else {
            return PathDecision::Pass;
        };
        let Some(normalized) = norm.get(..nlen) else {
            return PathDecision::Pass;
        };
        match self.fs.match_bytes(normalized) {
            None => PathDecision::Pass,
            Some(FsMatch::Deny) => PathDecision::Deny,
            Some(FsMatch::Synthetic(file)) => PathDecision::Synthetic(file),
            Some(FsMatch::Redirect { target, rest }) => {
                let extra = if rest.is_empty() {
                    0
                } else {
                    match rest.len().checked_add(1) {
                        Some(n) => n,
                        None => return PathDecision::Fault(neg(libc::ENAMETOOLONG)),
                    }
                };
                let Some(need) = target.len().checked_add(extra) else {
                    return PathDecision::Fault(neg(libc::ENAMETOOLONG));
                };
                if need >= out.len() {
                    return PathDecision::Fault(neg(libc::ENAMETOOLONG));
                }
                out[..target.len()].copy_from_slice(target);
                let mut at = target.len();
                if !rest.is_empty() {
                    out[at] = b'/';
                    at += 1;
                    out[at..at + rest.len()].copy_from_slice(rest);
                    at += rest.len();
                }
                out[at] = 0;
                PathDecision::Rewrite
            }
        }
    }

    fn handle_exec(&self, backend: &dyn SyscallBackend, number: u32, args: [u64; 6]) -> i64 {
        let (prog_ptr, argv_ptr, envp_ptr) = if number == nr::EXECVEAT {
            if args[0] as isize != -100 || args[4] != 0 {
                return self.denied(neg(libc::EACCES));
            }
            (args[1], args[2], args[3])
        } else {
            (args[0], args[1], args[2])
        };
        if prog_ptr == 0 {
            return self.faulted(neg(libc::EFAULT));
        }
        let Some(helper_fd) = backend.exec_channel() else {
            return self.faulted(neg(libc::ENOSYS));
        };
        let memory = backend.memory();
        let mut payload = [0u8; exec::REQUEST_BUF];
        let mut used = exec::HEADER_LEN;

        let cwd_cap = (exec::REQUEST_BUF - used).min(2048);
        let cwd_ptr = payload
            .get_mut(used..used + cwd_cap)
            .map(|slice| slice.as_mut_ptr())
            .unwrap_or(std::ptr::null_mut());
        let rc = backend.call(
            nr::GETCWD,
            [cwd_ptr as usize as u64, cwd_cap as u64, 0, 0, 0, 0],
        );
        if rc > 0 && (rc as usize) <= cwd_cap {
            used += rc as usize;
        } else {
            let Some(slot) = payload.get_mut(used..used + 2) else {
                return self.faulted(neg(libc::E2BIG));
            };
            slot.copy_from_slice(b"/\0");
            used += 2;
        }

        let Some(prog_rest) = payload.get_mut(used..) else {
            return self.faulted(neg(libc::E2BIG));
        };
        let prog_len = match memory.read_cstring(prog_ptr, prog_rest) {
            Ok(len) => len,
            Err(err) if err == neg(libc::ENAMETOOLONG) => return self.faulted(neg(libc::E2BIG)),
            Err(err) => return self.faulted(err),
        };
        used += prog_len + 1;

        let argc = match exec::append_string_list(
            memory,
            argv_ptr,
            &mut payload,
            &mut used,
            exec::MAX_ARGS,
        ) {
            Ok(count) => count,
            Err(err) => return self.faulted(err),
        };
        let envc = match exec::append_string_list(
            memory,
            envp_ptr,
            &mut payload,
            &mut used,
            exec::MAX_ENVS,
        ) {
            Ok(count) => count,
            Err(err) => return self.faulted(err),
        };
        let Some(total) = exec::finish_request(&mut payload, used, argc, envc) else {
            return self.faulted(neg(libc::E2BIG));
        };

        backend.lock_exec();
        let outcome =
            self.talk_to_helper(backend, helper_fd, payload.get(..total).unwrap_or_default());
        match outcome {
            ExecOutcome::Ran(status) => {
                let rc = backend.exit_process(status as i32);
                backend.unlock_exec();
                self.emulated(rc)
            }
            ExecOutcome::Failed(err) => {
                backend.unlock_exec();
                self.emulated(err)
            }
            ExecOutcome::Lost(err) => {
                backend.unlock_exec();
                self.faulted(err)
            }
        }
    }

    fn close_helper_fds(&self, backend: &dyn SyscallBackend, fds: &[i32; 3], opened: &[bool; 3]) {
        for i in 0..3 {
            if opened[i] && fds[i] >= 0 {
                backend.call(nr::CLOSE, [fds[i] as u64, 0, 0, 0, 0, 0]);
            }
        }
    }

    fn talk_to_helper(
        &self,
        backend: &dyn SyscallBackend,
        channel: i32,
        payload: &[u8],
    ) -> ExecOutcome {
        let mut fds = [-1i32; 3];
        let mut opened = [false; 3];
        for i in 0..3 {
            if backend.call(nr::FCNTL, [i as u64, 1, 0, 0, 0, 0]) >= 0 {
                fds[i] = i as i32;
            } else {
                const DEV_NULL: &[u8] = b"/dev/null\0";
                let fd = backend.call(
                    nr::OPENAT,
                    [
                        (-100i64) as u64,
                        DEV_NULL.as_ptr() as usize as u64,
                        libc::O_RDWR as u64,
                        0,
                        0,
                        0,
                    ],
                );
                if fd < 0 {
                    self.close_helper_fds(backend, &fds, &opened);
                    return ExecOutcome::Lost(fd);
                }
                fds[i] = fd as i32;
                opened[i] = true;
            }
        }

        let mut control = ControlBuf([0u8; 64]);
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(12) } as _;
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            self.close_helper_fds(backend, &fds, &opened);
            return ExecOutcome::Lost(neg(libc::EINVAL));
        }
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(12) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), 12);
        }
        let sent = loop {
            let rc = backend.call(
                nr::SENDMSG,
                [
                    channel as u64,
                    (&raw mut msg) as usize as u64,
                    libc::MSG_NOSIGNAL as u64,
                    0,
                    0,
                    0,
                ],
            );
            if rc == neg(libc::EINTR) {
                continue;
            }
            break rc;
        };
        self.close_helper_fds(backend, &fds, &opened);
        if sent < 0 {
            return ExecOutcome::Lost(sent);
        }

        let mut reply = [0u8; exec::REPLY_LEN];
        let mut riov = libc::iovec {
            iov_base: reply.as_mut_ptr().cast(),
            iov_len: reply.len(),
        };
        let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
        rmsg.msg_iov = &raw mut riov;
        rmsg.msg_iovlen = 1;
        let got = loop {
            let rc = backend.call(
                nr::RECVMSG,
                [channel as u64, (&raw mut rmsg) as usize as u64, 0, 0, 0, 0],
            );
            if rc == neg(libc::EINTR) {
                continue;
            }
            break rc;
        };
        if got < 0 {
            return ExecOutcome::Lost(got);
        }
        let got = got as usize;
        match exec::parse_reply(reply.get(..got).unwrap_or_default()) {
            Some((exec::KIND_RAN, value)) => ExecOutcome::Ran(value),
            Some((exec::KIND_FAILED, value)) => ExecOutcome::Failed(value),
            _ => ExecOutcome::Lost(neg(libc::EIO)),
        }
    }

    fn pass(&self, backend: &dyn SyscallBackend, number: u32, args: [u64; 6]) -> i64 {
        self.ledger.bump(Stat::Passthrough);
        backend.call(number, args)
    }

    fn pass_rc(&self, rc: i64) -> i64 {
        self.ledger.bump(Stat::Passthrough);
        rc
    }

    fn rewritten_rc(&self, rc: i64) -> i64 {
        self.ledger.bump(Stat::Rewritten);
        rc
    }

    fn rewritten(
        &self,
        backend: &dyn SyscallBackend,
        number: u32,
        mut args: [u64; 6],
        index: usize,
        out: &[u8],
    ) -> i64 {
        args[index] = out.as_ptr() as usize as u64;
        self.ledger.bump(Stat::Rewritten);
        backend.call(number, args)
    }

    fn emulated(&self, value: i64) -> i64 {
        self.ledger.bump(Stat::Emulated);
        value
    }

    fn denied(&self, value: i64) -> i64 {
        self.ledger.bump(Stat::Denied);
        value
    }

    fn faulted(&self, value: i64) -> i64 {
        self.ledger.bump(Stat::Faulted);
        value
    }

    fn handle_openat(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::OPENAT, args),
            PathDecision::Rewrite => self.rewritten(backend, nr::OPENAT, args, 1, &out),
            PathDecision::Synthetic(file) => {
                let rc = self.open_synthetic(backend, file, args[2]);
                self.emulated(rc)
            }
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_openat2(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        if args[3] < OPEN_HOW_MIN_SIZE {
            return self.faulted(neg(libc::EINVAL));
        }
        let mut how = [0u8; OPEN_HOW_MIN_SIZE as usize];
        if let Err(err) = backend.memory().copy_from_user(args[2], &mut how) {
            return self.faulted(err);
        }
        let flags = u64::from_le_bytes([
            how[0], how[1], how[2], how[3], how[4], how[5], how[6], how[7],
        ]);
        let mode = u64::from_le_bytes([
            how[8], how[9], how[10], how[11], how[12], how[13], how[14], how[15],
        ]);
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::OPENAT2, args),
            PathDecision::Rewrite => {
                // 虚拟路径已经由文件视图归一化；直接按 openat 交回真实路径，
                // 免得 openat2 的 RESOLVE_* 约束拿旧 dirfd 去套真实路径。
                let Ok(flags32) = u32::try_from(flags) else {
                    return self.faulted(neg(libc::EINVAL));
                };
                let call_args = [
                    args[0],
                    out.as_ptr() as usize as u64,
                    u64::from(flags32),
                    mode,
                    0,
                    0,
                ];
                self.ledger.bump(Stat::Rewritten);
                backend.call(nr::OPENAT, call_args)
            }
            PathDecision::Synthetic(file) => {
                let rc = self.open_synthetic(backend, file, flags);
                self.emulated(rc)
            }
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_newfstatat(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::NEWFSTATAT, args),
            PathDecision::Rewrite => self.rewritten(backend, nr::NEWFSTATAT, args, 1, &out),
            PathDecision::Synthetic(file) => {
                let fd = self.make_memfd(backend, file, MFD_CLOEXEC);
                if fd < 0 {
                    return self.emulated(fd);
                }
                let rc = backend.call(nr::FSTAT, [fd as u64, args[2], 0, 0, 0, 0]);
                self.close_fd(backend, fd);
                self.emulated(rc)
            }
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_statx(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::STATX, args),
            PathDecision::Rewrite => self.rewritten(backend, nr::STATX, args, 1, &out),
            PathDecision::Synthetic(file) => {
                let fd = self.make_memfd(backend, file, MFD_CLOEXEC);
                if fd < 0 {
                    return self.emulated(fd);
                }
                let empty = b"\0";
                let flags = args[2] | AT_EMPTY_PATH;
                let rc = backend.call(
                    nr::STATX,
                    [
                        fd as u64,
                        empty.as_ptr() as usize as u64,
                        flags,
                        args[3],
                        args[4],
                        0,
                    ],
                );
                self.close_fd(backend, fd);
                self.emulated(rc)
            }
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_faccessat(&self, backend: &dyn SyscallBackend, number: u32, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, number, args),
            PathDecision::Rewrite => self.rewritten(backend, number, args, 1, &out),
            PathDecision::Synthetic(file) => {
                let rc = match u32::try_from(args[2]) {
                    Ok(mode) if mode & !0o7 == 0 => {
                        let no_write = mode & (libc::W_OK as u32) != 0;
                        let no_exec = mode & (libc::X_OK as u32) != 0 && file.mode & 0o111 == 0;
                        if no_write || no_exec {
                            neg(libc::EACCES)
                        } else {
                            0
                        }
                    }
                    _ => neg(libc::EINVAL),
                };
                self.emulated(rc)
            }
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_readlinkat(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[1], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::READLINKAT, args),
            PathDecision::Rewrite => self.rewritten(backend, nr::READLINKAT, args, 1, &out),
            PathDecision::Synthetic(_) => self.emulated(neg(libc::EINVAL)),
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_chdir(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[0], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, nr::CHDIR, args),
            PathDecision::Rewrite => self.rewritten(backend, nr::CHDIR, args, 0, &out),
            PathDecision::Synthetic(_) => self.emulated(neg(libc::ENOTDIR)),
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_mutation(
        &self,
        backend: &dyn SyscallBackend,
        number: u32,
        args: [u64; 6],
        index: usize,
        synthetic_errno: i64,
    ) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out = [0u8; PATH_BUF];
        match self.classify(memory, args[index], &mut raw, &mut norm, &mut out) {
            PathDecision::Pass => self.pass(backend, number, args),
            PathDecision::Rewrite => self.rewritten(backend, number, args, index, &out),
            PathDecision::Synthetic(_) => self.emulated(synthetic_errno),
            PathDecision::Deny => self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => self.faulted(err),
        }
    }

    fn handle_pair(&self, backend: &dyn SyscallBackend, number: u32, args: [u64; 6]) -> i64 {
        let memory = backend.memory();
        let mut raw = [0u8; PATH_BUF];
        let mut norm = [0u8; PATH_BUF];
        let mut out_old = [0u8; PATH_BUF];
        let mut out_new = [0u8; PATH_BUF];
        let old = self.classify(memory, args[1], &mut raw, &mut norm, &mut out_old);
        let new = self.classify(memory, args[3], &mut raw, &mut norm, &mut out_new);
        let mut new_args = args;
        let mut rewritten = false;
        match old {
            PathDecision::Pass => {}
            PathDecision::Rewrite => {
                new_args[1] = out_old.as_ptr() as usize as u64;
                rewritten = true;
            }
            PathDecision::Synthetic(_) => return self.emulated(neg(libc::EROFS)),
            PathDecision::Deny => return self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => return self.faulted(err),
        }
        match new {
            PathDecision::Pass => {}
            PathDecision::Rewrite => {
                new_args[3] = out_new.as_ptr() as usize as u64;
                rewritten = true;
            }
            PathDecision::Synthetic(_) => return self.emulated(neg(libc::EROFS)),
            PathDecision::Deny => return self.denied(neg(libc::EACCES)),
            PathDecision::Fault(err) => return self.faulted(err),
        }
        if rewritten {
            self.ledger.bump(Stat::Rewritten);
            backend.call(number, new_args)
        } else {
            self.pass(backend, number, new_args)
        }
    }

    fn open_synthetic(
        &self,
        backend: &dyn SyscallBackend,
        file: &SyntheticFile,
        flags: u64,
    ) -> i64 {
        let accmode = flags & (libc::O_ACCMODE as u64);
        if accmode != libc::O_RDONLY as u64 {
            return neg(libc::EACCES);
        }
        let write_flags = (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND) as u64;
        if flags & write_flags != 0 {
            return neg(libc::EACCES);
        }
        if flags & (libc::O_DIRECTORY as u64) != 0 {
            return neg(libc::ENOTDIR);
        }
        let memfd_flags = if flags & (libc::O_CLOEXEC as u64) != 0 {
            MFD_CLOEXEC
        } else {
            0
        };
        self.make_memfd(backend, file, memfd_flags)
    }

    fn make_memfd(
        &self,
        backend: &dyn SyscallBackend,
        file: &SyntheticFile,
        memfd_flags: u64,
    ) -> i64 {
        let name = b"oast\0";
        let fd = backend.call(
            nr::MEMFD_CREATE,
            [name.as_ptr() as usize as u64, memfd_flags, 0, 0, 0, 0],
        );
        if fd < 0 {
            return fd;
        }
        let fd_arg = fd as u64;
        let mut offset = 0usize;
        while offset < file.content.len() {
            let Some(rest) = file.content.get(offset..) else {
                self.close_fd(backend, fd);
                return neg(libc::EIO);
            };
            let rc = backend.call(
                nr::WRITE,
                [
                    fd_arg,
                    rest.as_ptr() as usize as u64,
                    rest.len() as u64,
                    0,
                    0,
                    0,
                ],
            );
            if rc < 0 {
                self.close_fd(backend, fd);
                return rc;
            }
            let Ok(written) = usize::try_from(rc) else {
                self.close_fd(backend, fd);
                return neg(libc::EIO);
            };
            if written == 0 || written > rest.len() {
                self.close_fd(backend, fd);
                return neg(libc::EIO);
            }
            offset += written;
        }
        let mode = u64::from(file.mode & 0o7777);
        let rc = backend.call(nr::FCHMOD, [fd_arg, mode, 0, 0, 0, 0]);
        if rc < 0 {
            self.close_fd(backend, fd);
            return rc;
        }
        let rc = backend.call(nr::LSEEK, [fd_arg, 0, 0, 0, 0, 0]);
        if rc < 0 {
            self.close_fd(backend, fd);
            return rc;
        }
        fd
    }

    fn close_fd(&self, backend: &dyn SyscallBackend, fd: i64) {
        let _ = backend.call(nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]);
    }

    fn handle_ioctl(&self, backend: &dyn SyscallBackend, args: [u64; 6]) -> i64 {
        let request = args[1];
        if BinderRuntime::handles(request) {
            let io = KernelIo { backend };
            return match self
                .binder
                .handle_ioctl(&io, args[0] as i32, request, args[2])
            {
                BinderOutcome::Done { rc, rewritten } => {
                    if rewritten {
                        self.rewritten_rc(rc)
                    } else {
                        self.pass_rc(rc)
                    }
                }
                BinderOutcome::Fault { rc } => self.faulted(rc),
            };
        }
        if !matches!(
            request,
            SIOCGIFHWADDR | SIOCGIFADDR | SIOCGIFNETMASK | SIOCGIFFLAGS
        ) {
            return self.pass(backend, nr::IOCTL, args);
        }
        if args[2] == 0 {
            return self.faulted(neg(libc::EFAULT));
        }
        let mut name = [0u8; IFNAMSIZ];
        if let Err(err) = backend.memory().copy_from_user(args[2], &mut name) {
            return self.faulted(err);
        }
        let name_len = name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
        if name.get(..name_len) != Some(&b"wlan0"[..]) {
            return self.pass(backend, nr::IOCTL, args);
        }

        let network = &self.world.network;
        if !network.wifi_enabled {
            return self.emulated(neg(libc::ENODEV));
        }
        let mut reply = [0u8; IFREQ_SIZE];
        reply[..IFNAMSIZ].copy_from_slice(&name);
        let rc = match request {
            SIOCGIFHWADDR => {
                let Some(mac) = network.mac_address.as_deref().and_then(parse_colon_hex6) else {
                    return self.emulated(neg(libc::EADDRNOTAVAIL));
                };
                reply[16..18].copy_from_slice(&ARPHRD_ETHER.to_ne_bytes());
                reply[18..24].copy_from_slice(&mac);
                0
            }
            SIOCGIFADDR => {
                let Some(ip) = network.ipv4.as_deref().and_then(parse_ipv4) else {
                    return self.emulated(neg(libc::EADDRNOTAVAIL));
                };
                reply[16..18].copy_from_slice(&AF_INET.to_ne_bytes());
                reply[20..24].copy_from_slice(&ip);
                0
            }
            SIOCGIFNETMASK => {
                if network.ipv4.as_deref().and_then(parse_ipv4).is_none() {
                    return self.emulated(neg(libc::EADDRNOTAVAIL));
                }
                reply[16..18].copy_from_slice(&AF_INET.to_ne_bytes());
                reply[20..24].copy_from_slice(&[255, 255, 255, 0]);
                0
            }
            SIOCGIFFLAGS => {
                reply[16..18].copy_from_slice(&WLAN_FLAGS.to_ne_bytes());
                0
            }
            _ => 0,
        };
        match backend.memory().write_user(args[2], &reply) {
            Ok(()) => self.emulated(rc),
            Err(err) => self.faulted(err),
        }
    }
}

const fn neg(errno: libc::c_int) -> i64 {
    -(errno as i64)
}

fn parse_colon_hex6(value: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = value.split(':');
    for slot in &mut out {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv4(value: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = value.split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut n = 0u16;
        for b in part.bytes() {
            n = n * 10 + u16::from(b - b'0');
        }
        if n > 255 {
            return None;
        }
        *slot = n as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// 把 SyscallBackend 包成 binder 层认识的读写、映射和 ioctl。
struct KernelIo<'a> {
    backend: &'a dyn SyscallBackend,
}

impl BinderIo for KernelIo<'_> {
    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), i64> {
        self.backend.memory().copy_from_user(addr, dst)
    }

    fn write(&self, addr: u64, src: &[u8]) -> Result<(), i64> {
        self.backend.memory().write_user(addr, src)
    }

    fn map(&self, len: usize) -> Result<u64, i64> {
        let rc = self.backend.call(
            nr::MMAP,
            [
                0,
                len as u64,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                (-1i64) as u64,
                0,
            ],
        );
        if rc < 0 { Err(rc) } else { Ok(rc as u64) }
    }

    fn unmap(&self, addr: u64, len: usize) {
        let _ = self
            .backend
            .call(nr::MUNMAP, [addr, len as u64, 0, 0, 0, 0]);
    }

    fn ioctl(&self, fd: i32, request: u64, arg: u64) -> i64 {
        self.backend
            .call(nr::IOCTL, [fd as i64 as u64, request, arg, 0, 0, 0])
    }
}
