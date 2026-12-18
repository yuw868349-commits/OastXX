//! exec 帮手。
//!
//! 虚拟 App 调 `execve` 时，不能把宿主进程直接换掉，也不能让真命令去读宿主属性。
//! 这里在装过滤器之前先 fork 一个干净帮手，之后每次 exec 都把参数和标准输入输出三个 fd
//! 通过本机 socket 递过去：属性、设备文件、槽位里的文件由帮手照 World State 直接答；
//! 其他程序由帮手再 fork 一个工人去真跑，退出码原样带回来。

use oast_core::WorldState;
use oast_vfs::{FsMatch, normalize_in_place};

use crate::mem::UserMemory;
use crate::{RuntimeError, SyscallRuntime};

pub(crate) const REQ_MAGIC: u32 = 0x4f41_5354;
pub(crate) const REP_MAGIC: u32 = 0x4f41_5352;
pub(crate) const VERSION: u16 = 1;
pub(crate) const HEADER_LEN: usize = 16;
pub(crate) const REPLY_LEN: usize = 16;
pub(crate) const MAX_ARGS: usize = 64;
pub(crate) const MAX_ENVS: usize = 64;
pub(crate) const MAX_DATA: usize = 8192;
pub(crate) const REQUEST_BUF: usize = HEADER_LEN + MAX_DATA;
pub(crate) const KIND_FAILED: u8 = 0;
pub(crate) const KIND_RAN: u8 = 1;

const PATH_BUF: usize = 4096;
const MAX_TOKENS: usize = 32;
const MAX_STREAM: usize = 4096;
const OUT_BUF: usize = 8192;
const WORKER_ENV_EMPTY: [*const libc::c_char; 1] = [std::ptr::null()];

const fn neg(errno: libc::c_int) -> i64 {
    -(errno as i64)
}

#[repr(C, align(8))]
struct Control([u8; 64]);

/// 预先 fork 出来的干净帮手。装完过滤器之前拿到它的 fd，之后靠 socket 说话。
#[derive(Debug)]
pub struct ExecHelper {
    fd: libc::c_int,
    pid: libc::pid_t,
}

impl ExecHelper {
    /// fork 一个帮手。必须在装 seccomp 过滤器和信号处理函数之前调。
    pub fn spawn(runtime: &SyscallRuntime) -> Result<Self, RuntimeError> {
        let mut sv = [-1 as libc::c_int; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(RuntimeError::Os {
                op: "建 exec 帮手通道",
                errno: current_errno(),
            });
        }
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = current_errno();
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
            return Err(RuntimeError::Os {
                op: "启动 exec 帮手",
                errno: err,
            });
        }
        if pid == 0 {
            unsafe {
                let sock = sv[1];
                libc::close(sv[0]);
                // 把通道挪到 3 号，关掉继承来的标准流和其余 fd。
                // 之后收 SCM_RIGHTS 时，对方递来的 0/1/2 正好落到 0/1/2 上。
                if sock != 3 {
                    if libc::dup2(sock, 3) < 0 {
                        libc::_exit(127);
                    }
                    libc::close(sock);
                }
                libc::close(0);
                libc::close(1);
                libc::close(2);
                let _ = libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
                close_other_fds(4);
            }
            helper_loop(3, runtime);
        }

        unsafe {
            libc::close(sv[1]);
            let _ = libc::fcntl(sv[0], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok(Self { fd: sv[0], pid })
    }

    /// 通道 fd。信号处理里用门页往上面发请求。
    #[must_use]
    pub const fn fd(&self) -> libc::c_int {
        self.fd
    }

    /// 帮手进程号。安装失败时用来收尾。
    #[must_use]
    pub const fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// 交出去，不再由这里管关闭和回收。
    #[must_use]
    pub fn into_fd(self) -> libc::c_int {
        let fd = self.fd;
        std::mem::forget(self);
        fd
    }
}

impl Drop for ExecHelper {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            let _ = libc::waitpid(self.pid, &mut status, 0);
            let _ = libc::close(self.fd);
        }
    }
}

/// 从用户内存读一列字符串，按 NUL 拼进请求缓冲。返回条数。
pub(crate) fn append_string_list(
    memory: &dyn UserMemory,
    list_ptr: u64,
    payload: &mut [u8],
    used: &mut usize,
    limit: usize,
) -> Result<u16, i64> {
    if list_ptr == 0 {
        return Ok(0);
    }
    for (count, index) in (0..limit).enumerate() {
        let mut raw = [0u8; 8];
        let Some(addr) = list_ptr.checked_add((index as u64) * 8) else {
            return Err(neg(libc::EFAULT));
        };
        memory.copy_from_user(addr, &mut raw)?;
        let ptr = u64::from_le_bytes(raw);
        if ptr == 0 {
            return Ok(u16::try_from(count).unwrap_or(0));
        }
        if *used >= payload.len() {
            return Err(neg(libc::E2BIG));
        }
        let Some(rest) = payload.get_mut(*used..) else {
            return Err(neg(libc::E2BIG));
        };
        let len = match memory.read_cstring(ptr, rest) {
            Ok(len) => len,
            Err(err) if err == neg(libc::ENAMETOOLONG) => return Err(neg(libc::E2BIG)),
            Err(err) => return Err(err),
        };
        *used += len + 1;
    }
    Err(neg(libc::E2BIG))
}

/// 把 exec 请求头写进缓冲。返回总长度。
pub(crate) fn finish_request(
    payload: &mut [u8],
    used: usize,
    argc: u16,
    envc: u16,
) -> Option<usize> {
    let data_len = used.checked_sub(HEADER_LEN)?;
    if data_len > MAX_DATA {
        return None;
    }
    payload
        .get_mut(0..4)?
        .copy_from_slice(&REQ_MAGIC.to_le_bytes());
    payload
        .get_mut(4..6)?
        .copy_from_slice(&VERSION.to_le_bytes());
    payload.get_mut(6..8)?.copy_from_slice(&argc.to_le_bytes());
    payload.get_mut(8..10)?.copy_from_slice(&envc.to_le_bytes());
    payload
        .get_mut(10..12)?
        .copy_from_slice(&0u16.to_le_bytes());
    payload
        .get_mut(12..16)?
        .copy_from_slice(&(data_len as u32).to_le_bytes());
    Some(used)
}

/// 解析帮手回复：返回 `(kind, value)`。
pub(crate) fn parse_reply(buf: &[u8]) -> Option<(u8, i64)> {
    if buf.len() < REPLY_LEN {
        return None;
    }
    if u32::from_le_bytes(buf.get(0..4)?.try_into().ok()?) != REP_MAGIC {
        return None;
    }
    let kind = *buf.get(4)?;
    let raw: [u8; 8] = buf.get(8..16)?.try_into().ok()?;
    Some((kind, i64::from_le_bytes(raw)))
}

fn encode_reply(kind: u8, value: i64) -> [u8; REPLY_LEN] {
    let mut out = [0u8; REPLY_LEN];
    out[0..4].copy_from_slice(&REP_MAGIC.to_le_bytes());
    out[4] = kind;
    out[8..16].copy_from_slice(&value.to_le_bytes());
    out
}

fn current_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *libc::__errno_location()
    }
}

fn close_if_valid(fd: i32) {
    if fd >= 0 {
        unsafe {
            let _ = libc::close(fd);
        }
    }
}

fn close_other_fds(from: i32) {
    let rc = unsafe { libc::syscall(libc::SYS_close_range, from as u32, u32::MAX, 0u32) };
    if rc == 0 {
        return;
    }
    for fd in from..1024 {
        unsafe {
            let _ = libc::close(fd);
        }
    }
}

fn write_all(fd: i32, mut data: &[u8]) {
    if fd < 0 {
        return;
    }
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n > 0 {
            data = data.get(n as usize..).unwrap_or_default();
        } else if n < 0 && current_errno() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
}

fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => path.get(pos + 1..).unwrap_or_default(),
        None => path,
    }
}

fn errno_text(errno: i32) -> &'static [u8] {
    match errno {
        libc::ENOENT => b"No such file or directory",
        libc::EACCES | libc::EPERM => b"Permission denied",
        libc::EISDIR => b"Is a directory",
        libc::ENOTDIR => b"Not a directory",
        libc::ENAMETOOLONG => b"File name too long",
        _ => b"Input/output error",
    }
}

struct OutBuf {
    data: [u8; OUT_BUF],
    len: usize,
}

impl OutBuf {
    fn new() -> Self {
        Self {
            data: [0u8; OUT_BUF],
            len: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let Some(rest) = self.data.get_mut(self.len..) else {
            return;
        };
        let take = rest.len().min(bytes.len());
        if let (Some(dst), Some(src)) = (rest.get_mut(..take), bytes.get(..take)) {
            dst.copy_from_slice(src);
            self.len += take;
        }
    }

    fn push_u32(&mut self, mut value: u32) {
        let mut digits = [0u8; 10];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        if let Some(slice) = digits.get(at..) {
            self.push(slice);
        }
    }

    fn bytes(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or_default()
    }
}

/// 取一条虚拟属性写进缓冲；不认识的属性返回 false。
fn push_prop(world: &WorldState, name: &[u8], out: &mut OutBuf) -> bool {
    let device = &world.device;
    match name {
        b"ro.product.brand" => out.push(device.brand.as_bytes()),
        b"ro.product.manufacturer" => out.push(device.manufacturer.as_bytes()),
        b"ro.product.model" => out.push(device.model.as_bytes()),
        b"ro.product.device" => out.push(device.device.as_bytes()),
        b"ro.product.name" => out.push(device.product.as_bytes()),
        b"ro.product.board" => out.push(device.board.as_bytes()),
        b"ro.product.hardware" => out.push(device.hardware.as_bytes()),
        b"ro.build.fingerprint" => out.push(device.fingerprint.as_bytes()),
        b"ro.bootloader" => out.push(device.bootloader.as_bytes()),
        b"ro.serialno" | b"ro.boot.serialno" => out.push(device.serial.as_bytes()),
        b"ro.product.cpu.abi" => out.push(device.abi.as_bytes()),
        b"ro.product.locale" | b"persist.sys.locale" => out.push(device.locale.as_bytes()),
        b"ro.sys.timezone" => out.push(device.timezone.as_bytes()),
        b"ro.build.version.sdk" => out.push_u32(device.sdk_int),
        b"ro.build.version.release" => {
            out.push_u32(device.sdk_int.saturating_sub(20));
        }
        b"ro.sf.lcd_density" => out.push_u32(device.density_dpi),
        b"ro.product.vendor.brand" => out.push(device.brand.as_bytes()),
        b"ro.product.vendor.manufacturer" => out.push(device.manufacturer.as_bytes()),
        b"ro.product.vendor.model" => out.push(device.model.as_bytes()),
        b"ro.product.vendor.device" => out.push(device.device.as_bytes()),
        b"ro.product.vendor.name" => out.push(device.product.as_bytes()),
        b"ro.vendor.build.fingerprint" => out.push(device.fingerprint.as_bytes()),
        _ => return false,
    }
    true
}

const PROPS: &[&[u8]] = &[
    b"persist.sys.locale",
    b"ro.boot.serialno",
    b"ro.bootloader",
    b"ro.build.fingerprint",
    b"ro.build.version.release",
    b"ro.build.version.sdk",
    b"ro.product.board",
    b"ro.product.brand",
    b"ro.product.cpu.abi",
    b"ro.product.device",
    b"ro.product.hardware",
    b"ro.product.locale",
    b"ro.product.manufacturer",
    b"ro.product.model",
    b"ro.product.name",
    b"ro.product.vendor.brand",
    b"ro.product.vendor.device",
    b"ro.product.vendor.manufacturer",
    b"ro.product.vendor.model",
    b"ro.product.vendor.name",
    b"ro.serialno",
    b"ro.sf.lcd_density",
    b"ro.sys.timezone",
    b"ro.vendor.build.fingerprint",
];

fn probe_getprop(world: &WorldState, tokens: &[&[u8]], fds: &[i32; 3]) -> i64 {
    let mut out = OutBuf::new();
    match tokens.len() {
        0 | 1 => {
            for &name in PROPS {
                out.push(b"[");
                out.push(name);
                out.push(b"]: [");
                let _ = push_prop(world, name, &mut out);
                out.push(b"]\n");
            }
        }
        2 => {
            let name = tokens.get(1).copied().unwrap_or_default();
            let _ = push_prop(world, name, &mut out);
            out.push(b"\n");
        }
        _ => {
            write_all(fds[2], b"getprop: too many arguments\n");
            return 1;
        }
    }
    write_all(fds[1], out.bytes());
    0
}

fn path_error(fds: &[i32; 3], path: &[u8], errno: i32) {
    let mut err = OutBuf::new();
    err.push(b"cat: ");
    err.push(path);
    err.push(b": ");
    err.push(errno_text(errno));
    err.push(b"\n");
    write_all(fds[2], err.bytes());
}

fn make_nul_path(bytes: &[u8], out: &mut [u8; PATH_BUF]) -> bool {
    if bytes.len() + 1 > out.len() {
        return false;
    }
    out[..bytes.len()].copy_from_slice(bytes);
    out[bytes.len()] = 0;
    true
}

fn stream_file(path: &[u8], fds: &[i32; 3]) -> i64 {
    let mut nul = [0u8; PATH_BUF];
    if !make_nul_path(path, &mut nul) {
        path_error(fds, path, libc::ENAMETOOLONG);
        return 1;
    }
    let fd = unsafe {
        libc::open(
            nul.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        path_error(fds, path, current_errno());
        return 1;
    }
    let mut buf = [0u8; MAX_STREAM];
    let mut status = 0;
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            write_all(fds[1], buf.get(..n as usize).unwrap_or_default());
        } else if n == 0 {
            break;
        } else if current_errno() == libc::EINTR {
            continue;
        } else {
            status = 1;
            break;
        }
    }
    unsafe {
        let _ = libc::close(fd);
    }
    status
}

fn probe_cat(runtime: &SyscallRuntime, tokens: &[&[u8]], fds: &[i32; 3]) -> i64 {
    let mut any = false;
    let mut status = 0;
    let mut after_dash = false;
    for &arg in tokens.iter().skip(1) {
        if !after_dash && arg == b"--" {
            after_dash = true;
            continue;
        }
        if !after_dash && arg.first() == Some(&b'-') && arg.len() > 1 {
            continue;
        }
        any = true;
        if arg.first() != Some(&b'/') {
            path_error(fds, arg, libc::ENOENT);
            status = 1;
            continue;
        }
        let mut norm = [0u8; PATH_BUF];
        let Some(nlen) = normalize_in_place(arg, &mut norm) else {
            path_error(fds, arg, libc::ENAMETOOLONG);
            status = 1;
            continue;
        };
        let normalized = norm.get(..nlen).unwrap_or_default();
        match runtime.fs().match_bytes(normalized) {
            Some(FsMatch::Synthetic(file)) => {
                write_all(fds[1], &file.content);
            }
            Some(FsMatch::Deny) => {
                path_error(fds, arg, libc::EACCES);
                status = 1;
            }
            Some(FsMatch::Redirect { target, rest }) => {
                let mut real = [0u8; PATH_BUF];
                let extra = if rest.is_empty() { 0 } else { rest.len() + 1 };
                let need = target.len() + extra;
                if need + 1 > real.len() {
                    path_error(fds, arg, libc::ENAMETOOLONG);
                    status = 1;
                    continue;
                }
                real[..target.len()].copy_from_slice(target);
                let mut at = target.len();
                if !rest.is_empty() {
                    real[at] = b'/';
                    at += 1;
                    real[at..at + rest.len()].copy_from_slice(rest);
                    at += rest.len();
                }
                if stream_file(real.get(..at).unwrap_or_default(), fds) != 0 {
                    status = 1;
                }
            }
            None => {
                if under_root(normalized, b"/proc") || under_root(normalized, b"/sys") {
                    path_error(fds, arg, libc::EACCES);
                    status = 1;
                } else if stream_file(normalized, fds) != 0 {
                    status = 1;
                }
            }
        }
    }
    if !any {
        write_all(fds[2], b"cat: missing operand\n");
        return 1;
    }
    status
}

fn probe_echo(tokens: &[&[u8]], fds: &[i32; 3]) -> i64 {
    let mut out = OutBuf::new();
    let mut start = 1usize;
    let mut newline = true;
    if tokens.get(1).copied() == Some(b"-n".as_slice()) {
        start = 2;
        newline = false;
    }
    for (i, token) in tokens.iter().enumerate().skip(start) {
        if i > start {
            out.push(b" ");
        }
        out.push(token);
    }
    if newline {
        out.push(b"\n");
    }
    write_all(fds[1], out.bytes());
    0
}

fn push_uid(out: &mut OutBuf, id: u32) {
    out.push_u32(id);
    if id >= 10_000 {
        out.push(b"(u0_a");
        out.push_u32(id - 10_000);
        out.push(b")");
    }
}

fn probe_id(tokens: &[&[u8]], fds: &[i32; 3]) -> i64 {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mut out = OutBuf::new();
    if tokens.len() == 2 {
        match tokens.get(1).copied() {
            Some(b"-u") => {
                out.push_u32(uid);
                out.push(b"\n");
                write_all(fds[1], out.bytes());
                return 0;
            }
            Some(b"-g" | b"-G") => {
                out.push_u32(gid);
                out.push(b"\n");
                write_all(fds[1], out.bytes());
                return 0;
            }
            _ => {}
        }
    }
    out.push(b"uid=");
    push_uid(&mut out, uid);
    out.push(b" gid=");
    push_uid(&mut out, gid);
    out.push(b" groups=");
    push_uid(&mut out, gid);
    out.push(b"\n");
    write_all(fds[1], out.bytes());
    0
}

fn probe_whoami(fds: &[i32; 3]) -> i64 {
    let uid = unsafe { libc::getuid() };
    let mut out = OutBuf::new();
    if uid >= 10_000 {
        out.push(b"u0_a");
        out.push_u32(uid - 10_000);
    } else {
        out.push_u32(uid);
    }
    out.push(b"\n");
    write_all(fds[1], out.bytes());
    0
}

fn field_bytes(field: &[libc::c_char]) -> &[u8] {
    let raw = unsafe { std::slice::from_raw_parts(field.as_ptr().cast::<u8>(), field.len()) };
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw.get(..len).unwrap_or_default()
}

fn probe_uname(tokens: &[&[u8]], fds: &[i32; 3]) -> i64 {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return 1;
    }
    let mut want = [false; 5];
    let mut any = false;
    for &arg in tokens.iter().skip(1) {
        if arg.len() < 2 || arg.first() != Some(&b'-') {
            write_all(fds[2], b"uname: bad option\n");
            return 1;
        }
        for &flag in arg.iter().skip(1) {
            let slot = match flag {
                b's' => 0,
                b'n' => 1,
                b'r' => 2,
                b'v' => 3,
                b'm' => 4,
                b'a' => {
                    want = [true; 5];
                    any = true;
                    continue;
                }
                _ => {
                    write_all(fds[2], b"uname: bad option\n");
                    return 1;
                }
            };
            want[slot] = true;
            any = true;
        }
    }
    if !any {
        want[0] = true;
    }
    let fields = [
        field_bytes(&uts.sysname),
        field_bytes(&uts.nodename),
        field_bytes(&uts.release),
        field_bytes(&uts.version),
        field_bytes(&uts.machine),
    ];
    let mut out = OutBuf::new();
    let mut first = true;
    for (keep, field) in want.iter().zip(fields.iter()) {
        if !keep {
            continue;
        }
        if !first {
            out.push(b" ");
        }
        out.push(field);
        first = false;
    }
    out.push(b"\n");
    write_all(fds[1], out.bytes());
    0
}

fn is_probe_name(name: &[u8]) -> bool {
    matches!(
        name,
        b"getprop" | b"cat" | b"echo" | b"id" | b"whoami" | b"uname"
    )
}

fn under_root(path: &[u8], root: &[u8]) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|tail| tail.first() == Some(&b'/'))
}

fn is_system_program(prog: &[u8]) -> bool {
    if prog.first() != Some(&b'/') {
        return false;
    }
    let mut norm = [0u8; PATH_BUF];
    let Some(nlen) = normalize_in_place(prog, &mut norm) else {
        return true;
    };
    let path = norm.get(..nlen).unwrap_or_default();
    for root in [
        b"/system".as_slice(),
        b"/vendor".as_slice(),
        b"/product".as_slice(),
        b"/apex".as_slice(),
        b"/odm".as_slice(),
        b"/bin".as_slice(),
        b"/sbin".as_slice(),
    ] {
        if under_root(path, root) {
            return true;
        }
    }
    false
}

fn run_probe(runtime: &SyscallRuntime, tokens: &[&[u8]], fds: &[i32; 3]) -> Option<i64> {
    let command = basename(tokens.first().copied().unwrap_or_default());
    if command == b"toybox" || command == b"toolbox" {
        let rest = tokens.get(1..)?;
        return run_probe(runtime, rest, fds);
    }
    Some(match command {
        b"getprop" => probe_getprop(runtime.world(), tokens, fds),
        b"cat" => probe_cat(runtime, tokens, fds),
        b"echo" => probe_echo(tokens, fds),
        b"id" => probe_id(tokens, fds),
        b"whoami" => probe_whoami(fds),
        b"uname" => probe_uname(tokens, fds),
        _ => return None,
    })
}

fn split_shell_command(command: &[u8]) -> Option<([&[u8]; MAX_TOKENS], usize)> {
    if command.iter().any(|&b| {
        matches!(
            b,
            b'|' | b'&'
                | b';'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'$'
                | b'`'
                | b'\\'
                | b'"'
                | b'\''
                | b'\n'
                | b'\r'
        )
    }) {
        return None;
    }
    let mut tokens: [&[u8]; MAX_TOKENS] = [&[]; MAX_TOKENS];
    let mut count = 0usize;
    let mut at = 0usize;
    while at < command.len() {
        while at < command.len() && (command[at] == b' ' || command[at] == b'\t') {
            at += 1;
        }
        if at >= command.len() {
            break;
        }
        let start = at;
        while at < command.len() && command[at] != b' ' && command[at] != b'\t' {
            at += 1;
        }
        if count >= MAX_TOKENS {
            return None;
        }
        if let Some(slot) = tokens.get_mut(count) {
            *slot = command.get(start..at)?;
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some((tokens, count))
}

struct Request<'a> {
    cwd: &'a [u8],
    prog: &'a [u8],
    argv: [&'a [u8]; MAX_ARGS],
    argc: usize,
    env: [&'a [u8]; MAX_ENVS],
    envc: usize,
}

fn next_str<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let start = *at;
    let rest = data.get(start..)?;
    let rel = rest.iter().position(|&b| b == 0)?;
    *at = start + rel + 1;
    rest.get(..rel)
}

fn parse_request<'a>(payload: &'a [u8]) -> Option<Request<'a>> {
    if payload.len() < HEADER_LEN {
        return None;
    }
    if u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?) != REQ_MAGIC {
        return None;
    }
    if u16::from_le_bytes(payload.get(4..6)?.try_into().ok()?) != VERSION {
        return None;
    }
    let argc = usize::from(u16::from_le_bytes(payload.get(6..8)?.try_into().ok()?));
    let envc = usize::from(u16::from_le_bytes(payload.get(8..10)?.try_into().ok()?));
    if argc > MAX_ARGS || envc > MAX_ENVS {
        return None;
    }
    let data_len = u32::from_le_bytes(payload.get(12..16)?.try_into().ok()?) as usize;
    if data_len != payload.len() - HEADER_LEN {
        return None;
    }
    let data = payload.get(HEADER_LEN..)?;
    let mut at = 0usize;
    let cwd = next_str(data, &mut at)?;
    let prog = next_str(data, &mut at)?;
    let mut argv: [&[u8]; MAX_ARGS] = [&[]; MAX_ARGS];
    for slot in argv.iter_mut().take(argc) {
        *slot = next_str(data, &mut at)?;
    }
    let mut env: [&[u8]; MAX_ENVS] = [&[]; MAX_ENVS];
    for slot in env.iter_mut().take(envc) {
        *slot = next_str(data, &mut at)?;
    }
    Some(Request {
        cwd,
        prog,
        argv,
        argc,
        env,
        envc,
    })
}

fn resolve_worker_path(
    runtime: &SyscallRuntime,
    req: &Request<'_>,
    out: &mut [u8; PATH_BUF],
) -> Result<*const libc::c_char, i64> {
    if req.prog.first() != Some(&b'/') {
        return Ok(req.prog.as_ptr().cast());
    }
    let mut norm = [0u8; PATH_BUF];
    let Some(nlen) = normalize_in_place(req.prog, &mut norm) else {
        return Err(neg(libc::EINVAL));
    };
    match runtime
        .fs()
        .match_bytes(norm.get(..nlen).unwrap_or_default())
    {
        Some(FsMatch::Synthetic(_)) => Err(neg(libc::EACCES)),
        Some(FsMatch::Deny) => Err(neg(libc::EACCES)),
        Some(FsMatch::Redirect { target, rest }) => {
            let extra = if rest.is_empty() { 0 } else { rest.len() + 1 };
            let need = target.len() + extra;
            if need + 1 > out.len() {
                return Err(neg(libc::ENAMETOOLONG));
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
            Ok(out.as_ptr().cast())
        }
        None => {
            if !make_nul_path(norm.get(..nlen).unwrap_or_default(), out) {
                return Err(neg(libc::ENAMETOOLONG));
            }
            Ok(out.as_ptr().cast())
        }
    }
}

fn run_worker(runtime: &SyscallRuntime, req: &Request<'_>, fds: &[i32; 3]) -> (u8, i64) {
    let mut rewritten = [0u8; PATH_BUF];
    let prog = match resolve_worker_path(runtime, req, &mut rewritten) {
        Ok(ptr) => ptr,
        Err(err) => return (KIND_FAILED, err),
    };

    let mut argv: [*const libc::c_char; MAX_ARGS + 1] = [std::ptr::null(); MAX_ARGS + 1];
    for (i, arg) in req.argv.iter().take(req.argc).enumerate() {
        if let Some(slot) = argv.get_mut(i) {
            *slot = arg.as_ptr().cast();
        }
    }
    let mut env: [*const libc::c_char; MAX_ENVS + 1] = [std::ptr::null(); MAX_ENVS + 1];
    for (i, item) in req.env.iter().take(req.envc).enumerate() {
        if let Some(slot) = env.get_mut(i) {
            *slot = item.as_ptr().cast();
        }
    }
    let env_ptr = if req.envc == 0 {
        WORKER_ENV_EMPTY.as_ptr()
    } else {
        env.as_ptr()
    };

    let mut pipe = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return (KIND_FAILED, -i64::from(current_errno()));
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = current_errno();
        close_if_valid(pipe[0]);
        close_if_valid(pipe[1]);
        return (KIND_FAILED, -i64::from(err));
    }
    if pid == 0 {
        unsafe {
            let _ = libc::close(pipe[0]);
            for (target, source) in (0..3i32).zip(fds.iter().copied()) {
                if source < 0 {
                    let _ = libc::close(target);
                } else if source != target {
                    let _ = libc::dup2(source, target);
                }
            }
            for &source in fds {
                if source > 2 {
                    let _ = libc::close(source);
                }
            }
            if !req.cwd.is_empty() {
                let _ = libc::chdir(req.cwd.as_ptr().cast::<libc::c_char>());
            }
            libc::execve(prog, argv.as_ptr(), env_ptr);
            let err = current_errno();
            let _ = libc::write(pipe[1], (&raw const err).cast(), 4);
        }
        unsafe { libc::_exit(127) };
    }

    close_if_valid(pipe[1]);
    let mut err_bytes = [0u8; 4];
    let mut got = 0usize;
    while got < err_bytes.len() {
        let n = unsafe {
            libc::read(
                pipe[0],
                err_bytes.as_mut_ptr().add(got).cast(),
                err_bytes.len() - got,
            )
        };
        if n > 0 {
            got += n as usize;
        } else if n < 0 && current_errno() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    close_if_valid(pipe[0]);
    let mut status = 0;
    let mut reaped = false;
    let mut wait_err = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            reaped = true;
            break;
        }
        if rc < 0 && current_errno() == libc::EINTR {
            continue;
        }
        wait_err = current_errno();
        break;
    }
    if got == 4 {
        return (KIND_FAILED, -i64::from(i32::from_ne_bytes(err_bytes)));
    }
    if !reaped {
        return (KIND_FAILED, -i64::from(wait_err));
    }
    let code = if libc::WIFEXITED(status) {
        i64::from(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        128 + i64::from(libc::WTERMSIG(status))
    } else {
        1
    };
    (KIND_RAN, code)
}

fn handle_request(runtime: &SyscallRuntime, payload: &[u8], fds: &[i32; 3]) -> (u8, i64) {
    let Some(req) = parse_request(payload) else {
        return (KIND_FAILED, neg(libc::EINVAL));
    };
    let base = basename(req.prog);
    if base == b"sh" || base == b"mksh" {
        if req.argc >= 3 && req.argv[1] == b"-c" {
            let script = req.argv[2];
            if let Some((tokens, count)) = split_shell_command(script) {
                if let Some(status) =
                    run_probe(runtime, tokens.get(..count).unwrap_or_default(), fds)
                {
                    return (KIND_RAN, status);
                }
            }
            write_all(fds[2], b"sh: command blocked\n");
            return (KIND_RAN, 127);
        }
        return (KIND_FAILED, neg(libc::EACCES));
    }
    if base == b"toybox" || base == b"toolbox" {
        if req.argc >= 2 {
            let mut tokens: [&[u8]; MAX_TOKENS] = [&[]; MAX_TOKENS];
            let count = req.argc.saturating_sub(1).min(MAX_TOKENS);
            for i in 0..count {
                if let (Some(slot), Some(arg)) = (tokens.get_mut(i), req.argv.get(i + 1)) {
                    *slot = *arg;
                }
            }
            if let Some(status) = run_probe(runtime, tokens.get(..count).unwrap_or_default(), fds) {
                return (KIND_RAN, status);
            }
        }
        return (KIND_FAILED, neg(libc::EACCES));
    }
    if is_probe_name(base) {
        let mut tokens: [&[u8]; MAX_TOKENS] = [&[]; MAX_TOKENS];
        if let Some(first) = tokens.first_mut() {
            *first = base;
        }
        let count = 1usize + req.argc.saturating_sub(1).min(MAX_TOKENS - 1);
        for i in 1..count {
            if let (Some(slot), Some(arg)) = (tokens.get_mut(i), req.argv.get(i)) {
                *slot = *arg;
            }
        }
        if let Some(status) = run_probe(runtime, tokens.get(..count).unwrap_or_default(), fds) {
            return (KIND_RAN, status);
        }
    }
    if is_system_program(req.prog) {
        return (KIND_FAILED, neg(libc::EACCES));
    }
    run_worker(runtime, &req, fds)
}

fn receive_request(
    fd: libc::c_int,
    payload: &mut [u8],
    control: &mut Control,
    fds: &mut [i32; 3],
) -> isize {
    loop {
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 && current_errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            return n;
        }
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if !cmsg.is_null() {
            let level = unsafe { (*cmsg).cmsg_level };
            let kind = unsafe { (*cmsg).cmsg_type };
            if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
                let header = unsafe { libc::CMSG_LEN(0) } as usize;
                let len = unsafe { (*cmsg).cmsg_len } as usize;
                if len >= header {
                    let count = ((len - header) / std::mem::size_of::<libc::c_int>()).min(3);
                    let data = unsafe { libc::CMSG_DATA(cmsg) };
                    for i in 0..count {
                        let mut item = 0i32;
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data.add(i * std::mem::size_of::<libc::c_int>()),
                                (&raw mut item).cast::<u8>(),
                                std::mem::size_of::<libc::c_int>(),
                            );
                        }
                        if let Some(slot) = fds.get_mut(i) {
                            *slot = item;
                        }
                    }
                }
            }
        }
        return n;
    }
}

fn helper_loop(fd: libc::c_int, runtime: &SyscallRuntime) -> ! {
    let mut payload = [0u8; REQUEST_BUF];
    let mut control = Control([0u8; 64]);
    loop {
        let mut fds = [-1i32; 3];
        let n = receive_request(fd, &mut payload, &mut control, &mut fds);
        if n <= 0 {
            break;
        }
        let (kind, value) =
            handle_request(runtime, payload.get(..n as usize).unwrap_or_default(), &fds);
        for &item in &fds {
            close_if_valid(item);
        }
        let reply = encode_reply(kind, value);
        write_all(fd, &reply);
    }
    close_if_valid(fd);
    unsafe { libc::_exit(0) }
}
