//! 把 SIGSYS 处理函数、门页和过滤器绑成一套。
//!
//! 顺序不能反：先装信号处理函数，再把分发表挂到静态位置，最后才装过滤器。
//! 反过来的话，过滤器一装上，当前线程下一条系统调用就可能没人接。

use crate::{RuntimeError, SyscallRuntime};

#[cfg(target_arch = "aarch64")]
pub fn install_runtime(runtime: SyscallRuntime) -> Result<(), RuntimeError> {
    use std::sync::OnceLock;

    use crate::exec::ExecHelper;
    use crate::{GateBackend, GatePage, HitAction, SeccompProgram, install_process};

    #[derive(Debug)]
    struct Installed {
        runtime: SyscallRuntime,
        gate: GatePage,
        pid: u64,
        helper_fd: Option<i32>,
        exec_lock: std::sync::atomic::AtomicU32,
    }

    static STATE: OnceLock<&'static Installed> = OnceLock::new();

    extern "C" fn on_sigsys(
        _sig: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    ) {
        let Some(state) = STATE.get().copied() else {
            return;
        };
        if info.is_null() || context.is_null() {
            return;
        }
        // 只接 seccomp 发的 SIGSYS，别的来路不碰寄存器。
        if unsafe { (*info).si_code } != 1 {
            return;
        }
        // 内核传进来的就是 ucontext_t，SIGSYS 的上下文按 AArch64 布局读。
        let context = unsafe { &mut *context.cast::<libc::ucontext_t>() };
        let regs = &mut context.uc_mcontext.regs;
        let Some(number) = regs.get(8).copied() else {
            return;
        };
        let number = number as u32;
        let args = [
            regs.first().copied().unwrap_or(0),
            regs.get(1).copied().unwrap_or(0),
            regs.get(2).copied().unwrap_or(0),
            regs.get(3).copied().unwrap_or(0),
            regs.get(4).copied().unwrap_or(0),
            regs.get(5).copied().unwrap_or(0),
        ];
        let backend =
            GateBackend::with_exec(&state.gate, state.pid, state.helper_fd, &state.exec_lock);
        let rc = state.runtime.dispatch(&backend, number, args);
        if let Some(x0) = regs.first_mut() {
            *x0 = rc as u64;
        }
    }

    if STATE.get().is_some() {
        return Err(RuntimeError::AlreadyInstalled);
    }
    let gate = GatePage::map()?;
    let program = SeccompProgram::build_with_gate(
        SyscallRuntime::trapped_syscalls(),
        HitAction::Trap,
        gate.range(),
    )?;
    // 帮手要在装过滤器和信号处理之前分出来，子进程不能继承已经在跑的拦截。
    // 到这里还由 ExecHelper 自己管，出错时会杀掉子进程并回收。
    let helper = ExecHelper::spawn(&runtime)?;

    // 先把处理函数挂上，再开过滤器。信号在过滤器装好之前不会来。
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_sigsys as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO;
    let _ = unsafe { libc::sigemptyset(&mut action.sa_mask) };
    let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::sigaction(libc::SIGSYS, &action, &mut previous) };
    if rc != 0 {
        return Err(RuntimeError::Signal(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        ));
    }
    let restore = |previous: &libc::sigaction| unsafe {
        let _ = libc::sigaction(libc::SIGSYS, previous, std::ptr::null_mut());
    };

    let pid = match u64::try_from(unsafe { libc::getpid() }) {
        Ok(pid) => pid,
        Err(_) => {
            restore(&previous);
            return Err(RuntimeError::Os {
                op: "读取进程号",
                errno: libc::EINVAL,
            });
        }
    };
    let helper_pid = helper.pid();
    let helper_fd = Some(helper.into_fd());
    let reap_helper = |fd: Option<i32>| {
        unsafe {
            let _ = libc::kill(helper_pid, libc::SIGKILL);
            let mut status = 0;
            let _ = libc::waitpid(helper_pid, &mut status, 0);
        }
        if let Some(fd) = fd {
            unsafe {
                let _ = libc::close(fd);
            }
        }
    };
    let installed = Box::leak(Box::new(Installed {
        runtime,
        gate,
        pid,
        helper_fd,
        exec_lock: std::sync::atomic::AtomicU32::new(0),
    }));
    if STATE.set(installed).is_err() {
        restore(&previous);
        reap_helper(helper_fd);
        return Err(RuntimeError::AlreadyInstalled);
    }

    if let Err(err) = install_process(&program, true) {
        restore(&previous);
        reap_helper(helper_fd);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(not(target_arch = "aarch64"))]
pub fn install_runtime(_runtime: SyscallRuntime) -> Result<(), RuntimeError> {
    Err(RuntimeError::UnsupportedArch(
        "SIGSYS 运行时只给 AArch64 用",
    ))
}
