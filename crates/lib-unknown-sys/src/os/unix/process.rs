// SPDX-License-Identifier: MPL-2.0

//! 进程、线程与调试操作封装。

use super::abi::Pid;
use super::errno::{SysResult, as_pid, as_sys_result, as_unit};
use crate::syscall::*;
use core::ffi::{CStr, c_char, c_int};

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[cfg(target_os = "macos")]
#[poly]
fn missing_export(name: &'static str) -> lib_unknown_errors::Error {
    lib_unknown_errors::Error::new(
        lib_unknown_errors::enc_str!("os::unix::process"),
        ErrType::Other,
    )
    .with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

/// 退出当前进程，不返回。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::exit;
///
/// exit(0);
/// ```
#[poly]
pub fn exit(status: c_int) -> ! {
    // SAFETY: `EXIT` 为合法调用号，`status` 为按值传递的退出码，无指针参数。
    unsafe {
        syscall1(constants::EXIT, status as usize);
    }
    ::core::unreachable!("exit syscall should not return")
}

/// 获取当前进程 ID。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::getpid;
///
/// let pid = getpid();
/// assert!(pid > 0);
/// ```
#[poly(inline = 0.9)]
pub fn getpid() -> Pid {
    // SAFETY: `GETPID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETPID) as Pid }
}

/// 获取当前线程 ID（macOS 下为 `THREAD_SELFID`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::gettid;
///
/// let tid = gettid();
/// assert!(tid > 0);
/// ```
#[poly(inline = 0.85)]
pub fn gettid() -> Pid {
    #[cfg(target_os = "macos")]
    // SAFETY: `THREAD_SELFID` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        syscall0(constants::THREAD_SELFID) as Pid
    }
    #[cfg(not(target_os = "macos"))]
    // SAFETY: `GETTID` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        syscall0(constants::GETTID) as Pid
    }
}

/// 派生子进程，父进程返回子进程 PID，子进程返回 0。
///
/// Linux/Android 的 aarch64/riscv64/loongarch64 上经 `CLONE + SIGCHLD`（栈传 0，
/// Copy-On-Write）实现；其余平台/架构经 `FORK` 实现。macOS 的 `fork` 使用 XNU
/// 双寄存器返回约定，由 `crate::os::macos::process` 归一化父子进程结果。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// 多线程进程中 `fork` 只复制调用线程：子进程继承其他线程当时持有的锁，却不会
/// 复制这些线程。调用方必须保证子进程在 [`execve`] 或 `_exit` 之前只执行
/// async-signal-safe 操作，不触碰可能由其他线程持有的锁、分配器状态或
/// `libc` 内部结构。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::fork;
///
/// // SAFETY: 调用方保证子进程只执行 async-signal-safe 操作。
/// let _ = unsafe { fork() };
/// ```
///
/// # Errors
///
/// - 当进程数达到上限或内存不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.6)]
pub unsafe fn fork() -> SysResult<Pid> {
    // XNU 的 fork 使用双寄存器返回约定（子进程 PID + 父子标志），归一化放在
    // `os::macos::process` 中。
    #[cfg(target_os = "macos")]
    {
        // SAFETY: 与本函数具有相同的安全契约。
        unsafe { crate::os::macos::process::fork() }
    }

    // 没有 `FORK` 的 Linux 架构经 `CLONE + SIGCHLD` 实现。
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        // SAFETY: 与本函数具有相同的安全契约。
        unsafe { crate::os::linux::process::fork_via_clone() }
    }

    #[cfg(not(any(
        target_os = "macos",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        )
    )))]
    // SAFETY: `FORK` 为合法调用号，无参数，不触碰用户内存；多线程语义由调用方保证。
    unsafe {
        as_pid(syscall0(constants::FORK))
    }
}

/// 等待子进程状态变化，返回状态发生变化的那个子进程 PID。
///
/// `status`/`rusage` 可为空指针表示不接收。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `status` 必须为空，或指向调用期间有效、可写的 `c_int`。
/// - `rusage` 必须为空，或指向调用期间有效、可写且至少能容纳内核 `struct rusage`
///   的内存。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::wait4;
///
/// // SAFETY: 两个输出指针均为空，内核不会写入任何内存。
/// let _ = unsafe { wait4(-1, core::ptr::null_mut(), 0, core::ptr::null_mut()) };
/// ```
///
/// # Errors
///
/// - 当 `pid` 无效或无子进程时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[lib_unknown_polymorphism::poly_attr(
    weight(2) => [cold, inline(never)],
    weight(6) => [inline(never)],
    weight(1) => [cold, inline(always)],
    weight(3) => [inline(always)],
    weight(1) => [cold, inline],
    weight(3) => [inline],
)]
pub unsafe fn wait4(
    pid: Pid,
    status: *mut c_int,
    options: usize,
    rusage: *mut u8,
) -> SysResult<Pid> {
    // SAFETY: `WAIT4` 为合法调用号；`status`/`rusage` 的有效性由调用方保证。
    unsafe {
        as_pid(syscall4(
            constants::WAIT4,
            pid as usize,
            status as usize,
            options,
            rusage as usize,
        ))
    }
}

/// 以 `argv`/`envp` 执行 `path` 指定的程序，成功时不返回。
///
/// `argv` 与 `envp` 必须是以 [`core::ptr::null()`] 结尾的 `*const c_char` 数组；
/// 函数在调试构建中会断言该约定。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `argv` / `envp` 的每个非空元素都必须指向调用期间有效、以 NUL 结尾的字符串。
/// - 数组必须以 `null()` 结尾；否则内核会越界读取指针数组。
/// - `argv[0]` 按约定应为程序名；`envp` 的每个条目必须形如 `KEY=VALUE`。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::execve;
///
/// let path = c"/bin/true";
/// let argv = [path.as_ptr(), core::ptr::null()];
/// let envp = [core::ptr::null()];
/// // SAFETY: `argv` / `envp` 均以 null 结尾，元素指向调用期间有效的 C 字符串。
/// let _ = unsafe { execve(path, &argv, &envp) };
/// ```
///
/// # Errors
///
/// - 当程序不存在、无执行权限或参数非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub unsafe fn execve(path: &CStr, argv: &[*const c_char], envp: &[*const c_char]) -> SysResult {
    debug_assert_eq!(argv.last().copied(), Some(core::ptr::null()));
    debug_assert_eq!(envp.last().copied(), Some(core::ptr::null()));

    // SAFETY: `EXECVE` 为合法调用号；`path` 为合法 NUL 结尾字符串，`argv`/`envp`
    // 的元素有效性、null 结尾与调用期间的生命周期由调用方保证。
    unsafe {
        as_unit(syscall3(
            constants::EXECVE,
            path.as_ptr() as usize,
            argv.as_ptr() as usize,
            envp.as_ptr() as usize,
        ))
    }
}

/// 发起 `ptrace` 调试请求，返回请求特定的非负结果。
///
/// 请求号见 [`ptrace_req`]；`addr` / `data` 的语义由具体请求决定。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `ptrace` 会读写目标进程的寄存器与内存（例如 `PTRACE_POKEDATA`、
/// `PTRACE_POKETEXT`），也可能改变其执行状态。调用方必须确认目标进程可被
/// 合法调试，并保证按请求语义传入的 `data` 指针在调用期间有效且可读写。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::ptrace;
///
/// #[cfg(target_os = "macos")]
/// use lib_unknown_sys::syscall::ptrace_req::PT_TRACE_ME as TRACEME;
/// #[cfg(not(target_os = "macos"))]
/// use lib_unknown_sys::syscall::ptrace_req::PTRACE_TRACEME as TRACEME;
///
/// // SAFETY: `PTRACE_TRACEME` 不读写任何用户内存。
/// let _ = unsafe { ptrace(TRACEME, 0, 0, 0) };
/// ```
///
/// # Errors
///
/// - 当目标进程不存在、无权限或请求号非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub unsafe fn ptrace(request: usize, pid: Pid, addr: usize, data: usize) -> SysResult<isize> {
    // SAFETY: `PTRACE` 为合法调用号；请求号与 `addr` / `data` 的语义由调用方保证。
    unsafe {
        as_sys_result(syscall4(
            constants::PTRACE,
            request,
            pid as usize,
            addr,
            data,
        ))
    }
}

/// 向进程或进程组 `pid` 发送信号 `sig`。
///
/// `sig == 0` 不发送信号，仅检查目标是否存在及是否有权限；`pid > 0` 指向单个
/// 进程，`pid == 0` 指向调用方所在进程组，`pid == -1` 指向调用方有权限发送的
/// 全部进程。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::process::{getpid, kill};
///
/// // 仅检查当前进程是否存在，不发送信号。
/// let _ = kill(getpid(), 0);
/// ```
///
/// # Errors
///
/// - 当 `pid` 不存在、无权限或 `sig` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn kill(pid: Pid, sig: c_int) -> SysResult {
    // SAFETY: `KILL` 为合法调用号；`pid` 与 `sig` 按值传递，权限与信号合法性由
    // 内核校验，无指针参数。
    unsafe { as_unit(syscall2(constants::KILL, pid as usize, sig as usize)) }
}

/// 获取父进程 ID（`getppid`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::getppid;
///
/// let ppid = getppid();
/// assert!(ppid > 0);
/// ```
#[poly(inline = 0.9)]
pub fn getppid() -> Pid {
    // SAFETY: `GETPPID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETPPID) as Pid }
}

/// 获取调用进程的真实用户 ID（`uid_t`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::getuid;
///
/// assert_eq!(getuid(), getuid());
/// ```
#[poly(inline = 0.9)]
pub fn getuid() -> u32 {
    // SAFETY: `GETUID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETUID) as u32 }
}

/// 获取调用进程的有效用户 ID（`uid_t`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::geteuid;
///
/// assert_eq!(geteuid(), geteuid());
/// ```
#[poly(inline = 0.9)]
pub fn geteuid() -> u32 {
    // SAFETY: `GETEUID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETEUID) as u32 }
}

/// 获取调用进程的真实组 ID（`gid_t`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::getgid;
///
/// assert_eq!(getgid(), getgid());
/// ```
#[poly(inline = 0.9)]
pub fn getgid() -> u32 {
    // SAFETY: `GETGID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETGID) as u32 }
}

/// 获取调用进程的有效组 ID（`gid_t`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::getegid;
///
/// assert_eq!(getegid(), getegid());
/// ```
#[poly(inline = 0.9)]
pub fn getegid() -> u32 {
    // SAFETY: `GETEGID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETEGID) as u32 }
}

/// 提示调度器让出当前线程的剩余时间片（`sched_yield`）。
///
/// Linux / Android 使用裸系统调用 `SCHED_YIELD`；macOS 通过
/// [`crate::resolve::resolve_now`] 解析 libSystem 的 `sched_yield` 并调用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::os::unix::process::sched_yield;
///
/// sched_yield().unwrap();
/// ```
///
/// # Errors
///
/// - macOS 上解析不到 libSystem `sched_yield` 时返回 [`ErrType::Other`]；
/// - 系统调用失败时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sched_yield() -> SysResult {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: `SCHED_YIELD` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        as_unit(syscall0(constants::SCHED_YIELD))
    }

    #[cfg(target_os = "macos")]
    {
        type SchedYieldFn = unsafe extern "C" fn() -> c_int;
        // SAFETY: 解析到的函数为 libSystem `sched_yield`，ABI 签名与 `SchedYieldFn` 一致。
        let function = unsafe { crate::resolve::resolve_now::<SchedYieldFn>(c"sched_yield") }
            .ok_or_else(|| missing_export("sched_yield"))?;
        // SAFETY: `function` 为 libSystem `sched_yield`，无参数，不触碰用户内存。
        let ret = unsafe { function() };
        if ret != 0 {
            let code = crate::os::unix::errno::current_errno();
            return Err(lib_unknown_errors::Error::new(
                lib_unknown_errors::enc_str!("os::unix::process"),
                ErrType::SysCallRet(code as isize),
            ));
        }
        Ok(())
    }
}
