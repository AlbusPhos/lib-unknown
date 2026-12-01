// SPDX-License-Identifier: MPL-2.0

//! 进程、线程与调试操作封装。

use super::{SysResult, as_sys_result};
use crate::syscall::*;
use core::ffi::{CStr, c_char};

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 退出当前进程，不返回。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_exit;
///
/// sys_exit(0);
/// ```
#[poly]
pub fn sys_exit(status: usize) -> ! {
    // SAFETY: `EXIT` 为合法调用号，`status` 为按值传递的退出码，无指针参数。
    unsafe {
        syscall1(constants::EXIT, status);
    }
    ::core::unreachable!("exit syscall should not return")
}

/// 获取当前进程 ID。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::unix::syscall::sys_getpid;
///
/// let pid = sys_getpid();
/// assert!(pid > 0);
/// ```
#[poly(inline = 0.9)]
pub fn sys_getpid() -> usize {
    // SAFETY: `GETPID` 为合法调用号，无参数，不触碰用户内存。
    unsafe { syscall0(constants::GETPID) as usize }
}

/// 获取当前线程 ID（macOS 下为 `THREAD_SELFID`）。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_sys::unix::syscall::sys_gettid;
///
/// let tid = sys_gettid();
/// assert!(tid > 0);
/// ```
#[poly(inline = 0.85)]
pub fn sys_gettid() -> usize {
    #[cfg(target_os = "macos")]
    // SAFETY: `THREAD_SELFID` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        syscall0(constants::THREAD_SELFID) as usize
    }
    #[cfg(not(target_os = "macos"))]
    // SAFETY: `GETTID` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        syscall0(constants::GETTID) as usize
    }
}

/// 派生子进程，父进程返回子进程 PID，子进程返回 0。
///
/// Linux/Android 的 aarch64/riscv64/loongarch64 上经 `CLONE + SIGCHLD`（栈传 0，
/// Copy-On-Write）实现；其余平台/架构经 `FORK` 实现。macOS 的 `fork` 使用 XNU
/// 双寄存器返回约定，本函数据第二返回值归一化父子进程结果。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_fork;
///
/// let _ = sys_fork();
/// ```
///
/// # Errors
///
/// - 当进程数达到上限或内存不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.6)]
pub fn sys_fork() -> SysResult {
    // XNU 的 fork 在 rax 返回子进程 PID，并通过 rdx 区分父子：
    // rdx == 0 表示父进程，非 0 表示子进程。
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    // SAFETY: `FORK` 为合法调用号；仅使用寄存器返回值，不触碰用户内存。
    unsafe {
        let rax: isize;
        let rdx: usize;
        let sys_num = constants::FORK | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "xor edx, edx",
            "2:",
            in("rax") sys_num,
            lateout("rax") rax,
            lateout("rdx") rdx,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        let pid = as_sys_result(rax)?;
        Ok(if rdx != 0 { 0 } else { pid })
    }

    // XNU 的 fork 在 x0 返回子进程 PID，并通过 x1 区分父子：
    // x1 == 0 表示父进程，非 0 表示子进程。
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    // SAFETY: `FORK` 为合法调用号；仅使用寄存器返回值，不触碰用户内存。
    unsafe {
        let x0: isize;
        let x1: usize;
        core::arch::asm!(
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "mov x1, #0",
            "1:",
            in("x16") constants::FORK,
            lateout("x0") x0,
            lateout("x1") x1,
            options(nostack)
        );
        let pid = as_sys_result(x0)?;
        Ok(if x1 != 0 { 0 } else { pid })
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    // SAFETY: `CLONE` 为合法调用号；仅传标志与空指针（clone 传 0 栈即 fork 语义），
    // 不触碰用户内存。
    // clone(flags, child_stack, parent_tidptr, tls, child_tidptr)
    // stack 传 0 会触发 Copy-On-Write，与传统的 fork 行为一致。
    unsafe {
        as_sys_result(syscall5(constants::CLONE, flags::SIGCHLD, 0, 0, 0, 0))
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ))
    ))]
    // SAFETY: `FORK` 为合法调用号，无参数，不触碰用户内存。
    unsafe {
        as_sys_result(syscall0(constants::FORK))
    }
}

/// 等待子进程状态变化，`status`/`rusage` 可为空指针表示不接收。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_wait4;
///
/// let _ = sys_wait4(-1, core::ptr::null_mut(), 0, core::ptr::null_mut());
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
pub fn sys_wait4(pid: isize, status: *mut i32, options: usize, rusage: *mut u8) -> SysResult {
    // SAFETY: `WAIT4` 为合法调用号；`status`/`rusage` 为空或指向调用方保证有效的
    // 可写内存，调用期间保持有效。
    unsafe {
        as_sys_result(syscall4(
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
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_execve;
///
/// let path = c"/bin/true";
/// let argv = [path.as_ptr(), core::ptr::null()];
/// let envp = [core::ptr::null()];
/// let _ = sys_execve(path, &argv, &envp);
/// ```
///
/// # Errors
///
/// - 当程序不存在、无执行权限或参数非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_execve(path: &CStr, argv: &[*const c_char], envp: &[*const c_char]) -> SysResult {
    debug_assert_eq!(argv.last().copied(), Some(core::ptr::null()));
    debug_assert_eq!(envp.last().copied(), Some(core::ptr::null()));

    // SAFETY: `EXECVE` 为合法调用号；`path` 为合法 NUL 结尾字符串，`argv`/`envp`
    // 为调用期间有效的指针数组，其元素按目标约定指向合法字符串或为空，且末尾
    // 由调用方（调试构建由上方断言）保证为 `null()`。
    unsafe {
        as_sys_result(syscall3(
            constants::EXECVE,
            path.as_ptr() as usize,
            argv.as_ptr() as usize,
            envp.as_ptr() as usize,
        ))
    }
}

/// 发起 `ptrace` 调试请求，请求号见 [`ptrace_req`]。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_ptrace;
///
/// #[cfg(target_os = "macos")]
/// use lib_unknown_sys::unix::syscall::ptrace_req::PT_TRACE_ME as TRACEME;
/// #[cfg(not(target_os = "macos"))]
/// use lib_unknown_sys::unix::syscall::ptrace_req::PTRACE_TRACEME as TRACEME;
///
/// let _ = sys_ptrace(TRACEME, 0, 0, 0);
/// ```
///
/// # Errors
///
/// - 当目标进程不存在、无权限或请求号非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_ptrace(request: usize, pid: isize, addr: usize, data: usize) -> SysResult {
    // SAFETY: `PTRACE` 为合法调用号；`request` 取自 `ptrace_req`，其余参数语义
    // 由具体请求号决定，按值传递。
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
