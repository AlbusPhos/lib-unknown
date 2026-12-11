// SPDX-License-Identifier: MPL-2.0

//! Linux / Android 特有进程封装。

use crate::os::unix::abi::Pid;
use crate::os::unix::errno::{SysResult, as_pid};
use crate::syscall::*;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用

/// 以 `clone(SIGCHLD, 0, 0, 0, 0)` 实现 fork 语义。
///
/// aarch64 / riscv64 / loongarch64 的 Linux 内核没有 `FORK` 系统调用；向
/// `clone` 传入空子栈即得到 Copy-On-Write 的 fork 行为。父进程返回子进程 PID，
/// 子进程返回 0。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// 与 [`crate::os::unix::process::fork`] 相同：多线程进程中子进程只复制调用线程，
/// 在 `execve` 或 `_exit` 之前只能执行 async-signal-safe 操作。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::process::fork_via_clone;
///
/// // SAFETY: 调用方保证子进程只执行 async-signal-safe 操作。
/// let _ = unsafe { fork_via_clone() };
/// ```
///
/// # Errors
///
/// - 当进程数达到上限或内存不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
pub unsafe fn fork_via_clone() -> SysResult<Pid> {
    // SAFETY: `CLONE` 为合法调用号；仅传标志与空指针（clone 传 0 栈即 fork 语义），
    // 不触碰用户内存；多线程语义由调用方保证。
    // clone(flags, child_stack, parent_tidptr, tls, child_tidptr)
    // stack 传 0 会触发 Copy-On-Write，与传统的 fork 行为一致。
    unsafe { as_pid(syscall5(constants::CLONE, flags::SIGCHLD, 0, 0, 0, 0)) }
}
