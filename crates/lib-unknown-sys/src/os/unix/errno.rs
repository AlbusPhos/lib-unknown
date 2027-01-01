// SPDX-License-Identifier: MPL-2.0

//! 裸系统调用返回值到统一错误类型的映射。
//!
//! 本模块只负责把 `syscall0`–`syscall6` 的原始 `isize` 返回值映射为
//! [`SysResult`]，并提供按目标类型收窄的转换函数；具体的调用封装位于
//! [`super::fd`]、[`super::fs`]、[`super::mm`]、[`super::net`] 与
//! [`super::process`]。
//!
//! Linux / Android 与 macOS 的裸系统调用都已归一化为「成功为非负值、失败为
//! `-errno`」，因此这里只需要处理 `-4095..-1` 的错误区间。

use super::abi::{Pid, RawFd};
use lib_unknown_errors::{ErrType, ensure};
use lib_unknown_polymorphism::poly;

pub use super::SysResult;

/// 将裸系统调用返回值映射为 [`SysResult`]，成功时保留原始非负返回值。
#[poly(inline = 0.9)]
pub(crate) fn as_sys_result(ret: isize) -> SysResult<isize> {
    // Linux 标准 errno 范围：-4095..-1
    ensure!(!(-4095..0).contains(&ret), ErrType::SysCallRet(-ret));
    Ok(ret)
}

/// 丢弃成功返回值（用于 `close` / `munmap` / `mprotect` 等只关心成败的调用）。
#[inline]
pub(crate) fn as_unit(ret: isize) -> SysResult {
    as_sys_result(ret).map(|_| ())
}

/// 成功返回值按字节数解释（`read` / `write` 等）。
#[inline]
pub(crate) fn as_usize(ret: isize) -> SysResult<usize> {
    as_sys_result(ret).map(|value| value as usize)
}

/// 成功返回值按文件描述符解释。
#[inline]
pub(crate) fn as_fd(ret: isize) -> SysResult<RawFd> {
    as_sys_result(ret).map(|value| value as RawFd)
}

/// 成功返回值按进程 / 线程 ID 解释。
#[inline]
pub(crate) fn as_pid(ret: isize) -> SysResult<Pid> {
    as_sys_result(ret).map(|value| value as Pid)
}

/// 成功返回值按映射起始地址解释（`mmap`）。
#[inline]
pub(crate) fn as_ptr(ret: isize) -> SysResult<*mut u8> {
    as_sys_result(ret).map(|value| value as usize as *mut u8)
}

/// 判断错误是否为 `EINTR`（系统调用被信号打断）。
#[cfg(feature = "sys-fs")]
#[poly]
pub(crate) fn is_eintr(err: &lib_unknown_errors::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EINTR: i32 = crate::os::linux::errno::EINTR;
    #[cfg(target_os = "macos")]
    const EINTR: i32 = crate::os::macos::errno::EINTR;
    matches!(err.err_type(), ErrType::SysCallRet(code) if code == EINTR as isize)
}

/// 读取当前线程的 errno（用于 `realpath` 等 libc 函数失败后的错误映射）。
///
/// 仅用于错误映射：`fs::canonicalize`（`"sys-fs"` + `"alloc"`）、`"sys-heap"` 的
/// 堆函数失败路径以及 macOS `signal` / `thread::sleep` 的 libSystem 调用失败路径。
///
/// 通过 [`crate::resolve`] 零导入解析 `__errno_location`（Linux / Android）或
/// `__error`（macOS），不链接 libc 的 `errno` 符号。
#[cfg(any(
    all(feature = "sys-fs", feature = "alloc"),
    feature = "sys-env",
    feature = "sys-heap",
    target_os = "macos"
))]
pub(crate) fn current_errno() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type ErrnoFn = unsafe extern "C" fn() -> *mut core::ffi::c_int;
    #[cfg(target_os = "macos")]
    type ErrnoFn = unsafe extern "C" fn() -> *mut core::ffi::c_int;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let name = c"__errno_location";
    #[cfg(target_os = "macos")]
    let name = c"__error";

    // SAFETY: 解析到的函数签名为 `int *fn(void)`，返回线程局部 errno 指针；
    // 只读取该指针指向的 `c_int`，不保留引用。
    unsafe {
        crate::resolve::resolve_now::<ErrnoFn>(name)
            .map(|function| *function())
            .unwrap_or(0)
    }
}
