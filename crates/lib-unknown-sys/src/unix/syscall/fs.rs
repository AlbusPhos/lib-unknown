// SPDX-License-Identifier: MPL-2.0

//! 文件描述符与路径操作封装。

use super::{SysResult, as_sys_result};
use crate::syscall::*;
use core::ffi::CStr;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 从文件描述符读取至多 `buf.len()` 字节。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_read;
///
/// let mut buf = [0u8; 16];
/// let _ = sys_read(0, &mut buf);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可读时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_read(fd: usize, buf: &mut [u8]) -> SysResult {
    // SAFETY: `READ` 为合法调用号；`buf` 在调用期间有效且可写，长度如实传递。
    unsafe {
        as_sys_result(syscall3(
            constants::READ,
            fd,
            buf.as_mut_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 向文件描述符写入 `buf` 的全部内容（单次调用，不保证写完）。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_write;
///
/// let _ = sys_write(1, b"hi");
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可写时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn sys_write(fd: usize, buf: &[u8]) -> SysResult {
    // SAFETY: `WRITE` 为合法调用号；`buf` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_sys_result(syscall3(
            constants::WRITE,
            fd,
            buf.as_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 以 `flags`/`mode` 打开 `path` 指向的路径，返回文件描述符。
///
/// aarch64/riscv64/loongarch64 上经 `OPENAT + AT_FDCWD` 实现，其余经 `OPEN` 实现。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_open};
///
/// let _ = sys_open(c"/tmp", flags::O_RDONLY, 0);
/// ```
///
/// # Errors
///
/// - 当路径不存在、无权限或 `flags` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn sys_open(path: &CStr, flags: usize, mode: usize) -> SysResult {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    // SAFETY: 调用号与参数顺序符合目标 ABI；`path` 为合法 NUL 结尾 C 字符串，
    // 在调用期间有效；`AT_FDCWD` 按值传递。
    unsafe {
        as_sys_result(syscall4(
            constants::OPENAT,
            flags::AT_FDCWD as usize,
            path.as_ptr() as usize,
            flags,
            mode,
        ))
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )))]
    // SAFETY: 调用号与参数顺序符合目标 ABI；`path` 为合法 NUL 结尾 C 字符串，
    // 在调用期间有效。
    unsafe {
        as_sys_result(syscall3(
            constants::OPEN,
            path.as_ptr() as usize,
            flags,
            mode,
        ))
    }
}

/// 以目录文件描述符 `dirfd` 为基准打开 `path`，返回文件描述符。
///
/// `dirfd` 可传 [`flags::AT_FDCWD`] 表示相对当前工作目录。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_openat};
///
/// let _ = sys_openat(flags::AT_FDCWD, c"/tmp", flags::O_RDONLY, 0);
/// ```
///
/// # Errors
///
/// - 当路径不存在、无权限或 `dirfd`/`flags` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_openat(dirfd: isize, path: &CStr, flags: usize, mode: usize) -> SysResult {
    // SAFETY: `OPENAT` 为合法调用号；`path` 为合法 NUL 结尾 C 字符串，调用期间
    // 有效；其余参数按值传递。
    unsafe {
        as_sys_result(syscall4(
            constants::OPENAT,
            dirfd as usize,
            path.as_ptr() as usize,
            flags,
            mode,
        ))
    }
}

/// 关闭文件描述符。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_close;
///
/// let _ = sys_close(3);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不是已打开的描述符时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_close(fd: usize) -> SysResult {
    // SAFETY: `CLOSE` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_sys_result(syscall1(constants::CLOSE, fd)) }
}

/// 重定位文件描述符的读写偏移。
///
/// `whence` 常用值为 [`flags::SEEK_SET`]、[`flags::SEEK_CUR`]、[`flags::SEEK_END`]。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_lseek};
///
/// let _ = sys_lseek(0, 0, flags::SEEK_SET);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不可定位或 `whence` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_lseek(fd: usize, offset: isize, whence: usize) -> SysResult {
    // SAFETY: `LSEEK` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_sys_result(syscall3(constants::LSEEK, fd, offset as usize, whence)) }
}
