// SPDX-License-Identifier: MPL-2.0

//! 文件描述符读写、关闭与定位。

use super::abi::{Mode, Off, RawFd};
use super::errno::{SysResult, as_fd, as_sys_result, as_unit, as_usize};
use crate::syscall::*;
use lib_unknown_errors::ensure;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 从文件描述符读取至多 `buf.len()` 字节，返回实际读取的字节数。
///
/// 读到文件末尾时返回 `Ok(0)`；被信号打断时返回 `ErrType::SysCallRet(EINTR)`，
/// 调用方应重试（高层 [`crate::io::Read::read_exact`] 会自动重试）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::read;
///
/// let mut buf = [0u8; 16];
/// let _ = read(0, &mut buf);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可读时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn read(fd: RawFd, buf: &mut [u8]) -> SysResult<usize> {
    // SAFETY: `READ` 为合法调用号；`buf` 在调用期间有效且可写，长度如实传递，
    // 内核最多写入 `buf.len()` 字节。
    unsafe {
        as_usize(syscall3(
            constants::READ,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 向文件描述符写入 `buf` 的内容，返回实际写入的字节数（单次调用，不保证写完）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::write;
///
/// let _ = write(1, b"hi");
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可写时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn write(fd: RawFd, buf: &[u8]) -> SysResult<usize> {
    // SAFETY: `WRITE` 为合法调用号；`buf` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_usize(syscall3(
            constants::WRITE,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 关闭文件描述符。
///
/// 关闭后 `fd` 不再有效；调用方必须保证没有其他组件仍在使用该描述符
/// （例如另一个线程或另一个 `File` 句柄），否则会出现描述符被复用后误操作
/// 他人文件的问题。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::close;
///
/// let _ = close(3);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不是已打开的描述符时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn close(fd: RawFd) -> SysResult {
    // SAFETY: `CLOSE` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_unit(syscall1(constants::CLOSE, fd as usize)) }
}

/// 重定位文件描述符的读写偏移，返回新的绝对偏移。
///
/// `whence` 常用值为 [`flags::SEEK_SET`]、[`flags::SEEK_CUR`]、[`flags::SEEK_END`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::lseek;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = lseek(0, 0, flags::SEEK_SET);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不可定位或 `whence` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn lseek(fd: RawFd, offset: Off, whence: usize) -> SysResult<Off> {
    // SAFETY: `LSEEK` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe {
        as_sys_result(syscall3(
            constants::LSEEK,
            fd as usize,
            offset as usize,
            whence,
        ))
    }
}

/// 把文件数据与元数据刷入存储设备（`fsync`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::fsync;
///
/// let _ = fsync(1);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或设备拒绝刷新时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn fsync(fd: RawFd) -> SysResult {
    // SAFETY: `FSYNC` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_unit(syscall1(constants::FSYNC, fd as usize)) }
}

/// 把文件长度截断或扩展到 `len` 字节（`ftruncate`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::ftruncate;
///
/// let _ = ftruncate(1, 0);
/// ```
///
/// # Errors
///
/// - `len` 超出 `off_t` 可表示范围时返回 [`ErrType::InvalidArg`]。
/// - 当 `fd` 不可写或文件系统拒绝该操作时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn ftruncate(fd: RawFd, len: u64) -> SysResult {
    ensure!(len <= Off::MAX as u64, ErrType::InvalidArg);
    // SAFETY: `FTRUNCATE` 为合法调用号，`fd` 与长度按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::FTRUNCATE, fd as usize, len as usize)) }
}

/// 修改文件描述符对应文件的权限位（`fchmod`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::fchmod;
///
/// let _ = fchmod(1, 0o600);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或调用方无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn fchmod(fd: RawFd, mode: Mode) -> SysResult {
    // SAFETY: `FCHMOD` 为合法调用号，`fd` 与权限位按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::FCHMOD, fd as usize, mode as usize)) }
}

/// 复制文件描述符（`dup`），返回新的、关闭时不影响原描述符的 fd。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::dup;
///
/// let _ = dup(1);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或描述符耗尽时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn dup(fd: RawFd) -> SysResult<RawFd> {
    // SAFETY: `DUP` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_fd(syscall1(constants::DUP, fd as usize)) }
}
