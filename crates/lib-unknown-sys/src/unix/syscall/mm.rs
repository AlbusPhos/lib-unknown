// SPDX-License-Identifier: MPL-2.0

//! 内存映射操作封装。

use super::{SysResult, as_sys_result};
use crate::syscall::*;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接与 x86 分支使用
#[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
use lib_unknown_errors::ensure;

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 建立内存映射，返回映射起始地址。
///
/// 32 位 x86 上经 `MMAP2` 实现（`offset` 须按页对齐），其余经 `MMAP` 实现。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_mmap};
///
/// let _ = sys_mmap(
///     core::ptr::null_mut(),
///     4096,
///     flags::PROT_READ | flags::PROT_WRITE,
///     flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
///     usize::MAX,
///     0,
/// );
/// ```
///
/// # Errors
///
/// - 当参数非法（如 `len` 为 0、无权限）时返回 [`ErrType::SysCallRet`]（内核 errno）。
/// - 32 位 x86 上 `offset` 未按 4096 对齐时返回 [`ErrType::InvalidArg`]。
#[poly(inline = 0.6)]
pub fn sys_mmap(
    addr: *mut u8,
    len: usize,
    prot: usize,
    flags: usize,
    fd: usize,
    offset: usize,
) -> SysResult {
    #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
    {
        ensure!(
            offset.is_multiple_of(4096),
            ErrType::InvalidArg,
            "offset must be a multiple of 4096 on 32-bit x86"
        );
        // SAFETY: `MMAP2` 为合法调用号；`addr` 可为空（由内核选择地址），其余按值传递。
        unsafe {
            as_sys_result(syscall6(
                constants::MMAP2,
                addr as usize,
                len,
                prot,
                flags,
                fd,
                offset / 4096,
            ))
        }
    }
    #[cfg(not(all(any(target_os = "linux", target_os = "android"), target_arch = "x86")))]
    // SAFETY: `MMAP` 为合法调用号；`addr` 可为空（由内核选择地址），其余按值传递。
    unsafe {
        as_sys_result(syscall6(
            constants::MMAP,
            addr as usize,
            len,
            prot,
            flags,
            fd,
            offset,
        ))
    }
}

/// 解除由 [`sys_mmap`] 建立的内存映射。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_munmap;
///
/// let _ = sys_munmap(core::ptr::null_mut(), 4096);
/// ```
///
/// # Errors
///
/// - 当地址区间未映射时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_munmap(addr: *mut u8, len: usize) -> SysResult {
    // SAFETY: `MUNMAP` 为合法调用号；`addr`/`len` 应对应既有映射，按值传递。
    unsafe { as_sys_result(syscall2(constants::MUNMAP, addr as usize, len)) }
}

/// 修改既有内存映射的保护属性。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_mprotect};
///
/// let _ = sys_mprotect(core::ptr::null_mut(), 4096, flags::PROT_READ);
/// ```
///
/// # Errors
///
/// - 当地址区间未映射或 `prot` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_mprotect(addr: *mut u8, len: usize, prot: usize) -> SysResult {
    // SAFETY: `MPROTECT` 为合法调用号；`addr`/`len` 应对应既有映射，按值传递。
    unsafe { as_sys_result(syscall3(constants::MPROTECT, addr as usize, len, prot)) }
}
