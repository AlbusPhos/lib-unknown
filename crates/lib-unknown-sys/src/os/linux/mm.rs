// SPDX-License-Identifier: MPL-2.0

//! Linux 32 位 x86 的 `MMAP2` 内存映射。

use crate::os::unix::abi::{Off, RawFd};
use crate::os::unix::errno::{SysResult, as_ptr};
use crate::syscall::*;
use lib_unknown_errors::{ErrType, ensure};

/// 以 `MMAP2` 建立内存映射，返回映射起始地址。
///
/// 与 [`crate::os::unix::mm::mmap`] 的区别仅在于 `offset` 以页（4096 字节）为
/// 单位传给内核，因此可以映射 32 位地址空间之外的文件偏移。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// 与 [`crate::os::unix::mm::mmap`] 相同：不得覆盖仍被 Rust 引用、栈或分配器
/// 依赖的映射；返回区间在 `munmap` 前由调用方独占管理。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::mm::mmap2;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: 匿名私有映射不覆盖任何既有映射，返回区间由调用方独占管理。
/// let _ = unsafe {
///     mmap2(
///         core::ptr::null_mut(),
///         4096,
///         flags::PROT_READ,
///         flags::MAP_PRIVATE,
///         -1,
///         0,
///     )
/// };
/// ```
///
/// # Errors
///
/// - 当 `offset` 为负或未按 4096 对齐时返回 [`ErrType::InvalidArg`]。
/// - 当参数非法（如 `len` 为 0、无权限）时返回 [`ErrType::SysCallRet`]（内核 errno）。
pub unsafe fn mmap2(
    addr: *mut u8,
    len: usize,
    prot: usize,
    flags: usize,
    fd: RawFd,
    offset: Off,
) -> SysResult<*mut u8> {
    ensure!(
        offset >= 0 && offset % 4096 == 0,
        ErrType::InvalidArg,
        "offset must be a non-negative multiple of 4096 on 32-bit x86"
    );
    // SAFETY: `MMAP2` 为合法调用号；`addr` 可为空（由内核选择地址），其余按值传递，
    // `offset` 已校验为非负且按页对齐，换算为页号后传给内核；映射区间的有效性由
    // 调用方保证。
    unsafe {
        as_ptr(syscall6(
            constants::MMAP2,
            addr as usize,
            len,
            prot,
            flags,
            fd as usize,
            (offset / 4096) as usize,
        ))
    }
}
