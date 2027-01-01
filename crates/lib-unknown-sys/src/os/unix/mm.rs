// SPDX-License-Identifier: MPL-2.0

//! 内存映射操作封装。
//!
//! 映射会直接改变进程地址空间的有效性与保护属性，因此本模块的全部函数都是
//! `unsafe fn`：调用方必须自行保证映射区间与现有 Rust 引用、分配器状态之间的
//! 关系，详见各函数的 `# Safety` 说明。

use super::abi::{Off, RawFd};
use super::errno::{SysResult, as_unit};
use crate::syscall::*;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(not(all(any(target_os = "linux", target_os = "android"), target_arch = "x86")))]
use super::errno::as_ptr;

/// 建立内存映射，返回映射起始地址。
///
/// 32 位 x86 上经 `crate::os::linux::mm::mmap2`（`MMAP2`）实现，其余经 `MMAP` 实现。
/// 匿名映射请传 `fd = -1`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `addr`/`flags` 组合不得覆盖进程内仍被 Rust 引用、栈或分配器依赖的映射；
///   使用 `MAP_FIXED` / `MAP_FIXED_NOREPLACE` 时尤其要注意。
/// - 返回的映射区间在 [`munmap`] 之前视为「已分配但未初始化」的内存：调用方
///   必须先完成初始化，再按其内容创建 Rust 引用；并发访问与生命周期由调用方管理。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::mmap;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: 匿名私有映射不覆盖任何既有映射，返回区间由调用方独占管理。
/// let _ = unsafe {
///     mmap(
///         core::ptr::null_mut(),
///         4096,
///         flags::PROT_READ | flags::PROT_WRITE,
///         flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
///         -1,
///         0,
///     )
/// };
/// ```
///
/// # Errors
///
/// - 当参数非法（如 `len` 为 0、无权限）时返回 [`ErrType::SysCallRet`]（内核 errno）。
/// - 32 位 x86 上 `offset` 未按 4096 对齐时返回 [`ErrType::InvalidArg`]。
#[poly(inline = 0.6)]
pub unsafe fn mmap(
    addr: *mut u8,
    len: usize,
    prot: usize,
    flags: usize,
    fd: RawFd,
    offset: Off,
) -> SysResult<*mut u8> {
    // Linux 32 位 x86 没有 `MMAP`，由 `MMAP2` 以页为单位接收 `offset`。
    #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
    {
        // SAFETY: 与本函数具有相同的安全契约。
        unsafe { crate::os::linux::mm::mmap2(addr, len, prot, flags, fd, offset) }
    }
    #[cfg(not(all(any(target_os = "linux", target_os = "android"), target_arch = "x86")))]
    // SAFETY: `MMAP` 为合法调用号；`addr` 可为空（由内核选择地址），其余按值传递；
    // 映射区间的有效性由调用方保证。
    unsafe {
        as_ptr(syscall6(
            constants::MMAP,
            addr as usize,
            len,
            prot,
            flags,
            fd as usize,
            offset as usize,
        ))
    }
}

/// 解除由 [`mmap`] 建立的内存映射。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `addr..addr + len` 必须是此前由 [`mmap`] 建立且尚未解除的映射，并且该区间内
/// 不得存在任何仍可能被访问的 Rust 引用、切片或 `Box`；解除后任何指向该区间的
/// 指针都会成为悬空指针。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::munmap;
///
/// // SAFETY: 调用方保证该区间来自 `mmap` 且已无任何引用。
/// let _ = unsafe { munmap(core::ptr::null_mut(), 4096) };
/// ```
///
/// # Errors
///
/// - 当地址区间未映射时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub unsafe fn munmap(addr: *mut u8, len: usize) -> SysResult {
    // SAFETY: `MUNMAP` 为合法调用号；区间有效性由调用方保证，参数按值传递。
    unsafe { as_unit(syscall2(constants::MUNMAP, addr as usize, len)) }
}

/// 修改既有内存映射的保护属性。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `addr..addr + len` 必须是已映射区间。
/// - 放宽保护属性（例如把只读区间改为可写）会使此前基于只读别名创建的引用违反
///   Rust 的别名规则；把区间改为可执行后写入机器码等同于创建新的可执行代码，
///   其正确性完全由调用方负责。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::mprotect;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: 调用方保证该区间已映射，且不存在与新保护属性冲突的引用。
/// let _ = unsafe { mprotect(core::ptr::null_mut(), 4096, flags::PROT_READ) };
/// ```
///
/// # Errors
///
/// - 当地址区间未映射或 `prot` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub unsafe fn mprotect(addr: *mut u8, len: usize, prot: usize) -> SysResult {
    // SAFETY: `MPROTECT` 为合法调用号；区间与保护属性语义由调用方保证。
    unsafe { as_unit(syscall3(constants::MPROTECT, addr as usize, len, prot)) }
}

/// 向内核提供内存区间使用建议（`madvise`）。
///
/// `advice` 常用值包括 [`flags::MADV_DONTNEED`]、[`flags::MADV_FREE`] 等；不同
/// 平台/内核支持的取值集合不同。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `addr..addr + len` 必须是已映射区间（或按内核规则为可接受的空洞）；
///   调用方必须保证地址加法不溢出，且区间内的内存访问语义变化不会破坏仍在
///   使用的 Rust 引用或分配器状态。
/// - `MADV_DONTNEED` / `MADV_FREE` 等建议可能使区间内容被丢弃或延迟回收，
///   调用方不得在区间内保留未初始化或依赖旧内容的引用。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::madvise;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: 调用方保证该区间已映射且不再依赖其中旧内容。
/// let _ = unsafe { madvise(core::ptr::null_mut(), 4096, flags::MADV_DONTNEED) };
/// ```
///
/// # Errors
///
/// - 区间未映射、地址未按页对齐（如内核要求）、`advice` 非法或权限不足时返回
///   [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub unsafe fn madvise(addr: *mut u8, len: usize, advice: usize) -> SysResult {
    // SAFETY: `MADVISE` 为合法调用号；区间有效性与建议语义由调用方保证，参数按值传递。
    unsafe { as_unit(syscall3(constants::MADVISE, addr as usize, len, advice)) }
}

/// 锁定内存区间，防止对应物理页被换出（`mlock`）。
///
/// 锁定的页数受进程 / 系统资源限制约束，可能因 `EPERM`、`ENOMEM` 等原因失败。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `addr..addr + len` 必须是已映射区间，调用方必须保证地址加法不溢出。
/// - 锁定会改变内核资源占用与缺页行为；调用方需自行管理 [`munlock`] 配对与
///   `RLIMIT_MEMLOCK` 等限制。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::mlock;
///
/// // SAFETY: 调用方保证该区间已映射且地址加法不溢出。
/// let _ = unsafe { mlock(core::ptr::null_mut(), 4096) };
/// ```
///
/// # Errors
///
/// - 区间未映射、超出锁定上限或无权限时返回 [`ErrType::SysCallRet`]
///   （内核 errno，如 `EPERM` / `ENOMEM` / `EAGAIN`）。
#[poly(inline = 0.9)]
pub unsafe fn mlock(addr: *mut u8, len: usize) -> SysResult {
    // SAFETY: `MLOCK` 为合法调用号；区间有效性与限制语义由调用方保证，参数按值传递。
    unsafe { as_unit(syscall2(constants::MLOCK, addr as usize, len)) }
}

/// 解除 [`mlock`] 对内存区间的锁定（`munlock`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `addr..addr + len` 必须是调用期间有效的映射区间（或按内核规则调用方保证
/// 安全），且调用方必须保证地址加法不溢出。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::munlock;
///
/// // SAFETY: 调用方保证该区间有效且地址加法不溢出。
/// let _ = unsafe { munlock(core::ptr::null_mut(), 4096) };
/// ```
///
/// # Errors
///
/// - 区间未映射或参数非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub unsafe fn munlock(addr: *mut u8, len: usize) -> SysResult {
    // SAFETY: `MUNLOCK` 为合法调用号；区间有效性由调用方保证，参数按值传递。
    unsafe { as_unit(syscall2(constants::MUNLOCK, addr as usize, len)) }
}

/// 把映射区间中已修改的页写回底层存储（`msync`）。
///
/// `flags` 可取 [`flags::MS_ASYNC`]、[`flags::MS_SYNC`] 以及可选的
/// [`flags::MS_INVALIDATE`]；平台取值差异由 `flags` 模块处理。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `addr` 必须按页对齐，`addr..addr + len` 必须是此前建立的映射区间，
///   且调用方必须保证地址加法不溢出。
/// - 对共享映射写回会影响其他映射者可见的文件内容；并发访问与同步语义由调用方负责。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::mm::msync;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: 调用方保证该区间为按页对齐的有效映射。
/// let _ = unsafe { msync(core::ptr::null_mut(), 4096, flags::MS_SYNC) };
/// ```
///
/// # Errors
///
/// - 区间未映射、未按页对齐、`flags` 非法或写回失败时返回
///   [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub unsafe fn msync(addr: *mut u8, len: usize, flags: usize) -> SysResult {
    // SAFETY: `MSYNC` 为合法调用号；映射区间与标志语义由调用方保证，参数按值传递。
    unsafe { as_unit(syscall3(constants::MSYNC, addr as usize, len, flags)) }
}
