// SPDX-License-Identifier: MPL-2.0

//! Windows 虚拟内存查询与保护原语。
//!
//! 所有入口经 [`crate::resolve`] 零导入解析 `VirtualAlloc` / `VirtualFree` /
//! `VirtualProtect` / `VirtualQuery` / `FlushInstructionCache` 等 kernel32 导出，
//! 不依赖 IAT 导入表。
//!
//! 需要启用 `"sys-win"` 特性。

use super::SysResult;
use super::abi::{
    FlushInstructionCacheFn, GetCurrentProcessFn, VirtualAllocFn, VirtualFreeFn, VirtualProtectFn,
    VirtualQueryFn,
};
use super::handle;
use core::ffi::c_void;
use lib_unknown_polymorphism::poly;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用

/// 提交已保留的页面（`MEM_COMMIT`）。
pub const MEM_COMMIT: u32 = 0x1000;
/// 保留一段地址空间而不分配物理存储（`MEM_RESERVE`）。
pub const MEM_RESERVE: u32 = 0x2000;
/// 释放已提交页面的物理存储并保留地址空间（`MEM_DECOMMIT`）。
pub const MEM_DECOMMIT: u32 = 0x4000;
/// 释放整个已保留区域（`MEM_RELEASE`），要求 `size` 为 0。
pub const MEM_RELEASE: u32 = 0x8000;
/// 查询结果中的空闲区域状态（`MEM_FREE`）。
pub const MEM_FREE: u32 = 0x10000;
/// 重置页面内容而不解除提交（`MEM_RESET`）。
pub const MEM_RESET: u32 = 0x80000;
/// 优先在地址空间高地址处分配（`MEM_TOP_DOWN`）。
pub const MEM_TOP_DOWN: u32 = 0x100000;

/// 禁止任何访问（`PAGE_NOACCESS`）。
pub const PAGE_NOACCESS: u32 = 0x01;
/// 只读访问（`PAGE_READONLY`）。
pub const PAGE_READONLY: u32 = 0x02;
/// 读写访问（`PAGE_READWRITE`）。
pub const PAGE_READWRITE: u32 = 0x04;
/// 写时复制访问（`PAGE_WRITECOPY`）。
pub const PAGE_WRITECOPY: u32 = 0x08;
/// 只可执行访问（`PAGE_EXECUTE`）。
pub const PAGE_EXECUTE: u32 = 0x10;
/// 可执行且可读（`PAGE_EXECUTE_READ`）。
pub const PAGE_EXECUTE_READ: u32 = 0x20;
/// 可执行、可读且可写（`PAGE_EXECUTE_READWRITE`）。
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
/// 可执行且写时复制（`PAGE_EXECUTE_WRITECOPY`）。
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
/// 首次访问触发 `STATUS_GUARD_PAGE_VIOLATION` 的一次性保护位（`PAGE_GUARD`）。
pub const PAGE_GUARD: u32 = 0x100;
/// 禁用缓存（`PAGE_NOCACHE`）。
pub const PAGE_NOCACHE: u32 = 0x200;
/// 允许写合并（`PAGE_WRITECOMBINE`）。
pub const PAGE_WRITECOMBINE: u32 = 0x400;

/// `MEMORY_BASIC_INFORMATION`：`VirtualQuery` 填充的页面区域信息。
///
/// 布局与 Windows SDK `winnt.h` 一致：x86 为 28 字节，x64 / ARM64 为 48 字节
/// （64 位版本含 `PartitionId`）。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryBasicInformation {
    /// 区域起始地址（`BaseAddress`）。
    pub base_address: *mut c_void,
    /// 分配基址（`AllocationBase`）。
    pub allocation_base: *mut c_void,
    /// 初始分配时的保护属性（`AllocationProtect`）。
    pub allocation_protect: u32,
    /// CPU 分区号（`PartitionId`），仅在 64 位 Windows 上存在。
    #[cfg(target_pointer_width = "64")]
    pub partition_id: u16,
    /// 区域大小（字节，`RegionSize`）。
    pub region_size: usize,
    /// 页面状态（`State`，取值见 `MEM_*` 常量）。
    pub state: u32,
    /// 当前保护属性（`Protect`，取值见 `PAGE_*` 常量）。
    pub protect: u32,
    /// 区域类型（`Type`，如 `MEM_IMAGE` / `MEM_MAPPED` / `MEM_PRIVATE`）。
    pub region_type: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<MemoryBasicInformation>() == 48);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<MemoryBasicInformation>() == 28);

/// 在进程地址空间中分配虚拟内存（`VirtualAlloc`）。
///
/// 成功时返回新区域的基址；分配得到的页面内容未初始化。使用 `MEM_COMMIT` 且
/// 指定 `addr` 时，该地址必须落在已保留区域中；`MEM_RESERVE` 会按分配粒度
/// 对齐新区域。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `addr` 必须为空指针，或指向当前进程空闲且按分配粒度（64 KiB）对齐的地址；
///   不得覆盖既有映射、Rust 栈、堆或仍被引用的对象。
/// - `alloc_type` 与 `protect` 必须是 Windows 认可的合法组合（例如
///   `MEM_COMMIT | MEM_RESERVE` 搭配 `PAGE_READWRITE`）；提交页面的保护属性
///   必须与后续访问方式一致。
/// - 成功返回的内存视为未初始化分配，调用方必须先初始化再创建 Rust 引用；
///   在释放前独占管理其生命周期，不得与仍在使用的引用或分配器区域重叠。
///
/// # Examples
///
/// ```rust,no_run
/// use core::ffi::c_void;
/// use lib_unknown_sys::os::win::memory::{self, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
///
/// // SAFETY: 请求全新的匿名可读写内存，地址为空不会覆盖现有映射。
/// let result = unsafe {
///     memory::virtual_alloc(
///         core::ptr::null_mut::<c_void>(),
///         4096,
///         MEM_COMMIT | MEM_RESERVE,
///         PAGE_READWRITE,
///     )
/// };
/// if let Ok(ptr) = result {
///     // SAFETY: `ptr` 来自上方成功的 `VirtualAlloc` 调用，尚未重复释放。
///     let _ = unsafe { memory::virtual_free(ptr, 0, MEM_RELEASE) };
/// }
/// ```
///
/// # Errors
///
/// - 解析不到 `VirtualAlloc` 导出时返回 [`ErrType::Other`]；
/// - 参数非法、地址已被占用或内存不足时返回 [`ErrType::SysCallRet`]
///   （Win32 错误码）。
#[poly]
pub unsafe fn virtual_alloc(
    addr: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> SysResult<*mut c_void> {
    let virtual_alloc = handle::symbol::<VirtualAllocFn>(c"VirtualAlloc")?;
    // SAFETY: 地址、长度与类型/保护参数的有效性由调用方按本函数的安全契约保证；
    // 所有参数按值传递，函数指针来自 `VirtualAlloc` 导出。
    let ptr = unsafe { virtual_alloc(addr, size, alloc_type, protect) };
    if ptr.is_null() {
        return Err(handle::call_error(
            handle::last_error()?,
            "VirtualAlloc failed",
        ));
    }
    Ok(ptr)
}

/// 释放或取消提交虚拟内存（`VirtualFree`）。
///
/// `MEM_RELEASE` 要求 `size` 为 0 且 `addr` 为 [`virtual_alloc`] 返回的分配基址；
/// `MEM_DECOMMIT` 释放指定范围内的物理存储但保留地址空间。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `addr` 必须来自 [`virtual_alloc`]（或同一进程内其它 Win32 虚拟内存分配）
///   且尚未释放；`MEM_RELEASE` 时 `size` 必须为 0，`MEM_DECOMMIT` 时范围必须
///   位于已提交的保留区域内。
/// - 释放后该范围内的任何指针、切片或引用立即失效；调用时不得有线程仍在访问
///   该区域，也不得重复释放同一分配。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::memory;
///
/// // SAFETY: 调用方保证 `ptr` 是已分配且未释放的基址，且无存活引用。
/// let _ = unsafe { memory::virtual_free(core::ptr::null_mut(), 0, memory::MEM_RELEASE) };
/// ```
///
/// # Errors
///
/// - 解析不到 `VirtualFree` 导出时返回 [`ErrType::Other`]；
/// - 地址/长度非法或释放未保留区域时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub unsafe fn virtual_free(addr: *mut c_void, size: usize, free_type: u32) -> SysResult {
    let virtual_free = handle::symbol::<VirtualFreeFn>(c"VirtualFree")?;
    // SAFETY: 地址、长度与释放类型的有效性由调用方按本函数的安全契约保证；
    // 参数按值传递，函数指针来自 `VirtualFree` 导出。
    let ok = unsafe { virtual_free(addr, size, free_type) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "VirtualFree failed",
        ));
    }
    Ok(())
}

/// 修改已提交页面的保护属性（`VirtualProtect`），返回旧的保护属性。
///
/// 返回值可能包含 `PAGE_GUARD` / `PAGE_NOCACHE` 等修饰位，掩码 `& 0xff` 可取出
/// 基础访问保护。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `addr..addr + size` 必须位于当前进程已提交的页面范围内，且 `size` 不得
///   跨越保留区域边界。
/// - 新保护属性会改变页面可访问性：放宽保护（如只读改可写）不得违反现有 Rust
///   引用的别名/可变性规则；收紧保护（如去掉写权限）前必须保证不存在仍要写入
///   的引用或指针；设为可执行并写入机器码时，代码正确性由调用方负责。
/// - 对处于 `PAGE_GUARD` 或其它特殊保护下的页面操作时，调用方需自行保证不会
///   触发未预期的异常。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::memory;
///
/// // SAFETY: 调用方保证地址范围已提交，且没有与新保护属性冲突的引用。
/// let old = unsafe { memory::virtual_protect(core::ptr::null_mut(), 4096, memory::PAGE_READONLY) };
/// let _ = old;
/// ```
///
/// # Errors
///
/// - 解析不到 `VirtualProtect` 导出时返回 [`ErrType::Other`]；
/// - 地址范围未提交、不可访问或保护属性非法时返回 [`ErrType::SysCallRet`]
///   （Win32 错误码）。
#[poly]
pub unsafe fn virtual_protect(addr: *mut c_void, size: usize, new_protect: u32) -> SysResult<u32> {
    let virtual_protect = handle::symbol::<VirtualProtectFn>(c"VirtualProtect")?;
    let mut old_protect: u32 = 0;
    // SAFETY: 地址范围与保护属性的有效性由调用方按本函数的安全契约保证；
    // `old_protect` 指向栈上有效可写的 `u32`，函数指针来自 `VirtualProtect` 导出。
    let ok = unsafe { virtual_protect(addr, size, new_protect, &mut old_protect) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "VirtualProtect failed",
        ));
    }
    Ok(old_protect)
}

/// 查询地址所在页面区域的信息（`VirtualQuery`），返回写入 `out` 的字节数。
///
/// 查询不会读取 `addr` 处的内存内容，也不依赖 `out` 的初值。成功时返回
/// 实际写入的字节数，通常等于 `size_of::<MemoryBasicInformation>()`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `addr` 必须是当前进程地址空间中的合法查询地址（可为未映射地址，但不得是
///   非规范地址或不应暴露的内核地址）；函数本身不解引用该地址。
/// - `out` 由 `&mut` 独占，调用期间不得存在对同一结构的别名访问；调用方应检查
///   返回的字节数后再依赖结构中的字段。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::memory::{self, MemoryBasicInformation};
///
/// let mut info = MemoryBasicInformation {
///     base_address: core::ptr::null_mut(),
///     allocation_base: core::ptr::null_mut(),
///     allocation_protect: 0,
///     #[cfg(target_pointer_width = "64")]
///     partition_id: 0,
///     region_size: 0,
///     state: 0,
///     protect: 0,
///     region_type: 0,
/// };
/// // SAFETY: 查询当前模块入口附近的地址，不读取内存内容；`info` 独占可写。
/// let _ = unsafe { memory::virtual_query(c"x".as_ptr().cast(), &mut info) };
/// ```
///
/// # Errors
///
/// - 解析不到 `VirtualQuery` 导出时返回 [`ErrType::Other`]；
/// - 地址非法或查询失败（返回 0）时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub unsafe fn virtual_query(
    addr: *const c_void,
    out: &mut MemoryBasicInformation,
) -> SysResult<usize> {
    let virtual_query = handle::symbol::<VirtualQueryFn>(c"VirtualQuery")?;
    // SAFETY: `addr` 的有效性由调用方按本函数的安全契约保证；`out` 是有效可写
    // 且独占的 `MemoryBasicInformation`，长度如实传递；函数指针来自 `VirtualQuery` 导出。
    let bytes = unsafe {
        virtual_query(
            addr,
            core::ptr::from_mut(out).cast::<c_void>(),
            core::mem::size_of::<MemoryBasicInformation>(),
        )
    };
    if bytes == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "VirtualQuery failed",
        ));
    }
    Ok(bytes)
}

/// 刷新当前进程指定范围内的指令缓存（`FlushInstructionCache`）。
///
/// 在动态生成或修改可执行代码后调用，确保 CPU 取指看到新内容；对数据页调用
/// 不会破坏内存，但也没有实际效果。`base`/`size` 传入非法地址范围时由系统
/// 返回失败，本函数不会在 Rust 侧解引用它们。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::memory;
///
/// // SAFETY: 调用方保证 `base..base + size` 是已映射的代码范围，这里仅展示形态。
/// let _ = memory::flush_instruction_cache(core::ptr::null(), 0);
/// ```
///
/// # Errors
///
/// - 解析不到 `FlushInstructionCache` 或 `GetCurrentProcess` 导出时返回
///   [`ErrType::Other`]；
/// - 调用失败（返回 0）时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[poly]
pub fn flush_instruction_cache(base: *const c_void, size: usize) -> SysResult {
    let flush_instruction_cache =
        handle::symbol::<FlushInstructionCacheFn>(c"FlushInstructionCache")?;
    let get_current_process = handle::symbol::<GetCurrentProcessFn>(c"GetCurrentProcess")?;
    // SAFETY: `GetCurrentProcess` 无参数，只返回当前进程的伪句柄。
    let process = unsafe { get_current_process() };
    // SAFETY: 进程伪句柄由 `GetCurrentProcess` 返回；`base`/`size` 仅按值传给系统
    // API，由内核校验范围，函数指针来自 `FlushInstructionCache` 导出。
    let ok = unsafe { flush_instruction_cache(process, base, size) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "FlushInstructionCache failed",
        ));
    }
    Ok(())
}
