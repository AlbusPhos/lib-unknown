// SPDX-License-Identifier: MPL-2.0

//! Windows 进程堆函数原语封装。
//!
//! 所有入口通过 [`crate::resolve::resolve_now`] 零导入解析 kernel32 / kernelbase /
//! ntdll 的 `GetProcessHeap`、`HeapAlloc`、`HeapReAlloc`、`HeapFree` 与 `HeapSize`
//! 导出，不依赖 IAT 导入表或 `unsafe extern "system"` 声明。
//!
//! 本模块是原始 Win32 堆封装：句柄与指针的生命周期、重复释放和 flags 组合由调用方
//! 保证。需要 Rust `GlobalAlloc` 适配器时请使用 crate 根的 [`crate::heap`] 模块。
//!
//! 需要启用 `"sys-heap"` 特性。

use super::SysResult;
use super::abi::{GetProcessHeapFn, HeapAllocFn, HeapFreeFn, HeapReAllocFn, HeapSizeFn};
use super::handle::{self, Handle};
use core::ffi::c_void;
use lib_unknown_errors::ErrType;
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码）。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::win::heap");

/// 禁止对堆操作串行化（`HEAP_NO_SERIALIZE`）。
///
/// 全局分配器不得使用该标志：进程堆会被多线程并发访问。
pub const HEAP_NO_SERIALIZE: u32 = 0x0000_0001;
/// 分配失败时抛出结构化异常（`HEAP_GENERATE_EXCEPTIONS`）。
///
/// 全局分配器不得使用该标志：异常穿过 Rust 栈会破坏分配失败返回空指针的契约。
pub const HEAP_GENERATE_EXCEPTIONS: u32 = 0x0000_0004;
/// 将新分配或扩展部分的字节清零（`HEAP_ZERO_MEMORY`）。
pub const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
/// 仅允许在原地址调整大小，不能移动时失败（`HEAP_REALLOC_IN_PLACE_ONLY`）。
pub const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x0000_0010;

/// 构造 Resolve 失败错误。
#[poly(inline = 0.1, cold = 0.9)]
fn resolve_error(name: &'static str) -> lib_unknown_errors::Error {
    lib_unknown_errors::Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve Win32 export `{name}`"
    ))
}

/// 构造「Win32 调用失败」错误，携带 `GetLastError` 错误码。
#[poly(inline = 0.1, cold = 0.9)]
fn call_error(context: &'static str) -> lib_unknown_errors::Error {
    match handle::last_error() {
        Ok(code) => handle::call_error(code, context),
        Err(err) => err,
    }
}

/// 获取当前进程的默认进程堆句柄（`GetProcessHeap`）。
///
/// 返回的句柄属于进程范围，不需要也不能用 `CloseHandle` 关闭。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Errors
///
/// - 解析不到 `GetProcessHeap` 导出时返回 [`ErrType::Other`]；
/// - 调用返回空句柄时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn process_heap() -> SysResult<Handle> {
    let get_process_heap = handle::symbol::<GetProcessHeapFn>(c"GetProcessHeap")
        .map_err(|_| resolve_error("GetProcessHeap"))?;
    // SAFETY: `GetProcessHeap` 无参数，只返回进程堆句柄，不解引用内存。
    let raw = unsafe { get_process_heap() };
    let heap = Handle::from_raw(raw);
    if heap.is_null() {
        return Err(call_error("GetProcessHeap failed"));
    }
    Ok(heap)
}

/// 从指定堆分配内存（`HeapAlloc`）。
///
/// `bytes` 为 0 时由 Windows 决定返回唯一指针或失败。调用方使用的 `flags` 会原样
/// 传给系统；`HEAP_NO_SERIALIZE` / `HEAP_GENERATE_EXCEPTIONS` 的使用风险见常量说明。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// - `heap` 必须是有效的堆句柄（通常来自 [`process_heap`]）；成功返回的指针在
///   [`heap_free`] 前由调用方独占管理，且必须使用同一个堆释放。
/// - 成功返回的内存视为未初始化分配，调用方必须先初始化再创建 Rust 引用。
///
/// # Errors
///
/// - 解析不到 `HeapAlloc` 导出时返回 [`ErrType::Other`]；
/// - 分配失败（返回空指针）时返回 [`ErrType::SysCallRet`]（Win32 错误码，通常为
///   `ERROR_NOT_ENOUGH_MEMORY`）。
#[poly]
pub unsafe fn heap_alloc(heap: Handle, flags: u32, bytes: usize) -> SysResult<*mut c_void> {
    let heap_alloc =
        handle::symbol::<HeapAllocFn>(c"HeapAlloc").map_err(|_| resolve_error("HeapAlloc"))?;
    // SAFETY: `heap` 由调用方按安全说明保证有效；参数按值传递，指针来自
    // `HeapAlloc` 导出。
    let ptr = unsafe { heap_alloc(heap.as_raw(), flags, bytes) };
    if ptr.is_null() {
        return Err(call_error("HeapAlloc failed"));
    }
    Ok(ptr)
}

/// 调整指定堆上已分配块的大小（`HeapReAlloc`）。
///
/// 失败时返回错误，原分配保持有效；调用方必须保留原指针。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// - `heap` 必须是分配 `mem` 时使用的有效堆句柄；`mem` 必须来自该堆的
///   [`heap_alloc`] / [`heap_realloc`] 且尚未释放，或为空指针（按 Win32 规则等价于
///   新分配）。
/// - `flags` 必须与 `HeapReAlloc` 的约束兼容；调用期间不得存在指向旧块的存活引用。
///
/// # Errors
///
/// - 解析不到 `HeapReAlloc` 导出时返回 [`ErrType::Other`]；
/// - 调整失败（返回空指针）时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub unsafe fn heap_realloc(
    heap: Handle,
    flags: u32,
    mem: *mut c_void,
    bytes: usize,
) -> SysResult<*mut c_void> {
    let heap_realloc = handle::symbol::<HeapReAllocFn>(c"HeapReAlloc")
        .map_err(|_| resolve_error("HeapReAlloc"))?;
    // SAFETY: `heap`、`mem` 与 `flags` 的有效性由调用方按安全说明保证；指针来自
    // `HeapReAlloc` 导出，参数按值传递。
    let ptr = unsafe { heap_realloc(heap.as_raw(), flags, mem, bytes) };
    if ptr.is_null() {
        return Err(call_error("HeapReAlloc failed"));
    }
    Ok(ptr)
}

/// 释放指定堆上的内存块（`HeapFree`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// - `heap` 必须是分配 `mem` 时使用的有效堆句柄；`mem` 必须来自该堆的
///   [`heap_alloc`] / [`heap_realloc`] 且尚未释放。
/// - 释放后 `mem` 立即成为悬空指针，不得重复释放或继续访问。
///
/// # Errors
///
/// - 解析不到 `HeapFree` 导出时返回 [`ErrType::Other`]；
/// - 释放失败（返回 0）时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub unsafe fn heap_free(heap: Handle, flags: u32, mem: *mut c_void) -> SysResult {
    let heap_free =
        handle::symbol::<HeapFreeFn>(c"HeapFree").map_err(|_| resolve_error("HeapFree"))?;
    // SAFETY: `heap`、`mem` 与 `flags` 的有效性由调用方按安全说明保证；指针来自
    // `HeapFree` 导出，参数按值传递。
    let ok = unsafe { heap_free(heap.as_raw(), flags, mem) };
    if ok == 0 {
        return Err(call_error("HeapFree failed"));
    }
    Ok(())
}

/// 查询指定堆分配块的字节大小（`HeapSize`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// `heap` 必须是分配 `mem` 时使用的有效堆句柄；`mem` 必须来自该堆且尚未释放。
///
/// # Errors
///
/// - 解析不到 `HeapSize` 导出时返回 [`ErrType::Other`]；
/// - 查询失败（返回 `(SIZE_T)-1` 哨兵）时返回 [`ErrType::SysCallRet`]（Win32
///   错误码）。
#[poly]
pub unsafe fn heap_size(heap: Handle, flags: u32, mem: *const c_void) -> SysResult<usize> {
    let heap_size =
        handle::symbol::<HeapSizeFn>(c"HeapSize").map_err(|_| resolve_error("HeapSize"))?;
    // SAFETY: `heap` 与 `mem` 的有效性由调用方按安全说明保证；指针来自 `HeapSize`
    // 导出，参数按值传递。
    let size = unsafe { heap_size(heap.as_raw(), flags, mem) };
    // HeapSize 失败返回 (SIZE_T)-1。
    if size == usize::MAX {
        return Err(call_error("HeapSize failed"));
    }
    Ok(size)
}
