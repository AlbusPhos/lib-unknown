// SPDX-License-Identifier: MPL-2.0

//! libc 堆函数原语封装。
//!
//! 所有入口通过 [`crate::resolve::resolve_now`] 零导入解析 libc / libSystem 的
//! `malloc` / `calloc` / `realloc` / `free` / `posix_memalign` 导出，不链接 libc
//! 符号，也不声明 `unsafe extern "C"` 块。解析只查找进程已加载模块：完全静态或
//! static-pie 进程没有动态加载器写入的镜像信息，解析会失败。
//!
//! 本模块是原始 C ABI 封装：指针所有权、生命周期、重复释放与对齐约束均由调用方
//! 保证。需要 Rust `GlobalAlloc` 适配器时请使用 crate 根的 [`crate::heap`] 模块。
//!
//! 需要启用 `"sys-heap"` 特性。

use super::abi::{CallocFn, FreeFn, MallocFn, PosixMemalignFn, ReallocFn};
use super::errno::{SysResult, current_errno};
use crate::resolve::resolve_now;
use core::ffi::c_void;
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码）。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::unix::heap");

/// 构造「解析 libc 导出失败」错误。
#[poly(inline = 0.1, cold = 0.9)]
fn resolve_error(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other)
        .with_fmt_context(core::format_args!("failed to resolve libc export `{name}`"))
}

/// 构造「堆分配失败」错误：优先保留当前 errno，缺失时退化为静态上下文。
#[poly(inline = 0.1, cold = 0.9)]
fn allocation_error(context: &'static str) -> Error {
    let code = current_errno();
    if code != 0 {
        Error::new(MODULE, ErrType::SysCallRet(code as isize))
    } else {
        Error::new(MODULE, ErrType::Other).with_static_context(context)
    }
}

/// 分配未初始化内存（`malloc`）。
///
/// `size` 为 0 时 C 实现可返回空指针或唯一指针；本封装把空指针统一映射为错误。
/// 需要明确的零长度语义时，调用方应避免传入 0。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// - `size` 必须按调用方预期不遗漏任何算术溢出检查；分配失败时返回错误，不会返回
///   未初始化指针。
/// - 成功返回的指针在 `free` 前视为未初始化内存，调用方必须先写入初始化才能创建
///   Rust 引用；其所有权只能交给 [`free`] 或兼容的 libc 堆释放函数。
///
/// # Errors
///
/// - 解析不到 `malloc` 导出时返回 [`ErrType::Other`]；
/// - 分配失败时返回 [`ErrType::SysCallRet`]（libc 设置的 errno），errno 为 0 时
///   返回带静态上下文的 [`ErrType::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::heap::{free, malloc};
///
/// // SAFETY: 请求 16 字节；成功后立即释放，不创建引用。
/// let ptr = unsafe { malloc(16) }.expect("malloc");
/// // SAFETY: `ptr` 来自上方成功的 `malloc` 且尚未释放。
/// unsafe { free(ptr) }.expect("free");
/// ```
#[poly]
pub unsafe fn malloc(size: usize) -> SysResult<*mut c_void> {
    // SAFETY: 解析到的符号为 libc `malloc`，ABI 签名为
    // `void *malloc(size_t)`。
    let function =
        unsafe { resolve_now::<MallocFn>(c"malloc") }.ok_or_else(|| resolve_error("malloc"))?;
    // SAFETY: `function` 为 libc `malloc` 的真实函数指针，参数按值传递；返回
    // 指针的生命周期与释放契约由调用方按本函数安全说明保证。
    let ptr = unsafe { function(size) };
    if ptr.is_null() {
        return Err(allocation_error("malloc failed"));
    }
    Ok(ptr)
}

/// 分配并清零内存（`calloc`）。
///
/// 乘法溢出由 libc 自身处理；任一参数为 0 时结果按 C 语义可能为空指针，本封装
/// 会把空指针统一映射为错误。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// 成功返回的指针在 [`free`] 前由调用方独占管理；调用方必须先初始化再创建 Rust
/// 引用，并且只能使用兼容的 libc 堆释放函数释放（如 [`free`]）。
///
/// # Errors
///
/// - 解析不到 `calloc` 导出时返回 [`ErrType::Other`]；
/// - 分配失败时返回 [`ErrType::SysCallRet`]（libc 设置的 errno），errno 为 0 时
///   返回带静态上下文的 [`ErrType::Other`]。
#[poly]
pub unsafe fn calloc(count: usize, size: usize) -> SysResult<*mut c_void> {
    // SAFETY: 解析到的符号为 libc `calloc`，ABI 签名为
    // `void *calloc(size_t, size_t)`。
    let function =
        unsafe { resolve_now::<CallocFn>(c"calloc") }.ok_or_else(|| resolve_error("calloc"))?;
    // SAFETY: `function` 为 libc `calloc` 的真实函数指针，参数按值传递。
    let ptr = unsafe { function(count, size) };
    if ptr.is_null() {
        return Err(allocation_error("calloc failed"));
    }
    Ok(ptr)
}

/// 调整已分配块的大小（`realloc`）。
///
/// `ptr` 可以为空指针，此时等价于 `malloc(size)`。失败时返回错误，且非空的
/// `ptr` 仍保持原分配有效，调用方必须保留原指针。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// - `ptr` 必须为空指针，或来自本模块的 [`malloc`] / [`calloc`] / [`realloc`] /
///   [`posix_memalign`] 且尚未释放；不得是悬空指针或其它分配器的指针。
/// - 调用期间不得存在仍被访问的引用或别名；成功返回的新指针接管原分配，失败时
///   原指针仍然有效且所有权不变。
///
/// # Errors
///
/// - 解析不到 `realloc` 导出时返回 [`ErrType::Other`]；
/// - 分配失败时返回 [`ErrType::SysCallRet`]（libc 设置的 errno），errno 为 0 时
///   返回带静态上下文的 [`ErrType::Other`]。
#[poly]
pub unsafe fn realloc(ptr: *mut c_void, size: usize) -> SysResult<*mut c_void> {
    // SAFETY: 解析到的符号为 libc `realloc`，ABI 签名为
    // `void *realloc(void *, size_t)`。
    let function =
        unsafe { resolve_now::<ReallocFn>(c"realloc") }.ok_or_else(|| resolve_error("realloc"))?;
    // SAFETY: `function` 为 libc `realloc` 的真实函数指针；`ptr` 的有效性由调用方
    // 按本函数安全说明保证，`size` 按值传递。
    let new_ptr = unsafe { function(ptr, size) };
    if new_ptr.is_null() {
        return Err(allocation_error("realloc failed"));
    }
    Ok(new_ptr)
}

/// 按指定对齐分配内存（`posix_memalign`）。
///
/// `alignment` 必须为 2 的幂且是 `size_of::<*mut c_void>()` 的倍数；`posix_memalign`
/// 通过返回值直接报告错误码（成功为 0），不会设置 errno。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// 成功返回的指针必须由兼容的 libc 堆释放函数（如 [`free`]）释放；调用方必须保证
/// 传入参数满足 `posix_memalign` 的对齐前提。
///
/// # Errors
///
/// - 解析不到 `posix_memalign` 导出时返回 [`ErrType::Other`]；
/// - `posix_memalign` 返回非零错误码时原样映射为 [`ErrType::SysCallRet`]
///   （常见为 `ENOMEM` / `EINVAL`）。
#[poly]
pub unsafe fn posix_memalign(alignment: usize, size: usize) -> SysResult<*mut c_void> {
    // SAFETY: 解析到的符号为 libc `posix_memalign`，ABI 签名为
    // `int posix_memalign(void **, size_t, size_t)`。
    let function = unsafe { resolve_now::<PosixMemalignFn>(c"posix_memalign") }
        .ok_or_else(|| resolve_error("posix_memalign"))?;
    let mut out: *mut c_void = core::ptr::null_mut();
    // SAFETY: `function` 为 libc `posix_memalign` 的真实函数指针；`out` 指向栈上
    // 有效可写的指针槽位，对齐与大小参数由调用方按安全说明保证。
    let code = unsafe { function(&mut out, alignment, size) };
    if code != 0 {
        return Err(Error::new(MODULE, ErrType::SysCallRet(code as isize)));
    }
    if out.is_null() {
        return Err(allocation_error("posix_memalign failed"));
    }
    Ok(out)
}

/// 释放此前由 libc 堆函数分配的内存（`free`）。
///
/// `ptr` 为空指针时按 C 语义不执行任何释放。函数返回错误只可能来自符号解析失败。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-heap"` 特性。
///
/// # Safety
///
/// `ptr` 必须为空指针，或来自本模块的 [`malloc`] / [`calloc`] / [`realloc`] /
/// [`posix_memalign`] 且尚未释放；释放后该指针立即失效，不得重复释放或继续访问。
///
/// # Errors
///
/// - 解析不到 `free` 导出时返回 [`ErrType::Other`]。
#[poly]
pub unsafe fn free(ptr: *mut c_void) -> SysResult {
    // SAFETY: 解析到的符号为 libc `free`，ABI 签名为 `void free(void *)`。
    let function =
        unsafe { resolve_now::<FreeFn>(c"free") }.ok_or_else(|| resolve_error("free"))?;
    // SAFETY: `function` 为 libc `free` 的真实函数指针；`ptr` 的合法性由调用方按
    // 本函数安全说明保证。
    unsafe { function(ptr) };
    Ok(())
}
