// SPDX-License-Identifier: MPL-2.0

//! Unix 动态库加载与按模块导出解析。
//!
//! 全部入口通过 [`crate::resolve::resolve_now`] 零导入解析 libc / libSystem 的
//! `dlopen` / `dlsym` / `dlclose` / `dlerror`，不依赖 `unsafe extern "C"` 链接符号
//! 或自动加载未加载的库。
//!
//! 与 [`crate::resolve`] 的进程级符号查找不同，本模块支持显式指定库路径并持有
//! 不透明加载句柄 [`DlHandle`]，适合加载非系统目录或需要模块作用域解析的场景。
//!
//! 需要启用 `"sys-unix"` 特性。

use super::SysResult;
use super::abi::{DlcloseFn, DlopenFn, DlsymFn};
use crate::resolve::resolve_now;
use core::ffi::{CStr, c_char, c_int, c_void};
use lib_unknown_errors::{ErrType, Error};

pub use super::abi::{RTLD_GLOBAL, RTLD_LAZY, RTLD_LOCAL, RTLD_NODELETE, RTLD_NOLOAD, RTLD_NOW};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::unix::module");

/// `dlerror` 的函数指针类型。
type DlerrorFn = unsafe extern "C" fn() -> *const c_char;

/// 动态加载库的不透明句柄（`dlopen` 返回值）。
///
/// 与 C 的 `void *` 加载句柄二进制兼容（`repr(transparent)`），但不在 Rust 侧
/// 解引用；仅在对应的 [`dlclose`] 调用前有效。
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DlHandle(*mut c_void);

impl DlHandle {
    /// 由原始 `dlopen` 句柄指针构造。
    ///
    /// 只是包装指针，不解引用；调用方必须保证该指针来自 `dlopen` 且仍处于打开状态。
    #[must_use]
    pub const fn from_raw(raw: *mut c_void) -> Self {
        Self(raw)
    }

    /// 返回原始 `dlopen` 句柄指针。
    #[must_use]
    pub const fn as_raw(self) -> *mut c_void {
        self.0
    }

    /// 是否为空句柄指针。
    #[must_use]
    pub const fn is_null(self) -> bool {
        self.0.is_null()
    }
}

// SAFETY: `dlopen` 返回的加载句柄是进程级不透明标识，本身不指向 Rust 内存；
// POSIX 动态加载器接口允许同一句柄跨线程传递，具体模块代码的并发使用由调用方
// 按 libc 约定同步。
unsafe impl Send for DlHandle {}
// SAFETY: 同上。
unsafe impl Sync for DlHandle {}

/// 解析共享库导出并转成函数指针；缺失时返回 [`ErrType::Other`]。
fn loader_symbol<T: Sized + Copy>(name: &CStr) -> SysResult<T> {
    // SAFETY: 本函数只在模块内以固定的动态加载器函数指针类型实例化，`T` 与
    // 目标导出真实签名一致；`resolve_now` 仅查找已加载模块，不触发新库加载。
    unsafe { resolve_now::<T>(name) }.ok_or_else(|| resolve_error(name))
}

#[cold]
fn resolve_error(name: &CStr) -> Error {
    let name = core::str::from_utf8(name.to_bytes()).unwrap_or("?");
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve dynamic loader export `{name}`"
    ))
}

#[cold]
fn loader_failure(operation: &'static str) -> Error {
    let message = match loader_symbol::<DlerrorFn>(c"dlerror") {
        Ok(dlerror) => {
            // SAFETY: `dlerror` 无参数，返回线程局部的 NUL 结尾错误字符串或空指针；
            // 在下一次调用动态加载器函数前有效，这里立即读取并在本函数内格式化。
            let pointer = unsafe { dlerror() };
            if pointer.is_null() {
                "unknown dynamic loader error"
            } else {
                // SAFETY: 非空返回值指向 NUL 结尾字符串，生命周期覆盖本次格式化。
                let text = unsafe { CStr::from_ptr(pointer) };
                text.to_str().unwrap_or("<non-UTF-8 dynamic loader error>")
            }
        }
        Err(_) => "dlerror unavailable",
    };
    Error::new(MODULE, ErrType::Other)
        .with_fmt_context(core::format_args!("{operation} failed: {message}"))
}

/// 加载共享库并返回不透明句柄（`dlopen`）。
///
/// `path` 为 `Some(path)` 时按该路径/库名加载；`None` 等价于 C 的 `NULL`，返回
/// 当前主程序（全局符号作用域）的句柄，可用于 [`dlsym`] 查找主程序/依赖库中的
/// 符号。`flags` 可组合 `RTLD_NOW` 或 `RTLD_LAZY`，以及 `RTLD_LOCAL` /
/// `RTLD_GLOBAL`、可选 `RTLD_NODELETE` / `RTLD_NOLOAD`（本模块重新导出了这些
/// 常量）。
///
/// 加载会执行目标库的初始化函数（`.init_array` / `__attribute__((constructor))`），
/// 并可能向进程全局符号作用域注入符号（`RTLD_GLOBAL`）。成功后引用计数加一，
/// 不再使用时应调用 [`dlclose`] 释放该引用；若加载失败则返回携带 `dlerror`
/// 文本的 [`ErrType::Other`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - 解析不到 `dlopen` 导出时返回 [`ErrType::Other`]；
/// - 路径不存在、库格式错误、依赖缺失或标志非法时返回 [`ErrType::Other`]
///   （上下文包含 `dlerror` 描述）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::module::{RTLD_LOCAL, RTLD_NOW, dlopen};
///
/// let handle = dlopen(None, RTLD_NOW | RTLD_LOCAL).expect("main program handle");
/// let _ = handle;
/// ```
#[poly]
pub fn dlopen(path: Option<&CStr>, flags: c_int) -> SysResult<DlHandle> {
    let function = loader_symbol::<DlopenFn>(c"dlopen")?;
    let path_ptr = path.map_or(core::ptr::null(), |path| path.as_ptr());
    // SAFETY: `path_ptr` 若为空表示 `NULL`，否则来自有效的 NUL 结尾 `CStr`；
    // 返回加载句柄或空指针。
    let raw = unsafe { function(path_ptr, flags) };
    if raw.is_null() {
        return Err(loader_failure("dlopen"));
    }
    Ok(DlHandle::from_raw(raw))
}

/// 从已加载模块 `handle` 中解析符号地址（`dlsym`）。
///
/// 返回的地址仅在对应模块未卸载前有效。调用方必须按目标符号的真实 ABI 签名
/// 转换并调用该地址；符号不存在、无法解析或解析不到 `dlsym` 导出时返回 `None`
/// （`dlsym` 返回空指针可能表示符号缺失，也可能表示符号地址本身为空；本封装
/// 统一折叠为 `None`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// 返回值是未经类型校验的原始符号地址，转换为函数指针并调用前必须确认其
/// 真实签名、调用约定与生命周期；在调用方使用该地址期间，所属模块必须保持
/// 加载状态（不得调用 [`dlclose`]）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::module::{RTLD_NOW, dlopen, dlsym};
///
/// let handle = dlopen(None, RTLD_NOW).expect("main program handle");
/// if let Some(ptr) = dlsym(handle, c"getpid") {
///     // SAFETY: 示例只演示解析；实际调用前须按函数真实签名转换指针。
///     let _ = ptr;
/// }
/// ```
pub fn dlsym(handle: DlHandle, symbol: &CStr) -> Option<*mut c_void> {
    let function = loader_symbol::<DlsymFn>(c"dlsym").ok()?;
    // SAFETY: `handle` 按值传给动态加载器，由加载器校验其有效性；`symbol` 为
    // NUL 结尾 C 字符串，调用期间有效；返回符号地址或空值。
    let raw = unsafe { function(handle.as_raw(), symbol.as_ptr()) };
    if raw.is_null() { None } else { Some(raw) }
}

/// 减少动态库引用计数（`dlclose`），计数归零时执行析构函数并卸载模块。
///
/// 只能对 [`dlopen`] 返回的 [`DlHandle`] 调用，且调用方必须保证该模块的代码、
/// 数据与所有已解析符号地址均已不再被任何线程、函数指针、静态引用或缓存使用；
/// 不得重复关闭同一份引用，也不得关闭通过其他途径（如 `resolve` 自动加载或
/// 系统启动时已映射）持有的库。模块卸载不会自动清理 `resolve` 缓存，因此禁止
/// 卸载任何可能已为 `resolve` 提供过符号的库。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - 解析不到 `dlclose` 导出时返回 [`ErrType::Other`]；
/// - 动态加载器拒绝关闭句柄时返回 [`ErrType::Other`]（上下文包含 `dlerror` 描述）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::module::{RTLD_LOCAL, RTLD_NOW, dlclose, dlopen};
///
/// let handle = dlopen(Some(c"/usr/lib/libm.so.6"), RTLD_NOW | RTLD_LOCAL).unwrap();
/// // SAFETY: 示例仅演示句柄生命周期；实际调用必须确认没有残留指针/线程引用。
/// dlclose(handle).unwrap();
/// ```
#[poly]
pub fn dlclose(handle: DlHandle) -> SysResult {
    let function = loader_symbol::<DlcloseFn>(c"dlclose")?;
    // SAFETY: `handle` 来自成功 `dlopen`，调用方保证对应的引用与使用均已结束。
    let result = unsafe { function(handle.as_raw()) };
    if result != 0 {
        return Err(loader_failure("dlclose"));
    }
    Ok(())
}
