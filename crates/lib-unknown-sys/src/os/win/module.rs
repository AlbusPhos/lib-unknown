// SPDX-License-Identifier: MPL-2.0

//! Windows 动态库加载与按模块导出解析。
//!
//! 所有 Win32 入口都经 [`crate::resolve`] 零导入解析（`resolve_now` 自带无锁读
//! LRU 缓存），不依赖 IAT 导入表或 `unsafe extern "system"` 声明。
//!
//! 需要启用 `"sys-win"` 特性。

use super::SysResult;
use super::abi::{
    FreeLibraryFn, GetModuleHandleWFn, GetProcAddressFn, GetSystemDirectoryWFn, LoadLibraryExWFn,
    LoadLibraryWFn,
};
use super::handle::{self, Handle};
use super::path::WideStr;
use core::ffi::{CStr, c_void};
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::win::module");

/// `LoadLibraryExW` 的搜索标志：只在 `System32` 目录中搜索（`LOAD_LIBRARY_SEARCH_SYSTEM32`）。
///
/// 该常量等价于 `0x0000_0800`。
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// 按路径加载动态链接库（`LoadLibraryW`）。
///
/// `path` 为 NUL 结尾 UTF-16 路径；相对路径 / 裸文件名的搜索规则与 Win32 一致
/// （受当前搜索顺序与安全目录设置影响）。成功后模块引用计数加一，不再使用时应
/// 调用 [`free_library`] 释放这一份引用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `LoadLibraryW` 导出时返回 [`ErrType::Other`]；
/// - 路径不存在、文件不是合法模块或依赖缺失时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn load_library_w(path: &WideStr) -> SysResult<Handle> {
    let load_library = handle::symbol::<LoadLibraryWFn>(c"LoadLibraryW")?;
    // SAFETY: `path` 是 NUL 结尾 UTF-16 字符串，调用期间有效；返回模块句柄或空值。
    let raw = unsafe { load_library(path.as_slice().as_ptr()) };
    let module = Handle::from_raw(raw);
    if module.is_null() {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "LoadLibraryW failed"),
            Err(err) => err,
        });
    }
    Ok(module)
}

/// 按路径与搜索标志加载动态链接库（`LoadLibraryExW`）。
///
/// `path` 为 NUL 结尾 UTF-16 路径；`flags` 常用 [`LOAD_LIBRARY_SEARCH_SYSTEM32`]。
/// `flags` 为 0 时采用与 [`load_library_w`] 相同的默认搜索与依赖加载规则。
/// 成功后模块引用计数加一，不再使用时应调用 [`free_library`] 释放这一份引用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `LoadLibraryExW` 导出时返回 [`ErrType::Other`]；
/// - 路径不存在、标志非法、文件不是合法模块或依赖缺失时返回
///   [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn load_library_ex_w(path: &WideStr, flags: u32) -> SysResult<Handle> {
    let load_library_ex = handle::symbol::<LoadLibraryExWFn>(c"LoadLibraryExW")?;
    // SAFETY: `path` 是 NUL 结尾 UTF-16 字符串，调用期间有效；`file` 为空表示
    // 从磁盘文件加载；返回模块句柄或空值。
    let raw = unsafe { load_library_ex(path.as_slice().as_ptr(), core::ptr::null_mut(), flags) };
    let module = Handle::from_raw(raw);
    if module.is_null() {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "LoadLibraryExW failed"),
            Err(err) => err,
        });
    }
    Ok(module)
}

/// 获取已加载模块的句柄（`GetModuleHandleW`）。
///
/// `name` 为 NUL 结尾 UTF-16 模块名（不区分大小写）；只查找当前进程已加载的
/// 模块，不会加载新模块。返回的句柄不增加模块引用计数，不得传给
/// [`free_library`]。
///
/// 模块未加载或解析不到 `GetModuleHandleW` 导出时返回 `None`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_module_handle_w(name: &WideStr) -> Option<Handle> {
    let get_module_handle = handle::symbol::<GetModuleHandleWFn>(c"GetModuleHandleW").ok()?;
    // SAFETY: `name` 是 NUL 结尾 UTF-16 字符串，调用期间有效；返回模块句柄或空值。
    let raw = unsafe { get_module_handle(name.as_slice().as_ptr()) };
    if raw.is_null() {
        None
    } else {
        Some(Handle::from_raw(raw))
    }
}

/// 从模块中解析导出符号地址（`GetProcAddress`）。
///
/// `symbol` 为 NUL 结尾 C 字符串（ANSI 导出名；按序号解析的 `LOWORD` 形式需
/// 直接使用原始 Win32 API）。返回的函数地址仅保证在模块卸载前有效；调用方
/// 负责按真实签名使用该地址，并保证调用期间模块仍处于加载状态。
///
/// 符号不存在、模块句柄无效或解析不到 `GetProcAddress` 导出时返回 `None`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_proc_address(module: Handle, symbol: &CStr) -> Option<*const c_void> {
    let get_proc_address = handle::symbol::<GetProcAddressFn>(c"GetProcAddress").ok()?;
    // SAFETY: `module` 按值传给 Win32，由系统校验句柄有效性；`symbol` 为 NUL 结尾
    // C 字符串，调用期间有效；返回函数地址或空值。
    let raw = unsafe { get_proc_address(module.as_raw(), symbol.as_ptr().cast::<u8>()) };
    if raw.is_null() {
        None
    } else {
        Some(raw as *const c_void)
    }
}

/// 减少模块引用计数（`FreeLibrary`），计数归零时卸载模块。
///
/// 只能对 [`load_library_w`] / [`load_library_ex_w`] 返回的句柄调用，且调用方
/// 必须保证该模块及其代码/数据已不再被任何线程或已解析的函数指针使用，也不得
/// 重复释放同一份引用。不得对 [`get_module_handle_w`] 返回的句柄调用（它不增加
/// 引用计数，释放可能提前卸载仍在使用的模块）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `FreeLibrary` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn free_library(module: Handle) -> SysResult<()> {
    let free_library = handle::symbol::<FreeLibraryFn>(c"FreeLibrary")?;
    // SAFETY: `module` 按值传给 Win32，由系统校验句柄有效性；调用方保证该引用
    // 已不再使用且仅释放一次。
    let ok = unsafe { free_library(module.as_raw()) };
    if ok == 0 {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "FreeLibrary failed"),
            Err(err) => err,
        });
    }
    Ok(())
}

/// 获取 Windows 系统目录路径（`GetSystemDirectoryW`，通常为
/// `C:\Windows\System32`）。
///
/// 成功时把 NUL 结尾的 UTF-16 路径写入 `buf`，返回不含结尾 NUL 的单元数；
/// 路径长度小于 `buf.len()` 时 `buf[返回值]` 为 NUL。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `GetSystemDirectoryW` 导出时返回 [`ErrType::Other`]；
/// - `buf` 容量不足时返回 [`ErrType::BufferTooSmall`]，`required` 为包含结尾
///   NUL 的所需单元数；
/// - 系统调用失败时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn get_system_directory_w(buf: &mut [u16]) -> SysResult<usize> {
    let get_system_directory = handle::symbol::<GetSystemDirectoryWFn>(c"GetSystemDirectoryW")?;
    let capacity = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: `buf` 在调用期间有效且可写，容量按 `u16` 单元如实传递（不超过
    // `buf.len()`）；API 最多写入 `capacity` 个单元并在成功时写入结尾 NUL。
    let returned = unsafe { get_system_directory(buf.as_mut_ptr(), capacity) } as usize;
    if returned == 0 {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "GetSystemDirectoryW failed"),
            Err(err) => err,
        });
    }
    if returned >= buf.len() {
        return Err(Error::new_with_static_context(
            MODULE,
            ErrType::BufferTooSmall {
                required: returned,
                available: buf.len(),
            },
            "GetSystemDirectoryW buffer too small",
        ));
    }
    Ok(returned)
}
