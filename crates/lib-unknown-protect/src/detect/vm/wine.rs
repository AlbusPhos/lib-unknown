// SPDX-License-Identifier: MPL-2.0

//! Wine 兼容层专项探针。
//!
//! Wine 的 `ntdll.dll` 与 `kernel32.dll` 导出若干非 Windows 标准接口
//! （`wine_get_version`、`wine_get_build_id`、`wine_get_host_version`、
//! `wine_get_unix_file_name`、`wine_get_dos_file_name`）。本模块通过
//! `lib_unknown_sys::resolve::resolve_now` 仅在当前进程已加载模块中解析这些
//! 导出地址，不调用函数、不触发自动加载。

use core::ffi::c_char;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve_now;

/// `wine_get_version` / `wine_get_build_id` 的 C ABI 类型（仅用于解析地址）。
type WineStringFn = unsafe extern "C" fn() -> *const c_char;
/// `wine_get_host_version` 的 C ABI 类型（仅用于解析地址）。
type WineHostVersionFn = unsafe extern "C" fn(*mut *const c_char, *mut *const c_char);
/// `kernel32!wine_get_unix_file_name` 的 Win32 ABI 类型（仅用于解析地址）。
type WineGetUnixFileNameFn = unsafe extern "system" fn(*const u16) -> *mut c_char;
/// `kernel32!wine_get_dos_file_name` 的 Win32 ABI 类型（仅用于解析地址）。
type WineGetDosFileNameFn = unsafe extern "system" fn(*const c_char) -> *mut u16;

/// 在已加载模块中解析指定 Wine 特有导出是否存在。
#[poly]
fn symbol_resolved<T: Copy>(name: &[u8]) -> bool {
    let Some(name) = crate::detect::winapi::hidden_cstr(name) else {
        return false;
    };
    // SAFETY: 仅解析导出地址并判断是否非空，不调用返回的函数指针；
    // `T` 为对应导出的函数指针类型。
    unsafe { resolve_now::<T>(name) }.is_some()
}

/// 检测当前进程是否暴露任一 Wine 特有导出符号。
#[poly]
fn wine_exports_present() -> bool {
    symbol_resolved::<WineStringFn>(&hide_bytes!(b"wine_get_version\0"))
        || symbol_resolved::<WineStringFn>(&hide_bytes!(b"wine_get_build_id\0"))
        || symbol_resolved::<WineHostVersionFn>(&hide_bytes!(b"wine_get_host_version\0"))
        || symbol_resolved::<WineGetUnixFileNameFn>(&hide_bytes!(b"wine_get_unix_file_name\0"))
        || symbol_resolved::<WineGetDosFileNameFn>(&hide_bytes!(b"wine_get_dos_file_name\0"))
}

/// 检查当前 Windows 进程是否运行在 Wine 兼容层下。
///
/// 返回 `Some(token)`：任一 Wine 特有导出可被 `resolve_now` 解析时令牌校验为
/// `false`（风险）；全部未解析到时为 `true`（通过）。仅查询已加载模块，不
/// 自动加载 DLL，也不调用解析到的函数；当前实现始终返回 `Some` 令牌。
#[poly]
pub(super) fn wine_signature() -> Option<u64> {
    Some(crate::step_token(
        !wine_exports_present(),
        crate::scores::VM_WINE_SIGNATURE,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_token_is_well_formed() {
        let token = wine_signature().expect("wine_signature always returns a token");
        assert!(lib_unknown_opaque::verify(token).is_ok());
    }
}
