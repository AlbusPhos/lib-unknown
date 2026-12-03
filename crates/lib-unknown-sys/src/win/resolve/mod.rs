// SPDX-License-Identifier: MPL-2.0

//! Windows 零导入动态符号解析。
//!
//! 完全通过内联汇编读取当前线程 TEB → PEB → `PEB_LDR_DATA`，直接解析已加载
//! 模块的 PE 导出表（`IMAGE_EXPORT_DIRECTORY`），不依赖任何 `unsafe extern "system"`
//! 或 IAT 导入表（无 `GetModuleHandleA` / `LoadLibraryA` / `GetProcAddress`）。
//!
//! 当前阶段仅解析进程内**已加载**模块（含已加载模块之间的名称与序号导出转发），
//! 不触发新 DLL 的加载，并经内部 32 槽位 LRU 缓存加速重复查询。

use lib_unknown_polymorphism::poly;

use crate::utils::{addr_to_symbol, is_ptr_sized};
use core::ffi::CStr;

mod apiset;
mod pe;
mod peb;

/// 在当前进程所有已加载 DLL 中查找导出符号，无需指定模块名。
///
/// 按 `InMemoryOrderModuleList` 顺序遍历已加载模块（通常主模块、`ntdll.dll`、
/// `kernel32.dll` 位于最前），并自动解析已加载模块之间的导出转发（含名称、`#序号`
/// 以及基于 `PEB.ApiSetMap` v6 的 `api-ms-*` / `ext-ms-*` 虚拟契约重定向）。
///
/// 内部带有 32 槽位无锁读 LRU 缓存，重复解析同一符号时直接命中缓存。
///
/// # Feature flags
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::resolve;
///
/// let f: Option<unsafe extern "system" fn() -> u32> =
///     unsafe { resolve(c"GetTickCount") };
/// let _ = f;
/// ```
///
/// # Safety
///
/// `T` 必须与该导出符号的真实 ABI/签名一致。若签名不匹配，调用返回的函数
/// 指针会导致未定义行为。
#[poly(inline = 0.2, cold = 0.15)]
pub unsafe fn resolve<T: Sized + Copy>(name: impl AsRef<CStr>) -> Option<T> {
    if !is_ptr_sized::<T>() {
        return None;
    }
    let want = name.as_ref().to_bytes();
    let addr = crate::cache::get_or_insert(want, || {
        peb::ModuleIter::new().find_map(|entry| pe::lookup_export(&entry, want))
    })?;
    // SAFETY: 上方已检查尺寸，非零地址的 ABI 正确性由调用方保证。
    unsafe { addr_to_symbol(addr) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::{CStr, c_void};

    /// 验证 `resolve` 接受任意 `AsRef<CStr>`，而非仅 `&CStr`。
    struct Wrapper(&'static CStr);

    impl AsRef<CStr> for Wrapper {
        fn as_ref(&self) -> &CStr {
            self.0
        }
    }

    #[test]
    fn resolve_rejects_size_mismatch() {
        // SAFETY: 仅验证尺寸不匹配分支，不调用任何指针。
        let f: Option<u128> = unsafe { resolve(Wrapper(c"GetTickCount")) };
        assert!(f.is_none());
    }

    #[test]
    fn resolves_and_calls_win32_symbol_via_peb() {
        // SAFETY: `GetCurrentProcessId` 签名为 `DWORD (*)(void)`，与 `u32` 一致。
        let first: Option<unsafe extern "system" fn() -> u32> =
            unsafe { resolve(c"GetCurrentProcessId") };
        // SAFETY: 二次调用验证缓存命中与 `AsRef<CStr>` 兼容。
        let second: Option<unsafe extern "system" fn() -> u32> =
            unsafe { resolve(Wrapper(c"GetCurrentProcessId")) };

        let f1 = first.expect("GetCurrentProcessId should be resolved from kernel32/kernelbase");
        let f2 = second.expect("cached GetCurrentProcessId should be returned");
        assert_eq!(f1 as usize, f2 as usize);

        // SAFETY: 函数指针签名已验证，返回当前进程 PID (> 0)。
        let pid = unsafe { f1() };
        assert!(pid > 0);
    }

    #[test]
    fn resolves_forwarded_export_in_loaded_modules() {
        // `RtlGetVersion` 在 `ntdll.dll` 导出；`InitializeSListHead` 在 `kernel32.dll` 常转发到 `ntdll.RtlInitializeSListHead`。
        // SAFETY: 仅比较地址非空，不调用。
        let rtl: Option<*mut c_void> = unsafe { resolve(c"RtlGetVersion") };
        assert!(rtl.is_some());

        // SAFETY: 同上。
        let fwd: Option<*mut c_void> = unsafe { resolve(c"InitializeSListHead") };
        assert!(fwd.is_some());
    }

    #[test]
    fn rejects_missing_symbol() {
        // SAFETY: 仅验证不存在的符号返回 None。
        let missing: Option<*mut c_void> =
            unsafe { resolve(c"LibUnknownDefinitelyMissingWinSymbolXyz") };
        assert!(missing.is_none());
    }
}
