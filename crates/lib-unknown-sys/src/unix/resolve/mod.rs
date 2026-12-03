// SPDX-License-Identifier: MPL-2.0

//! 零导入动态符号解析（Linux / Android）。
//!
//! 本模块完全不依赖 `unsafe extern "C"`、链接器符号或 `libc`：
//! 1. 通过内置裸系统调用读取 `/proc/self/auxv` 取得 `AT_PHDR` / `AT_PHENT` / `AT_PHNUM`；
//! 2. 定位主程序 `PT_DYNAMIC` → `DT_DEBUG` → `r_debug.r_map` 遍历进程内已加载镜像；
//! 3. 直接解析 `.dynsym` 与 GNU / SysV 哈希表定位符号地址，并经内部 32 槽位 LRU 缓存加速。
//!
//! 全局 [`resolve`] 始终按「系统库优先（Trusted）」策略查找：优先在动态加载器与
//! C 运行库（`libc`、`ld.so`、`linker`）中命中，未找到再回退其余已加载镜像，从而
//! 规避 `LD_PRELOAD` 同名符号顶替。
//!
//! 当前阶段仅解析进程内**已加载**镜像的导出符号，不触发新共享库的动态加载。
//! macOS 暂未实现 Mach-O 自举解析，本模块在非 Linux/Android Unix 目标上不编译。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use crate::utils::{addr_to_symbol, is_ptr_sized};
use core::ffi::CStr;

mod elf;
mod hash;
mod image;
mod lookup;

/// 判断镜像是否属于动态加载器或 C 运行库。
#[poly(inline = 0.3)]
fn is_system_library(image: &image::Image) -> bool {
    let Some(path) = image.path() else {
        return false;
    };
    let path = path.to_bytes();
    let base = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
    // `libc.so.6`、`ld-musl-x86_64.so.1`、`ld-linux-x86-64.so.2`、`linker64` 等。
    base.starts_with(b"libc.")
        || base.starts_with(b"libc-")
        || base.starts_with(b"ld-musl-")
        || base.starts_with(b"ld-linux")
        || base == b"linker"
        || base == b"linker64"
}

/// 在当前进程已加载模块中查找导出符号（系统库优先，无需指定库名）。
///
/// 查找顺序始终采用受信任优先（Trusted）策略：先在动态加载器与 C 运行库
///（`libc`、`ld.so`、`linker`）中查找，未命中再回退到其余已加载镜像，以避免被
/// `LD_PRELOAD` 同名符号顶替。该策略只影响同名符号的命中顺序，不对镜像内容做
/// 完整性校验。
///
/// 内部带有 32 槽位无锁读 LRU 缓存，重复解析同一符号时直接命中缓存。
///
/// # Feature flags
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::resolve;
///
/// let getpid = unsafe { resolve::<unsafe extern "C" fn() -> i32>(c"getpid") };
/// let _ = getpid;
/// ```
///
/// # Safety
///
/// `T` 必须与该符号真实 ABI/签名一致；若签名不匹配，调用返回的函数指针会导致
/// 未定义行为。
#[poly(inline = 0.2, cold = 0.15)]
pub unsafe fn resolve<T: Sized + Copy>(name: impl AsRef<CStr>) -> Option<T> {
    if !is_ptr_sized::<T>() {
        return None;
    }
    let want = name.as_ref().to_bytes();
    let addr = crate::cache::get_or_insert(want, || {
        // 仅读取一次 `/proc/self/auxv`，复用迭代器视图执行两轮查找。
        let images = image::images();
        images
            .filter(is_system_library)
            .find_map(|image| image.lookup(want))
            .or_else(|| {
                images
                    .filter(|image| !is_system_library(image))
                    .find_map(|image| image.lookup(want))
            })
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
        // 大小不匹配时应直接返回 None，避免发出任何解析请求。
        // SAFETY: 仅验证错误分支（大小不符直接返 None），不调用解析出的指针。
        let f: Option<u128> = unsafe { super::resolve(Wrapper(c"getpid")) };
        assert!(f.is_none());
    }

    #[test]
    fn resolves_loaded_symbol_and_hits_cache() {
        // 仅在动态链接进程（存在 `PT_DYNAMIC` / `DT_DEBUG`）下验证动态符号解析；
        // 静态链接产物（如默认 `x86_64-unknown-linux-musl`）无动态加载器与 `.dynsym`。
        if super::image::images().next().is_none() {
            return;
        }
        // SAFETY: 仅比较两次解析返回的地址是否一致，不在测试中调用。
        let first: Option<*mut c_void> = unsafe { resolve(c"getpid") };
        // SAFETY: 同上（二次调用走缓存）。
        let second: Option<*mut c_void> = unsafe { resolve(Wrapper(c"getpid")) };
        assert!(first.is_some());
        assert_eq!(first, second);
    }

    #[test]
    fn rejects_missing_symbol() {
        // SAFETY: 仅确认不存在的符号返回 None，不调用任何指针。
        let missing: Option<*mut c_void> =
            unsafe { resolve(c"lib_unknown_definitely_missing_symbol_xyz") };
        assert!(missing.is_none());
    }

    #[test]
    fn rejects_tls_symbol() {
        // `errno` 在 glibc 中是 TLS 符号，其值不是可调用地址，必须被拒绝。
        // SAFETY: 仅验证 TLS 过滤分支，不调用任何指针。
        let tls: Option<*mut c_void> = unsafe { resolve(c"errno") };
        assert!(tls.is_none());
    }
}
