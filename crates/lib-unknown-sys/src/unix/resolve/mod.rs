// SPDX-License-Identifier: MPL-2.0

//! 零导入动态符号解析（Linux / Android / macOS）。
//!
//! 本模块完全不依赖 `unsafe extern "C"`、链接器符号或 `libc`：
//! - **Linux / Android**：通过内置裸系统调用读取 `/proc/self/auxv` 取得
//!   `AT_PHDR` / `AT_PHENT` / `AT_PHNUM`，定位主程序 `PT_DYNAMIC` →
//!   `DT_DEBUG` → `r_debug.r_map`，解析 `.dynsym` 与 GNU / SysV 哈希表。
//! - **macOS**：通过 Mach trap `task_info(TASK_DYLD_INFO)` 取得
//!   `dyld_all_image_infos` 并遍历 `infoArray`；若 Mach IPC 不可用则回退
//!   `shared_region_check_np` + dyld shared cache。每个 Mach-O 镜像解析
//!   `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO_ONLY` 的 Export Trie。
//!
//! 全局 [`resolve`] 始终按「系统库优先（Trusted）」策略查找：Linux 上优先
//! 动态加载器与 C 运行库，macOS 上优先 `/usr/lib/system/` 与
//! `libSystem.B.dylib`，从而规避 `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` 同名
//! 符号顶替。
//!
//! Linux / Android 上，同名符号存在多个 ELF 符号版本时优先默认版本；仅当
//! 整个进程的已加载镜像中都不存在默认版本时，才回退到首个非默认
//! （`VERSYM_HIDDEN`）版本，用于 glibc 中只有 `@GLIBC_2.2.5` 等兼容版本的导出。
//!
//! 当前阶段仅解析进程内**已加载**镜像的导出符号，不触发新共享库的动态加载。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use crate::utils::{addr_to_symbol, is_ptr_sized};
use core::ffi::CStr;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod elf;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod hash;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod image;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod lookup;

#[cfg(target_os = "macos")]
mod macho;
#[cfg(target_os = "macos")]
mod macho_image;
#[cfg(target_os = "macos")]
mod trie;

/// ELF 符号版本的取舍策略。
#[derive(Clone, Copy, PartialEq, Eq)]
enum VersionPolicy {
    /// 只接受默认版本：跳过 `.gnu.version` 中带隐藏位的条目（第一轮全局扫描）。
    Default,
    /// 优先默认版本；仅当整条哈希冲突链都没有默认版本时回退到首个非默认版本
    /// （第二轮回退扫描）。
    Any,
}

/// 判断 ELF 镜像是否属于动态加载器或 C 运行库。
#[cfg(any(target_os = "linux", target_os = "android"))]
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

/// 判断 Mach-O 镜像是否属于受信任的系统库。
#[cfg(target_os = "macos")]
#[poly(inline = 0.3)]
fn is_system_library(image: &macho_image::RawImage) -> bool {
    image.is_system_library()
}

/// 在当前进程已加载模块中查找导出符号（系统库优先，无需指定库名）。
///
/// 查找顺序始终采用受信任优先（Trusted）策略：
/// - Linux / Android：先在动态加载器与 C 运行库（`libc`、`ld.so`、`linker`）中
///   查找，未命中再回退到其余已加载镜像；
/// - macOS：先在 `/usr/lib/system/`、`/usr/lib/libSystem.B.dylib`、dyld 中查找，
///   未命中再回退到主程序与第三方镜像。
///
/// 该策略只影响同名符号的命中顺序，不对镜像内容做完整性校验。
///
/// Linux / Android 上，同名符号存在多个 ELF 符号版本时始终优先默认版本；
/// 只有整个进程的已加载镜像中都不存在默认版本时，才回退到首个非默认
/// （`VERSYM_HIDDEN`）版本。因此可解析 glibc 中只有 `@GLIBC_2.2.5` 等兼容
/// 版本的导出（如 `pthread_atfork`、`cfree`），同时不会误用
/// `memcpy@GLIBC_2.2.5` 之类的旧 ABI；回退版本可能对应旧语义，调用方需自行
/// 确认签名。macOS 与 Windows 没有 ELF 符号版本概念。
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
/// use lib_unknown_sys::resolve;
///
/// let getpid = unsafe { resolve::<unsafe extern "C" fn() -> i32>(c"getpid") };
/// let _ = getpid;
/// ```
///
/// # Safety
///
/// `T` 必须与该符号真实 ABI/签名一致；若签名不匹配，调用返回的函数指针会导致
/// 未定义行为。回退到的非默认版本可能对应旧 ABI，调用方需自行确认其语义。
#[poly(inline = 0.2, cold = 0.15)]
pub unsafe fn resolve<T: Sized + Copy>(name: impl AsRef<CStr>) -> Option<T> {
    // SAFETY: `resolve_with` 与公开函数具有相同的签名与 ABI 契约。
    unsafe { resolve_with(name.as_ref()) }
}

/// 解析入口：先查符号缓存，未命中再按版本策略遍历镜像。
///
/// # Safety
///
/// `T` 必须与该符号真实 ABI/签名一致。
#[poly(inline = 0.2, cold = 0.2)]
unsafe fn resolve_with<T: Sized + Copy>(name: &CStr) -> Option<T> {
    if !is_ptr_sized::<T>() {
        return None;
    }
    let want = name.to_bytes();
    let addr = crate::cache::get_or_insert(want, || {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            lookup_linux(want)
        }
        #[cfg(target_os = "macos")]
        {
            lookup_macos(want)
        }
    })?;
    // SAFETY: 上方已检查尺寸，非零地址的 ABI 正确性由调用方保证。
    unsafe { addr_to_symbol(addr) }
}

/// 按系统库优先顺序遍历 Linux / Android 镜像。
///
/// 先以 [`VersionPolicy::Default`] 完整扫描一遍，确保任意镜像中的默认版本都优先
/// 于其它镜像的非默认版本；只有整个进程都不存在默认版本时，才以
/// [`VersionPolicy::Any`] 进行第二轮允许隐藏版本的回退查找。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly(inline = 0.2)]
fn lookup_linux(name: &[u8]) -> Option<usize> {
    // 仅读取一次 `/proc/self/auxv`，复用迭代器视图执行多轮查找。
    let images = image::images();
    let lookup = |policy| {
        images
            .filter(is_system_library)
            .find_map(|image| image.lookup(name, policy))
            .or_else(|| {
                images
                    .filter(|image| !is_system_library(image))
                    .find_map(|image| image.lookup(name, policy))
            })
    };
    lookup(VersionPolicy::Default).or_else(|| lookup(VersionPolicy::Any))
}

/// 按系统库优先顺序遍历 macOS 镜像。
#[cfg(target_os = "macos")]
#[poly(inline = 0.2)]
fn lookup_macos(name: &[u8]) -> Option<usize> {
    let images = macho_image::images()?;
    images
        .iter()
        .filter(is_system_library)
        .find_map(|raw| raw.image().and_then(|image| image.lookup(&images, name)))
        .or_else(|| {
            images
                .iter()
                .filter(|raw| !is_system_library(raw))
                .find_map(|raw| raw.image().and_then(|image| image.lookup(&images, name)))
        })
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
        let f: Option<u128> = unsafe { resolve(Wrapper(c"getpid")) };
        assert!(f.is_none());
    }

    #[test]
    fn resolves_loaded_symbol_and_hits_cache() {
        // 仅在动态链接进程（存在 `PT_DYNAMIC` / `DT_DEBUG`）下验证动态符号解析；
        // 静态链接产物（如默认 `x86_64-unknown-linux-musl`）无动态加载器与 `.dynsym`。
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if super::image::images().next().is_none() {
                return;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if super::macho_image::images().is_none() {
                return;
            }
        }
        // SAFETY: 仅比较两次解析返回的地址是否一致，不在测试中调用。
        let first: Option<*mut c_void> = unsafe { resolve(c"getpid") };
        // SAFETY: 同上（二次调用走缓存）。
        let second: Option<*mut c_void> = unsafe { resolve(Wrapper(c"getpid")) };
        assert!(first.is_some());
        assert_eq!(first, second);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_common_macos_system_symbols() {
        if super::macho_image::images().is_none() {
            return;
        }
        // 覆盖 kernel / malloc / pthread / dyld / libsystem_c 等不同系统库。
        for name in [c"getpid", c"malloc", c"pthread_self", c"dlopen", c"printf"] {
            // SAFETY: 仅比较地址是否非空，不调用解析出的指针。
            let symbol: Option<*mut c_void> = unsafe { resolve(name) };
            assert!(symbol.is_some(), "failed to resolve {name:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn accepts_macho_name_with_leading_underscore() {
        if super::macho_image::images().is_none() {
            return;
        }
        // SAFETY: 仅比较地址，不调用。
        let c_name: Option<*mut c_void> = unsafe { resolve(c"getpid") };
        // SAFETY: 同上。
        let macho_name: Option<*mut c_void> = unsafe { resolve(c"_getpid") };
        assert!(c_name.is_some());
        assert_eq!(c_name, macho_name);
    }

    #[test]
    fn rejects_missing_symbol() {
        // SAFETY: 仅确认不存在的符号返回 None，不调用任何指针。
        let missing: Option<*mut c_void> =
            unsafe { resolve(c"lib_unknown_definitely_missing_symbol_xyz") };
        assert!(missing.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn rejects_tls_symbol() {
        // `errno` 在 glibc 中是 TLS 符号，其值不是可调用地址，必须被拒绝。
        // macOS 没有名为 `errno` 的导出符号（errno 通过 `__error()` 获取），
        // 因此该用例只在 ELF 目标上运行；macOS 的 TLS 过滤由 `trie` 合成测试覆盖。
        // SAFETY: 仅验证 TLS 过滤分支，不调用任何指针。
        let tls: Option<*mut c_void> = unsafe { resolve(c"errno") };
        assert!(tls.is_none());
    }
}
