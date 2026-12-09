// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

/// 各平台裸系统调用 `syscall0`–`syscall6` 封装；Linux / Android / macOS 下还提供
/// `constants`、`flags` 与 `ptrace_req` 纯数值常量。
///
/// 不受 feature 门控：在受支持目标上始终可用。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ),
))]
pub mod syscall;
/// 类 Unix 平台：裸系统调用高层封装（`unix::syscall`）。
///
/// Linux / Android 的零导入 ELF 解析与 macOS 的 Mach-O 解析均从 crate 根
/// `resolve` 导出，不经本模块公开。
#[cfg(all(unix, feature = "sys-unix"))]
pub mod unix;
/// Windows 系统封装。
///
/// 基于 PEB + PE 导出表的零导入解析从 crate 根 `resolve` 导出，不经本模块公开。
#[cfg(all(feature = "sys-win", windows))]
pub mod win;

/// 在当前进程已加载模块中查找导出符号（无需指定库名）。
///
/// - **Linux / Android**（`"sys-unix"`，且架构受 [`syscall`] 支持）：读取
///   `/proc/self/auxv`（优先 `openat`，失败回退 `open`）定位 `PT_DYNAMIC` →
///   `DT_DEBUG` → `r_debug.r_map`，解析 `.dynsym`；`r_version >= 2` 时还会
///   遍历 `r_debug_extended.r_next` 覆盖 `dlmopen` 命名空间。查找始终优先
///   动态加载器与 C 运行库，未命中再回退其余已加载镜像。可信镜像必须位于
///   系统库目录且路径不含 `..`，以降低 `LD_PRELOAD` 同名符号顶替风险。
/// - **macOS**（`"sys-unix"`，x86_64 / aarch64）：通过 Mach trap
///   `task_info(TASK_DYLD_INFO)` 取得 `dyld_all_image_infos` 并遍历 `infoArray`；
///   若 Mach IPC 不可用则回退 `shared_region_check_np` + dyld shared cache。
///   解析 Mach-O `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO_ONLY` 的 Export Trie，
///   支持 re-export 与 Stub/Resolver，拒绝 TLS 导出；查找始终优先
///   `/usr/lib/system/` 与 `libSystem.B.dylib`，以避免被 `DYLD_INSERT_LIBRARIES`
///   同名符号顶替。
/// - **Windows**（`"sys-win"`，x86 / x86_64 / aarch64）：遍历 PEB
///   `InMemoryOrderModuleList`，解析 PE 导出表，并跟随已加载模块之间的导出转发。
///   优先 `System32` / `SysWOW64` / `WinSxS` 中的系统模块，第三方目录中的同名
///   导出不会先于系统模块命中。
///
/// 该策略只影响同名符号的命中顺序，不对镜像内容做完整性校验。
///
/// Linux / Android 上，同名符号存在多个 ELF 符号版本时始终优先默认版本；
/// 只有整个进程的已加载镜像中都不存在默认版本时，才回退到首个非默认
/// （`VERSYM_HIDDEN`）版本。因此可解析 glibc 中只有 `@GLIBC_2.2.5` 等兼容
/// 版本的导出（如 `pthread_atfork`、`cfree`），同时不会误用
/// `memcpy@GLIBC_2.2.5` 之类的旧 ABI。macOS 与 Windows 没有 ELF 符号版本概念。
///
/// 内部带有无锁读 LRU 缓存（默认 48 槽位，可通过 `sys-cache-{48,64,96,128}`
/// 调整，同时启用多个时取最大值）；所有非零解析结果均会写入缓存。
///
/// 默认启用 `"sys-auto-open"`：未命中已加载模块时，只枚举**系统库目录**中
/// 未加载的共享库，先做只读文件映射与符号表/导出表预筛选，仅对确实导出目标
/// 名称的库执行 `dlopen` / `LoadLibraryW`；失败则 `dlclose` / `FreeLibrary`
/// 并继续，成功则保持加载以便返回指针长期有效。不会读取 `LD_LIBRARY_PATH`、
/// `PATH` 或工作目录。需要严格“只查已加载模块”的语义时请使用 [`resolve_now`]。
///
/// 自动加载仍会执行命中系统库的构造器，调用方应将其视为高风险能力。
///
/// # Feature flags
///
/// Linux / Android / macOS 需要 `"sys-unix"`；Windows 需要 `"sys-win"`。
/// `"sys-auto-open"` 控制自动加载，默认随 `default` 启用；关闭后 [`resolve`]
/// 直接转发 [`resolve_now`]。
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
/// 禁止手动卸载（`dlclose` / `FreeLibrary`）已从中解析出符号的动态链接库，否则缓存
/// 命中或已返回的函数指针会成为悬空指针。
/// 启用 `"sys-auto-open"`（默认）时，未命中还会执行命中系统库的构造器 /
/// `DllMain`，并改变进程内已加载模块集合。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        all(
            feature = "sys-unix",
            any(target_os = "linux", target_os = "android", target_os = "macos")
        ),
        all(feature = "sys-win", windows)
    )))
)]
pub unsafe fn resolve<T: Sized + Copy>(name: impl AsRef<core::ffi::CStr>) -> Option<T> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { unix::resolve(name) }
    }
    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { unix::resolve(name) }
    }
    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { win::resolve(name) }
    }
}

/// 仅在当前进程**已加载**模块中查找导出符号，不尝试 `dlopen` / `LoadLibraryW`。
///
/// 这是 [`resolve`] 的“不自动加载”版本：即使启用 `"sys-auto-open"`，本函数
/// 也绝不会打开新的共享库或 DLL。其平台发现、系统库优先、ELF 符号版本和缓存
/// 语义与 [`resolve`] 完全一致，只是不执行自动加载阶段。
///
/// # Feature flags
///
/// Linux / Android / macOS 需要 `"sys-unix"`；Windows 需要 `"sys-win"`。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::resolve_now;
///
/// let getpid = unsafe { resolve_now::<unsafe extern "C" fn() -> i32>(c"getpid") };
/// let _ = getpid;
/// ```
///
/// # Safety
///
/// `T` 必须与该符号真实 ABI/签名一致；若签名不匹配，调用返回的函数指针会导致
/// 未定义行为。禁止手动卸载（`dlclose` / `FreeLibrary`）已从中解析出符号的
/// 动态链接库，否则缓存命中或已返回的函数指针会成为悬空指针。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        all(
            feature = "sys-unix",
            any(target_os = "linux", target_os = "android", target_os = "macos")
        ),
        all(feature = "sys-win", windows)
    )))
)]
pub unsafe fn resolve_now<T: Sized + Copy>(name: impl AsRef<core::ffi::CStr>) -> Option<T> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { unix::resolve_now(name) }
    }
    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { unix::resolve_now(name) }
    }
    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    ))]
    {
        // SAFETY: 签名与平台实现一致，`T` 的 ABI 正确性由调用方保证。
        unsafe { win::resolve_now(name) }
    }
}

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
pub(crate) mod cache;
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
pub(crate) mod utils;

// 裸系统调用与动态解析均在支持的平台上使用 `#[poly]`，因此无条件植入
// `POLY_SEED` 环境依赖。
lib_unknown_polymorphism::poly_track_env!();
