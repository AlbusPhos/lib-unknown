// SPDX-License-Identifier: MPL-2.0

//! Unix 系统封装：裸系统调用高层封装。
//!
//! **高层系统调用（`syscall`）**：在 Linux / Android / macOS 受支持架构上提供带
//! `errno` 映射的 `sys_*` 封装，并重导出 [`crate::syscall`] 的调用号与标志位常量。
//!
//! Linux / Android 的零导入 ELF 解析（`/proc/self/auxv` + `DT_DEBUG` + `.dynsym`）
//! 与 macOS 的 Mach-O 解析（`TASK_DYLD_INFO` / shared cache + Export Trie）均从
//! crate 根 `resolve` 导出，不经本模块公开；两者都始终优先系统库，并共用 32
//! 槽位 LRU 缓存。
//!
//! 需要启用 `"sys-unix"` 特性。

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
    )
))]
mod resolve;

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
    )
))]
pub(crate) use resolve::{resolve, resolve_now};

// `sys-unix` 与 errors 的绑定由 `unix::syscall` 使用；显式引用可避免 Cargo 在
// 仅启用部分特性（或目标不受支持）时报告未使用依赖。
use lib_unknown_errors as _;

/// Unix 裸调用的高层封装：统一错误（`SysResult` / [`ErrType`](lib_unknown_errors::ErrType)）
/// 与常用调用封装（`sys_*`）。
///
/// 本模块在 crate 根 [`crate::syscall`] 的裸汇编接口之上补齐 errno 映射；需要
/// 直接控制寄存器或自定义调用号时请使用 [`crate::syscall`]。
///
/// 仅在受 [`crate::syscall`] 支持的目标上存在，无需额外 feature。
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
    )
))]
pub mod syscall;
