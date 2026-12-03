// SPDX-License-Identifier: MPL-2.0

//! Unix 系统封装：裸系统调用高层封装与零导入动态符号解析。
//!
//! - **高层系统调用（`syscall`）**：在 Linux / Android / macOS 受支持架构上提供带
//!   `errno` 映射的 `sys_*` 封装，并重导出 [`crate::syscall`] 的调用号与标志位常量。
//! - **零导入符号解析（`resolve`）**：
//!   在 Linux / Android 上通过 `/proc/self/auxv` + `DT_DEBUG` + ELF `.dynsym`
//!   在进程内已加载镜像中直接查找导出符号（始终优先系统库，内置 32 槽位 LRU 缓存），
//!   不依赖 `unsafe extern "C"`、`dlopen` / `dlsym` 或 `libc`。
//!
//! > **平台说明**：macOS 暂未实现 Mach-O 零导入自举解析，因此仅提供 `unix::syscall`，
//! > 不导出 `resolve`（下一大版本考虑补齐）。
//!
//! 需要启用 `"sys-unix"` 特性。

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod resolve;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
pub use resolve::resolve;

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
