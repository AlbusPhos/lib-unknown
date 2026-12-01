// SPDX-License-Identifier: MPL-2.0

//! Unix 系统封装：`dlopen`/`dlsym` 动态符号解析（[`resolve`] / [`Library`]）。
//!
//! 同时启用 `"sys-syscall"` 时，额外的 `syscall` 子模块提供带 errno 映射的
//! 高层调用封装，并重导出 `crate::syscall` 的调用号与标志位常量。
//!
//! 需要启用 `"sys-unix"` 特性。

mod resolve;

pub use resolve::{Library, resolve};

// `sys-unix` 与 errors 的绑定由 `unix::syscall` 使用；显式引用可避免 Cargo 在
// 仅启用部分特性（或目标不受支持）时报告未使用依赖。
use lib_unknown_errors as _;

/// Unix 高层调用封装：统一错误（`SysResult` / [`ErrType`](lib_unknown_errors::ErrType)）
/// 与常用调用封装（`sys_*`），并重导出 `constants` / `flags` / `ptrace_req`。
///
/// 本模块在 crate 根 [`crate::syscall`] 的裸汇编接口之上补齐 errno 映射；需要
/// 直接控制寄存器或自定义调用号时请使用 [`crate::syscall`]。
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
#[cfg(all(
    feature = "sys-syscall",
    any(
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
    )
))]
pub mod syscall;

#[cfg(all(
    feature = "sys-syscall",
    not(any(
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
    ))
))]
compile_error!(
    "lib-unknown `sys-unix` + `sys-syscall` is only supported on Linux/Android \
     (x86_64/x86/aarch64/riscv64/loongarch64) and macOS (x86_64/aarch64)"
);
