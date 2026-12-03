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
/// 类 Unix 平台：裸系统调用高层封装（`unix::syscall`），以及 Linux / Android 上的
/// 零导入 ELF 动态符号解析（`unix::resolve`）。
///
/// > macOS 暂未实现 Mach-O 零导入自举解析，仅提供 `unix::syscall`（下一大版本考虑补齐）。
#[cfg(all(unix, feature = "sys-unix"))]
pub mod unix;
/// Windows：基于 PEB + PE 导出表的零导入动态符号解析（`win::resolve`）。
///
/// `docs.rs` 在非 Windows 目标构建文档时会渲染占位实现，仅用于呈现 API 文档。
#[cfg(all(feature = "sys-win", any(docsrs, windows)))]
pub mod win;

/// 零导入动态符号解析入口（Linux / Android：`/proc/self/auxv` + `DT_DEBUG` + ELF `.dynsym`）。
///
/// > macOS 及不受 `syscall` 支持的架构暂不导出 `resolve`。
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
pub use unix::resolve;
/// 零导入动态符号解析入口（Windows：PEB `InMemoryOrderModuleList` + PE 导出表）。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    feature = "sys-win"
))]
pub use win::resolve;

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
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
pub(crate) mod utils;

// 裸系统调用与动态解析均在支持的平台上使用 `#[poly]`，因此无条件植入
// `POLY_SEED` 环境依赖。
lib_unknown_polymorphism::poly_track_env!();
