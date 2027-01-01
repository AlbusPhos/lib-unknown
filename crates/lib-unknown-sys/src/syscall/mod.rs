// SPDX-License-Identifier: MPL-2.0

//! 裸系统调用 `syscall0`~`syscall6`：Linux / Android / macOS / Windows 的多架构
//! 内联汇编分发。
//!
//! 本模块直接触发内核陷入，不进行 errno 映射；需要 `SysResult` 包装与常用调用
//! 封装时请使用 `crate::os::unix`（需启用 `"sys-unix"`）。
//!
//! Linux / Android / macOS 目标还提供 ABI 稳定的系统调用号（`constants`）、
//! 纯数值标志位（`flags`）与 `ptrace` 请求号（`ptrace_req`）；Windows NT 的
//! `Nt*`/`Zw*` 系统调用号随系统版本变化，因此不提供静态常量表。
//!
//! 本模块不受 feature 门控，在受支持目标上始终可用。
//!
//! # 支持目标
//!
//! - Linux / Android：`x86_64`、`x86`、`aarch64`、`riscv64`、`loongarch64`
//! - macOS：`x86_64`、`aarch64`
//! - Windows：`x86_64`、`x86`、`aarch64`
//!
//! 其他目标上该模块不存在。

// 平台实现函数位于私有 `imp` 模块，统一的安全契约由下方公开重导出的文档承载。
#![allow(clippy::missing_safety_doc)]

// =========================================================================
// 平台实现选择：每个目标只编译一个 `imp` 模块，避免函数内部重复 `#[cfg]`
// =========================================================================

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "x86_64"
))]
#[allow(missing_docs)]
#[path = "arch/linux_x86_64.rs"]
mod imp;

#[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
#[allow(missing_docs)]
#[path = "arch/linux_x86.rs"]
mod imp;

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(target_os = "windows", target_arch = "aarch64")
))]
#[allow(missing_docs)]
#[path = "arch/arch_reg.rs"]
mod imp;

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[allow(missing_docs)]
#[path = "arch/macos_x86_64.rs"]
mod imp;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(missing_docs)]
#[path = "arch/macos_aarch64.rs"]
mod imp;

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[allow(missing_docs)]
#[path = "arch/win_x86_64.rs"]
mod imp;

#[cfg(all(target_os = "windows", target_arch = "x86"))]
#[allow(missing_docs)]
#[path = "arch/win_x86.rs"]
mod imp;

// 不支持的目标不会编译本模块（见 crate 根的 `#[cfg]`），因此不需要占位 `imp`。

/// macOS 专用 Mach trap 原语（crate 内部使用，不对外公开）。
///
/// 经 `crate::os::macos::mach` 暴露给 dyld 镜像枚举逻辑。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use imp::{mach_msg2_trap, mach_trap0, mach_trap2, mach_trap4};

// =========================================================================
// 纯数值常量表：不依赖 `lib-unknown-errors`
// =========================================================================

/// Linux / Android / macOS 的 ABI 稳定系统调用号。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub mod constants;

/// Linux / Android / macOS 的 open、mmap、socket、seek 标志位。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub mod flags;

/// Linux / Android / macOS 的 `ptrace` 请求号（[`flags::ptrace_req`] 重导出）。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub use flags::ptrace_req;

// =========================================================================
// 统一对外文档与重导出
// =========================================================================

mod api {
    /// 执行 0 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证：
    /// 1. `n` 为当前 OS/Arch 下合法的系统调用号；
    /// 2. 调用者自行承担内核副作用（寄存器 `rcx/r11` 等按 ABI 被破坏）。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use lib_unknown_sys::syscall::syscall0;
    ///
    /// let pid = unsafe { syscall0(39) };
    /// let _ = pid;
    /// ```
    pub use super::imp::syscall0;

    /// 执行 1 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证：
    /// 1. `n` 合法且 `a1` 满足该调用的指针/值约束；
    /// 2. 若 `a1` 为指针，调用期间其指向内存有效。
    ///
    pub use super::imp::syscall1;

    /// 执行 2 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证 `n/a1/a2` 符合目标调用约定，指针参数有效。
    ///
    pub use super::imp::syscall2;

    /// 执行 3 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证参数符合目标调用约定，指针参数有效。
    ///
    pub use super::imp::syscall3;

    /// 执行 4 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证参数符合目标调用约定，指针参数有效。
    ///
    pub use super::imp::syscall4;

    /// 执行 5 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证参数符合目标调用约定；Windows x64 下会临时扩展栈 `0x30` 字节。
    ///
    pub use super::imp::syscall5;

    /// 执行 6 参数裸系统调用。
    ///
    /// # Safety
    ///
    /// 调用此函数必须保证参数符合目标调用约定；x86 下会手动保存 `ebp`，Windows x64 下扩展栈。
    ///
    pub use super::imp::syscall6;
}

pub use api::*;
