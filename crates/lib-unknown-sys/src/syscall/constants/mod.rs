// SPDX-License-Identifier: MPL-2.0

//! Linux / Android / macOS 的 ABI 稳定系统调用号。
//!
//! Windows NT 的 `Nt*`/`Zw*` 系统调用号（SSN）随系统 Build 变化，不属于 ABI
//! 稳定常量，因此本模块不提供 Windows 调用号。
//!
//! 需要启用 `"sys-syscall"` 特性。
//!
//! # Examples
//!
//! ```rust
//! use lib_unknown_sys::syscall::constants::GETPID;
//!
//! let _ = GETPID;
//! ```

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "x86_64"
))]
#[path = "linux_x86_64.rs"]
mod imp;

#[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
#[path = "linux_x86.rs"]
mod imp;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[path = "linux_generic.rs"]
mod imp;

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

// 系统调用模块本身会在这些目标上给出 compile_error；这里保持空模块，避免
// `pub use` 产生额外的级联错误。
#[cfg(not(any(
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
)))]
mod imp {}

#[allow(unused_imports)] // 不支持的目标下 `imp` 为空模块。
pub use imp::*;
