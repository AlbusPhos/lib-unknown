// SPDX-License-Identifier: MPL-2.0

//! macOS 特有系统封装。
//!
//! 仅收录 XNU / dyld 特有语义、无法放入 [`crate::os::unix`] 的接口：
//!
//! - `errno`：macOS 的常用 `errno` 数值；
//! - `mach`：Mach trap 原语；
//! - `process`：XNU 的双寄存器 `fork` 返回约定；
//! - `mach_exc`（`"mach-exception"` feature）：Mach 异常端口、消息与线程状态原语。
//!
//! 需要启用 `"sys-unix"` 特性。

pub mod errno;
#[cfg(feature = "mach-exception")]
pub mod mach_exc;

pub(crate) mod mach;
pub(crate) mod process;
