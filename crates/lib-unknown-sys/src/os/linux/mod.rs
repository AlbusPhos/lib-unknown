// SPDX-License-Identifier: MPL-2.0

//! Linux / Android 特有系统封装。
//!
//! 仅收录 Linux 内核语义、无法放入 [`crate::os::unix`] 的接口：
//!
//! - `errno`：Linux / Android 的常用 `errno` 数值；
//! - `epoll`：`epoll` 事件通知原语；
//! - `mm`：32 位 x86 的 `MMAP2`（以页为单位接收 `offset`）；
//! - `process`：Linux 进程/线程原语（含无 `FORK` 架构的 `CLONE + SIGCHLD` fork 语义）。
//!
//! 需要启用 `"sys-unix"` 特性。

pub mod epoll;
pub mod errno;

#[cfg(target_arch = "x86")]
pub mod mm;
pub mod process;
