// SPDX-License-Identifier: MPL-2.0

//! Linux / Android 特有系统封装。
//!
//! 仅收录 Linux 内核语义、无法放入 [`crate::os::unix`] 的接口：
//!
//! - `errno`：Linux / Android 的常用 `errno` 数值；
//! - `mm`：32 位 x86 的 `MMAP2`（以页为单位接收 `offset`）；
//! - `process`：没有 `FORK` 的架构上以 `CLONE + SIGCHLD` 实现的 fork 语义。
//!
//! 需要启用 `"sys-unix"` 特性。

pub mod errno;

#[cfg(target_arch = "x86")]
pub mod mm;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
pub mod process;
