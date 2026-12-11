// SPDX-License-Identifier: MPL-2.0

//! Mach trap 原语（crate 内部使用，不对外公开）。
//!
//! 这些入口直接来自 [`crate::syscall`] 的架构实现，供 dyld 镜像枚举
//! （`task_info(TASK_DYLD_INFO)` 等）使用。

pub(crate) use crate::syscall::{mach_msg2_trap, mach_trap0, mach_trap2, mach_trap4};
