// SPDX-License-Identifier: MPL-2.0

//! Windows 特有系统封装。
//!
//! 全部通过 [`crate::resolve`] 零导入解析 kernel32 / kernelbase / ntdll 的导出后
//! 调用，不依赖任何 `unsafe extern "system"` 声明或 IAT 导入表：
//!
//! - `abi`：Win32 函数指针类型；
//! - `error`：常用 Win32 / WinSock 错误码；
//! - `handle`：句柄类型、标准句柄获取与 `ReadFile` / `WriteFile` /
//!   `FlushFileBuffers` / `GetLastError` 封装；
//! - `veh`（`"veh"` feature）：VEH 注册/卸载与原始 `EXCEPTION_POINTERS` /
//!   `CONTEXT` ABI 布局。
//!
//! 需要启用 `"sys-win"` 特性，仅 Windows 目标有效。

pub mod abi;
#[cfg(feature = "fs")]
pub(crate) mod dir;
#[cfg(feature = "env")]
pub(crate) mod env;
pub mod error;
#[cfg(feature = "fs")]
pub(crate) mod file;
pub mod handle;
#[cfg(feature = "fs")]
pub(crate) mod ops;
pub mod path;
#[cfg(any(feature = "time", feature = "thread"))]
pub(crate) mod time;
#[cfg(feature = "veh")]
pub mod veh;

pub use super::SysResult;
