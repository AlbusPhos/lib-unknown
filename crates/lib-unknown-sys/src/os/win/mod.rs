// SPDX-License-Identifier: MPL-2.0

//! Windows 特有系统封装。
//!
//! 全部通过 [`crate::resolve`] 零导入解析 kernel32 / kernelbase / ntdll 的导出后
//! 调用，不依赖任何 `unsafe extern "system"` 声明或 IAT 导入表：
//!
//! - `abi`：Win32 函数指针类型；
//! - `device`：`DeviceIoControl` 原语；
//! - `env`：环境变量读取与修改（需启用 `"sys-env"` 特性）；
//! - `error`：常用 Win32 / WinSock 错误码；
//! - `handle`：句柄类型、标准句柄获取与 `ReadFile` / `WriteFile` /
//!   `FlushFileBuffers` / `GetLastError` 封装；
//! - `heap`：进程堆原语 `GetProcessHeap` / `HeapAlloc` / `HeapReAlloc` /
//!   `HeapFree` / `HeapSize`（需启用 `"sys-heap"` 特性）；
//! - `mapping`：文件映射视图原语；
//! - `memory`：虚拟内存查询与保护原语；
//! - `module`：动态库加载与按模块导出解析；
//! - `path`：NUL 结尾 UTF-16 路径视图；
//! - `process`：进程与线程基础原语；
//! - `veh`：VEH 注册/卸载与原始 `EXCEPTION_POINTERS` / `CONTEXT` ABI 布局。
//!
//! 需要启用 `"sys-win"` 特性，仅 Windows 目标有效。

pub mod abi;
pub mod device;
#[cfg(feature = "sys-fs")]
pub(crate) mod dir;
#[cfg(feature = "sys-env")]
pub mod env;
pub mod error;
#[cfg(feature = "sys-fs")]
pub(crate) mod file;
pub mod handle;
#[cfg(feature = "sys-heap")]
pub mod heap;
pub mod mapping;
pub mod memory;
pub mod module;
#[cfg(feature = "sys-fs")]
pub(crate) mod ops;
pub mod path;
pub mod process;
#[cfg(any(feature = "sys-time", feature = "sys-thread"))]
pub(crate) mod time;
pub mod veh;

pub use super::SysResult;
