// SPDX-License-Identifier: MPL-2.0

//! 平台相关的薄系统封装（`os` 层）。
//!
//! 本层位于 [`crate::syscall`] / [`mod@crate::resolve`] 之上、跨平台高层模块（`io` /
//! `fs` 等）之下：
//!
//! - `unix`：Unix 共有语义（fd、路径、内存映射、套接字、进程），保留 errno；
//! - `linux`：Linux / Android 特有语义；
//! - `macos`：macOS 特有语义（Mach trap、XNU 进程约定）；
//! - `win`：Windows 特有语义与 Win32 / NT 函数指针类型。
//!
//! 依赖方向固定为 `os` → `syscall` / `resolve`；`resolve` 只允许引用 `os` 中
//! 不含逻辑的 ABI 类型定义（如 `unix::abi`、`win::abi`），不得反向调用本层
//! 的封装函数以外的高层接口。
//!
//! 本层保留原始 OS 错误码与平台 ABI，不保证跨平台可移植；需要稳定、std 风格的
//! 接口时请使用 crate 根的高层模块。
//!
//! # Feature flags
//!
//! Unix 目标需要 `"sys-unix"`；Windows 目标需要 `"sys-win"`。仅在受
//! [`crate::syscall`] 支持的目标上存在。

/// 系统调用 / Win32 调用返回值语义的 `Result` 别名。
///
/// 失败时携带 [`lib_unknown_errors::ErrType::SysCallRet`]：Unix 上是正值 errno，
/// Windows 上是 `GetLastError` 返回的 Win32 错误码。
pub type SysResult<T = ()> = lib_unknown_errors::Result<T>;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod win;
