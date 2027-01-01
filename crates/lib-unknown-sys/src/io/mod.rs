// SPDX-License-Identifier: MPL-2.0

//! 稳定、无分配、std 风格的高层 I/O 接口。
//!
//! 本模块位于 [`crate::os`] 之上，把平台相关的裸系统调用封装成可移植的 trait
//! 与错误类型：
//!
//! - [`Error`] / [`ErrorKind`] / [`Result`]：与 `std::io` 同形的错误模型，保留
//!   原始 OS 错误码，零分配；
//! - [`Read`] / [`Write`] / [`Seek`]：与 `std::io` 同名的 trait，默认方法已处理
//!   短读、短写与 `EINTR` 重试；
//! - [`stdin`] / [`stdout`] / [`stderr`]：无缓冲句柄（Unix 为 fd 0 / 1 / 2，
//!   Windows 为 `STD_INPUT_HANDLE` / `STD_OUTPUT_HANDLE` / `STD_ERROR_HANDLE`）；
//! - [`print`] / [`eprint`]：接受单个 `AsRef<[u8]>` 参数的一次性输出。
//!
//! # Feature flags
//!
//! 需要启用 `"sys-io"` 特性（自动包含 `"sys-unix"` 与 `"sys-win"`）。本模块零分配，
//! 不依赖任何分配器。Windows 上所有 Win32 入口都经 [`crate::resolve`] 零导入
//! 解析，不使用 IAT 导入表。
//!
//! # Examples
//!
//! ```rust,no_run
//! use lib_unknown_sys::io::{Write, print, stdout};
//!
//! print("hello\n");
//! print(b"hello\n");
//! print(c"hello\n".to_bytes());
//! let _ = stdout().write_all(b"hello\n");
//! ```

mod error;
mod read;
mod seek;
mod stdio;
mod write;

pub use error::{Error, ErrorKind, Result};
pub use read::Read;
pub use seek::{Seek, SeekFrom};
pub use stdio::{Stderr, Stdin, Stdout, eprint, print, stderr, stdin, stdout};
pub use write::Write;
