// SPDX-License-Identifier: MPL-2.0

//! Linux / Android / macOS 的 open、mmap、socket、seek、ptrace 纯数值常量。
//!
//! 本模块不依赖 `lib-unknown-errors`；需要 errno 映射的高层封装请使用
//! `unix::syscall`。
//!
//! 需要启用 `"sys-syscall"` 特性。
//!
//! # Examples
//!
//! ```rust
//! use lib_unknown_sys::syscall::flags::{O_RDONLY, SEEK_SET};
//!
//! let _ = (O_RDONLY, SEEK_SET);
//! ```

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

#[cfg(not(target_os = "macos"))]
#[path = "linux.rs"]
mod imp;

pub use imp::*;
