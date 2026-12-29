// SPDX-License-Identifier: MPL-2.0

//! Mach-O 64 位小端解析。
//!
//! - 启用 `alloc` 时的 `file` 模块：磁盘字节视图的段/节/权限/Function Starts 解析；
//! - 始终可用的 `memory` 模块：基于 [`crate::reader::ReadAt`] 的内存镜像
//!   load command / 依赖库 / Export Trie 零分配解析，供 `lib-unknown-sys::resolve`
//!   与 macOS 探针共用。
//!
//! fat/universal、32 位与 big-endian Mach-O 明确返回不支持。

#[cfg(feature = "alloc")]
pub mod file;
pub mod memory;
pub mod view;

#[cfg(feature = "alloc")]
pub use file::*;
pub use memory::*;
pub use view::*;
