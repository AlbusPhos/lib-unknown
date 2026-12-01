// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

/// 各平台裸系统调用 `syscall0`–`syscall6` 封装；Linux / Android / macOS 下还提供
/// `constants`、`flags` 与 `ptrace_req` 纯数值常量。
#[cfg(feature = "sys-syscall")]
pub mod syscall;
/// 类 Unix 平台：`dlopen`/`dlsym` 动态符号解析，以及可选的高层调用封装。
#[cfg(all(unix, feature = "sys-unix"))]
pub mod unix;
/// Windows：`GetModuleHandleA`/`LoadLibraryA`/`GetProcAddress` 动态符号解析。
///
/// `docs.rs` 在非 Windows 目标构建文档时会渲染占位实现，仅用于呈现 API 文档。
#[cfg(all(feature = "sys-win", any(docsrs, windows)))]
pub mod win;

/// 动态符号解析入口（Unix：`dlopen`/`dlsym`）。
#[cfg(all(unix, feature = "sys-unix"))]
pub use unix::{Library, resolve};
/// 动态符号解析入口（Windows：`GetModuleHandleA`/`LoadLibraryA`/`GetProcAddress`）。
#[cfg(all(windows, feature = "sys-win"))]
pub use win::{Library, resolve};

#[cfg(any(all(unix, feature = "sys-unix"), all(windows, feature = "sys-win")))]
pub(crate) mod ffi;

#[cfg(any(feature = "sys-syscall", feature = "sys-unix", feature = "sys-win"))]
lib_unknown_polymorphism::poly_track_env!();
