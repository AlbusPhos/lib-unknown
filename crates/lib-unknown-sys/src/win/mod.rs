// SPDX-License-Identifier: MPL-2.0

//! Windows 系统封装。
//!
//! 基于 PEB + PE 导出表的零导入动态符号解析从 crate 根 `resolve` 导出，不经本模块
//! 公开。不依赖任何 `unsafe extern "system"` 或 IAT 导入表；当前阶段仅在
//! 进程内**已加载**模块中查找导出符号（支持已加载模块之间的导出转发），不触发新 DLL
//! 的加载。
//!
//! 需要启用 `"sys-win"` 特性，仅 Windows 目标有效。

#[cfg(windows)]
mod resolve;

#[cfg(windows)]
pub(crate) use resolve::{resolve, resolve_now};
