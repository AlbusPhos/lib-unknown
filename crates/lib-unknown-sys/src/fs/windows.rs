// SPDX-License-Identifier: MPL-2.0

//! Windows 扩展：符号链接创建（与 `std::os::windows::fs` 对应）。
//!
//! Windows 需要显式区分文件符号链接与目录符号链接；创建失败通常意味着进程没有
//! 开发者模式或相应权限。

use crate::io;

use super::Path;
use super::sys;

/// 创建指向文件的符号链接（`CreateSymbolicLinkW`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Errors
///
/// - 目标已存在、无权限或系统不支持符号链接时返回 [`io::Error`]。
pub fn symlink_file<P: AsRef<Path>, Q: AsRef<Path>>(original: P, link: Q) -> io::Result<()> {
    sys(crate::os::win::ops::symlink(
        original.as_ref(),
        link.as_ref(),
        false,
    ))
}

/// 创建指向目录的符号链接（`CreateSymbolicLinkW`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Errors
///
/// - 目标已存在、无权限或系统不支持符号链接时返回 [`io::Error`]。
pub fn symlink_dir<P: AsRef<Path>, Q: AsRef<Path>>(original: P, link: Q) -> io::Result<()> {
    sys(crate::os::win::ops::symlink(
        original.as_ref(),
        link.as_ref(),
        true,
    ))
}
