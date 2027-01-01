// SPDX-License-Identifier: MPL-2.0

//! 有界只读 procfs 访问与自身路径辅助。

use alloc::string::String;

/// 读取自身可执行文件路径（`/proc/self/exe`）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[lib_unknown_polymorphism::poly]
pub(super) fn self_exe_path() -> Option<String> {
    let bytes = crate::detect::unix_procfs::read_self_exe()?;
    String::from_utf8(bytes).ok()
}
