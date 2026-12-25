//! 有界只读 procfs 访问与自身路径辅助。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

#[cfg(any(target_os = "linux", target_os = "android"))]
use lib_unknown_hide::hide_bytes;

/// 有界读取的结果。
pub(super) struct BoundedRead {
    /// 实际读取到的字节。
    pub(super) bytes: Vec<u8>,
    /// 是否在达到上限前读到 EOF；`false` 表示内容可能被截断。
    pub(super) complete: bool,
}

/// 从 `path` 有界读取至多 `limit` 字节。
///
/// 委托 `unix::procfs` 的共享实现，保持与 Unix 探针一致的有界读取语义。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[lib_unknown_polymorphism::poly]
pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<BoundedRead> {
    let (bytes, complete) = crate::detect::hook::unix::procfs::read_limited(path, limit)?;
    Some(BoundedRead { bytes, complete })
}

/// 非 Linux / Android 目标不执行系统调用，读取总是无法判定。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[lib_unknown_polymorphism::poly]
pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<BoundedRead> {
    let _ = (path, limit);
    None
}

/// 读取自身可执行文件路径（`/proc/self/exe`）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[lib_unknown_polymorphism::poly]
pub(super) fn self_exe_path() -> Option<String> {
    let hidden = hide_bytes!(b"/proc/self/exe\0");
    let path = CStr::from_bytes_with_nul(&hidden).ok()?;
    let mut buf = [0u8; 4096];
    let len = crate::detect::hook::unix::procfs::readlink_limited(path, &mut buf)?;
    if len == 0 || len >= buf.len() {
        return None;
    }
    core::str::from_utf8(&buf[..len]).ok().map(String::from)
}

/// 非 Linux / Android 目标不读取 `/proc/self/exe`。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[lib_unknown_polymorphism::poly]
pub(super) fn self_exe_path() -> Option<String> {
    None
}

/// 读取指定路径的常规文件（上限 `limit` 字节）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[lib_unknown_polymorphism::poly]
pub(super) fn read_path_limited(path: &str, limit: usize) -> Option<BoundedRead> {
    let mut raw = Vec::with_capacity(path.len() + 1);
    raw.extend_from_slice(path.as_bytes());
    if raw.contains(&0) {
        return None;
    }
    raw.push(0);
    let c_path = CStr::from_bytes_with_nul(&raw).ok()?;
    read_limited(c_path, limit)
}

/// 非 Linux / Android 目标不读取常规文件。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[lib_unknown_polymorphism::poly]
pub(super) fn read_path_limited(path: &str, limit: usize) -> Option<BoundedRead> {
    let _ = (path, limit);
    None
}
