//! 有界只读 `procfs` 访问与自身路径辅助。
//!
//! 仅 Linux / Android 目标执行真实系统调用；其它目标上的读取入口返回 `None`。
//! 读取使用 `O_CLOEXEC` 且限制上限，避免 `/proc/self/maps` 等伪文件无限增长。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;

/// 有界读取的结果。
pub(super) struct BoundedRead {
    /// 实际读取到的字节。
    pub(super) bytes: Vec<u8>,
    /// 是否在达到上限前读到 EOF；`false` 表示内容可能被截断。
    pub(super) complete: bool,
}

/// `EINTR`：系统调用被信号打断。
#[cfg(any(target_os = "linux", target_os = "android"))]
const EINTR: isize = 4;

/// Linux `read` 上限内的单次块大小。
const CHUNK: usize = 4096;

/// 从 `path` 有界读取至多 `limit` 字节。
///
/// 成功时返回实际读到的字节与是否完整到达 EOF。打开失败或尚未读到任何数据即
/// 出错时返回 `None`；已有部分数据时保留该部分并标记 `complete = false`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[lib_unknown_polymorphism::poly]
pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<BoundedRead> {
    use lib_unknown_errors::{ErrType, Error};
    use lib_unknown_sys::os::unix::fd::{close, read};
    use lib_unknown_sys::os::unix::fs::open;

    #[lib_unknown_polymorphism::poly]
    fn errno(error: &Error) -> isize {
        match error.err_type() {
            ErrType::SysCallRet(code) => code,
            _ => -1,
        }
    }

    let fd = open(
        path,
        lib_unknown_sys::syscall::flags::O_RDONLY | lib_unknown_sys::syscall::flags::O_CLOEXEC,
        0,
    )
    .ok()?;
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; CHUNK];
    let mut complete = false;

    loop {
        if output.len() >= limit {
            break;
        }
        let want = (limit - output.len()).min(chunk.len());
        match read(fd, &mut chunk[..want]) {
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(error) if errno(&error) == EINTR => continue,
            Err(_) => break,
        }
    }

    let _ = close(fd);
    if output.is_empty() && !complete {
        None
    } else {
        Some(BoundedRead {
            bytes: output,
            complete,
        })
    }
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
    use lib_unknown_sys::os::unix::abi::AT_FDCWD;
    use lib_unknown_sys::os::unix::fs::readlinkat;

    let hidden = hide_bytes!(b"/proc/self/exe\0");
    let path = CStr::from_bytes_with_nul(&hidden).ok()?;
    let mut buf = [0u8; 4096];
    let len = readlinkat(AT_FDCWD, path, &mut buf).ok()?;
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
///
/// 路径在栈/堆上补 NUL 后经 [`read_limited`] 打开；内含 NUL 或无法读取时返回
/// `None`。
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
