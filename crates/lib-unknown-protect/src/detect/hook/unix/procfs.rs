//! 有界读取 `/proc` 等只读路径的原语。

#![allow(dead_code)]

use alloc::vec::Vec;
use core::ffi::CStr;
use lib_unknown_polymorphism::poly;

/// 目标平台是否支持 `lib-unknown-sys` 的 Unix 文件系统封装。
///
/// 与 `lib-unknown-sys` 的 `os` 模块目标门控保持一致：Linux / Android 的
/// 受支持架构以及 macOS x86_64 / aarch64；其余目标（包括非 Unix 目标）返回
/// `None` 的降级实现，保证跨平台可编译。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod imp {
    use alloc::vec::Vec;
    use core::ffi::CStr;

    use lib_unknown_errors::ErrType;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::os::unix::abi::AT_FDCWD;
    use lib_unknown_sys::os::unix::fd::{close, read};
    use lib_unknown_sys::os::unix::fs::{open, readlinkat};
    use lib_unknown_sys::syscall::flags;

    /// `EINTR`：Linux / Android 与 macOS 上被信号打断的 errno 均为 4。
    const EINTR: isize = 4;

    /// 判断错误是否为 `EINTR`。
    #[poly]
    fn is_eintr(error: &lib_unknown_errors::Error) -> bool {
        matches!(error.err_type(), ErrType::SysCallRet(code) if code == EINTR)
    }

    /// 有界读取路径内容；详见父模块 [`super::read_limited`]。
    #[poly]
    pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<(Vec<u8>, bool)> {
        let fd = open(path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;
        let mut output = Vec::with_capacity(limit.min(8192));
        let mut chunk = [0u8; 4096];
        let mut complete = false;

        while output.len() < limit {
            let want = (limit - output.len()).min(chunk.len());
            match read(fd, &mut chunk[..want]) {
                Ok(0) => {
                    complete = true;
                    break;
                }
                Ok(n) => output.extend_from_slice(&chunk[..n]),
                Err(error) if is_eintr(&error) => continue,
                Err(_) => break,
            }
        }

        let _ = close(fd);
        if output.is_empty() && !complete {
            None
        } else {
            Some((output, complete))
        }
    }

    /// 有界读取符号链接目标；详见父模块 [`super::readlink_limited`]。
    #[poly]
    pub(super) fn readlink_limited(path: &CStr, buf: &mut [u8]) -> Option<usize> {
        loop {
            match readlinkat(AT_FDCWD, path, buf) {
                Ok(len) => return Some(len),
                Err(error) if is_eintr(&error) => continue,
                Err(_) => return None,
            }
        }
    }
}

#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod imp {
    use alloc::vec::Vec;
    use core::ffi::CStr;

    use lib_unknown_polymorphism::poly;

    #[poly]
    pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<(Vec<u8>, bool)> {
        let _ = (path, limit);
        None
    }

    #[poly]
    pub(super) fn readlink_limited(path: &CStr, buf: &mut [u8]) -> Option<usize> {
        let _ = (path, buf);
        None
    }
}

/// 从路径读取至多 `limit` 字节，返回 `(内容, 是否读到 EOF)`。
///
/// 以 `O_RDONLY | O_CLOEXEC` 打开路径，读取循环对 `EINTR` 重试，并在达到
/// `limit` 字节时停止。返回值语义：
///
/// - `Some((bytes, true))`：在达到上限前读到 EOF，内容完整（空文件返回空
///   `Vec` 且 `complete == true`）；
/// - `Some((bytes, false))`：达到 `limit` 上限或读取中途出错，内容可能不完整
///   （已读到的部分仍会返回）；
/// - `None`：打开失败，或尚未读到任何数据就出错/达到上限（例如 `limit == 0`），
///   或目标平台不支持 Unix 文件系统封装。
///
/// 调用方若需要完整内容，必须检查 `complete == true`；不完整内容不得视为通
/// 过。
#[poly]
pub(crate) fn read_limited(path: &CStr, limit: usize) -> Option<(Vec<u8>, bool)> {
    imp::read_limited(path, limit)
}

/// 读取符号链接目标至多 `buf.len()` 字节，返回写入的字节数（不含 NUL）。
///
/// 打开/读取失败或目标平台不支持 Unix 文件系统封装时返回 `None`；`EINTR`
/// 自动重试。返回值等于 `buf.len()` 时路径可能被截断，需要完整结果的调用方
/// 应视为无法判定或扩大缓冲区后重试。
#[poly]
pub(crate) fn readlink_limited(path: &CStr, buf: &mut [u8]) -> Option<usize> {
    imp::readlink_limited(path, buf)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn read_limited_reports_complete_and_bounded_reads() {
        let path = c"/proc/self/maps";
        let (bytes, complete) =
            read_limited(path, 1024 * 1024).expect("read /proc/self/maps completely");
        assert!(complete);
        assert!(!bytes.is_empty());

        let (partial, complete) =
            read_limited(path, 16).expect("read bounded prefix of /proc/self/maps");
        assert!(!complete);
        assert_eq!(partial.len(), 16);
    }

    #[test]
    fn read_limited_returns_none_for_missing_path_and_zero_limit() {
        assert!(read_limited(c"/proc/self/definitely-missing-lib-unknown", 64).is_none());
        assert!(read_limited(c"/proc/self/maps", 0).is_none());
    }

    #[test]
    fn readlink_limited_reads_self_exe() {
        let mut buf = [0u8; 1024];
        let len = readlink_limited(c"/proc/self/exe", &mut buf).expect("readlink /proc/self/exe");
        assert!(len > 0 && len < buf.len());
    }
}
