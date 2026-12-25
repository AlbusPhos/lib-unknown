//! 有界读取 `/proc` 等只读路径的原语。

#![allow(dead_code)]

use alloc::vec::Vec;
use core::ffi::CStr;
use lib_unknown_polymorphism::poly;

/// 目标平台是否支持 `lib-unknown-sys` 的 Unix 文件系统封装。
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

    /// 有界读取普通文件全文；详见父模块 [`super::read_regular_file_limited`]。
    #[poly]
    pub(super) fn read_regular_file_limited(path: &str, limit: usize) -> Option<Vec<u8>> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return None;
        }
        let mut raw = Vec::with_capacity(path.len() + 1);
        raw.extend_from_slice(path.as_bytes());
        raw.push(0);
        let c_path = CStr::from_bytes_with_nul(&raw).ok()?;
        let metadata = lib_unknown_sys::fs::metadata(c_path).ok()?;
        if !metadata.is_file() || metadata.is_empty() || metadata.len() > limit as u64 {
            return None;
        }
        let (bytes, complete) = read_limited(c_path, limit)?;
        if !complete || bytes.len() as u64 != metadata.len() {
            return None;
        }
        Some(bytes)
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

    #[poly]
    pub(super) fn read_regular_file_limited(path: &str, limit: usize) -> Option<Vec<u8>> {
        let _ = (path, limit);
        None
    }
}

/// 从路径读取至多 `limit` 字节，返回 `(内容, 是否读到 EOF)`。
#[poly]
pub(crate) fn read_limited(path: &CStr, limit: usize) -> Option<(Vec<u8>, bool)> {
    imp::read_limited(path, limit)
}

/// 读取符号链接目标至多 `buf.len()` 字节，返回写入的字节数（不含 NUL）。
#[poly]
pub(crate) fn readlink_limited(path: &CStr, buf: &mut [u8]) -> Option<usize> {
    imp::readlink_limited(path, buf)
}

/// 有界读取路径指向的常规文件全文（要求读到 EOF 且大小不超过 `limit`）。
#[poly]
pub(crate) fn read_regular_file_limited(path: &str, limit: usize) -> Option<Vec<u8>> {
    imp::read_regular_file_limited(path, limit)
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
