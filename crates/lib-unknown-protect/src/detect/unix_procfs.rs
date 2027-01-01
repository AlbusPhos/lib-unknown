// SPDX-License-Identifier: MPL-2.0

//! 有界读取 `/proc` 等只读路径的原语。

#![allow(dead_code)]

use alloc::vec::Vec;
use core::ffi::CStr;
use lib_unknown_errors::{ErrType, Error};
use lib_unknown_polymorphism::poly;

/// 从 `Error` 中提取裸系统调用 errno；非系统调用错误返回 `-1`。
#[poly]
pub(crate) fn errno_of(error: &Error) -> isize {
    match error.err_type() {
        ErrType::SysCallRet(code) => code,
        _ => -1,
    }
}

/// 有界读取的完成状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadStatus {
    /// 已读到 EOF，内容完整。
    Complete,
    /// 达到上限且仍有更多数据（或恰好填满后探测到更多内容），内容被截断。
    LimitReached,
    /// 读取过程中发生 I/O 错误，内容可能不完整。
    IoError,
}

/// 一次有界读取的结果。
#[derive(Clone, Debug)]
pub(crate) struct BoundedRead {
    /// 实际读取到的字节。
    pub(crate) bytes: Vec<u8>,
    /// 读取完成状态。
    pub(crate) status: ReadStatus,
}

impl BoundedRead {
    /// 是否完整读到 EOF。
    #[poly]
    pub(crate) fn is_complete(&self) -> bool {
        self.status == ReadStatus::Complete
    }

    /// 是否因达到上限而被截断。
    #[poly]
    pub(crate) fn is_truncated(&self) -> bool {
        self.status == ReadStatus::LimitReached
    }
}

/// 已打开常规文件的 `(dev_major, dev_minor, inode)` 身份。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    /// 设备主编号。
    pub(crate) dev_major: u32,
    /// 设备次编号。
    pub(crate) dev_minor: u32,
    /// inode 号。
    pub(crate) inode: u64,
}

impl FileIdentity {
    /// 判断该身份是否与映射记录指向同一文件。
    ///
    /// 强匹配要求 dev+inode 相等；在 btrfs 子卷等场景下 `/proc/self/maps` 与
    /// `statx` 报告的 dev 可能不同，但同一路径的 inode 相同，因此只要 inode
    /// 非 0 且相等就视为同一文件（调用方已校验路径来自同一 maps 路径）。
    /// inode 为 0 或不等时始终不匹配。
    #[poly]
    pub(crate) fn matches_mapping(&self, _dev_major: u32, _dev_minor: u32, inode: u64) -> bool {
        self.inode != 0 && self.inode == inode
    }

    /// 判断两个文件身份是否可视为同一文件（规则同 [`matches_mapping`]）。
    #[poly]
    pub(crate) fn compatible_with(&self, other: &Self) -> bool {
        self.matches_mapping(other.dev_major, other.dev_minor, other.inode)
    }
}

/// 复用的 `/proc/self/mem` 只读句柄。
///
/// 同一探针批量读取多个地址时复用同一个 fd，避免每槽/每块重复打开。
pub(crate) struct ProcMem {
    fd: i32,
}

impl ProcMem {
    /// 打开当前进程的 `/proc/self/mem` 只读句柄。
    #[poly]
    pub(crate) fn open_self() -> Option<Self> {
        let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/mem\0");
        let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
        let fd = imp::open_self_mem_fd(path)?;
        Some(Self { fd })
    }

    /// 从指定地址读取 `out.len()` 字节。
    #[poly]
    pub(crate) fn read_at(&self, addr: usize, out: &mut [u8]) -> Option<()> {
        imp::read_mem_fd(self.fd, addr, out)
    }
}

impl Drop for ProcMem {
    #[poly]
    fn drop(&mut self) {
        imp::close_mem_fd(self.fd);
    }
}

/// 目标平台是否支持 `lib-unknown-sys` 的 Unix 文件系统封装。
mod imp {
    use alloc::vec::Vec;
    use core::ffi::CStr;

    use lib_unknown_errors::ErrType;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::os::unix::abi::AT_FDCWD;
    #[cfg(not(all(any(target_os = "linux", target_os = "android"), target_arch = "x86")))]
    use lib_unknown_sys::os::unix::fd::lseek;
    use lib_unknown_sys::os::unix::fd::{close, read};
    use lib_unknown_sys::os::unix::fs::{open, readlinkat};
    use lib_unknown_sys::syscall::flags;

    use super::{BoundedRead, ReadStatus};

    /// `EINTR`：Linux / Android 与 macOS 上被信号打断的 errno 均为 4。
    const EINTR: isize = 4;
    /// 单个读取原语的 `EINTR` 最大重试次数。
    const MAX_EINTR_RETRIES: usize = 16;

    /// 判断错误是否为 `EINTR`。
    #[poly]
    fn is_eintr(error: &lib_unknown_errors::Error) -> bool {
        matches!(error.err_type(), ErrType::SysCallRet(code) if code == EINTR)
    }

    /// 从 fd 读取至多 `limit` 字节并报告完成状态；不关闭 fd。
    #[poly]
    pub(super) fn read_fd_limited(fd: i32, limit: usize) -> BoundedRead {
        read_fd_limited_with_capacity(fd, limit, limit.min(64 * 1024))
    }

    /// 带初始容量提示的读取核心（用于已知文件大小的普通文件，减少重复扩容）。
    #[poly]
    fn read_fd_limited_with_capacity(fd: i32, limit: usize, capacity: usize) -> BoundedRead {
        let mut output = Vec::with_capacity(capacity.min(limit));
        let mut chunk = [0u8; 64 * 1024];
        let mut status = ReadStatus::IoError;

        while output.len() < limit {
            let want = (limit - output.len()).min(chunk.len());
            let mut retries = 0usize;
            let read_result = loop {
                match read(fd, &mut chunk[..want]) {
                    Ok(n) => break Some(n),
                    Err(error) if is_eintr(&error) && retries < MAX_EINTR_RETRIES => {
                        retries += 1;
                        continue;
                    }
                    Err(_) => break None,
                }
            };
            match read_result {
                Some(0) => {
                    status = ReadStatus::Complete;
                    break;
                }
                Some(n) if n <= want => output.extend_from_slice(&chunk[..n]),
                Some(_) => {
                    status = ReadStatus::IoError;
                    break;
                }
                None => {
                    status = ReadStatus::IoError;
                    break;
                }
            }
        }

        if status != ReadStatus::Complete {
            if output.len() == limit {
                // 恰好填满缓冲时再探测一字节以区分“精确等于上限”与“仍有更多数据”。
                let mut probe = [0u8; 1];
                let mut retries = 0usize;
                loop {
                    match read(fd, &mut probe) {
                        Ok(0) => {
                            status = ReadStatus::Complete;
                            break;
                        }
                        Ok(_) => {
                            status = ReadStatus::LimitReached;
                            break;
                        }
                        Err(error) if is_eintr(&error) && retries < MAX_EINTR_RETRIES => {
                            retries += 1;
                            continue;
                        }
                        Err(_) => {
                            status = ReadStatus::IoError;
                            break;
                        }
                    }
                }
            } else if status != ReadStatus::IoError {
                status = ReadStatus::LimitReached;
            }
        }

        BoundedRead {
            bytes: output,
            status,
        }
    }

    /// 有界读取路径内容；详见父模块 [`super::read_limited`]。
    #[poly]
    pub(super) fn read_limited(path: &CStr, limit: usize) -> Option<BoundedRead> {
        if limit == 0 {
            return None;
        }
        let fd = open(path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;
        let result = read_fd_limited(fd, limit);
        let _ = close(fd);
        Some(result)
    }

    /// 有界读取普通文件全文及文件身份；详见父模块 [`super::read_regular_file_with_identity`]。
    #[poly]
    pub(super) fn read_regular_file_with_identity(
        path: &str,
        limit: usize,
    ) -> Option<(Vec<u8>, super::FileIdentity)> {
        use lib_unknown_sys::fs::OpenOptions;
        use lib_unknown_sys::fs::unix::{MetadataExt, OpenOptionsExt};

        if path.is_empty() || limit == 0 || path.as_bytes().contains(&0) {
            return None;
        }
        let mut raw = Vec::with_capacity(path.len() + 1);
        raw.extend_from_slice(path.as_bytes());
        raw.push(0);
        let c_path = CStr::from_bytes_with_nul(&raw).ok()?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(flags::O_NOFOLLOW | flags::O_CLOEXEC);
        let file = options.open(c_path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.is_empty() || metadata.size() > limit as u64 {
            return None;
        }
        let result =
            read_fd_limited_with_capacity(file.as_raw_fd(), limit, metadata.size() as usize);
        if !result.is_complete() || result.bytes.len() as u64 != metadata.size() {
            return None;
        }
        let dev = metadata.dev();
        let identity = super::FileIdentity {
            dev_major: (dev >> 32) as u32,
            dev_minor: (dev & 0xffff_ffff) as u32,
            inode: metadata.ino(),
        };
        Some((result.bytes, identity))
    }

    /// 有界读取普通文件全文；详见父模块 [`super::read_regular_file_limited`]。
    #[poly]
    pub(super) fn read_regular_file_limited(path: &str, limit: usize) -> Option<Vec<u8>> {
        read_regular_file_with_identity(path, limit).map(|(bytes, _)| bytes)
    }

    /// 有界读取符号链接目标；详见父模块 [`super::readlink_limited`]。
    #[poly]
    pub(super) fn readlink_limited(path: &CStr, buf: &mut [u8]) -> Option<usize> {
        let mut retries = 0usize;
        loop {
            match readlinkat(AT_FDCWD, path, buf) {
                Ok(len) => return Some(len),
                Err(error) if is_eintr(&error) && retries < MAX_EINTR_RETRIES => {
                    retries += 1;
                    continue;
                }
                Err(_) => return None,
            }
        }
    }

    /// 打开 `/proc/self/mem` 只读 fd。
    #[poly]
    pub(super) fn open_self_mem_fd(path: &CStr) -> Option<i32> {
        open(path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()
    }

    /// 关闭 `/proc/self/mem` fd。
    #[poly]
    pub(super) fn close_mem_fd(fd: i32) {
        let _ = close(fd);
    }

    /// 通过已打开的 `/proc/self/mem` fd 读取指定地址。
    #[poly]
    pub(super) fn read_mem_fd(fd: i32, addr: usize, out: &mut [u8]) -> Option<()> {
        if out.is_empty() {
            return Some(());
        }

        // 32 位 x86 的 `lseek` 偏移受 `isize`（i32）限制，无法读取 >= 2 GiB 地址；
        // 改用 `pread64`（5 个寄存器参数，偏移低/高 32 位）直接读取。
        #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
        {
            let mut filled = 0usize;
            while filled < out.len() {
                let offset = addr.checked_add(filled)?;
                let mut retries = 0usize;
                let count = loop {
                    // SAFETY: `PREAD64` 为合法调用号；缓冲区与长度有效；i386 ABI
                    // 将 64 位偏移拆为低/高 32 位参数。
                    let ret = unsafe {
                        lib_unknown_sys::syscall::syscall5(
                            lib_unknown_sys::syscall::constants::PREAD64,
                            fd as usize,
                            out[filled..].as_mut_ptr() as usize,
                            out.len() - filled,
                            offset,
                            0usize,
                        )
                    };
                    if ret >= 0 {
                        break ret as usize;
                    }
                    if ret == -EINTR && retries < MAX_EINTR_RETRIES {
                        retries += 1;
                        continue;
                    }
                    return None;
                };
                if count == 0 {
                    return None;
                }
                filled = filled.checked_add(count)?;
            }
            Some(())
        }

        #[cfg(not(all(any(target_os = "linux", target_os = "android"), target_arch = "x86")))]
        {
            let offset = isize::try_from(addr).ok()?;
            lseek(fd, offset, flags::SEEK_SET).ok()?;
            let mut filled = 0usize;
            while filled < out.len() {
                let mut retries = 0usize;
                let count = loop {
                    match read(fd, &mut out[filled..]) {
                        Ok(count) => break count,
                        Err(error) if is_eintr(&error) && retries < MAX_EINTR_RETRIES => {
                            retries += 1;
                            continue;
                        }
                        Err(_) => return None,
                    }
                };
                if count == 0 {
                    return None;
                }
                filled = filled.checked_add(count)?;
            }
            Some(())
        }
    }

    /// 通过 `/proc/self/mem` 读取当前进程内存（避免裸指针解引用在并发 munmap 时崩溃）。
    #[poly]
    pub(super) fn read_self_mem(addr: usize, out: &mut [u8]) -> Option<()> {
        if out.is_empty() {
            return Some(());
        }
        let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/mem\0");
        let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
        let fd = open_self_mem_fd(path)?;
        let result = read_mem_fd(fd, addr, out);
        close_mem_fd(fd);
        result
    }
}

/// 从路径读取至多 `limit` 字节并返回内容与完成状态。
#[poly]
pub(crate) fn read_limited(path: &CStr, limit: usize) -> Option<BoundedRead> {
    imp::read_limited(path, limit)
}

/// 从已打开 fd 读取至多 `limit` 字节（不关闭 fd）。
#[poly]
pub(crate) fn read_fd_limited(fd: i32, limit: usize) -> BoundedRead {
    imp::read_fd_limited(fd, limit)
}

/// 通过 `/proc/self/mem` 读取当前进程内存（错误返回 `None`，不触发 SIGSEGV）。
#[poly]
pub(crate) fn read_self_mem(addr: usize, out: &mut [u8]) -> Option<()> {
    imp::read_self_mem(addr, out)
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

/// 有界读取常规文件全文并返回其 `(dev, inode)` 身份。
#[poly]
pub(crate) fn read_regular_file_with_identity(
    path: &str,
    limit: usize,
) -> Option<(Vec<u8>, FileIdentity)> {
    imp::read_regular_file_with_identity(path, limit)
}

/// 有界读取当前进程 `/proc/self/maps` 的原始字节。
///
/// 路径构造失败、打开/读取失败、未完整读到 EOF 或内容为空时返回 `None`。
#[poly]
pub(crate) fn read_self_maps_bytes(limit: usize) -> Option<Vec<u8>> {
    let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/maps\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let outcome = read_limited(path, limit)?;
    if outcome.status != ReadStatus::Complete || outcome.bytes.is_empty() {
        return None;
    }
    Some(outcome.bytes)
}

/// 读取当前进程 `/proc/self/exe` 的符号链接目标原始字节。
///
/// 链接目标为空、达到固定缓冲上限或读取失败时返回 `None`。
#[poly]
pub(crate) fn read_self_exe() -> Option<Vec<u8>> {
    const EXE_LINK_LIMIT: usize = 8192;
    let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/exe\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let mut buf = alloc::vec![0u8; EXE_LINK_LIMIT];
    let len = readlink_limited(path, &mut buf)?;
    if len == 0 || len >= buf.len() {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn file_identity_accepts_same_inode_across_dev_and_rejects_other_inode() {
        let disk = FileIdentity {
            dev_major: 0,
            dev_minor: 34,
            inode: 1234,
        };
        assert!(disk.matches_mapping(0, 32, 1234));
        assert!(!disk.matches_mapping(0, 34, 1235));
        assert!(!disk.compatible_with(&FileIdentity {
            dev_major: 0,
            dev_minor: 34,
            inode: 1235,
        }));
        let zero_inode = FileIdentity {
            dev_major: 0,
            dev_minor: 34,
            inode: 0,
        };
        assert!(!zero_inode.matches_mapping(0, 34, 0));
        assert!(!disk.matches_mapping(0, 34, 0));
    }

    #[test]
    fn read_limited_reports_complete_and_bounded_reads() {
        let path = c"/proc/self/maps";
        let outcome = read_limited(path, 1024 * 1024).expect("read /proc/self/maps completely");
        assert!(outcome.is_complete());
        assert!(!outcome.bytes.is_empty());

        let outcome = read_limited(path, 16).expect("read bounded prefix of /proc/self/maps");
        assert_eq!(outcome.status, ReadStatus::LimitReached);
        assert_eq!(outcome.bytes.len(), 16);
    }

    #[test]
    fn read_limited_handles_exact_limit() {
        // 使用内容与长度稳定的 `/proc/self/comm`，避免 `/proc/self/stat` 的计数位宽变化导致抖动。
        let path = c"/proc/self/comm";
        let full = read_limited(path, 8192).expect("read comm");
        assert!(full.is_complete());
        let exact = read_limited(path, full.bytes.len()).expect("read exact length");
        assert_eq!(exact.status, ReadStatus::Complete);
        assert_eq!(exact.bytes, full.bytes);
        let shorter = read_limited(path, full.bytes.len().saturating_sub(1)).expect("read shorter");
        if full.bytes.len() > 1 {
            assert_eq!(shorter.status, ReadStatus::LimitReached);
        }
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
