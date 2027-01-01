// SPDX-License-Identifier: MPL-2.0

//! Unix 扩展 trait：权限位、`OpenOptions` 原始标志、文件类型与元数据扩展字段。

use crate::io;
use crate::os::unix::abi::AT_FDCWD;
use crate::syscall::flags::mode;

use super::{FileType, Metadata, OpenOptions, Path, Permissions, sys};

/// Unix 权限位扩展。
pub trait PermissionsExt {
    /// 返回原始 `mode_t` 权限位。
    #[must_use]
    fn mode(&self) -> u32;

    /// 由原始 `mode_t` 构造权限。
    #[must_use]
    fn from_mode(mode: u32) -> Self;
}

impl PermissionsExt for Permissions {
    fn mode(&self) -> u32 {
        self.mode
    }

    fn from_mode(mode: u32) -> Self {
        Self { mode }
    }
}

/// Unix `OpenOptions` 扩展：权限位与追加的 `O_*` 标志。
pub trait OpenOptionsExt {
    /// 设置创建文件时使用的权限位（默认 `0o666`，会与 `umask` 相与）。
    fn mode(&mut self, mode: u32) -> &mut Self;

    /// 追加原始 `O_*` 标志（例如 `O_NOFOLLOW`）。
    fn custom_flags(&mut self, flags: usize) -> &mut Self;
}

impl OpenOptionsExt for OpenOptions {
    fn mode(&mut self, mode: u32) -> &mut Self {
        self.mode = mode;
        self
    }

    fn custom_flags(&mut self, flags: usize) -> &mut Self {
        self.custom_flags = flags;
        self
    }
}

/// Unix 文件类型扩展。
pub trait FileTypeExt {
    /// 是否为 FIFO。
    #[must_use]
    fn is_fifo(&self) -> bool;
    /// 是否为套接字。
    #[must_use]
    fn is_socket(&self) -> bool;
    /// 是否为块设备。
    #[must_use]
    fn is_block_device(&self) -> bool;
    /// 是否为字符设备。
    #[must_use]
    fn is_char_device(&self) -> bool;
}

impl FileTypeExt for FileType {
    fn is_fifo(&self) -> bool {
        self.mode & mode::S_IFMT == mode::S_IFIFO
    }

    fn is_socket(&self) -> bool {
        self.mode & mode::S_IFMT == mode::S_IFSOCK
    }

    fn is_block_device(&self) -> bool {
        self.mode & mode::S_IFMT == mode::S_IFBLK
    }

    fn is_char_device(&self) -> bool {
        self.mode & mode::S_IFMT == mode::S_IFCHR
    }
}

/// Unix 元数据扩展字段。
pub trait MetadataExt {
    /// 设备号。
    #[must_use]
    fn dev(&self) -> u64;
    /// inode 号。
    #[must_use]
    fn ino(&self) -> u64;
    /// 权限与类型位。
    #[must_use]
    fn mode(&self) -> u32;
    /// 硬链接数。
    #[must_use]
    fn nlink(&self) -> u64;
    /// 属主用户 ID。
    #[must_use]
    fn uid(&self) -> u32;
    /// 属主组 ID。
    #[must_use]
    fn gid(&self) -> u32;
    /// 特殊文件设备号。
    #[must_use]
    fn rdev(&self) -> u64;
    /// 文件大小。
    #[must_use]
    fn size(&self) -> u64;
    /// 推荐 I/O 块大小。
    #[must_use]
    fn blksize(&self) -> u64;
    /// 已分配块数（512 字节块）。
    #[must_use]
    fn blocks(&self) -> u64;
    /// 最后访问时间（秒）。
    #[must_use]
    fn atime(&self) -> i64;
    /// 最后访问时间的纳秒部分。
    #[must_use]
    fn atime_nsec(&self) -> i64;
    /// 最后修改时间（秒）。
    #[must_use]
    fn mtime(&self) -> i64;
    /// 最后修改时间的纳秒部分。
    #[must_use]
    fn mtime_nsec(&self) -> i64;
    /// 最后状态变更时间（秒）。
    #[must_use]
    fn ctime(&self) -> i64;
    /// 最后状态变更时间的纳秒部分。
    #[must_use]
    fn ctime_nsec(&self) -> i64;
}

impl MetadataExt for Metadata {
    fn dev(&self) -> u64 {
        self.0.dev
    }

    fn ino(&self) -> u64 {
        self.0.ino
    }

    fn mode(&self) -> u32 {
        self.0.mode
    }

    fn nlink(&self) -> u64 {
        self.0.nlink
    }

    fn uid(&self) -> u32 {
        self.0.uid
    }

    fn gid(&self) -> u32 {
        self.0.gid
    }

    fn rdev(&self) -> u64 {
        self.0.rdev
    }

    fn size(&self) -> u64 {
        self.0.size
    }

    fn blksize(&self) -> u64 {
        self.0.blksize
    }

    fn blocks(&self) -> u64 {
        self.0.blocks
    }

    fn atime(&self) -> i64 {
        self.0.atime.0
    }

    fn atime_nsec(&self) -> i64 {
        i64::from(self.0.atime.1)
    }

    fn mtime(&self) -> i64 {
        self.0.mtime.0
    }

    fn mtime_nsec(&self) -> i64 {
        i64::from(self.0.mtime.1)
    }

    fn ctime(&self) -> i64 {
        self.0.ctime.0
    }

    fn ctime_nsec(&self) -> i64 {
        i64::from(self.0.ctime.1)
    }
}

/// 创建符号链接（与 `std::os::unix::fs::symlink` 对应）。
///
/// `original` 是链接内容本身（可以指向不存在的路径），`link` 是要创建的链接路径。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::fs::unix::symlink;
///
/// let _ = symlink(c"target", c"/tmp/lib_unknown_link");
/// ```
///
/// # Errors
///
/// - 链接路径已存在或无权限时返回 [`io::Error`]。
pub fn symlink<P: AsRef<Path>, Q: AsRef<Path>>(original: P, link: Q) -> io::Result<()> {
    sys(crate::os::unix::fs::symlinkat(
        original.as_ref(),
        AT_FDCWD,
        link.as_ref(),
    ))
}
