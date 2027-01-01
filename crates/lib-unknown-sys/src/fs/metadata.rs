// SPDX-License-Identifier: MPL-2.0

//! 元数据、文件类型与权限。

#[cfg(unix)]
use crate::os::unix::meta as raw_meta;
#[cfg(windows)]
use crate::os::win::file as raw_file;
#[cfg(unix)]
use crate::syscall::flags::mode;

/// 文件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileType {
    #[cfg(unix)]
    pub(crate) mode: u32,
    #[cfg(windows)]
    pub(crate) attributes: u32,
}

impl FileType {
    /// 是否为普通文件。
    #[must_use]
    pub fn is_file(&self) -> bool {
        #[cfg(unix)]
        {
            self.mode & mode::S_IFMT == mode::S_IFREG
        }
        #[cfg(windows)]
        {
            self.attributes & raw_file::FILE_ATTRIBUTE_DIRECTORY == 0
                && self.attributes & raw_file::FILE_ATTRIBUTE_REPARSE_POINT == 0
        }
    }

    /// 是否为目录。
    #[must_use]
    pub fn is_dir(&self) -> bool {
        #[cfg(unix)]
        {
            self.mode & mode::S_IFMT == mode::S_IFDIR
        }
        #[cfg(windows)]
        {
            self.attributes & raw_file::FILE_ATTRIBUTE_DIRECTORY != 0
        }
    }

    /// 是否为符号链接（Windows 上为含重解析点的条目，可能包含 junction）。
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        #[cfg(unix)]
        {
            self.mode & mode::S_IFMT == mode::S_IFLNK
        }
        #[cfg(windows)]
        {
            self.attributes & raw_file::FILE_ATTRIBUTE_REPARSE_POINT != 0
        }
    }
}

/// 文件元数据。
#[cfg(unix)]
pub struct Metadata(pub(crate) raw_meta::Metadata);
/// 文件元数据。
#[cfg(windows)]
pub struct Metadata(pub(crate) raw_file::Metadata);

impl Metadata {
    /// 文件类型。
    #[must_use]
    pub fn file_type(&self) -> FileType {
        #[cfg(unix)]
        {
            FileType { mode: self.0.mode }
        }
        #[cfg(windows)]
        {
            FileType {
                attributes: self.0.attributes,
            }
        }
    }

    /// 是否为普通文件。
    #[must_use]
    pub fn is_file(&self) -> bool {
        self.file_type().is_file()
    }

    /// 是否为目录。
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.file_type().is_dir()
    }

    /// 是否为符号链接（不跟随链接本身的元数据）。
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.file_type().is_symlink()
    }

    /// 文件大小（字节）。
    #[must_use]
    pub fn len(&self) -> u64 {
        self.0.size
    }

    /// 是否为空文件。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.size == 0
    }

    /// 最后访问时间。
    ///
    /// # Feature flags
    ///
    /// 需要启用 `"sys-time"` 特性（`"sys-fs"` 会自动启用）。
    ///
    /// # Errors
    ///
    /// 平台无法提供该时间戳时返回 [`crate::io::ErrorKind::Unsupported`]。
    pub fn accessed(&self) -> crate::io::Result<crate::time::SystemTime> {
        #[cfg(unix)]
        {
            Ok(crate::time::SystemTime::from_parts(
                self.0.atime.0,
                self.0.atime.1,
            ))
        }
        #[cfg(windows)]
        {
            Ok(crate::time::SystemTime::from_filetime(self.0.access_time))
        }
    }

    /// 创建时间。
    ///
    /// Linux 仅在底层文件系统 / `statx` 提供 `btime` 时可用，否则返回
    /// [`crate::io::ErrorKind::Unsupported`]。
    ///
    /// # Feature flags
    ///
    /// 需要启用 `"sys-time"` 特性（`"sys-fs"` 会自动启用）。
    ///
    /// # Errors
    ///
    /// 平台无法提供创建时间时返回 [`crate::io::ErrorKind::Unsupported`]。
    pub fn created(&self) -> crate::io::Result<crate::time::SystemTime> {
        #[cfg(unix)]
        {
            self.0.btime.map_or_else(
                || Err(crate::io::Error::new(crate::io::ErrorKind::Unsupported)),
                |(secs, nanos)| Ok(crate::time::SystemTime::from_parts(secs, nanos)),
            )
        }
        #[cfg(windows)]
        {
            Ok(crate::time::SystemTime::from_filetime(self.0.creation_time))
        }
    }

    /// 最后修改时间。
    ///
    /// # Feature flags
    ///
    /// 需要启用 `"sys-time"` 特性（`"sys-fs"` 会自动启用）。
    ///
    /// # Errors
    ///
    /// 平台无法提供该时间戳时返回 [`crate::io::ErrorKind::Unsupported`]。
    pub fn modified(&self) -> crate::io::Result<crate::time::SystemTime> {
        #[cfg(unix)]
        {
            Ok(crate::time::SystemTime::from_parts(
                self.0.mtime.0,
                self.0.mtime.1,
            ))
        }
        #[cfg(windows)]
        {
            Ok(crate::time::SystemTime::from_filetime(self.0.write_time))
        }
    }

    /// 文件权限。
    #[must_use]
    pub fn permissions(&self) -> Permissions {
        #[cfg(unix)]
        {
            Permissions { mode: self.0.mode }
        }
        #[cfg(windows)]
        {
            Permissions {
                readonly: self.0.attributes & raw_file::FILE_ATTRIBUTE_READONLY != 0,
            }
        }
    }
}

impl core::fmt::Debug for Metadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Metadata")
            .field("file_type", &self.file_type())
            .field("len", &self.len())
            .finish()
    }
}

/// 文件权限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    #[cfg(unix)]
    pub(crate) mode: u32,
    #[cfg(windows)]
    pub(crate) readonly: bool,
}

impl Permissions {
    /// 是否只读。
    #[must_use]
    pub fn readonly(&self) -> bool {
        #[cfg(unix)]
        {
            self.mode & 0o222 == 0
        }
        #[cfg(windows)]
        {
            self.readonly
        }
    }

    /// 设置只读标志。
    ///
    /// Unix 上设为只读时清除全部写位（`0o222`），取消只读时补回属主写位（`0o200`），
    /// 与 `std::fs::Permissions` 行为一致；Windows 上对应 `FILE_ATTRIBUTE_READONLY`。
    pub fn set_readonly(&mut self, readonly: bool) {
        #[cfg(unix)]
        {
            if readonly {
                self.mode &= !0o222;
            } else {
                self.mode |= 0o200;
            }
        }
        #[cfg(windows)]
        {
            self.readonly = readonly;
        }
    }
}
