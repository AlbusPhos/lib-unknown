// SPDX-License-Identifier: MPL-2.0

//! 目录迭代与目录项。

use crate::io;

use super::metadata::{FileType, Metadata};
use super::path::Path;

#[cfg(unix)]
use crate::os::unix::abi::RawFd;
#[cfg(unix)]
use crate::os::unix::{dir as raw_dir, meta as raw_meta};
#[cfg(windows)]
use crate::os::win::{dir as raw_dir, file as raw_file, path::WideStr};

#[cfg(feature = "alloc")]
use super::path::PathBuf;
#[cfg(unix)]
use crate::syscall::flags::mode;

/// 目录迭代器。
///
/// 无分配设计：每次 `next` 返回借用内部缓冲区的 [`DirEntry`]，因此不能实现
/// `Iterator`。
pub struct ReadDir {
    #[cfg(unix)]
    inner: raw_dir::Dir,
    #[cfg(windows)]
    inner: raw_dir::Finder,
    #[cfg(feature = "alloc")]
    dir: PathBuf,
}

impl ReadDir {
    /// 由平台迭代器与目录路径构造。
    #[cfg(unix)]
    pub(crate) fn from_raw(inner: raw_dir::Dir, path: &Path) -> Self {
        let _ = path;
        Self {
            inner,
            #[cfg(feature = "alloc")]
            dir: PathBuf::from_path(path),
        }
    }

    /// 由平台迭代器与目录路径构造。
    #[cfg(windows)]
    pub(crate) fn from_raw(inner: raw_dir::Finder, path: &Path) -> Self {
        let _ = path;
        Self {
            inner,
            #[cfg(feature = "alloc")]
            dir: PathBuf::from_path(path),
        }
    }

    /// 返回下一个目录项；到达末尾时返回 `None`。
    ///
    /// 返回的 [`DirEntry`] 借用本迭代器的内部缓冲区，下一次调用 `next` 后失效。
    ///
    /// # Errors
    ///
    /// 读取目录记录失败时返回 [`io::Error`]（随后再次调用仍可继续尝试）。
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<io::Result<DirEntry<'_>>> {
        #[cfg(unix)]
        {
            let dir_fd = self.inner.fd();
            #[cfg(feature = "alloc")]
            let dir = &self.dir;
            match self.inner.next() {
                Ok(Some(entry)) => Some(Ok(DirEntry {
                    name: entry.name,
                    file_type: entry.file_type,
                    dir_fd,
                    #[cfg(feature = "alloc")]
                    dir,
                })),
                Ok(None) => None,
                Err(err) => Some(Err(io::Error::from(err))),
            }
        }
        #[cfg(windows)]
        {
            #[cfg(feature = "alloc")]
            let dir = &self.dir;
            match self.inner.next() {
                Ok(Some(entry)) => Some(Ok(DirEntry {
                    name: entry.name,
                    attributes: entry.attributes,
                    dir_units: entry.dir,
                    #[cfg(feature = "alloc")]
                    dir,
                })),
                Ok(None) => None,
                Err(err) => Some(Err(io::Error::from(err))),
            }
        }
    }
}

/// 目录项（名称借用 [`ReadDir`] 的内部缓冲区）。
pub struct DirEntry<'a> {
    #[cfg(unix)]
    name: &'a core::ffi::CStr,
    #[cfg(unix)]
    file_type: u8,
    #[cfg(unix)]
    dir_fd: RawFd,
    #[cfg(windows)]
    name: &'a WideStr,
    #[cfg(windows)]
    attributes: u32,
    #[cfg(windows)]
    dir_units: &'a [u16],
    /// 所属目录（仅 `"alloc"` 特性下用于 [`DirEntry::path`]）。
    #[cfg(feature = "alloc")]
    dir: &'a PathBuf,
}

impl DirEntry<'_> {
    /// 条目名称（不含目录前缀）。
    #[must_use]
    pub fn file_name(&self) -> &Path {
        self.name
    }

    /// 条目完整路径（所属目录 + 名称）。
    ///
    /// # Feature flags
    ///
    /// 需要启用 `"alloc"` 特性。
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.dir.join(self.name)
    }

    /// 条目类型；Unix `d_type` 为 `DT_UNKNOWN` 时回退到 `fstatat`。
    ///
    /// # Errors
    ///
    /// 回退查询元数据失败时返回 [`io::Error`]。
    pub fn file_type(&self) -> io::Result<FileType> {
        #[cfg(unix)]
        {
            let file_mode = match self.file_type {
                1 => mode::S_IFIFO,
                2 => mode::S_IFCHR,
                4 => mode::S_IFDIR,
                6 => mode::S_IFBLK,
                8 => mode::S_IFREG,
                10 => mode::S_IFLNK,
                12 => mode::S_IFSOCK,
                _ => 0,
            };
            if file_mode != 0 {
                return Ok(FileType { mode: file_mode });
            }
            self.metadata().map(|metadata| metadata.file_type())
        }
        #[cfg(windows)]
        {
            Ok(FileType {
                attributes: self.attributes,
            })
        }
    }

    /// 返回条目元数据（不跟随符号链接）。
    ///
    /// # Errors
    ///
    /// 条目已被删除或无法查询时返回 [`io::Error`]。
    pub fn metadata(&self) -> io::Result<Metadata> {
        #[cfg(unix)]
        {
            super::sys(raw_meta::dir_entry_metadata(self.dir_fd, self.name)).map(Metadata)
        }
        #[cfg(windows)]
        {
            const PATH_BUF: usize = 1024 + 1 + 260 + 1;
            let name_units = self.name.as_path_slice();
            let mut buffer = [0u16; PATH_BUF];
            if self.dir_units.len() + name_units.len() + 2 > PATH_BUF {
                return Err(io::Error::new(io::ErrorKind::InvalidFilename));
            }
            let mut len = self.dir_units.len();
            buffer[..len].copy_from_slice(self.dir_units);
            if !matches!(self.dir_units.last(), Some(&0x5c) | Some(&0x2f)) {
                buffer[len] = u16::from(b'\\');
                len += 1;
            }
            buffer[len..len + name_units.len()].copy_from_slice(name_units);
            len += name_units.len();
            buffer[len] = 0;
            let Some(path) = WideStr::from_slice_with_nul(&buffer[..=len]) else {
                return Err(io::Error::new(io::ErrorKind::InvalidFilename));
            };
            super::sys(raw_file::metadata_at(path, false)).map(Metadata)
        }
    }
}
