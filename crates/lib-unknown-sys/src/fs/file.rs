// SPDX-License-Identifier: MPL-2.0

//! 文件句柄与打开选项。

use crate::io::{self, Read, Seek, SeekFrom, Write};

use super::metadata::{Metadata, Permissions};
use super::path::Path;
use super::sys;

#[cfg(unix)]
use crate::os::unix::abi::{AT_FDCWD, RawFd};
#[cfg(unix)]
use crate::os::unix::fd as raw_fd;
#[cfg(unix)]
use crate::os::unix::fs as raw_fs;
#[cfg(unix)]
use crate::os::unix::meta as raw_meta;
#[cfg(windows)]
use crate::os::win::abi::RawHandle;
#[cfg(windows)]
use crate::os::win::file as raw_file;
#[cfg(windows)]
use crate::os::win::handle::{self as raw_handle, Handle};
#[cfg(unix)]
use crate::syscall::flags;

/// 已打开的文件句柄，`Drop` 时自动关闭。
#[cfg(unix)]
pub struct File {
    fd: RawFd,
}

/// 已打开的文件句柄，`Drop` 时自动关闭。
#[cfg(windows)]
pub struct File {
    handle: Handle,
}

/// 打开文件的选项，语义与 `std::fs::OpenOptions` 一致。
#[derive(Clone, Debug)]
pub struct OpenOptions {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) append: bool,
    pub(crate) truncate: bool,
    pub(crate) create: bool,
    pub(crate) create_new: bool,
    /// Unix 权限位（默认 `0o666`，会与进程 `umask` 相与）。
    #[cfg(unix)]
    pub(crate) mode: u32,
    /// Unix 追加的原始 `O_*` 标志。
    #[cfg(unix)]
    pub(crate) custom_flags: usize,
}

impl OpenOptions {
    /// 创建全部选项均为 `false` 的默认配置（Unix 权限位为 `0o666`）。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            read: false,
            write: false,
            append: false,
            truncate: false,
            create: false,
            create_new: false,
            #[cfg(unix)]
            mode: 0o666,
            #[cfg(unix)]
            custom_flags: 0,
        }
    }

    /// 是否启用读访问。
    pub fn read(&mut self, read: bool) -> &mut Self {
        self.read = read;
        self
    }

    /// 是否启用写访问。
    pub fn write(&mut self, write: bool) -> &mut Self {
        self.write = write;
        self
    }

    /// 是否以追加模式写入。
    pub fn append(&mut self, append: bool) -> &mut Self {
        self.append = append;
        self
    }

    /// 打开时是否截断已有内容（要求写访问）。
    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.truncate = truncate;
        self
    }

    /// 文件不存在时是否创建。
    pub fn create(&mut self, create: bool) -> &mut Self {
        self.create = create;
        self
    }

    /// 是否要求文件必须不存在（`O_EXCL` / `CREATE_NEW`）。
    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.create_new = create_new;
        self
    }

    /// 按当前选项打开 `path`。
    ///
    /// # Feature Requirement
    ///
    /// 需要启用 `"sys-fs"` 特性。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # #[cfg(unix)] {
    /// use lib_unknown_sys::fs::OpenOptions;
    ///
    /// let _ = OpenOptions::new()
    ///     .read(true)
    ///     .write(true)
    ///     .create(true)
    ///     .open(c"/tmp/lib_unknown_open_options");
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - `truncate` 未同时启用写 / 追加访问时返回 [`io::ErrorKind::InvalidInput`]；
    /// - 文件不存在、已存在（`create_new`）、无权限或打开失败时返回 [`io::Error`]。
    pub fn open<P: AsRef<Path>>(&self, path: P) -> io::Result<File> {
        if self.truncate && !self.write && !self.append {
            return Err(io::Error::new(io::ErrorKind::InvalidInput));
        }
        let path = path.as_ref();
        #[cfg(unix)]
        {
            let access = match (self.read, self.write || self.append) {
                (true, true) => flags::O_RDWR,
                (false, true) => flags::O_WRONLY,
                _ => flags::O_RDONLY,
            };
            let mut open_flags = access | flags::O_CLOEXEC | self.custom_flags;
            if self.append {
                open_flags |= flags::O_APPEND;
            }
            if self.truncate {
                open_flags |= flags::O_TRUNC;
            }
            if self.create_new {
                open_flags |= flags::O_CREAT | flags::O_EXCL;
            } else if self.create {
                open_flags |= flags::O_CREAT;
            }
            let fd = sys(raw_fs::openat(AT_FDCWD, path, open_flags, self.mode))?;
            Ok(File { fd })
        }
        #[cfg(windows)]
        {
            let mut access = 0u32;
            if self.read {
                access |= raw_file::GENERIC_READ;
            }
            if self.write {
                access |= raw_file::GENERIC_WRITE;
            }
            if self.append {
                access |= raw_file::FILE_APPEND_DATA;
            }
            if access == 0 {
                access = raw_file::GENERIC_READ;
            }
            let disposition = if self.create_new {
                raw_file::CREATE_NEW
            } else if self.create && self.truncate {
                raw_file::CREATE_ALWAYS
            } else if self.create {
                raw_file::OPEN_ALWAYS
            } else if self.truncate {
                raw_file::TRUNCATE_EXISTING
            } else {
                raw_file::OPEN_EXISTING
            };
            let handle = sys(raw_file::open(
                path,
                access,
                raw_file::DEFAULT_SHARE,
                disposition,
                raw_file::FILE_ATTRIBUTE_NORMAL,
            ))?;
            Ok(File { handle })
        }
    }
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl File {
    /// 以只读方式打开文件。
    ///
    /// # Errors
    ///
    /// 文件不存在或无读权限时返回 [`io::Error`]。
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        OpenOptions::new().read(true).open(path)
    }

    /// 创建 / 截断文件并以只写方式打开。
    ///
    /// # Errors
    ///
    /// 无法创建或无写权限时返回 [`io::Error`]。
    pub fn create<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    }

    /// 返回默认的 [`OpenOptions`]。
    #[must_use]
    pub const fn options() -> OpenOptions {
        OpenOptions::new()
    }

    /// 返回该文件句柄对应的元数据。
    ///
    /// # Errors
    ///
    /// 句柄已关闭或文件系统拒绝查询时返回 [`io::Error`]。
    pub fn metadata(&self) -> io::Result<Metadata> {
        #[cfg(unix)]
        {
            sys(raw_meta::fd_metadata(self.fd)).map(Metadata)
        }
        #[cfg(windows)]
        {
            sys(raw_file::metadata(self.handle)).map(Metadata)
        }
    }

    /// 把文件数据与元数据刷入存储设备（Unix `fsync` / Windows `FlushFileBuffers`）。
    ///
    /// # Errors
    ///
    /// 句柄无效或设备拒绝刷新时返回 [`io::Error`]。
    pub fn sync_all(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            sys(raw_fd::fsync(self.fd))
        }
        #[cfg(windows)]
        {
            sys(raw_handle::flush(self.handle))
        }
    }

    /// 把文件长度截断或扩展到 `size` 字节。
    ///
    /// # Errors
    ///
    /// `size` 超出平台可表示范围（Windows）或文件系统拒绝该操作时返回 [`io::Error`]。
    pub fn set_len(&self, size: u64) -> io::Result<()> {
        #[cfg(unix)]
        {
            sys(raw_fd::ftruncate(self.fd, size))
        }
        #[cfg(windows)]
        {
            sys(raw_file::set_end_of_file(self.handle, size))
        }
    }

    /// 复制文件句柄（Unix `dup` / Windows `DuplicateHandle`）。
    ///
    /// # Errors
    ///
    /// 句柄无效或描述符 / 句柄资源不足时返回 [`io::Error`]。
    pub fn try_clone(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            // `F_DUPFD_CLOEXEC` 复制描述符并保留 CLOEXEC，避免泄露到 exec 子进程。
            // SAFETY: `F_DUPFD_CLOEXEC` 仅使用整数参数 `0`，无指针。
            let fd =
                sys(unsafe { raw_fd::fcntl(self.fd, crate::syscall::flags::F_DUPFD_CLOEXEC, 0) })?;
            Ok(Self {
                fd: fd as crate::os::unix::abi::RawFd,
            })
        }
        #[cfg(windows)]
        {
            let handle = sys(raw_handle::duplicate(self.handle))?;
            Ok(Self { handle })
        }
    }

    /// 修改该文件句柄对应的权限。
    ///
    /// # Errors
    ///
    /// 句柄无效或调用方无权限时返回 [`io::Error`]。
    pub fn set_permissions(&self, perm: Permissions) -> io::Result<()> {
        #[cfg(unix)]
        {
            sys(raw_fd::fchmod(self.fd, perm.mode))
        }
        #[cfg(windows)]
        {
            let metadata = sys(raw_file::metadata(self.handle))?;
            let attributes = if perm.readonly {
                metadata.attributes | raw_file::FILE_ATTRIBUTE_READONLY
            } else {
                metadata.attributes & !raw_file::FILE_ATTRIBUTE_READONLY
            };
            sys(raw_file::set_attributes(self.handle, attributes))
        }
    }
}

#[cfg(unix)]
impl File {
    /// 由原始文件描述符构造 `File`（接管所有权）。
    ///
    /// # Safety
    ///
    /// `fd` 必须是当前进程中有效、可关闭且未被其他所有者持有的文件描述符；
    /// `File` 会在 `Drop` 时关闭它。
    pub unsafe fn from_raw_fd(fd: RawFd) -> Self {
        Self { fd }
    }

    /// 返回原始文件描述符；`File` 仍持有所有权。
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    /// 放弃所有权并返回原始文件描述符（调用方负责关闭）。
    #[must_use]
    pub fn into_raw_fd(self) -> RawFd {
        let fd = self.fd;
        core::mem::forget(self);
        fd
    }
}

#[cfg(windows)]
impl File {
    /// 由原始 `HANDLE` 构造 `File`（接管所有权）。
    ///
    /// # Safety
    ///
    /// `handle` 必须是当前进程中有效、可关闭且未被其他所有者持有的内核句柄；
    /// `File` 会在 `Drop` 时用 `CloseHandle` 关闭它。
    pub unsafe fn from_raw_handle(handle: RawHandle) -> Self {
        Self {
            handle: Handle::from_raw(handle),
        }
    }

    /// 返回原始 `HANDLE`；`File` 仍持有所有权。
    #[must_use]
    pub fn as_raw_handle(&self) -> RawHandle {
        self.handle.as_raw()
    }

    /// 放弃所有权并返回原始 `HANDLE`（调用方负责关闭）。
    #[must_use]
    pub fn into_raw_handle(self) -> RawHandle {
        let handle = self.handle.as_raw();
        core::mem::forget(self);
        handle
    }
}

impl core::fmt::Debug for File {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(unix)]
        {
            f.debug_struct("File").field("fd", &self.fd).finish()
        }
        #[cfg(windows)]
        {
            f.debug_struct("File")
                .field("handle", &self.handle.as_raw())
                .finish()
        }
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            sys(raw_fd::read(self.fd, buf))
        }
        #[cfg(windows)]
        {
            sys(raw_handle::read(self.handle, buf))
        }
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            sys(raw_fd::write(self.fd, buf))
        }
        #[cfg(windows)]
        {
            sys(raw_handle::write(self.handle, buf))
        }
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        #[cfg(unix)]
        {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput);
            let (offset, whence) = match pos {
                SeekFrom::Start(n) => (isize::try_from(n).map_err(|_| invalid())?, flags::SEEK_SET),
                SeekFrom::End(n) => (isize::try_from(n).map_err(|_| invalid())?, flags::SEEK_END),
                SeekFrom::Current(n) => {
                    (isize::try_from(n).map_err(|_| invalid())?, flags::SEEK_CUR)
                }
            };
            let new = sys(raw_fd::lseek(self.fd, offset, whence))?;
            Ok(new as u64)
        }
        #[cfg(windows)]
        {
            let (distance, method) = match pos {
                SeekFrom::Start(n) => (
                    i64::try_from(n).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput))?,
                    raw_file::FILE_BEGIN,
                ),
                SeekFrom::End(n) => (n, raw_file::FILE_END),
                SeekFrom::Current(n) => (n, raw_file::FILE_CURRENT),
            };
            sys(raw_file::set_pointer(self.handle, distance, method))
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = raw_fd::close(self.fd);
        }
        #[cfg(windows)]
        {
            let _ = raw_handle::close(self.handle);
        }
    }
}
