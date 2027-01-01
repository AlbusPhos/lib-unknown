// SPDX-License-Identifier: MPL-2.0

//! 稳定、std 风格的文件系统高层封装。
//!
//! 本模块位于 [`crate::io`] / [`crate::os`] 之上，提供：
//!
//! - [`File`] / [`OpenOptions`]：RAII 文件句柄，实现 [`Read`](crate::io::Read) /
//!   [`Write`](crate::io::Write) / [`Seek`](crate::io::Seek)；
//! - [`Metadata`] / [`FileType`] / [`Permissions`]：元数据与权限；
//! - [`ReadDir`] / [`DirEntry`]：目录迭代；
//! - `metadata` / `symlink_metadata` / `exists`、`read_into` / `write`、
//!   `create_dir` / `remove_dir` / `remove_file` / `rename`、`set_permissions`。
//!
//! # 路径
//!
//! [`Path`] 是**平台原生的借用路径**：Unix 上就是 [`core::ffi::CStr`]（NUL 结尾
//! 字节串），Windows 上是以 NUL 结尾的 UTF-16 `crate::os::win::path::WideStr`。
//! 所有接口接受 `P: AsRef<Path>`，与 `std::fs` 的调用形状一致；不要求堆分配，
//! 也支持任意非 UTF-8（Unix）路径。
//!
//! # Feature flags
//!
//! 需要启用 `"sys-fs"` 特性（自动包含 `"sys-io"`）。核心 API 零分配；启用 `"alloc"` 后额外
//! 提供拥有型 `PathBuf`、`DirEntry::path`、`fs::read` / `read_to_string`、
//! `read_link` / `canonicalize`。
//!
//! # Examples
//!
//! ```rust,no_run
//! use lib_unknown_sys::fs::{self, OpenOptions};
//! use lib_unknown_sys::io::{Read, Seek, SeekFrom, Write};
//!
//! #[cfg(unix)]
//! fn demo() {
//!     let mut file = OpenOptions::new()
//!         .read(true)
//!         .write(true)
//!         .create(true)
//!         .open(c"/tmp/lib_unknown_demo")
//!         .unwrap();
//!     file.write_all(b"hello").unwrap();
//!     file.seek(SeekFrom::Start(0)).unwrap();
//!     let mut buf = [0u8; 5];
//!     file.read_exact(&mut buf).unwrap();
//!     assert_eq!(&buf, b"hello");
//!     assert!(fs::metadata(c"/tmp/lib_unknown_demo").unwrap().is_file());
//!     fs::remove_file(c"/tmp/lib_unknown_demo").unwrap();
//! }
//!
//! #[cfg(not(unix))]
//! fn demo() {}
//!
//! demo();
//! ```

mod dir;
mod file;
mod metadata;
mod path;

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

pub use dir::{DirEntry, ReadDir};
pub use file::{File, OpenOptions};
pub use metadata::{FileType, Metadata, Permissions};
pub use path::Path;
#[cfg(feature = "alloc")]
pub use path::PathBuf;

use crate::io;
use crate::os::SysResult;

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::os::linux::errno;
#[cfg(target_os = "macos")]
use crate::os::macos::errno;

/// 把 `os` 层的调用结果转换为 `io` 层结果。
pub(crate) fn sys<T>(result: SysResult<T>) -> io::Result<T> {
    result.map_err(io::Error::from)
}

#[cfg(unix)]
use crate::os::unix::abi::AT_FDCWD;
#[cfg(unix)]
use crate::os::unix::{fs as raw_fs, meta as raw_meta};
#[cfg(windows)]
use crate::os::win::{file as raw_file, ops as raw_ops};

/// 返回路径对应的元数据（跟随符号链接）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// assert!(fs::metadata(c"/tmp").unwrap().is_dir());
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在或无权限时返回 [`io::Error`]（`NotFound` / `PermissionDenied` 等）。
pub fn metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_meta::metadata(path)).map(Metadata)
    }
    #[cfg(windows)]
    {
        sys(raw_file::metadata_at(path, true)).map(Metadata)
    }
}

/// 返回路径对应的元数据（不跟随符号链接）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::symlink_metadata(c"/tmp");
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在或无权限时返回 [`io::Error`]。
pub fn symlink_metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_meta::symlink_metadata(path)).map(Metadata)
    }
    #[cfg(windows)]
    {
        sys(raw_file::metadata_at(path, false)).map(Metadata)
    }
}

/// 路径是否存在（等价于 `metadata(path).is_ok()`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// assert!(fs::exists(c"/tmp"));
/// # }
/// ```
#[must_use]
pub fn exists<P: AsRef<Path>>(path: P) -> bool {
    metadata(path).is_ok()
}

/// 打开文件并把至多 `buf.len()` 字节读入 `buf`，返回实际读取的字节数。
///
/// 这是零分配版 `std::fs::read`：需要完整读取时请根据 [`Metadata::len`] 准备缓冲区，
/// 或循环调用 [`File::read`](crate::io::Read::read)。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let mut buf = [0u8; 64];
/// let _ = fs::read_into(c"/etc/hostname", &mut buf);
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在、无权限或读取失败时返回 [`io::Error`]。
pub fn read_into<P: AsRef<Path>>(path: P, buf: &mut [u8]) -> io::Result<usize> {
    use crate::io::Read;
    let mut file = File::open(path)?;
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// 创建或截断文件并写入全部内容。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::write(c"/tmp/lib_unknown_write", b"hello");
/// # }
/// ```
///
/// # Errors
///
/// - 路径不可创建、无权限或写入失败时返回 [`io::Error`]。
pub fn write<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C) -> io::Result<()> {
    use crate::io::Write;
    let mut file = File::create(path)?;
    file.write_all(contents.as_ref())
}

/// 创建目录（父目录必须已存在）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::create_dir(c"/tmp/lib_unknown_dir");
/// # }
/// ```
///
/// # Errors
///
/// - 目录已存在、父目录不存在或无权限时返回 [`io::Error`]。
pub fn create_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::mkdirat(AT_FDCWD, path, 0o777))
    }
    #[cfg(windows)]
    {
        sys(raw_ops::create_dir(path))
    }
}

/// 删除空目录。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::remove_dir(c"/tmp/lib_unknown_dir");
/// # }
/// ```
///
/// # Errors
///
/// - 目录不存在、非空或无权限时返回 [`io::Error`]。
pub fn remove_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::unlinkat(
            AT_FDCWD,
            path,
            crate::syscall::flags::AT_REMOVEDIR,
        ))
    }
    #[cfg(windows)]
    {
        sys(raw_ops::remove_dir(path))
    }
}

/// 删除文件（不删除目录）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::remove_file(c"/tmp/lib_unknown_file");
/// # }
/// ```
///
/// # Errors
///
/// - 文件不存在、目标是目录或无权限时返回 [`io::Error`]。
pub fn remove_file<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::unlinkat(AT_FDCWD, path, 0))
    }
    #[cfg(windows)]
    {
        sys(raw_ops::remove_file(path))
    }
}

/// 重命名 / 移动文件或目录（目标已存在时按平台语义覆盖）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::rename(c"/tmp/a", c"/tmp/b");
/// # }
/// ```
///
/// # Errors
///
/// - 源不存在、跨设备移动或目标非法时返回 [`io::Error`]。
pub fn rename<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<()> {
    let from = from.as_ref();
    let to = to.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::renameat(AT_FDCWD, from, AT_FDCWD, to))
    }
    #[cfg(windows)]
    {
        sys(raw_ops::rename(from, to))
    }
}

/// 修改路径对应的权限。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs::{self, Permissions};
///
/// let mut perm = fs::metadata(c"/tmp/lib_unknown_file").unwrap().permissions();
/// perm.set_readonly(true);
/// let _ = fs::set_permissions(c"/tmp/lib_unknown_file", perm);
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在或无权修改时返回 [`io::Error`]。
pub fn set_permissions<P: AsRef<Path>>(path: P, perm: Permissions) -> io::Result<()> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::fchmodat(AT_FDCWD, path, perm.mode))
    }
    #[cfg(windows)]
    {
        sys(raw_file::set_permissions_at(path, perm.readonly))
    }
}

/// 打开目录并返回迭代器。
///
/// 迭代器为无分配设计：`ReadDir::next` 返回借用迭代器内部缓冲区的 [`DirEntry`]，
/// 因此不能实现 `Iterator`（其 `Item` 无法绑定到 `&mut self` 的生命周期）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let mut entries = fs::read_dir(c"/tmp").unwrap();
/// while let Some(entry) = entries.next() {
///     let _ = entry.unwrap().file_name();
/// }
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在、不是目录或无权限时返回 [`io::Error`]。
pub fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<ReadDir> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        sys(crate::os::unix::dir::Dir::open(path)).map(|dir| ReadDir::from_raw(dir, path))
    }
    #[cfg(windows)]
    {
        sys(crate::os::win::dir::Finder::open(path)).map(|finder| ReadDir::from_raw(finder, path))
    }
}

/// 读取整个文件内容（零分配核心之外的便利接口）。
///
/// # Feature flags
///
/// 需要启用 `"alloc"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let bytes = fs::read(c"/etc/hostname").unwrap();
/// assert!(!bytes.is_empty());
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在、无权限或读取失败时返回 [`io::Error`]。
#[cfg(feature = "alloc")]
pub fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
    use crate::io::Read;

    let mut file = File::open(path)?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// 读取整个文件并按 UTF-8 解码。
///
/// # Feature flags
///
/// 需要启用 `"alloc"` 特性。
///
/// # Errors
///
/// - 路径不存在、无权限或读取失败时返回 [`io::Error`]；
/// - 内容不是合法 UTF-8 时返回 [`io::ErrorKind::InvalidData`]。
#[cfg(feature = "alloc")]
pub fn read_to_string<P: AsRef<Path>>(path: P) -> io::Result<String> {
    let bytes = read(path)?;
    String::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData))
}

/// 递归创建目录（已存在且为目录时视为成功）。
///
/// 路径长度上限与 `read_dir` 相同：Unix 4096 字节、Windows 1024 个 UTF-16 单元；
/// 超出时返回 [`io::ErrorKind::InvalidFilename`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::create_dir_all(c"/tmp/lib_unknown/a/b/c");
/// # }
/// ```
///
/// # Errors
///
/// - 路径为空以外的组件无法创建、已存在同名文件或超出长度上限时返回 [`io::Error`]。
pub fn create_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    create_dir_all_impl(path.as_ref())
}

#[cfg(unix)]
fn create_dir_all_impl(path: &Path) -> io::Result<()> {
    const MAX_PATH: usize = 4096;

    let bytes = path.to_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() + 1 > MAX_PATH {
        return Err(io::Error::new(io::ErrorKind::InvalidFilename));
    }
    let mut buf = [0u8; MAX_PATH];
    buf[..bytes.len()].copy_from_slice(bytes);
    let mut index = 1usize;
    while index <= bytes.len() {
        if index == bytes.len() || bytes[index] == b'/' {
            let saved = buf[index];
            buf[index] = 0;
            // SAFETY: 缓冲区在 `index` 处写入 NUL，内部字节来自 `CStr`（无 NUL）。
            let prefix = unsafe { core::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=index]) };
            let result = if prefix.to_bytes() == b"/" {
                Ok(())
            } else {
                raw_fs::mkdirat(AT_FDCWD, prefix, 0o777)
            };
            match result {
                Ok(()) => {}
                Err(err) if is_already_exists(&err) => {
                    if index == bytes.len()
                        && raw_meta::metadata(prefix)
                            .map(|metadata| {
                                metadata.mode & crate::syscall::flags::mode::S_IFMT
                                    != crate::syscall::flags::mode::S_IFDIR
                            })
                            .unwrap_or(true)
                    {
                        return Err(io::Error::from(err));
                    }
                }
                Err(err) => {
                    return Err(io::Error::from(err));
                }
            }
            buf[index] = saved;
        }
        index += 1;
    }
    Ok(())
}

#[cfg(windows)]
fn create_dir_all_impl(path: &Path) -> io::Result<()> {
    use crate::os::win::path::WideStr;

    const MAX_PATH: usize = 1024;
    const SEPARATOR: u16 = 0x5c;
    const ALT_SEPARATOR: u16 = 0x2f;

    let units = path.as_path_slice();
    if units.is_empty() {
        return Ok(());
    }
    if units.len() + 1 > MAX_PATH {
        return Err(io::Error::new(io::ErrorKind::InvalidFilename));
    }
    let mut buf = [0u16; MAX_PATH];
    buf[..units.len()].copy_from_slice(units);

    // 跳过盘符（`C:`）与 UNC 前缀（`\\server\share`）。
    let mut start = 1usize;
    if units.len() >= 2 && units[1] == 0x3a {
        start = 2;
    } else if units.len() >= 2 && units[0] == SEPARATOR && units[1] == SEPARATOR {
        let mut separators = 0usize;
        let mut index = 2usize;
        while index < units.len() {
            if units[index] == SEPARATOR || units[index] == ALT_SEPARATOR {
                separators += 1;
                if separators == 2 {
                    break;
                }
            }
            index += 1;
        }
        start = (index + 1).min(units.len());
    }

    let mut index = start;
    while index <= units.len() {
        if index == units.len() || units[index] == SEPARATOR || units[index] == ALT_SEPARATOR {
            let saved = buf[index];
            buf[index] = 0;
            let prefix = WideStr::from_slice_with_nul(&buf[..=index])
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidFilename))?;
            let result = raw_ops::create_dir(prefix);
            match result {
                Ok(()) => {}
                Err(err) => {
                    let error = io::Error::from(err);
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        if index == units.len()
                            && raw_file::metadata_at(prefix, true)
                                .map(|metadata| {
                                    metadata.attributes & raw_file::FILE_ATTRIBUTE_DIRECTORY == 0
                                })
                                .unwrap_or(true)
                        {
                            return Err(error);
                        }
                    } else {
                        return Err(error);
                    }
                }
            }
            buf[index] = saved;
        }
        index += 1;
    }
    Ok(())
}

/// 判断错误是否为「已存在」（Unix `EEXIST` / Windows `ERROR_ALREADY_EXISTS`）。
#[cfg(unix)]
fn is_already_exists(err: &lib_unknown_errors::Error) -> bool {
    matches!(
        err.err_type(),
        lib_unknown_errors::ErrType::SysCallRet(code) if code == errno::EEXIST as isize
    )
}

/// 递归删除目录及其全部内容（不跟随符号链接）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::remove_dir_all(c"/tmp/lib_unknown/tree");
/// # }
/// ```
///
/// # Errors
///
/// - 目录不存在、无权限或删除过程中失败时返回 [`io::Error`]。
pub fn remove_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    remove_dir_all_impl(path.as_ref())
}

fn remove_dir_all_impl(path: &Path) -> io::Result<()> {
    let mut entries = read_dir(path)?;
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let file_type = entry.file_type()?;
        #[cfg(unix)]
        let is_real_dir = file_type.is_dir();
        #[cfg(windows)]
        let is_real_dir = file_type.is_dir() && !file_type.is_symlink();

        #[cfg(unix)]
        let mut buf = [0u8; 4096];
        #[cfg(windows)]
        let mut buf = [0u16; 1024 + 260 + 2];
        let child = join_child(path, entry.file_name(), &mut buf)?;

        if is_real_dir {
            remove_dir_all_impl(child)?;
            continue;
        }
        #[cfg(windows)]
        if file_type.is_symlink() && file_type.is_dir() {
            remove_dir(child)?;
            continue;
        }
        remove_file(child)?;
    }
    remove_dir(path)
}

/// 把 `dir/name` 拼进调用方提供的缓冲区，返回借用路径。
#[cfg(unix)]
fn join_child<'a>(dir: &Path, name: &Path, buf: &'a mut [u8; 4096]) -> io::Result<&'a Path> {
    let dir = dir.to_bytes();
    let name = name.to_bytes();
    let need_separator = !dir.is_empty() && !dir.ends_with(b"/");
    let total = dir.len() + usize::from(need_separator) + name.len() + 1;
    if total > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidFilename));
    }
    buf[..dir.len()].copy_from_slice(dir);
    let mut len = dir.len();
    if need_separator {
        buf[len] = b'/';
        len += 1;
    }
    buf[len..len + name.len()].copy_from_slice(name);
    len += name.len();
    buf[len] = 0;
    // SAFETY: 已写入结尾 NUL，内部字节来自 `CStr`（无 NUL）。
    Ok(unsafe { core::ffi::CStr::from_bytes_with_nul_unchecked(&buf[..=len]) })
}

/// 把 `dir/name` 拼进调用方提供的缓冲区，返回借用路径。
#[cfg(windows)]
fn join_child<'a>(
    dir: &Path,
    name: &Path,
    buf: &'a mut [u16; 1024 + 260 + 2],
) -> io::Result<&'a Path> {
    use crate::os::win::path::WideStr;

    let dir = dir.as_path_slice();
    let name = name.as_path_slice();
    let need_separator = !dir.is_empty() && !matches!(dir.last(), Some(&0x5c) | Some(&0x2f));
    let total = dir.len() + usize::from(need_separator) + name.len() + 1;
    if total > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidFilename));
    }
    buf[..dir.len()].copy_from_slice(dir);
    let mut len = dir.len();
    if need_separator {
        buf[len] = 0x5c;
        len += 1;
    }
    buf[len..len + name.len()].copy_from_slice(name);
    len += name.len();
    buf[len] = 0;
    WideStr::from_slice_with_nul(&buf[..=len])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidFilename))
}

/// 复制文件内容与权限，返回复制的字节数。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::copy(c"/tmp/a", c"/tmp/b");
/// # }
/// ```
///
/// # Errors
///
/// - 源不存在、源是目录、目标不可写或复制失败时返回 [`io::Error`]。
pub fn copy<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<u64> {
    use crate::io::{Read, Write};

    let to = to.as_ref();
    let mut source = File::open(from)?;
    let metadata = source.metadata()?;
    if metadata.is_dir() {
        return Err(io::Error::new(io::ErrorKind::IsADirectory));
    }
    let mut destination = File::create(to)?;
    let mut buffer = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        destination.write_all(&buffer[..n])?;
        total += n as u64;
    }
    set_permissions(to, metadata.permissions())?;
    Ok(total)
}

/// 创建硬链接。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-fs"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::hard_link(c"/tmp/a", c"/tmp/b");
/// # }
/// ```
///
/// # Errors
///
/// - 源不存在、目标已存在、跨设备或文件系统不支持时返回 [`io::Error`]。
pub fn hard_link<P: AsRef<Path>, Q: AsRef<Path>>(original: P, link: Q) -> io::Result<()> {
    let original = original.as_ref();
    let link = link.as_ref();
    #[cfg(unix)]
    {
        sys(raw_fs::linkat(AT_FDCWD, original, AT_FDCWD, link, 0))
    }
    #[cfg(windows)]
    {
        sys(raw_ops::hard_link(original, link))
    }
}

/// 读取符号链接的目标路径。
///
/// # Feature flags
///
/// 需要启用 `"alloc"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::read_link(c"/tmp/link");
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在、不是符号链接或无法解析重解析点时返回 [`io::Error`]。
#[cfg(feature = "alloc")]
pub fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        let mut buf = alloc::vec![0u8; 256];
        loop {
            let len = sys(raw_fs::readlinkat(AT_FDCWD, path, &mut buf))?;
            if len < buf.len() {
                buf.truncate(len);
                return PathBuf::try_from(buf.as_slice());
            }
            if buf.len() >= 65536 {
                return Err(io::Error::new(io::ErrorKind::InvalidFilename));
            }
            buf.resize(buf.len() * 2, 0);
        }
    }
    #[cfg(windows)]
    {
        let mut buf = alloc::vec![0u8; 16 * 1024];
        let len = sys(raw_file::read_reparse_point(path, &mut buf))?;
        parse_reparse_link(&buf[..len])
    }
}

/// 解析 Windows 重解析点中的符号链接 / 挂载点目标。
#[cfg(all(windows, feature = "alloc"))]
fn parse_reparse_link(data: &[u8]) -> io::Result<PathBuf> {
    if data.len() < 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData));
    }
    let tag = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let path_base = match tag {
        // IO_REPARSE_TAG_SYMLINK
        0xA000_000C => 20usize,
        // IO_REPARSE_TAG_MOUNT_POINT
        0xA000_0003 => 16usize,
        _ => return Err(io::Error::new(io::ErrorKind::Unsupported)),
    };
    let substitute_offset = u16::from_le_bytes([data[8], data[9]]) as usize;
    let substitute_len = u16::from_le_bytes([data[10], data[11]]) as usize;
    let start = path_base + substitute_offset;
    let end = start + substitute_len;
    if !substitute_len.is_multiple_of(2) || end > data.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData));
    }
    let (pairs, _) = data[start..end].as_chunks::<2>();
    let mut units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    // 去掉 NT 对象前缀 `\??\`。
    if units.len() >= 4
        && units[0] == 0x5c
        && units[1] == 0x3f
        && units[2] == 0x3f
        && units[3] == 0x5c
    {
        units.drain(..4);
    }
    PathBuf::try_from(units.as_slice())
}

/// 把路径解析为绝对、规范化的形式（跟随符号链接）。
///
/// # Feature flags
///
/// 需要启用 `"alloc"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// # #[cfg(unix)] {
/// use lib_unknown_sys::fs;
///
/// let _ = fs::canonicalize(c"/tmp/../tmp");
/// # }
/// ```
///
/// # Errors
///
/// - 路径不存在、无权限或解析失败时返回 [`io::Error`]。
#[cfg(feature = "alloc")]
pub fn canonicalize<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        let mut buf = alloc::vec![0u8; 4096];
        let len = sys(raw_fs::realpath_into(path, &mut buf))?;
        buf.truncate(len);
        PathBuf::try_from(buf.as_slice())
    }
    #[cfg(windows)]
    {
        let mut buf = alloc::vec![0u16; 260];
        loop {
            let len = sys(raw_file::canonical_path_into(path, &mut buf))?;
            if len < buf.len() {
                buf.truncate(len);
                return final_path_to_path_buf(&buf);
            }
            if len > 32768 {
                return Err(io::Error::new(io::ErrorKind::InvalidFilename));
            }
            buf.resize(len, 0);
        }
    }
}

/// 去掉 `\\?\`（以及 `\\?\UNC\`）前缀，转换为 [`PathBuf`]。
#[cfg(all(windows, feature = "alloc"))]
fn final_path_to_path_buf(units: &[u16]) -> io::Result<PathBuf> {
    if units.starts_with(&[0x5c, 0x5c, 0x3f, 0x5c]) {
        let rest = &units[4..];
        if rest.starts_with(&[0x55, 0x4e, 0x43, 0x5c]) {
            let mut converted = Vec::with_capacity(rest.len());
            converted.extend_from_slice(&[0x5c, 0x5c]);
            converted.extend_from_slice(&rest[4..]);
            return PathBuf::try_from(converted.as_slice());
        }
        return PathBuf::try_from(rest);
    }
    PathBuf::try_from(units)
}
