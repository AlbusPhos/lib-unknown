// SPDX-License-Identifier: MPL-2.0

//! `std::io` 风格的错误类型：种类、原始 OS 错误码与 `Result` 别名。

use core::fmt;

use lib_unknown_errors::ErrType;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::os::linux::errno;
#[cfg(target_os = "macos")]
use crate::os::macos::errno;
#[cfg(windows)]
use crate::os::win::error;

/// I/O 错误的可移植分类，命名与 `std::io::ErrorKind` 保持一致。
///
/// 该枚举未来可能新增变体，请勿穷尽匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// 实体不存在（`ENOENT`）。
    NotFound,
    /// 权限不足（`EACCES` / `EPERM`）。
    PermissionDenied,
    /// 连接被对端拒绝（`ECONNREFUSED`）。
    ConnectionRefused,
    /// 连接被对端重置（`ECONNRESET`）。
    ConnectionReset,
    /// 连接被本端中止（`ECONNABORTED`）。
    ConnectionAborted,
    /// 套接字尚未连接（`ENOTCONN`）。
    NotConnected,
    /// 地址已被占用（`EADDRINUSE`）。
    AddrInUse,
    /// 地址不可用（`EADDRNOTAVAIL`）。
    AddrNotAvailable,
    /// 管道已断开（`EPIPE`）。
    BrokenPipe,
    /// 实体已存在（`EEXIST`）。
    AlreadyExists,
    /// 操作会阻塞（`EAGAIN` / `EWOULDBLOCK`）。
    WouldBlock,
    /// 参数非法（`EINVAL`）。
    InvalidInput,
    /// 数据非法（`EILSEQ`）。
    InvalidData,
    /// 操作超时（`ETIMEDOUT`）。
    TimedOut,
    /// 写入返回 0 字节，无法继续推进。
    WriteZero,
    /// 操作被信号打断（`EINTR`）。
    Interrupted,
    /// 操作不被支持（`ENOSYS` / `EOPNOTSUPP`）。
    Unsupported,
    /// 数据提前结束。
    UnexpectedEof,
    /// 内存不足（`ENOMEM`）。
    OutOfMemory,
    /// 参数列表过长（`E2BIG`）。
    ArgumentListTooLong,
    /// 死锁（`EDEADLK`）。
    Deadlock,
    /// 目录非空（`ENOTEMPTY`）。
    DirectoryNotEmpty,
    /// 可执行文件正被占用（`ETXTBSY`）。
    ExecutableFileBusy,
    /// 文件过大（`EFBIG`）。
    FileTooLarge,
    /// 符号链接层数过多（`ELOOP`）。
    FilesystemLoop,
    /// 超出文件系统配额（`EDQUOT`）。
    FilesystemQuotaExceeded,
    /// 主机不可达（`EHOSTUNREACH`）。
    HostUnreachable,
    /// 操作正在进行中（`EINPROGRESS`）。
    InProgress,
    /// 文件名非法或过长（`ENAMETOOLONG`）。
    InvalidFilename,
    /// 目标是目录（`EISDIR`）。
    IsADirectory,
    /// 网络已断开（`ENETDOWN`）。
    NetworkDown,
    /// 网络不可达（`ENETUNREACH`）。
    NetworkUnreachable,
    /// 目标不是目录（`ENOTDIR`）。
    NotADirectory,
    /// 目标不可定位（`ESPIPE`）。
    NotSeekable,
    /// 文件系统只读（`EROFS`）。
    ReadOnlyFilesystem,
    /// 资源正忙（`EBUSY`）。
    ResourceBusy,
    /// 网络文件句柄已失效（`ESTALE`）。
    StaleNetworkFileHandle,
    /// 存储空间不足（`ENOSPC`）。
    StorageFull,
    /// 链接数过多（`EMLINK`）。
    TooManyLinks,
    /// 跨越设备（`EXDEV`）。
    CrossesDevices,
    /// 未归类的错误。
    Other,
}

impl ErrorKind {
    /// 该种类的简短英文描述，用于 [`Error`] 的 `Display` 输出。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "entity not found",
            Self::PermissionDenied => "permission denied",
            Self::ConnectionRefused => "connection refused",
            Self::ConnectionReset => "connection reset",
            Self::ConnectionAborted => "connection aborted",
            Self::NotConnected => "not connected",
            Self::AddrInUse => "address in use",
            Self::AddrNotAvailable => "address not available",
            Self::BrokenPipe => "broken pipe",
            Self::AlreadyExists => "entity already exists",
            Self::WouldBlock => "operation would block",
            Self::InvalidInput => "invalid input parameter",
            Self::InvalidData => "invalid data",
            Self::TimedOut => "timed out",
            Self::WriteZero => "write zero",
            Self::Interrupted => "operation interrupted",
            Self::Unsupported => "unsupported operation",
            Self::UnexpectedEof => "unexpected end of file",
            Self::OutOfMemory => "out of memory",
            Self::ArgumentListTooLong => "argument list too long",
            Self::Deadlock => "deadlock",
            Self::DirectoryNotEmpty => "directory not empty",
            Self::ExecutableFileBusy => "executable file busy",
            Self::FileTooLarge => "file too large",
            Self::FilesystemLoop => "too many levels of symbolic links",
            Self::FilesystemQuotaExceeded => "filesystem quota exceeded",
            Self::HostUnreachable => "host unreachable",
            Self::InProgress => "operation in progress",
            Self::InvalidFilename => "invalid filename",
            Self::IsADirectory => "is a directory",
            Self::NetworkDown => "network down",
            Self::NetworkUnreachable => "network unreachable",
            Self::NotADirectory => "not a directory",
            Self::NotSeekable => "not seekable",
            Self::ReadOnlyFilesystem => "read-only filesystem",
            Self::ResourceBusy => "resource busy",
            Self::StaleNetworkFileHandle => "stale network file handle",
            Self::StorageFull => "no storage space",
            Self::TooManyLinks => "too many links",
            Self::CrossesDevices => "cross-device link",
            Self::Other => "other error",
        }
    }
}

/// 把当前平台的原始 OS 错误码映射为 [`ErrorKind`]。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
const fn kind_from_raw(code: i32) -> ErrorKind {
    match code {
        errno::ENOENT => ErrorKind::NotFound,
        errno::EACCES | errno::EPERM => ErrorKind::PermissionDenied,
        errno::ECONNREFUSED => ErrorKind::ConnectionRefused,
        errno::ECONNRESET => ErrorKind::ConnectionReset,
        errno::ECONNABORTED => ErrorKind::ConnectionAborted,
        errno::ENOTCONN => ErrorKind::NotConnected,
        errno::EADDRINUSE => ErrorKind::AddrInUse,
        errno::EADDRNOTAVAIL => ErrorKind::AddrNotAvailable,
        errno::EPIPE => ErrorKind::BrokenPipe,
        errno::EEXIST => ErrorKind::AlreadyExists,
        // `EWOULDBLOCK` 与 `EAGAIN` 同值。
        errno::EAGAIN => ErrorKind::WouldBlock,
        errno::EINVAL => ErrorKind::InvalidInput,
        errno::EILSEQ => ErrorKind::InvalidData,
        errno::ETIMEDOUT => ErrorKind::TimedOut,
        errno::EINTR => ErrorKind::Interrupted,
        errno::ENOSYS => ErrorKind::Unsupported,
        // macOS 的 `EOPNOTSUPP`（102）与 `ENOTSUP`（45）是两个不同数值。
        #[cfg(target_os = "macos")]
        errno::ENOTSUP => ErrorKind::Unsupported,
        errno::EOPNOTSUPP => ErrorKind::Unsupported,
        errno::ENOMEM => ErrorKind::OutOfMemory,
        errno::E2BIG => ErrorKind::ArgumentListTooLong,
        errno::EDEADLK => ErrorKind::Deadlock,
        errno::ENOTEMPTY => ErrorKind::DirectoryNotEmpty,
        errno::ETXTBSY => ErrorKind::ExecutableFileBusy,
        errno::EFBIG => ErrorKind::FileTooLarge,
        errno::ELOOP => ErrorKind::FilesystemLoop,
        errno::EDQUOT => ErrorKind::FilesystemQuotaExceeded,
        errno::EHOSTUNREACH => ErrorKind::HostUnreachable,
        errno::EINPROGRESS => ErrorKind::InProgress,
        errno::ENAMETOOLONG => ErrorKind::InvalidFilename,
        errno::EISDIR => ErrorKind::IsADirectory,
        errno::ENETDOWN => ErrorKind::NetworkDown,
        errno::ENETUNREACH => ErrorKind::NetworkUnreachable,
        errno::ENOTDIR => ErrorKind::NotADirectory,
        errno::ESPIPE => ErrorKind::NotSeekable,
        errno::EROFS => ErrorKind::ReadOnlyFilesystem,
        errno::EBUSY => ErrorKind::ResourceBusy,
        errno::ESTALE => ErrorKind::StaleNetworkFileHandle,
        errno::ENOSPC => ErrorKind::StorageFull,
        errno::EMLINK => ErrorKind::TooManyLinks,
        errno::EXDEV => ErrorKind::CrossesDevices,
        _ => ErrorKind::Other,
    }
}

/// 把 Win32 / WinSock 错误码映射为 [`ErrorKind`]。
#[cfg(windows)]
const fn kind_from_raw(code: i32) -> ErrorKind {
    match code as u32 {
        error::ERROR_FILE_NOT_FOUND | error::ERROR_PATH_NOT_FOUND => ErrorKind::NotFound,
        error::ERROR_ACCESS_DENIED | error::WSAEACCES => ErrorKind::PermissionDenied,
        error::WSAECONNREFUSED => ErrorKind::ConnectionRefused,
        error::WSAECONNRESET => ErrorKind::ConnectionReset,
        error::WSAECONNABORTED => ErrorKind::ConnectionAborted,
        error::WSAENOTCONN => ErrorKind::NotConnected,
        error::WSAEADDRINUSE => ErrorKind::AddrInUse,
        error::WSAEADDRNOTAVAIL => ErrorKind::AddrNotAvailable,
        error::ERROR_BROKEN_PIPE | error::ERROR_NO_DATA => ErrorKind::BrokenPipe,
        error::ERROR_FILE_EXISTS | error::ERROR_ALREADY_EXISTS => ErrorKind::AlreadyExists,
        error::WSAEWOULDBLOCK => ErrorKind::WouldBlock,
        error::ERROR_INVALID_PARAMETER
        | error::ERROR_INVALID_NAME
        | error::ERROR_INVALID_DRIVE
        | error::ERROR_BAD_NET_NAME
        | error::ERROR_BAD_NETPATH
        | error::WSAEINVAL
        | error::ERROR_NOACCESS => ErrorKind::InvalidInput,
        error::ERROR_INVALID_DATA => ErrorKind::InvalidData,
        error::ERROR_TIMEOUT | error::ERROR_SEM_TIMEOUT | error::WSAETIMEDOUT => {
            ErrorKind::TimedOut
        }
        error::WSAEINTR | error::ERROR_OPERATION_ABORTED => ErrorKind::Interrupted,
        error::ERROR_CALL_NOT_IMPLEMENTED
        | error::ERROR_NOT_SUPPORTED
        | error::WSAEOPNOTSUPP
        | error::WSAEPROTONOSUPPORT
        | error::WSAESOCKTNOSUPPORT
        | error::WSAEPFNOSUPPORT
        | error::WSAEAFNOSUPPORT => ErrorKind::Unsupported,
        error::ERROR_HANDLE_EOF => ErrorKind::UnexpectedEof,
        error::ERROR_NOT_ENOUGH_MEMORY => ErrorKind::OutOfMemory,
        error::ERROR_DIR_NOT_EMPTY | error::WSAENOTEMPTY => ErrorKind::DirectoryNotEmpty,
        error::ERROR_FILE_TOO_LARGE => ErrorKind::FileTooLarge,
        error::WSAELOOP => ErrorKind::FilesystemLoop,
        error::ERROR_NOT_ENOUGH_QUOTA => ErrorKind::FilesystemQuotaExceeded,
        error::WSAEHOSTUNREACH => ErrorKind::HostUnreachable,
        error::WSAEINPROGRESS | error::ERROR_IO_PENDING => ErrorKind::InProgress,
        error::ERROR_FILENAME_EXCED_RANGE | error::WSAENAMETOOLONG => ErrorKind::InvalidFilename,
        error::WSAENETDOWN => ErrorKind::NetworkDown,
        error::WSAENETUNREACH => ErrorKind::NetworkUnreachable,
        error::ERROR_DIRECTORY => ErrorKind::NotADirectory,
        error::ERROR_NEGATIVE_SEEK => ErrorKind::NotSeekable,
        error::ERROR_WRITE_PROTECT => ErrorKind::ReadOnlyFilesystem,
        error::ERROR_BUSY
        | error::ERROR_SHARING_VIOLATION
        | error::ERROR_LOCK_VIOLATION
        | error::WSAEUSERS => ErrorKind::ResourceBusy,
        error::WSAESTALE | error::ERROR_NETNAME_DELETED => ErrorKind::StaleNetworkFileHandle,
        error::ERROR_HANDLE_DISK_FULL => ErrorKind::StorageFull,
        error::ERROR_TOO_MANY_LINKS => ErrorKind::TooManyLinks,
        error::ERROR_NOT_SAME_DEVICE => ErrorKind::CrossesDevices,
        _ => ErrorKind::Other,
    }
}

/// I/O 错误：可移植的 [`ErrorKind`] 加可选的原始 OS 错误码。
///
/// 零分配、`Copy`，可直接按值比较与传递。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    raw: Option<i32>,
}

impl Error {
    /// 以指定种类构造错误，不携带原始 OS 错误码。
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind, raw: None }
    }

    /// 由当前平台的原始 OS 错误码构造错误。
    ///
    /// Unix 上 `code` 为 errno；Windows 上为 `GetLastError` 返回的 Win32 错误码
    /// （按 `u32 as i32` 传入）。
    #[must_use]
    pub const fn from_raw_os_error(code: i32) -> Self {
        Self {
            kind: kind_from_raw(code),
            raw: Some(code),
        }
    }

    /// 错误的可移植种类。
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// 原始 OS 错误码；由 [`Error::new`] 构造的错误没有原始错误码。
    #[must_use]
    pub const fn raw_os_error(&self) -> Option<i32> {
        self.raw
    }
}

impl From<lib_unknown_errors::Error> for Error {
    /// 把 `os` 层的统一错误转换为 `io::Error`。
    ///
    /// 系统调用错误码会映射为 [`ErrorKind`] 并保留原始 errno；其他错误种类统一
    /// 归为 [`ErrorKind::Other`]（[`ErrType::Timeout`] 归为 [`ErrorKind::TimedOut`]）。
    fn from(err: lib_unknown_errors::Error) -> Self {
        match err.err_type() {
            ErrType::SysCallRet(code) => Self::from_raw_os_error(code as i32),
            ErrType::Timeout(_) => Self::new(ErrorKind::TimedOut),
            _ => Self::new(ErrorKind::Other),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("raw_os_error", &self.raw)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.as_str())?;
        if let Some(code) = self.raw {
            write!(f, " (os error {code})")?;
        }
        Ok(())
    }
}

impl core::error::Error for Error {}

/// `io` 层操作的结果类型。
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};

    /// 各平台上语义相同的原始错误码。
    #[cfg(unix)]
    mod codes {
        pub(super) const NOT_FOUND: i32 = super::super::errno::ENOENT;
        pub(super) const INTERRUPTED: i32 = super::super::errno::EINTR;
        pub(super) const WOULD_BLOCK: i32 = super::super::errno::EAGAIN;
        pub(super) const PERMISSION_DENIED: i32 = super::super::errno::EACCES;
    }

    /// 各平台上语义相同的原始错误码。
    #[cfg(windows)]
    mod codes {
        pub(super) const NOT_FOUND: i32 = super::super::error::ERROR_FILE_NOT_FOUND as i32;
        pub(super) const INTERRUPTED: i32 = super::super::error::WSAEINTR as i32;
        pub(super) const WOULD_BLOCK: i32 = super::super::error::WSAEWOULDBLOCK as i32;
        pub(super) const PERMISSION_DENIED: i32 = super::super::error::ERROR_ACCESS_DENIED as i32;
    }

    #[test]
    fn maps_raw_code_to_kind_and_keeps_it() {
        let error = Error::from_raw_os_error(codes::NOT_FOUND);
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(error.raw_os_error(), Some(codes::NOT_FOUND));

        let error = Error::from_raw_os_error(codes::INTERRUPTED);
        assert_eq!(error.kind(), ErrorKind::Interrupted);

        let error = Error::from_raw_os_error(codes::WOULD_BLOCK);
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn unknown_raw_code_falls_back_to_other() {
        let error = Error::from_raw_os_error(-1);
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(error.raw_os_error(), Some(-1));
    }

    #[test]
    fn converts_syscall_errors_from_os_layer() {
        let err = lib_unknown_errors::Error::new(
            lib_unknown_errors::enc_str!("test"),
            lib_unknown_errors::ErrType::SysCallRet(codes::PERMISSION_DENIED as isize),
        );
        let error = Error::from(err);
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.raw_os_error(), Some(codes::PERMISSION_DENIED));
    }

    #[test]
    fn display_mentions_kind_and_raw_code() {
        extern crate std;
        use std::string::ToString;

        assert_eq!(
            Error::from_raw_os_error(codes::NOT_FOUND).to_string(),
            "entity not found (os error 2)"
        );
        assert_eq!(Error::new(ErrorKind::WriteZero).to_string(), "write zero");
    }
}
