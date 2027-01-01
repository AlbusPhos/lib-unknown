// SPDX-License-Identifier: MPL-2.0

//! 路径打开操作。

use super::abi::{Mode, RawFd};
use super::errno::{SysResult, as_fd, as_unit};
use crate::syscall::*;
use core::ffi::CStr;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
use super::abi::AT_FDCWD;

/// 以 `flags`/`mode` 打开 `path` 指向的路径，返回文件描述符。
///
/// aarch64/riscv64/loongarch64 上经 `OPENAT + AT_FDCWD` 实现，其余经 `OPEN` 实现。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::open;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = open(c"/tmp", flags::O_RDONLY, 0);
/// ```
///
/// # Errors
///
/// - 当路径不存在、无权限或 `flags` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn open(path: &CStr, flags: usize, mode: Mode) -> SysResult<RawFd> {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    // SAFETY: 调用号与参数顺序符合目标 ABI；`path` 为合法 NUL 结尾 C 字符串，
    // 在调用期间有效；`AT_FDCWD` 按值传递。
    unsafe {
        as_fd(syscall4(
            constants::OPENAT,
            AT_FDCWD as usize,
            path.as_ptr() as usize,
            flags,
            mode as usize,
        ))
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )))]
    // SAFETY: 调用号与参数顺序符合目标 ABI；`path` 为合法 NUL 结尾 C 字符串，
    // 在调用期间有效。
    unsafe {
        as_fd(syscall3(
            constants::OPEN,
            path.as_ptr() as usize,
            flags,
            mode as usize,
        ))
    }
}

/// 以目录文件描述符 `dirfd` 为基准打开 `path`，返回文件描述符。
///
/// `dirfd` 可传 [`crate::os::unix::abi::AT_FDCWD`] 表示相对当前工作目录。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::openat;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = openat(AT_FDCWD, c"/tmp", flags::O_RDONLY, 0);
/// ```
///
/// # Errors
///
/// - 当路径不存在、无权限或 `dirfd`/`flags` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn openat(dirfd: RawFd, path: &CStr, flags: usize, mode: Mode) -> SysResult<RawFd> {
    // SAFETY: `OPENAT` 为合法调用号；`path` 为合法 NUL 结尾 C 字符串，调用期间
    // 有效；其余参数按值传递。
    unsafe {
        as_fd(syscall4(
            constants::OPENAT,
            dirfd as usize,
            path.as_ptr() as usize,
            flags,
            mode as usize,
        ))
    }
}

/// 以目录文件描述符 `dirfd` 为基准创建目录（`mkdirat`）。
///
/// `mode` 会先与进程 `umask` 相与；`dirfd` 可传 [`crate::os::unix::abi::AT_FDCWD`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::mkdirat;
///
/// let _ = mkdirat(AT_FDCWD, c"/tmp/lib_unknown_dir", 0o777);
/// ```
///
/// # Errors
///
/// - 目录已存在、父目录不存在或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn mkdirat(dirfd: RawFd, path: &CStr, mode: Mode) -> SysResult {
    // SAFETY: `MKDIRAT` 为合法调用号；`path` 为合法 NUL 结尾字符串，调用期间有效；
    // 其余参数按值传递。
    unsafe {
        as_unit(syscall3(
            constants::MKDIRAT,
            dirfd as usize,
            path.as_ptr() as usize,
            mode as usize,
        ))
    }
}

/// 以目录文件描述符 `dirfd` 为基准删除目录项（`unlinkat`）。
///
/// `flags` 传 `0` 删除文件，传 [`flags::AT_REMOVEDIR`] 删除空目录；`dirfd` 可传
/// [`crate::os::unix::abi::AT_FDCWD`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::unlinkat;
///
/// let _ = unlinkat(AT_FDCWD, c"/tmp/lib_unknown_file", 0);
/// ```
///
/// # Errors
///
/// - 目标不存在、目录非空或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn unlinkat(dirfd: RawFd, path: &CStr, flags: usize) -> SysResult {
    // SAFETY: `UNLINKAT` 为合法调用号；`path` 为合法 NUL 结尾字符串，调用期间有效；
    // 其余参数按值传递。
    unsafe {
        as_unit(syscall3(
            constants::UNLINKAT,
            dirfd as usize,
            path.as_ptr() as usize,
            flags,
        ))
    }
}

/// 以两个目录文件描述符为基准重命名（`renameat`）。
///
/// 两个 `dirfd` 均可传 [`crate::os::unix::abi::AT_FDCWD`]；目标已存在时按内核语义覆盖（目录除外）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::renameat;
///
/// let _ = renameat(AT_FDCWD, c"/tmp/a", AT_FDCWD, c"/tmp/b");
/// ```
///
/// # Errors
///
/// - 源不存在、跨设备或目标非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn renameat(from_dirfd: RawFd, from: &CStr, to_dirfd: RawFd, to: &CStr) -> SysResult {
    // SAFETY: `RENAMEAT` 为合法调用号；两个路径均为合法 NUL 结尾字符串，调用期间有效。
    unsafe {
        as_unit(syscall4(
            constants::RENAMEAT,
            from_dirfd as usize,
            from.as_ptr() as usize,
            to_dirfd as usize,
            to.as_ptr() as usize,
        ))
    }
}

/// 以目录文件描述符 `dirfd` 为基准修改路径的权限位（`fchmodat`）。
///
/// 跟随符号链接；`dirfd` 可传 [`crate::os::unix::abi::AT_FDCWD`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::fchmodat;
///
/// let _ = fchmodat(AT_FDCWD, c"/tmp/lib_unknown_file", 0o600);
/// ```
///
/// # Errors
///
/// - 目标不存在或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn fchmodat(dirfd: RawFd, path: &CStr, mode: Mode) -> SysResult {
    // SAFETY: `FCHMODAT` 为合法调用号；`path` 为合法 NUL 结尾字符串，调用期间有效；
    // `flags` 传 0 表示跟随符号链接。
    unsafe {
        as_unit(syscall4(
            constants::FCHMODAT,
            dirfd as usize,
            path.as_ptr() as usize,
            mode as usize,
            0,
        ))
    }
}

/// 创建硬链接（`linkat`，`flags` 传 0）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::linkat;
///
/// let _ = linkat(AT_FDCWD, c"/tmp/a", AT_FDCWD, c"/tmp/b", 0);
/// ```
///
/// # Errors
///
/// - 源不存在、目标已存在、跨设备或文件系统不支持时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn linkat(
    from_dirfd: RawFd,
    from: &CStr,
    to_dirfd: RawFd,
    to: &CStr,
    flags: usize,
) -> SysResult {
    // SAFETY: `LINKAT` 为合法调用号；两个路径均为合法 NUL 结尾字符串，调用期间有效。
    unsafe {
        as_unit(syscall5(
            constants::LINKAT,
            from_dirfd as usize,
            from.as_ptr() as usize,
            to_dirfd as usize,
            to.as_ptr() as usize,
            flags,
        ))
    }
}

/// 创建符号链接（`symlinkat`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::symlinkat;
///
/// let _ = symlinkat(c"target", AT_FDCWD, c"/tmp/link");
/// ```
///
/// # Errors
///
/// - 链接路径已存在或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn symlinkat(target: &CStr, link_dirfd: RawFd, link: &CStr) -> SysResult {
    // SAFETY: `SYMLINKAT` 为合法调用号；两个路径均为合法 NUL 结尾字符串，调用期间有效。
    unsafe {
        as_unit(syscall3(
            constants::SYMLINKAT,
            target.as_ptr() as usize,
            link_dirfd as usize,
            link.as_ptr() as usize,
        ))
    }
}

/// 读取符号链接内容（`readlinkat`），返回写入 `buf` 的字节数（不含 NUL）。
///
/// 返回值等于 `buf.len()` 时表示缓冲区可能不足，调用方应扩大缓冲区重试。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - 路径不存在、不是符号链接或 `buf` 无效时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn readlinkat(dirfd: RawFd, path: &CStr, buf: &mut [u8]) -> SysResult<usize> {
    // SAFETY: `READLINKAT` 为合法调用号；`path` 为合法 NUL 结尾字符串；`buf` 在
    // 调用期间有效且可写，长度如实传递；内核最多写入 `buf.len()` 字节。
    unsafe {
        crate::os::unix::errno::as_usize(syscall4(
            constants::READLINKAT,
            dirfd as usize,
            path.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 解析绝对路径（`realpath`），把 NUL 结尾结果写入 `buf`，返回路径长度（不含 NUL）。
///
/// 通过 [`crate::resolve`] 零导入解析 libc 的 `realpath`，失败时用
/// `__errno_location` / `__error` 读取 errno；仅在 `"alloc"` 特性下使用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - 路径不存在、无权限或 `buf` 不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[cfg(all(feature = "fs", feature = "alloc"))]
pub(crate) fn realpath_into(path: &CStr, buf: &mut [u8]) -> SysResult<usize> {
    type RealpathFn = unsafe extern "C" fn(
        *const core::ffi::c_char,
        *mut core::ffi::c_char,
    ) -> *mut core::ffi::c_char;

    let realpath = {
        // SAFETY: `realpath` 的真实签名为 `char *realpath(const char *, char *)`。
        unsafe { crate::resolve::resolve_now::<RealpathFn>(c"realpath") }
    }
    .ok_or_else(|| {
        lib_unknown_errors::Error::new(lib_unknown_errors::enc_str!("os::unix::fs"), ErrType::Other)
    })?;

    // SAFETY: `path` 为合法 NUL 结尾字符串；`buf` 在调用期间有效且可写，长度如实
    // 传递；成功时返回指向 `buf` 的指针。
    let result = unsafe { realpath(path.as_ptr(), buf.as_mut_ptr().cast()) };
    if result.is_null() {
        let code = crate::os::unix::errno::current_errno();
        return Err(lib_unknown_errors::Error::new(
            lib_unknown_errors::enc_str!("os::unix::fs"),
            ErrType::SysCallRet(code as isize),
        ));
    }
    let len = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
    Ok(len)
}
