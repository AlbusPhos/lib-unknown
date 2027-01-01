// SPDX-License-Identifier: MPL-2.0

//! 路径打开操作。

use super::abi::{AT_FDCWD, Mode, RawFd};
use super::errno::{SysResult, as_fd, as_unit};
use crate::syscall::*;
use core::ffi::{CStr, c_int};

use lib_unknown_errors::{ErrType, ensure};
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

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

/// 获取当前工作目录，把 NUL 结尾的路径写入 `buf`，返回路径长度（不含 NUL）。
///
/// Linux / Android 上直接使用 `GETCWD` 系统调用；macOS 没有对应系统调用号，
/// 通过 [`crate::resolve::resolve_now`] 解析 libSystem 的 `getcwd` 并调用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::getcwd;
///
/// let mut buf = [0u8; 4096];
/// let _ = getcwd(&mut buf);
/// ```
///
/// # Errors
///
/// - `buf` 为空时返回 [`ErrType::InvalidArg`]。
/// - 缓冲区不足以容纳完整路径时返回 [`ErrType::SysCallRet`]（`ERANGE`）或其他
///   内核 errno。
/// - 调用成功但 `buf` 中找不到结尾 NUL 时返回 [`ErrType::BufferTooSmall`]
///   （`available` 为 `buf.len()`，`required` 为 `buf.len() + 1`）。
/// - macOS 上解析不到 libSystem `getcwd` 时返回 [`ErrType::Other`]。
#[poly(inline = 0.85)]
pub fn getcwd(buf: &mut [u8]) -> SysResult<usize> {
    ensure!(!buf.is_empty(), ErrType::InvalidArg);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `GETCWD` 为合法调用号；`buf` 在调用期间有效且可写，长度如实
        // 传递；成功时内核把 NUL 结尾的路径写入 `buf`，最多写入 `buf.len()` 字节。
        let ret = unsafe { syscall2(constants::GETCWD, buf.as_mut_ptr() as usize, buf.len()) };
        super::errno::as_sys_result(ret)?;
    }
    #[cfg(target_os = "macos")]
    {
        type GetcwdFn = unsafe extern "C" fn(*mut u8, usize) -> *mut u8;

        // SAFETY: `getcwd` 的真实签名为 `char *getcwd(char *, size_t)`。
        let function =
            unsafe { crate::resolve::resolve_now::<GetcwdFn>(c"getcwd") }.ok_or_else(|| {
                lib_unknown_errors::Error::new(
                    lib_unknown_errors::enc_str!("os::unix::fs"),
                    ErrType::Other,
                )
            })?;
        // SAFETY: `buf` 在调用期间有效且可写，长度如实传递；成功时返回指向
        // `buf` 的指针，失败时返回空指针并设置 errno。
        let result = unsafe { function(buf.as_mut_ptr(), buf.len()) };
        if result.is_null() {
            let code = crate::os::unix::errno::current_errno();
            return Err(lib_unknown_errors::Error::new(
                lib_unknown_errors::enc_str!("os::unix::fs"),
                ErrType::SysCallRet(code as isize),
            ));
        }
    }

    let len = buf.iter().position(|&byte| byte == 0).ok_or_else(|| {
        lib_unknown_errors::Error::new(
            lib_unknown_errors::enc_str!("os::unix::fs"),
            ErrType::BufferTooSmall {
                required: buf.len() + 1,
                available: buf.len(),
            },
        )
    })?;
    Ok(len)
}

/// 切换当前进程的工作目录。
///
/// 该操作影响进程内的所有线程；失败时当前工作目录保持不变。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::chdir;
///
/// let _ = chdir(c"/tmp");
/// ```
///
/// # Errors
///
/// - 路径不存在、不是目录或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn chdir(path: &CStr) -> SysResult {
    // SAFETY: `CHDIR` 为合法调用号；`path` 为合法 NUL 结尾 C 字符串，调用期间
    // 有效；无其他指针参数。
    unsafe { as_unit(syscall1(constants::CHDIR, path.as_ptr() as usize)) }
}

/// 检查当前进程对 `path` 的访问权限（`access`）。
///
/// `mode` 可取 [`flags::F_OK`]、[`flags::R_OK`]、[`flags::W_OK`]、[`flags::X_OK`]
/// 的组合，按调用进程的真实用户 / 组 ID 检查。Linux / Android 的 x86 与 x86_64
/// 以及 macOS 上直接使用 `ACCESS` 系统调用；其余 Linux / Android 架构经
/// [`faccessat`]（`AT_FDCWD`、`flags = 0`）实现。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::access;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = access(c"/tmp", flags::F_OK as core::ffi::c_int);
/// ```
///
/// # Errors
///
/// - 路径不存在、权限不足或 `mode` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn access(path: &CStr, mode: c_int) -> SysResult {
    #[cfg(any(target_os = "macos", target_arch = "x86", target_arch = "x86_64"))]
    {
        // SAFETY: `ACCESS` 为合法调用号；`path` 为合法 NUL 结尾 C 字符串，调用
        // 期间有效；`mode` 按值传递。
        unsafe {
            as_unit(syscall2(
                constants::ACCESS,
                path.as_ptr() as usize,
                mode as usize,
            ))
        }
    }
    #[cfg(not(any(target_os = "macos", target_arch = "x86", target_arch = "x86_64")))]
    {
        faccessat(AT_FDCWD, path, mode, 0)
    }
}

/// 以目录文件描述符 `dirfd` 为基准检查访问权限（`faccessat`）。
///
/// `dirfd` 可传 [`crate::os::unix::abi::AT_FDCWD`]；`mode` 可取 [`flags::F_OK`]、
/// [`flags::R_OK`]、[`flags::W_OK`]、[`flags::X_OK`] 的组合，`flags` 传 `0` 或
/// [`flags::AT_EACCESS`] 等内核支持的值。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::abi::AT_FDCWD;
/// use lib_unknown_sys::os::unix::fs::faccessat;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = faccessat(AT_FDCWD, c"/tmp", flags::F_OK as core::ffi::c_int, 0);
/// ```
///
/// # Errors
///
/// - 路径不存在、权限不足、`dirfd`/`mode`/`flags` 非法或文件系统不支持时返回
///   [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn faccessat(dirfd: RawFd, path: &CStr, mode: c_int, flags: c_int) -> SysResult {
    // SAFETY: `FACCESSAT` 为合法调用号；`path` 为合法 NUL 结尾字符串，调用期间
    // 有效；其余参数按值传递。
    unsafe {
        as_unit(syscall4(
            constants::FACCESSAT,
            dirfd as usize,
            path.as_ptr() as usize,
            mode as usize,
            flags as usize,
        ))
    }
}

/// 创建目录（`mkdir`）。
///
/// 经 [`mkdirat`] 以 `AT_FDCWD` 为基准实现；`mode` 会先与进程 `umask` 相与。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::mkdir;
///
/// let _ = mkdir(c"/tmp/lib_unknown_dir", 0o777);
/// ```
///
/// # Errors
///
/// - 目录已存在、父目录不存在或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn mkdir(path: &CStr, mode: Mode) -> SysResult {
    mkdirat(AT_FDCWD, path, mode)
}

/// 删除文件或符号链接（`unlink`）。
///
/// 经 [`unlinkat`] 以 `AT_FDCWD`、`flags = 0` 实现；不能删除目录，删除目录请使用
/// [`rmdir`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::unlink;
///
/// let _ = unlink(c"/tmp/lib_unknown_file");
/// ```
///
/// # Errors
///
/// - 路径不存在、是目录或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn unlink(path: &CStr) -> SysResult {
    unlinkat(AT_FDCWD, path, 0)
}

/// 删除空目录（`rmdir`）。
///
/// 经 [`unlinkat`] 以 `AT_FDCWD`、[`flags::AT_REMOVEDIR`] 实现。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::rmdir;
///
/// let _ = rmdir(c"/tmp/lib_unknown_dir");
/// ```
///
/// # Errors
///
/// - 路径不存在、不是目录、目录非空或无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn rmdir(path: &CStr) -> SysResult {
    unlinkat(AT_FDCWD, path, flags::AT_REMOVEDIR)
}

/// 重命名文件或目录（`rename`）。
///
/// 经 [`renameat`] 以两个 `AT_FDCWD` 实现；目标已存在时按内核语义覆盖（目录除外）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fs::rename;
///
/// let _ = rename(c"/tmp/a", c"/tmp/b");
/// ```
///
/// # Errors
///
/// - 源不存在、跨设备、目标非法或权限不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn rename(old: &CStr, new: &CStr) -> SysResult {
    renameat(AT_FDCWD, old, AT_FDCWD, new)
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
#[cfg(all(feature = "sys-fs", feature = "alloc"))]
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
