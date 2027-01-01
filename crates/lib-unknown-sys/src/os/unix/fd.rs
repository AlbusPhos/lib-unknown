// SPDX-License-Identifier: MPL-2.0

//! 文件描述符读写、关闭与定位。

use super::abi::{Mode, Off, RawFd};
use super::errno::{SysResult, as_fd, as_sys_result, as_unit, as_usize};
use crate::syscall::*;
use lib_unknown_errors::ensure;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[cfg(target_os = "macos")]
use crate::resolve::resolve_now;
#[cfg(target_os = "macos")]
use lib_unknown_errors::Error;

#[cfg(target_os = "macos")]
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::unix::fd");

#[cfg(target_os = "macos")]
fn missing(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

/// 从文件描述符读取至多 `buf.len()` 字节，返回实际读取的字节数。
///
/// 读到文件末尾时返回 `Ok(0)`；被信号打断时返回 `ErrType::SysCallRet(EINTR)`，
/// 调用方应重试（高层 [`crate::io::Read::read_exact`] 会自动重试）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::read;
///
/// let mut buf = [0u8; 16];
/// let _ = read(0, &mut buf);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可读时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn read(fd: RawFd, buf: &mut [u8]) -> SysResult<usize> {
    // SAFETY: `READ` 为合法调用号；`buf` 在调用期间有效且可写，长度如实传递，
    // 内核最多写入 `buf.len()` 字节。
    unsafe {
        as_usize(syscall3(
            constants::READ,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 向文件描述符写入 `buf` 的内容，返回实际写入的字节数（单次调用，不保证写完）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::write;
///
/// let _ = write(1, b"hi");
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或不可写时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn write(fd: RawFd, buf: &[u8]) -> SysResult<usize> {
    // SAFETY: `WRITE` 为合法调用号；`buf` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_usize(syscall3(
            constants::WRITE,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
        ))
    }
}

/// 关闭文件描述符。
///
/// 关闭后 `fd` 不再有效；调用方必须保证没有其他组件仍在使用该描述符
/// （例如另一个线程或另一个 `File` 句柄），否则会出现描述符被复用后误操作
/// 他人文件的问题。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::close;
///
/// let _ = close(3);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不是已打开的描述符时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn close(fd: RawFd) -> SysResult {
    // SAFETY: `CLOSE` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_unit(syscall1(constants::CLOSE, fd as usize)) }
}

/// 重定位文件描述符的读写偏移，返回新的绝对偏移。
///
/// `whence` 常用值为 [`flags::SEEK_SET`]、[`flags::SEEK_CUR`]、[`flags::SEEK_END`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::lseek;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = lseek(0, 0, flags::SEEK_SET);
/// ```
///
/// # Errors
///
/// - 当 `fd` 不可定位或 `whence` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn lseek(fd: RawFd, offset: Off, whence: usize) -> SysResult<Off> {
    // SAFETY: `LSEEK` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe {
        as_sys_result(syscall3(
            constants::LSEEK,
            fd as usize,
            offset as usize,
            whence,
        ))
    }
}

/// 把文件数据与元数据刷入存储设备（`fsync`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::fsync;
///
/// let _ = fsync(1);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或设备拒绝刷新时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn fsync(fd: RawFd) -> SysResult {
    // SAFETY: `FSYNC` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_unit(syscall1(constants::FSYNC, fd as usize)) }
}

/// 把文件长度截断或扩展到 `len` 字节（`ftruncate`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::ftruncate;
///
/// let _ = ftruncate(1, 0);
/// ```
///
/// # Errors
///
/// - `len` 超出 `off_t` 可表示范围时返回 [`ErrType::InvalidArg`]。
/// - 当 `fd` 不可写或文件系统拒绝该操作时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn ftruncate(fd: RawFd, len: u64) -> SysResult {
    ensure!(len <= Off::MAX as u64, ErrType::InvalidArg);
    // SAFETY: `FTRUNCATE` 为合法调用号，`fd` 与长度按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::FTRUNCATE, fd as usize, len as usize)) }
}

/// 修改文件描述符对应文件的权限位（`fchmod`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::fchmod;
///
/// let _ = fchmod(1, 0o600);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或调用方无权限时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn fchmod(fd: RawFd, mode: Mode) -> SysResult {
    // SAFETY: `FCHMOD` 为合法调用号，`fd` 与权限位按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::FCHMOD, fd as usize, mode as usize)) }
}

/// 复制文件描述符（`dup`），返回新的、关闭时不影响原描述符的 fd。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::dup;
///
/// let _ = dup(1);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或描述符耗尽时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn dup(fd: RawFd) -> SysResult<RawFd> {
    // SAFETY: `DUP` 为合法调用号，`fd` 按值传递，无指针参数。
    unsafe { as_fd(syscall1(constants::DUP, fd as usize)) }
}

/// 将 `oldfd` 复制到指定的描述符 `newfd`（`dup2`），返回 `newfd`。
///
/// 若 `newfd` 已打开则先关闭它；若 `oldfd == newfd` 且 `oldfd` 有效，则不关闭
/// 描述符并直接返回 `newfd`。x86 / x86_64 与 macOS 直接调用 `DUP2`；
/// aarch64 / riscv64 / loongarch64 没有 `DUP2` 调用号，改经 `DUP3(oldfd, newfd, 0)`
/// 实现，并在 `oldfd == newfd` 时先用 `FCNTL(F_GETFD)` 校验描述符有效性以保持
/// POSIX 语义。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::{dup2, pipe};
///
/// let (read_fd, _write_fd) = pipe().unwrap();
/// let _ = dup2(read_fd, read_fd);
/// ```
///
/// # Errors
///
/// - 当 `oldfd` 无效时返回 [`ErrType::SysCallRet`]（`EBADF`）。
/// - 当 `newfd` 超出进程描述符上限或资源不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn dup2(oldfd: RawFd, newfd: RawFd) -> SysResult<RawFd> {
    #[cfg(any(
        target_os = "macos",
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86", target_arch = "x86_64")
        )
    ))]
    // SAFETY: `DUP2` 为合法调用号，两个描述符按值传递，无指针参数。
    unsafe {
        as_fd(syscall2(constants::DUP2, oldfd as usize, newfd as usize))
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        if oldfd == newfd {
            // SAFETY: `FCNTL` 为合法调用号；`F_GETFD` 不使用 `arg` 且不写入内存，
            // 仅校验 `oldfd` 是否有效。
            unsafe {
                as_sys_result(syscall3(
                    constants::FCNTL,
                    oldfd as usize,
                    flags::F_GETFD,
                    0,
                ))?;
            }
            return Ok(newfd);
        }
        // SAFETY: `DUP3` 为合法调用号，三个参数按值传递，无指针参数；`flags` 为 0。
        unsafe { as_fd(syscall3(constants::DUP3, oldfd as usize, newfd as usize, 0)) }
    }
}

/// 将 `oldfd` 复制到 `newfd`，并以 `flags` 指定新描述符标志（`dup3`，仅 Linux / Android）。
///
/// 与 `dup2` 不同，`oldfd == newfd` 会失败并返回 `EINVAL`；`flags` 目前只接受
/// [`crate::syscall::flags::O_CLOEXEC`] 或 0，非法标志由内核拒绝。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::{dup3, pipe};
/// use lib_unknown_sys::syscall::flags;
///
/// let (read_fd, write_fd) = pipe().unwrap();
/// let _ = dup3(read_fd, write_fd, flags::O_CLOEXEC);
/// ```
///
/// # Errors
///
/// - 当 `oldfd` 无效或 `newfd` 超出上限时返回 [`ErrType::SysCallRet`]（内核 errno）。
/// - 当 `oldfd == newfd` 或 `flags` 含未知位时返回 [`ErrType::SysCallRet`]（`EINVAL`）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn dup3(oldfd: RawFd, newfd: RawFd, flags: usize) -> SysResult<RawFd> {
    // SAFETY: `DUP3` 为合法调用号，三个参数按值传递，无指针参数。
    unsafe {
        as_fd(syscall3(
            constants::DUP3,
            oldfd as usize,
            newfd as usize,
            flags,
        ))
    }
}

/// 创建匿名管道，返回 `(读端, 写端)` 文件描述符。
///
/// Linux / Android 经 `PIPE2(..., 0)` 实现；macOS 经 [`crate::resolve::resolve_now`]
/// 解析 libSystem 的 `pipe` 调用（XNU `pipe` 系统调用使用双返回值寄存器约定）。
/// 返回的两个描述符均未设置 `FD_CLOEXEC` 与 `O_NONBLOCK`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::pipe;
///
/// let (read_fd, write_fd) = pipe().unwrap();
/// let _ = (read_fd, write_fd);
/// ```
///
/// # Errors
///
/// - 当描述符耗尽或资源不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
/// - macOS 上解析不到 libSystem 的 `pipe` 时返回 [`ErrType::Other`]。
#[poly]
pub fn pipe() -> SysResult<(RawFd, RawFd)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut fds: [RawFd; 2] = [0; 2];
        // SAFETY: `PIPE2` 为合法调用号；`fds` 在调用期间有效且可写，内核最多写入
        // 两个 `c_int`；`flags` 为 0。
        unsafe {
            as_unit(syscall2(constants::PIPE2, fds.as_mut_ptr() as usize, 0))?;
        }
        Ok((fds[0], fds[1]))
    }

    #[cfg(target_os = "macos")]
    {
        type PipeFn = unsafe extern "C" fn(*mut RawFd) -> RawFd;

        // SAFETY: 解析到的符号为 libSystem `pipe`，与 `PipeFn` 的 C ABI 一致。
        let function = unsafe { resolve_now::<PipeFn>(c"pipe") }.ok_or_else(|| missing("pipe"))?;
        let mut fds: [RawFd; 2] = [0; 2];
        // SAFETY: `function` 为 libSystem `pipe`，签名与 `PipeFn` 一致；`fds` 在调用
        // 期间有效且可写，可容纳两个 `int`。
        let ret = unsafe { function(fds.as_mut_ptr()) };
        if ret != 0 {
            let code = super::errno::current_errno();
            return Err(Error::new(MODULE, ErrType::SysCallRet(code as isize)));
        }
        Ok((fds[0], fds[1]))
    }
}

/// 创建带标志的匿名管道，返回 `(读端, 写端)` 文件描述符（`pipe2`，仅 Linux / Android）。
///
/// `flags` 可包含 [`crate::syscall::flags::O_CLOEXEC`] 与
/// [`crate::syscall::flags::O_NONBLOCK`]，其余标志由内核拒绝。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::pipe2;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = pipe2(flags::O_CLOEXEC | flags::O_NONBLOCK);
/// ```
///
/// # Errors
///
/// - 当描述符耗尽、内存不足或 `flags` 含未知位时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn pipe2(flags: usize) -> SysResult<(RawFd, RawFd)> {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `PIPE2` 为合法调用号；`fds` 在调用期间有效且可写，内核最多写入
    // 两个 `c_int`。
    unsafe {
        as_unit(syscall2(constants::PIPE2, fds.as_mut_ptr() as usize, flags))?;
    }
    Ok((fds[0], fds[1]))
}

/// 对文件描述符执行 `fcntl` 控制操作，返回操作特定的非负结果。
///
/// 常用 `cmd` 见 [`flags`] 中的 `F_*` 常量：`F_GETFD` / `F_SETFD` 读取或设置
/// 描述符标志（`FD_CLOEXEC`），`F_GETFL` / `F_SETFL` 读取或设置文件状态标志
/// （如 `O_NONBLOCK`），`F_DUPFD` / `F_DUPFD_CLOEXEC` 复制描述符。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `cmd` 决定 `arg` 的解释方式：部分命令要求 `arg` 是指向调用期间有效且可读写、
/// 布局与命令匹配的内存的指针（例如文件锁与所有者相关命令）；传入非法 `cmd`、
/// 错误类型的 `arg` 或悬空指针会导致调用失败或产生非预期副作用。仅使用以整数为
/// 参数的 `cmd`（如 `F_GETFD`、`F_SETFD`、`F_GETFL`、`F_SETFL`、`F_DUPFD`）时，
/// 按值传入 `arg` 即可。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::fcntl;
/// use lib_unknown_sys::syscall::flags;
///
/// // SAFETY: `F_GETFD` 不使用 `arg`，返回描述符标志。
/// let _ = unsafe { fcntl(0, flags::F_GETFD, 0) };
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、`cmd` 不支持或参数非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub unsafe fn fcntl(fd: RawFd, cmd: usize, arg: usize) -> SysResult<isize> {
    // SAFETY: `FCNTL` 为合法调用号；`cmd` 与 `arg` 的语义及指针有效性由调用方保证。
    unsafe { as_sys_result(syscall3(constants::FCNTL, fd as usize, cmd, arg)) }
}

/// 对文件描述符执行 `ioctl` 控制操作，返回操作特定的非负结果。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `request` 决定 `arg` 的解释方式：部分请求以 `arg` 为指向调用期间有效且可读写、
/// 大小与请求匹配的用户内存指针，部分请求将 `arg` 作为整数值或输出参数。调用方
/// 必须保证 `request` 与 `arg` 的编码符合目标平台 ABI 及设备/文件类型；参数类型
/// 不匹配可能导致内存破坏或非预期副作用。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::ioctl;
///
/// // SAFETY: 仅演示调用形式；请求号 0 不是有效请求，内核返回 `ENOTTY` 且不读写 `arg`。
/// let _ = unsafe { ioctl(0, 0, 0) };
/// ```
///
/// # Errors
///
/// - 当 `fd` 不支持该请求或 `request` 非法时返回 [`ErrType::SysCallRet`]（通常为 `ENOTTY`）。
/// - 当 `arg` 指向的内存无效时返回 [`ErrType::SysCallRet`]（`EFAULT` 等内核 errno）。
#[poly]
pub unsafe fn ioctl(fd: RawFd, request: usize, arg: usize) -> SysResult<isize> {
    // SAFETY: `IOCTL` 为合法调用号；`request` 与 `arg` 的语义及指针有效性由调用方保证。
    unsafe { as_sys_result(syscall3(constants::IOCTL, fd as usize, request, arg)) }
}

/// 从 `offset` 指定的文件偏移读取至多 `buf.len()` 字节，不改变文件偏移（`pread`）。
///
/// Linux / Android 使用 `PREAD64`（i386 将偏移按低 / 高 32 位寄存器拆分传入）；
/// macOS 使用 `PREAD`。返回实际读取的字节数，读到文件末尾时返回 `Ok(0)`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::pread;
///
/// let mut buf = [0u8; 16];
/// let _ = pread(0, &mut buf, 0);
/// ```
///
/// # Errors
///
/// - `offset` 为负数时返回 [`ErrType::InvalidArg`]。
/// - 当 `fd` 无效、不可读或 `offset` 越界时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn pread(fd: RawFd, buf: &mut [u8], offset: Off) -> SysResult<usize> {
    ensure!(offset >= 0, ErrType::InvalidArg);

    #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
    // SAFETY: `PREAD64` 为合法调用号；i386 ABI 将 64 位偏移拆为低 / 高两个 32 位
    // 寄存器参数，非负 `isize` 偏移高位为 0；`buf` 在调用期间有效且可写。
    unsafe {
        as_usize(syscall5(
            constants::PREAD64,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            offset as usize,
            0,
        ))
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(target_arch = "x86")
    ))]
    // SAFETY: `PREAD64` 为合法调用号；偏移按值传递且非负；`buf` 在调用期间有效且可写。
    unsafe {
        as_usize(syscall4(
            constants::PREAD64,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            offset as usize,
        ))
    }

    #[cfg(target_os = "macos")]
    // SAFETY: `PREAD` 为合法调用号；偏移按值传递且非负；`buf` 在调用期间有效且可写。
    unsafe {
        as_usize(syscall4(
            constants::PREAD,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            offset as usize,
        ))
    }
}

/// 从 `offset` 指定的文件偏移写入 `buf` 的内容，不改变文件偏移（`pwrite`）。
///
/// Linux / Android 使用 `PWRITE64`（i386 将偏移按低 / 高 32 位寄存器拆分传入）；
/// macOS 使用 `PWRITE`。返回实际写入的字节数（单次调用，不保证写完）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::fd::pwrite;
///
/// let _ = pwrite(1, b"hi", 0);
/// ```
///
/// # Errors
///
/// - `offset` 为负数时返回 [`ErrType::InvalidArg`]。
/// - 当 `fd` 无效、不可写或 `offset` 越界时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly]
pub fn pwrite(fd: RawFd, buf: &[u8], offset: Off) -> SysResult<usize> {
    ensure!(offset >= 0, ErrType::InvalidArg);

    #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
    // SAFETY: `PWRITE64` 为合法调用号；i386 ABI 将 64 位偏移拆为低 / 高两个 32 位
    // 寄存器参数，非负 `isize` 偏移高位为 0；`buf` 在调用期间有效且可读。
    unsafe {
        as_usize(syscall5(
            constants::PWRITE64,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
            offset as usize,
            0,
        ))
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(target_arch = "x86")
    ))]
    // SAFETY: `PWRITE64` 为合法调用号；偏移按值传递且非负；`buf` 在调用期间有效且可读。
    unsafe {
        as_usize(syscall4(
            constants::PWRITE64,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
            offset as usize,
        ))
    }

    #[cfg(target_os = "macos")]
    // SAFETY: `PWRITE` 为合法调用号；偏移按值传递且非负；`buf` 在调用期间有效且可读。
    unsafe {
        as_usize(syscall4(
            constants::PWRITE,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
            offset as usize,
        ))
    }
}
