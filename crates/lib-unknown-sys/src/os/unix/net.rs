// SPDX-License-Identifier: MPL-2.0

//! 套接字操作封装。

use super::abi::RawFd;
use super::errno::{SysResult, as_fd, as_sys_result, as_unit, as_usize};
use crate::syscall::*;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 创建套接字，返回文件描述符。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::socket;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = socket(flags::AF_INET, flags::SOCK_STREAM, 0);
/// ```
///
/// # Errors
///
/// - 当协议族/类型不支持时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn socket(domain: usize, ty: usize, protocol: usize) -> SysResult<RawFd> {
    // SAFETY: `SOCKET` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_fd(syscall3(constants::SOCKET, domain, ty, protocol)) }
}

/// 将套接字绑定到 `addr` 描述的地址上。
///
/// `addr` 应为 `sockaddr` 系列结构的原始字节，其长度作为 `addrlen` 传给内核；
/// 内核只会读取该切片范围内的字节。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::bind;
///
/// let addr = [0u8; 16];
/// let _ = bind(3, &addr);
/// ```
///
/// # Errors
///
/// - 当 `fd` 非套接字或地址不可用时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn bind(fd: RawFd, addr: &[u8]) -> SysResult {
    // SAFETY: `BIND` 为合法调用号；`addr` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_unit(syscall3(
            constants::BIND,
            fd as usize,
            addr.as_ptr() as usize,
            addr.len(),
        ))
    }
}

/// 使套接字进入监听状态。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::listen;
///
/// let _ = listen(3, 16);
/// ```
///
/// # Errors
///
/// - 当 `fd` 非套接字或未绑定时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn listen(fd: RawFd, backlog: usize) -> SysResult {
    // SAFETY: `LISTEN` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::LISTEN, fd as usize, backlog)) }
}

/// 接受监听套接字上的连接，返回 `(新连接 fd, 对端地址长度)`。
///
/// 对端地址写入 `addr_buf`，实际长度经内核回写；内核最多写入 `addr_buf.len()`
/// 字节。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::accept;
///
/// let mut buf = [0u8; 32];
/// let _ = accept(3, &mut buf);
/// ```
///
/// # Errors
///
/// - 当 `fd` 未监听或无待处理连接时返回 [`ErrType::SysCallRet`]（内核 errno）。
pub fn accept(fd: RawFd, addr_buf: &mut [u8]) -> SysResult<(RawFd, usize)> {
    let mut addrlen: u32 = addr_buf.len() as u32;
    // SAFETY: 调用号为平台合法的接受连接调用；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32`，调用期间有效且可读写。
    let ret = unsafe {
        #[cfg(target_arch = "x86")]
        {
            // 32 位 x86 Linux/Android 没有独立的 `accept` 调用号（364 为 `accept4`），
            // 以 `accept4(..., flags = 0)` 实现等价语义。
            syscall4(
                constants::ACCEPT4,
                fd as usize,
                addr_buf.as_mut_ptr() as usize,
                &mut addrlen as *mut u32 as usize,
                0,
            )
        }
        #[cfg(not(target_arch = "x86"))]
        {
            syscall3(
                constants::ACCEPT,
                fd as usize,
                addr_buf.as_mut_ptr() as usize,
                &mut addrlen as *mut u32 as usize,
            )
        }
    };
    let new_fd = as_fd(ret)?;
    Ok((new_fd, addrlen as usize))
}

/// 将套接字连接到 `addr` 描述的地址上。
///
/// `addr` 应为 `sockaddr` 系列结构的原始字节，其长度作为 `addrlen` 传给内核。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::connect;
///
/// let addr = [0u8; 16];
/// let _ = connect(3, &addr);
/// ```
///
/// # Errors
///
/// - 当目标不可达或连接被拒绝时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn connect(fd: RawFd, addr: &[u8]) -> SysResult {
    // SAFETY: `CONNECT` 为合法调用号；`addr` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_unit(syscall3(
            constants::CONNECT,
            fd as usize,
            addr.as_ptr() as usize,
            addr.len(),
        ))
    }
}

/// 在套接字上发送数据，可选指定目标地址。
///
/// `addr` 为 `sockaddr` 系列结构的原始字节；传 `None` 时不携带目标地址
/// （用于已连接套接字）。返回实际发送的字节数。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::sendto;
///
/// let _ = sendto(3, b"ping", 0, None);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、连接未建立或发送失败时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sendto(fd: RawFd, buf: &[u8], flags: usize, addr: Option<&[u8]>) -> SysResult<usize> {
    let (addr_ptr, addr_len) = match addr {
        Some(addr) => (addr.as_ptr() as usize, addr.len()),
        None => (0, 0),
    };
    // SAFETY: `SENDTO` 为合法调用号；`buf` 在调用期间有效且可读，长度如实传递；
    // `addr` 为 `Some` 时其指针与长度有效，为 `None` 时地址指针与长度均为 0。
    unsafe {
        as_usize(syscall6(
            constants::SENDTO,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
            flags,
            addr_ptr,
            addr_len,
        ))
    }
}

/// 从套接字接收数据，并可选写回发送方地址。
///
/// `addr_buf` 为 `Some` 时，内核将发送方 `sockaddr` 原始字节写入缓冲区，最多
/// 写入 `addr_buf.len()` 字节；返回值第二项为内核回写的实际地址长度。
/// `addr_buf` 为 `None` 时不返回地址，第二项恒为 0。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::recvfrom;
///
/// let mut buf = [0u8; 16];
/// let mut addr = [0u8; 32];
/// let _ = recvfrom(3, &mut buf, 0, Some(&mut addr));
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、连接未建立或接收失败时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn recvfrom(
    fd: RawFd,
    buf: &mut [u8],
    flags: usize,
    addr_buf: Option<&mut [u8]>,
) -> SysResult<(usize, usize)> {
    let mut addrlen: u32 = 0;
    let addr_ptr = match addr_buf {
        Some(addr) => {
            addrlen = addr.len() as u32;
            addr.as_mut_ptr() as usize
        }
        None => 0,
    };
    // SAFETY: `RECVFROM` 为合法调用号；`buf` 在调用期间有效且可写，长度如实传递；
    // `addr_buf` 为 `Some` 时地址指针与长度有效，`addrlen` 指向调用栈上的 `u32`
    // 且调用期间可读写；为 `None` 时地址指针为 0，`addrlen` 仍为有效指针。
    let ret = unsafe {
        syscall6(
            constants::RECVFROM,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            flags,
            addr_ptr,
            &mut addrlen as *mut u32 as usize,
        )
    };
    let len = as_usize(ret)?;
    Ok((len, addrlen as usize))
}

/// 设置套接字选项。
///
/// `opt` 为选项值的原始字节表示（例如 `u32::to_ne_bytes()`），其长度作为
/// `optlen` 传给内核。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::setsockopt;
/// use lib_unknown_sys::syscall::flags;
///
/// let value = 1u32.to_ne_bytes();
/// let _ = setsockopt(3, flags::SOL_SOCKET, flags::SO_REUSEADDR, &value);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、选项不支持或 `opt` 长度非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn setsockopt(fd: RawFd, level: usize, optname: usize, opt: &[u8]) -> SysResult {
    // SAFETY: `SETSOCKOPT` 为合法调用号；`opt` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_unit(syscall5(
            constants::SETSOCKOPT,
            fd as usize,
            level,
            optname,
            opt.as_ptr() as usize,
            opt.len(),
        ))
    }
}

/// 读取套接字选项。
///
/// `out` 作为选项值的输出缓冲区，内核最多写入 `out.len()` 字节；返回内核
/// 回写的实际选项长度。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::getsockopt;
/// use lib_unknown_sys::syscall::flags;
///
/// let mut out = [0u8; 4];
/// let _ = getsockopt(3, flags::SOL_SOCKET, flags::SO_REUSEADDR, &mut out);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、选项不支持或 `out` 长度非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn getsockopt(fd: RawFd, level: usize, optname: usize, out: &mut [u8]) -> SysResult<usize> {
    let mut len: u32 = out.len() as u32;
    // SAFETY: `GETSOCKOPT` 为合法调用号；`out` 在调用期间有效且可写，`len` 指向
    // 调用栈上的 `u32` 且调用期间可读写，内核最多写入 `out.len()` 字节。
    let ret = unsafe {
        syscall5(
            constants::GETSOCKOPT,
            fd as usize,
            level,
            optname,
            out.as_mut_ptr() as usize,
            &mut len as *mut u32 as usize,
        )
    };
    as_sys_result(ret)?;
    Ok(len as usize)
}

/// 关闭套接字的一个或两个方向。
///
/// `how` 常用值为 [`flags::SHUT_RD`]、[`flags::SHUT_WR`] 与 [`flags::SHUT_RDWR`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::shutdown;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = shutdown(3, flags::SHUT_RDWR);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或 `how` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn shutdown(fd: RawFd, how: usize) -> SysResult {
    // SAFETY: `SHUTDOWN` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_unit(syscall2(constants::SHUTDOWN, fd as usize, how)) }
}

/// 创建一对已相互连接的套接字，返回两个文件描述符。
///
/// 两个描述符共享同一连接，关闭其中一个不影响另一个的读写，直到对端也关闭。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::socketpair;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = socketpair(flags::AF_UNIX, flags::SOCK_STREAM, 0);
/// ```
///
/// # Errors
///
/// - 当协议族/类型不支持或文件描述符耗尽时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn socketpair(domain: usize, ty: usize, protocol: usize) -> SysResult<(RawFd, RawFd)> {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `SOCKETPAIR` 为合法调用号；`fds` 指向调用栈上可写的两个 `RawFd`
    // 槽位，内核在调用期间写入两个新描述符。
    let ret = unsafe {
        syscall4(
            constants::SOCKETPAIR,
            domain,
            ty,
            protocol,
            fds.as_mut_ptr() as usize,
        )
    };
    as_unit(ret)?;
    Ok((fds[0], fds[1]))
}

/// 获取套接字本地地址。
///
/// 内核将地址写入 `addr_buf`，最多写入 `addr_buf.len()` 字节；返回内核回写的
/// 实际地址长度。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::getsockname;
///
/// let mut addr = [0u8; 32];
/// let _ = getsockname(3, &mut addr);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效或 `addr_buf` 不可写时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn getsockname(fd: RawFd, addr_buf: &mut [u8]) -> SysResult<usize> {
    let mut addrlen: u32 = addr_buf.len() as u32;
    // SAFETY: `GETSOCKNAME` 为合法调用号；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32` 且调用期间可读写。
    let ret = unsafe {
        syscall3(
            constants::GETSOCKNAME,
            fd as usize,
            addr_buf.as_mut_ptr() as usize,
            &mut addrlen as *mut u32 as usize,
        )
    };
    as_sys_result(ret)?;
    Ok(addrlen as usize)
}

/// 获取套接字对端地址。
///
/// 内核将地址写入 `addr_buf`，最多写入 `addr_buf.len()` 字节；返回内核回写的
/// 实际地址长度。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::getpeername;
///
/// let mut addr = [0u8; 32];
/// let _ = getpeername(3, &mut addr);
/// ```
///
/// # Errors
///
/// - 当 `fd` 无效、套接字未连接或 `addr_buf` 不可写时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn getpeername(fd: RawFd, addr_buf: &mut [u8]) -> SysResult<usize> {
    let mut addrlen: u32 = addr_buf.len() as u32;
    // SAFETY: `GETPEERNAME` 为合法调用号；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32` 且调用期间可读写。
    let ret = unsafe {
        syscall3(
            constants::GETPEERNAME,
            fd as usize,
            addr_buf.as_mut_ptr() as usize,
            &mut addrlen as *mut u32 as usize,
        )
    };
    as_sys_result(ret)?;
    Ok(addrlen as usize)
}

/// 接受监听套接字上的连接，并以 `flags` 原子设置新描述符属性。
///
/// `flags` 可传 `SOCK_CLOEXEC` / `SOCK_NONBLOCK` 等；对端地址写入 `addr_buf`，
/// 实际长度经内核回写，返回值第二项为该长度。仅 Linux / Android 提供。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::net::accept4;
/// use lib_unknown_sys::syscall::flags;
///
/// let mut addr = [0u8; 32];
/// let _ = accept4(3, &mut addr, flags::SOCK_CLOEXEC);
/// ```
///
/// # Errors
///
/// - 当 `fd` 未监听、无待处理连接或 `flags` 非法时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly(inline = 0.85)]
pub fn accept4(fd: RawFd, addr_buf: &mut [u8], flags: usize) -> SysResult<(RawFd, usize)> {
    let mut addrlen: u32 = addr_buf.len() as u32;
    // SAFETY: `ACCEPT4` 为合法调用号；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32` 且调用期间可读写。
    let ret = unsafe {
        syscall4(
            constants::ACCEPT4,
            fd as usize,
            addr_buf.as_mut_ptr() as usize,
            &mut addrlen as *mut u32 as usize,
            flags,
        )
    };
    let new_fd = as_fd(ret)?;
    Ok((new_fd, addrlen as usize))
}
