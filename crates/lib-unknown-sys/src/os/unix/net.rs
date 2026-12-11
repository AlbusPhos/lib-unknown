// SPDX-License-Identifier: MPL-2.0

//! 套接字操作封装。

use super::abi::RawFd;
use super::errno::{SysResult, as_fd, as_unit};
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
    // SAFETY: `ACCEPT` 为合法调用号；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32`，调用期间有效且可读写。
    let ret = unsafe {
        syscall3(
            constants::ACCEPT,
            fd as usize,
            addr_buf.as_mut_ptr() as usize,
            &mut addrlen as *mut u32 as usize,
        )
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
