// SPDX-License-Identifier: MPL-2.0

//! 套接字操作封装。

use super::{SysResult, as_sys_result};
use crate::syscall::*;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 创建套接字，返回文件描述符。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::{flags, sys_socket};
///
/// let _ = sys_socket(flags::AF_INET, flags::SOCK_STREAM, 0);
/// ```
///
/// # Errors
///
/// - 当协议族/类型不支持时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_socket(domain: usize, ty: usize, protocol: usize) -> SysResult {
    // SAFETY: `SOCKET` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_sys_result(syscall3(constants::SOCKET, domain, ty, protocol)) }
}

/// 将套接字绑定到 `addr` 描述的地址上。
///
/// `addr` 应为 `sockaddr` 系列结构的原始字节。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_bind;
///
/// let addr = [0u8; 16];
/// let _ = sys_bind(3, &addr);
/// ```
///
/// # Errors
///
/// - 当 `fd` 非套接字或地址不可用时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_bind(fd: usize, addr: &[u8]) -> SysResult {
    // SAFETY: `BIND` 为合法调用号；`addr` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_sys_result(syscall3(
            constants::BIND,
            fd,
            addr.as_ptr() as usize,
            addr.len(),
        ))
    }
}

/// 使套接字进入监听状态。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_listen;
///
/// let _ = sys_listen(3, 16);
/// ```
///
/// # Errors
///
/// - 当 `fd` 非套接字或未绑定时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.9)]
pub fn sys_listen(fd: usize, backlog: usize) -> SysResult {
    // SAFETY: `LISTEN` 为合法调用号，所有参数按值传递，无指针参数。
    unsafe { as_sys_result(syscall2(constants::LISTEN, fd, backlog)) }
}

/// 接受监听套接字上的连接，返回 `(新连接 fd, 对端地址长度)`。
///
/// 对端地址写入 `addr_buf`，实际长度经内核回写。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_accept;
///
/// let mut buf = [0u8; 32];
/// let _ = sys_accept(3, &mut buf);
/// ```
///
/// # Errors
///
/// - 当 `fd` 未监听或无待处理连接时返回 [`ErrType::SysCallRet`]（内核 errno）。
pub fn sys_accept(fd: usize, addr_buf: &mut [u8]) -> SysResult<(usize, usize)> {
    let mut addrlen: u32 = addr_buf.len() as u32;
    // SAFETY: `ACCEPT` 为合法调用号；`addr_buf` 在调用期间有效且可写，
    // `addrlen` 指向调用栈上的 `u32`，调用期间有效且可读写。
    let ret = unsafe {
        syscall3(
            constants::ACCEPT,
            fd,
            addr_buf.as_mut_ptr() as usize,
            &mut addrlen as *mut u32 as usize,
        )
    };
    let new_fd = as_sys_result(ret)?;
    Ok((new_fd, addrlen as usize))
}

/// 将套接字连接到 `addr` 描述的地址上。
///
/// # Feature Requirement
///
/// 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::syscall::sys_connect;
///
/// let addr = [0u8; 16];
/// let _ = sys_connect(3, &addr);
/// ```
///
/// # Errors
///
/// - 当目标不可达或连接被拒绝时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sys_connect(fd: usize, addr: &[u8]) -> SysResult {
    // SAFETY: `CONNECT` 为合法调用号；`addr` 在调用期间有效且可读，长度如实传递。
    unsafe {
        as_sys_result(syscall3(
            constants::CONNECT,
            fd,
            addr.as_ptr() as usize,
            addr.len(),
        ))
    }
}
