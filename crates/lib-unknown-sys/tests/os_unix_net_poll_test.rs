// SPDX-License-Identifier: MPL-2.0

//! `os::unix::net` 与 `os::unix::poll` 低层封装测试。
//!
//! 覆盖 `socketpair`、`sendto`/`recvfrom`、`setsockopt`/`getsockopt`、
//! `getsockname`/`getpeername`、`shutdown`、`accept4` 与 `poll` 的基本行为。

#![cfg(all(
    unix,
    feature = "sys-unix",
    any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]

use lib_unknown_sys::os::unix::fd::close;
#[cfg(any(target_os = "linux", target_os = "android"))]
use lib_unknown_sys::os::unix::net::accept4;
use lib_unknown_sys::os::unix::net::{
    bind, getpeername, getsockname, getsockopt, recvfrom, sendto, setsockopt, shutdown, socket,
    socketpair,
};
use lib_unknown_sys::os::unix::poll::{PollFd, poll};
use lib_unknown_sys::syscall::flags;

/// 构造绑定到 `0.0.0.0:0` 的 `sockaddr_in` 原始字节（平台布局不同）。
fn sockaddr_in_any() -> [u8; 16] {
    let mut addr = [0u8; 16];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        addr[..2].copy_from_slice(&(flags::AF_INET as u16).to_ne_bytes());
    }
    #[cfg(target_os = "macos")]
    {
        addr[0] = 16;
        addr[1] = flags::AF_INET as u8;
    }
    addr
}

#[test]
fn socketpair_sendto_recvfrom_and_shutdown() {
    let (a, b) = socketpair(flags::AF_UNIX, flags::SOCK_STREAM, 0).unwrap();
    assert!(a >= 0);
    assert!(b >= 0);
    assert_ne!(a, b);

    assert_eq!(sendto(a, b"ping", 0, None).unwrap(), 4);
    let mut buf = [0u8; 8];
    let (n, addr_len) = recvfrom(b, &mut buf, 0, None).unwrap();
    assert_eq!(n, 4);
    assert_eq!(addr_len, 0);
    assert_eq!(&buf[..n], b"ping");

    assert_eq!(sendto(a, b"pong", 0, None).unwrap(), 4);
    let mut peer = [0u8; 64];
    let (n, peer_len) = recvfrom(b, &mut buf, 0, Some(&mut peer)).unwrap();
    assert_eq!(n, 4);
    assert_eq!(&buf[..n], b"pong");
    assert!(peer_len <= peer.len());

    shutdown(a, flags::SHUT_WR).unwrap();
    let (n, addr_len) = recvfrom(b, &mut buf, 0, None).unwrap();
    assert_eq!(n, 0);
    assert_eq!(addr_len, 0);

    close(a).unwrap();
    close(b).unwrap();
}

#[test]
fn setsockopt_and_getsockopt_roundtrip() {
    let fd = socket(flags::AF_INET, flags::SOCK_STREAM, 0).unwrap();
    let value = 1u32.to_ne_bytes();
    setsockopt(fd, flags::SOL_SOCKET, flags::SO_REUSEADDR, &value).unwrap();

    let mut out = [0u8; 4];
    let len = getsockopt(fd, flags::SOL_SOCKET, flags::SO_REUSEADDR, &mut out).unwrap();
    assert_eq!(len, 4);
    assert_ne!(u32::from_ne_bytes(out), 0);

    close(fd).unwrap();
}

#[test]
fn getsockname_and_getpeername() {
    let fd = socket(flags::AF_INET, flags::SOCK_STREAM, 0).unwrap();
    let addr = sockaddr_in_any();
    bind(fd, &addr).unwrap();

    let mut name = [0u8; 64];
    let len = getsockname(fd, &mut name).unwrap();
    assert_eq!(len, 16);
    assert!(name[..len].iter().any(|&byte| byte != 0));

    // 未连接套接字没有对端，getpeername 应返回内核错误。
    let err = getpeername(fd, &mut name).unwrap_err();
    let _ = err;

    close(fd).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn accept4_reports_error_on_invalid_fd() {
    let mut addr = [0u8; 64];
    let err = accept4(-1, &mut addr, flags::SOCK_CLOEXEC).unwrap_err();
    assert!(matches!(
        err.err_type(),
        lib_unknown_errors::ErrType::SysCallRet(9)
    ));
}

#[test]
fn poll_reports_ready_events_and_timeout() {
    let (a, b) = socketpair(flags::AF_UNIX, flags::SOCK_STREAM, 0).unwrap();

    let mut fds = [PollFd {
        fd: b,
        events: flags::POLLIN,
        revents: 0,
    }];
    assert_eq!(poll(&mut fds, 0).unwrap(), 0);
    assert_eq!(fds[0].revents, 0);

    // 无数据时超时返回 0。
    assert_eq!(poll(&mut fds, 10).unwrap(), 0);
    assert_eq!(fds[0].revents, 0);

    assert_eq!(sendto(a, b"x", 0, None).unwrap(), 1);
    assert_eq!(poll(&mut fds, 100).unwrap(), 1);
    assert_ne!(fds[0].revents & flags::POLLIN, 0);
    assert_eq!(fds[0].revents & flags::POLLNVAL, 0);

    let mut buf = [0u8; 1];
    let (n, _) = recvfrom(b, &mut buf, 0, None).unwrap();
    assert_eq!(n, 1);
    assert_eq!(buf, *b"x");

    close(a).unwrap();
    close(b).unwrap();
}

#[test]
fn poll_reports_invalid_descriptor() {
    // 使用远高于进程 fd 上限的正数，避免与其他并行用例新打开的 fd 竞争；
    // Linux 的 poll 对负 fd 不设置 POLLNVAL，只忽略该条目。
    let mut fds = [PollFd {
        fd: 1_000_000,
        events: flags::POLLIN,
        revents: 0,
    }];
    let ready = poll(&mut fds, 0).unwrap();
    assert_eq!(ready, 1);
    assert_ne!(fds[0].revents & flags::POLLNVAL, 0);
}
