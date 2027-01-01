// SPDX-License-Identifier: MPL-2.0

//! `os::linux` 低层封装测试。
//!
//! 覆盖 epoll 的创建 / 注册 / 等待 / 修改 / 删除、事件结构 ABI 布局，
//! 以及 `prctl` 与 `tgkill` 的基本语义和错误路径。管道通过裸 `PIPE2`
//! 系统调用创建，不依赖其他封装。

#![cfg(all(feature = "sys-unix", any(target_os = "linux", target_os = "android")))]

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::linux::epoll::{EpollEvent, epoll_create1, epoll_ctl, epoll_wait};
use lib_unknown_sys::os::linux::errno::{EBADF, EINVAL, ESRCH};
use lib_unknown_sys::os::linux::process::{consts, prctl, tgkill};
use lib_unknown_sys::os::unix::abi::RawFd;
use lib_unknown_sys::os::unix::fd::{close, write};
use lib_unknown_sys::os::unix::process::{getpid, gettid};
use lib_unknown_sys::syscall::flags;
use lib_unknown_sys::syscall::{constants, syscall2};

fn pipe2() -> [RawFd; 2] {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `PIPE2` 为合法调用号；`fds` 是栈上长度足够的可写 `[i32; 2]`，
    // flags 传 0 不附加标志。
    let ret = unsafe { syscall2(constants::PIPE2, fds.as_mut_ptr() as usize, 0) };
    assert!(ret >= 0, "pipe2 failed: {ret}");
    fds
}

#[test]
fn epoll_add_wait_mod_del_roundtrip() {
    let epfd = epoll_create1(flags::EPOLL_CLOEXEC).expect("epoll_create1");
    assert!(epfd >= 0);
    let fds = pipe2();

    let event = EpollEvent::new(flags::EPOLLIN, 0x1234_5678_9abc_def0);
    epoll_ctl(epfd, flags::EPOLL_CTL_ADD, fds[0], Some(&event)).expect("epoll_ctl ADD");
    assert_eq!(write(fds[1], b"x").expect("write pipe"), 1);

    let mut events = [EpollEvent::new(0, 0)];
    let ready = epoll_wait(epfd, &mut events, 100).expect("epoll_wait");
    assert_eq!(ready, 1);
    let mask = events[0].events;
    let data = events[0].data;
    assert_ne!(mask & flags::EPOLLIN, 0, "mask={mask:#x}");
    assert_eq!(data, 0x1234_5678_9abc_def0);

    let updated = EpollEvent::new(flags::EPOLLIN, 0x55);
    epoll_ctl(epfd, flags::EPOLL_CTL_MOD, fds[0], Some(&updated)).expect("epoll_ctl MOD");

    epoll_ctl(epfd, flags::EPOLL_CTL_DEL, fds[0], None).expect("epoll_ctl DEL");

    close(fds[0]).expect("close pipe read end");
    close(fds[1]).expect("close pipe write end");
    close(epfd).expect("close epoll fd");
}

#[test]
fn epoll_errors_and_timeout() {
    let epfd = epoll_create1(0).expect("epoll_create1");
    let mut events = [EpollEvent::new(0, 0)];

    assert_eq!(epoll_wait(epfd, &mut events, 0).expect("epoll_wait"), 0);

    let mut empty: [EpollEvent; 0] = [];
    let err = epoll_wait(epfd, &mut empty, 0).expect_err("empty events slice");
    assert_eq!(err.err_type(), ErrType::SysCallRet(EINVAL as isize));

    let event = EpollEvent::new(flags::EPOLLIN, 0);
    let fds = pipe2();
    let err = epoll_ctl(epfd, 999, fds[0], Some(&event)).expect_err("invalid op");
    assert_eq!(err.err_type(), ErrType::SysCallRet(EINVAL as isize));

    let err =
        epoll_ctl(-1, flags::EPOLL_CTL_ADD, fds[0], Some(&event)).expect_err("invalid epoll fd");
    assert_eq!(err.err_type(), ErrType::SysCallRet(EBADF as isize));

    close(fds[0]).expect("close pipe read end");
    close(fds[1]).expect("close pipe write end");
    close(epfd).expect("close epoll fd");
}

#[test]
fn epoll_event_layout_matches_kernel_uapi() {
    use core::mem::{align_of, offset_of, size_of};

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(size_of::<EpollEvent>(), 12);
        assert_eq!(align_of::<EpollEvent>(), 1);
        assert_eq!(offset_of!(EpollEvent, data), 4);
    }
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    {
        assert_eq!(size_of::<EpollEvent>(), 16);
        assert_eq!(align_of::<EpollEvent>(), 8);
        assert_eq!(offset_of!(EpollEvent, data), 8);
    }
    #[cfg(target_arch = "x86")]
    {
        assert_eq!(size_of::<EpollEvent>(), 12);
        assert_eq!(align_of::<EpollEvent>(), 4);
        assert_eq!(offset_of!(EpollEvent, data), 4);
    }
}

#[test]
fn prctl_queries_dumpable_and_name() {
    // SAFETY: `PR_GET_DUMPABLE` 不接收指针参数。
    let dumpable = unsafe { prctl(consts::PR_GET_DUMPABLE, 0, 0, 0, 0) }.expect("PR_GET_DUMPABLE");
    assert!(dumpable == 0 || dumpable == 1, "dumpable={dumpable}");

    let mut buf = [0u8; 16];
    // SAFETY: `PR_GET_NAME` 向 `buf` 写入至多 16 字节，`buf` 在调用期间有效且可写。
    let ret = unsafe { prctl(consts::PR_GET_NAME, buf.as_mut_ptr() as usize, 0, 0, 0) }
        .expect("PR_GET_NAME");
    assert_eq!(ret, 0);
    let nul = buf
        .iter()
        .position(|&byte| byte == 0)
        .expect("thread name should be NUL terminated");
    assert!(nul <= 16);

    // SAFETY: 未知选项不读写任何指针参数。
    let err = unsafe { prctl(usize::MAX, 0, 0, 0, 0) }.expect_err("invalid prctl option");
    assert_eq!(err.err_type(), ErrType::SysCallRet(EINVAL as isize));
}

#[test]
fn tgkill_self_probe_and_errors() {
    let pid = getpid();
    let tid = gettid();
    assert!(pid > 0);
    assert!(tid > 0);

    tgkill(pid, tid, 0).expect("tgkill self existence check");

    let err = tgkill(pid, tid, -1).expect_err("invalid signal number");
    assert_eq!(err.err_type(), ErrType::SysCallRet(EINVAL as isize));

    let err = tgkill(i32::MAX, i32::MAX, 0).expect_err("nonexistent thread");
    assert_eq!(err.err_type(), ErrType::SysCallRet(ESRCH as isize));
}
