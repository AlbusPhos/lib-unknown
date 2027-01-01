// SPDX-License-Identifier: MPL-2.0

//! `os::unix::fd` 低层文件描述符控制封装测试。
//!
//! 覆盖管道创建与读写、`fcntl` 描述符/状态标志、`pread` / `pwrite` 定位读写、
//! `dup2` / `dup3` 复制语义以及错误路径。

#![cfg(all(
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

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::unix::abi::RawFd;
use lib_unknown_sys::os::unix::fd;
use lib_unknown_sys::os::unix::fs as unix_fs;
use lib_unknown_sys::syscall::flags;

// Linux 与 macOS 的 EBADF / EINVAL / ENOTTY 取值一致。
const EBADF: isize = 9;
#[cfg(any(target_os = "linux", target_os = "android"))]
const EINVAL: isize = 22;
const ENOTTY: isize = 25;

/// 用例独占的临时文件路径，析构时删除文件。
struct TempPath(PathBuf);

impl TempPath {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "lib_unknown_sys_fd_{tag}_{}_{id}.tmp",
            std::process::id()
        ));
        Self(path)
    }

    fn open_rw(&self) -> RawFd {
        let path = CString::new(self.0.as_os_str().as_bytes()).unwrap();
        unix_fs::open(
            &path,
            flags::O_RDWR | flags::O_CREAT | flags::O_TRUNC,
            0o600,
        )
        .unwrap()
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn pipe_roundtrip_and_close() {
    let (read_fd, write_fd) = fd::pipe().unwrap();
    assert!(read_fd >= 0);
    assert!(write_fd >= 0);
    assert_ne!(read_fd, write_fd);

    assert_eq!(fd::write(write_fd, b"hello").unwrap(), 5);
    let mut buf = [0u8; 5];
    assert_eq!(fd::read(read_fd, &mut buf).unwrap(), 5);
    assert_eq!(&buf, b"hello");

    fd::close(write_fd).unwrap();
    // 写端全部关闭后读端返回 EOF。
    assert_eq!(fd::read(read_fd, &mut buf).unwrap(), 0);
    fd::close(read_fd).unwrap();
}

#[test]
fn fcntl_fd_status_flags_and_dupfd() {
    let (read_fd, write_fd) = fd::pipe().unwrap();

    // SAFETY: `F_GETFD` 不使用 `arg`，读取的 fd 由本用例持有且有效。
    let initial = unsafe { fd::fcntl(read_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(initial & flags::FD_CLOEXEC, 0);

    // SAFETY: `F_SETFD` 的 `arg` 为整数值描述符标志，fd 有效。
    unsafe { fd::fcntl(read_fd, flags::F_SETFD, flags::FD_CLOEXEC) }.unwrap();
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let cloexec = unsafe { fd::fcntl(read_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(cloexec & flags::FD_CLOEXEC, flags::FD_CLOEXEC);
    // SAFETY: `F_SETFD` 的 `arg` 为整数值描述符标志，fd 有效。
    unsafe { fd::fcntl(read_fd, flags::F_SETFD, 0) }.unwrap();
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let cleared = unsafe { fd::fcntl(read_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(cleared & flags::FD_CLOEXEC, 0);

    // SAFETY: `F_GETFL` 不使用 `arg`，fd 有效。
    let status = unsafe { fd::fcntl(read_fd, flags::F_GETFL, 0) }.unwrap() as usize;
    assert_eq!(status & flags::O_NONBLOCK, 0);
    // SAFETY: `F_SETFL` 的 `arg` 为整数值文件状态标志，fd 有效。
    unsafe { fd::fcntl(read_fd, flags::F_SETFL, status | flags::O_NONBLOCK) }.unwrap();
    // SAFETY: `F_GETFL` 不使用 `arg`，fd 有效。
    let nonblock = unsafe { fd::fcntl(read_fd, flags::F_GETFL, 0) }.unwrap() as usize;
    assert_eq!(nonblock & flags::O_NONBLOCK, flags::O_NONBLOCK);
    // SAFETY: `F_SETFL` 的 `arg` 为整数值文件状态标志，fd 有效。
    unsafe { fd::fcntl(read_fd, flags::F_SETFL, status) }.unwrap();
    // SAFETY: `F_GETFL` 不使用 `arg`，fd 有效。
    let restored = unsafe { fd::fcntl(read_fd, flags::F_GETFL, 0) }.unwrap() as usize;
    assert_eq!(restored & flags::O_NONBLOCK, 0);

    // SAFETY: `F_DUPFD_CLOEXEC` 的 `arg` 为最小新描述符编号，fd 有效。
    let dup_fd = unsafe { fd::fcntl(read_fd, flags::F_DUPFD_CLOEXEC, 10) }.unwrap() as RawFd;
    assert!(dup_fd >= 10);
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let dup_flags = unsafe { fd::fcntl(dup_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(dup_flags & flags::FD_CLOEXEC, flags::FD_CLOEXEC);

    // SAFETY: `F_GETFD` 不使用 `arg`，-1 为无效描述符，内核返回 EBADF。
    let err = unsafe { fd::fcntl(-1, flags::F_GETFD, 0) }.unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(EBADF));

    fd::close(dup_fd).unwrap();
    fd::close(read_fd).unwrap();
    fd::close(write_fd).unwrap();
}

#[test]
fn pread_pwrite_keep_offset_and_reject_negative() {
    let temp = TempPath::new("pread_pwrite");
    let raw_fd = temp.open_rw();

    assert_eq!(fd::pwrite(raw_fd, b"abcdef", 0).unwrap(), 6);
    let mut middle = [0u8; 3];
    assert_eq!(fd::pread(raw_fd, &mut middle, 2).unwrap(), 3);
    assert_eq!(&middle, b"cde");

    // pread / pwrite 不改变共享文件偏移（初始为 0）。
    let mut head = [0u8; 2];
    assert_eq!(fd::read(raw_fd, &mut head).unwrap(), 2);
    assert_eq!(&head, b"ab");

    assert_eq!(fd::pwrite(raw_fd, b"XY", 1).unwrap(), 2);
    let mut overwritten = [0u8; 2];
    assert_eq!(fd::pread(raw_fd, &mut overwritten, 1).unwrap(), 2);
    assert_eq!(&overwritten, b"XY");

    let err = fd::pread(raw_fd, &mut middle, -1).unwrap_err();
    assert_eq!(err.err_type(), ErrType::InvalidArg);
    let err = fd::pwrite(raw_fd, b"z", -1).unwrap_err();
    assert_eq!(err.err_type(), ErrType::InvalidArg);

    fd::close(raw_fd).unwrap();
}

#[test]
fn dup2_same_fd_and_overwrite_target() {
    let (read_fd, write_fd) = fd::pipe().unwrap();

    // POSIX: oldfd == newfd 且描述符有效时直接返回 newfd。
    assert_eq!(fd::dup2(read_fd, read_fd).unwrap(), read_fd);

    // 无效描述符即使 oldfd == newfd 也应失败。
    let err = fd::dup2(-1, -1).unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(EBADF));

    let target = fd::dup(read_fd).unwrap();
    assert_eq!(fd::dup2(read_fd, target).unwrap(), target);

    assert_eq!(fd::write(write_fd, b"pipe").unwrap(), 4);
    let mut buf = [0u8; 4];
    assert_eq!(fd::read(target, &mut buf).unwrap(), 4);
    assert_eq!(&buf, b"pipe");

    // 关闭副本不影响原读端。
    fd::close(target).unwrap();
    assert_eq!(fd::write(write_fd, b"ok").unwrap(), 2);
    let mut short = [0u8; 2];
    assert_eq!(fd::read(read_fd, &mut short).unwrap(), 2);
    assert_eq!(&short, b"ok");

    // dup2 覆盖一个指向不同打开文件描述的目标 fd。
    let spare = fd::dup(read_fd).unwrap();
    assert_eq!(fd::dup2(write_fd, spare).unwrap(), spare);
    assert_eq!(fd::write(spare, b"z").unwrap(), 1);
    let mut one = [0u8; 1];
    assert_eq!(fd::read(read_fd, &mut one).unwrap(), 1);
    assert_eq!(&one, b"z");

    fd::close(spare).unwrap();
    fd::close(write_fd).unwrap();
    fd::close(read_fd).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn dup3_sets_flags_and_rejects_same_fd() {
    let (read_fd, write_fd) = fd::pipe().unwrap();
    let target = fd::dup(read_fd).unwrap();

    // flags 为 0 时清除目标上的 FD_CLOEXEC。
    // SAFETY: `F_SETFD` 的 `arg` 为整数值描述符标志，fd 有效。
    unsafe { fd::fcntl(target, flags::F_SETFD, flags::FD_CLOEXEC) }.unwrap();
    assert_eq!(fd::dup3(read_fd, target, 0).unwrap(), target);
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let fd_flags = unsafe { fd::fcntl(target, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(fd_flags & flags::FD_CLOEXEC, 0);

    // flags 传入 O_CLOEXEC 时设置 FD_CLOEXEC。
    assert_eq!(fd::dup3(read_fd, target, flags::O_CLOEXEC).unwrap(), target);
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let fd_flags = unsafe { fd::fcntl(target, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(fd_flags & flags::FD_CLOEXEC, flags::FD_CLOEXEC);

    let err = fd::dup3(read_fd, read_fd, 0).unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(EINVAL));
    let err = fd::dup3(-1, target, 0).unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(EBADF));

    fd::close(target).unwrap();
    fd::close(write_fd).unwrap();
    fd::close(read_fd).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn pipe2_applies_cloexec_and_nonblock() {
    let (read_fd, write_fd) = fd::pipe2(flags::O_CLOEXEC | flags::O_NONBLOCK).unwrap();

    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let read_flags = unsafe { fd::fcntl(read_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(read_flags & flags::FD_CLOEXEC, flags::FD_CLOEXEC);
    // SAFETY: `F_GETFD` 不使用 `arg`，fd 有效。
    let write_flags = unsafe { fd::fcntl(write_fd, flags::F_GETFD, 0) }.unwrap() as usize;
    assert_eq!(write_flags & flags::FD_CLOEXEC, flags::FD_CLOEXEC);

    // SAFETY: `F_GETFL` 不使用 `arg`，fd 有效。
    let status = unsafe { fd::fcntl(read_fd, flags::F_GETFL, 0) }.unwrap() as usize;
    assert_eq!(status & flags::O_NONBLOCK, flags::O_NONBLOCK);

    // O_NONBLOCK 下读取空管道立即返回 EAGAIN（Linux / Android 均为 11）。
    let mut buf = [0u8; 1];
    let err = fd::read(read_fd, &mut buf).unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(11));

    fd::close(write_fd).unwrap();
    fd::close(read_fd).unwrap();
}

#[test]
fn ioctl_invalid_request_and_fd_errors() {
    let (read_fd, write_fd) = fd::pipe().unwrap();

    // SAFETY: 请求号 0 不是有效 ioctl 请求，`arg` 不被解引用。
    let err = unsafe { fd::ioctl(read_fd, 0, 0) }.unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(ENOTTY));

    // SAFETY: -1 为无效描述符，请求号 0，`arg` 不被解引用。
    let err = unsafe { fd::ioctl(-1, 0, 0) }.unwrap_err();
    assert_eq!(err.err_type(), ErrType::SysCallRet(EBADF));

    fd::close(read_fd).unwrap();
    fd::close(write_fd).unwrap();
}
