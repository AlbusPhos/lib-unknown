// SPDX-License-Identifier: MPL-2.0

//! `poll` 事件轮询原语（Linux / Android / macOS）。
//!
//! 需要启用 `"sys-unix"` 特性。

use super::abi::RawFd;
use super::errno::{SysResult, as_usize};
use crate::syscall::*;
use core::ffi::c_int;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 与 C `struct pollfd` 二进制兼容的事件结构。
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct PollFd {
    /// 待轮询的文件描述符；无效描述符在 `revents` 中报告为 [`flags::POLLNVAL`]
    /// （Linux 会忽略负值）。
    pub fd: RawFd,
    /// 调用方关注的事件位掩码（如 [`flags::POLLIN`]、[`flags::POLLOUT`]）。
    pub events: i16,
    /// 内核回写的事件位掩码（如 [`flags::POLLIN`]、[`flags::POLLERR`]、
    /// [`flags::POLLHUP`]、[`flags::POLLNVAL`]）。
    pub revents: i16,
}

/// 轮询一组文件描述符上的事件，返回 `revents` 非零的条目数。
///
/// `timeout` 为毫秒数：小于 0 表示无限等待，等于 0 立即返回，正数最多等待
/// `timeout` 毫秒。结果写入每个 [`PollFd::revents`]。
///
/// Linux / Android 的 aarch64、riscv64、loongarch64 没有独立的 `poll`
/// 系统调用，经 `ppoll` 实现。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::poll::{PollFd, poll};
/// use lib_unknown_sys::syscall::flags;
///
/// let mut fds = [PollFd {
///     fd: 0,
///     events: flags::POLLIN,
///     revents: 0,
/// }];
/// let _ = poll(&mut fds, 0);
/// ```
///
/// # Errors
///
/// - 当参数非法或被信号打断时返回 [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn poll(fds: &mut [PollFd], timeout: c_int) -> SysResult<usize> {
    #[cfg(any(
        target_os = "macos",
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "x86")
        )
    ))]
    {
        // SAFETY: `POLL` 为合法调用号；`fds` 在调用期间有效且可读写，长度如实
        // 传递；`timeout` 按值传递（负值按 int 语义表示无限等待）。
        unsafe {
            as_usize(syscall3(
                constants::POLL,
                fds.as_mut_ptr() as usize,
                fds.len(),
                timeout as isize as usize,
            ))
        }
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
        // 内核 `__kernel_timespec`（64 位秒与纳秒）。
        #[repr(C)]
        struct Timespec {
            sec: i64,
            nsec: i64,
        }

        let timespec = if timeout < 0 {
            None
        } else {
            Some(Timespec {
                sec: i64::from(timeout / 1000),
                nsec: i64::from(timeout % 1000) * 1_000_000,
            })
        };
        let timespec_ptr = match timespec {
            Some(ref ts) => ts as *const Timespec as usize,
            None => 0,
        };
        // SAFETY: `PPOLL` 为合法调用号；`fds` 在调用期间有效且可读写，长度如实
        // 传递；`timeout < 0` 时 `timespec_ptr` 为 0（无限等待），否则指向调用
        // 栈上有效的 `Timespec`；`sigmask` 为 0，`sigsetsize` 按 64 位信号集传 8。
        unsafe {
            as_usize(syscall5(
                constants::PPOLL,
                fds.as_mut_ptr() as usize,
                fds.len(),
                timespec_ptr,
                0,
                8,
            ))
        }
    }
}
