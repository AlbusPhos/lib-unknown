// SPDX-License-Identifier: MPL-2.0

//! Linux / Android `epoll` 事件通知原语。
//!
//! 内核 UAPI 的 `struct epoll_event` 仅在 x86_64 上使用 packed 布局，其余架构
//! 按自然对齐布局；[`EpollEvent`] 按目标架构匹配这一布局。
//!
//! 需要启用 `"sys-unix"` 特性。

use crate::os::unix::abi::RawFd;
use crate::os::unix::errno::{SysResult, as_fd, as_unit, as_usize};
use crate::syscall::*;
use core::ffi::c_int;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// asm-generic Linux（aarch64 / riscv64 / loongarch64）没有独立的 `epoll_wait`
/// 系统调用，改用 `epoll_pwait`（`sigmask = NULL`）实现等价语义。
///
/// 取值与 `include/uapi/asm-generic/unistd.h` 的 `__NR_epoll_pwait` 一致。
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
const EPOLL_PWAIT: usize = 22;

/// 与内核 UAPI `struct epoll_event` ABI 对应的事件结构。
///
/// 字段布局随目标架构变化：
///
/// - x86_64：内核以 `EPOLL_PACKED` 定义为 packed 布局（大小 12、对齐 1、
///   `data` 偏移 4）；
/// - 其他 64 位 Linux 架构（aarch64 / riscv64 / loongarch64）：自然对齐布局
///   （大小 16、对齐 8、`data` 偏移 8）；
/// - 32 位 x86：自然对齐布局（大小 12、对齐 4、`data` 偏移 4）。
///
/// 由于 x86_64 下结构为 packed，字段可能不满足自然对齐，请按值读写字段
/// （如 `let events = event.events;`），不要对字段取引用（如 `&event.events`），
/// 否则会产生未对齐引用编译错误。
///
/// # Examples
///
/// ```
/// use lib_unknown_sys::os::linux::epoll::EpollEvent;
/// use lib_unknown_sys::syscall::flags;
///
/// let event = EpollEvent::new(flags::EPOLLIN, 0x42);
/// let events = event.events;
/// assert_eq!(events, flags::EPOLLIN);
/// ```
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
pub struct EpollEvent {
    /// `epoll` 事件掩码（如 [`crate::syscall::flags::EPOLLIN`]）。
    pub events: u32,
    /// 注册时由调用方提供的用户数据，`epoll_wait` 原样返回。
    pub data: u64,
}

impl EpollEvent {
    /// 构造一个 `epoll` 事件：`events` 为事件掩码，`data` 为用户数据。
    ///
    /// # Examples
    ///
    /// ```
    /// use lib_unknown_sys::os::linux::epoll::EpollEvent;
    /// use lib_unknown_sys::syscall::flags;
    ///
    /// let event = EpollEvent::new(flags::EPOLLIN, 0x42);
    /// let data = event.data;
    /// assert_eq!(data, 0x42);
    /// ```
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<EpollEvent>() == 12);
    assert!(core::mem::align_of::<EpollEvent>() == 1);
    assert!(core::mem::offset_of!(EpollEvent, data) == 4);
};

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
const _: () = {
    assert!(core::mem::size_of::<EpollEvent>() == 16);
    assert!(core::mem::align_of::<EpollEvent>() == 8);
    assert!(core::mem::offset_of!(EpollEvent, data) == 8);
};

#[cfg(target_arch = "x86")]
const _: () = {
    assert!(core::mem::size_of::<EpollEvent>() == 12);
    assert!(core::mem::align_of::<EpollEvent>() == 4);
    assert!(core::mem::offset_of!(EpollEvent, data) == 4);
};

/// 创建 `epoll` 实例并返回其文件描述符（`epoll_create1`）。
///
/// `flags` 可为 `0` 或 [`crate::syscall::flags::EPOLL_CLOEXEC`]；后者使返回的
/// 文件描述符在 `exec` 时自动关闭。返回的描述符由调用方负责用 `close` 关闭。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::epoll::epoll_create1;
/// use lib_unknown_sys::syscall::flags;
///
/// let _ = epoll_create1(flags::EPOLL_CLOEXEC);
/// ```
///
/// # Errors
///
/// - 当 `flags` 含未知标志时返回 [`ErrType::SysCallRet`]（`EINVAL`）。
/// - 当打开的文件描述符达到上限时返回 [`ErrType::SysCallRet`]（`EMFILE` / `ENFILE`）。
#[poly(inline = 0.9)]
pub fn epoll_create1(flags: usize) -> SysResult<RawFd> {
    // SAFETY: `EPOLL_CREATE1` 为合法调用号，`flags` 按值传递，无指针参数。
    unsafe { as_fd(syscall1(constants::EPOLL_CREATE1, flags)) }
}

/// 修改 `epfd` 实例中目标文件描述符的监听状态（`epoll_ctl`）。
///
/// `op` 常用值为 [`crate::syscall::flags::EPOLL_CTL_ADD`]、
/// [`crate::syscall::flags::EPOLL_CTL_MOD`] 与
/// [`crate::syscall::flags::EPOLL_CTL_DEL`]。`ADD` 与 `MOD` 必须传入
/// `Some(event)`；`DEL` 可传 `None`（向内核传空指针，内核忽略事件参数）。
/// `event` 必须指向调用期间有效的 [`EpollEvent`]，其布局与内核 ABI 一致。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::epoll::{EpollEvent, epoll_create1, epoll_ctl};
/// use lib_unknown_sys::syscall::flags;
///
/// let epfd = epoll_create1(0).unwrap();
/// let event = EpollEvent::new(flags::EPOLLIN, 0);
/// let _ = epoll_ctl(epfd, flags::EPOLL_CTL_ADD, 0, Some(&event));
/// let _ = epoll_ctl(epfd, flags::EPOLL_CTL_DEL, 0, None);
/// ```
///
/// # Errors
///
/// - 当 `epfd` 或 `fd` 无效时返回 [`ErrType::SysCallRet`]（`EBADF`）。
/// - 当 `op` 非法、目标文件描述符不支持 `epoll` 或重复添加时返回
///   [`ErrType::SysCallRet`]（`EINVAL` / `EPERM` / `EEXIST`）。
/// - 当 `ADD` / `MOD` 未提供有效事件时返回 [`ErrType::SysCallRet`]（`EFAULT`）。
#[poly(inline = 0.85)]
pub fn epoll_ctl(epfd: RawFd, op: usize, fd: RawFd, event: Option<&EpollEvent>) -> SysResult {
    // SAFETY: `EPOLL_CTL` 为合法调用号；`event` 若为 `Some`，指向调用期间有效
    // 且只读的 `EpollEvent`，内核最多读取该结构；`DEL` 允许传空指针。
    unsafe {
        as_unit(syscall4(
            constants::EPOLL_CTL,
            epfd as usize,
            op,
            fd as usize,
            event.map_or(0, |event| event as *const EpollEvent as usize),
        ))
    }
}

/// 等待 `epfd` 上就绪的事件，返回写入 `events` 的事件数量。
///
/// `timeout` 为毫秒：`0` 立即返回，负数（通常 `-1`）无限等待直到有事件或信号。
/// 内核最多写入 `events.len()` 个事件；`events` 为空切片时 `maxevents` 为 0，
/// 会被内核拒绝（`EINVAL`）。
///
/// aarch64 / riscv64 / loongarch64 的通用系统调用表没有独立的 `epoll_wait`，
/// 内部改经 `epoll_pwait`（空信号掩码）实现，行为等价。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::epoll::{EpollEvent, epoll_wait};
///
/// let mut events = [EpollEvent::new(0, 0)];
/// let _ = epoll_wait(3, &mut events, 0);
/// ```
///
/// # Errors
///
/// - 当 `epfd` 无效时返回 [`ErrType::SysCallRet`]（`EBADF`）。
/// - 当 `events` 为空或 `timeout` 非法时返回 [`ErrType::SysCallRet`]（`EINVAL`）。
/// - 等待期间被信号打断时返回 [`ErrType::SysCallRet`]（`EINTR`）。
#[poly(inline = 0.85)]
pub fn epoll_wait(epfd: RawFd, events: &mut [EpollEvent], timeout: c_int) -> SysResult<usize> {
    // SAFETY: `EPOLL_WAIT` / `EPOLL_PWAIT` 为合法调用号；`events` 在调用期间有效
    // 且可写，长度如实作为 `maxevents` 传递；负数 `timeout` 转换后低 32 位保持
    // 原 `c_int` 位模式，内核按 int 解释为 -1（无限等待）。
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    unsafe {
        as_usize(syscall4(
            constants::EPOLL_WAIT,
            epfd as usize,
            events.as_mut_ptr() as usize,
            events.len(),
            timeout as usize,
        ))
    }
    // SAFETY: 同上；`sigmask` 为 0（不改变线程信号掩码），`sigsetsize` 为内核
    // `sigset_t` 大小 8，在 `sigmask` 为空时与 `epoll_wait` 语义一致。
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    unsafe {
        as_usize(syscall6(
            EPOLL_PWAIT,
            epfd as usize,
            events.as_mut_ptr() as usize,
            events.len(),
            timeout as usize,
            0,
            8,
        ))
    }
}
