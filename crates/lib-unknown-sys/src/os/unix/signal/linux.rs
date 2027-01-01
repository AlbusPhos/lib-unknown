// SPDX-License-Identifier: MPL-2.0

//! Linux / Android `rt_sigaction`、`sigaltstack` 与 `rt_sigprocmask` 裸系统调用封装。

use super::{SigAction, SigSet, StackT};
use crate::os::unix::SysResult;
use crate::os::unix::errno::as_unit;
use crate::syscall::constants;
use crate::syscall::syscall2;
use crate::syscall::syscall4;
use core::ffi::c_int;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 安装、替换或查询信号处理动作（`rt_sigaction`）。
///
/// Linux / Android 直接使用裸系统调用，结构与内核 UAPI 布局一致；`act` 与
/// `old` 可分别为空指针（对应 C 的 `NULL`）。内核要求 `sigsetsize` 为 8
/// （64 位内核的 `sigset_t` 大小）。
///
/// # Safety
///
/// - `act` / `old` 若非空必须指向按目标架构 ABI 对齐且有效的 [`SigAction`]
///   可读/可写内存；查询与安装期间不会被其他线程并发修改同一对象；
/// - x86_64 上安装用户处理函数时必须同时设置 [`super::consts::SA_RESTORER`] 并将
///   [`SigAction::restorer`] 设为 [`restorer_addr`] 的返回值；aarch64 未设置时内核
///   可回退到 vDSO `sigtramp`，仍建议显式设置以不依赖 vDSO 映射；riscv64 /
///   loongarch64 内核结构无 `restorer` 字段；
/// - 处理函数必须使用 `extern "C"` ABI、签名与 [`super::SignalHandler`] 一致，
///   并遵守 async-signal-safe 约束。
///
/// # Errors
///
/// - `signo` 非法、`act` 试图捕获 `SIGKILL`/`SIGSTOP` 或内核拒绝安装时返回
///   `SysCallRet(errno)`。
pub unsafe fn sigaction(
    signo: c_int,
    act: Option<&SigAction>,
    old: Option<&mut SigAction>,
) -> SysResult {
    let act_ptr = act.map_or(0usize, |value| core::ptr::from_ref(value) as usize);
    let old_ptr = old.map_or(0usize, |value| core::ptr::from_mut(value) as usize);
    // SAFETY: `RT_SIGACTION` 为合法调用号；`act`/`old` 按调用方安全契约有效，
    // 空指针表示 NULL；`sigsetsize` 固定为内核要求的 8 字节。
    unsafe {
        as_unit(syscall4(
            constants::RT_SIGACTION,
            signo as usize,
            act_ptr,
            old_ptr,
            8,
        ))
    }
}

/// 设置或查询当前线程的备用信号栈（`sigaltstack`）。
///
/// 备用栈是 **per-thread** 状态：每个线程都需要单独调用本函数；传入
/// `ss_flags = SS_DISABLE` 可禁用备用栈。`old` 用于查询当前设置。
///
/// # Safety
///
/// - `ss` / `old` 若非空必须指向有效且对齐的 [`StackT`]；
/// - 设置新栈时，`ss_sp..ss_sp + ss_size` 必须指向调用方保证生命周期覆盖整个
///   使用期间、且不被其他线程同时用作栈的可读写内存（通常为静态数组、
///   线程栈外部缓冲区或 `mmap` 映射）；
/// - 禁用/恢复旧栈时不得仍有处理函数正在该备用栈上执行。
///
/// # Errors
///
/// - 参数非法（如 `ss_sp` 为空、长度不足、栈正在使用）时返回
///   `SysCallRet(errno)`。
pub unsafe fn sigaltstack(ss: Option<&StackT>, old: Option<&mut StackT>) -> SysResult {
    let ss_ptr = ss.map_or(0usize, |value| core::ptr::from_ref(value) as usize);
    let old_ptr = old.map_or(0usize, |value| core::ptr::from_mut(value) as usize);
    // SAFETY: `SIGALTSTACK` 为合法调用号；指针有效性由调用方保证。
    unsafe { as_unit(syscall2(constants::SIGALTSTACK, ss_ptr, old_ptr)) }
}

/// 修改或查询当前线程的信号阻塞掩码（`rt_sigprocmask`）。
///
/// `how` 取 [`super::consts::SIG_BLOCK`] / [`super::consts::SIG_UNBLOCK`] /
/// [`super::consts::SIG_SETMASK`]；`set` 为 `None` 时仅查询当前掩码，`old` 为
/// `None` 时不回写旧掩码。信号掩码是 **per-thread** 状态。内核要求
/// `sigsetsize` 为 8（64 位内核的 `sigset_t` 大小）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::signal::{SigSet, consts, sigprocmask};
///
/// let mut original = SigSet::empty();
/// sigprocmask(consts::SIG_BLOCK, None, Some(&mut original)).unwrap();
/// let mut set = SigSet::empty();
/// set.add(1);
/// sigprocmask(consts::SIG_BLOCK, Some(&set), None).unwrap();
/// // 恢复原掩码。
/// sigprocmask(consts::SIG_SETMASK, Some(&original), None).unwrap();
/// ```
///
/// # Errors
///
/// - `how` 非法（如既非 block/unblock 也非 setmask）时返回
///   [`ErrType::SysCallRet`]（内核 errno）。
#[poly(inline = 0.85)]
pub fn sigprocmask(how: c_int, set: Option<&SigSet>, old: Option<&mut SigSet>) -> SysResult {
    let set_ptr = set.map_or(0usize, |value| core::ptr::from_ref(value) as usize);
    let old_ptr = old.map_or(0usize, |value| core::ptr::from_mut(value) as usize);
    // SAFETY: `RT_SIGPROCMASK` 为合法调用号；`set`/`old` 由引用保证在调用期间
    // 有效，空引用按 NULL 传递；`how` 按值传递，`sigsetsize` 固定为内核要求的 8。
    unsafe {
        as_unit(syscall4(
            constants::RT_SIGPROCMASK,
            how as usize,
            set_ptr,
            old_ptr,
            8,
        ))
    }
}

/// 返回当前架构的 `rt_sigreturn` 跳板地址；不需要 `sa_restorer` 时为 0。
///
/// x86_64 与 aarch64 上将该地址填入 [`SigAction::restorer`] 并设置
/// [`super::consts::SA_RESTORER`]；riscv64 / loongarch64 的内核
/// `struct sigaction` 无 `restorer` 字段，返回 0。
#[must_use]
pub fn restorer_addr() -> usize {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        super::restorer::trampoline_addr()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}
