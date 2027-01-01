// SPDX-License-Identifier: MPL-2.0

//! macOS libSystem `sigaction` / `sigaltstack` 封装。

use super::{SigAction, StackT};
use crate::os::unix::SysResult;
use crate::resolve::resolve_now;
use core::ffi::c_int;
use lib_unknown_errors::{ErrType, Error};

type SigactionFn =
    unsafe extern "C" fn(signo: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
type SigaltstackFn = unsafe extern "C" fn(ss: *const StackT, old: *mut StackT) -> c_int;

const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::unix::signal");

fn missing(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

/// 安装、替换或查询信号处理动作（Darwin `sigaction`）。
///
/// 通过 [`crate::resolve::resolve_now`] 解析 libSystem 的 `sigaction` 并调用（libSystem 已在
/// 进程内加载，不触发自动加载）；结构体使用 Darwin 用户态布局，返回跳板由
/// libSystem 处理，无需设置 restorer。
///
/// # Safety
///
/// - `act` / `old` 若非空必须指向有效的 [`SigAction`]；
/// - 处理函数必须使用 `extern "C"` ABI、签名与 [`super::SignalHandler`] 一致，
///   并遵守 async-signal-safe 约束（不得 panic/分配/加锁或调用 `resolve` / `resolve_now`）。
///
/// # Errors
///
/// - 解析不到 `sigaction` 时返回 `ErrType::Other`；
/// - 系统调用失败时返回 `SysCallRet(errno)`。
pub unsafe fn sigaction(
    signo: c_int,
    act: Option<&SigAction>,
    old: Option<&mut SigAction>,
) -> SysResult {
    // SAFETY: 解析到的函数为 libSystem `sigaction`，与上方签名的 ABI 一致。
    let function =
        unsafe { resolve_now::<SigactionFn>(c"sigaction") }.ok_or_else(|| missing("sigaction"))?;
    let act_ptr = act.map_or(core::ptr::null(), core::ptr::from_ref);
    let old_ptr = old.map_or(core::ptr::null_mut(), core::ptr::from_mut);
    // SAFETY: 指针由调用方按安全契约保证有效；函数签名为 Darwin `sigaction`。
    let ret = unsafe { function(signo, act_ptr, old_ptr) };
    if ret != 0 {
        let code = crate::os::unix::errno::current_errno();
        return Err(Error::new(MODULE, ErrType::SysCallRet(code as isize)));
    }
    Ok(())
}

/// 设置或查询当前线程的备用信号栈（Darwin `sigaltstack`）。
///
/// 备用栈是 per-thread 状态；`StackT` 字段顺序按 Darwin ABI 定义。
///
/// # Safety
///
/// 与 Linux [`super::sigaltstack`] 相同：传入结构有效，备用栈内存在使用期间
/// 保持有效且不被其他线程共享为当前栈，禁用时不得有处理函数正在其上执行。
///
/// # Errors
///
/// - 解析不到 `sigaltstack` 时返回 `ErrType::Other`；
/// - 系统调用失败时返回 `SysCallRet(errno)`。
pub unsafe fn sigaltstack(ss: Option<&StackT>, old: Option<&mut StackT>) -> SysResult {
    // SAFETY: 解析到的函数为 libSystem `sigaltstack`，ABI 签名一致。
    let function = unsafe { resolve_now::<SigaltstackFn>(c"sigaltstack") }
        .ok_or_else(|| missing("sigaltstack"))?;
    let ss_ptr = ss.map_or(core::ptr::null(), core::ptr::from_ref);
    let old_ptr = old.map_or(core::ptr::null_mut(), core::ptr::from_mut);
    // SAFETY: 指针有效性由调用方保证。
    let ret = unsafe { function(ss_ptr, old_ptr) };
    if ret != 0 {
        let code = crate::os::unix::errno::current_errno();
        return Err(Error::new(MODULE, ErrType::SysCallRet(code as isize)));
    }
    Ok(())
}

/// macOS 由 libSystem 管理信号返回跳板，始终返回 0。
#[must_use]
pub fn restorer_addr() -> usize {
    0
}
