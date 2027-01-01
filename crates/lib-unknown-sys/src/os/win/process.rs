// SPDX-License-Identifier: MPL-2.0

//! Windows 进程与线程基础原语。
//!
//! 所有 Win32 入口都经 [`crate::resolve`] 零导入解析（`resolve_now` 自带无锁读
//! LRU 缓存），不依赖 IAT 导入表或 `unsafe extern "system"` 声明。
//!
//! 需要启用 `"sys-win"` 特性。

use super::SysResult;
use super::abi::{
    ExitProcessFn, GetCurrentProcessIdFn, GetCurrentThreadIdFn, OpenProcessFn, RawHandle,
    TerminateProcessFn, WaitForSingleObjectFn,
};
use super::handle::{self, Handle};

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 无限等待超时值（`INFINITE`）。
pub const INFINITE: u32 = 0xFFFF_FFFF;
/// 等待的对象进入有信号状态（`WAIT_OBJECT_0`）。
pub const WAIT_OBJECT_0: u32 = 0;
/// 等待超时（`WAIT_TIMEOUT`）。
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;
/// 等待失败（`WAIT_FAILED`），错误码经 `GetLastError` 获取。
///
/// 与 [`INFINITE`] 数值相同，由 API 的输入/输出语境区分。
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
/// 被等待的互斥量由已终止线程持有（`WAIT_ABANDONED`）。
pub const WAIT_ABANDONED: u32 = 0x0000_0080;
/// 单对象等待中被等待的互斥量被放弃（`WAIT_ABANDONED_0`）。
pub const WAIT_ABANDONED_0: u32 = WAIT_ABANDONED;

/// `GetCurrentProcess` 返回的当前进程伪句柄值（`(HANDLE)-1`）。
const CURRENT_PROCESS_PSEUDO: RawHandle = -1isize as RawHandle;
/// `GetCurrentThread` 返回的当前线程伪句柄值（`(HANDLE)-2`）。
const CURRENT_THREAD_PSEUDO: RawHandle = -2isize as RawHandle;

/// 获取当前进程伪句柄（等价于 `GetCurrentProcess`）。
///
/// 伪句柄是 ABI 定义的常量，无需解析导出，总是成功；它只对当前进程有效，
/// 不需要也不得用 `CloseHandle` / [`terminate_process`] 等按真实句柄操作的
/// API 关闭或终止；传给需要进程句柄的 API（如
/// [`wait_for_single_object`]）时由系统按当前进程解释。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_current_process() -> Handle {
    Handle::from_raw(CURRENT_PROCESS_PSEUDO)
}

/// 获取当前线程伪句柄（等价于 `GetCurrentThread`）。
///
/// 伪句柄是 ABI 定义的常量，无需解析导出，总是成功；它只对当前线程有效，
/// 不需要也不得用 `CloseHandle` 关闭。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_current_thread() -> Handle {
    Handle::from_raw(CURRENT_THREAD_PSEUDO)
}

/// 获取当前进程 ID（`GetCurrentProcessId`）。
///
/// 解析不到 `GetCurrentProcessId` 导出时返回 `0`（正常 Windows 进程 ID 非零）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_current_process_id() -> u32 {
    let Ok(get_current_process_id) =
        handle::symbol::<GetCurrentProcessIdFn>(c"GetCurrentProcessId")
    else {
        return 0;
    };
    // SAFETY: 无参数，只返回当前进程 ID。
    unsafe { get_current_process_id() }
}

/// 获取当前线程 ID（`GetCurrentThreadId`）。
///
/// 解析不到 `GetCurrentThreadId` 导出时返回 `0`（正常 Windows 线程 ID 非零）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn get_current_thread_id() -> u32 {
    let Ok(get_current_thread_id) = handle::symbol::<GetCurrentThreadIdFn>(c"GetCurrentThreadId")
    else {
        return 0;
    };
    // SAFETY: 无参数，只返回当前线程 ID。
    unsafe { get_current_thread_id() }
}

/// 打开现有进程并返回其句柄（`OpenProcess`）。
///
/// `access` 为访问权限掩码（如 `PROCESS_QUERY_LIMITED_INFORMATION = 0x1000`、
/// `PROCESS_TERMINATE = 0x0001`、`SYNCHRONIZE = 0x0010_0000`）；`inherit` 表示
/// 句柄是否可被子进程继承；`pid` 为目标进程 ID。成功后返回的句柄需由调用方
/// 用 [`handle::close`] 关闭。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `OpenProcess` 导出时返回 [`ErrType::Other`]；
/// - 进程不存在、无权限或访问掩码非法时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn open_process(access: u32, inherit: bool, pid: u32) -> SysResult<Handle> {
    let open_process = handle::symbol::<OpenProcessFn>(c"OpenProcess")?;
    // SAFETY: 所有参数按值传递，无指针；返回进程句柄或空值。
    let raw = unsafe { open_process(access, i32::from(inherit), pid) };
    let process = Handle::from_raw(raw);
    if process.is_null() {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "OpenProcess failed"),
            Err(err) => err,
        });
    }
    Ok(process)
}

/// 强制终止进程（`TerminateProcess`）。
///
/// 调用方必须拥有目标进程的 `PROCESS_TERMINATE` 权限，且目标句柄来自
/// [`open_process`]（或其它有效进程句柄）。终止当前进程应使用
/// [`exit_process`]。调用成功并不意味着目标进程的所有线程已立即退出，需要
/// 确认彻底结束时可配合 [`wait_for_single_object`] 等待进程对象。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `TerminateProcess` 导出时返回 [`ErrType::Other`]；
/// - 句柄无权限、句柄无效或进程已终止时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn terminate_process(process: Handle, exit_code: u32) -> SysResult<()> {
    let terminate_process = handle::symbol::<TerminateProcessFn>(c"TerminateProcess")?;
    // SAFETY: `process` 按值传给 Win32，由系统校验句柄与权限；`exit_code` 按值传递。
    let ok = unsafe { terminate_process(process.as_raw(), exit_code) };
    if ok == 0 {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "TerminateProcess failed"),
            Err(err) => err,
        });
    }
    Ok(())
}

/// 立即终止当前进程及其所有线程（`ExitProcess`），永不返回。
///
/// 退出码由系统提供给父进程 / 等待方；不会执行 Rust 析构函数，已加载 DLL 的
/// `DllMain` 会收到 `DLL_PROCESS_DETACH`。
///
/// 若解析不到 `ExitProcess` 导出，本函数无法返回也不会继续执行调用方代码，
/// 将进入原地空转循环（`spin_loop`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
#[poly]
pub fn exit_process(exit_code: u32) -> ! {
    let Ok(exit_process) = handle::symbol::<ExitProcessFn>(c"ExitProcess") else {
        loop {
            core::hint::spin_loop();
        }
    };
    // SAFETY: `ExitProcess` 终止当前进程且不返回；`exit_code` 按值传递。
    unsafe { exit_process(exit_code) }
}

/// 等待单个内核对象进入有信号状态或超时（`WaitForSingleObject`）。
///
/// `milliseconds` 为超时毫秒数，[`INFINITE`] 表示无限等待，`0` 表示立即返回。
/// 返回值可能是 [`WAIT_OBJECT_0`]、[`WAIT_TIMEOUT`]、[`WAIT_ABANDONED`] /
/// [`WAIT_ABANDONED_0`]（等待互斥量且持有线程已终止）；同一对象上的等待不保证
/// FIFO，且调用期间可能被内核 APC 中断后继续等待。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `WaitForSingleObject` 导出时返回 [`ErrType::Other`]；
/// - 返回 [`WAIT_FAILED`] 时返回 [`ErrType::SysCallRet`]（Win32 错误码，如句柄无效）。
#[poly]
pub fn wait_for_single_object(handle: Handle, milliseconds: u32) -> SysResult<u32> {
    let wait_for_single_object = handle::symbol::<WaitForSingleObjectFn>(c"WaitForSingleObject")?;
    // SAFETY: `handle` 与超时值按值传递给 Win32，由系统校验句柄有效性，无指针参数。
    let result = unsafe { wait_for_single_object(handle.as_raw(), milliseconds) };
    if result == WAIT_FAILED {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "WaitForSingleObject failed"),
            Err(err) => err,
        });
    }
    Ok(result)
}
