// SPDX-License-Identifier: MPL-2.0

//! Windows `DeviceIoControl` 原语。
//!
//! 经 [`crate::resolve`] 零导入解析 `DeviceIoControl`，不依赖 IAT 导入表。
//!
//! 需要启用 `"sys-win"` 特性。

use super::SysResult;
use super::abi::DeviceIoControlFn;
use super::handle::{self, Handle};
use core::ffi::c_void;
use lib_unknown_errors::{ErrType, Error};
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::win::device");

/// 向设备或文件系统控制目标发送控制码（`DeviceIoControl`）。
///
/// 同步发送 `io_control_code`，输入取自 `input`，最多将 `output.len()` 字节写入
/// `output`；返回系统报告的实际输出字节数。`input` / `output` 长度超过
/// `u32::MAX` 时不会调用 Win32，直接返回 [`ErrType::InvalidArg`]。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `handle` 必须是支持目标控制码的已打开设备/文件句柄，且在调用期间保持有效。
/// - `io_control_code` 及输入/输出缓冲区的大小与布局必须符合该控制码的约定；
///   控制码可能改变设备状态、触发阻塞 I/O 或其它副作用，调用方需自行保证语义
///   合法且可接受。
/// - 虽然切片保证缓冲区在调用期间有效，但系统只按传入长度访问；若控制码要求
///   更大的缓冲区或特定对齐/结构布局，调用方必须自行满足，否则可能得到错误
///   或被截断的数据。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::device;
/// use lib_unknown_sys::os::win::handle;
///
/// let mut output = [0u8; 16];
/// // SAFETY: 仅展示调用形态；实际应传入支持该控制码的有效句柄。
/// let _ = unsafe {
///     device::device_io_control(handle::INVALID_HANDLE_VALUE, 0, &[], &mut output)
/// };
/// ```
///
/// # Errors
///
/// - 输入或输出长度超过 `u32::MAX` 时返回 [`ErrType::InvalidArg`]；
/// - 解析不到 `DeviceIoControl` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效、控制码不支持或缓冲区不符合要求时返回 [`ErrType::SysCallRet`]
///   （Win32 错误码）。
#[poly]
pub unsafe fn device_io_control(
    handle: Handle,
    io_control_code: u32,
    input: &[u8],
    output: &mut [u8],
) -> SysResult<usize> {
    let Ok(input_len) = u32::try_from(input.len()) else {
        return Err(Error::new(MODULE, ErrType::InvalidArg));
    };
    let Ok(output_len) = u32::try_from(output.len()) else {
        return Err(Error::new(MODULE, ErrType::InvalidArg));
    };
    let device_io_control = handle::symbol::<DeviceIoControlFn>(c"DeviceIoControl")?;
    let mut returned: u32 = 0;
    // SAFETY: `handle` 的有效性与控制码语义由调用方按本函数的安全契约保证；
    // `input`/`output` 在调用期间有效且长度与传入长度一致，系统最多读写各自
    // 长度范围；`returned` 指向栈上有效可写的 `u32`；overlapped 为空表示同步调用；
    // 函数指针来自 `DeviceIoControl` 导出。
    let ok = unsafe {
        device_io_control(
            handle.as_raw(),
            io_control_code,
            input.as_ptr().cast_mut().cast::<c_void>(),
            input_len,
            output.as_mut_ptr().cast::<c_void>(),
            output_len,
            &mut returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "DeviceIoControl failed",
        ));
    }
    Ok(returned as usize)
}
