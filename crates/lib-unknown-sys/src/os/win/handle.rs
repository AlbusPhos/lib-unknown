// SPDX-License-Identifier: MPL-2.0

//! Windows 句柄与文件读写封装。
//!
//! 所有 Win32 入口都经 [`crate::resolve`] 零导入解析（`resolve_now` 自带无锁读
//! LRU 缓存），因此不需要 IAT 导入表或 `unsafe extern "system"` 声明。
//!
//! 读写函数只接受切片：内核 / Win32 最多访问 `buf.len()` 字节；句柄以不透明的
//! [`Handle`] 按值传递，从不在本进程内解引用——无效句柄只会让调用返回
//! `ERROR_INVALID_HANDLE`，因此本模块的函数都是安全函数。句柄的所有权与并发
//! 使用由调用方负责（不要对同一个句柄并发读写，也不要重复关闭）。

use super::SysResult;
#[cfg(feature = "env")]
use super::abi::SetLastErrorFn;
use super::abi::{
    CloseHandleFn, DuplicateHandleFn, FlushFileBuffersFn, GetCurrentProcessFn, GetLastErrorFn,
    GetStdHandleFn, RawHandle, ReadFileFn, WriteFileFn,
};
use super::error::ERROR_BROKEN_PIPE;
use crate::resolve::resolve_now;
use core::ffi::CStr;
use lib_unknown_errors::{ErrType, Error};

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::win::handle");

/// Windows 内核对象句柄（`HANDLE`）的不透明包装。
///
/// 与 C 的 `HANDLE`（`void*`）二进制兼容（`repr(transparent)`），但不会在 Rust
/// 侧被解引用；需要原始指针时用 [`Handle::as_raw`]。
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle(RawHandle);

impl Handle {
    /// 由原始 `HANDLE` 指针构造。
    ///
    /// 只是包装指针，不解引用；后续调用会由内核校验句柄有效性。
    #[must_use]
    pub const fn from_raw(raw: RawHandle) -> Self {
        Self(raw)
    }

    /// 返回原始 `HANDLE` 指针。
    #[must_use]
    pub const fn as_raw(self) -> RawHandle {
        self.0
    }

    /// 是否为空指针（`NULL`）。
    #[must_use]
    pub const fn is_null(self) -> bool {
        self.0.is_null()
    }
}

/// `INVALID_HANDLE_VALUE`：句柄无效时的哨兵值。
pub const INVALID_HANDLE_VALUE: Handle = Handle(-1isize as RawHandle);

// SAFETY: `HANDLE` 是进程级的不透明内核对象句柄，本身不指向 Rust 内存；Win32 的
// 同步 `ReadFile` / `WriteFile` / `GetFileInformationByHandle` 等允许跨线程使用同一
// 句柄（共享文件指针的语义与 std 的 `File` 一致），因此 `Handle` 可以安全地在
// 线程间传递与共享。
unsafe impl Send for Handle {}
// SAFETY: 同上。
unsafe impl Sync for Handle {}

/// 标准输入句柄标识（`STD_INPUT_HANDLE`）。
pub const STD_INPUT_HANDLE: u32 = -10i32 as u32;
/// 标准输出句柄标识（`STD_OUTPUT_HANDLE`）。
pub const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
/// 标准错误句柄标识（`STD_ERROR_HANDLE`）。
pub const STD_ERROR_HANDLE: u32 = -12i32 as u32;

/// 构造「Win32 调用失败」错误，携带 `GetLastError` 错误码。
#[cold]
pub(super) fn call_error(code: u32, context: &'static str) -> Error {
    Error::new_with_static_context(MODULE, ErrType::SysCallRet(code as isize), context)
}

/// 构造「导出解析失败」错误。
#[cold]
fn resolve_error(name: &CStr) -> Error {
    let name = core::str::from_utf8(name.to_bytes()).unwrap_or("?");
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve Win32 export `{name}`"
    ))
}

/// 解析 Win32 导出；缺失时返回 [`ErrType::Other`]。
pub(super) fn symbol<T: Sized + Copy>(name: &CStr) -> SysResult<T> {
    // SAFETY: `T` 只在本模块内以与导出真实签名一致的固定函数指针类型实例化，
    // 解析结果只作为该类型的函数指针调用。
    unsafe { resolve_now::<T>(name) }.ok_or_else(|| resolve_error(name))
}

/// 读取当前线程的 Win32 错误码（`GetLastError`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `GetLastError` 导出时返回 [`ErrType::Other`]。
pub fn last_error() -> SysResult<u32> {
    let get_last_error = symbol::<GetLastErrorFn>(c"GetLastError")?;
    // SAFETY: `GetLastError` 无参数、无指针，只读取线程局部错误码。
    Ok(unsafe { get_last_error() })
}

/// 把当前线程的 Win32 错误码清零。
///
/// 用于「返回值 0 也可能表示成功」的 API（如 `GetEnvironmentVariableW`
/// 对空值返回 0），避免把上一次调用遗留的错误码误判为本次失败。
///
/// # Errors
///
/// - 解析不到 `SetLastError` 导出时返回 [`ErrType::Other`]。
#[cfg(feature = "env")]
pub(super) fn clear_last_error() -> SysResult<()> {
    let set_last_error = symbol::<SetLastErrorFn>(c"SetLastError")?;
    // SAFETY: 只有按值传递的错误码，无指针参数，不影响其他线程。
    unsafe {
        set_last_error(0);
    }
    Ok(())
}

/// 获取进程的标准句柄（`GetStdHandle`）。
///
/// `which` 取 [`STD_INPUT_HANDLE`] / [`STD_OUTPUT_HANDLE`] / [`STD_ERROR_HANDLE`]。
/// 进程没有关联标准句柄（例如没有控制台的 GUI 程序）时返回错误。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `GetStdHandle` 导出时返回 [`ErrType::Other`]；
/// - 句柄为空或为 [`INVALID_HANDLE_VALUE`] 时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn std_handle(which: u32) -> SysResult<Handle> {
    let get_std_handle = symbol::<GetStdHandleFn>(c"GetStdHandle")?;
    // SAFETY: `GetStdHandle` 无指针参数；返回值是内核对象句柄或空值。
    let handle = Handle::from_raw(unsafe { get_std_handle(which) });
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(match last_error() {
            Ok(code) => call_error(code, "GetStdHandle failed"),
            Err(err) => err,
        });
    }
    Ok(handle)
}

/// 从句柄读取至多 `buf.len()` 字节，返回实际读取的字节数（`ReadFile`）。
///
/// 读到末尾时返回 `Ok(0)`；管道对端已关闭（`ERROR_BROKEN_PIPE`）同样按 EOF 处理。
/// 单次调用最多读取 `u32::MAX` 字节。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `ReadFile` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效、不可读或被中断时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn read(handle: Handle, buf: &mut [u8]) -> SysResult<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let read_file = symbol::<ReadFileFn>(c"ReadFile")?;
    let len = buf.len().min(u32::MAX as usize) as u32;
    let mut read: u32 = 0;
    // SAFETY: `buf` 在调用期间有效且可写，`len <= buf.len()`，内核最多写入 `len`
    // 字节；`read` 指向栈上有效可写的 `u32`；`overlapped` 为空表示同步读取；
    // `handle` 按值传给内核对象 API，不在本进程内解引用。
    let ok = unsafe {
        read_file(
            handle.as_raw(),
            buf.as_mut_ptr(),
            len,
            &mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = last_error()?;
        if code == ERROR_BROKEN_PIPE {
            return Ok(0);
        }
        return Err(call_error(code, "ReadFile failed"));
    }
    Ok(read as usize)
}

/// 向句柄写入 `buf` 的内容，返回实际写入的字节数（`WriteFile`，单次调用不保证写完）。
///
/// 单次调用最多写入 `u32::MAX` 字节。控制台句柄上字节按控制台代码页解释。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `WriteFile` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效、不可写或被中断时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn write(handle: Handle, buf: &[u8]) -> SysResult<usize> {
    let write_file = symbol::<WriteFileFn>(c"WriteFile")?;
    let len = buf.len().min(u32::MAX as usize) as u32;
    let mut written: u32 = 0;
    // SAFETY: `buf` 在调用期间有效且可读，`len <= buf.len()`；`written` 指向栈上
    // 有效可写的 `u32`；`overlapped` 为空表示同步写入；`handle` 按值传给内核对象
    // API，不在本进程内解引用。
    let ok = unsafe {
        write_file(
            handle.as_raw(),
            buf.as_ptr(),
            len,
            &mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(call_error(last_error()?, "WriteFile failed"));
    }
    Ok(written as usize)
}

/// 把句柄的缓冲数据刷到存储设备（`FlushFileBuffers`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `FlushFileBuffers` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效或不可写时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn flush(handle: Handle) -> SysResult {
    let flush_file_buffers = symbol::<FlushFileBuffersFn>(c"FlushFileBuffers")?;
    // SAFETY: `FlushFileBuffers` 只有按值传递的句柄参数，无指针；句柄不在本进程内解引用。
    let ok = unsafe { flush_file_buffers(handle.as_raw()) };
    if ok == 0 {
        return Err(call_error(last_error()?, "FlushFileBuffers failed"));
    }
    Ok(())
}

/// 关闭句柄（`CloseHandle`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `CloseHandle` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn close(handle: Handle) -> SysResult {
    let close_handle = symbol::<CloseHandleFn>(c"CloseHandle")?;
    // SAFETY: `CloseHandle` 只有按值传递的句柄参数，无指针；句柄不在本进程内解引用。
    let ok = unsafe { close_handle(handle.as_raw()) };
    if ok == 0 {
        return Err(call_error(last_error()?, "CloseHandle failed"));
    }
    Ok(())
}

/// 复制句柄（`DuplicateHandle`），返回独立的新句柄。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `DuplicateHandle` / `GetCurrentProcess` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效或资源不足时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
pub fn duplicate(handle: Handle) -> SysResult<Handle> {
    /// `DUPLICATE_SAME_ACCESS`。
    const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

    let get_current_process = symbol::<GetCurrentProcessFn>(c"GetCurrentProcess")?;
    let duplicate_handle = symbol::<DuplicateHandleFn>(c"DuplicateHandle")?;
    // SAFETY: `GetCurrentProcess` 无参数，返回伪句柄。
    let process = unsafe { get_current_process() };
    let mut new_handle: RawHandle = core::ptr::null_mut();
    // SAFETY: 源 / 目标进程均为当前进程伪句柄；`new_handle` 指向栈上有效可写的
    // `HANDLE`；其余参数按值传递。
    let ok = unsafe {
        duplicate_handle(
            process,
            handle.as_raw(),
            process,
            &mut new_handle,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(call_error(last_error()?, "DuplicateHandle failed"));
    }
    Ok(Handle::from_raw(new_handle))
}

/// 设置当前线程的 Win32 错误码（`SetLastError`）。
///
/// 只影响调用线程的线程局部错误码；传 `0` 即清零。通常用于在「返回 0 也可能
/// 表示成功」的 API 调用前清零错误码。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Errors
///
/// - 解析不到 `SetLastError` 导出时返回 [`ErrType::Other`]。
#[lib_unknown_polymorphism::poly]
pub fn set_last_error(code: u32) -> SysResult<()> {
    let set_last_error = symbol::<super::abi::SetLastErrorFn>(c"SetLastError")?;
    // SAFETY: 只有按值传递的错误码，无指针参数，不影响其他线程。
    unsafe {
        set_last_error(code);
    }
    Ok(())
}
