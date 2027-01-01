// SPDX-License-Identifier: MPL-2.0

//! Windows 环境变量与命令行。
//!
//! - [`set_var`] / [`remove_var`]：修改当前进程的环境变量（经 [`crate::resolve`]
//!   零导入解析 `SetEnvironmentVariableW`）；
//! - 读取实现（`GetEnvironmentVariableW` / `GetEnvironmentStringsW` /
//!   `GetCommandLineW`）为 crate 内部使用。
//!
//! 需要启用 `"sys-env"` 特性。

use super::SysResult;
use super::abi::{
    FreeEnvironmentStringsWFn, GetCommandLineWFn, GetEnvironmentStringsWFn,
    SetEnvironmentVariableWFn,
};
use super::handle;
use super::path::WideStr;
use core::marker::PhantomData;

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 设置或删除当前进程的环境变量（`SetEnvironmentVariableW`）。
///
/// `name` 为 NUL 结尾 UTF-16 变量名；`value` 为 `Some(value)` 时设置为对应值，
/// 为 `None` 时删除该变量（不存在时也视为成功）。变量名比较不区分 ASCII 大小写。
/// 空名称由 Win32 拒绝并返回错误。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-env"` 特性。
///
/// # Errors
///
/// - 解析不到 `SetEnvironmentVariableW` 导出时返回 [`ErrType::Other`](lib_unknown_errors::ErrType::Other)；
/// - 名称无效、值过长或系统拒绝修改时返回 [`ErrType::SysCallRet`](lib_unknown_errors::ErrType::SysCallRet)（Win32 错误码）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::env::set_var;
/// use lib_unknown_sys::os::win::path::WideStr;
///
/// let mut name_buf = [0u16; 32];
/// let mut value_buf = [0u16; 32];
/// let name = WideStr::from_utf8("LIB_UNKNOWN_EXAMPLE", &mut name_buf).unwrap();
/// let value = WideStr::from_utf8("1", &mut value_buf).unwrap();
/// let _ = set_var(name, Some(value));
/// ```
#[poly]
pub fn set_var(name: &WideStr, value: Option<&WideStr>) -> SysResult<()> {
    let set_variable = handle::symbol::<SetEnvironmentVariableWFn>(c"SetEnvironmentVariableW")?;
    let value_ptr = value.map_or(core::ptr::null(), |value| value.as_slice().as_ptr());
    // SAFETY: `name` 与 `value` 均为 NUL 结尾 UTF-16 字符串，调用期间有效；
    // `value_ptr` 为空表示删除变量。返回 0 表示失败。
    let ok = unsafe { set_variable(name.as_slice().as_ptr(), value_ptr) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "SetEnvironmentVariableW failed",
        ));
    }
    Ok(())
}

/// 删除当前进程的环境变量（`SetEnvironmentVariableW` + 空值指针）。
///
/// 变量不存在时也返回成功。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-env"` 特性。
///
/// # Errors
///
/// - 解析不到 `SetEnvironmentVariableW` 导出时返回 [`ErrType::Other`](lib_unknown_errors::ErrType::Other)；
/// - 名称无效或系统拒绝修改时返回 [`ErrType::SysCallRet`](lib_unknown_errors::ErrType::SysCallRet)（Win32 错误码）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::env::remove_var;
/// use lib_unknown_sys::os::win::path::WideStr;
///
/// let mut buf = [0u16; 32];
/// let name = WideStr::from_utf8("LIB_UNKNOWN_EXAMPLE", &mut buf).unwrap();
/// let _ = remove_var(name);
/// ```
#[poly]
pub fn remove_var(name: &WideStr) -> SysResult<()> {
    set_var(name, None)
}

/// Windows 环境变量块（RAII 释放 `GetEnvironmentStringsW` 返回的快照）。
pub(crate) struct EnvBlock {
    block: *mut u16,
    free: FreeEnvironmentStringsWFn,
}

impl EnvBlock {
    /// 获取当前进程环境变量块快照。
    pub(crate) fn new() -> SysResult<Self> {
        let get_strings = handle::symbol::<GetEnvironmentStringsWFn>(c"GetEnvironmentStringsW")?;
        let free_strings = handle::symbol::<FreeEnvironmentStringsWFn>(c"FreeEnvironmentStringsW")?;
        // SAFETY: 无参数；返回指向进程环境块的有效指针或以空指针表示失败。
        let block = unsafe { get_strings() };
        if block.is_null() {
            return Err(handle::call_error(
                handle::last_error()?,
                "GetEnvironmentStringsW failed",
            ));
        }
        Ok(Self {
            block,
            free: free_strings,
        })
    }

    /// 遍历环境块中的 `NAME=VALUE` 条目（不含结尾 NUL）。
    pub(crate) fn entries(&self) -> EnvEntries<'_> {
        EnvEntries {
            cursor: self.block,
            _marker: PhantomData,
        }
    }
}

impl Drop for EnvBlock {
    fn drop(&mut self) {
        // SAFETY: `block` 来自 `GetEnvironmentStringsW`，只能由对应的
        // `FreeEnvironmentStringsW` 释放一次。
        unsafe {
            let _ = (self.free)(self.block);
        }
    }
}

/// [`EnvBlock`] 的零分配条目迭代器。
pub(crate) struct EnvEntries<'a> {
    cursor: *const u16,
    _marker: PhantomData<&'a [u16]>,
}

impl<'a> Iterator for EnvEntries<'a> {
    type Item = &'a [u16];

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: 环境块以 `\0\0` 结尾；`cursor` 始终位于块内，逐单元扫描到 NUL。
        while unsafe { *self.cursor.add(len) } != 0 {
            len += 1;
        }
        if len == 0 {
            self.cursor = core::ptr::null();
            return None;
        }
        // SAFETY: `cursor..cursor+len` 位于环境块内，块生命周期由 `EnvBlock`
        // 的借用 `'a` 保证。
        let entry = unsafe { core::slice::from_raw_parts(self.cursor, len) };
        // SAFETY: 跳过当前条目与结尾 NUL，仍位于环境块内。
        self.cursor = unsafe { self.cursor.add(len + 1) };
        Some(entry)
    }
}

/// 返回进程命令行（不含结尾 NUL，进程生命周期内有效）。
pub(crate) fn command_line() -> SysResult<&'static WideStr> {
    let get_command_line = handle::symbol::<GetCommandLineWFn>(c"GetCommandLineW")?;
    // SAFETY: 无参数；返回指向进程命令行字符串的指针，生命周期为进程级。
    let pointer = unsafe { get_command_line() };
    if pointer.is_null() {
        return Err(handle::call_error(
            handle::last_error()?,
            "GetCommandLineW failed",
        ));
    }
    let mut len = 0usize;
    // SAFETY: 命令行字符串以 NUL 结尾。
    while unsafe { *pointer.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `pointer..pointer+len+1` 为进程级有效内存，含结尾 NUL。
    let units = unsafe { core::slice::from_raw_parts(pointer, len + 1) };
    WideStr::from_slice_with_nul(units).ok_or_else(|| {
        lib_unknown_errors::Error::new(
            lib_unknown_errors::enc_str!("os::win::env"),
            lib_unknown_errors::ErrType::Other,
        )
    })
}
