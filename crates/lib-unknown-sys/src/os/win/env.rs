// SPDX-License-Identifier: MPL-2.0

//! Windows 环境变量与命令行（crate 内部使用，全部经 [`crate::resolve`]）。

use super::SysResult;
use super::abi::{
    FreeEnvironmentStringsWFn, GetCommandLineWFn, GetEnvironmentStringsWFn,
    GetEnvironmentVariableWFn,
};
use super::error::ERROR_ENVVAR_NOT_FOUND;
use super::handle;
use super::path::WideStr;
use alloc::vec::Vec;

/// 按名称查找环境变量；`name` 必须是 NUL 结尾 UTF-16。返回不含 NUL 的值。
pub(crate) fn var(name: &[u16]) -> SysResult<Option<Vec<u16>>> {
    let get_variable = handle::symbol::<GetEnvironmentVariableWFn>(c"GetEnvironmentVariableW")?;
    // `GetEnvironmentVariableW` 对「变量存在但值为空」返回 0，因此调用前必须
    // 清零 last error，才能把这种情况与 `ERROR_ENVVAR_NOT_FOUND` 区分开。
    handle::clear_last_error()?;
    // 第一次调用取所需长度（含结尾 NUL）。
    // SAFETY: `name` 为 NUL 结尾 UTF-16；缓冲区为空、长度为 0。
    let mut needed = unsafe { get_variable(name.as_ptr(), core::ptr::null_mut(), 0) };
    if needed == 0 {
        let code = handle::last_error()?;
        if code == ERROR_ENVVAR_NOT_FOUND {
            return Ok(None);
        }
        if code == 0 {
            // 变量存在且值为空。
            return Ok(Some(Vec::new()));
        }
        return Err(handle::call_error(code, "GetEnvironmentVariableW failed"));
    }
    for _ in 0..3 {
        let mut buffer = alloc::vec![0u16; needed as usize];
        handle::clear_last_error()?;
        // SAFETY: `name` 为 NUL 结尾 UTF-16；`buffer` 有效可写，长度如实传递。
        let written = unsafe { get_variable(name.as_ptr(), buffer.as_mut_ptr(), needed) };
        if written == 0 {
            let code = handle::last_error()?;
            if code == ERROR_ENVVAR_NOT_FOUND {
                // 变量在两次调用之间被删除。
                return Ok(None);
            }
            if code == 0 {
                // 变量存在且值为空。
                return Ok(Some(Vec::new()));
            }
            return Err(handle::call_error(code, "GetEnvironmentVariableW failed"));
        }
        if written < needed {
            buffer.truncate(written as usize);
            return Ok(Some(buffer));
        }
        needed = written;
    }
    Err(handle::call_error(
        handle::last_error()?,
        "GetEnvironmentVariableW value changed repeatedly",
    ))
}

/// 返回环境变量块（每个条目为 `NAME=VALUE`，不含结尾 NUL）。
pub(crate) fn vars() -> SysResult<Vec<Vec<u16>>> {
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

    let mut entries = Vec::new();
    let mut cursor = block;
    loop {
        // SAFETY: 环境块以 `\0\0` 结尾；`cursor` 始终位于块内，逐字符扫描到 NUL。
        let mut len = 0usize;
        // SAFETY: 同上。
        while unsafe { *cursor.add(len) } != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        // SAFETY: `cursor..cursor+len` 位于环境块内。
        entries.push(unsafe { core::slice::from_raw_parts(cursor, len) }.to_vec());
        // SAFETY: 跳过当前条目与结尾 NUL。
        cursor = unsafe { cursor.add(len + 1) };
    }

    // SAFETY: `block` 来自 `GetEnvironmentStringsW`，只能由对应的释放函数释放。
    unsafe {
        let _ = free_strings(block);
    }
    Ok(entries)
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
