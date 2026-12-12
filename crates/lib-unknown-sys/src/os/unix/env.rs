// SPDX-License-Identifier: MPL-2.0

//! Unix 环境变量与命令行参数（crate 内部使用）。
//!
//! `environ` 与 macOS 的 `_NSGetArgc` / `_NSGetArgv` 均通过 [`crate::resolve`]
//! 零导入解析，不声明 `unsafe extern "C"` 数据/函数符号。

use crate::resolve::resolve_now;
use core::ffi::{CStr, c_char};

/// `environ` 数据符号的地址类型（`char ***`）。
type EnvironAddress = *mut *mut *mut c_char;

/// 读取 `environ` 的当前值（`char **`）。
fn environ() -> *mut *mut c_char {
    // SAFETY: `environ` 是 `char **` 数据符号；解析到的是它的地址（`char ***`），
    // 解引用一次得到当前的 `char **`。该值在进程生命周期内有效。
    unsafe { resolve_now::<EnvironAddress>(c"environ").map_or(core::ptr::null_mut(), |addr| *addr) }
}

/// 环境变量迭代器，产出 `NAME=VALUE` 形式的 C 字符串。
pub(crate) struct Vars {
    cursor: *mut *mut c_char,
}

impl Iterator for Vars {
    type Item = &'static CStr;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.cursor.is_null() {
                return None;
            }
            // SAFETY: `cursor` 指向 `environ` 数组内的条目；数组以空指针结尾，
            // 条目本身是进程生命周期内有效的 NUL 结尾字符串。
            let entry = unsafe { *self.cursor };
            if entry.is_null() {
                return None;
            }
            // SAFETY: 同上，移动到下一个槽位（可能指向结尾空指针）。
            self.cursor = unsafe { self.cursor.add(1) };
            // SAFETY: 条目由 C 运行时维护，NUL 结尾且生命周期为进程级。
            let entry = unsafe { CStr::from_ptr(entry) };
            if !entry.to_bytes().is_empty() {
                return Some(entry);
            }
        }
    }
}

/// 返回当前进程的环境变量迭代器。
pub(crate) fn vars() -> Vars {
    Vars { cursor: environ() }
}

/// 按名称查找环境变量，返回值部分（不含 `NAME=`）。
pub(crate) fn var(name: &str) -> Option<&'static CStr> {
    let name = name.as_bytes();
    if name.is_empty() {
        return None;
    }
    for entry in vars() {
        let bytes = entry.to_bytes();
        if bytes.len() > name.len() && bytes[name.len()] == b'=' && &bytes[..name.len()] == name {
            // SAFETY: 值位于合法 NUL 结尾字符串内部，且 `NAME=` 已经过长度检查。
            return Some(unsafe { CStr::from_ptr(entry.as_ptr().add(name.len() + 1)) });
        }
    }
    None
}

/// macOS：`_NSGetArgc` 返回指向 argc 的指针。
#[cfg(target_os = "macos")]
type NsGetArgcFn = unsafe extern "C" fn() -> *mut core::ffi::c_int;
/// macOS：`_NSGetArgv` 返回指向 argv 的指针。
#[cfg(target_os = "macos")]
type NsGetArgvFn = unsafe extern "C" fn() -> *mut *mut *mut c_char;

/// macOS 命令行参数（借用 libSystem 维护的 argv 数组）。
#[cfg(target_os = "macos")]
pub(crate) fn args() -> Option<alloc::vec::Vec<&'static CStr>> {
    // SAFETY: 两个符号的真实签名分别为 `int *_NSGetArgc(void)` 与
    // `char ***_NSGetArgv(void)`，由 libSystem 在进程生命周期内维护。
    let get_argc = unsafe { resolve_now::<NsGetArgcFn>(c"_NSGetArgc") }?;
    // SAFETY: 同上。
    let get_argv = unsafe { resolve_now::<NsGetArgvFn>(c"_NSGetArgv") }?;
    // SAFETY: 返回指向 argc 的有效指针。
    let argc = unsafe { *get_argc() };
    if argc <= 0 {
        return Some(alloc::vec::Vec::new());
    }
    // SAFETY: 返回指向 argv 数组的有效指针，数组含 `argc` 个条目。
    let argv = unsafe { *get_argv() };
    let mut arguments = alloc::vec::Vec::with_capacity(argc as usize);
    for index in 0..argc as usize {
        // SAFETY: `index < argc`，条目为 NUL 结尾字符串且生命周期为进程级。
        let entry = unsafe { *argv.add(index) };
        if entry.is_null() {
            break;
        }
        // SAFETY: 同上。
        arguments.push(unsafe { CStr::from_ptr(entry) });
    }
    Some(arguments)
}
