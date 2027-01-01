// SPDX-License-Identifier: MPL-2.0

//! Unix 环境变量与命令行参数。
//!
//! - [`setenv`] / [`unsetenv`]：修改当前进程的环境变量（经 `resolve_now` 解析
//!   libc / libSystem 导出，零导入）；
//! - 其余读取实现（`environ` / `_NSGetEnviron`、macOS 的 `_NSGetArgc` /
//!   `_NSGetArgv`）为 crate 内部使用，同样不声明 `unsafe extern "C"` 符号。
//!
//! 需要启用 `"sys-env"` 特性。

use crate::resolve::resolve_now;
use core::ffi::{CStr, c_char, c_int};
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::unix::env");

type SetenvFn = unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int;
type UnsetenvFn = unsafe extern "C" fn(*const c_char) -> c_int;

fn resolve_error(name: &str) -> Error {
    Error::new(MODULE, ErrType::Other)
        .with_fmt_context(core::format_args!("failed to resolve libc export `{name}`"))
}

fn call_error() -> Error {
    let code = crate::os::unix::errno::current_errno();
    Error::new(MODULE, ErrType::SysCallRet(code as isize))
}

/// 设置环境变量（`setenv`）。
///
/// `name`、`value` 为 NUL 结尾 C 字符串；`overwrite` 为 `false` 时仅在变量尚不
/// 存在时设置，为 `true` 时覆盖已有值。`name` 为空或包含 `=` 时由 libc 返回
/// `EINVAL`（本函数对空名称提前返回 [`ErrType::InvalidArg`]）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-env"` 特性。
///
/// # Safety
///
/// 修改进程全局环境会与以下操作竞争数据：其他线程调用
/// [`crate::env::with_var`] / [`crate::env::for_each_var`]、`std::env`、C 的
/// `getenv` / `setenv` / `unsetenv` 或直接遍历 `environ`。POSIX 不保证这些操作
/// 在并发修改时安全；调用方必须自行
/// 保证调用及之后的相关访问均为串行（或处于单线程阶段）。
///
/// # Errors
///
/// - 解析不到 libc/libSystem 的 `setenv` 时返回 [`ErrType::Other`]；
/// - `name` 为空时返回 [`ErrType::InvalidArg`]；
/// - 名称含 `=`、内存不足或其它系统错误时返回 [`ErrType::SysCallRet`]（内核/errno）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::env::setenv;
///
/// // SAFETY: 示例假设调用期间没有其他线程访问环境变量。
/// let _ = unsafe { setenv(c"LIB_UNKNOWN_EXAMPLE", c"1", true) };
/// ```
#[poly]
pub unsafe fn setenv(name: &CStr, value: &CStr, overwrite: bool) -> crate::os::unix::SysResult {
    if name.to_bytes().is_empty() {
        return Err(Error::new(MODULE, ErrType::InvalidArg));
    }
    // SAFETY: 解析到的符号为 libc/libSystem 的 `setenv`，与 `SetenvFn` 的 ABI 一致。
    let function =
        unsafe { resolve_now::<SetenvFn>(c"setenv") }.ok_or_else(|| resolve_error("setenv"))?;
    // SAFETY: `name` 与 `value` 均为有效 NUL 结尾 `CStr`；`overwrite` 按 0/1
    // 传入。并发修改环境变量的安全契约由本函数的 `# Safety` 规定。
    let result = unsafe { function(name.as_ptr(), value.as_ptr(), i32::from(overwrite)) };
    if result != 0 {
        return Err(call_error());
    }
    Ok(())
}

/// 删除环境变量（`unsetenv`）。
///
/// 变量不存在时成功返回 `Ok(())`；`name` 为空时 POSIX 返回 `EINVAL`（本函数
/// 提前返回 [`ErrType::InvalidArg`]）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-env"` 特性。
///
/// # Safety
///
/// 与 [`setenv`] 相同：修改进程全局环境不得与其他线程的环境变量读取或修改
/// 并发；调用方必须保证访问串行。
///
/// # Errors
///
/// - 解析不到 libc/libSystem 的 `unsetenv` 时返回 [`ErrType::Other`]；
/// - `name` 为空时返回 [`ErrType::InvalidArg`]；
/// - 名称含 `=` 或其它系统错误时返回 [`ErrType::SysCallRet`]（errno）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::unix::env::unsetenv;
///
/// // SAFETY: 示例假设调用期间没有其他线程访问环境变量。
/// let _ = unsafe { unsetenv(c"LIB_UNKNOWN_EXAMPLE") };
/// ```
#[poly]
pub unsafe fn unsetenv(name: &CStr) -> crate::os::unix::SysResult {
    if name.to_bytes().is_empty() {
        return Err(Error::new(MODULE, ErrType::InvalidArg));
    }
    // SAFETY: 解析到的符号为 libc/libSystem 的 `unsetenv`，与 `UnsetenvFn` 的 ABI 一致。
    let function = unsafe { resolve_now::<UnsetenvFn>(c"unsetenv") }
        .ok_or_else(|| resolve_error("unsetenv"))?;
    // SAFETY: `name` 为有效 NUL 结尾 `CStr`；并发修改环境变量的安全契约由本
    // 函数的 `# Safety` 规定。
    let result = unsafe { function(name.as_ptr()) };
    if result != 0 {
        return Err(call_error());
    }
    Ok(())
}

/// `environ` 数据符号的地址类型（`char ***`）。
type EnvironAddress = *mut *mut *mut c_char;

/// macOS `_NSGetEnviron` 的函数指针类型（返回指向 `environ` 槽的 `char ***`）。
#[cfg(target_os = "macos")]
type NsGetEnvironFn = unsafe extern "C" fn() -> *mut *mut *mut c_char;

/// 读取 `environ` 的当前值（`char **`）。
///
/// 符号无法解析时返回 `None`；符号存在但进程环境为空时返回 `Some(null)`。
fn environ() -> Option<*mut *mut c_char> {
    #[cfg(target_os = "macos")]
    {
        // `_NSGetEnviron` 是 Apple 文档推荐的入口（与 std 一致）；相较直接读
        // `environ` 数据符号，它在 dylib / 不同链接方式下更可靠。
        // SAFETY: 真实签名为 `char ***_NSGetEnviron(void)`，返回指向进程
        // 环境变量槽的指针；该槽由 libSystem 维护，生命周期为进程级。
        if let Some(get_environ) = unsafe { resolve_now::<NsGetEnvironFn>(c"_NSGetEnviron") } {
            // SAFETY: 已确认解析到 `_NSGetEnviron`，其返回指向环境变量槽的指针。
            let slot = unsafe { get_environ() };
            if !slot.is_null() {
                // SAFETY: `slot` 指向有效的 `char **`。
                return Some(unsafe { *slot });
            }
        }
    }
    // SAFETY: `environ` 是 `char **` 数据符号；解析到的是它的地址（`char ***`），
    // 解引用一次得到当前的 `char **`。该值在进程生命周期内有效。
    unsafe { resolve_now::<EnvironAddress>(c"environ").map(|addr| *addr) }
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

/// 返回当前进程的环境变量迭代器；无法解析 `environ` 符号时返回 `None`。
pub(crate) fn vars() -> Option<Vars> {
    environ().map(|cursor| Vars { cursor })
}

/// 按名称查找环境变量，返回值部分（不含 `NAME=`）。
///
/// 返回值含义：`None` 表示环境变量符号不可用，`Some(None)` 表示变量不存在，
/// `Some(Some(value))` 表示找到。
pub(crate) fn var(name: &str) -> Option<Option<&'static CStr>> {
    let name = name.as_bytes();
    if name.is_empty() {
        return Some(None);
    }
    for entry in vars()? {
        let bytes = entry.to_bytes();
        if bytes.len() > name.len() && bytes[name.len()] == b'=' && &bytes[..name.len()] == name {
            // SAFETY: 值位于合法 NUL 结尾字符串内部，且 `NAME=` 已经过长度检查。
            return Some(Some(unsafe {
                CStr::from_ptr(entry.as_ptr().add(name.len() + 1))
            }));
        }
    }
    Some(None)
}

/// macOS：`_NSGetArgc` 返回指向 argc 的指针。
#[cfg(target_os = "macos")]
type NsGetArgcFn = unsafe extern "C" fn() -> *mut core::ffi::c_int;
/// macOS：`_NSGetArgv` 返回指向 argv 的指针。
#[cfg(target_os = "macos")]
type NsGetArgvFn = unsafe extern "C" fn() -> *mut *mut *mut c_char;

/// macOS 命令行参数迭代器（借用 libSystem 维护的 argv 数组）。
#[cfg(target_os = "macos")]
pub(crate) struct Args {
    cursor: *mut *mut c_char,
    remaining: usize,
}

#[cfg(target_os = "macos")]
impl Iterator for Args {
    type Item = &'static CStr;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        // SAFETY: `cursor` 指向 libSystem 维护的 argv 数组内当前槽位，剩余计数
        // 由 `argc` 限定，槽位在进程生命周期内有效。
        let entry = unsafe { *self.cursor };
        if entry.is_null() {
            self.remaining = 0;
            return None;
        }
        // SAFETY: 移动到下一个槽位；调用方只会遍历 `remaining` 次，不越界。
        self.cursor = unsafe { self.cursor.add(1) };
        self.remaining -= 1;
        // SAFETY: argv 条目是进程生命周期内有效的 NUL 结尾字符串。
        Some(unsafe { CStr::from_ptr(entry) })
    }
}

/// macOS 命令行参数（借用 libSystem 维护的 argv 数组）。
#[cfg(target_os = "macos")]
pub(crate) fn args() -> Option<Args> {
    // SAFETY: 两个符号的真实签名分别为 `int *_NSGetArgc(void)` 与
    // `char ***_NSGetArgv(void)`，由 libSystem 在进程生命周期内维护。
    let get_argc = unsafe { resolve_now::<NsGetArgcFn>(c"_NSGetArgc") }?;
    // SAFETY: 同上。
    let get_argv = unsafe { resolve_now::<NsGetArgvFn>(c"_NSGetArgv") }?;
    // SAFETY: 返回指向 argc 的有效指针；空指针被视为平台不可用。
    let argc_ptr = unsafe { get_argc() };
    if argc_ptr.is_null() {
        return None;
    }
    // SAFETY: `argc_ptr` 非空且由 libSystem 维护。
    let argc = unsafe { *argc_ptr };
    if argc <= 0 {
        return Some(Args {
            cursor: core::ptr::null_mut(),
            remaining: 0,
        });
    }
    // SAFETY: 返回指向 argv 数组的指针；空指针被视为平台不可用。
    let argv_ptr = unsafe { get_argv() };
    if argv_ptr.is_null() {
        return None;
    }
    // SAFETY: `argv_ptr` 非空且由 libSystem 维护。
    let argv = unsafe { *argv_ptr };
    if argv.is_null() {
        return None;
    }
    Some(Args {
        cursor: argv,
        remaining: argc as usize,
    })
}
