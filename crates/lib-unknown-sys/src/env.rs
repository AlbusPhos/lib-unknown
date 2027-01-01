// SPDX-License-Identifier: MPL-2.0

//! 环境变量与命令行参数。
//!
//! 核心接口零分配（不需要 `alloc` / 全局分配器）：
//!
//! - [`for_each_arg`]：遍历命令行参数；
//! - [`for_each_var`]：遍历全部环境变量；
//! - [`with_var`] / [`var_into`]：按名称查找环境变量；
//! - [`set_var_bounded`] / [`remove_var_bounded`]：使用调用方选定的栈缓冲
//!   设置或删除当前进程的环境变量（`unsafe`）。
//!
//! 启用 `"alloc"` 特性后额外提供拥有型 `String` / `Vec` 便利接口
//! `args` / `vars` / `var` / `set_var` / `remove_var`。
//!
//! Unix 读取通过 `environ`（macOS 优先 `_NSGetEnviron`），修改通过 libc 的
//! `setenv` / `unsetenv`；命令行参数在 macOS 另有 `_NSGetArgv`。Windows 通过
//! `GetEnvironmentStringsW` / `SetEnvironmentVariableW` / `GetCommandLineW`
//! 读写，全部经 [`crate::resolve`] 零导入解析。
//!
//! # 并发注意
//!
//! Unix 的 `setenv` / `unsetenv` 不保证线程安全；与其他线程读取 `environ`
//! （[`with_var`] / [`for_each_var`] / [`with_var`] / C `getenv` / `std::env`）或修改
//! 环境变量并发属于数据竞争，因此修改接口均为 `unsafe fn`，调用方需保证访问串行。
//! `for_each_var` / `with_var` 的回调执行期间不得调用环境修改接口；回调收到的
//! 借用只在回调存活期内有效，不能保存到外部。Windows 的 `GetEnvironmentStringsW`
//! 返回快照，但设置/删除同样修改进程全局环境；本库同样将写操作标为 `unsafe` 以
//! 统一多平台约束。
//!
//! # Feature flags
//!
//! 需要启用 `"sys-env"` 特性（自动包含 `"sys-io"`）。拥有型 `String` / `Vec` 接口需要额外
//! 启用 `"alloc"`。
//!
//! # Examples
//!
//! ```rust,no_run
//! use core::ops::ControlFlow;
//! use lib_unknown_sys::env;
//!
//! env::for_each_arg(|_arg| ControlFlow::Continue(())).unwrap();
//! let _path = env::with_var("PATH", str::len).unwrap();
//! env::for_each_var(|_name, _value| ControlFlow::Continue(())).unwrap();
//! ```

use crate::io;
use core::ops::ControlFlow;

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// 遍历命令行参数（第一个参数通常为程序路径）。
///
/// 回调返回 [`ControlFlow::Break`] 时提前终止遍历并返回 `Ok(())`。
/// 回调收到的 `&str` 只在回调期间有效。
///
/// Linux / Android 与 Windows 内部使用默认 4096 字节临时缓冲保存单个参数，
/// 参数超过该长度时返回 [`io::ErrorKind::ArgumentListTooLong`]；需要更长参数时请
/// 使用 [`for_each_arg_with_scratch`]。macOS 直接借用 argv，无此限制。
///
/// # Errors
///
/// - 平台无法读取命令行时返回 [`io::Error`]；
/// - 参数不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - 临时缓冲容量不足时返回 [`io::ErrorKind::ArgumentListTooLong`]。
pub fn for_each_arg(mut f: impl FnMut(&str) -> ControlFlow<()>) -> io::Result<()> {
    imp::for_each_arg(&mut f)
}

/// 使用调用方提供的临时缓冲遍历命令行参数。
///
/// `scratch` 用于组装/转码单个参数（macOS 直接借用 argv，忽略该参数）。
/// 其它语义与 [`for_each_arg`] 相同。
///
/// # Errors
///
/// - 平台无法读取命令行时返回 [`io::Error`]；
/// - 参数不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - `scratch` 容量不足以容纳单个参数时返回
///   [`io::ErrorKind::ArgumentListTooLong`]。
pub fn for_each_arg_with_scratch(
    scratch: &mut [u8],
    mut f: impl FnMut(&str) -> ControlFlow<()>,
) -> io::Result<()> {
    imp::for_each_arg_with_scratch(scratch, &mut f)
}

/// 遍历全部环境变量 `(名称, 值)`。
///
/// Windows 环境块中形如 `=C:=C:\...` 的驱动器当前目录项也会以
/// `("=C:", "C:\...")` 形式回调。回调返回 [`ControlFlow::Break`] 时提前终止。
/// 回调收到的借用只在回调期间有效，且回调内不得修改环境变量。
///
/// Windows 内部使用默认缓冲（名称与值各 4096 字节）进行 UTF-16 到 UTF-8 的
/// 转码，单侧超过容量时返回 [`io::ErrorKind::ArgumentListTooLong`]；需要更长条目
/// 时请使用 [`for_each_var_with_scratch`]。Unix 直接借用 `environ`，无此限制。
///
/// # Errors
///
/// - 平台无法读取环境块或 `environ` 时返回 [`io::Error`]（Unix 上无法解析
///   `environ` 时为 [`io::ErrorKind::Unsupported`]）；
/// - 名称或值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - 转码缓冲容量不足时返回 [`io::ErrorKind::ArgumentListTooLong`]。
pub fn for_each_var(mut f: impl FnMut(&str, &str) -> ControlFlow<()>) -> io::Result<()> {
    imp::for_each_var(&mut f)
}

/// 使用调用方提供的临时缓冲遍历全部环境变量。
///
/// `scratch` 用于 Windows 的 UTF-16 到 UTF-8 转码，并在内部平分为名称与值两个
/// 区域（Unix 直接借用 `environ`，忽略该参数）。其它语义与 [`for_each_var`] 相同。
///
/// # Errors
///
/// - 平台无法读取环境块或 `environ` 时返回 [`io::Error`]；
/// - 名称或值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - `scratch` 容量不足以容纳单个条目的名称或值时返回
///   [`io::ErrorKind::ArgumentListTooLong`]。
pub fn for_each_var_with_scratch(
    scratch: &mut [u8],
    mut f: impl FnMut(&str, &str) -> ControlFlow<()>,
) -> io::Result<()> {
    imp::for_each_var_with_scratch(scratch, &mut f)
}

/// 按名称查找环境变量，不存在时返回 `Ok(None)`。
///
/// 空名称总是返回 `Ok(None)`。回调收到的 `&str` 只在回调期间有效，且回调内
/// 不得修改环境变量。
///
/// Windows 内部使用 4096 字节默认缓冲保存 UTF-8 值，超出时返回
/// [`io::ErrorKind::ArgumentListTooLong`]；需要任意长度值时请使用
/// [`with_var_with_scratch`] 或 [`var_into`]。Unix 直接借用 `environ` 中的值。
///
/// # Errors
///
/// - 名称包含 NUL 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 平台无法读取环境变量时返回 [`io::Error`]（Unix 上无法解析 `environ`
///   时为 [`io::ErrorKind::Unsupported`]）；
/// - 值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - 转码缓冲容量不足时返回 [`io::ErrorKind::ArgumentListTooLong`]。
pub fn with_var<R>(name: &str, f: impl FnOnce(&str) -> R) -> io::Result<Option<R>> {
    validate_lookup_name(name)?;
    if name.is_empty() {
        return Ok(None);
    }
    imp::with_var(name, f)
}

/// 使用调用方提供的临时缓冲按名称查找环境变量。
///
/// `name` 为空或包含 NUL 时的行为与 [`with_var`] 一致。Windows 使用 `scratch`
/// 保存 UTF-8 值（Unix 直接借用 `environ`，忽略该参数）。
///
/// # Errors
///
/// 与 [`with_var`] 相同；`scratch` 容量不足以容纳值时返回
/// [`io::ErrorKind::ArgumentListTooLong`]。
pub fn with_var_with_scratch<R>(
    name: &str,
    scratch: &mut [u8],
    f: impl FnOnce(&str) -> R,
) -> io::Result<Option<R>> {
    validate_lookup_name(name)?;
    if name.is_empty() {
        return Ok(None);
    }
    imp::with_var_with_scratch(name, scratch, f)
}

/// 按名称查找环境变量并把 UTF-8 值复制到调用方缓冲区。
///
/// 返回的 `&str` 借用自 `buf`，不依赖内部全局缓冲区。空名称总是返回
/// `Ok(None)`；变量存在但值为空时返回 `Ok(Some(""))`。
///
/// # Errors
///
/// - 名称包含 NUL 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 平台无法读取环境变量时返回 [`io::Error`]（Unix 上无法解析 `environ`
///   时为 [`io::ErrorKind::Unsupported`]）；
/// - 值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]；
/// - `buf` 容量不足以容纳值（不含结尾 NUL）时返回
///   [`io::ErrorKind::ArgumentListTooLong`]。
pub fn var_into<'a>(name: &str, buf: &'a mut [u8]) -> io::Result<Option<&'a str>> {
    validate_lookup_name(name)?;
    if name.is_empty() {
        return Ok(None);
    }
    imp::var_into(name, buf)
}

/// 设置当前进程的环境变量；已存在时覆盖其值。
///
/// 使用栈上 `N` 个平台编码单元构造 NUL 结尾字符串，不依赖堆分配：
/// Unix 上 `N` 为字节数（每个字符串需容纳内容 + 1 字节 NUL），Windows 上 `N`
/// 为 UTF-16 单元数（每个字符串需容纳编码单元 + 1 个 NUL）。名称与值各自使用
/// 独立的 `N` 单元缓冲。
///
/// `name` 不能为空，不能包含 NUL 或 `=`；`value` 不能包含 NUL。
///
/// # Safety
///
/// 修改进程全局环境不是线程安全的：调用方必须保证调用期间没有其他线程并发
/// 读取或修改环境变量（包括 [`with_var`] / [`for_each_var`] / [`var_into`] /
/// [`for_each_var`]、`std::env`、C `getenv` / `setenv` / `unsetenv` 以及直接遍历
/// `environ`），且没有存活的 [`with_var`] / [`for_each_var`] 回调借用。
/// Python/OpenSSL 等 C 库可能缓存环境查询结果，调用方需同时确认相关库的约束。
///
/// # Errors
///
/// - 名称或值非法（空名称、包含 NUL，或名称包含 `=`）时返回
///   [`io::ErrorKind::InvalidInput`]；
/// - `N` 不足以容纳 NUL 结尾编码（含结尾 NUL）时返回
///   [`io::ErrorKind::ArgumentListTooLong`]；
/// - 平台设置失败（权限/内存不足/系统限制）时返回对应 OS 错误码的 [`io::Error`]；
/// - 无法解析底层接口时返回 [`io::ErrorKind::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::env;
///
/// // SAFETY: 示例假设当前处于没有其他线程访问环境变量的阶段。
/// unsafe {
///     env::set_var_bounded::<128>("LIB_UNKNOWN_EXAMPLE", "1").unwrap();
/// }
/// ```
pub unsafe fn set_var_bounded<const N: usize>(name: &str, value: &str) -> io::Result<()> {
    validate_name(name)?;
    validate_value(value)?;
    // SAFETY: 并发修改环境变量的安全契约由调用方通过本函数的 `# Safety` 满足。
    unsafe { imp::set_var_bounded::<N>(name, value) }
}

/// 删除当前进程的环境变量；变量不存在时返回成功。
///
/// 使用栈上 `N` 个平台编码单元构造 NUL 结尾名称（Unix：字节；Windows：UTF-16
/// 单元，均需额外容纳结尾 NUL），不依赖堆分配。
///
/// `name` 不能为空，不能包含 NUL 或 `=`。
///
/// # Safety
///
/// 与 [`set_var_bounded`] 相同：修改进程全局环境必须与其他线程的环境访问串行，
/// 调用方需保证没有并发读取或修改环境变量的线程/库调用，且没有存活的
/// [`with_var`] / [`for_each_var`] 回调借用。
///
/// # Errors
///
/// - 名称为空、包含 NUL 或 `=` 时返回 [`io::ErrorKind::InvalidInput`]；
/// - `N` 不足以容纳 NUL 结尾名称时返回 [`io::ErrorKind::ArgumentListTooLong`]；
/// - 平台删除失败时返回对应 OS 错误码的 [`io::Error`]；
/// - 无法解析底层接口时返回 [`io::ErrorKind::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::env;
///
/// // SAFETY: 示例假设当前处于没有其他线程访问环境变量的阶段。
/// unsafe {
///     env::remove_var_bounded::<64>("LIB_UNKNOWN_EXAMPLE").unwrap();
/// }
/// ```
pub unsafe fn remove_var_bounded<const N: usize>(name: &str) -> io::Result<()> {
    validate_name(name)?;
    // SAFETY: 并发修改环境变量的安全契约由调用方通过本函数的 `# Safety` 满足。
    unsafe { imp::remove_var_bounded::<N>(name) }
}

/// 返回命令行参数（第一个元素通常为程序路径）；需要 `"alloc"` 特性。
///
/// 内部使用可增长缓冲，参数长度不受默认栈缓冲限制。
///
/// # Errors
///
/// - 平台无法读取命令行或参数不是合法 Unicode 时返回 [`io::Error`]。
#[cfg(feature = "alloc")]
pub fn args() -> io::Result<Vec<String>> {
    let mut scratch = alloc::vec![0u8; 512];
    loop {
        let mut args = Vec::new();
        let result = for_each_arg_with_scratch(&mut scratch, |arg| {
            args.push(String::from(arg));
            ControlFlow::Continue(())
        });
        match result {
            Ok(()) => return Ok(args),
            Err(error) if error.kind() == io::ErrorKind::ArgumentListTooLong => {
                let new_len = scratch.len().checked_mul(2).ok_or_else(buffer_too_small)?;
                scratch.resize(new_len, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

/// 返回全部环境变量 `(名称, 值)`；需要 `"alloc"` 特性。
///
/// Windows 环境块中形如 `=C:=C:\...` 的驱动器当前目录项也会以
/// `("=C:", "C:\...")` 形式返回，与 `std::env::vars` 一致。内部使用可增长缓冲，
/// 条目长度不受默认栈缓冲限制。
///
/// # Errors
///
/// - 平台无法读取环境块（如无法解析 `environ`）或内容不是合法 Unicode 时
///   返回 [`io::Error`]。
#[cfg(feature = "alloc")]
pub fn vars() -> io::Result<Vec<(String, String)>> {
    let mut scratch = alloc::vec![0u8; 512];
    loop {
        let mut vars = Vec::new();
        let result = for_each_var_with_scratch(&mut scratch, |name, value| {
            vars.push((String::from(name), String::from(value)));
            ControlFlow::Continue(())
        });
        match result {
            Ok(()) => return Ok(vars),
            Err(error) if error.kind() == io::ErrorKind::ArgumentListTooLong => {
                let new_len = scratch.len().checked_mul(2).ok_or_else(buffer_too_small)?;
                scratch.resize(new_len, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

/// 按名称查找环境变量；不存在时返回 `Ok(None)`；需要 `"alloc"` 特性。
///
/// 空名称总是返回 `Ok(None)`。内部使用可增长缓冲，值长度不受默认栈缓冲限制。
///
/// # Errors
///
/// - 名称包含 NUL 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 平台无法读取环境变量时返回 [`io::Error`]（Unix 上无法解析 `environ`
///   时为 [`io::ErrorKind::Unsupported`]）；
/// - 值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]。
#[cfg(feature = "alloc")]
pub fn var(name: &str) -> io::Result<Option<String>> {
    validate_lookup_name(name)?;
    if name.is_empty() {
        return Ok(None);
    }
    let mut scratch = alloc::vec![0u8; 256];
    loop {
        match imp::with_var_with_scratch(name, &mut scratch, |value| String::from(value)) {
            Ok(value) => return Ok(value),
            Err(error) if error.kind() == io::ErrorKind::ArgumentListTooLong => {
                let new_len = scratch.len().checked_mul(2).ok_or_else(buffer_too_small)?;
                scratch.resize(new_len, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

/// 设置当前进程的环境变量；已存在时覆盖其值；需要 `"alloc"` 特性。
///
/// `name` 不能为空，不能包含 NUL 或 `=`；`value` 不能包含 NUL。
///
/// # Safety
///
/// 修改进程全局环境不是线程安全的：调用方必须保证调用期间没有其他线程并发
/// 读取或修改环境变量（包括 [`var`] / [`vars`]、`std::env`、C `getenv` /
/// `setenv` / `unsetenv` 以及直接遍历 `environ`），且没有存活的
/// [`with_var`] / [`for_each_var`] 回调借用。Python/OpenSSL 等 C 库可能缓存环境
/// 查询结果，调用方需同时确认相关库的约束。
///
/// # Errors
///
/// - 名称或值非法（空名称、包含 NUL，或名称包含 `=`）时返回
///   [`io::ErrorKind::InvalidInput`]；
/// - 平台设置失败（权限/内存不足/系统限制）时返回对应 OS 错误码的 [`io::Error`]；
/// - 无法解析底层接口时返回 [`io::ErrorKind::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::env;
///
/// // SAFETY: 示例假设当前处于没有其他线程访问环境变量的阶段。
/// unsafe {
///     env::set_var("LIB_UNKNOWN_EXAMPLE", "1").unwrap();
/// }
/// ```
#[cfg(feature = "alloc")]
pub unsafe fn set_var(name: &str, value: &str) -> io::Result<()> {
    validate_name(name)?;
    validate_value(value)?;
    // SAFETY: 并发修改环境变量的安全契约由调用方通过本函数的 `# Safety` 满足。
    unsafe { imp::set_var_alloc(name, value) }
}

/// 删除当前进程的环境变量；变量不存在时返回成功；需要 `"alloc"` 特性。
///
/// `name` 不能为空，不能包含 NUL 或 `=`。
///
/// # Safety
///
/// 与 [`set_var`] 相同：修改进程全局环境必须与其他线程的环境访问串行，调用方
/// 需保证没有并发读取或修改环境变量的线程/库调用，且没有存活的
/// [`with_var`] / [`for_each_var`] 回调借用。
///
/// # Errors
///
/// - 名称为空、包含 NUL 或 `=` 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 平台删除失败时返回对应 OS 错误码的 [`io::Error`]；
/// - 无法解析底层接口时返回 [`io::ErrorKind::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::env;
///
/// // SAFETY: 示例假设当前处于没有其他线程访问环境变量的阶段。
/// unsafe {
///     env::remove_var("LIB_UNKNOWN_EXAMPLE").unwrap();
/// }
/// ```
#[cfg(feature = "alloc")]
pub unsafe fn remove_var(name: &str) -> io::Result<()> {
    validate_name(name)?;
    // SAFETY: 并发修改环境变量的安全契约由调用方通过本函数的 `# Safety` 满足。
    unsafe { imp::remove_var_alloc(name) }
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.as_bytes().contains(&0) || name.as_bytes().contains(&b'=') {
        return Err(invalid_input());
    }
    Ok(())
}

fn validate_value(value: &str) -> io::Result<()> {
    if value.as_bytes().contains(&0) {
        return Err(invalid_input());
    }
    Ok(())
}

fn validate_lookup_name(name: &str) -> io::Result<()> {
    if name.as_bytes().contains(&0) {
        return Err(invalid_input());
    }
    Ok(())
}

/// 构造统一的无/非法输入错误。
fn invalid_input() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput)
}

/// 把非 UTF-8 内容转换为统一的无效数据错误。
fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData)
}

/// 缓冲区容量不足以容纳结果/参数时的错误。
fn buffer_too_small() -> io::Error {
    io::Error::new(io::ErrorKind::ArgumentListTooLong)
}

/// Windows 命令行解析（与 `CommandLineToArgvW` / C 运行时的规则一致）。
///
/// 第一个参数（argv[0]，程序名）按特殊规则解析：引号只做开关、反斜杠不转义；
/// 其余参数按空白分隔，`"` 分组，反斜杠按「2n 个 → n 个反斜杠」
/// 「2n+1 个 + `"` → n 个反斜杠 + 字面量 `"`」处理，引号内连续两个 `""`
/// 表示一个字面量 `"`。结果通过回调逐个交付，不分配内存；空输入不产生参数。
#[cfg(any(windows, test))]
fn for_each_windows_cmdline_arg(
    command_line: &[u16],
    scratch: &mut [u8],
    f: &mut impl FnMut(&str) -> ControlFlow<()>,
) -> io::Result<()> {
    const SPACE: u16 = 0x20;
    const TAB: u16 = 0x09;
    const QUOTE: u16 = 0x22;
    const BACKSLASH: u16 = 0x5c;

    let len = command_line.len();
    let mut index = 0usize;
    if len == 0 {
        return Ok(());
    }

    // argv[0]：引号只切换状态，反斜杠与连续引号都不做转义。
    {
        let mut writer = Utf16ArgWriter::new(scratch);
        let mut in_quotes = false;
        while index < len {
            let unit = command_line[index];
            if unit == QUOTE {
                in_quotes = !in_quotes;
                index += 1;
                continue;
            }
            if !in_quotes && (unit == SPACE || unit == TAB) {
                break;
            }
            writer.push_unit(unit)?;
            index += 1;
        }
        let argument = writer.finish()?;
        if f(argument).is_break() {
            return Ok(());
        }
    }
    while index < len && (command_line[index] == SPACE || command_line[index] == TAB) {
        index += 1;
    }

    // 其余参数：通用转义规则。
    while index < len {
        let mut writer = Utf16ArgWriter::new(scratch);
        let mut in_quotes = false;
        loop {
            if index >= len {
                break;
            }
            let unit = command_line[index];
            if !in_quotes && (unit == SPACE || unit == TAB) {
                break;
            }
            if unit == BACKSLASH {
                let mut backslashes = 0usize;
                while index < len && command_line[index] == BACKSLASH {
                    backslashes += 1;
                    index += 1;
                }
                if index < len && command_line[index] == QUOTE {
                    for _ in 0..backslashes / 2 {
                        writer.push_unit(BACKSLASH)?;
                    }
                    if backslashes % 2 == 1 {
                        writer.push_unit(QUOTE)?;
                        index += 1;
                    } else {
                        in_quotes = !in_quotes;
                        index += 1;
                    }
                } else {
                    for _ in 0..backslashes {
                        writer.push_unit(BACKSLASH)?;
                    }
                }
                continue;
            }
            if unit == QUOTE {
                if in_quotes && index + 1 < len && command_line[index + 1] == QUOTE {
                    writer.push_unit(QUOTE)?;
                    index += 2;
                } else {
                    in_quotes = !in_quotes;
                    index += 1;
                }
                continue;
            }
            writer.push_unit(unit)?;
            index += 1;
        }
        let argument = writer.finish()?;
        if f(argument).is_break() {
            return Ok(());
        }
        while index < len && (command_line[index] == SPACE || command_line[index] == TAB) {
            index += 1;
        }
    }
    Ok(())
}

/// 把 UTF-16 单元流式编码为 UTF-8 写入调用方缓冲，同时处理代理对。
#[cfg(any(windows, test))]
struct Utf16ArgWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    pending_high: Option<u16>,
}

#[cfg(any(windows, test))]
impl<'a> Utf16ArgWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            pending_high: None,
        }
    }

    fn push_char(&mut self, ch: char) -> io::Result<()> {
        let mut encoded = [0u8; 4];
        let bytes = ch.encode_utf8(&mut encoded).as_bytes();
        let end = self.len + bytes.len();
        if end > self.buf.len() {
            return Err(buffer_too_small());
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn push_unit(&mut self, unit: u16) -> io::Result<()> {
        if let Some(high) = self.pending_high.take() {
            if (0xDC00..=0xDFFF).contains(&unit) {
                let scalar =
                    0x1_0000 + (((u32::from(high) - 0xD800) << 10) | (u32::from(unit) - 0xDC00));
                let ch = char::from_u32(scalar).ok_or_else(invalid_data)?;
                return self.push_char(ch);
            }
            return Err(invalid_data());
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            self.pending_high = Some(unit);
            return Ok(());
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(invalid_data());
        }
        let ch = char::from_u32(u32::from(unit)).ok_or_else(invalid_data)?;
        self.push_char(ch)
    }

    fn finish(self) -> io::Result<&'a str> {
        if self.pending_high.is_some() {
            return Err(invalid_data());
        }
        core::str::from_utf8(&self.buf[..self.len]).map_err(|_| invalid_data())
    }
}

/// Linux / Android `/proc/self/cmdline` 增量解析器。
///
/// 语义与旧的整块解析一致：NUL 终止当前参数（允许空参数），EOF 时只交付非空的
/// 未终止尾部；因此输入末尾的单个 NUL 不会产生额外空参数。
#[cfg(any(target_os = "linux", target_os = "android"))]
struct ProcCmdlineParser<'a, 'b, F: FnMut(&str) -> ControlFlow<()>> {
    scratch: &'a mut [u8],
    len: usize,
    f: &'b mut F,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a, 'b, F: FnMut(&str) -> ControlFlow<()>> ProcCmdlineParser<'a, 'b, F> {
    fn new(scratch: &'a mut [u8], f: &'b mut F) -> Self {
        Self { scratch, len: 0, f }
    }

    fn push(&mut self, byte: u8) -> io::Result<ControlFlow<()>> {
        if byte == 0 {
            let argument =
                core::str::from_utf8(&self.scratch[..self.len]).map_err(|_| invalid_data())?;
            self.len = 0;
            return Ok((self.f)(argument));
        }
        if self.len == self.scratch.len() {
            return Err(buffer_too_small());
        }
        self.scratch[self.len] = byte;
        self.len += 1;
        Ok(ControlFlow::Continue(()))
    }

    fn finish(self) -> io::Result<()> {
        if self.len > 0 {
            let argument =
                core::str::from_utf8(&self.scratch[..self.len]).map_err(|_| invalid_data())?;
            let _ = (self.f)(argument);
        }
        Ok(())
    }
}

#[cfg(unix)]
mod imp {
    use super::{buffer_too_small, invalid_data, invalid_input, io};
    use crate::os::unix::env as raw_env;
    use core::ffi::CStr;
    use core::ops::ControlFlow;

    #[cfg(feature = "alloc")]
    use alloc::ffi::CString;

    pub(super) fn for_each_var(mut f: impl FnMut(&str, &str) -> ControlFlow<()>) -> io::Result<()> {
        let Some(entries) = raw_env::vars() else {
            return Err(io::Error::new(io::ErrorKind::Unsupported));
        };
        for entry in entries {
            let bytes = entry.to_bytes();
            // 与 std / glibc 的策略一致：名称不能为空，但允许以 '=' 开头，
            // 因此从第 2 个字节开始找分隔符；没有后续 '=' 的条目视为畸形并跳过。
            let Some(separator) = bytes
                .get(1..)
                .and_then(|rest| rest.iter().position(|&byte| byte == b'='))
                .map(|position| position + 1)
            else {
                continue;
            };
            let name = core::str::from_utf8(&bytes[..separator]).map_err(|_| invalid_data())?;
            let value =
                core::str::from_utf8(&bytes[separator + 1..]).map_err(|_| invalid_data())?;
            if f(name, value).is_break() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn for_each_var_with_scratch(
        _scratch: &mut [u8],
        f: &mut impl FnMut(&str, &str) -> ControlFlow<()>,
    ) -> io::Result<()> {
        for_each_var(f)
    }

    pub(super) fn with_var<R>(name: &str, f: impl FnOnce(&str) -> R) -> io::Result<Option<R>> {
        match raw_env::var(name) {
            Some(Some(value)) => {
                let text = core::str::from_utf8(value.to_bytes()).map_err(|_| invalid_data())?;
                Ok(Some(f(text)))
            }
            Some(None) => Ok(None),
            None => Err(io::Error::new(io::ErrorKind::Unsupported)),
        }
    }

    pub(super) fn with_var_with_scratch<R>(
        name: &str,
        _scratch: &mut [u8],
        f: impl FnOnce(&str) -> R,
    ) -> io::Result<Option<R>> {
        with_var(name, f)
    }

    pub(super) fn var_into<'a>(name: &str, buf: &'a mut [u8]) -> io::Result<Option<&'a str>> {
        match raw_env::var(name) {
            Some(Some(value)) => {
                let bytes = value.to_bytes();
                // 先校验 Unicode 再检查容量，确保非法数据优先返回 InvalidData。
                core::str::from_utf8(bytes).map_err(|_| invalid_data())?;
                if bytes.len() > buf.len() {
                    return Err(buffer_too_small());
                }
                buf[..bytes.len()].copy_from_slice(bytes);
                let text = core::str::from_utf8(&buf[..bytes.len()]).map_err(|_| invalid_data())?;
                Ok(Some(text))
            }
            Some(None) => Ok(None),
            None => Err(io::Error::new(io::ErrorKind::Unsupported)),
        }
    }

    pub(super) fn for_each_arg(mut f: impl FnMut(&str) -> ControlFlow<()>) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut scratch = [0u8; 4096];
            linux_args_with_scratch(&mut scratch, &mut f)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = &mut f;
            macos_args(&mut f)
        }
    }

    pub(super) fn for_each_arg_with_scratch(
        scratch: &mut [u8],
        mut f: impl FnMut(&str) -> ControlFlow<()>,
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            linux_args_with_scratch(scratch, &mut f)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (scratch, &mut f);
            macos_args(&mut f)
        }
    }

    #[cfg(target_os = "macos")]
    fn macos_args(f: &mut impl FnMut(&str) -> ControlFlow<()>) -> io::Result<()> {
        let Some(arguments) = raw_env::args() else {
            return Err(io::Error::new(io::ErrorKind::Unsupported));
        };
        for argument in arguments {
            let text = core::str::from_utf8(argument.to_bytes()).map_err(|_| invalid_data())?;
            if f(text).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// 读取 `/proc/self/cmdline` 并流式解析为参数。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn linux_args_with_scratch(
        scratch: &mut [u8],
        f: &mut impl FnMut(&str) -> ControlFlow<()>,
    ) -> io::Result<()> {
        use crate::os::unix::{abi::AT_FDCWD, fd, fs as unix_fs};
        use crate::syscall::flags;

        let fd = unix_fs::openat(
            AT_FDCWD,
            c"/proc/self/cmdline",
            flags::O_RDONLY | flags::O_CLOEXEC,
            0,
        )
        .map_err(io::Error::from)?;
        let mut parser = super::ProcCmdlineParser::new(scratch, f);
        let result = (|| -> io::Result<()> {
            let mut buffer = [0u8; 4096];
            loop {
                match fd::read(fd, &mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        for &byte in &buffer[..read] {
                            if parser.push(byte)?.is_break() {
                                return Ok(());
                            }
                        }
                    }
                    Err(error) => {
                        let error = io::Error::from(error);
                        if error.kind() == io::ErrorKind::Interrupted {
                            // 被信号打断：重试读取。
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            parser.finish()
        })();
        let _ = fd::close(fd);
        result
    }

    fn encode_cstr<'a, const N: usize>(text: &str, buf: &'a mut [u8; N]) -> io::Result<&'a CStr> {
        if text.len() >= N {
            return Err(buffer_too_small());
        }
        buf[..text.len()].copy_from_slice(text.as_bytes());
        buf[text.len()] = 0;
        CStr::from_bytes_with_nul(&buf[..=text.len()]).map_err(|_| invalid_input())
    }

    pub(super) unsafe fn set_var_bounded<const N: usize>(
        name: &str,
        value: &str,
    ) -> io::Result<()> {
        let mut name_buf = [0u8; N];
        let mut value_buf = [0u8; N];
        let name = encode_cstr(name, &mut name_buf)?;
        let value = encode_cstr(value, &mut value_buf)?;
        // SAFETY: 调用方通过 `env::set_var_bounded` 的 `# Safety` 契约保证没有
        // 并发环境访问；`name` 与 `value` 均为有效 NUL 结尾 C 字符串。
        unsafe { raw_env::setenv(name, value, true) }.map_err(io::Error::from)
    }

    pub(super) unsafe fn remove_var_bounded<const N: usize>(name: &str) -> io::Result<()> {
        let mut name_buf = [0u8; N];
        let name = encode_cstr(name, &mut name_buf)?;
        // SAFETY: 调用方通过 `env::remove_var_bounded` 的 `# Safety` 契约保证没有
        // 并发环境访问；`name` 为有效 NUL 结尾 C 字符串。
        unsafe { raw_env::unsetenv(name) }.map_err(io::Error::from)
    }

    #[cfg(feature = "alloc")]
    pub(super) unsafe fn set_var_alloc(name: &str, value: &str) -> io::Result<()> {
        let name = CString::new(name).map_err(|_| invalid_input())?;
        let value = CString::new(value).map_err(|_| invalid_input())?;
        // SAFETY: 调用方通过 `env::set_var` 的 `# Safety` 契约保证没有并发环境访问。
        unsafe { raw_env::setenv(&name, &value, true) }.map_err(io::Error::from)
    }

    #[cfg(feature = "alloc")]
    pub(super) unsafe fn remove_var_alloc(name: &str) -> io::Result<()> {
        let name = CString::new(name).map_err(|_| invalid_input())?;
        // SAFETY: 调用方通过 `env::remove_var` 的 `# Safety` 契约保证没有并发环境访问。
        unsafe { raw_env::unsetenv(&name) }.map_err(io::Error::from)
    }
}

#[cfg(windows)]
mod imp {
    use super::{buffer_too_small, for_each_windows_cmdline_arg, invalid_data, io};
    use crate::os::win::env::{self as raw_env, EnvBlock};
    use crate::os::win::path::WideStr;
    use core::ops::ControlFlow;

    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

    fn decode_utf16_into<'a>(units: &[u16], buf: &'a mut [u8]) -> io::Result<&'a str> {
        let mut len = 0usize;
        for decoded in char::decode_utf16(units.iter().copied()) {
            let ch = decoded.map_err(|_| invalid_data())?;
            let mut encoded = [0u8; 4];
            let bytes = ch.encode_utf8(&mut encoded).as_bytes();
            let end = len + bytes.len();
            if end > buf.len() {
                return Err(buffer_too_small());
            }
            buf[len..end].copy_from_slice(bytes);
            len = end;
        }
        core::str::from_utf8(&buf[..len]).map_err(|_| invalid_data())
    }

    fn split_entry(entry: &[u16]) -> Option<(&[u16], &[u16])> {
        let rest = entry.get(1..)?;
        let offset = rest.iter().position(|&unit| unit == u16::from(b'='))? + 1;
        Some((&entry[..offset], &entry[offset + 1..]))
    }

    fn char_eq_ignore_case(a: char, b: char) -> bool {
        if a == b {
            return true;
        }
        if a.is_ascii() && b.is_ascii() {
            return a.eq_ignore_ascii_case(&b);
        }
        a.to_lowercase().eq(b.to_lowercase())
    }

    fn entry_name_matches(entry_name: &[u16], name: &str) -> bool {
        let mut entry = char::decode_utf16(entry_name.iter().copied());
        let mut query = name.chars();
        loop {
            match (entry.next(), query.next()) {
                (None, None) => break true,
                (Some(Ok(a)), Some(b)) if char_eq_ignore_case(a, b) => {}
                _ => break false,
            }
        }
    }

    pub(super) fn for_each_var(mut f: impl FnMut(&str, &str) -> ControlFlow<()>) -> io::Result<()> {
        let mut scratch = [0u8; 8192];
        for_each_var_with_scratch(&mut scratch, &mut f)
    }

    pub(super) fn for_each_var_with_scratch(
        scratch: &mut [u8],
        f: &mut impl FnMut(&str, &str) -> ControlFlow<()>,
    ) -> io::Result<()> {
        let block = EnvBlock::new().map_err(io::Error::from)?;
        let (name_buf, value_buf) = scratch.split_at_mut(scratch.len() / 2);
        for entry in block.entries() {
            let Some((name_units, value_units)) = split_entry(entry) else {
                continue;
            };
            let name = decode_utf16_into(name_units, name_buf)?;
            let value = decode_utf16_into(value_units, value_buf)?;
            if f(name, value).is_break() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn with_var<R>(name: &str, f: impl FnOnce(&str) -> R) -> io::Result<Option<R>> {
        let mut scratch = [0u8; 4096];
        with_var_with_scratch(name, &mut scratch, f)
    }

    pub(super) fn with_var_with_scratch<R>(
        name: &str,
        scratch: &mut [u8],
        f: impl FnOnce(&str) -> R,
    ) -> io::Result<Option<R>> {
        let block = EnvBlock::new().map_err(io::Error::from)?;
        for entry in block.entries() {
            let Some((entry_name, value_units)) = split_entry(entry) else {
                continue;
            };
            if entry_name_matches(entry_name, name) {
                let value = decode_utf16_into(value_units, scratch)?;
                return Ok(Some(f(value)));
            }
        }
        Ok(None)
    }

    pub(super) fn var_into<'a>(name: &str, buf: &'a mut [u8]) -> io::Result<Option<&'a str>> {
        let block = EnvBlock::new().map_err(io::Error::from)?;
        for entry in block.entries() {
            let Some((entry_name, value_units)) = split_entry(entry) else {
                continue;
            };
            if entry_name_matches(entry_name, name) {
                let value = decode_utf16_into(value_units, buf)?;
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    pub(super) fn for_each_arg(mut f: impl FnMut(&str) -> ControlFlow<()>) -> io::Result<()> {
        let command_line = raw_env::command_line().map_err(io::Error::from)?;
        let mut scratch = [0u8; 4096];
        for_each_windows_cmdline_arg(command_line.as_path_slice(), &mut scratch, &mut f)
    }

    pub(super) fn for_each_arg_with_scratch(
        scratch: &mut [u8],
        f: &mut impl FnMut(&str) -> ControlFlow<()>,
    ) -> io::Result<()> {
        let command_line = raw_env::command_line().map_err(io::Error::from)?;
        for_each_windows_cmdline_arg(command_line.as_path_slice(), scratch, f)
    }

    pub(super) unsafe fn set_var_bounded<const N: usize>(
        name: &str,
        value: &str,
    ) -> io::Result<()> {
        let mut name_buf = [0u16; N];
        let mut value_buf = [0u16; N];
        let name = WideStr::from_utf8(name, &mut name_buf).ok_or_else(buffer_too_small)?;
        let value = WideStr::from_utf8(value, &mut value_buf).ok_or_else(buffer_too_small)?;
        raw_env::set_var(name, Some(value)).map_err(io::Error::from)
    }

    pub(super) unsafe fn remove_var_bounded<const N: usize>(name: &str) -> io::Result<()> {
        let mut name_buf = [0u16; N];
        let name = WideStr::from_utf8(name, &mut name_buf).ok_or_else(buffer_too_small)?;
        raw_env::remove_var(name).map_err(io::Error::from)
    }

    #[cfg(feature = "alloc")]
    fn encode_nul(text: &str) -> Vec<u16> {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.push(0);
        units
    }

    #[cfg(feature = "alloc")]
    fn as_wide(units: &[u16]) -> io::Result<&WideStr> {
        WideStr::from_slice_with_nul(units).ok_or_else(super::invalid_input)
    }

    #[cfg(feature = "alloc")]
    pub(super) unsafe fn set_var_alloc(name: &str, value: &str) -> io::Result<()> {
        let name_units = encode_nul(name);
        let value_units = encode_nul(value);
        let name = as_wide(&name_units)?;
        let value = as_wide(&value_units)?;
        raw_env::set_var(name, Some(value)).map_err(io::Error::from)
    }

    #[cfg(feature = "alloc")]
    pub(super) unsafe fn remove_var_alloc(name: &str) -> io::Result<()> {
        let name_units = encode_nul(name);
        let name = as_wide(&name_units)?;
        raw_env::remove_var(name).map_err(io::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use super::for_each_windows_cmdline_arg;
    use core::ops::ControlFlow;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    use super::ProcCmdlineParser;

    /// 不分配内存地把测试输入编码为 UTF-16 并逐个回调比对。
    fn check_windows(text: &str, expected: &[&str]) {
        let mut units = [0u16; 256];
        let mut len = 0usize;
        for unit in text.encode_utf16() {
            units[len] = unit;
            len += 1;
        }
        let mut scratch = [0u8; 4096];
        let mut index = 0usize;
        let result = for_each_windows_cmdline_arg(&units[..len], &mut scratch, &mut |arg| {
            assert_eq!(expected.get(index).copied(), Some(arg), "{text:?}");
            index += 1;
            ControlFlow::Continue(())
        });
        result.unwrap();
        assert_eq!(index, expected.len(), "{text:?}");
    }

    #[test]
    fn parses_plain_arguments() {
        check_windows("prog a b", &["prog", "a", "b"]);
        check_windows("prog    a\tb", &["prog", "a", "b"]);
        check_windows(" test", &["", "test"]);
        check_windows("test  test2 ", &["test", "test2"]);
    }

    #[test]
    fn parses_quoted_and_empty_arguments() {
        check_windows(r#"prog "a b" c"#, &["prog", "a b", "c"]);
        check_windows(r#"prog "a ""quoted"" b""#, &["prog", "a \"quoted\" b"]);
        check_windows(r#"prog "" """#, &["prog", "", ""]);
        check_windows(r#"prog a"b"" c d"#, &["prog", "ab\" c d"]);
    }

    #[test]
    fn parses_first_argument_with_special_rules() {
        // argv[0]：引号只做开关，反斜杠不参与转义。
        check_windows(
            r#""C:\Program Files\app.exe" arg"#,
            &[r"C:\Program Files\app.exe", "arg"],
        );
        check_windows(r#""a\"b" c"#, &[r"a\b c"]);
        check_windows(r#"E"X"E test"#, &["EXE", "test"]);
        check_windows(r#""EXE \"for\" check"#, &[r"EXE \for\ check"]);
    }

    #[test]
    fn parses_official_backslash_examples() {
        check_windows(r#"EXE "abc" d e"#, &["EXE", "abc", "d", "e"]);
        check_windows(r#"EXE a\\\b d"e f"g h"#, &["EXE", r"a\\\b", "de fg", "h"]);
        check_windows(r#"EXE a\\\"b c d"#, &["EXE", r#"a\"b"#, "c", "d"]);
        check_windows(r#"EXE a\\\\"b c" d e"#, &["EXE", r"a\\b c", "d", "e"]);
        check_windows(r#"EXE "Call Me Ishmael\\""#, &["EXE", r"Call Me Ishmael\"]);
        check_windows(r#"EXE "CallMe\\\"Ishmael""#, &["EXE", r#"CallMe\"Ishmael"#]);
        check_windows(r#"EXE "C:\TEST A\\""#, &["EXE", r"C:\TEST A\"]);
    }

    #[test]
    fn empty_command_line_is_empty() {
        check_windows("", &[]);
        // 纯空白与 C 运行时一致：空程序名 + 无其余参数。
        check_windows(" ", &[""]);
    }

    #[test]
    fn early_break_stops_command_line_iteration() {
        let units: [u16; 4] = [b'a' as u16, b' ' as u16, b'b' as u16, b' ' as u16];
        let mut scratch = [0u8; 16];
        let mut seen = 0usize;
        let result = for_each_windows_cmdline_arg(&units, &mut scratch, &mut |_| {
            seen += 1;
            ControlFlow::Break(())
        });
        result.unwrap();
        assert_eq!(seen, 1);
    }

    #[test]
    fn windows_buffer_too_small_is_reported() {
        let units: [u16; 5] = [
            b'a' as u16,
            b'b' as u16,
            b'c' as u16,
            b'd' as u16,
            b'e' as u16,
        ];
        let mut scratch = [0u8; 2];
        let result =
            for_each_windows_cmdline_arg(&units, &mut scratch, &mut |_| ControlFlow::Continue(()));
        assert_eq!(
            result.unwrap_err().kind(),
            crate::io::ErrorKind::ArgumentListTooLong
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn check_proc_cmdline(data: &[u8], expected: &[&str]) {
        let mut scratch = [0u8; 64];
        let mut index = 0usize;
        let mut f = |arg: &str| {
            assert_eq!(expected.get(index).copied(), Some(arg), "{data:?}");
            index += 1;
            ControlFlow::Continue(())
        };
        let mut parser = ProcCmdlineParser::new(&mut scratch, &mut f);
        let mut stopped = false;
        for &byte in data {
            if parser.push(byte).unwrap().is_break() {
                stopped = true;
                break;
            }
        }
        if !stopped {
            parser.finish().unwrap();
        }
        assert_eq!(index, expected.len(), "{data:?}");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_proc_cmdline_preserving_empty_arguments() {
        check_proc_cmdline(b"prog\0\0arg2\0", &["prog", "", "arg2"]);
        check_proc_cmdline(b"prog\0", &["prog"]);
        check_proc_cmdline(b"prog\0\0", &["prog", ""]);
        check_proc_cmdline(b"\0\0", &["", ""]);
        check_proc_cmdline(b"\0", &[""]);
        check_proc_cmdline(b"", &[]);
        check_proc_cmdline(b"prog", &["prog"]);

        let mut scratch = [0u8; 64];
        let mut f = |_arg: &str| ControlFlow::Continue(());
        let mut parser = ProcCmdlineParser::new(&mut scratch, &mut f);
        let mut error = None;
        for &byte in b"prog\0\xff\0" {
            if let Err(err) = parser.push(byte) {
                error = Some(err);
                break;
            }
        }
        assert_eq!(error.unwrap().kind(), crate::io::ErrorKind::InvalidData);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn proc_cmdline_early_break_and_small_scratch() {
        let mut scratch = [0u8; 4];
        let mut seen = 0usize;
        let mut f = |_arg: &str| {
            seen += 1;
            ControlFlow::Break(())
        };
        let mut parser = ProcCmdlineParser::new(&mut scratch, &mut f);
        for byte in b"abc\0def\0" {
            if parser.push(*byte).unwrap().is_break() {
                break;
            }
        }
        assert_eq!(seen, 1);

        let mut scratch = [0u8; 2];
        let mut f = |_arg: &str| ControlFlow::Continue(());
        let mut parser = ProcCmdlineParser::new(&mut scratch, &mut f);
        assert!(parser.push(b'a').unwrap().is_continue());
        assert!(parser.push(b'b').unwrap().is_continue());
        assert_eq!(
            parser.push(b'c').unwrap_err().kind(),
            crate::io::ErrorKind::ArgumentListTooLong
        );
    }
}
