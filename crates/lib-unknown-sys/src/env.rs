// SPDX-License-Identifier: MPL-2.0

//! 环境变量与命令行参数（拥有型 `String` 接口）。
//!
//! - [`args`]：命令行参数；
//! - [`vars`]：全部环境变量；
//! - [`var`]：按名称查找环境变量。
//!
//! Unix 通过 `environ`（macOS 另有 `_NSGetArgv`）读取；Windows 通过
//! `GetEnvironmentStringsW` / `GetEnvironmentVariableW` / `GetCommandLineW`
//! 读取，全部经 [`crate::resolve`] 零导入解析。
//!
//! # Feature flags
//!
//! 需要启用 `"env"` 特性（自动包含 `"alloc"` 与 `"io"`）。
//!
//! # Examples
//!
//! ```rust,no_run
//! use lib_unknown_sys::env;
//!
//! let _program = env::args().unwrap();
//! let _path = env::var("PATH").unwrap();
//! let _all = env::vars().unwrap();
//! ```

use crate::io;
use alloc::string::String;
use alloc::vec::Vec;

/// 返回命令行参数（第一个元素通常为程序路径）。
///
/// # Errors
///
/// - 平台无法读取命令行或参数不是合法 Unicode 时返回 [`io::Error`]。
pub fn args() -> io::Result<Vec<String>> {
    imp::args()
}

/// 返回全部环境变量 `(名称, 值)`。
///
/// # Errors
///
/// - 平台无法读取环境块或内容不是合法 Unicode 时返回 [`io::Error`]。
pub fn vars() -> io::Result<Vec<(String, String)>> {
    imp::vars()
}

/// 按名称查找环境变量；不存在时返回 `Ok(None)`。
///
/// # Errors
///
/// - 名称包含 NUL 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]。
pub fn var(name: &str) -> io::Result<Option<String>> {
    imp::var(name)
}

/// 把非 UTF-8 内容转换为统一的无效数据错误。
fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData)
}

/// Windows 命令行解析（与 `CommandLineToArgvW` 的常规规则一致）。
///
/// 空白分隔参数；`"` 分组；反斜杠按「2n 个 → n 个反斜杠」「2n+1 个 + `"` →
/// n 个反斜杠 + 字面量 `"`」处理；引号内连续两个 `""` 表示一个字面量 `"`。
/// 程序名（argv[0]）的极端引号规则未单独处理。
#[cfg(any(windows, test))]
fn parse_windows_command_line(command_line: &[u16]) -> io::Result<Vec<String>> {
    const SPACE: u16 = 0x20;
    const TAB: u16 = 0x09;
    const QUOTE: u16 = 0x22;
    const BACKSLASH: u16 = 0x5c;

    let mut args = Vec::new();
    let mut index = 0usize;
    let len = command_line.len();
    while index < len && (command_line[index] == SPACE || command_line[index] == TAB) {
        index += 1;
    }
    while index < len {
        let mut current = Vec::new();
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
                    current.extend(core::iter::repeat_n(BACKSLASH, backslashes / 2));
                    if backslashes % 2 == 1 {
                        current.push(QUOTE);
                        index += 1;
                    } else {
                        in_quotes = !in_quotes;
                        index += 1;
                    }
                } else {
                    current.extend(core::iter::repeat_n(BACKSLASH, backslashes));
                }
                continue;
            }
            if unit == QUOTE {
                if in_quotes && index + 1 < len && command_line[index + 1] == QUOTE {
                    current.push(QUOTE);
                    index += 2;
                } else {
                    in_quotes = !in_quotes;
                    index += 1;
                }
                continue;
            }
            current.push(unit);
            index += 1;
        }
        args.push(String::from_utf16(&current).map_err(|_| invalid_data())?);
        while index < len && (command_line[index] == SPACE || command_line[index] == TAB) {
            index += 1;
        }
    }
    Ok(args)
}

#[cfg(unix)]
mod imp {
    use super::{String, Vec, invalid_data, io};
    use crate::os::unix::env as raw_env;
    use core::ffi::CStr;

    pub(super) fn var(name: &str) -> io::Result<Option<String>> {
        if name.is_empty() {
            return Ok(None);
        }
        if name.as_bytes().contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput));
        }
        raw_env::var(name).map(cstr_to_string).transpose()
    }

    pub(super) fn vars() -> io::Result<Vec<(String, String)>> {
        let mut vars = Vec::new();
        for entry in raw_env::vars() {
            let bytes = entry.to_bytes();
            let Some(separator) = bytes.iter().position(|&byte| byte == b'=') else {
                continue;
            };
            if separator == 0 {
                continue;
            }
            let name = core::str::from_utf8(&bytes[..separator]).map_err(|_| invalid_data())?;
            let value =
                core::str::from_utf8(&bytes[separator + 1..]).map_err(|_| invalid_data())?;
            vars.push((String::from(name), String::from(value)));
        }
        Ok(vars)
    }

    pub(super) fn args() -> io::Result<Vec<String>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            linux_args()
        }
        #[cfg(target_os = "macos")]
        {
            let Some(arguments) = raw_env::args() else {
                return Err(io::Error::new(io::ErrorKind::Unsupported));
            };
            arguments.into_iter().map(cstr_to_string).collect()
        }
    }

    fn cstr_to_string(value: &CStr) -> io::Result<String> {
        core::str::from_utf8(value.to_bytes())
            .map(String::from)
            .map_err(|_| invalid_data())
    }

    /// 读取 `/proc/self/cmdline` 并以 NUL 分隔。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn linux_args() -> io::Result<Vec<String>> {
        use crate::os::unix::{abi::AT_FDCWD, fd, fs as unix_fs};
        use crate::syscall::flags;

        let fd = unix_fs::openat(
            AT_FDCWD,
            c"/proc/self/cmdline",
            flags::O_RDONLY | flags::O_CLOEXEC,
            0,
        )
        .map_err(io::Error::from)?;
        let mut data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match fd::read(fd, &mut buffer) {
                Ok(0) => break,
                Ok(read) => data.extend_from_slice(&buffer[..read]),
                Err(err) => {
                    let _ = fd::close(fd);
                    return Err(io::Error::from(err));
                }
            }
        }
        let _ = fd::close(fd);

        data.split(|&byte| byte == 0)
            .filter(|chunk| !chunk.is_empty())
            .map(|chunk| {
                core::str::from_utf8(chunk)
                    .map(String::from)
                    .map_err(|_| invalid_data())
            })
            .collect()
    }
}

#[cfg(windows)]
mod imp {
    use super::{String, Vec, invalid_data, io, parse_windows_command_line};
    use crate::os::win::env as raw_env;

    pub(super) fn var(name: &str) -> io::Result<Option<String>> {
        if name.contains('\0') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput));
        }
        let mut name: Vec<u16> = name.encode_utf16().collect();
        name.push(0);
        raw_env::var(&name)
            .map_err(io::Error::from)?
            .map(|units| String::from_utf16(&units).map_err(|_| invalid_data()))
            .transpose()
    }

    pub(super) fn vars() -> io::Result<Vec<(String, String)>> {
        let entries = raw_env::vars().map_err(io::Error::from)?;
        let mut vars = Vec::new();
        for entry in entries {
            if entry.first() == Some(&(b'=' as u16)) {
                continue;
            }
            let Some(separator) = entry.iter().position(|&unit| unit == b'=' as u16) else {
                continue;
            };
            if separator == 0 {
                continue;
            }
            let name = String::from_utf16(&entry[..separator]).map_err(|_| invalid_data())?;
            let value = String::from_utf16(&entry[separator + 1..]).map_err(|_| invalid_data())?;
            vars.push((name, value));
        }
        Ok(vars)
    }

    pub(super) fn args() -> io::Result<Vec<String>> {
        let command_line = raw_env::command_line().map_err(io::Error::from)?;
        parse_windows_command_line(command_line.as_path_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_windows_command_line;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn parse(text: &str) -> Vec<String> {
        let units: Vec<u16> = text.encode_utf16().collect();
        parse_windows_command_line(&units).unwrap()
    }

    #[test]
    fn parses_plain_arguments() {
        assert_eq!(parse("prog a b"), ["prog", "a", "b"]);
        assert_eq!(parse("prog    a\tb"), ["prog", "a", "b"]);
    }

    #[test]
    fn parses_quoted_arguments() {
        assert_eq!(parse(r#"prog "a b" c"#), ["prog", "a b", "c"]);
        assert_eq!(
            parse(r#"prog "a ""quoted"" b""#),
            ["prog", "a \"quoted\" b"]
        );
    }

    #[test]
    fn parses_backslash_escapes() {
        assert_eq!(parse(r#"prog a\b"#), ["prog", "a\\b"]);
        assert_eq!(parse(r#"prog "a\\\"b""#), ["prog", "a\\\"b"]);
        assert_eq!(parse(r#"prog "a\\\\"b"#), ["prog", "a\\\\b"]);
    }
}
