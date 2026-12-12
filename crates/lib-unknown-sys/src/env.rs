// SPDX-License-Identifier: MPL-2.0

//! 环境变量与命令行参数（拥有型 `String` 接口）。
//!
//! - [`args`]：命令行参数；
//! - [`vars`]：全部环境变量；
//! - [`var`]：按名称查找环境变量。
//!
//! Unix 通过 `environ`（macOS 优先 `_NSGetEnviron`）读取，命令行参数在 macOS
//! 另有 `_NSGetArgv`；Windows 通过
//! `GetEnvironmentStringsW` / `GetEnvironmentVariableW` / `GetCommandLineW`
//! 读取，全部经 [`crate::resolve`] 零导入解析。
//!
//! # 并发注意
//!
//! Unix 的 `setenv` / `unsetenv` 不保证线程安全；在调用 [`vars`] / [`var`] 期间
//! 由其他线程修改环境变量属于数据竞争。Windows 的 `GetEnvironmentStringsW`
//! 返回的是快照，不受影响。调用方需自行保证 Unix 侧的并发安全。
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
/// Windows 环境块中形如 `=C:=C:\...` 的驱动器当前目录项也会以
/// `("=C:", "C:\...")` 形式返回，与 `std::env::vars` 一致。
///
/// # Errors
///
/// - 平台无法读取环境块（如无法解析 `environ`）或内容不是合法 Unicode 时
///   返回 [`io::Error`]。
pub fn vars() -> io::Result<Vec<(String, String)>> {
    imp::vars()
}

/// 按名称查找环境变量；不存在时返回 `Ok(None)`。
///
/// 空名称总是返回 `Ok(None)`。
///
/// # Errors
///
/// - 名称包含 NUL 时返回 [`io::ErrorKind::InvalidInput`]；
/// - 平台无法读取环境变量时返回 [`io::Error`]（Unix 上无法解析 `environ`
///   时为 [`io::ErrorKind::Unsupported`]）；
/// - 值不是合法 Unicode 时返回 [`io::ErrorKind::InvalidData`]。
pub fn var(name: &str) -> io::Result<Option<String>> {
    imp::var(name)
}

/// 把非 UTF-8 内容转换为统一的无效数据错误。
fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData)
}

/// Windows 命令行解析（与 `CommandLineToArgvW` / C 运行时的规则一致）。
///
/// 第一个参数（argv[0]，程序名）按特殊规则解析：引号只做开关、反斜杠不转义；
/// 其余参数按空白分隔，`"` 分组，反斜杠按「2n 个 → n 个反斜杠」
/// 「2n+1 个 + `"` → n 个反斜杠 + 字面量 `"`」处理，引号内连续两个 `""`
/// 表示一个字面量 `"`。
///
/// 空输入返回空 `Vec`（公开的 [`args`] 使用 `GetCommandLineW`，该字符串在真实
/// Windows 进程中不会为空）。
#[cfg(any(windows, test))]
fn parse_windows_command_line(command_line: &[u16]) -> io::Result<Vec<String>> {
    const SPACE: u16 = 0x20;
    const TAB: u16 = 0x09;
    const QUOTE: u16 = 0x22;
    const BACKSLASH: u16 = 0x5c;

    let mut args = Vec::new();
    let mut index = 0usize;
    let len = command_line.len();
    if len == 0 {
        return Ok(args);
    }

    // argv[0]：引号只切换状态，反斜杠与连续引号都不做转义。
    let mut current = Vec::new();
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
        current.push(unit);
        index += 1;
    }
    args.push(String::from_utf16(&current).map_err(|_| invalid_data())?);
    while index < len && (command_line[index] == SPACE || command_line[index] == TAB) {
        index += 1;
    }

    // 其余参数：通用转义规则。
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

/// 把 `/proc/self/cmdline` 的字节内容按 NUL 分隔为参数。
///
/// 只剥离最后一个结尾 NUL，保留中间的空参数（例如 `prog\0\0arg2\0`
/// 对应 `["prog", "", "arg2"]`）。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_proc_cmdline(data: &[u8]) -> io::Result<Vec<String>> {
    let trimmed = data.strip_suffix(&[0]).unwrap_or(data);
    if trimmed.is_empty() {
        return Ok(if data.is_empty() {
            Vec::new()
        } else {
            alloc::vec![String::new()]
        });
    }
    trimmed
        .split(|&byte| byte == 0)
        .map(|chunk| {
            core::str::from_utf8(chunk)
                .map(String::from)
                .map_err(|_| invalid_data())
        })
        .collect()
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
        match raw_env::var(name) {
            Some(Some(value)) => cstr_to_string(value).map(Some),
            Some(None) => Ok(None),
            None => Err(io::Error::new(io::ErrorKind::Unsupported)),
        }
    }

    pub(super) fn vars() -> io::Result<Vec<(String, String)>> {
        let Some(entries) = raw_env::vars() else {
            return Err(io::Error::new(io::ErrorKind::Unsupported));
        };
        let mut vars = Vec::new();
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
                    let err = io::Error::from(err);
                    if err.kind() == io::ErrorKind::Interrupted {
                        // 被信号打断：重试读取。
                        continue;
                    }
                    let _ = fd::close(fd);
                    return Err(err);
                }
            }
        }
        let _ = fd::close(fd);
        super::parse_proc_cmdline(&data)
    }
}

#[cfg(windows)]
mod imp {
    use super::{String, Vec, invalid_data, io, parse_windows_command_line};
    use crate::os::win::env as raw_env;

    pub(super) fn var(name: &str) -> io::Result<Option<String>> {
        if name.is_empty() {
            return Ok(None);
        }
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
            // 与 std / C 运行时一致：允许以 '=' 开头的隐藏驱动器当前目录项，
            // 名称与值由第二个 '=' 分隔（例如 `=C:=C:\...`）。
            let Some(separator) = entry
                .get(1..)
                .and_then(|rest| rest.iter().position(|&unit| unit == b'=' as u16))
                .map(|position| position + 1)
            else {
                continue;
            };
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use super::parse_proc_cmdline;
    use super::parse_windows_command_line;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn parse(text: &str) -> Vec<String> {
        let units: Vec<u16> = text.encode_utf16().collect();
        parse_windows_command_line(&units).unwrap()
    }

    fn check(text: &str, expected: &[&str]) {
        assert_eq!(parse(text), expected, "{text:?}");
    }

    #[test]
    fn parses_plain_arguments() {
        check("prog a b", &["prog", "a", "b"]);
        check("prog    a\tb", &["prog", "a", "b"]);
        check(" test", &["", "test"]);
        check("test  test2 ", &["test", "test2"]);
    }

    #[test]
    fn parses_quoted_and_empty_arguments() {
        check(r#"prog "a b" c"#, &["prog", "a b", "c"]);
        check(r#"prog "a ""quoted"" b""#, &["prog", "a \"quoted\" b"]);
        check(r#"prog "" """#, &["prog", "", ""]);
        check(r#"prog a"b"" c d"#, &["prog", "ab\" c d"]);
    }

    #[test]
    fn parses_first_argument_with_special_rules() {
        // argv[0]：引号只做开关，反斜杠不参与转义。
        check(
            r#""C:\Program Files\app.exe" arg"#,
            &[r"C:\Program Files\app.exe", "arg"],
        );
        check(r#""a\"b" c"#, &[r"a\b c"]);
        check(r#"E"X"E test"#, &["EXE", "test"]);
        check(r#""EXE \"for\" check"#, &[r"EXE \for\ check"]);
    }

    #[test]
    fn parses_official_backslash_examples() {
        check(r#"EXE "abc" d e"#, &["EXE", "abc", "d", "e"]);
        check(r#"EXE a\\\b d"e f"g h"#, &["EXE", r"a\\\b", "de fg", "h"]);
        check(r#"EXE a\\\"b c d"#, &["EXE", r#"a\"b"#, "c", "d"]);
        check(r#"EXE a\\\\"b c" d e"#, &["EXE", r"a\\b c", "d", "e"]);
        check(r#"EXE "Call Me Ishmael\\""#, &["EXE", r"Call Me Ishmael\"]);
        check(r#"EXE "CallMe\\\"Ishmael""#, &["EXE", r#"CallMe\"Ishmael"#]);
        check(r#"EXE "C:\TEST A\\""#, &["EXE", r"C:\TEST A\"]);
    }

    #[test]
    fn empty_command_line_is_empty() {
        assert!(parse_windows_command_line(&[]).unwrap().is_empty());
        // 纯空白与 C 运行时一致：空程序名 + 无其余参数。
        assert_eq!(parse_windows_command_line(&[0x20]).unwrap(), [""]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_proc_cmdline_preserving_empty_arguments() {
        assert_eq!(
            parse_proc_cmdline(b"prog\0\0arg2\0").unwrap(),
            ["prog", "", "arg2"]
        );
        assert_eq!(parse_proc_cmdline(b"prog\0").unwrap(), ["prog"]);
        assert_eq!(parse_proc_cmdline(b"prog\0\0").unwrap(), ["prog", ""]);
        assert_eq!(parse_proc_cmdline(b"\0\0").unwrap(), ["", ""]);
        assert_eq!(parse_proc_cmdline(b"\0").unwrap(), [""]);
        assert!(parse_proc_cmdline(b"").unwrap().is_empty());
        assert_eq!(
            parse_proc_cmdline(b"prog\0\xff\0").unwrap_err().kind(),
            crate::io::ErrorKind::InvalidData
        );
    }
}
