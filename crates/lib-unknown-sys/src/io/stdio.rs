// SPDX-License-Identifier: MPL-2.0

//! 标准流句柄与一次性输出函数。
//!
//! 句柄不做任何用户态缓冲；[`print`] / [`eprint`] 在内部使用 [`Write::write_all`]
//! 写完整个参数，因此会自动处理短写与中断重试。
//!
//! - Unix：直接基于 fd 0 / 1 / 2（[`crate::os::unix::fd`]）。
//! - Windows：每次操作经 [`crate::os::win::handle`] 取得标准句柄后调用
//!   `ReadFile` / `WriteFile`；控制台句柄上字节按控制台代码页解释。

use super::error::{Error, Result};
use super::read::Read;
use super::write::Write;
use crate::os::SysResult;

/// 把 `os` 层的调用结果转换为 `io` 层结果。
#[inline]
fn sys<T>(result: SysResult<T>) -> Result<T> {
    result.map_err(Error::from)
}

#[cfg(unix)]
mod imp {
    use super::{Result, sys};
    use crate::os::unix::abi::RawFd;
    use crate::os::unix::fd;

    const STDIN_FD: RawFd = 0;
    const STDOUT_FD: RawFd = 1;
    const STDERR_FD: RawFd = 2;

    pub(super) fn read_stdin(buf: &mut [u8]) -> Result<usize> {
        sys(fd::read(STDIN_FD, buf))
    }

    pub(super) fn write_stdout(buf: &[u8]) -> Result<usize> {
        sys(fd::write(STDOUT_FD, buf))
    }

    pub(super) fn write_stderr(buf: &[u8]) -> Result<usize> {
        sys(fd::write(STDERR_FD, buf))
    }
}

#[cfg(windows)]
mod imp {
    use super::{Result, sys};
    use crate::os::win::handle::{self, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

    pub(super) fn read_stdin(buf: &mut [u8]) -> Result<usize> {
        let handle = sys(handle::std_handle(STD_INPUT_HANDLE))?;
        sys(handle::read(handle, buf))
    }

    pub(super) fn write_stdout(buf: &[u8]) -> Result<usize> {
        let handle = sys(handle::std_handle(STD_OUTPUT_HANDLE))?;
        sys(handle::write(handle, buf))
    }

    pub(super) fn write_stderr(buf: &[u8]) -> Result<usize> {
        let handle = sys(handle::std_handle(STD_ERROR_HANDLE))?;
        sys(handle::write(handle, buf))
    }
}

/// 标准输入句柄，无缓冲。
#[derive(Debug, Clone, Copy)]
pub struct Stdin {
    _private: (),
}

/// 标准输出句柄，无缓冲。
#[derive(Debug, Clone, Copy)]
pub struct Stdout {
    _private: (),
}

/// 标准错误句柄，无缓冲。
#[derive(Debug, Clone, Copy)]
pub struct Stderr {
    _private: (),
}

/// 返回标准输入句柄（Unix 为 fd 0，Windows 为 `STD_INPUT_HANDLE`）。
#[must_use]
pub const fn stdin() -> Stdin {
    Stdin { _private: () }
}

/// 返回标准输出句柄（Unix 为 fd 1，Windows 为 `STD_OUTPUT_HANDLE`）。
#[must_use]
pub const fn stdout() -> Stdout {
    Stdout { _private: () }
}

/// 返回标准错误句柄（Unix 为 fd 2，Windows 为 `STD_ERROR_HANDLE`）。
#[must_use]
pub const fn stderr() -> Stderr {
    Stderr { _private: () }
}

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        imp::read_stdin(buf)
    }
}

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        imp::write_stdout(buf)
    }
}

impl Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        imp::write_stderr(buf)
    }
}

/// 把 `arg` 的全部字节写到标准输出。
///
/// `arg` 可以是任何实现 `AsRef<[u8]>` 的类型：`str` / `String`、`[u8]` /
/// `Vec<u8>` / `[u8; N]`、`Cow<[u8]>`、`Box<[u8]>` 以及它们的引用。
/// `CStr` / `CString` / `Cow<str>` 不实现 `AsRef<[u8]>`，请改传
/// `.to_bytes()` / `.as_bytes()`。
///
/// 写入失败（管道已关闭、进程没有标准输出句柄等）时错误被静默忽略；需要感知
/// 失败时请使用 [`stdout()`] 配合 [`Write::write_all`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::io::print;
///
/// print("hello\n");
/// print(b"hello\n");
/// print(&b"hello\n"[..]);
/// print(c"hello\n".to_bytes());
/// ```
pub fn print<S: AsRef<[u8]>>(arg: S) {
    let _ = stdout().write_all(arg.as_ref());
}

/// 把 `arg` 的全部字节写到标准错误。
///
/// 参数要求与 [`print`] 相同；写入失败时错误被静默忽略，需要感知失败时请使用
/// [`stderr()`] 配合 [`Write::write_all`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::io::eprint;
///
/// eprint("oops\n");
/// eprint(b"oops\n");
/// eprint(c"oops\n".to_bytes());
/// ```
pub fn eprint<S: AsRef<[u8]>>(arg: S) {
    let _ = stderr().write_all(arg.as_ref());
}

#[cfg(test)]
mod tests {
    use super::{eprint, print};

    #[test]
    fn print_and_eprint_accept_as_ref_bytes() {
        let array: [u8; 2] = *b"x\n";
        print("");
        print("text\n");
        print(b"text\n");
        print(&b"text\n"[..]);
        print(array);
        eprint("");
        eprint("text\n");
        eprint(b"text\n");
    }
}
