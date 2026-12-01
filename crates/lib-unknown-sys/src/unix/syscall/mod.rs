// SPDX-License-Identifier: MPL-2.0

//! Unix 裸调用的高层封装：统一错误（`SysResult` / [`ErrType`](lib_unknown_errors::ErrType)）
//! 与常用调用封装（`sys_*`）。
//!
//! 本模块在 crate 根 [`crate::syscall`] 的裸汇编接口之上补齐 errno 映射；调用号、
//! 标志位与 `ptrace` 请求号仍由 [`crate::syscall`] 提供，并在此重导出以保持
//! 向后兼容。
//!
//! 需要同时启用 `"sys-unix"` 与 `"sys-syscall"` 特性。

// 显式目标保证 stable rustdoc 也能解析；nightly 的 redundant_explicit_links 会将其视为冗余。
#![allow(rustdoc::redundant_explicit_links)]

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// Linux / Android / macOS 的 ABI 稳定系统调用号。
pub use crate::syscall::constants;
/// Linux / Android / macOS 的 open、mmap、socket、seek 标志位。
pub use crate::syscall::flags;
/// Linux / Android / macOS 的 `ptrace` 请求号。
pub use crate::syscall::ptrace_req;

/// 统一错误类型重导出，便于调用方处理 `sys_*` 返回的错误。
pub use lib_unknown_errors as errors;

use lib_unknown_errors::{ErrType, ensure};

/// 系统调用返回值语义的 `Result` 别名：负值 errno 已映射为 [`ErrType::SysCallRet`]。
pub type SysResult<T = usize> = lib_unknown_errors::Result<T>;

#[poly(inline = 0.9)]
pub(super) fn as_sys_result(ret: isize) -> SysResult {
    // Linux 标准 errno 范围：-4095..-1
    ensure!(!(-4095..0).contains(&ret), ErrType::SysCallRet(-ret));
    Ok(ret as usize)
}

mod fs;
mod mm;
mod net;
mod proc;

pub use fs::*;
pub use mm::*;
pub use net::*;
pub use proc::*;

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    #[test]
    fn macos_raw_syscalls_smoke() {
        // 同时覆盖 x86_64（OPEN）与 arm64（OPENAT + AT_FDCWD）的路径。
        assert!(sys_getpid() > 0);
        assert!(sys_gettid() > 0);

        let path = c"/dev/null";
        let fd = sys_open(path, flags::O_RDONLY, 0).unwrap();
        sys_close(fd).unwrap();
    }
}
