// SPDX-License-Identifier: MPL-2.0

//! macOS 的 open、mmap、socket、seek、ptrace 常量。

#![allow(missing_docs)] // 常量表：语义由系统 man 页统一说明

pub const O_RDONLY: usize = 0x0000;
pub const O_WRONLY: usize = 0x0001;
pub const O_RDWR: usize = 0x0002;
pub const O_NONBLOCK: usize = 0x0004;
pub const O_APPEND: usize = 0x0008;
pub const O_CREAT: usize = 0x0200;
pub const O_TRUNC: usize = 0x0400;
pub const O_CLOEXEC: usize = 0x1000000;
pub const AT_FDCWD: isize = -2;

pub const PROT_NONE: usize = 0;
pub const PROT_READ: usize = 1;
pub const PROT_WRITE: usize = 2;
pub const PROT_EXEC: usize = 4;

pub const MAP_SHARED: usize = 1;
pub const MAP_PRIVATE: usize = 2;
pub const MAP_ANONYMOUS: usize = 0x1000;

pub const SEEK_SET: usize = 0;
pub const SEEK_CUR: usize = 1;
pub const SEEK_END: usize = 2;

pub const AF_UNIX: usize = 1;
pub const AF_INET: usize = 2;
pub const AF_INET6: usize = 30;
pub const SOCK_STREAM: usize = 1;
pub const SOCK_DGRAM: usize = 2;

pub const SOL_SOCKET: usize = 0xffff;
pub const SO_REUSEADDR: usize = 0x0004;
pub const SO_KEEPALIVE: usize = 0x0008;

pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_CLEAR: u16 = 0x0020;
pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;

/// macOS 的 `SIGCHLD` 编号（保留给需要显式构造 `clone`/`wait` 参数的调用方）。
pub const SIGCHLD: usize = 20;

/// macOS 的 `ptrace` 请求号。
pub mod ptrace_req {
    #![allow(missing_docs)] // 请求号表：语义由系统 man 页统一说明

    pub const PT_TRACE_ME: usize = 0;
    pub const PT_READ_I: usize = 1;
    pub const PT_READ_D: usize = 2;
    pub const PT_READ_U: usize = 3;
    pub const PT_WRITE_I: usize = 4;
    pub const PT_WRITE_D: usize = 5;
    pub const PT_WRITE_U: usize = 6;
    pub const PT_CONTINUE: usize = 7;
    pub const PT_KILL: usize = 8;
    pub const PT_STEP: usize = 9;
    pub const PT_ATTACH: usize = 10; // 已弃用，优先使用 PT_ATTACHEXC
    pub const PT_DETACH: usize = 11;
    pub const PT_SIGEXC: usize = 12;
    pub const PT_THUPDATE: usize = 13;
    pub const PT_ATTACHEXC: usize = 14;
    pub const PT_FORCEQUOTA: usize = 30;
    pub const PT_DENY_ATTACH: usize = 31;
    pub const PT_FIRSTMACH: usize = 32;
}
pub const O_EXCL: usize = 0x800;
pub const O_NOFOLLOW: usize = 0x100;
pub const O_DIRECTORY: usize = 0x100000;

pub const AT_SYMLINK_NOFOLLOW: usize = 0x0020;
pub const AT_REMOVEDIR: usize = 0x0080;

pub const F_DUPFD: usize = 0;
pub const F_GETFD: usize = 1;
pub const F_SETFD: usize = 2;
pub const F_GETFL: usize = 3;
pub const F_SETFL: usize = 4;
pub const F_DUPFD_CLOEXEC: usize = 67;
pub const FD_CLOEXEC: usize = 1;

pub const SHUT_RD: usize = 0;
pub const SHUT_WR: usize = 1;
pub const SHUT_RDWR: usize = 2;

pub const F_OK: usize = 0;
pub const X_OK: usize = 1;
pub const W_OK: usize = 2;
pub const R_OK: usize = 4;
pub const AT_EACCESS: usize = 0x0010;

pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;
pub const POLLNVAL: i16 = 0x020;

pub const MADV_DONTNEED: usize = 4;
pub const MADV_FREE: usize = 5;
pub const MADV_FREE_REUSABLE: usize = 7;
pub const MADV_FREE_REUSE: usize = 8;

pub const MS_ASYNC: usize = 0x0001;
pub const MS_INVALIDATE: usize = 0x0002;
pub const MS_SYNC: usize = 0x0010;
