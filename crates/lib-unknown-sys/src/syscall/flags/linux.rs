// SPDX-License-Identifier: MPL-2.0

//! Linux / Android 的 open、mmap、socket、seek、ptrace 常量。

#![allow(missing_docs)] // 常量表：语义由系统 man 页统一说明

pub const O_RDONLY: usize = 0;
pub const O_WRONLY: usize = 1;
pub const O_RDWR: usize = 2;
pub const O_CREAT: usize = 0o100;
pub const O_TRUNC: usize = 0o1000;
pub const O_APPEND: usize = 0o2000;
pub const O_NONBLOCK: usize = 0o4000;
pub const O_DIRECTORY: usize = 0o200000;
pub const O_CLOEXEC: usize = 0o2000000;
pub const AT_FDCWD: isize = -100;

pub const PROT_NONE: usize = 0;
pub const PROT_READ: usize = 1;
pub const PROT_WRITE: usize = 2;
pub const PROT_EXEC: usize = 4;

pub const MAP_SHARED: usize = 0x01;
pub const MAP_PRIVATE: usize = 0x02;
pub const MAP_ANONYMOUS: usize = 0x20;

pub const SEEK_SET: usize = 0;
pub const SEEK_CUR: usize = 1;
pub const SEEK_END: usize = 2;

pub const CLOCK_REALTIME: usize = 0;
pub const CLOCK_MONOTONIC: usize = 1;

pub const EPOLL_CTL_ADD: usize = 1;
pub const EPOLL_CTL_DEL: usize = 2;
pub const EPOLL_CTL_MOD: usize = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLET: u32 = 1 << 31;

pub const AF_UNIX: usize = 1;
pub const AF_INET: usize = 2;
pub const AF_INET6: usize = 10;
pub const SOCK_STREAM: usize = 1;
pub const SOCK_DGRAM: usize = 2;

pub const SOL_SOCKET: usize = 1;
pub const SO_REUSEADDR: usize = 2;
pub const SO_KEEPALIVE: usize = 9;
pub const MSG_DONTWAIT: usize = 0x40;

/// `clone(2)`/`fork` 场景下的 `SIGCHLD` 信号编号（Linux 全架构为 17）。
pub const SIGCHLD: usize = 17;

/// Linux / Android 的 `ptrace` 请求号。
pub mod ptrace_req {
    #![allow(missing_docs)] // 请求号表：语义由系统 man 页统一说明

    pub const PTRACE_TRACEME: usize = 0;
    pub const PTRACE_PEEKTEXT: usize = 1;
    pub const PTRACE_PEEKDATA: usize = 2;
    pub const PTRACE_PEEKUSER: usize = 3;
    pub const PTRACE_POKETEXT: usize = 4;
    pub const PTRACE_POKEDATA: usize = 5;
    pub const PTRACE_POKEUSER: usize = 6;
    pub const PTRACE_CONT: usize = 7;
    pub const PTRACE_KILL: usize = 8;
    pub const PTRACE_SINGLESTEP: usize = 9;
    pub const PTRACE_GETREGS: usize = 12;
    pub const PTRACE_SETREGS: usize = 13;
    pub const PTRACE_ATTACH: usize = 16;
    pub const PTRACE_DETACH: usize = 17;
    pub const PTRACE_SYSCALL: usize = 24;
    pub const PTRACE_SETOPTIONS: usize = 0x4200;
    pub const PTRACE_GETEVENTMSG: usize = 0x4201;
    pub const PTRACE_GETSIGINFO: usize = 0x4202;
    pub const PTRACE_SETSIGINFO: usize = 0x4203;
    pub const PTRACE_INTERRUPT: usize = 0x4207;
    pub const PTRACE_O_TRACESYSGOOD: usize = 1;
    pub const PTRACE_O_TRACEFORK: usize = 1 << 1;
    pub const PTRACE_O_TRACECLONE: usize = 1 << 3;
    pub const PTRACE_O_TRACEEXEC: usize = 1 << 4;
    pub const PTRACE_O_TRACEEXIT: usize = 1 << 6;
}
pub const O_EXCL: usize = 0o200;
pub const O_NOFOLLOW: usize = 0o400000;

pub const AT_SYMLINK_NOFOLLOW: usize = 0x100;
pub const AT_REMOVEDIR: usize = 0x200;
pub const AT_EMPTY_PATH: usize = 0x1000;

pub const F_DUPFD: usize = 0;
pub const F_GETFD: usize = 1;
pub const F_SETFD: usize = 2;
pub const F_GETFL: usize = 3;
pub const F_SETFL: usize = 4;
pub const F_DUPFD_CLOEXEC: usize = 1030;
pub const FD_CLOEXEC: usize = 1;

pub const SOCK_CLOEXEC: usize = O_CLOEXEC;
pub const SOCK_NONBLOCK: usize = O_NONBLOCK;
pub const SHUT_RD: usize = 0;
pub const SHUT_WR: usize = 1;
pub const SHUT_RDWR: usize = 2;

pub const F_OK: usize = 0;
pub const X_OK: usize = 1;
pub const W_OK: usize = 2;
pub const R_OK: usize = 4;
pub const AT_EACCESS: usize = 0x200;

pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;
pub const POLLNVAL: i16 = 0x020;

pub const MADV_DONTNEED: usize = 4;
pub const MADV_FREE: usize = 8;
pub const MADV_DONTFORK: usize = 10;
pub const MADV_DOFORK: usize = 11;
pub const MADV_MERGEABLE: usize = 12;
pub const MADV_UNMERGEABLE: usize = 13;
pub const MADV_HUGEPAGE: usize = 14;
pub const MADV_NOHUGEPAGE: usize = 15;
pub const MADV_DONTDUMP: usize = 16;
pub const MADV_DODUMP: usize = 17;
pub const MADV_WIPEONFORK: usize = 18;
pub const MADV_KEEPONFORK: usize = 19;

pub const MS_ASYNC: usize = 0x0001;
pub const MS_INVALIDATE: usize = 0x0002;
pub const MS_SYNC: usize = 0x0004;

pub const EPOLL_CLOEXEC: usize = O_CLOEXEC;
