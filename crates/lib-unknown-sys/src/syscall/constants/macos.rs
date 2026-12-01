// SPDX-License-Identifier: MPL-2.0

//! macOS（Darwin XNU）的 BSD 系统调用号。

#![allow(missing_docs)] // 常量表：语义由系统 man 页统一说明

pub const EXIT: usize = 1;
pub const FORK: usize = 2;
pub const READ: usize = 3;
pub const WRITE: usize = 4;
pub const OPEN: usize = 5;
pub const CLOSE: usize = 6;
pub const WAIT4: usize = 7;
pub const UNLINK: usize = 10;
pub const CHDIR: usize = 12;
pub const GETPID: usize = 20;
pub const GETUID: usize = 24;
pub const ACCEPT: usize = 30;
pub const KILL: usize = 37;
pub const GETPPID: usize = 39;
pub const SIGACTION: usize = 46;
pub const IOCTL: usize = 54;
pub const EXECVE: usize = 59;
pub const MUNMAP: usize = 73;
pub const MPROTECT: usize = 74;
pub const DUP2: usize = 90;
pub const FCNTL: usize = 92;
pub const FSYNC: usize = 95;
pub const SOCKET: usize = 97;
pub const CONNECT: usize = 98;
pub const BIND: usize = 104;
pub const SETSOCKOPT: usize = 105;
pub const LISTEN: usize = 106;
pub const GETSOCKOPT: usize = 118;
pub const MKDIR: usize = 136;
pub const RMDIR: usize = 137;
pub const MMAP: usize = 197;
pub const LSEEK: usize = 199;
// macOS 没有 `getcwd` 系统调用：libc 通过 `fcntl(fd, F_GETPATH)` 实现，
// 因此此处不提供 `GETCWD` 常量，避免误用为其他调用号。
pub const KQUEUE: usize = 362;
pub const KEVENT: usize = 363;
pub const KEVENT64: usize = 369;
pub const THREAD_SELFID: usize = 372; // macOS 特有的获取 TID 方式
pub const OPENAT: usize = 463;
pub const RENAMEAT: usize = 465;
pub const FSTATAT: usize = 469;
pub const READLINKAT: usize = 473;
pub const PTRACE: usize = 26;
