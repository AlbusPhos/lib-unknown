// SPDX-License-Identifier: MPL-2.0

//! x86（32 位）Linux / Android 的裸系统调用号。

#![allow(missing_docs)] // 常量表：语义由系统 man 页统一说明

pub const EXIT: usize = 1;
pub const FORK: usize = 2;
pub const READ: usize = 3;
pub const WRITE: usize = 4;
pub const OPEN: usize = 5;
pub const CLOSE: usize = 6;
pub const UNLINK: usize = 10;
pub const EXECVE: usize = 11;
pub const CHDIR: usize = 12;
pub const LSEEK: usize = 19;
pub const GETPID: usize = 20;
pub const GETUID: usize = 24;
pub const KILL: usize = 37;
pub const MKDIR: usize = 39;
pub const BRK: usize = 45;
pub const IOCTL: usize = 54;
pub const FCNTL: usize = 55;
pub const DUP2: usize = 63;
pub const GETPPID: usize = 64;
pub const MUNMAP: usize = 91;
pub const SOCKETCALL: usize = 102;
pub const WAIT4: usize = 114;
pub const FSYNC: usize = 118;
pub const CLONE: usize = 120;
pub const MPROTECT: usize = 125;
pub const NANOSLEEP: usize = 162;
pub const GETCWD: usize = 183;
pub const MMAP2: usize = 192;
pub const GETDENTS64: usize = 220;
pub const GETTID: usize = 224;
pub const EPOLL_CTL: usize = 255;
pub const EPOLL_WAIT: usize = 256;
pub const CLOCK_GETTIME: usize = 265;
pub const OPENAT: usize = 295;
pub const MKDIRAT: usize = 296;
pub const NEWFSTATAT: usize = 300;
pub const UNLINKAT: usize = 301;
pub const RENAMEAT: usize = 302;
pub const READLINKAT: usize = 305;
pub const EPOLL_CREATE1: usize = 329;
pub const DUP3: usize = 330;
pub const PIPE2: usize = 331;
pub const SOCKET: usize = 359;
pub const BIND: usize = 361;
pub const CONNECT: usize = 362;
pub const LISTEN: usize = 363;
pub const ACCEPT: usize = 364;
pub const GETSOCKOPT: usize = 365;
pub const SETSOCKOPT: usize = 366;
pub const STATX: usize = 383;
pub const PTRACE: usize = 26;
