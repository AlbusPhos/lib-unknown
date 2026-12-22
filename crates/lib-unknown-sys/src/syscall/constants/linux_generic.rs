// SPDX-License-Identifier: MPL-2.0

//! aarch64 / riscv64 / loongarch64 Linux / Android 的裸系统调用号（asm-generic）。

#![allow(missing_docs)] // 常量表：语义由系统 man 页统一说明

pub const GETCWD: usize = 17;
pub const EPOLL_CREATE1: usize = 20;
pub const EPOLL_CTL: usize = 21;
pub const DUP3: usize = 24;
pub const FCNTL: usize = 25;
pub const IOCTL: usize = 29;
pub const MKDIRAT: usize = 34;
pub const UNLINKAT: usize = 35;
pub const RENAMEAT: usize = 38;
pub const CHDIR: usize = 49;
pub const OPENAT: usize = 56;
pub const CLOSE: usize = 57;
pub const PIPE2: usize = 59;
pub const GETDENTS64: usize = 61;
pub const LSEEK: usize = 62;
pub const READ: usize = 63;
pub const WRITE: usize = 64;
pub const READLINKAT: usize = 78;
pub const NEWFSTATAT: usize = 79;
pub const FSYNC: usize = 82;
pub const EXIT: usize = 93;
pub const CLOCK_GETTIME: usize = 113;
pub const KILL: usize = 129;
pub const RT_SIGACTION: usize = 134;
pub const RT_SIGPROCMASK: usize = 135;
pub const RT_SIGRETURN: usize = 139;
pub const SIGALTSTACK: usize = 132;
pub const TGKILL: usize = 131;
pub const PRCTL: usize = 167;
pub const GETPID: usize = 172;
pub const GETPPID: usize = 173;
pub const GETUID: usize = 174;
pub const GETTID: usize = 178;
pub const SOCKET: usize = 198;
pub const BIND: usize = 200;
pub const LISTEN: usize = 201;
pub const ACCEPT: usize = 202;
pub const CONNECT: usize = 203;
pub const SETSOCKOPT: usize = 208;
pub const GETSOCKOPT: usize = 209;
pub const BRK: usize = 214;
pub const MUNMAP: usize = 215;
pub const CLONE: usize = 220;
pub const EXECVE: usize = 221;
pub const MMAP: usize = 222;
pub const MPROTECT: usize = 226;
pub const WAIT4: usize = 260;
pub const STATX: usize = 291;
pub const PTRACE: usize = 117;
pub const FTRUNCATE: usize = 46;
pub const FDATASYNC: usize = 83;
pub const FCHMOD: usize = 52;
pub const FCHMODAT: usize = 53;
pub const DUP: usize = 23;
pub const LINKAT: usize = 37;
pub const SYMLINKAT: usize = 36;
pub const SCHED_YIELD: usize = 124;
pub const NANOSLEEP: usize = 101;
