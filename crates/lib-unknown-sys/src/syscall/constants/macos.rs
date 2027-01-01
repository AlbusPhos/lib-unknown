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

/// `shared_region_check_np`：返回进程内 dyld shared cache 首个 mapping 的基址。
pub const SHARED_REGION_CHECK_NP: usize = 294;

/// Mach trap 编号（正数；实际调用在 aarch64 上取负，在 x86_64 上 OR `0x1000000`）。
pub mod mach {
    #![allow(missing_docs)] // trap 号表：语义由 XNU `syscall_sw.h` 统一说明

    pub const PORT_DEALLOCATE: usize = 18;
    pub const PORT_MOD_REFS: usize = 19;
    pub const REPLY_PORT: usize = 26;
    pub const THREAD_SELF: usize = 27;
    pub const TASK_SELF: usize = 28;
    pub const MSG_TRAP: usize = 31;
    pub const MSG2_TRAP: usize = 47;
}
pub const FTRUNCATE: usize = 201;
pub const FDATASYNC: usize = 187;
pub const FCHMOD: usize = 124;
pub const FCHMODAT: usize = 467;
pub const STAT64: usize = 338;
pub const FSTAT64: usize = 339;
pub const LSTAT64: usize = 340;
pub const GETDIRENTRIES64: usize = 344;
pub const MKDIRAT: usize = 475;
pub const UNLINKAT: usize = 472;
pub const FSTATAT64: usize = 470;
pub const DUP: usize = 41;
pub const LINKAT: usize = 471;
pub const SYMLINKAT: usize = 474;

pub const GETEUID: usize = 25;
pub const GETEGID: usize = 43;
pub const GETGID: usize = 47;
pub const SIGPROCMASK: usize = 48;
pub const RECVFROM: usize = 29;
pub const GETPEERNAME: usize = 31;
pub const GETSOCKNAME: usize = 32;
pub const ACCESS: usize = 33;
pub const PIPE: usize = 42;
pub const MSYNC: usize = 65;
pub const MADVISE: usize = 75;
pub const RENAME: usize = 128;
pub const SENDTO: usize = 133;
pub const SHUTDOWN: usize = 134;
pub const SOCKETPAIR: usize = 135;
pub const PREAD: usize = 153;
pub const PWRITE: usize = 154;
pub const CSOPS: usize = 169;
pub const TRUNCATE: usize = 200;
pub const SYSCTL: usize = 202;
pub const MLOCK: usize = 203;
pub const MUNLOCK: usize = 204;
pub const POLL: usize = 230;
pub const SYSCTLBYNAME: usize = 274;
pub const FACCESSAT: usize = 466;
