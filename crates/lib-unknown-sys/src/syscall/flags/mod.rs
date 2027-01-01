// SPDX-License-Identifier: MPL-2.0

//! Linux / Android / macOS 的 open、mmap、socket、seek、ptrace 纯数值常量。
//!
//! 本模块不依赖 `lib-unknown-errors`；需要 errno 映射的高层封装请使用
//! `crate::os::unix`。
//!
//! # Examples
//!
//! ```rust
//! use lib_unknown_sys::syscall::flags::{O_RDONLY, SEEK_SET};
//!
//! let _ = (O_RDONLY, SEEK_SET);
//! ```

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

#[cfg(not(target_os = "macos"))]
#[path = "linux.rs"]
mod imp;

pub use imp::*;

/// 文件类型与权限位（Linux 与 macOS 取值一致）。
pub mod mode {
    /// 文件类型位掩码。
    pub const S_IFMT: u32 = 0o170_000;
    /// 普通文件。
    pub const S_IFREG: u32 = 0o100_000;
    /// 目录。
    pub const S_IFDIR: u32 = 0o040_000;
    /// 符号链接。
    pub const S_IFLNK: u32 = 0o120_000;
    /// FIFO。
    pub const S_IFIFO: u32 = 0o010_000;
    /// 套接字。
    pub const S_IFSOCK: u32 = 0o140_000;
    /// 字符设备。
    pub const S_IFCHR: u32 = 0o020_000;
    /// 块设备。
    pub const S_IFBLK: u32 = 0o060_000;
    /// 设置用户 ID 位。
    pub const S_ISUID: u32 = 0o4_000;
    /// 设置组 ID 位。
    pub const S_ISGID: u32 = 0o2_000;
    /// Sticky 位。
    pub const S_ISVTX: u32 = 0o1_000;
    /// 属主：读 / 写 / 执行。
    pub const S_IRWXU: u32 = 0o700;
    /// 属主读。
    pub const S_IRUSR: u32 = 0o400;
    /// 属主写。
    pub const S_IWUSR: u32 = 0o200;
    /// 属主执行。
    pub const S_IXUSR: u32 = 0o100;
    /// 属组：读 / 写 / 执行。
    pub const S_IRWXG: u32 = 0o070;
    /// 属组读。
    pub const S_IRGRP: u32 = 0o040;
    /// 属组写。
    pub const S_IWGRP: u32 = 0o020;
    /// 属组执行。
    pub const S_IXGRP: u32 = 0o010;
    /// 其他：读 / 写 / 执行。
    pub const S_IRWXO: u32 = 0o007;
    /// 其他读。
    pub const S_IROTH: u32 = 0o004;
    /// 其他写。
    pub const S_IWOTH: u32 = 0o002;
    /// 其他执行。
    pub const S_IXOTH: u32 = 0o001;
}
