// SPDX-License-Identifier: MPL-2.0

//! 文件 / 目录元数据（Linux `statx`、macOS `stat64`）。
//!
//! 原始结构布局随目标平台固定，读取全部走字段访问；返回的 [`Metadata`] 已归一化
//! 为与平台无关的标量，供 [`crate::fs`] 组装公共 API。

use super::abi::RawFd;
use core::ffi::CStr;

/// 归一化后的文件元数据。
#[derive(Clone, Copy)]
pub(crate) struct Metadata {
    /// 文件类型与权限位（`st_mode`）。
    pub(crate) mode: u32,
    /// 文件大小（字节）。
    pub(crate) size: u64,
    /// 属主用户 ID。
    pub(crate) uid: u32,
    /// 属主组 ID。
    pub(crate) gid: u32,
    /// inode 号。
    pub(crate) ino: u64,
    /// 硬链接数。
    pub(crate) nlink: u64,
    /// 所在设备（`major << 32 | minor`）。
    pub(crate) dev: u64,
    /// 特殊文件对应的设备（`major << 32 | minor`）。
    pub(crate) rdev: u64,
    /// 推荐 I/O 块大小。
    pub(crate) blksize: u64,
    /// 已分配块数（512 字节块）。
    pub(crate) blocks: u64,
    /// 最后访问时间 `(秒, 纳秒)`。
    pub(crate) atime: (i64, u32),
    /// 最后修改时间 `(秒, 纳秒)`。
    pub(crate) mtime: (i64, u32),
    /// 最后状态变更时间 `(秒, 纳秒)`。
    pub(crate) ctime: (i64, u32),
    /// 创建时间（Linux 仅在 `statx` 支持 btime 时存在）。
    pub(crate) btime: Option<(i64, u32)>,
}

/// 读取路径元数据（跟随符号链接）。
pub(crate) fn metadata(path: &CStr) -> lib_unknown_errors::Result<Metadata> {
    imp::metadata(path)
}

/// 读取路径元数据（不跟随符号链接）。
pub(crate) fn symlink_metadata(path: &CStr) -> lib_unknown_errors::Result<Metadata> {
    imp::symlink_metadata(path)
}

/// 读取已打开文件描述符的元数据。
pub(crate) fn fd_metadata(fd: RawFd) -> lib_unknown_errors::Result<Metadata> {
    imp::fd_metadata(fd)
}

/// 读取目录项元数据（不跟随符号链接）。
pub(crate) fn dir_entry_metadata(
    dirfd: RawFd,
    name: &CStr,
) -> lib_unknown_errors::Result<Metadata> {
    imp::dir_entry_metadata(dirfd, name)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::super::abi::AT_FDCWD;
    use super::super::errno::{SysResult, as_sys_result};
    use super::{CStr, Metadata, RawFd};
    use crate::syscall::{constants, flags, syscall5};
    use core::mem::MaybeUninit;

    /// `struct statx_timestamp`。
    #[repr(C)]
    struct StatxTimestamp {
        sec: i64,
        nsec: u32,
        _reserved: i32,
    }

    /// `struct statx`（Linux 4.11+，布局跨架构稳定）。
    #[repr(C)]
    struct Statx {
        mask: u32,
        blksize: u32,
        attributes: u64,
        nlink: u32,
        uid: u32,
        gid: u32,
        mode: u16,
        _spare0: u16,
        ino: u64,
        size: u64,
        blocks: u64,
        attributes_mask: u64,
        atime: StatxTimestamp,
        btime: StatxTimestamp,
        ctime: StatxTimestamp,
        mtime: StatxTimestamp,
        rdev_major: u32,
        rdev_minor: u32,
        dev_major: u32,
        dev_minor: u32,
        mnt_id: u64,
        dio_mem_align: u32,
        dio_offset_align: u32,
        subvol: u64,
        atomic_write_unit_min: u32,
        atomic_write_unit_max: u32,
        atomic_write_segments_max: u32,
        dio_read_offset_align: u32,
        atomic_write_unit_max_opt: u32,
        _spare2: u32,
        _spare3: [u64; 8],
    }

    const _: () = assert!(size_of::<Statx>() == 256);

    /// `STATX_BASIC_STATS`：普通 `stat` 结构中的全部字段。
    const STATX_BASIC_STATS: u32 = 0x7ff;
    /// `STATX_BTIME`：创建时间。
    const STATX_BTIME: u32 = 0x800;

    fn from_statx(buf: &Statx) -> Metadata {
        let timestamp = |ts: &StatxTimestamp| (ts.sec, ts.nsec);
        Metadata {
            mode: u32::from(buf.mode),
            size: buf.size,
            uid: buf.uid,
            gid: buf.gid,
            ino: buf.ino,
            nlink: u64::from(buf.nlink),
            dev: (u64::from(buf.dev_major) << 32) | u64::from(buf.dev_minor),
            rdev: (u64::from(buf.rdev_major) << 32) | u64::from(buf.rdev_minor),
            blksize: u64::from(buf.blksize),
            blocks: buf.blocks,
            atime: timestamp(&buf.atime),
            mtime: timestamp(&buf.mtime),
            ctime: timestamp(&buf.ctime),
            btime: (buf.mask & STATX_BTIME != 0).then(|| timestamp(&buf.btime)),
        }
    }

    /// 调用 `statx`；`dirfd` 与 `path` 的相对语义由调用方决定。
    fn statx(dirfd: RawFd, path: &CStr, at_flags: usize) -> SysResult<Metadata> {
        let mut buf = MaybeUninit::<Statx>::uninit();
        // SAFETY: `STATX` 为合法调用号；`path` 为合法 NUL 结尾字符串；`buf` 指向
        // 栈上足够容纳 256 字节 `struct statx` 的可写内存，调用期间有效且不重叠。
        let ret = unsafe {
            syscall5(
                constants::STATX,
                dirfd as usize,
                path.as_ptr() as usize,
                at_flags,
                (STATX_BASIC_STATS | STATX_BTIME) as usize,
                buf.as_mut_ptr() as usize,
            )
        };
        as_sys_result(ret)?;
        // SAFETY: 调用成功时内核已完整写入 `struct statx`。
        let buf = unsafe { buf.assume_init() };
        Ok(from_statx(&buf))
    }

    pub(super) fn metadata(path: &CStr) -> SysResult<Metadata> {
        statx(AT_FDCWD, path, 0)
    }

    pub(super) fn symlink_metadata(path: &CStr) -> SysResult<Metadata> {
        statx(AT_FDCWD, path, flags::AT_SYMLINK_NOFOLLOW)
    }

    pub(super) fn fd_metadata(fd: RawFd) -> SysResult<Metadata> {
        // `AT_EMPTY_PATH` 表示把 `fd` 本身作为操作对象，`path` 传空字符串。
        statx(fd, c"", flags::AT_EMPTY_PATH)
    }

    pub(super) fn dir_entry_metadata(dirfd: RawFd, name: &CStr) -> SysResult<Metadata> {
        statx(dirfd, name, flags::AT_SYMLINK_NOFOLLOW)
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::super::abi::AT_FDCWD;
    use super::super::errno::{SysResult, as_sys_result};
    use super::{CStr, Metadata, RawFd};
    use crate::syscall::{constants, flags, syscall2, syscall4};
    use core::mem::MaybeUninit;

    /// `struct timespec`。
    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }

    /// `struct stat` / `struct stat64`（64 位 inode 布局，x86_64 与 aarch64 相同）。
    #[repr(C)]
    struct Stat {
        dev: i32,
        mode: u16,
        nlink: u16,
        ino: u64,
        uid: u32,
        gid: u32,
        rdev: i32,
        atime: Timespec,
        mtime: Timespec,
        ctime: Timespec,
        birthtime: Timespec,
        size: i64,
        blocks: i64,
        blksize: i32,
        flags: u32,
        _gen: u32,
        lspare: i32,
        qspare: [i64; 2],
    }

    const _: () = assert!(size_of::<Stat>() == 144);

    fn from_stat(buf: &Stat) -> Metadata {
        Metadata {
            mode: u32::from(buf.mode),
            size: buf.size as u64,
            uid: buf.uid,
            gid: buf.gid,
            ino: buf.ino,
            nlink: u64::from(buf.nlink),
            dev: buf.dev as u32 as u64,
            rdev: buf.rdev as u32 as u64,
            blksize: buf.blksize as u64,
            blocks: buf.blocks as u64,
            atime: (buf.atime.sec, buf.atime.nsec.max(0) as u32),
            mtime: (buf.mtime.sec, buf.mtime.nsec.max(0) as u32),
            ctime: (buf.ctime.sec, buf.ctime.nsec.max(0) as u32),
            btime: Some((buf.birthtime.sec, buf.birthtime.nsec.max(0) as u32)),
        }
    }

    /// 路径版 `stat64` / `lstat64`。
    fn path_stat(syscall_number: usize, path: &CStr) -> SysResult<Metadata> {
        let mut buf = MaybeUninit::<Stat>::uninit();
        // SAFETY: 调用号来自本平台常量；`path` 为合法 NUL 结尾字符串；`buf` 指向
        // 栈上足够容纳 `struct stat64` 的可写内存，调用期间有效。
        let ret = unsafe {
            syscall2(
                syscall_number,
                path.as_ptr() as usize,
                buf.as_mut_ptr() as usize,
            )
        };
        as_sys_result(ret)?;
        // SAFETY: 调用成功时内核已完整写入 `struct stat`。
        let buf = unsafe { buf.assume_init() };
        Ok(from_stat(&buf))
    }

    pub(super) fn metadata(path: &CStr) -> SysResult<Metadata> {
        path_stat(constants::STAT64, path)
    }

    pub(super) fn symlink_metadata(path: &CStr) -> SysResult<Metadata> {
        path_stat(constants::LSTAT64, path)
    }

    pub(super) fn fd_metadata(fd: RawFd) -> SysResult<Metadata> {
        let mut buf = MaybeUninit::<Stat>::uninit();
        // SAFETY: `FSTAT64` 为合法调用号；`fd` 为已打开描述符；`buf` 指向栈上
        // 足够容纳 `struct stat64` 的可写内存，调用期间有效。
        let ret = unsafe { syscall2(constants::FSTAT64, fd as usize, buf.as_mut_ptr() as usize) };
        as_sys_result(ret)?;
        // SAFETY: 调用成功时内核已完整写入 `struct stat`。
        let buf = unsafe { buf.assume_init() };
        Ok(from_stat(&buf))
    }

    pub(super) fn dir_entry_metadata(dirfd: RawFd, name: &CStr) -> SysResult<Metadata> {
        let mut buf = MaybeUninit::<Stat>::uninit();
        // SAFETY: `FSTATAT64` 为合法调用号；`name` 为合法 NUL 结尾字符串；`buf`
        // 指向栈上足够容纳 `struct stat` 的可写内存，调用期间有效。
        let ret = unsafe {
            syscall4(
                constants::FSTATAT64,
                dirfd as usize,
                name.as_ptr() as usize,
                buf.as_mut_ptr() as usize,
                flags::AT_SYMLINK_NOFOLLOW,
            )
        };
        as_sys_result(ret)?;
        // SAFETY: 调用成功时内核已完整写入 `struct stat`。
        let buf = unsafe { buf.assume_init() };
        Ok(from_stat(&buf))
    }

    // 保持 `AT_FDCWD` 被引用（路径版函数固定使用绝对路径语义）。
    const _: RawFd = AT_FDCWD;
}
