// SPDX-License-Identifier: MPL-2.0

//! 目录迭代（Linux `getdents64`、macOS `getdirentries64`）。
//!
//! 迭代器持有目录 fd 与一个 4 KiB 记录缓冲区；[`Dir::next`] 返回借用缓冲区的
//! 名称与 `d_type`，生命周期绑定到 `&mut self`。

use super::abi::{AT_FDCWD, RawFd};
use super::errno::{SysResult, as_sys_result, is_eintr};
use super::fs::openat;
use crate::syscall::{constants, flags};
use core::ffi::CStr;
use core::mem::MaybeUninit;

/// 目录记录缓冲区大小。
const BUF_LEN: usize = 4096;

/// 一个目录项视图（名称借用迭代器缓冲区）。
pub(crate) struct Entry<'a> {
    /// 条目名称（不含目录前缀，NUL 结尾）。
    pub(crate) name: &'a CStr,
    /// `d_type` 原始值（`DT_*`，可能为 `DT_UNKNOWN`）。
    pub(crate) file_type: u8,
}

/// 目录迭代器；`Drop` 时关闭目录 fd。
pub(crate) struct Dir {
    fd: RawFd,
    buf: [MaybeUninit<u8>; BUF_LEN],
    pos: usize,
    len: usize,
    /// macOS `getdirentries64` 的目录位置 cookie。
    #[cfg(target_os = "macos")]
    base: i64,
}

impl Dir {
    /// 打开目录（`O_RDONLY | O_CLOEXEC | O_DIRECTORY`，跟随符号链接）。
    pub(crate) fn open(path: &CStr) -> SysResult<Self> {
        let fd = openat(
            AT_FDCWD,
            path,
            flags::O_RDONLY | flags::O_CLOEXEC | flags::O_DIRECTORY,
            0,
        )?;
        Ok(Self::from_fd(fd))
    }

    /// 以 `O_NOFOLLOW` 打开目录（路径本身为符号链接时返回错误，不跟随）。
    pub(crate) fn open_nofollow(path: &CStr) -> SysResult<Self> {
        let fd = openat(
            AT_FDCWD,
            path,
            flags::O_RDONLY | flags::O_CLOEXEC | flags::O_DIRECTORY | flags::O_NOFOLLOW,
            0,
        )?;
        Ok(Self::from_fd(fd))
    }

    /// 以目录 fd 为基准、以 `O_NOFOLLOW` 打开子目录。
    pub(crate) fn open_nofollow_at(dirfd: RawFd, name: &CStr) -> SysResult<Self> {
        let fd = openat(
            dirfd,
            name,
            flags::O_RDONLY | flags::O_CLOEXEC | flags::O_DIRECTORY | flags::O_NOFOLLOW,
            0,
        )?;
        Ok(Self::from_fd(fd))
    }

    fn from_fd(fd: RawFd) -> Self {
        Self {
            fd,
            buf: [MaybeUninit::uninit(); BUF_LEN],
            pos: 0,
            len: 0,
            #[cfg(target_os = "macos")]
            base: 0,
        }
    }

    /// 目录 fd（用于 `fstatat` 等相对操作）。
    pub(crate) fn fd(&self) -> RawFd {
        self.fd
    }

    /// 返回下一个目录项；到达末尾时返回 `Ok(None)`。
    pub(crate) fn next(&mut self) -> SysResult<Option<Entry<'_>>> {
        loop {
            if self.pos >= self.len && !self.fill()? {
                return Ok(None);
            }
            let Some((name_pos, name_len, file_type)) = self.parse_current() else {
                continue;
            };
            // SAFETY: `name_pos..name_pos + name_len` 位于本批目录记录内，且在
            // 下一次 `fill` 之前不会失效；返回值的生命周期绑定到 `&mut self`。
            let name_slice = unsafe {
                core::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>().add(name_pos), name_len)
            };
            let Some(name) = CStr::from_bytes_until_nul(name_slice).ok() else {
                continue;
            };
            let bytes = name.to_bytes();
            if bytes.is_empty() || bytes == b"." || bytes == b".." {
                continue;
            }
            return Ok(Some(Entry { name, file_type }));
        }
    }

    /// 读取下一批目录记录；返回是否读到了新数据。
    fn fill(&mut self) -> SysResult<bool> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            loop {
                // SAFETY: `GETDENTS64` 为合法调用号；`buf` 在调用期间有效且可写，
                // 长度如实传递；`fd` 为打开的目录描述符。
                let ret = unsafe {
                    crate::syscall::syscall3(
                        constants::GETDENTS64,
                        self.fd as usize,
                        self.buf.as_mut_ptr() as usize,
                        self.buf.len(),
                    )
                };
                match as_sys_result(ret) {
                    Ok(len) => {
                        self.pos = 0;
                        self.len = len as usize;
                        return Ok(self.len != 0);
                    }
                    Err(err) if is_eintr(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            loop {
                // SAFETY: `GETDIRENTRIES64` 为合法调用号；`buf` 在调用期间有效且可写，
                // 长度如实传递；`base` 指向栈上的位置 cookie；`fd` 为打开的目录描述符。
                let ret = unsafe {
                    crate::syscall::syscall4(
                        constants::GETDIRENTRIES64,
                        self.fd as usize,
                        self.buf.as_mut_ptr() as usize,
                        self.buf.len(),
                        &mut self.base as *mut i64 as usize,
                    )
                };
                match as_sys_result(ret) {
                    Ok(len) => {
                        self.pos = 0;
                        self.len = len as usize;
                        return Ok(self.len != 0);
                    }
                    Err(err) if is_eintr(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
    }

    /// 解析当前位置的目录记录，返回 `(名称偏移, 名称长度上限, d_type)`；
    /// 记录非法时跳到本批末尾并返回 `None`。
    fn parse_current(&mut self) -> Option<(usize, usize, u8)> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const HEADER: usize = 19;
        #[cfg(target_os = "macos")]
        const HEADER: usize = 21;

        let pos = self.pos;
        let len = self.len;
        if pos + HEADER > len {
            self.pos = len;
            return None;
        }

        let base = self.buf.as_ptr() as *const u8;
        // SAFETY: `pos + HEADER <= len`，记录头字段位于本次读取结果内。
        let (reclen, file_type) = unsafe {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                (
                    read_u16(base.add(pos + 16)) as usize,
                    read_u8(base.add(pos + 18)),
                )
            }
            #[cfg(target_os = "macos")]
            {
                (
                    read_u16(base.add(pos + 16)) as usize,
                    read_u8(base.add(pos + 20)),
                )
            }
        };

        let name_off = HEADER;
        if reclen < HEADER || pos + reclen > len {
            self.pos = len;
            return None;
        }
        self.pos = pos + reclen;

        Some((pos + name_off, reclen - name_off, file_type))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = super::fd::close(self.fd);
    }
}

/// 读取未对齐的 `u16`。
///
/// # Safety
///
/// `ptr` 必须指向至少 2 字节可读内存。
#[inline]
unsafe fn read_u16(ptr: *const u8) -> u16 {
    // SAFETY: 由调用方保证可读范围；`read_unaligned` 允许任意对齐。
    unsafe { (ptr as *const u16).read_unaligned() }
}

/// 读取一个字节。
///
/// # Safety
///
/// `ptr` 必须指向至少 1 字节可读内存。
#[inline]
unsafe fn read_u8(ptr: *const u8) -> u8 {
    // SAFETY: 由调用方保证可读范围。
    unsafe { *ptr }
}
