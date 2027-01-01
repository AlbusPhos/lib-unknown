// SPDX-License-Identifier: MPL-2.0

//! Windows 目录迭代（`FindFirstFileW` / `FindNextFileW` / `FindClose`）。

use super::SysResult;
use super::abi::{FindFirstFileWFn, FindNextFileWFn, Win32FindDataW};
use super::error::{
    ERROR_DIRECTORY, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
};
use super::handle::{self, Handle, INVALID_HANDLE_VALUE};
use super::path::{MAX_PATH_UNITS, WideStr};
use lib_unknown_errors::{ErrType, Error};

/// 目录路径缓冲区大小（UTF-16 单元，不含 NUL）。
const DIR_BUF: usize = MAX_PATH_UNITS;

/// 一个目录项视图（名称借用迭代器缓冲区）。
pub(crate) struct Entry<'a> {
    /// 条目名称（不含目录前缀，NUL 结尾）。
    pub(crate) name: &'a WideStr,
    /// `dwFileAttributes`。
    pub(crate) attributes: u32,
    /// 所属目录路径（UTF-16 单元，不含 NUL）。
    pub(crate) dir: &'a [u16],
}

/// 目录迭代器；`Drop` 时关闭查找句柄。
pub(crate) struct Finder {
    handle: Option<Handle>,
    data: Win32FindDataW,
    first: bool,
    done: bool,
    dir: [u16; DIR_BUF],
    dir_len: usize,
}

impl Finder {
    /// 以 `dir\*` 打开目录枚举。
    pub(crate) fn open(dir: &WideStr) -> SysResult<Self> {
        let units = dir.as_path_slice();
        if units.is_empty() || units.len() > DIR_BUF {
            return Err(Error::new(
                lib_unknown_errors::enc_str!("os::win::dir"),
                ErrType::InvalidArg,
            ));
        }
        let mut stored = [0u16; DIR_BUF];
        stored[..units.len()].copy_from_slice(units);

        // 目录名（≤ DIR_BUF）+ 可选 `\` + `*` + NUL。
        let mut pattern = [0u16; DIR_BUF + 3];
        pattern[..units.len()].copy_from_slice(units);
        let mut len = units.len();
        if !matches!(units.last(), Some(&0x5c) | Some(&0x2f)) {
            pattern[len] = u16::from(b'\\');
            len += 1;
        }
        pattern[len] = u16::from(b'*');
        len += 1;
        pattern[len] = 0;

        let find_first = handle::symbol::<FindFirstFileWFn>(c"FindFirstFileW")?;
        let mut data = core::mem::MaybeUninit::<Win32FindDataW>::uninit();
        // SAFETY: `pattern` 为 NUL 结尾 UTF-16；`data` 指向栈上足够容纳
        // `WIN32_FIND_DATAW` 的可写内存，调用期间有效。
        let raw = unsafe { find_first(pattern.as_ptr(), data.as_mut_ptr().cast()) };
        let handle = Handle::from_raw(raw);
        if handle == INVALID_HANDLE_VALUE {
            let code = handle::last_error()?;
            if code == ERROR_FILE_NOT_FOUND {
                // 旧系统/部分文件系统在目录为空时也可能报告 `ERROR_FILE_NOT_FOUND`。
                // 先确认目标确实存在且为目录，否则按缺失/非目录返回错误。
                return match super::file::metadata_at(dir, true) {
                    Ok(meta) if meta.attributes & super::file::FILE_ATTRIBUTE_DIRECTORY != 0 => {
                        Ok(Self {
                            handle: None,
                            // SAFETY: `WIN32_FIND_DATAW` 只包含整数与 `u16` 数组，全零是合法值。
                            data: unsafe { core::mem::zeroed() },
                            first: false,
                            done: true,
                            dir: stored,
                            dir_len: units.len(),
                        })
                    }
                    Ok(_) => Err(handle::call_error(
                        ERROR_DIRECTORY,
                        "path is not a directory",
                    )),
                    Err(_) => Err(handle::call_error(code, "FindFirstFileW failed")),
                };
            }
            if code == ERROR_PATH_NOT_FOUND {
                return Err(handle::call_error(code, "FindFirstFileW failed"));
            }
            return Err(handle::call_error(code, "FindFirstFileW failed"));
        }
        // SAFETY: 调用成功时内核已完整写入该结构。
        let data = unsafe { data.assume_init() };
        Ok(Self {
            handle: Some(handle),
            data,
            first: true,
            done: false,
            dir: stored,
            dir_len: units.len(),
        })
    }

    /// 返回下一个目录项；到达末尾时返回 `Ok(None)`。
    pub(crate) fn next(&mut self) -> SysResult<Option<Entry<'_>>> {
        loop {
            if !self.advance()? {
                return Ok(None);
            }
            let Some(name_len) = entry_name_len(&self.data) else {
                continue;
            };
            // SAFETY: `0..=name_len` 位于 `WIN32_FIND_DATAW.cFileName` 内，且在下一次
            // 调用 `&mut self` 之前不会失效；返回值的生命周期绑定到 `&mut self`。
            let units =
                unsafe { core::slice::from_raw_parts(self.data.file_name.as_ptr(), name_len + 1) };
            let Some(name) = WideStr::from_slice_with_nul(units) else {
                continue;
            };
            if matches!(name.as_path_slice(), [0x2e] | [0x2e, 0x2e]) {
                continue;
            }
            return Ok(Some(Entry {
                name,
                attributes: self.data.file_attributes,
                dir: &self.dir[..self.dir_len],
            }));
        }
    }

    /// 推进到下一个原始记录；返回是否还有记录。
    fn advance(&mut self) -> SysResult<bool> {
        if self.done {
            return Ok(false);
        }
        if self.first {
            self.first = false;
            return Ok(true);
        }
        let Some(handle) = self.handle else {
            self.done = true;
            return Ok(false);
        };
        let find_next = handle::symbol::<FindNextFileWFn>(c"FindNextFileW")?;
        // SAFETY: `data` 指向本结构体内有效可写的 `WIN32_FIND_DATAW`；句柄按值传递。
        let ok = unsafe {
            find_next(
                handle.as_raw(),
                (&mut self.data as *mut Win32FindDataW).cast(),
            )
        };
        if ok == 0 {
            let code = handle::last_error()?;
            self.done = true;
            if code == ERROR_NO_MORE_FILES {
                return Ok(false);
            }
            return Err(handle::call_error(code, "FindNextFileW failed"));
        }
        Ok(true)
    }
}

impl Drop for Finder {
    fn drop(&mut self) {
        let Some(handle) = self.handle else { return };
        let Ok(find_close) = handle::symbol::<super::abi::FindCloseFn>(c"FindClose") else {
            return;
        };
        // SAFETY: `handle` 来自 `FindFirstFileW`，只能由 `FindClose` 关闭；无指针参数。
        let _ = unsafe { find_close(handle.as_raw()) };
    }
}

/// 返回 `WIN32_FIND_DATAW.cFileName` 中 NUL 之前的单元数。
fn entry_name_len(data: &Win32FindDataW) -> Option<usize> {
    let mut end = 0usize;
    while end < data.file_name.len() && data.file_name[end] != 0 {
        end += 1;
    }
    if end == 0 || end == data.file_name.len() {
        None
    } else {
        Some(end)
    }
}
