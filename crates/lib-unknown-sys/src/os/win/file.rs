// SPDX-License-Identifier: MPL-2.0

//! Windows 文件句柄、元数据与长度操作。
//!
//! 全部入口经 [`crate::resolve`] 零导入解析 kernel32 / kernelbase 导出。

use super::SysResult;
use super::abi::{
    ByHandleFileInformation, CreateFileWFn, FileBasicInfo, FileEndOfFileInfo, GetFileAttributesWFn,
    GetFileInformationByHandleFn, SetFileAttributesWFn, SetFileInformationByHandleFn,
    SetFilePointerExFn,
};

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(feature = "alloc")]
use super::abi::{DeviceIoControlFn, GetFinalPathNameByHandleWFn};
use super::handle::{self, Handle};
use super::path::WideStr;
use core::mem::MaybeUninit;

/// `GENERIC_READ`。
pub(crate) const GENERIC_READ: u32 = 0x8000_0000;
/// `GENERIC_WRITE`。
pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_APPEND_DATA`。
pub(crate) const FILE_APPEND_DATA: u32 = 0x0000_0004;
/// `FILE_READ_ATTRIBUTES`。
pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `FILE_SHARE_READ`。
pub(crate) const FILE_SHARE_READ: u32 = 0x0000_0001;
/// `FILE_SHARE_WRITE`。
pub(crate) const FILE_SHARE_WRITE: u32 = 0x0000_0002;
/// `FILE_SHARE_DELETE`。
pub(crate) const FILE_SHARE_DELETE: u32 = 0x0000_0004;
/// `CREATE_NEW`。
pub(crate) const CREATE_NEW: u32 = 1;
/// `CREATE_ALWAYS`。
pub(crate) const CREATE_ALWAYS: u32 = 2;
/// `OPEN_EXISTING`。
pub(crate) const OPEN_EXISTING: u32 = 3;
/// `OPEN_ALWAYS`。
pub(crate) const OPEN_ALWAYS: u32 = 4;
/// `TRUNCATE_EXISTING`。
pub(crate) const TRUNCATE_EXISTING: u32 = 5;
/// `FILE_ATTRIBUTE_READONLY`。
pub(crate) const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_DIRECTORY`。
pub(crate) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_ATTRIBUTE_NORMAL`。
pub(crate) const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
/// `FILE_ATTRIBUTE_REPARSE_POINT`。
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
/// `FILE_FLAG_BACKUP_SEMANTICS`（打开目录 / 符号链接本身时必需）。
pub(crate) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_FLAG_OPEN_REPARSE_POINT`（不跟随重解析点）。
pub(crate) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_BEGIN`。
pub(crate) const FILE_BEGIN: u32 = 0;
/// `FILE_CURRENT`。
pub(crate) const FILE_CURRENT: u32 = 1;
/// `FILE_END`。
pub(crate) const FILE_END: u32 = 2;
/// `FileBasicInfo` 信息类。
const FILE_BASIC_INFO_CLASS: u32 = 0;

/// 默认共享模式：允许其他句柄读写与删除（与 std 一致）。
pub(crate) const DEFAULT_SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// 归一化后的 Windows 元数据。
#[derive(Clone, Copy)]
pub(crate) struct Metadata {
    /// `dwFileAttributes`。
    pub(crate) attributes: u32,
    /// 文件大小（字节）。
    pub(crate) size: u64,
    /// 创建时间（自 1601-01-01 起的 100ns 数）。
    pub(crate) creation_time: u64,
    /// 最后访问时间（同上）。
    pub(crate) access_time: u64,
    /// 最后写入时间（同上）。
    pub(crate) write_time: u64,
}

/// 以指定访问 / 共享 / 创建模式打开路径，返回文件句柄。
pub(crate) fn open(
    path: &WideStr,
    access: u32,
    share: u32,
    disposition: u32,
    flags: u32,
) -> SysResult<Handle> {
    let create_file = handle::symbol::<CreateFileWFn>(c"CreateFileW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16；安全属性与模板句柄为空；其余参数按值传递。
    let raw = unsafe {
        create_file(
            path.as_slice().as_ptr(),
            access,
            share,
            core::ptr::null_mut(),
            disposition,
            flags,
            core::ptr::null_mut(),
        )
    };
    let handle = Handle::from_raw(raw);
    if handle == handle::INVALID_HANDLE_VALUE {
        return Err(handle::call_error(
            handle::last_error()?,
            "CreateFileW failed",
        ));
    }
    Ok(handle)
}

/// 读取句柄对应的元数据（`GetFileInformationByHandle`）。
pub(crate) fn metadata(handle: Handle) -> SysResult<Metadata> {
    let get_info = handle::symbol::<GetFileInformationByHandleFn>(c"GetFileInformationByHandle")?;
    let mut info = MaybeUninit::<ByHandleFileInformation>::uninit();
    // SAFETY: `info` 指向栈上足够容纳 `BY_HANDLE_FILE_INFORMATION` 的可写内存，
    // 调用期间有效；句柄按值传递。
    let ok = unsafe { get_info(handle.as_raw(), info.as_mut_ptr()) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "GetFileInformationByHandle failed",
        ));
    }
    // SAFETY: 调用成功时内核已完整写入该结构。
    let info = unsafe { info.assume_init() };
    let ticks = |time: super::abi::FileTime| (u64::from(time.high) << 32) | u64::from(time.low);
    Ok(Metadata {
        attributes: info.file_attributes,
        size: (u64::from(info.file_size_high) << 32) | u64::from(info.file_size_low),
        creation_time: ticks(info.creation_time),
        access_time: ticks(info.last_access_time),
        write_time: ticks(info.last_write_time),
    })
}

/// 读取路径元数据；`follow` 为 `false` 时不跟随符号链接 / 重解析点。
pub(crate) fn metadata_at(path: &WideStr, follow: bool) -> SysResult<Metadata> {
    let mut flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS;
    if !follow {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let handle = open(
        path,
        FILE_READ_ATTRIBUTES,
        DEFAULT_SHARE,
        OPEN_EXISTING,
        flags,
    )?;
    let result = metadata(handle);
    let _ = handle::close(handle);
    result
}

/// 移动文件指针（`SetFilePointerEx`），返回新位置。
pub(crate) fn set_pointer(handle: Handle, distance: i64, method: u32) -> SysResult<u64> {
    let set_pointer = handle::symbol::<SetFilePointerExFn>(c"SetFilePointerEx")?;
    let mut new_pos: i64 = 0;
    // SAFETY: `new_pos` 指向栈上有效可写的 `i64`；句柄与偏移按值传递。
    let ok = unsafe { set_pointer(handle.as_raw(), distance, &mut new_pos, method) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "SetFilePointerEx failed",
        ));
    }
    Ok(new_pos as u64)
}

/// 设置文件末尾位置（`SetFileInformationByHandle` + `FileEndOfFileInfo`），不移动文件指针。
pub(crate) fn set_end_of_file(handle: Handle, size: u64) -> SysResult<()> {
    /// `FILE_END_OF_FILE_INFO` 信息类编号。
    const FILE_END_OF_FILE_INFO_CLASS: u32 = 6;

    let size = i64::try_from(size).map_err(|_| {
        lib_unknown_errors::Error::new(
            lib_unknown_errors::enc_str!("os::win::file"),
            lib_unknown_errors::ErrType::InvalidArg,
        )
    })?;
    let set_info = handle::symbol::<SetFileInformationByHandleFn>(c"SetFileInformationByHandle")?;
    let mut info = FileEndOfFileInfo { end_of_file: size };
    // SAFETY: `info` 指向栈上有效可写的 `FILE_END_OF_FILE_INFO`，大小如实传递；
    // 句柄与信息类按值传递。
    let ok = unsafe {
        set_info(
            handle.as_raw(),
            FILE_END_OF_FILE_INFO_CLASS,
            &mut info as *mut FileEndOfFileInfo as *mut core::ffi::c_void,
            size_of::<FileEndOfFileInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "SetFileInformationByHandle(FileEndOfFileInfo) failed",
        ));
    }
    Ok(())
}

/// 修改句柄对应文件的属性（`SetFileInformationByHandle` + `FileBasicInfo`）。
pub(crate) fn set_attributes(handle: Handle, attributes: u32) -> SysResult<()> {
    let set_info = handle::symbol::<SetFileInformationByHandleFn>(c"SetFileInformationByHandle")?;
    let mut info = FileBasicInfo {
        creation_time: 0,
        last_access_time: 0,
        last_write_time: 0,
        change_time: 0,
        file_attributes: attributes,
        _padding: 0,
    };
    // SAFETY: `info` 指向栈上有效可写的 `FILE_BASIC_INFO`，大小如实传递；
    // 句柄与信息类按值传递。
    let ok = unsafe {
        set_info(
            handle.as_raw(),
            FILE_BASIC_INFO_CLASS,
            &mut info as *mut FileBasicInfo as *mut core::ffi::c_void,
            size_of::<FileBasicInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "SetFileInformationByHandle failed",
        ));
    }
    Ok(())
}

/// 修改路径对应文件的只读属性（跟随符号链接）。
///
/// 使用 `GetFileAttributesW` / `SetFileAttributesW`：只读文件无法以写属性权限重新
/// 打开，直接设置文件属性可以正确清除只读位（与 std 的实现一致）。
pub(crate) fn set_permissions_at(path: &WideStr, readonly: bool) -> SysResult<()> {
    /// `INVALID_FILE_ATTRIBUTES`。
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

    let get_attributes = handle::symbol::<GetFileAttributesWFn>(c"GetFileAttributesW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16，参数按值传递。
    let attributes = unsafe { get_attributes(path.as_slice().as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(handle::call_error(
            handle::last_error()?,
            "GetFileAttributesW failed",
        ));
    }
    let attributes = if readonly {
        attributes | FILE_ATTRIBUTE_READONLY
    } else {
        attributes & !FILE_ATTRIBUTE_READONLY
    };
    let set_attributes = handle::symbol::<SetFileAttributesWFn>(c"SetFileAttributesW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16，属性按值传递。
    let ok = unsafe { set_attributes(path.as_slice().as_ptr(), attributes) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "SetFileAttributesW failed",
        ));
    }
    Ok(())
}

/// 读取路径的重解析点数据（`DeviceIoControl(FSCTL_GET_REPARSE_POINT)`）。
///
/// 返回写入 `buf` 的字节数；`buf` 不足时由调用方扩大后重试。仅在 `"alloc"` 特性下使用。
#[cfg(feature = "alloc")]
pub(crate) fn read_reparse_point(path: &WideStr, buf: &mut [u8]) -> SysResult<usize> {
    /// `FSCTL_GET_REPARSE_POINT`。
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;

    let handle = open(
        path,
        FILE_READ_ATTRIBUTES,
        DEFAULT_SHARE,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let result = (|| {
        let device_io = handle::symbol::<DeviceIoControlFn>(c"DeviceIoControl")?;
        let mut returned: u32 = 0;
        // SAFETY: 输入缓冲为空；`buf` 在调用期间有效且可写，长度如实传递；
        // `returned` 指向栈上有效可写的 `u32`；overlapped 为空表示同步调用。
        let ok = unsafe {
            device_io(
                handle.as_raw(),
                FSCTL_GET_REPARSE_POINT,
                core::ptr::null_mut(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(handle::call_error(
                handle::last_error()?,
                "DeviceIoControl failed",
            ));
        }
        Ok(returned as usize)
    })();
    let _ = handle::close(handle);
    result
}

/// 取得句柄对应的最终规范化路径（`GetFinalPathNameByHandleW`）。
///
/// 返回路径单元数（不含 NUL）；返回值大于等于 `buf.len()` 时表示缓冲区不足。
/// 仅在 `"alloc"` 特性下使用。
#[cfg(feature = "alloc")]
pub(crate) fn final_path(handle: Handle, buf: &mut [u16]) -> SysResult<usize> {
    let get_final_path =
        handle::symbol::<GetFinalPathNameByHandleWFn>(c"GetFinalPathNameByHandleW")?;
    // SAFETY: `buf` 在调用期间有效且可写，长度如实传递；句柄按值传递。
    let len = unsafe { get_final_path(handle.as_raw(), buf.as_mut_ptr(), buf.len() as u32, 0) };
    if len == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "GetFinalPathNameByHandleW failed",
        ));
    }
    Ok(len as usize)
}

/// 打开路径并取得最终规范化路径；`buf` 不足时返回所需长度。
/// 仅在 `"alloc"` 特性下使用。
#[cfg(feature = "alloc")]
pub(crate) fn canonical_path_into(path: &WideStr, buf: &mut [u16]) -> SysResult<usize> {
    let handle = open(
        path,
        FILE_READ_ATTRIBUTES,
        DEFAULT_SHARE,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
    )?;
    let result = final_path(handle, buf);
    let _ = handle::close(handle);
    result
}
