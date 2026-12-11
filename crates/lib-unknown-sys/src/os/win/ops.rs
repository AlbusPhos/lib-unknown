// SPDX-License-Identifier: MPL-2.0

//! Windows 目录 / 文件系统操作：创建、删除、重命名。

use super::SysResult;
use super::abi::{
    CreateDirectoryWFn, CreateHardLinkWFn, CreateSymbolicLinkWFn, DeleteFileWFn, MoveFileExWFn,
    RemoveDirectoryWFn,
};
use super::handle;
use super::path::WideStr;

/// `MOVEFILE_REPLACE_EXISTING`。
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;

/// 创建目录（`CreateDirectoryW`）。
pub(crate) fn create_dir(path: &WideStr) -> SysResult<()> {
    let create_directory = handle::symbol::<CreateDirectoryWFn>(c"CreateDirectoryW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16；安全属性为空；参数按值传递。
    let ok = unsafe { create_directory(path.as_slice().as_ptr(), core::ptr::null_mut()) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "CreateDirectoryW failed",
        ));
    }
    Ok(())
}

/// 删除空目录（`RemoveDirectoryW`）。
pub(crate) fn remove_dir(path: &WideStr) -> SysResult<()> {
    let remove_directory = handle::symbol::<RemoveDirectoryWFn>(c"RemoveDirectoryW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16，参数按值传递。
    let ok = unsafe { remove_directory(path.as_slice().as_ptr()) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "RemoveDirectoryW failed",
        ));
    }
    Ok(())
}

/// 删除文件（`DeleteFileW`）。
pub(crate) fn remove_file(path: &WideStr) -> SysResult<()> {
    let delete_file = handle::symbol::<DeleteFileWFn>(c"DeleteFileW")?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16，参数按值传递。
    let ok = unsafe { delete_file(path.as_slice().as_ptr()) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "DeleteFileW failed",
        ));
    }
    Ok(())
}

/// 重命名 / 移动（`MoveFileExW`，覆盖已存在的目标）。
pub(crate) fn rename(from: &WideStr, to: &WideStr) -> SysResult<()> {
    let move_file = handle::symbol::<MoveFileExWFn>(c"MoveFileExW")?;
    // SAFETY: 两个路径均为 NUL 结尾 UTF-16；标志按值传递。
    let ok = unsafe {
        move_file(
            from.as_slice().as_ptr(),
            to.as_slice().as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "MoveFileExW failed",
        ));
    }
    Ok(())
}

/// 创建硬链接（`CreateHardLinkW`）。
pub(crate) fn hard_link(existing: &WideStr, new_name: &WideStr) -> SysResult<()> {
    let create_hard_link = handle::symbol::<CreateHardLinkWFn>(c"CreateHardLinkW")?;
    // SAFETY: 两个路径均为 NUL 结尾 UTF-16；安全属性为空；参数按值传递。
    let ok = unsafe {
        create_hard_link(
            new_name.as_slice().as_ptr(),
            existing.as_slice().as_ptr(),
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "CreateHardLinkW failed",
        ));
    }
    Ok(())
}

/// 创建符号链接（`CreateSymbolicLinkW`）；`directory` 决定目标是否为目录。
pub(crate) fn symlink(target: &WideStr, link: &WideStr, directory: bool) -> SysResult<()> {
    /// `SYMBOLIC_LINK_FLAG_DIRECTORY`。
    const SYMBOLIC_LINK_FLAG_DIRECTORY: u32 = 0x1;
    /// `SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE`。
    const SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE: u32 = 0x2;

    let create_symbolic_link = handle::symbol::<CreateSymbolicLinkWFn>(c"CreateSymbolicLinkW")?;
    let mut flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if directory {
        flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    }
    // SAFETY: 两个路径均为 NUL 结尾 UTF-16；标志按值传递。
    let ok = unsafe {
        create_symbolic_link(link.as_slice().as_ptr(), target.as_slice().as_ptr(), flags)
    };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "CreateSymbolicLinkW failed",
        ));
    }
    Ok(())
}
