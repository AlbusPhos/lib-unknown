// SPDX-License-Identifier: MPL-2.0

//! Windows 文件映射视图原语。
//!
//! 经 [`crate::resolve`] 零导入解析 `CreateFileMappingW` / `MapViewOfFile` /
//! `UnmapViewOfFile` / `GetFileSizeEx`，不依赖 IAT 导入表。
//!
//! 需要启用 `"sys-win"` 特性。

use super::SysResult;
use super::abi::{CreateFileMappingWFn, GetFileSizeExFn, MapViewOfFileFn, UnmapViewOfFileFn};
use super::handle::{self, Handle, INVALID_HANDLE_VALUE};
use super::path::WideStr;
use core::ffi::c_void;
use lib_unknown_errors::{ErrType, Error};
use lib_unknown_polymorphism::poly;

/// 错误来源模块名（编译期编码），写入 [`lib_unknown_errors::Error`]。
const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::win::mapping");

/// 节对象的读取权限（`SECTION_MAP_READ`）。
pub const SECTION_MAP_READ: u32 = 0x0004;
/// 节对象的写入权限（`SECTION_MAP_WRITE`）。
pub const SECTION_MAP_WRITE: u32 = 0x0002;
/// 节对象的执行权限（`SECTION_MAP_EXECUTE`）。
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;
/// 查询节对象属性的权限（`SECTION_QUERY`）。
pub const SECTION_QUERY: u32 = 0x0001;
/// 节对象的全部访问权限（`SECTION_ALL_ACCESS`）。
pub const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
/// 只读页面保护（`PAGE_READONLY`）。
pub const PAGE_READONLY: u32 = 0x02;
/// 读写页面保护（`PAGE_READWRITE`）。
pub const PAGE_READWRITE: u32 = 0x04;
/// 写时复制页面保护（`PAGE_WRITECOPY`）。
pub const PAGE_WRITECOPY: u32 = 0x08;
/// 可执行且可读页面保护（`PAGE_EXECUTE_READ`）。
pub const PAGE_EXECUTE_READ: u32 = 0x20;
/// 可执行、可读且可写页面保护（`PAGE_EXECUTE_READWRITE`）。
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
/// 可执行且写时复制页面保护（`PAGE_EXECUTE_WRITECOPY`）。
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
/// 节创建时提交全部页面（`SEC_COMMIT`）。
pub const SEC_COMMIT: u32 = 0x0800_0000;
/// 节创建时仅保留地址空间，页面需另行提交（`SEC_RESERVE`）。
pub const SEC_RESERVE: u32 = 0x0400_0000;
/// 将文件作为可执行映像节映射（`SEC_IMAGE`）。
pub const SEC_IMAGE: u32 = 0x0100_0000;
/// 以不可执行映像节映射（`SEC_IMAGE_NO_EXECUTE`）。
pub const SEC_IMAGE_NO_EXECUTE: u32 = 0x1100_0000;
/// 禁用映射页缓存（`SEC_NOCACHE`）。
pub const SEC_NOCACHE: u32 = 0x1000_0000;
/// 允许写合并（`SEC_WRITECOMBINE`）。
pub const SEC_WRITECOMBINE: u32 = 0x4000_0000;
/// 使用大页（`SEC_LARGE_PAGES`）。
pub const SEC_LARGE_PAGES: u32 = 0x8000_0000;
/// 映射视图可写（`FILE_MAP_WRITE`）。
pub const FILE_MAP_WRITE: u32 = 0x0002;
/// 映射视图可读（`FILE_MAP_READ`）。
pub const FILE_MAP_READ: u32 = 0x0004;
/// 映射视图拥有全部访问权限（`FILE_MAP_ALL_ACCESS`）。
pub const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
/// 映射视图为写时复制（`FILE_MAP_COPY`）。
pub const FILE_MAP_COPY: u32 = 0x0001;
/// 映射视图可执行（`FILE_MAP_EXECUTE`）。
pub const FILE_MAP_EXECUTE: u32 = 0x0020;

/// 创建或打开文件映射对象（`CreateFileMappingW`），返回映射句柄。
///
/// `file` 为 `None` 时创建由页面文件支持的匿名映射（内部传入
/// `INVALID_HANDLE_VALUE`），此时 `max_size` 必须非零；为 `Some(handle)` 时映射
/// 该文件句柄，`max_size` 为 0 表示使用文件当前大小。`name` 为 `None` 时创建
/// 匿名映射；为 `Some` 时名称必须为 NUL 结尾 UTF-16。
///
/// 返回的句柄归调用方所有，使用完毕后必须用 [`handle::close`] 关闭；映射视图
/// 本身需用 [`unmap_view_of_file`] 解除。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::handle;
/// use lib_unknown_sys::os::win::mapping::{self, PAGE_READWRITE};
///
/// if let Ok(mapping) = mapping::create_file_mapping_w(None, PAGE_READWRITE, 4096, None) {
///     let _ = handle::close(mapping);
/// }
/// ```
///
/// # Errors
///
/// - 解析不到 `CreateFileMappingW` 导出时返回 [`ErrType::Other`]；
/// - 参数非法（如匿名映射 `max_size` 为 0、保护属性与文件句柄访问权限不兼容）
///   或资源不足时返回 [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub fn create_file_mapping_w(
    file: Option<Handle>,
    protect: u32,
    max_size: u64,
    name: Option<&WideStr>,
) -> SysResult<Handle> {
    let create_file_mapping = handle::symbol::<CreateFileMappingWFn>(c"CreateFileMappingW")?;
    let raw_file = match file {
        Some(handle) => handle.as_raw(),
        None => INVALID_HANDLE_VALUE.as_raw(),
    };
    let name_ptr = match name {
        Some(name) => name.as_slice().as_ptr(),
        None => core::ptr::null(),
    };
    // SAFETY: `raw_file` 是调用方提供的文件句柄或页面文件哨兵 `INVALID_HANDLE_VALUE`；
    // `name_ptr` 为空或指向 `WideStr` 保证的 NUL 结尾 UTF-16 缓冲，调用期间有效；
    // 其余参数按值传递，函数指针来自 `CreateFileMappingW` 导出。
    let raw = unsafe {
        create_file_mapping(
            raw_file,
            core::ptr::null_mut(),
            protect,
            (max_size >> 32) as u32,
            max_size as u32,
            name_ptr,
        )
    };
    if raw.is_null() {
        return Err(handle::call_error(
            handle::last_error()?,
            "CreateFileMappingW failed",
        ));
    }
    Ok(Handle::from_raw(raw))
}

/// 将文件映射对象的部分或全部映射到当前进程地址空间（`MapViewOfFile`）。
///
/// 成功时返回视图起始地址；`size` 为 0 表示从 `offset` 映射到节末尾。返回值
/// 为 `*const c_void`，以写权限映射时调用方可按需转换为可变指针。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `mapping` 必须是有效的节对象句柄（如来自 [`create_file_mapping_w`]），且
///   尚未关闭；其访问权限必须与 `access`（`FILE_MAP_*`）兼容。
/// - `offset` 必须按分配粒度（64 KiB）对齐，`offset + size` 不得溢出且必须在
///   节最大尺寸范围内；匿名页面文件映射的尺寸限制由创建时参数决定。
/// - 调用方必须保证新手映射视图不会与现有引用/映射冲突；成功返回的视图在
///   [`unmap_view_of_file`] 前有效，期间不得有 Rust 引用跨越解除映射，且解除
///   映射前必须停止所有线程对该视图的访问。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::handle;
/// use lib_unknown_sys::os::win::mapping::{self, FILE_MAP_ALL_ACCESS, PAGE_READWRITE};
///
/// if let Ok(mapping) = mapping::create_file_mapping_w(None, PAGE_READWRITE, 4096, None) {
///     // SAFETY: `mapping` 刚创建且未关闭，访问权限与 `PAGE_READWRITE` 兼容。
///     if let Ok(view) = unsafe { mapping::map_view_of_file(mapping, FILE_MAP_ALL_ACCESS, 0, 4096) } {
///         // SAFETY: `view` 来自上方成功映射，且尚未解除。
///         let _ = unsafe { mapping::unmap_view_of_file(view) };
///     }
///     let _ = handle::close(mapping);
/// }
/// ```
///
/// # Errors
///
/// - 解析不到 `MapViewOfFile` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效、访问权限不兼容、偏移未对齐或超出节大小、地址空间不足时返回
///   [`ErrType::SysCallRet`]（Win32 错误码）。
#[poly]
pub unsafe fn map_view_of_file(
    mapping: Handle,
    access: u32,
    offset: u64,
    size: usize,
) -> SysResult<*const c_void> {
    let map_view_of_file = handle::symbol::<MapViewOfFileFn>(c"MapViewOfFile")?;
    // SAFETY: `mapping` 与 `access`/`offset`/`size` 的有效性由调用方按本函数的
    // 安全契约保证；参数按值传递，函数指针来自 `MapViewOfFile` 导出。
    let ptr = unsafe {
        map_view_of_file(
            mapping.as_raw(),
            access,
            (offset >> 32) as u32,
            offset as u32,
            size,
        )
    };
    if ptr.is_null() {
        return Err(handle::call_error(
            handle::last_error()?,
            "MapViewOfFile failed",
        ));
    }
    Ok(ptr.cast_const())
}

/// 解除由 [`map_view_of_file`] 建立的视图映射（`UnmapViewOfFile`）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Safety
///
/// - `base` 必须是此前由 `MapViewOfFile` / `MapViewOfFileEx` 返回且尚未解除的
///   视图基址（即使视图是通过偏移映射的，也必须传返回的基址）。
/// - 调用时不得有任何线程仍在该视图内读写，也不得存在指向该范围的存活 Rust
///   引用、切片或裸指针；解除后所有这些指针立即失效，且不得重复解除同一视图。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::mapping;
///
/// // SAFETY: 调用方保证 `base` 是尚未解除的有效视图基址，且无存活引用。
/// let _ = unsafe { mapping::unmap_view_of_file(core::ptr::null()) };
/// ```
///
/// # Errors
///
/// - 解析不到 `UnmapViewOfFile` 导出时返回 [`ErrType::Other`]；
/// - `base` 不是有效视图基址或解除失败时返回 [`ErrType::SysCallRet`]
///   （Win32 错误码）。
#[poly]
pub unsafe fn unmap_view_of_file(base: *const c_void) -> SysResult {
    let unmap_view_of_file = handle::symbol::<UnmapViewOfFileFn>(c"UnmapViewOfFile")?;
    // SAFETY: `base` 来自调用方保证的有效视图基址；按 `UnmapViewOfFile` 签名
    // 转换为可变指针仅是 ABI 形式，函数不会在 Rust 侧解引用它。
    let ok = unsafe { unmap_view_of_file(base as *mut c_void) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "UnmapViewOfFile failed",
        ));
    }
    Ok(())
}

/// 获取文件句柄对应的大小（字节，`GetFileSizeEx`）。
///
/// 对目录句柄等不支持大小查询的对象，系统会返回错误。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-win"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::win::handle;
/// use lib_unknown_sys::os::win::mapping;
///
/// let _ = mapping::get_file_size_ex(handle::INVALID_HANDLE_VALUE);
/// ```
///
/// # Errors
///
/// - 解析不到 `GetFileSizeEx` 导出时返回 [`ErrType::Other`]；
/// - 句柄无效或不可查询时返回 [`ErrType::SysCallRet`]（Win32 错误码）；
/// - 系统返回负的大小时返回 [`ErrType::InvalidArg`]。
#[poly]
pub fn get_file_size_ex(handle: Handle) -> SysResult<u64> {
    let get_file_size_ex = handle::symbol::<GetFileSizeExFn>(c"GetFileSizeEx")?;
    let mut size: i64 = 0;
    // SAFETY: `handle` 按值传给文件句柄 API，不在本进程内解引用；`size` 指向
    // 栈上有效可写的 `i64`，函数指针来自 `GetFileSizeEx` 导出。
    let ok = unsafe { get_file_size_ex(handle.as_raw(), &mut size) };
    if ok == 0 {
        return Err(handle::call_error(
            handle::last_error()?,
            "GetFileSizeEx failed",
        ));
    }
    if size < 0 {
        return Err(Error::new(MODULE, ErrType::InvalidArg));
    }
    Ok(size as u64)
}
