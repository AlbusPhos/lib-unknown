// SPDX-License-Identifier: MPL-2.0

//! Windows C ABI：函数指针类型。
//!
//! 本模块只包含纯类型定义，不含任何逻辑；`crate::resolve::win` 的自动加载
//! 实现与本层的高层封装共用这些签名，避免在多处重复书写 ABI。
//!
//! 所有函数指针均为 `unsafe extern "system"`：调用方必须保证由
//! [`mod@crate::resolve`] 解析到的地址确实对应同名、同签名的导出。

use core::ffi::c_void;

/// `LoadLibraryW` 的函数指针类型。
pub type LoadLibraryWFn = unsafe extern "system" fn(path: *const u16) -> *mut c_void;

/// `FreeLibrary` 的函数指针类型。
pub type FreeLibraryFn = unsafe extern "system" fn(module: *mut c_void) -> i32;

/// `FindFirstFileW` 的函数指针类型。
pub type FindFirstFileWFn =
    unsafe extern "system" fn(pattern: *const u16, find_data: *mut c_void) -> *mut c_void;

/// `FindNextFileW` 的函数指针类型。
pub type FindNextFileWFn =
    unsafe extern "system" fn(find_handle: *mut c_void, find_data: *mut c_void) -> i32;

/// `FindClose` 的函数指针类型。
pub type FindCloseFn = unsafe extern "system" fn(find_handle: *mut c_void) -> i32;

/// `GetSystemDirectoryW` 的函数指针类型。
pub type GetSystemDirectoryWFn = unsafe extern "system" fn(buffer: *mut u16, size: u32) -> u32;

/// `CreateFileW` 的函数指针类型。
pub type CreateFileWFn = unsafe extern "system" fn(
    path: *const u16,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *mut c_void,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: *mut c_void,
) -> *mut c_void;

/// `CreateFileMappingW` 的函数指针类型。
pub type CreateFileMappingWFn = unsafe extern "system" fn(
    file: *mut c_void,
    attributes: *mut c_void,
    protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    name: *const u16,
) -> *mut c_void;

/// `MapViewOfFile` 的函数指针类型。
pub type MapViewOfFileFn = unsafe extern "system" fn(
    mapping: *mut c_void,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes_to_map: usize,
) -> *mut c_void;

/// `UnmapViewOfFile` 的函数指针类型。
pub type UnmapViewOfFileFn = unsafe extern "system" fn(view: *mut c_void) -> i32;

/// `GetFileSizeEx` 的函数指针类型。
pub type GetFileSizeExFn = unsafe extern "system" fn(file: *mut c_void, size: *mut i64) -> i32;

/// `CloseHandle` 的函数指针类型。
pub type CloseHandleFn = unsafe extern "system" fn(handle: *mut c_void) -> i32;

/// Windows 内核对象句柄（`HANDLE`）。
pub type RawHandle = *mut c_void;

/// `GetStdHandle` 的函数指针类型。
pub type GetStdHandleFn = unsafe extern "system" fn(std_handle: u32) -> RawHandle;

/// `ReadFile` 的函数指针类型。
pub type ReadFileFn = unsafe extern "system" fn(
    file: RawHandle,
    buffer: *mut u8,
    to_read: u32,
    read: *mut u32,
    overlapped: *mut c_void,
) -> i32;

/// `WriteFile` 的函数指针类型。
pub type WriteFileFn = unsafe extern "system" fn(
    file: RawHandle,
    buffer: *const u8,
    to_write: u32,
    written: *mut u32,
    overlapped: *mut c_void,
) -> i32;

/// `FlushFileBuffers` 的函数指针类型。
pub type FlushFileBuffersFn = unsafe extern "system" fn(file: RawHandle) -> i32;

/// `GetLastError` 的函数指针类型。
pub type GetLastErrorFn = unsafe extern "system" fn() -> u32;

/// `SetLastError` 的函数指针类型。
pub type SetLastErrorFn = unsafe extern "system" fn(code: u32);

/// `FILETIME`（100 纳秒为单位的时间戳）。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(missing_docs)]
pub struct FileTime {
    pub low: u32,
    pub high: u32,
}

/// `BY_HANDLE_FILE_INFORMATION`。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(missing_docs)]
pub struct ByHandleFileInformation {
    pub file_attributes: u32,
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub volume_serial_number: u32,
    pub file_size_high: u32,
    pub file_size_low: u32,
    pub number_of_links: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
}

const _: () = assert!(size_of::<ByHandleFileInformation>() == 52);

/// `WIN32_FIND_DATAW`。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(missing_docs)]
pub struct Win32FindDataW {
    pub file_attributes: u32,
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub file_size_high: u32,
    pub file_size_low: u32,
    pub reserved0: u32,
    pub reserved1: u32,
    pub file_name: [u16; 260],
    pub alternate_file_name: [u16; 14],
}

const _: () = assert!(size_of::<Win32FindDataW>() == 592);

/// `FILE_BASIC_INFO`（`SetFileInformationByHandle` 的 `FileBasicInfo`）。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(missing_docs)]
pub struct FileBasicInfo {
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub file_attributes: u32,
    pub _padding: u32,
}

const _: () = assert!(size_of::<FileBasicInfo>() == 40);

/// `FILE_END_OF_FILE_INFO`（`SetFileInformationByHandle` 的 `FileEndOfFileInfo`）。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(missing_docs)]
pub struct FileEndOfFileInfo {
    pub end_of_file: i64,
}

const _: () = assert!(size_of::<FileEndOfFileInfo>() == 8);

/// `SetFilePointerEx` 的函数指针类型。
pub type SetFilePointerExFn = unsafe extern "system" fn(
    file: RawHandle,
    distance: i64,
    new_pos: *mut i64,
    method: u32,
) -> i32;

/// `SetEndOfFile` 的函数指针类型。
pub type SetEndOfFileFn = unsafe extern "system" fn(file: RawHandle) -> i32;

/// `GetFileInformationByHandle` 的函数指针类型。
pub type GetFileInformationByHandleFn =
    unsafe extern "system" fn(file: RawHandle, info: *mut ByHandleFileInformation) -> i32;

/// `SetFileInformationByHandle` 的函数指针类型。
pub type SetFileInformationByHandleFn =
    unsafe extern "system" fn(file: RawHandle, class: u32, info: *mut c_void, size: u32) -> i32;

/// `CreateDirectoryW` 的函数指针类型。
pub type CreateDirectoryWFn =
    unsafe extern "system" fn(path: *const u16, security_attributes: *mut c_void) -> i32;

/// `RemoveDirectoryW` 的函数指针类型。
pub type RemoveDirectoryWFn = unsafe extern "system" fn(path: *const u16) -> i32;

/// `DeleteFileW` 的函数指针类型。
pub type DeleteFileWFn = unsafe extern "system" fn(path: *const u16) -> i32;

/// `MoveFileExW` 的函数指针类型。
pub type MoveFileExWFn =
    unsafe extern "system" fn(from: *const u16, to: *const u16, flags: u32) -> i32;

/// `GetFileAttributesW` 的函数指针类型。
pub type GetFileAttributesWFn = unsafe extern "system" fn(path: *const u16) -> u32;

/// `SetFileAttributesW` 的函数指针类型。
pub type SetFileAttributesWFn = unsafe extern "system" fn(path: *const u16, attributes: u32) -> i32;

/// `DeviceIoControl` 的函数指针类型。
pub type DeviceIoControlFn = unsafe extern "system" fn(
    device: RawHandle,
    control_code: u32,
    in_buffer: *mut c_void,
    in_size: u32,
    out_buffer: *mut c_void,
    out_size: u32,
    returned: *mut u32,
    overlapped: *mut c_void,
) -> i32;

/// `GetFinalPathNameByHandleW` 的函数指针类型。
pub type GetFinalPathNameByHandleWFn =
    unsafe extern "system" fn(file: RawHandle, path: *mut u16, path_len: u32, flags: u32) -> u32;

/// `CreateHardLinkW` 的函数指针类型。
pub type CreateHardLinkWFn = unsafe extern "system" fn(
    new_name: *const u16,
    existing: *const u16,
    attributes: *mut c_void,
) -> i32;

/// `CreateSymbolicLinkW` 的函数指针类型。
pub type CreateSymbolicLinkWFn =
    unsafe extern "system" fn(link: *const u16, target: *const u16, flags: u32) -> i32;

/// `GetCurrentProcess` 的函数指针类型（返回伪句柄）。
pub type GetCurrentProcessFn = unsafe extern "system" fn() -> RawHandle;

/// `DuplicateHandle` 的函数指针类型。
pub type DuplicateHandleFn = unsafe extern "system" fn(
    source_process: RawHandle,
    source: RawHandle,
    target_process: RawHandle,
    target: *mut RawHandle,
    access: u32,
    inherit: i32,
    options: u32,
) -> i32;

/// `QueryPerformanceCounter` 的函数指针类型。
pub type QueryPerformanceCounterFn = unsafe extern "system" fn(counter: *mut i64) -> i32;

/// `QueryPerformanceFrequency` 的函数指针类型。
pub type QueryPerformanceFrequencyFn = unsafe extern "system" fn(frequency: *mut i64) -> i32;

/// `GetSystemTimePreciseAsFileTime` 的函数指针类型。
pub type GetSystemTimePreciseAsFileTimeFn = unsafe extern "system" fn(time: *mut FileTime);

/// `GetSystemTimeAsFileTime` 的函数指针类型。
pub type GetSystemTimeAsFileTimeFn = unsafe extern "system" fn(time: *mut FileTime);

/// `Sleep` 的函数指针类型。
pub type SleepFn = unsafe extern "system" fn(milliseconds: u32);

/// `SwitchToThread` 的函数指针类型。
pub type SwitchToThreadFn = unsafe extern "system" fn() -> i32;

/// `GetCurrentThreadId` 的函数指针类型。
pub type GetCurrentThreadIdFn = unsafe extern "system" fn() -> u32;

/// `GetEnvironmentVariableW` 的函数指针类型。
pub type GetEnvironmentVariableWFn =
    unsafe extern "system" fn(name: *const u16, buffer: *mut u16, size: u32) -> u32;

/// `SetEnvironmentVariableW` 的函数指针类型。
///
/// `value` 为空指针表示删除该环境变量，否则设置为指向的 NUL 结尾 UTF-16 字符串。
pub type SetEnvironmentVariableWFn =
    unsafe extern "system" fn(name: *const u16, value: *const u16) -> i32;

/// `GetEnvironmentStringsW` 的函数指针类型。
pub type GetEnvironmentStringsWFn = unsafe extern "system" fn() -> *mut u16;

/// `FreeEnvironmentStringsW` 的函数指针类型。
pub type FreeEnvironmentStringsWFn = unsafe extern "system" fn(block: *mut u16) -> i32;

/// `GetCommandLineW` 的函数指针类型。
pub type GetCommandLineWFn = unsafe extern "system" fn() -> *const u16;

/// `LoadLibraryExW` 的函数指针类型。
pub type LoadLibraryExWFn =
    unsafe extern "system" fn(path: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;

/// `GetModuleHandleW` 的函数指针类型。
pub type GetModuleHandleWFn = unsafe extern "system" fn(name: *const u16) -> *mut c_void;

/// `GetProcAddress` 的函数指针类型。
pub type GetProcAddressFn =
    unsafe extern "system" fn(module: *mut c_void, name: *const u8) -> *mut c_void;

/// `GetCurrentThread` 的函数指针类型（返回伪句柄）。
pub type GetCurrentThreadFn = unsafe extern "system" fn() -> RawHandle;

/// `GetCurrentProcessId` 的函数指针类型。
pub type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;

/// `OpenProcess` 的函数指针类型。
pub type OpenProcessFn =
    unsafe extern "system" fn(access: u32, inherit: i32, pid: u32) -> RawHandle;

/// `TerminateProcess` 的函数指针类型。
pub type TerminateProcessFn = unsafe extern "system" fn(process: RawHandle, exit_code: u32) -> i32;

/// `ExitProcess` 的函数指针类型。
pub type ExitProcessFn = unsafe extern "system" fn(exit_code: u32) -> !;

/// `WaitForSingleObject` 的函数指针类型。
pub type WaitForSingleObjectFn =
    unsafe extern "system" fn(handle: RawHandle, milliseconds: u32) -> u32;

/// `VirtualAlloc` 的函数指针类型。
pub type VirtualAllocFn = unsafe extern "system" fn(
    address: *mut c_void,
    size: usize,
    allocation_type: u32,
    protect: u32,
) -> *mut c_void;

/// `VirtualFree` 的函数指针类型。
pub type VirtualFreeFn =
    unsafe extern "system" fn(address: *mut c_void, size: usize, free_type: u32) -> i32;

/// `VirtualProtect` 的函数指针类型。
pub type VirtualProtectFn = unsafe extern "system" fn(
    address: *mut c_void,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32;

/// `VirtualQuery` 的函数指针类型。
pub type VirtualQueryFn =
    unsafe extern "system" fn(address: *const c_void, buffer: *mut c_void, length: usize) -> usize;

/// `FlushInstructionCache` 的函数指针类型。
pub type FlushInstructionCacheFn =
    unsafe extern "system" fn(process: RawHandle, base: *const c_void, size: usize) -> i32;

/// `GetProcessHeap` 的函数指针类型。
pub type GetProcessHeapFn = unsafe extern "system" fn() -> RawHandle;

/// `HeapAlloc` 的函数指针类型。
pub type HeapAllocFn =
    unsafe extern "system" fn(heap: RawHandle, flags: u32, bytes: usize) -> *mut c_void;

/// `HeapReAlloc` 的函数指针类型。
pub type HeapReAllocFn = unsafe extern "system" fn(
    heap: RawHandle,
    flags: u32,
    mem: *mut c_void,
    bytes: usize,
) -> *mut c_void;

/// `HeapFree` 的函数指针类型。
pub type HeapFreeFn =
    unsafe extern "system" fn(heap: RawHandle, flags: u32, mem: *mut c_void) -> i32;

/// `HeapSize` 的函数指针类型。
pub type HeapSizeFn =
    unsafe extern "system" fn(heap: RawHandle, flags: u32, mem: *const c_void) -> usize;
