// SPDX-License-Identifier: MPL-2.0

//! Windows 下 `resolve` 的黑盒与真实环境执行验证。
//!
//! 覆盖：与 `GetProcAddress` 对拍（含转发 / api-set）、PEB 模块归属、名称与类型边界、
//! 32 槽 LRU 缓存与并发一致性，以及进程、文件系统、网络、内存分配、时钟与系统特有
//! Win32 / NT API 的真实调用。

#![cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    feature = "sys-win"
))]

mod resolve_common;

use core::ffi::{CStr, c_char, c_int, c_void};
#[cfg(feature = "sys-auto-open")]
use resolve_common::addr_auto;
use resolve_common::win::{
    assert_matches_loader, call_with_last_error, last_error, module_path, wide,
};
use resolve_common::{addr, dynamic_loader_available, sym, temp_path};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicU32, Ordering};

type Handle = *mut c_void;
type Socket = usize;

const INVALID_HANDLE_VALUE: Handle = -1isize as *mut c_void;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const INVALID_SOCKET: Socket = usize::MAX;
const SOCKET_ERROR: c_int = -1;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_BEGIN: u32 = 0;

const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const MEM_COMMIT: u32 = 0x0000_1000;
const MEM_RESERVE: u32 = 0x0000_2000;
const MEM_RELEASE: u32 = 0x0000_8000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_READONLY: u32 = 0x02;

const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;
const CP_UTF8: u32 = 65001;
const CSTR_EQUAL: c_int = 2;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NO_MORE_FILES: u32 = 18;

const AF_INET: c_int = 2;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOL_SOCKET: c_int = 0xFFFF;
const SO_REUSEADDR: c_int = 0x0004;
const WSAENOTSOCK: c_int = 10038;
const WSAEAFNOSUPPORT: c_int = 10047;
const WSAECONNREFUSED: c_int = 10061;

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// `FILETIME`。
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

/// `WIN32_FIND_DATAW`（592 字节）。
#[repr(C)]
struct Win32FindDataW {
    file_attributes: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    file_size_high: u32,
    file_size_low: u32,
    reserved0: u32,
    reserved1: u32,
    file_name: [u16; 260],
    alternate_file_name: [u16; 14],
}

const _: () = assert!(core::mem::size_of::<Win32FindDataW>() == 592);

/// `MEMORYSTATUSEX`（64 字节）。
#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryStatusEx>() == 64);

/// `RTL_OSVERSIONINFOW`（276 字节）。
#[repr(C)]
struct OsVersionInfoW {
    os_version_info_size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
}

const _: () = assert!(core::mem::size_of::<OsVersionInfoW>() == 276);

/// `SLIST_HEADER`：必须 16 字节对齐；内容由 `InitializeSListHead` 填充。
#[repr(align(16))]
struct SListHeader(#[allow(dead_code)] [u64; 2]);

/// `SLIST_ENTRY`。
///
/// x64 上 `InterlockedPushEntrySList` / `InterlockedPopEntrySList` 要求条目与
/// `SLIST_HEADER` 都按 16 字节对齐，否则弹出的指针会偏移。
#[repr(C, align(16))]
struct SListEntry {
    next: *mut SListEntry,
}

/// 用于 loader 对拍与缓存压力测试的 Win32 / NT 符号集合。
const COMMON_NAMES: &[&CStr] = &[
    c"GetCurrentProcessId",
    c"GetCurrentThreadId",
    c"GetCurrentProcess",
    c"GetModuleHandleW",
    c"GetModuleHandleExW",
    c"GetModuleFileNameW",
    c"GetProcAddress",
    c"GetLastError",
    c"CloseHandle",
    c"CreateFileW",
    c"ReadFile",
    c"WriteFile",
    c"SetFilePointerEx",
    c"GetFileSizeEx",
    c"FlushFileBuffers",
    c"DeleteFileW",
    c"CreateDirectoryW",
    c"RemoveDirectoryW",
    c"GetFileAttributesW",
    c"MoveFileW",
    c"FindFirstFileW",
    c"FindNextFileW",
    c"FindClose",
    c"GetProcessHeap",
    c"HeapAlloc",
    c"HeapFree",
    c"HeapReAlloc",
    c"HeapSize",
    c"VirtualAlloc",
    c"VirtualFree",
    c"VirtualProtect",
    c"RtlZeroMemory",
    c"RtlMoveMemory",
    c"RtlFillMemory",
    c"RtlAllocateHeap",
    c"RtlFreeHeap",
    c"GetTickCount",
    c"GetTickCount64",
    c"GetSystemTimeAsFileTime",
    c"QueryPerformanceCounter",
    c"QueryPerformanceFrequency",
    c"Sleep",
    c"CreateThread",
    c"WaitForSingleObject",
    c"GetExitCodeThread",
    c"GetEnvironmentVariableW",
    c"GetTempPathW",
    c"GetSystemDirectoryW",
    c"IsDebuggerPresent",
    c"GetCommandLineW",
    c"MultiByteToWideChar",
    c"WideCharToMultiByte",
    c"lstrlenW",
    c"lstrcmpW",
    c"CompareStringOrdinal",
    c"GlobalMemoryStatusEx",
    c"RtlGetVersion",
    c"InitializeSListHead",
    c"InterlockedPushEntrySList",
    c"InterlockedPopEntrySList",
    c"WSAStartup",
    c"WSACleanup",
    c"socket",
    c"bind",
    c"listen",
    c"accept",
    c"connect",
    c"send",
    c"recv",
    c"sendto",
    c"recvfrom",
    c"closesocket",
    c"setsockopt",
    c"WSAGetLastError",
    c"inet_addr",
    c"inet_ntoa",
    c"htons",
    c"ntohs",
    c"getaddrinfo",
    c"freeaddrinfo",
];

/// 必须存在的核心符号。
const CORE_NAMES: &[&CStr] = &[
    c"GetCurrentProcessId",
    c"CloseHandle",
    c"GetProcessHeap",
    c"HeapAlloc",
    c"HeapFree",
    c"GetLastError",
];

fn wide_path(path: &std::path::Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    raw
}

fn sockaddr_port(raw: &[u8]) -> u16 {
    u16::from_be_bytes([raw[2], raw[3]])
}

/// 从 `WIN32_FIND_DATAW.file_name` 读取以 NUL 结尾的 UTF-16 名称。
fn find_data_name(data: &Win32FindDataW) -> String {
    let len = data
        .file_name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(data.file_name.len());
    String::from_utf16_lossy(&data.file_name[..len])
}

// =========================================================================
// 与系统加载器对拍 + 模块归属
// =========================================================================

mod loader {
    use super::*;

    #[test]
    fn core_symbols_resolve() {
        if !dynamic_loader_available() {
            return;
        }
        for name in CORE_NAMES {
            assert!(addr(name).is_some(), "resolve({name:?}) should succeed");
        }
    }

    #[test]
    fn matches_get_proc_address_for_common_symbols() {
        if !dynamic_loader_available() {
            return;
        }
        // 转发到纯序号导出的符号无法在模块内按名复核，因此只要求大部分符号完成双向核对。
        assert_matches_loader(COMMON_NAMES, 50);
    }

    #[test]
    fn resolved_symbols_live_in_system_directories() {
        if !dynamic_loader_available() {
            return;
        }
        for name in [
            c"GetCurrentProcessId",
            c"CloseHandle",
            c"HeapAlloc",
            c"RtlGetVersion",
            c"GetTickCount64",
        ] {
            let target = addr(name).unwrap_or_else(|| panic!("resolve({name:?}) should succeed"));
            let path = module_path(target).unwrap_or_else(|| panic!("module path for {name:?}"));
            let lowered = path.to_lowercase();
            assert!(
                lowered.contains("\\windows\\system32")
                    || lowered.contains("\\windows\\syswow64")
                    || lowered.contains("\\windows\\winsxs"),
                "{name:?} resolved from unexpected module {path}"
            );
        }
    }

    #[test]
    fn resolves_forwarded_and_api_set_exports() {
        if !dynamic_loader_available() {
            return;
        }
        // `InitializeSListHead` 在 kernel32 中转发到 ntdll；`HeapAlloc` 经
        // `api-ms-win-core-heap-*` 契约重定向到 kernelbase。
        for name in [
            c"InitializeSListHead",
            c"InterlockedPushEntrySList",
            c"HeapAlloc",
            c"RtlGetVersion",
            c"RtlAllocateHeap",
        ] {
            assert!(
                addr(name).is_some(),
                "resolve({name:?}) should follow forwarders"
            );
        }
    }
}

// =========================================================================
// 自动加载：仅在 System32 / SysWOW64 中查找未加载 DLL
// =========================================================================

#[cfg(feature = "sys-auto-open")]
mod auto_open {
    use super::*;

    #[test]
    fn loads_unloaded_system_dll() {
        if !dynamic_loader_available() {
            return;
        }
        // `AVIFileInit` 位于系统 avifil32.dll；若已加载则退化为普通解析。
        if addr(c"AVIFileInit").is_some() {
            return;
        }
        assert!(
            addr_auto(c"AVIFileInit").is_some(),
            "auto-open should find AVIFileInit in System32"
        );
        assert!(addr(c"AVIFileInit").is_some());
    }
}

// =========================================================================
// 名称 / 类型边界
// =========================================================================

mod boundary {
    use super::*;
    use lib_unknown_sys::resolve::resolve;

    /// 验证 `resolve` 接受任意 `AsRef<CStr>`。
    struct Wrapper(&'static CStr);

    impl AsRef<CStr> for Wrapper {
        fn as_ref(&self) -> &CStr {
            self.0
        }
    }

    #[test]
    fn rejects_empty_and_missing_names() {
        assert_eq!(addr(c""), None);
        assert_eq!(addr(c"LibUnknownDefinitelyMissingWinSymbolXyz"), None);
        // 未加载 DLL 中的符号必须返回 None，且不触发 LoadLibrary。
        assert_eq!(addr(c"sqlite3_open"), None);
        assert_eq!(addr(c"curl_easy_init"), None);
    }

    #[test]
    fn rejects_names_longer_than_limit() {
        for len in [4097usize, 5000, 8192] {
            let mut bytes = vec![b'a'; len];
            bytes.push(0);
            let name = CStr::from_bytes_with_nul(&bytes).expect("nul terminated");
            assert_eq!(addr(name), None, "len={len}");
        }
    }

    #[test]
    fn export_names_are_case_sensitive() {
        if !dynamic_loader_available() {
            return;
        }
        // PE 导出名区分大小写：小写变体必须查不到。
        assert!(addr(c"GetCurrentProcessId").is_some());
        assert_eq!(addr(c"getcurrentprocessid"), None);
        assert_eq!(addr(c"GETCURRENTPROCESSID"), None);
    }

    #[test]
    fn rejects_size_mismatch_without_resolving() {
        // SAFETY: 仅验证尺寸检查分支（不符直接返回 None），不调用任何指针。
        unsafe {
            assert!(resolve::<u8>(c"GetCurrentProcessId").is_none());
            assert!(resolve::<u128>(c"GetCurrentProcessId").is_none());
            assert!(resolve::<[u8; 2]>(c"GetCurrentProcessId").is_none());
            assert!(resolve::<u8>(c"LibUnknownDefinitelyMissingWinSymbolXyz").is_none());
        }
    }

    #[test]
    fn accepts_any_as_ref_cstr() {
        let direct = addr(c"GetCurrentProcessId");
        assert!(direct.is_some());
        // SAFETY: 仅比较地址位模式，不调用解析出的指针。
        let wrapped =
            unsafe { resolve::<*mut c_void>(Wrapper(c"GetCurrentProcessId")) }.map(|p| p as usize);
        assert_eq!(direct, wrapped);
    }
}

// =========================================================================
// 缓存：重复解析、LRU 淘汰、并发一致性
// =========================================================================

mod cache {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn repeated_resolution_is_stable() {
        if !dynamic_loader_available() {
            return;
        }
        for name in CORE_NAMES {
            let first = addr(name).expect("core symbol");
            for _ in 0..4 {
                assert_eq!(addr(name), Some(first), "{name:?}");
            }
        }
    }

    #[test]
    fn survives_lru_eviction_beyond_cache_capacity() {
        if !dynamic_loader_available() {
            return;
        }
        let mut first_pass = BTreeMap::new();
        for name in COMMON_NAMES {
            if let Some(target) = addr(name) {
                first_pass.insert(name.to_bytes().to_vec(), target);
            }
        }
        assert!(
            first_pass.len() > 32,
            "need > 32 resolved symbols to force eviction, got {}",
            first_pass.len()
        );

        for (name, expected) in &first_pass {
            let mut bytes = name.clone();
            bytes.push(0);
            let c_name = CStr::from_bytes_with_nul(&bytes).expect("nul terminated");
            assert_eq!(addr(c_name), Some(*expected), "{c_name:?}");
        }
    }

    #[test]
    fn concurrent_resolution_is_consistent() {
        if !dynamic_loader_available() {
            return;
        }
        let names: Vec<&'static CStr> = COMMON_NAMES.iter().take(16).copied().collect();
        let expected: Vec<Option<usize>> = names.iter().map(|name| addr(name)).collect();
        assert!(expected.iter().filter(|v| v.is_some()).count() >= 12);

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let names = names.clone();
                let expected = expected.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        for (name, want) in names.iter().zip(expected.iter()) {
                            assert_eq!(addr(name), *want, "{name:?}");
                        }
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker thread panicked");
        }
    }
}

// =========================================================================
// 进程 / 线程 / 环境
// =========================================================================

mod process {
    use super::*;

    type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
    type GetCurrentThreadIdFn = unsafe extern "system" fn() -> u32;
    type GetCurrentProcessFn = unsafe extern "system" fn() -> Handle;
    type GetModuleHandleWFn = unsafe extern "system" fn(*const u16) -> Handle;
    type GetModuleFileNameWFn = unsafe extern "system" fn(Handle, *mut u16, u32) -> u32;
    type GetEnvironmentVariableWFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;
    type GetTempPathWFn = unsafe extern "system" fn(u32, *mut u16) -> u32;
    type GetSystemDirectoryWFn = unsafe extern "system" fn(*mut u16, u32) -> u32;
    type IsDebuggerPresentFn = unsafe extern "system" fn() -> i32;
    type GetCommandLineWFn = unsafe extern "system" fn() -> *mut u16;
    type CreateThreadFn = unsafe extern "system" fn(
        *mut c_void,
        usize,
        unsafe extern "system" fn(*mut c_void) -> u32,
        *mut c_void,
        u32,
        *mut u32,
    ) -> Handle;
    type WaitForSingleObjectFn = unsafe extern "system" fn(Handle, u32) -> u32;
    type GetExitCodeThreadFn = unsafe extern "system" fn(Handle, *mut u32) -> i32;
    type CloseHandleFn = unsafe extern "system" fn(Handle) -> i32;

    static THREAD_RAN: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn thread_proc(_arg: *mut c_void) -> u32 {
        THREAD_RAN.store(7, Ordering::SeqCst);
        42
    }

    #[test]
    fn current_process_and_thread_ids() {
        if !dynamic_loader_available() {
            return;
        }
        let get_current_process_id = sym::<GetCurrentProcessIdFn>(c"GetCurrentProcessId");
        let get_current_thread_id = sym::<GetCurrentThreadIdFn>(c"GetCurrentThreadId");
        let get_current_process = sym::<GetCurrentProcessFn>(c"GetCurrentProcess");

        // SAFETY: 三个调用均无参数、无副作用。
        unsafe {
            assert_eq!(get_current_process_id(), std::process::id());
            assert!(get_current_thread_id() > 0);
            // 当前进程句柄是伪句柄，恒为 -1。
            assert_eq!(get_current_process() as isize, -1);
        }
    }

    #[test]
    fn module_handle_and_file_name_match_std() {
        if !dynamic_loader_available() {
            return;
        }
        let get_module_handle = sym::<GetModuleHandleWFn>(c"GetModuleHandleW");
        let get_module_file_name = sym::<GetModuleFileNameWFn>(c"GetModuleFileNameW");

        // SAFETY: `NULL` 模块名表示主模块；缓冲区长度如实传入。
        unsafe {
            let module = get_module_handle(core::ptr::null());
            assert!(!module.is_null(), "main module handle must not be NULL");
            assert_ne!(module, INVALID_HANDLE_VALUE);

            let mut buf = vec![0u16; 2048];
            let len = get_module_file_name(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
            assert!(len > 0, "GetModuleFileNameW returned {len}");
            let path = String::from_utf16_lossy(&buf[..len]).to_lowercase();
            let expected = std::env::current_exe().expect("current_exe");
            let expected = expected.to_string_lossy().to_lowercase();
            // 缓冲被填满时返回值不含 NUL 且可能截断，此时只比较前缀。
            if len < buf.len() {
                assert_eq!(path, expected, "main module path mismatch");
            } else {
                assert!(
                    expected.starts_with(&path),
                    "truncated module path {path} is not a prefix of {expected}"
                );
            }
        }
    }

    #[test]
    fn environment_and_directories_match_std() {
        if !dynamic_loader_available() {
            return;
        }
        let get_environment_variable = sym::<GetEnvironmentVariableWFn>(c"GetEnvironmentVariableW");
        let get_temp_path = sym::<GetTempPathWFn>(c"GetTempPathW");
        let get_system_directory = sym::<GetSystemDirectoryWFn>(c"GetSystemDirectoryW");
        let is_debugger_present = sym::<IsDebuggerPresentFn>(c"IsDebuggerPresent");
        let get_command_line = sym::<GetCommandLineWFn>(c"GetCommandLineW");

        // SAFETY: 缓冲区长度如实传入；返回的字符串均以 NUL 结尾。
        unsafe {
            let name = wide("PATH");
            let mut buf = vec![0u16; 16384];
            let len = get_environment_variable(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32)
                as usize;
            assert!(len > 0, "PATH should be present");
            let value = String::from_utf16_lossy(&buf[..len]).to_lowercase();
            let expected = std::env::var("PATH").expect("std PATH").to_lowercase();
            if len < buf.len() {
                assert_eq!(value, expected, "PATH mismatch");
            } else {
                assert!(
                    expected.starts_with(&value),
                    "truncated PATH is not a prefix"
                );
            }

            let mut temp = vec![0u16; 1024];
            let len = get_temp_path(temp.len() as u32, temp.as_mut_ptr()) as usize;
            assert!(len > 0 && len < temp.len());
            let temp_path = String::from_utf16_lossy(&temp[..len]);
            let expected = std::env::temp_dir().to_string_lossy().to_lowercase();
            assert!(
                temp_path.to_lowercase().starts_with(&expected)
                    || expected.starts_with(&temp_path.to_lowercase()),
                "GetTempPathW={temp_path} vs std temp_dir={expected}"
            );

            let mut system = vec![0u16; 1024];
            let len = get_system_directory(system.as_mut_ptr(), system.len() as u32) as usize;
            assert!(len > 0 && len < system.len());
            let system_dir = String::from_utf16_lossy(&system[..len]).to_lowercase();
            assert!(
                system_dir.contains("\\windows\\"),
                "unexpected system dir: {system_dir}"
            );

            let debugged = is_debugger_present();
            assert!(debugged == 0 || debugged == 1);

            let command_line = get_command_line();
            assert!(
                !command_line.is_null(),
                "GetCommandLineW must not return NULL"
            );
            let mut units = Vec::new();
            let mut cursor = command_line;
            // SAFETY: 命令行字符串在进程生命周期内有效，逐个读取直到 NUL。
            while *cursor != 0 {
                units.push(*cursor);
                cursor = cursor.add(1);
            }
            assert!(!units.is_empty(), "command line must not be empty");
        }
    }

    #[test]
    fn create_thread_runs_and_returns_exit_code() {
        if !dynamic_loader_available() {
            return;
        }
        let create_thread = sym::<CreateThreadFn>(c"CreateThread");
        let wait_for_single_object = sym::<WaitForSingleObjectFn>(c"WaitForSingleObject");
        let get_exit_code_thread = sym::<GetExitCodeThreadFn>(c"GetExitCodeThread");
        let close_handle = sym::<CloseHandleFn>(c"CloseHandle");

        THREAD_RAN.store(0, Ordering::SeqCst);

        // SAFETY: 线程属性为空；线程体签名符合 `LPTHREAD_START_ROUTINE`；
        // 线程句柄在等待与读取退出码后关闭。
        unsafe {
            let mut thread_id = 0u32;
            let handle = create_thread(
                core::ptr::null_mut(),
                0,
                thread_proc,
                core::ptr::null_mut(),
                0,
                &mut thread_id,
            );
            assert!(!handle.is_null(), "CreateThread failed: {}", last_error());
            assert_ne!(handle, INVALID_HANDLE_VALUE);
            assert!(thread_id > 0);

            assert_eq!(wait_for_single_object(handle, INFINITE), WAIT_OBJECT_0);
            let mut code = 0u32;
            assert_ne!(get_exit_code_thread(handle, &mut code), 0);
            assert_eq!(code, 42, "thread exit code mismatch");
            assert_eq!(
                THREAD_RAN.load(Ordering::SeqCst),
                7,
                "thread body did not run"
            );
            assert_ne!(close_handle(handle), 0);
        }
    }
}

// =========================================================================
// 文件系统
// =========================================================================

mod fs {
    use super::*;

    type CreateFileWFn =
        unsafe extern "system" fn(*const u16, u32, u32, *mut c_void, u32, u32, Handle) -> Handle;
    type ReadFileFn =
        unsafe extern "system" fn(Handle, *mut c_void, u32, *mut u32, *mut c_void) -> i32;
    type WriteFileFn =
        unsafe extern "system" fn(Handle, *const c_void, u32, *mut u32, *mut c_void) -> i32;
    type SetFilePointerExFn = unsafe extern "system" fn(Handle, i64, *mut i64, u32) -> i32;
    type GetFileSizeExFn = unsafe extern "system" fn(Handle, *mut i64) -> i32;
    type FlushFileBuffersFn = unsafe extern "system" fn(Handle) -> i32;
    type CloseHandleFn = unsafe extern "system" fn(Handle) -> i32;
    type DeleteFileWFn = unsafe extern "system" fn(*const u16) -> i32;
    type CreateDirectoryWFn = unsafe extern "system" fn(*const u16, *mut c_void) -> i32;
    type RemoveDirectoryWFn = unsafe extern "system" fn(*const u16) -> i32;
    type GetFileAttributesWFn = unsafe extern "system" fn(*const u16) -> u32;
    type MoveFileWFn = unsafe extern "system" fn(*const u16, *const u16) -> i32;
    type FindFirstFileWFn = unsafe extern "system" fn(*const u16, *mut Win32FindDataW) -> Handle;
    type FindNextFileWFn = unsafe extern "system" fn(Handle, *mut Win32FindDataW) -> i32;
    type FindCloseFn = unsafe extern "system" fn(Handle) -> i32;

    #[test]
    fn raw_write_is_readable_by_std() {
        if !dynamic_loader_available() {
            return;
        }
        let create_file = sym::<CreateFileWFn>(c"CreateFileW");
        let write_file = sym::<WriteFileFn>(c"WriteFile");
        let get_file_size = sym::<GetFileSizeExFn>(c"GetFileSizeEx");
        let flush = sym::<FlushFileBuffersFn>(c"FlushFileBuffers");
        let close_handle = sym::<CloseHandleFn>(c"CloseHandle");

        let path = temp_path("win-fs-raw-write");
        let wide = wide_path(&path);
        let payload = b"lib-unknown raw win32 write";

        // SAFETY: 路径为 NUL 结尾 UTF-16；`written` 为栈上有效可写指针。
        unsafe {
            let handle = create_file(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ,
                core::ptr::null_mut(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            );
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "CreateFileW failed: {}",
                last_error()
            );

            let mut written = 0u32;
            assert_ne!(
                write_file(
                    handle,
                    payload.as_ptr() as *const c_void,
                    payload.len() as u32,
                    &mut written,
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(written as usize, payload.len());

            let mut size = 0i64;
            assert_ne!(get_file_size(handle, &mut size), 0);
            assert_eq!(size, payload.len() as i64);

            assert_ne!(flush(handle), 0);
            assert_ne!(close_handle(handle), 0);
        }

        assert_eq!(std::fs::read(&path).expect("std read"), payload);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn std_write_is_readable_by_raw_api() {
        if !dynamic_loader_available() {
            return;
        }
        let create_file = sym::<CreateFileWFn>(c"CreateFileW");
        let read_file = sym::<ReadFileFn>(c"ReadFile");
        let set_file_pointer = sym::<SetFilePointerExFn>(c"SetFilePointerEx");
        let close_handle = sym::<CloseHandleFn>(c"CloseHandle");

        let path = temp_path("win-fs-std-write");
        let payload = b"0123456789abcdef";
        std::fs::write(&path, payload).expect("std write");
        let wide = wide_path(&path);

        // SAFETY: 路径为 NUL 结尾 UTF-16；缓冲区与长度如实传入。
        unsafe {
            let handle = create_file(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            );
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "CreateFileW failed: {}",
                last_error()
            );

            let mut buf = [0u8; 32];
            let mut read = 0u32;
            assert_ne!(
                read_file(
                    handle,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut read,
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(read as usize, payload.len());
            assert_eq!(&buf[..payload.len()], payload);

            // 定位到末尾后读取应返回 0 字节。
            let mut new_pos = 0i64;
            assert_ne!(
                set_file_pointer(handle, payload.len() as i64, &mut new_pos, FILE_BEGIN),
                0
            );
            assert_eq!(new_pos, payload.len() as i64);
            let mut eof = 0u32;
            assert_ne!(
                read_file(
                    handle,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut eof,
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(eof, 0, "reading at EOF must yield 0 bytes");

            assert_ne!(close_handle(handle), 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn directory_operations_match_std() {
        if !dynamic_loader_available() {
            return;
        }
        let create_directory = sym::<CreateDirectoryWFn>(c"CreateDirectoryW");
        let remove_directory = sym::<RemoveDirectoryWFn>(c"RemoveDirectoryW");
        let get_file_attributes = sym::<GetFileAttributesWFn>(c"GetFileAttributesW");
        let delete_file = sym::<DeleteFileWFn>(c"DeleteFileW");
        let move_file = sym::<MoveFileWFn>(c"MoveFileW");

        let dir = temp_path("win-fs-dir");
        let wide_dir = wide_path(&dir);

        // SAFETY: 路径均为 NUL 结尾 UTF-16；安全属性为空。
        unsafe {
            assert_ne!(
                create_directory(wide_dir.as_ptr(), core::ptr::null_mut()),
                0,
                "CreateDirectoryW failed: {}",
                last_error()
            );
            assert!(std::fs::metadata(&dir).expect("stat").is_dir());

            let file = dir.join("entry.bin");
            std::fs::write(&file, b"x").expect("write entry");
            let renamed = dir.join("renamed.bin");
            let (wide_file, wide_renamed) = (wide_path(&file), wide_path(&renamed));

            assert_ne!(move_file(wide_file.as_ptr(), wide_renamed.as_ptr()), 0);
            assert!(!file.exists());
            assert!(renamed.exists());

            let attributes = get_file_attributes(wide_renamed.as_ptr());
            assert_ne!(attributes, INVALID_FILE_ATTRIBUTES);
            // FILE_ATTRIBUTE_DIRECTORY = 0x10
            assert_eq!(
                attributes & 0x10,
                0,
                "regular file must not have DIRECTORY flag"
            );

            assert_ne!(delete_file(wide_renamed.as_ptr()), 0);
            assert!(std::fs::metadata(&renamed).is_err());

            assert_ne!(remove_directory(wide_dir.as_ptr()), 0);
            assert!(std::fs::metadata(&dir).is_err());

            // 错误路径：不存在的文件与目录。
            let (rc, code) = call_with_last_error(|| get_file_attributes(wide_dir.as_ptr()));
            assert_eq!(rc, INVALID_FILE_ATTRIBUTES);
            assert!(
                code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND,
                "unexpected error code: {code}"
            );

            let (rc, code) = call_with_last_error(|| delete_file(wide_renamed.as_ptr()));
            assert_eq!(rc, 0);
            assert!(
                code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND,
                "unexpected error code: {code}"
            );
        }
    }

    #[test]
    fn find_first_file_matches_std_read_dir() {
        if !dynamic_loader_available() {
            return;
        }
        let find_first = sym::<FindFirstFileWFn>(c"FindFirstFileW");
        let find_next = sym::<FindNextFileWFn>(c"FindNextFileW");
        let find_close = sym::<FindCloseFn>(c"FindClose");

        let dir = temp_path("win-fs-find");
        std::fs::create_dir(&dir).expect("create dir");
        for name in ["alpha.txt", "beta.txt", "gamma.bin"] {
            std::fs::write(dir.join(name), b"x").expect("write entry");
        }
        let pattern = wide(&format!("{}\\*", dir.display()));

        let mut found = std::collections::BTreeSet::new();
        // SAFETY: 模式串为 NUL 结尾 UTF-16；`data` 为栈上有效可写结构；
        // 枚举句柄由 `FindClose` 释放。
        unsafe {
            let mut data: Win32FindDataW = core::mem::zeroed();
            let handle = find_first(pattern.as_ptr(), &mut data);
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "FindFirstFileW failed: {}",
                last_error()
            );
            loop {
                let name = find_data_name(&data);
                if name != "." && name != ".." {
                    found.insert(name);
                }
                let more = find_next(handle, &mut data);
                if more == 0 {
                    let code = last_error();
                    assert_eq!(code, ERROR_NO_MORE_FILES, "unexpected enumeration end code");
                    break;
                }
            }
            assert_ne!(find_close(handle), 0);
        }

        let expected: std::collections::BTreeSet<String> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(found, expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_paths_report_expected_codes() {
        if !dynamic_loader_available() {
            return;
        }
        let create_file = sym::<CreateFileWFn>(c"CreateFileW");
        let read_file = sym::<ReadFileFn>(c"ReadFile");
        let close_handle = sym::<CloseHandleFn>(c"CloseHandle");

        let path = temp_path("win-fs-errors");
        std::fs::write(&path, b"data").expect("write");
        let wide_file = wide_path(&path);
        let missing = wide("C:\\definitely\\not\\existing\\lib-unknown.bin");

        // SAFETY: 路径为 NUL 结尾 UTF-16；缓冲区长度如实传入。
        unsafe {
            // 只写句柄上读取必须失败。
            let handle = create_file(
                wide_file.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            );
            assert_ne!(handle, INVALID_HANDLE_VALUE);
            let mut buf = [0u8; 4];
            let mut read = 0u32;
            let (rc, code) = call_with_last_error(|| {
                read_file(
                    handle,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut read,
                    core::ptr::null_mut(),
                )
            });
            assert_eq!(rc, 0);
            assert_eq!(code, ERROR_ACCESS_DENIED);
            assert_ne!(close_handle(handle), 0);

            // 打开不存在的文件。
            let (handle, code) = call_with_last_error(|| {
                create_file(
                    missing.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ,
                    core::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    core::ptr::null_mut(),
                )
            });
            assert_eq!(handle, INVALID_HANDLE_VALUE);
            assert!(
                code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND,
                "unexpected error code: {code}"
            );

            // 注意：`-1` 是「当前进程」伪句柄（GetCurrentProcess），CloseHandle 对它
            // 会返回成功，因此不能用它验证 ERROR_INVALID_HANDLE；而重复关闭真实句柄
            // 又会与并发用例争用句柄值。错误码覆盖已由上面的 ERROR_ACCESS_DENIED /
            // ERROR_FILE_NOT_FOUND 分支完成。
        }
        let _ = std::fs::remove_file(&path);
    }
}

// =========================================================================
// 内存分配
// =========================================================================

mod mem {
    use super::*;

    type GetProcessHeapFn = unsafe extern "system" fn() -> Handle;
    type HeapAllocFn = unsafe extern "system" fn(Handle, u32, usize) -> *mut c_void;
    type HeapReAllocFn = unsafe extern "system" fn(Handle, u32, *mut c_void, usize) -> *mut c_void;
    type HeapFreeFn = unsafe extern "system" fn(Handle, u32, *mut c_void) -> i32;
    type HeapSizeFn = unsafe extern "system" fn(Handle, u32, *const c_void) -> usize;
    type VirtualAllocFn = unsafe extern "system" fn(*mut c_void, usize, u32, u32) -> *mut c_void;
    type VirtualFreeFn = unsafe extern "system" fn(*mut c_void, usize, u32) -> i32;
    type VirtualProtectFn = unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32;
    type RtlZeroMemoryFn = unsafe extern "system" fn(*mut c_void, usize);
    type RtlMoveMemoryFn = unsafe extern "system" fn(*mut c_void, *const c_void, usize);
    type RtlFillMemoryFn = unsafe extern "system" fn(*mut c_void, usize, u8);
    type RtlAllocateHeapFn = unsafe extern "system" fn(Handle, u32, usize) -> *mut c_void;
    type RtlFreeHeapFn = unsafe extern "system" fn(Handle, u32, *mut c_void) -> u8;

    #[test]
    fn heap_alloc_zeroes_and_roundtrips() {
        if !dynamic_loader_available() {
            return;
        }
        let get_process_heap = sym::<GetProcessHeapFn>(c"GetProcessHeap");
        let heap_alloc = sym::<HeapAllocFn>(c"HeapAlloc");
        let heap_size = sym::<HeapSizeFn>(c"HeapSize");
        let heap_free = sym::<HeapFreeFn>(c"HeapFree");

        // SAFETY: 进程默认堆句柄有效；分配块在读取后释放。
        unsafe {
            let heap = get_process_heap();
            assert!(!heap.is_null(), "GetProcessHeap returned NULL");

            let len = 4096usize;
            let block = heap_alloc(heap, HEAP_ZERO_MEMORY, len);
            assert!(!block.is_null(), "HeapAlloc failed: {}", last_error());
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(
                bytes.iter().all(|&b| b == 0),
                "HEAP_ZERO_MEMORY must zero the block"
            );
            assert!(heap_size(heap, 0, block) >= len);

            core::ptr::write_bytes(block as *mut u8, 0xAB, len);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(bytes.iter().all(|&b| b == 0xAB));
            assert_ne!(heap_free(heap, 0, block), 0);
        }
    }

    #[test]
    fn heap_realloc_preserves_contents() {
        if !dynamic_loader_available() {
            return;
        }
        let get_process_heap = sym::<GetProcessHeapFn>(c"GetProcessHeap");
        let heap_alloc = sym::<HeapAllocFn>(c"HeapAlloc");
        let heap_realloc = sym::<HeapReAllocFn>(c"HeapReAlloc");
        let heap_free = sym::<HeapFreeFn>(c"HeapFree");

        // SAFETY: 堆句柄有效；扩容后校验前 16 字节，最后释放。
        unsafe {
            let heap = get_process_heap();
            let block = heap_alloc(heap, 0, 16);
            assert!(!block.is_null());
            core::ptr::copy_nonoverlapping(b"0123456789abcdef".as_ptr(), block as *mut u8, 16);

            let grown = heap_realloc(heap, 0, block, 4096);
            assert!(!grown.is_null(), "HeapReAlloc failed: {}", last_error());
            let bytes = core::slice::from_raw_parts(grown as *const u8, 16);
            assert_eq!(bytes, b"0123456789abcdef");
            assert_ne!(heap_free(heap, 0, grown), 0);
        }
    }

    #[test]
    fn rtl_allocate_heap_and_memory_helpers() {
        if !dynamic_loader_available() {
            return;
        }
        let get_process_heap = sym::<GetProcessHeapFn>(c"GetProcessHeap");
        let rtl_allocate_heap = sym::<RtlAllocateHeapFn>(c"RtlAllocateHeap");
        let rtl_free_heap = sym::<RtlFreeHeapFn>(c"RtlFreeHeap");
        let rtl_zero_memory = sym::<RtlZeroMemoryFn>(c"RtlZeroMemory");
        let rtl_move_memory = sym::<RtlMoveMemoryFn>(c"RtlMoveMemory");
        let rtl_fill_memory = sym::<RtlFillMemoryFn>(c"RtlFillMemory");

        // SAFETY: 堆句柄有效；`RtlMoveMemory` 允许重叠；块在读取后释放。
        unsafe {
            let heap = get_process_heap();
            let len = 64usize;
            let block = rtl_allocate_heap(heap, HEAP_ZERO_MEMORY, len);
            assert!(!block.is_null(), "RtlAllocateHeap failed: {}", last_error());

            rtl_fill_memory(block, len, 0x5A);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(bytes.iter().all(|&b| b == 0x5A));

            // 重叠拷贝：dst = buf + 2，src = buf，n = 6。
            let mut buf = *b"abcdefgh";
            rtl_move_memory(
                buf.as_mut_ptr().add(2) as *mut c_void,
                buf.as_ptr() as *const c_void,
                6,
            );
            assert_eq!(&buf, b"ababcdef");

            rtl_zero_memory(block, len);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(bytes.iter().all(|&b| b == 0));

            assert_ne!(rtl_free_heap(heap, 0, block), 0);
        }
    }

    #[test]
    fn virtual_alloc_protect_and_free() {
        if !dynamic_loader_available() {
            return;
        }
        let virtual_alloc = sym::<VirtualAllocFn>(c"VirtualAlloc");
        let virtual_protect = sym::<VirtualProtectFn>(c"VirtualProtect");
        let virtual_free = sym::<VirtualFreeFn>(c"VirtualFree");

        let len = 4096usize;
        // SAFETY: 匿名 RW 提交区；写满后改为只读再改回，最后释放。
        unsafe {
            let block = virtual_alloc(
                core::ptr::null_mut(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            assert!(!block.is_null(), "VirtualAlloc failed: {}", last_error());
            core::ptr::write_bytes(block as *mut u8, 0x3C, len);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(bytes.iter().all(|&b| b == 0x3C));

            let mut old = 0u32;
            assert_ne!(virtual_protect(block, len, PAGE_READONLY, &mut old), 0);
            assert_eq!(old, PAGE_READWRITE);
            // 只读后仍可读取。
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert_eq!(bytes[0], 0x3C);

            assert_ne!(virtual_protect(block, len, PAGE_READWRITE, &mut old), 0);
            assert_ne!(virtual_free(block, 0, MEM_RELEASE), 0);
        }
    }
}

// =========================================================================
// 时钟
// =========================================================================

mod clock {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    type GetTickCountFn = unsafe extern "system" fn() -> u32;
    type GetTickCount64Fn = unsafe extern "system" fn() -> u64;
    type GetSystemTimeAsFileTimeFn = unsafe extern "system" fn(*mut FileTime);
    type QueryPerformanceCounterFn = unsafe extern "system" fn(*mut i64) -> i32;
    type QueryPerformanceFrequencyFn = unsafe extern "system" fn(*mut i64) -> i32;
    type SleepFn = unsafe extern "system" fn(u32);

    /// `FILETIME` 起点（1601-01-01）与 Unix 纪元之间的 100ns 间隔数。
    const FILETIME_UNIX_OFFSET: u64 = 116_444_736_000_000_000;

    #[test]
    fn system_time_matches_std() {
        if !dynamic_loader_available() {
            return;
        }
        let get_system_time = sym::<GetSystemTimeAsFileTimeFn>(c"GetSystemTimeAsFileTime");

        let mut ft = FileTime { low: 0, high: 0 };
        // SAFETY: `ft` 为栈上有效可写结构。
        unsafe { get_system_time(&mut ft) };
        let ticks = (u64::from(ft.high) << 32) | u64::from(ft.low);
        assert!(
            ticks > FILETIME_UNIX_OFFSET,
            "implausible FILETIME: {ticks}"
        );
        let unix_secs = (ticks - FILETIME_UNIX_OFFSET) / 10_000_000;
        let reference = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_secs();
        assert!(
            (unix_secs as i64 - reference as i64).abs() <= 5,
            "GetSystemTimeAsFileTime={unix_secs} vs SystemTime={reference}"
        );
    }

    #[test]
    fn tick_count_and_qpc_are_monotonic() {
        if !dynamic_loader_available() {
            return;
        }
        let get_tick_count = sym::<GetTickCountFn>(c"GetTickCount");
        let get_tick_count64 = sym::<GetTickCount64Fn>(c"GetTickCount64");
        let query_counter = sym::<QueryPerformanceCounterFn>(c"QueryPerformanceCounter");
        let query_frequency = sym::<QueryPerformanceFrequencyFn>(c"QueryPerformanceFrequency");
        let sleep = sym::<SleepFn>(c"Sleep");

        // SAFETY: 计数器与频率均为栈上有效可写指针；`Sleep` 只按值传参。
        unsafe {
            let first = get_tick_count64();
            let mut counter = 0i64;
            assert_ne!(
                query_counter(&mut counter),
                0,
                "QueryPerformanceCounter failed"
            );
            let mut frequency = 0i64;
            assert_ne!(query_frequency(&mut frequency), 0);
            assert!(frequency > 0, "QPC frequency must be positive");
            let first_counter = counter;

            sleep(5);

            let second = get_tick_count64();
            assert!(second >= first, "GetTickCount64 went backwards");
            assert!(get_tick_count() > 0 || first == 0);
            assert_ne!(query_counter(&mut counter), 0);
            assert!(counter > first_counter, "QPC must advance after Sleep");
        }
    }
}

// =========================================================================
// 网络（Winsock loopback 真实往返）
// =========================================================================

mod net {
    use super::*;

    type WSAStartupFn = unsafe extern "system" fn(u16, *mut c_void) -> c_int;
    type WSACleanupFn = unsafe extern "system" fn() -> c_int;
    type SocketFn = unsafe extern "system" fn(c_int, c_int, c_int) -> Socket;
    type SetsockoptFn =
        unsafe extern "system" fn(Socket, c_int, c_int, *const c_char, c_int) -> c_int;
    type BindFn = unsafe extern "system" fn(Socket, *const c_void, c_int) -> c_int;
    type ListenFn = unsafe extern "system" fn(Socket, c_int) -> c_int;
    type AcceptFn = unsafe extern "system" fn(Socket, *mut c_void, *mut c_int) -> Socket;
    type ConnectFn = unsafe extern "system" fn(Socket, *const c_void, c_int) -> c_int;
    type SendFn = unsafe extern "system" fn(Socket, *const c_char, c_int, c_int) -> c_int;
    type RecvFn = unsafe extern "system" fn(Socket, *mut c_char, c_int, c_int) -> c_int;
    type SendtoFn = unsafe extern "system" fn(
        Socket,
        *const c_char,
        c_int,
        c_int,
        *const c_void,
        c_int,
    ) -> c_int;
    type RecvfromFn = unsafe extern "system" fn(
        Socket,
        *mut c_char,
        c_int,
        c_int,
        *mut c_void,
        *mut c_int,
    ) -> c_int;
    type ClosesocketFn = unsafe extern "system" fn(Socket) -> c_int;
    type GetsocknameFn = unsafe extern "system" fn(Socket, *mut c_void, *mut c_int) -> c_int;
    type WSAGetLastErrorFn = unsafe extern "system" fn() -> c_int;
    type InetAddrFn = unsafe extern "system" fn(*const c_char) -> u32;
    type InetNtoaFn = unsafe extern "system" fn(u32) -> *mut c_char;
    type HtonsFn = unsafe extern "system" fn(u16) -> u16;
    type GetaddrinfoFn = unsafe extern "system" fn(
        *const c_char,
        *const c_char,
        *const c_void,
        *mut *mut c_void,
    ) -> c_int;
    type FreeaddrinfoFn = unsafe extern "system" fn(*mut c_void);

    /// `WSADATA` 最大 400 字节（x64），这里给足余量并保证 8 字节对齐。
    #[repr(align(8))]
    struct WsaData([u8; 512]);

    fn startup() -> WsaData {
        let wsa_startup = sym::<WSAStartupFn>(c"WSAStartup");
        let mut data = WsaData([0u8; 512]);
        // SAFETY: `data` 远大于 `WSADATA`；请求版本 2.2。
        let rc = unsafe { wsa_startup(0x0202, data.0.as_mut_ptr() as *mut c_void) };
        assert_eq!(rc, 0, "WSAStartup failed: {rc}");
        data
    }

    fn cleanup() {
        let wsa_cleanup = sym::<WSACleanupFn>(c"WSACleanup");
        // SAFETY: 无参数、无副作用。
        assert_eq!(unsafe { wsa_cleanup() }, 0);
    }

    #[test]
    fn tcp_loopback_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let _wsa = startup();
        let socket = sym::<SocketFn>(c"socket");
        let setsockopt = sym::<SetsockoptFn>(c"setsockopt");
        let bind = sym::<BindFn>(c"bind");
        let listen = sym::<ListenFn>(c"listen");
        let accept = sym::<AcceptFn>(c"accept");
        let connect = sym::<ConnectFn>(c"connect");
        let send = sym::<SendFn>(c"send");
        let recv = sym::<RecvFn>(c"recv");
        let getsockname = sym::<GetsocknameFn>(c"getsockname");
        let closesocket = sym::<ClosesocketFn>(c"closesocket");
        let wsa_get_last_error = sym::<WSAGetLastErrorFn>(c"WSAGetLastError");

        let addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 所有地址与缓冲区均位于栈上且在调用期间有效；套接字用完即关闭。
        unsafe {
            let server = socket(AF_INET, SOCK_STREAM, 0);
            assert_ne!(
                server,
                INVALID_SOCKET,
                "socket failed: {}",
                wsa_get_last_error()
            );

            let enable: c_int = 1;
            assert_eq!(
                setsockopt(
                    server,
                    SOL_SOCKET,
                    SO_REUSEADDR,
                    &enable as *const c_int as *const c_char,
                    core::mem::size_of::<c_int>() as c_int,
                ),
                0
            );
            assert_eq!(
                bind(server, addr.as_ptr() as *const c_void, addr.len() as c_int),
                0
            );
            assert_eq!(listen(server, 4), 0);

            // 绑定端口 0 由内核分配，再用 `getsockname` 取回实际端口，
            // 避免「先探测空闲端口再绑定」与其他测试的竞态。
            let mut local = [0u8; 16];
            let mut local_len = local.len() as c_int;
            assert_eq!(
                getsockname(server, local.as_mut_ptr() as *mut c_void, &mut local_len),
                0
            );
            assert_eq!(local_len, 16);
            let server_port = sockaddr_port(&local);
            assert!(server_port != 0, "bound port must be filled in");

            let client = socket(AF_INET, SOCK_STREAM, 0);
            assert_ne!(client, INVALID_SOCKET);
            assert_eq!(
                connect(
                    client,
                    local.as_ptr() as *const c_void,
                    local.len() as c_int
                ),
                0,
                "connect failed: {}",
                wsa_get_last_error()
            );

            let mut peer = [0u8; 32];
            let mut peer_len = peer.len() as c_int;
            let conn = accept(server, peer.as_mut_ptr() as *mut c_void, &mut peer_len);
            assert_ne!(
                conn,
                INVALID_SOCKET,
                "accept failed: {}",
                wsa_get_last_error()
            );
            assert!(peer_len >= 16, "accept addrlen too small: {peer_len}");
            // `accept` 回写的是对端（客户端）地址：IP 必须是回环地址，
            // 端口是客户端临时端口，既非 0 也不等于监听端口。
            assert_eq!(&peer[4..8], &LOOPBACK, "peer address must be loopback");
            let peer_port = sockaddr_port(&peer);
            assert!(peer_port != 0, "peer port must be filled in");
            assert_ne!(
                peer_port, server_port,
                "peer port must be the client ephemeral port"
            );

            assert_eq!(send(client, b"ping".as_ptr() as *const c_char, 4, 0), 4);
            let mut buf = [0u8; 16];
            assert_eq!(
                recv(conn, buf.as_mut_ptr() as *mut c_char, buf.len() as c_int, 0),
                4
            );
            assert_eq!(&buf[..4], b"ping");

            assert_eq!(send(conn, b"pong".as_ptr() as *const c_char, 4, 0), 4);
            assert_eq!(
                recv(
                    client,
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len() as c_int,
                    0
                ),
                4
            );
            assert_eq!(&buf[..4], b"pong");

            assert_eq!(closesocket(conn), 0);
            assert_eq!(closesocket(client), 0);
            assert_eq!(closesocket(server), 0);
        }
        cleanup();
    }

    #[test]
    fn udp_loopback_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let _wsa = startup();
        let socket = sym::<SocketFn>(c"socket");
        let bind = sym::<BindFn>(c"bind");
        let sendto = sym::<SendtoFn>(c"sendto");
        let recvfrom = sym::<RecvfromFn>(c"recvfrom");
        let getsockname = sym::<GetsocknameFn>(c"getsockname");
        let closesocket = sym::<ClosesocketFn>(c"closesocket");

        let addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 地址与缓冲区位于栈上且在调用期间有效；套接字用完即关闭。
        unsafe {
            let server = socket(AF_INET, SOCK_DGRAM, 0);
            assert_ne!(server, INVALID_SOCKET);
            assert_eq!(
                bind(server, addr.as_ptr() as *const c_void, addr.len() as c_int),
                0
            );

            // 内核分配端口后用 `getsockname` 取回，避免空闲端口探测竞态。
            let mut local = [0u8; 16];
            let mut local_len = local.len() as c_int;
            assert_eq!(
                getsockname(server, local.as_mut_ptr() as *mut c_void, &mut local_len),
                0
            );
            assert_eq!(local_len, 16);
            let server_port = sockaddr_port(&local);
            assert!(server_port != 0, "bound port must be filled in");

            let client = socket(AF_INET, SOCK_DGRAM, 0);
            assert_ne!(client, INVALID_SOCKET);
            assert_eq!(
                sendto(
                    client,
                    b"udp".as_ptr() as *const c_char,
                    3,
                    0,
                    local.as_ptr() as *const c_void,
                    local.len() as c_int,
                ),
                3
            );

            let mut buf = [0u8; 16];
            let mut from = [0u8; 32];
            let mut from_len = from.len() as c_int;
            let got = recvfrom(
                server,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_int,
                0,
                from.as_mut_ptr() as *mut c_void,
                &mut from_len,
            );
            assert_eq!(got, 3);
            assert_eq!(&buf[..3], b"udp");
            let source_port = sockaddr_port(&from);
            assert!(source_port != 0, "source port must be filled in");
            assert_ne!(source_port, server_port);

            assert_eq!(closesocket(client), 0);
            assert_eq!(closesocket(server), 0);
        }
        cleanup();
    }

    #[test]
    fn address_helpers_and_error_codes() {
        if !dynamic_loader_available() {
            return;
        }
        let _wsa = startup();
        let socket = sym::<SocketFn>(c"socket");
        let bind = sym::<BindFn>(c"bind");
        let accept = sym::<AcceptFn>(c"accept");
        let connect = sym::<ConnectFn>(c"connect");
        let send = sym::<SendFn>(c"send");
        let closesocket = sym::<ClosesocketFn>(c"closesocket");
        let wsa_get_last_error = sym::<WSAGetLastErrorFn>(c"WSAGetLastError");
        let inet_addr = sym::<InetAddrFn>(c"inet_addr");
        let inet_ntoa = sym::<InetNtoaFn>(c"inet_ntoa");
        let htons = sym::<HtonsFn>(c"htons");
        let ntohs = sym::<HtonsFn>(c"ntohs");

        let mut addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 文本为 NUL 结尾字符串；地址缓冲区位于栈上。
        unsafe {
            // 先绑定一个不出来 listen 的 holder 占住端口：直接对 `free_port()`
            // 返回的空闲端口发起 connect 会与并行测试产生端口复用竞态。
            let mut holder = INVALID_SOCKET;
            for _ in 0..8 {
                let candidate = sockaddr_in(LOOPBACK, resolve_common::free_port());
                let probe = socket(AF_INET, SOCK_STREAM, 0);
                assert_ne!(probe, INVALID_SOCKET);
                if bind(
                    probe,
                    candidate.as_ptr() as *const c_void,
                    candidate.len() as c_int,
                ) == 0
                {
                    holder = probe;
                    addr = candidate;
                    break;
                }
                assert_eq!(closesocket(probe), 0);
            }
            assert_ne!(holder, INVALID_SOCKET, "failed to reserve a local port");

            assert_eq!(
                inet_addr(c"127.0.0.1".as_ptr()),
                u32::from_ne_bytes(LOOPBACK)
            );
            assert_eq!(inet_addr(c"not-an-ip".as_ptr()), u32::MAX);

            let text = inet_ntoa(u32::from_ne_bytes(LOOPBACK));
            assert!(!text.is_null(), "inet_ntoa returned NULL");
            assert_eq!(CStr::from_ptr(text).to_bytes(), b"127.0.0.1");

            assert_eq!(htons(0x1234), 0x1234u16.swap_bytes());
            assert_eq!(ntohs(htons(0xBEEF)), 0xBEEF);

            // 错误路径。
            assert_eq!(socket(9999, SOCK_STREAM, 0), INVALID_SOCKET);
            assert_eq!(wsa_get_last_error(), WSAEAFNOSUPPORT);

            assert_eq!(
                bind(
                    INVALID_SOCKET,
                    addr.as_ptr() as *const c_void,
                    addr.len() as c_int
                ),
                SOCKET_ERROR
            );
            assert_eq!(wsa_get_last_error(), WSAENOTSOCK);

            let mut peer = [0u8; 32];
            let mut peer_len = peer.len() as c_int;
            assert_eq!(
                accept(
                    INVALID_SOCKET,
                    peer.as_mut_ptr() as *mut c_void,
                    &mut peer_len
                ),
                INVALID_SOCKET
            );
            assert_eq!(wsa_get_last_error(), WSAENOTSOCK);

            assert_eq!(
                send(INVALID_SOCKET, b"x".as_ptr() as *const c_char, 1, 0),
                SOCKET_ERROR
            );
            assert_eq!(wsa_get_last_error(), WSAENOTSOCK);

            // 连接到无人监听的端口。
            let client = socket(AF_INET, SOCK_STREAM, 0);
            assert_ne!(client, INVALID_SOCKET);
            assert_eq!(
                connect(client, addr.as_ptr() as *const c_void, addr.len() as c_int),
                SOCKET_ERROR
            );
            assert_eq!(wsa_get_last_error(), WSAECONNREFUSED);
            assert_eq!(closesocket(client), 0);
            assert_eq!(closesocket(holder), 0);
        }
        cleanup();
    }

    #[test]
    fn getaddrinfo_resolves_localhost() {
        if !dynamic_loader_available() {
            return;
        }
        let _wsa = startup();
        let getaddrinfo = sym::<GetaddrinfoFn>(c"getaddrinfo");
        let freeaddrinfo = sym::<FreeaddrinfoFn>(c"freeaddrinfo");

        let mut head: *mut c_void = core::ptr::null_mut();
        // SAFETY: 主机名与服务名为 NUL 结尾字符串；结果链表由 `freeaddrinfo` 释放。
        unsafe {
            let rc = getaddrinfo(
                c"localhost".as_ptr(),
                c"80".as_ptr(),
                core::ptr::null(),
                &mut head,
            );
            assert_eq!(rc, 0, "getaddrinfo failed: {rc}");
            assert!(!head.is_null(), "getaddrinfo returned empty list");

            let mut entries = 0usize;
            let mut saw_inet = false;
            let mut cursor = head as usize;
            let word = core::mem::size_of::<usize>();
            while cursor != 0 {
                // Windows / Wine 返回的链表不保证按 Rust 的 `AddrInfo` 对齐要求排列，
                // 因此逐字段非对齐读取，避免 misaligned pointer panic。
                let family = core::ptr::read_unaligned((cursor + 4) as *const c_int);
                let addrlen = core::ptr::read_unaligned((cursor + 16) as *const usize);
                let addr =
                    core::ptr::read_unaligned((cursor + 16 + 2 * word) as *const *mut c_void);
                let next = core::ptr::read_unaligned((cursor + 16 + 3 * word) as *const usize);
                assert!(addrlen >= 16, "ai_addrlen too small: {addrlen}");
                assert!(!addr.is_null(), "ai_addr must not be NULL");
                let sa_family = core::ptr::read_unaligned(addr as *const u16);
                assert_eq!(
                    sa_family as c_int, family,
                    "sa_family / ai_family mismatch (struct layout?)"
                );
                if family == AF_INET || family == 23 {
                    saw_inet = true;
                }
                entries += 1;
                cursor = next;
            }
            assert!(entries >= 1);
            assert!(saw_inet, "localhost should resolve to an IPv4/IPv6 address");
            freeaddrinfo(head);
        }
        cleanup();
    }
}

// =========================================================================
// 系统特有：NT / 转发导出 / 字符串转换
// =========================================================================

mod system {
    use super::*;

    type RtlGetVersionFn = unsafe extern "system" fn(*mut OsVersionInfoW) -> i32;
    type GlobalMemoryStatusExFn = unsafe extern "system" fn(*mut MemoryStatusEx) -> i32;
    type InitializeSListHeadFn = unsafe extern "system" fn(*mut SListHeader);
    type InterlockedPushEntrySListFn =
        unsafe extern "system" fn(*mut SListHeader, *mut SListEntry) -> *mut SListEntry;
    type InterlockedPopEntrySListFn =
        unsafe extern "system" fn(*mut SListHeader) -> *mut SListEntry;
    type MultiByteToWideCharFn =
        unsafe extern "system" fn(u32, u32, *const c_char, c_int, *mut u16, c_int) -> c_int;
    type WideCharToMultiByteFn = unsafe extern "system" fn(
        u32,
        u32,
        *const u16,
        c_int,
        *mut c_char,
        c_int,
        *const c_char,
        *mut i32,
    ) -> c_int;
    type LstrlenWFn = unsafe extern "system" fn(*const u16) -> c_int;
    type LstrcmpWFn = unsafe extern "system" fn(*const u16, *const u16) -> c_int;
    type CompareStringOrdinalFn =
        unsafe extern "system" fn(*const u16, c_int, *const u16, c_int, i32) -> c_int;

    #[test]
    fn rtl_get_version_reports_nt_version() {
        if !dynamic_loader_available() {
            return;
        }
        let rtl_get_version = sym::<RtlGetVersionFn>(c"RtlGetVersion");

        // SAFETY: `OsVersionInfoW` 全字段为整数/数组，全零是合法初始状态；
        // `dwOSVersionInfoSize` 紧接着被显式赋值。
        let mut info: OsVersionInfoW = unsafe { core::mem::zeroed() };
        info.os_version_info_size = core::mem::size_of::<OsVersionInfoW>() as u32;
        // SAFETY: `info` 为栈上有效可写结构，`dwOSVersionInfoSize` 已按约定填写。
        let status = unsafe { rtl_get_version(&mut info) };
        assert_eq!(status, 0, "RtlGetVersion failed: {status}");
        assert!(
            info.major_version >= 6,
            "unexpected NT major version: {}",
            info.major_version
        );
        assert!(info.build_number > 0);
    }

    #[test]
    fn global_memory_status_reports_physical_memory() {
        if !dynamic_loader_available() {
            return;
        }
        let global_memory_status = sym::<GlobalMemoryStatusExFn>(c"GlobalMemoryStatusEx");

        // SAFETY: `MemoryStatusEx` 全字段为整数，全零是合法初始状态；
        // `dwLength` 紧接着被显式赋值。
        let mut status: MemoryStatusEx = unsafe { core::mem::zeroed() };
        status.length = core::mem::size_of::<MemoryStatusEx>() as u32;
        // SAFETY: `status` 为栈上有效可写结构，`dwLength` 已按约定填写。
        let ok = unsafe { global_memory_status(&mut status) };
        assert_ne!(ok, 0, "GlobalMemoryStatusEx failed: {}", last_error());
        assert!(
            status.total_phys > 0,
            "total physical memory must be positive"
        );
        assert!(status.avail_phys <= status.total_phys);
        assert!(status.memory_load <= 100);
    }

    #[test]
    fn slist_push_and_pop_use_forwarded_exports() {
        if !dynamic_loader_available() {
            return;
        }
        let initialize_slist_head = sym::<InitializeSListHeadFn>(c"InitializeSListHead");
        let push_entry = sym::<InterlockedPushEntrySListFn>(c"InterlockedPushEntrySList");
        let pop_entry = sym::<InterlockedPopEntrySListFn>(c"InterlockedPopEntrySList");

        let mut header = SListHeader([0; 2]);
        let mut node = SListEntry {
            next: core::ptr::null_mut(),
        };
        // SAFETY: `header` 满足 16 字节对齐要求；`node` 为栈上有效节点。
        unsafe {
            initialize_slist_head(&mut header);
            assert!(pop_entry(&mut header).is_null(), "empty list must pop NULL");

            let pushed = push_entry(&mut header, &mut node);
            assert!(pushed.is_null(), "first push returns NULL (previous head)");

            let popped = pop_entry(&mut header);
            assert_eq!(
                popped, &mut node as *mut SListEntry,
                "pop must return the pushed node"
            );
            assert!(pop_entry(&mut header).is_null(), "list must be empty again");
        }
    }

    #[test]
    fn unicode_conversion_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let multi_byte_to_wide = sym::<MultiByteToWideCharFn>(c"MultiByteToWideChar");
        let wide_to_multi_byte = sym::<WideCharToMultiByteFn>(c"WideCharToMultiByte");
        let lstrlen = sym::<LstrlenWFn>(c"lstrlenW");
        let lstrcmp = sym::<LstrcmpWFn>(c"lstrcmpW");
        let compare_string_ordinal = sym::<CompareStringOrdinalFn>(c"CompareStringOrdinal");

        let text = c"lib-unknown \xE4\xB8\xAD\xE6\x96\x87";
        let wide_text = wide("lib-unknown 中文");

        // SAFETY: 缓冲区长度如实传入；UTF-16 与 UTF-8 转换均按 CP_UTF8 进行。
        unsafe {
            let needed =
                multi_byte_to_wide(CP_UTF8, 0, text.as_ptr(), -1, core::ptr::null_mut(), 0);
            assert!(needed > 0, "MultiByteToWideChar failed: {}", last_error());

            let mut wide_buf = vec![0u16; needed as usize];
            let written =
                multi_byte_to_wide(CP_UTF8, 0, text.as_ptr(), -1, wide_buf.as_mut_ptr(), needed);
            assert_eq!(written, needed);
            assert_eq!(wide_buf, wide_text);

            assert_eq!(lstrlen(wide_text.as_ptr()) as usize, wide_text.len() - 1);
            assert_eq!(lstrcmp(wide_text.as_ptr(), wide_text.as_ptr()), 0);
            assert!(lstrcmp(wide_text.as_ptr(), wide("other").as_ptr()) != 0);

            // CompareStringOrdinal：忽略大小写时 "ABC" 与 "abc" 相等（CSTR_EQUAL = 2）。
            let upper = wide("ABC");
            let lower = wide("abc");
            assert_eq!(
                compare_string_ordinal(upper.as_ptr(), 3, lower.as_ptr(), 3, 1),
                CSTR_EQUAL
            );
            assert_ne!(
                compare_string_ordinal(upper.as_ptr(), 3, lower.as_ptr(), 3, 0),
                CSTR_EQUAL
            );

            let mut narrow = vec![0u8; 64];
            let len = wide_to_multi_byte(
                CP_UTF8,
                0,
                wide_text.as_ptr(),
                -1,
                narrow.as_mut_ptr() as *mut c_char,
                narrow.len() as c_int,
                core::ptr::null(),
                core::ptr::null_mut(),
            );
            assert!(len > 0, "WideCharToMultiByte failed: {}", last_error());
            assert_eq!(
                CStr::from_ptr(narrow.as_ptr() as *const c_char).to_bytes(),
                text.to_bytes()
            );
        }
    }
}
