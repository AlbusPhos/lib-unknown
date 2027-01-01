// SPDX-License-Identifier: MPL-2.0

//! Windows 系统 DLL 显式加载与导出解析辅助。
//!
//! 仅用于沙箱/VM 探针内部：对默认未加载的系统 DLL（`cfgmgr32.dll`、`advapi32.dll`、
//! `iphlpapi.dll`、`ole32.dll`、`mfplat.dll`、`mfreadwrite.dll`）按需从
//! `System32` / `SysWOW64` 加载并缓存句柄，再通过模块句柄精确解析导出，避免
//! `resolve_now` 仅查已加载模块导致的漏检，也避免按函数名跨模块扫描引入同名导出顶替。

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve_now;

/// `LoadLibraryW` 的函数指针类型。
type LoadLibraryWFn = unsafe extern "system" fn(*const u16) -> *mut c_void;

/// `LoadLibraryExW` 的函数指针类型。
type LoadLibraryExWFn = unsafe extern "system" fn(*const u16, *mut c_void, u32) -> *mut c_void;

/// `FreeLibrary` 的函数指针类型。
type FreeLibraryFn = unsafe extern "system" fn(*mut c_void) -> i32;

/// `GetSystemDirectoryW` 的函数指针类型。
type GetSystemDirectoryWFn = unsafe extern "system" fn(*mut u16, u32) -> u32;

/// `GetProcAddress` 的函数指针类型。
type GetProcAddressFn = unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void;

/// `LoadLibraryExW` 的 `LOAD_LIBRARY_SEARCH_SYSTEM32`：只在系统目录中查找。
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// 单个 DLL 名称（含结尾 NUL）的保守上限。
const MAX_DLL_NAME_CHARS: usize = 64;

/// `GetSystemDirectoryW` 输出缓冲区大小（u16 单元）。
const SYSTEM_DIR_BUFFER_CHARS: usize = 520;

static CFGMGR32_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ADVAPI32_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static IPHLPAPI_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static OLE32_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MFPLAT_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MFREADWRITE_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// 由隐藏的 NUL 结尾字节串构造 `CStr`。
#[poly]
pub(super) fn hidden_cstr(bytes: &[u8]) -> Option<&CStr> {
    CStr::from_bytes_with_nul(bytes).ok()
}

/// 把 NUL 结尾的 ASCII 字节串转换为 NUL 结尾的 UTF-16 写入 `out`。
///
/// 返回写入的 `u16` 单元数（含结尾 NUL）。输入不是合法 NUL 结尾 ASCII、包含
/// 内部 NUL 或输出容量不足时返回 `None`。
#[poly]
pub(super) fn ascii_z_to_wide(bytes: &[u8], out: &mut [u16]) -> Option<usize> {
    let body = bytes.strip_suffix(&[0])?;
    if body.is_empty() || body.len() >= out.len() {
        return None;
    }
    let mut index = 0usize;
    while index < body.len() {
        let byte = body[index];
        if !byte.is_ascii() || byte == 0 {
            return None;
        }
        out[index] = u16::from(byte);
        index += 1;
    }
    out[index] = 0;
    Some(index + 1)
}

/// 把系统 DLL 名映射到模块句柄缓存槽；仅支持 VM 探针用到的六个系统 DLL。
///
/// `dll` 必须是 NUL 结尾的 ASCII 字节串。
#[poly]
fn module_slot(dll: &[u8]) -> Option<&'static AtomicPtr<c_void>> {
    if dll.eq_ignore_ascii_case(&hide_bytes!(b"cfgmgr32.dll\0")) {
        Some(&CFGMGR32_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"advapi32.dll\0")) {
        Some(&ADVAPI32_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"iphlpapi.dll\0")) {
        Some(&IPHLPAPI_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"ole32.dll\0")) {
        Some(&OLE32_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"mfplat.dll\0")) {
        Some(&MFPLAT_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"mfreadwrite.dll\0")) {
        Some(&MFREADWRITE_MODULE)
    } else {
        None
    }
}

/// 在系统目录语义下加载 `dll` 并缓存模块句柄。
///
/// 优先 `LoadLibraryExW` + `LOAD_LIBRARY_SEARCH_SYSTEM32`；旧系统或该标志不可用时
/// 回退到 `GetSystemDirectoryW` 拼接的绝对系统目录路径 + `LoadLibraryW`，不依赖
/// 默认搜索顺序、当前目录或 `PATH`。
#[poly]
fn load_module_cached(dll: &[u8]) -> Option<*mut c_void> {
    let slot = module_slot(dll)?;
    let cached = slot.load(Ordering::Acquire);
    if !cached.is_null() {
        return Some(cached);
    }

    // SAFETY: `LoadLibraryExW` 签名与 kernel32 导出一致。
    let load_library_ex: Option<LoadLibraryExWFn> =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"LoadLibraryExW\0"))?) };
    // SAFETY: `LoadLibraryW` 签名与 kernel32 导出一致。
    let load_library: LoadLibraryWFn =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"LoadLibraryW\0"))?) }?;
    // SAFETY: `FreeLibrary` 签名与 kernel32 导出一致。
    let free_library: FreeLibraryFn =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"FreeLibrary\0"))?) }?;

    let mut wide_name = [0u16; MAX_DLL_NAME_CHARS];
    ascii_z_to_wide(dll, &mut wide_name)?;
    let mut module = match load_library_ex {
        // SAFETY: `wide_name` 为 NUL 结尾 UTF-16；属性/模板为空；
        // `LOAD_LIBRARY_SEARCH_SYSTEM32` 只搜索系统目录。
        Some(load_ex) => unsafe {
            load_ex(
                wide_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        },
        None => ptr::null_mut(),
    };
    if module.is_null() {
        // SAFETY: `GetSystemDirectoryW` 签名与 kernel32 导出一致。
        let get_system_directory: GetSystemDirectoryWFn =
            unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"GetSystemDirectoryW\0"))?) }?;
        let mut system_dir = [0u16; SYSTEM_DIR_BUFFER_CHARS];
        // SAFETY: `system_dir` 是可写的 520 个 u16 缓冲，长度参数等于容量。
        let dir_len = unsafe {
            get_system_directory(system_dir.as_mut_ptr(), SYSTEM_DIR_BUFFER_CHARS as u32)
        } as usize;
        if dir_len == 0 || dir_len >= system_dir.len() {
            return None;
        }
        let body = dll.strip_suffix(&[0])?;
        if body.is_empty() {
            return None;
        }
        let mut absolute: Vec<u16> = Vec::with_capacity(dir_len + 1 + body.len() + 1);
        absolute.extend_from_slice(&system_dir[..dir_len]);
        if !matches!(
            absolute.last(),
            Some(&last) if last == u16::from(b'\\') || last == u16::from(b'/')
        ) {
            absolute.push(u16::from(b'\\'));
        }
        for &byte in body {
            if !byte.is_ascii() || byte == 0 || byte == b'\\' || byte == b'/' {
                return None;
            }
            absolute.push(u16::from(byte));
        }
        absolute.push(0);
        // SAFETY: `absolute` 是 NUL 结尾的绝对系统目录 UTF-16 路径；函数指针
        // 已按 `LoadLibraryW` 的签名解析。
        module = unsafe { load_library(absolute.as_ptr()) };
    }
    if module.is_null() {
        return None;
    }

    match slot.compare_exchange(ptr::null_mut(), module, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(module),
        Err(existing) => {
            // SAFETY: `module` 来自上方成功加载，尚未缓存；释放本次多余引用。
            unsafe { free_library(module) };
            Some(existing)
        }
    }
}

/// 从指定系统 DLL 精确解析一个导出函数指针。
///
/// 与 `resolve_now` 不同，本函数会在目标 DLL 尚未加载时按上述系统目录语义加载它；
/// 与 `resolve` 的全局符号搜索不同，本函数只在该模块句柄内调用 `GetProcAddress`。
///
/// # Safety
///
/// 调用方必须保证 `T` 与 `symbol` 对应导出的真实 ABI 签名完全一致。
#[poly]
pub(super) unsafe fn resolve_system_dll<T: Copy>(dll: &[u8], symbol: &[u8]) -> Option<T> {
    if mem::size_of::<T>() != mem::size_of::<*mut c_void>() {
        return None;
    }
    let symbol = hidden_cstr(symbol)?;
    let module = load_module_cached(dll)?;
    // SAFETY: `GetProcAddress` 签名与 kernel32 导出一致。
    let get_proc_address: GetProcAddressFn =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"GetProcAddress\0"))?) }?;
    // SAFETY: `module` 来自成功的系统 DLL 加载；`symbol` 为 NUL 结尾导出名。
    let proc = unsafe { get_proc_address(module, symbol.as_ptr() as *const u8) };
    if proc.is_null() {
        return None;
    }
    // SAFETY: 已校验尺寸，调用方保证 `T` 与该导出的真实 ABI 一致。
    Some(unsafe { mem::transmute_copy(&proc) })
}

/// 从进程启动时已加载的 kernel32/kernelbase 精确解析一个导出函数指针。
///
/// # Safety
///
/// 调用方必须保证 `T` 与 `symbol` 对应导出的真实 ABI 签名完全一致。
#[poly]
pub(super) unsafe fn resolve_kernel32<T: Copy>(symbol: &[u8]) -> Option<T> {
    let symbol = hidden_cstr(symbol)?;
    // SAFETY: 调用方保证 `T` 与目标导出 ABI 一致；kernel32/kernelbase 是进程
    // 启动时已加载的系统模块。
    unsafe { resolve_now(symbol) }
}
