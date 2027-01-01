// SPDX-License-Identifier: MPL-2.0

//! 各 `resolve` 集成测试共享的工具函数：地址获取、loader 对拍、errno 读取、
//! 临时路径与 `sockaddr_in` 构造。
//!
//! 本文件位于 `tests/resolve_common/mod.rs`，不会被 Cargo 当作独立 test target；
//! 由各 `tests/resolve_*.rs` 通过 `mod resolve_common;` 引入。

#![allow(dead_code, unused_imports)]

use core::ffi::{CStr, c_char, c_int, c_void};
use lib_unknown_sys::resolve::resolve_now;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 临时路径自增序号，避免同一进程内多个用例互相覆盖。
static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 仅解析已加载符号地址，不解引用也不调用解析出的指针。
pub(crate) fn addr(name: &CStr) -> Option<usize> {
    // SAFETY: 只取地址位模式，不解引用也不调用；`*mut c_void` 与指针等宽。
    unsafe { resolve_now::<*mut c_void>(name) }.map(|p| p as usize)
}

/// 解析符号并要求成功；失败时 panic 并输出符号名，便于定位缺失符号。
pub(crate) fn sym<T: Sized + Copy>(name: &CStr) -> T {
    // SAFETY: 调用方保证 `T` 与该符号真实 ABI/签名一致；此处仅做地址位模式转换。
    unsafe { resolve_now::<T>(name) }.unwrap_or_else(|| panic!("resolve({name:?}) returned None"))
}

/// 启用 `sys-auto-open` 后，通过自动加载语义解析地址。
#[cfg(feature = "sys-auto-open")]
pub(crate) fn addr_auto(name: &CStr) -> Option<usize> {
    // SAFETY: 只取地址位模式，不解引用也不调用。
    unsafe { lib_unknown_sys::resolve::resolve::<*mut c_void>(name) }.map(|p| p as usize)
}

/// 进程内是否存在可用的动态加载器 / 已加载镜像（即 `resolve` 是否能工作）。
///
/// 静态链接产物（如默认 `x86_64-unknown-linux-musl`）没有动态加载器，
/// 依赖真实环境的用例应据此提前返回。
pub(crate) fn dynamic_loader_available() -> bool {
    #[cfg(windows)]
    {
        addr(c"GetCurrentProcessId").is_some()
    }
    #[cfg(not(windows))]
    {
        addr(c"getpid").is_some()
    }
}

/// 生成进程内唯一的临时路径（`tag` + pid + 自增序号）。
pub(crate) fn temp_path(tag: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "lib-unknown-{tag}-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    path
}

/// 探测一个当前空闲的本地 TCP 端口（先占后放，存在极小竞争窗口）。
pub(crate) fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("probe bind failed");
    let port = listener
        .local_addr()
        .expect("probe local_addr failed")
        .port();
    drop(listener);
    port
}

/// 取路径的最后一个 `/` 之后的片段。
pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// POSIX 平台（Linux / Android / macOS）专用工具。
#[cfg(unix)]
pub(crate) mod posix {
    use super::{addr, sym};
    use core::ffi::{CStr, c_char, c_int, c_void};
    use lib_unknown_sys::resolve::resolve_now as resolve;
    use lib_unknown_sys::syscall::flags::AF_INET;

    // ---- errno 常量：Linux/Android 与 macOS 取值不同 ----
    pub(crate) const ENOENT: c_int = 2;
    pub(crate) const ESRCH: c_int = 3;
    pub(crate) const EINTR: c_int = 4;
    pub(crate) const EBADF: c_int = 9;
    pub(crate) const ECHILD: c_int = 10;
    pub(crate) const EACCES: c_int = 13;
    pub(crate) const EISDIR: c_int = 21;
    pub(crate) const EINVAL: c_int = 22;

    #[cfg(target_os = "macos")]
    pub(crate) const ENOTSOCK: c_int = 38;
    #[cfg(not(target_os = "macos"))]
    pub(crate) const ENOTSOCK: c_int = 88;

    #[cfg(target_os = "macos")]
    pub(crate) const EAFNOSUPPORT: c_int = 47;
    #[cfg(not(target_os = "macos"))]
    pub(crate) const EAFNOSUPPORT: c_int = 97;

    #[cfg(target_os = "macos")]
    pub(crate) const EADDRINUSE: c_int = 48;
    #[cfg(not(target_os = "macos"))]
    pub(crate) const EADDRINUSE: c_int = 98;

    #[cfg(target_os = "macos")]
    pub(crate) const ECONNREFUSED: c_int = 61;
    #[cfg(not(target_os = "macos"))]
    pub(crate) const ECONNREFUSED: c_int = 111;

    // ---- dlopen / dlsym 常量 ----
    /// `RTLD_NOW`：Linux 与 macOS 均为 2。
    pub(crate) const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "macos")]
    pub(crate) const RTLD_NOLOAD: c_int = 0x10;
    #[cfg(not(target_os = "macos"))]
    pub(crate) const RTLD_NOLOAD: c_int = 4;

    /// `dladdr` 输出结构，Linux 与 macOS 布局一致。
    #[repr(C)]
    pub(crate) struct DlInfo {
        pub(crate) dli_fname: *const c_char,
        pub(crate) dli_fbase: *mut c_void,
        pub(crate) dli_sname: *const c_char,
        pub(crate) dli_saddr: *mut c_void,
    }

    const _: () = assert!(size_of::<DlInfo>() == 4 * size_of::<usize>());

    /// 读取当前线程的 `errno`。
    pub(crate) fn errno() -> c_int {
        #[cfg(target_os = "macos")]
        let accessor = sym::<unsafe extern "C" fn() -> *mut c_int>(c"__error");
        #[cfg(not(target_os = "macos"))]
        let accessor = sym::<unsafe extern "C" fn() -> *mut c_int>(c"__errno_location");
        // SAFETY: 两个访问器均返回当前线程 `errno` 的有效可读写指针。
        unsafe { *accessor() }
    }

    /// 执行 `f` 并**立即**读取 `errno`（中间不得插入其他调用）。
    pub(crate) fn call_with_errno<T>(f: impl FnOnce() -> T) -> (T, c_int) {
        let value = f();
        (value, errno())
    }

    /// `dlsym(RTLD_DEFAULT, name)`：系统动态加载器给出的地址。
    pub(crate) fn loader_addr(name: &CStr) -> Option<usize> {
        let dlsym =
            sym::<unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void>(c"dlsym");
        #[cfg(target_os = "macos")]
        let handle = -2isize as *mut c_void; // macOS: RTLD_DEFAULT = ((void *) -2)
        #[cfg(not(target_os = "macos"))]
        let handle = core::ptr::null_mut(); // glibc / bionic: RTLD_DEFAULT = NULL
        // SAFETY: `handle` 为 `RTLD_DEFAULT`，`name` 为合法 NUL 结尾字符串。
        let found = unsafe { dlsym(handle, name.as_ptr()) };
        (!found.is_null()).then_some(found as usize)
    }

    /// `dlvsym(RTLD_DEFAULT, name, version)`：glibc 扩展，按版本名精确查找符号。
    ///
    /// 返回 `None` 表示当前平台没有 `dlvsym`（如 musl / macOS），或该符号不存在
    /// 指定版本。测试用它取得非默认版本的真实地址，作为 `resolve` 非默认版本
    /// 回退逻辑的对拍基准。
    #[cfg(target_os = "linux")]
    pub(crate) fn loader_versioned_addr(name: &CStr, version: &CStr) -> Option<usize> {
        // SAFETY: 仅取函数地址，不解引用；签名与 glibc `dlvsym` 一致。
        let dlvsym = unsafe {
            resolve::<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void>(
                c"dlvsym",
            )
        }?;
        // SAFETY: `RTLD_DEFAULT` 在 glibc 中为 NULL；两个参数均为合法 NUL 结尾字符串。
        let found = unsafe { dlvsym(core::ptr::null_mut(), name.as_ptr(), version.as_ptr()) };
        (!found.is_null()).then_some(found as usize)
    }

    /// 以 `addr` 所属模块为作用域，用 `dlopen(RTLD_NOW | RTLD_NOLOAD)` + `dlsym` 二次解析。
    pub(crate) fn module_scoped_addr(target: usize, name: &CStr) -> Option<usize> {
        let path = module_path(target)?;
        let dlopen = sym::<unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void>(c"dlopen");
        let dlsym =
            sym::<unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void>(c"dlsym");
        let c_path = std::ffi::CString::new(path).ok()?;
        // SAFETY: 路径来自 `dladdr`，已确认 NUL 结尾；`RTLD_NOW | RTLD_NOLOAD` 不会加载新库。
        let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_NOLOAD) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: `handle` 由 `dlopen` 成功返回，`name` 为合法 NUL 结尾字符串。
        let found = unsafe { dlsym(handle, name.as_ptr()) };
        (!found.is_null()).then_some(found as usize)
    }

    /// `dladdr` 给出 `target` 所属模块的路径。
    pub(crate) fn module_path(target: usize) -> Option<String> {
        let dladdr = sym::<unsafe extern "C" fn(*const c_void, *mut DlInfo) -> c_int>(c"dladdr");
        let mut info = DlInfo {
            dli_fname: core::ptr::null(),
            dli_fbase: core::ptr::null_mut(),
            dli_sname: core::ptr::null(),
            dli_saddr: core::ptr::null_mut(),
        };
        // SAFETY: `info` 为栈上有效可写结构，`target` 为已解析出的符号地址。
        let ok = unsafe { dladdr(target as *const c_void, &mut info) };
        if ok == 0 || info.dli_fname.is_null() {
            return None;
        }
        // SAFETY: `dladdr` 成功时 `dli_fname` 指向 NUL 结尾字符串。
        Some(
            unsafe { CStr::from_ptr(info.dli_fname) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    /// 断言 `resolve` 与系统加载器对同一符号给出相同地址。
    ///
    /// 先比 `dlsym(RTLD_DEFAULT, name)`，不一致时再以 `resolve` 命中的模块为作用域
    /// 二次比对；仍未一致则 panic 并输出两侧模块路径。`None` 的符号会被跳过并计数，
    /// 最后要求至少解析成功 `min_resolved` 个，避免符号列表在冷门环境上误报。
    pub(crate) fn assert_matches_loader(names: &[&CStr], min_resolved: usize) {
        let mut resolved = 0usize;
        for name in names {
            let Some(ours) = addr(name) else {
                continue;
            };
            resolved += 1;
            let global = loader_addr(name);
            if global == Some(ours) {
                continue;
            }
            if module_scoped_addr(ours, name) == Some(ours) {
                continue;
            }
            panic!(
                "loader mismatch for {name:?}: resolve={ours:#x} ({:?}) dlsym={global:?} ({:?})",
                module_path(ours),
                global.and_then(module_path),
            );
        }
        assert!(
            resolved >= min_resolved,
            "only {resolved} of {} symbols resolved, expected >= {min_resolved}",
            names.len()
        );
    }

    /// 构造 `sockaddr_in` 原始字节（macOS 首字节为 `sin_len`，Linux 为 `sa_family`）。
    pub(crate) fn sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
        let mut raw = [0u8; 16];
        #[cfg(target_os = "macos")]
        {
            raw[0] = 16; // sin_len
            raw[1] = AF_INET as u8; // sin_family
        }
        #[cfg(not(target_os = "macos"))]
        {
            raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        }
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[4..8].copy_from_slice(&ip);
        raw
    }

    /// 从 `sockaddr_in` 原始字节读取端口（网络字节序）。
    pub(crate) fn sockaddr_port(raw: &[u8]) -> u16 {
        u16::from_be_bytes([raw[2], raw[3]])
    }
}

/// Windows 平台专用工具。
#[cfg(windows)]
pub(crate) mod win {
    use super::{addr, sym};
    use core::ffi::{CStr, c_void};

    /// `HANDLE` / `HMODULE`。
    pub(crate) type Handle = *mut c_void;

    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

    /// 转换为以 NUL 结尾的 UTF-16 缓冲。
    pub(crate) fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 读取 `GetLastError()`。
    pub(crate) fn last_error() -> u32 {
        let get_last_error = sym::<unsafe extern "system" fn() -> u32>(c"GetLastError");
        // SAFETY: 无参数、无副作用，仅读取当前线程错误码。
        unsafe { get_last_error() }
    }

    /// 执行 `f` 并**立即**读取 `GetLastError()`。
    pub(crate) fn call_with_last_error<T>(f: impl FnOnce() -> T) -> (T, u32) {
        let value = f();
        (value, last_error())
    }

    /// 返回 `target` 所属模块句柄（`GetModuleHandleExW(FROM_ADDRESS)`）。
    pub(crate) fn module_handle_of(target: usize) -> Option<Handle> {
        let get_module_handle_ex = sym::<
            unsafe extern "system" fn(u32, *const u16, *mut Handle) -> i32,
        >(c"GetModuleHandleExW");
        let mut handle: Handle = core::ptr::null_mut();
        // SAFETY: `FROM_ADDRESS` 模式下第二参数为模块内地址；`handle` 为栈上有效可写指针。
        let ok = unsafe {
            get_module_handle_ex(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                target as *const u16,
                &mut handle,
            )
        };
        (ok != 0 && !handle.is_null()).then_some(handle)
    }

    /// 返回 `target` 所属模块的完整路径。
    pub(crate) fn module_path(target: usize) -> Option<String> {
        let handle = module_handle_of(target)?;
        let get_module_file_name =
            sym::<unsafe extern "system" fn(Handle, *mut u16, u32) -> u32>(c"GetModuleFileNameW");
        let mut buf = [0u16; 2048];
        // SAFETY: 缓冲区长度如实传入，`handle` 由 `GetModuleHandleExW` 成功返回。
        let len =
            unsafe { get_module_file_name(handle, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len]))
    }

    /// 以 `target` 所属模块为作用域的 `GetProcAddress`。
    pub(crate) fn loader_addr_in_module(target: usize, name: &CStr) -> Option<usize> {
        let handle = module_handle_of(target)?;
        let get_proc_address =
            sym::<unsafe extern "system" fn(Handle, *const u8) -> *mut c_void>(c"GetProcAddress");
        // SAFETY: `handle` 有效，`name` 为 NUL 结尾 ASCII 字符串。
        let found = unsafe { get_proc_address(handle, name.as_ptr() as *const u8) };
        (!found.is_null()).then_some(found as usize)
    }

    /// 断言 `resolve` 与 `GetProcAddress`（按 `resolve` 命中的模块）对同一符号给出相同地址。
    ///
    /// `resolve` 返回 `None` 的符号直接跳过；`GetProcAddress` 返回 NULL 的符号
    /// （例如转发目标是纯序号导出）无法在模块内按名复核，同样跳过但计入"未复核"。
    /// 最后要求至少 `min_verified` 个符号完成双向核对，避免列表在冷门环境上误报。
    pub(crate) fn assert_matches_loader(names: &[&CStr], min_verified: usize) {
        let mut verified = 0usize;
        for name in names {
            let Some(ours) = addr(name) else {
                continue;
            };
            let Some(theirs) = loader_addr_in_module(ours, name) else {
                continue;
            };
            assert_eq!(
                theirs,
                ours,
                "loader mismatch for {name:?}: resolve={ours:#x} ({:?}) GetProcAddress={theirs:#x} ({:?})",
                module_path(ours),
                module_path(theirs),
            );
            verified += 1;
        }
        assert!(
            verified >= min_verified,
            "only {verified} of {} symbols cross-checked, expected >= {min_verified}",
            names.len()
        );
    }
}
