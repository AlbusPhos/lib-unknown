// SPDX-License-Identifier: MPL-2.0

//! macOS 反调试探针。
//!
//! 通过 `sysctl(KERN_PROC_PID)` 读取 `kinfo_proc.p_flag` 的 `P_TRACED` 位，
//! 并通过已加载镜像解析 `_dyld_image_count` / `_dyld_get_image_name` 扫描已加载
//! 镜像路径中的常见注入框架关键字。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为 `true`
//! 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。

use core::ffi::c_int;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use crate::detect::util::contains_ignore_ascii_case;

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use core::ffi::{c_char, c_void};

/// Darwin `SYS_sysctl` BSD 系统调用号（x86_64 / aarch64 通用）。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SYSCTL_SYSCALL: usize = 202;
/// `CTL_KERN`。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const CTL_KERN: c_int = 1;
/// `KERN_PROC`。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const KERN_PROC: c_int = 14;
/// `KERN_PROC_PID`。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const KERN_PROC_PID: c_int = 1;
/// 进程正被调试器跟踪（`P_TRACED`）。
const P_TRACED: c_int = 0x0000_0800;
/// 64 位 macOS `struct kinfo_proc` 中 `kp_proc.p_flag` 的字节偏移。
///
/// 布局前缀为 `extern_proc.p_un`（16 字节 union）+ `p_vmspace`（8 字节）+
/// `p_sigacts`（8 字节），其后紧跟 `int p_flag`。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const KINFO_PROC_P_FLAG_OFFSET: usize = 32;
/// `kinfo_proc` 查询缓冲区长度（64 位 macOS 上该结构约 648 字节）。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const KINFO_PROC_BUFFER_LEN: usize = 1024;
/// 读取 dyld 镜像路径的字节上限（不含结尾 NUL）。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MAX_IMAGE_PATH_LEN: usize = 4096;
/// `_dyld_image_count()` 返回镜像数上限，超过按无法安全判定处理。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MAX_IMAGE_COUNT: u32 = 8192;

/// 去除路径尾部的 NUL 字节。
#[must_use]
#[poly]
fn trim_trailing_nul(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 0 && path[end - 1] == 0 {
        end -= 1;
    }
    &path[..end]
}

/// 判断 `p_flag` 是否未置 `P_TRACED`（`true` 表示未处于被跟踪状态）。
#[must_use]
#[poly]
fn ptrace_flag_passes(p_flag: c_int) -> bool {
    p_flag & P_TRACED == 0
}

/// 判断 dyld 已加载镜像路径是否命中注入框架关键字。
///
/// 按完整路径做 ASCII 大小写不敏感子串匹配，覆盖旧 `anti-dbg` 的 macOS 关键
/// 字表。空路径不命中；目录名本身包含关键字时同样会命中（已知误报边界）。
#[must_use]
#[poly]
fn is_suspicious_image_path(path: &[u8]) -> bool {
    let path = trim_trailing_nul(path);
    if path.is_empty() {
        return false;
    }
    let keywords: [&[u8]; 10] = [
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"cycript")[..],
        &hide_bytes!(b"cydia")[..],
        &hide_bytes!(b"substrate")[..],
        &hide_bytes!(b"substitute")[..],
        &hide_bytes!(b"tweakinject")[..],
        &hide_bytes!(b"mobilehooker")[..],
        &hide_bytes!(b"flex")[..],
        &hide_bytes!(b"sslkillswitch")[..],
        &hide_bytes!(b"chisel")[..],
    ];
    keywords
        .iter()
        .any(|keyword| contains_ignore_ascii_case(path, keyword))
}

/// 调用 `sysctl(KERN_PROC_PID)` 读取当前进程的完整 `kinfo_proc` 缓冲区。
///
/// 优先使用裸 `SYS_sysctl` 系统调用；失败时回退到 `resolve_now` 解析的
/// `sysctl` 导出（仅已加载镜像，不触发自动加载）。返回写入长度。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
fn query_self_kinfo_proc(
    mib: &mut [c_int; 4],
    info: &mut [u8; KINFO_PROC_BUFFER_LEN],
) -> Option<usize> {
    let mut len = info.len();
    // SAFETY: `SYSCTL_SYSCALL` 为 Darwin `SYS_sysctl` 调用号；`mib` 指向栈上
    // 4 个 `c_int`，`namelen` 为 4；`info` 是栈上 1024 字节可写缓冲，`len`
    // 初值等于容量且为可写 usize；`newp` 为空、`newlen` 为 0 表示只读查询。
    let rc = unsafe {
        lib_unknown_sys::syscall::syscall6(
            SYSCTL_SYSCALL,
            mib.as_mut_ptr() as usize,
            mib.len(),
            info.as_mut_ptr() as usize,
            core::ptr::from_mut(&mut len) as usize,
            0,
            0,
        )
    };
    if rc == 0 && len <= info.len() {
        return Some(len);
    }

    type SysctlFn =
        unsafe extern "C" fn(*mut c_int, u32, *mut c_void, *mut usize, *mut c_void, usize) -> c_int;
    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；`sysctl` 的 C ABI 为
    // `int sysctl(int *, u_int, void *, size_t *, void *, size_t)`，与
    // `SysctlFn` 的参数、返回类型及 C 调用约定一致。
    let sysctl = unsafe { lib_unknown_sys::resolve::resolve_now::<SysctlFn>(c"sysctl") }?;
    let mut len = info.len();
    // SAFETY: 已解析的 `sysctl` 签名与调用参数一致；`mib` 为栈上有效可写的 4 个
    // `c_int`；`info` 为栈上有效可写的 1024 字节缓冲，`len` 初值为其容量；`newp`
    // 为空、`newlen` 为 0 表示只读查询；内核最多写入 `info.len()` 字节并回填实际
    // 长度。
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            info.as_mut_ptr().cast::<c_void>(),
            core::ptr::from_mut(&mut len),
            core::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len <= info.len()).then_some(len)
}

/// 读取当前进程 `kinfo_proc.p_flag`。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
fn read_self_p_flag() -> Option<c_int> {
    let pid = lib_unknown_sys::os::unix::process::getpid();
    if pid <= 0 {
        return None;
    }
    let mut mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid];
    let mut info = [0u8; KINFO_PROC_BUFFER_LEN];
    let len = query_self_kinfo_proc(&mut mib, &mut info)?;
    let needed = KINFO_PROC_P_FLAG_OFFSET.checked_add(core::mem::size_of::<c_int>())?;
    if len < needed {
        return None;
    }
    // SAFETY: 已确认写入长度 `len` 覆盖 `p_flag` 的 4 个字节，偏移位于 `info`
    // 缓冲区内；`read_unaligned` 允许结构字段未对齐。
    let p_flag = unsafe {
        core::ptr::read_unaligned(info.as_ptr().add(KINFO_PROC_P_FLAG_OFFSET).cast::<c_int>())
    };
    Some(p_flag)
}

/// 经 `sysctl kern.proc.pid` 检查当前进程 `P_TRACED` 标志。
///
/// 仅 macOS x86_64 / aarch64 编译与导出。`P_TRACED` 置位表示进程正被调试器
/// 跟踪（校验令牌为 `false`，命中风险）；未置位表示通过（`true`）。
/// `SYS_sysctl` 与回退的 `sysctl` 导出均失败、返回长度不足或 `getpid` 无效时
/// 返回 `None`（无法判定）。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
pub fn sysctl_ptrace() -> Option<u64> {
    let p_flag = read_self_p_flag()?;
    Some(crate::step_token(
        ptrace_flag_passes(p_flag),
        crate::scores::DBG_MACOS_SYSCTL_PTRACE,
    ))
}

/// 从 dyld 返回的镜像路径指针读取有界 NUL 结尾字节串。
///
/// 返回路径长度；空指针、空路径或超过 [`MAX_IMAGE_PATH_LEN`] 未见 NUL 时
/// 返回 `None`。
///
/// # Safety
///
/// `ptr` 必须为空或指向进程生命周期内有效、以 NUL 结尾的 C 字符串。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
unsafe fn read_image_path(ptr: *const c_char, out: &mut [u8; MAX_IMAGE_PATH_LEN]) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }
    let mut index = 0usize;
    while index < MAX_IMAGE_PATH_LEN {
        // SAFETY: 调用方保证 `ptr` 指向以 NUL 结尾的有效 C 字符串；循环上限为
        // `MAX_IMAGE_PATH_LEN`，仅在遇到 NUL 前按索引读取有效字节。
        let byte = unsafe { *ptr.add(index).cast::<u8>() };
        if byte == 0 {
            return (index > 0).then_some(index);
        }
        out[index] = byte;
        index += 1;
    }
    None
}

/// 枚举 dyld 已加载镜像并检测可疑注入框架路径。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
fn dyld_suspicious_images() -> Option<bool> {
    type DyldImageCountFn = unsafe extern "C" fn() -> u32;
    type DyldGetImageNameFn = unsafe extern "C" fn(u32) -> *const c_char;

    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；`_dyld_image_count`
    // 的 C ABI 为 `uint32_t _dyld_image_count(void)`，与函数指针类型一致。
    let count_fn =
        unsafe { lib_unknown_sys::resolve::resolve_now::<DyldImageCountFn>(c"_dyld_image_count") }?;
    // SAFETY: 同上；`_dyld_get_image_name` 的 C ABI 为
    // `const char *_dyld_get_image_name(uint32_t)`，与函数指针类型一致。
    let name_fn = unsafe {
        lib_unknown_sys::resolve::resolve_now::<DyldGetImageNameFn>(c"_dyld_get_image_name")
    }?;

    // SAFETY: `_dyld_image_count` 无参数，返回当前已加载镜像数量。
    let count = unsafe { count_fn() };
    if count == 0 || count > MAX_IMAGE_COUNT {
        return None;
    }
    let mut path = [0u8; MAX_IMAGE_PATH_LEN];
    for index in 0..count {
        // index 0 为自身主镜像；其路径可能位于构建/临时目录，不据此判风险。
        if index == 0 {
            continue;
        }
        // SAFETY: `index < count`，`_dyld_get_image_name` 返回对应镜像的路径
        // 指针或空指针。
        let name_ptr = unsafe { name_fn(index) };
        // SAFETY: dyld 返回的路径指针要么为空，要么指向进程生命周期内有效的
        // NUL 结尾字符串；`read_image_path` 最多读取 `MAX_IMAGE_PATH_LEN` 字节。
        let len = unsafe { read_image_path(name_ptr, &mut path) }?;
        if is_suspicious_image_path(&path[..len]) {
            return Some(true);
        }
    }
    Some(false)
}

/// 扫描 dyld 已加载镜像路径是否命中注入框架关键字。
///
/// 仅 macOS x86_64 / aarch64 编译与导出。通过已加载镜像解析
/// `_dyld_image_count` / `_dyld_get_image_name`，跳过索引 0 的主可执行镜像，
/// 对其余镜像路径按 ASCII 大小写不敏感匹配 `frida`、`cycript`、`cydia`、
/// `substrate`、`substitute`、`tweakinject`、`mobilehooker`、`flex`、
/// `sslkillswitch`、`chisel`。任一命中返回风险令牌（校验为 `false`），全部
/// 未命中返回通过令牌（`true`）；dyld 导出缺失、镜像数异常、路径为空或超过
/// 读取上限时返回 `None`（无法判定）。
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[poly]
pub fn suspicious_dylibs() -> Option<u64> {
    let suspicious = dyld_suspicious_images()?;
    Some(crate::step_token(
        !suspicious,
        crate::scores::DBG_MACOS_SUSPICIOUS_DYLIBS,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptrace_flag_detects_p_traced() {
        assert!(ptrace_flag_passes(0));
        assert!(ptrace_flag_passes(0x400));
        assert!(!ptrace_flag_passes(P_TRACED));
        assert!(!ptrace_flag_passes(P_TRACED | 0x400));
        assert!(!ptrace_flag_passes(-1));
    }

    #[test]
    fn suspicious_paths_match_keywords_case_insensitively() {
        let suspicious = [
            &b"/usr/lib/libfrida-agent.dylib"[..],
            b"/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
            b"/usr/lib/libcycript.dylib",
            b"/usr/lib/libsubstitute.dylib",
            b"/Library/MobileSubstrate/DynamicLibraries/foo.dylib",
            b"/Applications/MyApp.app/Contents/MacOS/tweakInject.dylib",
            b"/usr/lib/libMobileHooker.dylib",
            b"/usr/local/lib/libflex.dylib",
            b"/usr/lib/SSLKillSwitch.dylib",
            b"/usr/local/lib/libChisel.dylib",
            b"/usr/lib/libfrida-agent.dylib\0",
        ];
        for path in suspicious {
            assert!(is_suspicious_image_path(path), "expected risky: {path:?}");
        }

        let benign = [
            &b"/usr/lib/libSystem.B.dylib"[..],
            b"/usr/lib/system/libsystem_c.dylib",
            b"/usr/lib/dyld",
            b"/Applications/Example.app/Contents/MacOS/Example",
            b"",
            b"\0\0",
        ];
        for path in benign {
            assert!(!is_suspicious_image_path(path), "unexpected risk: {path:?}");
        }
    }

    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_macos_probes_return_verifiable_tokens() {
        use lib_unknown_opaque::verify;

        if let Some(token) = sysctl_ptrace() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = suspicious_dylibs() {
            assert!(verify(token).is_ok());
        }
    }
}
