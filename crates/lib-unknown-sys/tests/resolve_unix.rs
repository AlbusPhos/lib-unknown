// SPDX-License-Identifier: MPL-2.0

//! POSIX（Linux / Android / macOS）下 `resolve` 的黑盒与真实环境执行验证。
//!
//! 覆盖：与系统动态加载器对拍（`dlsym` / `dladdr`）、名称与类型边界、32 槽 LRU
//! 缓存与并发一致性，以及内存分配、时钟两大领域的真实调用。

#![cfg(all(
    any(target_os = "linux", target_os = "android", target_os = "macos"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ),
    feature = "sys-unix"
))]

mod resolve_common;

use core::ffi::{CStr, c_void};
use lib_unknown_sys::resolve::resolve;
#[cfg(feature = "sys-auto-open")]
use resolve_common::addr_auto;
use resolve_common::{addr, basename, dynamic_loader_available, sym};

/// 用于 loader 对拍与缓存压力测试的符号集合（全部属于 libc / libSystem）。
const COMMON_NAMES: &[&CStr] = &[
    c"getpid",
    c"getppid",
    c"getuid",
    c"geteuid",
    c"getgid",
    c"getegid",
    c"getenv",
    c"setenv",
    c"unsetenv",
    c"kill",
    c"atoi",
    c"strtol",
    c"strerror",
    c"malloc",
    c"free",
    c"calloc",
    c"realloc",
    c"posix_memalign",
    c"memcpy",
    c"memmove",
    c"memset",
    c"memcmp",
    c"strlen",
    c"strcmp",
    c"strncmp",
    c"strcpy",
    c"strncpy",
    c"strchr",
    c"strstr",
    c"snprintf",
    c"printf",
    c"fopen",
    c"fclose",
    c"fread",
    c"fwrite",
    c"fseek",
    c"ftell",
    c"open",
    c"close",
    c"read",
    c"write",
    c"lseek",
    c"pread",
    c"pwrite",
    c"fsync",
    c"dup",
    c"dup2",
    c"fcntl",
    c"access",
    c"unlink",
    c"mkdir",
    c"rmdir",
    c"rename",
    c"opendir",
    c"readdir",
    c"closedir",
    c"mmap",
    c"munmap",
    c"realpath",
    c"getcwd",
    c"socket",
    c"bind",
    c"listen",
    c"accept",
    c"connect",
    c"send",
    c"recv",
    c"sendto",
    c"recvfrom",
    c"setsockopt",
    c"getsockname",
    c"inet_pton",
    c"inet_ntop",
    c"htons",
    c"ntohs",
    c"getaddrinfo",
    c"freeaddrinfo",
    c"time",
    c"gettimeofday",
    c"clock_gettime",
    c"nanosleep",
    c"usleep",
    c"gmtime_r",
    c"localtime_r",
    c"strftime",
    c"mktime",
    c"sysconf",
    c"getpagesize",
    c"uname",
    c"gethostname",
    c"isatty",
    c"fork",
    c"waitpid",
    c"pthread_create",
    c"pthread_join",
    c"pthread_self",
    c"dlsym",
    c"dladdr",
    c"dlopen",
    c"dlerror",
];

/// 必须存在的核心符号（用于"解析必须成功"的强断言）。
const CORE_NAMES: &[&CStr] = &[
    c"getpid", c"malloc", c"free", c"memcpy", c"strlen", c"open", c"close", c"read", c"write",
];

// =========================================================================
// 与系统动态加载器对拍
// =========================================================================

mod loader {
    use super::*;
    use resolve_common::posix::{assert_matches_loader, loader_addr, module_path};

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
    fn matches_dlsym_for_common_symbols() {
        if !dynamic_loader_available() {
            return;
        }
        assert_matches_loader(COMMON_NAMES, 60);
    }

    #[test]
    fn prefers_system_library_over_other_images() {
        if !dynamic_loader_available() {
            return;
        }
        // 系统库优先（Trusted）策略：这些符号必须命中 libc / libSystem / 加载器，
        // 而不是主程序（主程序的 .dynsym 中它们只是 UNDEF 条目）。
        for name in [c"getpid", c"malloc", c"memcpy", c"printf", c"strlen"] {
            let target = addr(name).expect("core symbol");
            let path = module_path(target).unwrap_or_else(|| panic!("dladdr failed for {name:?}"));
            let base = basename(&path);
            let trusted = base.starts_with("libc.")
                || base.starts_with("libc-")
                || base.starts_with("ld-")
                || base.starts_with("ld-musl")
                || base == "libSystem.B.dylib"
                || base.starts_with("libsystem_")
                || base == "dyld"
                || base == "[vdso]"
                // macOS：所有 `/usr/lib/system/*`（含 libdyld.dylib）都是受信任系统库。
                || path.starts_with("/usr/lib/system/")
                || path.starts_with("/usr/lib/");
            assert!(trusted, "{name:?} resolved from untrusted image {path}");
        }
    }

    #[test]
    fn dlsym_agrees_on_pointer_identity() {
        if !dynamic_loader_available() {
            return;
        }
        // 抽样验证地址位模式完全一致（而非"同一模块内不同地址"）。
        for name in [c"getpid", c"malloc", c"strlen", c"open"] {
            let ours = addr(name).expect("core symbol");
            let theirs = loader_addr(name).expect("dlsym should find core symbol");
            assert_eq!(ours, theirs, "{name:?}");
        }
    }
}

// =========================================================================
// ELF 符号版本：默认版本优先与非默认版本回退（仅 glibc）
// =========================================================================

#[cfg(target_os = "linux")]
mod version {
    use super::*;
    use resolve_common::posix::loader_addr;

    /// 仅 glibc 提供带版本的兼容导出；musl / bionic / macOS 跳过相关断言。
    fn is_glibc() -> bool {
        loader_addr(c"gnu_get_libc_version").is_some()
    }

    /// glibc 中存在一批「只有非默认版本」的兼容导出：`dlsym` 语义查不到，
    /// 但符号确实已定义且可调用。`resolve` 必须回退命中。
    #[test]
    fn resolves_glibc_compat_symbols() {
        use resolve_common::posix::loader_versioned_addr;

        if !dynamic_loader_available() || !is_glibc() {
            return;
        }
        let cases = [
            (c"pthread_atfork", c"GLIBC_2.2.5"),
            (c"cfree", c"GLIBC_2.2.5"),
            (c"pthread_kill_other_threads_np", c"GLIBC_2.2.5"),
        ];
        let mut covered = false;
        for (name, version) in cases {
            // 用 `dlvsym` 取得该版本的真实地址；符号或版本不存在时跳过。
            let Some(expected) = loader_versioned_addr(name, version) else {
                continue;
            };
            covered = true;
            match loader_addr(name) {
                // 存在默认版本时，必须返回默认版本，而不是旧版本。
                Some(default) => assert_eq!(addr(name), Some(default), "{name:?}"),
                // 只有非默认版本：`dlsym` 语义查不到，`resolve` 必须回退命中。
                None => assert_eq!(
                    addr(name),
                    Some(expected),
                    "{name:?} should fall back to {version:?}"
                ),
            }
        }
        // 部分 32 位 glibc 环境不安装这些兼容符号；此时跳过而非误报失败。
        assert!(
            covered || cfg!(target_arch = "x86"),
            "none of the glibc compat symbols were available"
        );
    }

    /// 显式验证默认版本优先：`memcpy` 同时存在 `@GLIBC_2.2.5` 与
    /// `@@GLIBC_2.14` 时，`resolve` 不得返回旧 ABI 实现。
    #[test]
    fn prefers_default_version_over_hidden_old_abi() {
        use resolve_common::posix::loader_versioned_addr;

        if !dynamic_loader_available() || !is_glibc() {
            return;
        }
        let Some(old) = loader_versioned_addr(c"memcpy", c"GLIBC_2.2.5") else {
            return;
        };
        let Some(default) = loader_addr(c"memcpy") else {
            return;
        };
        assert_eq!(addr(c"memcpy"), Some(default));
        if old != default {
            assert_ne!(addr(c"memcpy"), Some(old), "must not select the old ABI");
        }
    }
}

// =========================================================================
// 名称 / 类型边界
// =========================================================================

mod boundary {
    use super::*;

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
        assert_eq!(addr(c"lib_unknown_definitely_missing_symbol_xyz"), None);
        // 未加载库中的符号同样必须返回 None，且不会触发 dlopen。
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
    fn rejects_size_mismatch_without_resolving() {
        // SAFETY: 仅验证尺寸检查分支（不符直接返回 None），不调用任何指针。
        unsafe {
            assert!(resolve::<u8>(c"getpid").is_none());
            assert!(resolve::<u128>(c"getpid").is_none());
            assert!(resolve::<[u8; 2]>(c"getpid").is_none());
            assert!(resolve::<u8>(c"lib_unknown_definitely_missing_symbol_xyz").is_none());
        }
    }

    #[test]
    fn accepts_any_as_ref_cstr() {
        if !dynamic_loader_available() {
            return;
        }
        let direct = addr(c"getpid");
        assert!(direct.is_some());
        // SAFETY: 仅比较地址位模式，不调用解析出的指针。
        let wrapped = unsafe { resolve::<*mut c_void>(Wrapper(c"getpid")) }.map(|p| p as usize);
        assert_eq!(direct, wrapped);
    }

    #[test]
    fn rejects_thread_local_symbol() {
        // glibc / musl 的 `errno` 是 TLS 符号，其值不是可调用地址，必须被拒绝。
        #[cfg(not(target_os = "macos"))]
        assert_eq!(addr(c"errno"), None);
        // macOS 的 `errno` 通过 `__error()` 访问；当前 macOS 15 上 `errno` 本身也能
        // 解析出地址（并非 TLS 拒绝路径），因此这里只验证正确的 errno 访问器可用。
        #[cfg(target_os = "macos")]
        assert!(
            addr(c"__error").is_some(),
            "__error should resolve on macOS"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn resolves_vdso_symbols_and_they_are_callable() {
        use resolve_common::posix::module_path;

        if !dynamic_loader_available() {
            return;
        }
        // vDSO 的动态段使用相对偏移，覆盖 `Image::from_dynamic` 的 rebase 分支。
        let target = addr(c"__vdso_time").expect("vDSO should export __vdso_time");
        let path = module_path(target).expect("dladdr on vDSO address");
        assert!(
            path.contains("vdso"),
            "unexpected module for vDSO symbol: {path}"
        );

        let vdso_time = sym::<unsafe extern "C" fn(*mut i64) -> i32>(c"__vdso_time");
        let mut now = 0i64;
        // SAFETY: 传入栈上有效可写指针，`__vdso_time` 签名为 `time_t *(*)(time_t *)`。
        let ret = unsafe { vdso_time(&mut now) };
        assert!(ret >= 0, "__vdso_time failed: {ret}");
        assert!(now > 1_000_000_000, "implausible vDSO time: {now}");

        assert!(addr(c"__vdso_clock_gettime").is_some());
        assert!(addr(c"__vdso_gettimeofday").is_some());
    }
}

// =========================================================================
// 自动加载：仅在系统库目录中查找未加载库
// =========================================================================

#[cfg(feature = "sys-auto-open")]
mod auto_open {
    use super::*;

    #[test]
    fn loads_unloaded_system_library() {
        if !dynamic_loader_available() {
            return;
        }
        // `sin` 位于系统 libm；若测试进程已加载 libm，则本用例退化为普通解析。
        if addr(c"sin").is_some() {
            return;
        }
        assert!(
            addr_auto(c"sin").is_some(),
            "auto-open should find sin in a system libm"
        );
        // 自动加载成功后，常规 resolve_now 也能看到该库。
        assert!(addr(c"sin").is_some());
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
        // 缓存只有 32 个槽位：解析远超 32 个不同符号必然触发 LRU 淘汰，
        // 之后重新解析必须得到与首次完全相同的地址。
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

    /// 引导信息缓存（`r_debug.r_map` 头）不得遮蔽后续 `dlopen` 的模块。
    #[cfg(target_os = "linux")]
    #[test]
    fn cached_bootstrap_does_not_hide_later_dlopen_modules() {
        use core::ffi::{c_char, c_int};

        if !dynamic_loader_available() {
            return;
        }
        // `openpty` 只由 `libutil.so.1` 导出；若进程已加载它则无法验证增量可见性。
        if addr(c"openpty").is_some() {
            return;
        }
        // 先完成一次解析，确保内部的 `r_map` 头缓存已经建立。
        assert!(addr(c"getpid").is_some());

        type DlopenFn = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
        let dlopen = sym::<DlopenFn>(c"dlopen");
        // SAFETY: `libutil.so.1` 为合法库名，`RTLD_NOW` 是有效标志。
        let handle = unsafe { dlopen(c"libutil.so.1".as_ptr(), resolve_common::posix::RTLD_NOW) };
        if handle.is_null() {
            // 环境没有 `libutil.so.1` 时跳过，不把环境差异误报为缓存缺陷。
            return;
        }

        let ours = addr(c"openpty").expect("openpty should be visible after dlopen");
        let loader = resolve_common::posix::loader_addr(c"openpty")
            .expect("dlsym should find openpty after dlopen");
        assert_eq!(ours, loader);
    }
}

// =========================================================================
// 内存分配与内存/字符串函数（真实执行）
// =========================================================================

#[cfg(target_pointer_width = "64")]
mod mem {
    use super::*;
    use core::ffi::{c_char, c_int, c_void};

    type MallocFn = unsafe extern "C" fn(usize) -> *mut c_void;
    type CallocFn = unsafe extern "C" fn(usize, usize) -> *mut c_void;
    type ReallocFn = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
    type FreeFn = unsafe extern "C" fn(*mut c_void);
    type PosixMemalignFn = unsafe extern "C" fn(*mut *mut c_void, usize, usize) -> c_int;
    type MemcpyFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *mut c_void;
    type MemsetFn = unsafe extern "C" fn(*mut c_void, c_int, usize) -> *mut c_void;
    type MemcmpFn = unsafe extern "C" fn(*const c_void, *const c_void, usize) -> c_int;
    type StrlenFn = unsafe extern "C" fn(*const c_char) -> usize;
    type StrcmpFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
    type StrncmpFn = unsafe extern "C" fn(*const c_char, *const c_char, usize) -> c_int;
    type StrcpyFn = unsafe extern "C" fn(*mut c_char, *const c_char) -> *mut c_char;
    type StrncpyFn = unsafe extern "C" fn(*mut c_char, *const c_char, usize) -> *mut c_char;
    type StrchrFn = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_char;
    type StrstrFn = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char;
    type SnprintfFn = unsafe extern "C" fn(*mut c_char, usize, *const c_char, ...) -> c_int;

    #[test]
    fn malloc_roundtrip_and_alignment() {
        if !dynamic_loader_available() {
            return;
        }
        let malloc = sym::<MallocFn>(c"malloc");
        let free = sym::<FreeFn>(c"free");
        let len = 4096usize;
        // SAFETY: `malloc` 返回至少 `len` 字节的可写堆内存；写满后再读回，最后释放。
        unsafe {
            let block = malloc(len);
            assert!(!block.is_null(), "malloc({len}) returned NULL");
            assert_eq!(block as usize % align_of::<usize>(), 0);
            core::ptr::write_bytes(block as *mut u8, 0xAB, len);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert!(bytes.iter().all(|&b| b == 0xAB));
            free(block);
        }
    }

    #[test]
    fn calloc_zeroes_memory() {
        if !dynamic_loader_available() {
            return;
        }
        let calloc = sym::<CallocFn>(c"calloc");
        let free = sym::<FreeFn>(c"free");
        let count = 64usize;
        let size = 32usize;
        // SAFETY: `calloc` 返回 `count * size` 字节且保证清零；读取后释放。
        unsafe {
            let block = calloc(count, size);
            assert!(!block.is_null(), "calloc returned NULL");
            let bytes = core::slice::from_raw_parts(block as *const u8, count * size);
            assert!(bytes.iter().all(|&b| b == 0), "calloc must zero memory");
            free(block);
        }
    }

    #[test]
    fn realloc_preserves_contents() {
        if !dynamic_loader_available() {
            return;
        }
        let malloc = sym::<MallocFn>(c"malloc");
        let realloc = sym::<ReallocFn>(c"realloc");
        let free = sym::<FreeFn>(c"free");
        // SAFETY: 先分配 16 字节写入数据，再扩容到 4096 字节并校验前 16 字节保持不变。
        unsafe {
            let block = malloc(16);
            assert!(!block.is_null());
            core::ptr::copy_nonoverlapping(b"0123456789abcdef".as_ptr(), block as *mut u8, 16);
            let grown = realloc(block, 4096);
            assert!(!grown.is_null(), "realloc grow returned NULL");
            let bytes = core::slice::from_raw_parts(grown as *const u8, 16);
            assert_eq!(bytes, b"0123456789abcdef");
            free(grown);

            // `realloc(NULL, n)` 等价于 `malloc(n)`。
            let fresh = realloc(core::ptr::null_mut(), 32);
            assert!(!fresh.is_null());
            free(fresh);

            // `realloc(p, 0)` 的返回值依平台而异（可能释放并返回 NULL），
            // 这里只验证不崩溃，非空时补一次 free。
            let zeroed = malloc(16);
            assert!(!zeroed.is_null());
            let result = realloc(zeroed, 0);
            if !result.is_null() {
                free(result);
            }
        }
    }

    #[test]
    fn posix_memalign_returns_aligned_block() {
        if !dynamic_loader_available() {
            return;
        }
        let posix_memalign = sym::<PosixMemalignFn>(c"posix_memalign");
        let free = sym::<FreeFn>(c"free");
        let mut block: *mut c_void = core::ptr::null_mut();
        // SAFETY: `block` 为栈上有效可写指针；对齐与长度均满足 `posix_memalign` 约束。
        let rc = unsafe { posix_memalign(&mut block, 64, 1024) };
        assert_eq!(rc, 0, "posix_memalign failed: {rc}");
        assert!(!block.is_null());
        assert_eq!(block as usize % 64, 0, "block is not 64-byte aligned");
        // SAFETY: 块由 `posix_memalign` 分配，长度 1024 字节可写。
        unsafe {
            core::ptr::write_bytes(block as *mut u8, 0x5A, 1024);
            free(block);
        }
    }

    #[test]
    fn free_of_null_is_noop() {
        if !dynamic_loader_available() {
            return;
        }
        let free = sym::<FreeFn>(c"free");
        // SAFETY: `free(NULL)` 在 C 标准中定义为无操作。
        unsafe { free(core::ptr::null_mut()) };
    }

    #[test]
    fn large_allocation_is_usable() {
        if !dynamic_loader_available() {
            return;
        }
        let malloc = sym::<MallocFn>(c"malloc");
        let memset = sym::<MemsetFn>(c"memset");
        let free = sym::<FreeFn>(c"free");
        let len = 64 * 1024 * 1024usize;
        // SAFETY: 分配 64 MiB 后用 `memset` 填充并抽查首尾字节，最后释放。
        unsafe {
            let block = malloc(len);
            assert!(!block.is_null(), "malloc(64MiB) returned NULL");
            memset(block, 0x3C, len);
            let bytes = core::slice::from_raw_parts(block as *const u8, len);
            assert_eq!(bytes[0], 0x3C);
            assert_eq!(bytes[len / 2], 0x3C);
            assert_eq!(bytes[len - 1], 0x3C);
            free(block);
        }
    }

    #[test]
    fn memcpy_and_memmove_handle_overlap() {
        if !dynamic_loader_available() {
            return;
        }
        let memcpy = sym::<MemcpyFn>(c"memcpy");
        let memmove = sym::<MemcpyFn>(c"memmove");

        let mut dst = [0u8; 8];
        // SAFETY: 源与目标各 8 字节且互不重叠。
        unsafe {
            memcpy(
                dst.as_mut_ptr() as *mut c_void,
                b"abcdefgh".as_ptr() as *const c_void,
                8,
            )
        };
        assert_eq!(&dst, b"abcdefgh");

        // 重叠拷贝：dst = buf + 2，src = buf，n = 6 → "ababcdef"。
        let mut buf = *b"abcdefgh";
        // SAFETY: `memmove` 允许重叠；两端都在同一 8 字节缓冲内。
        unsafe {
            memmove(
                buf.as_mut_ptr().add(2) as *mut c_void,
                buf.as_ptr() as *const c_void,
                6,
            )
        };
        assert_eq!(&buf, b"ababcdef");

        // 反向重叠：dst = buf，src = buf + 2，n = 6 → "cdefghgh"。
        let mut buf = *b"abcdefgh";
        // SAFETY: 同上，重叠区间由 `memmove` 语义保证正确。
        unsafe {
            memmove(
                buf.as_mut_ptr() as *mut c_void,
                buf.as_ptr().add(2) as *const c_void,
                6,
            )
        };
        assert_eq!(&buf, b"cdefghgh");
    }

    #[test]
    fn memset_and_memcmp_match_slices() {
        if !dynamic_loader_available() {
            return;
        }
        let memset = sym::<MemsetFn>(c"memset");
        let memcmp = sym::<MemcmpFn>(c"memcmp");

        let mut buf = [0u8; 16];
        // SAFETY: `buf` 长度 16，`memset` 写入长度如实传入。
        unsafe { memset(buf.as_mut_ptr() as *mut c_void, 0x7F, 16) };
        assert!(buf.iter().all(|&b| b == 0x7F));

        // SAFETY: 两个切片各 4 字节可读。
        unsafe {
            assert_eq!(
                memcmp(
                    b"abcd".as_ptr() as *const c_void,
                    b"abcd".as_ptr() as *const c_void,
                    4
                ),
                0
            );
            assert!(
                memcmp(
                    b"abcd".as_ptr() as *const c_void,
                    b"abce".as_ptr() as *const c_void,
                    4
                ) < 0
            );
            assert!(
                memcmp(
                    b"abce".as_ptr() as *const c_void,
                    b"abcd".as_ptr() as *const c_void,
                    4
                ) > 0
            );
            // 只比较前 3 字节时前缀相同 → 0。
            assert_eq!(
                memcmp(
                    b"abcd".as_ptr() as *const c_void,
                    b"abce".as_ptr() as *const c_void,
                    3
                ),
                0
            );
            // 长度为 0 时恒为 0。
            assert_eq!(
                memcmp(
                    b"abcd".as_ptr() as *const c_void,
                    b"zzzz".as_ptr() as *const c_void,
                    0
                ),
                0
            );
        }
    }

    #[test]
    fn string_functions_boundaries() {
        if !dynamic_loader_available() {
            return;
        }
        let strlen = sym::<StrlenFn>(c"strlen");
        let strcmp = sym::<StrcmpFn>(c"strcmp");
        let strncmp = sym::<StrncmpFn>(c"strncmp");
        let strcpy = sym::<StrcpyFn>(c"strcpy");
        let strncpy = sym::<StrncpyFn>(c"strncpy");
        let strchr = sym::<StrchrFn>(c"strchr");
        let strstr = sym::<StrstrFn>(c"strstr");

        // SAFETY: 全部入参为以 NUL 结尾的字面量或长度足够的栈缓冲。
        unsafe {
            assert_eq!(strlen(c"".as_ptr()), 0);
            assert_eq!(strlen(c"hello".as_ptr()), 5);
            // 内部 NUL 之后的内容不计入长度。
            assert_eq!(strlen(b"ab\0cd".as_ptr() as *const c_char), 2);

            assert_eq!(strcmp(c"".as_ptr(), c"".as_ptr()), 0);
            assert!(strcmp(c"a".as_ptr(), c"b".as_ptr()) < 0);
            assert!(strcmp(c"b".as_ptr(), c"a".as_ptr()) > 0);
            assert!(strcmp(c"ab".as_ptr(), c"a".as_ptr()) > 0);

            assert_eq!(strncmp(c"abc".as_ptr(), c"abd".as_ptr(), 0), 0);
            assert_eq!(strncmp(c"abc".as_ptr(), c"abd".as_ptr(), 2), 0);
            assert!(strncmp(c"abc".as_ptr(), c"abd".as_ptr(), 3) < 0);

            let mut dst = [0u8; 16];
            let ret = strcpy(dst.as_mut_ptr() as *mut c_char, c"xyz".as_ptr());
            assert_eq!(ret, dst.as_mut_ptr() as *mut c_char);
            assert_eq!(
                CStr::from_ptr(dst.as_ptr() as *const c_char).to_bytes(),
                b"xyz"
            );

            // `strncpy` 截断时不会写入 NUL，且剩余部分补零。
            let mut padded = [0xFFu8; 8];
            strncpy(padded.as_mut_ptr() as *mut c_char, c"ab".as_ptr(), 6);
            assert_eq!(&padded[..6], b"ab\0\0\0\0");

            let found = strchr(c"hello".as_ptr(), b'l' as c_int);
            assert!(!found.is_null());
            assert_eq!(
                CStr::from_ptr(found).to_bytes(),
                b"llo",
                "strchr should point at the first match"
            );
            assert!(strchr(c"hello".as_ptr(), b'z' as c_int).is_null());
            // 搜索 NUL 时返回指向结尾 NUL 的指针。
            let tail = strchr(c"hi".as_ptr(), 0);
            assert!(!tail.is_null());
            assert_eq!(*tail, 0);

            let hit = strstr(c"hello world".as_ptr(), c"o w".as_ptr());
            assert!(!hit.is_null());
            assert_eq!(CStr::from_ptr(hit).to_bytes(), b"o world");
            assert!(strstr(c"hello".as_ptr(), c"xyz".as_ptr()).is_null());
        }
    }

    #[test]
    fn snprintf_variadic_and_truncation() {
        if !dynamic_loader_available() {
            return;
        }
        let snprintf = sym::<SnprintfFn>(c"snprintf");

        let mut out = [0u8; 32];
        // SAFETY: 变参依次为 `int`、字符串指针、`size_t`，与 `printf` 语义一致；
        // 缓冲区长度如实传入，输出以 NUL 结尾。
        let written = unsafe {
            snprintf(
                out.as_mut_ptr() as *mut c_char,
                out.len(),
                c"%d-%s-%zu".as_ptr(),
                42 as c_int,
                c"hi".as_ptr(),
                7usize,
            )
        };
        assert_eq!(written, 7);
        assert_eq!(&out[..7], b"42-hi-7");
        assert_eq!(out[7], 0);

        // 截断：返回值仍是"本应写入的长度"，且结果以 NUL 结尾。
        let mut small = [0u8; 4];
        // SAFETY: 同上，`small` 长度为 4，格式化结果需要 6 字节。
        let needed = unsafe {
            snprintf(
                small.as_mut_ptr() as *mut c_char,
                small.len(),
                c"%s".as_ptr(),
                c"abcdef".as_ptr(),
            )
        };
        assert_eq!(needed, 6);
        assert_eq!(&small[..3], b"abc");
        assert_eq!(small[3], 0);

        // size == 0 时不得写入任何字节（可传空指针）。
        let mut untouched = [0xAAu8; 4];
        // SAFETY: `size == 0` 时 C 标准保证不写入缓冲区。
        let needed = unsafe {
            snprintf(
                untouched.as_mut_ptr() as *mut c_char,
                0,
                c"%s".as_ptr(),
                c"abcdef".as_ptr(),
            )
        };
        assert_eq!(needed, 6);
        assert!(untouched.iter().all(|&b| b == 0xAA));
    }
}

// =========================================================================
// 时钟（真实执行）
// =========================================================================

#[cfg(target_pointer_width = "64")]
mod clock {
    use super::*;
    use core::ffi::{c_char, c_int, c_long};
    use std::time::{SystemTime, UNIX_EPOCH};

    type TimeFn = unsafe extern "C" fn(*mut i64) -> i64;
    type GettimeofdayFn = unsafe extern "C" fn(*mut Timeval, *mut c_void) -> c_int;
    type ClockGettimeFn = unsafe extern "C" fn(c_int, *mut Timespec) -> c_int;
    type NanosleepFn = unsafe extern "C" fn(*const Timespec, *mut Timespec) -> c_int;
    type UsleepFn = unsafe extern "C" fn(u32) -> c_int;
    type GmtimeR = unsafe extern "C" fn(*const i64, *mut Tm) -> *mut Tm;
    type MktimeFn = unsafe extern "C" fn(*mut Tm) -> i64;
    type StrftimeFn = unsafe extern "C" fn(*mut c_char, usize, *const c_char, *const Tm) -> usize;

    const CLOCK_REALTIME: c_int = 0;
    #[cfg(target_os = "macos")]
    const CLOCK_MONOTONIC: c_int = 6;
    #[cfg(not(target_os = "macos"))]
    const CLOCK_MONOTONIC: c_int = 1;

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct Timeval {
        tv_sec: i64,
        tv_usec: i32,
    }

    #[cfg(not(target_os = "macos"))]
    #[repr(C)]
    struct Timeval {
        tv_sec: i64,
        tv_usec: i64,
    }

    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    #[repr(C)]
    struct Tm {
        tm_sec: c_int,
        tm_min: c_int,
        tm_hour: c_int,
        tm_mday: c_int,
        tm_mon: c_int,
        tm_year: c_int,
        tm_wday: c_int,
        tm_yday: c_int,
        tm_isdst: c_int,
        tm_gmtoff: c_long,
        tm_zone: *const c_char,
    }

    fn system_epoch_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_secs() as i64
    }

    #[test]
    fn time_matches_system_clock() {
        if !dynamic_loader_available() {
            return;
        }
        let time = sym::<TimeFn>(c"time");
        // SAFETY: 传入栈上有效可写指针；`time` 也允许 NULL。
        let now = unsafe { time(core::ptr::null_mut()) };
        let reference = system_epoch_secs();
        assert!(
            (now - reference).abs() <= 5,
            "time()={now} vs SystemTime={reference}"
        );
    }

    #[test]
    fn gettimeofday_matches_time() {
        if !dynamic_loader_available() {
            return;
        }
        let time = sym::<TimeFn>(c"time");
        let gettimeofday = sym::<GettimeofdayFn>(c"gettimeofday");
        let mut tv = Timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        // SAFETY: `tv` 为栈上有效可写结构，第二参数允许为空。
        let rc = unsafe { gettimeofday(&mut tv, core::ptr::null_mut()) };
        assert_eq!(rc, 0, "gettimeofday failed");
        // SAFETY: 无参数调用。
        let now = unsafe { time(core::ptr::null_mut()) };
        assert!(
            (tv.tv_sec - now).abs() <= 1,
            "tv_sec={} time={now}",
            tv.tv_sec
        );
        assert!(tv.tv_usec >= 0 && tv.tv_usec < 1_000_000);
    }

    #[test]
    fn clock_gettime_realtime_and_monotonic() {
        if !dynamic_loader_available() {
            return;
        }
        let clock_gettime = sym::<ClockGettimeFn>(c"clock_gettime");

        let mut real = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `real` 为栈上有效可写结构。
        assert_eq!(unsafe { clock_gettime(CLOCK_REALTIME, &mut real) }, 0);
        let reference = system_epoch_secs();
        assert!(
            (real.tv_sec - reference).abs() <= 5,
            "CLOCK_REALTIME={} vs {reference}",
            real.tv_sec
        );
        assert!(real.tv_nsec >= 0 && real.tv_nsec < 1_000_000_000);

        let mut first = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut second = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: 两个结构均为栈上有效可写内存。
        unsafe {
            assert_eq!(clock_gettime(CLOCK_MONOTONIC, &mut first), 0);
            assert_eq!(clock_gettime(CLOCK_MONOTONIC, &mut second), 0);
        }
        let lhs = first.tv_sec * 1_000_000_000 + first.tv_nsec;
        let rhs = second.tv_sec * 1_000_000_000 + second.tv_nsec;
        assert!(rhs >= lhs, "CLOCK_MONOTONIC went backwards: {lhs} > {rhs}");

        // 非法 clock id 必须失败并设置 errno。
        let mut bogus = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let (rc, errno) = resolve_common::posix::call_with_errno(|| {
            // SAFETY: `bogus` 为栈上有效可写结构。
            unsafe { clock_gettime(-1, &mut bogus) }
        });
        assert_eq!(rc, -1);
        assert_eq!(errno, resolve_common::posix::EINVAL);
    }

    #[test]
    fn nanosleep_and_usleep_advance_monotonic_clock() {
        if !dynamic_loader_available() {
            return;
        }
        let clock_gettime = sym::<ClockGettimeFn>(c"clock_gettime");
        let nanosleep = sym::<NanosleepFn>(c"nanosleep");
        let usleep = sym::<UsleepFn>(c"usleep");

        let read = || {
            let mut ts = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` 为栈上有效可写结构。
            assert_eq!(unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) }, 0);
            ts.tv_sec * 1_000_000_000 + ts.tv_nsec
        };

        let before = read();
        let request = Timespec {
            tv_sec: 0,
            tv_nsec: 2_000_000,
        };
        // SAFETY: `request` 为栈上有效只读结构，第二参数允许为空。
        let rc = unsafe { nanosleep(&request, core::ptr::null_mut()) };
        assert_eq!(rc, 0, "nanosleep failed");
        let after = read();
        assert!(
            after > before,
            "monotonic clock did not advance: {before} -> {after}"
        );

        // SAFETY: `usleep` 仅按值接收微秒数。
        assert_eq!(unsafe { usleep(1_000) }, 0);
        assert!(read() >= after);
    }

    #[test]
    fn gmtime_r_and_strftime_render_known_instant() {
        if !dynamic_loader_available() {
            return;
        }
        let gmtime_r = sym::<GmtimeR>(c"gmtime_r");
        let strftime = sym::<StrftimeFn>(c"strftime");

        // 1_000_000_000 → 2001-09-09T01:46:40Z
        let instant: i64 = 1_000_000_000;
        let mut tm = Tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        // SAFETY: `instant` 与 `tm` 均为栈上有效内存。
        let out = unsafe { gmtime_r(&instant, &mut tm) };
        assert!(!out.is_null(), "gmtime_r failed");
        assert_eq!(tm.tm_year, 101, "tm_year should be year - 1900");
        assert_eq!(tm.tm_mon, 8, "tm_mon should be 0-based September");
        assert_eq!(tm.tm_mday, 9);
        assert_eq!(tm.tm_hour, 1);
        assert_eq!(tm.tm_min, 46);
        assert_eq!(tm.tm_sec, 40);
        assert_eq!(tm.tm_isdst, 0);

        let mut buf = [0u8; 64];
        // SAFETY: `buf` 长度如实传入，`tm` 为 `gmtime_r` 填充的有效结构。
        let len = unsafe {
            strftime(
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                c"%Y-%m-%d %H:%M:%S".as_ptr(),
                &tm,
            )
        };
        assert_eq!(len, 19);
        assert_eq!(&buf[..19], b"2001-09-09 01:46:40");
        assert_eq!(buf[19], 0);
    }

    #[test]
    fn localtime_r_and_mktime_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let localtime_r = sym::<GmtimeR>(c"localtime_r");
        let mktime = sym::<MktimeFn>(c"mktime");

        let instant: i64 = 1_700_000_000;
        let mut tm = Tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: -1,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        // SAFETY: `instant` 与 `tm` 均为栈上有效内存。
        assert!(!unsafe { localtime_r(&instant, &mut tm) }.is_null());
        // SAFETY: `tm` 由 `localtime_r` 填充，`mktime` 按本地时区还原。
        let back = unsafe { mktime(&mut tm) };
        assert_eq!(back, instant, "localtime_r/mktime roundtrip mismatch");
    }
}

// =========================================================================
// 文件系统（真实执行 + 与 std::fs 双向对拍）
// =========================================================================

#[cfg(target_pointer_width = "64")]
mod fs {
    use super::*;
    use core::ffi::{c_char, c_int, c_void};
    use lib_unknown_sys::syscall::flags;
    use resolve_common::posix::{self, call_with_errno};
    use resolve_common::temp_path;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    #[cfg(target_os = "macos")]
    type ModeT = u16;
    #[cfg(not(target_os = "macos"))]
    type ModeT = u32;

    type OpenFn = unsafe extern "C" fn(*const c_char, c_int, ...) -> c_int;
    type CloseFn = unsafe extern "C" fn(c_int) -> c_int;
    type ReadFn = unsafe extern "C" fn(c_int, *mut c_void, usize) -> isize;
    type WriteFn = unsafe extern "C" fn(c_int, *const c_void, usize) -> isize;
    type LseekFn = unsafe extern "C" fn(c_int, i64, c_int) -> i64;
    type PreadFn = unsafe extern "C" fn(c_int, *mut c_void, usize, i64) -> isize;
    type PwriteFn = unsafe extern "C" fn(c_int, *const c_void, usize, i64) -> isize;
    type FsyncFn = unsafe extern "C" fn(c_int) -> c_int;
    type DupFn = unsafe extern "C" fn(c_int) -> c_int;
    type Dup2Fn = unsafe extern "C" fn(c_int, c_int) -> c_int;
    type FcntlFn = unsafe extern "C" fn(c_int, c_int, ...) -> c_int;
    type AccessFn = unsafe extern "C" fn(*const c_char, c_int) -> c_int;
    type UnlinkFn = unsafe extern "C" fn(*const c_char) -> c_int;
    type MkdirFn = unsafe extern "C" fn(*const c_char, ModeT) -> c_int;
    type RmdirFn = unsafe extern "C" fn(*const c_char) -> c_int;
    type RenameFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
    type FopenFn = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_void;
    type FreadFn = unsafe extern "C" fn(*mut c_void, usize, usize, *mut c_void) -> usize;
    type FwriteFn = unsafe extern "C" fn(*const c_void, usize, usize, *mut c_void) -> usize;
    type FseekFn = unsafe extern "C" fn(*mut c_void, i64, c_int) -> c_int;
    type FtellFn = unsafe extern "C" fn(*mut c_void) -> i64;
    type FcloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type OpendirFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type ReaddirFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type ClosedirFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type MmapFn = unsafe extern "C" fn(*mut c_void, usize, c_int, c_int, c_int, i64) -> *mut c_void;
    type MunmapFn = unsafe extern "C" fn(*mut c_void, usize) -> c_int;
    type RealpathFn = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_char;
    type GetcwdFn = unsafe extern "C" fn(*mut c_char, usize) -> *mut c_char;

    const F_OK: c_int = 0;
    const F_GETFL: c_int = 3;
    const O_ACCMODE: c_int = 3;

    /// `dirent.d_reclen` 在 Linux 与 macOS 上都位于偏移 16。
    fn cpath(path: &Path) -> std::ffi::CString {
        std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path without NUL")
    }

    /// Linux / Android `dirent`：`d_reclen`@16、`d_type`@18、`d_name`@19。
    ///
    /// # Safety
    ///
    /// `entry` 必须指向 `readdir` 返回的有效 `dirent` 记录。
    #[cfg(not(target_os = "macos"))]
    unsafe fn dirent_name_linux(entry: *const u8) -> Option<Vec<u8>> {
        // SAFETY: `d_reclen` 位于记录内固定偏移，调用方保证记录可读。
        let reclen = unsafe { core::ptr::read_unaligned(entry.add(16) as *const u16) } as usize;
        if reclen <= 19 {
            return None;
        }
        let max = reclen - 19;
        // SAFETY: `d_name` 位于记录内，且 `max` 保证不越过记录边界。
        let name_ptr = unsafe { entry.add(19) };
        let mut out = Vec::new();
        for index in 0..max {
            // SAFETY: `index < max`，仍在记录范围内。
            let byte = unsafe { *name_ptr.add(index) };
            if byte == 0 {
                return Some(out);
            }
            out.push(byte);
        }
        None
    }

    /// macOS `readdir$INODE64`（arm64 与 x86_64 的 64 位 inode 变体）：
    /// `d_reclen`@16、`d_namlen`@18（`u16`）、`d_name`@21。
    ///
    /// # Safety
    ///
    /// `entry` 必须指向 `readdir` 返回的有效 `dirent` 记录。
    #[cfg(target_os = "macos")]
    unsafe fn dirent_name_inode64(entry: *const u8) -> Option<Vec<u8>> {
        // SAFETY: 两个字段都位于记录内固定偏移，调用方保证记录可读。
        let (reclen, namlen) = unsafe {
            (
                core::ptr::read_unaligned(entry.add(16) as *const u16) as usize,
                core::ptr::read_unaligned(entry.add(18) as *const u16) as usize,
            )
        };
        if reclen <= 21 || namlen == 0 || namlen > reclen - 21 {
            return None;
        }
        // SAFETY: `d_name` 位于记录内，`namlen <= reclen - 21` 保证不越界。
        Some(unsafe { core::slice::from_raw_parts(entry.add(21), namlen) }.to_vec())
    }

    /// macOS x86_64 旧式 `readdir`（32 位 inode 变体）：
    /// `d_reclen`@4、`d_namlen`@7（`u8`）、`d_name`@8。
    ///
    /// # Safety
    ///
    /// `entry` 必须指向 `readdir` 返回的有效 `dirent` 记录。
    #[cfg(target_os = "macos")]
    unsafe fn dirent_name_legacy(entry: *const u8) -> Option<Vec<u8>> {
        // SAFETY: 两个字段都位于记录内固定偏移，调用方保证记录可读。
        let (reclen, namlen) = unsafe {
            (
                core::ptr::read_unaligned(entry.add(4) as *const u16) as usize,
                *entry.add(7) as usize,
            )
        };
        if reclen <= 8 || namlen == 0 || namlen > reclen - 8 {
            return None;
        }
        // SAFETY: `d_name` 位于记录内，`namlen <= reclen - 8` 保证不越界。
        Some(unsafe { core::slice::from_raw_parts(entry.add(8), namlen) }.to_vec())
    }

    /// 遍历目录并用指定布局解析文件名；解析失败时返回 `None`。
    fn collect_dir_names(
        c_dir: &std::ffi::CStr,
        parse: unsafe fn(*const u8) -> Option<Vec<u8>>,
    ) -> Option<std::collections::BTreeSet<Vec<u8>>> {
        let opendir = sym::<OpendirFn>(c"opendir");
        let readdir = sym::<ReaddirFn>(c"readdir");
        let closedir = sym::<ClosedirFn>(c"closedir");

        let mut names = std::collections::BTreeSet::new();
        // SAFETY: `c_dir` 为 NUL 结尾路径；`readdir` 返回的记录在下次调用前有效，
        // 这里立即拷贝文件名，不跨调用持有指针；句柄由 `closedir` 释放。
        unsafe {
            let handle = opendir(c_dir.as_ptr());
            assert!(!handle.is_null(), "opendir failed");
            loop {
                let entry = readdir(handle);
                if entry.is_null() {
                    break;
                }
                let Some(name) = parse(entry as *const u8) else {
                    closedir(handle);
                    return None;
                };
                if name != b"." && name != b".." {
                    names.insert(name);
                }
            }
            assert_eq!(closedir(handle), 0);
        }
        Some(names)
    }

    #[test]
    fn raw_write_is_readable_by_std() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let write = sym::<WriteFn>(c"write");
        let lseek = sym::<LseekFn>(c"lseek");
        let fsync = sym::<FsyncFn>(c"fsync");
        let close = sym::<CloseFn>(c"close");

        let path = temp_path("fs-raw-write");
        let c_path = cpath(&path);
        let payload = b"lib-unknown raw write payload";
        let mode: ModeT = 0o600;

        // SAFETY: 路径为 NUL 结尾字符串；变参 mode 与 `open` 语义一致。
        let fd = unsafe {
            open(
                c_path.as_ptr(),
                (flags::O_RDWR | flags::O_CREAT | flags::O_TRUNC) as c_int,
                mode as u32,
            )
        };
        assert!(fd >= 0, "open failed: errno={}", posix::errno());

        // SAFETY: `fd` 有效，缓冲区长度如实传入。
        unsafe {
            assert_eq!(
                write(fd, payload.as_ptr() as *const c_void, payload.len()),
                payload.len() as isize
            );
            assert_eq!(lseek(fd, 0, flags::SEEK_END as c_int), payload.len() as i64);
            assert_eq!(fsync(fd), 0);
            assert_eq!(close(fd), 0);
        }

        let read_back = std::fs::read(&path).expect("std read failed");
        assert_eq!(read_back, payload);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn std_write_is_readable_by_raw_syscalls() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let read = sym::<ReadFn>(c"read");
        let pread = sym::<PreadFn>(c"pread");
        let lseek = sym::<LseekFn>(c"lseek");
        let close = sym::<CloseFn>(c"close");

        let path = temp_path("fs-std-write");
        let payload = b"0123456789abcdef";
        std::fs::write(&path, payload).expect("std write failed");
        let c_path = cpath(&path);

        // SAFETY: 路径为 NUL 结尾字符串；只读打开不需要 mode。
        let fd = unsafe { open(c_path.as_ptr(), flags::O_RDONLY as c_int) };
        assert!(fd >= 0, "open failed: errno={}", posix::errno());

        let mut buf = [0u8; 32];
        // SAFETY: `fd` 有效，`buf` 长度如实传入。
        unsafe {
            assert_eq!(lseek(fd, 0, flags::SEEK_SET as c_int), 0);
            assert_eq!(
                read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()),
                payload.len() as isize
            );
            assert_eq!(&buf[..payload.len()], payload);

            // `pread` 不改变文件偏移。
            assert_eq!(lseek(fd, 0, flags::SEEK_SET as c_int), 0);
            let mut tail = [0u8; 4];
            assert_eq!(pread(fd, tail.as_mut_ptr() as *mut c_void, 4, 12), 4);
            assert_eq!(&tail, b"cdef");
            assert_eq!(lseek(fd, 0, flags::SEEK_CUR as c_int), 0);

            // 读到 EOF 返回 0。
            assert_eq!(lseek(fd, 0, flags::SEEK_END as c_int), payload.len() as i64);
            assert_eq!(read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()), 0);

            assert_eq!(close(fd), 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pwrite_writes_at_offset_without_moving_cursor() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let pwrite = sym::<PwriteFn>(c"pwrite");
        let lseek = sym::<LseekFn>(c"lseek");
        let close = sym::<CloseFn>(c"close");

        let path = temp_path("fs-pwrite");
        let c_path = cpath(&path);
        let mode: ModeT = 0o600;

        // SAFETY: 路径 NUL 结尾；变参 mode 合法；`pwrite` 偏移为按值传递的 `off_t`。
        unsafe {
            let fd = open(
                c_path.as_ptr(),
                (flags::O_RDWR | flags::O_CREAT | flags::O_TRUNC) as c_int,
                mode as u32,
            );
            assert!(fd >= 0, "open failed: errno={}", posix::errno());
            assert_eq!(pwrite(fd, b"XXXX".as_ptr() as *const c_void, 4, 2), 4);
            assert_eq!(
                lseek(fd, 0, flags::SEEK_CUR as c_int),
                0,
                "pwrite must not move the file cursor"
            );
            assert_eq!(close(fd), 0);
        }

        let content = std::fs::read(&path).expect("std read failed");
        assert_eq!(content.len(), 6, "pwrite at offset 2 extends the file");
        assert_eq!(&content[..2], b"\0\0");
        assert_eq!(&content[2..], b"XXXX");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dup_shares_offset_and_dup2_replaces_descriptor() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let write = sym::<WriteFn>(c"write");
        let lseek = sym::<LseekFn>(c"lseek");
        let dup = sym::<DupFn>(c"dup");
        let dup2 = sym::<Dup2Fn>(c"dup2");
        let fcntl = sym::<FcntlFn>(c"fcntl");
        let close = sym::<CloseFn>(c"close");

        let path = temp_path("fs-dup");
        let c_path = cpath(&path);
        let mode: ModeT = 0o600;

        // SAFETY: 路径 NUL 结尾；变参 mode 合法。
        let fd = unsafe {
            open(
                c_path.as_ptr(),
                (flags::O_RDWR | flags::O_CREAT | flags::O_TRUNC) as c_int,
                mode as u32,
            )
        };
        assert!(fd >= 0);

        // SAFETY: `fd` 有效；`dup`/`dup2`/`fcntl` 仅按值或变参传参。
        unsafe {
            let duplicated = dup(fd);
            assert!(duplicated >= 0, "dup failed");
            assert_ne!(duplicated, fd);

            // 共享同一打开文件描述：写 4 字节后两个 fd 的偏移都前进 4。
            assert_eq!(write(fd, b"abcd".as_ptr() as *const c_void, 4), 4);
            assert_eq!(lseek(duplicated, 0, flags::SEEK_CUR as c_int), 4);

            // `fcntl(F_GETFL)` 报告读写模式。
            let status = fcntl(fd, F_GETFL);
            assert!(status >= 0, "fcntl(F_GETFL) failed");
            assert_eq!(status & O_ACCMODE, flags::O_RDWR as c_int);

            // `dup2` 让目标 fd 指向源 fd 的打开文件描述。
            let other = open(c_path.as_ptr(), flags::O_RDONLY as c_int);
            assert!(other >= 0);
            assert_eq!(fcntl(other, F_GETFL) & O_ACCMODE, flags::O_RDONLY as c_int);
            assert_eq!(dup2(fd, other), other);
            assert_eq!(fcntl(other, F_GETFL) & O_ACCMODE, flags::O_RDWR as c_int);

            assert_eq!(close(other), 0);
            assert_eq!(close(duplicated), 0);
            assert_eq!(close(fd), 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn error_paths_report_expected_errno() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let read = sym::<ReadFn>(c"read");
        let close = sym::<CloseFn>(c"close");
        let lseek = sym::<LseekFn>(c"lseek");
        let access = sym::<AccessFn>(c"access");

        let missing = c"/definitely/not/existing/lib-unknown";
        // SAFETY: 传入的路径均为 NUL 结尾字符串，缓冲区长度如实传递。
        unsafe {
            let (rc, errno) = call_with_errno(|| open(missing.as_ptr(), flags::O_RDONLY as c_int));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ENOENT);

            let (rc, errno) = call_with_errno(|| access(missing.as_ptr(), F_OK));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ENOENT);

            let (rc, errno) = call_with_errno(|| access(c"/".as_ptr(), F_OK));
            assert_eq!(rc, 0);
            assert_eq!(errno, posix::ENOENT, "errno must stay untouched on success");

            // 重复 close 与非法 fd。
            let (rc, errno) = call_with_errno(|| close(-1));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);

            // 只写 fd 上 read。
            let path = temp_path("fs-errors");
            let c_path = cpath(&path);
            let mode: ModeT = 0o600;
            let fd = open(
                c_path.as_ptr(),
                (flags::O_WRONLY | flags::O_CREAT | flags::O_TRUNC) as c_int,
                mode as u32,
            );
            assert!(fd >= 0);
            let mut buf = [0u8; 4];
            let (rc, errno) = call_with_errno(|| read(fd, buf.as_mut_ptr() as *mut c_void, 4));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);

            // 负偏移与非法 whence。
            let (rc, errno) = call_with_errno(|| lseek(fd, -1, flags::SEEK_SET as c_int));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EINVAL);
            let (rc, errno) = call_with_errno(|| lseek(fd, 0, 99));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EINVAL);

            assert_eq!(close(fd), 0);
            let (rc, errno) = call_with_errno(|| close(fd));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn directory_operations_match_std() {
        if !dynamic_loader_available() {
            return;
        }
        let mkdir = sym::<MkdirFn>(c"mkdir");
        let rmdir = sym::<RmdirFn>(c"rmdir");
        let rename = sym::<RenameFn>(c"rename");
        let unlink = sym::<UnlinkFn>(c"unlink");

        let dir = temp_path("fs-dir");
        let c_dir = cpath(&dir);
        let mode: ModeT = 0o700;

        // SAFETY: 路径均为 NUL 结尾字符串。
        unsafe {
            assert_eq!(mkdir(c_dir.as_ptr(), mode), 0, "mkdir failed");
            assert!(std::fs::metadata(&dir).expect("stat").is_dir());

            let file = dir.join("entry.bin");
            std::fs::write(&file, b"x").expect("write entry");
            let renamed = dir.join("renamed.bin");
            let (c_file, c_renamed) = (cpath(&file), cpath(&renamed));
            assert_eq!(rename(c_file.as_ptr(), c_renamed.as_ptr()), 0);
            assert!(!file.exists());
            assert!(renamed.exists());

            assert_eq!(unlink(c_renamed.as_ptr()), 0);
            assert!(std::fs::metadata(&renamed).is_err());

            assert_eq!(rmdir(c_dir.as_ptr()), 0);
            assert!(std::fs::metadata(&dir).is_err());

            // 对不存在的路径操作必须失败。
            let (rc, errno) = call_with_errno(|| rmdir(c_dir.as_ptr()));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ENOENT);
        }
    }

    #[test]
    fn stdio_stream_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let fopen = sym::<FopenFn>(c"fopen");
        let fwrite = sym::<FwriteFn>(c"fwrite");
        let fread = sym::<FreadFn>(c"fread");
        let fseek = sym::<FseekFn>(c"fseek");
        let ftell = sym::<FtellFn>(c"ftell");
        let fclose = sym::<FcloseFn>(c"fclose");

        let path = temp_path("fs-stdio");
        let c_path = cpath(&path);
        let payload = b"stdio payload";

        // SAFETY: 模式串与路径均为 NUL 结尾；`FILE*` 由 `fopen` 返回并由 `fclose` 释放。
        unsafe {
            let stream = fopen(c_path.as_ptr(), c"wb".as_ptr());
            assert!(!stream.is_null(), "fopen(wb) failed");
            assert_eq!(
                fwrite(payload.as_ptr() as *const c_void, 1, payload.len(), stream),
                payload.len()
            );
            assert_eq!(fclose(stream), 0);

            let stream = fopen(c_path.as_ptr(), c"rb".as_ptr());
            assert!(!stream.is_null(), "fopen(rb) failed");
            assert_eq!(fseek(stream, 0, flags::SEEK_END as c_int), 0);
            assert_eq!(ftell(stream), payload.len() as i64);
            assert_eq!(fseek(stream, 0, flags::SEEK_SET as c_int), 0);

            let mut buf = [0u8; 32];
            assert_eq!(
                fread(buf.as_mut_ptr() as *mut c_void, 1, buf.len(), stream),
                payload.len()
            );
            assert_eq!(&buf[..payload.len()], payload);
            assert_eq!(fclose(stream), 0);

            let (stream, errno) =
                call_with_errno(|| fopen(c"/definitely/not/existing".as_ptr(), c"rb".as_ptr()));
            assert!(stream.is_null());
            assert_eq!(errno, posix::ENOENT);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn opendir_readdir_matches_std_read_dir() {
        if !dynamic_loader_available() {
            return;
        }

        let dir = temp_path("fs-readdir");
        std::fs::create_dir(&dir).expect("create dir");
        for name in ["alpha.txt", "beta.txt", "gamma.bin"] {
            std::fs::write(dir.join(name), b"x").expect("write entry");
        }
        let c_dir = cpath(&dir);

        let expected: std::collections::BTreeSet<Vec<u8>> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name().as_bytes().to_vec())
            .collect();

        // macOS x86_64 同时导出 `readdir`（32 位 inode 旧布局）与
        // `readdir$INODE64`，`resolve` 可能命中任意一个；两种布局都尝试，
        // 只要其中一种与 `std::fs::read_dir` 完全一致即通过。
        #[cfg(not(target_os = "macos"))]
        {
            let names = collect_dir_names(&c_dir, dirent_name_linux)
                .expect("linux dirent layout should parse");
            assert_eq!(names, expected);
        }
        #[cfg(target_os = "macos")]
        {
            let inode64 = collect_dir_names(&c_dir, dirent_name_inode64);
            let legacy = collect_dir_names(&c_dir, dirent_name_legacy);
            assert!(
                inode64.as_ref() == Some(&expected) || legacy.as_ref() == Some(&expected),
                "readdir layout mismatch: inode64={inode64:?} legacy={legacy:?} expected={expected:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_mapping_reads_contents() {
        if !dynamic_loader_available() {
            return;
        }
        let open = sym::<OpenFn>(c"open");
        let close = sym::<CloseFn>(c"close");
        let mmap = sym::<MmapFn>(c"mmap");
        let munmap = sym::<MunmapFn>(c"munmap");

        let path = temp_path("fs-mmap");
        let payload = b"mapped file contents";
        std::fs::write(&path, payload).expect("write");
        let c_path = cpath(&path);

        // SAFETY: 映射长度等于文件长度，只读私有映射；校验后立即 `munmap`。
        unsafe {
            let fd = open(c_path.as_ptr(), flags::O_RDONLY as c_int);
            assert!(fd >= 0);
            let mapped = mmap(
                core::ptr::null_mut(),
                payload.len(),
                flags::PROT_READ as c_int,
                flags::MAP_PRIVATE as c_int,
                fd,
                0,
            );
            assert!(!mapped.is_null());
            assert_ne!(mapped as isize, -1, "mmap returned MAP_FAILED");
            let bytes = core::slice::from_raw_parts(mapped as *const u8, payload.len());
            assert_eq!(bytes, payload);
            assert_eq!(munmap(mapped, payload.len()), 0);
            assert_eq!(close(fd), 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn realpath_and_getcwd_match_std() {
        if !dynamic_loader_available() {
            return;
        }
        let realpath = sym::<RealpathFn>(c"realpath");
        let getcwd = sym::<GetcwdFn>(c"getcwd");

        let dir = temp_path("fs-realpath");
        std::fs::create_dir_all(&dir).expect("create dir");
        let c_dir = cpath(&dir);

        let mut buf = vec![0u8; 4096];
        // SAFETY: 缓冲区长度如实传入，`realpath`/`getcwd` 写入 NUL 结尾字符串。
        unsafe {
            let resolved = realpath(c_dir.as_ptr(), buf.as_mut_ptr() as *mut c_char);
            assert!(!resolved.is_null(), "realpath failed");
            let resolved = CStr::from_ptr(resolved).to_bytes().to_vec();
            let expected = std::fs::canonicalize(&dir).expect("canonicalize");
            assert_eq!(resolved, expected.as_os_str().as_bytes());

            let mut cwd_buf = vec![0u8; 4096];
            let cwd = getcwd(cwd_buf.as_mut_ptr() as *mut c_char, cwd_buf.len());
            assert!(!cwd.is_null(), "getcwd failed");
            let cwd = CStr::from_ptr(cwd).to_bytes().to_vec();
            let expected = std::env::current_dir().expect("current_dir");
            assert_eq!(cwd, expected.as_os_str().as_bytes());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// =========================================================================
// 网络（loopback 真实往返）
// =========================================================================

#[cfg(target_pointer_width = "64")]
mod net {
    use super::*;
    use core::ffi::{c_char, c_int, c_void};
    use lib_unknown_sys::syscall::flags::{
        AF_INET, AF_INET6, SO_REUSEADDR, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
    };
    use resolve_common::posix::{self, call_with_errno, sockaddr_in, sockaddr_port};

    type CloseFn = unsafe extern "C" fn(c_int) -> c_int;
    type SocketFn = unsafe extern "C" fn(c_int, c_int, c_int) -> c_int;
    type SetsockoptFn = unsafe extern "C" fn(c_int, c_int, c_int, *const c_void, u32) -> c_int;
    type BindFn = unsafe extern "C" fn(c_int, *const c_void, u32) -> c_int;
    type ListenFn = unsafe extern "C" fn(c_int, c_int) -> c_int;
    type AcceptFn = unsafe extern "C" fn(c_int, *mut c_void, *mut u32) -> c_int;
    type ConnectFn = unsafe extern "C" fn(c_int, *const c_void, u32) -> c_int;
    type SendFn = unsafe extern "C" fn(c_int, *const c_void, usize, c_int) -> isize;
    type RecvFn = unsafe extern "C" fn(c_int, *mut c_void, usize, c_int) -> isize;
    type SendtoFn =
        unsafe extern "C" fn(c_int, *const c_void, usize, c_int, *const c_void, u32) -> isize;
    type RecvfromFn =
        unsafe extern "C" fn(c_int, *mut c_void, usize, c_int, *mut c_void, *mut u32) -> isize;
    type GetsocknameFn = unsafe extern "C" fn(c_int, *mut c_void, *mut u32) -> c_int;
    type InetPtonFn = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> c_int;
    type InetNtopFn = unsafe extern "C" fn(c_int, *const c_void, *mut c_char, u32) -> *const c_char;
    type HtonsFn = unsafe extern "C" fn(u16) -> u16;
    type NtohsFn = unsafe extern "C" fn(u16) -> u16;
    type GetaddrinfoFn = unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const c_void,
        *mut *mut c_void,
    ) -> c_int;
    type FreeaddrinfoFn = unsafe extern "C" fn(*mut c_void);

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct AddrInfo {
        ai_flags: c_int,
        ai_family: c_int,
        ai_socktype: c_int,
        ai_protocol: c_int,
        ai_addrlen: u32,
        ai_canonname: *mut c_char,
        ai_addr: *mut c_void,
        ai_next: *mut AddrInfo,
    }

    #[cfg(not(target_os = "macos"))]
    #[repr(C)]
    struct AddrInfo {
        ai_flags: c_int,
        ai_family: c_int,
        ai_socktype: c_int,
        ai_protocol: c_int,
        ai_addrlen: u32,
        ai_addr: *mut c_void,
        ai_canonname: *mut c_char,
        ai_next: *mut AddrInfo,
    }

    const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

    /// 端口相关测试共用一把锁：错误路径测试需要「关闭监听 socket 后立即 connect」
    /// 来稳定得到 `ECONNREFUSED`（macOS 对已绑定但未 listen 的 socket 会超时），
    /// 串行化可避免并行测试在这个窗口内重新绑定该端口。
    static PORT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn port_guard() -> std::sync::MutexGuard<'static, ()> {
        PORT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn tcp_loopback_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let _guard = port_guard();
        let socket = sym::<SocketFn>(c"socket");
        let setsockopt = sym::<SetsockoptFn>(c"setsockopt");
        let bind = sym::<BindFn>(c"bind");
        let listen = sym::<ListenFn>(c"listen");
        let accept = sym::<AcceptFn>(c"accept");
        let connect = sym::<ConnectFn>(c"connect");
        let send = sym::<SendFn>(c"send");
        let recv = sym::<RecvFn>(c"recv");
        let getsockname = sym::<GetsocknameFn>(c"getsockname");
        let close = sym::<CloseFn>(c"close");

        let addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 所有套接字调用参数按值或指向栈上有效缓冲区传递；fd 均在用完时关闭。
        unsafe {
            let server = socket(AF_INET as c_int, SOCK_STREAM as c_int, 0);
            assert!(server >= 0, "socket failed: errno={}", posix::errno());

            let enable: c_int = 1;
            assert_eq!(
                setsockopt(
                    server,
                    SOL_SOCKET as c_int,
                    SO_REUSEADDR as c_int,
                    &enable as *const c_int as *const c_void,
                    size_of::<c_int>() as u32,
                ),
                0
            );
            assert_eq!(
                bind(server, addr.as_ptr() as *const c_void, addr.len() as u32),
                0
            );
            assert_eq!(listen(server, 4), 0);

            // 绑定端口 0 由内核分配，再用 `getsockname` 取回实际端口，
            // 避免「先探测空闲端口再绑定」与其他测试的竞态。
            let mut local = [0u8; 16];
            let mut local_len = local.len() as u32;
            assert_eq!(
                getsockname(server, local.as_mut_ptr() as *mut c_void, &mut local_len),
                0
            );
            assert_eq!(local_len, 16);
            assert_ne!(sockaddr_port(&local), 0);

            let client = socket(AF_INET as c_int, SOCK_STREAM as c_int, 0);
            assert!(client >= 0);
            assert_eq!(
                connect(client, local.as_ptr() as *const c_void, local.len() as u32),
                0
            );

            let mut peer = [0u8; 32];
            let mut peer_len = peer.len() as u32;
            let conn = accept(server, peer.as_mut_ptr() as *mut c_void, &mut peer_len);
            assert!(conn >= 0, "accept failed: errno={}", posix::errno());
            assert!(
                peer_len as usize >= 16,
                "accept addrlen too small: {peer_len}"
            );

            assert_eq!(send(client, b"ping".as_ptr() as *const c_void, 4, 0), 4);
            let mut buf = [0u8; 16];
            assert_eq!(recv(conn, buf.as_mut_ptr() as *mut c_void, buf.len(), 0), 4);
            assert_eq!(&buf[..4], b"ping");

            assert_eq!(send(conn, b"pong".as_ptr() as *const c_void, 4, 0), 4);
            assert_eq!(
                recv(client, buf.as_mut_ptr() as *mut c_void, buf.len(), 0),
                4
            );
            assert_eq!(&buf[..4], b"pong");

            assert_eq!(close(conn), 0);
            assert_eq!(close(client), 0);
            assert_eq!(close(server), 0);
        }
    }

    #[test]
    fn udp_loopback_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let _guard = port_guard();
        let socket = sym::<SocketFn>(c"socket");
        let bind = sym::<BindFn>(c"bind");
        let sendto = sym::<SendtoFn>(c"sendto");
        let recvfrom = sym::<RecvfromFn>(c"recvfrom");
        let getsockname = sym::<GetsocknameFn>(c"getsockname");
        let close = sym::<CloseFn>(c"close");

        let addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 地址与缓冲区均位于栈上且在调用期间有效；fd 用完即关闭。
        unsafe {
            let server = socket(AF_INET as c_int, SOCK_DGRAM as c_int, 0);
            assert!(server >= 0);
            assert_eq!(
                bind(server, addr.as_ptr() as *const c_void, addr.len() as u32),
                0
            );

            // 内核分配端口后用 `getsockname` 取回，避免空闲端口探测竞态。
            let mut local = [0u8; 16];
            let mut local_len = local.len() as u32;
            assert_eq!(
                getsockname(server, local.as_mut_ptr() as *mut c_void, &mut local_len),
                0
            );
            assert_eq!(local_len, 16);
            let server_port = sockaddr_port(&local);
            assert_ne!(server_port, 0);

            let client = socket(AF_INET as c_int, SOCK_DGRAM as c_int, 0);
            assert!(client >= 0);

            assert_eq!(
                sendto(
                    client,
                    b"udp".as_ptr() as *const c_void,
                    3,
                    0,
                    local.as_ptr() as *const c_void,
                    local.len() as u32,
                ),
                3
            );

            let mut buf = [0u8; 16];
            let mut from = [0u8; 32];
            let mut from_len = from.len() as u32;
            let got = recvfrom(
                server,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                from.as_mut_ptr() as *mut c_void,
                &mut from_len,
            );
            assert_eq!(got, 3);
            assert_eq!(&buf[..3], b"udp");
            let source_port = sockaddr_port(&from);
            assert_ne!(source_port, 0, "source port must be filled in");
            assert_ne!(
                source_port, server_port,
                "source port must be the client ephemeral port"
            );

            assert_eq!(close(client), 0);
            assert_eq!(close(server), 0);
        }
    }

    #[test]
    fn inet_pton_ntop_and_byte_order() {
        if !dynamic_loader_available() {
            return;
        }
        let inet_pton = sym::<InetPtonFn>(c"inet_pton");
        let inet_ntop = sym::<InetNtopFn>(c"inet_ntop");
        let htons = sym::<HtonsFn>(c"htons");
        let ntohs = sym::<NtohsFn>(c"ntohs");

        let mut raw = [0u8; 4];
        // SAFETY: 文本为 NUL 结尾字符串，`raw` 为栈上 4 字节可写缓冲。
        unsafe {
            assert_eq!(
                inet_pton(
                    AF_INET as c_int,
                    c"127.0.0.1".as_ptr(),
                    raw.as_mut_ptr() as *mut c_void
                ),
                1
            );
            assert_eq!(raw, LOOPBACK);

            // 非法文本返回 0。
            assert_eq!(
                inet_pton(
                    AF_INET as c_int,
                    c"not-an-ip".as_ptr(),
                    raw.as_mut_ptr() as *mut c_void
                ),
                0
            );
            // 非法协议族返回 -1。
            assert_eq!(
                inet_pton(9999, c"127.0.0.1".as_ptr(), raw.as_mut_ptr() as *mut c_void),
                -1
            );

            let mut text = [0u8; 32];
            let rendered = inet_ntop(
                AF_INET as c_int,
                LOOPBACK.as_ptr() as *const c_void,
                text.as_mut_ptr() as *mut c_char,
                text.len() as u32,
            );
            assert!(!rendered.is_null(), "inet_ntop failed");
            assert_eq!(CStr::from_ptr(rendered).to_bytes(), b"127.0.0.1");

            // 字节序往返。
            assert_eq!(htons(0x1234), 0x3412);
            assert_eq!(ntohs(htons(0xBEEF)), 0xBEEF);
        }
    }

    #[test]
    fn error_paths_report_expected_errno() {
        if !dynamic_loader_available() {
            return;
        }
        let _guard = port_guard();
        let socket = sym::<SocketFn>(c"socket");
        let bind = sym::<BindFn>(c"bind");
        let accept = sym::<AcceptFn>(c"accept");
        let connect = sym::<ConnectFn>(c"connect");
        let send = sym::<SendFn>(c"send");
        let getsockname = sym::<GetsocknameFn>(c"getsockname");
        let close = sym::<CloseFn>(c"close");

        let addr = sockaddr_in(LOOPBACK, 0);

        // SAFETY: 参数均为按值传递或指向栈上有效缓冲；fd 用完即关闭。
        unsafe {
            // 先绑定端口 0 拿到一个内核分配的空闲端口，再关闭该监听 socket。
            // 之后 connect 会稳定得到 ECONNREFUSED；端口测试已串行化，
            // 不存在并行测试重新占用该端口的窗口。
            let holder = socket(AF_INET as c_int, SOCK_STREAM as c_int, 0);
            assert!(holder >= 0, "socket failed: errno={}", posix::errno());
            assert_eq!(
                bind(holder, addr.as_ptr() as *const c_void, addr.len() as u32),
                0
            );
            let mut local = [0u8; 16];
            let mut local_len = local.len() as u32;
            assert_eq!(
                getsockname(holder, local.as_mut_ptr() as *mut c_void, &mut local_len),
                0
            );
            assert_eq!(local_len, 16);
            assert_ne!(sockaddr_port(&local), 0);
            assert_eq!(close(holder), 0);

            let (rc, errno) = call_with_errno(|| socket(9999, SOCK_STREAM as c_int, 0));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EAFNOSUPPORT);

            let (rc, errno) =
                call_with_errno(|| bind(-1, local.as_ptr() as *const c_void, local.len() as u32));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);

            let mut peer = [0u8; 32];
            let mut peer_len = peer.len() as u32;
            let (rc, errno) =
                call_with_errno(|| accept(-1, peer.as_mut_ptr() as *mut c_void, &mut peer_len));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);

            let (rc, errno) = call_with_errno(|| send(-1, b"x".as_ptr() as *const c_void, 1, 0));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::EBADF);

            // 连接到一个刚关闭的空闲端口必须被拒绝（ECONNREFUSED）。
            let client = socket(AF_INET as c_int, SOCK_STREAM as c_int, 0);
            assert!(client >= 0);
            let (rc, errno) = call_with_errno(|| {
                connect(client, local.as_ptr() as *const c_void, local.len() as u32)
            });
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ECONNREFUSED);
            assert_eq!(close(client), 0);
        }
    }

    #[test]
    fn getaddrinfo_resolves_localhost() {
        if !dynamic_loader_available() {
            return;
        }
        let getaddrinfo = sym::<GetaddrinfoFn>(c"getaddrinfo");
        let freeaddrinfo = sym::<FreeaddrinfoFn>(c"freeaddrinfo");

        let mut head: *mut c_void = core::ptr::null_mut();
        // SAFETY: 主机名与服务名均为 NUL 结尾字符串；`head` 为栈上有效可写指针，
        // 结果链表由 `freeaddrinfo` 释放。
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
            let mut cursor = head as *mut AddrInfo;
            while !cursor.is_null() {
                let info = &*cursor;
                assert!(
                    info.ai_addrlen >= 16,
                    "ai_addrlen too small: {}",
                    info.ai_addrlen
                );
                assert!(!info.ai_addr.is_null(), "ai_addr must not be NULL");
                // 读取 `sockaddr.sa_family` 并与 `ai_family` 对照。
                // macOS 的 `struct sockaddr` 首字节是 `sa_len`，`sa_family` 位于偏移 1；
                // Linux / Android 的 `sa_family` 是偏移 0 处的 `u16`。
                #[cfg(target_os = "macos")]
                let family = *((info.ai_addr as *const u8).add(1)) as c_int;
                #[cfg(not(target_os = "macos"))]
                let family = core::ptr::read_unaligned(info.ai_addr as *const u16) as c_int;
                assert_eq!(
                    family, info.ai_family,
                    "sa_family / ai_family mismatch (struct layout?)"
                );
                if info.ai_family == AF_INET as c_int || info.ai_family == AF_INET6 as c_int {
                    saw_inet = true;
                }
                entries += 1;
                cursor = info.ai_next;
            }
            assert!(entries >= 1);
            assert!(saw_inet, "localhost should resolve to an IPv4/IPv6 address");
            freeaddrinfo(head);
        }
    }
}

// =========================================================================
// 进程 / 线程 / 环境（真实执行）
// =========================================================================

#[cfg(target_pointer_width = "64")]
mod process {
    use super::*;
    use core::ffi::{c_char, c_int, c_long, c_void};
    use resolve_common::posix::{self, call_with_errno};
    use resolve_common::temp_path;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    #[cfg(target_os = "macos")]
    type PthreadT = *mut c_void;
    #[cfg(not(target_os = "macos"))]
    type PthreadT = core::ffi::c_ulong;

    type GetpidFn = unsafe extern "C" fn() -> c_int;
    type GetppidFn = unsafe extern "C" fn() -> c_int;
    type GetuidFn = unsafe extern "C" fn() -> u32;
    type GetenvFn = unsafe extern "C" fn(*const c_char) -> *mut c_char;
    type SetenvFn = unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int;
    type UnsetenvFn = unsafe extern "C" fn(*const c_char) -> c_int;
    type KillFn = unsafe extern "C" fn(c_int, c_int) -> c_int;
    type AtoiFn = unsafe extern "C" fn(*const c_char) -> c_int;
    type StrtolFn = unsafe extern "C" fn(*const c_char, *mut *mut c_char, c_int) -> c_long;
    type SysconfFn = unsafe extern "C" fn(c_int) -> c_long;
    type GetpagesizeFn = unsafe extern "C" fn() -> c_int;
    type UnameFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type GethostnameFn = unsafe extern "C" fn(*mut c_char, usize) -> c_int;
    type IsattyFn = unsafe extern "C" fn(c_int) -> c_int;
    type StrerrorFn = unsafe extern "C" fn(c_int) -> *mut c_char;
    type PthreadSelfFn = unsafe extern "C" fn() -> PthreadT;
    type PthreadCreateFn = unsafe extern "C" fn(
        *mut PthreadT,
        *const c_void,
        unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        *mut c_void,
    ) -> c_int;
    type PthreadJoinFn = unsafe extern "C" fn(PthreadT, *mut *mut c_void) -> c_int;
    type ForkFn = unsafe extern "C" fn() -> c_int;
    type WaitpidFn = unsafe extern "C" fn(c_int, *mut c_int, c_int) -> c_int;
    type ExitFn = unsafe extern "C" fn(c_int) -> !;

    const ERANGE: c_int = 34;
    const WNOHANG: c_int = 1;

    /// `struct utsname` 单个字段的字节数（定长数组）。
    #[cfg(target_os = "macos")]
    const UTS_FIELD: usize = 256;
    #[cfg(not(target_os = "macos"))]
    const UTS_FIELD: usize = 65;

    #[cfg(target_os = "macos")]
    const SC_PAGESIZE: c_int = 29;
    #[cfg(not(target_os = "macos"))]
    const SC_PAGESIZE: c_int = 30;

    #[cfg(target_os = "macos")]
    const SC_NPROCESSORS_ONLN: c_int = 58;
    #[cfg(not(target_os = "macos"))]
    const SC_NPROCESSORS_ONLN: c_int = 84;

    static THREAD_RAN: AtomicI32 = AtomicI32::new(0);
    static THREAD_SELF: AtomicUsize = AtomicUsize::new(0);

    /// 真实线程体：记录执行标记与自身 `pthread_self()`。
    unsafe extern "C" fn thread_body(_arg: *mut c_void) -> *mut c_void {
        THREAD_RAN.store(7, Ordering::SeqCst);
        let pthread_self = sym::<PthreadSelfFn>(c"pthread_self");
        // SAFETY: `pthread_self` 无参数、无副作用。
        let id = unsafe { pthread_self() };
        // 指针与整数同宽，位模式可直接保存。
        THREAD_SELF.store(id as usize, Ordering::SeqCst);
        core::ptr::null_mut()
    }

    #[test]
    fn getpid_matches_std_and_raw_syscall() {
        if !dynamic_loader_available() {
            return;
        }
        let getpid = sym::<GetpidFn>(c"getpid");
        // SAFETY: `getpid` 无参数、无副作用。
        let pid = unsafe { getpid() };
        assert_eq!(pid as u32, std::process::id());
        // 与独立的裸系统调用实现对拍。
        assert_eq!(pid, lib_unknown_sys::os::unix::process::getpid());
    }

    #[test]
    fn getppid_matches_std() {
        if !dynamic_loader_available() {
            return;
        }
        let getpid = sym::<GetpidFn>(c"getpid");
        let getppid = sym::<GetppidFn>(c"getppid");
        // SAFETY: 两个调用均无参数、无副作用。
        let (pid, ppid) = unsafe { (getpid(), getppid()) };
        assert!(ppid > 0);
        assert_ne!(ppid, pid);
        assert_eq!(ppid as u32, std::os::unix::process::parent_id());
    }

    #[test]
    fn uid_and_gid_match_file_metadata() {
        if !dynamic_loader_available() {
            return;
        }
        let getuid = sym::<GetuidFn>(c"getuid");
        let getgid = sym::<GetuidFn>(c"getgid");
        let geteuid = sym::<GetuidFn>(c"geteuid");
        let getegid = sym::<GetuidFn>(c"getegid");

        let path = temp_path("proc-uid");
        std::fs::write(&path, b"x").expect("write");
        let meta = std::fs::metadata(&path).expect("metadata");

        // SAFETY: 四个调用均无参数、无副作用。
        unsafe {
            assert_eq!(getuid(), meta.uid());
            assert_eq!(getgid(), meta.gid());
            assert_eq!(geteuid(), meta.uid());
            assert_eq!(getegid(), meta.gid());
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn getenv_matches_std_env() {
        if !dynamic_loader_available() {
            return;
        }
        let getenv = sym::<GetenvFn>(c"getenv");

        // SAFETY: 传入 NUL 结尾字符串；返回值指向进程环境块，读取后立即拷贝。
        unsafe {
            let raw = getenv(c"PATH".as_ptr());
            assert!(!raw.is_null(), "PATH should be present in the environment");
            let bytes = CStr::from_ptr(raw).to_bytes().to_vec();
            let expected = std::env::var_os("PATH").expect("std PATH");
            assert_eq!(bytes, expected.as_encoded_bytes());

            assert!(getenv(c"LIB_UNKNOWN_NOT_SET_XYZ".as_ptr()).is_null());
        }
    }

    #[test]
    fn setenv_and_unsetenv_roundtrip() {
        if !dynamic_loader_available() {
            return;
        }
        let getenv = sym::<GetenvFn>(c"getenv");
        let setenv = sym::<SetenvFn>(c"setenv");
        let unsetenv = sym::<UnsetenvFn>(c"unsetenv");

        let key = c"LIB_UNKNOWN_TEST_ENV";
        // SAFETY: 键与值均为 NUL 结尾字符串；`overwrite = 1`。
        unsafe {
            assert_eq!(setenv(key.as_ptr(), c"value".as_ptr(), 1), 0);
            let raw = getenv(key.as_ptr());
            assert!(!raw.is_null());
            assert_eq!(CStr::from_ptr(raw).to_bytes(), b"value");

            // 覆盖写入。
            assert_eq!(setenv(key.as_ptr(), c"other".as_ptr(), 1), 0);
            let raw = getenv(key.as_ptr());
            assert_eq!(CStr::from_ptr(raw).to_bytes(), b"other");

            assert_eq!(unsetenv(key.as_ptr()), 0);
            assert!(getenv(key.as_ptr()).is_null());
        }
    }

    #[test]
    fn kill_zero_reports_existence() {
        if !dynamic_loader_available() {
            return;
        }
        let getpid = sym::<GetpidFn>(c"getpid");
        let kill = sym::<KillFn>(c"kill");

        // SAFETY: `kill(pid, 0)` 只做存在性检查，不投递信号。
        unsafe {
            let pid = getpid();
            assert_eq!(kill(pid, 0), 0);
            let (rc, errno) = call_with_errno(|| kill(i32::MAX, 0));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ESRCH);
        }
    }

    #[test]
    fn atoi_and_strtol_boundaries() {
        if !dynamic_loader_available() {
            return;
        }
        let atoi = sym::<AtoiFn>(c"atoi");
        let strtol = sym::<StrtolFn>(c"strtol");

        // SAFETY: 入参均为 NUL 结尾字符串；`end` 为栈上有效可写指针。
        unsafe {
            assert_eq!(atoi(c"0".as_ptr()), 0);
            assert_eq!(atoi(c"-1".as_ptr()), -1);
            assert_eq!(atoi(c"2147483647".as_ptr()), i32::MAX);
            assert_eq!(atoi(c"abc".as_ptr()), 0);
            assert_eq!(atoi(c"12abc".as_ptr()), 12);

            let mut end: *mut c_char = core::ptr::null_mut();
            assert_eq!(strtol(c"0x1f".as_ptr(), &mut end, 16), 31);
            assert_eq!(*end, 0, "end should point at the terminating NUL");

            let mut end: *mut c_char = core::ptr::null_mut();
            assert_eq!(strtol(c"12abc".as_ptr(), &mut end, 10), 12);
            assert_eq!(CStr::from_ptr(end).to_bytes(), b"abc");

            // 溢出时返回 LONG_MAX 并设置 ERANGE。
            let mut end: *mut c_char = core::ptr::null_mut();
            let (value, errno) =
                call_with_errno(|| strtol(c"99999999999999999999999".as_ptr(), &mut end, 10));
            assert_eq!(value, c_long::MAX);
            assert_eq!(errno, ERANGE);

            // 非法进制。
            let mut end: *mut c_char = core::ptr::null_mut();
            let (value, errno) = call_with_errno(|| strtol(c"10".as_ptr(), &mut end, 99));
            assert_eq!(value, 0);
            assert_eq!(errno, posix::EINVAL);
        }
    }

    #[test]
    fn sysconf_and_getpagesize_agree() {
        if !dynamic_loader_available() {
            return;
        }
        let sysconf = sym::<SysconfFn>(c"sysconf");
        let getpagesize = sym::<GetpagesizeFn>(c"getpagesize");

        // SAFETY: 两个调用均只按值传参。
        let (page, from_sysconf) = unsafe { (getpagesize(), sysconf(SC_PAGESIZE)) };
        assert!(page > 0);
        assert_eq!(page as c_long, from_sysconf);
        assert!(
            (page as u32).is_power_of_two(),
            "page size must be a power of two: {page}"
        );
        assert!(page >= 4096);

        // SAFETY: 只按值传参。
        let cpus = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
        assert!(cpus > 0);
        // Linux 上 `available_parallelism` 与 `_SC_NPROCESSORS_ONLN` 一致；
        // macOS 的取值来源可能不同，只要求二者都为正。
        let expected = std::thread::available_parallelism()
            .map(|n| n.get() as c_long)
            .unwrap_or(cpus);
        assert!(expected > 0);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(cpus, expected);
    }

    #[test]
    fn uname_and_gethostname_agree() {
        if !dynamic_loader_available() {
            return;
        }
        let uname = sym::<UnameFn>(c"uname");
        let gethostname = sym::<GethostnameFn>(c"gethostname");

        // `struct utsname` 最大约 1280 字节（macOS），这里给足余量。
        let mut uts = vec![0u8; 2048];
        // SAFETY: 缓冲区长度远超任何平台的 `struct utsname`；只读取首字段与次字段。
        unsafe {
            assert_eq!(uname(uts.as_mut_ptr() as *mut c_void), 0, "uname failed");
            let sysname = CStr::from_ptr(uts.as_ptr() as *const c_char).to_bytes();
            #[cfg(target_os = "macos")]
            assert_eq!(sysname, b"Darwin");
            #[cfg(not(target_os = "macos"))]
            assert_eq!(sysname, b"Linux");

            let mut host = vec![0u8; 256];
            assert_eq!(gethostname(host.as_mut_ptr() as *mut c_char, host.len()), 0);
            let hostname = CStr::from_ptr(host.as_ptr() as *const c_char).to_bytes();
            assert!(!hostname.is_empty());

            // `struct utsname` 的字段是定长数组（Linux 65 / macOS 256 字节），
            // `nodename` 紧随 `sysname` 之后；它必须与 `gethostname` 一致。
            let nodename = CStr::from_ptr(uts.as_ptr().add(UTS_FIELD) as *const c_char).to_bytes();
            assert!(!nodename.is_empty(), "utsname.nodename must not be empty");
            assert_eq!(
                nodename, hostname,
                "utsname.nodename vs gethostname mismatch"
            );
        }
    }

    #[test]
    fn isatty_returns_boolean() {
        if !dynamic_loader_available() {
            return;
        }
        let isatty = sym::<IsattyFn>(c"isatty");
        // SAFETY: 只按值传入 fd，不读写任何内存。
        unsafe {
            for fd in [0, 1, 2] {
                let rc = isatty(fd);
                assert!(rc == 0 || rc == 1, "isatty({fd}) returned {rc}");
            }
            // 非法 fd 不是终端：POSIX 规定返回 0（errno 由实现设置，不做强断言）。
            let (rc, _errno) = call_with_errno(|| isatty(-1));
            assert_eq!(rc, 0);
        }
    }

    #[test]
    fn strerror_describes_errno() {
        if !dynamic_loader_available() {
            return;
        }
        let strerror = sym::<StrerrorFn>(c"strerror");

        // SAFETY: 返回值指向静态字符串，立即拷贝为字节后比较。
        unsafe {
            let text = CStr::from_ptr(strerror(posix::ENOENT))
                .to_string_lossy()
                .to_lowercase();
            assert!(
                text.contains("no such file"),
                "unexpected strerror(ENOENT): {text}"
            );

            let text = CStr::from_ptr(strerror(posix::EBADF))
                .to_string_lossy()
                .to_lowercase();
            assert!(
                text.contains("bad file"),
                "unexpected strerror(EBADF): {text}"
            );
        }
    }

    #[test]
    fn pthread_create_and_join_run_real_thread() {
        if !dynamic_loader_available() {
            return;
        }
        let pthread_create = sym::<PthreadCreateFn>(c"pthread_create");
        let pthread_join = sym::<PthreadJoinFn>(c"pthread_join");
        let pthread_self = sym::<PthreadSelfFn>(c"pthread_self");

        THREAD_RAN.store(0, Ordering::SeqCst);
        THREAD_SELF.store(0, Ordering::SeqCst);

        // SAFETY: `attr` 允许为空；线程体为 `extern "C" fn(*mut c_void) -> *mut c_void`；
        // 线程在 `pthread_join` 后回收。
        unsafe {
            let main_id = pthread_self();
            // `pthread_t` 在 macOS 上是指针，在 Linux/Android 上是 `unsigned long`。
            #[cfg(target_os = "macos")]
            let mut handle: PthreadT = core::ptr::null_mut();
            #[cfg(not(target_os = "macos"))]
            let mut handle: PthreadT = 0;
            let rc = pthread_create(
                &mut handle,
                core::ptr::null(),
                thread_body,
                core::ptr::null_mut(),
            );
            assert_eq!(rc, 0, "pthread_create failed: {rc}");

            let mut retval: *mut c_void = core::ptr::null_mut();
            assert_eq!(pthread_join(handle, &mut retval), 0);
            assert!(retval.is_null());
            assert_eq!(
                THREAD_RAN.load(Ordering::SeqCst),
                7,
                "thread body did not run"
            );
            assert_ne!(
                THREAD_SELF.load(Ordering::SeqCst),
                main_id as usize,
                "worker thread id must differ from the main thread"
            );
        }
    }

    #[test]
    fn fork_child_exits_and_is_reaped() {
        if !dynamic_loader_available() {
            return;
        }
        let fork = sym::<ForkFn>(c"fork");
        let waitpid = sym::<WaitpidFn>(c"waitpid");
        let getpid = sym::<GetpidFn>(c"getpid");
        let exit = sym::<ExitFn>(c"_exit");

        // SAFETY: 子进程只调用 `_exit`（裸系统调用，不 flush、不触碰测试框架状态）；
        // 父进程用 `waitpid` 回收并校验退出码。
        unsafe {
            let parent = getpid();
            let pid = fork();
            assert!(pid >= 0, "fork failed: errno={}", posix::errno());
            if pid == 0 {
                // 子进程：确认 pid 不同后立即退出。
                let child = getpid();
                if child == parent {
                    exit(99);
                }
                exit(42);
            }

            let mut status: c_int = 0;
            let reaped = waitpid(pid, &mut status, 0);
            assert_eq!(reaped, pid, "waitpid failed: errno={}", posix::errno());
            assert_eq!(
                status & 0x7f,
                0,
                "child must exit normally, status={status:#x}"
            );
            assert_eq!((status >> 8) & 0xff, 42, "unexpected exit code");

            // 无子进程时 `waitpid` 必须返回 ECHILD。
            let (rc, errno) = call_with_errno(|| waitpid(-1, core::ptr::null_mut(), WNOHANG));
            assert_eq!(rc, -1);
            assert_eq!(errno, posix::ECHILD);
        }
    }
}
