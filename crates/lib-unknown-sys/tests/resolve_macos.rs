// SPDX-License-Identifier: MPL-2.0

//! macOS 专有的 `resolve` 黑盒与真实环境执行验证。
//!
//! 覆盖：dyld 镜像枚举与 Mach-O 头交叉验证、`mach_absolute_time` /
//! `mach_timebase_info`、`sysctlbyname`、`__error` errno 访问器、`arc4random` /
//! `getentropy`、`pthread_threadid_np`（对比裸 `THREAD_SELFID`），以及 Mach-O
//! 前导下划线命名规则与 `dlsym` 对拍。

#![cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "sys-unix"
))]

mod resolve_common;

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use lib_unknown_sys::syscall::flags;
use resolve_common::posix::{self, assert_matches_loader, call_with_errno};
use resolve_common::{addr, basename, dynamic_loader_available, sym};

/// `MH_MAGIC_64`：64 位 Mach-O 头魔数。
const MH_MAGIC_64: u32 = 0xfeed_facf;
/// `_SC_PAGESIZE`（macOS）。
const SC_PAGESIZE: c_int = 29;
/// `_SC_NPROCESSORS_ONLN`（macOS）。
const SC_NPROCESSORS_ONLN: c_int = 58;

type DyldImageCountFn = unsafe extern "C" fn() -> u32;
type DyldImageNameFn = unsafe extern "C" fn(u32) -> *const c_char;
type DyldImageHeaderFn = unsafe extern "C" fn(u32) -> *const c_void;
type MachAbsoluteTimeFn = unsafe extern "C" fn() -> u64;
type MachTimebaseInfoFn = unsafe extern "C" fn(*mut MachTimebaseInfo) -> c_int;
type SysctlbynameFn =
    unsafe extern "C" fn(*const c_char, *mut c_void, *mut usize, *mut c_void, usize) -> c_int;
type ErrorFn = unsafe extern "C" fn() -> *mut c_int;
type Arc4randomFn = unsafe extern "C" fn() -> u32;
type Arc4randomBufFn = unsafe extern "C" fn(*mut c_void, usize);
type GetentropyFn = unsafe extern "C" fn(*mut c_void, usize) -> c_int;
type PthreadSelfFn = unsafe extern "C" fn() -> *mut c_void;
type PthreadThreadidNpFn = unsafe extern "C" fn(*mut c_void, *mut u64) -> c_int;
type StrerrorFn = unsafe extern "C" fn(c_int) -> *mut c_char;
type GetpagesizeFn = unsafe extern "C" fn() -> c_int;
type SysconfFn = unsafe extern "C" fn(c_int) -> c_long;
type OpenFn = unsafe extern "C" fn(*const c_char, c_int, ...) -> c_int;

/// `mach_timebase_info_data_t`。
#[repr(C)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

const _: () = assert!(core::mem::size_of::<MachTimebaseInfo>() == 8);

/// 用于 `dlsym` 对拍的 macOS 符号集合。
const MACOS_NAMES: &[&CStr] = &[
    c"getpid",
    c"getppid",
    c"getuid",
    c"malloc",
    c"free",
    c"memcpy",
    c"strlen",
    c"printf",
    c"snprintf",
    c"open",
    c"close",
    c"read",
    c"write",
    c"lseek",
    c"socket",
    c"bind",
    c"listen",
    c"accept",
    c"connect",
    c"send",
    c"recv",
    c"time",
    c"gettimeofday",
    c"clock_gettime",
    c"nanosleep",
    c"sysconf",
    c"getpagesize",
    c"uname",
    c"gethostname",
    c"isatty",
    c"atoi",
    c"strtol",
    c"strerror",
    c"dlopen",
    c"dlsym",
    c"dladdr",
    c"dlerror",
    c"pthread_create",
    c"pthread_join",
    c"pthread_self",
    c"_dyld_image_count",
    c"_dyld_get_image_name",
    c"_dyld_get_image_header",
    c"mach_absolute_time",
    c"mach_timebase_info",
    c"sysctlbyname",
    c"__error",
    c"arc4random",
    c"getentropy",
    c"pthread_threadid_np",
];

#[test]
fn matches_dlsym_for_macos_symbols() {
    if !dynamic_loader_available() {
        return;
    }
    assert_matches_loader(MACOS_NAMES, 40);
}

#[test]
fn dyld_image_enumeration_matches_macho_headers() {
    if !dynamic_loader_available() {
        return;
    }
    // dyld 公开 API（<mach-o/dyld.h>）：
    //   uint32_t _dyld_image_count(void)
    //   const char *_dyld_get_image_name(uint32_t)
    //   const struct mach_header *_dyld_get_image_header(uint32_t)
    let image_count = sym::<DyldImageCountFn>(c"_dyld_image_count");
    let image_name = sym::<DyldImageNameFn>(c"_dyld_get_image_name");
    let image_header = sym::<DyldImageHeaderFn>(c"_dyld_get_image_header");

    // SAFETY: 三个 dyld 接口按值接收下标；`_dyld_get_image_name` 返回的字符串在
    // 下次调用前有效，这里立即拷贝；头部指针只读取前 4 字节魔数。
    unsafe {
        let count = image_count();
        assert!(count > 0, "dyld should report at least one loaded image");

        let mut saw_system_image = false;
        for index in 0..count {
            let name = image_name(index);
            // 极少数镜像可能没有路径，此时只校验头部魔数。
            let name = if name.is_null() {
                Vec::new()
            } else {
                let bytes = CStr::from_ptr(name).to_bytes().to_vec();
                assert!(!bytes.is_empty(), "image {index} has an empty path");
                bytes
            };

            let header = image_header(index);
            assert!(
                !header.is_null(),
                "_dyld_get_image_header({index}) returned NULL"
            );
            let magic = core::ptr::read_unaligned(header as *const u32);
            assert_eq!(magic, MH_MAGIC_64, "image {index} is not a 64-bit Mach-O");

            let text = String::from_utf8_lossy(&name);
            if text.starts_with("/usr/lib/system/") || text.contains("libSystem") {
                saw_system_image = true;
            }
        }
        assert!(
            saw_system_image,
            "no /usr/lib/system or libSystem image found"
        );
    }
}

#[test]
fn mach_absolute_time_is_monotonic() {
    if !dynamic_loader_available() {
        return;
    }
    let mach_absolute_time = sym::<MachAbsoluteTimeFn>(c"mach_absolute_time");
    let mach_timebase_info = sym::<MachTimebaseInfoFn>(c"mach_timebase_info");

    let mut info = MachTimebaseInfo { numer: 0, denom: 0 };
    // SAFETY: `info` 为栈上有效可写结构；`mach_absolute_time` 无参数。
    unsafe {
        assert_eq!(
            mach_timebase_info(&mut info),
            0,
            "mach_timebase_info failed"
        );
        assert!(
            info.numer > 0 && info.denom > 0,
            "invalid timebase: {info:?}",
            info = (info.numer, info.denom)
        );

        let first = mach_absolute_time();
        let second = mach_absolute_time();
        assert!(second >= first, "mach_absolute_time went backwards");
        assert!(first > 0, "mach_absolute_time should be non-zero");
    }
}

#[test]
fn sysctlbyname_reports_cpu_and_memory() {
    if !dynamic_loader_available() {
        return;
    }
    let sysctlbyname = sym::<SysctlbynameFn>(c"sysctlbyname");

    let mut ncpu: c_int = 0;
    let mut ncpu_len = core::mem::size_of::<c_int>();
    // SAFETY: `oldp`/`oldlenp` 指向栈上有效内存，长度如实传入；`newp` 为空表示只读。
    unsafe {
        assert_eq!(
            sysctlbyname(
                c"hw.ncpu".as_ptr(),
                &mut ncpu as *mut c_int as *mut c_void,
                &mut ncpu_len,
                core::ptr::null_mut(),
                0,
            ),
            0,
            "sysctlbyname(hw.ncpu) failed: errno={}",
            posix::errno()
        );
        assert!(ncpu > 0, "hw.ncpu must be positive: {ncpu}");
        // `hw.ncpu` 与 `available_parallelism` 的来源可能不同（逻辑核 / 可用核），
        // 这里只要求二者都为正，避免在 CI 上误报。
        assert!(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                > 0
        );
    }

    let mut memsize: u64 = 0;
    let mut memsize_len = core::mem::size_of::<u64>();
    // SAFETY: 同上，`hw.memsize` 为 64 位无符号整数。
    unsafe {
        assert_eq!(
            sysctlbyname(
                c"hw.memsize".as_ptr(),
                &mut memsize as *mut u64 as *mut c_void,
                &mut memsize_len,
                core::ptr::null_mut(),
                0,
            ),
            0,
            "sysctlbyname(hw.memsize) failed: errno={}",
            posix::errno()
        );
        assert!(memsize > 0, "hw.memsize must be positive");
        assert!(
            memsize >= 256 * 1024 * 1024,
            "implausible hw.memsize: {memsize}"
        );
    }
}

#[test]
fn error_accessor_reports_errno() {
    if !dynamic_loader_available() {
        return;
    }
    let open = sym::<OpenFn>(c"open");
    let error = sym::<ErrorFn>(c"__error");

    // SAFETY: 路径为 NUL 结尾字符串；`__error()` 返回当前线程 errno 的可读写指针。
    unsafe {
        let (rc, errno) = call_with_errno(|| {
            open(
                c"/definitely/not/existing".as_ptr(),
                flags::O_RDONLY as c_int,
            )
        });
        assert_eq!(rc, -1);
        assert_eq!(errno, posix::ENOENT);
        // 与 `resolve` 拿到的 errno 访问器交叉验证。
        assert_eq!(*error(), posix::ENOENT);
    }
}

#[test]
fn arc4random_and_getentropy_produce_random_bytes() {
    if !dynamic_loader_available() {
        return;
    }
    let arc4random = sym::<Arc4randomFn>(c"arc4random");
    let arc4random_buf = sym::<Arc4randomBufFn>(c"arc4random_buf");
    let getentropy = sym::<GetentropyFn>(c"getentropy");

    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    // SAFETY: 两个缓冲区各 32 字节，调用长度如实传入。
    unsafe {
        // `arc4random` 只验证可调用（两次取值相同是允许的）。
        let _ = arc4random();
        arc4random_buf(first.as_mut_ptr() as *mut c_void, first.len());
        assert_eq!(
            getentropy(second.as_mut_ptr() as *mut c_void, second.len()),
            0
        );
    }
    assert!(
        first.iter().any(|&b| b != 0),
        "arc4random_buf produced all zeros"
    );
    assert!(
        second.iter().any(|&b| b != 0),
        "getentropy produced all zeros"
    );
    assert_ne!(first, second, "two independent entropy reads must differ");
}

#[test]
fn pthread_threadid_np_matches_raw_thread_selfid() {
    if !dynamic_loader_available() {
        return;
    }
    let pthread_self = sym::<PthreadSelfFn>(c"pthread_self");
    let pthread_threadid_np = sym::<PthreadThreadidNpFn>(c"pthread_threadid_np");

    let mut tid: u64 = 0;
    // SAFETY: `pthread_self` 无参数；`tid` 为栈上有效可写指针。
    unsafe {
        let rc = pthread_threadid_np(pthread_self(), &mut tid);
        assert_eq!(rc, 0, "pthread_threadid_np failed: {rc}");
    }
    // 与独立的裸系统调用实现（`THREAD_SELFID`）对拍。
    assert_eq!(tid, lib_unknown_sys::os::unix::process::gettid() as u64);
}

#[test]
fn strerror_and_page_size() {
    if !dynamic_loader_available() {
        return;
    }
    let strerror = sym::<StrerrorFn>(c"strerror");
    let getpagesize = sym::<GetpagesizeFn>(c"getpagesize");
    let sysconf = sym::<SysconfFn>(c"sysconf");

    // SAFETY: `strerror` 返回静态字符串，立即拷贝；其余调用只按值传参。
    unsafe {
        let text = CStr::from_ptr(strerror(posix::ENOENT))
            .to_string_lossy()
            .to_lowercase();
        assert!(text.contains("no such file"), "unexpected strerror: {text}");

        let page = getpagesize();
        assert!(page > 0);
        assert_eq!(page as c_long, sysconf(SC_PAGESIZE));
        assert!((page as u32).is_power_of_two(), "page size: {page}");
        assert!(page >= 4096);
        assert!(sysconf(SC_NPROCESSORS_ONLN) > 0);
    }
}

#[test]
fn leading_underscore_names_resolve_to_same_address() {
    if !dynamic_loader_available() {
        return;
    }
    // Mach-O 导出名带前导 `_`：`resolve` 先精确匹配，再补一个隐式 `_`。
    for (c_name, macho_name) in [
        (c"getpid", c"_getpid"),
        (c"malloc", c"_malloc"),
        (c"strlen", c"_strlen"),
        (c"open", c"_open"),
    ] {
        let plain = addr(c_name);
        assert!(plain.is_some(), "resolve({c_name:?}) should succeed");
        assert_eq!(plain, addr(macho_name), "{c_name:?} vs {macho_name:?}");
    }
}

#[test]
fn dyld_apis_match_dlsym() {
    if !dynamic_loader_available() {
        return;
    }
    // dyld 的公开 API 位于 libdyld.dylib（位于 dyld shared cache，属于
    // `dyld_all_image_infos.infoArray`），因此 `resolve` 必须能找到，且与 `dlsym` 一致。
    //
    // 注意：C 名本身就是 `_dyld_image_count` 等（不是 `_dyld_get_image_count`）；
    // 其 Mach-O 导出名是 `__dyld_image_count`，因此只补一个隐式下划线的
    // `dyld_image_count` 必须查不到。
    for name in [
        c"_dyld_image_count",
        c"_dyld_get_image_name",
        c"_dyld_get_image_header",
    ] {
        let ours = addr(name).unwrap_or_else(|| panic!("resolve({name:?}) should succeed"));
        let loader = resolve_common::posix::loader_addr(name)
            .unwrap_or_else(|| panic!("dlsym should find {name:?}"));
        assert_eq!(ours, loader, "{name:?}");
    }
    assert_eq!(addr(c"dyld_image_count"), None);
}

#[test]
fn errno_is_a_regular_export_consistent_with_dlsym() {
    if !dynamic_loader_available() {
        return;
    }
    // macOS 15 的 libsystem_kernel 确实导出一个名为 `errno` 的常规符号
    // （不是 TLS 导出，也不是每线程 errno 存储）。`resolve` 必须与 `dlsym`
    // 给出一致地址；Mach-O 的普通导出不区分函数/变量，因此调用方仍需自行
    // 保证 ABI 正确。
    let ours = addr(c"errno");
    let loader = resolve_common::posix::loader_addr(c"errno");
    match (ours, loader) {
        (Some(ours), Some(loader)) => assert_eq!(ours, loader, "errno address mismatch"),
        (None, None) => {}
        (None, Some(_)) => panic!("dlsym found errno but resolve did not"),
        (Some(_), None) => panic!("resolve found errno but dlsym did not"),
    }
    if let Some(errno_addr) = ours {
        let error = sym::<unsafe extern "C" fn() -> *mut c_int>(c"__error");
        // SAFETY: `__error` 返回当前线程 errno 的有效指针。
        let thread_slot = unsafe { error() } as usize;
        assert_ne!(
            errno_addr, thread_slot,
            "errno symbol must not coincide with the per-thread TLS slot"
        );
    }
}

#[test]
fn resolves_symbols_from_system_images() {
    if !dynamic_loader_available() {
        return;
    }
    // 覆盖 kernel / malloc / pthread / dyld / libsystem_c 等不同系统库。
    for name in [
        c"getpid",
        c"malloc",
        c"pthread_self",
        c"dlopen",
        c"printf",
        c"__error",
    ] {
        let target = addr(name).unwrap_or_else(|| panic!("resolve({name:?}) should succeed"));
        let path = resolve_common::posix::module_path(target)
            .unwrap_or_else(|| panic!("dladdr failed for {name:?}"));
        // 与实现一致：系统库优先策略以 `/usr/lib/system/`、`/usr/lib/` 与 dyld 为准，
        // `@rpath` / `/usr/local` 下的镜像一律不受信任。
        let trusted = path.starts_with("/usr/lib/system/")
            || path.starts_with("/usr/lib/")
            || path.ends_with("/dyld")
            || basename(&path) == "dyld";
        assert!(trusted, "{name:?} resolved from untrusted image {path}");
    }
}
