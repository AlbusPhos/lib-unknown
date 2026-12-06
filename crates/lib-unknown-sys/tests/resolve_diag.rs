//! 临时诊断 v2（不合并）：判断 macOS `errno` 是函数还是数据、是否 TLS，
//! 并验证 dyld 自身导出的可获取方式。

#![cfg(all(target_os = "macos", feature = "sys-unix"))]

mod resolve_common;

use core::ffi::{CStr, c_char, c_int, c_void};
use resolve_common::posix::{DlInfo, loader_addr, module_path};
use resolve_common::{addr, sym};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;
const RTLD_NOW: c_int = 2;

#[repr(C)]
struct SegmentCommand64 {
    cmd: u32,
    cmdsize: u32,
    segname: [u8; 16],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    nsects: u32,
    flags: u32,
}

#[repr(C)]
struct Section64 {
    sectname: [u8; 16],
    segname: [u8; 16],
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    reloff: u32,
    nflags: u32,
    reserved1: u32,
    reserved2: u32,
    reserved3: u32,
}

fn name16(raw: &[u8; 16]) -> String {
    let len = raw.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&raw[..len]).into_owned()
}

/// 打印 Mach-O 镜像的段/节，并标注 `addr` 落在哪个段/节里。
///
/// # Safety
///
/// `base` 必须是 `dladdr` 给出的、当前进程内已映射的 Mach-O 64 位镜像头。
unsafe fn describe_image_layout(base: usize, addr: usize) {
    // SAFETY: 调用方保证 `base` 指向已映射的 Mach-O 头。
    let magic = unsafe { core::ptr::read_unaligned(base as *const u32) };
    if magic != MH_MAGIC_64 {
        println!("  [layout] bad magic at {base:#x}: {magic:#x}");
        return;
    }
    // SAFETY: 同上，`ncmds`/`sizeofcmds` 位于头内固定偏移。
    let (ncmds, sizeofcmds) = unsafe {
        (
            core::ptr::read_unaligned((base + 16) as *const u32) as usize,
            core::ptr::read_unaligned((base + 20) as *const u32) as usize,
        )
    };
    println!("  [layout] base={base:#x} ncmds={ncmds} sizeofcmds={sizeofcmds}");

    let mut cursor = base + 32;
    for _ in 0..ncmds.min(4096) {
        if cursor + 8 > base + 32 + sizeofcmds {
            break;
        }
        // SAFETY: `cursor` 位于 load command 区间内。
        let (cmd, cmdsize) = unsafe {
            (
                core::ptr::read_unaligned(cursor as *const u32),
                core::ptr::read_unaligned((cursor + 4) as *const u32) as usize,
            )
        };
        if cmdsize < 8 || cursor + cmdsize > base + 32 + sizeofcmds {
            break;
        }
        if cmd == LC_SEGMENT_64 {
            // SAFETY: `LC_SEGMENT_64` 至少 72 字节，长度已校验。
            let seg = unsafe { &*(cursor as *const SegmentCommand64) };
            let hit = addr >= seg.vmaddr as usize && addr < (seg.vmaddr + seg.vmsize) as usize;
            println!(
                "  [segment] {:<16} vmaddr={:#x} vmsize={:#x} initprot={:#x} {}",
                name16(&seg.segname),
                seg.vmaddr,
                seg.vmsize,
                seg.initprot,
                if hit { "<== address here" } else { "" }
            );
            for index in 0..seg.nsects.min(4096) {
                let sect_addr = cursor + 72 + index as usize * 80;
                if sect_addr + 80 > cursor + cmdsize {
                    break;
                }
                // SAFETY: 节头位于段命令内，长度已校验。
                let sect = unsafe { &*(sect_addr as *const Section64) };
                let in_sect = addr >= sect.addr as usize && addr < (sect.addr + sect.size) as usize;
                println!(
                    "    [section] {:<16} addr={:#x} size={:#x} flags={:#x} {}",
                    name16(&sect.sectname),
                    sect.addr,
                    sect.size,
                    sect.nflags,
                    if in_sect { "<== address here" } else { "" }
                );
            }
        }
        cursor += cmdsize;
    }
}

fn describe(label: &str, target: Option<usize>, dlsym_name: &CStr) {
    println!("== {label} ==");
    println!("  resolve: {target:?} dlsym: {:?}", loader_addr(dlsym_name));
    let Some(address) = target else {
        return;
    };
    let dladdr = sym::<unsafe extern "C" fn(*const c_void, *mut DlInfo) -> c_int>(c"dladdr");
    let mut info = DlInfo {
        dli_fname: core::ptr::null(),
        dli_fbase: core::ptr::null_mut(),
        dli_sname: core::ptr::null(),
        dli_saddr: core::ptr::null_mut(),
    };
    // SAFETY: `info` 为栈上有效可写结构；`address` 为已解析出的符号地址。
    let ok = unsafe { dladdr(address as *const c_void, &mut info) };
    println!(
        "  module={:?} dladdr ok={ok} fname={} fbase={:#x} sname={} saddr={:#x} exact={}",
        module_path(address),
        if info.dli_fname.is_null() {
            "<null>".into()
        } else {
            // SAFETY: `dladdr` 成功时 `dli_fname` 为 NUL 结尾字符串。
            unsafe { CStr::from_ptr(info.dli_fname) }
                .to_string_lossy()
                .into_owned()
        },
        info.dli_fbase as usize,
        if info.dli_sname.is_null() {
            "<null>".into()
        } else {
            // SAFETY: 同上。
            unsafe { CStr::from_ptr(info.dli_sname) }
                .to_string_lossy()
                .into_owned()
        },
        info.dli_saddr as usize,
        info.dli_saddr as usize == address,
    );
    // SAFETY: `dli_fbase` 来自 `dladdr`，指向已映射镜像头。
    unsafe { describe_image_layout(info.dli_fbase as usize, address) };

    // 读取该地址处的原始字节，判断更像代码还是数据。
    // SAFETY: 地址来自已加载镜像内导出的符号，读取前 16 字节在映射范围内。
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, 16) };
    println!("  first16: {bytes:02x?}");
    println!(
        "  as u64 : {:#x} {:#x}",
        u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_ne_bytes(bytes[8..16].try_into().unwrap())
    );
}

#[test]
fn diagnose_macos_errno_and_dyld_symbols() {
    let errno_addr = addr(c"errno");
    describe("errno", errno_addr, c"errno");

    let error = sym::<unsafe extern "C" fn() -> *mut c_int>(c"__error");
    // SAFETY: `__error` 返回当前线程 errno 的有效指针。
    let error_ptr = unsafe { error() };
    println!(
        "== __error() == {:p} ; errno symbol == {:?}",
        error_ptr,
        errno_addr.map(|a| a as *const c_int)
    );

    // 正确的 dyld API 名字（<mach-o/dyld.h>）：
    //   _dyld_image_count() / _dyld_get_image_name(i) / _dyld_get_image_header(i)
    println!("== dyld API names ==");
    for name in [
        c"_dyld_image_count",
        c"_dyld_get_image_name",
        c"_dyld_get_image_header",
        c"dyld_image_count",
    ] {
        println!(
            "  resolve({name:?}) = {:?} ; dlsym(RTLD_DEFAULT) = {:?}",
            addr(name),
            loader_addr(name)
        );
    }

    println!("== dyld acquisition ==");
    let dlopen = sym::<unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void>(c"dlopen");
    let dlsym = sym::<unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void>(c"dlsym");
    for path in [c"/usr/lib/dyld", c"/usr/lib/system/libdyld.dylib"] {
        // SAFETY: 路径为 NUL 结尾字符串，`RTLD_NOW` 合法。
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW) };
        println!("  dlopen({path:?}) => {handle:p}");
        if !handle.is_null() {
            for name in [c"_dyld_get_image_count", c"_dyld_get_image_name"] {
                // SAFETY: `handle` 由 `dlopen` 返回；`name` 为 NUL 结尾字符串。
                let found = unsafe { dlsym(handle, name.as_ptr()) };
                println!("    dlsym({name:?}) => {found:p}");
            }
        }
    }

    panic!("diagnostic output above");
}
