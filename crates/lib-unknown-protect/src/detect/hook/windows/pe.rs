// SPDX-License-Identifier: MPL-2.0

//! Windows 模块枚举、内存读取与 PE 文件读取适配。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;

#[cfg(windows)]
use core::ffi::c_void;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::contracts::Arch;

const IMAGE_DOS_SIGNATURE: u16 = 0x5a4d;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010b;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;

const MAX_PEB_MODULES: usize = 1024;
const MAX_WIDE_LEN: usize = 32_768;
const MAX_DISK_IMAGE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_MODULE_IMAGE_SIZE: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedModule {
    pub(crate) base: usize,
    pub(crate) size: usize,
    pub(crate) name: String,
    pub(crate) path: String,
}

// 纯 PE 解析统一由 `lib-unknown-binfmt` 的零分配借用视图提供；本模块只保留
// Windows 目标下的 PEB/模块发现、进程内存读取与磁盘文件读取适配。
#[allow(unused_imports)]
pub(crate) use lib_unknown_binfmt::pe::{
    DataDirectory, ExportRef, ImportRef, ImportScan, PeFile, PeHeaderScalars, PeHeaderView,
    PeSection, Relocation, SectionTable,
};

#[poly]
fn bytes_eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.eq_ignore_ascii_case(right)
}

#[poly]
fn strip_dll_suffix(bytes: &[u8]) -> &[u8] {
    let suffix = hide_bytes!(b".dll");
    if bytes.len() >= suffix.len()
        && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(&suffix)
    {
        &bytes[..bytes.len() - suffix.len()]
    } else {
        bytes
    }
}

#[poly]
fn strip_nt_path_prefix(bytes: &[u8]) -> &[u8] {
    let dos_prefix = hide_bytes!(b"\\\\?\\");
    let nt_prefix = hide_bytes!(b"\\??\\");
    if bytes.starts_with(&dos_prefix) || bytes.starts_with(&nt_prefix) {
        &bytes[4..]
    } else {
        bytes
    }
}

#[poly]
fn path_basename(path: &[u8]) -> Option<&[u8]> {
    let start = path
        .iter()
        .rposition(|&byte| byte == b'\\' || byte == b'/')
        .map_or(0, |index| index + 1);
    let base = path.get(start..)?;
    (!base.is_empty()).then_some(base)
}

#[poly]
fn path_matches_ignore_ascii_case(candidate: &str, want: &[u8]) -> bool {
    if want.is_empty() {
        return false;
    }
    let candidate = strip_nt_path_prefix(candidate.as_bytes());
    let want = strip_nt_path_prefix(want);
    if bytes_eq_ignore_ascii_case(candidate, want) {
        return true;
    }
    !strip_dll_suffix(want).is_empty()
        && bytes_eq_ignore_ascii_case(strip_dll_suffix(candidate), strip_dll_suffix(want))
}

/// 判断模块 `(name, path)` 是否与查询名 `want` 匹配。
#[poly]
fn module_matches(name: &str, path: &str, want: &[u8]) -> bool {
    if want.is_empty() {
        return false;
    }
    if want.contains(&b'\\') || want.contains(&b'/') {
        return path_matches_ignore_ascii_case(path, want);
    }
    let want_main = strip_dll_suffix(want);
    if want_main.is_empty() {
        return false;
    }
    if bytes_eq_ignore_ascii_case(strip_dll_suffix(name.as_bytes()), want_main) {
        return true;
    }
    path_basename(path.as_bytes())
        .is_some_and(|base| bytes_eq_ignore_ascii_case(strip_dll_suffix(base), want_main))
}

/// 枚举当前进程已加载模块。
#[poly]
pub(crate) fn enumerate_modules() -> Option<Vec<LoadedModule>> {
    #[cfg(windows)]
    {
        enumerate_modules_windows()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 按名称查找已加载模块（大小写不敏感，支持 basename / 完整路径 / 省略 `.dll`）。
#[poly]
pub(crate) fn module_by_name(name: &[u8]) -> Option<LoadedModule> {
    if name.is_empty() {
        return None;
    }
    let modules = enumerate_modules()?;
    modules
        .into_iter()
        .find(|module| module_matches(&module.name, &module.path, name))
}

/// 读取已加载模块的内存镜像字节（按虚拟地址布局，长度为模块 `SizeOfImage`）。
#[poly]
pub(crate) fn read_module_image(module: &LoadedModule) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        read_module_image_windows(module)
    }
    #[cfg(not(windows))]
    {
        let _ = module;
        None
    }
}

/// 当前编译目标架构映射。
#[poly]
pub(crate) fn current_arch() -> Arch {
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
    #[cfg(target_arch = "x86")]
    {
        Arch::X86
    }
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(target_arch = "arm")]
    {
        Arch::Arm
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm"
    )))]
    {
        Arch::Unknown
    }
}

/// 读取磁盘上的 PE 文件字节（供 `parse_pe` 解析使用）。
#[poly]
pub(crate) fn read_disk_image(path: &str) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        read_disk_image_windows(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// 从目标进程地址读取字节，返回实际读取的字节数。
#[poly]
pub(crate) fn read_process_memory(addr: usize, out: &mut [u8]) -> Option<usize> {
    #[cfg(windows)]
    {
        read_process_memory_windows(addr, out)
    }
    #[cfg(not(windows))]
    {
        let _ = (addr, out);
        None
    }
}

#[cfg(windows)]
type GetCurrentProcessFn = unsafe extern "system" fn() -> *mut c_void;

#[cfg(windows)]
type ReadProcessMemoryFn = unsafe extern "system" fn(
    process: *mut c_void,
    base: *const c_void,
    buffer: *mut c_void,
    size: usize,
    read: *mut usize,
) -> i32;

/// 解析系统导出函数指针。
///
/// # Safety
///
/// 调用方必须保证 `T` 与 `ascii_nul` 对应导出的真实 system ABI 一致。
#[cfg(windows)]
#[poly]
pub(crate) unsafe fn resolve_win_fn<T: Copy>(ascii_nul: &[u8]) -> Option<T> {
    let name = core::ffi::CStr::from_bytes_with_nul(ascii_nul).ok()?;
    // SAFETY: 调用方保证 `T` 与 `name` 对应导出的 system ABI 一致。
    unsafe { lib_unknown_sys::resolve::resolve_now::<T>(name) }
}

#[cfg(windows)]
#[poly]
fn read_process_memory_windows(addr: usize, out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    if addr == 0 {
        return None;
    }
    // SAFETY: 两个函数指针类型与对应 Win32 API 的 system ABI 一致。
    let get_current =
        unsafe { resolve_win_fn::<GetCurrentProcessFn>(&hide_bytes!(b"GetCurrentProcess\0")) }?;
    // SAFETY: 同上。
    let read_process =
        unsafe { resolve_win_fn::<ReadProcessMemoryFn>(&hide_bytes!(b"ReadProcessMemory\0")) }?;
    // SAFETY: `GetCurrentProcess` 无参数并返回当前进程伪句柄。
    let process = unsafe { get_current() };
    let mut read = 0usize;
    // SAFETY: `out` 为有效可写切片，长度如实传入；`read` 指向本栈帧上的有效
    // 可写 `usize`；`process` 为当前进程伪句柄；地址不可读时 API 返回失败。
    let ok = unsafe {
        read_process(
            process,
            addr as *const c_void,
            out.as_mut_ptr().cast::<c_void>(),
            out.len(),
            &mut read,
        )
    };
    if ok == 0 || read > out.len() {
        return None;
    }
    Some(read)
}

#[cfg(windows)]
#[poly]
fn read_module_image_windows(module: &LoadedModule) -> Option<Vec<u8>> {
    if module.base == 0 || module.size == 0 || module.size > MAX_MODULE_IMAGE_SIZE {
        return None;
    }
    let mut buffer = alloc::vec![0u8; module.size];
    let read = read_process_memory_windows(module.base, &mut buffer)?;
    if read != module.size {
        return None;
    }
    Some(buffer)
}

#[cfg(windows)]
#[poly]
fn read_disk_image_windows(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() || path.len() > MAX_WIDE_LEN {
        return None;
    }
    let mut units: Vec<u16> = Vec::with_capacity(path.len() + 1);
    for unit in path.encode_utf16() {
        if unit == 0 {
            return None;
        }
        units.push(unit);
    }
    units.push(0);
    let wide = lib_unknown_sys::os::win::path::WideStr::from_slice_with_nul(&units)?;
    let metadata = lib_unknown_sys::fs::metadata(wide).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let len = metadata.len();
    if len == 0 || len > MAX_DISK_IMAGE_SIZE {
        return None;
    }
    let bytes = lib_unknown_sys::fs::read(wide).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_DISK_IMAGE_SIZE {
        return None;
    }
    Some(bytes)
}

#[cfg(windows)]
#[poly]
fn read_mem_exact(addr: usize, out: &mut [u8]) -> bool {
    if addr == 0 {
        return false;
    }
    read_process_memory_windows(addr, out) == Some(out.len())
}

#[cfg(windows)]
#[poly]
fn read_mem_u16(addr: usize) -> Option<u16> {
    let mut buf = [0u8; 2];
    read_mem_exact(addr, &mut buf).then(|| u16::from_le_bytes(buf))
}

#[cfg(windows)]
#[poly]
fn read_mem_u32(addr: usize) -> Option<u32> {
    let mut buf = [0u8; 4];
    read_mem_exact(addr, &mut buf).then(|| u32::from_le_bytes(buf))
}

#[cfg(windows)]
#[poly]
fn read_mem_usize(addr: usize) -> Option<usize> {
    let mut buf = [0u8; core::mem::size_of::<usize>()];
    read_mem_exact(addr, &mut buf).then(|| usize::from_le_bytes(buf))
}

#[cfg(windows)]
#[poly]
fn current_peb() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let peb: usize;
        // SAFETY: Windows x64 下 `gs:[0x60]` 恒指向当前线程的 `PEB*`。
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x60]",
                out(reg) peb,
                options(nostack, readonly, preserves_flags)
            );
        }
        peb
    }
    #[cfg(target_arch = "x86")]
    {
        let peb: usize;
        // SAFETY: Windows x86 下 `fs:[0x30]` 恒指向当前线程的 `PEB*`。
        unsafe {
            core::arch::asm!(
                "mov {}, fs:[0x30]",
                out(reg) peb,
                options(nostack, readonly, preserves_flags)
            );
        }
        peb
    }
    #[cfg(target_arch = "aarch64")]
    {
        let peb: usize;
        // SAFETY: Windows ARM64 ABI 下 `x18` 指向当前线程 TEB，`+0x60` 为 `PEB*`。
        unsafe {
            core::arch::asm!(
                "ldr {}, [x18, #0x60]",
                out(reg) peb,
                options(nostack, pure, readonly)
            );
        }
        peb
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        0
    }
}

#[cfg(windows)]
#[poly]
fn read_unicode_string(link: usize, len_off: usize, buf_off: usize) -> Option<String> {
    let len_bytes = read_mem_u16(link.checked_add(len_off)?)? as usize;
    if len_bytes == 0 || !len_bytes.is_multiple_of(2) {
        return None;
    }
    let unit_len = len_bytes / 2;
    if unit_len > MAX_WIDE_LEN {
        return None;
    }
    let ptr = read_mem_usize(link.checked_add(buf_off)?)?;
    if ptr == 0 {
        return None;
    }
    let mut raw = alloc::vec![0u8; len_bytes];
    if !read_mem_exact(ptr, &mut raw) {
        return None;
    }
    let (chunks, _) = raw.as_chunks::<2>();
    let units: Vec<u16> = chunks
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    let mut text = String::with_capacity(unit_len.min(260));
    for decoded in core::char::decode_utf16(units) {
        text.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Some(text)
}

#[cfg(windows)]
#[poly]
fn image_size_from_header(base: usize) -> Option<usize> {
    if base == 0 {
        return None;
    }
    if read_mem_u16(base)? != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let e_lfanew = read_mem_u32(base.checked_add(0x3c)?)? as usize;
    if !(0x40..=0x1000_0000).contains(&e_lfanew) {
        return None;
    }
    let nt = base.checked_add(e_lfanew)?;
    if read_mem_u32(nt)? != IMAGE_NT_SIGNATURE {
        return None;
    }
    let opt = nt.checked_add(24)?;
    let magic = read_mem_u16(opt)?;
    if magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return None;
    }
    let size = read_mem_u32(opt.checked_add(0x38)?)? as usize;
    (0x40..=MAX_MODULE_IMAGE_SIZE)
        .contains(&size)
        .then_some(size)
}

#[cfg(windows)]
#[poly]
fn enumerate_modules_windows() -> Option<Vec<LoadedModule>> {
    let peb = current_peb();
    if peb == 0 {
        return None;
    }

    #[cfg(target_pointer_width = "64")]
    const PEB_LDR_OFFSET: usize = 0x18;
    #[cfg(target_pointer_width = "32")]
    const PEB_LDR_OFFSET: usize = 0x0c;
    #[cfg(target_pointer_width = "64")]
    const LDR_LIST_OFFSET: usize = 0x20;
    #[cfg(target_pointer_width = "32")]
    const LDR_LIST_OFFSET: usize = 0x14;

    #[cfg(target_pointer_width = "64")]
    const DLL_BASE_OFF: usize = 0x20;
    #[cfg(target_pointer_width = "64")]
    const SIZE_OF_IMAGE_OFF: usize = 0x30;
    #[cfg(target_pointer_width = "64")]
    const FULL_NAME_LEN_OFF: usize = 0x38;
    #[cfg(target_pointer_width = "64")]
    const FULL_NAME_BUF_OFF: usize = 0x40;
    #[cfg(target_pointer_width = "64")]
    const BASE_NAME_LEN_OFF: usize = 0x48;
    #[cfg(target_pointer_width = "64")]
    const BASE_NAME_BUF_OFF: usize = 0x50;

    #[cfg(target_pointer_width = "32")]
    const DLL_BASE_OFF: usize = 0x10;
    #[cfg(target_pointer_width = "32")]
    const SIZE_OF_IMAGE_OFF: usize = 0x18;
    #[cfg(target_pointer_width = "32")]
    const FULL_NAME_LEN_OFF: usize = 0x1c;
    #[cfg(target_pointer_width = "32")]
    const FULL_NAME_BUF_OFF: usize = 0x20;
    #[cfg(target_pointer_width = "32")]
    const BASE_NAME_LEN_OFF: usize = 0x24;
    #[cfg(target_pointer_width = "32")]
    const BASE_NAME_BUF_OFF: usize = 0x28;

    let ldr = read_mem_usize(peb.checked_add(PEB_LDR_OFFSET)?)?;
    if ldr == 0 {
        return None;
    }
    let head = ldr.checked_add(LDR_LIST_OFFSET)?;
    let mut cur = read_mem_usize(head)?;
    if cur == 0 || cur == head {
        return None;
    }

    let mut modules = Vec::new();
    for _ in 0..MAX_PEB_MODULES {
        if cur == 0 || cur == head {
            break;
        }
        let link = cur;
        let next = read_mem_usize(link)?;
        let base = read_mem_usize(link.checked_add(DLL_BASE_OFF)?)?;
        let mut size = read_mem_u32(link.checked_add(SIZE_OF_IMAGE_OFF)?)? as usize;
        let name =
            read_unicode_string(link, BASE_NAME_LEN_OFF, BASE_NAME_BUF_OFF).unwrap_or_default();
        let path =
            read_unicode_string(link, FULL_NAME_LEN_OFF, FULL_NAME_BUF_OFF).unwrap_or_default();
        if base != 0 {
            if size == 0 {
                size = image_size_from_header(base).unwrap_or(0);
            }
            // 非法/超限 SizeOfImage 不使用无界范围，也不静默丢弃模块：
            // 以 size = 0 保留条目，让各探针按不可判定处理。
            if !(0x40..=MAX_MODULE_IMAGE_SIZE).contains(&size) {
                size = 0;
            }
            modules.push(LoadedModule {
                base,
                size,
                name,
                path,
            });
        }
        if next == 0 || next == head || next == link {
            break;
        }
        cur = next;
    }
    if modules.is_empty() {
        None
    } else {
        Some(modules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const NT_OFF: usize = 0x40;
    const OPT_OFF: usize = NT_OFF + 24;
    const TEXT_RAW: usize = 0x200;
    const RDATA_RAW: usize = 0x400;
    const RDATA_RVA: u32 = 0x2000;
    const EXPORT_RVA: u32 = 0x2000;
    const EXPORT_SIZE: u32 = 0x400;

    fn write_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(data: &mut [u8], offset: usize, value: u64) {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_cstr(data: &mut [u8], offset: usize, text: &[u8]) {
        data[offset..offset + text.len()].copy_from_slice(text);
        data[offset + text.len()] = 0;
    }

    fn minimal_pe(is_pe32_plus: bool) -> Vec<u8> {
        let opt_size = if is_pe32_plus { 0xf0usize } else { 0xe0usize };
        let section_table = OPT_OFF + opt_size;
        let mut data = vec![0u8; RDATA_RAW + 0x600];

        // DOS header
        write_u16(&mut data, 0, IMAGE_DOS_SIGNATURE);
        write_u32(&mut data, 0x3c, NT_OFF as u32);
        // NT headers
        write_u32(&mut data, NT_OFF, IMAGE_NT_SIGNATURE);
        write_u16(
            &mut data,
            NT_OFF + 4,
            if is_pe32_plus { 0x8664 } else { 0x014c },
        );
        write_u16(&mut data, NT_OFF + 6, 2);
        write_u32(&mut data, NT_OFF + 8, 0x1234_5678);
        write_u16(&mut data, NT_OFF + 20, opt_size as u16);
        // Optional header
        write_u16(
            &mut data,
            OPT_OFF,
            if is_pe32_plus {
                IMAGE_NT_OPTIONAL_HDR64_MAGIC
            } else {
                IMAGE_NT_OPTIONAL_HDR32_MAGIC
            },
        );
        write_u32(&mut data, OPT_OFF + 16, 0x1010); // AddressOfEntryPoint
        if is_pe32_plus {
            write_u64(&mut data, OPT_OFF + 24, 0x0000_0001_4000_0000);
        } else {
            write_u32(&mut data, OPT_OFF + 28, 0x1000_0000);
        }
        write_u32(&mut data, OPT_OFF + 32, 0x1000); // SectionAlignment
        write_u32(&mut data, OPT_OFF + 36, 0x200); // FileAlignment
        write_u32(&mut data, OPT_OFF + 0x38, 0x3000); // SizeOfImage
        write_u32(&mut data, OPT_OFF + 0x3c, 0x200); // SizeOfHeaders
        let (num_rva_off, dirs_off) = if is_pe32_plus {
            (0x6c, 0x70)
        } else {
            (0x5c, 0x60)
        };
        write_u32(&mut data, OPT_OFF + num_rva_off, 16);
        // DataDirectory[0] = export
        write_u32(&mut data, OPT_OFF + dirs_off, EXPORT_RVA);
        write_u32(&mut data, OPT_OFF + dirs_off + 4, EXPORT_SIZE);

        // Sections: .text then .rdata
        let text = section_table;
        data[text..text + 5].copy_from_slice(b".text");
        write_u32(&mut data, text + 8, 0x1000); // VirtualSize
        write_u32(&mut data, text + 12, 0x1000); // VirtualAddress
        write_u32(&mut data, text + 16, 0x200); // SizeOfRawData
        write_u32(&mut data, text + 20, TEXT_RAW as u32); // PointerToRawData
        write_u32(&mut data, text + 36, 0x6000_0020); // RX code

        let rdata = section_table + 40;
        data[rdata..rdata + 6].copy_from_slice(b".rdata");
        write_u32(&mut data, rdata + 8, 0x1000);
        write_u32(&mut data, rdata + 12, RDATA_RVA);
        write_u32(&mut data, rdata + 16, 0x600);
        write_u32(&mut data, rdata + 20, RDATA_RAW as u32);
        write_u32(&mut data, rdata + 36, 0x4000_0040); // initialized data

        // .text contents: three candidate functions.
        data[TEXT_RAW..TEXT_RAW + 4].copy_from_slice(&[0x48, 0x89, 0x5c, 0xc3]);
        data[TEXT_RAW + 0x10..TEXT_RAW + 0x14].copy_from_slice(&[0xb8, 0x01, 0x00, 0xc3]);

        // Export directory at RDATA_RAW (RVA 0x2000)
        let exp = RDATA_RAW;
        write_u32(&mut data, exp + 12, 0x2090); // Name RVA
        write_u32(&mut data, exp + 16, 1); // Base ordinal
        write_u32(&mut data, exp + 20, 3); // NumberOfFunctions
        write_u32(&mut data, exp + 24, 3); // NumberOfNames
        write_u32(&mut data, exp + 28, 0x2028); // AddressOfFunctions
        write_u32(&mut data, exp + 32, 0x2040); // AddressOfNames
        write_u32(&mut data, exp + 36, 0x2050); // AddressOfNameOrdinals

        // EAT: RVA 0x2028 -> raw 0x428
        write_u32(&mut data, RDATA_RAW + 0x28, 0x1000); // Add
        write_u32(&mut data, RDATA_RAW + 0x2c, 0x2200); // Forwarded
        write_u32(&mut data, RDATA_RAW + 0x30, 0x1010); // Sleep

        // Name RVAs: raw 0x440
        write_u32(&mut data, RDATA_RAW + 0x40, 0x2060); // Add
        write_u32(&mut data, RDATA_RAW + 0x44, 0x2068); // Forwarded
        write_u32(&mut data, RDATA_RAW + 0x48, 0x2078); // Sleep

        // Ordinal indices: raw 0x450
        write_u16(&mut data, RDATA_RAW + 0x50, 0);
        write_u16(&mut data, RDATA_RAW + 0x52, 1);
        write_u16(&mut data, RDATA_RAW + 0x54, 2);

        // Strings
        write_cstr(&mut data, RDATA_RAW + 0x60, b"Add");
        write_cstr(&mut data, RDATA_RAW + 0x68, b"Forwarded");
        write_cstr(&mut data, RDATA_RAW + 0x78, b"Sleep");
        write_cstr(&mut data, RDATA_RAW + 0x90, b"test.dll");
        // Forwarder string inside export directory range.
        write_cstr(&mut data, RDATA_RAW + 0x200, b"KERNEL32.Sleep");
        data
    }

    #[test]
    fn parses_pe32_plus_headers_and_sections() {
        let raw = minimal_pe(true);
        let image = PeHeaderView::parse(&raw).expect("PE32+ must parse");
        assert!(image.is_pe32_plus);
        assert_eq!(image.image_base, 0x1_4000_0000);
        assert_eq!(image.size_of_image, 0x3000);
        assert_eq!(image.size_of_headers, 0x200);
        assert_eq!(image.time_date_stamp, 0x1234_5678);
        assert_eq!(image.entry_point, 0x1010);
        assert_eq!(image.section_count(), 2);
        assert_eq!(image.section(0).unwrap().name_bytes(), b".text");
        assert_eq!(image.section(1).unwrap().name_bytes(), b".rdata");
        assert_eq!(image.section(1).unwrap().virtual_address, RDATA_RVA);
    }

    #[test]
    fn parses_pe32_headers() {
        let raw = minimal_pe(false);
        let image = PeHeaderView::parse(&raw).expect("PE32 must parse");
        assert!(!image.is_pe32_plus);
        assert_eq!(image.image_base, 0x1000_0000);
        assert_eq!(image.size_of_image, 0x3000);
        assert_eq!(image.time_date_stamp, 0x1234_5678);
    }

    #[test]
    fn rva_to_offset_handles_headers_and_sections() {
        let raw = minimal_pe(true);
        let image = PeFile::parse(&raw).unwrap();
        assert_eq!(image.rva_to_offset(0x40), Some(0x40));
        assert_eq!(image.rva_to_offset(0x1000), Some(TEXT_RAW));
        assert_eq!(image.rva_to_offset(0x1010), Some(TEXT_RAW + 0x10));
        assert_eq!(image.rva_to_offset(0x2000), Some(RDATA_RAW));
        assert_eq!(image.rva_to_offset(0x2200), Some(RDATA_RAW + 0x200));
        assert_eq!(image.rva_to_offset(0x1800), None);
        assert_eq!(image.rva_to_offset(0x5000), None);
    }

    #[test]
    fn parses_exports_and_forwarders() {
        let raw = minimal_pe(true);
        let image = PeFile::parse(&raw).unwrap();
        let mut scratch = vec![0u64; image.export_scratch_words()];
        let mut exports = Vec::new();
        assert!(image.for_each_export(&mut scratch, |export| exports.push(export)));
        assert_eq!(exports.len(), 3);

        let add = image.lookup_export_by_name(b"Add").unwrap();
        assert_eq!(add.rva, 0x1000);
        assert_eq!(add.ordinal, 1);
        assert!(!add.forwarded);

        let sleep = image.lookup_export_by_name(b"Sleep").unwrap();
        assert_eq!(sleep.rva, 0x1010);
        assert_eq!(sleep.ordinal, 3);
        assert!(!sleep.forwarded);

        let forwarded = image.lookup_export_by_name(b"Forwarded").unwrap();
        assert_eq!(forwarded.rva, 0x2200);
        assert_eq!(forwarded.ordinal, 2);
        assert!(forwarded.forwarded);

        assert!(image.lookup_export_by_name(b"Missing").is_none());
        assert!(image.lookup_export_by_name(b"add").is_none());
        assert_eq!(
            image.lookup_export_by_ordinal(2).unwrap().name,
            b"Forwarded"
        );
        assert!(image.rva_is_executable(0x1000));
        assert!(!image.rva_is_executable(RDATA_RVA));
        assert_eq!(image.section_by_name(b".text").unwrap().raw_offset, 0x200);
        assert_eq!(
            image.nearest_export(&mut scratch, 0x1008).unwrap().name,
            b"Add"
        );
        assert_eq!(
            image.nearest_export(&mut scratch, 0x1018).unwrap().name,
            b"Sleep"
        );
    }

    #[test]
    fn rejects_malformed_images() {
        assert!(PeFile::parse(&[]).is_none());
        assert!(PeFile::parse(&[0u8; 0x80]).is_none());

        let mut bad_dos = minimal_pe(true);
        write_u16(&mut bad_dos, 0, 0);
        assert!(PeFile::parse(&bad_dos).is_none());

        let mut bad_nt = minimal_pe(true);
        write_u32(&mut bad_nt, NT_OFF, 0);
        assert!(PeFile::parse(&bad_nt).is_none());

        let mut bad_magic = minimal_pe(true);
        write_u16(&mut bad_magic, OPT_OFF, 0x9999);
        assert!(PeFile::parse(&bad_magic).is_none());

        let mut bad_lfanew = minimal_pe(true);
        write_u32(&mut bad_lfanew, 0x3c, 0xffff_fff0);
        assert!(PeFile::parse(&bad_lfanew).is_none());

        let mut truncated = minimal_pe(true);
        truncated.truncate(OPT_OFF + 0x20);
        assert!(PeFile::parse(&truncated).is_none());
    }

    #[test]
    fn module_matching_is_case_insensitive_and_path_aware() {
        assert!(module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            b"NTDLL.DLL"
        ));
        assert!(module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            b"ntdll"
        ));
        assert!(module_matches(
            "kernel32.dll",
            r"C:\Windows\System32\kernel32.dll",
            b"KERNEL32"
        ));
        assert!(module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            br"c:\windows\system32\NTDLL.DLL"
        ));
        assert!(module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            br"c:\windows\system32\ntdll"
        ));
        assert!(module_matches(
            "ntdll.dll",
            r"\\?\C:\Windows\System32\ntdll.dll",
            br"C:\Windows\System32\ntdll.dll"
        ));
        assert!(module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            br"\??\C:\Windows\System32\ntdll.dll"
        ));

        assert!(!module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            b""
        ));
        assert!(!module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            b"kernel32.dll"
        ));
        assert!(!module_matches(
            "ntdll.dll",
            r"C:\Windows\System32\ntdll.dll",
            br"c:\windows\system32\kernel32.dll"
        ));
        assert!(module_matches("ntdll.dll", "", b"ntdll.dll"));
        assert!(!module_matches("kernel32.dll", "", b"ntdll.dll"));
    }
}
