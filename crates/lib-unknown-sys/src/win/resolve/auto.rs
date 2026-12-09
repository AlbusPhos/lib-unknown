// SPDX-License-Identifier: MPL-2.0

//! `sys-auto-open`：在已加载 DLL 未命中时枚举并 `LoadLibraryW` 系统目录中的 DLL。
//!
//! 只扫描 `GetSystemDirectoryW()`（System32）与 `Windows\SysWOW64`，
//! **不读取**主程序目录、`PATH` 或工作目录。
//!
//! 每个候选 DLL 先只读映射并解析 PE 导出表，只有确实导出目标名称的 DLL 才会
//! `LoadLibraryW`；失败后 `FreeLibrary`，成功后保持加载。

use super::peb::ModuleIter;
use crate::utils::{eq_bytes, is_ptr_sized};
use core::ffi::{CStr, c_void};
use core::mem::{MaybeUninit, transmute_copy};
use core::sync::atomic::{AtomicUsize, Ordering};

type LoadLibraryFn = unsafe extern "system" fn(*const u16) -> *mut c_void;
type FreeLibraryFn = unsafe extern "system" fn(*mut c_void) -> i32;
type FindFirstFn = unsafe extern "system" fn(*const u16, *mut c_void) -> *mut c_void;
type FindNextFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type FindCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;
type GetDirectoryFn = unsafe extern "system" fn(*mut u16, u32) -> u32;
type CreateFileFn = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *mut c_void,
    u32,
    u32,
    *mut c_void,
) -> *mut c_void;
type CreateMappingFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, u32, u32, u32, *const u16) -> *mut c_void;
type MapViewFn = unsafe extern "system" fn(*mut c_void, u32, u32, u32, usize) -> *mut c_void;
type UnmapViewFn = unsafe extern "system" fn(*mut c_void) -> i32;
type GetFileSizeFn = unsafe extern "system" fn(*mut c_void, *mut i64) -> i32;
type CloseHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;

const MAX_WIDE: usize = 4096;
const MAX_CANDIDATES: usize = 8192;
const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FIND_DATA_SIZE: usize = 592;
const FIND_DATA_FILE_NAME_OFFSET: usize = 44;

static LOAD_ADDR: AtomicUsize = AtomicUsize::new(0);
static FREE_ADDR: AtomicUsize = AtomicUsize::new(0);

/// 未初始化 UTF-16 缓冲区；写入后才读取，避免大数组零初始化。
struct WideBuf {
    units: [MaybeUninit<u16>; MAX_WIDE],
    len: usize,
}

impl WideBuf {
    #[inline]
    const fn new() -> Self {
        Self {
            units: [const { MaybeUninit::uninit() }; MAX_WIDE],
            len: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
    }

    fn push(&mut self, unit: u16) -> bool {
        if self.len >= self.units.len() {
            return false;
        }
        self.units[self.len].write(unit);
        self.len += 1;
        true
    }

    fn push_ascii(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if !self.push(u16::from(byte)) {
                return false;
            }
        }
        true
    }

    fn push_wide(&mut self, units: &[u16]) -> bool {
        if units.len() > self.units.len() - self.len {
            return false;
        }
        let start = self.len;
        let mut index = 0usize;
        while index < units.len() {
            // SAFETY: `start + index < units.len()`，由容量检查保证。
            unsafe {
                core::ptr::write_volatile(
                    self.units.as_mut_ptr().cast::<u16>().add(start + index),
                    units[index],
                );
            }
            index += 1;
        }
        self.len += units.len();
        true
    }

    fn push_nul(&mut self) -> bool {
        self.push(0)
    }

    fn as_slice(&self) -> &[u16] {
        // SAFETY: `0..len` 全部已通过 `push`/`push_wide` 初始化。
        unsafe { core::slice::from_raw_parts(self.units.as_ptr() as *const u16, self.len) }
    }

    fn as_ptr(&self) -> *const u16 {
        self.units.as_ptr().cast::<u16>()
    }
}

/// `WIN32_FIND_DATAW` 的最小对齐存储。
#[repr(C, align(8))]
struct FindData([MaybeUninit<u8>; FIND_DATA_SIZE]);

impl FindData {
    fn new() -> Self {
        Self([MaybeUninit::uninit(); FIND_DATA_SIZE])
    }

    fn file_attributes(&self) -> u32 {
        // SAFETY: `FindFirstFileW`/`FindNextFileW` 成功时写入完整结构。
        unsafe { crate::utils::read_unaligned::<u32>(self.0.as_ptr() as usize) }
    }

    fn file_name(&self) -> (*const u16, usize) {
        // SAFETY: `FindData` 至少 592 字节，`FIND_DATA_FILE_NAME_OFFSET` 位于结构内。
        let ptr = unsafe { self.0.as_ptr().add(FIND_DATA_FILE_NAME_OFFSET) } as *const u16;
        let mut len = 0usize;
        while len < 260 {
            // SAFETY: `len < 260`，位于 `cFileName` 数组内。
            if unsafe { crate::utils::read_unaligned::<u16>((ptr as usize) + len * 2) } == 0 {
                break;
            }
            len += 1;
        }
        (ptr, len)
    }
}

#[inline]
fn is_dot_or_dotdot(name: &[u16]) -> bool {
    (name.len() == 1 && name[0] == u16::from(b'.'))
        || (name.len() == 2 && name[0] == u16::from(b'.') && name[1] == u16::from(b'.'))
}

#[inline]
fn ends_with_dll(name: &[u16]) -> bool {
    if name.len() < 4 {
        return false;
    }
    let tail = &name[name.len() - 4..];
    let pattern = *b".dll";
    let mut index = 0usize;
    while index < 4 {
        let unit = tail[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&pattern[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 当前是否已有同名模块（避免重复 LoadLibraryW 系统 DLL）。
fn is_loaded(name_ptr: *const u16, name_len: usize) -> bool {
    ModuleIter::new().any(|entry| entry.matches_utf16(name_ptr, name_len))
}

#[inline]
fn cached_fn(addr: &AtomicUsize, name: &CStr) -> Option<usize> {
    let cached = addr.load(Ordering::Acquire);
    if cached != 0 {
        return Some(cached);
    }
    // SAFETY: 只把已加载 kernel32/kernelbase 中的函数地址缓存为 usize。
    let resolved = unsafe { super::resolve_now::<*mut c_void>(name) }? as usize;
    if resolved != 0 {
        addr.store(resolved, Ordering::Release);
    }
    Some(resolved)
}

fn load_library_fn() -> Option<LoadLibraryFn> {
    let addr = cached_fn(&LOAD_ADDR, c"LoadLibraryW")?;
    // SAFETY: 地址来自 `LoadLibraryW` 的真实导出。
    Some(unsafe { transmute_copy::<usize, LoadLibraryFn>(&addr) })
}

fn free_library_fn() -> Option<FreeLibraryFn> {
    let addr = cached_fn(&FREE_ADDR, c"FreeLibrary")?;
    // SAFETY: 地址来自 `FreeLibrary` 的真实导出。
    Some(unsafe { transmute_copy::<usize, FreeLibraryFn>(&addr) })
}

/// 尝试加载一个 DLL；成功解析则保留加载，否则 FreeLibrary。
unsafe fn try_candidate<T: Sized + Copy>(
    path: &WideBuf,
    name: &CStr,
    load: LoadLibraryFn,
    free: FreeLibraryFn,
) -> Option<T> {
    // SAFETY: `path` 以 NUL 结尾；函数来自 kernel32/kernelbase。
    let handle = unsafe { load(path.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: 只在已加载模块集合中查找，不递归触发 auto-open。
    if let Some(symbol) = unsafe { super::resolve_now::<T>(name) } {
        return Some(symbol);
    }
    // SAFETY: `handle` 来自成功的 LoadLibraryW。
    unsafe {
        let _ = free(handle);
    }
    None
}

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const PAGE_READONLY: u32 = 0x02;
const FILE_MAP_READ: u32 = 0x0004;

/// 文件映射所需的 Win32 API 集合，在目录扫描前一次性解析并复用。
#[derive(Clone, Copy)]
struct MapApis {
    create_file: CreateFileFn,
    create_mapping: CreateMappingFn,
    map_view: MapViewFn,
    unmap: UnmapViewFn,
    get_size: GetFileSizeFn,
    close: CloseHandleFn,
}

impl MapApis {
    fn resolve() -> Option<Self> {
        // SAFETY: 获取 kernel32/kernelbase 中的 `CreateFileW` 函数指针，签名与 `CreateFileFn` 一致。
        let create_file = unsafe { super::resolve_now::<CreateFileFn>(c"CreateFileW") }?;
        // SAFETY: 同上，`CreateFileMappingW` 签名与 `CreateMappingFn` 一致。
        let create_mapping =
            unsafe { super::resolve_now::<CreateMappingFn>(c"CreateFileMappingW") }?;
        // SAFETY: 同上，`MapViewOfFile` 签名与 `MapViewFn` 一致。
        let map_view = unsafe { super::resolve_now::<MapViewFn>(c"MapViewOfFile") }?;
        // SAFETY: 同上，`UnmapViewOfFile` 签名与 `UnmapViewFn` 一致。
        let unmap = unsafe { super::resolve_now::<UnmapViewFn>(c"UnmapViewOfFile") }?;
        // SAFETY: 同上，`GetFileSizeEx` 签名与 `GetFileSizeFn` 一致。
        let get_size = unsafe { super::resolve_now::<GetFileSizeFn>(c"GetFileSizeEx") }?;
        // SAFETY: 同上，`CloseHandle` 签名与 `CloseHandleFn` 一致。
        let close = unsafe { super::resolve_now::<CloseHandleFn>(c"CloseHandle") }?;
        Some(Self {
            create_file,
            create_mapping,
            map_view,
            unmap,
            get_size,
            close,
        })
    }
}

/// 只读映射的 PE 文件；析构时释放视图、映射与文件句柄。
struct MappedFile {
    view: *mut c_void,
    mapping: *mut c_void,
    file: *mut c_void,
    len: usize,
    unmap: UnmapViewFn,
    close: CloseHandleFn,
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        // SAFETY: 各句柄/视图均来自成功 API 调用。
        unsafe {
            let _ = (self.unmap)(self.view);
            let _ = (self.close)(self.mapping);
            let _ = (self.close)(self.file);
        }
    }
}

fn map_pe_file(path: &WideBuf, apis: &MapApis) -> Option<MappedFile> {
    // SAFETY: 路径为有效 NUL 结尾 UTF-16 字符串。
    let file = unsafe {
        (apis.create_file)(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE || file.is_null() {
        return None;
    }

    let mut size = 0i64;
    // SAFETY: 文件句柄有效，输出指针有效。
    if unsafe { (apis.get_size)(file, &mut size) } == 0 || size <= 0 {
        // SAFETY: 关闭上面打开的文件句柄。
        unsafe {
            let _ = (apis.close)(file);
        }
        return None;
    }
    let len = size as usize;
    if len > (1usize << 30) {
        // SAFETY: 同上。
        unsafe {
            let _ = (apis.close)(file);
        }
        return None;
    }

    // SAFETY: 文件句柄有效。
    let mapping = unsafe {
        (apis.create_mapping)(
            file,
            core::ptr::null_mut(),
            PAGE_READONLY,
            0,
            0,
            core::ptr::null(),
        )
    };
    if mapping.is_null() {
        // SAFETY: 关闭文件句柄。
        unsafe {
            let _ = (apis.close)(file);
        }
        return None;
    }
    // SAFETY: 映射句柄有效；长度 0 表示映射整个文件。
    let view = unsafe { (apis.map_view)(mapping, FILE_MAP_READ, 0, 0, 0) };
    if view.is_null() {
        // SAFETY: 释放映射与文件句柄。
        unsafe {
            let _ = (apis.close)(mapping);
            let _ = (apis.close)(file);
        }
        return None;
    }
    Some(MappedFile {
        view,
        mapping,
        file,
        len,
        unmap: apis.unmap,
        close: apis.close,
    })
}

#[derive(Clone, Copy)]
struct PeSection {
    virtual_address: u32,
    size: u32,
    raw: u32,
}

fn rva_to_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for section in sections {
        let start = section.virtual_address;
        let end = start.checked_add(section.size)?;
        if rva >= start && rva < end {
            return Some(section.raw as usize + (rva - start) as usize);
        }
    }
    None
}

#[inline]
fn in_file(len: usize, offset: usize, size: usize) -> bool {
    offset.checked_add(size).is_some_and(|end| end <= len)
}

/// 在加载前判断 PE 导出表是否包含目标名称。
fn file_has_symbol(path: &WideBuf, name: &[u8], apis: &MapApis) -> bool {
    use crate::utils::read_unaligned;

    let Some(file) = map_pe_file(path, apis) else {
        return false;
    };
    let base = file.view as usize;
    let len = file.len;
    // SAFETY: `view..view+len` 是只读文件映射；所有偏移均做边界检查。
    unsafe {
        if !in_file(len, 0, 0x40) || read_unaligned::<u16>(base) != 0x5a4d {
            return false;
        }
        let e_lfanew = read_unaligned::<i32>(base + 0x3c);
        if e_lfanew <= 0 {
            return false;
        }
        let nt = e_lfanew as usize;
        if !in_file(len, nt, 24) || read_unaligned::<u32>(base + nt) != 0x0000_4550 {
            return false;
        }
        let num_sections = read_unaligned::<u16>(base + nt + 6) as usize;
        let opt_size = read_unaligned::<u16>(base + nt + 20) as usize;
        let opt = nt + 24;
        if num_sections == 0 || num_sections > 96 || opt_size < 0x60 || !in_file(len, opt, opt_size)
        {
            return false;
        }
        let magic = read_unaligned::<u16>(base + opt);
        #[cfg(target_pointer_width = "64")]
        const EXPECTED_OPT_MAGIC: u16 = 0x020b;
        #[cfg(target_pointer_width = "32")]
        const EXPECTED_OPT_MAGIC: u16 = 0x010b;
        if magic != EXPECTED_OPT_MAGIC {
            return false;
        }
        #[cfg(target_pointer_width = "64")]
        let (num_rva_off, export_dir_off) = (0x6cusize, 0x70usize);
        #[cfg(target_pointer_width = "32")]
        let (num_rva_off, export_dir_off) = (0x5cusize, 0x60usize);
        if !in_file(len, opt + num_rva_off, 4) || !in_file(len, opt + export_dir_off, 8) {
            return false;
        }
        let num_rva = read_unaligned::<u32>(base + opt + num_rva_off);
        if num_rva == 0 {
            return false;
        }
        let export_rva = read_unaligned::<u32>(base + opt + export_dir_off);
        let export_size = read_unaligned::<u32>(base + opt + export_dir_off + 4);
        if export_rva == 0 || export_size == 0 {
            return false;
        }

        let section_base = opt + opt_size;
        let sections_size = num_sections * 40;
        if !in_file(len, section_base, sections_size) {
            return false;
        }
        let mut sections = [const { MaybeUninit::<PeSection>::uninit() }; 96];
        for index in 0..num_sections {
            let entry = section_base + index * 40;
            let section = PeSection {
                virtual_address: read_unaligned::<u32>(base + entry + 12),
                size: read_unaligned::<u32>(base + entry + 16),
                raw: read_unaligned::<u32>(base + entry + 20),
            };
            // SAFETY: `index < num_sections <= 96`。
            core::ptr::write_volatile(
                sections.as_mut_ptr().cast::<PeSection>().add(index),
                section,
            );
        }
        // SAFETY: 前 `num_sections` 个元素均已写入。
        let sections =
            core::slice::from_raw_parts(sections.as_ptr() as *const PeSection, num_sections);

        let export_off = match rva_to_offset(export_rva, sections) {
            Some(value) if in_file(len, value, 0x28) => value,
            _ => return false,
        };
        let num_names = read_unaligned::<u32>(base + export_off + 0x18) as usize;
        let addr_names = read_unaligned::<u32>(base + export_off + 0x20);
        if num_names == 0 || num_names > 65_536 || addr_names == 0 {
            return false;
        }
        let names_off = match rva_to_offset(addr_names, sections) {
            Some(value) if in_file(len, value, num_names.saturating_mul(4)) => value,
            _ => return false,
        };
        for index in 0..num_names {
            let name_rva = read_unaligned::<u32>(base + names_off + index * 4);
            let Some(name_off) = rva_to_offset(name_rva, sections) else {
                continue;
            };
            if name_off >= len {
                continue;
            }
            let mut length = 0usize;
            while length < 1024 && name_off + length < len {
                if read_unaligned::<u8>(base + name_off + length) == 0 {
                    break;
                }
                length += 1;
            }
            if length == 0 || length > name.len() {
                continue;
            }
            let export_name = core::slice::from_raw_parts((base + name_off) as *const u8, length);
            if eq_bytes(export_name, name) {
                return true;
            }
        }
        false
    }
}

/// 扫描一个目录下的所有 `.dll`。
#[allow(clippy::too_many_arguments)]
unsafe fn scan_dir<T: Sized + Copy>(
    dir: &[u16],
    name: &CStr,
    load: LoadLibraryFn,
    free: FreeLibraryFn,
    find_first: FindFirstFn,
    find_next: FindNextFn,
    find_close: FindCloseFn,
    apis: &MapApis,
    remaining: &mut usize,
) -> Option<T> {
    let mut pattern = WideBuf::new();
    if !pattern.push_wide(dir) {
        return None;
    }
    if dir.last() != Some(&u16::from(b'\\')) && !pattern.push(u16::from(b'\\')) {
        return None;
    }
    if !pattern.push_ascii(b"*.dll") || !pattern.push_nul() {
        return None;
    }

    let mut data = FindData::new();
    // SAFETY: 模板与输出缓冲区均有效；函数来自 kernel32/kernelbase。
    let handle = unsafe { find_first(pattern.as_ptr(), data.0.as_mut_ptr().cast()) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }

    let mut path = WideBuf::new();
    let mut result = None;
    loop {
        if *remaining == 0 {
            break;
        }
        let attributes = data.file_attributes();
        let (file_ptr, file_len) = data.file_name();
        // SAFETY: `file_ptr` 指向 `FindData` 内的 `cFileName`。
        let file = unsafe { core::slice::from_raw_parts(file_ptr, file_len) };
        if attributes & FILE_ATTRIBUTE_DIRECTORY == 0
            && !is_dot_or_dotdot(file)
            && ends_with_dll(file)
            && !is_loaded(file_ptr, file_len)
        {
            *remaining -= 1;
            path.clear();
            if path.push_wide(dir)
                && (dir.last() == Some(&u16::from(b'\\')) || path.push(u16::from(b'\\')))
                && path.push_wide(file)
                && path.push_nul()
                && file_has_symbol(&path, name.to_bytes(), apis)
            {
                // SAFETY: 路径为有效 NUL 结尾 UTF-16 字符串。
                if let Some(value) = unsafe { try_candidate(&path, name, load, free) } {
                    result = Some(value);
                    break;
                }
            }
        }
        // SAFETY: `handle` 来自 FindFirstFileW。
        if unsafe { find_next(handle, data.0.as_mut_ptr().cast()) } == 0 {
            break;
        }
    }
    // SAFETY: 关闭 FindFirstFileW 句柄。
    unsafe {
        let _ = find_close(handle);
    }
    result
}

fn get_system_directory(buffer: &mut WideBuf) -> bool {
    // SAFETY: 获取 kernel32/kernelbase 中的目录 API。
    let Some(get_system) =
        (unsafe { super::resolve_now::<GetDirectoryFn>(c"GetSystemDirectoryW") })
    else {
        return false;
    };
    let ptr = buffer.units.as_mut_ptr().cast::<u16>();
    // SAFETY: 缓冲区长度以 u16 计；成功时 API 写入 NUL 结尾路径。
    let len = unsafe { get_system(ptr, MAX_WIDE as u32) } as usize;
    if len == 0 || len >= MAX_WIDE {
        return false;
    }
    buffer.len = len;
    true
}

/// 自动打开并解析符号。
///
/// # Safety
///
/// `T` 必须与符号真实 ABI 一致；启用后会执行候选 DLL 的 `DllMain`。
pub(super) unsafe fn resolve<T: Sized + Copy>(name: &CStr) -> Option<T> {
    let want = name.to_bytes();
    if want.is_empty() || want.len() > 4096 || !is_ptr_sized::<T>() {
        return None;
    }
    // 先查已加载模块；与 resolve_now 一致。
    // SAFETY: 调用方保证 T 的 ABI。
    if let Some(value) = unsafe { super::resolve_now::<T>(name) } {
        return Some(value);
    }

    let load = load_library_fn()?;
    let free = free_library_fn()?;
    let apis = MapApis::resolve()?;
    // SAFETY: 获取 kernel32/kernelbase 中的文件枚举 API。
    let find_first = unsafe { super::resolve_now::<FindFirstFn>(c"FindFirstFileW") }?;
    // SAFETY: 同上。
    let find_next = unsafe { super::resolve_now::<FindNextFn>(c"FindNextFileW") }?;
    // SAFETY: 同上。
    let find_close = unsafe { super::resolve_now::<FindCloseFn>(c"FindClose") }?;
    let mut remaining = MAX_CANDIDATES;

    let mut system = WideBuf::new();
    if !get_system_directory(&mut system) {
        return None;
    }
    // SAFETY: 系统目录扫描只读取目录项并尝试 LoadLibraryW。
    unsafe {
        scan_dir::<T>(
            system.as_slice(),
            name,
            load,
            free,
            find_first,
            find_next,
            find_close,
            &apis,
            &mut remaining,
        )
    }
}

#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)]
mod tests {
    use super::*;

    fn system_dll(name: &[u8]) -> WideBuf {
        let mut buffer = WideBuf::new();
        assert!(get_system_directory(&mut buffer));
        assert!(buffer.push(u16::from(b'\\')));
        for &byte in name {
            assert!(buffer.push(u16::from(byte)));
        }
        assert!(buffer.push_nul());
        buffer
    }

    #[test]
    fn scan_system_directory_finds_export() {
        let name = c"AVIFileInit";
        let load = load_library_fn().unwrap();
        let free = free_library_fn().unwrap();
        let apis = MapApis::resolve().unwrap();
        let find_first =
            unsafe { super::super::resolve_now::<FindFirstFn>(c"FindFirstFileW") }.unwrap();
        let find_next =
            unsafe { super::super::resolve_now::<FindNextFn>(c"FindNextFileW") }.unwrap();
        let find_close = unsafe { super::super::resolve_now::<FindCloseFn>(c"FindClose") }.unwrap();
        let mut system = WideBuf::new();
        assert!(get_system_directory(&mut system));
        let mut remaining = MAX_CANDIDATES;
        let found = unsafe {
            scan_dir::<*mut c_void>(
                system.as_slice(),
                name,
                load,
                free,
                find_first,
                find_next,
                find_close,
                &apis,
                &mut remaining,
            )
        };
        assert!(found.is_some());
    }

    #[test]
    fn pe_prefilter_finds_system_export() {
        let apis = MapApis::resolve().unwrap();
        assert!(file_has_symbol(
            &system_dll(b"avifil32.dll"),
            b"AVIFileInit",
            &apis,
        ));
        assert!(file_has_symbol(
            &system_dll(b"d3d11.dll"),
            b"D3D11CreateDevice",
            &apis,
        ));
        assert!(!file_has_symbol(
            &system_dll(b"avifil32.dll"),
            b"LibUnknownDefinitelyMissingPeExport",
            &apis,
        ));
    }
}
