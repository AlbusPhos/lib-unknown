// SPDX-License-Identifier: MPL-2.0

//! `sys-auto-open`：在已加载模块未命中时枚举并 `dlopen` 系统目录中的共享库。
//!
//! 只扫描系统库目录（`/lib*`、`/usr/lib*`、Android `/system|/vendor|/apex`
//! 及 macOS 系统 dylib 目录），**不读取**
//! `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH`、`PATH` 或工作目录。
//!
//! 每个候选文件先做只读文件映射与 `.dynsym` / Export Trie 预筛选，只有确实
//! 导出目标名称的库才会 `dlopen`；失败后 `dlclose`（使用 `RTLD_NODELETE`
//! 防止带持久线程的库在卸载后访问已释放代码），成功后保持加载。

use crate::os::unix::abi::{DlcloseFn, DlopenFn, RTLD_LOCAL, RTLD_NODELETE, RTLD_NOW};
use crate::resolve::utils::{basename, contains_bytes, eq_bytes, is_ptr_sized};
use core::ffi::{CStr, c_void};
use core::mem::{MaybeUninit, transmute_copy};
use core::sync::atomic::{AtomicUsize, Ordering};

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::os::unix::abi::RawFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::resolve::utils::starts_with;
#[cfg(target_os = "macos")]
use core::ffi::{c_char, c_int};
#[cfg(any(target_os = "linux", target_os = "android"))]
use core::ptr;

/// 单次自动加载最多尝试的候选文件数，防止异常目录导致无限/超长扫描。
const MAX_CANDIDATES: usize = 8192;
const MAX_PATH: usize = 4096;
const MAX_NAME_LEN: usize = 4096;

static DLOPEN_ADDR: AtomicUsize = AtomicUsize::new(0);
static DLCLOSE_ADDR: AtomicUsize = AtomicUsize::new(0);

#[cfg(any(target_os = "linux", target_os = "android"))]
const SYSTEM_DIRS: &[&CStr] = &[
    // 标准 FHS / RHEL / Arch / musl
    c"/lib",
    c"/lib32",
    c"/lib64",
    c"/libx32",
    c"/usr/lib",
    c"/usr/lib32",
    c"/usr/lib64",
    c"/usr/libx32",
    // Debian / Ubuntu Multiarch
    c"/lib/x86_64-linux-gnu",
    c"/usr/lib/x86_64-linux-gnu",
    c"/lib/i386-linux-gnu",
    c"/usr/lib/i386-linux-gnu",
    c"/lib/aarch64-linux-gnu",
    c"/usr/lib/aarch64-linux-gnu",
    c"/lib/arm-linux-gnueabihf",
    c"/usr/lib/arm-linux-gnueabihf",
    c"/lib/arm-linux-gnueabi",
    c"/usr/lib/arm-linux-gnueabi",
    c"/lib/riscv64-linux-gnu",
    c"/usr/lib/riscv64-linux-gnu",
    c"/lib/loongarch64-linux-gnu",
    c"/usr/lib/loongarch64-linux-gnu",
    c"/lib/powerpc64le-linux-gnu",
    c"/usr/lib/powerpc64le-linux-gnu",
    c"/lib/s390x-linux-gnu",
    c"/usr/lib/s390x-linux-gnu",
    // Android 分区与 APEX（含 Android 10+ 的 bionic 目录）
    c"/system/lib",
    c"/system/lib64",
    c"/system_ext/lib",
    c"/system_ext/lib64",
    c"/vendor/lib",
    c"/vendor/lib64",
    c"/odm/lib",
    c"/odm/lib64",
    c"/product/lib",
    c"/product/lib64",
    c"/apex/com.android.runtime/lib",
    c"/apex/com.android.runtime/lib64",
    c"/apex/com.android.runtime/lib/bionic",
    c"/apex/com.android.runtime/lib64/bionic",
    c"/apex/com.android.art/lib",
    c"/apex/com.android.art/lib64",
];

#[cfg(target_os = "macos")]
const SYSTEM_DIRS: &[&CStr] = &[
    c"/usr/lib",
    c"/usr/lib/system",
    c"/System/Cryptexes/OS/usr/lib",
    c"/Library/Apple/usr/lib",
];

/// 判断目录项是否为 `.` 或 `..`（避免生成切片比较外部调用）。
#[inline]
fn is_dot_or_dotdot(name: &[u8]) -> bool {
    (name.len() == 1 && name[0] == b'.') || (name.len() == 2 && name[0] == b'.' && name[1] == b'.')
}

/// 是否属于不需要自动加载的 C 运行时 / 加载器组件。
///
/// 这些库在当前动态进程中必然已加载；若磁盘上还存在另一套 libc（例如同时
/// 安装 glibc 与 musl），自动加载会把第二套 libc 映射进进程，破坏全局符号
/// 语义。因此一律跳过。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline]
fn is_runtime_library(name: &[u8]) -> bool {
    starts_with(name, b"libc.")
        || starts_with(name, b"libc-")
        || starts_with(name, b"ld-")
        || eq_bytes(name, b"linker")
        || eq_bytes(name, b"linker64")
}

/// 未加载库的候选名称过滤器。
#[inline]
fn is_candidate(name: &[u8]) -> bool {
    if name.is_empty() || name.first() == Some(&b'.') {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let has_so = name.len() >= 3
            && (eq_bytes(&name[name.len() - 3..], b".so") || contains_bytes(name, b".so."));
        !is_runtime_library(name) && has_so
    }
    #[cfg(target_os = "macos")]
    {
        contains_bytes(name, b".dylib") || contains_bytes(name, b".so")
    }
}

/// 是否已有同名模块加载（只剩 basename 比较，避免重复 dlopen 系统库）。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_loaded(name: &[u8]) -> bool {
    super::image::images().any(|image| {
        image
            .path_bytes()
            .is_some_and(|path| eq_bytes(basename(path), name))
    })
}

/// 文件映射视图（自动加载前的 ELF 符号预筛选）。
#[cfg(unix)]
struct FileMap {
    addr: usize,
    len: usize,
}

#[cfg(unix)]
impl Drop for FileMap {
    fn drop(&mut self) {
        // SAFETY: `addr/len` 来自成功 `mmap`，该区间只被本结构体独占读取，
        // 解除时不存在其他引用。
        let _ = unsafe { crate::os::unix::mm::munmap(self.addr as *mut u8, self.len) };
    }
}

#[cfg(unix)]
fn map_file(path: &CStr) -> Option<FileMap> {
    use crate::os::unix::{
        abi::AT_FDCWD,
        fd::{close, lseek},
        fs::openat,
        mm::mmap,
    };
    use crate::syscall::flags;
    let fd = openat(AT_FDCWD, path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;
    let len = match lseek(fd, 0, flags::SEEK_END) {
        Ok(len) => len,
        Err(_) => {
            let _ = close(fd);
            return None;
        }
    };
    if len <= 0 || len > (1isize << 30) {
        let _ = close(fd);
        return None;
    }
    let len = len as usize;
    // SAFETY: 只读私有映射不覆盖任何既有映射；返回区间仅由 `FileMap` 独占持有，
    // 在 `Drop` 中解除前不会产生其他引用。
    let addr = match unsafe {
        mmap(
            core::ptr::null_mut(),
            len,
            flags::PROT_READ,
            flags::MAP_PRIVATE,
            fd,
            0,
        )
    } {
        Ok(addr) => addr,
        Err(_) => {
            let _ = close(fd);
            return None;
        }
    };
    let _ = close(fd);
    Some(FileMap {
        addr: addr as usize,
        len,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone, Copy)]
struct LoadSegment {
    vaddr: usize,
    offset: usize,
    filesz: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn vaddr_to_offset(loads: &[LoadSegment], vaddr: usize) -> Option<usize> {
    for load in loads {
        if load.filesz == 0 {
            continue;
        }
        let end = load.vaddr.checked_add(load.filesz)?;
        if vaddr >= load.vaddr && vaddr < end {
            return load.offset.checked_add(vaddr - load.vaddr);
        }
    }
    None
}

/// 校验 ELF 预筛选所需的表偏移不越出文件映射范围，并返回截断后的 `strsz`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
unsafe fn validate_elf_tables(
    base: usize,
    file_len: usize,
    strtab: usize,
    symtab: usize,
    syment: usize,
    strsz: usize,
    gnu: usize,
    sysv: usize,
) -> Option<usize> {
    use crate::resolve::utils::read_unaligned;

    if strtab >= file_len || symtab.checked_add(syment).is_none_or(|end| end > file_len) {
        return None;
    }
    let avail_str = file_len - strtab;
    let clamped_strsz = if strsz == 0 {
        avail_str
    } else if strsz > avail_str {
        return None;
    } else {
        strsz
    };

    if gnu != 0 {
        if gnu.checked_add(16).is_none_or(|end| end > file_len) {
            return None;
        }
        // SAFETY: `gnu..gnu+16` 位于文件映射内。
        let buckets = unsafe { read_unaligned::<u32>(base + gnu) } as usize;
        // SAFETY: 同上。
        let bloom_size = unsafe { read_unaligned::<u32>(base + gnu + 8) } as usize;
        let word = core::mem::size_of::<usize>();
        let header_bytes = 16usize
            .checked_add(bloom_size.checked_mul(word)?)?
            .checked_add(buckets.checked_mul(4)?)?;
        if gnu
            .checked_add(header_bytes)
            .is_none_or(|end| end > file_len)
        {
            return None;
        }
    }

    if sysv != 0 {
        if sysv.checked_add(8).is_none_or(|end| end > file_len) {
            return None;
        }
        // SAFETY: `sysv..sysv+8` 位于文件映射内。
        let buckets = unsafe { read_unaligned::<u32>(base + sysv) } as usize;
        // SAFETY: 同上。
        let chains = unsafe { read_unaligned::<u32>(base + sysv + 4) } as usize;
        let total = 8usize
            .checked_add(buckets.checked_mul(4)?)?
            .checked_add(chains.checked_mul(4)?)?;
        if sysv.checked_add(total).is_none_or(|end| end > file_len) {
            return None;
        }
        if chains > 0
            && symtab
                .checked_add(chains.checked_mul(syment)?)
                .is_none_or(|end| end > file_len)
        {
            return None;
        }
    }

    Some(clamped_strsz)
}

/// 在打开前判断 ELF 文件是否导出目标名称。只解析元数据，不执行构造器。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_has_symbol(path: &CStr, name: &[u8]) -> bool {
    use crate::resolve::utils::read_unaligned;

    let Some(file) = map_file(path) else {
        return false;
    };
    let base = file.addr;
    // SAFETY: 映射区间只读且来自文件；所有偏移都做边界检查。
    unsafe {
        if read_unaligned::<u32>(base) != 0x464c_457f {
            return false;
        }
        // EI_CLASS：只解析与当前目标位宽一致的 ELF。
        let class = read_unaligned::<u8>(base + 4);
        if (cfg!(target_pointer_width = "64") && class != 2)
            || (cfg!(target_pointer_width = "32") && class != 1)
        {
            return false;
        }
        // e_machine：跳过 Multiarch 中其它架构的库，避免无谓 dlopen。
        #[cfg(target_arch = "x86_64")]
        let expected_machine = 62u16;
        #[cfg(target_arch = "x86")]
        let expected_machine = 3u16;
        #[cfg(target_arch = "aarch64")]
        let expected_machine = 183u16;
        #[cfg(target_arch = "riscv64")]
        let expected_machine = 243u16;
        #[cfg(target_arch = "loongarch64")]
        let expected_machine = 258u16;
        if read_unaligned::<u16>(base + 18) != expected_machine {
            return false;
        }

        #[cfg(target_pointer_width = "64")]
        let (phoff, phentsize, phnum, phsize, dyntsize) = (
            read_unaligned::<u64>(base + 32) as usize,
            read_unaligned::<u16>(base + 54) as usize,
            read_unaligned::<u16>(base + 56) as usize,
            56usize,
            16usize,
        );
        #[cfg(target_pointer_width = "32")]
        let (phoff, phentsize, phnum, phsize, dyntsize) = (
            read_unaligned::<u32>(base + 28) as usize,
            read_unaligned::<u16>(base + 42) as usize,
            read_unaligned::<u16>(base + 44) as usize,
            32usize,
            8usize,
        );

        if phentsize < phsize || phnum == 0 || phnum > 256 || phoff > file.len {
            return false;
        }
        let ph_end = match phoff.checked_add(phnum.saturating_mul(phentsize)) {
            Some(value) if value <= file.len => value,
            _ => return false,
        };
        if ph_end > file.len {
            return false;
        }

        let mut loads = [const { MaybeUninit::<LoadSegment>::uninit() }; 32];
        let mut load_count = 0usize;
        let mut dynamic_off = 0usize;
        let mut dynamic_size = 0usize;
        let mut index = 0usize;
        while index < phnum {
            let ph = base + phoff + index * phentsize;
            let kind = read_unaligned::<u32>(ph);
            #[cfg(target_pointer_width = "64")]
            let (offset, vaddr, filesz) = (
                read_unaligned::<u64>(ph + 8) as usize,
                read_unaligned::<u64>(ph + 16) as usize,
                read_unaligned::<u64>(ph + 32) as usize,
            );
            #[cfg(target_pointer_width = "32")]
            let (offset, vaddr, filesz) = (
                read_unaligned::<u32>(ph + 4) as usize,
                read_unaligned::<u32>(ph + 8) as usize,
                read_unaligned::<u32>(ph + 16) as usize,
            );
            if kind == 2 {
                dynamic_off = offset;
                dynamic_size = filesz;
            } else if kind == 1 && load_count < loads.len() {
                // SAFETY: `load_count < loads.len()`，目标已初始化。
                core::ptr::write_volatile(
                    loads.as_mut_ptr().cast::<LoadSegment>().add(load_count),
                    LoadSegment {
                        vaddr,
                        offset,
                        filesz,
                    },
                );
                load_count += 1;
            }
            index += 1;
        }
        if dynamic_off == 0 || dynamic_size < dyntsize {
            return false;
        }
        let dyn_end = match dynamic_off.checked_add(dynamic_size) {
            Some(value) if value <= file.len => value,
            _ => return false,
        };
        if dyn_end > file.len {
            return false;
        }

        let mut strtab = 0usize;
        let mut symtab = 0usize;
        let mut syment = 0usize;
        let mut gnu = 0usize;
        let mut sysv = 0usize;
        let mut versym = 0usize;
        let mut strsz = 0usize;

        // SAFETY: 前 `load_count` 个元素均已写入。
        let loads_slice =
            core::slice::from_raw_parts(loads.as_ptr() as *const LoadSegment, load_count);
        let mut cursor = dynamic_off;
        let mut entries = 0usize;
        while cursor + dyntsize <= dyn_end && entries < 4096 {
            #[cfg(target_pointer_width = "64")]
            let tag = read_unaligned::<i64>(base + cursor);
            #[cfg(target_pointer_width = "32")]
            let tag = read_unaligned::<i32>(base + cursor) as i64;
            if tag == 0 {
                break;
            }
            #[cfg(target_pointer_width = "64")]
            let value = read_unaligned::<u64>(base + cursor + 8) as usize;
            #[cfg(target_pointer_width = "32")]
            let value = read_unaligned::<u32>(base + cursor + 4) as usize;
            let translated = vaddr_to_offset(loads_slice, value);
            match tag {
                4 => sysv = translated.unwrap_or(0),
                5 => strtab = translated.unwrap_or(0),
                6 => symtab = translated.unwrap_or(0),
                10 => strsz = value,
                11 => syment = value,
                0x6fff_fef5 => gnu = translated.unwrap_or(0),
                0x6fff_fff0 => versym = translated.unwrap_or(0),
                _ => {}
            }
            cursor += dyntsize;
            entries += 1;
        }

        if strtab == 0 || symtab == 0 || (gnu == 0 && sysv == 0) {
            return false;
        }
        #[cfg(target_pointer_width = "64")]
        let default_syment = 24usize;
        #[cfg(target_pointer_width = "32")]
        let default_syment = 16usize;
        let syment = if syment == 0 {
            default_syment
        } else {
            syment.max(default_syment)
        };
        let Some(clamped_strsz) =
            validate_elf_tables(base, file.len, strtab, symtab, syment, strsz, gnu, sysv)
        else {
            return false;
        };
        let image = super::image::Image {
            name: core::ptr::null(),
            bias: 0,
            strtab: base + strtab,
            symtab: base + symtab,
            syment,
            gnu: if gnu == 0 { 0 } else { base + gnu },
            sysv: if sysv == 0 { 0 } else { base + sysv },
            versym: if versym == 0 { 0 } else { base + versym },
            strsz: clamped_strsz,
        };
        super::lookup::contains(&image, name)
    }
}

/// 在打开前判断 Mach-O 文件导出 Trie 是否包含目标名称。
#[cfg(target_os = "macos")]
fn file_has_symbol(path: &CStr, name: &[u8]) -> bool {
    use super::macho;
    let Some(file) = map_file(path) else {
        return false;
    };
    let base = file.addr;
    // SAFETY: 映射区间只读；所有 load command 偏移都做边界检查。
    unsafe {
        if macho::read_u32(base) != macho::MH_MAGIC_64 {
            return false;
        }
        let ncmds = macho::read_u32(base + macho::MACH_HEADER_64_NCMDS) as usize;
        let sizeofcmds = macho::read_u32(base + macho::MACH_HEADER_64_SIZEOFCMDS) as usize;
        if ncmds == 0 || ncmds > macho::MAX_LOAD_COMMANDS || sizeofcmds > macho::MAX_SIZEOFCMDS {
            return false;
        }
        let Some(cmd_start) = base.checked_add(macho::MACH_HEADER_64_SIZE) else {
            return false;
        };
        let Some(cmd_end) = cmd_start.checked_add(sizeofcmds) else {
            return false;
        };
        if cmd_end < base || cmd_end - base > file.len {
            return false;
        }

        let mut linkedit_fileoff = None;
        let mut export = None;
        let mut cursor = cmd_start;
        for _ in 0..ncmds {
            if cursor.checked_add(8).is_none_or(|end| end > cmd_end) {
                return false;
            }
            let cmd = macho::read_u32(cursor);
            let cmdsize = macho::read_u32(cursor + 4) as usize;
            if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
                return false;
            }
            let Some(next) = cursor.checked_add(cmdsize) else {
                return false;
            };
            if next > cmd_end {
                return false;
            }
            match cmd {
                macho::LC_SEGMENT_64 if cmdsize >= macho::SEGMENT_CMD_64_MIN_SIZE => {
                    if macho::segname_is(cursor, b"__LINKEDIT") {
                        linkedit_fileoff =
                            Some(macho::read_u64(cursor + macho::SEGMENT_CMD_64_FILEOFF) as usize);
                    }
                }
                macho::LC_DYLD_EXPORTS_TRIE if cmdsize >= 16 => {
                    let off = macho::read_u32(cursor + macho::LINKEDIT_DATA_CMD_DATAOFF) as usize;
                    let size = macho::read_u32(cursor + macho::LINKEDIT_DATA_CMD_DATASIZE) as usize;
                    if size != 0 {
                        export = Some((off, size));
                    }
                }
                macho::LC_DYLD_INFO | macho::LC_DYLD_INFO_ONLY if cmdsize >= 48 => {
                    let off = macho::read_u32(cursor + macho::DYLD_INFO_CMD_EXPORT_OFF) as usize;
                    let size = macho::read_u32(cursor + macho::DYLD_INFO_CMD_EXPORT_SIZE) as usize;
                    if size != 0 {
                        export = Some((off, size));
                    }
                }
                _ => {}
            }
            cursor = next;
        }
        let (Some(linkedit_fileoff), Some((export_off, export_size))) = (linkedit_fileoff, export)
        else {
            return false;
        };
        if export_size == 0 || export_size > macho::MAX_TRIE_SIZE {
            return false;
        }
        let Some(export_off) = linkedit_fileoff.checked_add(export_off) else {
            return false;
        };
        let Some(export_end) = export_off.checked_add(export_size) else {
            return false;
        };
        if export_end > file.len {
            return false;
        }
        let image = super::macho_image::Image {
            header: base,
            export_trie: base + export_off,
            export_size,
        };
        super::trie::contains(&image, name, false)
            || (name.first() != Some(&b'_') && super::trie::contains(&image, name, true))
    }
}

#[cfg(target_os = "macos")]
fn is_loaded(name: &[u8]) -> bool {
    let Some(table) = super::macho_image::images() else {
        return false;
    };
    table.iter().any(|raw| {
        raw.path_bytes()
            .is_some_and(|path| eq_bytes(basename(path), name))
    })
}

#[inline]
fn cached_open_fn(addr: &AtomicUsize, name: &CStr) -> Option<usize> {
    let cached = addr.load(Ordering::Acquire);
    if cached != 0 {
        return Some(cached);
    }
    // SAFETY: 仅把已加载 libc/libSystem 中的函数地址作为 usize 缓存。
    let resolved = unsafe { super::resolve_now::<*mut c_void>(name) }? as usize;
    if resolved != 0 {
        addr.store(resolved, Ordering::Release);
    }
    Some(resolved)
}

fn open_fn() -> Option<DlopenFn> {
    let addr = cached_open_fn(&DLOPEN_ADDR, c"dlopen")?;
    // SAFETY: `addr` 来自 `dlopen` 的真实导出，类型与 `DlopenFn` 一致。
    Some(unsafe { transmute_copy::<usize, DlopenFn>(&addr) })
}

fn close_fn() -> Option<DlcloseFn> {
    let addr = cached_open_fn(&DLCLOSE_ADDR, c"dlclose")?;
    // SAFETY: `addr` 来自 `dlclose` 的真实导出，类型与 `DlcloseFn` 一致。
    Some(unsafe { transmute_copy::<usize, DlcloseFn>(&addr) })
}

/// 未初始化字节缓冲区；只在写入后按实际长度读取，避免大数组零初始化。
#[derive(Clone, Copy)]
struct ByteBuf {
    bytes: [MaybeUninit<u8>; MAX_PATH],
    len: usize,
}

impl ByteBuf {
    const fn new() -> Self {
        Self {
            bytes: [const { MaybeUninit::uninit() }; MAX_PATH],
            len: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    fn push(&mut self, byte: u8) -> bool {
        if self.len >= self.bytes.len() {
            return false;
        }
        self.bytes[self.len].write(byte);
        self.len += 1;
        true
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.bytes.len() - self.len {
            return false;
        }
        // 手动复制并对目标使用 volatile 写入，避免 LLVM 将循环降级为 `memcpy`。
        let start = self.len;
        let mut index = 0usize;
        while index < bytes.len() {
            // SAFETY: `start + index < self.bytes.len()`，由上方容量检查保证。
            unsafe {
                core::ptr::write_volatile(
                    self.bytes.as_mut_ptr().cast::<u8>().add(start + index),
                    bytes[index],
                );
            }
            index += 1;
        }
        self.len += bytes.len();
        true
    }

    #[inline]
    fn push_nul(&mut self) -> bool {
        self.push(0)
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `0..len` 全部通过 `write` 初始化；`MaybeUninit<u8>` 与 `u8`
        // 布局相同。
        unsafe { core::slice::from_raw_parts(self.bytes.as_ptr() as *const u8, self.len) }
    }

    #[inline]
    fn as_cstr(&self) -> Option<&CStr> {
        CStr::from_bytes_with_nul(self.as_bytes()).ok()
    }
}

/// 拼接 `dir/name`，写入 `out` 并追加 NUL。
fn join_path(out: &mut ByteBuf, dir: &[u8], name: &[u8]) -> bool {
    out.clear();
    if !out.push_bytes(dir) {
        return false;
    }
    if dir.last() != Some(&b'/') && !out.push(b'/') {
        return false;
    }
    out.push_bytes(name) && out.push_nul()
}

/// 尝试加载一个候选库；成功解析则返回，否则关闭句柄。
unsafe fn try_candidate<T: Sized + Copy>(
    path: &CStr,
    name: &CStr,
    open: DlopenFn,
    close: DlcloseFn,
) -> Option<T> {
    // SAFETY: 函数指针来自 libc/libSystem；路径为有效 NUL 结尾字符串。
    let handle = unsafe { open(path.as_ptr(), RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: 只在新加载的已加载模块集合中查找，不递归触发 auto-open。
    if let Some(symbol) = unsafe { super::resolve_now::<T>(name) } {
        // 成功：保留库加载，返回地址。
        return Some(symbol);
    }
    // SAFETY: `handle` 来自上面的成功 `dlopen`。
    unsafe {
        let _ = close(handle);
    }
    None
}

/// 扫描一个目录中的所有候选 `.so` / `.dylib` 文件。
unsafe fn scan_dir<T: Sized + Copy>(
    dir: &CStr,
    name: &CStr,
    open: DlopenFn,
    close: DlcloseFn,
    remaining: &mut usize,
) -> Option<T> {
    let mut iter = DirIter::open(dir)?;
    let mut path = ByteBuf::new();
    while let Some(entry) = iter.next() {
        if *remaining == 0 {
            return None;
        }
        if !is_candidate(entry) || is_loaded(entry) {
            continue;
        }
        if !join_path(&mut path, dir.to_bytes(), entry) {
            continue;
        }
        let Some(path) = path.as_cstr() else {
            continue;
        };
        *remaining -= 1;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        if !file_has_symbol(path, name.to_bytes()) {
            continue;
        }
        // SAFETY: `path`/`name` 均有效；`open` 来自 libc/libSystem。
        if let Some(value) = unsafe { try_candidate(path, name, open, close) } {
            return Some(value);
        }
    }
    None
}

/// 自动打开并解析符号。
///
/// # Safety
///
/// `T` 必须与符号真实 ABI 一致；启用后会执行候选库构造器。
pub(super) unsafe fn resolve<T: Sized + Copy>(name: &CStr) -> Option<T> {
    let want = name.to_bytes();
    if want.is_empty() || want.len() > MAX_NAME_LEN || !is_ptr_sized::<T>() {
        return None;
    }
    // 先查已加载模块；这与 resolve_now 完全一致。
    // SAFETY: 调用方保证 T 的 ABI。
    if let Some(value) = unsafe { super::resolve_now::<T>(name) } {
        return Some(value);
    }

    let open = open_fn()?;
    let close = close_fn()?;
    let mut remaining = MAX_CANDIDATES;

    for &dir in SYSTEM_DIRS {
        // SAFETY: 系统目录扫描只读取目录项并尝试 dlopen。
        if let Some(value) = unsafe { scan_dir::<T>(dir, name, open, close, &mut remaining) } {
            return Some(value);
        }
    }
    None
}

/// Linux / Android 的 `getdents64` 目录迭代器。
#[cfg(any(target_os = "linux", target_os = "android"))]
struct DirIter {
    fd: RawFd,
    buf: [MaybeUninit<u8>; 4096],
    pos: usize,
    len: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DirIter {
    fn open(dir: &CStr) -> Option<Self> {
        use crate::os::unix::{abi::AT_FDCWD, fs::openat};
        use crate::syscall::flags;
        let fd = openat(
            AT_FDCWD,
            dir,
            flags::O_RDONLY | flags::O_CLOEXEC | flags::O_DIRECTORY,
            0,
        )
        .ok()?;
        Some(Self {
            fd,
            buf: [MaybeUninit::uninit(); 4096],
            pos: 0,
            len: 0,
        })
    }

    fn fill(&mut self) -> bool {
        use crate::syscall::{constants, syscall3};
        // SAFETY: `GETDENTS64` 为有效调用号；缓冲区长度如实传递。
        let ret = unsafe {
            syscall3(
                constants::GETDENTS64,
                self.fd as usize,
                self.buf.as_mut_ptr() as usize,
                self.buf.len(),
            )
        };
        if ret <= 0 {
            return false;
        }
        self.len = ret as usize;
        self.pos = 0;
        true
    }

    fn next(&mut self) -> Option<&[u8]> {
        loop {
            if self.pos + 19 > self.len && !self.fill() {
                return None;
            }
            let base = self.buf.as_ptr() as *const u8;
            let pos = self.pos;
            // SAFETY: `pos + 19 <= len`，字段位于本次读取结果内。
            let reclen = unsafe {
                crate::resolve::utils::read_unaligned::<u16>(base.add(pos + 16) as usize)
            } as usize;
            if reclen < 19 || pos + reclen > self.len {
                return None;
            }
            self.pos = pos + reclen;
            // SAFETY: 名称位于 `pos + 19 .. pos + reclen`。
            let name_ptr = unsafe { base.add(pos + 19) };
            let name_max = reclen - 19;
            let mut name_len = 0usize;
            while name_len < name_max {
                // SAFETY: `name_len < name_max`，位于目录项内。
                if unsafe { ptr::read(name_ptr.add(name_len)) } == 0 {
                    break;
                }
                name_len += 1;
            }
            if name_len == 0 {
                continue;
            }
            // SAFETY: `name_len` 已限制在目录项内。
            let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
            if is_dot_or_dotdot(name) {
                continue;
            }
            return Some(name);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for DirIter {
    fn drop(&mut self) {
        let _ = crate::os::unix::fd::close(self.fd);
    }
}

/// macOS 的 `opendir` / `readdir$INODE64` 目录迭代器。
#[cfg(target_os = "macos")]
struct DirIter {
    dirp: *mut c_void,
    readdir: ReaddirFn,
    closedir: ClosedirFn,
    inode64: bool,
}

#[cfg(target_os = "macos")]
type ReaddirFn = unsafe extern "C" fn(*mut c_void) -> *mut u8;
#[cfg(target_os = "macos")]
type ClosedirFn = unsafe extern "C" fn(*mut c_void) -> c_int;

#[cfg(target_os = "macos")]
impl DirIter {
    fn open(dir: &CStr) -> Option<Self> {
        // SAFETY: 获取 libSystem 中的目录函数。
        let opendir = unsafe {
            super::resolve_now::<unsafe extern "C" fn(*const c_char) -> *mut c_void>(c"opendir")
        }?;
        // 优先 INODE64 变体；旧系统回退 `readdir`。
        let (readdir, inode64) = if let Some(function) =
            // SAFETY: 同上。
            unsafe {
                super::resolve_now::<ReaddirFn>(c"readdir$INODE64")
            } {
            (function, true)
        } else {
            // SAFETY: 同上。
            let function = unsafe { super::resolve_now::<ReaddirFn>(c"readdir") }?;
            (function, false)
        };
        // SAFETY: 同上。
        let closedir = unsafe { super::resolve_now::<ClosedirFn>(c"closedir") }?;
        // SAFETY: 路径有效；`opendir` 返回 DIR* 或 NULL。
        let dirp = unsafe { opendir(dir.as_ptr()) };
        if dirp.is_null() {
            return None;
        }
        Some(Self {
            dirp,
            readdir,
            closedir,
            inode64,
        })
    }

    fn next(&mut self) -> Option<&[u8]> {
        loop {
            // SAFETY: `dirp` 来自 `opendir`，`readdir` 返回有效或 NULL。
            let entry = unsafe { (self.readdir)(self.dirp) };
            if entry.is_null() {
                return None;
            }
            let (reclen, namlen_off, name_off) = if self.inode64 {
                (16usize, 18usize, 21usize)
            } else {
                (4usize, 6usize, 8usize)
            };
            // SAFETY: `entry` 指向当前目录项；字段偏移由 ABI 变体决定。
            let name_len = unsafe {
                crate::resolve::utils::read_unaligned::<u16>(entry.wrapping_add(namlen_off) as usize)
            } as usize;
            // SAFETY: 同上，`reclen` 用于边界校验。
            let record_len = unsafe {
                crate::resolve::utils::read_unaligned::<u16>(entry.wrapping_add(reclen) as usize)
            } as usize;
            if name_len > 1024 || record_len < name_off + name_len {
                return None;
            }
            if name_len == 0 {
                continue;
            }
            // SAFETY: `record_len >= name_off + name_len`，名称位于当前目录项内。
            let name = unsafe { core::slice::from_raw_parts(entry.add(name_off), name_len) };
            if is_dot_or_dotdot(name) {
                continue;
            }
            return Some(name);
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for DirIter {
    fn drop(&mut self) {
        // SAFETY: `dirp` 来自 `opendir`。
        unsafe {
            let _ = (self.closedir)(self.dirp);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn skips_runtime_and_loader_candidates() {
        assert!(!is_candidate(b"ld-musl-x86_64.so.1"));
        assert!(!is_candidate(b"ld-linux-x86-64.so.2"));
        assert!(!is_candidate(b"libc.so.6"));
        assert!(!is_candidate(b"foo.socket"));
        assert!(is_candidate(b"libfoo.so"));
        assert!(is_candidate(b"libm.so.6"));
        assert!(is_candidate(b"libz.so.1"));
    }
}
