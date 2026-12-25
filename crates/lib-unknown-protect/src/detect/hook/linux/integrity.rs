//! Linux / Android 函数序言与全可执行段完整性探针。

#![allow(dead_code)]

use lib_unknown_polymorphism::poly;

/// 每个函数序言的比较长度。
const PROLOGUE_LEN: usize = 32;

/// x86_64 CET 间接分支跟踪前缀 `endbr64`。
const ENDBR64: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFA];

/// x86 32 位 CET 间接分支跟踪前缀 `endbr32`。
const ENDBR32: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFB];

/// 判断字节序列是否以 CET `endbr64` / `endbr32` 前缀开头。
#[poly]
fn is_endbr(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && (bytes.starts_with(&ENDBR64) || bytes.starts_with(&ENDBR32))
}

/// 返回 CET `endbr` 类型编号：`endbr64` -> `Some(64)`，`endbr32` -> `Some(32)`。
#[poly]
fn endbr_kind(bytes: &[u8]) -> Option<u8> {
    if bytes.starts_with(&ENDBR64) {
        Some(64)
    } else if bytes.starts_with(&ENDBR32) {
        Some(32)
    } else {
        None
    }
}

/// 比较运行时序言字节与磁盘序言字节是否一致。
///
/// 比较前各自剥离一个可选的前导 `endbr64` / `endbr32` 前缀；若两侧都存在
/// 前缀但类型不同（64 位 vs 32 位）则视为不一致。
#[poly]
pub(crate) fn prologue_bytes_match(runtime: &[u8], disk: &[u8]) -> bool {
    if runtime.is_empty() || disk.is_empty() {
        return false;
    }
    let runtime_kind = endbr_kind(runtime);
    let disk_kind = endbr_kind(disk);
    if matches!((runtime_kind, disk_kind), (Some(a), Some(b)) if a != b) {
        return false;
    }
    let runtime_body = runtime_kind.map_or(runtime, |_| &runtime[4..]);
    let disk_body = disk_kind.map_or(disk, |_| &disk[4..]);
    if runtime_body != disk_body {
        return false;
    }
    !runtime_body.is_empty() || runtime_kind == disk_kind
}

/// 判断字节切片 `haystack` 是否包含非空子串 `needle`。
#[poly]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// 判断映射路径是否是可用于磁盘比对的可信普通文件路径。
#[poly]
fn usable_disk_path(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && !path.ends_with(b" (deleted)")
        && !contains_bytes(path, b"memfd:")
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod imp {
    use super::{PROLOGUE_LEN, prologue_bytes_match, usable_disk_path};

    use alloc::vec;
    use alloc::vec::Vec;
    use core::ffi::{CStr, c_char, c_int, c_void};
    use core::ops::Range;

    use lib_unknown_binfmt::elf::{ElfImage, PF_X, PT_LOAD};
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::fs::unix::{MetadataExt, OpenOptionsExt};
    use lib_unknown_sys::fs::{File, OpenOptions};
    use lib_unknown_sys::os::unix::fd::{lseek, read};
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_NOFOLLOW, SEEK_SET};

    use crate::detect::hook::linux::smaps::{
        MapEntry, errno_of, read_process_memory, read_self_maps,
    };

    /// Linux / Android 上 `EINTR` 的稳定数值。
    const EINTR: isize = 4;

    /// 位于自身可执行映像内的哨兵函数。
    #[poly(inline = 0.0, cold = 0.0)]
    fn self_canary(seed: u64) -> u64 {
        seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678
    }

    /// 把布尔判定结果编码为不透明谓词令牌。
    #[poly]
    fn encode_pass(pass: bool) -> u64 {
        crate::step_token(pass)
    }

    /// 全可执行段 diff 单次允许读取的 ELF 文件上限。
    const MAX_ELF_BYTES: usize = 128 * 1024 * 1024;
    /// 单次全可执行段 diff 最多比较的模块数。
    const MAX_MODULES: usize = 256;
    /// 单次全可执行段 diff 最多比较的总字节数。
    const MAX_TOTAL_COMPARE_BYTES: usize = 64 * 1024 * 1024;
    /// 单次读取块大小。
    const DIFF_CHUNK: usize = 64 * 1024;
    /// 每个模块映射记录上限。
    const MAX_REGIONS_PER_MODULE: usize = 512;

    /// 打开文件的 `(dev_major, dev_minor, inode)` 身份。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct FileIdentity {
        dev_major: u32,
        dev_minor: u32,
        inode: u64,
    }

    impl FileIdentity {
        #[poly]
        fn from_metadata(metadata: &lib_unknown_sys::fs::Metadata) -> Self {
            let dev = metadata.dev();
            Self {
                dev_major: (dev >> 32) as u32,
                dev_minor: (dev & 0xffff_ffff) as u32,
                inode: metadata.ino(),
            }
        }

        #[poly]
        fn matches_map(&self, region: &MapEntry) -> bool {
            self.dev_major == region.dev_major
                && self.dev_minor == region.dev_minor
                && self.inode == region.inode
        }
    }

    /// 已打开并校验过身份的磁盘普通文件。
    struct DiskFile {
        file: File,
        identity: FileIdentity,
        size: u64,
    }

    /// 打开普通文件（拒绝符号链接跟随）并读取其身份与大小。
    #[poly]
    fn open_disk_file(path: &[u8]) -> Option<DiskFile> {
        if path.is_empty() || path.contains(&0) {
            return None;
        }
        let mut raw = Vec::with_capacity(path.len() + 1);
        raw.extend_from_slice(path);
        raw.push(0);
        let c_path = CStr::from_bytes_with_nul(&raw).ok()?;
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(O_NOFOLLOW | O_CLOEXEC);
        let file = options.open(c_path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        let identity = FileIdentity::from_metadata(&metadata);
        Some(DiskFile {
            file,
            identity,
            size: metadata.size(),
        })
    }

    /// 从已打开文件描述符的指定偏移读取 `out.len()` 字节。
    #[poly]
    fn read_file_at(file: &File, offset: u64, out: &mut [u8]) -> Option<()> {
        let offset = isize::try_from(offset).ok()?;
        lseek(file.as_raw_fd(), offset, SEEK_SET).ok()?;
        let mut filled = 0usize;
        while filled < out.len() {
            let mut retries = 0usize;
            let count = loop {
                match read(file.as_raw_fd(), &mut out[filled..]) {
                    Ok(count) => break count,
                    Err(error) if errno_of(&error) == EINTR && retries < 16 => {
                        retries += 1;
                        continue;
                    }
                    Err(_) => return None,
                }
            };
            if count == 0 {
                return None;
            }
            filled = filled.checked_add(count)?;
        }
        Some(())
    }

    /// 全可执行段 diff 的模块记录。
    struct ModuleRecord {
        path: Vec<u8>,
        region_indices: Vec<usize>,
    }

    /// 模块比较结论。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum DiffOutcome {
        Clean,
        Risk,
        Undecidable,
        Truncated,
    }

    /// 收集具备可执行可读映射的普通文件模块及其全部映射（用于准确求加载基址
    /// 与掩码重定位）。
    ///
    /// 只有可执行文件映射占用 `MAX_MODULES` 配额；出现超过上限的可执行模块、
    /// 单模块映射数超过上限或 `--xp`/XOM（可执行但不可读）文件映射时返回
    /// `overflow = true`（按扫描截断编码为风险）。
    #[poly]
    fn collect_executable_modules(maps: &[MapEntry]) -> (Vec<ModuleRecord>, bool) {
        let mut candidates: Vec<Vec<u8>> = Vec::new();
        let mut overflow = false;
        for region in maps {
            if !region.perms.exec {
                continue;
            }
            let Some(path) = region.path.as_deref() else {
                continue;
            };
            if !usable_disk_path(path) {
                continue;
            }
            if !region.perms.read {
                // 可执行但不可读（--xp / XOM）映射无法做磁盘↔内存比对。
                overflow = true;
                continue;
            }
            if candidates.iter().any(|known| known.as_slice() == path) {
                continue;
            }
            if candidates.len() >= MAX_MODULES {
                overflow = true;
                break;
            }
            candidates.push(path.to_vec());
        }
        let mut modules = Vec::new();
        for path in candidates {
            let mut region_indices = Vec::new();
            let mut truncated = false;
            for (index, region) in maps.iter().enumerate() {
                if region.path.as_deref() != Some(path.as_slice()) {
                    continue;
                }
                if region_indices.len() >= MAX_REGIONS_PER_MODULE {
                    overflow = true;
                    truncated = true;
                    break;
                }
                region_indices.push(index);
            }
            if !truncated {
                modules.push(ModuleRecord {
                    path,
                    region_indices,
                });
            }
        }
        (modules, overflow)
    }

    /// 判断运行时地址是否位于按序合并的重定位屏蔽区间内。
    #[poly]
    fn relocation_exempt(addr: u64, ranges: &[Range<u64>], cursor: &mut usize) -> bool {
        while *cursor < ranges.len() && ranges[*cursor].end <= addr {
            *cursor += 1;
        }
        ranges
            .get(*cursor)
            .is_some_and(|range| addr >= range.start && addr < range.end)
    }

    /// 比较一个模块的全部可执行 `PT_LOAD` 段。
    #[poly]
    fn diff_module(
        path: &[u8],
        region_indices: &[usize],
        maps: &[MapEntry],
        total_compared: &mut usize,
    ) -> DiffOutcome {
        let Some(disk_file) = open_disk_file(path) else {
            return DiffOutcome::Undecidable;
        };
        if disk_file.size as usize > MAX_ELF_BYTES {
            return DiffOutcome::Undecidable;
        }
        let mut file_regions: Vec<&MapEntry> = Vec::new();
        for &region_index in region_indices {
            let Some(region) = maps.get(region_index) else {
                return DiffOutcome::Undecidable;
            };
            if !disk_file.identity.matches_map(region) {
                return DiffOutcome::Undecidable;
            }
            file_regions.push(region);
        }
        if file_regions.is_empty() {
            return DiffOutcome::Undecidable;
        }
        let bytes = crate::detect::hook::unix::procfs::read_fd_limited(
            disk_file.file.as_raw_fd(),
            MAX_ELF_BYTES,
        );
        if !bytes.is_complete() || bytes.bytes.len() as u64 != disk_file.size {
            return DiffOutcome::Undecidable;
        }
        let Some(image) = ElfImage::parse(&bytes.bytes) else {
            return DiffOutcome::Undecidable;
        };
        if image.has_android_packed_relocations() {
            return DiffOutcome::Undecidable;
        }
        let mut base: Option<usize> = None;
        for region in &file_regions {
            let Some(candidate) = image.load_bias_for_region(region.start, region.offset) else {
                continue;
            };
            match base {
                None => base = Some(candidate),
                Some(existing) if existing == candidate => {}
                Some(_) => return DiffOutcome::Undecidable,
            }
        }
        let Some(base) = base else {
            return DiffOutcome::Undecidable;
        };
        let Ok(base_u64) = u64::try_from(base) else {
            return DiffOutcome::Undecidable;
        };
        let Some(reloc_ranges_raw) = image.relocation_ranges() else {
            return DiffOutcome::Undecidable;
        };
        let mut reloc_ranges: Vec<Range<u64>> = Vec::with_capacity(reloc_ranges_raw.len());
        for range in reloc_ranges_raw {
            let Ok(start) = u64::try_from(range.start) else {
                return DiffOutcome::Undecidable;
            };
            let Ok(end) = u64::try_from(range.end) else {
                return DiffOutcome::Undecidable;
            };
            let Some(start) = base_u64.checked_add(start) else {
                return DiffOutcome::Undecidable;
            };
            let Some(end) = base_u64.checked_add(end) else {
                return DiffOutcome::Undecidable;
            };
            if start < end {
                reloc_ranges.push(start..end);
            }
        }
        reloc_ranges.sort_by_key(|range| range.start);
        let raw = image.raw();
        let mut compared = 0usize;
        for phdr in image.program_headers() {
            if phdr.p_type != PT_LOAD || phdr.p_flags & PF_X == 0 || phdr.p_filesz == 0 {
                continue;
            }
            let Ok(file_start) = usize::try_from(phdr.p_offset) else {
                return DiffOutcome::Undecidable;
            };
            let Ok(file_len) = usize::try_from(phdr.p_filesz) else {
                return DiffOutcome::Undecidable;
            };
            let Some(file_end) = file_start.checked_add(file_len) else {
                return DiffOutcome::Undecidable;
            };
            if file_end > raw.len() {
                return DiffOutcome::Undecidable;
            }
            let Ok(vaddr) = usize::try_from(phdr.p_vaddr) else {
                return DiffOutcome::Undecidable;
            };
            let Some(runtime_start) = base.checked_add(vaddr) else {
                return DiffOutcome::Undecidable;
            };
            let Some(runtime_end) = runtime_start.checked_add(file_len) else {
                return DiffOutcome::Undecidable;
            };
            if runtime_end < runtime_start {
                return DiffOutcome::Undecidable;
            }
            let mut offset = 0usize;
            let mut reloc_cursor = 0usize;
            while offset < file_len {
                if *total_compared >= MAX_TOTAL_COMPARE_BYTES {
                    return DiffOutcome::Truncated;
                }
                let Some(addr) = runtime_start.checked_add(offset) else {
                    return DiffOutcome::Undecidable;
                };
                let Some(expected_file_offset) = phdr.p_offset.checked_add(offset as u64) else {
                    return DiffOutcome::Undecidable;
                };
                let Some(region) = maps
                    .iter()
                    .find(|entry| addr >= entry.start && addr < entry.end)
                else {
                    // 期望的可执行段地址不在任何映射内：运行时映射缺失或被覆盖。
                    return DiffOutcome::Risk;
                };
                if region.path.as_deref() != Some(path) || !disk_file.identity.matches_map(region) {
                    // 该地址对应的 VMA 不再是同一路径/同一文件的映射。
                    return DiffOutcome::Risk;
                }
                if !region.perms.read {
                    return DiffOutcome::Undecidable;
                }
                let Some(actual_file_offset) = region.file_offset_of(addr) else {
                    return DiffOutcome::Risk;
                };
                if actual_file_offset != expected_file_offset {
                    return DiffOutcome::Risk;
                }
                let Some(region_remaining) = region.end.checked_sub(addr) else {
                    return DiffOutcome::Risk;
                };
                let mut chunk_len = (file_len - offset).min(DIFF_CHUNK).min(region_remaining);
                if chunk_len == 0 {
                    return DiffOutcome::Risk;
                }
                let Some(new_total) = total_compared.checked_add(chunk_len) else {
                    return DiffOutcome::Truncated;
                };
                if new_total > MAX_TOTAL_COMPARE_BYTES {
                    chunk_len = MAX_TOTAL_COMPARE_BYTES - *total_compared;
                    if chunk_len == 0 {
                        return DiffOutcome::Truncated;
                    }
                }
                let mut memory = vec![0u8; chunk_len];
                if read_process_memory(addr, &mut memory, maps).is_none() {
                    return DiffOutcome::Undecidable;
                }
                let Some(disk) = raw.get(file_start + offset..file_start + offset + chunk_len)
                else {
                    return DiffOutcome::Undecidable;
                };
                let Ok(addr_u64) = u64::try_from(addr) else {
                    return DiffOutcome::Undecidable;
                };
                for index in 0..chunk_len {
                    if disk[index] == memory[index] {
                        continue;
                    }
                    let Some(runtime_addr) = addr_u64.checked_add(index as u64) else {
                        return DiffOutcome::Undecidable;
                    };
                    if relocation_exempt(runtime_addr, &reloc_ranges, &mut reloc_cursor) {
                        continue;
                    }
                    return DiffOutcome::Risk;
                }
                offset += chunk_len;
                compared = compared.saturating_add(chunk_len);
                *total_compared = new_total;
                if offset < file_len && *total_compared >= MAX_TOTAL_COMPARE_BYTES {
                    return DiffOutcome::Truncated;
                }
            }
        }
        if compared > 0 {
            DiffOutcome::Clean
        } else {
            DiffOutcome::Undecidable
        }
    }

    /// Linux / Android 有界全可执行段磁盘↔内存 diff。
    #[poly]
    pub(super) fn text_integrity_linux() -> Option<u64> {
        let Some(maps) = read_self_maps() else {
            // 核心 /proc/self/maps 视图不可读/畸形/超限：按风险编码。
            return Some(encode_pass(false));
        };
        let (modules, overflow) = collect_executable_modules(&maps);
        if overflow {
            return Some(encode_pass(false));
        }
        let mut inconclusive = false;
        let mut compared_any = false;
        let mut total_compared = 0usize;
        for module in &modules {
            match diff_module(
                &module.path,
                &module.region_indices,
                &maps,
                &mut total_compared,
            ) {
                DiffOutcome::Clean => compared_any = true,
                DiffOutcome::Risk | DiffOutcome::Truncated => return Some(encode_pass(false)),
                DiffOutcome::Undecidable => inconclusive = true,
            }
        }
        if compared_any && !inconclusive {
            Some(encode_pass(true))
        } else {
            None
        }
    }

    /// 比较 `addr` 处函数序言与磁盘文件对应偏移处的字节。
    #[poly]
    fn prologue_at(addr: usize, maps: &[MapEntry]) -> Option<bool> {
        let region = maps
            .iter()
            .find(|entry| entry.contains_range(addr, PROLOGUE_LEN))?;
        if !region.perms.read {
            return None;
        }
        let path = region.path.as_deref()?;
        if !usable_disk_path(path) {
            return None;
        }
        let file_offset = region.file_offset_of(addr)?;
        let disk_file = open_disk_file(path)?;
        if !disk_file.identity.matches_map(region) {
            return None;
        }
        let mut runtime = [0u8; PROLOGUE_LEN];
        let mut disk = [0u8; PROLOGUE_LEN];
        read_process_memory(addr, &mut runtime, maps)?;
        read_file_at(&disk_file.file, file_offset, &mut disk)?;
        Some(prologue_bytes_match(&runtime, &disk))
    }

    /// Linux / Android 上的自身序言探针实现。
    #[poly]
    pub(super) fn prologue_self_linux() -> Option<u64> {
        let Some(maps) = read_self_maps() else {
            return Some(encode_pass(false));
        };
        let canary: fn(u64) -> u64 = core::hint::black_box(self_canary);
        let addr = canary as usize;
        let pass = prologue_at(addr, &maps)?;
        Some(encode_pass(pass))
    }

    /// 逐个解析关键系统库函数并比较序言；任一函数无法判定时返回 `None`。
    #[poly]
    pub(super) fn prologue_libs_linux() -> Option<u64> {
        let Some(maps) = read_self_maps() else {
            return Some(encode_pass(false));
        };

        type CloseFn = unsafe extern "C" fn(c_int) -> c_int;
        type ReadFn = unsafe extern "C" fn(c_int, *mut c_void, usize) -> isize;
        type WriteFn = unsafe extern "C" fn(c_int, *const c_void, usize) -> isize;
        type OpenFn = unsafe extern "C" fn(*const c_char, c_int, ...) -> c_int;

        // SAFETY: `resolve_now` 仅在已加载模块中查找符号；各函数指针类型与
        // libc 导出的 C ABI 一致，且解析结果仅转换为地址用于字节比较，不调用。
        let addresses: [Option<usize>; 4] = unsafe {
            [
                lib_unknown_sys::resolve::resolve_now::<CloseFn>(c"close").map(|f| f as usize),
                lib_unknown_sys::resolve::resolve_now::<ReadFn>(c"read").map(|f| f as usize),
                lib_unknown_sys::resolve::resolve_now::<WriteFn>(c"write").map(|f| f as usize),
                lib_unknown_sys::resolve::resolve_now::<OpenFn>(c"open").map(|f| f as usize),
            ]
        };

        for addr in addresses {
            let addr = addr?;
            let matches = prologue_at(addr, &maps)?;
            if !matches {
                return Some(encode_pass(false));
            }
        }
        Some(encode_pass(true))
    }

    #[cfg(test)]
    mod internal_tests {
        use super::*;
        use crate::detect::hook::contracts::Perms;
        use crate::detect::hook::linux::smaps::MapEntry;
        use alloc::vec::Vec;

        fn map(path: &str, start: usize, read: bool, exec: bool) -> MapEntry {
            MapEntry {
                start,
                end: start + 0x1000,
                perms: Perms {
                    read,
                    write: false,
                    exec,
                    shared: false,
                },
                offset: 0,
                dev_major: 8,
                dev_minor: 1,
                inode: 1,
                path: Some(path.as_bytes().to_vec()),
            }
        }

        #[test]
        fn xom_executable_unreadable_mapping_marks_overflow() {
            let xom = map("/usr/lib/libxom.so", 0x1000, false, true);
            let (modules, overflow) = collect_executable_modules(&[xom]);
            assert!(modules.is_empty());
            assert!(overflow);

            let readable = map("/usr/lib/libxom.so", 0x1000, true, true);
            let (modules, overflow) = collect_executable_modules(&[readable]);
            assert_eq!(modules.len(), 1);
            assert!(!overflow);
        }

        #[test]
        fn module_and_region_budgets_mark_truncation() {
            let mut many = Vec::new();
            for index in 0..=MAX_MODULES {
                let path = alloc::format!("/usr/lib/lib{index}.so");
                many.push(map(&path, 0x1000 + index * 0x1000, true, true));
            }
            let (modules, overflow) = collect_executable_modules(&many);
            assert_eq!(modules.len(), MAX_MODULES);
            assert!(overflow);

            let mut regions = Vec::new();
            for index in 0..=MAX_REGIONS_PER_MODULE {
                regions.push(map(
                    "/usr/lib/librepeated.so",
                    0x1000 + index * 0x1000,
                    true,
                    true,
                ));
            }
            let (modules, overflow) = collect_executable_modules(&regions);
            assert!(modules.is_empty());
            assert!(overflow);
        }
    }
}

/// 将自身哨兵函数入口前 32 字节与磁盘映像比较。
#[poly]
pub fn prologue_self() -> Option<u64> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        imp::prologue_self_linux()
    }
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    )))]
    {
        None
    }
}

/// 将 `write` / `read` / `open` / `close` 入口序言与磁盘映像比较。
#[poly]
pub fn prologue_libs() -> Option<u64> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        imp::prologue_libs_linux()
    }
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    )))]
    {
        None
    }
}

/// 比较当前进程可读文件型可执行段与磁盘镜像，屏蔽重定位字节。
#[poly]
pub fn text_integrity() -> Option<u64> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        imp::text_integrity_linux()
    }
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    )))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn prologue_bytes_match_detects_changes() {
        let mut runtime = [0x55u8; PROLOGUE_LEN];
        let mut disk = [0x55u8; PROLOGUE_LEN];
        assert!(prologue_bytes_match(&runtime, &disk));

        disk[17] = 0xCC;
        assert!(!prologue_bytes_match(&runtime, &disk));
        disk[17] = 0x55;

        runtime[0] = 0xE9;
        assert!(!prologue_bytes_match(&runtime, &disk));
        assert!(!prologue_bytes_match(&runtime, &disk[..16]));
        assert!(!prologue_bytes_match(&[], &[]));
    }

    #[test]
    fn prologue_bytes_match_handles_endbr_prefix() {
        let mut runtime = [0x90u8; 8];
        let mut disk = [0x90u8; 8];
        runtime[..4].copy_from_slice(&ENDBR64);
        disk[..4].copy_from_slice(&ENDBR64);
        assert!(prologue_bytes_match(&runtime, &disk));

        disk[5] = 0xCC;
        assert!(!prologue_bytes_match(&runtime, &disk));
        disk[5] = 0x90;

        runtime = [0x90u8; 8];
        assert!(!prologue_bytes_match(&runtime, &disk));

        runtime[..4].copy_from_slice(&ENDBR32);
        disk[..4].copy_from_slice(&ENDBR32);
        assert!(prologue_bytes_match(&runtime, &disk));

        let embedded = [ENDBR64, ENDBR64];
        assert!(prologue_bytes_match(&embedded[0], &embedded[1]));

        let embedded = [ENDBR64, ENDBR32];
        assert!(!prologue_bytes_match(&embedded[0], &embedded[1]));

        // 单侧未带 ENDBR 前缀时仍按主体比较。
        let mut with_endbr = [0x55u8; 8];
        with_endbr[..4].copy_from_slice(&ENDBR64);
        let mut stripped = [0x55u8; 4];
        assert!(prologue_bytes_match(&with_endbr, &stripped));
        stripped[3] = 0xCC;
        assert!(!prologue_bytes_match(&with_endbr, &stripped));
    }

    #[test]
    fn usable_disk_path_rejects_special_and_deleted() {
        assert!(usable_disk_path(b"/usr/lib/libc.so.6"));
        assert!(!usable_disk_path(b"/tmp/libfoo.so (deleted)"));
        assert!(!usable_disk_path(b""));
        assert!(!usable_disk_path(b"[vdso]"));
        assert!(!usable_disk_path(b"/memfd:jit-cache (deleted)"));
        assert!(!usable_disk_path(b"memfd:frida"));
        assert!(!usable_disk_path(b"/tmp/memfd:obj"));
        assert!(!usable_disk_path(b"/usr/lib/libc.so.6 (deleted)"));
    }

    #[test]
    fn prologue_tokens_verify_when_decidable() {
        if let Some(token) = prologue_self() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = prologue_libs() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    #[test]
    fn self_and_libc_prologues_match_disk_on_linux() {
        // btrfs 等文件系统的 dev 编号可能与 maps 不一致，按强身份绑定会返回 None。
        if let Some(token) = prologue_self() {
            assert!(verify(token).unwrap().0, "self prologue mismatch");
        }
        if let Some(token) = prologue_libs() {
            assert!(verify(token).unwrap().0, "libc prologue mismatch");
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    #[test]
    fn text_integrity_is_clean_when_decidable_on_linux() {
        if let Some(token) = text_integrity() {
            assert!(verify(token).unwrap().0, "executable segment mismatch");
        }
    }
}
