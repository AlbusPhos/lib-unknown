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

/// 比较运行时序言字节与磁盘序言字节是否一致。
#[poly]
pub(crate) fn prologue_bytes_match(runtime: &[u8], disk: &[u8]) -> bool {
    if runtime.is_empty() || runtime.len() != disk.len() {
        return false;
    }
    if runtime.len() >= 4 && runtime[..4] == disk[..4] && is_endbr(&runtime[..4]) {
        return runtime[4..] == disk[4..];
    }
    runtime == disk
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
    use core::ffi::CStr;
    use core::ops::Range;

    use lib_unknown_binfmt::elf::{ElfImage, PF_X, PT_LOAD};
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::os::unix::fd::{close, lseek, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_RDONLY, SEEK_SET};

    use crate::detect::hook::linux::smaps::{
        MapEntry, errno_of, find_readable_region, read_process_memory, read_self_maps,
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

    /// 从 `path` 指向的普通文件读取 `offset` 处的 `out.len()` 字节。
    #[poly]
    fn read_disk_bytes(path: &[u8], offset: u64, out: &mut [u8]) -> Option<()> {
        let mut c_path = Vec::with_capacity(path.len() + 1);
        c_path.extend_from_slice(path);
        c_path.push(0);
        let c_path = CStr::from_bytes_with_nul(&c_path).ok()?;
        let offset = isize::try_from(offset).ok()?;
        let fd = open(c_path, O_RDONLY | O_CLOEXEC, 0).ok()?;

        if lseek(fd, offset, SEEK_SET).is_err() {
            let _ = close(fd);
            return None;
        }
        let mut filled = 0usize;
        while filled < out.len() {
            match read(fd, &mut out[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) if errno_of(&error) == EINTR => continue,
                Err(_) => break,
            }
        }
        let _ = close(fd);
        if filled == out.len() { Some(()) } else { None }
    }

    /// 全可执行段 diff 单次允许解析的 ELF 文件上限。
    const MAX_ELF_BYTES: usize = 128 * 1024 * 1024;
    /// 单次全可执行段 diff 最多比较的模块数。
    const MAX_MODULES: usize = 256;
    /// 单次全可执行段 diff 最多比较的总字节数。
    const MAX_TOTAL_COMPARE_BYTES: usize = 64 * 1024 * 1024;
    /// 单次读取块大小。
    const DIFF_CHUNK: usize = 64 * 1024;
    /// 每个模块映射记录上限。
    const MAX_REGIONS_PER_MODULE: usize = 512;

    /// 全可执行段 diff 的模块记录。
    struct ModuleRecord {
        path: Vec<u8>,
        region_indices: Vec<usize>,
    }

    /// 收集具备可执行可读映射的普通文件模块及其全部映射（用于准确求加载基址
    /// 与掩码重定位）。
    #[poly]
    fn collect_executable_modules(maps: &[MapEntry]) -> (Vec<ModuleRecord>, bool) {
        let mut all: Vec<ModuleRecord> = Vec::new();
        let mut executable: Vec<bool> = Vec::new();
        let mut overflow = false;
        for (index, region) in maps.iter().enumerate() {
            let Some(path) = region.path.as_deref() else {
                continue;
            };
            if !usable_disk_path(path) {
                continue;
            }
            let is_exec_read = region.perms.exec && region.perms.read;
            if let Some(pos) = all.iter().position(|m| m.path == path) {
                if all[pos].region_indices.len() >= MAX_REGIONS_PER_MODULE {
                    if is_exec_read {
                        overflow = true;
                    }
                    continue;
                }
                all[pos].region_indices.push(index);
                if is_exec_read {
                    executable[pos] = true;
                }
            } else {
                if all.len() >= MAX_MODULES {
                    if is_exec_read {
                        overflow = true;
                    }
                    break;
                }
                all.push(ModuleRecord {
                    path: path.to_vec(),
                    region_indices: vec![index],
                });
                executable.push(is_exec_read);
            }
        }
        let mut modules = Vec::new();
        for (module, is_exec) in all.into_iter().zip(executable) {
            if is_exec {
                modules.push(module);
            }
        }
        (modules, overflow)
    }

    /// 判断运行时地址是否位于按序合并的重定位屏蔽区间内。
    #[poly]
    fn relocation_exempt(addr: u64, ranges: &[Range<u64>]) -> bool {
        ranges
            .iter()
            .any(|range| addr >= range.start && addr < range.end)
    }

    /// 比较一个模块的全部可执行 `PT_LOAD` 段，返回 `Some(true)` 表示一致、
    /// `Some(false)` 表示存在未豁免差异、`None` 表示该模块无法完整判定。
    #[poly]
    fn diff_module(
        path: &[u8],
        region_indices: &[usize],
        maps: &[MapEntry],
        total_compared: &mut usize,
    ) -> Option<bool> {
        let path_str = core::str::from_utf8(path).ok()?;
        let bytes =
            crate::detect::hook::unix::procfs::read_regular_file_limited(path_str, MAX_ELF_BYTES)?;
        let image = ElfImage::parse(&bytes)?;
        let mut base: Option<usize> = None;
        for &region_index in region_indices {
            let region = maps.get(region_index)?;
            let Some(candidate) = image.load_bias_for_region(region.start, region.offset) else {
                continue;
            };
            match base {
                None => base = Some(candidate),
                Some(existing) if existing == candidate => {}
                Some(_) => return None,
            }
        }
        let base = base?;
        let base_u64 = u64::try_from(base).ok()?;
        let reloc_ranges = image
            .relocation_ranges()?
            .into_iter()
            .filter_map(|range| {
                let start = base_u64.checked_add(u64::try_from(range.start).ok()?)?;
                let end = base_u64.checked_add(u64::try_from(range.end).ok()?)?;
                (start < end).then_some(start..end)
            })
            .collect::<Vec<_>>();
        let raw = image.raw();
        let mut compared = 0usize;
        for phdr in image.program_headers() {
            if phdr.p_type != PT_LOAD || phdr.p_flags & PF_X == 0 || phdr.p_filesz == 0 {
                continue;
            }
            let file_start = usize::try_from(phdr.p_offset).ok()?;
            let file_len = usize::try_from(phdr.p_filesz).ok()?;
            let file_end = file_start.checked_add(file_len)?;
            if file_end > raw.len() {
                return None;
            }
            let runtime_start = base.checked_add(usize::try_from(phdr.p_vaddr).ok()?)?;
            let runtime_end = runtime_start.checked_add(file_len)?;
            if runtime_end < runtime_start {
                return None;
            }
            let mut offset = 0usize;
            while offset < file_len {
                if *total_compared >= MAX_TOTAL_COMPARE_BYTES {
                    return None;
                }
                let addr = runtime_start.checked_add(offset)?;
                let mut chunk_len = (file_len - offset).min(DIFF_CHUNK);
                let region = find_readable_region(maps, addr, 1)?;
                let region_remaining = region.end.checked_sub(addr)?;
                chunk_len = chunk_len.min(region_remaining);
                if chunk_len == 0 {
                    return None;
                }
                let mut memory = alloc::vec![0u8; chunk_len];
                read_process_memory(addr, &mut memory, maps)?;
                let disk = raw.get(file_start + offset..file_start + offset + chunk_len)?;
                let addr_u64 = u64::try_from(addr).ok()?;
                for index in 0..chunk_len {
                    let runtime_addr = addr_u64.checked_add(index as u64)?;
                    if disk[index] == memory[index] {
                        continue;
                    }
                    if relocation_exempt(runtime_addr, &reloc_ranges) {
                        continue;
                    }
                    // 运行时地址已用于重定位屏蔽判定，未豁免即按事实返回风险。
                    let _ = runtime_addr;
                    return Some(false);
                }
                offset += chunk_len;
                compared = compared.checked_add(chunk_len)?;
                *total_compared = total_compared.checked_add(chunk_len)?;
            }
        }
        (compared > 0).then_some(true)
    }

    /// Linux / Android 有界全可执行段磁盘↔内存 diff。
    #[poly]
    pub(super) fn text_integrity_linux() -> Option<u64> {
        let maps = read_self_maps()?;
        let (modules, overflow) = collect_executable_modules(&maps);
        let mut inconclusive = overflow;
        let mut compared_any = false;
        let mut total_compared = 0usize;
        for module in &modules {
            match diff_module(
                &module.path,
                &module.region_indices,
                &maps,
                &mut total_compared,
            ) {
                Some(true) => compared_any = true,
                Some(false) => return Some(encode_pass(false)),
                None => inconclusive = true,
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

        let mut runtime = [0u8; PROLOGUE_LEN];
        let mut disk = [0u8; PROLOGUE_LEN];
        read_process_memory(addr, &mut runtime, maps)?;
        read_disk_bytes(path, file_offset, &mut disk)?;
        Some(prologue_bytes_match(&runtime, &disk))
    }

    /// Linux / Android 上的自身序言探针实现。
    #[poly]
    pub(super) fn prologue_self_linux() -> Option<u64> {
        let maps = read_self_maps()?;
        let canary: fn(u64) -> u64 = core::hint::black_box(self_canary);
        let addr = canary as usize;
        let pass = prologue_at(addr, &maps)?;
        Some(encode_pass(pass))
    }

    /// 逐个解析关键系统库函数并比较序言；全部不可判定时返回 `None`。
    #[poly]
    pub(super) fn prologue_libs_linux() -> Option<u64> {
        let maps = read_self_maps()?;
        let names: [&CStr; 4] = [c"write", c"read", c"open", c"close"];
        let mut judged = false;
        let mut pass = true;

        for name in names {
            // SAFETY: 仅把解析出的函数指针转换为地址用于磁盘/内存字节比较，
            // 不调用该函数；`T` 的占位签名不会被解引用或调用。
            let function =
                unsafe { lib_unknown_sys::resolve::resolve::<unsafe extern "C" fn()>(name) };
            let Some(function) = function else {
                continue;
            };
            if let Some(matches) = prologue_at(function as usize, &maps) {
                judged = true;
                if !matches {
                    pass = false;
                    break;
                }
            }
        }

        if !judged {
            return None;
        }
        Some(encode_pass(pass))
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

/// 聚合自身与关键系统库的序言完整性探针。
///
/// 调用 [`prologue_self`] 与 [`prologue_libs`]，任一返回 `Some(token)` 时用
/// `merge_token` 按逻辑与合并；返回 `None` 的子探针不参与判定，两个都不可判定
/// 时返回 `None`。校验令牌为 `true` 表示全部可判定序言一致，`false` 表示差异。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn prologue() -> Option<u64> {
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
        let mut ret = lib_unknown_opaque::opaque_true!();
        let mut judged = false;
        if let Some(token) = prologue_self() {
            crate::merge_token(&mut ret, token);
            judged = true;
        }
        if let Some(token) = prologue_libs() {
            crate::merge_token(&mut ret, token);
            judged = true;
        }
        if judged { Some(ret) } else { None }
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
        let token = prologue_self().expect("self prologue should be decidable");
        assert!(verify(token).unwrap().0, "self prologue mismatch");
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
    fn text_integrity_is_decidable_and_clean_on_linux() {
        let token = text_integrity().expect("text integrity should be decidable");
        assert!(verify(token).unwrap().0, "executable segment mismatch");
    }
}
