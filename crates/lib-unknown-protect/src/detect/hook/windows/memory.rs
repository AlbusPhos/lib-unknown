// SPDX-License-Identifier: MPL-2.0

//! Windows 私有可执行页与可执行节完整性探针。

#![allow(dead_code)]

#[cfg(windows)]
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use lib_unknown_polymorphism::poly;

#[cfg(windows)]
use core::ffi::c_void;
#[cfg(windows)]
use core::mem::size_of;
#[cfg(windows)]
use lib_unknown_hide::hide_bytes;

#[cfg(windows)]
use super::super::contracts::PatchShape;
#[cfg(windows)]
use super::super::pattern;
#[cfg(windows)]
use super::fothk;
#[cfg(windows)]
use super::pe::resolve_win_fn;
#[cfg(windows)]
use super::pe::{self, LoadedModule, current_arch, read_process_memory};
#[cfg(windows)]
use super::tables::data_directory;
#[cfg(windows)]
use super::tables::{DiskImage, read_process_memory_exact};
use super::tables::{ascii_lowercase, module_basename, read_u32_at, read_u64_at};
#[cfg_attr(not(windows), allow(unused_imports))]
use lib_unknown_binfmt::pe::{DataDirectory, PeHeaderScalars, PeHeaderView, PeSection};

const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
const MEM_MAPPED: u32 = 0x40000;
const MEM_IMAGE: u32 = 0x1000000;
const PAGE_GUARD: u32 = 0x100;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const JIT_EXEMPT_MIN_SIZE: usize = 64 * 1024;
const CLUSTER_GAP: u32 = 16;
const MAX_CLUSTERS: usize = 2048;
const TEXT_CHUNK_SIZE: usize = 64 * 1024;
const MAX_TEXT_MODULES: usize = 128;
const MAX_RELOC_BYTES: usize = 16 * 1024 * 1024;
const LOAD_CONFIG_READ_LIMIT: usize = 512;
const MAX_REGIONS: usize = 1_000_000;
const MAX_TOTAL_TEXT_BYTES: usize = 64 * 1024 * 1024;
const MAX_RELOCATION_ENTRIES: usize = 262_144;

// ============================================================================
// 私有可执行页分类纯逻辑
// ============================================================================

/// 解码后的页保护属性。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Protection {
    exec: bool,
    readable: bool,
    writable: bool,
}

/// 内存区域描述（`MEMORY_BASIC_INFORMATION` 的平台无关投影）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RegionDescriptor {
    base: usize,
    size: usize,
    allocation_base: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

/// 私有可执行区域分类结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivateExecVerdict {
    NotApplicable,
    SuspiciousRx,
    SuspiciousRwx,
    ExemptJitRx,
}

/// 解码 `PAGE_*` 保护常量；`PAGE_NOACCESS`、保护位为 0 或带 `PAGE_GUARD` 返回 `None`。
#[poly]
fn decode_protection(protect: u32) -> Option<Protection> {
    if protect & PAGE_GUARD != 0 {
        return None;
    }
    let base = protect & 0xFF;
    match base {
        PAGE_EXECUTE => Some(Protection {
            exec: true,
            readable: false,
            writable: false,
        }),
        PAGE_EXECUTE_READ => Some(Protection {
            exec: true,
            readable: true,
            writable: false,
        }),
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => Some(Protection {
            exec: true,
            readable: true,
            writable: true,
        }),
        PAGE_READONLY => Some(Protection {
            exec: false,
            readable: true,
            writable: false,
        }),
        PAGE_READWRITE | PAGE_WRITECOPY => Some(Protection {
            exec: false,
            readable: true,
            writable: true,
        }),
        PAGE_NOACCESS | 0 => None,
        _ => None,
    }
}

/// 是否包含子串（ASCII 逐字节）。
#[poly]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// 模块名是否属于常见 CLR / JIT / 浏览器脚本引擎宿主。
#[poly]
fn is_jit_host_module(name: &[u8]) -> bool {
    let lower = ascii_lowercase(module_basename(name));
    let exact: &[&[u8]] = &[
        &b"clr.dll"[..],
        &b"coreclr.dll"[..],
        &b"mscorwks.dll"[..],
        &b"mscorjit.dll"[..],
        &b"clrjit.dll"[..],
        &b"mono-2.0-sgen.dll"[..],
        &b"mono-2.0-bdwgc.dll"[..],
        &b"v8.dll"[..],
        &b"node.exe"[..],
        &b"node.dll"[..],
        &b"libnode.dll"[..],
        &b"chrome.dll"[..],
        &b"chrome.exe"[..],
        &b"msedge.dll"[..],
        &b"msedge.exe"[..],
        &b"firefox.exe"[..],
        &b"xul.dll"[..],
        &b"electron.exe"[..],
        &b"libcef.dll"[..],
        &b"jscript9.dll"[..],
        &b"chakra.dll"[..],
        &b"chakracore.dll"[..],
    ];
    exact.contains(&lower.as_slice())
}

/// 判定区域是否为需要报告 / 豁免的可执行页。
///
/// - `MEM_PRIVATE`：已知 JIT 宿主中 ≥ `JIT_EXEMPT_MIN_SIZE` 且**只读可执行**
///   的区域豁免；RWX 永不豁免。
/// - `MEM_MAPPED` 可执行区域视为可疑（非映像的独立可执行映射）。
/// - `MEM_IMAGE` 仅在同时可写+可执行时可疑（正常映像段为 RX/RW）。
#[poly]
fn classify_private_exec(region: &RegionDescriptor, jit_host: bool) -> PrivateExecVerdict {
    if region.state != MEM_COMMIT {
        return PrivateExecVerdict::NotApplicable;
    }
    let Some(protection) = decode_protection(region.protect) else {
        return PrivateExecVerdict::NotApplicable;
    };
    if !protection.exec {
        return PrivateExecVerdict::NotApplicable;
    }
    match region.kind {
        MEM_PRIVATE => {
            if jit_host && !protection.writable && region.size >= JIT_EXEMPT_MIN_SIZE {
                PrivateExecVerdict::ExemptJitRx
            } else if protection.writable {
                PrivateExecVerdict::SuspiciousRwx
            } else {
                PrivateExecVerdict::SuspiciousRx
            }
        }
        MEM_MAPPED => {
            if protection.writable {
                PrivateExecVerdict::SuspiciousRwx
            } else {
                PrivateExecVerdict::SuspiciousRx
            }
        }
        MEM_IMAGE => {
            if protection.writable {
                PrivateExecVerdict::SuspiciousRwx
            } else {
                PrivateExecVerdict::NotApplicable
            }
        }
        _ => PrivateExecVerdict::NotApplicable,
    }
}

// ============================================================================
// `.text` 完整性比较纯逻辑
// ============================================================================

/// 半开 RVA 区间 `[start, end)`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RvaRange {
    start: u32,
    end: u32,
}

/// 从 PE 数据目录项生成区间。
#[poly]
fn range_from_directory(directory: DataDirectory) -> Option<RvaRange> {
    if directory.rva == 0 || directory.size == 0 {
        return None;
    }
    let end = directory.rva.saturating_add(directory.size);
    (end > directory.rva).then_some(RvaRange {
        start: directory.rva,
        end,
    })
}

/// 合并重叠或相邻的半开区间并排序。
#[poly]
fn merge_ranges(ranges: &[RvaRange]) -> Vec<RvaRange> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<RvaRange> = Vec::new();
    for range in sorted {
        if range.start >= range.end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            if range.end > last.end {
                last.end = range.end;
            }
            continue;
        }
        merged.push(range);
    }
    merged
}

/// 判断 RVA 是否落在已合并的豁免区间内。
#[poly]
fn rva_exempt(rva: u32, merged: &[RvaRange]) -> bool {
    merged
        .binary_search_by(|range| {
            if range.end <= rva {
                Ordering::Less
            } else if range.start > rva {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// 基址重定位类型对应的跳过字节宽度；未知非零类型保守按 8 字节。
#[poly]
fn reloc_width(kind: u8) -> usize {
    match kind {
        1 | 2 => 2,
        3 | 4 => 4,
        10 => 8,
        _ => 8,
    }
}

/// 解析 PE 基址重定位块，返回受重定位影响的半开 RVA 区间。
#[poly]
fn parse_relocation_ranges(blob: &[u8]) -> Option<Vec<RvaRange>> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    while offset < blob.len() {
        if blob.len() - offset < 8 {
            if blob[offset..].iter().all(|&byte| byte == 0) {
                break;
            }
            return None;
        }
        let page_rva = read_u32_at(blob, offset)?;
        let block_size = read_u32_at(blob, offset + 4)? as usize;
        if block_size == 0 {
            if blob[offset..].iter().all(|&byte| byte == 0) {
                break;
            }
            return None;
        }
        if block_size < 8 || offset.checked_add(block_size)? > blob.len() {
            return None;
        }
        let entries_end = offset + block_size;
        let mut position = offset + 8;
        while position + 2 <= entries_end {
            let entry = u16::from_le_bytes([blob[position], blob[position + 1]]);
            position += 2;
            let kind = (entry >> 12) as u8;
            if kind == 0 {
                continue;
            }
            if kind == 4 {
                // HIGHADJ 额外携带一个 16 位加数项。
                if position + 2 > entries_end {
                    return None;
                }
                position += 2;
            }
            if ranges.len() >= MAX_RELOCATION_ENTRIES {
                return None;
            }
            let width = reloc_width(kind);
            let start = page_rva.checked_add((entry & 0x0FFF) as u32)?;
            let end = start.checked_add(u32::try_from(width).ok()?)?;
            ranges.push(RvaRange { start, end });
        }
        if position != entries_end {
            return None;
        }
        offset = entries_end;
    }
    Some(merge_ranges(&ranges))
}

/// 从 `IMAGE_LOAD_CONFIG_DIRECTORY` blob 中提取 `GuardCFFunctionTable` 范围。
#[poly]
fn guard_cf_range(blob: &[u8], is_64: bool, image_base: u64) -> Option<RvaRange> {
    let (table_offset, count_offset, flags_offset) = if is_64 {
        (128usize, 136usize, 144usize)
    } else {
        (80usize, 84usize, 88usize)
    };
    let table_va = if is_64 {
        read_u64_at(blob, table_offset)?
    } else {
        u64::from(read_u32_at(blob, table_offset)?)
    };
    let count = if is_64 {
        read_u64_at(blob, count_offset)?
    } else {
        u64::from(read_u32_at(blob, count_offset)?)
    };
    let flags = read_u32_at(blob, flags_offset)?;
    if table_va == 0 || count == 0 || count > (1 << 20) {
        return None;
    }
    // `GuardCFFunctionTable` 字段是 VA；转换为 RVA。
    let table_rva = table_va.checked_sub(image_base)?;
    if table_rva > u64::from(u32::MAX) {
        return None;
    }
    let extra = (flags >> 28) as u64 & 0xF;
    let entry_size = 4u64.checked_add(extra)?;
    let byte_len = count.checked_mul(entry_size)?;
    if byte_len == 0 || byte_len > MAX_RELOC_BYTES as u64 {
        return None;
    }
    let start = table_rva as u32;
    let end = start.checked_add(u32::try_from(byte_len).ok()?)?;
    (end > start).then_some(RvaRange { start, end })
}

/// 是否为由 loader 写入 / 管理的节名。
#[poly]
fn is_loader_section_name(name: &[u8]) -> bool {
    let len = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    let lower = ascii_lowercase(&name[..len]);
    let text = lower.as_slice();
    text == b".edata"
        || text == b".idata"
        || text == b".reloc"
        || text == b".tls"
        || text == b".didat"
        || text == b".gfids"
        || text == b".giats"
        || text == b".glj"
        || text == b".mrdata"
        || text == b".pdata"
        || text == b".xdata"
        || text.starts_with(b".reloc")
        || text.starts_with(b".pdata")
}

/// 读取 LoadConfig 中的指针/偏移字段。
#[poly]
fn load_config_u64(blob: &[u8], is_64: bool, off64: usize, off32: usize) -> Option<u64> {
    if is_64 {
        read_u64_at(blob, off64)
    } else {
        read_u32_at(blob, off32).map(u64::from)
    }
}

/// 收集 loader 会写入 / 运行时改写的 RVA 豁免区间。
///
/// 仅豁免精确的基址重定位目标与 GuardCF 函数表（VA→RVA）；不再整段豁免
/// 导入/导出/重定位/IAT 等数据目录。LoadConfig 指示 HotPatch、CHPE 或
/// DynamicValueReloc 但当前无法精确展开时返回 `None`（模块不可判定）。
#[poly]
fn collect_loader_ranges(
    headers: &PeHeaderScalars,
    load_config: Option<&[u8]>,
    reloc_ranges: &[RvaRange],
) -> Option<Vec<RvaRange>> {
    let mut ranges = reloc_ranges.to_vec();
    if let Some(blob) = load_config {
        let is_64 = headers.is_pe32_plus;
        if load_config_u64(blob, is_64, 0xC8, 0x7C).is_some_and(|value| value != 0) {
            return None;
        }
        if load_config_u64(blob, is_64, 0xC0, 0x78).is_some_and(|value| value != 0) {
            return None;
        }
        let hotpatch_offset = if is_64 { 0xF0usize } else { 0x94usize };
        if read_u32_at(blob, hotpatch_offset).is_some_and(|value| value != 0) {
            return None;
        }
        let table = load_config_u64(blob, is_64, 0x80, 0x50).unwrap_or(0);
        let count = load_config_u64(blob, is_64, 0x88, 0x54).unwrap_or(0);
        if table != 0 || count != 0 {
            let range = guard_cf_range(blob, is_64, headers.image_base)?;
            ranges.push(range);
        }
    }
    Some(merge_ranges(&ranges))
}

/// 可比较的磁盘数据长度（`min(VirtualSize, SizeOfRawData)`）。
#[poly]
fn section_compare_len(section: &PeSection) -> u32 {
    let virtual_size = if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    };
    virtual_size.min(section.raw_size)
}

/// 可执行节的映射虚拟长度（`VirtualSize`，为 0 时回退 `SizeOfRawData`）。
#[poly]
fn section_mapped_len(section: &PeSection) -> u32 {
    if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    }
}

/// 差异聚类结果（连续 / 邻近差异区间）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct TextFinding {
    start_rva: u32,
    end_rva: u32,
    diff_bytes: u32,
}

/// 比较一个块，累加聚类并按 `CLUSTER_GAP` 合并邻近差异；返回原始差异字节数。
#[poly]
fn accumulate_differences(
    base_rva: u32,
    disk: &[u8],
    memory: &[u8],
    exempt: &[RvaRange],
    findings: &mut Vec<TextFinding>,
) -> u64 {
    let len = disk.len().min(memory.len());
    let mut total = 0u64;
    for index in 0..len {
        if disk[index] == memory[index] {
            continue;
        }
        let Ok(index32) = u32::try_from(index) else {
            continue;
        };
        let Some(rva) = base_rva.checked_add(index32) else {
            continue;
        };
        if rva_exempt(rva, exempt) {
            continue;
        }
        total += 1;
        if let Some(last) = findings.last_mut()
            && rva <= last.end_rva.saturating_add(CLUSTER_GAP)
        {
            if rva >= last.end_rva {
                last.end_rva = rva.saturating_add(1);
            }
            last.diff_bytes += 1;
            continue;
        }
        if findings.len() < MAX_CLUSTERS {
            findings.push(TextFinding {
                start_rva: rva,
                end_rva: rva.saturating_add(1),
                diff_bytes: 1,
            });
        }
    }
    total
}

// ============================================================================
// Windows 运行时实现
// ============================================================================

#[cfg(windows)]
type VirtualQueryFn =
    unsafe extern "system" fn(*const c_void, *mut MemoryBasicInformation, usize) -> usize;

/// `MEMORY_BASIC_INFORMATION`（x64 / ARM64 含 `PartitionId` 填充，x86 保持传统布局）。
#[cfg(windows)]
#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    #[cfg(target_pointer_width = "64")]
    partition_id: u16,
    #[cfg(target_pointer_width = "64")]
    _pad0: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: [(); 48] = [(); size_of::<MemoryBasicInformation>()];
#[cfg(all(windows, target_pointer_width = "32"))]
const _: [(); 28] = [(); size_of::<MemoryBasicInformation>()];

#[cfg(windows)]
type GetSystemInfoFn = unsafe extern "system" fn(*mut SystemInfo);

/// `SYSTEM_INFO` 布局（Windows 64 位 48 字节，32 位 36 字节）。
#[cfg(windows)]
#[repr(C)]
struct SystemInfo {
    processor_architecture: u16,
    reserved: u16,
    page_size: u32,
    minimum_application_address: *const c_void,
    maximum_application_address: *const c_void,
    active_processor_mask: usize,
    number_of_processors: u32,
    processor_type: u32,
    allocation_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: [(); 48] = [(); size_of::<SystemInfo>()];
#[cfg(all(windows, target_pointer_width = "32"))]
const _: [(); 36] = [(); size_of::<SystemInfo>()];

#[cfg(windows)]
#[poly]
fn empty_mbi() -> MemoryBasicInformation {
    MemoryBasicInformation {
        base_address: core::ptr::null_mut(),
        allocation_base: core::ptr::null_mut(),
        allocation_protect: 0,
        #[cfg(target_pointer_width = "64")]
        partition_id: 0,
        #[cfg(target_pointer_width = "64")]
        _pad0: 0,
        region_size: 0,
        state: 0,
        protect: 0,
        kind: 0,
    }
}

#[cfg(windows)]
struct PrivateExecFinding {
    base: usize,
    size: usize,
    verdict: PrivateExecVerdict,
    shape: PatchShape,
}

#[cfg(windows)]
struct PrivateExecScan {
    scanned_regions: usize,
    private_exec_regions: usize,
    findings: Vec<PrivateExecFinding>,
    truncated: bool,
}

#[cfg(windows)]
#[poly]
fn scan_private_regions(jit_host: bool) -> Option<PrivateExecScan> {
    // SAFETY: 系统导出 `VirtualQuery` / `GetSystemInfo` 与函数指针类型签名一致。
    let virtual_query: VirtualQueryFn = unsafe { resolve_win_fn(&hide_bytes!(b"VirtualQuery\0")) }?;
    let get_system_info: GetSystemInfoFn =
        unsafe { resolve_win_fn(&hide_bytes!(b"GetSystemInfo\0")) }?;
    let mut system_info = SystemInfo {
        processor_architecture: 0,
        reserved: 0,
        page_size: 0,
        minimum_application_address: core::ptr::null(),
        maximum_application_address: core::ptr::null(),
        active_processor_mask: 0,
        number_of_processors: 0,
        processor_type: 0,
        allocation_granularity: 0,
        processor_level: 0,
        processor_revision: 0,
    };
    // SAFETY: `system_info` 为有效可写的 SYSTEM_INFO。
    unsafe { get_system_info(&mut system_info) };
    let minimum = system_info.minimum_application_address as usize;
    let maximum = system_info.maximum_application_address as usize;
    let mut cursor = if minimum != 0 { minimum } else { 0x1_0000 };
    let max_address = if maximum != 0 {
        maximum.saturating_add(1)
    } else {
        usize::MAX >> 1
    };
    if cursor >= max_address {
        return None;
    }
    let mut scanned_regions = 0usize;
    let mut private_exec_regions = 0usize;
    let mut findings = Vec::new();
    let mut truncated = false;
    while cursor < max_address {
        if scanned_regions >= MAX_REGIONS {
            truncated = true;
            break;
        }
        let mut info = empty_mbi();
        // SAFETY: `info` 是有效可写的 `MemoryBasicInformation`，长度参数与类型
        // 大小一致；`VirtualQuery` 只写入该缓冲区，不保留其指针。
        let written = unsafe {
            virtual_query(
                cursor as *const c_void,
                &mut info,
                size_of::<MemoryBasicInformation>(),
            )
        };
        if written < size_of::<MemoryBasicInformation>() {
            // 有效用户地址范围内查询失败：枚举不完整，不能给通过。
            truncated = true;
            break;
        }
        let base = info.base_address as usize;
        let size = info.region_size;
        if size == 0 {
            truncated = true;
            break;
        }
        scanned_regions += 1;
        let region = RegionDescriptor {
            base,
            size,
            allocation_base: info.allocation_base as usize,
            state: info.state,
            protect: info.protect,
            kind: info.kind,
        };
        match classify_private_exec(&region, jit_host) {
            PrivateExecVerdict::NotApplicable => {}
            PrivateExecVerdict::ExemptJitRx => {
                private_exec_regions += 1;
            }
            verdict @ (PrivateExecVerdict::SuspiciousRx | PrivateExecVerdict::SuspiciousRwx) => {
                private_exec_regions += 1;
                let mut code = [0u8; 32];
                let read = read_process_memory(base, &mut code)
                    .unwrap_or(0)
                    .min(code.len());
                let patch = pattern::classify_patch(&code[..read], current_arch());
                findings.push(PrivateExecFinding {
                    base,
                    size,
                    verdict,
                    shape: patch.shape,
                });
            }
        }
        let end = base.saturating_add(size);
        let next = if end > cursor {
            end
        } else {
            cursor.saturating_add(0x1000)
        };
        if next <= cursor {
            truncated = true;
            break;
        }
        cursor = next;
    }
    if scanned_regions == 0 {
        None
    } else {
        Some(PrivateExecScan {
            scanned_regions,
            private_exec_regions,
            findings,
            truncated,
        })
    }
}

#[cfg(windows)]
#[poly]
fn jit_host_present() -> bool {
    let Some(modules) = pe::enumerate_modules() else {
        return false;
    };
    modules.iter().any(|module| {
        is_jit_host_module(module.name.as_bytes()) || is_jit_host_module(module.path.as_bytes())
    })
}

/// 扫描私有可执行页（RX / RWX），对已知 JIT 宿主保守豁免。
#[poly]
pub fn private_exec_pages() -> Option<u64> {
    let Some(scan) = scan_private_regions(jit_host_present()) else {
        return None;
    };
    if !scan.findings.is_empty() {
        return Some(crate::step_token(
            false,
            crate::scores::HOOK_WINDOWS_PRIVATE_EXEC_PAGES,
        ));
    }
    if scan.truncated {
        return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
    }
    Some(crate::step_token(
        true,
        crate::scores::HOOK_WINDOWS_PRIVATE_EXEC_PAGES,
    ))
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextModuleOutcome {
    Clean,
    Diff,
    Unavailable,
    Truncated,
}

#[cfg(windows)]
#[poly]
fn check_text_module(
    module: &LoadedModule,
    extension_pages: &[(usize, usize)],
    total_compared: &mut usize,
) -> TextModuleOutcome {
    if module.size < 0x40 {
        return TextModuleOutcome::Unavailable;
    }
    let Some(mut disk) = DiskImage::open(module) else {
        return TextModuleOutcome::Unavailable;
    };
    let disk_scalars = disk.scalars();
    let disk_sections = disk.sections();
    let header_len = module.size.min(0x2000);
    let mut memory_header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut memory_header) {
        return TextModuleOutcome::Unavailable;
    }
    let Some(memory_headers) = PeHeaderView::parse(&memory_header) else {
        return TextModuleOutcome::Unavailable;
    };
    if !memory_headers.scalars().version_gate_matches(&disk_scalars) {
        return TextModuleOutcome::Unavailable;
    }
    let load_config_dir = data_directory(&disk_scalars, 10);
    let load_config = if load_config_dir.rva != 0 && load_config_dir.size != 0 {
        let len = (load_config_dir.size as usize).min(LOAD_CONFIG_READ_LIMIT);
        let Some(blob) = disk.read_rva(load_config_dir.rva, len) else {
            return TextModuleOutcome::Unavailable;
        };
        Some(blob)
    } else {
        None
    };
    let reloc_dir = data_directory(&disk_scalars, 5);
    let reloc_ranges = if reloc_dir.rva != 0 && reloc_dir.size != 0 {
        let len = reloc_dir.size as usize;
        if len > MAX_RELOC_BYTES {
            return TextModuleOutcome::Unavailable;
        }
        let Some(blob) = disk.read_rva(reloc_dir.rva, len) else {
            return TextModuleOutcome::Unavailable;
        };
        let Some(ranges) = parse_relocation_ranges(&blob) else {
            return TextModuleOutcome::Unavailable;
        };
        ranges
    } else {
        Vec::new()
    };
    if reloc_ranges.is_empty() && module.base as u64 != disk_scalars.image_base {
        return TextModuleOutcome::Unavailable;
    }
    let Some(exempt) = collect_loader_ranges(&disk_scalars, load_config.as_deref(), &reloc_ranges)
    else {
        return TextModuleOutcome::Unavailable;
    };
    let mut findings = Vec::new();
    let mut compared_sections = 0usize;
    let mut read_failed = false;
    for section in &disk_sections {
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let mapped_len = section_mapped_len(section);
        if mapped_len == 0 {
            continue;
        }
        let disk_len = section_compare_len(section);
        let section_total = mapped_len as usize;
        let Some(new_total) = total_compared.checked_add(section_total) else {
            return TextModuleOutcome::Truncated;
        };
        if new_total > MAX_TOTAL_TEXT_BYTES {
            return TextModuleOutcome::Truncated;
        }
        compared_sections += 1;
        // Windows 11 24H2+ 的 fothk 节：仅放行合法的运行期跳板重定向；
        // 非标准布局或非法改动回退到下面的严格逐字节比较。
        if fothk::is_fothk_section(section) && disk_len == mapped_len {
            let mut disk_section = vec![0u8; section_total];
            if disk
                .read_at(section.raw_offset as u64, &mut disk_section)
                .is_none()
            {
                read_failed = true;
                break;
            }
            let Some(address) = module.base.checked_add(section.virtual_address as usize) else {
                read_failed = true;
                break;
            };
            let mut memory_section = vec![0u8; section_total];
            if !read_process_memory_exact(address, &mut memory_section) {
                read_failed = true;
                break;
            }
            if fothk::validate_fothk_section(
                module.base,
                disk_scalars.size_of_image,
                section,
                &disk_section,
                &memory_section,
                &disk_sections,
                extension_pages,
            ) == fothk::FothkVerdict::Clean
            {
                *total_compared = new_total;
                continue;
            }
        }
        // 1) 磁盘中实际存在的原始数据部分。
        let mut offset = 0u32;
        while offset < disk_len {
            let chunk_len = ((disk_len - offset) as usize).min(TEXT_CHUNK_SIZE);
            let disk_offset = section.raw_offset as u64 + offset as u64;
            let mut disk_buffer = vec![0u8; chunk_len];
            if disk.read_at(disk_offset, &mut disk_buffer).is_none() {
                read_failed = true;
                break;
            }
            let Some(address) = module
                .base
                .checked_add(section.virtual_address as usize)
                .and_then(|value| value.checked_add(offset as usize))
            else {
                read_failed = true;
                break;
            };
            let mut memory_buffer = vec![0u8; chunk_len];
            if !read_process_memory_exact(address, &mut memory_buffer) {
                read_failed = true;
                break;
            }
            let Some(base_rva) = section.virtual_address.checked_add(offset) else {
                read_failed = true;
                break;
            };
            accumulate_differences(
                base_rva,
                &disk_buffer,
                &memory_buffer,
                &exempt,
                &mut findings,
            );
            *total_compared = total_compared.saturating_add(chunk_len);
            offset += chunk_len as u32;
        }
        if read_failed {
            break;
        }
        // 2) `VirtualSize > SizeOfRawData` 的零填充尾部：磁盘基线为零。
        let mut tail_offset = disk_len;
        while tail_offset < mapped_len {
            let chunk_len = ((mapped_len - tail_offset) as usize).min(TEXT_CHUNK_SIZE);
            let Some(address) = module
                .base
                .checked_add(section.virtual_address as usize)
                .and_then(|value| value.checked_add(tail_offset as usize))
            else {
                read_failed = true;
                break;
            };
            let mut memory_buffer = vec![0u8; chunk_len];
            if !read_process_memory_exact(address, &mut memory_buffer) {
                read_failed = true;
                break;
            }
            let zero_disk = vec![0u8; chunk_len];
            let Some(base_rva) = section.virtual_address.checked_add(tail_offset) else {
                read_failed = true;
                break;
            };
            accumulate_differences(base_rva, &zero_disk, &memory_buffer, &exempt, &mut findings);
            *total_compared = total_compared.saturating_add(chunk_len);
            tail_offset += chunk_len as u32;
        }
        if read_failed {
            break;
        }
    }
    if !findings.is_empty() {
        TextModuleOutcome::Diff
    } else if read_failed || compared_sections == 0 {
        TextModuleOutcome::Unavailable
    } else {
        TextModuleOutcome::Clean
    }
}

/// 比较已加载模块的可执行节磁盘基线与此进程内存映像。
#[poly]
pub fn text_integrity() -> Option<u64> {
    use crate::detect::hook::contracts::ScanState;

    let Some(modules) = pe::enumerate_modules() else {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    };
    if modules.is_empty() {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    }
    let mut state = ScanState::new();
    let mut total_compared = 0usize;
    let extension_pages = fothk::extension_pages_from_modules(&modules);
    for (index, module) in modules.iter().enumerate() {
        if index >= MAX_TEXT_MODULES {
            state.record_truncated();
            break;
        }
        match check_text_module(module, &extension_pages, &mut total_compared) {
            TextModuleOutcome::Clean => state.record_examined(),
            TextModuleOutcome::Diff => {
                state.record_examined();
                state.record_risk();
                break;
            }
            TextModuleOutcome::Unavailable => state.record_undecidable(),
            TextModuleOutcome::Truncated => {
                state.record_truncated();
                break;
            }
        }
    }
    state.finish(
        crate::scores::HOOK_WINDOWS_TEXT_INTEGRITY,
        crate::scores::TRUNCATED_SCORE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn private_region(protect: u32, size: usize, kind: u32, state: u32) -> RegionDescriptor {
        RegionDescriptor {
            base: 0x1000_0000,
            size,
            allocation_base: 0x1000_0000,
            state,
            protect,
            kind,
        }
    }

    fn headers_with_dirs(dirs: &[(usize, DataDirectory)]) -> PeHeaderScalars {
        let mut all_dirs = [DataDirectory::default(); 16];
        for &(index, dir) in dirs {
            all_dirs[index] = dir;
        }
        PeHeaderScalars {
            is_pe32_plus: true,
            time_date_stamp: 1,
            size_of_image: 0x10000,
            size_of_headers: 0x400,
            image_base: 0x1_4000_0000,
            entry_point: 0,
            directories: all_dirs,
        }
    }

    #[test]
    fn decode_protection_filters_guard_and_noaccess() {
        let rx = decode_protection(PAGE_EXECUTE_READ).unwrap();
        assert!(rx.exec && rx.readable && !rx.writable);
        let rwx = decode_protection(PAGE_EXECUTE_READWRITE).unwrap();
        assert!(rwx.exec && rwx.readable && rwx.writable);
        let rw = decode_protection(PAGE_READWRITE).unwrap();
        assert!(!rw.exec && rw.writable);
        assert!(decode_protection(PAGE_NOACCESS).is_none());
        assert!(decode_protection(PAGE_NOACCESS | PAGE_GUARD).is_none());
        assert!(decode_protection(PAGE_EXECUTE_READ | PAGE_GUARD).is_none());
        assert!(decode_protection(0).is_none());
        assert!(decode_protection(0x999).is_none());
    }

    #[test]
    fn private_exec_classification_exempts_only_large_jit_regions() {
        let rx = private_region(PAGE_EXECUTE_READ, 0x1000, MEM_PRIVATE, MEM_COMMIT);
        let rwx = private_region(PAGE_EXECUTE_READWRITE, 0x1000, MEM_PRIVATE, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&rx, false),
            PrivateExecVerdict::SuspiciousRx
        );
        assert_eq!(
            classify_private_exec(&rwx, false),
            PrivateExecVerdict::SuspiciousRwx
        );
        assert_eq!(
            classify_private_exec(&rx, true),
            PrivateExecVerdict::SuspiciousRx
        );

        let large_rx = private_region(
            PAGE_EXECUTE_READ,
            JIT_EXEMPT_MIN_SIZE,
            MEM_PRIVATE,
            MEM_COMMIT,
        );
        let large_rwx = private_region(
            PAGE_EXECUTE_READWRITE,
            JIT_EXEMPT_MIN_SIZE + 0x1000,
            MEM_PRIVATE,
            MEM_COMMIT,
        );
        assert_eq!(
            classify_private_exec(&large_rx, true),
            PrivateExecVerdict::ExemptJitRx
        );
        // JIT 宿主下 RWX 也绝不豁免。
        assert_eq!(
            classify_private_exec(&large_rwx, true),
            PrivateExecVerdict::SuspiciousRwx
        );
        assert_eq!(
            classify_private_exec(&large_rx, false),
            PrivateExecVerdict::SuspiciousRx
        );
        assert_eq!(
            classify_private_exec(&large_rwx, false),
            PrivateExecVerdict::SuspiciousRwx
        );

        let image_rwx = private_region(PAGE_EXECUTE_READWRITE, 0x1000, MEM_IMAGE, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&image_rwx, false),
            PrivateExecVerdict::SuspiciousRwx
        );
        let image_rx = private_region(PAGE_EXECUTE_READ, 0x1000, MEM_IMAGE, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&image_rx, false),
            PrivateExecVerdict::NotApplicable
        );
        let mapped_rx = private_region(PAGE_EXECUTE_READ, 0x1000, MEM_MAPPED, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&mapped_rx, false),
            PrivateExecVerdict::SuspiciousRx
        );
        let not_committed = private_region(PAGE_EXECUTE_READWRITE, 0x1000, MEM_PRIVATE, 0x2000);
        assert_eq!(
            classify_private_exec(&not_committed, false),
            PrivateExecVerdict::NotApplicable
        );
        let non_exec = private_region(PAGE_READWRITE, 0x1000, MEM_PRIVATE, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&non_exec, false),
            PrivateExecVerdict::NotApplicable
        );
        let guarded = private_region(
            PAGE_EXECUTE_READWRITE | PAGE_GUARD,
            0x1000,
            MEM_PRIVATE,
            MEM_COMMIT,
        );
        assert_eq!(
            classify_private_exec(&guarded, false),
            PrivateExecVerdict::NotApplicable
        );
    }

    #[test]
    fn jit_host_module_heuristic_matches_known_hosts_only() {
        assert!(is_jit_host_module(b"clr.dll"));
        assert!(is_jit_host_module(
            b"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clrjit.dll"
        ));
        assert!(is_jit_host_module(b"chrome.dll"));
        assert!(is_jit_host_module(b"C:\\Windows\\mono-2.0-sgen.dll"));
        assert!(!is_jit_host_module(b"MSMSCOR.DLL"));
        assert!(!is_jit_host_module(b"mscorx.dll"));
        assert!(!is_jit_host_module(b"kernel32.dll"));
        assert!(!is_jit_host_module(b"ntdll.dll"));
        assert!(!is_jit_host_module(b""));
        assert!(!is_jit_host_module(b"evil.dll"));
    }

    #[test]
    fn merge_ranges_and_exempt_query() {
        let merged = merge_ranges(&[
            RvaRange {
                start: 0x2000,
                end: 0x2100,
            },
            RvaRange {
                start: 0x1000,
                end: 0x1100,
            },
            RvaRange {
                start: 0x1100,
                end: 0x1200,
            },
            RvaRange {
                start: 0x20F0,
                end: 0x2200,
            },
            RvaRange {
                start: 0x3000,
                end: 0x3000,
            },
        ]);
        assert_eq!(
            merged,
            vec![
                RvaRange {
                    start: 0x1000,
                    end: 0x1200
                },
                RvaRange {
                    start: 0x2000,
                    end: 0x2200
                },
            ]
        );
        assert!(rva_exempt(0x1000, &merged));
        assert!(rva_exempt(0x11FF, &merged));
        assert!(!rva_exempt(0x1200, &merged));
        assert!(rva_exempt(0x21FF, &merged));
        assert!(!rva_exempt(0x3000, &merged));
    }

    #[test]
    fn relocation_parsing_skips_absolute_and_respects_widths() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0x1000u32.to_le_bytes());
        blob.extend_from_slice(&14u32.to_le_bytes());
        let entries = [0x3000u16, 0x0001, 0xA000];
        for entry in entries {
            blob.extend_from_slice(&entry.to_le_bytes());
        }
        let ranges = parse_relocation_ranges(&blob).unwrap();
        assert_eq!(
            ranges,
            vec![RvaRange {
                start: 0x1000,
                end: 0x1008
            }]
        );

        let mut bad = blob.clone();
        bad[4..8].copy_from_slice(&4u32.to_le_bytes());
        assert!(parse_relocation_ranges(&bad).is_none());

        let mut trailing = blob.clone();
        trailing.push(0xFF);
        assert!(parse_relocation_ranges(&trailing).is_none());

        let mut zero_padded = blob.clone();
        zero_padded.extend_from_slice(&[0u8; 8]);
        assert!(parse_relocation_ranges(&zero_padded).is_some());
    }

    #[test]
    fn guard_cf_and_loader_ranges_only_exempt_precise_ranges() {
        let dirs = [
            (
                12usize,
                DataDirectory {
                    rva: 0x4000,
                    size: 0x100,
                },
            ),
            (
                1usize,
                DataDirectory {
                    rva: 0x4200,
                    size: 0x80,
                },
            ),
        ];
        let headers = headers_with_dirs(&dirs);
        let image_base = headers.image_base;
        let mut load_config = vec![0u8; 160];
        // GuardCFFunctionTable 是 VA，而非 RVA。
        load_config[128..136].copy_from_slice(&(image_base + 0x5000).to_le_bytes());
        load_config[136..144].copy_from_slice(&4u64.to_le_bytes());
        load_config[144..148].copy_from_slice(&0u32.to_le_bytes());
        let guard = guard_cf_range(&load_config, true, image_base).unwrap();
        assert_eq!(
            guard,
            RvaRange {
                start: 0x5000,
                end: 0x5010
            }
        );

        let reloc = [RvaRange {
            start: 0x6040,
            end: 0x6048,
        }];
        let merged = collect_loader_ranges(&headers, Some(&load_config), &reloc).unwrap();
        // 数据目录不再整段豁免。
        assert!(!rva_exempt(0x4000, &merged));
        assert!(!rva_exempt(0x427F, &merged));
        assert!(rva_exempt(0x5008, &merged));
        assert!(rva_exempt(0x6044, &merged));
        assert!(!rva_exempt(0x5010, &merged));

        let mut bad = vec![0u8; 160];
        bad[128..136].copy_from_slice(&(image_base + 0x5000).to_le_bytes());
        bad[136..144].copy_from_slice(&u64::MAX.to_le_bytes());
        bad[144..148].copy_from_slice(&0u32.to_le_bytes());
        assert!(guard_cf_range(&bad, true, image_base).is_none());

        // HotPatch / DynamicValueReloc / CHPE 无法精确展开时不可判定。
        let mut unsupported = vec![0u8; 256];
        unsupported[0xF0..0xF4].copy_from_slice(&1u32.to_le_bytes());
        assert!(collect_loader_ranges(&headers, Some(&unsupported), &reloc).is_none());
        let mut chpe = vec![0u8; 256];
        chpe[0xC8..0xD0].copy_from_slice(&1u64.to_le_bytes());
        assert!(collect_loader_ranges(&headers, Some(&chpe), &reloc).is_none());
    }

    #[test]
    fn guard_cf_range_uses_pe32_load_config_offsets() {
        let image_base = 0x1000_0000u64;
        let mut load_config = vec![0u8; 160];
        load_config[80..84].copy_from_slice(&((image_base + 0x6000) as u32).to_le_bytes());
        load_config[84..88].copy_from_slice(&8u32.to_le_bytes());
        load_config[88..92].copy_from_slice(&(2u32 << 28).to_le_bytes());
        let guard = guard_cf_range(&load_config, false, image_base).unwrap();
        assert_eq!(
            guard,
            RvaRange {
                start: 0x6000,
                end: 0x6030
            }
        );
    }

    #[test]
    fn loader_section_names_are_recognized() {
        assert!(is_loader_section_name(b".reloc"));
        assert!(is_loader_section_name(b".reloc\0\0"));
        assert!(is_loader_section_name(b".idata"));
        assert!(is_loader_section_name(b".edata"));
        assert!(is_loader_section_name(b".pdata"));
        assert!(is_loader_section_name(b".gfids"));
        assert!(is_loader_section_name(b".tls"));
        assert!(is_loader_section_name(b".didat"));
        assert!(!is_loader_section_name(b".text"));
        assert!(!is_loader_section_name(b".rdata"));
    }

    #[test]
    fn diff_clustering_merges_nearby_and_skips_exempt() {
        let mut disk = vec![0u8; 96];
        let mut memory = disk.clone();
        memory[2] = 1;
        memory[5] = 1;
        memory[30] = 1;
        memory[60] = 1;
        memory[61] = 1;
        disk[59] = 0xAA;
        memory[59] = 0xAA;
        let exempt = [RvaRange {
            start: 0x1000 + 60,
            end: 0x1000 + 62,
        }];
        let mut findings = Vec::new();
        let total = accumulate_differences(0x1000, &disk, &memory, &exempt, &mut findings);
        assert_eq!(total, 3);
        assert_eq!(
            findings,
            vec![
                TextFinding {
                    start_rva: 0x1002,
                    end_rva: 0x1006,
                    diff_bytes: 2,
                },
                TextFinding {
                    start_rva: 0x101E,
                    end_rva: 0x101F,
                    diff_bytes: 1,
                },
            ]
        );

        let small_gap = vec![0u8; 32];
        let mut changed = small_gap.clone();
        changed[0] = 1;
        changed[16] = 1;
        changed[17] = 1;
        let mut findings = Vec::new();
        let total = accumulate_differences(0x2000, &small_gap, &changed, &[], &mut findings);
        assert_eq!(total, 3);
        assert_eq!(
            findings,
            vec![TextFinding {
                start_rva: 0x2000,
                end_rva: 0x2012,
                diff_bytes: 3,
            }]
        );
    }
}
