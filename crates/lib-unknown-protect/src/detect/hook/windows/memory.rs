//! Windows 私有可执行页扫描与全 `.text` 磁盘↔内存 diff 探针。
//!
//! 本模块提供两个独立探针：
//!
//! - [`private_exec_pages()`]：通过 `VirtualQuery` 枚举当前进程内存区域，
//!   筛选已提交的 `MEM_PRIVATE` 可执行页（RX / RWX）。命中已知 CLR / JIT /
//!   浏览器引擎宿主时，对不小于 64 KiB 的私有可执行区域按合法 JIT 代码堆
//!   保守豁免（RX 与 RWX 均豁免）；其余私有 RX/RWX 区域视为可疑，并调用
//!   [`crate::detect::hook::pattern::classify_patch`] 记录入口 patch 形态。区域分类与
//!   豁免均基于启发式，阈值和宿主模块列表见实现常量。
//! - [`text_integrity()`]：枚举已加载模块，对每个可执行节比较磁盘文件与内存
//!   映像。先做 PE 版本闸门（`TimeDateStamp` / `SizeOfImage` / PE 位数），
//!   再按数据目录、延迟加载、TLS、GuardCF 函数表与 PE 基址重定位项建立
//!   loader 写入豁免范围，最后流式比较并按连续区间聚类输出内部 `TextFinding`。
//!
//! 两个探针返回 `Option<u64>`：`Some(token)` 校验为 `true` 表示通过、
//! `false` 表示命中风险，`None` 表示无法判定（非 Windows 目标、无法枚举
//! 区域/模块或所有模块都缺少可用基线），调用方不得把 `None` 当作通过。
//!
//! 硬件断点（DRx）检测不在此处重复实现；需要覆盖调试寄存器时，由调用方
//! 与反调试探针 `detect::dbg::windows::hardware_breakpoints` 的令牌组合
//! （在同时启用 `protect-dbg` 与 `protect-hook` 时可用）。
//!
//! 限制：`.pdata` 指令边界回溯未实现（作为可选增强）；GuardCF / XFG 仅豁免
//! 由 PE 头与 `IMAGE_LOAD_CONFIG_DIRECTORY` 中 `GuardCFFunctionTable` 推导
//! 的范围及 LoadConfig 目录本身；重定位项按类型宽度跳过，未知类型按 8 字节
//! 保守跳过。无重定位目录且映像基址与首选基址不同的模块按无基线跳过。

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
use lib_unknown_opaque::opaque_true;

use super::super::contracts::Arch;
#[cfg(windows)]
use super::super::contracts::PatchShape;
#[cfg(windows)]
use super::super::pattern;
#[cfg(windows)]
use super::pe::{self, LoadedModule};
use super::tables::{
    DataDirectory, PeHeaders, SectionHeader, ascii_lowercase, data_directory, module_basename,
    read_u32_at, read_u64_at,
};
#[cfg(windows)]
use super::tables::{DiskImage, read_process_memory, read_process_memory_exact, resolve_win_fn};
#[cfg(windows)]
use super::tables::{parse_pe_headers, version_gate_matches};

const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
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
    ExemptJitRwx,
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
    if exact.contains(&lower.as_slice()) {
        return true;
    }
    let fragments: &[&[u8]] = &[
        &b"mono-2"[..],
        &b"mscor"[..],
        &b"webview2"[..],
        &b"chakra"[..],
    ];
    fragments
        .iter()
        .any(|fragment| contains_subslice(&lower, fragment))
}

/// 判定区域是否为需要报告 / 豁免的私有可执行页。
#[poly]
fn classify_private_exec(region: &RegionDescriptor, jit_host: bool) -> PrivateExecVerdict {
    if region.state != MEM_COMMIT || region.kind != MEM_PRIVATE {
        return PrivateExecVerdict::NotApplicable;
    }
    let Some(protection) = decode_protection(region.protect) else {
        return PrivateExecVerdict::NotApplicable;
    };
    if !protection.exec {
        return PrivateExecVerdict::NotApplicable;
    }
    if jit_host && region.size >= JIT_EXEMPT_MIN_SIZE {
        if protection.writable {
            PrivateExecVerdict::ExemptJitRwx
        } else {
            PrivateExecVerdict::ExemptJitRx
        }
    } else if protection.writable {
        PrivateExecVerdict::SuspiciousRwx
    } else {
        PrivateExecVerdict::SuspiciousRx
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
fn guard_cf_range(blob: &[u8], is_64: bool) -> Option<RvaRange> {
    let (table_offset, count_offset, flags_offset) = if is_64 {
        (128usize, 136usize, 144usize)
    } else {
        (76usize, 80usize, 84usize)
    };
    let table_rva = if is_64 {
        read_u64_at(blob, table_offset)?
    } else {
        read_u32_at(blob, table_offset)? as u64
    };
    let count = if is_64 {
        read_u64_at(blob, count_offset)?
    } else {
        read_u32_at(blob, count_offset)? as u64
    };
    let flags = read_u32_at(blob, flags_offset)?;
    if table_rva == 0 || count == 0 || table_rva > u32::MAX as u64 || count > (1 << 20) {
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

/// 收集 loader 会写入 / 运行时改写的 RVA 豁免区间。
#[poly]
fn collect_loader_ranges(
    headers: &PeHeaders,
    load_config: Option<&[u8]>,
    reloc_ranges: &[RvaRange],
) -> Vec<RvaRange> {
    let mut ranges = reloc_ranges.to_vec();
    for index in [0usize, 1, 5, 9, 10, 11, 12, 13, 14] {
        if let Some(range) = range_from_directory(data_directory(headers, index)) {
            ranges.push(range);
        }
    }
    if let Some(blob) = load_config
        && let Some(range) = guard_cf_range(blob, headers.is_64)
    {
        ranges.push(range);
    }
    merge_ranges(&ranges)
}

/// 取节名去除 NUL 填充后的字节切片。
#[poly]
fn section_name_bytes(name: &[u8; 8]) -> &[u8] {
    let len = name.iter().position(|&byte| byte == 0).unwrap_or(8);
    &name[..len]
}

/// 计算节中可比较的字节长度（磁盘原始数据与虚拟大小的交集）。
#[poly]
fn section_compare_len(section: &SectionHeader) -> u32 {
    let virtual_size = if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    };
    virtual_size.min(section.raw_size)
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

/// 主機架构映射。
#[poly]
fn host_arch() -> Arch {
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
}

#[cfg(windows)]
#[poly]
fn scan_private_regions(jit_host: bool) -> Option<PrivateExecScan> {
    // SAFETY: 系统导出 `VirtualQuery` 与函数指针类型签名一致。
    let virtual_query: VirtualQueryFn = unsafe { resolve_win_fn(&hide_bytes!(b"VirtualQuery\0")) }?;
    let mut cursor = 0usize;
    let max_address = usize::MAX >> 1;
    let mut failures = 0usize;
    let mut scanned_regions = 0usize;
    let mut private_exec_regions = 0usize;
    let mut findings = Vec::new();
    while cursor < max_address && failures < 1024 && scanned_regions < 1_000_000 {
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
            failures += 1;
            let next = cursor.saturating_add(0x10000);
            if next <= cursor {
                break;
            }
            cursor = next;
            continue;
        }
        failures = 0;
        let base = info.base_address as usize;
        let size = info.region_size;
        if size == 0 {
            let next = cursor.saturating_add(0x10000);
            if next <= cursor {
                break;
            }
            cursor = next;
            continue;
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
            PrivateExecVerdict::ExemptJitRx | PrivateExecVerdict::ExemptJitRwx => {
                private_exec_regions += 1;
            }
            verdict @ (PrivateExecVerdict::SuspiciousRx | PrivateExecVerdict::SuspiciousRwx) => {
                private_exec_regions += 1;
                let mut code = [0u8; 32];
                let read = read_process_memory(base, &mut code)
                    .unwrap_or(0)
                    .min(code.len());
                let patch = pattern::classify_patch(&code[..read], host_arch());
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

/// 扫描当前进程私有可执行页（RX / RWX），结合 CLR/JIT 宿主启发式过滤。
///
/// 返回 `Some(token)` 时，校验令牌为 `true` 表示未发现可疑私有可执行区域，
/// `false` 表示存在未被 JIT 豁免规则覆盖的私有 RX/RWX 区域；非 Windows 目标、
/// `VirtualQuery` 不可用或无法获得任何区域信息时返回 `None`。可疑区域的入口
/// 字节会尝试经 [`crate::detect::hook::pattern::classify_patch`] 记录 patch 形态，分类为
/// `Unknown` 不影响该区域仍被报告为风险。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn private_exec_pages() -> Option<u64> {
    #[cfg(not(windows))]
    {
        None
    }
    #[cfg(windows)]
    {
        let scan = scan_private_regions(jit_host_present())?;
        let risk = !scan.findings.is_empty();
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(!risk));
        Some(ret)
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextModuleOutcome {
    Clean,
    Diff,
    Unavailable,
}

#[cfg(windows)]
#[poly]
fn check_text_module(module: &LoadedModule) -> TextModuleOutcome {
    if module.size < 0x40 {
        return TextModuleOutcome::Unavailable;
    }
    let Some(mut disk) = DiskImage::open(module) else {
        return TextModuleOutcome::Unavailable;
    };
    let disk_headers = disk.headers.clone();
    let header_len = module.size.min(0x2000);
    let mut memory_header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut memory_header) {
        return TextModuleOutcome::Unavailable;
    }
    let Some(memory_headers) = parse_pe_headers(&memory_header) else {
        return TextModuleOutcome::Unavailable;
    };
    if !version_gate_matches(&memory_headers, &disk_headers) {
        return TextModuleOutcome::Unavailable;
    }
    let load_config_dir = data_directory(&disk_headers, 10);
    let load_config = if load_config_dir.rva != 0 && load_config_dir.size != 0 {
        let len = (load_config_dir.size as usize).min(LOAD_CONFIG_READ_LIMIT);
        let Some(blob) = disk.read_rva(load_config_dir.rva, len) else {
            return TextModuleOutcome::Unavailable;
        };
        Some(blob)
    } else {
        None
    };
    let reloc_dir = data_directory(&disk_headers, 5);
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
    if reloc_ranges.is_empty() && module.base as u64 != disk_headers.image_base {
        return TextModuleOutcome::Unavailable;
    }
    let exempt = collect_loader_ranges(&disk_headers, load_config.as_deref(), &reloc_ranges);
    let mut findings = Vec::new();
    let mut compared_sections = 0usize;
    let mut read_failed = false;
    for section in &disk_headers.sections {
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        if is_loader_section_name(section_name_bytes(&section.name)) {
            continue;
        }
        let cmp_len = section_compare_len(section);
        if cmp_len == 0 {
            continue;
        }
        compared_sections += 1;
        let mut offset = 0u32;
        while offset < cmp_len {
            let chunk_len = ((cmp_len - offset) as usize).min(TEXT_CHUNK_SIZE);
            let disk_offset = section.raw_pointer as u64 + offset as u64;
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
            offset += chunk_len as u32;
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
///
/// 返回 `Some(token)` 时，校验令牌为 `true` 表示所有可判定模块的可执行节
/// 在 loader 写入豁免范围之外与磁盘一致，`false` 表示存在未豁免差异；
/// 非 Windows 目标、无法枚举模块、版本闸门不匹配或读取失败且没有任何可判定
/// 模块时返回 `None`。差异按连续 / 邻近区间聚类，`.pdata` 回溯未实现。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn text_integrity() -> Option<u64> {
    #[cfg(not(windows))]
    {
        None
    }
    #[cfg(windows)]
    {
        let modules = pe::enumerate_modules()?;
        if modules.is_empty() {
            return None;
        }
        let mut decided = 0usize;
        let mut risk = false;
        for module in modules.iter().take(MAX_TEXT_MODULES) {
            match check_text_module(module) {
                TextModuleOutcome::Clean => decided += 1,
                TextModuleOutcome::Diff => {
                    decided += 1;
                    risk = true;
                    break;
                }
                TextModuleOutcome::Unavailable => {}
            }
        }
        if !risk && decided == 0 {
            return None;
        }
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(!risk));
        Some(ret)
    }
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

    fn headers_with_dirs(dirs: &[(usize, DataDirectory)]) -> PeHeaders {
        let mut all_dirs = [DataDirectory::default(); 16];
        for &(index, dir) in dirs {
            all_dirs[index] = dir;
        }
        PeHeaders {
            is_64: true,
            time_date_stamp: 1,
            size_of_image: 0x10000,
            size_of_headers: 0x400,
            image_base: 0x1_4000_0000,
            dirs: all_dirs,
            sections: Vec::new(),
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
        assert_eq!(
            classify_private_exec(&large_rwx, true),
            PrivateExecVerdict::ExemptJitRwx
        );
        assert_eq!(
            classify_private_exec(&large_rx, false),
            PrivateExecVerdict::SuspiciousRx
        );
        assert_eq!(
            classify_private_exec(&large_rwx, false),
            PrivateExecVerdict::SuspiciousRwx
        );

        let not_private = private_region(PAGE_EXECUTE_READWRITE, 0x1000, 0x1000000, MEM_COMMIT);
        assert_eq!(
            classify_private_exec(&not_private, false),
            PrivateExecVerdict::NotApplicable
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
        assert!(is_jit_host_module(b"/usr/lib/libmono-2.0-sgen.dll"));
        assert!(is_jit_host_module(b"MSMSCOR.DLL"));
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
    fn guard_cf_and_loader_ranges_cover_expected_regions() {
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
        let mut load_config = vec![0u8; 160];
        load_config[128..136].copy_from_slice(&0x5000u64.to_le_bytes());
        load_config[136..144].copy_from_slice(&4u64.to_le_bytes());
        load_config[144..148].copy_from_slice(&0u32.to_le_bytes());
        let guard = guard_cf_range(&load_config, true).unwrap();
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
        let merged = collect_loader_ranges(&headers, Some(&load_config), &reloc);
        assert!(rva_exempt(0x4000, &merged));
        assert!(rva_exempt(0x427F, &merged));
        assert!(rva_exempt(0x5008, &merged));
        assert!(rva_exempt(0x6044, &merged));
        assert!(!rva_exempt(0x4280, &merged));
        assert!(!rva_exempt(0x5010, &merged));

        let mut bad = vec![0u8; 160];
        bad[128..136].copy_from_slice(&0x5000u64.to_le_bytes());
        bad[136..144].copy_from_slice(&u64::MAX.to_le_bytes());
        bad[144..148].copy_from_slice(&0u32.to_le_bytes());
        assert!(guard_cf_range(&bad, true).is_none());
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
