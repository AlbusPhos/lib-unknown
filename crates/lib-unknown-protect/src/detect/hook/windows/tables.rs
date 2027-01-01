// SPDX-License-Identifier: MPL-2.0

//! Windows EAT / IAT 表校验探针。

#![allow(dead_code)]

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

#[allow(unused_imports)]
use lib_unknown_binfmt::pe::{DataDirectory, PeFile, PeHeaderScalars, PeHeaderView, PeSection};
use lib_unknown_polymorphism::poly;

#[cfg(windows)]
use core::ffi::c_void;
#[cfg(windows)]
use lib_unknown_hide::hide_bytes;
#[cfg(windows)]
use lib_unknown_sys::fs::OpenOptions;
#[cfg(windows)]
use lib_unknown_sys::io::{Read, Seek, SeekFrom};
#[cfg(windows)]
use lib_unknown_sys::os::win::path::WideStr;

#[cfg(windows)]
use super::pe::{self, LoadedModule, resolve_win_fn};

const MAX_EXPORT_COUNT: usize = 65_536;
const MAX_EXPORT_DIR_SIZE: u32 = 8 * 1024 * 1024;
const MAX_DISK_HEADER_BYTES: usize = 64 * 1024;
const MAX_MODULES_EAT: usize = 256;
const MAX_MODULES_IAT: usize = 256;
const MAX_IAT_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMPORT_DESCRIPTORS: usize = 512;
const MAX_THUNKS_PER_DLL: usize = 8192;
const MAX_FORWARDER_DEPTH: u8 = 8;
const MAX_NAME_BYTES: usize = 512;

/// 读取小端 `u16`。
#[poly]
pub(crate) fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// 读取小端 `u32`。
#[poly]
pub(crate) fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 读取小端 `u64`。
#[poly]
pub(crate) fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// 取 PE 头中的第 `index` 个数据目录项；越界返回零项。
#[poly]
pub(crate) fn data_directory(headers: &PeHeaderScalars, index: usize) -> DataDirectory {
    headers.directories.get(index).copied().unwrap_or_default()
}

/// 取路径或模块名中的基名（最后一个 `/` 或 `\` 之后的部分）。
#[poly]
pub(crate) fn module_basename(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'/' || byte == b'\\' {
            start = index + 1;
        }
    }
    bytes.get(start..).unwrap_or(&[])
}

/// ASCII 小写副本。
#[poly]
pub(crate) fn ascii_lowercase(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|byte| byte.to_ascii_lowercase()).collect()
}

/// ASCII 大小写不敏感相等。
#[poly]
fn eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(&l, &r)| l.eq_ignore_ascii_case(&r))
}

/// 判断模块名是否属于 ApiSet / ExtSet 契约名。
#[poly]
fn is_apiset_module_name(name: &[u8]) -> bool {
    let lower = ascii_lowercase(module_basename(name));
    lower.starts_with(b"api-ms-win-") || lower.starts_with(b"ext-ms-win-")
}

/// 已知 ApiSet 前缀的宿主模块候选（按优先级排列）。
#[poly]
fn apiset_host_candidates(name: &[u8]) -> &'static [&'static [u8]] {
    let lower = ascii_lowercase(module_basename(name));
    if lower.starts_with(b"api-ms-win-core-") {
        &[b"kernelbase.dll", b"kernel32.dll", b"ntdll.dll"]
    } else if lower.starts_with(b"api-ms-win-ntuser-") || lower.starts_with(b"api-ms-win-ui-") {
        &[b"user32.dll"]
    } else if lower.starts_with(b"api-ms-win-gdi-") {
        &[b"gdi32full.dll", b"gdi32.dll"]
    } else if lower.starts_with(b"api-ms-win-advapi32-") {
        &[b"advapi32.dll", b"sechost.dll"]
    } else if lower.starts_with(b"api-ms-win-security-") {
        &[b"sechost.dll", b"advapi32.dll"]
    } else if lower.starts_with(b"api-ms-win-shcore-") {
        &[b"shcore.dll"]
    } else if lower.starts_with(b"api-ms-win-shell-") {
        &[b"shell32.dll", b"shlwapi.dll"]
    } else if lower.starts_with(b"api-ms-win-rtcore-") {
        &[b"rtm.dll"]
    } else if lower.starts_with(b"api-ms-win-ole32-") {
        &[b"ole32.dll"]
    } else if lower.starts_with(b"api-ms-win-com-") {
        &[b"combase.dll", b"ole32.dll"]
    } else {
        &[]
    }
}

// ============================================================================
// 导出表解析与 EAT 差异报告
// ============================================================================

/// 导出目标语义形态。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExportTarget {
    Unused,
    Direct(u32),
    Forwarder(Vec<u8>),
    ApiSetForwarder(Vec<u8>),
}

/// 导出序号项（含该序号上的全部别名）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExportOrdinal {
    ordinal: u32,
    rva: u32,
    target: ExportTarget,
    names: Vec<Vec<u8>>,
}

/// 解析后的导出表。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ParsedExports {
    ordinal_base: u32,
    ordinals: Vec<ExportOrdinal>,
}

impl ParsedExports {
    #[poly]
    fn lookup_name(&self, name: &[u8]) -> Option<&ExportOrdinal> {
        self.ordinals
            .iter()
            .find(|entry| entry.names.iter().any(|candidate| candidate == name))
    }

    #[poly]
    fn lookup_ordinal(&self, ordinal: u32) -> Option<&ExportOrdinal> {
        let index = ordinal.checked_sub(self.ordinal_base)? as usize;
        self.ordinals.get(index)
    }
}

/// 导出表解析异常（内存异常视为风险，磁盘异常视为无基线）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportParseError {
    TruncatedDirectory,
    InvalidCounts,
    TableOutOfRange,
    InvalidNameEntry,
    UnterminatedName,
    InvalidOrdinal,
    DuplicateNameConflict,
    InvalidForwarder,
}

/// 取导出目录 blob 内 `rva` 处的 `len` 字节切片。
#[poly]
fn export_blob_slice(blob: &[u8], export_rva: u32, rva: u32, len: usize) -> Option<&[u8]> {
    if len == 0 {
        return Some(&[]);
    }
    let rel = rva.checked_sub(export_rva)? as usize;
    let end = rel.checked_add(len)?;
    if end > blob.len() {
        return None;
    }
    blob.get(rel..end)
}

/// 在导出目录 blob 内读取以 NUL 结尾的字符串。
#[poly]
fn export_blob_string(blob: &[u8], export_rva: u32, rva: u32) -> Option<Vec<u8>> {
    let rel = rva.checked_sub(export_rva)? as usize;
    let tail = blob.get(rel..)?;
    let limit = tail.len().min(MAX_NAME_BYTES);
    let nul = tail.get(..limit)?.iter().position(|&byte| byte == 0)?;
    Some(tail[..nul].to_vec())
}

/// 解析导出目录 blob（从 `export_rva` 开始的数据目录内容）。
#[poly]
fn parse_exports_blob(export_rva: u32, blob: &[u8]) -> Result<ParsedExports, ExportParseError> {
    if blob.len() < 40 {
        return Err(ExportParseError::TruncatedDirectory);
    }
    let ordinal_base = read_u32_at(blob, 16).ok_or(ExportParseError::TruncatedDirectory)?;
    let num_functions = read_u32_at(blob, 20).ok_or(ExportParseError::TruncatedDirectory)?;
    let num_names = read_u32_at(blob, 24).ok_or(ExportParseError::TruncatedDirectory)?;
    let functions_rva = read_u32_at(blob, 28).ok_or(ExportParseError::TruncatedDirectory)?;
    let names_rva = read_u32_at(blob, 32).ok_or(ExportParseError::TruncatedDirectory)?;
    let ordinals_rva = read_u32_at(blob, 36).ok_or(ExportParseError::TruncatedDirectory)?;
    let blob_cap = blob.len() / 4 + 1;
    if num_functions as usize > MAX_EXPORT_COUNT
        || num_names as usize > MAX_EXPORT_COUNT
        || num_functions as usize > blob_cap
        || num_names as usize > blob_cap
    {
        return Err(ExportParseError::InvalidCounts);
    }
    let func_bytes = (num_functions as usize)
        .checked_mul(4)
        .ok_or(ExportParseError::InvalidCounts)?;
    let name_ptr_bytes = (num_names as usize)
        .checked_mul(4)
        .ok_or(ExportParseError::InvalidCounts)?;
    let ord_bytes_len = (num_names as usize)
        .checked_mul(2)
        .ok_or(ExportParseError::InvalidCounts)?;
    let functions = export_blob_slice(blob, export_rva, functions_rva, func_bytes)
        .ok_or(ExportParseError::TableOutOfRange)?;
    let name_ptrs = export_blob_slice(blob, export_rva, names_rva, name_ptr_bytes)
        .ok_or(ExportParseError::TableOutOfRange)?;
    let ordinal_bytes = export_blob_slice(blob, export_rva, ordinals_rva, ord_bytes_len)
        .ok_or(ExportParseError::TableOutOfRange)?;

    let mut names_by_index: Vec<Vec<Vec<u8>>> = vec![Vec::new(); num_functions as usize];
    let mut seen_names: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for index in 0..num_names as usize {
        let name_rva =
            read_u32_at(name_ptrs, index * 4).ok_or(ExportParseError::InvalidNameEntry)?;
        if name_rva.checked_sub(export_rva).is_none() {
            return Err(ExportParseError::InvalidNameEntry);
        }
        let rel = (name_rva - export_rva) as usize;
        let tail = blob.get(rel..).ok_or(ExportParseError::InvalidNameEntry)?;
        let search_len = tail.len().min(MAX_NAME_BYTES);
        let Some(nul) = tail
            .get(..search_len)
            .and_then(|s| s.iter().position(|&b| b == 0))
        else {
            return Err(ExportParseError::UnterminatedName);
        };
        if nul == 0 {
            return Err(ExportParseError::InvalidNameEntry);
        }
        let name = tail[..nul].to_vec();
        let ord_index =
            read_u16_at(ordinal_bytes, index * 2).ok_or(ExportParseError::InvalidOrdinal)? as usize;
        if ord_index >= num_functions as usize {
            return Err(ExportParseError::InvalidOrdinal);
        }
        if let Some(previous) = seen_names.get(&name) {
            if *previous != ord_index {
                return Err(ExportParseError::DuplicateNameConflict);
            }
        } else {
            seen_names.insert(name.clone(), ord_index);
        }
        names_by_index[ord_index].push(name);
    }

    let export_end = export_rva
        .checked_add(u32::try_from(blob.len()).map_err(|_| ExportParseError::InvalidCounts)?)
        .ok_or(ExportParseError::InvalidCounts)?;
    let mut ordinals = Vec::with_capacity(num_functions as usize);
    for (index, names) in names_by_index.iter_mut().enumerate() {
        let rva = read_u32_at(functions, index * 4).ok_or(ExportParseError::TableOutOfRange)?;
        let ordinal = ordinal_base
            .checked_add(u32::try_from(index).map_err(|_| ExportParseError::InvalidCounts)?)
            .ok_or(ExportParseError::InvalidCounts)?;
        let target = if rva == 0 {
            ExportTarget::Unused
        } else if rva >= export_rva && rva < export_end {
            let forwarder = export_blob_string(blob, export_rva, rva)
                .ok_or(ExportParseError::InvalidForwarder)?;
            let dot = forwarder
                .iter()
                .rposition(|&byte| byte == b'.')
                .ok_or(ExportParseError::InvalidForwarder)?;
            if dot == 0 || dot + 1 >= forwarder.len() {
                return Err(ExportParseError::InvalidForwarder);
            }
            if is_apiset_module_name(&forwarder) {
                ExportTarget::ApiSetForwarder(forwarder)
            } else {
                ExportTarget::Forwarder(forwarder)
            }
        } else {
            ExportTarget::Direct(rva)
        };
        ordinals.push(ExportOrdinal {
            ordinal,
            rva,
            target,
            names: core::mem::take(names),
        });
    }
    Ok(ParsedExports {
        ordinal_base,
        ordinals,
    })
}

/// 可比较的导出目标（转发器统一小写化）。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ComparableTarget {
    Unused,
    Direct(u32),
    Forwarder(Vec<u8>),
}

#[poly]
fn comparable_target(target: &ExportTarget) -> ComparableTarget {
    match target {
        ExportTarget::Unused => ComparableTarget::Unused,
        ExportTarget::Direct(rva) => ComparableTarget::Direct(*rva),
        ExportTarget::Forwarder(bytes) | ExportTarget::ApiSetForwarder(bytes) => {
            ComparableTarget::Forwarder(ascii_lowercase(bytes))
        }
    }
}

/// EAT 差异项（内部结构化报告）。
#[derive(Clone, Debug, PartialEq, Eq)]
enum EatDifference {
    ExportDirectoryRva {
        memory: u32,
        disk: u32,
    },
    ExportDirectorySize {
        memory: u32,
        disk: u32,
    },
    OrdinalBase {
        memory: u32,
        disk: u32,
    },
    MissingInMemory {
        ordinal: u32,
        name: Option<Vec<u8>>,
    },
    MissingOnDisk {
        ordinal: u32,
        name: Option<Vec<u8>>,
    },
    Target {
        ordinal: u32,
        name: Option<Vec<u8>>,
        memory: ExportTarget,
        disk: ExportTarget,
    },
    NameSet {
        ordinal: u32,
        memory: Vec<Vec<u8>>,
        disk: Vec<Vec<u8>>,
    },
}

/// EAT 比较报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EatReport {
    differences: Vec<EatDifference>,
    compared_ordinals: usize,
}

impl EatReport {
    #[poly]
    fn is_clean(&self) -> bool {
        self.differences.is_empty()
    }
}

#[poly]
fn first_name(entry: &ExportOrdinal) -> Option<Vec<u8>> {
    entry.names.first().cloned()
}

#[poly]
fn sorted_names(entry: &ExportOrdinal) -> Vec<Vec<u8>> {
    let mut names = entry.names.clone();
    names.sort();
    names
}

/// 比较内存与磁盘导出表，输出结构化差异列表。
#[poly]
fn build_eat_report(
    memory_dir: DataDirectory,
    memory: &ParsedExports,
    disk_dir: DataDirectory,
    disk: &ParsedExports,
) -> EatReport {
    let mut report = EatReport::default();
    if memory_dir.rva != disk_dir.rva {
        report.differences.push(EatDifference::ExportDirectoryRva {
            memory: memory_dir.rva,
            disk: disk_dir.rva,
        });
    }
    if memory_dir.size != disk_dir.size {
        report.differences.push(EatDifference::ExportDirectorySize {
            memory: memory_dir.size,
            disk: disk_dir.size,
        });
    }
    if memory.ordinal_base != disk.ordinal_base {
        report.differences.push(EatDifference::OrdinalBase {
            memory: memory.ordinal_base,
            disk: disk.ordinal_base,
        });
    }
    let mut memory_map: BTreeMap<u32, &ExportOrdinal> = BTreeMap::new();
    for entry in &memory.ordinals {
        memory_map.insert(entry.ordinal, entry);
    }
    let mut disk_map: BTreeMap<u32, &ExportOrdinal> = BTreeMap::new();
    for entry in &disk.ordinals {
        disk_map.insert(entry.ordinal, entry);
    }
    let mut ordinals: Vec<u32> = memory_map.keys().chain(disk_map.keys()).copied().collect();
    ordinals.sort_unstable();
    ordinals.dedup();
    for ordinal in ordinals {
        match (memory_map.get(&ordinal), disk_map.get(&ordinal)) {
            (Some(mem), Some(disk_entry)) => {
                report.compared_ordinals += 1;
                if comparable_target(&mem.target) != comparable_target(&disk_entry.target) {
                    report.differences.push(EatDifference::Target {
                        ordinal,
                        name: first_name(mem),
                        memory: mem.target.clone(),
                        disk: disk_entry.target.clone(),
                    });
                }
                let mem_names = sorted_names(mem);
                let disk_names = sorted_names(disk_entry);
                if mem_names != disk_names {
                    report.differences.push(EatDifference::NameSet {
                        ordinal,
                        memory: mem_names,
                        disk: disk_names,
                    });
                }
            }
            (None, Some(disk_entry)) => {
                if disk_entry.target != ExportTarget::Unused || !disk_entry.names.is_empty() {
                    report.differences.push(EatDifference::MissingInMemory {
                        ordinal,
                        name: first_name(disk_entry),
                    });
                }
            }
            (Some(mem), None) => {
                if mem.target != ExportTarget::Unused || !mem.names.is_empty() {
                    report.differences.push(EatDifference::MissingOnDisk {
                        ordinal,
                        name: first_name(mem),
                    });
                }
            }
            (None, None) => {}
        }
    }
    report
}

// ============================================================================
// 导入表解析、转发器与 IAT 槽分类纯逻辑
// ============================================================================

/// 模块导入信息与延迟加载 IAT 槽范围（常规导入名由 `binfmt` 解析）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ParsedImports {
    delay_iat_ranges: Vec<(u32, u32)>,
}

/// 从磁盘原始文件切片中按 RVA 取一段字节。
#[poly]
fn disk_slice<'a>(
    raw: &'a [u8],
    headers: &PeHeaderView<'_>,
    rva: u32,
    len: usize,
) -> Option<&'a [u8]> {
    let (offset, avail) = headers.rva_to_file_span(rva)?;
    if avail < len {
        return None;
    }
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(len)?;
    raw.get(start..end)
}

#[poly]
fn delay_rva(field: u64, attributes: u32, image_base: u64) -> Option<u32> {
    if field == 0 {
        return None;
    }
    if attributes & 1 != 0 {
        u32::try_from(field).ok()
    } else if field >= image_base {
        u32::try_from(field - image_base).ok()
    } else {
        None
    }
}

#[poly]
fn parse_delay_iat_ranges(raw: &[u8], headers: &PeHeaderView<'_>) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let directory = headers.data_directory(13);
    if directory.rva == 0 || directory.size == 0 {
        return ranges;
    }
    let ptr_size = if headers.is_pe32_plus { 8usize } else { 4usize };
    let max_desc = ((directory.size as usize) / 32).clamp(1, MAX_IMPORT_DESCRIPTORS);
    for index in 0..max_desc {
        let Some(desc_rva) = directory.rva.checked_add((index * 32) as u32) else {
            break;
        };
        let Some(bytes) = disk_slice(raw, headers, desc_rva, 32) else {
            break;
        };
        if bytes.iter().all(|&byte| byte == 0) {
            break;
        }
        let attributes = read_u32_at(bytes, 0).unwrap_or(0);
        let iat_field = read_u32_at(bytes, 12).unwrap_or(0) as u64;
        let int_field = read_u32_at(bytes, 16).unwrap_or(0) as u64;
        let Some(iat_rva) = delay_rva(iat_field, attributes, headers.image_base) else {
            continue;
        };
        let Some(int_rva) = delay_rva(int_field, attributes, headers.image_base) else {
            continue;
        };
        let mut count = 0usize;
        let mut terminated = false;
        for entry_index in 0..MAX_THUNKS_PER_DLL {
            let Some(entry_rva) = int_rva.checked_add((entry_index * ptr_size) as u32) else {
                break;
            };
            let Some(entry) = disk_slice(raw, headers, entry_rva, ptr_size) else {
                break;
            };
            let value = if headers.is_pe32_plus {
                read_u64_at(entry, 0).unwrap_or(0)
            } else {
                read_u32_at(entry, 0).unwrap_or(0) as u64
            };
            if value == 0 {
                terminated = true;
                count = entry_index;
                break;
            }
        }
        if !terminated || count == 0 {
            continue;
        }
        let Some(byte_len) = count
            .checked_mul(ptr_size)
            .and_then(|n| u32::try_from(n).ok())
        else {
            continue;
        };
        if let Some(end) = iat_rva.checked_add(byte_len)
            && iat_rva < end
        {
            ranges.push((iat_rva, end));
        }
    }
    ranges
}

/// 转发器函数部分。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ForwarderSymbol {
    Name(Vec<u8>),
    Ordinal(u16),
}

/// 解析后的转发器目标（模块名已规范化出基名）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct ForwarderTarget {
    module: Vec<u8>,
    symbol: ForwarderSymbol,
}

/// 解析 `DLL.Func` / `DLL.#Ordinal` 形式的转发器字符串。
#[poly]
fn parse_forwarder_target(forwarder: &[u8]) -> Option<ForwarderTarget> {
    let dot = forwarder.iter().rposition(|&byte| byte == b'.')?;
    if dot == 0 || dot + 1 >= forwarder.len() {
        return None;
    }
    let module_part = &forwarder[..dot];
    let symbol_part = &forwarder[dot + 1..];
    if module_part.is_empty() || symbol_part.is_empty() {
        return None;
    }
    let mut module = module_part.to_vec();
    if !ascii_lowercase(module_part).ends_with(b".dll") && !module_part.contains(&b'.') {
        module.extend_from_slice(b".dll");
    }
    let symbol = if let Some(rest) = symbol_part.strip_prefix(b"#") {
        let text = core::str::from_utf8(rest).ok()?;
        let ordinal = text.parse::<u16>().ok()?;
        ForwarderSymbol::Ordinal(ordinal)
    } else {
        ForwarderSymbol::Name(symbol_part.to_vec())
    };
    Some(ForwarderTarget { module, symbol })
}

#[poly]
fn rva_in_ranges(rva: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(start, end)| rva >= start && rva < end)
}

/// IAT 槽风险分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IatSlotRisk {
    Zero,
    OutsideModules,
    SameModuleRedirect,
    Mismatch,
}

/// IAT 槽判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IatSlotVerdict {
    Verified,
    Risk(IatSlotRisk),
    Exempt,
    Unknown,
}

#[poly]
fn range_index_containing(ranges: &[(usize, usize)], address: usize) -> Option<usize> {
    ranges
        .iter()
        .position(|&(start, end)| address >= start && address < end)
}

/// 比较单个 IAT 槽值与期望地址集合。
///
/// `authoritative` 表示期望地址来自直接命名的已加载模块内存 EAT（含指向命名
/// 模块的转发器）。对 API-set 契约经启发式候选/全模块扫描解析的结果为 `false`：
/// 此时槽值落在已加载模块内但不匹配期望时按 [`IatSlotVerdict::Unknown`] 处理，
/// 避免把另一个合法宿主误报为 Mismatch；槽值为 0 或落在模块外仍按风险处理。
#[poly]
fn classify_iat_slot(
    slot: usize,
    expected: &[usize],
    module_ranges: &[(usize, usize)],
    is_delay: bool,
    wow64_exempt: bool,
    authoritative: bool,
) -> IatSlotVerdict {
    if is_delay || wow64_exempt {
        return IatSlotVerdict::Exempt;
    }
    let slot_in_module = range_index_containing(module_ranges, slot).is_some();
    if expected.is_empty() {
        if slot == 0 {
            return IatSlotVerdict::Unknown;
        }
        return if slot_in_module {
            IatSlotVerdict::Unknown
        } else {
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        };
    }
    if expected.contains(&slot) {
        return IatSlotVerdict::Verified;
    }
    if slot == 0 {
        return IatSlotVerdict::Risk(IatSlotRisk::Zero);
    }
    let Some(slot_module) = range_index_containing(module_ranges, slot) else {
        return IatSlotVerdict::Risk(IatSlotRisk::OutsideModules);
    };
    if !authoritative {
        return IatSlotVerdict::Unknown;
    }
    if expected
        .iter()
        .any(|&address| range_index_containing(module_ranges, address) == Some(slot_module))
    {
        IatSlotVerdict::Risk(IatSlotRisk::SameModuleRedirect)
    } else {
        IatSlotVerdict::Risk(IatSlotRisk::Mismatch)
    }
}

/// WOW64 已知兼容模块精确名单。
#[poly]
fn is_wow64_compat_module(name: &[u8]) -> bool {
    let lower = ascii_lowercase(module_basename(name));
    let known: [&[u8]; 5] = [
        b"wow64.dll",
        b"wow64win.dll",
        b"wow64cpu.dll",
        b"wow64base.dll",
        b"wow64cal.dll",
    ];
    known.contains(&lower.as_slice())
}

/// WOW64 导入豁免：仅 WOW64 进程中精确名单内的 WOW64 兼容模块。
#[poly]
fn is_wow64_exempt(
    is_wow64: bool,
    source_module: &[u8],
    target_dll: &[u8],
    symbol_name: &[u8],
) -> bool {
    if !is_wow64 {
        return false;
    }
    let _ = symbol_name;
    is_wow64_compat_module(source_module) || is_wow64_compat_module(target_dll)
}

/// 期望导出的查询方式。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExportLookup {
    Name(Vec<u8>),
    Ordinal(u32),
}

// ============================================================================
// Windows 运行时：内存/磁盘读取与探针实现
// ============================================================================

#[cfg(windows)]
type GetCurrentProcessFn = unsafe extern "system" fn() -> *mut c_void;
#[cfg(windows)]
type IsWow64ProcessFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;

/// 读取当前进程内存并要求读满 `out`。
#[cfg(windows)]
#[poly]
pub(crate) fn read_process_memory_exact(addr: usize, out: &mut [u8]) -> bool {
    pe::read_process_memory(addr, out) == Some(out.len())
}

/// 读取内存中的 `len` 字节；`addr` 为 `None` 或长度超限时返回 `None`。
#[cfg(windows)]
#[poly]
fn read_memory_bytes(addr: Option<usize>, len: usize) -> Option<Vec<u8>> {
    let addr = addr?;
    if len == 0 || len > MAX_EXPORT_DIR_SIZE as usize {
        return None;
    }
    let mut buffer = vec![0u8; len];
    read_process_memory_exact(addr, &mut buffer).then_some(buffer)
}

/// 磁盘镜像按需读取器（只读取头部与指定 RVA 范围）。
#[cfg(windows)]
pub(crate) struct DiskImage {
    file: lib_unknown_sys::fs::File,
    pub(crate) len: u64,
    header: Vec<u8>,
    scalars: PeHeaderScalars,
}

#[cfg(windows)]
impl DiskImage {
    /// 打开已加载模块对应的磁盘文件并解析 PE 头。
    #[poly]
    pub(crate) fn open(module: &LoadedModule) -> Option<Self> {
        let path = module.path.as_str();
        if path.is_empty() {
            return None;
        }
        let mut units = vec![0u16; path.len().checked_add(2)?];
        let wide = WideStr::from_utf8(path, &mut units)?;
        let mut file = OpenOptions::new().read(true).open(wide).ok()?;
        let len = file.metadata().ok()?.len();
        if len < 0x40 || len > MAX_IAT_FILE_BYTES as u64 {
            return None;
        }
        let header_len = usize::try_from(len.min(MAX_DISK_HEADER_BYTES as u64)).ok()?;
        let mut header = vec![0u8; header_len];
        file.seek(SeekFrom::Start(0)).ok()?;
        file.read_exact(&mut header).ok()?;
        let scalars = PeHeaderView::parse(&header)?.scalars();
        Some(Self {
            file,
            len,
            header,
            scalars,
        })
    }

    /// 返回已缓存 PE 头标量字段。
    #[must_use]
    #[poly]
    pub(crate) fn scalars(&self) -> PeHeaderScalars {
        self.scalars
    }

    /// 返回缓存的节表副本。
    #[must_use]
    #[poly]
    pub(crate) fn sections(&self) -> Vec<PeSection> {
        PeHeaderView::parse(&self.header)
            .map(|headers| headers.sections().iter().collect())
            .unwrap_or_default()
    }

    /// 从文件绝对偏移读取并读满。
    #[poly]
    pub(crate) fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Option<()> {
        if buffer.is_empty() {
            return Some(());
        }
        let end = offset.checked_add(buffer.len() as u64)?;
        if end > self.len {
            return None;
        }
        self.file.seek(SeekFrom::Start(offset)).ok()?;
        self.file.read_exact(buffer).ok()
    }

    /// 按 RVA 读取 `len` 字节。
    #[poly]
    pub(crate) fn read_rva(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let (offset, avail) = {
            let headers = PeHeaderView::parse(&self.header)?;
            headers.rva_to_file_span(rva)?
        };
        if avail < len {
            return None;
        }
        let mut buffer = vec![0u8; len];
        self.read_at(offset, &mut buffer)?;
        Some(buffer)
    }

    /// 按 RVA 读取 NUL 结尾字符串（最多 `max_len` 字节）。
    #[poly]
    pub(crate) fn read_rva_string(&mut self, rva: u32, max_len: usize) -> Option<Vec<u8>> {
        let (offset, avail) = {
            let headers = PeHeaderView::parse(&self.header)?;
            headers.rva_to_file_span(rva)?
        };
        let len = avail.min(max_len);
        let mut buffer = vec![0u8; len];
        self.read_at(offset, &mut buffer)?;
        let nul = buffer.iter().position(|&byte| byte == 0)?;
        Some(buffer[..nul].to_vec())
    }
}

/// 读取模块磁盘文件全文（用于 IAT 校验），超过上限返回 `None`。
#[cfg(windows)]
#[poly]
fn read_module_file(module: &LoadedModule, max_len: usize) -> Option<Vec<u8>> {
    let path = module.path.as_str();
    if path.is_empty() {
        return None;
    }
    let mut units = vec![0u16; path.len().checked_add(2)?];
    let wide = WideStr::from_utf8(path, &mut units)?;
    let mut file = OpenOptions::new().read(true).open(wide).ok()?;
    let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
    if len < 0x40 || len > max_len {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut raw = vec![0u8; len];
    file.read_exact(&mut raw).ok()?;
    Some(raw)
}

#[cfg(windows)]
#[poly]
fn module_base_name(module: &LoadedModule) -> &[u8] {
    if !module.name.is_empty() {
        module_basename(module.name.as_bytes())
    } else {
        module_basename(module.path.as_bytes())
    }
}

#[cfg(windows)]
#[poly]
fn find_module_named<'a>(modules: &'a [LoadedModule], name: &[u8]) -> Option<&'a LoadedModule> {
    let wanted = module_basename(name);
    modules
        .iter()
        .find(|module| eq_ignore_ascii_case(module_base_name(module), wanted))
}

#[cfg(windows)]
#[derive(Clone)]
struct LoadedExports {
    base: usize,
    size_of_image: u32,
    header: Vec<u8>,
    exports: ParsedExports,
}

#[cfg(windows)]
#[poly]
fn headers_rva_mapped(headers: &PeHeaderView<'_>, rva: u32) -> bool {
    if rva < headers.size_of_headers {
        return true;
    }
    headers.sections().iter().any(|section| {
        let mapped_len = section.virtual_size.max(section.raw_size);
        let Some(end) = section.virtual_address.checked_add(mapped_len) else {
            return false;
        };
        rva >= section.virtual_address && rva < end
    })
}

#[cfg(windows)]
#[poly]
fn load_module_exports(module: &LoadedModule) -> Option<LoadedExports> {
    if module.size < 0x40 {
        return None;
    }
    let header_len = module.size.min(0x2000);
    let mut header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut header) {
        return None;
    }
    let headers = PeHeaderView::parse(&header)?;
    let directory = headers.data_directory(0);
    if directory.rva == 0 || directory.size == 0 || directory.size > MAX_EXPORT_DIR_SIZE {
        return None;
    }
    let end = directory.rva.checked_add(directory.size)?;
    if end > headers.size_of_image {
        return None;
    }
    let blob = read_memory_bytes(
        module.base.checked_add(directory.rva as usize),
        directory.size as usize,
    )?;
    let exports = parse_exports_blob(directory.rva, &blob).ok()?;
    Some(LoadedExports {
        base: module.base,
        size_of_image: headers.size_of_image,
        header,
        exports,
    })
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum LookupOutcome {
    Found {
        addresses: Vec<usize>,
        authoritative: bool,
    },
    Absent {
        authoritative: bool,
    },
    Unavailable,
}

#[cfg(windows)]
#[poly]
fn resolve_ordinal_target(
    modules: &[LoadedModule],
    cache: &mut BTreeMap<usize, Option<LoadedExports>>,
    base: usize,
    size_of_image: u32,
    headers: &PeHeaderView<'_>,
    entry: &ExportOrdinal,
    depth: u8,
    authoritative: bool,
) -> LookupOutcome {
    match &entry.target {
        ExportTarget::Unused => LookupOutcome::Absent { authoritative },
        ExportTarget::Direct(rva) => {
            if *rva == 0 || *rva >= size_of_image || !headers_rva_mapped(headers, *rva) {
                return LookupOutcome::Unavailable;
            }
            match base.checked_add(*rva as usize) {
                Some(address) => LookupOutcome::Found {
                    addresses: vec![address],
                    authoritative,
                },
                None => LookupOutcome::Unavailable,
            }
        }
        ExportTarget::Forwarder(bytes) | ExportTarget::ApiSetForwarder(bytes) => {
            let Some(target) = parse_forwarder_target(bytes) else {
                return LookupOutcome::Unavailable;
            };
            let lookup = match target.symbol {
                ForwarderSymbol::Name(name) => ExportLookup::Name(name),
                ForwarderSymbol::Ordinal(ordinal) => ExportLookup::Ordinal(ordinal as u32),
            };
            match resolve_symbol_in_modules(modules, cache, &target.module, &lookup, depth + 1) {
                LookupOutcome::Found {
                    addresses,
                    authoritative: next_authoritative,
                } => LookupOutcome::Found {
                    addresses,
                    authoritative: authoritative && next_authoritative,
                },
                LookupOutcome::Absent {
                    authoritative: next_authoritative,
                } => LookupOutcome::Absent {
                    authoritative: authoritative && next_authoritative,
                },
                LookupOutcome::Unavailable => LookupOutcome::Unavailable,
            }
        }
    }
}

#[cfg(windows)]
#[poly]
fn resolve_export_in_loaded(
    modules: &[LoadedModule],
    module: &LoadedModule,
    cache: &mut BTreeMap<usize, Option<LoadedExports>>,
    symbol: &ExportLookup,
    depth: u8,
    authoritative: bool,
) -> LookupOutcome {
    if depth > MAX_FORWARDER_DEPTH {
        return LookupOutcome::Unavailable;
    }
    let key = module.base;
    if !cache.contains_key(&key) {
        let loaded = load_module_exports(module);
        cache.insert(key, loaded);
    }
    let (base, size_of_image, header, entry) = {
        let Some(loaded) = cache.get(&key).and_then(Option::as_ref) else {
            return LookupOutcome::Unavailable;
        };
        let entry = match symbol {
            ExportLookup::Name(name) => loaded.exports.lookup_name(name).cloned(),
            ExportLookup::Ordinal(ordinal) => loaded.exports.lookup_ordinal(*ordinal).cloned(),
        };
        let Some(entry) = entry else {
            return LookupOutcome::Absent { authoritative };
        };
        (
            loaded.base,
            loaded.size_of_image,
            loaded.header.clone(),
            entry,
        )
    };
    let Some(headers) = PeHeaderView::parse(&header) else {
        return LookupOutcome::Unavailable;
    };
    resolve_ordinal_target(
        modules,
        cache,
        base,
        size_of_image,
        &headers,
        &entry,
        depth,
        authoritative,
    )
}

#[cfg(windows)]
#[poly]
fn resolve_symbol_in_modules(
    modules: &[LoadedModule],
    cache: &mut BTreeMap<usize, Option<LoadedExports>>,
    module_name: &[u8],
    symbol: &ExportLookup,
    depth: u8,
) -> LookupOutcome {
    if depth > MAX_FORWARDER_DEPTH {
        return LookupOutcome::Unavailable;
    }
    let base_name = module_basename(module_name);
    if let Some(module) = find_module_named(modules, base_name) {
        // 直接命中的已加载模块具有权威基线；若其导出为转发器，转发器目标会继续
        // 参与权威性合并（指向命名模块仍权威，指向 API-set 启发式则降级）。
        return resolve_export_in_loaded(modules, module, cache, symbol, depth, true);
    }
    let candidates = apiset_host_candidates(base_name);
    if !candidates.is_empty() {
        let mut addresses = Vec::new();
        let mut unavailable = false;
        for candidate in candidates {
            let Some(module) = find_module_named(modules, candidate) else {
                continue;
            };
            // 候选宿主表是启发式推断而非系统 ApiSet Schema，结果统一标记为非权威。
            match resolve_export_in_loaded(modules, module, cache, symbol, depth, false) {
                LookupOutcome::Found {
                    addresses: found, ..
                } => {
                    for address in found {
                        if !addresses.contains(&address) {
                            addresses.push(address);
                        }
                    }
                }
                LookupOutcome::Absent { .. } => {}
                LookupOutcome::Unavailable => unavailable = true,
            }
        }
        if !addresses.is_empty() {
            return LookupOutcome::Found {
                addresses,
                authoritative: false,
            };
        }
        return if unavailable {
            LookupOutcome::Unavailable
        } else {
            LookupOutcome::Absent {
                authoritative: false,
            }
        };
    }
    if is_apiset_module_name(base_name) {
        let mut addresses = Vec::new();
        let mut unavailable = false;
        for module in modules {
            // 全模块按符号名扫描同样是非权威启发式解析。
            match resolve_export_in_loaded(modules, module, cache, symbol, depth, false) {
                LookupOutcome::Found {
                    addresses: found, ..
                } => {
                    for address in found {
                        if !addresses.contains(&address) {
                            addresses.push(address);
                        }
                    }
                    if addresses.len() > 1 {
                        return LookupOutcome::Unavailable;
                    }
                }
                LookupOutcome::Absent { .. } => {}
                LookupOutcome::Unavailable => unavailable = true,
            }
        }
        if addresses.len() == 1 {
            return LookupOutcome::Found {
                addresses,
                authoritative: false,
            };
        }
        return if unavailable {
            LookupOutcome::Unavailable
        } else {
            LookupOutcome::Absent {
                authoritative: false,
            }
        };
    }
    LookupOutcome::Unavailable
}

#[cfg(windows)]
#[poly]
fn detect_wow64() -> bool {
    // SAFETY: 系统导出 `IsWow64Process` 与函数指针类型签名一致。
    let Some(is_wow64): Option<IsWow64ProcessFn> =
        (unsafe { resolve_win_fn(&hide_bytes!(b"IsWow64Process\0")) })
    else {
        return false;
    };
    // SAFETY: 系统导出 `GetCurrentProcess` 与函数指针类型签名一致。
    let Some(get_current): Option<GetCurrentProcessFn> =
        (unsafe { resolve_win_fn(&hide_bytes!(b"GetCurrentProcess\0")) })
    else {
        return false;
    };
    let mut flag: i32 = 0;
    // SAFETY: 伪句柄有效，输出指针指向本栈帧上的可写 i32。
    let ok = unsafe { is_wow64(get_current(), &mut flag) };
    ok != 0 && flag != 0
}

#[cfg(windows)]
#[poly]
fn collect_module_ranges(modules: &[LoadedModule]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for module in modules {
        if module.base == 0 || module.size == 0 {
            continue;
        }
        if let Some(end) = module.base.checked_add(module.size) {
            ranges.push((module.base, end));
        }
    }
    ranges
}

#[cfg(windows)]
#[poly]
fn prioritized_modules(modules: &[LoadedModule]) -> Vec<usize> {
    let watch_modules: [&[u8]; 11] = [
        b"ntdll.dll",
        b"kernel32.dll",
        b"kernelbase.dll",
        b"user32.dll",
        b"winhttp.dll",
        b"wininet.dll",
        b"ws2_32.dll",
        b"advapi32.dll",
        b"gdi32.dll",
        b"ole32.dll",
        b"rpcrt4.dll",
    ];
    let mut order = Vec::new();
    for watch in watch_modules {
        for (index, module) in modules.iter().enumerate() {
            if order.contains(&index) {
                continue;
            }
            if eq_ignore_ascii_case(module_base_name(module), watch) {
                order.push(index);
            }
        }
    }
    for index in 0..modules.len() {
        if !order.contains(&index) {
            order.push(index);
        }
    }
    order.truncate(MAX_MODULES_IAT);
    order
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EatModuleVerdict {
    Clean,
    Risk,
    Unavailable,
}

#[cfg(windows)]
#[poly]
fn check_eat_module(module: &LoadedModule) -> EatModuleVerdict {
    if module.size < 0x40 {
        return EatModuleVerdict::Unavailable;
    }
    let header_len = module.size.min(0x2000);
    let mut memory_header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut memory_header) {
        return EatModuleVerdict::Unavailable;
    }
    let Some(memory_headers) = PeHeaderView::parse(&memory_header) else {
        return EatModuleVerdict::Unavailable;
    };
    let Some(mut disk) = DiskImage::open(module) else {
        return EatModuleVerdict::Unavailable;
    };
    let disk_scalars = disk.scalars();
    if !memory_headers.scalars().version_gate_matches(&disk_scalars) {
        return EatModuleVerdict::Unavailable;
    }
    let memory_dir = memory_headers.data_directory(0);
    let disk_dir = data_directory(&disk_scalars, 0);
    let memory_absent = memory_dir.rva == 0 || memory_dir.size == 0;
    let disk_absent = disk_dir.rva == 0 || disk_dir.size == 0;
    if memory_absent && disk_absent {
        return EatModuleVerdict::Clean;
    }
    if memory_absent != disk_absent {
        return EatModuleVerdict::Risk;
    }
    if memory_dir.size > MAX_EXPORT_DIR_SIZE {
        return EatModuleVerdict::Risk;
    }
    if disk_dir.size > MAX_EXPORT_DIR_SIZE {
        return EatModuleVerdict::Unavailable;
    }
    if memory_dir.rva != disk_dir.rva || memory_dir.size != disk_dir.size {
        return EatModuleVerdict::Risk;
    }
    let Some(memory_blob) = read_memory_bytes(
        module.base.checked_add(memory_dir.rva as usize),
        memory_dir.size as usize,
    ) else {
        return EatModuleVerdict::Unavailable;
    };
    let Ok(memory_exports) = parse_exports_blob(memory_dir.rva, &memory_blob) else {
        return EatModuleVerdict::Risk;
    };
    let Some(disk_blob) = disk.read_rva(disk_dir.rva, disk_dir.size as usize) else {
        return EatModuleVerdict::Unavailable;
    };
    let Ok(disk_exports) = parse_exports_blob(disk_dir.rva, &disk_blob) else {
        return EatModuleVerdict::Unavailable;
    };
    let report = build_eat_report(memory_dir, &memory_exports, disk_dir, &disk_exports);
    if report.is_clean() {
        EatModuleVerdict::Clean
    } else {
        EatModuleVerdict::Risk
    }
}

#[cfg(windows)]
#[derive(Default)]
struct IatCounts {
    verified: usize,
    risk: usize,
    unknown: usize,
    exempt: usize,
    undecidable: bool,
    truncated: bool,
}

#[cfg(windows)]
#[poly]
fn check_iat_module(
    module: &LoadedModule,
    modules: &[LoadedModule],
    module_ranges: &[(usize, usize)],
    cache: &mut BTreeMap<usize, Option<LoadedExports>>,
    is_wow64: bool,
) -> IatCounts {
    let mut counts = IatCounts::default();
    let Some(raw) = read_module_file(module, MAX_IAT_FILE_BYTES) else {
        counts.undecidable = true;
        return counts;
    };
    let header_bytes = raw.len().min(MAX_DISK_HEADER_BYTES);
    let Some(disk_headers) = PeHeaderView::parse(&raw[..header_bytes]) else {
        counts.undecidable = true;
        return counts;
    };
    if module.size < 0x40 {
        counts.undecidable = true;
        return counts;
    }
    let header_len = module.size.min(0x2000);
    let mut memory_header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut memory_header) {
        counts.undecidable = true;
        return counts;
    }
    let Some(memory_headers) = PeHeaderView::parse(&memory_header) else {
        counts.undecidable = true;
        return counts;
    };
    if !memory_headers.version_gate_matches(&disk_headers) {
        counts.undecidable = true;
        return counts;
    }
    let Some(disk) = PeFile::parse(&raw) else {
        counts.undecidable = true;
        return counts;
    };
    let mut scan = disk.imports();
    let import_count = scan.by_ref().count();
    if scan.truncated() {
        counts.truncated = true;
        return counts;
    }
    if import_count == 0 {
        return counts;
    }
    let parsed = ParsedImports {
        delay_iat_ranges: parse_delay_iat_ranges(&raw, &disk_headers),
    };
    let ptr_size = if disk_headers.is_pe32_plus {
        8usize
    } else {
        4usize
    };
    let source_name = module_base_name(module);
    let scan = disk.imports();
    for import in scan {
        let Some(iat_address) = module.base.checked_add(import.iat_rva as usize) else {
            counts.unknown += 1;
            continue;
        };
        let mut slot_bytes = [0u8; 8];
        if !read_process_memory_exact(iat_address, &mut slot_bytes[..ptr_size]) {
            counts.unknown += 1;
            continue;
        }
        let slot = if ptr_size == 8 {
            match read_u64_at(&slot_bytes, 0) {
                Some(value) => value as usize,
                None => {
                    counts.unknown += 1;
                    continue;
                }
            }
        } else {
            match read_u32_at(&slot_bytes, 0) {
                Some(value) => value as usize,
                None => {
                    counts.unknown += 1;
                    continue;
                }
            }
        };
        let lookup = match (import.name, import.ordinal) {
            (Some(name), _) if !name.is_empty() => ExportLookup::Name(name.to_vec()),
            (_, Some(ordinal)) => ExportLookup::Ordinal(u32::from(ordinal)),
            _ => {
                counts.unknown += 1;
                continue;
            }
        };
        let symbol_bytes: &[u8] = match &lookup {
            ExportLookup::Name(name) => name.as_slice(),
            ExportLookup::Ordinal(_) => &[],
        };
        let delay = rva_in_ranges(import.iat_rva, &parsed.delay_iat_ranges);
        let wow64_exempt = is_wow64_exempt(is_wow64, source_name, import.module, symbol_bytes);
        if delay || wow64_exempt {
            counts.exempt += 1;
            continue;
        }
        let (expected, authoritative) =
            match resolve_symbol_in_modules(modules, cache, import.module, &lookup, 0) {
                LookupOutcome::Found {
                    addresses,
                    authoritative,
                } => (addresses, authoritative),
                LookupOutcome::Absent { authoritative } => (Vec::new(), authoritative),
                LookupOutcome::Unavailable => {
                    counts.unknown += 1;
                    continue;
                }
            };
        match classify_iat_slot(slot, &expected, module_ranges, false, false, authoritative) {
            IatSlotVerdict::Verified => counts.verified += 1,
            IatSlotVerdict::Risk(_) => counts.risk += 1,
            IatSlotVerdict::Exempt => counts.exempt += 1,
            IatSlotVerdict::Unknown => counts.unknown += 1,
        }
    }
    counts
}

/// 校验已加载模块内存导出表（EAT）与磁盘基线。
#[poly]
pub fn eat() -> Option<u64> {
    use crate::detect::hook::contracts::ScanState;

    let Some(modules) = pe::enumerate_modules() else {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    };
    if modules.is_empty() {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    }
    let mut state = ScanState::new();
    for (index, module) in modules.iter().enumerate() {
        if index >= MAX_MODULES_EAT {
            state.record_truncated();
            break;
        }
        match check_eat_module(module) {
            EatModuleVerdict::Clean => state.record_examined(),
            EatModuleVerdict::Risk => {
                state.record_examined();
                state.record_risk();
                break;
            }
            EatModuleVerdict::Unavailable => state.record_undecidable(),
        }
    }
    state.finish(
        crate::scores::HOOK_WINDOWS_EAT,
        crate::scores::TRUNCATED_SCORE,
    )
}

/// 校验已加载模块 IAT 槽值与自解析 EAT 期望地址一致。
///
/// 期望地址仍来自内存 EAT（已知残余风险：内存 EAT 与 IAT 同步篡改时本探针
/// 单独无法发现，建议同时调用 [`eat`]）。未知/被跳过模块按不可判定计。
///
/// 通过静态候选表或全模块符号扫描解析的 API-set 契约结果视为非权威：槽值落在
/// 已加载模块内但与期望地址不匹配时记为 `Unknown`（最终返回 `None`），不再误报
/// 为 `Risk(Mismatch)`；槽值为 0 或落在所有已加载模块外仍按风险处理。
#[poly]
pub fn iat() -> Option<u64> {
    let Some(modules) = pe::enumerate_modules() else {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    };
    if modules.is_empty() {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    }
    if modules.len() > MAX_MODULES_IAT {
        return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
    }
    let order = prioritized_modules(&modules);
    let module_ranges = collect_module_ranges(&modules);
    let is_wow64 = detect_wow64();
    let mut cache: BTreeMap<usize, Option<LoadedExports>> = BTreeMap::new();
    let mut verified = 0usize;
    let mut risk = 0usize;
    let mut unknown = 0usize;
    let mut undecidable = false;
    let mut truncated = false;
    for index in order {
        let counts = check_iat_module(
            &modules[index],
            &modules,
            &module_ranges,
            &mut cache,
            is_wow64,
        );
        verified = verified.saturating_add(counts.verified);
        risk = risk.saturating_add(counts.risk);
        unknown = unknown.saturating_add(counts.unknown);
        undecidable |= counts.undecidable;
        truncated |= counts.truncated;
        if risk > 0 || truncated {
            break;
        }
    }
    if risk > 0 {
        return Some(crate::step_token(false, crate::scores::HOOK_WINDOWS_IAT));
    }
    if truncated {
        return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
    }
    if verified == 0 || unknown > 0 || undecidable {
        return None;
    }
    Some(crate::step_token(true, crate::scores::HOOK_WINDOWS_IAT))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(is_64: bool) -> PeHeaderScalars {
        let mut dirs = [DataDirectory::default(); 16];
        dirs[0] = DataDirectory {
            rva: 0x2000,
            size: 0x200,
        };
        PeHeaderScalars {
            is_pe32_plus: is_64,
            time_date_stamp: 0x1122_3344,
            size_of_image: 0x4000,
            size_of_headers: 0x400,
            image_base: 0x1_8000_0000,
            entry_point: 0,
            directories: dirs,
        }
    }

    fn minimal_pe(is_64: bool) -> Vec<u8> {
        let mut raw = vec![0u8; 0x800];
        raw[0..2].copy_from_slice(b"MZ");
        raw[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        raw[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        raw[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        raw[coff + 4..coff + 8].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        let optional_size: u16 = if is_64 { 0xF0 } else { 0xE0 };
        raw[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());
        let optional = coff + 20;
        if is_64 {
            raw[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
            raw[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
            raw[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        } else {
            raw[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
            raw[optional + 28..optional + 32].copy_from_slice(&0x4000_0000u32.to_le_bytes());
            raw[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
        }
        raw[optional + 56..optional + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        raw[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        let dir_rva = optional + if is_64 { 112 } else { 96 };
        raw[dir_rva..dir_rva + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        raw[dir_rva + 4..dir_rva + 8].copy_from_slice(&0x200u32.to_le_bytes());
        let section = optional + optional_size as usize;
        raw[section..section + 8].copy_from_slice(b".text\0\0\0");
        raw[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[section + 16..section + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());
        raw[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        raw
    }

    fn export_blob() -> (u32, Vec<u8>) {
        let export_rva = 0x2000u32;
        let mut blob = vec![0u8; 0x200];
        blob[16..20].copy_from_slice(&1u32.to_le_bytes()); // Base
        blob[20..24].copy_from_slice(&2u32.to_le_bytes()); // NumberOfFunctions
        blob[24..28].copy_from_slice(&3u32.to_le_bytes()); // NumberOfNames
        blob[28..32].copy_from_slice(&(export_rva + 40).to_le_bytes());
        blob[32..36].copy_from_slice(&(export_rva + 48).to_le_bytes());
        blob[36..40].copy_from_slice(&(export_rva + 64).to_le_bytes());
        let funcs = [export_rva + 0x120, 0x3000];
        for (index, rva) in funcs.iter().enumerate() {
            let off = 40 + index * 4;
            blob[off..off + 4].copy_from_slice(&rva.to_le_bytes());
        }
        let names = [export_rva + 0x170, export_rva + 0x180, export_rva + 0x190];
        for (index, rva) in names.iter().enumerate() {
            let off = 48 + index * 4;
            blob[off..off + 4].copy_from_slice(&rva.to_le_bytes());
        }
        let ordinals = [0u16, 1, 0];
        for (index, ordinal) in ordinals.iter().enumerate() {
            let off = 64 + index * 2;
            blob[off..off + 2].copy_from_slice(&ordinal.to_le_bytes());
        }
        blob[0x120..0x131].copy_from_slice(b"KERNELBASE.Foo\0\0\0");
        blob[0x170..0x174].copy_from_slice(b"Foo\0");
        blob[0x180..0x184].copy_from_slice(b"Bar\0");
        blob[0x190..0x199].copy_from_slice(b"AliasFoo\0");
        (export_rva, blob)
    }

    #[test]
    fn parse_pe_headers_and_rva_mapping() {
        for is_64 in [false, true] {
            let raw = minimal_pe(is_64);
            let headers = PeHeaderView::parse(&raw).unwrap();
            assert_eq!(headers.is_pe32_plus, is_64);
            assert_eq!(headers.time_date_stamp, 0xAABB_CCDD);
            assert_eq!(headers.size_of_image, 0x3000);
            assert_eq!(headers.size_of_headers, 0x400);
            assert_eq!(data_directory(&headers.scalars(), 0).rva, 0x2000);
            assert_eq!(headers.section_count(), 1);
            let expected_base = if is_64 { 0x1_4000_0000 } else { 0x4000_0000 };
            assert_eq!(headers.image_base, expected_base);
            assert_eq!(headers.rva_to_file_span(0x100), Some((0x100, 0x300)));
            assert_eq!(headers.rva_to_file_span(0x1100), Some((0x500, 0xF00)));
            assert_eq!(headers.rva_to_file_span(0x3000), None);
        }
        assert!(PeHeaderView::parse(b"MZ").is_none());
    }

    #[test]
    fn version_gate_checks_timestamp_size_and_width() {
        let memory = make_headers(true);
        let mut disk = make_headers(true);
        assert!(memory.version_gate_matches(&disk));
        disk.time_date_stamp += 1;
        assert!(!memory.version_gate_matches(&disk));
        disk.time_date_stamp -= 1;
        disk.size_of_image += 0x1000;
        assert!(!memory.version_gate_matches(&disk));
        disk.size_of_image -= 0x1000;
        disk.is_pe32_plus = false;
        assert!(!memory.version_gate_matches(&disk));
    }

    #[test]
    fn forwarder_target_and_apiset_parsing() {
        assert_eq!(
            parse_forwarder_target(b"KERNELBASE.CreateFileW"),
            Some(ForwarderTarget {
                module: b"KERNELBASE.dll".to_vec(),
                symbol: ForwarderSymbol::Name(b"CreateFileW".to_vec()),
            })
        );
        assert_eq!(
            parse_forwarder_target(b"ntdll.dll.RtlAllocateHeap"),
            Some(ForwarderTarget {
                module: b"ntdll.dll".to_vec(),
                symbol: ForwarderSymbol::Name(b"RtlAllocateHeap".to_vec()),
            })
        );
        assert_eq!(
            parse_forwarder_target(b"NTDLL.#42"),
            Some(ForwarderTarget {
                module: b"NTDLL.dll".to_vec(),
                symbol: ForwarderSymbol::Ordinal(42),
            })
        );
        assert_eq!(parse_forwarder_target(b"Broken"), None);
        assert_eq!(parse_forwarder_target(b".Foo"), None);
        assert_eq!(parse_forwarder_target(b"Foo."), None);
        assert_eq!(parse_forwarder_target(b"Foo.#x"), None);

        assert!(is_apiset_module_name(b"api-ms-win-core-file-l1-1-0.dll"));
        assert!(is_apiset_module_name(b"EXT-MS-WIN-ADVAPI32-L1-1-0.dll"));
        assert!(!is_apiset_module_name(b"kernel32.dll"));
        assert_eq!(
            apiset_host_candidates(b"api-ms-win-core-synch-l1-1-0.dll"),
            &[
                &b"kernelbase.dll"[..],
                &b"kernel32.dll"[..],
                &b"ntdll.dll"[..]
            ]
        );
        assert_eq!(
            apiset_host_candidates(b"api-ms-win-ntuser-window-l1-1-0.dll"),
            &[&b"user32.dll"[..]]
        );
        assert!(apiset_host_candidates(b"ext-ms-win-unknown-l1-1-0.dll").is_empty());
    }

    #[test]
    fn wow64_exemption_is_narrow() {
        assert!(!is_wow64_exempt(
            false,
            b"ntdll.dll",
            b"wow64.dll",
            b"Wow64Transition"
        ));
        assert!(is_wow64_exempt(
            true,
            b"ntdll.dll",
            b"wow64.dll",
            b"Wow64Transition"
        ));
        assert!(is_wow64_exempt(
            true,
            b"wow64win.dll",
            b"kernel32.dll",
            b"CreateFileW"
        ));
        // 仅凭 Wow64* 符号名不再豁免。
        assert!(!is_wow64_exempt(
            true,
            b"ntdll.dll",
            b"kernel32.dll",
            b"Wow64GetThreadContext"
        ));
        assert!(is_wow64_exempt(
            true,
            b"ntdll.dll",
            b"wow64cpu.dll",
            b"CreateFileW"
        ));
        // 非精确 wow64 前缀模块名不再豁免。
        assert!(!is_wow64_exempt(
            true,
            b"wow64-evil.dll",
            b"kernel32.dll",
            b"CreateFileW"
        ));
        assert!(!is_wow64_exempt(
            true,
            b"ntdll.dll",
            b"kernel32.dll",
            b"CreateFileW"
        ));
    }

    #[test]
    fn parse_exports_blob_handles_aliases_forwarders_and_errors() {
        let (rva, blob) = export_blob();
        let parsed = parse_exports_blob(rva, &blob).unwrap();
        assert_eq!(parsed.ordinal_base, 1);
        assert_eq!(parsed.ordinals.len(), 2);
        let first = parsed.lookup_ordinal(1).unwrap();
        assert_eq!(
            first.target,
            ExportTarget::Forwarder(b"KERNELBASE.Foo".to_vec())
        );
        assert_eq!(first.names, vec![b"Foo".to_vec(), b"AliasFoo".to_vec()]);
        assert!(parsed.lookup_name(b"AliasFoo").is_some());
        assert!(parsed.lookup_name(b"Foo").is_some());
        let second = parsed.lookup_name(b"Bar").unwrap();
        assert_eq!(second.ordinal, 2);
        assert_eq!(second.target, ExportTarget::Direct(0x3000));

        assert_eq!(
            parse_exports_blob(rva, &blob[..20]),
            Err(ExportParseError::TruncatedDirectory)
        );

        let mut bad_ordinal = blob.clone();
        bad_ordinal[64..66].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            parse_exports_blob(rva, &bad_ordinal),
            Err(ExportParseError::InvalidOrdinal)
        );

        let mut unterminated = blob.clone();
        for byte in &mut unterminated[0x170..0x200] {
            *byte = b'A';
        }
        assert_eq!(
            parse_exports_blob(rva, &unterminated),
            Err(ExportParseError::UnterminatedName)
        );

        let mut conflict = blob.clone();
        conflict[0x190..0x199].copy_from_slice(b"Foo\0\0\0\0\0\0");
        conflict[68..70].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            parse_exports_blob(rva, &conflict),
            Err(ExportParseError::DuplicateNameConflict)
        );

        let mut bad_forwarder = blob.clone();
        bad_forwarder[0x120..0x130].copy_from_slice(b"BROKENFORWARDER\0");
        assert_eq!(
            parse_exports_blob(rva, &bad_forwarder),
            Err(ExportParseError::InvalidForwarder)
        );

        let mut apiset = blob.clone();
        let text = b"api-ms-win-core-file-l1-1-0.CreateFileW\0";
        apiset[0x120..0x120 + text.len()].copy_from_slice(text);
        let parsed = parse_exports_blob(rva, &apiset).unwrap();
        assert!(matches!(
            parsed.lookup_ordinal(1).unwrap().target,
            ExportTarget::ApiSetForwarder(_)
        ));
    }

    #[test]
    fn eat_report_detects_meaningful_differences() {
        let (rva, blob) = export_blob();
        let memory = parse_exports_blob(rva, &blob).unwrap();
        let disk = memory.clone();
        let dir = DataDirectory {
            rva,
            size: blob.len() as u32,
        };
        let report = build_eat_report(dir, &memory, dir, &disk);
        assert!(report.is_clean());
        assert_eq!(report.compared_ordinals, 2);

        let mut case_changed = memory.clone();
        case_changed.ordinals[0].target = ExportTarget::Forwarder(b"kernelbase.foo".to_vec());
        assert!(build_eat_report(dir, &case_changed, dir, &disk).is_clean());

        let mut changed_target = memory.clone();
        changed_target.ordinals[1].target = ExportTarget::Direct(0x3004);
        let report = build_eat_report(dir, &changed_target, dir, &disk);
        assert!(matches!(
            report.differences.as_slice(),
            [EatDifference::Target { ordinal: 2, .. }]
        ));

        let mut extra_alias = memory.clone();
        extra_alias.ordinals[1].names.push(b"BarAlias".to_vec());
        let report = build_eat_report(dir, &extra_alias, dir, &disk);
        assert!(matches!(
            report.differences.as_slice(),
            [EatDifference::NameSet { ordinal: 2, .. }]
        ));

        let mut missing = disk.clone();
        missing.ordinals.remove(0);
        let report = build_eat_report(dir, &missing, dir, &disk);
        assert!(
            report
                .differences
                .iter()
                .any(|d| matches!(d, EatDifference::MissingInMemory { ordinal: 1, .. }))
        );
        let report = build_eat_report(dir, &memory, dir, &missing);
        assert!(
            report
                .differences
                .iter()
                .any(|d| matches!(d, EatDifference::MissingOnDisk { ordinal: 1, .. }))
        );

        let other_dir = DataDirectory {
            rva: rva + 0x10,
            size: dir.size + 4,
        };
        let report = build_eat_report(other_dir, &memory, dir, &disk);
        assert!(
            report
                .differences
                .iter()
                .any(|d| matches!(d, EatDifference::ExportDirectoryRva { .. }))
        );
        assert!(
            report
                .differences
                .iter()
                .any(|d| matches!(d, EatDifference::ExportDirectorySize { .. }))
        );
    }

    #[test]
    fn iat_slot_classification_covers_redirects_and_exemptions() {
        let ranges = [(0x1000usize, 0x2000usize), (0x3000, 0x4000)];
        let expected = [0x1100usize];
        assert_eq!(
            classify_iat_slot(0x1100, &expected, &ranges, false, false, true),
            IatSlotVerdict::Verified
        );
        assert_eq!(
            classify_iat_slot(0x1104, &expected, &ranges, false, false, true),
            IatSlotVerdict::Risk(IatSlotRisk::SameModuleRedirect)
        );
        assert_eq!(
            classify_iat_slot(0x3100, &expected, &ranges, false, false, true),
            IatSlotVerdict::Risk(IatSlotRisk::Mismatch)
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, false, false, true),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
        assert_eq!(
            classify_iat_slot(0, &expected, &ranges, false, false, true),
            IatSlotVerdict::Risk(IatSlotRisk::Zero)
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, true, false, true),
            IatSlotVerdict::Exempt
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, false, true, true),
            IatSlotVerdict::Exempt
        );
        assert_eq!(
            classify_iat_slot(0x1100, &[], &ranges, false, false, true),
            IatSlotVerdict::Unknown
        );
        assert_eq!(
            classify_iat_slot(0, &[], &ranges, false, false, true),
            IatSlotVerdict::Unknown
        );
        assert_eq!(
            classify_iat_slot(0x9000, &[], &ranges, false, false, true),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
    }

    #[test]
    fn non_authoritative_apiset_mismatch_is_unknown() {
        let ranges = [(0x1000usize, 0x2000usize), (0x3000, 0x4000)];
        let expected = [0x1100usize];
        // 启发式 ApiSet 解析：槽值落在其它已加载模块内但期望不匹配 -> 不可判定。
        assert_eq!(
            classify_iat_slot(0x3100, &expected, &ranges, false, false, false),
            IatSlotVerdict::Unknown
        );
        // 同模块内的非期望地址在非权威解析下也不直接报错误报。
        assert_eq!(
            classify_iat_slot(0x1104, &expected, &ranges, false, false, false),
            IatSlotVerdict::Unknown
        );
        // 期望命中仍为通过。
        assert_eq!(
            classify_iat_slot(0x1100, &expected, &ranges, false, false, false),
            IatSlotVerdict::Verified
        );
        // 0 或模块外地址在任何宿主解析下都不可能合法，仍按风险处理。
        assert_eq!(
            classify_iat_slot(0, &expected, &ranges, false, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::Zero)
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, false, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
        // 非权威解析返回空期望时：槽在模块内未知、模块外风险。
        assert_eq!(
            classify_iat_slot(0x1100, &[], &ranges, false, false, false),
            IatSlotVerdict::Unknown
        );
        assert_eq!(
            classify_iat_slot(0x9000, &[], &ranges, false, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
        // 非权威不影响豁免语义。
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, true, false, false),
            IatSlotVerdict::Exempt
        );
    }

    #[test]
    fn parse_pe_imports_skips_hint_and_delay_ranges_parse() {
        let mut raw = minimal_pe(true);
        let optional = 0x44 + 20;
        let dir_base = optional + 112;
        let put_u32 = |raw: &mut Vec<u8>, offset: usize, value: u32| {
            raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        let put_u64 = |raw: &mut Vec<u8>, offset: usize, value: u64| {
            raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        put_u32(&mut raw, dir_base + 8, 0x1100);
        put_u32(&mut raw, dir_base + 12, 0x28);
        put_u32(&mut raw, dir_base + 13 * 8, 0x1200);
        put_u32(&mut raw, dir_base + 13 * 8 + 4, 0x40);

        let desc = 0x500usize;
        put_u32(&mut raw, desc, 0x1140);
        put_u32(&mut raw, desc + 12, 0x1130);
        put_u32(&mut raw, desc + 16, 0x1160);
        raw[0x530..0x53D].copy_from_slice(b"kernel32.dll\0");
        put_u64(&mut raw, 0x540, 0x1180);
        put_u64(&mut raw, 0x548, 0x8000_0000_0000_0012);
        // IMAGE_IMPORT_BY_NAME: 2 字节 Hint + NUL 结尾名称。
        raw[0x580..0x582].copy_from_slice(&[0x34, 0x12]);
        raw[0x582..0x58E].copy_from_slice(b"CreateFileW\0");

        let delay = 0x600usize;
        put_u32(&mut raw, delay, 1);
        put_u32(&mut raw, delay + 12, 0x1240);
        put_u32(&mut raw, delay + 16, 0x1260);
        put_u64(&mut raw, 0x660, 1);
        put_u64(&mut raw, 0x668, 0);

        let headers = PeHeaderView::parse(&raw).unwrap();
        let image = PeFile::parse(&raw).unwrap();
        let mut imports = image.imports();
        let first = imports.next().unwrap();
        assert_eq!(first.module, b"kernel32.dll");
        assert_eq!(first.name, Some(&b"CreateFileW"[..]));
        assert_eq!(first.ordinal, None);
        assert_eq!(first.iat_rva, 0x1160);
        let second = imports.next().unwrap();
        assert_eq!(second.ordinal, Some(0x12));
        assert_eq!(second.iat_rva, 0x1168);
        assert!(!imports.truncated());
        assert_eq!(
            parse_delay_iat_ranges(&raw, &headers),
            vec![(0x1240, 0x1248)]
        );
    }

    #[test]
    fn delay_and_iat_ranges_are_half_open() {
        let ranges = [(0x2000u32, 0x2020u32)];
        assert!(rva_in_ranges(0x2000, &ranges));
        assert!(rva_in_ranges(0x201F, &ranges));
        assert!(!rva_in_ranges(0x2020, &ranges));
        assert!(!rva_in_ranges(0x1FFF, &ranges));
        assert_eq!(delay_rva(0, 1, 0x1000), None);
        assert_eq!(delay_rva(0x2050, 1, 0x1000), Some(0x2050));
        assert_eq!(delay_rva(0x3050, 0, 0x1000), Some(0x2050));
        assert_eq!(delay_rva(0x500, 0, 0x1000), None);
    }
}
