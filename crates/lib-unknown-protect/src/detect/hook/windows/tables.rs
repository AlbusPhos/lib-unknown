//! Windows EAT/IAT 表校验探针。
//!
//! 本模块提供两个独立探针：
//!
//! - [`eat()`]：比对已加载模块内存中的导出地址表（EAT）与磁盘镜像基线。
//!   除逐个序号比较函数地址外，还比较导出目录 RVA/大小、转发器目标与导出名
//!   别名集合；转发器比较忽略 ASCII 大小写，ApiSet 转发器按正常形态处理，
//!   同一序号下的多个导出别名不被视为风险。内存中的导出名表越界、序号越界、
//!   字符串未终止或重复名指向不同序号均按风险处理（磁盘基线异常则视为无法
//!   判定并跳过该模块）。
//! - [`iat()`]：遍历已加载模块的导入地址表（IAT），将每个槽值与从目标模块
//!   内存 EAT 自解析（并跟随转发器 / ApiSet 宿主）得到的期望地址集合比对。
//!   仅「槽值落在目标模块范围内」不足以通过，同模块内的重定向同样会命中风险。
//!   延迟加载（delay-load）槽不参与常规 IAT 校验；WOW64 已知兼容转发
//!   （`wow64*.dll` / `Wow64*` 符号）在 WOW64 进程中豁免。
//!
//! 两个探针都先做版本闸门（`SizeOfImage` / `TimeDateStamp` / PE 位数）；
//! 无法读取文件、内存或磁盘基线不可解析时跳过对应模块，全部模块都无法判定
//! 时返回 `None`。公开探针返回 `Option<u64>`：`Some(token)` 校验为 `true`
//! 表示通过、`false` 表示命中风险，`None` 表示无法判定，调用方不得将 `None`
//! 当作通过。
//!
//! 限制：ApiSet 映射使用常见系统前缀表；未知 ApiSet 会回退到「所有已加载模块
//! 导出解析结果唯一」的判定，仍无法唯一确定时按无法判定跳过。绑定导入与
//! 手工映射模块可能缺少可用磁盘基线而被跳过。

#![allow(dead_code)]

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

#[cfg(windows)]
use core::ffi::{CStr, c_void};
#[cfg(windows)]
use core::mem::size_of;
#[cfg(windows)]
use lib_unknown_hide::hide_bytes;
#[cfg(windows)]
use lib_unknown_opaque::opaque_true;
#[cfg(windows)]
use lib_unknown_sys::fs::OpenOptions;
#[cfg(windows)]
use lib_unknown_sys::io::{Read, Seek, SeekFrom};
#[cfg(windows)]
use lib_unknown_sys::os::win::path::WideStr;
#[cfg(windows)]
use lib_unknown_sys::resolve::resolve_now;

#[cfg(windows)]
use super::pe::{self, LoadedModule};

const MAX_EXPORT_COUNT: usize = 1 << 20;
const MAX_EXPORT_DIR_SIZE: u32 = 8 * 1024 * 1024;
const MAX_DISK_HEADER_BYTES: usize = 64 * 1024;
const MAX_MODULES_EAT: usize = 128;
const MAX_MODULES_IAT: usize = 64;
const MAX_IAT_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMPORT_DESCRIPTORS: usize = 512;
const MAX_THUNKS_PER_DLL: usize = 8192;
const MAX_FORWARDER_DEPTH: u8 = 8;
const MAX_NAME_BYTES: usize = 512;

/// PE 数据目录项（RVA + 大小）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DataDirectory {
    pub(crate) rva: u32,
    pub(crate) size: u32,
}

/// PE 节头中的本模块所需字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SectionHeader {
    pub(crate) name: [u8; 8],
    pub(crate) virtual_size: u32,
    pub(crate) virtual_address: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_pointer: u32,
    pub(crate) characteristics: u32,
}

/// 自解析得到的 PE 头信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeHeaders {
    pub(crate) is_64: bool,
    pub(crate) time_date_stamp: u32,
    pub(crate) size_of_image: u32,
    pub(crate) size_of_headers: u32,
    pub(crate) image_base: u64,
    pub(crate) dirs: [DataDirectory; 16],
    pub(crate) sections: Vec<SectionHeader>,
}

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

/// 取第 `index` 个数据目录项；越界返回零项。
#[poly]
pub(crate) fn data_directory(headers: &PeHeaders, index: usize) -> DataDirectory {
    headers.dirs.get(index).copied().unwrap_or_default()
}

/// 解析 PE 头与节表。仅接受 PE32（`0x10b`）与 PE32+（`0x20b`）。
#[poly]
pub(crate) fn parse_pe_headers(raw: &[u8]) -> Option<PeHeaders> {
    if raw.len() < 0x40 || read_u16_at(raw, 0)? != 0x5A4D {
        return None;
    }
    let e_lfanew = read_u32_at(raw, 0x3C)? as usize;
    let pe_end = e_lfanew.checked_add(24)?;
    if pe_end > raw.len() || raw.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let num_sections = read_u16_at(raw, coff + 2)? as usize;
    let time_date_stamp = read_u32_at(raw, coff + 4)?;
    let optional_size = read_u16_at(raw, coff + 16)? as usize;
    if num_sections > 512 || optional_size < 2 {
        return None;
    }
    let optional = coff + 20;
    let optional_end = optional.checked_add(optional_size)?;
    if optional_end > raw.len() {
        return None;
    }
    let magic = read_u16_at(raw, optional)?;
    let (is_64, min_optional, num_dirs_offset, dirs_offset) = match magic {
        0x10B => (false, 96usize, 92usize, 96usize),
        0x20B => (true, 112usize, 108usize, 112usize),
        _ => return None,
    };
    if optional_size < min_optional {
        return None;
    }
    let image_base = if is_64 {
        read_u64_at(raw, optional + 24)?
    } else {
        read_u32_at(raw, optional + 28)? as u64
    };
    let size_of_image = read_u32_at(raw, optional + 56)?;
    let size_of_headers = read_u32_at(raw, optional + 60)?;
    let num_dirs = (read_u32_at(raw, optional + num_dirs_offset)? as usize).min(16);
    let mut dirs = [DataDirectory::default(); 16];
    for (index, dir) in dirs.iter_mut().enumerate().take(num_dirs) {
        let offset = optional
            .checked_add(dirs_offset)?
            .checked_add(index.checked_mul(8)?)?;
        if offset.checked_add(8)? > optional_end {
            break;
        }
        *dir = DataDirectory {
            rva: read_u32_at(raw, offset)?,
            size: read_u32_at(raw, offset + 4)?,
        };
    }
    let section_table = optional.checked_add(optional_size)?;
    let section_bytes = num_sections.checked_mul(40)?;
    if section_table.checked_add(section_bytes)? > raw.len() {
        return None;
    }
    let mut sections = Vec::with_capacity(num_sections);
    for index in 0..num_sections {
        let offset = section_table + index * 40;
        let name_slice = raw.get(offset..offset + 8)?;
        let mut name = [0u8; 8];
        name.copy_from_slice(name_slice);
        sections.push(SectionHeader {
            name,
            virtual_size: read_u32_at(raw, offset + 8)?,
            virtual_address: read_u32_at(raw, offset + 12)?,
            raw_size: read_u32_at(raw, offset + 16)?,
            raw_pointer: read_u32_at(raw, offset + 20)?,
            characteristics: read_u32_at(raw, offset + 36)?,
        });
    }
    Some(PeHeaders {
        is_64,
        time_date_stamp,
        size_of_image,
        size_of_headers,
        image_base,
        dirs,
        sections,
    })
}

/// 把一个 RVA 映射为文件偏移与从该位置起在原始数据中连续可用的字节数。
#[poly]
pub(crate) fn rva_to_file_span(headers: &PeHeaders, rva: u32) -> Option<(u64, usize)> {
    if rva < headers.size_of_headers {
        let avail = headers.size_of_headers.checked_sub(rva)? as usize;
        return Some((rva as u64, avail));
    }
    for section in &headers.sections {
        let mapped_size = section.virtual_size.max(section.raw_size);
        let end = section.virtual_address.checked_add(mapped_size)?;
        if rva < section.virtual_address || rva >= end {
            continue;
        }
        let delta = rva - section.virtual_address;
        if delta >= section.raw_size {
            return None;
        }
        let file_offset = section.raw_pointer.checked_add(delta)? as u64;
        let avail = (section.raw_size - delta) as usize;
        return Some((file_offset, avail));
    }
    None
}

/// 版本闸门：内存与磁盘镜像的时间戳、映像大小与 PE 位数必须一致。
#[poly]
pub(crate) fn version_gate_matches(memory: &PeHeaders, disk: &PeHeaders) -> bool {
    memory.time_date_stamp == disk.time_date_stamp
        && memory.size_of_image == disk.size_of_image
        && memory.is_64 == disk.is_64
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
    if num_functions as usize > MAX_EXPORT_COUNT || num_names as usize > MAX_EXPORT_COUNT {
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

/// 导入名称表项（名称 RVA 或序号）。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ImportThunkRef {
    NameRva(u32),
    Ordinal(u16),
}

/// 解析后的导入描述符。
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedImportDescriptor {
    dll: Vec<u8>,
    first_thunk: u32,
    thunks: Vec<ImportThunkRef>,
}

/// 模块导入信息与延迟加载 IAT 槽范围。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ParsedImports {
    descriptors: Vec<ParsedImportDescriptor>,
    delay_iat_ranges: Vec<(u32, u32)>,
}

#[poly]
fn decode_import_thunk(value: u64, is_64: bool) -> Option<ImportThunkRef> {
    if value == 0 {
        return None;
    }
    let ordinal_flag = if is_64 { 1u64 << 63 } else { 1u64 << 31 };
    if value & ordinal_flag != 0 {
        Some(ImportThunkRef::Ordinal((value & 0xFFFF) as u16))
    } else {
        let rva = (value & 0x7FFF_FFFF) as u32;
        if rva == 0 {
            None
        } else {
            Some(ImportThunkRef::NameRva(rva))
        }
    }
}

/// 从磁盘原始文件切片中按 RVA 取一段字节。
#[poly]
fn disk_slice<'a>(raw: &'a [u8], headers: &PeHeaders, rva: u32, len: usize) -> Option<&'a [u8]> {
    let (offset, avail) = rva_to_file_span(headers, rva)?;
    if avail < len {
        return None;
    }
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(len)?;
    raw.get(start..end)
}

/// 从磁盘原始文件切片中读取 NUL 结尾字符串。
#[poly]
fn disk_cstring(raw: &[u8], headers: &PeHeaders, rva: u32, max_len: usize) -> Option<Vec<u8>> {
    let (offset, avail) = rva_to_file_span(headers, rva)?;
    let limit = avail.min(max_len);
    let start = usize::try_from(offset).ok()?;
    let tail = raw.get(start..start.checked_add(limit)?)?;
    let nul = tail.iter().position(|&byte| byte == 0)?;
    Some(tail[..nul].to_vec())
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
fn parse_delay_iat_ranges(raw: &[u8], headers: &PeHeaders) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let directory = data_directory(headers, 13);
    if directory.rva == 0 || directory.size == 0 {
        return ranges;
    }
    let ptr_size = if headers.is_64 { 8usize } else { 4usize };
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
            let value = if headers.is_64 {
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

/// 从完整磁盘 PE 文件字节解析常规导入表与延迟导入 IAT 范围。
#[poly]
fn parse_imports_from_raw(raw: &[u8], headers: &PeHeaders) -> Option<ParsedImports> {
    let mut descriptors = Vec::new();
    let import_dir = data_directory(headers, 1);
    if import_dir.rva != 0 && import_dir.size != 0 {
        let ptr_size = if headers.is_64 { 8usize } else { 4usize };
        let dir_entries = (import_dir.size as usize) / 20;
        let max_desc = dir_entries.clamp(1, MAX_IMPORT_DESCRIPTORS);
        let mut terminated = false;
        for index in 0..max_desc {
            let desc_rva = import_dir.rva.checked_add((index * 20) as u32)?;
            let bytes = disk_slice(raw, headers, desc_rva, 20)?;
            if bytes.iter().all(|&byte| byte == 0) {
                terminated = true;
                break;
            }
            let original_first = read_u32_at(bytes, 0)?;
            let name_rva = read_u32_at(bytes, 12)?;
            let first_thunk = read_u32_at(bytes, 16)?;
            if name_rva == 0 || first_thunk == 0 {
                return None;
            }
            let dll = disk_cstring(raw, headers, name_rva, MAX_NAME_BYTES)?;
            if dll.is_empty() {
                return None;
            }
            let int_rva = if original_first != 0 {
                original_first
            } else {
                first_thunk
            };
            let mut thunks = Vec::new();
            let mut thunk_terminated = false;
            for thunk_index in 0..MAX_THUNKS_PER_DLL {
                let entry_rva = int_rva.checked_add((thunk_index * ptr_size) as u32)?;
                let entry = disk_slice(raw, headers, entry_rva, ptr_size)?;
                let value = if headers.is_64 {
                    read_u64_at(entry, 0)?
                } else {
                    read_u32_at(entry, 0)? as u64
                };
                if value == 0 {
                    thunk_terminated = true;
                    break;
                }
                thunks.push(decode_import_thunk(value, headers.is_64)?);
            }
            if !thunk_terminated {
                return None;
            }
            descriptors.push(ParsedImportDescriptor {
                dll,
                first_thunk,
                thunks,
            });
        }
        if !terminated && dir_entries > MAX_IMPORT_DESCRIPTORS {
            return None;
        }
    }
    let delay_iat_ranges = parse_delay_iat_ranges(raw, headers);
    Some(ParsedImports {
        descriptors,
        delay_iat_ranges,
    })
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
#[poly]
fn classify_iat_slot(
    slot: usize,
    expected: &[usize],
    module_ranges: &[(usize, usize)],
    is_delay: bool,
    wow64_exempt: bool,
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
    if expected
        .iter()
        .any(|&address| range_index_containing(module_ranges, address) == Some(slot_module))
    {
        IatSlotVerdict::Risk(IatSlotRisk::SameModuleRedirect)
    } else {
        IatSlotVerdict::Risk(IatSlotRisk::Mismatch)
    }
}

/// WOW64 已知兼容模块（`wow64*.dll`）。
#[poly]
fn is_wow64_compat_module(name: &[u8]) -> bool {
    let lower = ascii_lowercase(module_basename(name));
    lower.starts_with(b"wow64") && lower.ends_with(b".dll")
}

/// WOW64 导入豁免：仅 WOW64 进程中的 WOW64 兼容模块或 `Wow64*` 符号。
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
    if is_wow64_compat_module(source_module) || is_wow64_compat_module(target_dll) {
        return true;
    }
    let symbol = ascii_lowercase(symbol_name);
    symbol.starts_with(b"wow64")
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
type ReadProcessMemoryFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, usize, *mut usize) -> i32;
#[cfg(windows)]
type IsWow64ProcessFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;

/// 通过 `resolve_now` 解析一个系统导出函数指针。
///
/// # Safety
///
/// 调用方必须保证 `T` 与该符号真实 ABI 签名一致。
#[cfg(windows)]
#[poly]
pub(crate) unsafe fn resolve_win_fn<T: Copy>(name: &[u8]) -> Option<T> {
    debug_assert_eq!(size_of::<T>(), size_of::<*const ()>());
    let cname = CStr::from_bytes_with_nul(name).ok()?;
    // SAFETY: 调用方保证 `T` 与符号签名一致；名称已校验为 NUL 结尾 C 字符串。
    unsafe { resolve_now(cname) }
}

/// 读取当前进程内存到 `out`，返回实际读取字节数。
#[cfg(windows)]
#[poly]
pub(crate) fn read_process_memory(addr: usize, out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    // SAFETY: 系统导出 `GetCurrentProcess` 与函数指针类型签名一致。
    let get_current: GetCurrentProcessFn =
        unsafe { resolve_win_fn(&hide_bytes!(b"GetCurrentProcess\0"))? };
    // SAFETY: 系统导出 `ReadProcessMemory` 与函数指针类型签名一致。
    let read_memory: ReadProcessMemoryFn =
        unsafe { resolve_win_fn(&hide_bytes!(b"ReadProcessMemory\0"))? };
    let mut read = 0usize;
    // SAFETY: 伪句柄来自 `GetCurrentProcess`；`out` 是有效可写缓冲区；目标地址
    // 不可读时 `ReadProcessMemory` 返回 0 而不会触发访问冲突。
    let ok = unsafe {
        read_memory(
            get_current(),
            addr as *const c_void,
            out.as_mut_ptr().cast(),
            out.len(),
            &mut read,
        )
    };
    (ok != 0).then_some(read)
}

/// 读取当前进程内存并要求读满 `out`。
#[cfg(windows)]
#[poly]
pub(crate) fn read_process_memory_exact(addr: usize, out: &mut [u8]) -> bool {
    read_process_memory(addr, out) == Some(out.len())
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
    pub(crate) headers: PeHeaders,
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
        let headers = parse_pe_headers(&header)?;
        Some(Self { file, len, headers })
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
        let (offset, avail) = rva_to_file_span(&self.headers, rva)?;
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
        let (offset, avail) = rva_to_file_span(&self.headers, rva)?;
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
    exports: ParsedExports,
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
    let headers = parse_pe_headers(&header)?;
    let directory = data_directory(&headers, 0);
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
        exports,
    })
}

#[cfg(windows)]
#[poly]
fn resolve_ordinal_target(
    modules: &[LoadedModule],
    cache: &mut BTreeMap<Vec<u8>, Option<LoadedExports>>,
    base: usize,
    size_of_image: u32,
    entry: &ExportOrdinal,
    depth: u8,
) -> Option<Vec<usize>> {
    match &entry.target {
        ExportTarget::Unused => None,
        ExportTarget::Direct(rva) => {
            if *rva == 0 || *rva >= size_of_image {
                return None;
            }
            let address = base.checked_add(*rva as usize)?;
            Some(vec![address])
        }
        ExportTarget::Forwarder(bytes) | ExportTarget::ApiSetForwarder(bytes) => {
            let target = parse_forwarder_target(bytes)?;
            let lookup = match target.symbol {
                ForwarderSymbol::Name(name) => ExportLookup::Name(name),
                ForwarderSymbol::Ordinal(ordinal) => ExportLookup::Ordinal(ordinal as u32),
            };
            resolve_symbol_in_modules(modules, cache, &target.module, &lookup, depth + 1)
        }
    }
}

#[cfg(windows)]
#[poly]
fn resolve_export_in_loaded(
    modules: &[LoadedModule],
    module: &LoadedModule,
    cache: &mut BTreeMap<Vec<u8>, Option<LoadedExports>>,
    symbol: &ExportLookup,
    depth: u8,
) -> Option<Vec<usize>> {
    if depth > MAX_FORWARDER_DEPTH {
        return None;
    }
    let key = ascii_lowercase(module_basename(module_base_name(module)));
    if !cache.contains_key(&key) {
        let loaded = load_module_exports(module);
        cache.insert(key.clone(), loaded);
    }
    let (base, size_of_image, entry) = {
        let loaded = cache.get(&key)?.as_ref()?;
        let entry = match symbol {
            ExportLookup::Name(name) => loaded.exports.lookup_name(name).cloned(),
            ExportLookup::Ordinal(ordinal) => loaded.exports.lookup_ordinal(*ordinal).cloned(),
        }?;
        (loaded.base, loaded.size_of_image, entry)
    };
    resolve_ordinal_target(modules, cache, base, size_of_image, &entry, depth)
}

#[cfg(windows)]
#[poly]
fn resolve_symbol_in_modules(
    modules: &[LoadedModule],
    cache: &mut BTreeMap<Vec<u8>, Option<LoadedExports>>,
    module_name: &[u8],
    symbol: &ExportLookup,
    depth: u8,
) -> Option<Vec<usize>> {
    if depth > MAX_FORWARDER_DEPTH {
        return None;
    }
    let base_name = module_basename(module_name);
    if let Some(module) = find_module_named(modules, base_name) {
        return resolve_export_in_loaded(modules, module, cache, symbol, depth);
    }
    let candidates = apiset_host_candidates(base_name);
    if !candidates.is_empty() {
        let mut addresses = Vec::new();
        for candidate in candidates {
            let Some(module) = find_module_named(modules, candidate) else {
                continue;
            };
            if let Some(found) = resolve_export_in_loaded(modules, module, cache, symbol, depth) {
                for address in found {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
            }
        }
        if !addresses.is_empty() {
            return Some(addresses);
        }
        return None;
    }
    if is_apiset_module_name(base_name) {
        let mut addresses = Vec::new();
        for module in modules {
            if let Some(found) = resolve_export_in_loaded(modules, module, cache, symbol, depth) {
                for address in found {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                if addresses.len() > 1 {
                    return None;
                }
            }
        }
        if addresses.len() == 1 {
            return Some(addresses);
        }
    }
    None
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
    let Some(memory_headers) = parse_pe_headers(&memory_header) else {
        return EatModuleVerdict::Unavailable;
    };
    let Some(mut disk) = DiskImage::open(module) else {
        return EatModuleVerdict::Unavailable;
    };
    let disk_headers = disk.headers.clone();
    if !version_gate_matches(&memory_headers, &disk_headers) {
        return EatModuleVerdict::Unavailable;
    }
    let memory_dir = data_directory(&memory_headers, 0);
    let disk_dir = data_directory(&disk_headers, 0);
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
}

#[cfg(windows)]
#[poly]
fn check_iat_module(
    module: &LoadedModule,
    modules: &[LoadedModule],
    module_ranges: &[(usize, usize)],
    cache: &mut BTreeMap<Vec<u8>, Option<LoadedExports>>,
    is_wow64: bool,
) -> IatCounts {
    let mut counts = IatCounts::default();
    let Some(raw) = read_module_file(module, MAX_IAT_FILE_BYTES) else {
        return counts;
    };
    let header_bytes = raw.len().min(MAX_DISK_HEADER_BYTES);
    let Some(disk_headers) = parse_pe_headers(&raw[..header_bytes]) else {
        return counts;
    };
    if module.size < 0x40 {
        return counts;
    }
    let header_len = module.size.min(0x2000);
    let mut memory_header = vec![0u8; header_len];
    if !read_process_memory_exact(module.base, &mut memory_header) {
        return counts;
    }
    let Some(memory_headers) = parse_pe_headers(&memory_header) else {
        return counts;
    };
    if !version_gate_matches(&memory_headers, &disk_headers) {
        return counts;
    }
    let Some(parsed) = parse_imports_from_raw(&raw, &disk_headers) else {
        return counts;
    };
    if parsed.descriptors.is_empty() {
        return counts;
    }
    let ptr_size = if disk_headers.is_64 { 8usize } else { 4usize };
    let source_name = module_base_name(module);
    for descriptor in &parsed.descriptors {
        let slot_count = descriptor.thunks.len();
        if slot_count == 0 {
            continue;
        }
        let Some(total_bytes) = slot_count.checked_mul(ptr_size) else {
            counts.unknown += slot_count;
            continue;
        };
        let Some(iat_address) = module.base.checked_add(descriptor.first_thunk as usize) else {
            counts.unknown += slot_count;
            continue;
        };
        let mut iat_bytes = vec![0u8; total_bytes];
        if !read_process_memory_exact(iat_address, &mut iat_bytes) {
            counts.unknown += slot_count;
            continue;
        }
        for (index, thunk) in descriptor.thunks.iter().enumerate() {
            let Some(iat_rva) = descriptor
                .first_thunk
                .checked_add((index * ptr_size) as u32)
            else {
                counts.unknown += 1;
                continue;
            };
            let slot = if ptr_size == 8 {
                match read_u64_at(&iat_bytes, index * 8) {
                    Some(value) => value as usize,
                    None => {
                        counts.unknown += 1;
                        continue;
                    }
                }
            } else {
                match read_u32_at(&iat_bytes, index * 4) {
                    Some(value) => value as usize,
                    None => {
                        counts.unknown += 1;
                        continue;
                    }
                }
            };
            let lookup = match thunk {
                ImportThunkRef::Ordinal(ordinal) => ExportLookup::Ordinal(*ordinal as u32),
                ImportThunkRef::NameRva(rva) => {
                    let Some(name) = disk_cstring(&raw, &disk_headers, *rva, MAX_NAME_BYTES) else {
                        counts.unknown += 1;
                        continue;
                    };
                    ExportLookup::Name(name)
                }
            };
            let symbol_bytes: &[u8] = match &lookup {
                ExportLookup::Name(name) => name.as_slice(),
                ExportLookup::Ordinal(_) => &[],
            };
            let delay = rva_in_ranges(iat_rva, &parsed.delay_iat_ranges);
            let wow64_exempt =
                is_wow64_exempt(is_wow64, source_name, &descriptor.dll, symbol_bytes);
            if delay || wow64_exempt {
                counts.exempt += 1;
                continue;
            }
            let expected = resolve_symbol_in_modules(modules, cache, &descriptor.dll, &lookup, 0)
                .unwrap_or_default();
            match classify_iat_slot(slot, &expected, module_ranges, false, false) {
                IatSlotVerdict::Verified => counts.verified += 1,
                IatSlotVerdict::Risk(_) => counts.risk += 1,
                IatSlotVerdict::Exempt => counts.exempt += 1,
                IatSlotVerdict::Unknown => counts.unknown += 1,
            }
        }
    }
    counts
}

/// 校验已加载模块内存导出表（EAT）与磁盘基线。
///
/// 返回 `Some(token)` 时，校验令牌为 `true` 表示未发现导出表差异，`false`
/// 表示导出目录、函数地址、转发器或导出名表存在差异 / 内存导出表异常；
/// 非 Windows 目标、无法枚举模块、所有模块都缺少可用基线时返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn eat() -> Option<u64> {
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
        for module in modules.iter().take(MAX_MODULES_EAT) {
            match check_eat_module(module) {
                EatModuleVerdict::Clean => decided += 1,
                EatModuleVerdict::Risk => {
                    decided += 1;
                    risk = true;
                    break;
                }
                EatModuleVerdict::Unavailable => {}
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

/// 校验已加载模块导入地址表（IAT）槽值是否与自解析 EAT 期望地址一致。
///
/// 优先检查 `ntdll` / `kernel32` / `kernelbase` / `user32` / `winhttp` /
/// `wininet` / `ws2_32` 等常见模块，再检查其余模块。返回 `Some(token)` 时，
/// 校验令牌为 `true` 表示全部可判定槽值均与期望地址一致，`false` 表示存在
/// 槽值为空、越界、同模块重定向或指向非期望模块的导入；延迟加载槽与
/// WOW64 兼容转发被豁免。非 Windows 目标、无法枚举模块或无任何可判定槽时
/// 返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn iat() -> Option<u64> {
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
        let order = prioritized_modules(&modules);
        let module_ranges = collect_module_ranges(&modules);
        let is_wow64 = detect_wow64();
        let mut cache: BTreeMap<Vec<u8>, Option<LoadedExports>> = BTreeMap::new();
        let mut verified = 0usize;
        let mut risk = 0usize;
        for index in order {
            let counts = check_iat_module(
                &modules[index],
                &modules,
                &module_ranges,
                &mut cache,
                is_wow64,
            );
            verified += counts.verified;
            risk += counts.risk;
            if risk > 0 {
                break;
            }
        }
        if risk == 0 && verified == 0 {
            return None;
        }
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(risk == 0));
        Some(ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(is_64: bool) -> PeHeaders {
        let mut dirs = [DataDirectory::default(); 16];
        dirs[0] = DataDirectory {
            rva: 0x2000,
            size: 0x200,
        };
        PeHeaders {
            is_64,
            time_date_stamp: 0x1122_3344,
            size_of_image: 0x4000,
            size_of_headers: 0x400,
            image_base: 0x1_8000_0000,
            dirs,
            sections: vec![SectionHeader {
                name: *b".text\0\0\0",
                virtual_size: 0x1000,
                virtual_address: 0x1000,
                raw_size: 0x1000,
                raw_pointer: 0x400,
                characteristics: 0x6000_0020,
            }],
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
            let headers = parse_pe_headers(&raw).unwrap();
            assert_eq!(headers.is_64, is_64);
            assert_eq!(headers.time_date_stamp, 0xAABB_CCDD);
            assert_eq!(headers.size_of_image, 0x3000);
            assert_eq!(headers.size_of_headers, 0x400);
            assert_eq!(data_directory(&headers, 0).rva, 0x2000);
            assert_eq!(headers.sections.len(), 1);
            let expected_base = if is_64 { 0x1_4000_0000 } else { 0x4000_0000 };
            assert_eq!(headers.image_base, expected_base);
            assert_eq!(rva_to_file_span(&headers, 0x100), Some((0x100, 0x300)));
            assert_eq!(rva_to_file_span(&headers, 0x1100), Some((0x500, 0xF00)));
            assert_eq!(rva_to_file_span(&headers, 0x3000), None);
        }
        assert!(parse_pe_headers(b"MZ").is_none());
    }

    #[test]
    fn version_gate_checks_timestamp_size_and_width() {
        let memory = make_headers(true);
        let mut disk = make_headers(true);
        assert!(version_gate_matches(&memory, &disk));
        disk.time_date_stamp += 1;
        assert!(!version_gate_matches(&memory, &disk));
        disk.time_date_stamp -= 1;
        disk.size_of_image += 0x1000;
        assert!(!version_gate_matches(&memory, &disk));
        disk.size_of_image -= 0x1000;
        disk.is_64 = false;
        assert!(!version_gate_matches(&memory, &disk));
    }

    #[test]
    fn decode_import_thunks_handles_ordinals_and_names() {
        assert_eq!(decode_import_thunk(0, true), None);
        assert_eq!(
            decode_import_thunk(0x8000_0000_0000_1234, true),
            Some(ImportThunkRef::Ordinal(0x1234))
        );
        assert_eq!(
            decode_import_thunk(0x8000_1234, false),
            Some(ImportThunkRef::Ordinal(0x1234))
        );
        assert_eq!(
            decode_import_thunk(0x1234, true),
            Some(ImportThunkRef::NameRva(0x1234))
        );
        assert_eq!(
            decode_import_thunk(0x7FFF_1234, false),
            Some(ImportThunkRef::NameRva(0x7FFF_1234))
        );
        assert_eq!(
            decode_import_thunk(0x8000_0000_0000_0000, true),
            Some(ImportThunkRef::Ordinal(0))
        );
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
        assert!(is_wow64_exempt(
            true,
            b"ntdll.dll",
            b"kernel32.dll",
            b"Wow64GetThreadContext"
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
            classify_iat_slot(0x1100, &expected, &ranges, false, false),
            IatSlotVerdict::Verified
        );
        assert_eq!(
            classify_iat_slot(0x1104, &expected, &ranges, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::SameModuleRedirect)
        );
        assert_eq!(
            classify_iat_slot(0x3100, &expected, &ranges, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::Mismatch)
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
        assert_eq!(
            classify_iat_slot(0, &expected, &ranges, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::Zero)
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, true, false),
            IatSlotVerdict::Exempt
        );
        assert_eq!(
            classify_iat_slot(0x9000, &expected, &ranges, false, true),
            IatSlotVerdict::Exempt
        );
        assert_eq!(
            classify_iat_slot(0x1100, &[], &ranges, false, false),
            IatSlotVerdict::Unknown
        );
        assert_eq!(
            classify_iat_slot(0, &[], &ranges, false, false),
            IatSlotVerdict::Unknown
        );
        assert_eq!(
            classify_iat_slot(0x9000, &[], &ranges, false, false),
            IatSlotVerdict::Risk(IatSlotRisk::OutsideModules)
        );
    }

    #[test]
    fn parse_imports_from_raw_reads_descriptors_and_delay_ranges() {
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
        raw[0x580..0x58C].copy_from_slice(b"CreateFileW\0");

        let delay = 0x600usize;
        put_u32(&mut raw, delay, 1);
        put_u32(&mut raw, delay + 12, 0x1240);
        put_u32(&mut raw, delay + 16, 0x1260);
        put_u64(&mut raw, 0x660, 1);
        put_u64(&mut raw, 0x668, 0);

        let headers = parse_pe_headers(&raw).unwrap();
        let parsed = parse_imports_from_raw(&raw, &headers).unwrap();
        assert_eq!(parsed.descriptors.len(), 1);
        let descriptor = &parsed.descriptors[0];
        assert_eq!(descriptor.dll, b"kernel32.dll");
        assert_eq!(descriptor.first_thunk, 0x1160);
        assert_eq!(
            descriptor.thunks,
            vec![
                ImportThunkRef::NameRva(0x1180),
                ImportThunkRef::Ordinal(0x12)
            ]
        );
        assert_eq!(parsed.delay_iat_ranges, vec![(0x1240, 0x1248)]);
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
