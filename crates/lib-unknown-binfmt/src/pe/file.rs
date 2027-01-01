// SPDX-License-Identifier: MPL-2.0

//! 磁盘字节视图的 PE32 / PE32+ 解析。
//!
//! 本模块只做平台无关的 PE32 / PE32+ 解析（合成字节可在 Linux 上单测），包括
//! DOS/NT 头、可选头、节表、RVA→文件偏移、导出表、导入表与基址重定位表；
//! 不含任何系统调用或 Windows PEB 读取。

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

use super::view::{DataDirectory, PeHeaderView, PeSection, Relocation};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

const MAX_EXPORT_FUNCTIONS: usize = 65_536;
const MAX_EXPORT_NAMES: usize = 65_536;
const MAX_EXPORT_NAME_LEN: usize = 512;
const MAX_IMPORT_DESCRIPTORS: usize = 2048;
const MAX_IMPORT_THUNKS: usize = 65_536;
const MAX_TOTAL_IMPORTS: usize = 262_144;
const MAX_RELOCATION_BLOCKS: usize = 65_536;
const MAX_RELOCATIONS: usize = 262_144;
/// 拥有型 PE 解析复制的名称总字节数预算。
const MAX_OWNED_NAME_BYTES: usize = 4 * 1024 * 1024;

/// 轻量 PE 头与节表视图（用于内存中头部读取与版本闸门）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeHeaders {
    /// 是否为 PE32+。
    pub is_pe32_plus: bool,
    /// COFF 时间戳。
    pub time_date_stamp: u32,
    /// 映像大小。
    pub size_of_image: u32,
    /// 头大小。
    pub size_of_headers: u32,
    /// 映像首选基址。
    pub image_base: u64,
    /// 入口点 RVA。
    pub entry_point: u32,
    /// 16 个数据目录项（缺失项为零）。
    pub directories: [DataDirectory; 16],
    /// 节表。
    pub sections: Vec<PeSection>,
}

impl PeHeaders {
    /// 返回指定数据目录项；索引越界返回零项。
    #[must_use]
    #[poly]
    pub fn data_directory(&self, index: usize) -> DataDirectory {
        self.directories.get(index).copied().unwrap_or_default()
    }

    /// 按名称查找节区（名称按 ASCII 精确比较，例如 `b".text"`）。
    #[must_use]
    #[poly]
    pub fn section_by_name(&self, name: &[u8]) -> Option<&PeSection> {
        self.sections
            .iter()
            .find(|section| section.name_bytes() == name)
    }

    /// 将 RVA 映射为文件绝对偏移与从该位置起连续可用的字节数。
    ///
    /// 头部区域（`rva < SizeOfHeaders`）映射为同值偏移；节区按
    /// `PointerToRawData + (rva - VirtualAddress)` 映射，超出该节
    /// `SizeOfRawData` 时返回 `None`。
    #[must_use]
    #[poly]
    pub fn rva_to_file_span(&self, rva: u32) -> Option<(u64, usize)> {
        if rva < self.size_of_headers {
            let available = self.size_of_headers.checked_sub(rva)? as usize;
            return Some((u64::from(rva), available));
        }
        for section in &self.sections {
            let mapped_size = section.virtual_size.max(section.raw_size);
            let end = section.virtual_address.checked_add(mapped_size)?;
            if rva < section.virtual_address || rva >= end {
                continue;
            }
            let delta = rva - section.virtual_address;
            if delta >= section.raw_size {
                return None;
            }
            let file_offset = section.raw_offset.checked_add(delta)?;
            let available = (section.raw_size - delta) as usize;
            return Some((u64::from(file_offset), available));
        }
        None
    }
}

/// 版本闸门：内存与磁盘镜像的时间戳、映像大小与 PE 位数必须一致。
#[must_use]
#[poly]
pub fn version_gate_matches(memory: &PeHeaders, disk: &PeHeaders) -> bool {
    memory.time_date_stamp == disk.time_date_stamp
        && memory.size_of_image == disk.size_of_image
        && memory.is_pe32_plus == disk.is_pe32_plus
}

/// 单条导入记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportInfo {
    /// 导入模块名。
    pub module: String,
    /// 按名导入的名称。
    pub name: Option<String>,
    /// 按序号导入的序号。
    pub ordinal: Option<u16>,
    /// IAT 槽 RVA。
    pub iat_rva: u32,
}

/// 解析后的 PE 镜像（拥有原始字节）。
#[derive(Clone, Debug)]
pub struct PeImage {
    /// 原始文件字节。
    pub raw: Vec<u8>,
    /// 是否为 PE32+。
    pub is_pe32_plus: bool,
    /// 映像首选基址。
    pub image_base: u64,
    /// 映像大小。
    pub size_of_image: u32,
    /// 头大小。
    pub size_of_headers: u32,
    /// COFF 时间戳。
    pub time_date_stamp: u32,
    /// 入口点 RVA。
    pub entry_point: u32,
    /// 节表。
    pub sections: Vec<PeSection>,
    /// 16 个数据目录项（缺失项为零）。
    pub directories: [DataDirectory; 16],
    /// 导出列表。
    pub exports: Vec<ExportInfo>,
    /// 导入列表。
    pub imports: Vec<ImportInfo>,
    /// 导入表解析是否遇到截断/超限（基线不完整时应视为不可判定）。
    pub imports_truncated: bool,
    /// 重定位目标列表。
    pub relocations: Vec<Relocation>,
    /// 导出目录 `(RVA, Size)`。
    pub export_directory: Option<(u32, u32)>,
    /// 导入目录 `(RVA, Size)`。
    pub import_directory: Option<(u32, u32)>,
    /// 重定位目录 `(RVA, Size)`。
    pub reloc_directory: Option<(u32, u32)>,
}

impl PeImage {
    /// 返回由当前镜像字段构造的轻量 PE 头视图。
    #[must_use]
    #[poly]
    pub fn headers(&self) -> PeHeaders {
        PeHeaders {
            is_pe32_plus: self.is_pe32_plus,
            time_date_stamp: self.time_date_stamp,
            size_of_image: self.size_of_image,
            size_of_headers: self.size_of_headers,
            image_base: self.image_base,
            entry_point: self.entry_point,
            directories: self.directories,
            sections: self.sections.clone(),
        }
    }
}

/// 单个导出条目。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportInfo {
    /// 导出名称。
    pub name: String,
    /// 导出目标 RVA（转发导出为目录内转发器 RVA）。
    pub rva: u32,
    /// 导出序号。
    pub ordinal: u16,
    /// 是否为转发导出。
    pub forwarded: bool,
}

/// 解析 PE 头与节表（不解析导出/导入/重定位子表）。
///
/// 仅接受 PE32（`0x10b`）与 PE32+（`0x20b`）小端镜像；头部或节表截断、损坏
/// 时返回 `None`。
#[must_use]
#[poly]
pub fn parse_pe_headers(image: &[u8]) -> Option<PeHeaders> {
    let view = PeHeaderView::parse(image)?;
    Some(PeHeaders {
        is_pe32_plus: view.is_pe32_plus,
        time_date_stamp: view.time_date_stamp,
        size_of_image: view.size_of_image,
        size_of_headers: view.size_of_headers,
        image_base: view.image_base,
        entry_point: view.entry_point,
        directories: view.directories,
        sections: view.sections().iter().collect(),
    })
}

/// 解析 PE32 / PE32+ 镜像字节。
///
/// 只接受位于内存中的完整文件镜像字节（按文件布局）；不执行任何系统调用，
/// 不 panic。头部、节表或导出目录损坏时返回 `None`，导出 / 导入 / 重定位子表
/// 中的单个非法条目会被跳过而不是使整张镜像解析失败。
#[poly]
pub fn parse_pe(image: &[u8]) -> Option<PeImage> {
    let headers = parse_pe_headers(image)?;
    let mut parsed = PeImage {
        raw: image.to_vec(),
        is_pe32_plus: headers.is_pe32_plus,
        image_base: headers.image_base,
        size_of_image: headers.size_of_image,
        size_of_headers: headers.size_of_headers,
        time_date_stamp: headers.time_date_stamp,
        entry_point: headers.entry_point,
        sections: headers.sections,
        directories: headers.directories,
        exports: Vec::new(),
        imports: Vec::new(),
        imports_truncated: false,
        relocations: Vec::new(),
        export_directory: headers.directories[0].as_pair(),
        import_directory: headers.directories[1].as_pair(),
        reloc_directory: headers.directories[5].as_pair(),
    };
    parsed.exports = parse_exports(&parsed);
    let (imports, imports_truncated) = parse_imports(&parsed);
    parsed.imports = imports;
    parsed.imports_truncated = imports_truncated;
    parsed.relocations = parse_relocations(&parsed);
    Some(parsed)
}

#[poly]
fn read_u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = data.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[poly]
fn read_u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[poly]
fn read_u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[poly]
fn table_range_ok(offset: usize, count: usize, item_size: usize, len: usize) -> bool {
    count
        .checked_mul(item_size)
        .and_then(|bytes| offset.checked_add(bytes))
        .is_some_and(|end| end <= len)
}

#[poly]
fn read_cstr_at(data: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let limit = max_len.min(tail.len());
    let end = tail[..limit].iter().position(|&byte| byte == 0)?;
    if end == 0 {
        return Some(String::new());
    }
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

#[poly]
fn read_cstr_rva(image: &PeImage, rva: u32, max_len: usize) -> Option<String> {
    let offset = rva_to_offset(image, rva)?;
    read_cstr_at(&image.raw, offset, max_len)
}

#[poly]
fn is_forwarder_rva(rva: u32, dir_rva: u32, dir_size: u32) -> bool {
    dir_size != 0 && rva >= dir_rva && (rva - dir_rva) < dir_size
}

#[poly]
fn parse_exports(image: &PeImage) -> Vec<ExportInfo> {
    let Some((dir_rva, dir_size)) = image.export_directory else {
        return Vec::new();
    };
    let Some(dir_off) = rva_to_offset(image, dir_rva) else {
        return Vec::new();
    };
    if !table_range_ok(dir_off, 1, 40, image.raw.len()) {
        return Vec::new();
    }
    let Some(base_ordinal) = read_u32_at(&image.raw, dir_off + 16) else {
        return Vec::new();
    };
    let Some(num_functions) = read_u32_at(&image.raw, dir_off + 20).map(|v| v as usize) else {
        return Vec::new();
    };
    let Some(num_names) = read_u32_at(&image.raw, dir_off + 24).map(|v| v as usize) else {
        return Vec::new();
    };
    if num_functions == 0 || num_functions > MAX_EXPORT_FUNCTIONS || num_names > MAX_EXPORT_NAMES {
        return Vec::new();
    }
    let Some(funcs_rva) = read_u32_at(&image.raw, dir_off + 28) else {
        return Vec::new();
    };
    let Some(names_rva) = read_u32_at(&image.raw, dir_off + 32) else {
        return Vec::new();
    };
    let Some(ords_rva) = read_u32_at(&image.raw, dir_off + 36) else {
        return Vec::new();
    };
    let Some(funcs_off) = rva_to_offset(image, funcs_rva) else {
        return Vec::new();
    };
    if !table_range_ok(funcs_off, num_functions, 4, image.raw.len()) {
        return Vec::new();
    }
    let (names_off, ords_off) = if num_names == 0 {
        (0usize, 0usize)
    } else {
        let (Some(names_off), Some(ords_off)) = (
            rva_to_offset(image, names_rva),
            rva_to_offset(image, ords_rva),
        ) else {
            return Vec::new();
        };
        if !table_range_ok(names_off, num_names, 4, image.raw.len())
            || !table_range_ok(ords_off, num_names, 2, image.raw.len())
        {
            return Vec::new();
        }
        (names_off, ords_off)
    };

    let mut named_flags = vec![false; num_functions];
    let mut exports = Vec::new();
    let mut export_name_bytes = 0usize;
    for index in 0..num_names {
        if export_name_bytes >= MAX_OWNED_NAME_BYTES {
            break;
        }
        let Some(name_entry) = index.checked_mul(4) else {
            break;
        };
        let Some(name_rva) = read_u32_at(&image.raw, names_off + name_entry) else {
            continue;
        };
        let Some(ord_entry) = index.checked_mul(2) else {
            break;
        };
        let Some(ord_index) = read_u16_at(&image.raw, ords_off + ord_entry).map(|v| v as usize)
        else {
            continue;
        };
        if ord_index >= num_functions {
            continue;
        }
        let Some(func_entry) = ord_index.checked_mul(4) else {
            continue;
        };
        let Some(func_rva) = read_u32_at(&image.raw, funcs_off + func_entry) else {
            continue;
        };
        if func_rva == 0 {
            continue;
        }
        let Some(name) = read_cstr_rva(image, name_rva, MAX_EXPORT_NAME_LEN) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Some(ordinal) = base_ordinal
            .checked_add(ord_index as u32)
            .and_then(|value| u16::try_from(value).ok())
        else {
            continue;
        };
        named_flags[ord_index] = true;
        export_name_bytes = export_name_bytes.saturating_add(name.len());
        exports.push(ExportInfo {
            name,
            rva: func_rva,
            ordinal,
            forwarded: is_forwarder_rva(func_rva, dir_rva, dir_size),
        });
    }
    for (ord_index, &named) in named_flags.iter().enumerate() {
        if named {
            continue;
        }
        let Some(func_entry) = ord_index.checked_mul(4) else {
            continue;
        };
        let Some(func_rva) = read_u32_at(&image.raw, funcs_off + func_entry) else {
            continue;
        };
        if func_rva == 0 {
            continue;
        }
        let Some(ordinal) = base_ordinal
            .checked_add(ord_index as u32)
            .and_then(|value| u16::try_from(value).ok())
        else {
            continue;
        };
        exports.push(ExportInfo {
            name: String::new(),
            rva: func_rva,
            ordinal,
            forwarded: is_forwarder_rva(func_rva, dir_rva, dir_size),
        });
    }
    exports
}

#[poly]
fn parse_imports(image: &PeImage) -> (Vec<ImportInfo>, bool) {
    let mut imports = Vec::new();
    let Some((dir_rva, dir_size)) = image.import_directory else {
        return (imports, false);
    };
    if dir_rva == 0 || dir_size == 0 {
        return (imports, false);
    }
    let Some(dir_off) = rva_to_offset(image, dir_rva) else {
        return (imports, true);
    };
    let entry_size = if image.is_pe32_plus { 8usize } else { 4usize };
    let ordinal_flag: u64 = if image.is_pe32_plus {
        1u64 << 63
    } else {
        1u64 << 31
    };
    let mut truncated = false;
    let mut terminated = false;
    let mut total_name_bytes = 0usize;
    for desc_index in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(desc_delta) = desc_index.checked_mul(20) else {
            truncated = true;
            break;
        };
        let Some(desc) = dir_off.checked_add(desc_delta) else {
            truncated = true;
            break;
        };
        let (Some(orig_thunk_rva), Some(name_rva), Some(first_thunk_rva)) = (
            read_u32_at(&image.raw, desc),
            read_u32_at(&image.raw, desc + 12),
            read_u32_at(&image.raw, desc + 16),
        ) else {
            truncated = true;
            break;
        };
        if orig_thunk_rva == 0 && name_rva == 0 && first_thunk_rva == 0 {
            terminated = true;
            break;
        }
        if name_rva == 0 {
            truncated = true;
            continue;
        }
        let Some(module) = read_cstr_rva(image, name_rva, MAX_EXPORT_NAME_LEN) else {
            truncated = true;
            continue;
        };
        let thunk_rva = if orig_thunk_rva != 0 {
            orig_thunk_rva
        } else {
            first_thunk_rva
        };
        let Some(mut thunk_off) = rva_to_offset(image, thunk_rva) else {
            truncated = true;
            continue;
        };
        let mut thunk_index = 0usize;
        let mut thunk_terminated = false;
        while thunk_index < MAX_IMPORT_THUNKS {
            if imports.len() >= MAX_TOTAL_IMPORTS {
                truncated = true;
                break;
            }
            let Some(raw_thunk) = read_thunk(&image.raw, thunk_off, image.is_pe32_plus) else {
                truncated = true;
                break;
            };
            if raw_thunk == 0 {
                thunk_terminated = true;
                break;
            }
            let Some(iat_delta) = thunk_index
                .checked_mul(entry_size)
                .and_then(|value| u32::try_from(value).ok())
            else {
                truncated = true;
                break;
            };
            let Some(iat_rva) = first_thunk_rva.checked_add(iat_delta) else {
                truncated = true;
                break;
            };
            if raw_thunk & ordinal_flag != 0 {
                let cost = module.len();
                if total_name_bytes.saturating_add(cost) > MAX_OWNED_NAME_BYTES {
                    truncated = true;
                    break;
                }
                total_name_bytes += cost;
                imports.push(ImportInfo {
                    module: module.clone(),
                    name: None,
                    ordinal: Some((raw_thunk & 0xffff) as u16),
                    iat_rva,
                });
            } else {
                let parsed_name = u32::try_from(raw_thunk & !ordinal_flag)
                    .ok()
                    .and_then(|import_name_rva| rva_to_offset(image, import_name_rva))
                    .and_then(|name_off| name_off.checked_add(2))
                    .and_then(|name_off| read_cstr_at(&image.raw, name_off, MAX_EXPORT_NAME_LEN))
                    .filter(|name| !name.is_empty());
                let Some(name) = parsed_name else {
                    // 名称 RVA / Hint+Name 字符串损坏或为空时导入表不完整，
                    // 不能把跳过该槽后的基线视为可信。
                    truncated = true;
                    break;
                };
                let cost = module.len().saturating_add(name.len());
                if total_name_bytes.saturating_add(cost) > MAX_OWNED_NAME_BYTES {
                    truncated = true;
                    break;
                }
                total_name_bytes += cost;
                imports.push(ImportInfo {
                    module: module.clone(),
                    name: Some(name),
                    ordinal: None,
                    iat_rva,
                });
            }
            thunk_index += 1;
            let Some(next_off) = thunk_off.checked_add(entry_size) else {
                truncated = true;
                break;
            };
            thunk_off = next_off;
        }
        if !thunk_terminated {
            truncated = true;
        }
        if truncated {
            break;
        }
    }
    if !terminated && !truncated {
        truncated = true;
    }
    (imports, truncated)
}

#[poly]
fn read_thunk(data: &[u8], offset: usize, is_pe32_plus: bool) -> Option<u64> {
    if is_pe32_plus {
        read_u64_at(data, offset)
    } else {
        read_u32_at(data, offset).map(u64::from)
    }
}

#[poly]
fn parse_relocations(image: &PeImage) -> Vec<Relocation> {
    let Some((dir_rva, dir_size)) = image.reloc_directory else {
        return Vec::new();
    };
    if dir_rva == 0 || dir_size == 0 {
        return Vec::new();
    }
    let end_rva = dir_rva.saturating_add(dir_size);
    let mut relocations = Vec::new();
    let mut cur_rva = dir_rva;
    let mut blocks = 0usize;
    while cur_rva < end_rva && blocks < MAX_RELOCATION_BLOCKS && relocations.len() < MAX_RELOCATIONS
    {
        blocks += 1;
        let Some(block_off) = rva_to_offset(image, cur_rva) else {
            break;
        };
        let Some(page_rva) = read_u32_at(&image.raw, block_off) else {
            break;
        };
        let Some(size_off) = block_off.checked_add(4) else {
            break;
        };
        let Some(block_size) = read_u32_at(&image.raw, size_off).map(|value| value as usize) else {
            break;
        };
        if block_size < 8 || !block_size.is_multiple_of(2) {
            break;
        }
        let Some(next_rva) = cur_rva.checked_add(block_size as u32) else {
            break;
        };
        if next_rva <= cur_rva {
            break;
        }
        let Some(entries_off) = block_off.checked_add(8) else {
            break;
        };
        let entry_count = (block_size - 8) / 2;
        if !table_range_ok(entries_off, entry_count, 2, image.raw.len()) {
            break;
        }
        for index in 0..entry_count {
            let Some(entry_off) = index
                .checked_mul(2)
                .and_then(|v| entries_off.checked_add(v))
            else {
                break;
            };
            let Some(entry) = read_u16_at(&image.raw, entry_off) else {
                break;
            };
            let kind = entry >> 12;
            let offset = u32::from(entry & 0x0fff);
            let size = match kind {
                0 => continue,
                1 | 2 => 2u8,
                3 => 4u8,
                10 => 8u8,
                _ => continue,
            };
            let Some(rva) = page_rva.checked_add(offset) else {
                continue;
            };
            relocations.push(Relocation { rva, size });
            if relocations.len() >= MAX_RELOCATIONS {
                break;
            }
        }
        cur_rva = next_rva;
    }
    relocations
}

/// 将 RVA 映射到 PE 文件镜像内的字节偏移。
///
/// 头部区域（`rva < SizeOfHeaders`）直接映射为同值偏移；节区按
/// `PointerToRawData + (rva - VirtualAddress)` 映射，超出该节 `SizeOfRawData`
/// 或映射结果越界时返回 `None`。
#[poly]
pub fn rva_to_offset(image: &PeImage, rva: u32) -> Option<usize> {
    let rva_usize = rva as usize;
    if rva < image.size_of_headers && rva_usize < image.raw.len() {
        return Some(rva_usize);
    }
    for section in &image.sections {
        let start = section.virtual_address as usize;
        if rva_usize < start {
            continue;
        }
        let delta = rva_usize - start;
        if delta >= section.raw_size as usize {
            continue;
        }
        let offset = (section.raw_offset as usize).checked_add(delta)?;
        if offset < image.raw.len() {
            return Some(offset);
        }
    }
    None
}

/// 按名称查找导出。
///
/// 名称比较区分大小写，与 PE 导出名称表语义一致；转发导出同样可被查到，
/// 其 `forwarded` 标记为 `true`。
#[poly]
pub fn export_by_name(image: &PeImage, name: &[u8]) -> Option<ExportInfo> {
    if name.is_empty() {
        return None;
    }
    image
        .exports
        .iter()
        .find(|export| export.name.as_bytes() == name)
        .cloned()
}

/// 按导出序号查找导出。
#[poly]
pub fn export_by_ordinal(image: &PeImage, ordinal: u16) -> Option<ExportInfo> {
    image
        .exports
        .iter()
        .find(|export| export.ordinal == ordinal)
        .cloned()
}

/// 返回镜像的已解析导出列表。
#[poly]
pub fn exports(image: &PeImage) -> &[ExportInfo] {
    &image.exports
}

/// 返回镜像的已解析导入列表。
#[poly]
pub fn imports(image: &PeImage) -> &[ImportInfo] {
    &image.imports
}

/// 按名称查找节区（名称按 ASCII 精确比较，例如 `b".text"`）。
#[poly]
pub fn section_by_name<'a>(image: &'a PeImage, name: &[u8]) -> Option<&'a PeSection> {
    image
        .sections
        .iter()
        .find(|section| section.name_bytes() == name)
}

/// 判断 RVA 是否落在可执行节区中。
#[poly]
pub fn rva_is_executable(image: &PeImage, rva: u32) -> bool {
    for section in &image.sections {
        let start = section.virtual_address;
        let span = section.virtual_size.max(section.raw_size);
        if span == 0 || rva < start {
            continue;
        }
        if rva - start < span {
            return section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
        }
    }
    false
}

/// 返回与 `[rva, rva + len)` 重叠的重定位字节在区间内的相对偏移。
///
/// 用于在对比磁盘与内存序言时忽略加载器按相对基址修正过的字节。返回值已排序
/// 去重；越界或空区间返回空列表。
#[poly]
pub fn relocation_offsets(image: &PeImage, rva: u32, len: usize) -> Vec<usize> {
    let mut offsets = Vec::new();
    if len == 0 {
        return offsets;
    }
    let range_start = u64::from(rva);
    let range_end = range_start.saturating_add(len as u64);
    for relocation in &image.relocations {
        let reloc_start = u64::from(relocation.rva);
        let reloc_end = reloc_start.saturating_add(u64::from(relocation.size));
        let start = reloc_start.max(range_start);
        let end = reloc_end.min(range_end);
        if start < end {
            for address in start..end {
                offsets.push((address - range_start) as usize);
            }
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// 把地址归属到最近的导出名称（优先位于地址之前、地址最小的导出）。
///
/// 当某段字节与磁盘基线不一致时，可用该函数把差异 RVA 归属到模块导出，
/// 供内部诊断或全 `.text` diff 报告复用。
#[poly]
pub fn nearest_export_in(exports: &[ExportInfo], rva: u32) -> Option<&ExportInfo> {
    let mut before: Option<&ExportInfo> = None;
    let mut after: Option<&ExportInfo> = None;
    for export in exports {
        if export.forwarded || export.rva == 0 {
            continue;
        }
        if export.rva <= rva {
            if before.is_none_or(|current| export.rva > current.rva) {
                before = Some(export);
            }
        } else if after.is_none_or(|current| export.rva < current.rva) {
            after = Some(export);
        }
    }
    before.or(after)
}

/// 在镜像的已解析导出中查找最近导出。
#[poly]
pub fn nearest_export(image: &PeImage, rva: u32) -> Option<&ExportInfo> {
    nearest_export_in(&image.exports, rva)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;
    use crate::pe::memory;

    fn put_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u64(data: &mut [u8], offset: usize, value: u64) {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn minimal_pe(is_64: bool) -> Vec<u8> {
        let mut raw = vec![0u8; 0x800];
        raw[0..2].copy_from_slice(b"MZ");
        put_u32(&mut raw, 0x3c, 0x40);
        raw[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        put_u16(&mut raw, coff + 2, 1);
        put_u32(&mut raw, coff + 4, 0xAABB_CCDD);
        let optional_size: u16 = if is_64 { 0xF0 } else { 0xE0 };
        put_u16(&mut raw, coff + 16, optional_size);
        let optional = coff + 20;
        if is_64 {
            put_u16(&mut raw, optional, 0x20B);
            put_u64(&mut raw, optional + 24, 0x1_4000_0000);
            put_u32(&mut raw, optional + 108, 16);
        } else {
            put_u16(&mut raw, optional, 0x10B);
            put_u32(&mut raw, optional + 28, 0x4000_0000);
            put_u32(&mut raw, optional + 92, 16);
        }
        put_u32(&mut raw, optional + 56, 0x3000);
        put_u32(&mut raw, optional + 60, 0x400);
        let section = optional + usize::from(optional_size);
        raw[section..section + 8].copy_from_slice(b".text\0\0\0");
        put_u32(&mut raw, section + 8, 0x1000);
        put_u32(&mut raw, section + 12, 0x1000);
        put_u32(&mut raw, section + 16, 0x400);
        put_u32(&mut raw, section + 20, 0x400);
        put_u32(&mut raw, section + 36, 0x6000_0020);
        raw
    }

    fn dir_base(is_64: bool) -> usize {
        0x40 + 24 + if is_64 { 112 } else { 96 }
    }

    #[test]
    fn headers_rva_mapping_and_version_gate() {
        for is_64 in [false, true] {
            let mut raw = minimal_pe(is_64);
            // 导出目录项保存在 dir_base + 0: RVA 0x1000, size 0x100。
            let dir_base = dir_base(is_64);
            put_u32(&mut raw, dir_base, 0x1000);
            put_u32(&mut raw, dir_base + 4, 0x100);
            let headers = parse_pe_headers(&raw).unwrap();
            assert_eq!(headers.is_pe32_plus, is_64);
            assert_eq!(headers.time_date_stamp, 0xAABB_CCDD);
            assert_eq!(headers.size_of_image, 0x3000);
            assert_eq!(headers.data_directory(0).rva, 0x1000);
            assert_eq!(headers.section_by_name(b".text").unwrap().raw_offset, 0x400);
            assert_eq!(headers.rva_to_file_span(0x100), Some((0x100, 0x300)));
            assert_eq!(headers.rva_to_file_span(0x1100), Some((0x500, 0x300)));
            assert_eq!(headers.rva_to_file_span(0x3000), None);
            let image = parse_pe(&raw).unwrap();
            assert_eq!(image.export_directory, Some((0x1000, 0x100)));
            assert_eq!(image.headers().size_of_image, headers.size_of_image);
            assert!(version_gate_matches(&headers, &image.headers()));
            let mut other = image.headers();
            other.time_date_stamp ^= 1;
            assert!(!version_gate_matches(&headers, &other));
        }
        assert!(parse_pe_headers(b"MZ").is_none());
    }

    fn export_pe() -> Vec<u8> {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base, 0x1000);
        put_u32(&mut raw, dir_base + 4, 0x100);
        let dir = 0x400usize;
        put_u32(&mut raw, dir + 16, 10); // Base ordinal
        put_u32(&mut raw, dir + 20, 3); // NumberOfFunctions
        put_u32(&mut raw, dir + 24, 2); // NumberOfNames
        put_u32(&mut raw, dir + 28, 0x1040); // AddressOfFunctions
        put_u32(&mut raw, dir + 32, 0x1050); // AddressOfNames
        put_u32(&mut raw, dir + 36, 0x1060); // AddressOfNameOrdinals
        // AddressOfFunctions: ordinal 10 -> forwarder, ordinal 11 -> ordinal-only.
        put_u32(&mut raw, 0x440, 0x1030);
        put_u32(&mut raw, 0x444, 0x1110);
        put_u32(&mut raw, 0x448, 0x1120);
        // AddressOfNames -> "Foo" (ordinal index 0), "AliasFoo" (ordinal index 2).
        put_u32(&mut raw, 0x450, 0x1080);
        put_u32(&mut raw, 0x454, 0x1088);
        put_u16(&mut raw, 0x460, 0);
        put_u16(&mut raw, 0x462, 2);
        raw[0x430..0x43D].copy_from_slice(b"KERNEL32.Foo\0");
        raw[0x480..0x484].copy_from_slice(b"Foo\0");
        raw[0x488..0x491].copy_from_slice(b"AliasFoo\0");
        raw
    }

    #[test]
    fn exports_include_forwarders_and_ordinal_only_entries() {
        let raw = export_pe();
        let image = parse_pe(&raw).unwrap();
        assert_eq!(image.exports.len(), 3);
        let foo = export_by_name(&image, b"Foo").unwrap();
        assert_eq!(foo.ordinal, 10);
        assert_eq!(foo.rva, 0x1030);
        assert!(foo.forwarded);
        let alias = export_by_name(&image, b"AliasFoo").unwrap();
        assert_eq!(alias.ordinal, 12);
        assert_eq!(alias.rva, 0x1120);
        assert!(!alias.forwarded);
        let ordinal_only = export_by_ordinal(&image, 11).unwrap();
        assert_eq!(ordinal_only.name, "");
        assert_eq!(ordinal_only.rva, 0x1110);
        assert_eq!(image.exports.len(), exports(&image).len());
        assert_eq!(nearest_export(&image, 0x1110).unwrap().ordinal, 11);
        assert_eq!(
            nearest_export_in(&image.exports, 0x1110).unwrap().ordinal,
            11
        );

        let directory = memory::export_directory(&image).unwrap();
        assert!(memory::is_forwarder(&directory, 0x1030));
        assert!(!memory::is_forwarder(&directory, 0x1110));
        assert_eq!(memory::lookup_export_name(&image, b"Foo"), Some(0x1030));
        assert_eq!(memory::lookup_export_ordinal(&image, 11), Some(0x1110));
        let mut buffer = [0u8; 64];
        let length = memory::read_forwarder_into(&image, 0x1030, &mut buffer).unwrap();
        assert_eq!(&buffer[..length], b"KERNEL32.Foo");
        assert!(memory::contains_export_in_read_at(
            &SliceReader::new(&raw),
            b"Foo"
        ));
        assert!(memory::contains_export_in_read_at(
            &SliceReader::new(&raw),
            b"AliasFoo"
        ));
        assert!(!memory::contains_export_in_read_at(
            &SliceReader::new(&raw),
            b"Missing"
        ));
    }

    #[test]
    fn imports_skip_hint_and_preserve_ordinal() {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 8, 0x1100);
        put_u32(&mut raw, dir_base + 12, 0x28);
        let desc = 0x500usize;
        put_u32(&mut raw, desc, 0x1140);
        put_u32(&mut raw, desc + 12, 0x1130);
        put_u32(&mut raw, desc + 16, 0x1160);
        raw[0x530..0x53D].copy_from_slice(b"kernel32.dll\0");
        put_u64(&mut raw, 0x540, 0x1180);
        put_u64(&mut raw, 0x548, 0x8000_0000_0000_0012);
        raw[0x580..0x582].copy_from_slice(&[0x34, 0x12]);
        raw[0x582..0x58E].copy_from_slice(b"CreateFileW\0");
        let image = parse_pe(&raw).unwrap();
        assert_eq!(image.imports.len(), 2);
        assert_eq!(image.imports[0].module, "kernel32.dll");
        assert_eq!(image.imports[0].name.as_deref(), Some("CreateFileW"));
        assert_eq!(image.imports[0].ordinal, None);
        assert_eq!(image.imports[0].iat_rva, 0x1160);
        assert_eq!(image.imports[1].ordinal, Some(0x12));
        assert_eq!(image.imports[1].iat_rva, 0x1168);
    }

    #[test]
    fn relocations_map_to_rvas_and_offsets() {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 5 * 8, 0x1100);
        put_u32(&mut raw, dir_base + 5 * 8 + 4, 14);
        put_u32(&mut raw, 0x500, 0x2000); // PageRVA
        put_u32(&mut raw, 0x504, 14); // BlockSize: 8 + 3 * 2
        put_u16(&mut raw, 0x508, 0x0000); // ABS
        put_u16(&mut raw, 0x50A, 0x1001); // HIGH (2 bytes at 0x2001)
        put_u16(&mut raw, 0x50C, 0xA000); // DIR64 (8 bytes at 0x2000)
        let image = parse_pe(&raw).unwrap();
        assert_eq!(
            image.relocations,
            vec![
                Relocation {
                    rva: 0x2001,
                    size: 2
                },
                Relocation {
                    rva: 0x2000,
                    size: 8
                },
            ]
        );
        assert_eq!(relocation_offsets(&image, 0x1FFF, 4), vec![1, 2, 3]);
        assert!(rva_is_executable(&image, 0x1000));
        assert!(!rva_is_executable(&image, 0x3000));
    }
    #[test]
    fn truncated_import_table_is_marked_incomplete() {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 8, 0x1100);
        put_u32(&mut raw, dir_base + 12, 0x28);
        let desc = 0x500usize;
        put_u32(&mut raw, desc, 0x1140);
        put_u32(&mut raw, desc + 12, 0x1130);
        put_u32(&mut raw, desc + 16, 0x1160);
        // 截断到仅保留描述符本身，名称/INT 表不可读。
        raw.truncate(0x514);
        let image = parse_pe(&raw).unwrap();
        assert!(image.imports.is_empty());
        assert!(image.imports_truncated);
    }

    #[test]
    fn malformed_import_name_marks_table_incomplete() {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 8, 0x1100);
        put_u32(&mut raw, dir_base + 12, 0x28);
        let desc = 0x500usize;
        put_u32(&mut raw, desc, 0x1140);
        put_u32(&mut raw, desc + 12, 0x1130);
        put_u32(&mut raw, desc + 16, 0x1160);
        raw[0x530..0x53D].copy_from_slice(b"kernel32.dll\0");
        // INT 首项指向越界的 IMAGE_IMPORT_BY_NAME。
        put_u64(&mut raw, 0x540, 0x7FFF);
        put_u64(&mut raw, 0x548, 0);
        let image = parse_pe(&raw).unwrap();
        assert!(image.imports.is_empty());
        assert!(image.imports_truncated);
    }
    #[test]
    fn borrowed_view_matches_owned_headers_exports_and_relocations() {
        let raw = export_pe();
        let owned_headers = parse_pe_headers(&raw).unwrap();
        let view_headers = crate::pe::PeHeaderView::parse(&raw).unwrap();
        assert_eq!(view_headers.is_pe32_plus, owned_headers.is_pe32_plus);
        assert_eq!(view_headers.image_base, owned_headers.image_base);
        assert_eq!(view_headers.directories, owned_headers.directories);
        assert_eq!(
            view_headers.sections().iter().collect::<Vec<_>>(),
            owned_headers.sections
        );
        assert!(view_headers.version_gate_matches(&crate::pe::PeHeaderView::parse(&raw).unwrap()));

        let owned = parse_pe(&raw).unwrap();
        let view = crate::pe::PeFile::parse(&raw).unwrap();
        let mut scratch = vec![0u64; view.export_scratch_words()];
        let mut view_exports = Vec::new();
        assert!(view.for_each_export(&mut scratch, |export| view_exports.push(export)));
        assert_eq!(view_exports.len(), owned.exports.len());
        for (view_export, owned_export) in view_exports.iter().zip(&owned.exports) {
            assert_eq!(view_export.name, owned_export.name.as_bytes());
            assert_eq!(view_export.rva, owned_export.rva);
            assert_eq!(view_export.ordinal, owned_export.ordinal);
            assert_eq!(view_export.forwarded, owned_export.forwarded);
        }
        for name in [&b"Foo"[..], b"AliasFoo", b"Missing"] {
            assert_eq!(
                view.lookup_export_by_name(name).map(|e| (
                    e.rva,
                    e.ordinal,
                    e.forwarded,
                    e.name.to_vec()
                )),
                export_by_name(&owned, name).map(|e| (
                    e.rva,
                    e.ordinal,
                    e.forwarded,
                    e.name.into_bytes()
                ))
            );
        }
        assert_eq!(
            view.lookup_export_by_ordinal(11).map(|e| (
                e.rva,
                e.ordinal,
                e.forwarded,
                e.name.to_vec()
            )),
            export_by_ordinal(&owned, 11).map(|e| (
                e.rva,
                e.ordinal,
                e.forwarded,
                e.name.into_bytes()
            ))
        );
        assert_eq!(
            view.nearest_export(&mut scratch, 0x1110).map(|e| e.ordinal),
            nearest_export(&owned, 0x1110).map(|e| e.ordinal)
        );
        assert_eq!(view.rva_to_offset(0x1030), rva_to_offset(&owned, 0x1030));
        assert!(view.rva_is_executable(0x1000));
        assert_eq!(
            view.section_by_name(b".text").unwrap().raw_offset,
            owned.sections[0].raw_offset
        );

        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 5 * 8, 0x1100);
        put_u32(&mut raw, dir_base + 5 * 8 + 4, 14);
        put_u32(&mut raw, 0x500, 0x2000);
        put_u32(&mut raw, 0x504, 14);
        put_u16(&mut raw, 0x508, 0x0000);
        put_u16(&mut raw, 0x50A, 0x1001);
        put_u16(&mut raw, 0x50C, 0xA000);
        let owned_reloc = parse_pe(&raw).unwrap();
        let view_reloc = crate::pe::PeFile::parse(&raw).unwrap();
        let mut view_relocations = Vec::new();
        view_reloc.for_each_relocation(|relocation| {
            view_relocations.push(relocation);
            core::ops::ControlFlow::Continue(())
        });
        assert_eq!(view_relocations, owned_reloc.relocations);
        let mut offsets = Vec::new();
        view_reloc.for_each_relocation_overlapping(0x1FFF, 4, |offset| offsets.push(offset));
        offsets.sort_unstable();
        offsets.dedup();
        assert_eq!(offsets, relocation_offsets(&owned_reloc, 0x1FFF, 4));
        assert_eq!(view_reloc.relocation_mask(0x1FFF, 4), Some(0b1110));
    }

    #[test]
    fn borrowed_view_imports_match_owned_parser() {
        let mut raw = minimal_pe(true);
        let dir_base = dir_base(true);
        put_u32(&mut raw, dir_base + 8, 0x1100);
        put_u32(&mut raw, dir_base + 12, 0x28);
        let desc = 0x500usize;
        put_u32(&mut raw, desc, 0x1140);
        put_u32(&mut raw, desc + 12, 0x1130);
        put_u32(&mut raw, desc + 16, 0x1160);
        raw[0x530..0x53D].copy_from_slice(b"kernel32.dll\0");
        put_u64(&mut raw, 0x540, 0x1180);
        put_u64(&mut raw, 0x548, 0x8000_0000_0000_0012);
        raw[0x580..0x582].copy_from_slice(&[0x34, 0x12]);
        raw[0x582..0x58E].copy_from_slice(b"CreateFileW\0");
        let owned = parse_pe(&raw).unwrap();
        let view = crate::pe::PeFile::parse(&raw).unwrap();
        let mut imports = view.imports();
        let view_imports: Vec<_> = core::iter::from_fn(|| imports.next()).collect();
        assert!(!imports.truncated());
        assert_eq!(view_imports.len(), owned.imports.len());
        for (view_import, owned_import) in view_imports.iter().zip(&owned.imports) {
            assert_eq!(view_import.module, owned_import.module.as_bytes());
            assert_eq!(
                view_import.name,
                owned_import.name.as_deref().map(str::as_bytes)
            );
            assert_eq!(view_import.ordinal, owned_import.ordinal);
            assert_eq!(view_import.iat_rva, owned_import.iat_rva);
        }

        raw.truncate(0x514);
        let owned = parse_pe(&raw).unwrap();
        assert!(owned.imports.is_empty());
        assert!(owned.imports_truncated);
        let view = crate::pe::PeFile::parse(&raw).unwrap();
        let mut imports = view.imports();
        assert!(imports.next().is_none());
        assert!(imports.truncated());
    }
    struct CopyOnlyReader<'a>(&'a [u8]);

    impl crate::ReadAt for CopyOnlyReader<'_> {
        fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize> {
            if out.is_empty() {
                return Some(0);
            }
            let offset = usize::try_from(offset).ok()?;
            if offset >= self.0.len() {
                return Some(0);
            }
            let count = (self.0.len() - offset).min(out.len());
            out[..count].copy_from_slice(&self.0[offset..offset + count]);
            Some(count)
        }

        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }
    }

    #[test]
    fn prefilter_slice_and_copy_paths_agree() {
        let raw = export_pe();
        let slice = SliceReader::new(&raw);
        let copy = CopyOnlyReader(&raw);
        for name in [&b"Foo"[..], b"AliasFoo", b"Missing"] {
            assert_eq!(
                memory::contains_export_in_read_at(&slice, name),
                memory::contains_export_in_read_at(&copy, name)
            );
        }
        assert!(memory::contains_export_in_read_at(&slice, b"Foo"));
        assert!(memory::contains_export_in_read_at(&copy, b"Foo"));
    }
}
