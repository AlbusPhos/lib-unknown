//! Windows PE/PEB 模块与导出解析原语（由 Agent 5 独占实现）。
//!
//! 本模块同时承担两类职责：
//!
//! - 平台无关的 PE32 / PE32+ 解析（合成字节可在 Linux 上单测），包括 DOS/NT
//!   头、可选头、节表、RVA→文件偏移、导出表、导入表与基址重定位表；
//! - Windows 目标下的 PEB 已加载模块枚举、模块名匹配、进程内存读取与磁盘 PE
//!   文件读取。非 Windows 目标上的 OS 相关入口统一返回 `None`。
//!
//! `LoadedModule`、`PeImage`、`ExportInfo`、[`enumerate_modules`]、
//! [`module_by_name`]、[`parse_pe`]、[`export_by_name`]、[`rva_to_offset`]
//! 是 Agent 6 依赖的冻结契约；本文件只新增字段与辅助函数，不改变已有字段名
//! 或函数签名。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;

#[cfg(windows)]
use core::ffi::c_void;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

const IMAGE_DOS_SIGNATURE: u16 = 0x5a4d;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010b;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

const MAX_SECTIONS: usize = 96;
const MAX_EXPORT_FUNCTIONS: usize = 65_536;
const MAX_EXPORT_NAMES: usize = 65_536;
const MAX_EXPORT_NAME_LEN: usize = 512;
const MAX_IMPORT_DESCRIPTORS: usize = 2048;
const MAX_IMPORT_THUNKS: usize = 65_536;
const MAX_RELOCATION_BLOCKS: usize = 65_536;
const MAX_RELOCATIONS: usize = 262_144;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeSection {
    pub(crate) name: String,
    pub(crate) virtual_address: u32,
    pub(crate) virtual_size: u32,
    pub(crate) raw_offset: u32,
    pub(crate) raw_size: u32,
    pub(crate) characteristics: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Relocation {
    pub(crate) rva: u32,
    pub(crate) size: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImportInfo {
    pub(crate) module: String,
    pub(crate) name: Option<String>,
    pub(crate) ordinal: Option<u16>,
    pub(crate) iat_rva: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct PeImage {
    pub(crate) raw: Vec<u8>,
    pub(crate) is_pe32_plus: bool,
    pub(crate) image_base: u64,
    pub(crate) size_of_image: u32,
    pub(crate) size_of_headers: u32,
    pub(crate) time_date_stamp: u32,
    pub(crate) entry_point: u32,
    pub(crate) sections: Vec<PeSection>,
    pub(crate) exports: Vec<ExportInfo>,
    pub(crate) imports: Vec<ImportInfo>,
    pub(crate) relocations: Vec<Relocation>,
    pub(crate) export_directory: Option<(u32, u32)>,
    pub(crate) import_directory: Option<(u32, u32)>,
    pub(crate) reloc_directory: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExportInfo {
    pub(crate) name: String,
    pub(crate) rva: u32,
    pub(crate) ordinal: u16,
    pub(crate) forwarded: bool,
}

/// 解析 PE32 / PE32+ 镜像字节。
///
/// 只接受位于内存中的完整文件镜像字节（按文件布局）；不执行任何系统调用，
/// 不 panic。头部、节表或导出目录损坏时返回 `None`，导出 / 导入 / 重定位子表
/// 中的单个非法条目会被跳过而不是使整张镜像解析失败。
#[poly]
pub(crate) fn parse_pe(image: &[u8]) -> Option<PeImage> {
    if image.len() < 0x40 {
        return None;
    }
    if read_u16_at(image, 0)? != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let e_lfanew = read_u32_at(image, 0x3c)? as usize;
    if e_lfanew < 0x40 {
        return None;
    }
    let nt_end = e_lfanew.checked_add(24)?;
    if nt_end > image.len() {
        return None;
    }
    if read_u32_at(image, e_lfanew)? != IMAGE_NT_SIGNATURE {
        return None;
    }

    let num_sections = read_u16_at(image, e_lfanew + 6)? as usize;
    if num_sections == 0 || num_sections > MAX_SECTIONS {
        return None;
    }
    let time_date_stamp = read_u32_at(image, e_lfanew + 8)?;
    let opt_size = read_u16_at(image, e_lfanew + 20)? as usize;
    let opt = nt_end;
    let opt_end = opt.checked_add(opt_size)?;
    if opt_size < 2 || opt_end > image.len() {
        return None;
    }

    let magic = read_u16_at(image, opt)?;
    let is_pe32_plus = match magic {
        IMAGE_NT_OPTIONAL_HDR32_MAGIC => false,
        IMAGE_NT_OPTIONAL_HDR64_MAGIC => true,
        _ => return None,
    };
    // 至少覆盖到 NumberOfRvaAndSizes 字段（PE32: 0x60，PE32+: 0x70）。
    let min_opt_size = if is_pe32_plus { 0x70 } else { 0x60 };
    if opt_size < min_opt_size {
        return None;
    }

    let entry_point = read_u32_at(image, opt.checked_add(16)?)?;
    let (image_base, num_rva_off, dirs_off) = if is_pe32_plus {
        (
            read_u64_at(image, opt.checked_add(24)?)?,
            0x6c_usize,
            0x70_usize,
        )
    } else {
        (
            u64::from(read_u32_at(image, opt.checked_add(28)?)?),
            0x5c_usize,
            0x60_usize,
        )
    };
    let size_of_image = read_u32_at(image, opt.checked_add(0x38)?)?;
    let size_of_headers = read_u32_at(image, opt.checked_add(0x3c)?)?;
    let num_rva = read_u32_at(image, opt.checked_add(num_rva_off)?)? as usize;
    let available_dirs = opt_size.saturating_sub(dirs_off) / 8;
    let dir_count = num_rva.min(available_dirs).min(16);

    let export_directory = read_data_directory(image, opt, dirs_off, dir_count, 0);
    let import_directory = read_data_directory(image, opt, dirs_off, dir_count, 1);
    let reloc_directory = read_data_directory(image, opt, dirs_off, dir_count, 5);

    let section_table = opt_end;
    let section_bytes = num_sections.checked_mul(40)?;
    let section_end = section_table.checked_add(section_bytes)?;
    if section_end > image.len() {
        return None;
    }
    let mut sections = Vec::with_capacity(num_sections);
    for index in 0..num_sections {
        let base = section_table.checked_add(index.checked_mul(40)?)?;
        let name_raw = image.get(base..base.checked_add(8)?)?;
        let name_len = name_raw
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_raw.len());
        let name = String::from_utf8_lossy(&name_raw[..name_len]).into_owned();
        sections.push(PeSection {
            name,
            virtual_size: read_u32_at(image, base.checked_add(8)?)?,
            virtual_address: read_u32_at(image, base.checked_add(12)?)?,
            raw_size: read_u32_at(image, base.checked_add(16)?)?,
            raw_offset: read_u32_at(image, base.checked_add(20)?)?,
            characteristics: read_u32_at(image, base.checked_add(36)?)?,
        });
    }

    let mut parsed = PeImage {
        raw: image.to_vec(),
        is_pe32_plus,
        image_base,
        size_of_image,
        size_of_headers,
        time_date_stamp,
        entry_point,
        sections,
        exports: Vec::new(),
        imports: Vec::new(),
        relocations: Vec::new(),
        export_directory,
        import_directory,
        reloc_directory,
    };
    parsed.exports = parse_exports(&parsed);
    parsed.imports = parse_imports(&parsed);
    parsed.relocations = parse_relocations(&parsed);
    Some(parsed)
}

#[poly]
fn read_data_directory(
    data: &[u8],
    opt: usize,
    dirs_off: usize,
    dir_count: usize,
    index: usize,
) -> Option<(u32, u32)> {
    if index >= dir_count {
        return None;
    }
    let base = opt
        .checked_add(dirs_off)?
        .checked_add(index.checked_mul(8)?)?;
    let rva = read_u32_at(data, base)?;
    let size = read_u32_at(data, base.checked_add(4)?)?;
    if rva == 0 || size == 0 {
        None
    } else {
        Some((rva, size))
    }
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
    if num_functions == 0
        || num_names == 0
        || num_functions > MAX_EXPORT_FUNCTIONS
        || num_names > MAX_EXPORT_NAMES
    {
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
    let (Some(funcs_off), Some(names_off), Some(ords_off)) = (
        rva_to_offset(image, funcs_rva),
        rva_to_offset(image, names_rva),
        rva_to_offset(image, ords_rva),
    ) else {
        return Vec::new();
    };
    if !table_range_ok(funcs_off, num_functions, 4, image.raw.len())
        || !table_range_ok(names_off, num_names, 4, image.raw.len())
        || !table_range_ok(ords_off, num_names, 2, image.raw.len())
    {
        return Vec::new();
    }

    let mut exports = Vec::new();
    for index in 0..num_names {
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
        exports.push(ExportInfo {
            name,
            rva: func_rva,
            ordinal,
            forwarded: is_forwarder_rva(func_rva, dir_rva, dir_size),
        });
    }
    exports
}

#[poly]
fn parse_imports(image: &PeImage) -> Vec<ImportInfo> {
    let Some((dir_rva, dir_size)) = image.import_directory else {
        return Vec::new();
    };
    if dir_rva == 0 || dir_size == 0 {
        return Vec::new();
    }
    let Some(dir_off) = rva_to_offset(image, dir_rva) else {
        return Vec::new();
    };
    let entry_size = if image.is_pe32_plus { 8usize } else { 4usize };
    let ordinal_flag: u64 = if image.is_pe32_plus {
        1u64 << 63
    } else {
        1u64 << 31
    };
    let mut imports = Vec::new();
    for desc_index in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(desc_delta) = desc_index.checked_mul(20) else {
            break;
        };
        let Some(desc) = dir_off.checked_add(desc_delta) else {
            break;
        };
        let Some(orig_thunk_rva) = read_u32_at(&image.raw, desc) else {
            break;
        };
        let Some(name_rva) = read_u32_at(&image.raw, desc + 12) else {
            break;
        };
        let Some(first_thunk_rva) = read_u32_at(&image.raw, desc + 16) else {
            break;
        };
        if orig_thunk_rva == 0 && name_rva == 0 && first_thunk_rva == 0 {
            break;
        }
        if name_rva == 0 {
            continue;
        }
        let Some(module) = read_cstr_rva(image, name_rva, MAX_EXPORT_NAME_LEN) else {
            continue;
        };
        let thunk_rva = if orig_thunk_rva != 0 {
            orig_thunk_rva
        } else {
            first_thunk_rva
        };
        let Some(mut thunk_off) = rva_to_offset(image, thunk_rva) else {
            continue;
        };
        let mut thunk_index = 0usize;
        while thunk_index < MAX_IMPORT_THUNKS {
            let Some(raw_thunk) = read_thunk(&image.raw, thunk_off, image.is_pe32_plus) else {
                break;
            };
            if raw_thunk == 0 {
                break;
            }
            let Some(iat_delta) = thunk_index
                .checked_mul(entry_size)
                .and_then(|value| u32::try_from(value).ok())
            else {
                break;
            };
            let Some(iat_rva) = first_thunk_rva.checked_add(iat_delta) else {
                break;
            };
            if raw_thunk & ordinal_flag != 0 {
                imports.push(ImportInfo {
                    module: module.clone(),
                    name: None,
                    ordinal: Some((raw_thunk & 0xffff) as u16),
                    iat_rva,
                });
            } else if let Ok(import_name_rva) = u32::try_from(raw_thunk & !ordinal_flag)
                && let Some(name_off) = rva_to_offset(image, import_name_rva)
                && let Some(name_off) = name_off.checked_add(2)
                && let Some(name) = read_cstr_at(&image.raw, name_off, MAX_EXPORT_NAME_LEN)
                && !name.is_empty()
            {
                imports.push(ImportInfo {
                    module: module.clone(),
                    name: Some(name),
                    ordinal: None,
                    iat_rva,
                });
            }
            thunk_index += 1;
            let Some(next_off) = thunk_off.checked_add(entry_size) else {
                break;
            };
            thunk_off = next_off;
        }
    }
    imports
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
pub(crate) fn rva_to_offset(image: &PeImage, rva: u32) -> Option<usize> {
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
pub(crate) fn export_by_name(image: &PeImage, name: &[u8]) -> Option<ExportInfo> {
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
pub(crate) fn export_by_ordinal(image: &PeImage, ordinal: u16) -> Option<ExportInfo> {
    image
        .exports
        .iter()
        .find(|export| export.ordinal == ordinal)
        .cloned()
}

/// 返回镜像的已解析导出列表。
#[poly]
pub(crate) fn exports(image: &PeImage) -> &[ExportInfo] {
    &image.exports
}

/// 返回镜像的已解析导入列表。
#[poly]
pub(crate) fn imports(image: &PeImage) -> &[ImportInfo] {
    &image.imports
}

/// 按名称查找节区（名称按 ASCII 精确比较，例如 `b".text"`）。
#[poly]
pub(crate) fn section_by_name<'a>(image: &'a PeImage, name: &[u8]) -> Option<&'a PeSection> {
    image
        .sections
        .iter()
        .find(|section| section.name.as_bytes() == name)
}

/// 判断 RVA 是否落在可执行节区中。
#[poly]
pub(crate) fn rva_is_executable(image: &PeImage, rva: u32) -> bool {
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
pub(crate) fn relocation_offsets(image: &PeImage, rva: u32, len: usize) -> Vec<usize> {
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
pub(crate) fn nearest_export_in(exports: &[ExportInfo], rva: u32) -> Option<&ExportInfo> {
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
pub(crate) fn nearest_export(image: &PeImage, rva: u32) -> Option<&ExportInfo> {
    nearest_export_in(&image.exports, rva)
}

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
///
/// - `want` 含路径分隔符时按完整路径大小写不敏感匹配（兼容 `\\?\` / `\??\`
///   前缀，且允许省略 `.dll` 后缀）；
/// - 否则按模块基名（含 `.dll` / 省略 `.dll`）或路径基名大小写不敏感匹配。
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
///
/// Windows 目标遍历 PEB `InMemoryOrderModuleList`，读取 `DllBase`、
/// `SizeOfImage`、`BaseDllName` 与 `FullDllName`；非 Windows 目标返回 `None`。
/// 遍历失败或模块链表为空时返回 `None`，不 panic。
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
///
/// Windows 上通过 `ReadProcessMemory` 读取，目标地址不可读或长度非法时返回
/// `None`；非 Windows 目标返回 `None`。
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

/// 读取磁盘上的 PE 文件字节（供 `parse_pe` 解析使用）。
///
/// Windows 上使用现有 `lib_unknown_sys::fs` 接口；文件不存在、长度非法或超过
/// 上限时返回 `None`。非 Windows 目标返回 `None`。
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
///
/// Windows 上通过 `ReadProcessMemory` 实现，读取失败返回 `None`；非 Windows
/// 目标返回 `None`。目标地址非法时由系统 API 返回失败，不会在本进程解引用。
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

#[cfg(windows)]
#[poly]
fn resolve_win_fn<T: Copy>(ascii_nul: &[u8]) -> Option<T> {
    let name = core::ffi::CStr::from_bytes_with_nul(ascii_nul).ok()?;
    // SAFETY: 每个调用点传入的 `T` 都与 `name` 对应导出的 system ABI 一致。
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
    let get_current = resolve_win_fn::<GetCurrentProcessFn>(&hide_bytes!(b"GetCurrentProcess\0"))?;
    let read_process = resolve_win_fn::<ReadProcessMemoryFn>(&hide_bytes!(b"ReadProcessMemory\0"))?;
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
fn read_mem_u16(addr: usize) -> Option<u16> {
    if addr == 0 {
        return None;
    }
    // SAFETY: 调用方传入 PEB / LDR 链表中的有效地址；按未对齐 POD 读取。
    Some(unsafe { core::ptr::read_unaligned(addr as *const u16) })
}

#[cfg(windows)]
#[poly]
fn read_mem_u32(addr: usize) -> Option<u32> {
    if addr == 0 {
        return None;
    }
    // SAFETY: 调用方传入 PEB / LDR 链表中的有效地址；按未对齐 POD 读取。
    Some(unsafe { core::ptr::read_unaligned(addr as *const u32) })
}

#[cfg(windows)]
#[poly]
fn read_mem_usize(addr: usize) -> Option<usize> {
    if addr == 0 {
        return None;
    }
    // SAFETY: 调用方传入 PEB / LDR 链表中的有效地址；按未对齐 POD 读取。
    Some(unsafe { core::ptr::read_unaligned(addr as *const usize) })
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
    // SAFETY: `ptr` 来自 `LDR_DATA_TABLE_ENTRY` 的 `UNICODE_STRING.Buffer`，
    // `unit_len` 由 `Length / 2` 得出并限制在 `MAX_WIDE_LEN` 内。
    let units = unsafe { core::slice::from_raw_parts(ptr as *const u16, unit_len) };
    let mut text = String::with_capacity(unit_len.min(260));
    for decoded in core::char::decode_utf16(units.iter().copied()) {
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
    (size > 0).then_some(size)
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
            if size != 0 {
                modules.push(LoadedModule {
                    base,
                    size,
                    name,
                    path,
                });
            }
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
        let image = parse_pe(&minimal_pe(true)).expect("PE32+ must parse");
        assert!(image.is_pe32_plus);
        assert_eq!(image.image_base, 0x1_4000_0000);
        assert_eq!(image.size_of_image, 0x3000);
        assert_eq!(image.size_of_headers, 0x200);
        assert_eq!(image.time_date_stamp, 0x1234_5678);
        assert_eq!(image.entry_point, 0x1010);
        assert_eq!(image.sections.len(), 2);
        assert_eq!(image.sections[0].name, ".text");
        assert_eq!(image.sections[1].name, ".rdata");
        assert_eq!(image.sections[1].virtual_address, RDATA_RVA);
    }

    #[test]
    fn parses_pe32_headers() {
        let image = parse_pe(&minimal_pe(false)).expect("PE32 must parse");
        assert!(!image.is_pe32_plus);
        assert_eq!(image.image_base, 0x1000_0000);
        assert_eq!(image.size_of_image, 0x3000);
        assert_eq!(image.time_date_stamp, 0x1234_5678);
    }

    #[test]
    fn rva_to_offset_handles_headers_and_sections() {
        let image = parse_pe(&minimal_pe(true)).unwrap();
        assert_eq!(rva_to_offset(&image, 0x40), Some(0x40));
        assert_eq!(rva_to_offset(&image, 0x1000), Some(TEXT_RAW));
        assert_eq!(rva_to_offset(&image, 0x1010), Some(TEXT_RAW + 0x10));
        assert_eq!(rva_to_offset(&image, 0x2000), Some(RDATA_RAW));
        assert_eq!(rva_to_offset(&image, 0x2200), Some(RDATA_RAW + 0x200));
        assert_eq!(rva_to_offset(&image, 0x1800), None);
        assert_eq!(rva_to_offset(&image, 0x5000), None);
    }

    #[test]
    fn parses_exports_and_forwarders() {
        let image = parse_pe(&minimal_pe(true)).unwrap();
        assert_eq!(image.exports.len(), 3);

        let add = export_by_name(&image, b"Add").unwrap();
        assert_eq!(add.rva, 0x1000);
        assert_eq!(add.ordinal, 1);
        assert!(!add.forwarded);

        let sleep = export_by_name(&image, b"Sleep").unwrap();
        assert_eq!(sleep.rva, 0x1010);
        assert_eq!(sleep.ordinal, 3);
        assert!(!sleep.forwarded);

        let forwarded = export_by_name(&image, b"Forwarded").unwrap();
        assert_eq!(forwarded.rva, 0x2200);
        assert_eq!(forwarded.ordinal, 2);
        assert!(forwarded.forwarded);

        assert!(export_by_name(&image, b"Missing").is_none());
        assert!(export_by_name(&image, b"add").is_none());
        assert_eq!(export_by_ordinal(&image, 2).unwrap().name, "Forwarded");
        assert!(rva_is_executable(&image, 0x1000));
        assert!(!rva_is_executable(&image, RDATA_RVA));
        assert_eq!(section_by_name(&image, b".text").unwrap().raw_offset, 0x200);
        assert_eq!(nearest_export(&image, 0x1008).unwrap().name, "Add");
        assert_eq!(nearest_export(&image, 0x1018).unwrap().name, "Sleep");
    }

    #[test]
    fn rejects_malformed_images() {
        assert!(parse_pe(&[]).is_none());
        assert!(parse_pe(&[0u8; 0x80]).is_none());

        let mut bad_dos = minimal_pe(true);
        write_u16(&mut bad_dos, 0, 0);
        assert!(parse_pe(&bad_dos).is_none());

        let mut bad_nt = minimal_pe(true);
        write_u32(&mut bad_nt, NT_OFF, 0);
        assert!(parse_pe(&bad_nt).is_none());

        let mut bad_magic = minimal_pe(true);
        write_u16(&mut bad_magic, OPT_OFF, 0x9999);
        assert!(parse_pe(&bad_magic).is_none());

        let mut bad_lfanew = minimal_pe(true);
        write_u32(&mut bad_lfanew, 0x3c, 0xffff_fff0);
        assert!(parse_pe(&bad_lfanew).is_none());

        let mut truncated = minimal_pe(true);
        truncated.truncate(OPT_OFF + 0x20);
        assert!(parse_pe(&truncated).is_none());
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

    #[test]
    fn non_windows_os_entry_points_return_none() {
        #[cfg(not(windows))]
        {
            assert!(enumerate_modules().is_none());
            assert!(module_by_name(b"ntdll.dll").is_none());
            assert!(read_disk_image(r"C:\Windows\System32\ntdll.dll").is_none());
            assert!(read_process_memory(0x1000, &mut [0u8; 4]).is_none());
        }
    }
}
