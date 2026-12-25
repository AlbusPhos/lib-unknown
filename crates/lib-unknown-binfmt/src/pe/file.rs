//! 磁盘字节视图的 PE32 / PE32+ 解析。
//!
//! 本模块只做平台无关的 PE32 / PE32+ 解析（合成字节可在 Linux 上单测），包括
//! DOS/NT 头、可选头、节表、RVA→文件偏移、导出表、导入表与基址重定位表；
//! 不含任何系统调用或 Windows PEB 读取。

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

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
const MAX_TOTAL_IMPORTS: usize = 262_144;
const MAX_RELOCATION_BLOCKS: usize = 65_536;
const MAX_RELOCATIONS: usize = 262_144;

/// PE 节头摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeSection {
    /// 节名（NUL 去除后的有损 UTF-8）。
    pub name: String,
    /// 节在镜像中的 RVA。
    pub virtual_address: u32,
    /// 节虚拟大小。
    pub virtual_size: u32,
    /// 节在文件中的原始偏移。
    pub raw_offset: u32,
    /// 节在文件中的原始大小。
    pub raw_size: u32,
    /// 节特性位。
    pub characteristics: u32,
}

/// 单条基址重定位目标范围。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// 目标 RVA。
    pub rva: u32,
    /// 目标字节宽度。
    pub size: u8,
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
    /// 导出列表。
    pub exports: Vec<ExportInfo>,
    /// 导入列表。
    pub imports: Vec<ImportInfo>,
    /// 重定位目标列表。
    pub relocations: Vec<Relocation>,
    /// 导出目录 `(RVA, Size)`。
    pub export_directory: Option<(u32, u32)>,
    /// 导入目录 `(RVA, Size)`。
    pub import_directory: Option<(u32, u32)>,
    /// 重定位目录 `(RVA, Size)`。
    pub reloc_directory: Option<(u32, u32)>,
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

/// 解析 PE32 / PE32+ 镜像字节。
///
/// 只接受位于内存中的完整文件镜像字节（按文件布局）；不执行任何系统调用，
/// 不 panic。头部、节表或导出目录损坏时返回 `None`，导出 / 导入 / 重定位子表
/// 中的单个非法条目会被跳过而不是使整张镜像解析失败。
#[poly]
pub fn parse_pe(image: &[u8]) -> Option<PeImage> {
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
    let (Some(funcs_off), Some(names_off), Some(ords_off)) = (
        rva_to_offset(image, funcs_rva),
        rva_to_offset(image, names_rva),
        rva_to_offset(image, ords_rva),
    ) else {
        return Vec::new();
    };
    if !table_range_ok(funcs_off, num_functions, 4, image.raw.len())
        || (num_names > 0
            && (!table_range_ok(names_off, num_names, 4, image.raw.len())
                || !table_range_ok(ords_off, num_names, 2, image.raw.len())))
    {
        return Vec::new();
    }

    let mut named_flags = vec![false; num_functions];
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
        named_flags[ord_index] = true;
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
        while thunk_index < MAX_IMPORT_THUNKS && imports.len() < MAX_TOTAL_IMPORTS {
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
        if imports.len() >= MAX_TOTAL_IMPORTS {
            break;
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
        .find(|section| section.name.as_bytes() == name)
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
