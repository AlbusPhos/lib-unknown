// SPDX-License-Identifier: MPL-2.0

//! 基于 RVA 读取器的 PE 导出表解析（零分配）。

use lib_unknown_polymorphism::poly;

use crate::reader::ReadAt;

/// 按 RVA 读取字节的视图抽象。
///
/// 实现者可以把 RVA 映射到磁盘文件偏移（`PeFile`）或内存模块基址 + RVA
/// （Windows `ReadProcessMemory` / 裸地址适配）。
pub trait RvaReader {
    /// 从 `rva` 读取至多 `out.len()` 字节，返回实际读取字节数。
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize>;

    /// 若底层为连续只读镜像（`&[u8]`、只读文件映射或等效视图），
    /// 从 `rva` 借用恰好 `len` 字节；默认返回 `None`，继续使用 [`Self::read_rva`]。
    fn slice_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let _ = (rva, len);
        None
    }
}

#[poly]
fn read_u8<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u8> {
    if let Some(bytes) = reader.slice_rva(rva, 1) {
        return Some(bytes[0]);
    }
    let mut buf = [0u8; 1];
    (reader.read_rva(rva, &mut buf)? == 1).then_some(buf[0])
}

#[poly]
fn read_u16<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u16> {
    if let Some(bytes) = reader.slice_rva(rva, 2) {
        return Some(u16::from_le_bytes([bytes[0], bytes[1]]));
    }
    let mut buf = [0u8; 2];
    (reader.read_rva(rva, &mut buf)? == 2).then_some(u16::from_le_bytes(buf))
}

#[poly]
fn read_u32<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u32> {
    if let Some(bytes) = reader.slice_rva(rva, 4) {
        return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let mut buf = [0u8; 4];
    (reader.read_rva(rva, &mut buf)? == 4).then_some(u32::from_le_bytes(buf))
}

#[poly]
fn checked_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}

#[poly]
fn file_read_u16<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u16> {
    if let Some(bytes) = reader.slice_at(offset, 2) {
        return Some(u16::from_le_bytes([bytes[0], bytes[1]]));
    }
    let mut buf = [0u8; 2];
    (reader.read(offset, &mut buf)? == 2).then_some(u16::from_le_bytes(buf))
}

#[poly]
fn file_read_u32<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u32> {
    if let Some(bytes) = reader.slice_at(offset, 4) {
        return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let mut buf = [0u8; 4];
    (reader.read(offset, &mut buf)? == 4).then_some(u32::from_le_bytes(buf))
}

/// 已解析的 PE 导出目录字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportDirectory {
    /// 导出目录 RVA。
    pub rva: u32,
    /// 导出目录大小。
    pub size: u32,
    /// 序号基值。
    pub base: u32,
    /// 函数 RVA 表项数。
    pub num_functions: u32,
    /// 名称表项数。
    pub num_names: u32,
    /// 函数 RVA 表 RVA。
    pub functions_rva: u32,
    /// 名称 RVA 表 RVA。
    pub names_rva: u32,
    /// 名称序号表 RVA。
    pub ordinals_rva: u32,
}

/// 读取 PE 头并定位导出目录。
#[must_use]
#[poly]
pub fn export_directory<R: RvaReader + ?Sized>(reader: &R) -> Option<ExportDirectory> {
    if read_u16(reader, 0)? != 0x5a4d {
        return None;
    }
    let e_lfanew = read_u32(reader, 0x3c)?;
    if e_lfanew < 0x40 {
        return None;
    }
    let nt = e_lfanew;
    if read_u32(reader, nt)? != 0x0000_4550 {
        return None;
    }
    let opt = checked_add(nt, 0x18)?;
    let magic = read_u16(reader, opt)?;
    let (num_rva_off, dirs_off) = match magic {
        0x020b => (0x6c_u32, 0x70_u32),
        0x010b => (0x5c_u32, 0x60_u32),
        _ => return None,
    };
    let num_rva = read_u32(reader, checked_add(opt, num_rva_off)?)?;
    if num_rva == 0 {
        return None;
    }
    let dir = checked_add(opt, dirs_off)?;
    let rva = read_u32(reader, dir)?;
    let size = read_u32(reader, checked_add(dir, 4)?)?;
    if rva == 0 || size == 0 {
        return None;
    }
    let header_end = checked_add(rva, 0x28)?;
    if header_end < rva {
        return None;
    }
    let base = read_u32(reader, checked_add(rva, 0x10)?)?;
    let num_functions = read_u32(reader, checked_add(rva, 0x14)?)?;
    let num_names = read_u32(reader, checked_add(rva, 0x18)?)?;
    let functions_rva = read_u32(reader, checked_add(rva, 0x1c)?)?;
    let names_rva = read_u32(reader, checked_add(rva, 0x20)?)?;
    let ordinals_rva = read_u32(reader, checked_add(rva, 0x24)?)?;
    Some(ExportDirectory {
        rva,
        size,
        base,
        num_functions,
        num_names,
        functions_rva,
        names_rva,
        ordinals_rva,
    })
}

#[poly]
fn cstr_rva_eq<R: RvaReader + ?Sized>(reader: &R, rva: u32, expected: &[u8]) -> bool {
    if expected.is_empty() || expected.len() > 512 {
        return false;
    }
    if let Some(len) = expected.len().checked_add(1)
        && let Some(bytes) = reader.slice_rva(rva, len)
    {
        for (index, &want) in expected.iter().enumerate() {
            if bytes[index] != want {
                return false;
            }
        }
        return bytes[expected.len()] == 0;
    }
    for (index, &want) in expected.iter().enumerate() {
        let Some(addr) = checked_add(rva, index as u32) else {
            return false;
        };
        if read_u8(reader, addr) != Some(want) {
            return false;
        }
    }
    let Some(end) = checked_add(rva, expected.len() as u32) else {
        return false;
    };
    read_u8(reader, end) == Some(0)
}

/// 按名称查找导出函数的 RVA（若 RVA 落在导出目录内则为转发器字符串）。
#[must_use]
#[poly]
pub fn lookup_export_name<R: RvaReader + ?Sized>(reader: &R, name: &[u8]) -> Option<u32> {
    if name.is_empty() || name.len() > 512 {
        return None;
    }
    let dir = export_directory(reader)?;
    if dir.num_names == 0 || dir.num_names > 65_536 || dir.num_functions > 65_536 {
        return None;
    }
    let mut matched_slot = None;
    for index in 0..dir.num_names {
        let name_ptr_rva = checked_add(dir.names_rva, index.checked_mul(4)?)?;
        let name_rva = read_u32(reader, name_ptr_rva)?;
        if name_rva == 0 {
            continue;
        }
        if cstr_rva_eq(reader, name_rva, name) {
            let ordinal_rva = checked_add(dir.ordinals_rva, index.checked_mul(2)?)?;
            matched_slot = Some(u32::from(read_u16(reader, ordinal_rva)?));
            break;
        }
    }
    let slot = matched_slot?;
    if slot >= dir.num_functions {
        return None;
    }
    let func_rva = checked_add(dir.functions_rva, slot.checked_mul(4)?)?;
    read_u32(reader, func_rva)
}

/// 按序号查找导出函数的 RVA。
#[must_use]
#[poly]
pub fn lookup_export_ordinal<R: RvaReader + ?Sized>(reader: &R, ordinal: u32) -> Option<u32> {
    let dir = export_directory(reader)?;
    if dir.num_functions == 0 || dir.num_functions > 65_536 || ordinal < dir.base {
        return None;
    }
    let slot = ordinal.checked_sub(dir.base)?;
    if slot >= dir.num_functions {
        return None;
    }
    let func_rva = checked_add(dir.functions_rva, slot.checked_mul(4)?)?;
    read_u32(reader, func_rva)
}

/// 判断函数 RVA 是否落在导出目录范围内（即 forwarder 字符串）。
#[must_use]
#[poly]
pub fn is_forwarder(directory: &ExportDirectory, function_rva: u32) -> bool {
    function_rva >= directory.rva
        && directory
            .rva
            .checked_add(directory.size)
            .is_some_and(|end| function_rva < end)
}

/// 把转发器字符串读取到调用方缓冲区，返回有效长度（不含 NUL）。
#[must_use]
#[poly]
pub fn read_forwarder_into<R: RvaReader + ?Sized>(
    reader: &R,
    function_rva: u32,
    out: &mut [u8],
) -> Option<usize> {
    if out.is_empty() || function_rva == 0 {
        return None;
    }
    for (index, slot) in out.iter_mut().enumerate() {
        let byte = read_u8(reader, checked_add(function_rva, index as u32)?)?;
        if byte == 0 {
            return Some(index);
        }
        *slot = byte;
    }
    None
}

/// 判断函数 RVA 是否位于转发器范围内并读取转发器字符串。
#[must_use]
#[poly]
pub fn read_forwarder<R: RvaReader + ?Sized>(
    reader: &R,
    function_rva: u32,
    out: &mut [u8],
) -> Option<usize> {
    let dir = export_directory(reader)?;
    if !is_forwarder(&dir, function_rva) {
        return None;
    }
    read_forwarder_into(reader, function_rva, out)
}

const MAX_FILE_SECTIONS: usize = 96;

#[derive(Clone, Copy, Debug, Default)]
struct FileSection {
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

struct FilePeView<'a, R: ReadAt + ?Sized> {
    reader: &'a R,
    size_of_headers: u32,
    section_table: u64,
    section_count: usize,
    sections: [FileSection; MAX_FILE_SECTIONS],
    cache_valid: bool,
}

impl<R: ReadAt + ?Sized> FilePeView<'_, R> {
    #[poly]
    fn find_section(&self, rva: u32) -> Option<FileSection> {
        for section in &self.sections[..self.section_count] {
            if rva >= section.virtual_address && rva - section.virtual_address < section.raw_size {
                return Some(*section);
            }
        }
        None
    }
}

impl<R: ReadAt + ?Sized> RvaReader for FilePeView<'_, R> {
    #[poly]
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        if rva < self.size_of_headers {
            let available = (self.size_of_headers - rva) as usize;
            let count = available.min(out.len());
            return self.reader.read(u64::from(rva), &mut out[..count]);
        }
        if self.cache_valid {
            let section = self.find_section(rva)?;
            let offset = u64::from(section.raw_offset)
                .checked_add(u64::from(rva - section.virtual_address))?;
            return self.reader.read(offset, out);
        }
        for index in 0..self.section_count {
            let base = self
                .section_table
                .checked_add((index as u64).checked_mul(40)?)?;
            let raw_size = file_read_u32(self.reader, base.checked_add(16)?)?;
            let raw_offset = file_read_u32(self.reader, base.checked_add(20)?)?;
            let va = file_read_u32(self.reader, base.checked_add(12)?)?;
            if rva < va || rva - va >= raw_size {
                continue;
            }
            let offset = u64::from(raw_offset).checked_add(u64::from(rva - va))?;
            return self.reader.read(offset, out);
        }
        None
    }

    #[poly]
    fn slice_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let slice = self.reader.as_slice()?;
        if rva < self.size_of_headers {
            let available = (self.size_of_headers - rva) as usize;
            if len > available {
                return None;
            }
            let start = rva as usize;
            let end = start.checked_add(len)?;
            return slice.get(start..end);
        }
        if !self.cache_valid {
            return None;
        }
        let section = self.find_section(rva)?;
        let offset =
            u64::from(section.raw_offset).checked_add(u64::from(rva - section.virtual_address))?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        slice.get(start..end)
    }
}

#[poly]
fn parse_file_view<'a, R: ReadAt + ?Sized>(reader: &'a R) -> Option<FilePeView<'a, R>> {
    if file_read_u16(reader, 0)? != 0x5a4d {
        return None;
    }
    let e_lfanew = u64::from(file_read_u32(reader, 0x3c)?);
    if e_lfanew < 0x40 || file_read_u32(reader, e_lfanew)? != 0x0000_4550 {
        return None;
    }
    let num_sections = usize::from(file_read_u16(reader, e_lfanew.checked_add(6)?)?);
    if num_sections == 0 || num_sections > MAX_FILE_SECTIONS {
        return None;
    }
    let opt_size = usize::from(file_read_u16(reader, e_lfanew.checked_add(20)?)?);
    let opt = e_lfanew.checked_add(24)?;
    if opt_size < 0x60 {
        return None;
    }
    let magic = file_read_u16(reader, opt)?;
    let min_opt = match magic {
        0x020b => 0x70usize,
        0x010b => 0x60usize,
        _ => return None,
    };
    if opt_size < min_opt {
        return None;
    }
    let size_of_headers = file_read_u32(reader, opt.checked_add(0x3c)?)?;
    let section_table = opt.checked_add(opt_size as u64)?;
    if let Some(len) = reader.len() {
        let end = section_table.checked_add((num_sections as u64).checked_mul(40)?)?;
        if end > len {
            return None;
        }
    }
    let mut sections = [FileSection::default(); MAX_FILE_SECTIONS];
    let mut cache_valid = true;
    for (index, slot) in sections.iter_mut().enumerate().take(num_sections) {
        let Some(base) = (index as u64)
            .checked_mul(40)
            .and_then(|delta| section_table.checked_add(delta))
        else {
            cache_valid = false;
            break;
        };
        let (Some(va_offset), Some(size_offset), Some(raw_offset_field)) = (
            base.checked_add(12),
            base.checked_add(16),
            base.checked_add(20),
        ) else {
            cache_valid = false;
            break;
        };
        let (Some(va), Some(raw_size), Some(raw_offset)) = (
            file_read_u32(reader, va_offset),
            file_read_u32(reader, size_offset),
            file_read_u32(reader, raw_offset_field),
        ) else {
            cache_valid = false;
            break;
        };
        *slot = FileSection {
            virtual_address: va,
            raw_size,
            raw_offset,
        };
    }
    Some(FilePeView {
        reader,
        size_of_headers,
        section_table,
        section_count: num_sections,
        sections,
        cache_valid,
    })
}

/// 判断普通 PE 文件是否导出指定名称（零分配；供自动加载预筛选使用）。
///
/// 仅解析头、节表与导出名称表；不需要重定位/执行代码。畸形或越界输入返回
/// `false`。
#[must_use]
#[poly]
pub fn contains_export_in_file<R: RvaReader + ?Sized>(reader: &R, name: &[u8]) -> bool {
    lookup_export_name(reader, name).is_some()
}

/// 从普通文件 `ReadAt` 视图判断 PE 是否导出指定名称（零分配）。
#[must_use]
#[poly]
pub fn contains_export_in_read_at<R: ReadAt + ?Sized>(reader: &R, name: &[u8]) -> bool {
    let Some(view) = parse_file_view(reader) else {
        return false;
    };
    contains_export_in_file(&view, name)
}

/// 供使用 [`ReadAt`] 文件/内存视图的调用方获取 PE 文件大小/范围校验辅助。
///
/// 该函数仅验证 PE 头与节表布局并返回 `size_of_headers`（不执行任何分配）；
/// 仅供内部预筛选路径使用。
#[must_use]
#[poly]
pub fn file_size_of_headers<R: ReadAt + ?Sized>(reader: &R) -> Option<u32> {
    parse_file_view(reader).map(|view| view.size_of_headers)
}
