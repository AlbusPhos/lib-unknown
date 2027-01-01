// SPDX-License-Identifier: MPL-2.0

//! 零分配 PE32/PE32+ 文件字节借用视图与惰性遍历接口。

use core::ops::ControlFlow;

use lib_unknown_polymorphism::poly;

use super::memory::RvaReader;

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

/// PE 数据目录项（RVA + 大小）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    /// 目录 RVA。
    pub rva: u32,
    /// 目录大小。
    pub size: u32,
}

impl DataDirectory {
    /// 目录存在（RVA 与大小均非零）时返回 `(rva, size)`。
    #[must_use]
    #[poly]
    pub const fn as_pair(self) -> Option<(u32, u32)> {
        if self.rva == 0 || self.size == 0 {
            None
        } else {
            Some((self.rva, self.size))
        }
    }
}

/// PE 节头摘要。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeSection {
    /// 节名原始 8 字节。
    pub name_raw: [u8; 8],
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

impl PeSection {
    /// 返回去除尾部 NUL 填充后的原始节名切片。
    #[must_use]
    #[poly]
    pub fn name_bytes(&self) -> &[u8] {
        let len = self
            .name_raw
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(self.name_raw.len());
        &self.name_raw[..len]
    }
}

/// 单条基址重定位目标范围。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// 目标 RVA。
    pub rva: u32,
    /// 目标字节宽度。
    pub size: u8,
}

/// PE 头标量字段（不含节表，可自由复制与缓存）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeHeaderScalars {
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
}

impl PeHeaderScalars {
    /// 版本闸门：时间戳、映像大小与 PE 位数必须一致。
    #[must_use]
    #[poly]
    pub const fn version_gate_matches(&self, other: &Self) -> bool {
        self.time_date_stamp == other.time_date_stamp
            && self.size_of_image == other.size_of_image
            && self.is_pe32_plus == other.is_pe32_plus
    }
}

/// 零分配节表惰性视图。
#[derive(Clone, Copy, Debug)]
pub struct SectionTable<'a> {
    entries: &'a [u8],
    count: usize,
}

impl<'a> SectionTable<'a> {
    /// 条目数量。
    #[must_use]
    #[poly]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// 是否为空。
    #[must_use]
    #[poly]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 读取指定下标的节头。
    #[must_use]
    #[poly]
    pub fn get(&self, index: usize) -> Option<PeSection> {
        if index >= self.count {
            return None;
        }
        let base = index.checked_mul(40)?;
        let entry = self.entries.get(base..base.checked_add(40)?)?;
        let name_raw: [u8; 8] = entry.get(0..8)?.try_into().ok()?;
        Some(PeSection {
            name_raw,
            virtual_size: read_u32_at(entry, 8)?,
            virtual_address: read_u32_at(entry, 12)?,
            raw_size: read_u32_at(entry, 16)?,
            raw_offset: read_u32_at(entry, 20)?,
            characteristics: read_u32_at(entry, 36)?,
        })
    }

    /// 按顺序迭代全部节头。
    #[must_use]
    #[poly]
    pub const fn iter(&self) -> SectionIter<'a> {
        SectionIter {
            table: *self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for SectionTable<'a> {
    type Item = PeSection;
    type IntoIter = SectionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        SectionIter {
            table: self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for &SectionTable<'a> {
    type Item = PeSection;
    type IntoIter = SectionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// PE 节表迭代器。
#[derive(Clone, Copy, Debug)]
pub struct SectionIter<'a> {
    table: SectionTable<'a>,
    index: usize,
}

impl Iterator for SectionIter<'_> {
    type Item = PeSection;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        let item = self.table.get(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.table.count.saturating_sub(self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for SectionIter<'_> {}

/// PE 头借用视图。
#[derive(Clone, Copy, Debug)]
pub struct PeHeaderView<'a> {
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
    sections: SectionTable<'a>,
}

impl<'a> PeHeaderView<'a> {
    /// 解析 PE 头与节表（不解析导出/导入/重定位子表）。
    #[must_use]
    #[poly]
    pub fn parse(image: &'a [u8]) -> Option<Self> {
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
        let mut directories = [DataDirectory::default(); 16];
        for (index, directory) in directories.iter_mut().enumerate().take(dir_count) {
            let base = opt
                .checked_add(dirs_off)?
                .checked_add(index.checked_mul(8)?)?;
            *directory = DataDirectory {
                rva: read_u32_at(image, base)?,
                size: read_u32_at(image, base.checked_add(4)?)?,
            };
        }
        let section_table = opt_end;
        let section_bytes = num_sections.checked_mul(40)?;
        let section_end = section_table.checked_add(section_bytes)?;
        if section_end > image.len() {
            return None;
        }
        let entries = image.get(section_table..section_end)?;
        Some(Self {
            is_pe32_plus,
            time_date_stamp,
            size_of_image,
            size_of_headers,
            image_base,
            entry_point,
            directories,
            sections: SectionTable {
                entries,
                count: num_sections,
            },
        })
    }

    /// 返回纯标量头字段。
    #[must_use]
    #[poly]
    pub const fn scalars(&self) -> PeHeaderScalars {
        PeHeaderScalars {
            is_pe32_plus: self.is_pe32_plus,
            time_date_stamp: self.time_date_stamp,
            size_of_image: self.size_of_image,
            size_of_headers: self.size_of_headers,
            image_base: self.image_base,
            entry_point: self.entry_point,
            directories: self.directories,
        }
    }

    /// 返回节表惰性视图。
    #[must_use]
    #[poly]
    pub const fn sections(&self) -> SectionTable<'a> {
        self.sections
    }

    /// 返回节数量。
    #[must_use]
    #[poly]
    pub const fn section_count(&self) -> usize {
        self.sections.len()
    }

    /// 返回指定下标的节头。
    #[must_use]
    #[poly]
    pub fn section(&self, index: usize) -> Option<PeSection> {
        self.sections.get(index)
    }

    /// 返回指定数据目录项；索引越界返回零项。
    #[must_use]
    #[poly]
    pub fn data_directory(&self, index: usize) -> DataDirectory {
        self.directories.get(index).copied().unwrap_or_default()
    }

    /// 按名称查找节区（名称按 ASCII 精确比较）。
    #[must_use]
    #[poly]
    pub fn section_by_name(&self, name: &[u8]) -> Option<PeSection> {
        self.sections
            .iter()
            .find(|section| section.name_bytes() == name)
    }

    /// 将 RVA 映射为文件绝对偏移与从该位置起连续可用的字节数。
    #[must_use]
    #[poly]
    pub fn rva_to_file_span(&self, rva: u32) -> Option<(u64, usize)> {
        if rva < self.size_of_headers {
            let available = self.size_of_headers.checked_sub(rva)? as usize;
            return Some((u64::from(rva), available));
        }
        for section in self.sections.iter() {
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

    /// 版本闸门：时间戳、映像大小与 PE 位数必须一致。
    #[must_use]
    #[poly]
    pub fn version_gate_matches(&self, other: &Self) -> bool {
        self.scalars().version_gate_matches(&other.scalars())
    }
}

/// 单个导出条目的借用视图。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportRef<'a> {
    /// 导出名称（原始字节，借用输入；无名导出为空切片）。
    pub name: &'a [u8],
    /// 导出目标 RVA（转发导出为目录内转发器 RVA）。
    pub rva: u32,
    /// 导出序号。
    pub ordinal: u16,
    /// 是否为转发导出。
    pub forwarded: bool,
}

/// 单条导入条目的借用视图。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportRef<'a> {
    /// 导入模块名（借用输入，每个描述符复用一次）。
    pub module: &'a [u8],
    /// 按名导入的名称（借用输入）。
    pub name: Option<&'a [u8]>,
    /// 按序号导入的序号。
    pub ordinal: Option<u16>,
    /// IAT 槽 RVA。
    pub iat_rva: u32,
}

/// 零分配 PE 文件借用视图。
#[derive(Clone, Copy, Debug)]
pub struct PeFile<'a> {
    raw: &'a [u8],
    headers: PeHeaderView<'a>,
    export_directory: Option<(u32, u32)>,
    import_directory: Option<(u32, u32)>,
    reloc_directory: Option<(u32, u32)>,
}

impl<'a> PeFile<'a> {
    /// 解析 PE 文件字节（仅校验头与节表，子表按需惰性解析）。
    #[must_use]
    #[poly]
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        let headers = PeHeaderView::parse(raw)?;
        let export_directory = headers.directories[0].as_pair();
        let import_directory = headers.directories[1].as_pair();
        let reloc_directory = headers.directories[5].as_pair();
        Some(Self {
            raw,
            headers,
            export_directory,
            import_directory,
            reloc_directory,
        })
    }

    /// 返回原始文件字节。
    #[must_use]
    #[poly]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// 返回 PE 头借用视图。
    #[must_use]
    #[poly]
    pub const fn headers(&self) -> PeHeaderView<'a> {
        self.headers
    }

    /// 返回节表惰性视图。
    #[must_use]
    #[poly]
    pub const fn sections(&self) -> SectionTable<'a> {
        self.headers.sections
    }

    /// 返回节数量。
    #[must_use]
    #[poly]
    pub const fn section_count(&self) -> usize {
        self.headers.sections.len()
    }

    /// 返回指定下标的节头。
    #[must_use]
    #[poly]
    pub fn section(&self, index: usize) -> Option<PeSection> {
        self.headers.sections.get(index)
    }

    /// 按名称查找节区。
    #[must_use]
    #[poly]
    pub fn section_by_name(&self, name: &[u8]) -> Option<PeSection> {
        self.headers.section_by_name(name)
    }

    /// 映像大小。
    #[must_use]
    #[poly]
    pub const fn size_of_image(&self) -> u32 {
        self.headers.size_of_image
    }

    /// 将 RVA 映射到 PE 文件镜像内的字节偏移。
    #[must_use]
    #[poly]
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let rva_usize = rva as usize;
        if rva < self.headers.size_of_headers && rva_usize < self.raw.len() {
            return Some(rva_usize);
        }
        for section in self.headers.sections.iter() {
            let start = section.virtual_address as usize;
            if rva_usize < start {
                continue;
            }
            let delta = rva_usize - start;
            if delta >= section.raw_size as usize {
                continue;
            }
            let offset = (section.raw_offset as usize).checked_add(delta)?;
            if offset < self.raw.len() {
                return Some(offset);
            }
        }
        None
    }

    /// 将 RVA 映射为文件偏移与连续可用字节数。
    #[must_use]
    #[poly]
    pub fn rva_to_file_span(&self, rva: u32) -> Option<(u64, usize)> {
        let (offset, available) = self.headers.rva_to_file_span(rva)?;
        let file_offset = usize::try_from(offset).ok()?;
        let in_file = self.raw.len().checked_sub(file_offset)?;
        if in_file == 0 {
            return None;
        }
        Some((offset, available.min(in_file)))
    }

    /// 判断 RVA 是否落在可执行节区中。
    #[must_use]
    #[poly]
    pub fn rva_is_executable(&self, rva: u32) -> bool {
        for section in self.headers.sections.iter() {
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

    /// 按名称查找导出（返回借用视图，零分配）。
    #[must_use]
    #[poly]
    pub fn lookup_export_by_name(&self, name: &[u8]) -> Option<ExportRef<'a>> {
        if name.is_empty() {
            return None;
        }
        let table = export_table(*self)?;
        for index in 0..table.num_names {
            let Some(export) = named_export_at(&table, index) else {
                continue;
            };
            if export.name == name {
                return Some(export);
            }
        }
        None
    }

    /// 按导出序号查找导出（返回借用视图，零分配）。
    #[must_use]
    #[poly]
    pub fn lookup_export_by_ordinal(&self, ordinal: u16) -> Option<ExportRef<'a>> {
        let table = export_table(*self)?;
        for index in 0..table.num_names {
            if let Some(export) = named_export_at(&table, index)
                && export.ordinal == ordinal
            {
                return Some(export);
            }
        }
        let slot = usize::from(ordinal.checked_sub(u16::try_from(table.base_ordinal).ok()?)?);
        if slot >= table.num_functions {
            return None;
        }
        let func_rva = read_u32_at(self.raw, table.funcs_off.checked_add(slot.checked_mul(4)?)?)?;
        if func_rva == 0 {
            return None;
        }
        Some(ExportRef {
            name: &[],
            rva: func_rva,
            ordinal,
            forwarded: is_forwarder_rva(func_rva, table.dir_rva, table.dir_size),
        })
    }

    /// 迭代全部命名导出（按名称表顺序，零分配）。
    #[poly]
    pub fn for_each_named_export(&self, mut f: impl FnMut(ExportRef<'a>)) {
        let Some(table) = export_table(*self) else {
            return;
        };
        for index in 0..table.num_names {
            if let Some(export) = named_export_at(&table, index) {
                f(export);
            }
        }
    }

    /// 迭代全部导出（含 ordinal-only 导出）。
    ///
    /// `scratch` 用于标记已命名函数槽，长度至少为
    /// `(num_functions + 63) / 64`（可由 [`Self::export_scratch_words`] 获取）。
    /// 返回 `false` 仅表示 `scratch` 容量不足；导出表不可用或为空时返回 `true`
    /// 且不产生任何回调。
    #[must_use]
    #[poly]
    pub fn for_each_export(&self, scratch: &mut [u64], mut f: impl FnMut(ExportRef<'a>)) -> bool {
        let Some(table) = export_table(*self) else {
            return true;
        };
        let required = table.num_functions.div_ceil(64);
        if scratch.len() < required {
            return false;
        }
        for slot in &mut scratch[..required] {
            *slot = 0;
        }
        for index in 0..table.num_names {
            let Some(entry) = export_entry_ordinal(&table, index) else {
                continue;
            };
            let Some(export) = named_export_at(&table, index) else {
                continue;
            };
            let slot = entry as usize;
            if let Some(word) = scratch.get_mut(slot / 64) {
                *word |= 1u64 << (slot % 64);
            }
            f(export);
        }
        for slot in 0..table.num_functions {
            if scratch
                .get(slot / 64)
                .is_some_and(|word| word & (1u64 << (slot % 64)) != 0)
            {
                continue;
            }
            let Some(func_entry) = table
                .funcs_off
                .checked_add(slot.checked_mul(4).unwrap_or(0))
            else {
                continue;
            };
            let Some(func_rva) = read_u32_at(self.raw, func_entry) else {
                continue;
            };
            if func_rva == 0 {
                continue;
            }
            let Some(ordinal) = table
                .base_ordinal
                .checked_add(slot as u32)
                .and_then(|value| u16::try_from(value).ok())
            else {
                continue;
            };
            f(ExportRef {
                name: &[],
                rva: func_rva,
                ordinal,
                forwarded: is_forwarder_rva(func_rva, table.dir_rva, table.dir_size),
            });
        }
        true
    }

    /// 计算 [`Self::for_each_export`] 所需的 scratch 字数（`u64` 元素个数）。
    #[must_use]
    #[poly]
    pub fn export_scratch_words(&self) -> usize {
        export_table(*self)
            .map(|table| table.num_functions.div_ceil(64))
            .unwrap_or(0)
    }

    /// 把地址归属到最近的导出名称（优先位于地址之前、地址最小的导出）。
    #[must_use]
    #[poly]
    pub fn nearest_export(&self, scratch: &mut [u64], rva: u32) -> Option<ExportRef<'a>> {
        let mut before: Option<ExportRef<'a>> = None;
        let mut after: Option<ExportRef<'a>> = None;
        if !self.for_each_export(scratch, |export| {
            if export.forwarded || export.rva == 0 {
                return;
            }
            if export.rva <= rva {
                if before.is_none_or(|current| export.rva > current.rva) {
                    before = Some(export);
                }
            } else if after.is_none_or(|current| export.rva < current.rva) {
                after = Some(export);
            }
        }) {
            return None;
        }
        before.or(after)
    }

    /// 返回流式导入扫描器。
    #[must_use]
    #[poly]
    pub fn imports(&self) -> ImportScan<'a> {
        ImportScan::new(*self)
    }

    /// 以回调方式遍历基址重定位。
    #[poly]
    pub fn for_each_relocation(&self, mut f: impl FnMut(Relocation) -> ControlFlow<()>) {
        let scan = RelocationScan::new(*self);
        for relocation in scan {
            if f(relocation).is_break() {
                break;
            }
        }
    }

    /// 遍历与 `[rva, rva + len)` 重叠的重定位字节在区间内的相对偏移。
    ///
    /// 回调顺序未排序且可能因重叠重定位出现重复；越界或空区间不产生回调。
    #[poly]
    pub fn for_each_relocation_overlapping(&self, rva: u32, len: usize, mut f: impl FnMut(usize)) {
        if len == 0 {
            return;
        }
        let range_start = u64::from(rva);
        let range_end = range_start.saturating_add(len as u64);
        let scan = RelocationScan::new(*self);
        for relocation in scan {
            let reloc_start = u64::from(relocation.rva);
            let reloc_end = reloc_start.saturating_add(u64::from(relocation.size));
            let start = reloc_start.max(range_start);
            let end = reloc_end.min(range_end);
            if start < end {
                for address in start..end {
                    f((address - range_start) as usize);
                }
            }
        }
    }

    /// 返回与 `[rva, rva + len)` 重叠的重定位位置位掩码（`len <= 128`）。
    #[must_use]
    #[poly]
    pub fn relocation_mask(&self, rva: u32, len: usize) -> Option<u128> {
        if len > 128 {
            return None;
        }
        let mut mask = 0u128;
        self.for_each_relocation_overlapping(rva, len, |offset| {
            if offset < len {
                mask |= 1u128 << offset;
            }
        });
        Some(mask)
    }
}

/// 流式导入扫描器。
#[derive(Clone, Debug)]
pub struct ImportScan<'a> {
    file: PeFile<'a>,
    finished: bool,
    truncated: bool,
    entry_size: usize,
    ordinal_flag: u64,
    dir_off: usize,
    desc_index: usize,
    in_thunks: bool,
    module: &'a [u8],
    first_thunk_rva: u32,
    thunk_off: usize,
    thunk_index: usize,
    thunk_terminated: bool,
    total_imports: usize,
}

impl<'a> ImportScan<'a> {
    #[poly]
    fn new(file: PeFile<'a>) -> Self {
        let entry_size = if file.headers.is_pe32_plus { 8 } else { 4 };
        let ordinal_flag = if file.headers.is_pe32_plus {
            1u64 << 63
        } else {
            1u64 << 31
        };
        let mut scan = Self {
            file,
            finished: true,
            truncated: false,
            entry_size,
            ordinal_flag,
            dir_off: 0,
            desc_index: 0,
            in_thunks: false,
            module: &[],
            first_thunk_rva: 0,
            thunk_off: 0,
            thunk_index: 0,
            thunk_terminated: false,
            total_imports: 0,
        };
        let Some((dir_rva, dir_size)) = file.import_directory else {
            return scan;
        };
        if dir_rva == 0 || dir_size == 0 {
            return scan;
        }
        let Some(dir_off) = file.rva_to_offset(dir_rva) else {
            scan.truncated = true;
            return scan;
        };
        scan.dir_off = dir_off;
        scan.finished = false;
        scan
    }

    /// 扫描是否因表截断/畸形/超限而不完整。
    #[must_use]
    #[poly]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    #[poly]
    fn finish(&mut self) {
        self.finished = true;
        self.in_thunks = false;
    }
}

impl<'a> Iterator for ImportScan<'a> {
    type Item = ImportRef<'a>;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            if !self.in_thunks {
                if self.desc_index >= MAX_IMPORT_DESCRIPTORS {
                    self.truncated = true;
                    self.finish();
                    return None;
                }
                let Some(desc) = self
                    .desc_index
                    .checked_mul(20)
                    .and_then(|delta| self.dir_off.checked_add(delta))
                else {
                    self.truncated = true;
                    self.finish();
                    return None;
                };
                let name_field = desc.checked_add(12);
                let first_field = desc.checked_add(16);
                let (Some(orig_thunk_rva), Some(name_rva), Some(first_thunk_rva)) = (
                    read_u32_at(self.file.raw, desc),
                    name_field.and_then(|offset| read_u32_at(self.file.raw, offset)),
                    first_field.and_then(|offset| read_u32_at(self.file.raw, offset)),
                ) else {
                    self.truncated = true;
                    self.finish();
                    return None;
                };
                if orig_thunk_rva == 0 && name_rva == 0 && first_thunk_rva == 0 {
                    self.finish();
                    return None;
                }
                self.desc_index += 1;
                if name_rva == 0 {
                    self.truncated = true;
                    continue;
                }
                let Some(module) =
                    read_cstr_rva_ref(self.file.raw, &self.file, name_rva, MAX_EXPORT_NAME_LEN)
                else {
                    self.truncated = true;
                    continue;
                };
                let thunk_rva = if orig_thunk_rva != 0 {
                    orig_thunk_rva
                } else {
                    first_thunk_rva
                };
                if thunk_rva == 0 {
                    self.truncated = true;
                    continue;
                }
                let Some(thunk_off) = self.file.rva_to_offset(thunk_rva) else {
                    self.truncated = true;
                    continue;
                };
                self.in_thunks = true;
                self.module = module;
                self.first_thunk_rva = first_thunk_rva;
                self.thunk_off = thunk_off;
                self.thunk_index = 0;
                self.thunk_terminated = false;
            }
            if self.thunk_index < MAX_IMPORT_THUNKS {
                if self.total_imports >= MAX_TOTAL_IMPORTS {
                    self.truncated = true;
                    self.finish();
                    return None;
                }
                let Some(raw_thunk) = read_thunk(
                    self.file.raw,
                    self.thunk_off,
                    self.file.headers.is_pe32_plus,
                ) else {
                    self.truncated = true;
                    self.finish();
                    return None;
                };
                if raw_thunk == 0 {
                    self.thunk_terminated = true;
                } else {
                    let Some(iat_delta) = self
                        .thunk_index
                        .checked_mul(self.entry_size)
                        .and_then(|value| u32::try_from(value).ok())
                    else {
                        self.truncated = true;
                        self.finish();
                        return None;
                    };
                    let Some(iat_rva) = self.first_thunk_rva.checked_add(iat_delta) else {
                        self.truncated = true;
                        self.finish();
                        return None;
                    };
                    let result = if raw_thunk & self.ordinal_flag != 0 {
                        ImportRef {
                            module: self.module,
                            name: None,
                            ordinal: Some((raw_thunk & 0xffff) as u16),
                            iat_rva,
                        }
                    } else {
                        let parsed_name = u32::try_from(raw_thunk & !self.ordinal_flag)
                            .ok()
                            .and_then(|import_name_rva| self.file.rva_to_offset(import_name_rva))
                            .and_then(|name_off| name_off.checked_add(2))
                            .and_then(|name_off| {
                                read_cstr_at_ref(self.file.raw, name_off, MAX_EXPORT_NAME_LEN)
                            })
                            .filter(|name| !name.is_empty());
                        let Some(name) = parsed_name else {
                            self.truncated = true;
                            self.finish();
                            return None;
                        };
                        ImportRef {
                            module: self.module,
                            name: Some(name),
                            ordinal: None,
                            iat_rva,
                        }
                    };
                    self.thunk_index += 1;
                    let Some(next_off) = self.thunk_off.checked_add(self.entry_size) else {
                        self.truncated = true;
                        self.finish();
                        return None;
                    };
                    self.thunk_off = next_off;
                    self.total_imports += 1;
                    return Some(result);
                }
            }
            if !self.thunk_terminated {
                self.truncated = true;
            }
            self.in_thunks = false;
            if self.truncated {
                self.finish();
                return None;
            }
        }
    }
}

/// 流式基址重定位扫描器（迭代器形式）。
#[derive(Clone, Debug)]
pub struct RelocationScan<'a> {
    file: PeFile<'a>,
    finished: bool,
    end_rva: u32,
    cur_rva: u32,
    next_rva: u32,
    blocks: usize,
    in_block: bool,
    page_rva: u32,
    entries_off: usize,
    entry_index: usize,
    entry_count: usize,
    total: usize,
}

impl<'a> RelocationScan<'a> {
    #[poly]
    fn new(file: PeFile<'a>) -> Self {
        let mut scan = Self {
            file,
            finished: true,
            end_rva: 0,
            cur_rva: 0,
            next_rva: 0,
            blocks: 0,
            in_block: false,
            page_rva: 0,
            entries_off: 0,
            entry_index: 0,
            entry_count: 0,
            total: 0,
        };
        let Some((dir_rva, dir_size)) = file.reloc_directory else {
            return scan;
        };
        if dir_rva == 0 || dir_size == 0 {
            return scan;
        }
        scan.finished = false;
        scan.end_rva = dir_rva.saturating_add(dir_size);
        scan.cur_rva = dir_rva;
        scan
    }
}

impl Iterator for RelocationScan<'_> {
    type Item = Relocation;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.finished {
                return None;
            }
            if self.in_block && self.entry_index < self.entry_count {
                let index = self.entry_index;
                self.entry_index += 1;
                let Some(entry_off) = index
                    .checked_mul(2)
                    .and_then(|value| self.entries_off.checked_add(value))
                else {
                    self.finished = true;
                    return None;
                };
                let Some(entry) = read_u16_at(self.file.raw, entry_off) else {
                    self.finished = true;
                    return None;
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
                let Some(rva) = self.page_rva.checked_add(offset) else {
                    continue;
                };
                self.total += 1;
                if self.total >= MAX_RELOCATIONS {
                    self.finished = true;
                }
                return Some(Relocation { rva, size });
            }
            if self.in_block {
                self.in_block = false;
                self.cur_rva = self.next_rva;
            }
            if self.cur_rva >= self.end_rva
                || self.blocks >= MAX_RELOCATION_BLOCKS
                || self.total >= MAX_RELOCATIONS
            {
                self.finished = true;
                return None;
            }
            self.blocks += 1;
            let Some(block_off) = self.file.rva_to_offset(self.cur_rva) else {
                self.finished = true;
                return None;
            };
            let Some(page_rva) = read_u32_at(self.file.raw, block_off) else {
                self.finished = true;
                return None;
            };
            let Some(size_off) = block_off.checked_add(4) else {
                self.finished = true;
                return None;
            };
            let Some(block_size) = read_u32_at(self.file.raw, size_off).map(|value| value as usize)
            else {
                self.finished = true;
                return None;
            };
            if block_size < 8 || !block_size.is_multiple_of(2) {
                self.finished = true;
                return None;
            }
            let Some(next_rva) = self.cur_rva.checked_add(block_size as u32) else {
                self.finished = true;
                return None;
            };
            if next_rva <= self.cur_rva {
                self.finished = true;
                return None;
            }
            let Some(entries_off) = block_off.checked_add(8) else {
                self.finished = true;
                return None;
            };
            let entry_count = (block_size - 8) / 2;
            if !table_range_ok(entries_off, entry_count, 2, self.file.raw.len()) {
                self.finished = true;
                return None;
            }
            self.in_block = true;
            self.page_rva = page_rva;
            self.entries_off = entries_off;
            self.entry_index = 0;
            self.entry_count = entry_count;
            self.next_rva = next_rva;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ExportTableView<'a> {
    file: PeFile<'a>,
    dir_rva: u32,
    dir_size: u32,
    base_ordinal: u32,
    num_functions: usize,
    num_names: usize,
    funcs_off: usize,
    names_off: usize,
    ords_off: usize,
}

#[poly]
fn export_table<'a>(file: PeFile<'a>) -> Option<ExportTableView<'a>> {
    let (dir_rva, dir_size) = file.export_directory?;
    let dir_off = file.rva_to_offset(dir_rva)?;
    if !table_range_ok(dir_off, 1, 40, file.raw.len()) {
        return None;
    }
    let base_ordinal = read_u32_at(file.raw, dir_off.checked_add(16)?)?;
    let num_functions = read_u32_at(file.raw, dir_off.checked_add(20)?)? as usize;
    let num_names = read_u32_at(file.raw, dir_off.checked_add(24)?)? as usize;
    if num_functions == 0 || num_functions > MAX_EXPORT_FUNCTIONS || num_names > MAX_EXPORT_NAMES {
        return None;
    }
    let funcs_rva = read_u32_at(file.raw, dir_off.checked_add(28)?)?;
    let names_rva = read_u32_at(file.raw, dir_off.checked_add(32)?)?;
    let ords_rva = read_u32_at(file.raw, dir_off.checked_add(36)?)?;
    let funcs_off = file.rva_to_offset(funcs_rva)?;
    if !table_range_ok(funcs_off, num_functions, 4, file.raw.len()) {
        return None;
    }
    let (names_off, ords_off) = if num_names == 0 {
        (0usize, 0usize)
    } else {
        let names_off = file.rva_to_offset(names_rva)?;
        let ords_off = file.rva_to_offset(ords_rva)?;
        if !table_range_ok(names_off, num_names, 4, file.raw.len())
            || !table_range_ok(ords_off, num_names, 2, file.raw.len())
        {
            return None;
        }
        (names_off, ords_off)
    };
    Some(ExportTableView {
        file,
        dir_rva,
        dir_size,
        base_ordinal,
        num_functions,
        num_names,
        funcs_off,
        names_off,
        ords_off,
    })
}

#[poly]
fn export_entry_ordinal(table: &ExportTableView<'_>, index: usize) -> Option<u16> {
    if index >= table.num_names {
        return None;
    }
    let ord_entry = table.ords_off.checked_add(index.checked_mul(2)?)?;
    read_u16_at(table.file.raw, ord_entry)
}

#[poly]
fn named_export_at<'a>(table: &ExportTableView<'a>, index: usize) -> Option<ExportRef<'a>> {
    let raw = table.file.raw;
    let name_entry = table.names_off.checked_add(index.checked_mul(4)?)?;
    let name_rva = read_u32_at(raw, name_entry)?;
    let ord_index = usize::from(export_entry_ordinal(table, index)?);
    if ord_index >= table.num_functions {
        return None;
    }
    let func_entry = table.funcs_off.checked_add(ord_index.checked_mul(4)?)?;
    let func_rva = read_u32_at(raw, func_entry)?;
    if func_rva == 0 {
        return None;
    }
    let name = read_cstr_rva_ref(raw, &table.file, name_rva, MAX_EXPORT_NAME_LEN)?;
    if name.is_empty() {
        return None;
    }
    let ordinal = table
        .base_ordinal
        .checked_add(ord_index as u32)
        .and_then(|value| u16::try_from(value).ok())?;
    Some(ExportRef {
        name,
        rva: func_rva,
        ordinal,
        forwarded: is_forwarder_rva(func_rva, table.dir_rva, table.dir_size),
    })
}

impl RvaReader for PeFile<'_> {
    #[poly]
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let offset = self.rva_to_offset(rva)?;
        if offset >= self.raw.len() {
            return None;
        }
        let count = (self.raw.len() - offset).min(out.len());
        out[..count].copy_from_slice(&self.raw[offset..offset + count]);
        Some(count)
    }

    #[poly]
    fn slice_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let offset = self.rva_to_offset(rva)?;
        let end = offset.checked_add(len)?;
        self.raw.get(offset..end)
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
fn read_cstr_at_ref(data: &[u8], offset: usize, max_len: usize) -> Option<&[u8]> {
    let tail = data.get(offset..)?;
    let limit = max_len.min(tail.len());
    let end = tail[..limit].iter().position(|&byte| byte == 0)?;
    Some(&tail[..end])
}

#[poly]
fn read_cstr_rva_ref<'a>(
    raw: &'a [u8],
    file: &PeFile<'a>,
    rva: u32,
    max_len: usize,
) -> Option<&'a [u8]> {
    let offset = file.rva_to_offset(rva)?;
    read_cstr_at_ref(raw, offset, max_len)
}

#[poly]
fn is_forwarder_rva(rva: u32, dir_rva: u32, dir_size: u32) -> bool {
    dir_size != 0 && rva >= dir_rva && (rva - dir_rva) < dir_size
}

#[poly]
fn read_thunk(data: &[u8], offset: usize, is_pe32_plus: bool) -> Option<u64> {
    if is_pe32_plus {
        read_u64_at(data, offset)
    } else {
        read_u32_at(data, offset).map(u64::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn minimal_pe32_plus() -> [u8; 0x400] {
        let mut raw = [0u8; 0x400];
        put_u16(&mut raw, 0, IMAGE_DOS_SIGNATURE);
        put_u32(&mut raw, 0x3c, 0x40);
        put_u32(&mut raw, 0x40, IMAGE_NT_SIGNATURE);
        put_u16(&mut raw, 0x44, 0x8664);
        put_u16(&mut raw, 0x46, 1);
        put_u32(&mut raw, 0x48, 0x1234_5678);
        put_u16(&mut raw, 0x54, 0xf0);
        let opt = 0x58usize;
        put_u16(&mut raw, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        put_u32(&mut raw, opt + 16, 0x1010);
        put_u64(&mut raw, opt + 24, 0x1_4000_0000);
        put_u32(&mut raw, opt + 0x38, 0x3000);
        put_u32(&mut raw, opt + 0x3c, 0x200);
        put_u32(&mut raw, opt + 0x6c, 16);
        let section = opt + 0xf0;
        raw[section..section + 5].copy_from_slice(b".text");
        put_u32(&mut raw, section + 8, 0x1000);
        put_u32(&mut raw, section + 12, 0x1000);
        put_u32(&mut raw, section + 16, 0x200);
        put_u32(&mut raw, section + 20, 0x200);
        put_u32(&mut raw, section + 36, 0x6000_0020);
        raw
    }

    #[test]
    fn parses_minimal_pe_view_without_alloc() {
        let raw = minimal_pe32_plus();
        let headers = PeHeaderView::parse(&raw).expect("minimal headers");
        assert!(headers.is_pe32_plus);
        assert_eq!(headers.image_base, 0x1_4000_0000);
        assert_eq!(headers.section_count(), 1);
        let section = headers.section_by_name(b".text").expect("text section");
        assert_eq!(section.virtual_address, 0x1000);
        assert_eq!(headers.rva_to_file_span(0x100), Some((0x100, 0x100)));
        assert_eq!(headers.rva_to_file_span(0x1100), Some((0x300, 0x100)));
        let scalars = headers.scalars();
        assert!(scalars.version_gate_matches(&headers.scalars()));

        let file = PeFile::parse(&raw).expect("minimal PE view");
        assert_eq!(file.rva_to_offset(0x1000), Some(0x200));
        assert!(file.rva_is_executable(0x1000));
        assert!(!file.rva_is_executable(0x2000));
        assert!(file.lookup_export_by_name(b"Missing").is_none());
        assert!(file.lookup_export_by_ordinal(1).is_none());
        assert_eq!(file.export_scratch_words(), 0);
        let mut imports = file.imports();
        assert!(imports.next().is_none());
        assert!(!imports.truncated());
        let mut relocation_count = 0usize;
        file.for_each_relocation(|_| {
            relocation_count += 1;
            core::ops::ControlFlow::Continue(())
        });
        assert_eq!(relocation_count, 0);
        assert_eq!(file.relocation_mask(0x1000, 24), Some(0));
        assert_eq!(file.nearest_export(&mut [], 0x1000), None);
    }
}
