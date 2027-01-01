// SPDX-License-Identifier: MPL-2.0

//! 零分配 ELF 文件字节借用视图与惰性遍历接口。

use core::ops::Range;

use lib_unknown_polymorphism::poly;

use super::*;
use crate::arch::Arch;
use crate::error::ParseError;

/// 解析后的 ELF 头摘要。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfHeader {
    /// 位宽类别。
    pub class: Class,
    /// 文件类型（`ET_EXEC` / `ET_DYN`）。
    pub e_type: u16,
    /// 机器类型。
    pub machine: u16,
    /// 入口虚拟地址。
    pub entry: u64,
    /// 程序头表文件偏移。
    pub phoff: u64,
    /// 节头表文件偏移。
    pub shoff: u64,
    /// 程序头条目大小。
    pub phentsize: u16,
    /// 程序头数量。
    pub phnum: u16,
    /// 节头条目大小。
    pub shentsize: u16,
    /// 节头数量。
    pub shnum: u16,
    /// 节名字符串表节索引。
    pub shstrndx: u16,
}

/// 程序头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramHeader {
    /// 段类型。
    pub p_type: u32,
    /// 段权限位。
    pub p_flags: u32,
    /// 文件偏移。
    pub p_offset: u64,
    /// 虚拟地址。
    pub p_vaddr: u64,
    /// 文件内大小。
    pub p_filesz: u64,
    /// 内存内大小。
    pub p_memsz: u64,
    /// 对齐。
    pub p_align: u64,
}

/// 节头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionHeader {
    /// 节名字符串表偏移。
    pub sh_name: u32,
    /// 节类型。
    pub sh_type: u32,
    /// 节标志。
    pub sh_flags: u64,
    /// 节虚拟地址。
    pub sh_addr: u64,
    /// 节文件偏移。
    pub sh_offset: u64,
    /// 节大小。
    pub sh_size: u64,
    /// 关联节索引。
    pub sh_link: u32,
    /// 条目大小。
    pub sh_entsize: u64,
}

/// 动态段中的表位置。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicTable {
    /// 链接时虚拟地址。
    pub vaddr: u64,
    /// 文件偏移。
    pub file_offset: usize,
    /// 字节大小。
    pub size: usize,
}

/// 动态符号条目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSymbol {
    /// 名称在字符串表中的偏移。
    pub name_offset: u32,
    /// 符号值。
    pub value: u64,
    /// 符号大小。
    pub size: u64,
    /// `st_info`（绑定与类型）。
    pub info: u8,
    /// `st_other`（可见性）。
    pub other: u8,
    /// 节索引。
    pub shndx: u16,
    /// 版本索引（若存在）。
    pub version: Option<u16>,
    /// 符号表下标。
    pub index: usize,
}

impl ElfSymbol {
    /// 符号绑定。
    #[must_use]
    #[poly]
    pub const fn binding(self) -> u8 {
        self.info >> 4
    }

    /// 符号类型。
    #[must_use]
    #[poly]
    pub const fn sym_type(self) -> u8 {
        self.info & 0x0f
    }

    /// 是否为弱符号。
    #[must_use]
    #[poly]
    pub const fn is_weak(self) -> bool {
        self.binding() == STB_WEAK
    }

    /// 是否为未定义符号。
    #[must_use]
    #[poly]
    pub const fn is_undefined(self) -> bool {
        self.shndx == SHN_UNDEF
    }

    /// 是否为已定义符号。
    #[must_use]
    #[poly]
    pub const fn is_defined(self) -> bool {
        !self.is_undefined() && self.shndx != SHN_COMMON
    }

    /// 是否为 IFUNC 符号。
    #[must_use]
    #[poly]
    pub const fn is_ifunc(self) -> bool {
        self.sym_type() == STT_GNU_IFUNC
    }

    /// 是否带有效符号版本（版本索引大于 1 或设置隐藏位）。
    #[must_use]
    #[poly]
    pub const fn is_versioned(self) -> bool {
        match self.version {
            Some(version) => (version & 0x7fff) > 1 || (version & 0x8000) != 0,
            None => false,
        }
    }
}

/// 符号地址匹配结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolMatch {
    /// 存在同名已定义强符号，运行期地址与观测值一致。
    Match,
    /// 存在同名强符号但运行期地址不一致。
    Mismatch,
    /// 符号缺失、弱符号、IFUNC、绝对/公共符号或无法可靠判断。
    Unreliable,
}

/// 重定位来源。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocSource {
    /// `DT_JMPREL` 表。
    Jmprel,
    /// `DT_RELA` 表。
    Rela,
    /// `DT_REL` 表。
    Rel,
    /// `DT_RELR` 表。
    Relr,
}

/// 归类后的重定位种类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// 无操作/保留。
    None,
    /// 相对重定位。
    Relative,
    /// GOT PLT 跳转槽。
    JumpSlot,
    /// GOT 全局数据槽。
    GlobDat,
    /// 绝对地址。
    Absolute,
    /// COPY。
    Copy,
    /// TLS。
    Tls,
    /// IRELATIVE。
    IRelative,
    /// 其它类型（保留原始类型号）。
    Other(u32),
}

impl RelocKind {
    /// 是否属于 GOT 槽重定位。
    #[must_use]
    #[poly]
    pub const fn is_got_slot(self) -> bool {
        matches!(self, Self::JumpSlot | Self::GlobDat)
    }
}

/// 单条重定位记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// 目标虚拟地址/偏移。
    pub offset: u64,
    /// 原始重定位类型号。
    pub raw_type: u32,
    /// 归类后的种类。
    pub kind: RelocKind,
    /// 符号表下标。
    pub sym_index: u32,
    /// RELA 加数。
    pub addend: Option<i64>,
    /// 来源表。
    pub source: RelocSource,
    /// 在源重定位表中的索引（仅 `Jmprel` 源有效）。
    pub plt_index: Option<u32>,
}

/// 程序头惰性视图。
#[derive(Clone, Copy, Debug)]
pub struct ProgramHeaderTable<'a> {
    raw: &'a [u8],
    class: Class,
    start: usize,
    entry_size: usize,
    count: usize,
}

impl<'a> ProgramHeaderTable<'a> {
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

    /// 读取指定下标的程序头。
    #[must_use]
    #[poly]
    pub fn get(&self, index: usize) -> Option<ProgramHeader> {
        if index >= self.count {
            return None;
        }
        let base = self
            .start
            .checked_add(index.checked_mul(self.entry_size)?)?;
        decode_program_header(self.raw, base, self.class)
    }

    /// 按顺序迭代全部程序头。
    #[must_use]
    #[poly]
    pub const fn iter(&self) -> ProgramHeaderIter<'a> {
        ProgramHeaderIter {
            table: *self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for ProgramHeaderTable<'a> {
    type Item = ProgramHeader;
    type IntoIter = ProgramHeaderIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        ProgramHeaderIter {
            table: self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for &ProgramHeaderTable<'a> {
    type Item = ProgramHeader;
    type IntoIter = ProgramHeaderIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// 程序头迭代器。
#[derive(Clone, Copy, Debug)]
pub struct ProgramHeaderIter<'a> {
    table: ProgramHeaderTable<'a>,
    index: usize,
}

impl Iterator for ProgramHeaderIter<'_> {
    type Item = ProgramHeader;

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

impl ExactSizeIterator for ProgramHeaderIter<'_> {}

/// 节头惰性视图。
#[derive(Clone, Copy, Debug)]
pub struct SectionHeaderTable<'a> {
    raw: &'a [u8],
    class: Class,
    start: usize,
    entry_size: usize,
    count: usize,
}

impl<'a> SectionHeaderTable<'a> {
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
    pub fn get(&self, index: usize) -> Option<SectionHeader> {
        if index >= self.count {
            return None;
        }
        let base = self
            .start
            .checked_add(index.checked_mul(self.entry_size)?)?;
        decode_section_header(self.raw, base, self.class)
    }

    /// 按顺序迭代全部节头。
    #[must_use]
    #[poly]
    pub const fn iter(&self) -> SectionHeaderIter<'a> {
        SectionHeaderIter {
            table: *self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for SectionHeaderTable<'a> {
    type Item = SectionHeader;
    type IntoIter = SectionHeaderIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        SectionHeaderIter {
            table: self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for &SectionHeaderTable<'a> {
    type Item = SectionHeader;
    type IntoIter = SectionHeaderIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// 节头迭代器。
#[derive(Clone, Copy, Debug)]
pub struct SectionHeaderIter<'a> {
    table: SectionHeaderTable<'a>,
    index: usize,
}

impl Iterator for SectionHeaderIter<'_> {
    type Item = SectionHeader;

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

impl ExactSizeIterator for SectionHeaderIter<'_> {}

/// 动态段惰性借用视图。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicView<'a> {
    raw: &'a [u8],
    is_64: bool,
    dynamic_offset: usize,
    entry_size: usize,
    entry_count: usize,
    /// `DT_FLAGS`。
    pub flags: u64,
    /// `DT_FLAGS_1`。
    pub flags_1: u64,
    /// 是否要求立即绑定（`DF_BIND_NOW` / `DF_1_NOW`）。
    pub bind_now: bool,
    /// `DT_SYMENT`。
    pub syment: usize,
    /// `DT_RELAENT`。
    pub relaent: usize,
    /// `DT_RELENT`。
    pub relent: usize,
    /// `DT_RELRENT`。
    pub relrent: usize,
    /// `DT_PLTREL`。
    pub pltrel: Option<u64>,
    /// `DT_PLTRELSZ`。
    pub pltrelsz: usize,
    /// `DT_JMPREL` 表。
    pub jmprel: Option<DynamicTable>,
    /// `DT_RELA` 表。
    pub rela: Option<DynamicTable>,
    /// `DT_REL` 表。
    pub rel: Option<DynamicTable>,
    /// `DT_RELR` 表。
    pub relr: Option<DynamicTable>,
    /// `DT_SYMTAB` 文件偏移。
    pub symtab: Option<usize>,
    /// `DT_STRTAB` 表。
    pub strtab: Option<DynamicTable>,
    /// `DT_GNU_HASH` 文件偏移。
    pub gnu_hash: Option<usize>,
    /// `DT_HASH` 文件偏移。
    pub hash: Option<usize>,
    /// `DT_VERSYM` 文件偏移。
    pub versym: Option<usize>,
    /// `DT_PLTGOT` 虚拟地址。
    pub pltgot: Option<u64>,
    /// 动态段是否包含 Android 打包重定位标签。
    pub has_android_packed_relocations: bool,
    soname_offset: Option<u64>,
}

impl<'a> DynamicView<'a> {
    /// 迭代 `DT_NEEDED` 依赖名（借用字符串表中的切片）。
    #[must_use]
    #[poly]
    pub const fn needed(&self) -> NeededNames<'a> {
        NeededNames {
            view: *self,
            index: 0,
            done: false,
        }
    }

    /// 返回 `DT_SONAME` 名称（若存在且合法）。
    #[must_use]
    #[poly]
    pub fn soname(&self) -> Option<&'a [u8]> {
        let offset = self.soname_offset?;
        let strtab = self.strtab?;
        name_in_strtab(self.raw, strtab, offset)
    }
}

/// `DT_NEEDED` 名称迭代器。
#[derive(Clone, Copy, Debug)]
pub struct NeededNames<'a> {
    view: DynamicView<'a>,
    index: usize,
    done: bool,
}

impl<'a> Iterator for NeededNames<'a> {
    type Item = &'a [u8];

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        while self.index < self.view.entry_count {
            let index = self.index;
            self.index += 1;
            let Some(base) = index
                .checked_mul(self.view.entry_size)
                .and_then(|delta| self.view.dynamic_offset.checked_add(delta))
            else {
                self.done = true;
                return None;
            };
            let (tag, value) = if self.view.is_64 {
                let Some(tag) = read_u64(self.view.raw, base) else {
                    self.done = true;
                    return None;
                };
                let Some(value) = read_u64(self.view.raw, base.checked_add(8)?) else {
                    self.done = true;
                    return None;
                };
                (tag as i64, value)
            } else {
                let Some(tag) = read_u32(self.view.raw, base) else {
                    self.done = true;
                    return None;
                };
                let Some(value) = read_u32(self.view.raw, base.checked_add(4)?) else {
                    self.done = true;
                    return None;
                };
                (i64::from(tag as i32), u64::from(value))
            };
            if tag == DT_NULL {
                self.done = true;
                return None;
            }
            if tag == DT_NEEDED
                && let Some(strtab) = self.view.strtab
                && let Some(name) = name_in_strtab(self.view.raw, strtab, value)
            {
                return Some(name);
            }
        }
        self.done = true;
        None
    }
}

/// 零分配 ELF 文件视图（借用调用方提供的完整文件字节）。
#[derive(Clone, Debug)]
pub struct ElfFile<'a> {
    raw: &'a [u8],
    header: ElfHeader,
    phdrs: ProgramHeaderTable<'a>,
    shdrs: SectionHeaderTable<'a>,
    shstrtab: Option<Range<usize>>,
    dynamic: Option<DynamicView<'a>>,
    symbols: Option<SymbolTableView>,
}

impl<'a> ElfFile<'a> {
    /// 解析 ELF 文件字节；验证规则与拥有型解析器一致。
    #[must_use]
    #[poly]
    pub fn parse(image: &'a [u8]) -> Option<Self> {
        if image.len() < 16 || image.get(..4)? != ELF_MAGIC {
            return None;
        }
        let class = match image.get(EI_CLASS).copied()? {
            ELFCLASS32 => Class::Elf32,
            ELFCLASS64 => Class::Elf64,
            _ => return None,
        };
        if image.get(EI_DATA).copied()? != ELFDATA2LSB {
            return None;
        }
        let header_size = match class {
            Class::Elf32 => 52,
            Class::Elf64 => 64,
        };
        if image.len() < header_size {
            return None;
        }
        let e_type = read_u16(image, 16)?;
        if e_type != ET_EXEC && e_type != ET_DYN {
            return None;
        }
        let machine = read_u16(image, 18)?;
        if !matches!(
            machine,
            EM_386 | EM_X86_64 | EM_ARM | EM_AARCH64 | EM_RISCV | EM_LOONGARCH
        ) {
            return None;
        }
        let entry = read_word(image, 24, class)?;
        let phoff = read_word(image, if class.is_64() { 32 } else { 28 }, class)?;
        let shoff = read_word(image, if class.is_64() { 40 } else { 32 }, class)?;
        let (phentsize, phnum, shentsize, shnum, shstrndx) = if class.is_64() {
            (
                read_u16(image, 54)?,
                read_u16(image, 56)?,
                read_u16(image, 58)?,
                read_u16(image, 60)?,
                read_u16(image, 62)?,
            )
        } else {
            (
                read_u16(image, 42)?,
                read_u16(image, 44)?,
                read_u16(image, 46)?,
                read_u16(image, 48)?,
                read_u16(image, 50)?,
            )
        };
        let header = ElfHeader {
            class,
            e_type,
            machine,
            entry,
            phoff,
            shoff,
            phentsize,
            phnum,
            shentsize,
            shnum,
            shstrndx,
        };
        if header.phnum == 0 || header.phnum == 0xffff {
            return None;
        }
        let ph_entry_size = usize::from(header.phentsize);
        if ph_entry_size < header.class.phdr_size() {
            return None;
        }
        let ph_count = usize::from(header.phnum);
        if ph_count > MAX_SEGMENTS {
            return None;
        }
        let ph_start = usize::try_from(header.phoff).ok()?;
        let ph_total = ph_count.checked_mul(ph_entry_size)?;
        if ph_start.checked_add(ph_total)? > image.len() {
            return None;
        }
        let phdrs = ProgramHeaderTable {
            raw: image,
            class,
            start: ph_start,
            entry_size: ph_entry_size,
            count: ph_count,
        };
        let (shdrs, shstrtab) = if header.shoff != 0 && header.shnum != 0 {
            let sh_entry_size = usize::from(header.shentsize);
            if sh_entry_size < header.class.shdr_size()
                || header.shnum == 0
                || header.shnum == 0xffff
            {
                return None;
            }
            let sh_count = usize::from(header.shnum);
            if sh_count > MAX_SECTIONS {
                return None;
            }
            let sh_start = usize::try_from(header.shoff).ok()?;
            let sh_total = sh_count.checked_mul(sh_entry_size)?;
            if sh_start.checked_add(sh_total)? > image.len() {
                return None;
            }
            let shdrs = SectionHeaderTable {
                raw: image,
                class,
                start: sh_start,
                entry_size: sh_entry_size,
                count: sh_count,
            };
            let shstrtab = if usize::from(header.shstrndx) < sh_count {
                let sh = shdrs.get(usize::from(header.shstrndx))?;
                let offset = usize::try_from(sh.sh_offset).ok()?;
                let size = usize::try_from(sh.sh_size).ok()?;
                let end = offset.checked_add(size)?;
                if end <= image.len() && size > 0 {
                    Some(offset..end)
                } else {
                    None
                }
            } else {
                None
            };
            (shdrs, shstrtab)
        } else {
            (
                SectionHeaderTable {
                    raw: image,
                    class,
                    start: 0,
                    entry_size: 0,
                    count: 0,
                },
                None,
            )
        };
        let dynamic = if phdrs.iter().any(|ph| ph.p_type == PT_DYNAMIC) {
            Some(parse_dynamic_view(image, &header, phdrs)?)
        } else {
            None
        };
        let symbols = build_symbol_view_view(
            image,
            &header,
            phdrs,
            shdrs,
            shstrtab.as_ref(),
            dynamic.as_ref(),
        );
        Some(Self {
            raw: image,
            header,
            phdrs,
            shdrs,
            shstrtab,
            dynamic,
            symbols,
        })
    }

    /// 返回 ELF 头摘要。
    #[must_use]
    #[poly]
    pub const fn header(&self) -> ElfHeader {
        self.header
    }

    /// 返回位宽类别。
    #[must_use]
    #[poly]
    pub const fn class(&self) -> Class {
        self.header.class
    }

    /// 返回机器类型。
    #[must_use]
    #[poly]
    pub const fn machine(&self) -> u16 {
        self.header.machine
    }

    /// 映射到通用架构类型。
    #[must_use]
    #[poly]
    pub const fn arch(&self) -> Arch {
        match self.header.machine {
            EM_386 => Arch::X86,
            EM_X86_64 => Arch::X86_64,
            EM_ARM => Arch::Arm,
            EM_AARCH64 => Arch::Aarch64,
            EM_RISCV => Arch::RiscV64,
            EM_LOONGARCH => Arch::LoongArch64,
            _ => Arch::Unknown,
        }
    }

    /// 返回原始字节。
    #[must_use]
    #[poly]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// 返回程序头惰性视图。
    #[must_use]
    #[poly]
    pub const fn program_headers(&self) -> ProgramHeaderTable<'a> {
        self.phdrs
    }

    /// 返回节头惰性视图。
    #[must_use]
    #[poly]
    pub const fn section_headers(&self) -> SectionHeaderTable<'a> {
        self.shdrs
    }

    /// 返回动态段借用视图。
    #[must_use]
    #[poly]
    pub const fn dynamic(&self) -> Option<DynamicView<'a>> {
        self.dynamic
    }

    /// 动态段是否使用 Android 打包重定位（当前未展开解析）。
    #[must_use]
    #[poly]
    pub fn has_android_packed_relocations(&self) -> bool {
        self.dynamic
            .is_some_and(|info| info.has_android_packed_relocations)
    }

    /// 返回按名称查找的节头。
    #[must_use]
    #[poly]
    pub fn section_by_name(&self, target: &[u8]) -> Option<SectionHeader> {
        let index = self.find_section(target)?;
        self.shdrs.get(index)
    }

    /// 链接时虚拟地址转换为文件偏移。
    #[must_use]
    #[poly]
    pub fn vaddr_to_file_offset(&self, vaddr: u64) -> Option<usize> {
        vaddr_to_file_offset(self.raw.len(), self.phdrs, vaddr)
    }

    /// 判断虚拟地址是否落在某个可执行的 `PT_LOAD` 段内。
    #[must_use]
    #[poly]
    pub fn vaddr_is_executable(&self, vaddr: u64) -> bool {
        vaddr_is_executable(self.phdrs, vaddr)
    }

    /// 根据 maps 映射起点与文件偏移计算 ELF 加载基址。
    #[must_use]
    #[poly]
    pub fn load_bias_for_region(&self, region_start: usize, region_offset: u64) -> Option<usize> {
        load_bias_for_region(self.phdrs, region_start, region_offset)
    }

    /// 返回符号表条目数。
    #[must_use]
    #[poly]
    pub fn symbol_count(&self) -> usize {
        self.symbols.map_or(0, |view| view.count)
    }

    /// 读取指定下标动态符号。
    #[must_use]
    #[poly]
    pub fn symbol_at(&self, index: usize) -> Option<ElfSymbol> {
        let view = self.symbols.as_ref()?;
        parse_symbol_at(self.raw, self.header.class, view, index)
    }

    /// 解析符号名称（不含结尾 NUL，借用原始字节）。
    #[must_use]
    #[poly]
    pub fn symbol_name(&self, symbol: &ElfSymbol) -> Option<&'a [u8]> {
        let view = self.symbols.as_ref()?;
        let offset = usize::try_from(symbol.name_offset).ok()?;
        if offset >= view.strtab_size {
            return None;
        }
        let start = view.strtab_offset.checked_add(offset)?;
        let remaining = view.strtab_size - offset;
        cstr_bytes(self.raw, start, remaining)
    }

    /// 比较候选符号在模块内的运行期地址与观测地址。
    #[must_use]
    #[poly]
    pub fn match_symbol_candidates(
        candidates: &[ElfSymbol],
        runtime_addr: usize,
        load_base: usize,
    ) -> SymbolMatch {
        match_symbol_candidates_impl(candidates, runtime_addr, load_base)
    }

    /// 枚举全部重定位（含 RELR 展开），返回零分配流式迭代器。
    ///
    /// 无动态段或表布局非法时返回 `None`；单条解码/RELR 游标错误通过迭代项
    /// `Err(ParseError)` 返回，调用方应停止并视为不可判定。
    #[must_use]
    #[poly]
    pub fn relocations(&self) -> Option<RelocationIter<'a>> {
        self.relocation_iter(true)
    }

    /// 仅枚举 GOT 槽（`JUMP_SLOT` / `GLOB_DAT`）重定位；不展开 RELR。
    #[must_use]
    #[poly]
    pub fn got_relocations(&self) -> Option<GotRelocationIter<'a>> {
        Some(GotRelocationIter {
            inner: self.relocation_iter(false)?,
        })
    }

    /// 以回调方式遍历重定位；遇错误或回调提前终止时返回结果状态。
    #[must_use]
    #[poly]
    pub fn try_for_each_relocation(
        &self,
        include_relr: bool,
        mut f: impl FnMut(Relocation) -> core::ops::ControlFlow<()>,
    ) -> Option<()> {
        let iter = self.relocation_iter(include_relr)?;
        for item in iter {
            let relocation = item.ok()?;
            if f(relocation).is_break() {
                break;
            }
        }
        Some(())
    }

    /// 以回调方式遍历重定位目标虚拟地址区间（含 RELR，未合并）。
    #[must_use]
    #[poly]
    pub fn try_for_each_relocation_range(
        &self,
        mut f: impl FnMut(Range<usize>) -> core::ops::ControlFlow<()>,
    ) -> Option<()> {
        let iter = self.relocation_iter(true)?;
        for item in iter {
            let relocation = item.ok()?;
            let Ok(start) = usize::try_from(relocation.offset) else {
                continue;
            };
            let size = relocation_slot_size(
                self.header.machine,
                self.header.class,
                relocation.kind,
                relocation.raw_type,
            );
            if size == 0 {
                continue;
            }
            let end = start.checked_add(size)?;
            if vaddr_is_in_load(self.phdrs, start as u64)
                && vaddr_is_in_load(self.phdrs, end as u64)
                && f(start..end).is_break()
            {
                break;
            }
        }
        Some(())
    }

    /// 返回每个 PLT 类节各自的可执行虚拟地址区间迭代器（不合并）。
    #[must_use]
    #[poly]
    pub fn plt_ranges(&self) -> PltRangeIter<'a> {
        PltRangeIter {
            raw: self.raw,
            phdrs: self.phdrs,
            shdrs: self.shdrs,
            shstrtab: self.shstrtab.clone(),
            index: 0,
        }
    }

    /// 判断虚拟地址是否落在 PLT 类节区间内。
    #[must_use]
    #[poly]
    pub fn is_in_plt(&self, addr: usize) -> bool {
        self.plt_ranges()
            .any(|range| addr >= range.start && addr < range.end)
    }

    /// 返回指定 `Jmprel` 惰性槽在未解析时可能指向的精确 PLT stub 虚拟地址候选。
    #[must_use]
    #[poly]
    pub fn lazy_plt_target_candidates(&self, relocation: &Relocation) -> Option<PltCandidates> {
        if relocation.source != RelocSource::Jmprel || relocation.kind != RelocKind::JumpSlot {
            return None;
        }
        let index = u64::from(relocation.plt_index?);
        let machine = self.header.machine;
        if machine != EM_X86_64 && machine != EM_386 {
            return None;
        }
        let mut candidates = PltCandidates::empty();
        if let Some(section) = self.section_by_name(b".plt.sec") {
            let entry = if section.sh_entsize >= 4 {
                section.sh_entsize
            } else {
                16
            };
            let offset = index.checked_mul(entry)?;
            let start = section.sh_addr.checked_add(offset)?;
            candidates.push(start);
            candidates.push(start.checked_add(4)?);
        }
        if let Some(section) = self.section_by_name(b".plt") {
            let entry = if section.sh_entsize >= 4 {
                section.sh_entsize
            } else {
                16
            };
            let offset = index.checked_add(1)?.checked_mul(entry)?;
            let start = section.sh_addr.checked_add(offset)?;
            candidates.push(start);
            candidates.push(start.checked_add(6)?);
        }
        if candidates.is_empty() {
            None
        } else {
            Some(candidates)
        }
    }

    #[poly]
    fn relocation_iter(&self, include_relr: bool) -> Option<RelocationIter<'a>> {
        let info = self.dynamic?;
        let class = self.header.class;
        let mut total = 0usize;
        let jmprel = if let Some(table) = info.jmprel {
            let is_rela = info.pltrel != Some(DT_REL as u64);
            let entry_size = if is_rela {
                info.relaent.max(class.reloc_entry_size(true))
            } else {
                info.relent.max(class.reloc_entry_size(false))
            };
            let count = validate_reloc_table(table, entry_size, is_rela, class)?;
            total = total.checked_add(count)?;
            if total > MAX_RELOCATIONS {
                return None;
            }
            Some(RelocTablePlan {
                table,
                entry_size,
                is_rela,
                source: RelocSource::Jmprel,
                count,
                index: 0,
            })
        } else {
            None
        };
        let rela = if let Some(table) = info.rela {
            let is_rela = true;
            let entry_size = info.relaent.max(class.reloc_entry_size(true));
            let count = validate_reloc_table(table, entry_size, is_rela, class)?;
            total = total.checked_add(count)?;
            if total > MAX_RELOCATIONS {
                return None;
            }
            Some(RelocTablePlan {
                table,
                entry_size,
                is_rela,
                source: RelocSource::Rela,
                count,
                index: 0,
            })
        } else {
            None
        };
        let rel = if let Some(table) = info.rel {
            let is_rela = false;
            let entry_size = info.relent.max(class.reloc_entry_size(false));
            let count = validate_reloc_table(table, entry_size, is_rela, class)?;
            total = total.checked_add(count)?;
            if total > MAX_RELOCATIONS {
                return None;
            }
            Some(RelocTablePlan {
                table,
                entry_size,
                is_rela,
                source: RelocSource::Rel,
                count,
                index: 0,
            })
        } else {
            None
        };
        let relr = if include_relr {
            if let Some(table) = info.relr {
                let word = class.word_size();
                let entry_size = info.relrent.max(word);
                let stride = if entry_size >= word { entry_size } else { word };
                if !table.size.is_multiple_of(stride) {
                    return None;
                }
                let count = table.size / stride;
                if count > MAX_RELOCATIONS {
                    return None;
                }
                Some(RelrPlan {
                    table,
                    stride,
                    count,
                    index: 0,
                    cursor: None,
                    active_bits: 0,
                    bit_start: 0,
                    bit_index: 0,
                    bit_max: 0,
                })
            } else {
                None
            }
        } else {
            None
        };
        let mut phase = 0u8;
        while phase < 4
            && match phase {
                0 => jmprel.is_none(),
                1 => rela.is_none(),
                2 => rel.is_none(),
                3 => relr.is_none(),
                _ => true,
            }
        {
            phase += 1;
        }
        Some(RelocationIter {
            raw: self.raw,
            machine: self.header.machine,
            class,
            jmprel,
            rela,
            rel,
            relr,
            phase,
            emitted: 0,
            failed: false,
        })
    }

    #[poly]
    fn find_section(&self, target: &[u8]) -> Option<usize> {
        (0..self.shdrs.len()).find(|&index| self.section_name_by_index(index) == Some(target))
    }

    #[poly]
    fn section_name_by_index(&self, index: usize) -> Option<&'a [u8]> {
        section_name_by_index(self.raw, self.shdrs, self.shstrtab.as_ref(), index)
    }
}

/// PLT 区间迭代器。
#[derive(Clone, Debug)]
pub struct PltRangeIter<'a> {
    raw: &'a [u8],
    phdrs: ProgramHeaderTable<'a>,
    shdrs: SectionHeaderTable<'a>,
    shstrtab: Option<Range<usize>>,
    index: usize,
}

impl Iterator for PltRangeIter<'_> {
    type Item = Range<usize>;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.shdrs.len() {
            let index = self.index;
            self.index += 1;
            let Some(name) =
                section_name_by_index(self.raw, self.shdrs, self.shstrtab.as_ref(), index)
            else {
                continue;
            };
            if !is_plt_section_name(name) {
                continue;
            }
            let Some(section) = self.shdrs.get(index) else {
                continue;
            };
            if section.sh_size == 0 || section.sh_flags & SHF_EXECINSTR == 0 {
                continue;
            }
            let (Ok(start), Ok(size)) = (
                usize::try_from(section.sh_addr),
                usize::try_from(section.sh_size),
            ) else {
                continue;
            };
            if !vaddr_is_executable(self.phdrs, section.sh_addr) {
                continue;
            }
            if let Some(end) = start.checked_add(size)
                && start < end
            {
                return Some(start..end);
            }
        }
        None
    }
}

/// 惰性 PLT stub 候选地址（最多 4 个，内联存储，零分配）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PltCandidates {
    slots: [u64; 4],
    len: usize,
}

impl PltCandidates {
    #[poly]
    const fn empty() -> Self {
        Self {
            slots: [0; 4],
            len: 0,
        }
    }

    #[poly]
    fn push(&mut self, value: u64) {
        if self.len < self.slots.len() {
            self.slots[self.len] = value;
            self.len += 1;
        }
    }

    /// 返回候选地址切片。
    #[must_use]
    #[poly]
    pub fn as_slice(&self) -> &[u64] {
        &self.slots[..self.len]
    }

    /// 迭代候选地址。
    #[poly]
    pub fn iter(&self) -> core::slice::Iter<'_, u64> {
        self.as_slice().iter()
    }

    /// 候选数量。
    #[must_use]
    #[poly]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// 是否为空。
    #[must_use]
    #[poly]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 是否包含指定地址。
    #[must_use]
    #[poly]
    pub fn contains(&self, value: u64) -> bool {
        self.as_slice().contains(&value)
    }
}

/// 单表重定位迭代状态。
#[derive(Clone, Copy, Debug)]
struct RelocTablePlan {
    table: DynamicTable,
    entry_size: usize,
    is_rela: bool,
    source: RelocSource,
    count: usize,
    index: usize,
}

/// RELR 展开迭代状态。
#[derive(Clone, Copy, Debug)]
struct RelrPlan {
    table: DynamicTable,
    stride: usize,
    count: usize,
    index: usize,
    cursor: Option<u64>,
    active_bits: u64,
    bit_start: u64,
    bit_index: u32,
    bit_max: u32,
}

/// 零分配重定位迭代器。
#[derive(Clone, Debug)]
pub struct RelocationIter<'a> {
    raw: &'a [u8],
    machine: u16,
    class: Class,
    jmprel: Option<RelocTablePlan>,
    rela: Option<RelocTablePlan>,
    rel: Option<RelocTablePlan>,
    relr: Option<RelrPlan>,
    phase: u8,
    emitted: usize,
    failed: bool,
}

#[poly]
fn next_table_relocation(
    raw: &[u8],
    machine: u16,
    class: Class,
    plan: &mut RelocTablePlan,
    emitted: &mut usize,
) -> Option<Result<Relocation, ParseError>> {
    if plan.index >= plan.count {
        return None;
    }
    let index = plan.index;
    plan.index += 1;
    match decode_table_relocation(raw, machine, class, plan, index) {
        Ok(relocation) => {
            *emitted += 1;
            Some(Ok(relocation))
        }
        Err(error) => Some(Err(error)),
    }
}

#[poly]
fn next_relr_relocation(
    raw: &[u8],
    class: Class,
    plan: &mut RelrPlan,
    emitted: &mut usize,
) -> Option<Result<Relocation, ParseError>> {
    loop {
        if plan.active_bits != 0 {
            while plan.bit_index < plan.bit_max {
                let bit = plan.bit_index;
                plan.bit_index += 1;
                if plan.active_bits & (1u64 << bit) == 0 {
                    continue;
                }
                if *emitted >= MAX_RELOCATIONS {
                    return Some(Err(ParseError::LimitExceeded));
                }
                let Some(delta) = (bit as u64).checked_mul(class.word_size() as u64) else {
                    return Some(Err(ParseError::Overflow));
                };
                let Some(offset) = plan.bit_start.checked_add(delta) else {
                    return Some(Err(ParseError::Overflow));
                };
                *emitted += 1;
                return Some(Ok(Relocation {
                    offset,
                    raw_type: 0,
                    kind: RelocKind::Relative,
                    sym_index: 0,
                    addend: None,
                    source: RelocSource::Relr,
                    plt_index: None,
                }));
            }
            let word = class.word_size() as u64;
            let Some(cursor) = (plan.bit_max as u64)
                .checked_mul(word)
                .and_then(|delta| plan.bit_start.checked_add(delta))
            else {
                return Some(Err(ParseError::Overflow));
            };
            plan.cursor = Some(cursor);
            plan.active_bits = 0;
            plan.bit_index = 0;
        }
        if plan.index >= plan.count {
            return None;
        }
        let Some(base) = plan
            .index
            .checked_mul(plan.stride)
            .and_then(|delta| plan.table.file_offset.checked_add(delta))
        else {
            return Some(Err(ParseError::Overflow));
        };
        plan.index += 1;
        let Some(entry) = read_word(raw, base, class) else {
            return Some(Err(ParseError::Truncated));
        };
        if entry & 1 == 0 {
            if *emitted >= MAX_RELOCATIONS {
                return Some(Err(ParseError::LimitExceeded));
            }
            let Some(cursor) = entry.checked_add(class.word_size() as u64) else {
                return Some(Err(ParseError::Overflow));
            };
            plan.cursor = Some(cursor);
            *emitted += 1;
            return Some(Ok(Relocation {
                offset: entry,
                raw_type: 0,
                kind: RelocKind::Relative,
                sym_index: 0,
                addend: None,
                source: RelocSource::Relr,
                plt_index: None,
            }));
        }
        let Some(start) = plan.cursor else {
            return Some(Err(ParseError::InvalidTable));
        };
        let bits = entry >> 1;
        let max_bits = (class.word_size() * 8 - 1) as u32;
        if bits == 0 {
            let Some(cursor) = (max_bits as u64)
                .checked_mul(class.word_size() as u64)
                .and_then(|delta| start.checked_add(delta))
            else {
                return Some(Err(ParseError::Overflow));
            };
            plan.cursor = Some(cursor);
            continue;
        }
        plan.active_bits = bits;
        plan.bit_start = start;
        plan.bit_index = 0;
        plan.bit_max = max_bits;
    }
}

impl Iterator for RelocationIter<'_> {
    type Item = Result<Relocation, ParseError>;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            match self.phase {
                0 => {
                    if let Some(mut plan) = self.jmprel {
                        if let Some(item) = next_table_relocation(
                            self.raw,
                            self.machine,
                            self.class,
                            &mut plan,
                            &mut self.emitted,
                        ) {
                            self.jmprel = Some(plan);
                            if item.is_err() {
                                self.failed = true;
                            }
                            return Some(item);
                        }
                        self.jmprel = Some(plan);
                    }
                    self.phase = 1;
                }
                1 => {
                    if let Some(mut plan) = self.rela {
                        if let Some(item) = next_table_relocation(
                            self.raw,
                            self.machine,
                            self.class,
                            &mut plan,
                            &mut self.emitted,
                        ) {
                            self.rela = Some(plan);
                            if item.is_err() {
                                self.failed = true;
                            }
                            return Some(item);
                        }
                        self.rela = Some(plan);
                    }
                    self.phase = 2;
                }
                2 => {
                    if let Some(mut plan) = self.rel {
                        if let Some(item) = next_table_relocation(
                            self.raw,
                            self.machine,
                            self.class,
                            &mut plan,
                            &mut self.emitted,
                        ) {
                            self.rel = Some(plan);
                            if item.is_err() {
                                self.failed = true;
                            }
                            return Some(item);
                        }
                        self.rel = Some(plan);
                    }
                    self.phase = 3;
                }
                3 => {
                    if let Some(mut plan) = self.relr {
                        if let Some(item) =
                            next_relr_relocation(self.raw, self.class, &mut plan, &mut self.emitted)
                        {
                            self.relr = Some(plan);
                            if item.is_err() {
                                self.failed = true;
                            }
                            return Some(item);
                        }
                        self.relr = Some(plan);
                    }
                    self.phase = 4;
                }
                _ => return None,
            }
        }
    }
}

/// GOT 槽重定位过滤迭代器。
#[derive(Clone, Debug)]
pub struct GotRelocationIter<'a> {
    inner: RelocationIter<'a>,
}

impl Iterator for GotRelocationIter<'_> {
    type Item = Result<Relocation, ParseError>;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.inner.next()? {
                Ok(relocation) if relocation.kind.is_got_slot() => return Some(Ok(relocation)),
                Ok(_) => continue,
                Err(error) => return Some(Err(error)),
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct SymbolTableView {
    file_offset: usize,
    count: usize,
    entry_size: usize,
    strtab_offset: usize,
    strtab_size: usize,
    versym_offset: Option<usize>,
}

#[poly]
fn read_bytes(raw: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    raw.get(offset..end)
}

#[poly]
fn read_u16(raw: &[u8], offset: usize) -> Option<u16> {
    let bytes = read_bytes(raw, offset, 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[poly]
fn read_u32(raw: &[u8], offset: usize) -> Option<u32> {
    let bytes = read_bytes(raw, offset, 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[poly]
fn read_u64(raw: &[u8], offset: usize) -> Option<u64> {
    let bytes = read_bytes(raw, offset, 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[poly]
fn read_word(raw: &[u8], offset: usize, class: Class) -> Option<u64> {
    if class.is_64() {
        read_u64(raw, offset)
    } else {
        Some(u64::from(read_u32(raw, offset)?))
    }
}

#[poly]
fn cstr_bytes(raw: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    let slice = read_bytes(raw, offset, size)?;
    let scan_len = slice.len().min(MAX_NAME_LEN + 1);
    let end = match slice[..scan_len].iter().position(|&byte| byte == 0) {
        Some(pos) => pos,
        None if slice.len() <= MAX_NAME_LEN => slice.len(),
        None => return None,
    };
    if end > MAX_NAME_LEN {
        return None;
    }
    Some(&slice[..end])
}

#[poly]
fn decode_program_header(raw: &[u8], base: usize, class: Class) -> Option<ProgramHeader> {
    if class.is_64() {
        Some(ProgramHeader {
            p_type: read_u32(raw, base)?,
            p_flags: read_u32(raw, base.checked_add(4)?)?,
            p_offset: read_u64(raw, base.checked_add(8)?)?,
            p_vaddr: read_u64(raw, base.checked_add(16)?)?,
            p_filesz: read_u64(raw, base.checked_add(32)?)?,
            p_memsz: read_u64(raw, base.checked_add(40)?)?,
            p_align: read_u64(raw, base.checked_add(48)?)?,
        })
    } else {
        Some(ProgramHeader {
            p_type: read_u32(raw, base)?,
            p_offset: u64::from(read_u32(raw, base.checked_add(4)?)?),
            p_vaddr: u64::from(read_u32(raw, base.checked_add(8)?)?),
            p_filesz: u64::from(read_u32(raw, base.checked_add(16)?)?),
            p_memsz: u64::from(read_u32(raw, base.checked_add(20)?)?),
            p_flags: read_u32(raw, base.checked_add(24)?)?,
            p_align: u64::from(read_u32(raw, base.checked_add(28)?)?),
        })
    }
}

#[poly]
fn decode_section_header(raw: &[u8], base: usize, class: Class) -> Option<SectionHeader> {
    if class.is_64() {
        Some(SectionHeader {
            sh_name: read_u32(raw, base)?,
            sh_type: read_u32(raw, base.checked_add(4)?)?,
            sh_flags: read_u64(raw, base.checked_add(8)?)?,
            sh_addr: read_u64(raw, base.checked_add(16)?)?,
            sh_offset: read_u64(raw, base.checked_add(24)?)?,
            sh_size: read_u64(raw, base.checked_add(32)?)?,
            sh_link: read_u32(raw, base.checked_add(40)?)?,
            sh_entsize: read_u64(raw, base.checked_add(56)?)?,
        })
    } else {
        Some(SectionHeader {
            sh_name: read_u32(raw, base)?,
            sh_type: read_u32(raw, base.checked_add(4)?)?,
            sh_flags: u64::from(read_u32(raw, base.checked_add(8)?)?),
            sh_addr: u64::from(read_u32(raw, base.checked_add(12)?)?),
            sh_offset: u64::from(read_u32(raw, base.checked_add(16)?)?),
            sh_size: u64::from(read_u32(raw, base.checked_add(20)?)?),
            sh_link: read_u32(raw, base.checked_add(24)?)?,
            sh_entsize: u64::from(read_u32(raw, base.checked_add(36)?)?),
        })
    }
}

#[poly]
fn vaddr_is_in_load(phdrs: ProgramHeaderTable<'_>, vaddr: u64) -> bool {
    phdrs.iter().any(|ph| {
        ph.p_type == PT_LOAD
            && ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .is_some_and(|end| vaddr >= ph.p_vaddr && vaddr < end)
    })
}

#[poly]
fn vaddr_to_file_offset(
    raw_len: usize,
    phdrs: ProgramHeaderTable<'_>,
    vaddr: u64,
) -> Option<usize> {
    for ph in phdrs {
        if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
            continue;
        }
        let end = ph.p_vaddr.checked_add(ph.p_filesz)?;
        if vaddr >= ph.p_vaddr && vaddr < end {
            let delta = vaddr - ph.p_vaddr;
            let offset = ph.p_offset.checked_add(delta)?;
            let offset = usize::try_from(offset).ok()?;
            if offset < raw_len {
                return Some(offset);
            }
        }
    }
    None
}

#[poly]
fn vaddr_is_executable(phdrs: ProgramHeaderTable<'_>, vaddr: u64) -> bool {
    phdrs.iter().any(|ph| {
        ph.p_type == PT_LOAD
            && ph.p_flags & PF_X != 0
            && ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .is_some_and(|end| vaddr >= ph.p_vaddr && vaddr < end)
    })
}

#[poly]
fn load_bias_for_region(
    phdrs: ProgramHeaderTable<'_>,
    region_start: usize,
    region_offset: u64,
) -> Option<usize> {
    const PAGE: u64 = 0x1000;
    let mut result: Option<usize> = None;
    for ph in phdrs {
        if ph.p_type != PT_LOAD {
            continue;
        }
        let span = ph.p_filesz.max(ph.p_memsz);
        if span == 0 {
            continue;
        }
        let off_page = ph.p_offset & !(PAGE - 1);
        let vaddr_page = ph.p_vaddr & !(PAGE - 1);
        let page_delta = ph.p_offset - off_page;
        let mapped_len = page_delta.checked_add(span)?.checked_add(PAGE - 1)? & !(PAGE - 1);
        if region_offset < off_page || region_offset >= off_page.checked_add(mapped_len)? {
            continue;
        }
        let delta = region_offset - off_page;
        let expected_vaddr = vaddr_page.checked_add(delta)?;
        let expected = usize::try_from(expected_vaddr).ok()?;
        let Some(base) = region_start.checked_sub(expected) else {
            continue;
        };
        match result {
            None => result = Some(base),
            Some(existing) if existing == base => {}
            Some(_) => return None,
        }
    }
    result
}

#[poly]
fn section_name_by_index<'a>(
    raw: &'a [u8],
    shdrs: SectionHeaderTable<'a>,
    shstrtab: Option<&Range<usize>>,
    index: usize,
) -> Option<&'a [u8]> {
    let section = shdrs.get(index)?;
    let shstrtab = shstrtab?;
    let name_offset = usize::try_from(section.sh_name).ok()?;
    if name_offset >= shstrtab.len() {
        return None;
    }
    let start = shstrtab.start.checked_add(name_offset)?;
    let remaining = shstrtab.end.checked_sub(start)?;
    cstr_bytes(raw, start, remaining)
}

#[poly]
fn is_plt_section_name(name: &[u8]) -> bool {
    name == b".plt"
        || name == b".plt.got"
        || name == b".plt.sec"
        || name == b".plt.bnd"
        || name == b".iplt"
}

#[poly]
fn parse_dynamic_view<'a>(
    raw: &'a [u8],
    header: &ElfHeader,
    phdrs: ProgramHeaderTable<'a>,
) -> Option<DynamicView<'a>> {
    let dynamic_phdr = phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
    let start = usize::try_from(dynamic_phdr.p_offset).ok()?;
    let size = usize::try_from(dynamic_phdr.p_filesz).ok()?;
    if start.checked_add(size)? > raw.len() {
        return None;
    }
    let entry_size = header.class.dynamic_entry_size();
    if entry_size == 0 || size % entry_size != 0 {
        return None;
    }
    let entry_count = (size / entry_size).min(MAX_DYNAMIC_ENTRIES);
    let mut strtab_val = 0u64;
    let mut strsz = 0u64;
    let mut symtab_val = 0u64;
    let mut syment = 0usize;
    let mut hash_val = 0u64;
    let mut gnu_hash_val = 0u64;
    let mut jmprel_val = 0u64;
    let mut pltrelsz = 0u64;
    let mut rela_val = 0u64;
    let mut relasz = 0u64;
    let mut relaent = 0usize;
    let mut rel_val = 0u64;
    let mut relsz = 0u64;
    let mut relent = 0usize;
    let mut relr_val = 0u64;
    let mut relrsz = 0u64;
    let mut relrent = 0usize;
    let mut pltgot_val = 0u64;
    let mut versym_val = 0u64;
    let mut flags = 0u64;
    let mut flags_1 = 0u64;
    let mut pltrel = None;
    let mut soname_offset = None;
    let mut has_android_packed_relocations = false;
    for index in 0..entry_count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        let (tag, val) = if header.class.is_64() {
            (
                read_u64(raw, base)? as i64,
                read_u64(raw, base.checked_add(8)?)?,
            )
        } else {
            (
                i64::from(read_u32(raw, base)? as i32),
                u64::from(read_u32(raw, base.checked_add(4)?)?),
            )
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_NEEDED => {}
            DT_SONAME => soname_offset = Some(val),
            DT_STRTAB => strtab_val = val,
            DT_STRSZ => strsz = val,
            DT_SYMTAB => symtab_val = val,
            DT_SYMENT => syment = usize::try_from(val).unwrap_or(0),
            DT_HASH => hash_val = val,
            DT_GNU_HASH => gnu_hash_val = val,
            DT_JMPREL => jmprel_val = val,
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => pltrel = Some(val),
            DT_RELA => rela_val = val,
            DT_RELASZ => relasz = val,
            DT_RELAENT => relaent = usize::try_from(val).unwrap_or(0),
            DT_REL => rel_val = val,
            DT_RELSZ => relsz = val,
            DT_RELENT => relent = usize::try_from(val).unwrap_or(0),
            DT_RELR => relr_val = val,
            DT_RELRSZ => relrsz = val,
            DT_RELRENT => relrent = usize::try_from(val).unwrap_or(0),
            DT_PLTGOT => pltgot_val = val,
            DT_VERSYM => versym_val = val,
            DT_FLAGS => flags = val,
            DT_FLAGS_1 => flags_1 = val,
            DT_ANDROID_REL | DT_ANDROID_RELA | DT_ANDROID_RELR => {
                has_android_packed_relocations = true;
            }
            _ => {}
        }
    }
    let class = header.class;
    let syment = if syment >= class.symbol_size() {
        syment
    } else {
        class.symbol_size()
    };
    let relaent = if relaent >= class.reloc_entry_size(true) {
        relaent
    } else {
        class.reloc_entry_size(true)
    };
    let relent = if relent >= class.reloc_entry_size(false) {
        relent
    } else {
        class.reloc_entry_size(false)
    };
    let relrent = if relrent >= class.word_size() {
        relrent
    } else {
        class.word_size()
    };
    let mut strtab = None;
    if strtab_val != 0 {
        let size = if strsz == 0 { 1 } else { strsz };
        if let Some(mut table) = make_table_view(raw, phdrs, strtab_val, size) {
            if strsz == 0 {
                table.size = raw.len().saturating_sub(table.file_offset);
            }
            strtab = Some(table);
        }
    }
    let symtab = if symtab_val != 0 {
        if vaddr_is_in_load(phdrs, symtab_val) {
            vaddr_to_file_offset(raw.len(), phdrs, symtab_val)
        } else {
            None
        }
    } else {
        None
    };
    let hash = if hash_val != 0 {
        vaddr_to_file_offset(raw.len(), phdrs, hash_val)
    } else {
        None
    };
    let gnu_hash = if gnu_hash_val != 0 {
        vaddr_to_file_offset(raw.len(), phdrs, gnu_hash_val)
    } else {
        None
    };
    let versym = if versym_val != 0 {
        vaddr_to_file_offset(raw.len(), phdrs, versym_val)
    } else {
        None
    };
    let jmprel = make_table_view(raw, phdrs, jmprel_val, pltrelsz);
    let rela = make_table_view(raw, phdrs, rela_val, relasz);
    let rel = make_table_view(raw, phdrs, rel_val, relsz);
    let relr = make_table_view(raw, phdrs, relr_val, relrsz);
    Some(DynamicView {
        raw,
        is_64: class.is_64(),
        dynamic_offset: start,
        entry_size,
        entry_count,
        flags,
        flags_1,
        bind_now: flags & 0x8 != 0 || flags_1 & 0x1 != 0,
        syment,
        relaent,
        relent,
        relrent,
        pltrel,
        pltrelsz: usize::try_from(pltrelsz).unwrap_or(0),
        jmprel,
        rela,
        rel,
        relr,
        symtab,
        strtab,
        gnu_hash,
        hash,
        versym,
        pltgot: (pltgot_val != 0).then_some(pltgot_val),
        has_android_packed_relocations,
        soname_offset,
    })
}

#[poly]
fn make_table_view(
    raw: &[u8],
    phdrs: ProgramHeaderTable<'_>,
    value: u64,
    size: u64,
) -> Option<DynamicTable> {
    if value == 0 || size == 0 {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    if size > raw.len() {
        return None;
    }
    if !vaddr_is_in_load(phdrs, value) {
        return None;
    }
    let file_offset = vaddr_to_file_offset(raw.len(), phdrs, value)?;
    let end = file_offset.checked_add(size)?;
    if end > raw.len() {
        return None;
    }
    Some(DynamicTable {
        vaddr: value,
        file_offset,
        size,
    })
}

#[poly]
fn name_in_strtab(raw: &[u8], strtab: DynamicTable, offset: u64) -> Option<&[u8]> {
    let offset = usize::try_from(offset).ok()?;
    if offset >= strtab.size {
        return None;
    }
    let start = strtab.file_offset.checked_add(offset)?;
    let remaining = strtab.size - offset;
    cstr_bytes(raw, start, remaining)
}

#[poly]
fn hash_symbol_count(raw: &[u8], offset: usize) -> Option<usize> {
    let _nbucket = read_u32(raw, offset)?;
    let nchain = read_u32(raw, offset.checked_add(4)?)?;
    let count = usize::try_from(nchain).ok()?;
    (count <= MAX_SYMBOLS).then_some(count)
}

#[poly]
fn gnu_hash_symbol_count(raw: &[u8], offset: usize, class: Class) -> Option<usize> {
    let nbuckets = read_u32(raw, offset)?;
    let symoffset = read_u32(raw, offset.checked_add(4)?)?;
    let bloom_size = read_u32(raw, offset.checked_add(8)?)?;
    let _bloom_shift = read_u32(raw, offset.checked_add(12)?)?;
    if nbuckets == 0 || bloom_size == 0 {
        return None;
    }
    let word = class.word_size();
    let buckets_offset = offset
        .checked_add(16)?
        .checked_add(usize::try_from(bloom_size).ok()?.checked_mul(word)?)?;
    let bucket_count = usize::try_from(nbuckets).ok()?;
    let chain_start = buckets_offset.checked_add(bucket_count.checked_mul(4)?)?;
    if chain_start > raw.len() {
        return None;
    }
    let mut max_symbol = 0u32;
    for index in 0..bucket_count {
        let bucket = read_u32(raw, buckets_offset.checked_add(index.checked_mul(4)?)?)?;
        if bucket > max_symbol {
            max_symbol = bucket;
        }
    }
    if max_symbol < symoffset {
        return usize::try_from(symoffset).ok();
    }
    let mut index = usize::try_from(max_symbol).ok()?;
    let symoffset_usize = usize::try_from(symoffset).ok()?;
    for _ in 0..MAX_SYMBOLS {
        let chain_index = index.checked_sub(symoffset_usize)?;
        let chain_offset = chain_start.checked_add(chain_index.checked_mul(4)?)?;
        let chain = read_u32(raw, chain_offset)?;
        index = index.checked_add(1)?;
        if index > MAX_SYMBOLS {
            return None;
        }
        if chain & 1 != 0 {
            return Some(index);
        }
    }
    None
}

#[poly]
fn section_symbol_view_view(
    raw: &[u8],
    class: Class,
    shdrs: SectionHeaderTable<'_>,
    shstrtab: Option<&Range<usize>>,
    versym_offset: Option<usize>,
    name: &[u8],
) -> Option<SymbolTableView> {
    let index = (0..shdrs.len())
        .find(|&candidate| section_name_by_index(raw, shdrs, shstrtab, candidate) == Some(name))?;
    let section = shdrs.get(index)?;
    let entry_size = if section.sh_entsize >= class.symbol_size() as u64 {
        usize::try_from(section.sh_entsize).ok()?
    } else {
        class.symbol_size()
    };
    let size = usize::try_from(section.sh_size).ok()?;
    let count = size.checked_div(entry_size)?;
    if count == 0 || count > MAX_SYMBOLS {
        return None;
    }
    let file_offset = usize::try_from(section.sh_offset).ok()?;
    let table_end = file_offset.checked_add(count.checked_mul(entry_size)?)?;
    if table_end > raw.len() {
        return None;
    }
    let str_index = usize::try_from(section.sh_link).ok()?;
    let str_section = shdrs.get(str_index)?;
    let strtab_offset = usize::try_from(str_section.sh_offset).ok()?;
    let strtab_size = usize::try_from(str_section.sh_size).ok()?;
    if strtab_offset.checked_add(strtab_size)? > raw.len() || strtab_size == 0 {
        return None;
    }
    Some(SymbolTableView {
        file_offset,
        count,
        entry_size,
        strtab_offset,
        strtab_size,
        versym_offset,
    })
}

#[poly]
fn build_symbol_view_view(
    raw: &[u8],
    header: &ElfHeader,
    phdrs: ProgramHeaderTable<'_>,
    shdrs: SectionHeaderTable<'_>,
    shstrtab: Option<&Range<usize>>,
    dynamic: Option<&DynamicView<'_>>,
) -> Option<SymbolTableView> {
    let class = header.class;
    let _ = phdrs;
    if let Some(info) = dynamic
        && let (Some(symtab), Some(strtab)) = (info.symtab, info.strtab)
    {
        let count = info
            .hash
            .and_then(|offset| hash_symbol_count(raw, offset))
            .or_else(|| {
                info.gnu_hash
                    .and_then(|offset| gnu_hash_symbol_count(raw, offset, class))
            })
            .or_else(|| {
                section_symbol_view_view(raw, class, shdrs, shstrtab, info.versym, b".dynsym")
                    .map(|view| view.count)
            });
        if let Some(count) = count
            && count > 0
            && count <= MAX_SYMBOLS
        {
            let entry_size = info.syment.max(class.symbol_size());
            let table_size = count.checked_mul(entry_size)?;
            if symtab.checked_add(table_size)? <= raw.len() && strtab.size > 0 {
                return Some(SymbolTableView {
                    file_offset: symtab,
                    count,
                    entry_size,
                    strtab_offset: strtab.file_offset,
                    strtab_size: strtab.size,
                    versym_offset: info.versym,
                });
            }
        }
    }
    let versym = dynamic.and_then(|info| info.versym);
    section_symbol_view_view(raw, class, shdrs, shstrtab, versym, b".dynsym")
        .or_else(|| section_symbol_view_view(raw, class, shdrs, shstrtab, versym, b".symtab"))
}

#[poly]
fn parse_symbol_at(
    raw: &[u8],
    class: Class,
    view: &SymbolTableView,
    index: usize,
) -> Option<ElfSymbol> {
    if index >= view.count {
        return None;
    }
    let offset = view
        .file_offset
        .checked_add(index.checked_mul(view.entry_size)?)?;
    let (name_offset, info, other, shndx, value, size) = if class.is_64() {
        (
            read_u32(raw, offset)?,
            *raw.get(offset.checked_add(4)?)?,
            *raw.get(offset.checked_add(5)?)?,
            read_u16(raw, offset.checked_add(6)?)?,
            read_u64(raw, offset.checked_add(8)?)?,
            read_u64(raw, offset.checked_add(16)?)?,
        )
    } else {
        (
            read_u32(raw, offset)?,
            *raw.get(offset.checked_add(12)?)?,
            *raw.get(offset.checked_add(13)?)?,
            read_u16(raw, offset.checked_add(14)?)?,
            u64::from(read_u32(raw, offset.checked_add(4)?)?),
            u64::from(read_u32(raw, offset.checked_add(8)?)?),
        )
    };
    let version = view.versym_offset.and_then(|versym| {
        let entry_offset = index.checked_mul(2)?;
        read_u16(raw, versym.checked_add(entry_offset)?)
    });
    Some(ElfSymbol {
        name_offset,
        value,
        size,
        info,
        other,
        shndx,
        version,
        index,
    })
}

#[poly]
fn match_symbol_candidates_impl(
    candidates: &[ElfSymbol],
    runtime_addr: usize,
    load_base: usize,
) -> SymbolMatch {
    if candidates.is_empty() {
        return SymbolMatch::Unreliable;
    }
    let mut strong_mismatch = false;
    let mut unreliable = false;
    for symbol in candidates {
        if symbol.shndx == SHN_UNDEF {
            continue;
        }
        if symbol.shndx == SHN_ABS || symbol.shndx == SHN_COMMON {
            unreliable = true;
            continue;
        }
        let expected = usize::try_from(symbol.value)
            .ok()
            .and_then(|value| load_base.checked_add(value));
        if expected == Some(runtime_addr) {
            return SymbolMatch::Match;
        }
        if expected.is_none() || symbol.is_weak() || symbol.is_ifunc() {
            unreliable = true;
        } else {
            strong_mismatch = true;
        }
    }
    if unreliable {
        SymbolMatch::Unreliable
    } else if strong_mismatch {
        SymbolMatch::Mismatch
    } else {
        SymbolMatch::Unreliable
    }
}

#[poly]
fn validate_reloc_table(
    table: DynamicTable,
    entry_size: usize,
    is_rela: bool,
    class: Class,
) -> Option<usize> {
    let min_size = class.reloc_entry_size(is_rela);
    if entry_size < min_size || !table.size.is_multiple_of(entry_size) {
        return None;
    }
    Some(table.size / entry_size)
}

#[poly]
fn decode_table_relocation(
    raw: &[u8],
    machine: u16,
    class: Class,
    plan: &RelocTablePlan,
    index: usize,
) -> Result<Relocation, ParseError> {
    let base = plan
        .table
        .file_offset
        .checked_add(
            index
                .checked_mul(plan.entry_size)
                .ok_or(ParseError::Overflow)?,
        )
        .ok_or(ParseError::Overflow)?;
    let (offset, info, addend) = if class.is_64() {
        let offset = read_u64(raw, base).ok_or(ParseError::Truncated)?;
        let info = read_u64(raw, base.checked_add(8).ok_or(ParseError::Overflow)?)
            .ok_or(ParseError::Truncated)?;
        let addend = if plan.is_rela {
            Some(
                read_u64(raw, base.checked_add(16).ok_or(ParseError::Overflow)?)
                    .ok_or(ParseError::Truncated)? as i64,
            )
        } else {
            None
        };
        (offset, info, addend)
    } else {
        let offset = u64::from(read_u32(raw, base).ok_or(ParseError::Truncated)?);
        let info = u64::from(
            read_u32(raw, base.checked_add(4).ok_or(ParseError::Overflow)?)
                .ok_or(ParseError::Truncated)?,
        );
        let addend = if plan.is_rela {
            Some(i64::from(
                read_u32(raw, base.checked_add(8).ok_or(ParseError::Overflow)?)
                    .ok_or(ParseError::Truncated)? as i32,
            ))
        } else {
            None
        };
        (offset, info, addend)
    };
    let (raw_type, sym_index) = if class.is_64() {
        ((info & 0xffff_ffff) as u32, (info >> 32) as u32)
    } else {
        ((info & 0xff) as u32, (info >> 8) as u32)
    };
    Ok(Relocation {
        offset,
        raw_type,
        kind: relocation_kind(machine, raw_type),
        sym_index,
        addend,
        source: plan.source,
        plt_index: (plan.source == RelocSource::Jmprel).then_some(index as u32),
    })
}

#[poly]
fn relocation_kind(machine: u16, raw_type: u32) -> RelocKind {
    match machine {
        EM_X86_64 => match raw_type {
            0 => RelocKind::None,
            1 => RelocKind::Absolute,
            5 => RelocKind::Copy,
            6 => RelocKind::GlobDat,
            7 => RelocKind::JumpSlot,
            8 | 38 => RelocKind::Relative,
            16..=23 | 34..=36 => RelocKind::Tls,
            37 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_AARCH64 => match raw_type {
            0 => RelocKind::None,
            257 => RelocKind::Absolute,
            1024 => RelocKind::Copy,
            1025 => RelocKind::GlobDat,
            1026 => RelocKind::JumpSlot,
            1027 => RelocKind::Relative,
            1028..=1031 => RelocKind::Tls,
            1032 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_386 => match raw_type {
            0 => RelocKind::None,
            1 => RelocKind::Absolute,
            5 => RelocKind::Copy,
            6 => RelocKind::GlobDat,
            7 => RelocKind::JumpSlot,
            8 => RelocKind::Relative,
            14..=17 => RelocKind::Tls,
            42 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_ARM => match raw_type {
            0 => RelocKind::None,
            2 => RelocKind::Absolute,
            20 => RelocKind::Copy,
            21 => RelocKind::GlobDat,
            22 => RelocKind::JumpSlot,
            23 => RelocKind::Relative,
            17 | 18 => RelocKind::Tls,
            160 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_RISCV => match raw_type {
            0 => RelocKind::None,
            2 => RelocKind::Absolute,
            3 => RelocKind::Relative,
            4 => RelocKind::Copy,
            5 => RelocKind::JumpSlot,
            6..=12 => RelocKind::Tls,
            58 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_LOONGARCH => match raw_type {
            0 => RelocKind::None,
            2 => RelocKind::Absolute,
            3 => RelocKind::Relative,
            4 => RelocKind::Copy,
            5 => RelocKind::JumpSlot,
            6..=11 | 13 | 14 => RelocKind::Tls,
            12 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        _ => RelocKind::Other(raw_type),
    }
}

#[poly]
fn relocation_slot_size(machine: u16, class: Class, kind: RelocKind, raw_type: u32) -> usize {
    let word = class.word_size();
    match kind {
        RelocKind::None => 0,
        RelocKind::Relative
        | RelocKind::JumpSlot
        | RelocKind::GlobDat
        | RelocKind::Absolute
        | RelocKind::IRelative
        | RelocKind::Tls
        | RelocKind::Copy => word,
        RelocKind::Other(_) => match machine {
            EM_X86_64 => match raw_type {
                12 | 13 => 2,
                14 | 15 => 1,
                2 | 3 | 4 | 9 | 10 | 11 | 26 | 32 | 34 | 35 | 41 | 42 => 4,
                _ => 8,
            },
            EM_AARCH64 => match raw_type {
                258 | 261 => 4,
                259 | 262 => 2,
                260 => 8,
                _ => 8,
            },
            EM_386 => 4,
            EM_ARM => 4,
            EM_RISCV => match raw_type {
                2 | 36 | 37 | 38 | 39 | 40 => 8,
                _ => 4,
            },
            EM_LOONGARCH => match raw_type {
                1 => 4,
                _ => 8,
            },
            _ => word,
        },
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

    fn minimal_elf64() -> [u8; 120] {
        let mut bytes = [0u8; 120];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[EI_CLASS] = ELFCLASS64;
        bytes[EI_DATA] = ELFDATA2LSB;
        put_u16(&mut bytes, 16, ET_EXEC);
        put_u16(&mut bytes, 18, EM_X86_64);
        put_u64(&mut bytes, 24, 0x400000);
        put_u64(&mut bytes, 32, 64);
        put_u16(&mut bytes, 54, 56);
        put_u16(&mut bytes, 56, 1);
        put_u16(&mut bytes, 58, 64);
        put_u32(&mut bytes, 64, PT_LOAD);
        put_u32(&mut bytes, 68, PF_R | PF_X);
        put_u64(&mut bytes, 80, 0x400000);
        put_u64(&mut bytes, 96, 120);
        put_u64(&mut bytes, 104, 120);
        put_u64(&mut bytes, 112, 0x1000);
        bytes
    }

    #[test]
    fn parses_minimal_elf_view_without_alloc() {
        let bytes = minimal_elf64();
        let view = ElfFile::parse(&bytes).expect("minimal ELF view");
        assert_eq!(view.header().entry, 0x400000);
        assert_eq!(view.class(), Class::Elf64);
        assert_eq!(view.machine(), EM_X86_64);
        assert_eq!(view.program_headers().len(), 1);
        let header = view.program_headers().get(0).expect("PT_LOAD");
        assert_eq!(header.p_type, PT_LOAD);
        assert_eq!(header.p_flags, PF_R | PF_X);
        assert_eq!(view.section_headers().len(), 0);
        assert_eq!(view.symbol_count(), 0);
        assert!(view.dynamic().is_none());
        assert!(view.relocations().is_none());
        assert_eq!(view.plt_ranges().count(), 0);
        assert!(!view.is_in_plt(0x400000));
        assert_eq!(view.load_bias_for_region(0x500000, 0), Some(0x100000));
        assert!(ElfFile::parse(&bytes[..80]).is_none());
    }
}
