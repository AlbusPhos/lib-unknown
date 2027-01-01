// SPDX-License-Identifier: MPL-2.0

//! 磁盘/FILE 字节视图的 ELF 解析（需 `alloc` 特性）。

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;

use lib_unknown_polymorphism::poly;

use super::*;
use crate::arch::Arch;

/// `index_symbols` 允许收集的名称总字节数上限。
const MAX_INDEX_NAME_BYTES: usize = 4 * 1024 * 1024;
/// `index_symbols` 允许收集的名称条数上限。
const MAX_INDEX_NAMES: usize = 262_144;
/// 动态段按拥有型方式复制的名称总字节数上限。
const MAX_DYNAMIC_NAME_BYTES: usize = 1024 * 1024;

/// 解析后的动态段元数据。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DynamicInfo {
    /// `DT_NEEDED` 依赖名列表。
    pub needed: Vec<Vec<u8>>,
    /// `DT_SONAME`。
    pub soname: Option<Vec<u8>>,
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
    /// 动态段是否包含 Android 打包重定位标签（`DT_ANDROID_REL/RELA/RELR`）。
    pub has_android_packed_relocations: bool,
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

/// 解析后的 ELF 镜像（拥有原始字节）。
#[derive(Clone, Debug)]
pub struct ElfImage {
    raw: Vec<u8>,
    header: ElfHeader,
    phdrs: Vec<ProgramHeader>,
    shdrs: Vec<SectionHeader>,
    shstrtab: Option<Range<usize>>,
    dynamic: Option<DynamicInfo>,
    symbols: Option<SymbolTableView>,
}

impl ElfImage {
    /// 解析 ELF 字节；不支持的类别/端序/机器、截断或畸形表返回 `None`。
    #[must_use]
    #[poly]
    pub fn parse(image: &[u8]) -> Option<Self> {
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
        let phdrs = parse_program_headers(image, &header)?;
        let (shdrs, shstrtab) = if header.shoff != 0 && header.shnum != 0 {
            parse_section_headers(image, &header)?
        } else {
            (Vec::new(), None)
        };
        let mut parsed = Self {
            raw: image.to_vec(),
            header,
            phdrs,
            shdrs,
            shstrtab,
            dynamic: None,
            symbols: None,
        };
        if parsed.phdrs.iter().any(|ph| ph.p_type == PT_DYNAMIC) {
            parsed.dynamic = Some(parse_dynamic(&parsed)?);
        }
        parsed.symbols = build_symbol_view(&parsed);
        Some(parsed)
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

    /// 返回程序头列表。
    #[must_use]
    #[poly]
    pub fn program_headers(&self) -> &[ProgramHeader] {
        &self.phdrs
    }

    /// 返回节头列表。
    #[must_use]
    #[poly]
    pub fn section_headers(&self) -> &[SectionHeader] {
        &self.shdrs
    }

    /// 返回动态段元数据。
    #[must_use]
    #[poly]
    pub fn dynamic(&self) -> Option<&DynamicInfo> {
        self.dynamic.as_ref()
    }

    /// 动态段是否使用 Android 打包重定位（当前未展开解析）。
    #[must_use]
    #[poly]
    pub fn has_android_packed_relocations(&self) -> bool {
        self.dynamic
            .as_ref()
            .is_some_and(|info| info.has_android_packed_relocations)
    }

    /// 返回原始字节。
    #[must_use]
    #[poly]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// 返回按名称查找的节头。
    #[must_use]
    #[poly]
    pub fn section_by_name(&self, target: &[u8]) -> Option<&SectionHeader> {
        let index = self.find_section(target)?;
        self.shdrs.get(index)
    }

    /// 链接时虚拟地址转换为文件偏移。
    #[must_use]
    #[poly]
    pub fn vaddr_to_file_offset(&self, vaddr: u64) -> Option<usize> {
        for ph in &self.phdrs {
            if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
                continue;
            }
            let end = ph.p_vaddr.checked_add(ph.p_filesz)?;
            if vaddr >= ph.p_vaddr && vaddr < end {
                let delta = vaddr - ph.p_vaddr;
                let offset = ph.p_offset.checked_add(delta)?;
                let offset = usize::try_from(offset).ok()?;
                if offset < self.raw.len() {
                    return Some(offset);
                }
            }
        }
        None
    }

    /// 判断虚拟地址是否落在某个可执行的 `PT_LOAD` 段内。
    #[must_use]
    #[poly]
    pub fn vaddr_is_executable(&self, vaddr: u64) -> bool {
        self.phdrs.iter().any(|ph| {
            ph.p_type == PT_LOAD
                && ph.p_flags & PF_X != 0
                && ph
                    .p_vaddr
                    .checked_add(ph.p_memsz)
                    .is_some_and(|end| vaddr >= ph.p_vaddr && vaddr < end)
        })
    }

    /// 根据 maps 映射起点与文件偏移计算 ELF 加载基址。
    ///
    /// 按 ELF 页对齐处理 `p_offset`/`p_vaddr` 非页对齐的段（与内核 mmap 语义一致）；
    /// 任一段给出冲突基址或无法匹配时返回 `None`。
    #[must_use]
    #[poly]
    pub fn load_bias_for_region(&self, region_start: usize, region_offset: u64) -> Option<usize> {
        const PAGE: u64 = 0x1000;
        let mut result: Option<usize> = None;
        for ph in &self.phdrs {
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

    /// 读取指定下标动态符号。
    #[must_use]
    #[poly]
    pub fn symbol_at(&self, index: usize) -> Option<ElfSymbol> {
        let view = self.symbols.as_ref()?;
        parse_symbol_at(self, view, index)
    }

    /// 解析符号名称（不含结尾 NUL）。
    #[must_use]
    #[poly]
    pub fn symbol_name<'a>(&'a self, symbol: &ElfSymbol) -> Option<&'a [u8]> {
        let view = self.symbols.as_ref()?;
        let offset = usize::try_from(symbol.name_offset).ok()?;
        if offset >= view.strtab_size {
            return None;
        }
        let start = view.strtab_offset.checked_add(offset)?;
        let remaining = view.strtab_size - offset;
        cstr_bytes(&self.raw, start, remaining)
    }

    /// 返回符号表条目数。
    #[must_use]
    #[poly]
    pub fn symbol_count(&self) -> usize {
        self.symbols.map_or(0, |view| view.count)
    }

    /// 为已定义符号构建名称索引。
    #[must_use]
    #[poly]
    pub fn index_symbols(&self) -> BTreeMap<Vec<u8>, Vec<ElfSymbol>> {
        let mut map: BTreeMap<Vec<u8>, Vec<ElfSymbol>> = BTreeMap::new();
        let mut total_name_bytes = 0usize;
        let mut indexed_names = 0usize;
        for index in 0..self.symbol_count() {
            let Some(symbol) = self.symbol_at(index) else {
                continue;
            };
            if !symbol.is_defined() {
                continue;
            }
            let Some(name) = self.symbol_name(&symbol) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if indexed_names >= MAX_INDEX_NAMES
                || total_name_bytes.saturating_add(name.len()) > MAX_INDEX_NAME_BYTES
            {
                break;
            }
            total_name_bytes += name.len();
            indexed_names += 1;
            map.entry(name.to_vec()).or_default().push(symbol);
        }
        map
    }

    /// 解析动态符号表中的首个清晰可用符号值。
    #[must_use]
    #[poly]
    pub fn resolve_symbol(&self, name: &[u8]) -> Option<usize> {
        let mut best_value = None;
        let mut best_score = -1i32;
        let mut ambiguous = false;
        for index in 0..self.symbol_count() {
            let Some(symbol) = self.symbol_at(index) else {
                continue;
            };
            if !symbol.is_defined() || symbol.value == 0 || symbol.shndx == SHN_ABS {
                continue;
            }
            if !self.symbol_name_matches(&symbol, name) {
                continue;
            }
            let Ok(value) = usize::try_from(symbol.value) else {
                continue;
            };
            let mut score = 0i32;
            if !symbol.is_weak() && !symbol.is_ifunc() {
                score += 4;
            }
            if !symbol.is_versioned() {
                score += 1;
            }
            match best_value {
                None => {
                    best_value = Some(value);
                    best_score = score;
                    ambiguous = false;
                }
                Some(existing) if existing == value => {
                    if score > best_score {
                        best_score = score;
                    }
                }
                Some(_) => {
                    if score > best_score {
                        best_value = Some(value);
                        best_score = score;
                        ambiguity_reset(&mut ambiguous);
                    } else if score == best_score {
                        ambiguous = true;
                    }
                }
            }
        }
        if ambiguous { None } else { best_value }
    }

    /// 比较候选符号在模块内的运行期地址与观测地址。
    #[must_use]
    #[poly]
    pub fn match_symbol_candidates(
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

    /// 直接在动态符号表中按名称匹配运行期地址。
    #[must_use]
    #[poly]
    pub fn match_symbol_address(
        &self,
        name: &[u8],
        runtime_addr: usize,
        load_base: usize,
    ) -> SymbolMatch {
        let mut strong_mismatch = false;
        let mut unreliable = false;
        for index in 0..self.symbol_count() {
            let Some(symbol) = self.symbol_at(index) else {
                continue;
            };
            if !self.symbol_name_matches(&symbol, name) {
                continue;
            }
            if symbol.shndx == SHN_UNDEF {
                unreliable = true;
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

    /// 枚举全部重定位（含 RELR 展开），受总条目预算约束。
    #[must_use]
    #[poly]
    pub fn relocations(&self) -> Option<Vec<Relocation>> {
        self.collect_relocations(true)
    }

    /// 仅枚举 GOT 槽（`JUMP_SLOT` / `GLOB_DAT`）重定位；不展开 RELR。
    #[must_use]
    #[poly]
    pub fn got_relocations(&self) -> Option<Vec<Relocation>> {
        let all = self.collect_relocations(false)?;
        Some(
            all.into_iter()
                .filter(|relocation| relocation.kind.is_got_slot())
                .collect(),
        )
    }

    #[poly]
    fn collect_relocations(&self, include_relr: bool) -> Option<Vec<Relocation>> {
        let info = self.dynamic.as_ref()?;
        let mut out = Vec::new();
        if let Some(table) = &info.jmprel {
            if info.pltrel == Some(DT_REL as u64) {
                let entry = info.relent.max(self.class().reloc_entry_size(false));
                self.parse_reloc_table(table, entry, false, RelocSource::Jmprel, &mut out)?;
            } else {
                let entry = info.relaent.max(self.class().reloc_entry_size(true));
                self.parse_reloc_table(table, entry, true, RelocSource::Jmprel, &mut out)?;
            }
        }
        if let Some(table) = &info.rela {
            let entry = info.relaent.max(self.class().reloc_entry_size(true));
            self.parse_reloc_table(table, entry, true, RelocSource::Rela, &mut out)?;
        }
        if let Some(table) = &info.rel {
            let entry = info.relent.max(self.class().reloc_entry_size(false));
            self.parse_reloc_table(table, entry, false, RelocSource::Rel, &mut out)?;
        }
        if include_relr && let Some(table) = &info.relr {
            let entry = info.relrent.max(self.class().word_size());
            self.parse_relr_table(table, entry, &mut out)?;
        }
        Some(out)
    }

    #[poly]
    fn parse_reloc_table(
        &self,
        table: &DynamicTable,
        entry_size: usize,
        is_rela: bool,
        source: RelocSource,
        out: &mut Vec<Relocation>,
    ) -> Option<()> {
        let min_size = self.class().reloc_entry_size(is_rela);
        if entry_size < min_size || !table.size.is_multiple_of(entry_size) {
            return None;
        }
        let count = table.size / entry_size;
        if out.len().checked_add(count)? > MAX_RELOCATIONS {
            return None;
        }
        for index in 0..count {
            let base = table
                .file_offset
                .checked_add(index.checked_mul(entry_size)?)?;
            let (offset, info, addend) = if self.class().is_64() {
                let offset = read_u64(&self.raw, base)?;
                let info = read_u64(&self.raw, base.checked_add(8)?)?;
                let addend = if is_rela {
                    Some(read_u64(&self.raw, base.checked_add(16)?)? as i64)
                } else {
                    None
                };
                (offset, info, addend)
            } else {
                let offset = u64::from(read_u32(&self.raw, base)?);
                let info = u64::from(read_u32(&self.raw, base.checked_add(4)?)?);
                let addend = if is_rela {
                    Some(i64::from(read_u32(&self.raw, base.checked_add(8)?)? as i32))
                } else {
                    None
                };
                (offset, info, addend)
            };
            let (raw_type, sym_index) = if self.class().is_64() {
                ((info & 0xffff_ffff) as u32, (info >> 32) as u32)
            } else {
                ((info & 0xff) as u32, (info >> 8) as u32)
            };
            out.push(Relocation {
                offset,
                raw_type,
                kind: relocation_kind(self.header.machine, raw_type),
                sym_index,
                addend,
                source,
                plt_index: (source == RelocSource::Jmprel).then_some(index as u32),
            });
        }
        Some(())
    }

    #[poly]
    fn parse_relr_table(
        &self,
        table: &DynamicTable,
        entry_size: usize,
        out: &mut Vec<Relocation>,
    ) -> Option<()> {
        let word = self.class().word_size();
        let stride = if entry_size >= word { entry_size } else { word };
        if !table.size.is_multiple_of(stride) {
            return None;
        }
        let count = table.size / stride;
        if count > MAX_RELOCATIONS {
            return None;
        }
        let mut cursor: Option<u64> = None;
        for index in 0..count {
            let base = table.file_offset.checked_add(index.checked_mul(stride)?)?;
            let entry = read_word(&self.raw, base, self.class())?;
            if entry & 1 == 0 {
                if out.len() >= MAX_RELOCATIONS {
                    return None;
                }
                out.push(Relocation {
                    offset: entry,
                    raw_type: 0,
                    kind: RelocKind::Relative,
                    sym_index: 0,
                    addend: None,
                    source: RelocSource::Relr,
                    plt_index: None,
                });
                cursor = Some(entry.checked_add(word as u64)?);
            } else {
                let start = cursor?;
                let bits = entry >> 1;
                let max_bits = word * 8 - 1;
                for bit in 0..max_bits {
                    if bits & (1u64 << bit) == 0 {
                        continue;
                    }
                    if out.len() >= MAX_RELOCATIONS {
                        return None;
                    }
                    let delta = (bit as u64).checked_mul(word as u64)?;
                    out.push(Relocation {
                        offset: start.checked_add(delta)?,
                        raw_type: 0,
                        kind: RelocKind::Relative,
                        sym_index: 0,
                        addend: None,
                        source: RelocSource::Relr,
                        plt_index: None,
                    });
                }
                cursor = Some(start.checked_add((max_bits as u64).checked_mul(word as u64)?)?);
            }
        }
        Some(())
    }

    /// 返回合并后的重定位目标虚拟地址区间。
    #[must_use]
    #[poly]
    pub fn relocation_ranges(&self) -> Option<Vec<Range<usize>>> {
        let mut ranges = Vec::new();
        for relocation in self.relocations()? {
            let Ok(start) = usize::try_from(relocation.offset) else {
                continue;
            };
            let size = relocation_slot_size(
                self.header.machine,
                self.class(),
                relocation.kind,
                relocation.raw_type,
            );
            if size == 0 {
                continue;
            }
            let end = start.checked_add(size)?;
            if self.vaddr_is_in_load(start as u64) && self.vaddr_is_in_load(end as u64) {
                ranges.push(start..end);
            }
        }
        Some(merge_ranges(ranges))
    }

    /// 返回重定位目标在文件内的字节区间。
    #[must_use]
    #[poly]
    pub fn relocation_file_ranges(&self) -> Option<Vec<Range<usize>>> {
        let mut ranges = Vec::new();
        for relocation in self.relocations()? {
            let Ok(start_vaddr) = usize::try_from(relocation.offset) else {
                continue;
            };
            let size = relocation_slot_size(
                self.header.machine,
                self.class(),
                relocation.kind,
                relocation.raw_type,
            );
            if size == 0 {
                continue;
            }
            let Some(start) = self.vaddr_to_file_offset(start_vaddr as u64) else {
                continue;
            };
            let end = start
                .checked_add(size)
                .map(|end| end.min(self.raw.len()))
                .unwrap_or(self.raw.len());
            if start < end {
                ranges.push(start..end);
            }
        }
        Some(merge_ranges(ranges))
    }

    /// 返回每个 PLT 类节各自的可执行虚拟地址区间（不跨越空隙合并）。
    #[must_use]
    #[poly]
    pub fn plt_ranges(&self) -> Vec<Range<usize>> {
        let mut ranges = Vec::new();
        for index in 0..self.shdrs.len() {
            let Some(name) = self.section_name_by_index(index) else {
                continue;
            };
            if !is_plt_section_name(name) {
                continue;
            }
            let section = self.shdrs[index];
            if section.sh_size == 0 || section.sh_flags & SHF_EXECINSTR == 0 {
                continue;
            }
            let (Ok(start), Ok(size)) = (
                usize::try_from(section.sh_addr),
                usize::try_from(section.sh_size),
            ) else {
                continue;
            };
            if !self.vaddr_is_executable(section.sh_addr) {
                continue;
            }
            if let Some(end) = start.checked_add(size)
                && start < end
            {
                ranges.push(start..end);
            }
        }
        merge_ranges(ranges)
    }

    /// 判断虚拟地址是否落在 PLT 类节区间内。
    #[must_use]
    #[poly]
    pub fn is_in_plt(&self, addr: usize) -> bool {
        self.plt_ranges()
            .iter()
            .any(|range| addr >= range.start && addr < range.end)
    }

    /// 返回指定 `Jmprel` 惰性槽在未解析时可能指向的精确 PLT stub 虚拟地址候选。
    ///
    /// 仅对受支持布局（x86_64 / x86 的 `.pltsection` 布局）返回候选；缺少节头
    /// 或非受支持架构返回 `None`（调用方应回退为不可判定而不是风险）。
    #[must_use]
    #[poly]
    pub fn lazy_plt_target_candidates(&self, relocation: &Relocation) -> Option<Vec<u64>> {
        if relocation.source != RelocSource::Jmprel || relocation.kind != RelocKind::JumpSlot {
            return None;
        }
        let index = u64::from(relocation.plt_index?);
        let machine = self.header.machine;
        if machine != EM_X86_64 && machine != EM_386 {
            return None;
        }
        let mut candidates = Vec::new();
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
    fn vaddr_is_in_load(&self, vaddr: u64) -> bool {
        self.phdrs.iter().any(|ph| {
            ph.p_type == PT_LOAD
                && ph
                    .p_vaddr
                    .checked_add(ph.p_memsz)
                    .is_some_and(|end| vaddr >= ph.p_vaddr && vaddr < end)
        })
    }

    #[poly]
    fn find_section(&self, target: &[u8]) -> Option<usize> {
        (0..self.shdrs.len()).find(|&index| self.section_name_by_index(index) == Some(target))
    }

    #[poly]
    fn section_name_by_index(&self, index: usize) -> Option<&[u8]> {
        let section = self.shdrs.get(index)?;
        let shstrtab = self.shstrtab.as_ref()?;
        let name_offset = usize::try_from(section.sh_name).ok()?;
        if name_offset >= shstrtab.len() {
            return None;
        }
        let start = shstrtab.start.checked_add(name_offset)?;
        let remaining = shstrtab.end.checked_sub(start)?;
        cstr_bytes(&self.raw, start, remaining)
    }

    #[poly]
    fn symbol_name_matches(&self, symbol: &ElfSymbol, name: &[u8]) -> bool {
        self.symbol_name(symbol).is_some_and(|found| found == name)
    }
}

#[poly]
fn ambiguity_reset(ambiguous: &mut bool) {
    *ambiguous = false;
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
fn parse_program_headers(raw: &[u8], header: &ElfHeader) -> Option<Vec<ProgramHeader>> {
    if header.phnum == 0 || header.phnum == 0xffff {
        return None;
    }
    let min = header.class.phdr_size();
    let entry_size = usize::from(header.phentsize);
    if entry_size < min {
        return None;
    }
    let count = usize::from(header.phnum);
    if count > MAX_SEGMENTS {
        return None;
    }
    let start = usize::try_from(header.phoff).ok()?;
    let total = count.checked_mul(entry_size)?;
    if start.checked_add(total)? > raw.len() {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        if header.class.is_64() {
            out.push(ProgramHeader {
                p_type: read_u32(raw, base)?,
                p_flags: read_u32(raw, base.checked_add(4)?)?,
                p_offset: read_u64(raw, base.checked_add(8)?)?,
                p_vaddr: read_u64(raw, base.checked_add(16)?)?,
                p_filesz: read_u64(raw, base.checked_add(32)?)?,
                p_memsz: read_u64(raw, base.checked_add(40)?)?,
                p_align: read_u64(raw, base.checked_add(48)?)?,
            });
        } else {
            out.push(ProgramHeader {
                p_type: read_u32(raw, base)?,
                p_offset: u64::from(read_u32(raw, base.checked_add(4)?)?),
                p_vaddr: u64::from(read_u32(raw, base.checked_add(8)?)?),
                p_filesz: u64::from(read_u32(raw, base.checked_add(16)?)?),
                p_memsz: u64::from(read_u32(raw, base.checked_add(20)?)?),
                p_flags: read_u32(raw, base.checked_add(24)?)?,
                p_align: u64::from(read_u32(raw, base.checked_add(28)?)?),
            });
        }
    }
    Some(out)
}

#[poly]
fn parse_section_headers(
    raw: &[u8],
    header: &ElfHeader,
) -> Option<(Vec<SectionHeader>, Option<Range<usize>>)> {
    let min = header.class.shdr_size();
    let entry_size = usize::from(header.shentsize);
    if entry_size < min || header.shnum == 0 || header.shnum == 0xffff {
        return None;
    }
    let count = usize::from(header.shnum);
    if count > MAX_SECTIONS {
        return None;
    }
    let start = usize::try_from(header.shoff).ok()?;
    let total = count.checked_mul(entry_size)?;
    if start.checked_add(total)? > raw.len() {
        return None;
    }
    let mut shdrs = Vec::with_capacity(count);
    for index in 0..count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        if header.class.is_64() {
            shdrs.push(SectionHeader {
                sh_name: read_u32(raw, base)?,
                sh_type: read_u32(raw, base.checked_add(4)?)?,
                sh_flags: read_u64(raw, base.checked_add(8)?)?,
                sh_addr: read_u64(raw, base.checked_add(16)?)?,
                sh_offset: read_u64(raw, base.checked_add(24)?)?,
                sh_size: read_u64(raw, base.checked_add(32)?)?,
                sh_link: read_u32(raw, base.checked_add(40)?)?,
                sh_entsize: read_u64(raw, base.checked_add(56)?)?,
            });
        } else {
            shdrs.push(SectionHeader {
                sh_name: read_u32(raw, base)?,
                sh_type: read_u32(raw, base.checked_add(4)?)?,
                sh_flags: u64::from(read_u32(raw, base.checked_add(8)?)?),
                sh_addr: u64::from(read_u32(raw, base.checked_add(12)?)?),
                sh_offset: u64::from(read_u32(raw, base.checked_add(16)?)?),
                sh_size: u64::from(read_u32(raw, base.checked_add(20)?)?),
                sh_link: read_u32(raw, base.checked_add(24)?)?,
                sh_entsize: u64::from(read_u32(raw, base.checked_add(36)?)?),
            });
        }
    }
    let shstrtab = if usize::from(header.shstrndx) < shdrs.len() {
        let sh = shdrs[usize::from(header.shstrndx)];
        let offset = usize::try_from(sh.sh_offset).ok()?;
        let size = usize::try_from(sh.sh_size).ok()?;
        let end = offset.checked_add(size)?;
        if end <= raw.len() && size > 0 {
            Some(offset..end)
        } else {
            None
        }
    } else {
        None
    };
    Some((shdrs, shstrtab))
}

#[poly]
fn make_table(image: &ElfImage, value: u64, size: u64) -> Option<DynamicTable> {
    if value == 0 || size == 0 {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    if size > image.raw.len() {
        return None;
    }
    if !image.vaddr_is_in_load(value) {
        return None;
    }
    let file_offset = image.vaddr_to_file_offset(value)?;
    let end = file_offset.checked_add(size)?;
    if end > image.raw.len() {
        return None;
    }
    Some(DynamicTable {
        vaddr: value,
        file_offset,
        size,
    })
}

#[poly]
fn parse_dynamic(image: &ElfImage) -> Option<DynamicInfo> {
    let dynamic_phdr = image.phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
    let start = usize::try_from(dynamic_phdr.p_offset).ok()?;
    let size = usize::try_from(dynamic_phdr.p_filesz).ok()?;
    if start.checked_add(size)? > image.raw.len() {
        return None;
    }
    let entry_size = image.class().dynamic_entry_size();
    if entry_size == 0 || size % entry_size != 0 {
        return None;
    }
    let entry_count = (size / entry_size).min(MAX_DYNAMIC_ENTRIES);
    let mut info = DynamicInfo::default();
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
    let mut needed_offsets = Vec::new();
    let mut soname_offset = None;
    for index in 0..entry_count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        let (tag, val) = if image.class().is_64() {
            (
                read_u64(&image.raw, base)? as i64,
                read_u64(&image.raw, base.checked_add(8)?)?,
            )
        } else {
            (
                i64::from(read_u32(&image.raw, base)? as i32),
                u64::from(read_u32(&image.raw, base.checked_add(4)?)?),
            )
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_NEEDED => needed_offsets.push(val),
            DT_SONAME => soname_offset = Some(val),
            DT_STRTAB => strtab_val = val,
            DT_STRSZ => strsz = val,
            DT_SYMTAB => symtab_val = val,
            DT_SYMENT => syment = usize::try_from(val).unwrap_or(0),
            DT_HASH => hash_val = val,
            DT_GNU_HASH => gnu_hash_val = val,
            DT_JMPREL => jmprel_val = val,
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => info.pltrel = Some(val),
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
            DT_FLAGS => info.flags = val,
            DT_FLAGS_1 => info.flags_1 = val,
            DT_ANDROID_REL | DT_ANDROID_RELA | DT_ANDROID_RELR => {
                info.has_android_packed_relocations = true;
            }
            _ => {}
        }
    }
    let class = image.class();
    info.syment = if syment >= class.symbol_size() {
        syment
    } else {
        class.symbol_size()
    };
    info.relaent = if relaent >= class.reloc_entry_size(true) {
        relaent
    } else {
        class.reloc_entry_size(true)
    };
    info.relent = if relent >= class.reloc_entry_size(false) {
        relent
    } else {
        class.reloc_entry_size(false)
    };
    info.relrent = if relrent >= class.word_size() {
        relrent
    } else {
        class.word_size()
    };
    if strtab_val != 0 {
        let size = if strsz == 0 { 1 } else { strsz };
        if let Some(mut table) = make_table(image, strtab_val, size) {
            if strsz == 0 {
                table.size = image.raw.len().saturating_sub(table.file_offset);
            }
            info.strtab = Some(table);
        }
    }
    if symtab_val != 0 {
        info.symtab = if image.vaddr_is_in_load(symtab_val) {
            image.vaddr_to_file_offset(symtab_val)
        } else {
            None
        };
    }
    info.hash = if hash_val != 0 {
        image.vaddr_to_file_offset(hash_val)
    } else {
        None
    };
    info.gnu_hash = if gnu_hash_val != 0 {
        image.vaddr_to_file_offset(gnu_hash_val)
    } else {
        None
    };
    info.versym = if versym_val != 0 {
        image.vaddr_to_file_offset(versym_val)
    } else {
        None
    };
    info.jmprel = make_table(image, jmprel_val, pltrelsz);
    info.rela = make_table(image, rela_val, relasz);
    info.rel = make_table(image, rel_val, relsz);
    info.relr = make_table(image, relr_val, relrsz);
    info.pltrelsz = usize::try_from(pltrelsz).unwrap_or(0);
    info.pltgot = (pltgot_val != 0).then_some(pltgot_val);
    info.bind_now = info.flags & 0x8 != 0 || info.flags_1 & 0x1 != 0;
    if let Some(strtab) = &info.strtab {
        let mut needed_bytes = 0usize;
        for offset in needed_offsets {
            if let Some(name) = read_name_in_table(image, strtab, offset) {
                if needed_bytes.saturating_add(name.len()) > MAX_DYNAMIC_NAME_BYTES {
                    break;
                }
                needed_bytes += name.len();
                info.needed.push(name);
            }
        }
        if let Some(offset) = soname_offset {
            info.soname = read_name_in_table(image, strtab, offset);
        }
    }
    Some(info)
}

#[poly]
fn read_name_in_table(image: &ElfImage, strtab: &DynamicTable, offset: u64) -> Option<Vec<u8>> {
    let offset = usize::try_from(offset).ok()?;
    if offset >= strtab.size {
        return None;
    }
    let start = strtab.file_offset.checked_add(offset)?;
    let remaining = strtab.size - offset;
    cstr_bytes(&image.raw, start, remaining).map(|bytes| bytes.to_vec())
}

#[poly]
fn hash_symbol_count(image: &ElfImage, offset: usize) -> Option<usize> {
    let _nbucket = read_u32(&image.raw, offset)?;
    let nchain = read_u32(&image.raw, offset.checked_add(4)?)?;
    let count = usize::try_from(nchain).ok()?;
    (count <= MAX_SYMBOLS).then_some(count)
}

#[poly]
fn gnu_hash_symbol_count(image: &ElfImage, offset: usize) -> Option<usize> {
    let raw = &image.raw;
    let nbuckets = read_u32(raw, offset)?;
    let symoffset = read_u32(raw, offset.checked_add(4)?)?;
    let bloom_size = read_u32(raw, offset.checked_add(8)?)?;
    let _bloom_shift = read_u32(raw, offset.checked_add(12)?)?;
    if nbuckets == 0 || bloom_size == 0 {
        return None;
    }
    let word = image.class().word_size();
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
fn section_symbol_view(image: &ElfImage, name: &[u8]) -> Option<SymbolTableView> {
    let index = image.find_section(name)?;
    let section = image.shdrs.get(index)?;
    let entry_size = if section.sh_entsize >= image.class().symbol_size() as u64 {
        usize::try_from(section.sh_entsize).ok()?
    } else {
        image.class().symbol_size()
    };
    let size = usize::try_from(section.sh_size).ok()?;
    let count = size.checked_div(entry_size)?;
    if count == 0 || count > MAX_SYMBOLS {
        return None;
    }
    let file_offset = usize::try_from(section.sh_offset).ok()?;
    let table_end = file_offset.checked_add(count.checked_mul(entry_size)?)?;
    if table_end > image.raw.len() {
        return None;
    }
    let str_index = usize::try_from(section.sh_link).ok()?;
    let str_section = image.shdrs.get(str_index)?;
    let strtab_offset = usize::try_from(str_section.sh_offset).ok()?;
    let strtab_size = usize::try_from(str_section.sh_size).ok()?;
    if strtab_offset.checked_add(strtab_size)? > image.raw.len() || strtab_size == 0 {
        return None;
    }
    let versym_offset = image.dynamic.as_ref().and_then(|info| info.versym);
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
fn build_symbol_view(image: &ElfImage) -> Option<SymbolTableView> {
    if let Some(info) = &image.dynamic
        && let (Some(symtab), Some(strtab)) = (info.symtab, &info.strtab)
    {
        let count = info
            .hash
            .and_then(|offset| hash_symbol_count(image, offset))
            .or_else(|| {
                info.gnu_hash
                    .and_then(|offset| gnu_hash_symbol_count(image, offset))
            })
            .or_else(|| section_symbol_view(image, b".dynsym").map(|view| view.count));
        if let Some(count) = count
            && count > 0
            && count <= MAX_SYMBOLS
        {
            let entry_size = info.syment.max(image.class().symbol_size());
            let table_size = count.checked_mul(entry_size)?;
            if symtab.checked_add(table_size)? <= image.raw.len() && strtab.size > 0 {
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
    section_symbol_view(image, b".dynsym").or_else(|| section_symbol_view(image, b".symtab"))
}

#[poly]
fn parse_symbol_at(image: &ElfImage, view: &SymbolTableView, index: usize) -> Option<ElfSymbol> {
    if index >= view.count {
        return None;
    }
    let offset = view
        .file_offset
        .checked_add(index.checked_mul(view.entry_size)?)?;
    let raw = &image.raw;
    let (name_offset, info, other, shndx, value, size) = if image.class().is_64() {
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
        | RelocKind::IRelative => word,
        RelocKind::Tls => word,
        RelocKind::Copy => word,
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

#[poly]
fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.retain(|range| range.start < range.end);
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            last.end = last.end.max(range.end);
            continue;
        }
        merged.push(range);
    }
    merged
}

#[poly]
fn is_plt_section_name(name: &[u8]) -> bool {
    name == b".plt"
        || name == b".plt.got"
        || name == b".plt.sec"
        || name == b".plt.bnd"
        || name == b".iplt"
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn minimal_elf64() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x100];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4] = ELFCLASS64;
        bytes[5] = ELFDATA2LSB;
        bytes[6] = 1;
        put_u16(&mut bytes, 16, ET_EXEC);
        put_u16(&mut bytes, 18, EM_X86_64);
        put_u32(&mut bytes, 20, 1);
        put_u64(&mut bytes, 24, 0x401000);
        put_u64(&mut bytes, 32, 64);
        put_u64(&mut bytes, 40, 0);
        put_u16(&mut bytes, 52, 64);
        put_u16(&mut bytes, 54, 56);
        put_u16(&mut bytes, 56, 1);
        // PT_LOAD at 0x40
        put_u32(&mut bytes, 64, PT_LOAD);
        put_u32(&mut bytes, 68, PF_R | PF_X);
        put_u64(&mut bytes, 72, 0);
        put_u64(&mut bytes, 80, 0x400000);
        put_u64(&mut bytes, 96, 0x100);
        put_u64(&mut bytes, 104, 0x100);
        put_u64(&mut bytes, 112, 0x1000);
        bytes
    }

    #[test]
    fn parses_minimal_elf64_and_rejects_truncation() {
        let raw = minimal_elf64();
        let image = ElfImage::parse(&raw).expect("valid minimal ELF64");
        assert_eq!(image.class(), Class::Elf64);
        assert_eq!(image.arch(), Arch::X86_64);
        assert_eq!(image.program_headers().len(), 1);
        assert_eq!(image.vaddr_to_file_offset(0x400010), Some(0x10));
        assert_eq!(
            image.load_bias_for_region(0x5555_5000, 0),
            Some(0x5555_5000 - 0x400000)
        );
        assert!(ElfImage::parse(&raw[..32]).is_none());
    }

    #[test]
    fn parses_elf32_header() {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4] = ELFCLASS32;
        bytes[5] = ELFDATA2LSB;
        put_u16(&mut bytes, 16, ET_DYN);
        put_u16(&mut bytes, 18, EM_ARM);
        put_u32(&mut bytes, 20, 1);
        put_u32(&mut bytes, 24, 0x1000);
        put_u32(&mut bytes, 28, 52);
        put_u32(&mut bytes, 32, 0);
        put_u16(&mut bytes, 40, 52);
        put_u16(&mut bytes, 42, 32);
        put_u16(&mut bytes, 44, 1);
        put_u16(&mut bytes, 46, 40);
        put_u16(&mut bytes, 48, 0);
        put_u16(&mut bytes, 50, 0);
        // PT_LOAD at 0x34
        put_u32(&mut bytes, 52, PT_LOAD);
        put_u32(&mut bytes, 56, 0);
        put_u32(&mut bytes, 60, 0);
        // Extend program header to full 32 bytes.
        bytes.resize(0x34 + 32, 0);
        put_u32(&mut bytes, 0x34, PT_LOAD);
        put_u32(&mut bytes, 0x34 + 8, 0x1000);
        put_u32(&mut bytes, 0x34 + 16, 0x40);
        put_u32(&mut bytes, 0x34 + 20, 0x40);
        put_u32(&mut bytes, 0x34 + 24, PF_R | PF_X);
        let image = ElfImage::parse(&bytes).expect("valid minimal ELF32");
        assert_eq!(image.class(), Class::Elf32);
        assert_eq!(image.arch(), Arch::Arm);
        assert_eq!(image.vaddr_to_file_offset(0x1010), Some(0x10));
    }

    #[test]
    fn page_aligned_load_bias_handles_unaligned_segments() {
        let mut raw = minimal_elf64();
        // Add a second PT_LOAD with non-page-aligned offset/vaddr.
        raw.resize(0x2000, 0);
        put_u16(&mut raw, 56, 2);
        let ph = 64 + 56;
        put_u32(&mut raw, ph, PT_LOAD);
        put_u32(&mut raw, ph + 4, PF_R | PF_X);
        put_u64(&mut raw, ph + 8, 0x1180);
        put_u64(&mut raw, ph + 16, 0x5180);
        put_u64(&mut raw, ph + 32, 0x80);
        put_u64(&mut raw, ph + 40, 0x80);
        put_u64(&mut raw, ph + 48, 0x1000);
        let image = ElfImage::parse(&raw).expect("valid");
        // Maps region for second segment: file offset page 0x1000, vaddr page 0x5000,
        // expected base = region_start - 0x5000.
        assert_eq!(
            image.load_bias_for_region(0x5555_5000, 0x1000),
            Some(0x5555_0000)
        );
    }
    const FILE_LEN: usize = 0x2000;
    const LOAD0_VADDR: u64 = 0x400000;
    const LOAD1_VADDR: u64 = 0x402000;

    #[allow(clippy::too_many_arguments)]
    fn put_program_header(
        buffer: &mut [u8],
        index: usize,
        p_type: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    ) {
        let base = 0x40 + index * 56;
        put_u32(buffer, base, p_type);
        put_u32(buffer, base + 4, flags);
        put_u64(buffer, base + 8, offset);
        put_u64(buffer, base + 16, vaddr);
        put_u64(buffer, base + 32, filesz);
        put_u64(buffer, base + 40, memsz);
        put_u64(buffer, base + 48, 0x1000);
    }

    #[allow(clippy::too_many_arguments)]
    fn put_section_header(
        buffer: &mut [u8],
        index: usize,
        name: u32,
        sh_type: u32,
        flags: u64,
        addr: u64,
        offset: u64,
        size: u64,
    ) {
        let base = 0x1b00 + index * 64;
        put_u32(buffer, base, name);
        put_u32(buffer, base + 4, sh_type);
        put_u64(buffer, base + 8, flags);
        put_u64(buffer, base + 16, addr);
        put_u64(buffer, base + 24, offset);
        put_u64(buffer, base + 32, size);
        put_u64(buffer, base + 56, 0);
    }

    fn put_symbol(buffer: &mut [u8], index: usize, name: u32, info: u8, shndx: u16, value: u64) {
        let base = 0x340 + index * 24;
        put_u32(buffer, base, name);
        buffer[base + 4] = info;
        put_u16(buffer, base + 6, shndx);
        put_u64(buffer, base + 8, value);
    }

    fn put_rela_entry(buffer: &mut [u8], base: usize, offset: u64, info: u64, addend: i64) {
        put_u64(buffer, base, offset);
        put_u64(buffer, base + 8, info);
        put_u64(buffer, base + 16, addend as u64);
    }

    fn sample_elf() -> Vec<u8> {
        let mut buffer = vec![0u8; FILE_LEN];
        buffer[0..4].copy_from_slice(&ELF_MAGIC);
        buffer[4] = ELFCLASS64;
        buffer[5] = ELFDATA2LSB;
        buffer[6] = 1;
        put_u16(&mut buffer, 16, ET_EXEC);
        put_u16(&mut buffer, 18, EM_X86_64);
        put_u32(&mut buffer, 20, 1);
        put_u64(&mut buffer, 24, 0x400600);
        put_u64(&mut buffer, 32, 0x40);
        put_u64(&mut buffer, 40, 0x1b00);
        put_u16(&mut buffer, 52, 64);
        put_u16(&mut buffer, 54, 56);
        put_u16(&mut buffer, 56, 3);
        put_u16(&mut buffer, 58, 64);
        put_u16(&mut buffer, 60, 4);
        put_u16(&mut buffer, 62, 1);

        put_program_header(
            &mut buffer,
            0,
            PT_LOAD,
            PF_R | PF_X,
            0,
            LOAD0_VADDR,
            0x600,
            0x600,
        );
        put_program_header(
            &mut buffer,
            1,
            PT_LOAD,
            PF_R | PF_W,
            0x1000,
            LOAD1_VADDR,
            0x100,
            0x100,
        );
        let dynamic_size = 21 * 16;
        put_program_header(
            &mut buffer,
            2,
            PT_DYNAMIC,
            PF_R | PF_W,
            0x100,
            LOAD0_VADDR + 0x100,
            dynamic_size,
            dynamic_size,
        );

        let dynamic_entries: [(i64, u64); 21] = [
            (DT_NEEDED, 17),
            (DT_SONAME, 27),
            (DT_STRTAB, LOAD0_VADDR + 0x300),
            (DT_STRSZ, 37),
            (DT_SYMTAB, LOAD0_VADDR + 0x340),
            (DT_SYMENT, 24),
            (DT_GNU_HASH, LOAD0_VADDR + 0x3a0),
            (DT_VERSYM, LOAD0_VADDR + 0x3c0),
            (DT_JMPREL, LOAD0_VADDR + 0x400),
            (DT_PLTRELSZ, 0x30),
            (DT_PLTREL, 7),
            (DT_RELA, LOAD0_VADDR + 0x430),
            (DT_RELASZ, 0x18),
            (DT_RELAENT, 24),
            (DT_RELR, LOAD0_VADDR + 0x450),
            (DT_RELRSZ, 0x10),
            (DT_RELRENT, 8),
            (DT_PLTGOT, LOAD1_VADDR + 0x80),
            (DT_FLAGS, 8),
            (DT_FLAGS_1, 1),
            (DT_NULL, 0),
        ];
        for (index, (tag, val)) in dynamic_entries.iter().enumerate() {
            let base = 0x100 + index * 16;
            put_u64(&mut buffer, base, *tag as u64);
            put_u64(&mut buffer, base + 8, *val);
        }

        let strings: &[u8] = b"\0foo\0weakfn\0puts\0libc.so.6\0libtest.so\0";
        buffer[0x300..0x300 + strings.len()].copy_from_slice(strings);
        put_symbol(&mut buffer, 1, 1, 0x12, 1, 0x401234);
        put_symbol(&mut buffer, 2, 5, 0x22, 1, 0x401300);
        put_symbol(&mut buffer, 3, 12, 0x12, SHN_UNDEF, 0);

        put_u32(&mut buffer, 0x3a0, 1);
        put_u32(&mut buffer, 0x3a4, 4);
        put_u32(&mut buffer, 0x3a8, 1);
        put_u32(&mut buffer, 0x3ac, 0);
        put_u64(&mut buffer, 0x3b0, 0);
        put_u32(&mut buffer, 0x3b8, 0);

        put_u16(&mut buffer, 0x3c0, 0);
        put_u16(&mut buffer, 0x3c2, 1);
        put_u16(&mut buffer, 0x3c4, 1);
        put_u16(&mut buffer, 0x3c6, 2);

        put_rela_entry(&mut buffer, 0x400, 0x402000, (1u64 << 32) | 7, 0);
        put_rela_entry(&mut buffer, 0x418, 0x402008, (3u64 << 32) | 6, 0);
        put_rela_entry(&mut buffer, 0x430, 0x402010, 8, 0x1234);
        put_u64(&mut buffer, 0x450, 0x402020);
        put_u64(&mut buffer, 0x458, 0b11);

        let shstr: &[u8] = b"\0.shstrtab\0.plt\0.plt.got\0";
        buffer[0x1a00..0x1a00 + shstr.len()].copy_from_slice(shstr);
        put_section_header(&mut buffer, 1, 1, 3, 0, 0, 0x1a00, shstr.len() as u64);
        put_section_header(
            &mut buffer,
            2,
            11,
            1,
            SHF_EXECINSTR,
            LOAD0_VADDR + 0x500,
            0x500,
            0x30,
        );
        put_section_header(
            &mut buffer,
            3,
            16,
            1,
            SHF_EXECINSTR,
            LOAD0_VADDR + 0x540,
            0x540,
            0x10,
        );
        buffer
    }

    #[test]
    fn sample_elf_dynamic_metadata_relocations_and_plt_ranges() {
        let image = ElfImage::parse(&sample_elf()).expect("sample ELF parses");
        assert_eq!(image.machine(), EM_X86_64);
        assert_eq!(image.vaddr_to_file_offset(0x400000), Some(0));
        assert_eq!(image.vaddr_to_file_offset(0x400500), Some(0x500));
        assert_eq!(image.vaddr_to_file_offset(0x402010), Some(0x1010));
        assert_eq!(image.vaddr_to_file_offset(0x402100), None);
        assert_eq!(image.load_bias_for_region(0x400000, 0), Some(0));
        assert_eq!(image.load_bias_for_region(0x402000, 0x1000), Some(0));
        assert_eq!(image.load_bias_for_region(0x500000, 0), Some(0x100000));

        let dynamic = image.dynamic().expect("dynamic present");
        assert_eq!(dynamic.soname.as_deref(), Some(&b"libtest.so"[..]));
        assert_eq!(dynamic.needed, vec![b"libc.so.6".to_vec()]);
        assert_eq!(dynamic.pltrel, Some(7));
        assert_eq!(dynamic.pltgot, Some(0x402080));
        assert!(dynamic.bind_now);
        assert_eq!(dynamic.jmprel.expect("jmprel").size, 0x30);
        assert_eq!(dynamic.rela.expect("rela").size, 0x18);
        assert_eq!(dynamic.relr.expect("relr").size, 0x10);
        assert_eq!(dynamic.strtab.expect("strtab").size, 37);
        assert!(dynamic.gnu_hash.is_some());
        assert!(dynamic.versym.is_some());

        let all = image.relocations().expect("relocations");
        assert_eq!(all.len(), 5);
        assert!(all.iter().any(|rel| rel.kind == RelocKind::JumpSlot));
        assert!(all.iter().any(|rel| rel.kind == RelocKind::GlobDat));
        assert!(all.iter().any(|rel| rel.kind == RelocKind::Relative));
        let got = image.got_relocations().expect("got relocations");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].offset, 0x402000);
        assert_eq!(got[0].sym_index, 1);
        assert_eq!(got[1].offset, 0x402008);
        assert_eq!(got[1].sym_index, 3);
        let relr: Vec<_> = all
            .iter()
            .filter(|rel| rel.source == RelocSource::Relr)
            .collect();
        assert_eq!(relr.len(), 2);
        assert_eq!(relr[0].offset, 0x402020);
        assert_eq!(relr[1].offset, 0x402028);
        assert_eq!(
            image.relocation_ranges().expect("ranges"),
            vec![0x402000..0x402018, 0x402020..0x402030]
        );
        assert_eq!(
            image.relocation_file_ranges().expect("file ranges"),
            vec![0x1000..0x1018, 0x1020..0x1030]
        );
        assert_eq!(
            image.plt_ranges(),
            vec![
                LOAD0_VADDR as usize + 0x500..LOAD0_VADDR as usize + 0x530,
                LOAD0_VADDR as usize + 0x540..LOAD0_VADDR as usize + 0x550,
            ]
        );
    }

    #[test]
    fn sample_elf_resolves_symbols_and_version_matches() {
        let image = ElfImage::parse(&sample_elf()).expect("sample ELF parses");
        assert_eq!(image.resolve_symbol(b"foo"), Some(0x401234));
        assert_eq!(image.resolve_symbol(b"weakfn"), Some(0x401300));
        assert_eq!(image.resolve_symbol(b"puts"), None);
        assert_eq!(image.resolve_symbol(b"missing"), None);
        let foo = image.symbol_at(1).expect("foo symbol");
        assert_eq!(image.symbol_name(&foo), Some(&b"foo"[..]));
        assert!(!foo.is_weak());
        assert!(!foo.is_versioned());
        let weak = image.symbol_at(2).expect("weak symbol");
        assert!(weak.is_weak());
        assert!(weak.is_defined());
        let undefined = image.symbol_at(3).expect("undefined symbol");
        assert!(undefined.is_undefined());
        assert!(undefined.is_versioned());
        assert_eq!(image.symbol_at(99), None);
        assert_eq!(
            image.match_symbol_address(b"foo", 0x401234, 0),
            SymbolMatch::Match
        );
        assert_eq!(
            ElfImage::match_symbol_candidates(&[foo], 0x401235, 0),
            SymbolMatch::Mismatch
        );
        assert_eq!(
            ElfImage::match_symbol_candidates(&[weak], 0x401301, 0),
            SymbolMatch::Unreliable
        );
        assert_eq!(
            image.match_symbol_address(b"puts", 0x400000, 0),
            SymbolMatch::Unreliable
        );
        let index = image.index_symbols();
        assert!(index.contains_key(&b"foo"[..]));
        assert!(!index.contains_key(&b"puts"[..]));
    }
    #[test]
    fn borrowed_view_matches_owned_parser() {
        let raw = sample_elf();
        let owned = ElfImage::parse(&raw).expect("owned parse");
        let view = crate::elf::ElfFile::parse(&raw).expect("view parse");
        assert_eq!(view.header(), owned.header());
        assert_eq!(view.machine(), owned.machine());
        assert_eq!(view.class(), owned.class());
        assert_eq!(view.raw(), owned.raw());
        assert_eq!(
            view.has_android_packed_relocations(),
            owned.has_android_packed_relocations()
        );
        assert_eq!(
            view.program_headers().iter().collect::<Vec<_>>(),
            owned.program_headers().to_vec()
        );
        assert_eq!(
            view.section_headers().iter().collect::<Vec<_>>(),
            owned.section_headers().to_vec()
        );
        assert_eq!(
            view.load_bias_for_region(0x500000, 0),
            owned.load_bias_for_region(0x500000, 0)
        );
        let view_dynamic = view.dynamic().expect("view dynamic");
        let owned_dynamic = owned.dynamic().expect("owned dynamic");
        assert_eq!(view_dynamic.flags, owned_dynamic.flags);
        assert_eq!(view_dynamic.bind_now, owned_dynamic.bind_now);
        assert_eq!(view_dynamic.pltrel, owned_dynamic.pltrel);
        assert_eq!(view_dynamic.jmprel, owned_dynamic.jmprel);
        assert_eq!(
            view_dynamic.needed().collect::<Vec<_>>(),
            owned_dynamic
                .needed
                .iter()
                .map(|name| name.as_slice())
                .collect::<Vec<_>>()
        );
        assert_eq!(view_dynamic.soname(), owned_dynamic.soname.as_deref());
        assert_eq!(view.symbol_count(), owned.symbol_count());
        for index in 0..view.symbol_count() {
            let view_symbol = view.symbol_at(index).expect("view symbol");
            let owned_symbol = owned.symbol_at(index).expect("owned symbol");
            assert_eq!(view_symbol, owned_symbol);
            assert_eq!(
                view.symbol_name(&view_symbol),
                owned.symbol_name(&owned_symbol)
            );
        }
        let view_relocs = view
            .relocations()
            .expect("view relocs")
            .collect::<core::result::Result<Vec<_>, _>>()
            .expect("relocs ok");
        assert_eq!(view_relocs, owned.relocations().expect("owned relocs"));
        let view_got = view
            .got_relocations()
            .expect("view got")
            .collect::<core::result::Result<Vec<_>, _>>()
            .expect("got ok");
        assert_eq!(view_got, owned.got_relocations().expect("owned got"));
        assert_eq!(view.plt_ranges().collect::<Vec<_>>(), owned.plt_ranges());
        let mut view_ranges = Vec::new();
        assert!(
            view.try_for_each_relocation_range(|range| {
                view_ranges.push(range);
                core::ops::ControlFlow::Continue(())
            })
            .is_some()
        );
        let mut merged: Vec<core::ops::Range<usize>> = Vec::new();
        for range in view_ranges {
            if let Some(last) = merged.last_mut()
                && range.start <= last.end
            {
                last.end = last.end.max(range.end);
                continue;
            }
            merged.push(range);
        }
        assert_eq!(merged, owned.relocation_ranges().expect("owned ranges"));
        let foo = view.symbol_at(1).expect("foo");
        assert_eq!(
            crate::elf::ElfFile::match_symbol_candidates(&[foo], 0x401234, 0),
            ElfImage::match_symbol_candidates(&[foo], 0x401234, 0)
        );
        let jump_slot = view_relocs
            .iter()
            .find(|rel| rel.kind == RelocKind::JumpSlot)
            .expect("jump slot");
        assert_eq!(
            view.lazy_plt_target_candidates(jump_slot)
                .map(|c| c.as_slice().to_vec()),
            owned.lazy_plt_target_candidates(jump_slot)
        );
    }
}
