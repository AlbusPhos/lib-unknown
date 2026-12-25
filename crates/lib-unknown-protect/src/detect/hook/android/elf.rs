//! 自包含的 ELF32 / ELF64 动态信息读取辅助（仅小端）。
//!
//! 仅解析 PLT/GOT 校验需要的程序头、动态段、动态符号与重定位表；所有读取
//! 均做边界与上限检查，不作为通用 ELF 加载器。

#![allow(dead_code)]

use alloc::vec::Vec;

use super::super::contracts::{Arch, MemoryRegion};

/// 动态符号表条目上限。
const MAX_SYMBOLS: usize = 500_000;

/// 动态字符串表上限（字节）。
const MAX_STRTAB: usize = 16 * 1024 * 1024;

/// ELF 位宽类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    /// ELF32。
    Elf32,
    /// ELF64。
    Elf64,
}

impl Class {
    /// 程序头最小字节数。
    #[lib_unknown_polymorphism::poly]
    fn phdr_size(self) -> usize {
        match self {
            Class::Elf32 => 32,
            Class::Elf64 => 56,
        }
    }

    /// 动态段条目最小字节数。
    #[lib_unknown_polymorphism::poly]
    fn dyn_ent_size(self) -> usize {
        match self {
            Class::Elf32 => 8,
            Class::Elf64 => 16,
        }
    }

    /// 动态符号条目最小字节数。
    #[lib_unknown_polymorphism::poly]
    fn sym_min_size(self) -> usize {
        match self {
            Class::Elf32 => 16,
            Class::Elf64 => 24,
        }
    }

    /// 机器字长（同时是 GOT 槽宽度）。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn word_size(self) -> usize {
        match self {
            Class::Elf32 => 4,
            Class::Elf64 => 8,
        }
    }

    /// 重定位表条目最小字节数。
    #[lib_unknown_polymorphism::poly]
    fn reloc_min_size(self, rela: bool) -> usize {
        match (self, rela) {
            (Class::Elf32, true) => 12,
            (Class::Elf32, false) => 8,
            (Class::Elf64, true) => 24,
            (Class::Elf64, false) => 16,
        }
    }
}

/// 程序头（仅保留所需字段）。
#[derive(Clone, Copy, Debug)]
pub(super) struct Phdr {
    /// 段类型。
    pub(super) p_type: u32,
    /// 文件偏移。
    p_offset: u64,
    /// 虚拟地址。
    p_vaddr: u64,
    /// 文件内长度。
    pub(super) p_filesz: u64,
}

/// 动态符号条目。
#[derive(Clone, Copy, Debug)]
pub(super) struct Sym {
    /// 名称在 `.dynstr` 中的偏移。
    pub(super) st_name: u32,
    /// 绑定与类型（高 4 位绑定，低 4 位类型）。
    pub(super) st_info: u8,
    /// 节索引，`0` 表示未定义。
    pub(super) st_shndx: u16,
    /// 符号值（虚拟地址）。
    pub(super) st_value: u64,
}

/// 需要校验的 GOT 槽重定位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RawReloc {
    /// 引用的动态符号索引。
    pub(super) symbol_index: usize,
    /// 槽相对偏移（虚拟地址）。
    pub(super) offset: u64,
}

/// 各动态表指针（保持 ELF 文件中的原始虚拟地址）。
#[derive(Default)]
struct Dynamic {
    pltrelsz: Option<u64>,
    hash: Option<u64>,
    strtab: Option<u64>,
    symtab: Option<u64>,
    rela: Option<u64>,
    relasz: Option<u64>,
    relaent: Option<u64>,
    strsz: Option<u64>,
    syment: Option<u64>,
    rel: Option<u64>,
    relsz: Option<u64>,
    relent: Option<u64>,
    pltrel: Option<u64>,
    jmprel: Option<u64>,
    gnu_hash: Option<u64>,
}

/// 已解析的 ELF 映像。
pub(super) struct ModuleImage {
    bytes: Vec<u8>,
    class: Class,
    machine: u16,
    phdrs: Vec<Phdr>,
    dyn_info: Dynamic,
}

impl ModuleImage {
    /// 从文件字节解析 ELF（仅小端、ET_EXEC / ET_DYN）。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn parse(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() < 16 || bytes.get(..4)? != b"\x7fELF" {
            return None;
        }
        let class = match bytes[4] {
            1 => Class::Elf32,
            2 => Class::Elf64,
            _ => return None,
        };
        if bytes[5] != 1 {
            return None;
        }
        let e_type = read_u16(&bytes, 16)?;
        if e_type != 2 && e_type != 3 {
            return None;
        }
        let machine = read_u16(&bytes, 18)?;
        let (phoff, phentsize, phnum) = match class {
            Class::Elf32 => (
                u64::from(read_u32(&bytes, 28)?),
                usize::from(read_u16(&bytes, 42)?),
                usize::from(read_u16(&bytes, 44)?),
            ),
            Class::Elf64 => (
                read_u64(&bytes, 32)?,
                usize::from(read_u16(&bytes, 54)?),
                usize::from(read_u16(&bytes, 56)?),
            ),
        };
        if phnum == 0 || phnum > 256 || phentsize < class.phdr_size() {
            return None;
        }
        let phoff = usize::try_from(phoff).ok()?;
        let ph_total = phnum.checked_mul(phentsize)?;
        let ph_end = phoff.checked_add(ph_total)?;
        if ph_end > bytes.len() {
            return None;
        }

        let mut phdrs = Vec::with_capacity(phnum);
        for index in 0..phnum {
            let base = phoff.checked_add(index.checked_mul(phentsize)?)?;
            let phdr = match class {
                Class::Elf32 => Phdr {
                    p_type: read_u32(&bytes, base)?,
                    p_offset: u64::from(read_u32(&bytes, base.checked_add(4)?)?),
                    p_vaddr: u64::from(read_u32(&bytes, base.checked_add(8)?)?),
                    p_filesz: u64::from(read_u32(&bytes, base.checked_add(16)?)?),
                },
                Class::Elf64 => Phdr {
                    p_type: read_u32(&bytes, base)?,
                    p_offset: read_u64(&bytes, base.checked_add(8)?)?,
                    p_vaddr: read_u64(&bytes, base.checked_add(16)?)?,
                    p_filesz: read_u64(&bytes, base.checked_add(32)?)?,
                },
            };
            phdrs.push(phdr);
        }
        if !phdrs.iter().any(|phdr| phdr.p_type == 1) {
            return None;
        }
        let dynamic = phdrs.iter().find(|phdr| phdr.p_type == 2)?;
        let dyn_off = usize::try_from(dynamic.p_offset).ok()?;
        let dyn_size = usize::try_from(dynamic.p_filesz).ok()?;
        let dyn_end = dyn_off.checked_add(dyn_size)?;
        if dyn_end > bytes.len() {
            return None;
        }
        let dyn_ent = class.dyn_ent_size();
        let dyn_count = dyn_size / dyn_ent;
        if dyn_count > 4096 {
            return None;
        }
        let mut dyn_info = Dynamic::default();
        for index in 0..dyn_count {
            let base = dyn_off.checked_add(index.checked_mul(dyn_ent)?)?;
            let (tag, value) = match class {
                Class::Elf32 => (
                    u64::from(read_u32(&bytes, base)?),
                    u64::from(read_u32(&bytes, base.checked_add(4)?)?),
                ),
                Class::Elf64 => (
                    read_u64(&bytes, base)?,
                    read_u64(&bytes, base.checked_add(8)?)?,
                ),
            };
            match tag {
                0 => break,
                2 => dyn_info.pltrelsz = Some(value),
                4 => dyn_info.hash = Some(value),
                5 => dyn_info.strtab = Some(value),
                6 => dyn_info.symtab = Some(value),
                7 => dyn_info.rela = Some(value),
                8 => dyn_info.relasz = Some(value),
                9 => dyn_info.relaent = Some(value),
                10 => dyn_info.strsz = Some(value),
                11 => dyn_info.syment = Some(value),
                17 => dyn_info.rel = Some(value),
                18 => dyn_info.relsz = Some(value),
                19 => dyn_info.relent = Some(value),
                20 => dyn_info.pltrel = Some(value),
                23 => dyn_info.jmprel = Some(value),
                0x6fff_fef5 => dyn_info.gnu_hash = Some(value),
                _ => {}
            }
        }
        Some(Self {
            bytes,
            class,
            machine,
            phdrs,
            dyn_info,
        })
    }

    /// ELF 位宽。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn class(&self) -> Class {
        self.class
    }

    /// ELF `e_machine`。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn machine(&self) -> u16 {
        self.machine
    }

    /// 将机器类型映射为指针规范化的架构。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn arch(&self) -> Option<Arch> {
        match self.machine {
            62 => Some(Arch::X86_64),
            183 => Some(Arch::Aarch64),
            40 => Some(Arch::Arm),
            3 => Some(Arch::X86),
            _ => None,
        }
    }

    /// 虚拟地址到文件偏移（限定在 PT_LOAD 的 `p_filesz` 内）。
    #[lib_unknown_polymorphism::poly]
    fn vaddr_to_offset(&self, vaddr: u64) -> Option<usize> {
        for phdr in &self.phdrs {
            if phdr.p_type != 1 {
                continue;
            }
            let Some(delta) = vaddr.checked_sub(phdr.p_vaddr) else {
                continue;
            };
            if delta >= phdr.p_filesz {
                continue;
            }
            let file_offset = phdr.p_offset.checked_add(delta)?;
            let offset = usize::try_from(file_offset).ok()?;
            if offset <= self.bytes.len() {
                return Some(offset);
            }
        }
        None
    }

    /// 计算加载基址（load bias）：根据 maps 文件偏移与 PT_LOAD 的对应关系。
    ///
    /// 不假设页大小；对任意页对齐（含 16 KiB 页）保持正确。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn load_bias(&self, path: &str, regions: &[MemoryRegion]) -> Option<usize> {
        for region in regions
            .iter()
            .filter(|region| region.path.as_deref() == Some(path))
        {
            let size = region.end.checked_sub(region.start)?;
            if size == 0 {
                continue;
            }
            for phdr in &self.phdrs {
                if phdr.p_type != 1 || phdr.p_filesz == 0 {
                    continue;
                }
                if let Some(bias) = bias_for_region(region, size, phdr) {
                    return Some(bias);
                }
            }
        }
        None
    }

    /// 动态符号数量（由 DT_HASH / DT_GNU_HASH 推导）。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn symbol_count(&self) -> Option<usize> {
        let len = self.bytes.len();
        if let Some(hash_vaddr) = self.dyn_info.hash {
            let off = self.vaddr_to_offset(hash_vaddr)?;
            let _nbucket = read_u32(&self.bytes, off)?;
            let nchain = read_u32(&self.bytes, off.checked_add(4)?)?;
            let nchain = usize::try_from(nchain).ok()?;
            if nchain > MAX_SYMBOLS {
                return None;
            }
            let nbucket = usize::try_from(_nbucket).ok()?;
            let words = 2usize.checked_add(nbucket)?.checked_add(nchain)?;
            let end = off.checked_add(words.checked_mul(4)?)?;
            if end > len {
                return None;
            }
            return Some(nchain);
        }
        let gnu_vaddr = self.dyn_info.gnu_hash?;
        let off = self.vaddr_to_offset(gnu_vaddr)?;
        let header_end = off.checked_add(16)?;
        if header_end > len {
            return None;
        }
        let nbuckets = usize::try_from(read_u32(&self.bytes, off)?).ok()?;
        let symoffset = usize::try_from(read_u32(&self.bytes, off.checked_add(4)?)?).ok()?;
        let bloom_size = usize::try_from(read_u32(&self.bytes, off.checked_add(8)?)?).ok()?;
        let _bloom_shift = read_u32(&self.bytes, off.checked_add(12)?)?;
        if nbuckets > MAX_SYMBOLS || symoffset > MAX_SYMBOLS || bloom_size > MAX_SYMBOLS {
            return None;
        }
        if nbuckets == 0 {
            return Some(symoffset);
        }
        let bloom_bytes = bloom_size.checked_mul(self.class.word_size())?;
        let buckets_off = header_end.checked_add(bloom_bytes)?;
        let buckets_bytes = nbuckets.checked_mul(4)?;
        let chains_off = buckets_off.checked_add(buckets_bytes)?;
        if chains_off > len {
            return None;
        }
        let mut max_bucket = 0usize;
        for index in 0..nbuckets {
            let bucket = read_u32(&self.bytes, buckets_off.checked_add(index.checked_mul(4)?)?)?;
            let bucket = usize::try_from(bucket).ok()?;
            if bucket > max_bucket {
                max_bucket = bucket;
            }
        }
        if max_bucket == 0 {
            return Some(symoffset);
        }
        if max_bucket < symoffset || max_bucket > MAX_SYMBOLS {
            return None;
        }
        let mut symbol = max_bucket;
        loop {
            if symbol > MAX_SYMBOLS {
                return None;
            }
            let chain_index = symbol.checked_sub(symoffset)?;
            let chain_off = chains_off.checked_add(chain_index.checked_mul(4)?)?;
            let chain = read_u32(&self.bytes, chain_off)?;
            if chain & 1 != 0 {
                return symbol.checked_add(1);
            }
            symbol = symbol.checked_add(1)?;
        }
    }

    /// 读取指定索引的动态符号。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn symbol_at(&self, index: usize) -> Option<Sym> {
        let syment = usize::try_from(self.dyn_info.syment?).ok()?;
        if syment < self.class.sym_min_size() || syment > 1024 {
            return None;
        }
        if index >= self.symbol_count()? {
            return None;
        }
        let symtab_off = self.vaddr_to_offset(self.dyn_info.symtab?)?;
        let offset = symtab_off.checked_add(index.checked_mul(syment)?)?;
        let end = offset.checked_add(self.class.sym_min_size())?;
        if end > self.bytes.len() {
            return None;
        }
        let sym = match self.class {
            Class::Elf32 => Sym {
                st_name: read_u32(&self.bytes, offset)?,
                st_value: u64::from(read_u32(&self.bytes, offset.checked_add(4)?)?),
                st_info: *self.bytes.get(offset.checked_add(12)?)?,
                st_shndx: read_u16(&self.bytes, offset.checked_add(14)?)?,
            },
            Class::Elf64 => Sym {
                st_name: read_u32(&self.bytes, offset)?,
                st_info: *self.bytes.get(offset.checked_add(4)?)?,
                st_shndx: read_u16(&self.bytes, offset.checked_add(6)?)?,
                st_value: read_u64(&self.bytes, offset.checked_add(8)?)?,
            },
        };
        Some(sym)
    }

    /// 读取动态符号名（借用映像字符串表）。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn symbol_name(&self, sym: &Sym) -> Option<&str> {
        if sym.st_name == 0 {
            return Some("");
        }
        let strtab_vaddr = self.dyn_info.strtab?;
        let strsz = usize::try_from(self.dyn_info.strsz?).ok()?;
        if strsz > MAX_STRTAB {
            return None;
        }
        let strtab_off = self.vaddr_to_offset(strtab_vaddr)?;
        let strtab_end = strtab_off.checked_add(strsz)?;
        if strtab_end > self.bytes.len() {
            return None;
        }
        let name_index = usize::try_from(sym.st_name).ok()?;
        if name_index >= strsz {
            return None;
        }
        let start = strtab_off.checked_add(name_index)?;
        let tail = self.bytes.get(start..strtab_end)?;
        let nul = tail.iter().position(|&byte| byte == 0)?;
        core::str::from_utf8(&tail[..nul]).ok()
    }

    /// 提取需要校验的 GOT/PLT 槽重定位（已去重）。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn relocations(&self) -> Option<Vec<RawReloc>> {
        let mut out = Vec::new();
        let machine = self.machine;
        if let (Some(vaddr), Some(size)) = (self.dyn_info.rela, self.dyn_info.relasz)
            && size != 0
        {
            self.read_reloc_table(vaddr, size, self.dyn_info.relaent, true, machine, &mut out)?;
        }
        if let (Some(vaddr), Some(size)) = (self.dyn_info.rel, self.dyn_info.relsz)
            && size != 0
        {
            self.read_reloc_table(vaddr, size, self.dyn_info.relent, false, machine, &mut out)?;
        }
        if let (Some(vaddr), Some(size)) = (self.dyn_info.jmprel, self.dyn_info.pltrelsz)
            && size != 0
        {
            let pltrel = self.dyn_info.pltrel?;
            let rela = match pltrel {
                7 => true,
                17 => false,
                _ => return None,
            };
            let entsize = if rela {
                self.dyn_info.relaent
            } else {
                self.dyn_info.relent
            };
            self.read_reloc_table(vaddr, size, entsize, rela, machine, &mut out)?;
        }
        out.sort_unstable_by_key(|reloc| (reloc.offset, reloc.symbol_index));
        out.dedup();
        Some(out)
    }

    /// 解析单个重定位表（REL / RELA）。
    #[lib_unknown_polymorphism::poly]
    fn read_reloc_table(
        &self,
        vaddr: u64,
        size: u64,
        entsize: Option<u64>,
        rela: bool,
        machine: u16,
        out: &mut Vec<RawReloc>,
    ) -> Option<()> {
        let size = usize::try_from(size).ok()?;
        if size == 0 {
            return Some(());
        }
        let min_entry = self.class.reloc_min_size(rela);
        let entry_size = match entsize {
            Some(value) => {
                let value = usize::try_from(value).ok()?;
                if value < min_entry || value > 1024 {
                    return None;
                }
                value
            }
            None => min_entry,
        };
        let table_off = self.vaddr_to_offset(vaddr)?;
        let table_end = table_off.checked_add(size)?;
        if table_end > self.bytes.len() {
            return None;
        }
        let count = size / entry_size;
        if count > MAX_SYMBOLS {
            return None;
        }
        for index in 0..count {
            let entry = table_off.checked_add(index.checked_mul(entry_size)?)?;
            let (r_offset, r_info) = match self.class {
                Class::Elf32 => (
                    u64::from(read_u32(&self.bytes, entry)?),
                    u64::from(read_u32(&self.bytes, entry.checked_add(4)?)?),
                ),
                Class::Elf64 => (
                    read_u64(&self.bytes, entry)?,
                    read_u64(&self.bytes, entry.checked_add(8)?)?,
                ),
            };
            let (symbol_index, r_type) = match self.class {
                Class::Elf32 => {
                    let sym = usize::try_from(r_info >> 8).ok()?;
                    (sym, (r_info & 0xFF) as u32)
                }
                Class::Elf64 => {
                    let sym = usize::try_from(r_info >> 32).ok()?;
                    (sym, (r_info & 0xFFFF_FFFF) as u32)
                }
            };
            if symbol_index != 0 && reloc_slot_supported(machine, r_type) {
                out.push(RawReloc {
                    symbol_index,
                    offset: r_offset,
                });
            }
        }
        Some(())
    }
}

/// 计算某 mapping 在指定 PT_LOAD 下的 load bias。
#[lib_unknown_polymorphism::poly]
fn bias_for_region(region: &MemoryRegion, size: usize, phdr: &Phdr) -> Option<usize> {
    let map_start = i128::try_from(region.start).ok()?;
    let map_off = i128::from(region.offset);
    let map_len = i128::try_from(size).ok()?;
    let seg_start = i128::from(phdr.p_offset);
    let seg_len = i128::from(phdr.p_filesz);
    let seg_end = seg_start.checked_add(seg_len)?;
    let map_end = map_off.checked_add(map_len)?;
    if map_off >= seg_end || map_end <= seg_start {
        return None;
    }
    let p_vaddr = i128::from(phdr.p_vaddr);
    let bias = map_start
        .checked_sub(p_vaddr)?
        .checked_sub(map_off)?
        .checked_add(seg_start)?;
    usize::try_from(bias).ok()
}

/// 当前机器的 GOT 槽重定位类型是否受支持。
///
/// 仅接受 GLOB_DAT / JUMP_SLOT；ABS 类重定位可能带非零 addend，跳过以免误报。
#[lib_unknown_polymorphism::poly]
fn reloc_slot_supported(machine: u16, r_type: u32) -> bool {
    match machine {
        // x86_64: R_X86_64_GLOB_DAT / R_X86_64_JUMP_SLOT
        62 => matches!(r_type, 6 | 7),
        // AArch64: R_AARCH64_GLOB_DAT / R_AARCH64_JUMP_SLOT
        183 => matches!(r_type, 1025 | 1026),
        // x86: R_386_GLOB_DAT / R_386_JMP_SLOT
        3 => matches!(r_type, 6 | 7),
        // ARM: R_ARM_GLOB_DAT / R_ARM_JUMP_SLOT
        40 => matches!(r_type, 21 | 22),
        _ => false,
    }
}

/// 读取小端 `u16`。
#[lib_unknown_polymorphism::poly]
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// 读取小端 `u32`。
#[lib_unknown_polymorphism::poly]
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 读取小端 `u64`。
#[lib_unknown_polymorphism::poly]
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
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

    fn put_phdr(
        bytes: &mut [u8],
        offset: usize,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
    ) {
        put_u32(bytes, offset, p_type);
        put_u32(bytes, offset + 4, p_flags);
        put_u64(bytes, offset + 8, p_offset);
        put_u64(bytes, offset + 16, p_vaddr);
        put_u64(bytes, offset + 32, p_filesz);
        put_u64(bytes, offset + 40, p_filesz);
        put_u64(bytes, offset + 48, 0x1000);
    }

    /// 构造最小的 ELF64 AArch64 动态映像：一个 GLOB_DAT 重定位引用 `foo`。
    fn synthetic_elf64() -> Vec<u8> {
        const PHOFF: usize = 64;
        const DYN_OFF: usize = 176;
        const HASH_OFF: usize = 320;
        const SYMTAB_OFF: usize = 344;
        const STRTAB_OFF: usize = 416;
        const RELA_OFF: usize = 424;
        const FILE_LEN: usize = 448;

        let mut bytes = vec![0u8; FILE_LEN];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // EV_CURRENT
        put_u16(&mut bytes, 16, 3); // ET_DYN
        put_u16(&mut bytes, 18, 183); // EM_AARCH64
        put_u32(&mut bytes, 20, 1);
        put_u64(&mut bytes, 32, PHOFF as u64);
        put_u16(&mut bytes, 54, 56);
        put_u16(&mut bytes, 56, 2);

        put_phdr(&mut bytes, PHOFF, 1, 5, 0, 0, FILE_LEN as u64);
        put_phdr(
            &mut bytes,
            PHOFF + 56,
            2,
            6,
            DYN_OFF as u64,
            DYN_OFF as u64,
            144,
        );

        let dyn_entries: [(u64, u64); 9] = [
            (4, HASH_OFF as u64),
            (5, STRTAB_OFF as u64),
            (6, SYMTAB_OFF as u64),
            (7, RELA_OFF as u64),
            (8, 24),
            (9, 24),
            (10, 5),
            (11, 24),
            (0, 0),
        ];
        for (index, (tag, value)) in dyn_entries.iter().enumerate() {
            let base = DYN_OFF + index * 16;
            put_u64(&mut bytes, base, *tag);
            put_u64(&mut bytes, base + 8, *value);
        }

        // DT_HASH: nbucket=1, nchain=3，其余桶/链清零。
        put_u32(&mut bytes, HASH_OFF, 1);
        put_u32(&mut bytes, HASH_OFF + 4, 3);

        // 符号 2：GLOBAL FUNC，已定义，st_value = 0x100，名称 "foo"。
        let sym2 = SYMTAB_OFF + 2 * 24;
        put_u32(&mut bytes, sym2, 1);
        bytes[sym2 + 4] = 0x12;
        put_u16(&mut bytes, sym2 + 6, 1);
        put_u64(&mut bytes, sym2 + 8, 0x100);

        bytes[STRTAB_OFF..STRTAB_OFF + 5].copy_from_slice(b"\0foo\0");

        // R_AARCH64_GLOB_DAT 引用符号 2，槽偏移 0x200。
        put_u64(&mut bytes, RELA_OFF, 0x200);
        put_u64(&mut bytes, RELA_OFF + 8, (2u64 << 32) | 1025);
        bytes
    }

    #[test]
    fn parses_synthetic_elf64_dynamic_symbol_and_relocation() {
        let image = ModuleImage::parse(synthetic_elf64()).expect("synthetic ELF should parse");
        assert_eq!(image.class(), Class::Elf64);
        assert_eq!(image.arch(), Some(Arch::Aarch64));
        assert_eq!(image.symbol_count(), Some(3));

        let sym = image.symbol_at(2).expect("symbol 2");
        assert_eq!(sym.st_info, 0x12);
        assert_eq!(sym.st_shndx, 1);
        assert_eq!(sym.st_value, 0x100);
        assert_eq!(image.symbol_name(&sym), Some("foo"));

        let relocs = image.relocations().expect("relocations");
        assert_eq!(
            relocs,
            vec![RawReloc {
                symbol_index: 2,
                offset: 0x200,
            }]
        );
    }

    #[test]
    fn computes_load_bias_from_mapping_offsets() {
        let image = ModuleImage::parse(synthetic_elf64()).unwrap();
        let path = "/data/app/libdemo.so";
        let region = MemoryRegion {
            start: 0x7000_0000,
            end: 0x7000_0000 + 448,
            perms: super::super::super::contracts::Perms {
                read: true,
                write: false,
                exec: true,
                shared: false,
            },
            offset: 0,
            dev_major: 0,
            dev_minor: 0,
            inode: 1,
            path: Some(alloc::string::String::from(path)),
        };
        assert_eq!(image.load_bias(path, &[region]), Some(0x7000_0000));
    }

    #[test]
    fn rejects_truncated_or_invalid_elf() {
        assert!(ModuleImage::parse(Vec::new()).is_none());
        assert!(ModuleImage::parse(vec![0u8; 64]).is_none());
        let mut bad_magic = synthetic_elf64();
        bad_magic[1] = b'X';
        assert!(ModuleImage::parse(bad_magic).is_none());
        let mut truncated = synthetic_elf64();
        truncated.truncate(200);
        assert!(ModuleImage::parse(truncated).is_none());
    }
}
