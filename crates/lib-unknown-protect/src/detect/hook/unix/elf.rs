//! 平台无关的 ELF 解析原语（由 Agent 4 独占实现）。
//!
//! 支持 ELF64 小端（x86_64 / aarch64 / riscv64 / loongarch64）；ELF32、大端或损坏
//! 输入一律保守返回 `None`，不会 panic。所有表访问都做边界检查，解析结果持有
//! 原始映像副本，可安全跨调用遍历动态段、重定位与符号表。

#![allow(dead_code)]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;

use lib_unknown_polymorphism::poly;

/// ELF 魔数。
pub(crate) const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `e_ident[EI_CLASS]` 偏移。
pub(crate) const EI_CLASS: usize = 4;
/// `e_ident[EI_DATA]` 偏移。
pub(crate) const EI_DATA: usize = 5;
/// ELF64 类别。
pub(crate) const ELFCLASS64: u8 = 2;
/// 小端编码。
pub(crate) const ELFDATA2LSB: u8 = 1;

/// 可执行文件类型。
pub(crate) const ET_EXEC: u16 = 2;
/// 位置无关共享对象 / PIE。
pub(crate) const ET_DYN: u16 = 3;
/// x86-64 机器类型。
pub(crate) const EM_X86_64: u16 = 62;
/// AArch64 机器类型。
pub(crate) const EM_AARCH64: u16 = 183;
/// RISC-V 机器类型。
pub(crate) const EM_RISCV: u16 = 243;
/// LoongArch 机器类型。
pub(crate) const EM_LOONGARCH: u16 = 258;

/// 可加载段。
pub(crate) const PT_LOAD: u32 = 1;
/// 动态段。
pub(crate) const PT_DYNAMIC: u32 = 2;
/// 可执行段标志。
pub(crate) const PF_X: u32 = 1;
/// 可写段标志。
pub(crate) const PF_W: u32 = 2;
/// 可读段标志。
pub(crate) const PF_R: u32 = 4;

/// 可执行段节标志。
pub(crate) const SHF_EXECINSTR: u64 = 0x4;
/// 未定义符号节索引。
pub(crate) const SHN_UNDEF: u16 = 0;
/// 绝对符号节索引。
pub(crate) const SHN_ABS: u16 = 0xfff1;
/// 公共符号节索引。
pub(crate) const SHN_COMMON: u16 = 0xfff2;
/// 弱绑定。
pub(crate) const STB_WEAK: u8 = 2;
/// GNU IFUNC 符号类型。
pub(crate) const STT_GNU_IFUNC: u8 = 10;

/// 动态段标签：空条目。
pub(crate) const DT_NULL: i64 = 0;
/// 动态段标签：依赖库。
pub(crate) const DT_NEEDED: i64 = 1;
/// 动态段标签：PLT 重定位表大小。
pub(crate) const DT_PLTRELSZ: i64 = 2;
/// 动态段标签：PLT GOT 地址。
pub(crate) const DT_PLTGOT: i64 = 3;
/// 动态段标签：SysV hash 表。
pub(crate) const DT_HASH: i64 = 4;
/// 动态段标签：字符串表。
pub(crate) const DT_STRTAB: i64 = 5;
/// 动态段标签：符号表。
pub(crate) const DT_SYMTAB: i64 = 6;
/// 动态段标签：RELA 表。
pub(crate) const DT_RELA: i64 = 7;
/// 动态段标签：RELA 表大小。
pub(crate) const DT_RELASZ: i64 = 8;
/// 动态段标签：RELA 条目大小。
pub(crate) const DT_RELAENT: i64 = 9;
/// 动态段标签：字符串表大小。
pub(crate) const DT_STRSZ: i64 = 10;
/// 动态段标签：符号表条目大小。
pub(crate) const DT_SYMENT: i64 = 11;
/// 动态段标签：SONAME。
pub(crate) const DT_SONAME: i64 = 14;
/// 动态段标签：REL 表。
pub(crate) const DT_REL: i64 = 17;
/// 动态段标签：REL 表大小。
pub(crate) const DT_RELSZ: i64 = 18;
/// 动态段标签：REL 条目大小。
pub(crate) const DT_RELENT: i64 = 19;
/// 动态段标签：PLT 重定位格式。
pub(crate) const DT_PLTREL: i64 = 20;
/// 动态段标签：PLT 重定位表。
pub(crate) const DT_JMPREL: i64 = 23;
/// 动态段标签：标志位。
pub(crate) const DT_FLAGS: i64 = 30;
/// 动态段标签：RELR 表大小。
pub(crate) const DT_RELRSZ: i64 = 35;
/// 动态段标签：RELR 表。
pub(crate) const DT_RELR: i64 = 36;
/// 动态段标签：RELR 条目大小。
pub(crate) const DT_RELRENT: i64 = 37;
/// 动态段标签：GNU hash 表。
pub(crate) const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// 动态段标签：版本符号表。
pub(crate) const DT_VERSYM: i64 = 0x6fff_fff0;
/// 动态段标签：标志位（扩展）。
pub(crate) const DT_FLAGS_1: i64 = 0x6fff_fffb;
/// 动态段标签：版本定义表。
pub(crate) const DT_VERDEF: i64 = 0x6fff_fffc;
/// 动态段标签：版本定义数量。
pub(crate) const DT_VERDEFNUM: i64 = 0x6fff_fffd;
/// 动态段标签：版本需求表。
pub(crate) const DT_VERNEED: i64 = 0x6fff_fffe;
/// 动态段标签：版本需求数量。
pub(crate) const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

/// 动态条目最大解析数量，防止损坏文件导致超大分配。
const MAX_DYNAMIC_ENTRIES: usize = 4096;

/// ELF64 程序头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProgramHeader {
    /// 段类型。
    pub(crate) p_type: u32,
    /// 段权限位。
    pub(crate) p_flags: u32,
    /// 文件偏移。
    pub(crate) p_offset: u64,
    /// 虚拟地址。
    pub(crate) p_vaddr: u64,
    /// 物理地址。
    pub(crate) p_paddr: u64,
    /// 文件内大小。
    pub(crate) p_filesz: u64,
    /// 内存内大小。
    pub(crate) p_memsz: u64,
    /// 对齐。
    pub(crate) p_align: u64,
}

/// ELF64 节头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SectionHeader {
    /// 节名在 `.shstrtab` 内的偏移。
    pub(crate) sh_name: u32,
    /// 节类型。
    pub(crate) sh_type: u32,
    /// 节标志。
    pub(crate) sh_flags: u64,
    /// 虚拟地址。
    pub(crate) sh_addr: u64,
    /// 文件偏移。
    pub(crate) sh_offset: u64,
    /// 节大小。
    pub(crate) sh_size: u64,
    /// 关联节索引。
    pub(crate) sh_link: u32,
    /// 附加信息。
    pub(crate) sh_info: u32,
    /// 对齐。
    pub(crate) sh_addralign: u64,
    /// 条目大小。
    pub(crate) sh_entsize: u64,
}

/// 动态条目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DynamicEntry {
    /// 标签。
    pub(crate) tag: i64,
    /// 值或指针。
    pub(crate) val: u64,
}

/// 已解析到 ELF 映像内的动态表区间。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DynamicTable {
    /// 链接时虚拟地址。
    pub(crate) vaddr: usize,
    /// 文件偏移。
    pub(crate) file_offset: usize,
    /// 字节长度。
    pub(crate) size: usize,
}

/// 动态段解析结果。
#[derive(Clone, Debug, Default)]
pub(crate) struct DynamicInfo {
    /// 原始动态条目。
    pub(crate) entries: Vec<DynamicEntry>,
    /// `DT_NEEDED` 依赖名。
    pub(crate) needed: Vec<Vec<u8>>,
    /// `DT_SONAME`。
    pub(crate) soname: Option<Vec<u8>>,
    /// `DT_PLTREL` 值。
    pub(crate) pltrel: Option<u64>,
    /// `DT_PLTRELSZ`。
    pub(crate) pltrelsz: usize,
    /// `DT_JMPREL` 表。
    pub(crate) jmprel: Option<DynamicTable>,
    /// `DT_RELA` 表。
    pub(crate) rela: Option<DynamicTable>,
    /// `DT_REL` 表。
    pub(crate) rel: Option<DynamicTable>,
    /// `DT_RELR` 表。
    pub(crate) relr: Option<DynamicTable>,
    /// `DT_PLTGOT` 链接时虚拟地址。
    pub(crate) pltgot: Option<usize>,
    /// `DT_SYMTAB` 文件偏移。
    pub(crate) symtab: Option<usize>,
    /// `DT_STRTAB` 表。
    pub(crate) strtab: Option<DynamicTable>,
    /// `DT_GNU_HASH` 文件偏移。
    pub(crate) gnu_hash: Option<usize>,
    /// `DT_HASH` 文件偏移。
    pub(crate) hash: Option<usize>,
    /// `DT_VERSYM` 文件偏移。
    pub(crate) versym: Option<usize>,
    /// `DT_VERDEF` 文件偏移。
    pub(crate) verdef: Option<usize>,
    /// `DT_VERDEFNUM`。
    pub(crate) verdefnum: u64,
    /// `DT_VERNEED` 文件偏移。
    pub(crate) verneed: Option<usize>,
    /// `DT_VERNEEDNUM`。
    pub(crate) verneednum: u64,
    /// `DT_FLAGS`。
    pub(crate) flags: u64,
    /// `DT_FLAGS_1`。
    pub(crate) flags_1: u64,
    /// `DT_SYMENT`。
    pub(crate) syment: usize,
    /// `DT_RELAENT`。
    pub(crate) relaent: usize,
    /// `DT_RELENT`。
    pub(crate) relent: usize,
    /// `DT_RELRENT`。
    pub(crate) relrent: usize,
}

impl DynamicInfo {
    /// 是否带立即绑定（`DF_BIND_NOW` / `DF_1_NOW`）标志。
    #[poly]
    pub(crate) fn bind_now(&self) -> bool {
        (self.flags & 0x8) != 0 || (self.flags_1 & 0x1) != 0
    }
}

/// 动态符号表视图。
#[derive(Clone, Copy, Debug)]
struct SymbolTableView {
    file_offset: usize,
    count: usize,
    entry_size: usize,
    strtab_offset: usize,
    strtab_size: usize,
    versym_offset: Option<usize>,
}

/// 解析后的 ELF 映像。
#[derive(Clone, Debug)]
pub(crate) struct ElfImage {
    /// 原始文件字节。
    pub(crate) raw: Vec<u8>,
    /// `e_type`。
    pub(crate) e_type: u16,
    /// `e_machine`。
    pub(crate) machine: u16,
    /// 入口虚拟地址。
    pub(crate) entry: u64,
    /// 程序头。
    pub(crate) phdrs: Vec<ProgramHeader>,
    /// 节头（可能为空）。
    pub(crate) shdrs: Vec<SectionHeader>,
    /// `.shstrtab` 文件区间。
    pub(crate) shstrtab: Option<Range<usize>>,
    /// 动态段信息。
    pub(crate) dynamic: Option<DynamicInfo>,
    symbols: Option<SymbolTableView>,
}

/// 动态段指针语义。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DptrMode {
    /// 先按链接时虚拟地址判断，再按加载基址绝对地址判断。
    Auto,
    /// `d_ptr` 为相对映像链接时虚拟地址。
    Relative,
    /// `d_ptr` 为运行期绝对地址（需减去加载基址）。
    Absolute,
}

/// 重定位条目来源。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelocSource {
    /// `DT_JMPREL`。
    Jmprel,
    /// `DT_RELA`。
    Rela,
    /// `DT_REL`。
    Rel,
    /// `DT_RELR`。
    Relr,
}

/// 归一化重定位类型分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelocKind {
    /// 空重定位。
    None,
    /// 相对基址重定位。
    Relative,
    /// GOT/JUMP_SLOT。
    JumpSlot,
    /// GOT/GLOB_DAT。
    GlobDat,
    /// 64 位绝对地址。
    Absolute,
    /// COPY 重定位。
    Copy,
    /// TLS 重定位。
    Tls,
    /// IFUNC 重定位。
    IRelative,
    /// 其它机器相关类型。
    Other(u32),
}

impl RelocKind {
    /// 是否为需要校验的 GOT 槽类型。
    #[poly]
    pub(crate) fn is_got_slot(self) -> bool {
        matches!(self, Self::JumpSlot | Self::GlobDat)
    }
}

/// 单条重定位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Relocation {
    /// 重定位目标链接时虚拟地址。
    pub(crate) offset: u64,
    /// 原始机器相关类型。
    pub(crate) raw_type: u32,
    /// 归一化分类。
    pub(crate) kind: RelocKind,
    /// 符号表索引。
    pub(crate) sym_index: u32,
    /// RELA 加数（REL / RELR 为 `None`）。
    pub(crate) addend: Option<i64>,
    /// 来源表。
    pub(crate) source: RelocSource,
}

/// 动态符号条目基础信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ElfSymbol {
    /// 名称在字符串表内的偏移。
    pub(crate) name_offset: u32,
    /// 符号值（链接时虚拟地址或绝对值）。
    pub(crate) value: u64,
    /// 符号大小。
    pub(crate) size: u64,
    /// `st_info`。
    pub(crate) info: u8,
    /// `st_other`。
    pub(crate) other: u8,
    /// `st_shndx`。
    pub(crate) shndx: u16,
    /// `DT_VERSYM` 条目（低 15 位为版本索引，最高位为隐藏位）。
    pub(crate) version: Option<u16>,
    /// 符号表索引。
    pub(crate) index: usize,
}

impl ElfSymbol {
    /// 绑定类型（`st_info >> 4`）。
    #[poly]
    pub(crate) fn binding(self) -> u8 {
        self.info >> 4
    }

    /// 符号类型（`st_info & 0xf`）。
    #[poly]
    pub(crate) fn sym_type(self) -> u8 {
        self.info & 0x0f
    }

    /// 是否为弱符号。
    #[poly]
    pub(crate) fn is_weak(self) -> bool {
        self.binding() == STB_WEAK
    }

    /// 是否为未定义符号（`SHN_UNDEF`）。
    #[poly]
    pub(crate) fn is_undefined(self) -> bool {
        self.shndx == SHN_UNDEF
    }

    /// 是否为已定义符号（排除未定义与公共符号）。
    #[poly]
    pub(crate) fn is_defined(self) -> bool {
        self.shndx != SHN_UNDEF && self.shndx != SHN_COMMON
    }

    /// 是否为 GNU IFUNC 符号。
    #[poly]
    pub(crate) fn is_ifunc(self) -> bool {
        self.sym_type() == STT_GNU_IFUNC
    }

    /// 是否带符号版本（版本索引大于 1 或隐藏位）。
    #[poly]
    pub(crate) fn is_versioned(self) -> bool {
        match self.version {
            Some(version) => (version & 0x7fff) > 1 || (version & 0x8000) != 0,
            None => false,
        }
    }
}

/// 符号名与给定地址在指定模块内的匹配结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SymbolMatch {
    /// 存在同名已定义符号，其运行期地址与槽值一致。
    Match,
    /// 存在同名强符号但地址不一致。
    Mismatch,
    /// 符号缺失、弱符号、IFUNC 或绝对/公共符号等无法可靠判断。
    Unreliable,
}

#[poly]
fn read_bytes(raw: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    raw.get(offset..end)
}

#[poly]
fn read_u8(raw: &[u8], offset: usize) -> Option<u8> {
    raw.get(offset).copied()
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
fn cstr_bytes(raw: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    let slice = read_bytes(raw, offset, size)?;
    let end = slice
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(slice.len());
    Some(&slice[..end])
}

#[poly]
fn parse_program_headers(
    raw: &[u8],
    phoff: u64,
    phentsize: u16,
    phnum: u16,
) -> Option<Vec<ProgramHeader>> {
    if phnum == 0 || phnum == 0xffff || phentsize < 56 {
        return None;
    }
    let start = usize::try_from(phoff).ok()?;
    let entry_size = usize::from(phentsize);
    let count = usize::from(phnum);
    let total = count.checked_mul(entry_size)?;
    let end = start.checked_add(total)?;
    if end > raw.len() {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        out.push(ProgramHeader {
            p_type: read_u32(raw, base)?,
            p_flags: read_u32(raw, base.checked_add(4)?)?,
            p_offset: read_u64(raw, base.checked_add(8)?)?,
            p_vaddr: read_u64(raw, base.checked_add(16)?)?,
            p_paddr: read_u64(raw, base.checked_add(24)?)?,
            p_filesz: read_u64(raw, base.checked_add(32)?)?,
            p_memsz: read_u64(raw, base.checked_add(40)?)?,
            p_align: read_u64(raw, base.checked_add(48)?)?,
        });
    }
    Some(out)
}

#[poly]
fn parse_section_header(raw: &[u8], base: usize) -> Option<SectionHeader> {
    Some(SectionHeader {
        sh_name: read_u32(raw, base)?,
        sh_type: read_u32(raw, base.checked_add(4)?)?,
        sh_flags: read_u64(raw, base.checked_add(8)?)?,
        sh_addr: read_u64(raw, base.checked_add(16)?)?,
        sh_offset: read_u64(raw, base.checked_add(24)?)?,
        sh_size: read_u64(raw, base.checked_add(32)?)?,
        sh_link: read_u32(raw, base.checked_add(40)?)?,
        sh_info: read_u32(raw, base.checked_add(44)?)?,
        sh_addralign: read_u64(raw, base.checked_add(48)?)?,
        sh_entsize: read_u64(raw, base.checked_add(56)?)?,
    })
}

#[poly]
fn parse_section_headers(
    raw: &[u8],
    shoff: u64,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
) -> Option<(Vec<SectionHeader>, Option<Range<usize>>)> {
    if shoff == 0 || shnum == 0 || shnum == 0xffff || shentsize < 64 {
        return None;
    }
    let start = usize::try_from(shoff).ok()?;
    let entry_size = usize::from(shentsize);
    let count = usize::from(shnum);
    let total = count.checked_mul(entry_size)?;
    let end = start.checked_add(total)?;
    if end > raw.len() {
        return None;
    }
    let mut shdrs = Vec::with_capacity(count);
    for index in 0..count {
        let base = start.checked_add(index.checked_mul(entry_size)?)?;
        shdrs.push(parse_section_header(raw, base)?);
    }
    let shstrtab = if usize::from(shstrndx) < shdrs.len() {
        let sh = &shdrs[usize::from(shstrndx)];
        let offset = usize::try_from(sh.sh_offset).ok()?;
        let size = usize::try_from(sh.sh_size).ok()?;
        let range_end = offset.checked_add(size)?;
        if range_end <= raw.len() && size > 0 {
            Some(offset..range_end)
        } else {
            None
        }
    } else {
        None
    };
    Some((shdrs, shstrtab))
}

/// 解析 ELF 文件字节。
///
/// 仅接受 ELF64 小端且机器类型为 x86_64 / aarch64 / riscv64 / loongarch64 的映像；
/// ELF32、大端、截断或越界输入返回 `None`。
#[poly]
pub(crate) fn parse_elf(image: &[u8]) -> Option<ElfImage> {
    if image.len() < 64 || image.get(0..4) != Some(&ELF_MAGIC[..]) {
        return None;
    }
    if read_u8(image, EI_CLASS)? != ELFCLASS64 || read_u8(image, EI_DATA)? != ELFDATA2LSB {
        return None;
    }
    let e_type = read_u16(image, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return None;
    }
    let machine = read_u16(image, 18)?;
    if !matches!(machine, EM_X86_64 | EM_AARCH64 | EM_RISCV | EM_LOONGARCH) {
        return None;
    }
    let entry = read_u64(image, 24)?;
    let phoff = read_u64(image, 32)?;
    let shoff = read_u64(image, 40)?;
    let phentsize = read_u16(image, 54)?;
    let phnum = read_u16(image, 56)?;
    let shentsize = read_u16(image, 58)?;
    let shnum = read_u16(image, 60)?;
    let shstrndx = read_u16(image, 62)?;

    let phdrs = parse_program_headers(image, phoff, phentsize, phnum)?;
    let (shdrs, shstrtab) =
        parse_section_headers(image, shoff, shentsize, shnum, shstrndx).unwrap_or_default();

    let mut parsed = ElfImage {
        raw: image.to_vec(),
        e_type,
        machine,
        entry,
        phdrs,
        shdrs,
        shstrtab,
        dynamic: None,
        symbols: None,
    };

    parsed.dynamic = parse_dynamic(&parsed);
    let symbols = build_symbol_view(&parsed);
    parsed.symbols = symbols;
    Some(parsed)
}

#[poly]
fn vaddr_in_load(image: &ElfImage, vaddr: usize) -> bool {
    let Ok(vaddr_u64) = u64::try_from(vaddr) else {
        return false;
    };
    image.phdrs.iter().any(|ph| {
        if ph.p_type != PT_LOAD {
            return false;
        }
        let Some(end) = ph.p_vaddr.checked_add(ph.p_memsz) else {
            return false;
        };
        vaddr_u64 >= ph.p_vaddr && vaddr_u64 < end
    })
}

/// 把链接时虚拟地址转换为 ELF 文件内偏移。
#[poly]
pub(crate) fn vaddr_to_file_offset(image: &ElfImage, vaddr: usize) -> Option<usize> {
    let vaddr_u64 = u64::try_from(vaddr).ok()?;
    for ph in &image.phdrs {
        if ph.p_type != PT_LOAD {
            continue;
        }
        if ph.p_filesz == 0 {
            continue;
        }
        let segment_end = ph.p_vaddr.checked_add(ph.p_filesz)?;
        if vaddr_u64 < ph.p_vaddr || vaddr_u64 >= segment_end {
            continue;
        }
        let delta = vaddr_u64 - ph.p_vaddr;
        let file_offset = ph.p_offset.checked_add(delta)?;
        let file_offset = usize::try_from(file_offset).ok()?;
        if file_offset < image.raw.len() {
            return Some(file_offset);
        }
    }
    None
}

/// 把动态段中的指针值归一化为链接时虚拟地址。
///
/// `load_bias` 为运行期模块加载基址（解析磁盘文件时为 0）。`DptrMode::Auto`
/// 先尝试把值当作链接时虚拟地址；失败后再尝试当作运行期绝对地址减去基址。
/// 两种解释都不落在 `PT_LOAD` 内时返回 `None`。
#[poly]
pub(crate) fn dptr_to_vaddr(
    image: &ElfImage,
    value: u64,
    load_bias: usize,
    mode: DptrMode,
) -> Option<usize> {
    if value == 0 {
        return None;
    }
    let raw_value = usize::try_from(value).ok()?;
    match mode {
        DptrMode::Relative => {
            if vaddr_in_load(image, raw_value) {
                Some(raw_value)
            } else {
                None
            }
        }
        DptrMode::Absolute => {
            let relative = raw_value.checked_sub(load_bias)?;
            if vaddr_in_load(image, relative) {
                Some(relative)
            } else {
                None
            }
        }
        DptrMode::Auto => {
            if vaddr_in_load(image, raw_value) {
                Some(raw_value)
            } else {
                let relative = raw_value.checked_sub(load_bias)?;
                if load_bias != 0 && relative != raw_value && vaddr_in_load(image, relative) {
                    Some(relative)
                } else {
                    None
                }
            }
        }
    }
}

/// 把动态段指针值转换为链接时虚拟地址后再换算成文件偏移。
#[poly]
pub(crate) fn dptr_to_file_offset(
    image: &ElfImage,
    value: u64,
    load_bias: usize,
    mode: DptrMode,
) -> Option<usize> {
    let vaddr = dptr_to_vaddr(image, value, load_bias, mode)?;
    vaddr_to_file_offset(image, vaddr)
}

#[poly]
fn make_table(image: &ElfImage, value: u64, size: u64) -> Option<DynamicTable> {
    if value == 0 || size == 0 {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    let vaddr = dptr_to_vaddr(image, value, 0, DptrMode::Auto)?;
    let file_offset = vaddr_to_file_offset(image, vaddr)?;
    let end = file_offset.checked_add(size)?;
    if end > image.raw.len() {
        return None;
    }
    Some(DynamicTable {
        vaddr,
        file_offset,
        size,
    })
}

#[poly]
fn parse_dynamic(image: &ElfImage) -> Option<DynamicInfo> {
    let dynamic_phdr = image.phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
    let start = usize::try_from(dynamic_phdr.p_offset).ok()?;
    let size = usize::try_from(dynamic_phdr.p_filesz).ok()?;
    let end = start.checked_add(size)?;
    if end > image.raw.len() {
        return None;
    }
    let entry_count = (size / 16).min(MAX_DYNAMIC_ENTRIES);
    let mut info = DynamicInfo::default();
    for index in 0..entry_count {
        let base = start.checked_add(index.checked_mul(16)?)?;
        let tag = read_u64(&image.raw, base)? as i64;
        let val = read_u64(&image.raw, base.checked_add(8)?)?;
        if tag == DT_NULL {
            break;
        }
        info.entries.push(DynamicEntry { tag, val });
    }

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
    let mut verdef_val = 0u64;
    let mut verneed_val = 0u64;
    let mut needed_offsets = Vec::new();
    let mut soname_offset = None;

    for entry in &info.entries {
        match entry.tag {
            DT_NEEDED => needed_offsets.push(entry.val),
            DT_SONAME => soname_offset = Some(entry.val),
            DT_STRTAB => strtab_val = entry.val,
            DT_STRSZ => strsz = entry.val,
            DT_SYMTAB => symtab_val = entry.val,
            DT_SYMENT => syment = usize::try_from(entry.val).unwrap_or(0),
            DT_HASH => hash_val = entry.val,
            DT_GNU_HASH => gnu_hash_val = entry.val,
            DT_JMPREL => jmprel_val = entry.val,
            DT_PLTRELSZ => pltrelsz = entry.val,
            DT_PLTREL => info.pltrel = Some(entry.val),
            DT_RELA => rela_val = entry.val,
            DT_RELASZ => relasz = entry.val,
            DT_RELAENT => relaent = usize::try_from(entry.val).unwrap_or(0),
            DT_REL => rel_val = entry.val,
            DT_RELSZ => relsz = entry.val,
            DT_RELENT => relent = usize::try_from(entry.val).unwrap_or(0),
            DT_RELR => relr_val = entry.val,
            DT_RELRSZ => relrsz = entry.val,
            DT_RELRENT => relrent = usize::try_from(entry.val).unwrap_or(0),
            DT_PLTGOT => pltgot_val = entry.val,
            DT_VERSYM => versym_val = entry.val,
            DT_VERDEF => verdef_val = entry.val,
            DT_VERDEFNUM => info.verdefnum = entry.val,
            DT_VERNEED => verneed_val = entry.val,
            DT_VERNEEDNUM => info.verneednum = entry.val,
            DT_FLAGS => info.flags = entry.val,
            DT_FLAGS_1 => info.flags_1 = entry.val,
            _ => {}
        }
    }

    info.syment = if syment >= 24 { syment } else { 24 };
    info.relaent = if relaent >= 24 { relaent } else { 24 };
    info.relent = if relent >= 16 { relent } else { 16 };
    info.relrent = if relrent >= 8 { relrent } else { 8 };

    if let Some(mut table) = make_table(image, strtab_val, if strsz == 0 { 1 } else { strsz }) {
        if strsz == 0 {
            table.size = image.raw.len().saturating_sub(table.file_offset);
        }
        info.strtab = Some(table);
    }
    if symtab_val != 0 {
        info.symtab = dptr_to_file_offset(image, symtab_val, 0, DptrMode::Auto);
    }
    info.hash = if hash_val != 0 {
        dptr_to_file_offset(image, hash_val, 0, DptrMode::Auto)
    } else {
        None
    };
    info.gnu_hash = if gnu_hash_val != 0 {
        dptr_to_file_offset(image, gnu_hash_val, 0, DptrMode::Auto)
    } else {
        None
    };
    info.versym = if versym_val != 0 {
        dptr_to_file_offset(image, versym_val, 0, DptrMode::Auto)
    } else {
        None
    };
    info.verdef = if verdef_val != 0 {
        dptr_to_file_offset(image, verdef_val, 0, DptrMode::Auto)
    } else {
        None
    };
    info.verneed = if verneed_val != 0 {
        dptr_to_file_offset(image, verneed_val, 0, DptrMode::Auto)
    } else {
        None
    };
    info.jmprel = make_table(image, jmprel_val, pltrelsz);
    info.rela = make_table(image, rela_val, relasz);
    info.rel = make_table(image, rel_val, relsz);
    info.relr = make_table(image, relr_val, relrsz);
    info.pltrelsz = usize::try_from(pltrelsz).unwrap_or(0);
    info.pltgot = if pltgot_val != 0 {
        dptr_to_vaddr(image, pltgot_val, 0, DptrMode::Auto)
    } else {
        None
    };

    if let Some(strtab) = &info.strtab {
        let read_name = |offset: u64| -> Option<Vec<u8>> {
            let offset = usize::try_from(offset).ok()?;
            if offset >= strtab.size {
                return None;
            }
            let start = strtab.file_offset.checked_add(offset)?;
            let remaining = strtab.size - offset;
            cstr_bytes(&image.raw, start, remaining).map(|bytes| bytes.to_vec())
        };
        for offset in needed_offsets {
            if let Some(name) = read_name(offset) {
                info.needed.push(name);
            }
        }
        if let Some(offset) = soname_offset {
            info.soname = read_name(offset);
        }
    }

    Some(info)
}

#[poly]
fn hash_symbol_count(image: &ElfImage, offset: usize) -> Option<usize> {
    let _nbucket = read_u32(&image.raw, offset)?;
    let nchain = read_u32(&image.raw, offset.checked_add(4)?)?;
    usize::try_from(nchain).ok()
}

#[poly]
fn gnu_hash_symbol_count(image: &ElfImage, offset: usize) -> Option<usize> {
    let raw = &image.raw;
    let _nbuckets = read_u32(raw, offset)?;
    let symoffset = read_u32(raw, offset.checked_add(4)?)?;
    let bloom_size = read_u32(raw, offset.checked_add(8)?)?;
    let _bloom_shift = read_u32(raw, offset.checked_add(12)?)?;
    let buckets_offset = offset
        .checked_add(16)?
        .checked_add(usize::try_from(bloom_size).ok()?.checked_mul(8)?)?;
    let bucket_count = usize::try_from(_nbuckets).ok()?;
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
    loop {
        let chain_index = index.checked_sub(symoffset_usize)?;
        let chain_offset = chain_start.checked_add(chain_index.checked_mul(4)?)?;
        let chain = read_u32(raw, chain_offset)?;
        index = index.checked_add(1)?;
        if (chain & 1) != 0 {
            return Some(index);
        }
    }
}

#[poly]
fn section_name_by_index(image: &ElfImage, index: usize) -> Option<&[u8]> {
    let section = image.shdrs.get(index)?;
    let shstrtab = image.shstrtab.as_ref()?;
    let name_offset = usize::try_from(section.sh_name).ok()?;
    if name_offset >= shstrtab.len() {
        return None;
    }
    let start = shstrtab.start.checked_add(name_offset)?;
    let remaining = shstrtab.end.checked_sub(start)?;
    cstr_bytes(&image.raw, start, remaining)
}

#[poly]
fn find_section(image: &ElfImage, target: &[u8]) -> Option<usize> {
    (0..image.shdrs.len()).find(|&index| section_name_by_index(image, index) == Some(target))
}

#[poly]
fn section_symbol_view(image: &ElfImage, name: &[u8]) -> Option<SymbolTableView> {
    let index = find_section(image, name)?;
    let section = image.shdrs.get(index)?;
    let entry_size = if section.sh_entsize >= 24 {
        usize::try_from(section.sh_entsize).ok()?
    } else {
        24
    };
    let size = usize::try_from(section.sh_size).ok()?;
    let count = size.checked_div(entry_size)?;
    if count == 0 {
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
        if let Some(count) = count {
            let entry_size = info.syment.max(24);
            let table_size = count.checked_mul(entry_size)?;
            if count > 0 && symtab.checked_add(table_size)? <= image.raw.len() && strtab.size > 0 {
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
    let name_offset = read_u32(raw, offset)?;
    let info = read_u8(raw, offset.checked_add(4)?)?;
    let other = read_u8(raw, offset.checked_add(5)?)?;
    let shndx = read_u16(raw, offset.checked_add(6)?)?;
    let value = read_u64(raw, offset.checked_add(8)?)?;
    let size = read_u64(raw, offset.checked_add(16)?)?;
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
fn symbol_name_matches(
    image: &ElfImage,
    view: &SymbolTableView,
    name_offset: u32,
    name: &[u8],
) -> bool {
    let offset = usize::try_from(name_offset).ok();
    let Some(offset) = offset else {
        return false;
    };
    if offset >= view.strtab_size {
        return false;
    }
    let Some(start) = view.strtab_offset.checked_add(offset) else {
        return false;
    };
    let remaining = view.strtab_size - offset;
    let Some(bytes) = cstr_bytes(&image.raw, start, remaining) else {
        return false;
    };
    bytes == name
}

#[poly]
fn load_bias_matches(
    image: &ElfImage,
    name: &[u8],
    runtime_addr: usize,
    load_base: usize,
) -> (bool, bool, bool) {
    // 返回 (matched, strong_mismatch, unreliable)
    let Some(view) = image.symbols.as_ref() else {
        return (false, false, true);
    };
    let mut strong_mismatch = false;
    let mut unreliable = false;
    for index in 0..view.count {
        let Some(symbol) = parse_symbol_at(image, view, index) else {
            continue;
        };
        if symbol.shndx == SHN_UNDEF || symbol.shndx == SHN_COMMON || symbol.shndx == SHN_ABS {
            if symbol_name_matches(image, view, symbol.name_offset, name) {
                unreliable = true;
            }
            continue;
        }
        if !symbol_name_matches(image, view, symbol.name_offset, name) {
            continue;
        }
        let Ok(value) = usize::try_from(symbol.value) else {
            unreliable = true;
            continue;
        };
        if let Some(expected) = load_base.checked_add(value)
            && expected == runtime_addr
        {
            return (true, false, false);
        }
        if symbol.is_weak() || symbol.is_ifunc() {
            unreliable = true;
        } else {
            strong_mismatch = true;
        }
    }
    (false, strong_mismatch, unreliable)
}

/// 解析动态符号表中首个清晰可用的符号值。
///
/// 未定义符号返回 `None`；多个同名强符号且地址不一致时保守返回 `None`。
#[poly]
pub(crate) fn resolve_symbol(image: &ElfImage, name: &[u8]) -> Option<usize> {
    let view = image.symbols.as_ref()?;
    let mut best_value: Option<usize> = None;
    let mut best_score = -1i32;
    let mut ambiguous = false;
    for index in 0..view.count {
        let Some(symbol) = parse_symbol_at(image, view, index) else {
            continue;
        };
        if !symbol.is_defined() || symbol.value == 0 {
            continue;
        }
        if !symbol_name_matches(image, view, symbol.name_offset, name) {
            continue;
        }
        let value = match usize::try_from(symbol.value) {
            Ok(value) => value,
            Err(_) => continue,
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
                    ambiguous = false;
                } else if score == best_score {
                    ambiguous = true;
                }
            }
        }
    }
    if ambiguous { None } else { best_value }
}

/// 解析全部动态符号（包含未定义符号）。
#[poly]
pub(crate) fn symbols(image: &ElfImage) -> Vec<ElfSymbol> {
    let Some(view) = image.symbols.as_ref() else {
        return Vec::new();
    };
    (0..view.count)
        .filter_map(|index| parse_symbol_at(image, view, index))
        .collect()
}

/// 按索引读取动态符号。
#[poly]
pub(crate) fn symbol_at(image: &ElfImage, index: usize) -> Option<ElfSymbol> {
    let view = image.symbols.as_ref()?;
    parse_symbol_at(image, view, index)
}

/// 读取符号名（不包含结尾 NUL）。
#[poly]
pub(crate) fn symbol_name<'a>(image: &'a ElfImage, symbol: &ElfSymbol) -> Option<&'a [u8]> {
    let view = image.symbols.as_ref()?;
    let offset = usize::try_from(symbol.name_offset).ok()?;
    if offset >= view.strtab_size {
        return None;
    }
    let start = view.strtab_offset.checked_add(offset)?;
    let remaining = view.strtab_size - offset;
    cstr_bytes(&image.raw, start, remaining)
}

/// 为已定义符号构建名称索引，供 GOT 探针按名快速查找候选。
#[poly]
pub(crate) fn index_symbols(image: &ElfImage) -> BTreeMap<Vec<u8>, Vec<ElfSymbol>> {
    let mut map: BTreeMap<Vec<u8>, Vec<ElfSymbol>> = BTreeMap::new();
    let Some(view) = image.symbols.as_ref() else {
        return map;
    };
    for index in 0..view.count {
        let Some(symbol) = parse_symbol_at(image, view, index) else {
            continue;
        };
        if !symbol.is_defined() {
            continue;
        }
        let Some(name) = symbol_name(image, &symbol) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        map.entry(name.to_vec()).or_default().push(symbol);
    }
    map
}

/// 比较候选符号在模块内的运行期地址与槽值。
#[poly]
pub(crate) fn match_symbol_candidates(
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
        if let Ok(value) = usize::try_from(symbol.value)
            && let Some(expected) = load_base.checked_add(value)
            && expected == runtime_addr
        {
            return SymbolMatch::Match;
        }
        if symbol.is_weak() || symbol.is_ifunc() {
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

/// 直接在 ELF 动态符号表中查找名称并比较运行期地址。
#[poly]
pub(crate) fn match_symbol_address(
    image: &ElfImage,
    name: &[u8],
    runtime_addr: usize,
    load_base: usize,
) -> SymbolMatch {
    let (matched, strong_mismatch, unreliable) =
        load_bias_matches(image, name, runtime_addr, load_base);
    if matched {
        SymbolMatch::Match
    } else if unreliable {
        SymbolMatch::Unreliable
    } else if strong_mismatch {
        SymbolMatch::Mismatch
    } else {
        SymbolMatch::Unreliable
    }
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
            8 => RelocKind::Relative,
            16..=18 => RelocKind::Tls,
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
        EM_RISCV => match raw_type {
            0 => RelocKind::None,
            2 => RelocKind::Absolute,
            3 => RelocKind::Relative,
            4 => RelocKind::Copy,
            5 => RelocKind::JumpSlot,
            6..=11 => RelocKind::Tls,
            58 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        EM_LOONGARCH => match raw_type {
            0 => RelocKind::None,
            2 => RelocKind::Absolute,
            3 => RelocKind::Relative,
            4 => RelocKind::Copy,
            5 => RelocKind::JumpSlot,
            6..=11 => RelocKind::Tls,
            12 => RelocKind::IRelative,
            other => RelocKind::Other(other),
        },
        _ => RelocKind::Other(raw_type),
    }
}

#[poly]
fn relocation_slot_size(machine: u16, kind: RelocKind, raw_type: u32) -> usize {
    match kind {
        RelocKind::None => 0,
        RelocKind::Relative
        | RelocKind::JumpSlot
        | RelocKind::GlobDat
        | RelocKind::Absolute
        | RelocKind::Copy
        | RelocKind::Tls
        | RelocKind::IRelative => 8,
        RelocKind::Other(_) => match machine {
            EM_X86_64 => match raw_type {
                12 | 13 => 2,
                14 | 15 => 1,
                2 | 3 | 4 | 9 | 10 | 11 | 41 | 42 => 4,
                _ => 8,
            },
            EM_AARCH64 => match raw_type {
                258..=262 => match raw_type {
                    259 | 262 => 2,
                    _ => 4,
                },
                _ => 8,
            },
            EM_RISCV => 4,
            EM_LOONGARCH if raw_type == 1 => 4,
            EM_LOONGARCH => 8,
            _ => 8,
        },
    }
}

#[poly]
fn parse_reloc_table(
    image: &ElfImage,
    table: &DynamicTable,
    entry_size: usize,
    is_rela: bool,
    source: RelocSource,
    out: &mut Vec<Relocation>,
) {
    if entry_size < if is_rela { 24 } else { 16 } {
        return;
    }
    let mut offset = 0usize;
    while let Some(next) = offset.checked_add(entry_size) {
        if next > table.size {
            break;
        }
        let Some(base) = table.file_offset.checked_add(offset) else {
            break;
        };
        let Some(r_offset) = read_u64(&image.raw, base) else {
            break;
        };
        let Some(base8) = base.checked_add(8) else {
            break;
        };
        let Some(r_info) = read_u64(&image.raw, base8) else {
            break;
        };
        let addend = if is_rela {
            let Some(base16) = base.checked_add(16) else {
                break;
            };
            let Some(value) = read_u64(&image.raw, base16) else {
                break;
            };
            Some(value as i64)
        } else {
            None
        };
        let raw_type = (r_info & 0xffff_ffff) as u32;
        let sym_index = (r_info >> 32) as u32;
        out.push(Relocation {
            offset: r_offset,
            raw_type,
            kind: relocation_kind(image.machine, raw_type),
            sym_index,
            addend,
            source,
        });
        offset = next;
    }
}

#[poly]
fn parse_relr_table(
    image: &ElfImage,
    table: &DynamicTable,
    entry_size: usize,
    out: &mut Vec<Relocation>,
) {
    let stride = if entry_size >= 8 { entry_size } else { 8 };
    let word_size = 8usize;
    let mut offset = 0usize;
    let mut cursor: Option<u64> = None;
    while let Some(next) = offset.checked_add(stride) {
        if next > table.size {
            break;
        }
        let Some(base) = table.file_offset.checked_add(offset) else {
            break;
        };
        let Some(entry) = read_u64(&image.raw, base) else {
            break;
        };
        if (entry & 1) == 0 {
            out.push(Relocation {
                offset: entry,
                raw_type: 0,
                kind: RelocKind::Relative,
                sym_index: 0,
                addend: None,
                source: RelocSource::Relr,
            });
            cursor = entry.checked_add(word_size as u64);
        } else {
            let Some(start) = cursor else {
                break;
            };
            let bits = entry >> 1;
            let mut bit = 0u32;
            while bit < 63 {
                if (bits & (1u64 << bit)) != 0 {
                    let Some(delta) = (bit as u64).checked_mul(word_size as u64) else {
                        break;
                    };
                    if let Some(addr) = start.checked_add(delta) {
                        out.push(Relocation {
                            offset: addr,
                            raw_type: 0,
                            kind: RelocKind::Relative,
                            sym_index: 0,
                            addend: None,
                            source: RelocSource::Relr,
                        });
                    }
                }
                bit += 1;
            }
            cursor = start.checked_add(63u64.checked_mul(word_size as u64).unwrap_or(0));
        }
        offset = next;
    }
}

/// 枚举 ELF 中所有可解析的动态重定位（JMPREL、RELA、REL 与 RELR）。
#[poly]
pub(crate) fn relocations(image: &ElfImage) -> Vec<Relocation> {
    let mut out = Vec::new();
    let Some(info) = &image.dynamic else {
        return out;
    };
    if let Some(table) = &info.jmprel {
        if info.pltrel == Some(DT_REL as u64) {
            let entry = info.relent.max(16);
            parse_reloc_table(image, table, entry, false, RelocSource::Jmprel, &mut out);
        } else {
            let entry = info.relaent.max(24);
            parse_reloc_table(image, table, entry, true, RelocSource::Jmprel, &mut out);
        }
    }
    if let Some(table) = &info.rela {
        let entry = info.relaent.max(24);
        parse_reloc_table(image, table, entry, true, RelocSource::Rela, &mut out);
    }
    if let Some(table) = &info.rel {
        let entry = info.relent.max(16);
        parse_reloc_table(image, table, entry, false, RelocSource::Rel, &mut out);
    }
    if let Some(table) = &info.relr {
        let entry = info.relrent.max(8);
        parse_relr_table(image, table, entry, &mut out);
    }
    out
}

/// 只返回 `JUMP_SLOT` / `GLOB_DAT` 类型的 GOT 槽重定位。
#[poly]
pub(crate) fn got_relocations(image: &ElfImage) -> Vec<Relocation> {
    relocations(image)
        .into_iter()
        .filter(|relocation| relocation.kind.is_got_slot())
        .collect()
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

/// 返回重定位目标在 ELF 链接时虚拟地址空间中的覆盖区间（已排序并合并）。
///
/// 用于把被加载器写入的 GOT / 数据槽区间从运行时对比中豁免；调用方加上模块
/// 加载基址即可得到运行期地址区间。
#[poly]
pub(crate) fn relocation_ranges(image: &ElfImage) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    for relocation in relocations(image) {
        let Ok(start) = usize::try_from(relocation.offset) else {
            continue;
        };
        let size = relocation_slot_size(image.machine, relocation.kind, relocation.raw_type);
        if size == 0 {
            continue;
        }
        if let Some(end) = start.checked_add(size) {
            ranges.push(start..end);
        }
    }
    merge_ranges(ranges)
}

/// 返回重定位目标在 ELF 文件内的字节区间（用于磁盘基线豁免）。
#[poly]
pub(crate) fn relocation_file_ranges(image: &ElfImage) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    for relocation in relocations(image) {
        let Ok(start_vaddr) = usize::try_from(relocation.offset) else {
            continue;
        };
        let size = relocation_slot_size(image.machine, relocation.kind, relocation.raw_type);
        if size == 0 {
            continue;
        }
        let Some(start) = vaddr_to_file_offset(image, start_vaddr) else {
            continue;
        };
        let end = start
            .checked_add(size)
            .map(|end| end.min(image.raw.len()))
            .unwrap_or(image.raw.len());
        if start < end {
            ranges.push(start..end);
        }
    }
    merge_ranges(ranges)
}

#[poly]
fn is_plt_section_name(name: &[u8]) -> bool {
    name == b".plt"
        || name == b".plt.got"
        || name == b".plt.sec"
        || name == b".plt.bnd"
        || name == b".iplt"
}

/// 返回 ELF 中所有 PLT 类节的链接时虚拟地址区间。
#[poly]
pub(crate) fn plt_ranges(image: &ElfImage) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    for index in 0..image.shdrs.len() {
        let Some(name) = section_name_by_index(image, index) else {
            continue;
        };
        if !is_plt_section_name(name) {
            continue;
        }
        let section = &image.shdrs[index];
        if section.sh_size == 0 {
            continue;
        }
        let (Ok(start), Ok(size)) = (
            usize::try_from(section.sh_addr),
            usize::try_from(section.sh_size),
        ) else {
            continue;
        };
        if let Some(end) = start.checked_add(size)
            && start < end
        {
            ranges.push(start..end);
        }
    }
    merge_ranges(ranges)
}

/// 返回 PLT 类节的合并链接时虚拟地址范围（`.plt` / `.plt.got` 等）。
#[poly]
pub(crate) fn plt_range(image: &ElfImage) -> Option<Range<usize>> {
    let ranges = plt_ranges(image);
    let first = ranges.first()?;
    let start = first.start;
    let mut end = first.end;
    for range in ranges.iter().skip(1) {
        if range.end > end {
            end = range.end;
        }
    }
    Some(start..end)
}

/// 根据 maps 中的一个映射区间计算模块加载基址。
///
/// `region_offset` 是该映射对应的文件偏移；匹配不到 `PT_LOAD`、或不同段给出
/// 冲突基址时返回 `None`。
#[poly]
pub(crate) fn load_bias_for_region(
    image: &ElfImage,
    region_start: usize,
    region_offset: u64,
) -> Option<usize> {
    let mut result: Option<usize> = None;
    for ph in &image.phdrs {
        if ph.p_type != PT_LOAD {
            continue;
        }
        if region_offset < ph.p_offset {
            continue;
        }
        let delta = region_offset - ph.p_offset;
        let span = ph.p_filesz.max(ph.p_memsz);
        if delta >= span {
            continue;
        }
        let expected = ph.p_vaddr.checked_add(delta)?;
        let expected = usize::try_from(expected).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const FILE_LEN: usize = 0x2000;
    const LOAD0_VADDR: u64 = 0x400000;
    const LOAD1_VADDR: u64 = 0x402000;

    fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
        buffer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
        buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
        buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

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
        put_u64(buffer, base + 24, vaddr);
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
        put_u32(buffer, base + 40, 0);
        put_u32(buffer, base + 44, 0);
        put_u64(buffer, base + 48, 8);
        put_u64(buffer, base + 56, 0);
    }

    fn put_symbol(buffer: &mut [u8], index: usize, name: u32, info: u8, shndx: u16, value: u64) {
        let base = 0x340 + index * 24;
        put_u32(buffer, base, name);
        buffer[base + 4] = info;
        buffer[base + 5] = 0;
        put_u16(buffer, base + 6, shndx);
        put_u64(buffer, base + 8, value);
        put_u64(buffer, base + 16, 0);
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

        // 动态条目。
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

        // 字符串表。
        let strings: &[u8] = b"\0foo\0weakfn\0puts\0libc.so.6\0libtest.so\0";
        buffer[0x300..0x300 + strings.len()].copy_from_slice(strings);

        // 符号表。
        put_symbol(&mut buffer, 1, 1, 0x12, 1, 0x401234);
        put_symbol(&mut buffer, 2, 5, 0x22, 1, 0x401300);
        put_symbol(&mut buffer, 3, 12, 0x12, SHN_UNDEF, 0);

        // GNU hash：nbuckets=1, symoffset=4, bloom_size=1, bloom_shift=0。
        put_u32(&mut buffer, 0x3a0, 1);
        put_u32(&mut buffer, 0x3a4, 4);
        put_u32(&mut buffer, 0x3a8, 1);
        put_u32(&mut buffer, 0x3ac, 0);
        put_u64(&mut buffer, 0x3b0, 0);
        put_u32(&mut buffer, 0x3b8, 0);

        // 版本符号表：索引 1/2 为未版本化，索引 3 为版本 2。
        put_u16(&mut buffer, 0x3c0, 0);
        put_u16(&mut buffer, 0x3c2, 1);
        put_u16(&mut buffer, 0x3c4, 1);
        put_u16(&mut buffer, 0x3c6, 2);

        // .rela.plt。
        put_rela_entry(&mut buffer, 0x400, 0x402000, (1u64 << 32) | 7, 0);
        put_rela_entry(&mut buffer, 0x418, 0x402008, (3u64 << 32) | 6, 0);
        // .rela.dyn。
        put_rela_entry(&mut buffer, 0x430, 0x402010, 8, 0x1234);
        // .relr.dyn：一个地址条目 + 一个位图条目（标记下一个槽）。
        put_u64(&mut buffer, 0x450, 0x402020);
        put_u64(&mut buffer, 0x458, 0b11);

        // .shstrtab。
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
    fn parse_rejects_non_elf64_le_and_truncated() {
        assert!(parse_elf(&[]).is_none());
        let sample = sample_elf();
        for length in 0..64 {
            assert!(parse_elf(&sample[..length]).is_none());
        }
        let mut elf32_be = sample.clone();
        elf32_be[EI_CLASS] = 1;
        elf32_be[EI_DATA] = 2;
        assert!(parse_elf(&elf32_be).is_none());
        let mut bad_machine = sample.clone();
        put_u16(&mut bad_machine, 18, 0x1234);
        assert!(parse_elf(&bad_machine).is_none());
        let garbage = vec![0xaa; 256];
        assert!(parse_elf(&garbage).is_none());
    }

    #[test]
    fn vaddr_translation_and_load_bias() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        assert_eq!(image.machine, EM_X86_64);
        assert_eq!(vaddr_to_file_offset(&image, 0x400000), Some(0));
        assert_eq!(vaddr_to_file_offset(&image, 0x400500), Some(0x500));
        assert_eq!(vaddr_to_file_offset(&image, 0x402010), Some(0x1010));
        assert_eq!(vaddr_to_file_offset(&image, 0x402100), None);
        assert_eq!(vaddr_to_file_offset(&image, 0x400600), None);
        assert_eq!(vaddr_to_file_offset(&image, 0x500000), None);
        assert_eq!(load_bias_for_region(&image, 0x400000, 0), Some(0));
        assert_eq!(load_bias_for_region(&image, 0x402000, 0x1000), Some(0));
        assert_eq!(load_bias_for_region(&image, 0x500000, 0), Some(0x100000));
        assert_eq!(load_bias_for_region(&image, 0x500000, 0x2000), None);
    }

    #[test]
    fn dynamic_tables_and_plain_metadata() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        let dynamic = image.dynamic.as_ref().expect("dynamic present");
        assert_eq!(dynamic.soname.as_deref(), Some(&b"libtest.so"[..]));
        assert_eq!(dynamic.needed, vec![b"libc.so.6".to_vec()]);
        assert_eq!(dynamic.pltrel, Some(7));
        assert_eq!(dynamic.pltgot, Some(0x402080));
        assert!(dynamic.bind_now());
        assert_eq!(dynamic.jmprel.expect("jmprel").size, 0x30);
        assert_eq!(dynamic.rela.expect("rela").size, 0x18);
        assert_eq!(dynamic.relr.expect("relr").size, 0x10);
        assert_eq!(dynamic.strtab.expect("strtab").size, 37);
        assert!(dynamic.gnu_hash.is_some());
        assert!(dynamic.versym.is_some());
    }

    #[test]
    fn dptr_auto_handles_relative_and_absolute() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        let relative = dptr_to_vaddr(&image, 0x400300, 0, DptrMode::Auto);
        assert_eq!(relative, Some(0x400300));
        let bias = 0x7f00_0000_0000usize;
        let absolute_value = (bias + 0x400300) as u64;
        assert_eq!(
            dptr_to_vaddr(&image, absolute_value, bias, DptrMode::Auto),
            Some(0x400300)
        );
        assert_eq!(
            dptr_to_vaddr(&image, absolute_value, bias, DptrMode::Absolute),
            Some(0x400300)
        );
        assert_eq!(
            dptr_to_vaddr(&image, absolute_value, bias, DptrMode::Relative),
            None
        );
        assert_eq!(dptr_to_vaddr(&image, 0, bias, DptrMode::Auto), None);
        assert_eq!(dptr_to_vaddr(&image, 0x1234, bias, DptrMode::Auto), None);
        assert_eq!(
            dptr_to_file_offset(&image, 0x400300, 0, DptrMode::Auto),
            Some(0x300)
        );
    }

    #[test]
    fn relics_and_relr_ranges() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        let all = relocations(&image);
        assert_eq!(all.len(), 5);
        assert!(all.iter().any(|rel| rel.kind == RelocKind::JumpSlot));
        assert!(all.iter().any(|rel| rel.kind == RelocKind::GlobDat));
        assert!(all.iter().any(|rel| rel.kind == RelocKind::Relative));
        let got = got_relocations(&image);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|rel| rel.kind.is_got_slot()));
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
            relocation_ranges(&image),
            vec![0x402000..0x402018, 0x402020..0x402030]
        );
        assert_eq!(
            relocation_file_ranges(&image),
            vec![0x1000..0x1018, 0x1020..0x1030]
        );
    }

    #[test]
    fn plt_range_merges_plt_sections() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        assert_eq!(
            plt_range(&image),
            Some((LOAD0_VADDR as usize + 0x500)..(LOAD0_VADDR as usize + 0x550))
        );
        assert_eq!(plt_ranges(&image).len(), 2);
    }

    #[test]
    fn resolves_symbols_and_weak_version_info() {
        let image = parse_elf(&sample_elf()).expect("sample ELF parses");
        assert_eq!(resolve_symbol(&image, b"foo"), Some(0x401234));
        assert_eq!(resolve_symbol(&image, b"weakfn"), Some(0x401300));
        assert_eq!(resolve_symbol(&image, b"puts"), None);
        assert_eq!(resolve_symbol(&image, b"missing"), None);

        let foo = symbol_at(&image, 1).expect("foo symbol");
        assert!(symbol_name(&image, &foo) == Some(&b"foo"[..]));
        assert!(!foo.is_weak());
        assert!(!foo.is_versioned());
        let weak = symbol_at(&image, 2).expect("weak symbol");
        assert!(weak.is_weak());
        assert!(weak.is_defined());
        let undefined = symbol_at(&image, 3).expect("undefined symbol");
        assert!(undefined.is_undefined());
        assert!(undefined.is_versioned());
        assert_eq!(symbol_at(&image, 99), None);

        assert_eq!(
            match_symbol_address(&image, b"foo", 0x401234, 0),
            SymbolMatch::Match
        );
        assert_eq!(
            match_symbol_candidates(&[foo], 0x401235, 0),
            SymbolMatch::Mismatch
        );
        assert_eq!(
            match_symbol_candidates(&[weak], 0x401301, 0),
            SymbolMatch::Unreliable
        );
        assert_eq!(
            match_symbol_address(&image, b"puts", 0x400000, 0),
            SymbolMatch::Unreliable
        );
        let index = index_symbols(&image);
        assert!(index.contains_key(&b"foo"[..]));
        assert!(!index.contains_key(&b"puts"[..]));
    }
}
