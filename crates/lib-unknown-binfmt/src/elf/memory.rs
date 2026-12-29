// SPDX-License-Identifier: MPL-2.0

//! 运行时内存镜像的零分配 ELF 动态符号解析。
//!
//! 调用方通过 [`ReadAt`] 提供“地址即偏移”的读取器（由 `lib-unknown-sys` 的
//! 裸指针/安全内存适配层实现），本模块只做有界解析与哈希查找。

use lib_unknown_polymorphism::poly;

use super::*;
use crate::reader::ReadAt;

const MAX_HASH_CHAIN_STEPS: usize = 1 << 20;
const MAX_HASH_BUCKETS: usize = 1 << 20;
const MAX_BLOOM_WORDS: usize = 1 << 20;

/// 从内存镜像动态段解析出的最小符号解析视图。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryImage {
    /// 是否 ELF64（否则 ELF32）。
    pub is_64: bool,
    /// 加载基址（用于把相对值/符号值归一化为运行时绝对地址）。
    pub bias: u64,
    /// 字符串表绝对地址。
    pub strtab: u64,
    /// 符号表绝对地址。
    pub symtab: u64,
    /// 符号表条目大小。
    pub syment: usize,
    /// GNU hash 表绝对地址（0 表示无）。
    pub gnu: u64,
    /// SysV hash 表绝对地址（0 表示无）。
    pub sysv: u64,
    /// 版本符号表绝对地址（0 表示无）。
    pub versym: u64,
    /// 字符串表长度（0 表示未知）。
    pub strsz: usize,
}

/// 内存符号查找结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySymbol {
    /// 符号解析出的地址；IFUNC 时为 resolver 地址。
    pub address: u64,
    /// 是否默认符号版本。
    pub is_default_version: bool,
    /// 是否为 GNU IFUNC（调用方负责执行 resolver 获取最终实现）。
    pub is_ifunc: bool,
}

#[poly]
fn word_size(is_64: bool) -> usize {
    if is_64 { 8 } else { 4 }
}

#[poly]
fn read_u32_at<R: ReadAt + ?Sized>(mem: &R, addr: u64) -> Option<u32> {
    if let Some(bytes) = mem.slice_at(addr, 4) {
        return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let mut buf = [0u8; 4];
    if mem.read(addr, &mut buf)? == 4 {
        Some(u32::from_le_bytes(buf))
    } else {
        None
    }
}

#[poly]
fn read_u16_at<R: ReadAt + ?Sized>(mem: &R, addr: u64) -> Option<u16> {
    if let Some(bytes) = mem.slice_at(addr, 2) {
        return Some(u16::from_le_bytes([bytes[0], bytes[1]]));
    }
    let mut buf = [0u8; 2];
    if mem.read(addr, &mut buf)? == 2 {
        Some(u16::from_le_bytes(buf))
    } else {
        None
    }
}

#[poly]
fn read_u64_at<R: ReadAt + ?Sized>(mem: &R, addr: u64) -> Option<u64> {
    if let Some(bytes) = mem.slice_at(addr, 8) {
        return Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]));
    }
    let mut buf = [0u8; 8];
    if mem.read(addr, &mut buf)? == 8 {
        Some(u64::from_le_bytes(buf))
    } else {
        None
    }
}

#[poly]
fn read_u8_at<R: ReadAt + ?Sized>(mem: &R, addr: u64) -> Option<u8> {
    if let Some(bytes) = mem.slice_at(addr, 1) {
        return Some(bytes[0]);
    }
    let mut buf = [0u8; 1];
    if mem.read(addr, &mut buf)? == 1 {
        Some(buf[0])
    } else {
        None
    }
}

/// 解析内存中 `PT_DYNAMIC` 表并构造符号解析视图。
///
/// `dynamic` 为 `PT_DYNAMIC` 的运行时地址；`bias` 为镜像加载基址；`is_64`
/// 指定 ELF64/ELF32 布局。表截断、标签缺失或字段越界时返回 `None`。
#[must_use]
#[poly]
pub fn parse_dynamic_memory<R: ReadAt + ?Sized>(
    mem: &R,
    dynamic: u64,
    bias: u64,
    is_64: bool,
) -> Option<MemoryImage> {
    let entry_size = if is_64 { 16u64 } else { 8u64 };
    let mut strtab = 0u64;
    let mut symtab = 0u64;
    let mut syment = 0usize;
    let mut gnu = 0u64;
    let mut sysv = 0u64;
    let mut versym = 0u64;
    let mut strsz = 0usize;
    for index in 0..MAX_DYNAMIC_ENTRIES as u64 {
        let entry = dynamic.checked_add(index.checked_mul(entry_size)?)?;
        let tag = if is_64 {
            read_u64_at(mem, entry)? as i64
        } else {
            i64::from(read_u32_at(mem, entry)? as i32)
        };
        let value = if is_64 {
            read_u64_at(mem, entry.checked_add(8)?)?
        } else {
            u64::from(read_u32_at(mem, entry.checked_add(4)?)?)
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_STRTAB => strtab = value,
            DT_SYMTAB => symtab = value,
            DT_SYMENT => syment = usize::try_from(value).unwrap_or(0),
            DT_GNU_HASH => gnu = value,
            DT_HASH => sysv = value,
            DT_VERSYM => versym = value,
            DT_STRSZ => strsz = usize::try_from(value).unwrap_or(0),
            _ => {}
        }
    }
    let strtab = strtab.checked_add(0)?;
    let symtab = symtab.checked_add(0)?;
    if strtab == 0 || symtab == 0 {
        return None;
    }
    let rebase = |value: u64| -> u64 {
        if value != 0 && value < bias {
            bias.wrapping_add(value)
        } else {
            value
        }
    };
    let min_syment = if is_64 { 24 } else { 16 };
    Some(MemoryImage {
        is_64,
        bias,
        strtab: rebase(strtab),
        symtab: rebase(symtab),
        syment: if syment >= min_syment {
            syment
        } else {
            min_syment
        },
        gnu: rebase(gnu),
        sysv: rebase(sysv),
        versym: rebase(versym),
        strsz,
    })
}

/// GNU hash（djb2 变体）。
#[must_use]
#[poly]
pub fn gnu_hash(name: &[u8]) -> u32 {
    let mut hash: u32 = 5381;
    for &byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(byte));
    }
    hash
}

/// SysV `elf_hash`。
#[must_use]
#[poly]
pub fn sysv_hash(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for &byte in name {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

#[poly]
fn symbol_name_matches<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    name_offset: usize,
    want: &[u8],
) -> bool {
    if want.is_empty() || want.len() > MAX_NAME_LEN {
        return false;
    }
    if image.strsz != 0
        && (name_offset >= image.strsz
            || want.len() >= image.strsz - name_offset
            || want.len() >= MAX_NAME_LEN)
    {
        return false;
    }
    let Some(start) = image.strtab.checked_add(name_offset as u64) else {
        return false;
    };
    if let Some(len) = want.len().checked_add(1)
        && let Some(bytes) = mem.slice_at(start, len)
    {
        for (found, &expected) in bytes[..want.len()].iter().zip(want.iter()) {
            if *found != expected {
                return false;
            }
        }
        return bytes[want.len()] == 0;
    }
    for (index, &expected) in want.iter().enumerate() {
        let Some(addr) = start.checked_add(index as u64) else {
            return false;
        };
        if read_u8_at(mem, addr) != Some(expected) {
            return false;
        }
    }
    let Some(end) = start.checked_add(want.len() as u64) else {
        return false;
    };
    read_u8_at(mem, end) == Some(0)
}

#[poly]
fn version_hidden<R: ReadAt + ?Sized>(mem: &R, image: &MemoryImage, index: usize) -> bool {
    if image.versym == 0 {
        return false;
    }
    let Some(addr) = image.versym.checked_add((index as u64).wrapping_mul(2)) else {
        return true;
    };
    match read_u16_at(mem, addr) {
        Some(entry) => entry & VERSYM_HIDDEN != 0,
        None => true,
    }
}

#[poly]
fn symbol_name_offset<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    index: usize,
) -> Option<u32> {
    let entry = image
        .symtab
        .checked_add((index as u64).checked_mul(image.syment as u64)?)?;
    read_u32_at(mem, entry)
}

#[poly]
fn gnu_lookup<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    name: &[u8],
) -> Option<(usize, bool)> {
    let header = image.gnu;
    if header == 0 {
        return None;
    }
    let buckets_count = read_u32_at(mem, header)? as usize;
    let symbols_offset = read_u32_at(mem, header.checked_add(4)?)? as usize;
    let bloom_size = read_u32_at(mem, header.checked_add(8)?)? as usize;
    let bloom_shift = read_u32_at(mem, header.checked_add(12)?)?;
    if buckets_count == 0
        || buckets_count > MAX_HASH_BUCKETS
        || bloom_size == 0
        || bloom_size > MAX_BLOOM_WORDS
        || bloom_shift >= u32::BITS
    {
        return None;
    }
    let word = word_size(image.is_64);
    let bloom = header.checked_add(16)?;
    let buckets = bloom.checked_add((bloom_size.checked_mul(word)?) as u64)?;
    let chains = buckets.checked_add((buckets_count.checked_mul(4)?) as u64)?;
    let hash = gnu_hash(name);
    let bits = usize::BITS as usize;
    let word_index = (hash as usize / bits) % bloom_size;
    let word_addr = bloom.checked_add((word_index.checked_mul(word)?) as u64)?;
    let bloom_word = if image.is_64 {
        read_u64_at(mem, word_addr)?
    } else {
        u64::from(read_u32_at(mem, word_addr)?)
    };
    let high = hash >> bloom_shift;
    let mask = (1u64 << (hash as usize % bits)) | (1u64 << (high as usize % bits));
    if bloom_word & mask != mask {
        return None;
    }
    let bucket_addr =
        buckets.checked_add(((hash as usize % buckets_count).checked_mul(4)?) as u64)?;
    let mut index = read_u32_at(mem, bucket_addr)? as usize;
    if index < symbols_offset {
        return None;
    }
    let mut fallback = None;
    for _ in 0..MAX_HASH_CHAIN_STEPS {
        let chain_index = index.checked_sub(symbols_offset)?;
        let chain_addr = chains.checked_add((chain_index.checked_mul(4)?) as u64)?;
        let chain_hash = read_u32_at(mem, chain_addr)?;
        if chain_hash | 1 == hash | 1
            && let Some(name_offset) = symbol_name_offset(mem, image, index)
            && symbol_name_matches(mem, image, name_offset as usize, name)
        {
            if !version_hidden(mem, image, index) {
                return Some((index, true));
            }
            if fallback.is_none() {
                fallback = Some((index, false));
            }
        }
        if chain_hash & 1 != 0 {
            return fallback;
        }
        index = index.checked_add(1)?;
    }
    fallback
}

#[poly]
fn sysv_lookup<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    name: &[u8],
) -> Option<(usize, bool)> {
    let header = image.sysv;
    if header == 0 {
        return None;
    }
    let buckets_count = read_u32_at(mem, header)? as usize;
    let chains_count = read_u32_at(mem, header.checked_add(4)?)? as usize;
    if buckets_count == 0
        || chains_count == 0
        || buckets_count > MAX_HASH_BUCKETS
        || chains_count > MAX_SYMBOLS
    {
        return None;
    }
    let buckets = header.checked_add(8)?;
    let chains = buckets.checked_add((buckets_count.checked_mul(4)?) as u64)?;
    let hash = sysv_hash(name);
    let bucket_addr =
        buckets.checked_add(((hash as usize % buckets_count).checked_mul(4)?) as u64)?;
    let mut index = read_u32_at(mem, bucket_addr)? as usize;
    let mut fallback = None;
    for _ in 0..MAX_HASH_CHAIN_STEPS {
        if index == 0 || index >= chains_count {
            return fallback;
        }
        if let Some(name_offset) = symbol_name_offset(mem, image, index)
            && symbol_name_matches(mem, image, name_offset as usize, name)
        {
            if !version_hidden(mem, image, index) {
                return Some((index, true));
            }
            if fallback.is_none() {
                fallback = Some((index, false));
            }
        }
        let chain_addr = chains.checked_add((index.checked_mul(4)?) as u64)?;
        index = read_u32_at(mem, chain_addr)? as usize;
    }
    fallback
}

#[poly]
fn finalize<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    index: usize,
) -> Option<MemorySymbol> {
    let entry = image
        .symtab
        .checked_add((index as u64).checked_mul(image.syment as u64)?)?;
    let (st_name, st_info, st_other, st_shndx, st_value) = if image.is_64 {
        let name = read_u32_at(mem, entry)?;
        let info = read_u8_at(mem, entry.checked_add(4)?)?;
        let other = read_u8_at(mem, entry.checked_add(5)?)?;
        let shndx = read_u16_at(mem, entry.checked_add(6)?)?;
        let value = read_u64_at(mem, entry.checked_add(8)?)?;
        (name, info, other, shndx, value)
    } else {
        let name = read_u32_at(mem, entry)?;
        let value = u64::from(read_u32_at(mem, entry.checked_add(4)?)?);
        let info = read_u8_at(mem, entry.checked_add(12)?)?;
        let other = read_u8_at(mem, entry.checked_add(13)?)?;
        let shndx = read_u16_at(mem, entry.checked_add(14)?)?;
        (name, info, other, shndx, value)
    };
    let _ = st_name;
    if st_shndx == SHN_UNDEF {
        return None;
    }
    let binding = st_info >> 4;
    let kind = st_info & 0x0f;
    let visibility = st_other & 0x03;
    if !matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE) {
        return None;
    }
    if !matches!(visibility, STV_DEFAULT | STV_PROTECTED) {
        return None;
    }
    if kind == STT_TLS {
        return None;
    }
    let address = if st_shndx == SHN_ABS {
        st_value
    } else {
        image.bias.wrapping_add(st_value)
    };
    if address == 0 {
        return None;
    }
    Some(MemorySymbol {
        address,
        is_default_version: true,
        is_ifunc: kind == STT_GNU_IFUNC,
    })
}

/// 在内存镜像中查找符号，返回地址、版本默认性与 IFUNC 标记。
///
/// 优先使用 GNU hash，其次 SysV hash；同一冲突链优先默认版本，仅在整条链
/// 没有默认版本时回退到首个非默认版本。IFUNC 仅返回 resolver 地址，不调用它。
#[must_use]
#[poly]
pub fn lookup_symbol<R: ReadAt + ?Sized>(
    mem: &R,
    image: &MemoryImage,
    name: &[u8],
) -> Option<MemorySymbol> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return None;
    }
    let (index, is_default) = if image.gnu != 0 {
        gnu_lookup(mem, image, name)?
    } else if image.sysv != 0 {
        sysv_lookup(mem, image, name)?
    } else {
        return None;
    };
    let mut symbol = finalize(mem, image, index)?;
    symbol.is_default_version = is_default;
    Some(symbol)
}

/// 仅判断内存镜像是否导出指定名称（不解析最终地址/IFUNC）。
#[must_use]
#[poly]
pub fn contains_symbol<R: ReadAt + ?Sized>(mem: &R, image: &MemoryImage, name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    if image.gnu != 0 {
        gnu_lookup(mem, image, name).is_some()
    } else if image.sysv != 0 {
        sysv_lookup(mem, image, name).is_some()
    } else {
        false
    }
}

/// 通过程序头表定位主镜像 `PT_DYNAMIC` 的运行时地址。
///
/// `phdr` 为 `AT_PHDR`（程序头表运行时地址）；`is_64` 指定 ELF32/ELF64 布局。
/// 需要程序头表中存在 `PT_PHDR` 与 `PT_DYNAMIC`。
#[must_use]
#[poly]
pub fn find_dynamic_from_phdr<R: ReadAt + ?Sized>(
    mem: &R,
    phdr: u64,
    phentsize: usize,
    phnum: usize,
    is_64: bool,
) -> Option<u64> {
    const PT_PHDR: u32 = 6;
    const PT_DYNAMIC: u32 = 2;
    if phentsize < if is_64 { 56 } else { 32 } || phnum == 0 {
        return None;
    }
    let mut bias = None;
    let mut dynamic = None;
    for index in 0..phnum.min(1024) {
        let entry = phdr.checked_add((index as u64).checked_mul(phentsize as u64)?)?;
        let kind = read_u32_at(mem, entry)?;
        let vaddr = if is_64 {
            read_u64_at(mem, entry.checked_add(16)?)?
        } else {
            u64::from(read_u32_at(mem, entry.checked_add(8)?)?)
        };
        if kind == PT_PHDR {
            bias = Some(phdr.checked_sub(vaddr)?);
        }
        if kind == PT_DYNAMIC {
            dynamic = Some(vaddr);
        }
    }
    bias?.checked_add(dynamic?)
}

/// 从运行时 `PT_DYNAMIC` 读取 `DT_DEBUG` 指针（加载器写入的 `r_debug` 地址）。
#[must_use]
#[poly]
pub fn read_debug_pointer<R: ReadAt + ?Sized>(mem: &R, dynamic: u64, is_64: bool) -> Option<u64> {
    const DT_DEBUG: i64 = 21;
    let entry_size = if is_64 { 16u64 } else { 8u64 };
    for index in 0..MAX_DYNAMIC_ENTRIES as u64 {
        let entry = dynamic.checked_add(index.checked_mul(entry_size)?)?;
        let tag = if is_64 {
            read_u64_at(mem, entry)? as i64
        } else {
            i64::from(read_u32_at(mem, entry)? as i32)
        };
        if tag == DT_NULL {
            return None;
        }
        if tag == DT_DEBUG {
            let value = if is_64 {
                read_u64_at(mem, entry.checked_add(8)?)?
            } else {
                u64::from(read_u32_at(mem, entry.checked_add(4)?)?)
            };
            return (value != 0).then_some(value);
        }
    }
    None
}

#[poly]
fn read_u16_file<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u16> {
    if let Some(bytes) = reader.slice_at(offset, 2) {
        return Some(u16::from_le_bytes([bytes[0], bytes[1]]));
    }
    let mut buf = [0u8; 2];
    (reader.read(offset, &mut buf)? == 2).then_some(u16::from_le_bytes(buf))
}

#[poly]
fn read_u32_file<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u32> {
    if let Some(bytes) = reader.slice_at(offset, 4) {
        return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let mut buf = [0u8; 4];
    (reader.read(offset, &mut buf)? == 4).then_some(u32::from_le_bytes(buf))
}

#[poly]
fn read_u64_file<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u64> {
    if let Some(bytes) = reader.slice_at(offset, 8) {
        return Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]));
    }
    let mut buf = [0u8; 8];
    (reader.read(offset, &mut buf)? == 8).then_some(u64::from_le_bytes(buf))
}

#[poly]
fn read_word_file<R: ReadAt + ?Sized>(reader: &R, offset: u64, is_64: bool) -> Option<u64> {
    if is_64 {
        read_u64_file(reader, offset)
    } else {
        Some(u64::from(read_u32_file(reader, offset)?))
    }
}

#[derive(Clone, Copy)]
struct FileHeader {
    is_64: bool,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
}

#[poly]
fn file_vaddr_to_offset<R: ReadAt + ?Sized>(
    reader: &R,
    header: &FileHeader,
    vaddr: u64,
) -> Option<u64> {
    let entry_size = u64::from(header.phentsize);
    if entry_size < if header.is_64 { 56 } else { 32 } {
        return None;
    }
    for index in 0..u64::from(header.phnum) {
        let base = header.phoff.checked_add(index.checked_mul(entry_size)?)?;
        let kind = read_u32_file(reader, base)?;
        if kind != PT_LOAD {
            continue;
        }
        let (offset, seg_vaddr, filesz) = if header.is_64 {
            (
                read_u64_file(reader, base.checked_add(8)?)?,
                read_u64_file(reader, base.checked_add(16)?)?,
                read_u64_file(reader, base.checked_add(32)?)?,
            )
        } else {
            (
                u64::from(read_u32_file(reader, base.checked_add(4)?)?),
                u64::from(read_u32_file(reader, base.checked_add(8)?)?),
                u64::from(read_u32_file(reader, base.checked_add(16)?)?),
            )
        };
        if filesz == 0 {
            continue;
        }
        let end = seg_vaddr.checked_add(filesz)?;
        if vaddr >= seg_vaddr && vaddr < end {
            return offset.checked_add(vaddr - seg_vaddr);
        }
    }
    None
}

/// 判断普通 ELF 文件字节是否导出指定名称（零分配；供自动加载预筛选使用）。
///
/// 仅解析 ELF 头、程序头、动态段、符号表与哈希表；不分配内存、不执行
/// IFUNC/构造器。格式损坏或表缺失时返回 `false`。
#[must_use]
#[poly]
pub fn contains_symbol_in_file<R: ReadAt + ?Sized>(reader: &R, name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    let is_64 = if let Some(ident) = reader.slice_at(0, 16) {
        if ident[..4] != [0x7f, b'E', b'L', b'F'] {
            return false;
        }
        let is_64 = match ident[4] {
            1 => false,
            2 => true,
            _ => return false,
        };
        if ident[5] != 1 {
            return false;
        }
        is_64
    } else {
        let mut ident = [0u8; 16];
        if reader.read(0, &mut ident) != Some(16) || ident[..4] != [0x7f, b'E', b'L', b'F'] {
            return false;
        }
        let is_64 = match ident[4] {
            1 => false,
            2 => true,
            _ => return false,
        };
        if ident[5] != 1 {
            return false;
        }
        is_64
    };
    let (phoff, phentsize, phnum) = if is_64 {
        (
            read_u64_file(reader, 32),
            read_u16_file(reader, 54),
            read_u16_file(reader, 56),
        )
    } else {
        (
            read_u32_file(reader, 28).map(u64::from),
            read_u16_file(reader, 42),
            read_u16_file(reader, 44),
        )
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (phoff, phentsize, phnum) else {
        return false;
    };
    if phnum == 0 || phnum > 256 || phentsize < if is_64 { 56 } else { 32 } {
        return false;
    }
    let header = FileHeader {
        is_64,
        phoff,
        phentsize,
        phnum,
    };
    let entry_size = u64::from(phentsize);
    let mut dynamic_off = None;
    let mut dynamic_size = 0u64;
    for index in 0..u64::from(phnum) {
        let Some(delta) = index.checked_mul(entry_size) else {
            return false;
        };
        let Some(base) = phoff.checked_add(delta) else {
            return false;
        };
        let Some(kind) = read_u32_file(reader, base) else {
            return false;
        };
        if kind == 2 {
            let (offset, filesz) = if is_64 {
                (
                    read_u64_file(reader, base + 8),
                    read_u64_file(reader, base + 32),
                )
            } else {
                (
                    read_u32_file(reader, base + 4).map(u64::from),
                    read_u32_file(reader, base + 16).map(u64::from),
                )
            };
            let (Some(offset), Some(filesz)) = (offset, filesz) else {
                return false;
            };
            dynamic_off = Some(offset);
            dynamic_size = filesz;
            break;
        }
    }
    let Some(dynamic_off) = dynamic_off else {
        return false;
    };
    let dyn_size = if is_64 { 16u64 } else { 8u64 };
    if dynamic_size < dyn_size {
        return false;
    }
    let max_entries = (dynamic_size / dyn_size).min(MAX_DYNAMIC_ENTRIES as u64);
    let mut strtab = 0u64;
    let mut symtab = 0u64;
    let mut syment = 0usize;
    let mut gnu = 0u64;
    let mut sysv = 0u64;
    let mut versym = 0u64;
    let mut strsz = 0usize;
    for index in 0..max_entries {
        let Some(delta) = index.checked_mul(dyn_size) else {
            return false;
        };
        let Some(base) = dynamic_off.checked_add(delta) else {
            return false;
        };
        let Some(tag) = (if is_64 {
            read_u64_file(reader, base).map(|v| v as i64)
        } else {
            read_u32_file(reader, base).map(|v| v as i64)
        }) else {
            return false;
        };
        let Some(value) = read_word_file(reader, base + if is_64 { 8 } else { 4 }, is_64) else {
            return false;
        };
        if tag == DT_NULL {
            break;
        }
        let translated = |vaddr: u64| file_vaddr_to_offset(reader, &header, vaddr);
        match tag {
            DT_STRTAB => strtab = translated(value).unwrap_or(0),
            DT_SYMTAB => symtab = translated(value).unwrap_or(0),
            DT_HASH => sysv = translated(value).unwrap_or(0),
            DT_GNU_HASH => gnu = translated(value).unwrap_or(0),
            DT_VERSYM => versym = translated(value).unwrap_or(0),
            DT_STRSZ => strsz = usize::try_from(value).unwrap_or(0),
            DT_SYMENT => syment = usize::try_from(value).unwrap_or(0),
            _ => {}
        }
    }
    if strtab == 0 || symtab == 0 || (gnu == 0 && sysv == 0) {
        return false;
    }
    if let Some(file_len) = reader.len() {
        if strtab >= file_len
            || symtab
                .checked_add(if is_64 { 24 } else { 16 })
                .is_none_or(|end| end > file_len)
        {
            return false;
        }
        let avail = usize::try_from(file_len - strtab).unwrap_or(0);
        if strsz == 0 {
            strsz = avail;
        } else if strsz > avail {
            return false;
        }
    }
    let min_syment = if is_64 { 24 } else { 16 };
    let image = MemoryImage {
        is_64,
        bias: 0,
        strtab,
        symtab,
        syment: if syment >= min_syment {
            syment
        } else {
            min_syment
        },
        gnu,
        sysv,
        versym,
        strsz,
    };
    contains_symbol(reader, &image, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnu_matches_reference() {
        assert_eq!(gnu_hash(b""), 5381);
        assert_eq!(gnu_hash(b"a"), 5381 * 33 + 97);
        assert_ne!(gnu_hash(b"getpid"), gnu_hash(b"getpix"));
    }

    #[test]
    fn sysv_matches_reference() {
        assert_eq!(sysv_hash(b""), 0);
        assert_eq!(sysv_hash(b"a"), 0x61);
        assert_ne!(sysv_hash(b"malloc"), sysv_hash(b"mallox"));
    }

    #[test]
    fn distinct_names_differ() {
        for (left, right) in [
            (&b"open"[..], &b"close"[..]),
            (&b"memcpy"[..], &b"memmove"[..]),
            (&b"__libc_start_main"[..], &b"__libc_start_maiN"[..]),
        ] {
            assert_ne!(gnu_hash(left), gnu_hash(right));
            assert_ne!(sysv_hash(left), sysv_hash(right));
        }
    }
    #[test]
    fn parses_memory_dynamic_table_and_resolves_sysv_symbol() {
        use crate::SliceReader;

        let mut mem = [0u8; 0x500];
        // PT_DYNAMIC at 0x100: Hash, Strtab, Strsz, Symtab, Syment, NULL.
        let entries: [(u64, u64); 6] = [
            (DT_HASH as u64, 0x400),
            (DT_STRTAB as u64, 0x200),
            (DT_STRSZ as u64, 16),
            (DT_SYMTAB as u64, 0x300),
            (DT_SYMENT as u64, 24),
            (DT_NULL as u64, 0),
        ];
        for (index, (tag, value)) in entries.iter().enumerate() {
            let base = 0x100 + index * 16;
            mem[base..base + 8].copy_from_slice(&tag.to_le_bytes());
            mem[base + 8..base + 16].copy_from_slice(&value.to_le_bytes());
        }
        mem[0x200..0x205].copy_from_slice(b"\0foo\0");
        // SysV hash: nbucket=1, nchain=2, bucket[0]=1, chain[1]=0.
        mem[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        mem[0x404..0x408].copy_from_slice(&2u32.to_le_bytes());
        mem[0x408..0x40c].copy_from_slice(&1u32.to_le_bytes());
        mem[0x40c..0x410].copy_from_slice(&0u32.to_le_bytes());
        // Symbol 1: name offset 1, GLOBAL FUNC, defined, value 0x123.
        let sym = 0x300 + 24;
        mem[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes());
        mem[sym + 4] = 0x12;
        mem[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        mem[sym + 8..sym + 16].copy_from_slice(&0x123u64.to_le_bytes());

        let reader = SliceReader::new(&mem);
        let image = parse_dynamic_memory(&reader, 0x100, 0, true).expect("dynamic table parses");
        assert_eq!(image.strtab, 0x200);
        assert_eq!(image.symtab, 0x300);
        assert_eq!(image.syment, 24);
        let symbol = lookup_symbol(&reader, &image, b"foo").expect("symbol resolves");
        assert_eq!(symbol.address, 0x123);
        assert!(symbol.is_default_version);
        assert!(!symbol.is_ifunc);
        assert!(contains_symbol(&reader, &image, b"foo"));
        assert!(!contains_symbol(&reader, &image, b"missing"));
    }
}
