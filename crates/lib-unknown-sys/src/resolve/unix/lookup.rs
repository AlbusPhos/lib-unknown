// SPDX-License-Identifier: MPL-2.0

//! 动态符号表查找：GNU 扩展哈希、SysV 哈希与符号可用性判定。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::VersionPolicy;
use super::elf;
use super::hash;
use super::image::Image;
use crate::resolve::utils::{c_bytes, eq_bytes, read_unaligned};

/// 名称比较的最大字节数，用于防御损坏的字符串表导致的越界扫描。
const MAX_NAME_LEN: usize = 4096;

/// 哈希链遍历的最大步数，用于防御损坏的哈希表导致的死循环。
const MAX_CHAIN_STEPS: usize = 1 << 20;

/// 比较解析到的名称与目标名称（避免生成 `bcmp` 外部调用）。
#[inline]
fn name_matches(found: Option<&[u8]>, want: &[u8]) -> bool {
    found.is_some_and(|name| eq_bytes(name, want))
}

/// 仅判断镜像是否导出指定名称的符号，不执行 IFUNC 解析器。
///
/// 用于自动加载前的文件预筛选：只有确实导出目标符号的库才会被 `dlopen`，
/// 避免为每个系统库执行构造器或调用其 IFUNC。
#[cfg(feature = "sys-auto-open")]
#[poly(inline = 0.2)]
pub(crate) fn contains(image: &Image, name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    if image.gnu != 0 {
        // SAFETY: `gnu` 来自镜像动态段，指向有效哈希表。
        unsafe { gnu_lookup(image, name, VersionPolicy::Any) }.is_some()
    } else if image.sysv != 0 {
        // SAFETY: `sysv` 来自镜像动态段，指向有效哈希表。
        unsafe { sysv_lookup(image, name, VersionPolicy::Any) }.is_some()
    } else {
        false
    }
}

/// 在镜像中查找符号并返回 `(addr, is_default_version)`。
///
/// 优先返回默认版本；若当前镜像仅存在非默认（`VERSYM_HIDDEN`）版本，
/// 返回 `(addr, false)` 供调用方决定是否作为回退。
#[poly(inline = 0.2)]
pub(crate) fn symbol_classified(image: &Image, name: &[u8]) -> Option<(usize, bool)> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return None;
    }
    let (index, is_default) = if image.gnu != 0 {
        // SAFETY: `gnu` 来自镜像动态段的 `DT_GNU_HASH`，指向加载器填写的哈希表。
        unsafe { gnu_lookup(image, name, VersionPolicy::Any) }
    } else if image.sysv != 0 {
        // SAFETY: `sysv` 来自镜像动态段的 `DT_HASH`，指向加载器填写的哈希表。
        unsafe { sysv_lookup(image, name, VersionPolicy::Any) }
    } else {
        None
    }?;
    // SAFETY: `index` 来自本模块的哈希查找，位于 `.dynsym` 范围内。
    let addr = unsafe { finalize(image, index) }?;
    Some((addr, is_default))
}

/// 读取符号表条目中 `st_name` 指向的名称。
///
/// # Safety
///
/// 符号表与字符串表都必须来自已映射镜像，`index` 必须落在符号表范围内。
#[poly(inline = 0.3)]
unsafe fn symbol_name(image: &Image, index: usize) -> Option<&'static [u8]> {
    let entry = image.symtab.wrapping_add(index.wrapping_mul(image.syment));
    // SAFETY: 调用方保证 `index` 落在符号表范围内。
    let offset = unsafe { elf::sym_name(entry) };
    if image.strsz != 0 && offset >= image.strsz {
        return None;
    }
    let max_len = if image.strsz != 0 {
        (image.strsz - offset).min(MAX_NAME_LEN)
    } else {
        MAX_NAME_LEN
    };
    // SAFETY: 字符串表由加载器填充且以 NUL 结尾，`c_bytes` 严格在 `max_len` 字节内扫描。
    unsafe { c_bytes(image.strtab.wrapping_add(offset) as *const u8, max_len) }
}

/// 判断符号是否因版本隐藏位而对非版本化查找不可见。
///
/// `.gnu.version` 中 `0x8000` 表示「非默认版本」，`dlsym` 的默认查找会跳过这类
/// 条目（例如 `memcpy@GLIBC_2.2.5`），只命中默认版本（`memcpy@@GLIBC_2.14`）。
///
/// # Safety
///
/// `versym` 必须来自已映射镜像，`index` 必须落在版本数组范围内。
#[poly(inline = 0.3)]
unsafe fn version_hidden(image: &Image, index: usize) -> bool {
    if image.versym == 0 {
        return false;
    }
    // SAFETY: `.gnu.version` 与 `.dynsym` 一一对应，`index` 来自符号表查找。
    let entry = unsafe { read_unaligned::<u16>(image.versym.wrapping_add(index.wrapping_mul(2))) };
    entry & elf::VERSYM_HIDDEN != 0
}

/// 在 GNU 扩展哈希表中查找符号下标。
///
/// 同一条目链上可能同时存在同名符号的默认版本与非默认版本。`VersionPolicy::Any`
/// 会记录首个非默认版本作为回退，但仍优先返回默认版本；只有整条链都没有默认
/// 版本时才使用回退项。
///
/// # Safety
///
/// `image.gnu` 必须指向有效的 `.gnu.hash` 表。
#[poly(inline = 0.2)]
unsafe fn gnu_lookup(image: &Image, name: &[u8], policy: VersionPolicy) -> Option<(usize, bool)> {
    let header = image.gnu;
    // SAFETY: GNU 哈希表头部由 4 个 `u32` 组成，调用方保证表可读。
    let buckets_count = unsafe { read_unaligned::<u32>(header) } as usize;
    // SAFETY: 同上。
    let symbols_offset = unsafe { read_unaligned::<u32>(header.wrapping_add(4)) } as usize;
    // SAFETY: 同上。
    let bloom_size = unsafe { read_unaligned::<u32>(header.wrapping_add(8)) } as usize;
    // SAFETY: 同上。
    let bloom_shift = unsafe { read_unaligned::<u32>(header.wrapping_add(12)) };
    if buckets_count == 0 || bloom_size == 0 || bloom_shift >= u32::BITS {
        return None;
    }

    let bloom = header.wrapping_add(16);
    let buckets = bloom.wrapping_add(bloom_size.wrapping_mul(elf::word()));
    let chains = buckets.wrapping_add(buckets_count.wrapping_mul(4));

    let hash = hash::gnu(name);
    let bits = usize::BITS as usize;
    let word_index = (hash as usize / bits) % bloom_size;
    // SAFETY: `word_index` 受 `bloom_size` 约束，位于 bloom 过滤器内。
    let word = unsafe {
        read_unaligned::<usize>(bloom.wrapping_add(word_index.wrapping_mul(elf::word())))
    };
    let high = hash >> bloom_shift;
    let mask = (1usize << (hash as usize % bits)) | (1usize << (high as usize % bits));
    if word & mask != mask {
        return None;
    }

    // SAFETY: `hash % buckets_count` 位于 buckets 数组内。
    let mut index = unsafe {
        read_unaligned::<u32>(buckets.wrapping_add((hash as usize % buckets_count).wrapping_mul(4)))
    } as usize;
    if index < symbols_offset {
        return None;
    }
    // GNU 哈希的链节点按符号下标连续排列，因此这里逐个推进下标；`steps` 仅用于
    // 防御损坏哈希表导致的死循环。
    let mut steps = 0usize;
    let mut fallback = None;
    while steps < MAX_CHAIN_STEPS {
        let chain_index = index - symbols_offset;
        // SAFETY: 链节点按符号顺序连续排列，`chain_index` 由链表推进得到。
        let chain_hash =
            unsafe { read_unaligned::<u32>(chains.wrapping_add(chain_index.wrapping_mul(4))) };
        if chain_hash | 1 == hash | 1 {
            // SAFETY: `index` 指向 `.dynsym` 内的条目。
            let matches = name_matches(unsafe { symbol_name(image, index) }, name);
            if matches {
                // SAFETY: 同上，`versym` 与 `.dynsym` 一一对应。
                if !unsafe { version_hidden(image, index) } {
                    return Some((index, true));
                }
                if policy == VersionPolicy::Any && fallback.is_none() {
                    fallback = Some((index, false));
                }
            }
        }
        if chain_hash & 1 != 0 {
            return fallback;
        }
        index = index.wrapping_add(1);
        steps += 1;
    }
    fallback
}

/// 在 SysV 哈希表中查找符号下标。
///
/// 与 [`gnu_lookup`] 相同，`VersionPolicy::Any` 会优先返回默认版本，仅在整条
/// 冲突链都没有默认版本时回退到首个非默认版本。
///
/// # Safety
///
/// `image.sysv` 必须指向有效的 `.hash` 表。
#[poly(inline = 0.2)]
unsafe fn sysv_lookup(image: &Image, name: &[u8], policy: VersionPolicy) -> Option<(usize, bool)> {
    let header = image.sysv;
    // SAFETY: SysV 哈希表以 `nbucket`、`nchain` 两个 `u32` 开头。
    let buckets_count = unsafe { read_unaligned::<u32>(header) } as usize;
    // SAFETY: 同上。
    let chains_count = unsafe { read_unaligned::<u32>(header.wrapping_add(4)) } as usize;
    if buckets_count == 0 || chains_count == 0 {
        return None;
    }
    let buckets = header.wrapping_add(8);
    let chains = buckets.wrapping_add(buckets_count.wrapping_mul(4));

    let hash = hash::sysv(name);
    // SAFETY: `hash % buckets_count` 位于 buckets 数组内。
    let mut index = unsafe {
        read_unaligned::<u32>(buckets.wrapping_add((hash as usize % buckets_count).wrapping_mul(4)))
    } as usize;
    let mut fallback = None;
    for _ in 0..MAX_CHAIN_STEPS {
        if index == 0 || index >= chains_count {
            return fallback;
        }
        // SAFETY: `index` 小于 `nchain`，同时 `.dynsym` 条目数与 `nchain` 一致。
        let matches = name_matches(unsafe { symbol_name(image, index) }, name);
        if matches {
            // SAFETY: 同上，`versym` 与 `.dynsym` 一一对应。
            if !unsafe { version_hidden(image, index) } {
                return Some((index, true));
            }
            if policy == VersionPolicy::Any && fallback.is_none() {
                fallback = Some((index, false));
            }
        }
        // SAFETY: `index` 小于 `nchain`，位于 chains 数组内。
        index =
            unsafe { read_unaligned::<u32>(chains.wrapping_add(index.wrapping_mul(4))) } as usize;
    }
    fallback
}

/// 把符号表条目转换为最终可调用地址。
///
/// # Safety
///
/// `index` 必须落在镜像 `.dynsym` 范围内。
#[poly(inline = 0.2)]
unsafe fn finalize(image: &Image, index: usize) -> Option<usize> {
    let entry = image.symtab.wrapping_add(index.wrapping_mul(image.syment));
    // SAFETY: 调用方保证 `index` 落在符号表范围内。
    let info = unsafe { elf::sym_info(entry) };
    // SAFETY: 同上。
    let other = unsafe { elf::sym_other(entry) };
    // SAFETY: 同上。
    let shndx = unsafe { elf::sym_shndx(entry) };
    // SAFETY: 同上。
    let value = unsafe { elf::sym_value(entry) };

    let binding = info >> 4;
    let kind = info & 0x0f;
    let visibility = other & 0x03;

    if shndx == elf::SHN_UNDEF {
        return None;
    }
    if !matches!(
        binding,
        elf::STB_GLOBAL | elf::STB_WEAK | elf::STB_GNU_UNIQUE
    ) {
        return None;
    }
    if !matches!(visibility, elf::STV_DEFAULT | elf::STV_PROTECTED) {
        return None;
    }
    // TLS 符号的 `st_value` 是模块相对偏移而非可调用地址。
    if kind == elf::STT_TLS {
        return None;
    }

    let address = if shndx == elf::SHN_ABS {
        value
    } else {
        image.bias.wrapping_add(value)
    };
    if address == 0 {
        return None;
    }

    if kind == elf::STT_GNU_IFUNC {
        // SAFETY: IFUNC 符号的 `st_value` 指向无参解析器，返回最终实现地址；
        // 加载器保证解析器在模块完成重定位后调用是安全的。
        let resolver: unsafe extern "C" fn() -> usize = unsafe { core::mem::transmute(address) };
        // SAFETY: 同上，解析器签名由 ABI 保证为 `void *(*)(void)`。
        let resolved = unsafe { resolver() };
        return (resolved != 0).then_some(resolved);
    }
    Some(address)
}
