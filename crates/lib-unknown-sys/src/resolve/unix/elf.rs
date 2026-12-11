// SPDX-License-Identifier: MPL-2.0

//! ELF 动态段的字段偏移与标签常量。
//!
//! 这里只提供按目标指针宽度计算的字段偏移访问器，不定义完整的 `repr(C)` 结构，
//! 避免为 32/64 位维护两套重复布局；底层统一通过 [`crate::resolve::utils::read_unaligned`]
//! 读取，允许目标结构落在任意对齐地址上。

use crate::resolve::utils::read_unaligned;
use core::mem::size_of;

/// `PT_DYNAMIC`：动态段。
pub(crate) const PT_DYNAMIC: u32 = 2;
/// `PT_PHDR`：程序头表在内存中的位置。
pub(crate) const PT_PHDR: u32 = 6;

/// `DT_NULL`：动态段终止项。
pub(crate) const DT_NULL: i64 = 0;
/// `DT_HASH`：SysV 哈希表。
pub(crate) const DT_HASH: i64 = 4;
/// `DT_STRTAB`：字符串表。
pub(crate) const DT_STRTAB: i64 = 5;
/// `DT_SYMTAB`：符号表。
pub(crate) const DT_SYMTAB: i64 = 6;
/// `DT_STRSZ`：字符串表字节数。
pub(crate) const DT_STRSZ: i64 = 10;
/// `DT_SYMENT`：单个符号表条目字节数。
pub(crate) const DT_SYMENT: i64 = 11;
/// `DT_DEBUG`：由动态加载器写入的调试信息指针。
pub(crate) const DT_DEBUG: i64 = 21;
/// `DT_GNU_HASH`：GNU 扩展哈希表。
pub(crate) const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// `DT_VERSYM`：符号版本索引数组。
pub(crate) const DT_VERSYM: i64 = 0x6fff_fff0;

/// `SHN_UNDEF`：符号未在本模块定义。
pub(crate) const SHN_UNDEF: u16 = 0;
/// `SHN_ABS`：符号为绝对值，不参与镜像基址重定位。
pub(crate) const SHN_ABS: u16 = 0xfff1;

/// `STB_GLOBAL`：全局符号。
pub(crate) const STB_GLOBAL: u8 = 1;
/// `STB_WEAK`：弱符号。
pub(crate) const STB_WEAK: u8 = 2;
/// `STB_GNU_UNIQUE`：C++ 内联静态成员使用的唯一符号。
pub(crate) const STB_GNU_UNIQUE: u8 = 10;

/// `STT_TLS`：线程局部存储符号，其值不是可调用地址。
pub(crate) const STT_TLS: u8 = 6;
/// `STT_GNU_IFUNC`：间接函数符号，其值是解析器而非最终实现。
pub(crate) const STT_GNU_IFUNC: u8 = 10;

/// `STV_DEFAULT`：默认可见性，可被跨模块引用。
pub(crate) const STV_DEFAULT: u8 = 0;
/// `STV_PROTECTED`：受保护可见性，仍在动态符号表内。
pub(crate) const STV_PROTECTED: u8 = 3;

/// `DT_VERSYM` 中标记「非默认版本」的隐藏位。
pub(crate) const VERSYM_HIDDEN: u16 = 0x8000;

/// 单个指针的字节数。
#[inline]
pub(crate) const fn word() -> usize {
    size_of::<usize>()
}

/// 单个动态段条目的字节数。
///
/// `Elf64_Dyn` 为 `{ i64, u64 }`，`Elf32_Dyn` 为 `{ i32, u32 }`，两者都是两个机器字。
#[inline]
pub(crate) const fn dyn_size() -> usize {
    2 * size_of::<usize>()
}

/// 读取程序头的 `p_type`。
///
/// # Safety
///
/// `phdr` 必须指向有效且可读的程序头条目。
#[inline]
pub(crate) unsafe fn phdr_type(phdr: usize) -> u32 {
    // SAFETY: `p_type` 是程序头首字段，调用方保证条目可读。
    unsafe { read_unaligned::<u32>(phdr) }
}

/// 读取程序头的 `p_vaddr`。
///
/// # Safety
///
/// `phdr` 必须指向有效且可读的程序头条目。
#[inline]
pub(crate) unsafe fn phdr_vaddr(phdr: usize) -> usize {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Phdr::p_vaddr` 位于第 16 字节，为 8 字节整数。
    let vaddr = unsafe { read_unaligned::<u64>(phdr.wrapping_add(16)) } as usize;
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Phdr::p_vaddr` 位于第 8 字节，为 4 字节整数。
    let vaddr = unsafe { read_unaligned::<u32>(phdr.wrapping_add(8)) } as usize;
    vaddr
}

/// 读取动态段条目的 `d_tag`。
///
/// # Safety
///
/// `entry` 必须指向有效且可读的动态段条目。
#[inline]
pub(crate) unsafe fn dyn_tag(entry: usize) -> i64 {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Dyn::d_tag` 为 8 字节有符号整数。
    let tag = unsafe { read_unaligned::<i64>(entry) };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Dyn::d_tag` 为 4 字节有符号整数。
    let tag = unsafe { read_unaligned::<i32>(entry) as i64 };
    tag
}

/// 读取动态段条目的 `d_un` 值。
///
/// # Safety
///
/// `entry` 必须指向有效且可读的动态段条目。
#[inline]
pub(crate) unsafe fn dyn_val(entry: usize) -> usize {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Dyn::d_un` 位于条目第 8 字节。
    let val = unsafe { read_unaligned::<u64>(entry.wrapping_add(8)) } as usize;
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Dyn::d_un` 位于条目第 4 字节。
    let val = unsafe { read_unaligned::<u32>(entry.wrapping_add(4)) } as usize;
    val
}

/// 读取符号表条目的 `st_name`。
///
/// # Safety
///
/// `sym` 必须指向有效且可读的符号表条目。
#[inline]
pub(crate) unsafe fn sym_name(sym: usize) -> usize {
    // SAFETY: `st_name` 是 64/32 位符号条目共同的首字段。
    unsafe { read_unaligned::<u32>(sym) as usize }
}

/// 读取符号表条目的 `st_info`。
///
/// # Safety
///
/// `sym` 必须指向有效且可读的符号表条目。
#[inline]
pub(crate) unsafe fn sym_info(sym: usize) -> u8 {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Sym::st_info` 位于第 4 字节。
    let info = unsafe { read_unaligned::<u8>(sym.wrapping_add(4)) };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Sym::st_info` 位于第 12 字节。
    let info = unsafe { read_unaligned::<u8>(sym.wrapping_add(12)) };
    info
}

/// 读取符号表条目的 `st_other`。
///
/// # Safety
///
/// `sym` 必须指向有效且可读的符号表条目。
#[inline]
pub(crate) unsafe fn sym_other(sym: usize) -> u8 {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Sym::st_other` 位于第 5 字节。
    let other = unsafe { read_unaligned::<u8>(sym.wrapping_add(5)) };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Sym::st_other` 位于第 13 字节。
    let other = unsafe { read_unaligned::<u8>(sym.wrapping_add(13)) };
    other
}

/// 读取符号表条目的 `st_shndx`。
///
/// # Safety
///
/// `sym` 必须指向有效且可读的符号表条目。
#[inline]
pub(crate) unsafe fn sym_shndx(sym: usize) -> u16 {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Sym::st_shndx` 位于第 6 字节。
    let shndx = unsafe { read_unaligned::<u16>(sym.wrapping_add(6)) };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Sym::st_shndx` 位于第 14 字节。
    let shndx = unsafe { read_unaligned::<u16>(sym.wrapping_add(14)) };
    shndx
}

/// 读取符号表条目的 `st_value`。
///
/// # Safety
///
/// `sym` 必须指向有效且可读的符号表条目。
#[inline]
pub(crate) unsafe fn sym_value(sym: usize) -> usize {
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `Elf64_Sym::st_value` 位于第 8 字节，为 8 字节整数。
    let value = unsafe { read_unaligned::<u64>(sym.wrapping_add(8)) } as usize;
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `Elf32_Sym::st_value` 位于第 4 字节，为 4 字节整数。
    let value = unsafe { read_unaligned::<u32>(sym.wrapping_add(4)) } as usize;
    value
}
