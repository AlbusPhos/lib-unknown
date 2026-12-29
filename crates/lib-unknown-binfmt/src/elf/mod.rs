// SPDX-License-Identifier: MPL-2.0

//! ELF32/ELF64 小端可执行文件解析。
//!
//! 本模块提供两层接口：
//!
//! - 启用 `alloc` 时的 `file` 模块：对磁盘/FILE 字节视图做完整解析，提供段、节、
//!   动态段、符号、重定位与 PLT 区间查询；
//! - 始终可用的 `memory` 模块：对调用方提供的地址空间读取器做零分配动态符号解析，
//!   供 `lib-unknown-sys::resolve` 使用。
//!
//! 两种视图共享布局常量、哈希/版本匹配与地址运算；格式支持 ELF32/ELF64 小端
//! （x86、x86_64、ARM、AArch64、RV64、LoongArch64），不支持大端与其他机器。

use lib_unknown_polymorphism::poly;

#[cfg(feature = "alloc")]
pub mod file;
pub mod memory;
pub mod view;

#[cfg(feature = "alloc")]
pub use file::*;
pub use memory::*;
pub use view::*;

/// ELF 魔数。
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `e_ident[EI_CLASS]` 偏移。
pub const EI_CLASS: usize = 4;
/// `e_ident[EI_DATA]` 偏移。
pub const EI_DATA: usize = 5;
/// ELF32 类别。
pub const ELFCLASS32: u8 = 1;
/// ELF64 类别。
pub const ELFCLASS64: u8 = 2;
/// 小端编码。
pub const ELFDATA2LSB: u8 = 1;
/// 可执行文件类型。
pub const ET_EXEC: u16 = 2;
/// 位置无关共享对象 / PIE。
pub const ET_DYN: u16 = 3;
/// x86 机器类型。
pub const EM_386: u16 = 3;
/// ARM 机器类型。
pub const EM_ARM: u16 = 40;
/// x86-64 机器类型。
pub const EM_X86_64: u16 = 62;
/// AArch64 机器类型。
pub const EM_AARCH64: u16 = 183;
/// RISC-V 机器类型。
pub const EM_RISCV: u16 = 243;
/// LoongArch 机器类型。
pub const EM_LOONGARCH: u16 = 258;
/// 可加载段。
pub const PT_LOAD: u32 = 1;
/// 动态段。
pub const PT_DYNAMIC: u32 = 2;
/// 可执行段标志。
pub const PF_X: u32 = 1;
/// 可写段标志。
pub const PF_W: u32 = 2;
/// 可读段标志。
pub const PF_R: u32 = 4;
/// 可执行段节标志。
pub const SHF_EXECINSTR: u64 = 0x4;
/// 未定义符号节索引。
pub const SHN_UNDEF: u16 = 0;
/// 绝对符号节索引。
pub const SHN_ABS: u16 = 0xfff1;
/// 公共符号节索引。
pub const SHN_COMMON: u16 = 0xfff2;
/// 全局绑定。
pub const STB_GLOBAL: u8 = 1;
/// 弱绑定。
pub const STB_WEAK: u8 = 2;
/// GNU unique 绑定。
pub const STB_GNU_UNIQUE: u8 = 10;
/// 线程局部符号类型。
pub const STT_TLS: u8 = 6;
/// GNU IFUNC 符号类型。
pub const STT_GNU_IFUNC: u8 = 10;
/// 默认可见性。
pub const STV_DEFAULT: u8 = 0;
/// 受保护可见性。
pub const STV_PROTECTED: u8 = 3;
/// `DT_VERSYM` 中标记非默认版本的隐藏位。
pub const VERSYM_HIDDEN: u16 = 0x8000;

/// 动态段标签：空条目。
pub const DT_NULL: i64 = 0;
/// 动态段标签：依赖库。
pub const DT_NEEDED: i64 = 1;
/// 动态段标签：PLT 重定位表大小。
pub const DT_PLTRELSZ: i64 = 2;
/// 动态段标签：PLT GOT 地址。
pub const DT_PLTGOT: i64 = 3;
/// 动态段标签：SysV hash 表。
pub const DT_HASH: i64 = 4;
/// 动态段标签：字符串表。
pub const DT_STRTAB: i64 = 5;
/// 动态段标签：符号表。
pub const DT_SYMTAB: i64 = 6;
/// 动态段标签：RELA 表。
pub const DT_RELA: i64 = 7;
/// 动态段标签：RELA 表大小。
pub const DT_RELASZ: i64 = 8;
/// 动态段标签：RELA 条目大小。
pub const DT_RELAENT: i64 = 9;
/// 动态段标签：字符串表大小。
pub const DT_STRSZ: i64 = 10;
/// 动态段标签：符号表条目大小。
pub const DT_SYMENT: i64 = 11;
/// 动态段标签：SONAME。
pub const DT_SONAME: i64 = 14;
/// 动态段标签：REL 表。
pub const DT_REL: i64 = 17;
/// 动态段标签：REL 表大小。
pub const DT_RELSZ: i64 = 18;
/// 动态段标签：REL 条目大小。
pub const DT_RELENT: i64 = 19;
/// 动态段标签：PLT 重定位格式。
pub const DT_PLTREL: i64 = 20;
/// 动态段标签：PLT 重定位表。
pub const DT_JMPREL: i64 = 23;
/// 动态段标签：标志位。
pub const DT_FLAGS: i64 = 30;
/// 动态段标签：RELR 表大小。
pub const DT_RELRSZ: i64 = 35;
/// 动态段标签：RELR 表。
pub const DT_RELR: i64 = 36;
/// 动态段标签：RELR 条目大小。
pub const DT_RELRENT: i64 = 37;
/// 动态段标签：GNU hash 表。
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// 动态段标签：版本符号表。
pub const DT_VERSYM: i64 = 0x6fff_fff0;
/// 动态段标签：标志位（扩展）。
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;
/// Android 打包 REL 重定位表标签。
pub const DT_ANDROID_REL: i64 = 0x6000_000f;
/// Android 打包 RELA 重定位表标签。
pub const DT_ANDROID_RELA: i64 = 0x6000_0011;
/// Android 打包 RELR 重定位表标签。
pub const DT_ANDROID_RELR: i64 = 0x6fff_e000;

/// 动态条目最大解析数量。
pub const MAX_DYNAMIC_ENTRIES: usize = 4096;
/// 重定位/重定位区间最大数量。
pub const MAX_RELOCATIONS: usize = 262_144;
/// 动态符号表最大条目数。
pub const MAX_SYMBOLS: usize = 1_000_000;
/// 字符串表/名称最大长度。
pub const MAX_NAME_LEN: usize = 4096;
/// 节表最大条目数。
pub const MAX_SECTIONS: usize = 4096;
/// 程序头最大条目数。
pub const MAX_SEGMENTS: usize = 1024;

/// ELF 位宽类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// ELF32。
    Elf32,
    /// ELF64。
    Elf64,
}

impl Class {
    /// 单个机器字字节数。
    #[must_use]
    #[poly]
    pub const fn word_size(self) -> usize {
        match self {
            Self::Elf32 => 4,
            Self::Elf64 => 8,
        }
    }

    /// 是否为 64 位。
    #[must_use]
    #[poly]
    pub const fn is_64(self) -> bool {
        matches!(self, Self::Elf64)
    }

    /// 程序头最小字节数。
    #[must_use]
    #[poly]
    pub const fn phdr_size(self) -> usize {
        match self {
            Self::Elf32 => 32,
            Self::Elf64 => 56,
        }
    }

    /// 节头最小字节数。
    #[must_use]
    #[poly]
    pub const fn shdr_size(self) -> usize {
        match self {
            Self::Elf32 => 40,
            Self::Elf64 => 64,
        }
    }

    /// 动态段条目最小字节数。
    #[must_use]
    #[poly]
    pub const fn dynamic_entry_size(self) -> usize {
        match self {
            Self::Elf32 => 8,
            Self::Elf64 => 16,
        }
    }

    /// 符号条目最小字节数。
    #[must_use]
    #[poly]
    pub const fn symbol_size(self) -> usize {
        match self {
            Self::Elf32 => 16,
            Self::Elf64 => 24,
        }
    }

    /// REL/RELA 条目最小字节数。
    #[must_use]
    #[poly]
    pub const fn reloc_entry_size(self, is_rela: bool) -> usize {
        match (self, is_rela) {
            (Self::Elf32, true) => 12,
            (Self::Elf32, false) => 8,
            (Self::Elf64, true) => 24,
            (Self::Elf64, false) => 16,
        }
    }
}
