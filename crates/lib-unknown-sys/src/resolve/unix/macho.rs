// SPDX-License-Identifier: MPL-2.0

//! Mach-O 64 位头部、load command 字段偏移、ULEB128 解码与导出表常量。
//!
//! 与 `elf.rs` 一致，本模块只提供按偏移读取的访问器，
//! 不定义完整的 `repr(C)` 结构，所有读取都走 [`crate::resolve::utils::read_unaligned`]，
//! 允许 `mach_header_64` / `load_command` 落在任意对齐地址上。

use crate::resolve::utils::read_unaligned;

/// `MH_MAGIC_64`：64 位 Mach-O 头魔数（小端读取）。
pub(crate) const MH_MAGIC_64: u32 = 0xfeed_facf;

/// `LC_SEGMENT_64`：64 位段加载命令。
pub(crate) const LC_SEGMENT_64: u32 = 0x19;
/// `LC_DYLD_INFO`：旧的压缩 dyld 信息命令。
pub(crate) const LC_DYLD_INFO: u32 = 0x22;
/// `LC_DYLD_INFO_ONLY`：压缩 dyld 信息命令（仅 dyld 使用）。
pub(crate) const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
/// `LC_DYLD_EXPORTS_TRIE`：独立导出 Trie 命令。
pub(crate) const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
/// `LC_LOAD_DYLIB`：加载动态库。
pub(crate) const LC_LOAD_DYLIB: u32 = 0x0c;
/// `LC_LOAD_WEAK_DYLIB`：弱链接动态库。
pub(crate) const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
/// `LC_REEXPORT_DYLIB`：重导出动态库。
pub(crate) const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
/// `LC_LOAD_UPWARD_DYLIB`：向上加载动态库。
pub(crate) const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
/// `LC_LAZY_LOAD_DYLIB`：延迟加载动态库。
pub(crate) const LC_LAZY_LOAD_DYLIB: u32 = 0x20;

/// 导出符号种类掩码。
pub(crate) const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
/// 线程局部存储导出。
pub(crate) const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
/// 绝对地址导出。
pub(crate) const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
/// 重导出（字段为 ordinal + 可选的 NUL 结尾别名）。
pub(crate) const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
/// Stub + Resolver（等价于 ELF `STT_GNU_IFUNC`）。
pub(crate) const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;
/// 函数变体（较新 dyld 内部标志，公开 `loader.h` 未列出）。
pub(crate) const EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT: u64 = 0x20;

/// `mach_header_64` 字节数。
pub(crate) const MACH_HEADER_64_SIZE: usize = 32;
/// `mach_header_64.ncmds` 偏移。
pub(crate) const MACH_HEADER_64_NCMDS: usize = 16;
/// `mach_header_64.sizeofcmds` 偏移。
pub(crate) const MACH_HEADER_64_SIZEOFCMDS: usize = 20;

/// `segment_command_64` 最小字节数。
pub(crate) const SEGMENT_CMD_64_MIN_SIZE: usize = 72;
/// `segment_command_64.segname` 偏移。
pub(crate) const SEGMENT_CMD_64_SEGNAME: usize = 8;
/// `segment_command_64.vmaddr` 偏移。
pub(crate) const SEGMENT_CMD_64_VMADDR: usize = 24;
/// `segment_command_64.fileoff` 偏移。
pub(crate) const SEGMENT_CMD_64_FILEOFF: usize = 40;

/// `linkedit_data_command.dataoff` 偏移。
pub(crate) const LINKEDIT_DATA_CMD_DATAOFF: usize = 8;
/// `linkedit_data_command.datasize` 偏移。
pub(crate) const LINKEDIT_DATA_CMD_DATASIZE: usize = 12;

/// `dyld_info_command.export_off` 偏移。
pub(crate) const DYLD_INFO_CMD_EXPORT_OFF: usize = 40;
/// `dyld_info_command.export_size` 偏移。
pub(crate) const DYLD_INFO_CMD_EXPORT_SIZE: usize = 44;

/// `dylib_command.dylib.name.offset` 偏移。
pub(crate) const DYLIB_CMD_NAME_OFFSET: usize = 8;

/// 单个镜像 load command 数量上限。
pub(crate) const MAX_LOAD_COMMANDS: usize = 4096;
/// `sizeofcmds` 上限（8 MiB）。
pub(crate) const MAX_SIZEOFCMDS: usize = 8 * 1024 * 1024;
/// 单个导出 Trie 大小上限（32 MiB）。
pub(crate) const MAX_TRIE_SIZE: usize = 32 * 1024 * 1024;
/// 符号名长度上限。
pub(crate) const MAX_NAME_LEN: usize = 4096;
/// 进程内镜像数量上限。
pub(crate) const MAX_IMAGES: usize = 4096;
/// 单个镜像依赖库数量上限。
pub(crate) const MAX_DEPS: usize = 512;

/// 读取 1 字节。
///
/// # Safety
///
/// `addr` 必须指向至少 1 字节可读内存。
#[inline]
pub(crate) unsafe fn read_u8(addr: usize) -> u8 {
    // SAFETY: 调用方保证地址可读。
    unsafe { read_unaligned::<u8>(addr) }
}

/// 读取 4 字节。
///
/// # Safety
///
/// `addr` 必须指向至少 4 字节可读内存。
#[inline]
pub(crate) unsafe fn read_u32(addr: usize) -> u32 {
    // SAFETY: 调用方保证地址可读。
    unsafe { read_unaligned::<u32>(addr) }
}

/// 读取 8 字节。
///
/// # Safety
///
/// `addr` 必须指向至少 8 字节可读内存。
#[inline]
pub(crate) unsafe fn read_u64(addr: usize) -> u64 {
    // SAFETY: 调用方保证地址可读。
    unsafe { read_unaligned::<u64>(addr) }
}

/// 读取一个机器字。
///
/// # Safety
///
/// `addr` 必须指向至少 `size_of::<usize>()` 字节可读内存。
#[inline]
pub(crate) unsafe fn read_usize(addr: usize) -> usize {
    // SAFETY: 调用方保证地址可读。
    unsafe { read_unaligned::<usize>(addr) }
}

/// 判断 `segment_command_64` 的 `segname` 是否等于给定名称。
///
/// `segname` 固定 16 字节，短名称之后以 NUL 填充。
///
/// # Safety
///
/// `cmd` 必须指向至少 `SEGMENT_CMD_64_MIN_SIZE` 字节可读的段加载命令。
pub(crate) unsafe fn segname_is(cmd: usize, name: &[u8]) -> bool {
    if name.len() > 16 {
        return false;
    }
    let mut index = 0usize;
    while index < 16 {
        // SAFETY: 调用方保证段命令可读，`index < 16` 位于 `segname` 内。
        let byte = unsafe { read_u8(cmd.wrapping_add(SEGMENT_CMD_64_SEGNAME).wrapping_add(index)) };
        let expected = if index < name.len() { name[index] } else { 0 };
        if byte != expected {
            return false;
        }
        index += 1;
    }
    true
}

/// 解码一个 ULEB128 值，返回 `(value, next)`。
///
/// `end` 为可读区间上界（不包含）；解码不会越过该上界。最多读取 10 字节，
/// 遇到溢出、截断或非法编码时返回 `None`。
///
/// # Safety
///
/// `ptr..end` 之间的内存必须可读，且 `ptr <= end`。
pub(crate) unsafe fn uleb(ptr: usize, end: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut cursor = ptr;

    loop {
        if cursor >= end || shift >= 64 {
            return None;
        }
        // SAFETY: `cursor < end` 且 `ptr..end` 可读。
        let byte = unsafe { read_u8(cursor) };
        cursor = cursor.wrapping_add(1);
        let value = u64::from(byte & 0x7f);
        if value > (u64::MAX >> shift) {
            return None;
        }
        result |= value << shift;
        if byte & 0x80 == 0 {
            return Some((result, cursor));
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    use super::uleb;

    #[test]
    fn decodes_uleb128_reference_values() {
        let cases: &[(&[u8], Option<u64>)] = &[
            (&[0x00], Some(0)),
            (&[0x7f], Some(127)),
            (&[0x80, 0x01], Some(128)),
            (&[0xff, 0x7f], Some(16383)),
            (&[0x80], None),
            (&[0xff; 10], None),
        ];

        for (bytes, expected) in cases {
            let start = bytes.as_ptr() as usize;
            // SAFETY: `bytes` 在测试期间有效，`start + len` 为其可读上界。
            let decoded = unsafe { uleb(start, start + bytes.len()) };
            assert_eq!(
                decoded.map(|(value, _)| value),
                *expected,
                "bytes={bytes:?}"
            );
        }
    }

    #[test]
    fn rejects_out_of_bounds_start() {
        let bytes = [0u8; 1];
        let start = bytes.as_ptr() as usize;
        // SAFETY: 只构造一个空区间，不会解引用。
        assert!(unsafe { uleb(start + 1, start + 1) }.is_none());
    }
}
