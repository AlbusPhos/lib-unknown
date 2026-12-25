// SPDX-License-Identifier: MPL-2.0

//! 运行时内存镜像的 Mach-O 头、依赖与 Export Trie 零分配解析。

use lib_unknown_polymorphism::poly;

use crate::reader::ReadAt;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

const MAX_LOAD_COMMANDS: usize = 4096;
const MAX_SIZEOFCMDS: usize = 8 * 1024 * 1024;
const MAX_NAME_LEN: usize = 4096;
const MAX_TRIE_SIZE: usize = 32 * 1024 * 1024;
const MAX_TRIE_STEPS: usize = 4096;
const MAX_EDGE_LEN: usize = 4096;
const MAX_REEXPORT_ALIAS: usize = 128;

/// 内存中的 Mach-O 镜像关键位置。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryImage {
    /// 镜像头运行时地址。
    pub header: u64,
    /// Export Trie 运行时地址。
    pub export_trie: u64,
    /// Export Trie 字节长度。
    pub export_size: usize,
    /// `__TEXT` 未滑动虚拟地址。
    pub text_vmaddr: u64,
    /// `__TEXT` 虚拟大小。
    pub text_vmsize: u64,
}

/// Export Trie 查询结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachExport {
    /// 直接地址（普通导出/Absolute/Function Variant/Stub）。
    Address(u64),
    /// Stub + Resolver 形式（resolver 需要调用方按 ABI 调用后取得最终地址）。
    Resolver {
        /// resolver 运行时地址。
        resolver: u64,
        /// stub 运行时地址（resolver 返回 0 时的回退）。
        stub: u64,
    },
    /// Re-export：需要调用方按依赖序号与别名继续解析。
    Reexport {
        /// 依赖库 ordinal（1-based）。
        ordinal: u64,
        /// 别名长度（0 表示沿用原名）。
        alias_len: usize,
        /// 别名缓冲区内容。
        alias: [u8; MAX_REEXPORT_ALIAS],
    },
}

fn read_u8_off<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u8> {
    let mut buf = [0u8; 1];
    (reader.read(offset, &mut buf)? == 1).then_some(buf[0])
}

fn read_u32_off<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u32> {
    let mut buf = [0u8; 4];
    (reader.read(offset, &mut buf)? == 4).then_some(u32::from_le_bytes(buf))
}

fn read_u64_off<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    (reader.read(offset, &mut buf)? == 8).then_some(u64::from_le_bytes(buf))
}

fn read_uleb_off<R: ReadAt + ?Sized>(reader: &R, mut cursor: u64, end: u64) -> Option<(u64, u64)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if cursor >= end {
            return None;
        }
        let byte = read_u8_off(reader, cursor)?;
        cursor = cursor.checked_add(1)?;
        let low = u64::from(byte & 0x7f);
        if shift >= 64 || low > (u64::MAX >> shift) {
            return None;
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Some((result, cursor));
        }
        shift = shift.checked_add(7)?;
    }
    None
}

fn segname_eq<R: ReadAt + ?Sized>(reader: &R, cmd_offset: u64, name: &[u8]) -> bool {
    if name.len() > 16 {
        return false;
    }
    let Some(base) = cmd_offset.checked_add(8) else {
        return false;
    };
    for index in 0..16u64 {
        let Some(byte) = read_u8_off(reader, base.wrapping_add(index)) else {
            return false;
        };
        let expected = if (index as usize) < name.len() {
            name[index as usize]
        } else {
            0
        };
        if byte != expected {
            return false;
        }
    }
    true
}

fn is_dependency_command(cmd: u32) -> bool {
    matches!(
        cmd,
        LC_LOAD_DYLIB
            | LC_LOAD_WEAK_DYLIB
            | LC_REEXPORT_DYLIB
            | LC_LOAD_UPWARD_DYLIB
            | LC_LAZY_LOAD_DYLIB
    )
}

fn command_bounds<R: ReadAt + ?Sized>(
    reader: &R,
    cursor: u64,
    cmd_end: u64,
    remaining_commands: usize,
) -> Option<(u32, usize, u64)> {
    if remaining_commands == 0 || cursor.checked_add(8)? > cmd_end {
        return None;
    }
    let cmd = read_u32_off(reader, cursor)?;
    let cmdsize = read_u32_off(reader, cursor.checked_add(4)?)? as usize;
    if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
        return None;
    }
    let next = cursor.checked_add(cmdsize as u64)?;
    if next > cmd_end {
        return None;
    }
    Some((cmd, cmdsize, next))
}

/// 解析内存中的 Mach-O 64 位镜像头与 load command，定位 Export Trie。
#[must_use]
#[poly]
pub fn parse_memory_image<R: ReadAt + ?Sized>(reader: &R, header: u64) -> Option<MemoryImage> {
    if read_u32_off(reader, 0)? != MH_MAGIC_64 {
        return None;
    }
    let ncmds = read_u32_off(reader, 16)? as usize;
    let sizeofcmds = read_u32_off(reader, 20)? as usize;
    if ncmds == 0 || ncmds > MAX_LOAD_COMMANDS || sizeofcmds > MAX_SIZEOFCMDS {
        return None;
    }
    let cmd_end = 32u64.checked_add(sizeofcmds as u64)?;
    let mut cursor = 32u64;
    let mut text_vmaddr = None;
    let mut text_vmsize = None;
    let mut linkedit_vmaddr = None;
    let mut linkedit_fileoff = None;
    let mut export_off = None;
    let mut export_size = None;
    for _ in 0..ncmds {
        let (cmd, cmdsize, next) = command_bounds(reader, cursor, cmd_end, ncmds)?;
        if cmd == LC_SEGMENT_64 {
            if cmdsize < 72 {
                return None;
            }
            if segname_eq(reader, cursor, b"__TEXT") {
                text_vmaddr = Some(read_u64_off(reader, cursor.checked_add(24)?)?);
                text_vmsize = Some(read_u64_off(reader, cursor.checked_add(32)?)?);
            } else if segname_eq(reader, cursor, b"__LINKEDIT") {
                linkedit_vmaddr = Some(read_u64_off(reader, cursor.checked_add(24)?)?);
                linkedit_fileoff = Some(read_u64_off(reader, cursor.checked_add(40)?)?);
            }
        } else if cmd == LC_DYLD_EXPORTS_TRIE && cmdsize >= 16 {
            let off = read_u32_off(reader, cursor.checked_add(8)?)? as u64;
            let size = read_u32_off(reader, cursor.checked_add(12)?)? as usize;
            if size != 0 {
                export_off = Some(off);
                export_size = Some(size);
            }
        } else if (cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) && cmdsize >= 48 {
            let off = read_u32_off(reader, cursor.checked_add(40)?)? as u64;
            let size = read_u32_off(reader, cursor.checked_add(44)?)? as usize;
            if size != 0 && export_size.is_none() {
                export_off = Some(off);
                export_size = Some(size);
            }
        }
        cursor = next;
    }
    if cursor != cmd_end {
        return None;
    }
    let text_vmaddr = text_vmaddr?;
    let text_vmsize = text_vmsize?;
    let linkedit_vmaddr = linkedit_vmaddr?;
    let linkedit_fileoff = linkedit_fileoff?;
    let export_off = export_off?;
    let export_size = export_size?;
    if export_size == 0 || export_size > MAX_TRIE_SIZE {
        return None;
    }
    let slide = header.wrapping_sub(text_vmaddr);
    let linkedit_base = slide
        .wrapping_add(linkedit_vmaddr)
        .wrapping_sub(linkedit_fileoff);
    let export_trie = linkedit_base.wrapping_add(export_off);
    if export_trie == 0 {
        return None;
    }
    Some(MemoryImage {
        header,
        export_trie,
        export_size,
        text_vmaddr,
        text_vmsize,
    })
}

/// 读取第 `ordinal`（0-based）个依赖库的 install name 到调用方缓冲区。
///
/// 返回名称长度（不含 NUL）；`ordinal` 越界、命令畸形或名称超出 `out` 时返回
/// `None`。
#[must_use]
#[poly]
pub fn read_dependency_into<R: ReadAt + ?Sized>(
    reader: &R,
    ordinal: usize,
    out: &mut [u8],
) -> Option<usize> {
    if out.is_empty() || ordinal >= 512 {
        return None;
    }
    if read_u32_off(reader, 0)? != MH_MAGIC_64 {
        return None;
    }
    let ncmds = read_u32_off(reader, 16)? as usize;
    let sizeofcmds = read_u32_off(reader, 20)? as usize;
    if ncmds == 0 || ncmds > MAX_LOAD_COMMANDS || sizeofcmds > MAX_SIZEOFCMDS {
        return None;
    }
    let cmd_end = 32u64.checked_add(sizeofcmds as u64)?;
    let mut cursor = 32u64;
    let mut dependency_index = 0usize;
    for _ in 0..ncmds {
        let (cmd, cmdsize, next) = command_bounds(reader, cursor, cmd_end, ncmds)?;
        if is_dependency_command(cmd) {
            if dependency_index == ordinal {
                if cmdsize < 24 {
                    return None;
                }
                let name_offset = read_u32_off(reader, cursor.checked_add(8)?)? as usize;
                if name_offset < 24 || name_offset >= cmdsize {
                    return None;
                }
                let mut start = cursor.checked_add(name_offset as u64)?;
                let limit = cmdsize - name_offset;
                let max = limit.min(out.len());
                for (index, slot) in out.iter_mut().enumerate().take(max) {
                    let byte = read_u8_off(reader, start)?;
                    if byte == 0 {
                        return Some(index);
                    }
                    *slot = byte;
                    start = start.checked_add(1)?;
                }
                return None;
            }
            dependency_index += 1;
        }
        cursor = next;
    }
    None
}

#[derive(Clone, Copy)]
struct NodeInfo {
    terminal_start: u64,
    terminal_size: usize,
}

fn read_node<R: ReadAt + ?Sized>(
    reader: &R,
    node: u64,
    trie_end: u64,
) -> Option<(NodeInfo, u64, usize)> {
    if node >= trie_end {
        return None;
    }
    let (terminal_size, cursor) = read_uleb_off(reader, node, trie_end)?;
    let terminal_size = usize::try_from(terminal_size).ok()?;
    let terminal_start = cursor;
    let terminal_end = terminal_start.checked_add(terminal_size as u64)?;
    if terminal_end >= trie_end {
        return None;
    }
    let children_count = usize::from(read_u8_off(reader, terminal_end)?);
    let children_start = terminal_end.checked_add(1)?;
    if children_start > trie_end {
        return None;
    }
    let _ = cursor;
    Some((
        NodeInfo {
            terminal_start,
            terminal_size,
        },
        children_start,
        children_count,
    ))
}

fn match_edge<R: ReadAt + ?Sized>(
    reader: &R,
    trie_size: u64,
    children_start: u64,
    children_count: usize,
    trie_end: u64,
    want: &[u8],
    leading_underscore: bool,
) -> Option<(usize, u64)> {
    let mut cursor = children_start;
    let max_label_len = if leading_underscore {
        want.len().saturating_add(1)
    } else {
        want.len()
    };
    for _ in 0..children_count {
        if cursor >= trie_end {
            return None;
        }
        let label_start = cursor;
        let mut label_len = 0usize;
        loop {
            if cursor >= trie_end || label_len > MAX_EDGE_LEN {
                return None;
            }
            let byte = read_u8_off(reader, cursor)?;
            cursor = cursor.checked_add(1)?;
            if byte == 0 {
                break;
            }
            label_len += 1;
        }
        let (child_offset, next) = read_uleb_off(reader, cursor, trie_end)?;
        cursor = next;
        if label_len == 0 || label_len > max_label_len {
            continue;
        }
        let want_offset = usize::from(leading_underscore);
        if leading_underscore && read_u8_off(reader, label_start)? != b'_' {
            continue;
        }
        let mut matches = true;
        let start_index = usize::from(leading_underscore);
        for index in start_index..label_len {
            let byte = read_u8_off(reader, label_start.checked_add(index as u64)?)?;
            if byte != want[index - want_offset] {
                matches = false;
                break;
            }
        }
        if matches {
            if child_offset == 0 || child_offset >= trie_size {
                return None;
            }
            return Some((label_len - want_offset, child_offset));
        }
    }
    None
}

fn cstr_bytes_into<R: ReadAt + ?Sized>(
    reader: &R,
    start: u64,
    end: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut cursor = start;
    let mut len = 0usize;
    while cursor < end {
        let byte = read_u8_off(reader, cursor)?;
        cursor = cursor.checked_add(1)?;
        if byte == 0 {
            return Some(len);
        }
        if len >= out.len() {
            return None;
        }
        out[len] = byte;
        len += 1;
    }
    None
}

fn parse_terminal<R: ReadAt + ?Sized>(
    reader: &R,
    image_header: u64,
    payload_start: u64,
    payload_end: u64,
    name: &[u8],
) -> Option<MachExport> {
    let (flags, mut cursor) = read_uleb_off(reader, payload_start, payload_end)?;
    if flags >> 6 != 0 {
        return None;
    }
    let kind = flags & 0x03;
    if kind == 0x01 || kind == 0x03 {
        return None;
    }
    if kind == 0x02 {
        let (address, _) = read_uleb_off(reader, cursor, payload_end)?;
        return (address != 0).then_some(MachExport::Address(address));
    }
    if flags & 0x08 != 0 {
        let (ordinal, next) = read_uleb_off(reader, cursor, payload_end)?;
        cursor = next;
        if ordinal == 0 {
            return None;
        }
        let mut alias = [0u8; MAX_REEXPORT_ALIAS];
        let alias_len = cstr_bytes_into(reader, cursor, payload_end, &mut alias)?;
        let _ = name;
        return Some(MachExport::Reexport {
            ordinal,
            alias_len,
            alias,
        });
    }
    if flags & 0x20 != 0 {
        let (address, _next) = read_uleb_off(reader, cursor, payload_end)?;
        let _ = read_uleb_off(reader, _next, payload_end)?;
        return Some(MachExport::Address(image_header.wrapping_add(address)));
    }
    if flags & 0x10 != 0 {
        let (stub, next) = read_uleb_off(reader, cursor, payload_end)?;
        let (resolver, _) = read_uleb_off(reader, next, payload_end)?;
        if resolver == 0 {
            return Some(MachExport::Address(image_header.wrapping_add(stub)));
        }
        return Some(MachExport::Resolver {
            resolver: image_header.wrapping_add(resolver),
            stub: image_header.wrapping_add(stub),
        });
    }
    let (offset, _) = read_uleb_off(reader, cursor, payload_end)?;
    Some(MachExport::Address(image_header.wrapping_add(offset)))
}

/// 在 Export Trie 中查找符号。
///
/// `trie_reader` 的偏移从 trie 起点计算；`trie_size` 为 trie 字节数；
/// `image_header` 为 Mach-O 头运行时地址（用于把导出偏移换算为绝对地址）。
/// `implicit_underscore` 为真时允许先消费根节点的 `b'_'` 边。
#[must_use]
#[poly]
pub fn lookup_export<R: ReadAt + ?Sized>(
    trie_reader: &R,
    trie_size: usize,
    image_header: u64,
    name: &[u8],
    implicit_underscore: bool,
) -> Option<MachExport> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || trie_size == 0 {
        return None;
    }
    let trie_end = trie_size as u64;
    let mut node = 0u64;
    let mut want = name;
    let mut need_underscore = implicit_underscore;
    for _ in 0..MAX_TRIE_STEPS {
        if node >= trie_end {
            return None;
        }
        let (info, children_start, children_count) = read_node(trie_reader, node, trie_end)?;
        if !need_underscore && want.is_empty() {
            if info.terminal_size == 0 {
                return None;
            }
            let payload_end = info.terminal_start.checked_add(info.terminal_size as u64)?;
            return parse_terminal(
                trie_reader,
                image_header,
                info.terminal_start,
                payload_end,
                name,
            );
        }
        let (matched, child_offset) = match_edge(
            trie_reader,
            trie_end,
            children_start,
            children_count,
            trie_end,
            want,
            need_underscore,
        )?;
        need_underscore = false;
        want = want.get(matched..)?;
        node = child_offset;
    }
    None
}

/// 判断 Export Trie 是否包含指定名称（不解析 terminal payload）。
#[must_use]
#[poly]
pub fn contains_export<R: ReadAt + ?Sized>(
    trie_reader: &R,
    trie_size: usize,
    name: &[u8],
    implicit_underscore: bool,
) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN || trie_size == 0 {
        return false;
    }
    let trie_end = trie_size as u64;
    let mut node = 0u64;
    let mut want = name;
    let mut need_underscore = implicit_underscore;
    for _ in 0..MAX_TRIE_STEPS {
        if node >= trie_end {
            return false;
        }
        let Some((info, children_start, children_count)) = read_node(trie_reader, node, trie_end)
        else {
            return false;
        };
        if !need_underscore && want.is_empty() {
            return info.terminal_size != 0;
        }
        let Some((matched, child_offset)) = match_edge(
            trie_reader,
            trie_end,
            children_start,
            children_count,
            trie_end,
            want,
            need_underscore,
        ) else {
            return false;
        };
        need_underscore = false;
        let Some(rest) = want.get(matched..) else {
            return false;
        };
        want = rest;
        node = child_offset;
    }
    false
}
