// SPDX-License-Identifier: MPL-2.0

//! Mach-O Export Trie 遍历与 terminal payload 解析。
//!
//! Export Trie 是一个紧凑的前缀字典树：每个节点以 ULEB128 `terminal_size`
//! 开头，其后是 terminal payload、1 字节子节点数，以及若干
//! `(NUL 结尾边标签, ULEB128 child_offset)`。`child_offset` 相对于整个 trie
//! 起点，而不是当前节点。
//!
//! 本模块处理普通导出、TLS 拒绝、Absolute、Re-export 转发与
//! Stub/Resolver（等价于 ELF `STT_GNU_IFUNC`），并对畸形数据设置步数与深度
//! 上限。

use super::macho;
use super::macho_image::{Image, ImageTable};
use crate::resolve::utils::c_bytes;

/// 单次查找允许访问的最大节点数。
const MAX_TRIE_STEPS: usize = 4096;
/// Re-export 递归深度上限。
const MAX_REEXPORT_DEPTH: usize = 8;
/// 单条边标签长度上限。
const MAX_EDGE_LEN: usize = macho::MAX_NAME_LEN;

/// 在镜像的 Export Trie 中查找符号。
///
/// `implicit_underscore` 为 `true` 时，先消费根节点的 `b'_'` 边再匹配
/// `name`，用于把 Linux 风格的 `getpid` 映射到 Mach-O 的 `_getpid`。
pub(crate) fn lookup(
    table: &ImageTable,
    image: &Image,
    name: &[u8],
    implicit_underscore: bool,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_REEXPORT_DEPTH
        || name.is_empty()
        || name.len() > macho::MAX_NAME_LEN
        || image.export_size == 0
    {
        return None;
    }

    let trie_start = image.export_trie;
    let trie_end = trie_start.checked_add(image.export_size)?;
    let mut node = trie_start;
    let mut want = name;
    let mut need_underscore = implicit_underscore;

    for _ in 0..MAX_TRIE_STEPS {
        if node >= trie_end {
            return None;
        }
        // SAFETY: `node` 来自 trie 起点或已校验的 child_offset，位于 trie 区间内。
        let (terminal_start, terminal_size, children_start, children_count) =
            unsafe { read_node(node, trie_end)? };

        if !need_underscore && want.is_empty() {
            if terminal_size == 0 {
                return None;
            }
            let payload_end = terminal_start.checked_add(terminal_size)?;
            // SAFETY: `terminal_start..payload_end` 位于 trie 区间内。
            return unsafe {
                parse_terminal(
                    table,
                    image,
                    terminal_start,
                    payload_end,
                    name,
                    implicit_underscore,
                    depth,
                )
            };
        }

        // SAFETY: `children_start..trie_end` 已由 `read_node` 校验。
        let (matched, child) = unsafe {
            match_edge(
                trie_start,
                children_start,
                children_count,
                trie_end,
                want,
                need_underscore,
            )?
        };
        need_underscore = false;
        want = &want[matched..];
        node = child;
    }

    None
}

/// 仅判断导出 Trie 是否包含指定名称，不解析 terminal payload。
///
/// 自动加载前的文件预筛选使用该函数：只要 Trie 中存在该名称就认为候选库
/// 可能导出目标符号，避免为每个系统库执行 dyld 构造器。
#[cfg(feature = "sys-auto-open")]
pub(crate) fn contains(image: &Image, name: &[u8], implicit_underscore: bool) -> bool {
    if name.is_empty() || name.len() > macho::MAX_NAME_LEN || image.export_size == 0 {
        return false;
    }
    let trie_start = image.export_trie;
    let Some(trie_end) = trie_start.checked_add(image.export_size) else {
        return false;
    };
    let mut node = trie_start;
    let mut want = name;
    let mut need_underscore = implicit_underscore;

    for _ in 0..MAX_TRIE_STEPS {
        if node >= trie_end {
            return false;
        }
        // SAFETY: `node` 来自 trie 起点或 child_offset，位于 trie 区间内。
        let Some((_, terminal_size, children_start, children_count)) =
            (unsafe { read_node(node, trie_end) })
        else {
            return false;
        };
        if !need_underscore && want.is_empty() {
            return terminal_size != 0;
        }
        // SAFETY: 节点与区间已校验。
        let Some((matched, child)) = (unsafe {
            match_edge(
                trie_start,
                children_start,
                children_count,
                trie_end,
                want,
                need_underscore,
            )
        }) else {
            return false;
        };
        need_underscore = false;
        want = &want[matched..];
        node = child;
    }
    false
}

/// 读取一个 trie 节点，返回 `(terminal_payload_start, terminal_size,
/// children_start, children_count)`。
///
/// # Safety
///
/// `node..trie_end` 必须位于已映射的导出 trie 内。
unsafe fn read_node(node: usize, trie_end: usize) -> Option<(usize, usize, usize, usize)> {
    if node >= trie_end {
        return None;
    }
    // SAFETY: `node < trie_end`，调用方保证 trie 区间可读。
    let (terminal_size, terminal_start) = unsafe { macho::uleb(node, trie_end)? };
    let terminal_size = usize::try_from(terminal_size).ok()?;
    let terminal_end = terminal_start.checked_add(terminal_size)?;
    if terminal_end >= trie_end {
        // 节点末尾必须至少保留 1 字节 child_count。
        return None;
    }
    // SAFETY: `terminal_end < trie_end`，child_count 字节可读。
    let children_count = usize::from(unsafe { macho::read_u8(terminal_end) });
    let children_start = terminal_end.checked_add(1)?;
    if children_start > trie_end {
        return None;
    }
    Some((
        terminal_start,
        terminal_size,
        children_start,
        children_count,
    ))
}

/// 在子节点列表中查找标签匹配 `want` 前缀的边，返回 `(matched_len, child_addr)`。
///
/// 不匹配的边也会被完整扫描并跳过其 child_offset，保证可以继续检查后续边。
///
/// # Safety
///
/// `children_start..trie_end` 必须位于已映射的导出 trie 内，`trie_start` 为该
/// trie 的起始地址。
unsafe fn match_edge(
    trie_start: usize,
    children_start: usize,
    children_count: usize,
    trie_end: usize,
    want: &[u8],
    leading_underscore: bool,
) -> Option<(usize, usize)> {
    let mut cursor = children_start;
    let max_label_len = if leading_underscore {
        want.len().saturating_add(1)
    } else {
        want.len()
    };

    for _ in 0..children_count {
        let label_start = cursor;
        let mut label_len = 0usize;

        loop {
            if cursor >= trie_end || label_len > MAX_EDGE_LEN {
                return None;
            }
            // SAFETY: `cursor < trie_end`，边标签字节可读。
            let byte = unsafe { macho::read_u8(cursor) };
            cursor = cursor.wrapping_add(1);
            if byte == 0 {
                break;
            }
            label_len += 1;
        }

        // SAFETY: `cursor..trie_end` 为 child_offset 的 ULEB128。
        let (child_offset, next) = unsafe { macho::uleb(cursor, trie_end)? };
        cursor = next;

        if label_len == 0 || label_len > max_label_len {
            continue;
        }

        let mut matches = true;
        let mut index = 0usize;
        if leading_underscore {
            // SAFETY: `label_len >= 1`，首字节位于本节点内。
            if unsafe { macho::read_u8(label_start) } != b'_' {
                continue;
            }
            index = 1;
        }
        let want_offset = usize::from(leading_underscore);
        while index < label_len {
            // SAFETY: `index < label_len`，标签字节位于本节点内。
            let byte = unsafe { macho::read_u8(label_start.wrapping_add(index)) };
            if byte != want[index - want_offset] {
                matches = false;
                break;
            }
            index += 1;
        }

        if matches {
            let child_offset = usize::try_from(child_offset).ok()?;
            let trie_size = trie_end.wrapping_sub(trie_start);
            if child_offset == 0 || child_offset >= trie_size {
                return None;
            }
            return Some((
                label_len - want_offset,
                trie_start.wrapping_add(child_offset),
            ));
        }
    }

    None
}

/// 解析 terminal payload。
///
/// # Safety
///
/// `payload..payload_end` 必须位于已映射的导出 trie 内。
unsafe fn parse_terminal(
    table: &ImageTable,
    image: &Image,
    payload: usize,
    payload_end: usize,
    name: &[u8],
    implicit_underscore: bool,
    depth: usize,
) -> Option<usize> {
    // SAFETY: 调用方保证 terminal payload 区间可读。
    let (flags, cursor) = unsafe { macho::uleb(payload, payload_end)? };
    if flags >> 6 != 0 {
        return None;
    }

    let kind = flags & macho::EXPORT_SYMBOL_FLAGS_KIND_MASK;
    if kind == macho::EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL || kind == 0x03 {
        // TLS 的值是模块相对描述符，不是可调用地址；kind == 3 为保留值。
        return None;
    }
    if kind == macho::EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE {
        // SAFETY: `cursor..payload_end` 为 Absolute 地址的 ULEB128。
        let (address, _) = unsafe { macho::uleb(cursor, payload_end)? };
        let address = usize::try_from(address).ok()?;
        return (address != 0).then_some(address);
    }

    if flags & macho::EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
        // 字段顺序：flags, ordinal, NUL 结尾 import name。
        // SAFETY: `cursor..payload_end` 为 ordinal 的 ULEB128。
        let (ordinal, cursor) = unsafe { macho::uleb(cursor, payload_end)? };
        let ordinal = usize::try_from(ordinal).ok()?;
        if ordinal == 0 {
            return None;
        }
        let max_alias_len = payload_end.saturating_sub(cursor);
        // SAFETY: 别名位于 terminal payload 内，`c_bytes` 不会越过 payload_end。
        let alias = unsafe { c_bytes(cursor as *const u8, max_alias_len)? };

        // SAFETY: `ordinal - 1` 由调用方保证在当前镜像依赖库范围内时才会读取。
        let dependency = unsafe { image.dependency(ordinal - 1)? };
        let target = table.find_by_path(dependency)?;

        let (target_name, target_implicit) = if alias.is_empty() {
            (name, implicit_underscore)
        } else {
            (alias, false)
        };
        return lookup(table, &target, target_name, target_implicit, depth + 1);
    }

    if flags & macho::EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT != 0 {
        // 字段顺序：flags, address(stub), tableIndex。
        // SAFETY: `cursor..payload_end` 为两个 ULEB128。
        let (address, cursor) = unsafe { macho::uleb(cursor, payload_end)? };
        // SAFETY: `cursor..payload_end` 为 tableIndex 的 ULEB128。
        let (_table_index, _) = unsafe { macho::uleb(cursor, payload_end)? };
        let address = usize::try_from(address).ok()?;
        return Some(image.header.wrapping_add(address));
    }

    if flags & macho::EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
        // 字段顺序：flags, stub_offset, resolver_offset。
        // SAFETY: `cursor..payload_end` 为两个 ULEB128。
        let (stub, cursor) = unsafe { macho::uleb(cursor, payload_end)? };
        // SAFETY: `cursor..payload_end` 为 resolver_offset 的 ULEB128。
        let (resolver, _) = unsafe { macho::uleb(cursor, payload_end)? };
        let stub = usize::try_from(stub).ok()?;
        let resolver = usize::try_from(resolver).ok()?;
        if resolver == 0 {
            return Some(image.header.wrapping_add(stub));
        }

        let resolver_address = image.header.wrapping_add(resolver);
        // SAFETY: `STUB_AND_RESOLVER` 的 resolver 是 dyld 导出的无参解析器，
        // ABI 为 `void *(*)(void)`；调用方保证镜像已完成重定位。
        let resolver: unsafe extern "C" fn() -> usize =
            unsafe { core::mem::transmute(resolver_address) };
        // SAFETY: 同上，解析器返回最终实现地址。
        let resolved = unsafe { resolver() };
        return if resolved != 0 {
            Some(resolved)
        } else {
            Some(image.header.wrapping_add(stub))
        };
    }

    // SAFETY: `cursor..payload_end` 为普通导出 offset 的 ULEB128。
    let (offset, _) = unsafe { macho::uleb(cursor, payload_end)? };
    let offset = usize::try_from(offset).ok()?;
    Some(image.header.wrapping_add(offset))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::super::macho_image::{Image, ImageTable};
    use super::{lookup, macho};
    use alloc::vec;
    use alloc::vec::Vec;

    fn image_for(trie: &[u8], header: usize) -> Image {
        Image {
            header,
            export_trie: trie.as_ptr() as usize,
            export_size: trie.len(),
        }
    }

    fn empty_table() -> ImageTable {
        ImageTable::empty_for_test()
    }

    fn push_uleb(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    /// 构造 `root --_--> node --<edge>--> terminal` 的小 trie。
    fn single_symbol_trie(edge: &[u8], terminal_payload: &[u8]) -> Vec<u8> {
        assert!(edge.len() < 100);
        let mut out = Vec::new();

        // root 节点：terminal_size=0, child_count=1, edge="_", child_offset=5。
        let child_offset = 5u8;
        // child 节点长度 = 1(terminal_size) + 1(child_count) + edge.len()+1(NUL) + 1(offset)。
        let grandchild_offset = (5 + edge.len() + 4) as u8;
        out.push(0);
        out.push(1);
        out.extend_from_slice(b"_\0");
        out.push(child_offset);

        out.push(0);
        out.push(1);
        out.extend_from_slice(edge);
        out.push(0);
        out.push(grandchild_offset);

        push_uleb(&mut out, terminal_payload.len() as u64);
        out.extend_from_slice(terminal_payload);
        out.push(0);
        out
    }

    #[test]
    fn resolves_regular_export_with_implicit_underscore() {
        let mut payload = Vec::new();
        push_uleb(&mut payload, 0);
        push_uleb(&mut payload, 0x123);
        let trie = single_symbol_trie(b"getpid", &payload);
        let image = image_for(&trie, 0x1000);
        assert_eq!(
            lookup(&empty_table(), &image, b"getpid", true, 0),
            Some(0x1123)
        );
        assert_eq!(lookup(&empty_table(), &image, b"getpid", false, 0), None);
    }

    #[test]
    fn rejects_thread_local_and_supports_absolute() {
        let mut tls = Vec::new();
        push_uleb(&mut tls, macho::EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL);
        push_uleb(&mut tls, 0x10);
        let tls_trie = single_symbol_trie(b"errno", &tls);
        let tls_image = image_for(&tls_trie, 0x1000);
        assert_eq!(lookup(&empty_table(), &tls_image, b"errno", true, 0), None);

        let mut absolute = Vec::new();
        push_uleb(&mut absolute, macho::EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
        push_uleb(&mut absolute, 0x1234);
        let absolute_trie = single_symbol_trie(b"absolute", &absolute);
        let absolute_image = image_for(&absolute_trie, 0x1000);
        assert_eq!(
            lookup(&empty_table(), &absolute_image, b"absolute", true, 0),
            Some(0x1234)
        );
    }

    #[test]
    fn resolves_compressed_leading_underscore_edge() {
        let mut payload = Vec::new();
        push_uleb(&mut payload, 0);
        push_uleb(&mut payload, 0x200);

        let mut trie = Vec::new();
        let edge = b"_getpid";
        // root 节点：terminal_size=0, child_count=1, edge="_getpid\0", child_offset
        let child_offset = (1 + 1 + edge.len() + 1 + 1) as u8;
        trie.push(0);
        trie.push(1);
        trie.extend_from_slice(edge);
        trie.push(0);
        trie.push(child_offset);

        push_uleb(&mut trie, payload.len() as u64);
        trie.extend_from_slice(&payload);
        trie.push(0);

        let image = image_for(&trie, 0x1000);
        assert_eq!(
            lookup(&empty_table(), &image, b"getpid", true, 0),
            Some(0x1200)
        );
    }

    #[test]
    fn rejects_malformed_trie() {
        let trie = vec![0u8; 1];
        let image = image_for(&trie, 0x1000);
        assert_eq!(lookup(&empty_table(), &image, b"missing", true, 0), None);
    }
}
