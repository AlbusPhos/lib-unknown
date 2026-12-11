// SPDX-License-Identifier: MPL-2.0

//! Windows API Set（`api-ms-*` / `ext-ms-*`）Schema v6 零导入解析。
//!
//! 通过读取 `PEB.ApiSetMap` 指向的 `API_SET_NAMESPACE`（Windows 10/11 统一采用
//! Schema Version 6），在有序哈希表上二分查找并将虚拟契约名重定向到真实宿主
//! 物理 DLL（如 `kernelbase.dll`、`ntdll.dll`）。
//!
//! 全链路严格校验 `API_SET_NAMESPACE.Size` 与偏移边界，支持父模块特定覆盖
//! （`ValueCount > 1`）并防止自引用循环；旧系统（非 v6）或可选契约未实现
//! （`ValueCount == 0`）时安全返回 `None`。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::peb::{current_peb, utf16_eq_ignore_case};
use crate::resolve::utils::{eq_bytes_ignore_ascii_case, read_unaligned};

/// `API_SET_NAMESPACE` 头部大小（`0x1C` 字节）。
const HEADER_SIZE: usize = 0x1c;
/// `API_SET_HASH_ENTRY` 单个条目大小（`0x08` 字节）。
const HASH_ENTRY_SIZE: usize = 0x08;
/// `API_SET_NAMESPACE_ENTRY` 单个条目大小（`0x18` 字节）。
const NS_ENTRY_SIZE: usize = 0x18;
/// `API_SET_VALUE_ENTRY` 单个条目大小（`0x14` 字节）。
const VALUE_ENTRY_SIZE: usize = 0x14;

/// 防御异常头部导致过长遍历的条目数上限。
const MAX_ENTRIES: usize = 65_536;
/// 单个契约的宿主映射条目数上限。
const MAX_VALUES: usize = 256;

/// 从当前进程 PEB 读取 `ApiSetMap` 基址。
///
/// - 64 位进程（`x86_64` / `aarch64`）：`PEB + 0x68`
/// - 32 位进程（`x86`，含 WoW64）：`PEB + 0x38`
#[inline]
pub(crate) fn current_api_set_map() -> usize {
    let peb = current_peb();
    if peb == 0 {
        return 0;
    }
    #[cfg(target_pointer_width = "64")]
    const API_SET_MAP_OFFSET: usize = 0x68;
    #[cfg(target_pointer_width = "32")]
    const API_SET_MAP_OFFSET: usize = 0x38;

    // SAFETY: `peb` 来自当前线程 TEB，读取 `PEB.ApiSetMap` 在进程生命周期内有效。
    unsafe { read_unaligned::<usize>(peb.wrapping_add(API_SET_MAP_OFFSET)) }
}

/// 判断模块名是否属于 Windows API Set 虚拟契约（`api-ms-` 或 `ext-ms-`）。
#[inline]
pub(crate) fn is_api_set(mod_name: &[u8]) -> bool {
    if mod_name.len() < 7 {
        return false;
    }
    eq_bytes_ignore_ascii_case(&mod_name[..7], b"api-ms-")
        || eq_bytes_ignore_ascii_case(&mod_name[..7], b"ext-ms-")
}

/// 解析 API Set 契约名，返回宿主 DLL 在内存中的 UTF-16LE 切片 `(ptr, u16_len)`。
///
/// `parent` 为发起导出转发的当前模块名（UTF-16LE，含 `.dll`），用于匹配
/// `ValueCount > 1` 时的父模块特定覆盖，并在解析结果仍指向 `parent` 自身时提前短路。
#[poly(inline = 0.2)]
pub(crate) fn resolve_api_set(
    contract: &[u8],
    parent: Option<(*const u16, usize)>,
) -> Option<(*const u16, usize)> {
    let map_base = current_api_set_map();
    resolve_in_namespace(map_base, contract, parent)
}

/// 在给定 `API_SET_NAMESPACE`（Schema v6）内存块中查找契约对应的宿主 DLL。
#[poly(inline = 0.2)]
fn resolve_in_namespace(
    map_base: usize,
    contract: &[u8],
    parent: Option<(*const u16, usize)>,
) -> Option<(*const u16, usize)> {
    if map_base == 0 || !is_api_set(contract) {
        return None;
    }

    // 1. 规范化契约名：去除可选的 `.dll` 后缀。
    let stem = if contract.len() > 4
        && eq_bytes_ignore_ascii_case(&contract[contract.len() - 4..], b".dll")
    {
        &contract[..contract.len() - 4]
    } else {
        contract
    };

    // 2. 截取最后一个 `-` 之前的前缀用于哈希（如 `api-ms-win-core-heap-l1-1-0` -> `...-l1-1`）。
    //    同时要求版本尾段非空，过滤 `api-ms-win-` 等畸形名称。
    let last_dash = stem.iter().rposition(|&b| b == b'-')?;
    let hashed_prefix = &stem[..last_dash];
    let version_suffix = &stem[last_dash + 1..];
    if hashed_prefix.is_empty() || version_suffix.is_empty() {
        return None;
    }

    // 3. 读取并校验 `API_SET_NAMESPACE` 头部（Schema Version 6）。
    // SAFETY: `map_base` 非空，先读取前 8 字节（Version, Size）再按 `total_size` 校验其余字段。
    let version = unsafe { read_unaligned::<u32>(map_base) };
    if version != 6 {
        return None;
    }
    // SAFETY: 同上，`Size` 位于 `+0x04`。
    let total_size = unsafe { read_unaligned::<u32>(map_base.wrapping_add(0x04)) } as usize;
    if total_size < HEADER_SIZE {
        return None;
    }

    // SAFETY: 已校验 `total_size >= HEADER_SIZE (0x1C)`。
    let count = unsafe { read_unaligned::<u32>(map_base.wrapping_add(0x0c)) } as usize;
    // SAFETY: 同上。
    let entry_offset = unsafe { read_unaligned::<u32>(map_base.wrapping_add(0x10)) } as usize;
    // SAFETY: 同上。
    let hash_offset = unsafe { read_unaligned::<u32>(map_base.wrapping_add(0x14)) } as usize;
    // SAFETY: 同上。
    let hash_factor = unsafe { read_unaligned::<u32>(map_base.wrapping_add(0x18)) };

    if count == 0 || count > MAX_ENTRIES {
        return None;
    }
    let hash_bytes = count.checked_mul(HASH_ENTRY_SIZE)?;
    let entry_bytes = count.checked_mul(NS_ENTRY_SIZE)?;
    if !in_bounds(hash_offset, hash_bytes, total_size)
        || !in_bounds(entry_offset, entry_bytes, total_size)
    {
        return None;
    }

    // 4. 计算与 Windows 一致的小写乘法累加哈希。
    let mut target_hash = 0u32;
    for &b in hashed_prefix {
        target_hash = target_hash
            .wrapping_mul(hash_factor)
            .wrapping_add(u32::from(b.to_ascii_lowercase()));
    }

    // 5. 在有序 `API_SET_HASH_ENTRY` 表上二分查找下界。
    let hash_table = map_base.wrapping_add(hash_offset);
    let entry_table = map_base.wrapping_add(entry_offset);

    let mut left = 0usize;
    let mut right = count;
    while left < right {
        let mid = left + (right - left) / 2;
        let hash_entry = hash_table.wrapping_add(mid.wrapping_mul(HASH_ENTRY_SIZE));
        // SAFETY: 上方已校验整个 `hash_table` 在 `total_size` 内。
        let h = unsafe { read_unaligned::<u32>(hash_entry) };
        if h < target_hash {
            left = mid + 1;
        } else {
            right = mid;
        }
    }

    // 6. 顺序扫描所有哈希值相同的槽位，防止哈希碰撞。
    let expected_hashed_bytes = hashed_prefix.len().checked_mul(2)?;
    while left < count {
        let hash_entry = hash_table.wrapping_add(left.wrapping_mul(HASH_ENTRY_SIZE));
        // SAFETY: `left < count`，位于已校验的 `hash_table` 内。
        let h = unsafe { read_unaligned::<u32>(hash_entry) };
        if h != target_hash {
            break;
        }
        // SAFETY: 同上，`Index` 位于 `+0x04`。
        let idx = unsafe { read_unaligned::<u32>(hash_entry.wrapping_add(4)) } as usize;
        if idx < count {
            let ns_entry = entry_table.wrapping_add(idx.wrapping_mul(NS_ENTRY_SIZE));
            // SAFETY: `idx < count`，位于已校验的 `entry_table` 内。
            let name_off = unsafe { read_unaligned::<u32>(ns_entry.wrapping_add(0x04)) } as usize;
            // SAFETY: 同上。
            let name_len = unsafe { read_unaligned::<u32>(ns_entry.wrapping_add(0x08)) } as usize;
            // SAFETY: 同上。
            let hashed_len = unsafe { read_unaligned::<u32>(ns_entry.wrapping_add(0x0c)) } as usize;

            if hashed_len == expected_hashed_bytes
                && hashed_len <= name_len
                && name_len.is_multiple_of(2)
                && in_bounds(name_off, name_len, total_size)
                && utf16_eq_ascii_ignore_case(map_base.wrapping_add(name_off), hashed_prefix)
            {
                // SAFETY: 同上，读取宿主映射数组偏移与条目数。
                let val_off =
                    unsafe { read_unaligned::<u32>(ns_entry.wrapping_add(0x10)) } as usize;
                // SAFETY: 同上。
                let val_count =
                    unsafe { read_unaligned::<u32>(ns_entry.wrapping_add(0x14)) } as usize;
                return select_host(map_base, total_size, val_off, val_count, parent);
            }
        }
        left += 1;
    }

    None
}

/// 从 `API_SET_VALUE_ENTRY` 数组中选择宿主 DLL（支持 `ValueCount > 1` 的父模块覆盖）。
#[poly(inline = 0.3)]
fn select_host(
    map_base: usize,
    total_size: usize,
    val_off: usize,
    val_count: usize,
    parent: Option<(*const u16, usize)>,
) -> Option<(*const u16, usize)> {
    // `val_count == 0` 表示当前系统未实现该可选契约（如部分 `ext-ms-*`），合法返回 `None`。
    if val_count == 0 || val_count > MAX_VALUES {
        return None;
    }
    let val_bytes = val_count.checked_mul(VALUE_ENTRY_SIZE)?;
    if !in_bounds(val_off, val_bytes, total_size) {
        return None;
    }

    let val_table = map_base.wrapping_add(val_off);

    // 默认条目为 `ValueEntry[0]`；若存在多个条目且调用方提供了父模块名，
    // 优先在 `1..val_count` 中查找与父模块匹配的覆盖条目。
    let mut selected = 0usize;
    if val_count > 1
        && let Some((parent_ptr, parent_len)) = parent
        && !parent_ptr.is_null()
        && parent_len > 0
    {
        for i in 1..val_count {
            let entry = val_table.wrapping_add(i.wrapping_mul(VALUE_ENTRY_SIZE));
            // SAFETY: 已校验整个 `val_table` 在 `total_size` 内。
            let alias_off = unsafe { read_unaligned::<u32>(entry.wrapping_add(0x04)) } as usize;
            // SAFETY: 同上。
            let alias_len = unsafe { read_unaligned::<u32>(entry.wrapping_add(0x08)) } as usize;
            if alias_len > 0
                && alias_len.is_multiple_of(2)
                && in_bounds(alias_off, alias_len, total_size)
            {
                let alias_ptr = map_base.wrapping_add(alias_off) as *const u16;
                if utf16_eq_ignore_case(alias_ptr, alias_len / 2, parent_ptr, parent_len) {
                    selected = i;
                    break;
                }
            }
        }
    }

    let chosen = val_table.wrapping_add(selected.wrapping_mul(VALUE_ENTRY_SIZE));
    // SAFETY: `selected < val_count`，位于已校验的 `val_table` 内。
    let host_off = unsafe { read_unaligned::<u32>(chosen.wrapping_add(0x0c)) } as usize;
    // SAFETY: 同上。
    let host_len = unsafe { read_unaligned::<u32>(chosen.wrapping_add(0x10)) } as usize;
    if host_len == 0 || !host_len.is_multiple_of(2) || !in_bounds(host_off, host_len, total_size) {
        return None;
    }

    let host_ptr = map_base.wrapping_add(host_off) as *const u16;
    let host_u16_len = host_len / 2;

    // 防止自引用循环（例如默认宿主恰好指回当前发起转发的父模块）。
    if let Some((parent_ptr, parent_len)) = parent
        && !parent_ptr.is_null()
        && utf16_eq_ignore_case(host_ptr, host_u16_len, parent_ptr, parent_len)
    {
        return None;
    }

    Some((host_ptr, host_u16_len))
}

/// 校验 `[offset, offset + len)` 完全落在 `total_size` 之内且不发生整数溢出。
#[inline]
fn in_bounds(offset: usize, len: usize, total_size: usize) -> bool {
    offset.checked_add(len).is_some_and(|end| end <= total_size)
}

/// 将内存中的 UTF-16LE 切片与 ASCII 字节串做大小写不敏感比较。
#[inline]
fn utf16_eq_ascii_ignore_case(utf16_addr: usize, ascii: &[u8]) -> bool {
    for (i, &b) in ascii.iter().enumerate() {
        // SAFETY: 调用方已通过 `in_bounds` 校验字节范围。
        let u = unsafe { read_unaligned::<u16>(utf16_addr.wrapping_add(i.wrapping_mul(2))) };
        if u > 0x7f || !(u as u8).eq_ignore_ascii_case(&b) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::vec::Vec;

    const TEST_HASH_FACTOR: u32 = 0x1f;

    fn compute_hash(prefix: &[u8], factor: u32) -> u32 {
        let mut h = 0u32;
        for &b in prefix {
            h = h
                .wrapping_mul(factor)
                .wrapping_add(u32::from(b.to_ascii_lowercase()));
        }
        h
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_utf16(buf: &mut Vec<u8>, s: &str) -> (u32, u32) {
        let off = buf.len() as u32;
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        let len = (buf.len() as u32) - off;
        (off, len)
    }

    struct SynthEntry<'a> {
        full_name: &'a str,
        hashed_prefix: &'a str,
        /// 若为 `Some(h)` 则强制覆写哈希值（用于构造哈希碰撞场景）。
        override_hash: Option<u32>,
        /// `(alias_parent_or_empty, host_dll)` 列表。
        values: &'a [(&'a str, &'a str)],
    }

    /// 构造一份合法的 Schema v6 `API_SET_NAMESPACE` 内存块用于边界测试。
    fn build_namespace(version: u32, entries: &[SynthEntry<'_>]) -> Vec<u8> {
        let count = entries.len();
        let entry_offset = HEADER_SIZE;
        let hash_offset = entry_offset + count * NS_ENTRY_SIZE;
        let total_values: usize = entries.iter().map(|e| e.values.len()).sum();
        let values_start = hash_offset + count * HASH_ENTRY_SIZE;
        let strings_start = values_start + total_values * VALUE_ENTRY_SIZE;

        let mut buf = Vec::with_capacity(strings_start + 256);
        buf.resize(strings_start, 0);

        let mut val_cursor = values_start;
        let mut hash_pairs: Vec<(u32, u32)> = Vec::with_capacity(count);

        for (i, e) in entries.iter().enumerate() {
            let (name_off, name_len) = push_utf16(&mut buf, e.full_name);
            let hashed_len = (e.hashed_prefix.encode_utf16().count() * 2) as u32;
            let val_off = val_cursor as u32;
            let val_count = e.values.len() as u32;

            for &(alias, host) in e.values {
                let (alias_off, alias_len) = if alias.is_empty() {
                    (0, 0)
                } else {
                    push_utf16(&mut buf, alias)
                };
                let (host_off, host_len) = if host.is_empty() {
                    (0, 0)
                } else {
                    push_utf16(&mut buf, host)
                };

                let dst = &mut buf[val_cursor..val_cursor + VALUE_ENTRY_SIZE];
                dst[0..4].copy_from_slice(&0u32.to_le_bytes());
                dst[4..8].copy_from_slice(&alias_off.to_le_bytes());
                dst[8..12].copy_from_slice(&alias_len.to_le_bytes());
                dst[12..16].copy_from_slice(&host_off.to_le_bytes());
                dst[16..20].copy_from_slice(&host_len.to_le_bytes());
                val_cursor += VALUE_ENTRY_SIZE;
            }

            let ns_pos = entry_offset + i * NS_ENTRY_SIZE;
            let ns_dst = &mut buf[ns_pos..ns_pos + NS_ENTRY_SIZE];
            ns_dst[0..4].copy_from_slice(&0u32.to_le_bytes());
            ns_dst[4..8].copy_from_slice(&name_off.to_le_bytes());
            ns_dst[8..12].copy_from_slice(&name_len.to_le_bytes());
            ns_dst[12..16].copy_from_slice(&hashed_len.to_le_bytes());
            ns_dst[16..20].copy_from_slice(&val_off.to_le_bytes());
            ns_dst[20..24].copy_from_slice(&val_count.to_le_bytes());

            let h = e
                .override_hash
                .unwrap_or_else(|| compute_hash(e.hashed_prefix.as_bytes(), TEST_HASH_FACTOR));
            hash_pairs.push((h, i as u32));
        }

        hash_pairs.sort_by_key(|&(h, _)| h);
        for (i, (h, idx)) in hash_pairs.into_iter().enumerate() {
            let hp = hash_offset + i * HASH_ENTRY_SIZE;
            buf[hp..hp + 4].copy_from_slice(&h.to_le_bytes());
            buf[hp + 4..hp + 8].copy_from_slice(&idx.to_le_bytes());
        }

        let total_size = buf.len() as u32;
        let mut header = Vec::with_capacity(HEADER_SIZE);
        push_u32(&mut header, version);
        push_u32(&mut header, total_size);
        push_u32(&mut header, 0);
        push_u32(&mut header, count as u32);
        push_u32(&mut header, entry_offset as u32);
        push_u32(&mut header, hash_offset as u32);
        push_u32(&mut header, TEST_HASH_FACTOR);
        buf[..HEADER_SIZE].copy_from_slice(&header);

        buf
    }

    fn utf16_to_ascii(ptr: *const u16, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            // SAFETY: 测试缓冲区在当前函数栈帧内有效。
            let u = unsafe { read_unaligned::<u16>((ptr as usize) + i * 2) };
            out.push(u as u8);
        }
        out
    }

    #[test]
    fn resolves_default_host_and_handles_parent_override_and_self_loop() {
        let ns = build_namespace(
            6,
            &[
                SynthEntry {
                    full_name: "api-ms-win-core-heap-l1-1-0",
                    hashed_prefix: "api-ms-win-core-heap-l1-1",
                    override_hash: None,
                    values: &[("", "kernelbase.dll")],
                },
                SynthEntry {
                    full_name: "api-ms-win-core-processthreads-l1-1-0",
                    hashed_prefix: "api-ms-win-core-processthreads-l1-1",
                    override_hash: None,
                    values: &[("", "kernel32.dll"), ("kernel32.dll", "kernelbase.dll")],
                },
                SynthEntry {
                    full_name: "ext-ms-win-optional-l1-1-0",
                    hashed_prefix: "ext-ms-win-optional-l1-1",
                    override_hash: None,
                    values: &[],
                },
            ],
        );
        let base = ns.as_ptr() as usize;

        // 基本解析（支持不带与带 `.dll` 后缀、大小写不敏感）。
        let (p1, l1) = resolve_in_namespace(base, b"API-MS-WIN-CORE-HEAP-L1-1-0", None).unwrap();
        assert_eq!(utf16_to_ascii(p1, l1), b"kernelbase.dll");
        let (p2, l2) =
            resolve_in_namespace(base, b"api-ms-win-core-heap-l1-1-0.DLL", None).unwrap();
        assert_eq!(utf16_to_ascii(p2, l2), b"kernelbase.dll");

        // 父模块覆盖：当调用方是 `kernel32.dll` 时，重定向到 `kernelbase.dll` 而非自循环。
        let k32: Vec<u16> = "KERNEL32.DLL".encode_utf16().collect();
        let (p3, l3) = resolve_in_namespace(
            base,
            b"api-ms-win-core-processthreads-l1-1-0",
            Some((k32.as_ptr(), k32.len())),
        )
        .unwrap();
        assert_eq!(utf16_to_ascii(p3, l3), b"kernelbase.dll");

        // 其他父模块走默认宿主 `kernel32.dll`。
        let other: Vec<u16> = "app.exe".encode_utf16().collect();
        let (p4, l4) = resolve_in_namespace(
            base,
            b"api-ms-win-core-processthreads-l1-1-0",
            Some((other.as_ptr(), other.len())),
        )
        .unwrap();
        assert_eq!(utf16_to_ascii(p4, l4), b"kernel32.dll");

        // 自引用短路：若宿主恰好等于父模块（如 `kernelbase.dll` 解析到 `kernelbase.dll`），直接返回 `None`。
        let kb: Vec<u16> = "kernelbase.dll".encode_utf16().collect();
        assert!(
            resolve_in_namespace(
                base,
                b"api-ms-win-core-heap-l1-1-0",
                Some((kb.as_ptr(), kb.len())),
            )
            .is_none()
        );

        // 可选 `ext-ms-*` 契约 `ValueCount == 0` 合法返回 `None`。
        assert!(resolve_in_namespace(base, b"ext-ms-win-optional-l1-1-0", None).is_none());
    }

    #[test]
    fn handles_hash_collision_and_rejects_malformed_inputs() {
        let collision_hash = compute_hash(b"api-ms-win-collision-b-l1-1", TEST_HASH_FACTOR);
        let mut ns = build_namespace(
            6,
            &[
                SynthEntry {
                    full_name: "api-ms-win-collision-a-l1-1-0",
                    hashed_prefix: "api-ms-win-collision-a-l1-1",
                    override_hash: Some(collision_hash),
                    values: &[("", "wrong.dll")],
                },
                SynthEntry {
                    full_name: "api-ms-win-collision-b-l1-1-0",
                    hashed_prefix: "api-ms-win-collision-b-l1-1",
                    override_hash: Some(collision_hash),
                    values: &[("", "right.dll")],
                },
            ],
        );
        let base = ns.as_ptr() as usize;

        // 碰撞槽位顺序后扫必须准确命中第二个条目。
        let (p, l) = resolve_in_namespace(base, b"api-ms-win-collision-b-l1-1-0", None).unwrap();
        assert_eq!(utf16_to_ascii(p, l), b"right.dll");

        // 畸形契约名（尾段为空、非 api-ms/ext-ms 前缀）必须拒绝。
        assert!(resolve_in_namespace(base, b"api-ms-win-collision-b-l1-1-", None).is_none());
        assert!(resolve_in_namespace(base, b"kernel32", None).is_none());

        // 截断 `Size` 字段后，越界保护必须拒绝而不发生越界读。
        ns[4..8].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
        assert!(resolve_in_namespace(base, b"api-ms-win-collision-b-l1-1-0", None).is_none());

        // 非 v6 版本号必须安全返回 `None`。
        let v4 = build_namespace(4, &[]);
        assert!(
            resolve_in_namespace(v4.as_ptr() as usize, b"api-ms-win-core-heap-l1-1-0", None)
                .is_none()
        );
    }

    #[test]
    fn resolves_real_peb_api_set_if_v6_present() {
        let map_base = current_api_set_map();
        if map_base == 0 {
            return;
        }
        // SAFETY: 仅读取版本字段，非 v6 环境跳过。
        let version = unsafe { read_unaligned::<u32>(map_base) };
        if version != 6 {
            return;
        }
        let resolved = resolve_api_set(b"api-ms-win-core-heap-l1-1-0", None);
        assert!(
            resolved.is_some(),
            "Schema v6 PEB.ApiSetMap should resolve api-ms-win-core-heap-l1-1-0"
        );
    }
}
