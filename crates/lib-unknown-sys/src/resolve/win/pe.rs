// SPDX-License-Identifier: MPL-2.0

//! PE 导出表查询（基于 `lib-unknown-binfmt` 的零分配内存导出解析）。

use lib_unknown_polymorphism::poly;

use super::apiset;
use super::peb::{LdrEntry, ModuleIter};
use lib_unknown_binfmt::pe::memory as binfmt_pe;

/// 限制导出表转发递归深度，防止环形转发导致栈溢出。
const MAX_FORWARD_DEPTH: usize = 8;
/// 转发器字符串长度上限。
const MAX_FORWARDER_LEN: usize = 512;

/// 以模块基址为起点的 RVA 读取器。
struct ModuleReader {
    base: usize,
}

impl binfmt_pe::RvaReader for ModuleReader {
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let addr = self.base.checked_add(rva as usize)?;
        for (index, slot) in out.iter_mut().enumerate() {
            // SAFETY: RVA 来自已加载 PE 模块的头/导出表元数据，调用期间模块保持
            // 映射；逐字节 volatile 读取避免隐式 libc 拷贝。
            *slot = unsafe { core::ptr::read_volatile(addr.wrapping_add(index) as *const u8) };
        }
        Some(out.len())
    }
}

/// 解析给定模块内的导出符号地址（支持已加载模块之间的名称、序号与 API Set 转发）。
#[poly(inline = 0.2)]
pub(crate) fn lookup_export(entry: &LdrEntry, name: &[u8]) -> Option<usize> {
    lookup_export_by_name(entry.base, entry.name_utf16(), name, 0)
}

#[poly(inline = 0.2)]
fn lookup_export_by_name(
    base: usize,
    parent: Option<(*const u16, usize)>,
    name: &[u8],
    depth: usize,
) -> Option<usize> {
    if base == 0 || name.is_empty() || depth >= MAX_FORWARD_DEPTH {
        return None;
    }
    let reader = ModuleReader { base };
    let directory = binfmt_pe::export_directory(&reader)?;
    let function_rva = binfmt_pe::lookup_export_name(&reader, name)?;
    resolve_function_rva(base, parent, &reader, &directory, function_rva, depth)
}

#[poly(inline = 0.2)]
fn lookup_export_by_ordinal(
    base: usize,
    parent: Option<(*const u16, usize)>,
    ordinal: u32,
    depth: usize,
) -> Option<usize> {
    if base == 0 || depth >= MAX_FORWARD_DEPTH {
        return None;
    }
    let reader = ModuleReader { base };
    let directory = binfmt_pe::export_directory(&reader)?;
    let function_rva = binfmt_pe::lookup_export_ordinal(&reader, ordinal)?;
    resolve_function_rva(base, parent, &reader, &directory, function_rva, depth)
}

#[poly(inline = 0.2)]
fn resolve_function_rva(
    base: usize,
    parent: Option<(*const u16, usize)>,
    reader: &ModuleReader,
    directory: &binfmt_pe::ExportDirectory,
    function_rva: u32,
    depth: usize,
) -> Option<usize> {
    if binfmt_pe::is_forwarder(directory, function_rva) {
        let mut buffer = [0u8; MAX_FORWARDER_LEN];
        let length = binfmt_pe::read_forwarder_into(reader, function_rva, &mut buffer)?;
        return resolve_forwarder_bytes(&buffer[..length], parent, depth + 1);
    }
    if function_rva == 0 {
        return None;
    }
    base.checked_add(function_rva as usize)
}

/// 解析转发字符串（如 `"NTDLL.RtlAllocateHeap"`、`"NTDLL.#123"` 或
/// `"api-ms-win-core-heap-l1-1-0.HeapAlloc"`）。
#[poly(inline = 0.2)]
fn resolve_forwarder_bytes(
    forward: &[u8],
    parent: Option<(*const u16, usize)>,
    depth: usize,
) -> Option<usize> {
    if depth >= MAX_FORWARD_DEPTH {
        return None;
    }
    let dot = forward.iter().rposition(|&byte| byte == b'.')?;
    let mod_stem = &forward[..dot];
    let sym = &forward[dot + 1..];
    if mod_stem.is_empty() || sym.is_empty() {
        return None;
    }

    let lookup_in = |entry: &LdrEntry| {
        if let Some(ord_bytes) = sym.strip_prefix(b"#") {
            let ordinal = parse_decimal_u32(ord_bytes)?;
            return lookup_export_by_ordinal(entry.base, entry.name_utf16(), ordinal, depth);
        }
        lookup_export_by_name(entry.base, entry.name_utf16(), sym, depth)
    };

    if apiset::is_api_set(mod_stem) {
        let (host_ptr, host_len) = apiset::resolve_api_set(mod_stem, parent)?;
        for entry in ModuleIter::new() {
            if entry.matches_utf16(host_ptr, host_len) {
                return lookup_in(&entry);
            }
        }
        return None;
    }

    for entry in ModuleIter::new() {
        if entry.matches_ascii(mod_stem) {
            return lookup_in(&entry);
        }
    }
    None
}

/// 解析纯 ASCII 十进制无符号整数（用于导出序号转发 `#123`）。
#[inline]
fn parse_decimal_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(val)
}
