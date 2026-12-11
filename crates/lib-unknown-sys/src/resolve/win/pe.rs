// SPDX-License-Identifier: MPL-2.0

//! PE 导出表（`IMAGE_EXPORT_DIRECTORY`）零导入解析。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::apiset;
use super::peb::{LdrEntry, ModuleIter};
use crate::resolve::utils::{c_bytes, eq_bytes, read_unaligned};

const IMAGE_DOS_SIGNATURE: u16 = 0x5a4d; // "MZ"
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010b;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;

/// 限制导出表转发递归深度，防止环形转发导致栈溢出。
const MAX_FORWARD_DEPTH: usize = 8;

/// 解析给定模块内的导出符号地址（支持已加载模块之间的名称、序号与 API Set 转发）。
///
/// 若符号为 Forwarder（RVA 落在导出目录区间内），则解析 `"MOD.Sym"` 或 `"MOD.#Ord"`：
/// 当 `MOD` 为 `api-ms-*` / `ext-ms-*` 虚拟契约时，通过 `PEB.ApiSetMap` 重定向到真实宿主
/// DLL，再在已加载模块中递归查找；目标宿主未加载时不触发 `LoadLibrary`，直接返回 `None`。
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

    let (export_rva, export_size) = export_directory(base)?;
    if export_rva == 0 || export_size == 0 {
        return None;
    }
    let export_dir = base.wrapping_add(export_rva);

    // `IMAGE_EXPORT_DIRECTORY` 字段偏移：
    // +0x14: NumberOfFunctions (u32)
    // +0x18: NumberOfNames (u32)
    // +0x1C: AddressOfFunctions (u32 RVA)
    // +0x20: AddressOfNames (u32 RVA)
    // +0x24: AddressOfNameOrdinals (u32 RVA)
    // SAFETY: `export_dir` 位于已校验的 PE 导出目录内。
    let num_functions = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x14)) } as usize;
    // SAFETY: 同上。
    let num_names = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x18)) } as usize;
    // SAFETY: 同上。
    let addr_functions = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x1c)) } as usize;
    // SAFETY: 同上。
    let addr_names = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x20)) } as usize;
    // SAFETY: 同上。
    let addr_ordinals = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x24)) } as usize;

    if num_names == 0 || addr_functions == 0 || addr_names == 0 || addr_ordinals == 0 {
        return None;
    }

    let names_base = base.wrapping_add(addr_names);
    let ordinals_base = base.wrapping_add(addr_ordinals);

    // 线性扫描 `AddressOfNames`（避免依赖特定链接器的字典序假设）。
    let mut matched_index = None;
    for idx in 0..num_names {
        // SAFETY: `idx < num_names`，`AddressOfNames` 每个条目为 4 字节 RVA。
        let name_rva =
            unsafe { read_unaligned::<u32>(names_base.wrapping_add(idx.wrapping_mul(4))) } as usize;
        if name_rva == 0 {
            continue;
        }
        // SAFETY: `name_rva` 指向模块内 NUL 结尾的 ASCII 导出名。
        if unsafe { c_bytes(base.wrapping_add(name_rva) as *const u8, 1024) }
            .is_some_and(|found| eq_bytes(found, name))
        {
            // SAFETY: `AddressOfNameOrdinals` 与 `AddressOfNames` 等长，每项为 `u16`。
            matched_index = Some(unsafe {
                read_unaligned::<u16>(ordinals_base.wrapping_add(idx.wrapping_mul(2)))
            } as usize);
            break;
        }
    }

    resolve_function_slot(
        base,
        parent,
        export_rva,
        export_size,
        addr_functions,
        num_functions,
        matched_index?,
        depth,
    )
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

    let (export_rva, export_size) = export_directory(base)?;
    if export_rva == 0 || export_size == 0 {
        return None;
    }
    let export_dir = base.wrapping_add(export_rva);

    // +0x10: Base (u32 起始序号)
    // SAFETY: `export_dir` 位于已校验的 PE 导出目录内。
    let ord_base = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x10)) };
    // SAFETY: 同上。
    let num_functions = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x14)) } as usize;
    // SAFETY: 同上。
    let addr_functions = unsafe { read_unaligned::<u32>(export_dir.wrapping_add(0x1c)) } as usize;

    if addr_functions == 0 || ordinal < ord_base {
        return None;
    }
    let slot = (ordinal - ord_base) as usize;
    resolve_function_slot(
        base,
        parent,
        export_rva,
        export_size,
        addr_functions,
        num_functions,
        slot,
        depth,
    )
}

#[allow(clippy::too_many_arguments)]
#[poly(inline = 0.3)]
fn resolve_function_slot(
    base: usize,
    parent: Option<(*const u16, usize)>,
    export_rva: usize,
    export_size: usize,
    addr_functions: usize,
    num_functions: usize,
    slot: usize,
    depth: usize,
) -> Option<usize> {
    if slot >= num_functions {
        return None;
    }
    let entry_addr = base
        .wrapping_add(addr_functions)
        .wrapping_add(slot.wrapping_mul(4));
    // SAFETY: `slot < num_functions`，`AddressOfFunctions` 每个条目为 4 字节 RVA。
    let func_rva = unsafe { read_unaligned::<u32>(entry_addr) } as usize;
    if func_rva == 0 {
        return None;
    }

    // RVA 落在导出表自身范围内时表示导出转发（如 `"NTDLL.RtlAllocateHeap"`）。
    if func_rva >= export_rva && func_rva < export_rva.saturating_add(export_size) {
        return resolve_forwarder(base.wrapping_add(func_rva) as *const u8, parent, depth + 1);
    }

    Some(base.wrapping_add(func_rva))
}

/// 校验 PE 头并返回导出目录 `(RVA, Size)`。
#[poly(inline = 0.3)]
fn export_directory(base: usize) -> Option<(usize, usize)> {
    // SAFETY: `base` 来自 `PEB_LDR_DATA`，指向已映射模块起始页。
    let dos_magic = unsafe { read_unaligned::<u16>(base) };
    if dos_magic != IMAGE_DOS_SIGNATURE {
        return None;
    }
    // `IMAGE_DOS_HEADER::e_lfanew` 位于 +0x3C。
    // SAFETY: DOS 头至少 64 字节。
    let e_lfanew = unsafe { read_unaligned::<i32>(base.wrapping_add(0x3c)) };
    if e_lfanew <= 0 {
        return None;
    }
    let nt = base.wrapping_add(e_lfanew as usize);
    // SAFETY: `nt` 指向 `IMAGE_NT_HEADERS`。
    let nt_sig = unsafe { read_unaligned::<u32>(nt) };
    if nt_sig != IMAGE_NT_SIGNATURE {
        return None;
    }

    // `OptionalHeader` 位于 `nt + 0x18`。
    let opt = nt.wrapping_add(0x18);
    // SAFETY: 读取 `OptionalHeader.Magic` 区分 PE32 与 PE32+。
    let magic = unsafe { read_unaligned::<u16>(opt) };
    let (num_rva_off, export_dir_off) = match magic {
        // PE32+：`NumberOfRvaAndSizes` 位于 +0x6C，`DataDirectory[0]` 位于 +0x70。
        IMAGE_NT_OPTIONAL_HDR64_MAGIC => (0x6cusize, 0x70usize),
        // PE32：`NumberOfRvaAndSizes` 位于 +0x5C，`DataDirectory[0]` 位于 +0x60。
        IMAGE_NT_OPTIONAL_HDR32_MAGIC => (0x5cusize, 0x60usize),
        _ => return None,
    };

    // SAFETY: 校验导出目录条目是否存在，防止精简 PE 头越界读取。
    let num_rva = unsafe { read_unaligned::<u32>(opt.wrapping_add(num_rva_off)) };
    if num_rva == 0 {
        return None;
    }

    let export_dir_entry = opt.wrapping_add(export_dir_off);
    // SAFETY: `DataDirectory[0]` 由两个 `u32`（VirtualAddress, Size）组成。
    let rva = unsafe { read_unaligned::<u32>(export_dir_entry) } as usize;
    // SAFETY: 同上。
    let size = unsafe { read_unaligned::<u32>(export_dir_entry.wrapping_add(4)) } as usize;
    Some((rva, size))
}

/// 解析转发字符串（如 `"NTDLL.RtlAllocateHeap"`、`"NTDLL.#123"` 或
/// `"api-ms-win-core-heap-l1-1-0.HeapAlloc"`）。
#[poly(inline = 0.2)]
fn resolve_forwarder(
    ptr: *const u8,
    parent: Option<(*const u16, usize)>,
    depth: usize,
) -> Option<usize> {
    // SAFETY: `ptr` 来自导出表自身区间内的转发字符串，以 NUL 结尾。
    let forward = unsafe { c_bytes(ptr, 512) }?;
    // 使用最后一个 `.` 切分，兼容模块名自身带 `.` 的转发字符串（与 Windows `LdrpSnapForwarder` 一致）。
    let dot = forward.iter().rposition(|&b| b == b'.')?;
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

    // `LdrEntry::matches_ascii` 原生兼容无 `.dll` 后缀的模块名，无需栈缓冲区拼接。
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
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}
