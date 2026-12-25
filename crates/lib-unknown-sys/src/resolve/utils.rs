// SPDX-License-Identifier: MPL-2.0

//! 内部共享的底层原语：非对齐读取、定长 C 字符串扫描与裸地址到函数指针的转换。

use lib_unknown_polymorphism::poly;

use core::mem;

/// 路径字符串的最大扫描长度（仅 Linux / Android 的 ELF 路径使用）。
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) const MAX_PATH_LEN: usize = 4096;

/// 检查类型 `T` 是否与目标指针等宽。
#[inline]
pub(crate) const fn is_ptr_sized<T>() -> bool {
    size_of::<T>() == size_of::<usize>()
}

/// 比较两段字节是否完全相等。
///
/// 一侧使用 volatile 读取，避免 LLVM 将循环降级为对 `bcmp` / `memcmp` 的
/// 外部调用；自举解析器必须能在没有 libc 的进程中独立完成名称比较。
#[inline]
pub(crate) fn eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let ptr = lhs.as_ptr();
    let mut index = 0usize;
    while index < lhs.len() {
        // SAFETY: `index < lhs.len()`，指针位于切片范围内。
        if unsafe { core::ptr::read_volatile(ptr.add(index)) } != rhs[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断 `haystack` 是否以 `needle` 开头（不产生 libc 比较调用）。
#[cfg_attr(windows, allow(dead_code))]
#[inline]
pub(crate) fn starts_with(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && eq_bytes(&haystack[..needle.len()], needle)
}

/// 返回路径最后一个 `/` 之后的部分。
#[cfg_attr(windows, allow(dead_code))]
#[inline]
pub(crate) fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&byte| byte == b'/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

/// 判断路径是否包含 `.` 或 `..` 组件。
#[cfg_attr(windows, allow(dead_code))]
#[inline]
pub(crate) fn has_relative_component(path: &[u8]) -> bool {
    path.split(|&byte| byte == b'/').any(|component| {
        (component.len() == 1 && component[0] == b'.')
            || (component.len() == 2 && component[0] == b'.' && component[1] == b'.')
    })
}

/// 判断 `haystack` 是否包含 `needle`（不产生 libc 搜索调用）。
#[cfg_attr(any(not(feature = "sys-auto-open"), windows), allow(dead_code))]
#[inline]
pub(crate) fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        if eq_bytes(&haystack[start..start + needle.len()], needle) {
            return true;
        }
        start += 1;
    }
    false
}

/// 比较两段 ASCII 字节（大小写不敏感），不产生 libc 比较调用。
#[cfg_attr(not(windows), allow(dead_code))]
#[inline]
pub(crate) fn eq_bytes_ignore_ascii_case(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let ptr = lhs.as_ptr();
    let mut index = 0usize;
    while index < lhs.len() {
        // SAFETY: `index < lhs.len()`，指针位于切片范围内。
        let lhs = unsafe { core::ptr::read_volatile(ptr.add(index)) };
        if !lhs.eq_ignore_ascii_case(&rhs[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 从任意地址非对齐读取 `T`。
///
/// # Safety
///
/// `addr` 必须指向至少 `size_of::<T>()` 字节的可读内存，且不得跨越未映射边界。
#[inline]
pub(crate) unsafe fn read_unaligned<T: Copy>(addr: usize) -> T {
    // SAFETY: 由调用方保证地址可读且长度足够；`read_unaligned` 允许任意对齐。
    unsafe { (addr as *const T).read_unaligned() }
}

/// 向任意地址非对齐写入 `T`。
///
/// # Safety
///
/// `addr` 必须指向至少 `size_of::<T>()` 字节的可写内存，且不得跨越未映射边界。
#[cfg(target_os = "macos")]
#[inline]
pub(crate) unsafe fn write_unaligned<T: Copy>(addr: usize, value: T) {
    // SAFETY: 由调用方保证地址可写且长度足够；`write_unaligned` 允许任意对齐。
    unsafe { (addr as *mut T).write_unaligned(value) }
}

/// 在 `max_len` 字节上限内扫描以 NUL 结尾的字节切片。
///
/// 若 `ptr` 为空或在 `max_len` 字节内未遇到 NUL 终止符，则返回 `None`，避免损坏的
/// 字符串表导致越界扫描或截断误匹配。
///
/// # Safety
///
/// 当 `ptr` 非空时，从 `ptr` 开始直至首个 NUL 字节（或 `max_len` 字节）内的内存
/// 必须可读。
#[cfg_attr(windows, allow(dead_code))]
#[poly(inline = 0.3)]
pub(crate) unsafe fn c_bytes<'a>(ptr: *const u8, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    while len < max_len {
        // SAFETY: 调用方保证直至 NUL 或 `max_len` 字节内内存可读。
        if unsafe { *ptr.add(len) } == 0 {
            // SAFETY: 前 `len` 字节均已验证可读且不含 NUL。
            return Some(unsafe { core::slice::from_raw_parts(ptr, len) });
        }
        len += 1;
    }
    None
}

/// 将动态解析得到的非零地址转换为 `T`。
///
/// 地址为 0 或 `T` 的大小与指针不一致时返回 `None`。
///
/// # Safety
///
/// `T` 必须与该符号的真实 ABI/签名一致；否则调用转换后的值会导致未定义行为。
#[poly(inline = 0.3)]
pub(crate) unsafe fn addr_to_symbol<T: Sized + Copy>(addr: usize) -> Option<T> {
    if addr == 0 || !is_ptr_sized::<T>() {
        return None;
    }

    // SAFETY: 上方已检查 `addr` 非零且 `T` 与 `usize` 等宽；`transmute_copy` 只复制
    // 地址位模式，转换后的 ABI/签名正确性由调用方保证。
    Some(unsafe { mem::transmute_copy(&addr) })
}

#[cfg(test)]
mod tests {
    use super::{addr_to_symbol, c_bytes, read_unaligned};

    #[test]
    fn rejects_zero_and_size_mismatch() {
        // SAFETY: 仅验证空地址与尺寸检查分支，不转换或调用符号。
        unsafe {
            assert!(addr_to_symbol::<usize>(0).is_none());
        }

        let value = 42usize;
        let addr = &value as *const usize as usize;

        // SAFETY: `usize` 与指针等宽，测试只比较地址位模式，不解引用或调用。
        unsafe {
            assert!(addr_to_symbol::<u8>(addr).is_none());
            assert_eq!(addr_to_symbol::<usize>(addr), Some(addr));
        }
    }

    #[test]
    fn c_bytes_respects_max_len_and_nul() {
        let buf = b"hello\0world";
        // SAFETY: `buf` 在栈上有效且长度足够。
        unsafe {
            assert_eq!(c_bytes(buf.as_ptr(), 16), Some(&b"hello"[..]));
            assert_eq!(c_bytes(buf.as_ptr(), 5), None);
            assert_eq!(c_bytes(buf.as_ptr(), 6), Some(&b"hello"[..]));
            assert_eq!(c_bytes(core::ptr::null(), 8), None);
        }
    }

    #[test]
    fn read_unaligned_works_on_odd_offset() {
        let raw = [0u8, 0x78, 0x56, 0x34, 0x12];
        let addr = raw.as_ptr() as usize + 1;
        // SAFETY: `addr` 指向 `raw[1..5]`，恰好 4 字节可读。
        let val: u32 = unsafe { read_unaligned(addr) };
        assert_eq!(val, u32::from_ne_bytes([0x78, 0x56, 0x34, 0x12]));
    }
}
