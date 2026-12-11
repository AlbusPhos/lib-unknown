// SPDX-License-Identifier: MPL-2.0

//! 通过内联汇编读取 PEB 与 `PEB_LDR_DATA`，枚举进程已加载的 DLL 模块。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use crate::resolve::utils::read_unaligned;
use core::arch::asm;

/// 遍历进程已加载模块所需的最小信息。
pub(crate) struct LdrEntry {
    /// 模块基址（`DllBase`）。
    pub(crate) base: usize,
    /// `BaseDllName.Buffer`（UTF-16LE 切片长度由 `name_len` 给出，单位为 `u16`）。
    pub(crate) name_ptr: *const u16,
    /// `BaseDllName.Length / 2`（UTF-16 码元数量）。
    pub(crate) name_len: usize,
    /// `FullDllName.Buffer`（完整路径，UTF-16LE）。
    pub(crate) full_name_ptr: *const u16,
    /// `FullDllName.Length / 2`（UTF-16 码元数量）。
    pub(crate) full_name_len: usize,
}

impl LdrEntry {
    /// 返回模块的 UTF-16LE 基名 `(ptr, u16_len)`（为空时返回 `None`）。
    #[inline]
    pub(crate) fn name_utf16(&self) -> Option<(*const u16, usize)> {
        if self.name_ptr.is_null() || self.name_len == 0 {
            return None;
        }
        Some((self.name_ptr, self.name_len))
    }

    /// 返回模块完整路径的 UTF-16LE 切片 `(ptr, u16_len)`。
    #[inline]
    fn full_name_utf16(&self) -> Option<(*const u16, usize)> {
        if self.full_name_ptr.is_null() || self.full_name_len == 0 {
            return None;
        }
        Some((self.full_name_ptr, self.full_name_len))
    }

    /// 是否来自 Windows 系统目录（System32 / SysWOW64 / WinSxS）。
    ///
    /// 只信任 `X:\Windows\<系统目录>\` 或 `\SystemRoot\System32\` 这类绝对路径，
    /// 并拒绝包含 `..` 组件的路径；第三方目录中的同名 DLL 不会进入受信任组。
    #[poly(inline = 0.3)]
    pub(crate) fn is_trusted(&self) -> bool {
        self.full_name_utf16()
            .is_some_and(|(ptr, len)| utf16_path_is_trusted(ptr, len))
    }

    /// 将 `BaseDllName`（UTF-16）与 ASCII 模块名做大小写不敏感比较。
    ///
    /// 支持完整文件名（如 `kernel32.dll`）与省略 `.dll` 后缀的简称（如 `kernel32`），
    /// 零堆分配且不占用栈缓冲区。
    #[poly(inline = 0.3)]
    pub(crate) fn matches_ascii(&self, want: &[u8]) -> bool {
        if self.name_ptr.is_null() || want.is_empty() {
            return false;
        }
        let eq_ignore_case = |start: usize, expected: &[u8]| -> bool {
            let base = self.name_ptr as usize;
            for (i, &b) in expected.iter().enumerate() {
                // SAFETY: 调用方已校验 `start + expected.len() <= self.name_len`。
                let u = unsafe { read_unaligned::<u16>(base.wrapping_add((start + i) * 2)) };
                if u > 0x7f || !(u as u8).eq_ignore_ascii_case(&b) {
                    return false;
                }
            }
            true
        };

        if self.name_len == want.len() {
            return eq_ignore_case(0, want);
        }
        // 允许省略 `.dll` 后缀（例如导出转发 `"NTDLL.RtlAllocateHeap"`）。
        if self.name_len == want.len().saturating_add(4) {
            return eq_ignore_case(0, want) && eq_ignore_case(want.len(), b".dll");
        }
        false
    }

    /// 将 `BaseDllName`（UTF-16LE）与另一段 UTF-16LE 模块名做大小写不敏感比较。
    ///
    /// 用于直接比对 `PEB.ApiSetMap` 返回的宿主 DLL 名，同样兼容带/不带 `.dll` 后缀。
    #[poly(inline = 0.3)]
    pub(crate) fn matches_utf16(&self, want_ptr: *const u16, want_len: usize) -> bool {
        if self.name_ptr.is_null() || want_ptr.is_null() || want_len == 0 {
            return false;
        }
        if self.name_len == want_len {
            return utf16_eq_ignore_case(self.name_ptr, self.name_len, want_ptr, want_len);
        }
        if self.name_len == want_len.saturating_add(4) {
            let base = self.name_ptr as usize;
            let suffix_ok = b".dll".iter().enumerate().all(|(i, &b)| {
                // SAFETY: 已校验 `self.name_len == want_len + 4`。
                let u = unsafe { read_unaligned::<u16>(base.wrapping_add((want_len + i) * 2)) };
                u <= 0x7f && (u as u8).to_ascii_lowercase() == b
            });
            return suffix_ok && utf16_eq_ignore_case(self.name_ptr, want_len, want_ptr, want_len);
        }
        false
    }
}

/// 比较两段 UTF-16LE 切片（ASCII 字母大小写不敏感，其余码元精确匹配）。
#[inline]
pub(crate) fn utf16_eq_ignore_case(
    a_ptr: *const u16,
    a_len: usize,
    b_ptr: *const u16,
    b_len: usize,
) -> bool {
    if a_len != b_len || a_ptr.is_null() || b_ptr.is_null() {
        return false;
    }
    let a_base = a_ptr as usize;
    let b_base = b_ptr as usize;
    for i in 0..a_len {
        let off = i.wrapping_mul(2);
        // SAFETY: 调用方保证 `a_ptr`/`b_ptr` 至少包含 `a_len` 个 `u16` 码元。
        let ua = unsafe { read_unaligned::<u16>(a_base.wrapping_add(off)) };
        // SAFETY: 同上。
        let ub = unsafe { read_unaligned::<u16>(b_base.wrapping_add(off)) };
        if fold_ascii_u16(ua) != fold_ascii_u16(ub) {
            return false;
        }
    }
    true
}

#[inline]
fn fold_ascii_u16(u: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&u) {
        u + (b'a' - b'A') as u16
    } else {
        u
    }
}

/// 读取 UTF-16LE 路径中的第 `index` 个码元（`index` 必须在 `len` 内）。
#[inline]
fn utf16_unit(ptr: *const u16, len: usize, index: usize) -> u16 {
    debug_assert!(index < len);
    // SAFETY: 调用方保证 `index < len` 且路径可读。
    unsafe { read_unaligned::<u16>((ptr as usize).wrapping_add(index.wrapping_mul(2))) }
}

/// 判断 UTF-16LE 路径是否包含 `..` 组件。
#[inline]
fn utf16_has_parent_component(ptr: *const u16, len: usize) -> bool {
    let mut index = 0usize;
    while index + 1 < len {
        if utf16_unit(ptr, len, index) == u16::from(b'.')
            && utf16_unit(ptr, len, index + 1) == u16::from(b'.')
        {
            let before_ok = index == 0 || utf16_unit(ptr, len, index - 1) == u16::from(b'\\');
            let after_ok = index + 2 >= len || utf16_unit(ptr, len, index + 2) == u16::from(b'\\');
            if before_ok && after_ok {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// 判断 UTF-16LE 路径从 `start` 起是否以 ASCII 模式 `pattern` 开头（大小写不敏感）。
#[inline]
fn utf16_matches_ascii_at(ptr: *const u16, len: usize, start: usize, pattern: &[u8]) -> bool {
    if start + pattern.len() > len {
        return false;
    }
    let mut index = 0usize;
    while index < pattern.len() {
        let unit = utf16_unit(ptr, len, start + index);
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&pattern[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断完整 DLL 路径是否位于受信任的系统目录。
fn utf16_path_is_trusted(ptr: *const u16, len: usize) -> bool {
    if ptr.is_null() || len == 0 || utf16_has_parent_component(ptr, len) {
        return false;
    }

    // 跳过 Win32 长路径前缀 `\\?\`。
    let start = if len >= 4
        && utf16_unit(ptr, len, 0) == u16::from(b'\\')
        && utf16_unit(ptr, len, 1) == u16::from(b'\\')
        && utf16_unit(ptr, len, 2) == u16::from(b'?')
        && utf16_unit(ptr, len, 3) == u16::from(b'\\')
    {
        4
    } else {
        0
    };

    const AFTER_DRIVE: &[&[u8]] = &[
        b"\\windows\\system32\\",
        b"\\windows\\syswow64\\",
        b"\\windows\\winsxs\\",
    ];
    // `C:\Windows\...`：盘符位于 `start`，冒号与反斜杠之后是根路径。
    if len >= start + 3
        && utf16_unit(ptr, len, start + 1) == u16::from(b':')
        && utf16_unit(ptr, len, start + 2) == u16::from(b'\\')
        && AFTER_DRIVE
            .iter()
            .any(|pattern| utf16_matches_ascii_at(ptr, len, start + 2, pattern))
    {
        return true;
    }

    const SYSTEM_ROOT: &[&[u8]] = &[b"\\systemroot\\system32\\", b"\\systemroot\\syswow64\\"];
    SYSTEM_ROOT
        .iter()
        .any(|pattern| utf16_matches_ascii_at(ptr, len, start, pattern))
}

/// 通过内联汇编获取当前进程的 `PEB` 指针。
///
/// - `x86_64`：默认 `gs:[0x60]`；启用 `"sys-win-evasion-fsgsbase"` 时改为
///   `RDGSBASE` 读取 TEB 基址后取 `[TEB + 0x60]`，从而不在机器码中留下
///   `gs:[0x60]` 前缀特征。
/// - `x86`：`fs:[0x30]`
/// - `aarch64`：`[x18 + 0x60]`（TEB 指针保存在 `x18`）
///
/// # `"sys-win-evasion-fsgsbase"` 的约束
///
/// 该路径仅适用于 **Windows x86_64**，并依赖 CPU 的 FSGSBASE 扩展与操作系统
/// 将 `CR4.FSGSBASE` 置位（Windows 10 1607+ 在支持的 CPU 上通常已启用）。
/// 不满足时执行 `RDGSBASE` 会触发 `#UD`。
///
/// 本 crate 为 `no_std` 且不依赖 SEH/导入表，无法在运行时探测或回退，因此该
/// 特性属于**编译期选择**：启用后二进制不再包含 `gs:[0x60]` 的可执行路径，
/// 也不会保留运行时回退（回退会重新引入静态特征）。
#[inline]
pub(crate) fn current_peb() -> usize {
    let peb: usize;
    #[cfg(all(target_arch = "x86_64", not(feature = "sys-win-evasion-fsgsbase")))]
    // SAFETY: Windows x64 ABI 下 `gs` 段基址固定指向当前线程 TEB，偏移 `0x60` 为 `PEB*`。
    unsafe {
        asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, pure, readonly));
    }
    #[cfg(all(target_arch = "x86_64", feature = "sys-win-evasion-fsgsbase"))]
    // SAFETY: Windows x64 的 GS 基址即当前线程 TEB，`RDGSBASE` 读取该基址后
    // 以 `+0x60` 取得 `PEB*`，与 `gs:[0x60]` 等价；调用方需保证 FSGSBASE 可用。
    unsafe {
        let base: usize;
        asm!("rdgsbase {}", out(reg) base, options(nostack, nomem, preserves_flags));
        asm!(
            "mov {}, [{} + 0x60]",
            out(reg) peb,
            in(reg) base,
            options(nostack, readonly, preserves_flags)
        );
    }
    #[cfg(target_arch = "x86")]
    // SAFETY: Windows x86 ABI 下 `fs` 段基址固定指向当前线程 TEB，偏移 `0x30` 为 `PEB*`。
    unsafe {
        asm!("mov {}, fs:[0x30]", out(reg) peb, options(nostack, pure, readonly));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Windows ARM64 ABI 下 `x18` 固定指向当前线程 TEB，偏移 `0x60` 为 `PEB*`。
    unsafe {
        asm!("ldr {}, [x18, #0x60]", out(reg) peb, options(nostack, pure, readonly));
    }
    peb
}

/// 按 `InMemoryOrderModuleList` 顺序遍历进程所有已加载 DLL 的迭代器。
#[derive(Clone, Copy)]
pub(crate) struct ModuleIter {
    head: usize,
    cur: usize,
    steps: usize,
}

impl ModuleIter {
    #[poly(inline = 0.2)]
    pub(crate) fn new() -> Self {
        let peb = current_peb();
        if peb == 0 {
            return Self {
                head: 0,
                cur: 0,
                steps: 0,
            };
        }
        // `PEB.Ldr` 偏移：64 位为 0x18，32 位为 0x0C。
        #[cfg(target_pointer_width = "64")]
        const PEB_LDR_OFFSET: usize = 0x18;
        #[cfg(target_pointer_width = "32")]
        const PEB_LDR_OFFSET: usize = 0x0c;

        // `PEB_LDR_DATA.InMemoryOrderModuleList` 偏移：64 位为 0x20，32 位为 0x14。
        #[cfg(target_pointer_width = "64")]
        const LDR_LIST_OFFSET: usize = 0x20;
        #[cfg(target_pointer_width = "32")]
        const LDR_LIST_OFFSET: usize = 0x14;

        // SAFETY: `peb` 来自当前线程 TEB，读取 `PEB.Ldr` 在进程生命周期内有效。
        let ldr = unsafe { read_unaligned::<usize>(peb.wrapping_add(PEB_LDR_OFFSET)) };
        if ldr == 0 {
            return Self {
                head: 0,
                cur: 0,
                steps: 0,
            };
        }
        let head = ldr.wrapping_add(LDR_LIST_OFFSET);
        // SAFETY: `head` 为 `LIST_ENTRY`，首字段 `Flink` 指向第一个模块节点。
        let first = unsafe { read_unaligned::<usize>(head) };
        Self {
            head,
            cur: first,
            steps: 0,
        }
    }
}

impl Iterator for ModuleIter {
    type Item = LdrEntry;

    fn next(&mut self) -> Option<Self::Item> {
        // 防御损坏链表导致的死循环。
        const MAX_MODULES: usize = 1024;

        // 链表节点 `cur` 指向 `LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks`：
        // `InMemoryOrderLinks` 在条目中的偏移为 `2 * size_of::<usize>()`，
        // 相对于 `InMemoryOrderLinks` 的偏移如下：
        // 64 位：DllBase = +0x20，FullDllName Length/Buffer = +0x38/+0x40，
        //         BaseDllName Length/Buffer = +0x48/+0x50
        // 32 位：DllBase = +0x10，FullDllName Length/Buffer = +0x1C/+0x20，
        //         BaseDllName Length/Buffer = +0x24/+0x28
        #[cfg(target_pointer_width = "64")]
        const DLL_BASE_OFF: usize = 0x20;
        #[cfg(target_pointer_width = "64")]
        const FULL_NAME_LEN_OFF: usize = 0x38;
        #[cfg(target_pointer_width = "64")]
        const FULL_NAME_BUF_OFF: usize = 0x40;
        #[cfg(target_pointer_width = "64")]
        const BASE_NAME_LEN_OFF: usize = 0x48;
        #[cfg(target_pointer_width = "64")]
        const BASE_NAME_BUF_OFF: usize = 0x50;

        #[cfg(target_pointer_width = "32")]
        const DLL_BASE_OFF: usize = 0x10;
        #[cfg(target_pointer_width = "32")]
        const FULL_NAME_LEN_OFF: usize = 0x1c;
        #[cfg(target_pointer_width = "32")]
        const FULL_NAME_BUF_OFF: usize = 0x20;
        #[cfg(target_pointer_width = "32")]
        const BASE_NAME_LEN_OFF: usize = 0x24;
        #[cfg(target_pointer_width = "32")]
        const BASE_NAME_BUF_OFF: usize = 0x28;

        while self.cur != 0 && self.cur != self.head && self.steps < MAX_MODULES {
            self.steps += 1;
            let link = self.cur;
            // SAFETY: `link` 为有效的 `LIST_ENTRY`，首字段 `Flink` 指向下一节点。
            self.cur = unsafe { read_unaligned::<usize>(link) };

            // SAFETY: `link` 位于 `LDR_DATA_TABLE_ENTRY` 内，字段偏移按目标位宽对齐。
            let base = unsafe { read_unaligned::<usize>(link.wrapping_add(DLL_BASE_OFF)) };
            // SAFETY: 同上，读取 `UNICODE_STRING.Length`（字节数）。
            let len_bytes =
                unsafe { read_unaligned::<u16>(link.wrapping_add(BASE_NAME_LEN_OFF)) } as usize;
            // SAFETY: 同上，读取 `UNICODE_STRING.Buffer`。
            let name_ptr =
                unsafe { read_unaligned::<*const u16>(link.wrapping_add(BASE_NAME_BUF_OFF)) };
            // SAFETY: 同上，读取 `FullDllName.Length`（字节数）。
            let full_len_bytes =
                unsafe { read_unaligned::<u16>(link.wrapping_add(FULL_NAME_LEN_OFF)) } as usize;
            // SAFETY: 同上，读取 `FullDllName.Buffer`。
            let full_name_ptr =
                unsafe { read_unaligned::<*const u16>(link.wrapping_add(FULL_NAME_BUF_OFF)) };

            if base != 0 {
                return Some(LdrEntry {
                    base,
                    name_ptr,
                    name_len: len_bytes / 2,
                    full_name_ptr,
                    full_name_len: full_len_bytes / 2,
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod path_tests {
    use super::utf16_path_is_trusted;

    fn is_trusted(path: &str) -> bool {
        let mut buf = [0u16; 128];
        let mut len = 0usize;
        for unit in path.encode_utf16() {
            buf[len] = unit;
            len += 1;
        }
        utf16_path_is_trusted(buf.as_ptr(), len)
    }

    #[test]
    fn trusts_only_windows_system_directories() {
        assert!(is_trusted(r"C:\Windows\System32\kernel32.dll"));
        assert!(is_trusted(r"c:\windows\system32\ntdll.dll"));
        assert!(is_trusted(r"\\?\C:\Windows\SysWOW64\kernel32.dll"));
        assert!(is_trusted(r"C:\Windows\WinSxS\amd64_ntdll\ntdll.dll"));

        assert!(!is_trusted(r"C:\Tools\windows\system32\evil.dll"));
        assert!(!is_trusted(r"C:\Windows\System32\..\..\evil.dll"));
        assert!(!is_trusted(r"D:\Windows\Temp\evil.dll"));
        assert!(!is_trusted(r"kernel32.dll"));
    }
}

#[cfg(all(test, target_arch = "x86_64", feature = "sys-win-evasion-fsgsbase"))]
mod tests {
    use super::current_peb;
    use crate::resolve::utils::read_unaligned;

    /// `RDGSBASE` 路径必须到达真实 PEB：`PEB.ImageBaseAddress`（`+0x10`）指向 MZ。
    #[test]
    fn rdgsbase_path_reaches_a_valid_peb() {
        let peb = current_peb();
        assert_ne!(peb, 0, "PEB pointer must not be null");

        // SAFETY: `peb` 来自当前线程 TEB；Windows 保证 PEB 在进程生命周期内可读，
        // `+0x10` 为 `ImageBaseAddress`。
        let image_base = unsafe { read_unaligned::<usize>(peb.wrapping_add(0x10)) };
        assert_ne!(image_base, 0, "PEB.ImageBaseAddress must not be null");

        // SAFETY: `image_base` 指向主程序映射起始页，`IMAGE_DOS_HEADER.e_magic` 可读。
        let dos_magic = unsafe { read_unaligned::<u16>(image_base) };
        assert_eq!(
            dos_magic, 0x5a4d,
            "PEB.ImageBaseAddress must point at an MZ header"
        );
    }
}
