//! 断点指令字节扫描（ARM64 `BRK #0`、ARMv7 `BKPT`、x86/x64 `INT3`）。
//!
//! 纯字节逻辑：调用方负责只传入可执行节 / 函数入口窗口的字节范围，避免
//! 把只读数据、字符串常量或非代码段误判为断点。`Aarch64` / `Arm` 按切片
//! 起点 4 字节对齐扫描（调用方应保证切片起点与指令对齐）；`Thumb` 与
//! `Unknown` 不提供匹配，返回 `None` / `false`。

use lib_unknown_polymorphism::poly;

use super::super::contracts::Arch;

/// AArch64 `BRK #0` 指令字（小端内存字节 `00 00 20 D4`）。
pub const AARCH64_BRK_ZERO: u32 = 0xD420_0000;
/// ARMv7 `BKPT` 断点指令字（小端内存字节 `FE DE FF E7`）。
pub const ARMV7_BKPT: u32 = 0xE7FF_DEFE;
/// x86 / x86_64 `INT3` 断点操作码。
pub const X86_INT3: u8 = 0xCC;

/// 在给定字节切片中查找指定 4 字节小端指令字。
#[must_use]
#[poly]
fn find_word(bytes: &[u8], want: u32) -> Option<usize> {
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        if u32::from_le_bytes(*chunk) == want {
            return index.checked_mul(4);
        }
    }
    None
}

/// 读取切片开头的小端 4 字节指令字。
#[must_use]
#[poly]
fn first_word(bytes: &[u8]) -> Option<u32> {
    let prefix = bytes.get(..4)?;
    let array: [u8; 4] = prefix.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

/// 在字节切片中查找断点指令，返回相对切片起点的字节偏移。
///
/// - `X86` / `X86_64`：查找任意 `0xCC` 字节；
/// - `Aarch64`：按 4 字节字查找精确 `0xD4200000`（`BRK #0`）；
/// - `Arm`：按 4 字节字查找精确 `0xE7FFDEFE`；
/// - 其它架构：返回 `None`。
///
/// 切片应只包含可执行代码；在 x86 上把整段 `.text` 传入可能命中立即数中的
/// `0xCC` 或对齐填充，调用方应优先只扫描函数入口窗口。
#[must_use]
#[poly]
pub fn find_breakpoint(bytes: &[u8], arch: Arch) -> Option<usize> {
    match arch {
        Arch::X86 | Arch::X86_64 => bytes.iter().position(|&byte| byte == X86_INT3),
        Arch::Aarch64 => find_word(bytes, AARCH64_BRK_ZERO),
        Arch::Arm => find_word(bytes, ARMV7_BKPT),
        Arch::Thumb | Arch::Unknown => None,
    }
}

/// 检查切片起始处是否已是指令断点（函数入口窗口）。
///
/// - `X86` / `X86_64`：首字节等于 `0xCC`；
/// - `Aarch64`：首个 4 字节字等于 `0xD4200000`；
/// - `Arm`：首个 4 字节字等于 `0xE7FFDEFE`；
/// - 其它架构或长度不足：返回 `false`。
#[must_use]
#[poly]
pub fn entry_has_breakpoint(bytes: &[u8], arch: Arch) -> bool {
    match arch {
        Arch::X86 | Arch::X86_64 => bytes.first() == Some(&X86_INT3),
        Arch::Aarch64 => first_word(bytes) == Some(AARCH64_BRK_ZERO),
        Arch::Arm => first_word(bytes) == Some(ARMV7_BKPT),
        Arch::Thumb | Arch::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aarch64_brk_zero_bytes() {
        let bytes = [0x1f, 0x20, 0x03, 0xd5, 0x00, 0x00, 0x20, 0xd4];
        assert_eq!(find_breakpoint(&bytes, Arch::Aarch64), Some(4));
        assert_eq!(find_breakpoint(&bytes[4..], Arch::Aarch64), Some(0));
        assert!(entry_has_breakpoint(&bytes[4..], Arch::Aarch64));
        assert!(!entry_has_breakpoint(&bytes, Arch::Aarch64));
    }

    #[test]
    fn detects_armv7_bkpt_bytes() {
        let bytes = [0xfe, 0xde, 0xff, 0xe7];
        assert_eq!(find_breakpoint(&bytes, Arch::Arm), Some(0));
        assert!(entry_has_breakpoint(&bytes, Arch::Arm));
        assert_eq!(
            find_breakpoint(&0xD420_0000u32.to_le_bytes(), Arch::Arm),
            None
        );
    }

    #[test]
    fn detects_x86_int3_bytes() {
        let bytes = [0x55, 0x48, 0x89, 0xe5, 0xcc, 0xc3];
        assert_eq!(find_breakpoint(&bytes, Arch::X86_64), Some(4));
        assert_eq!(find_breakpoint(&bytes, Arch::X86), Some(4));
        assert!(entry_has_breakpoint(&[0xcc], Arch::X86_64));
        assert!(!entry_has_breakpoint(&[0x55, 0xcc], Arch::X86_64));
        assert!(!entry_has_breakpoint(&[], Arch::X86_64));
    }

    #[test]
    fn ignores_unaligned_word_and_unknown_arch() {
        // 00 00 20 D4 出现在偏移 1 处，按 4 字节对齐不应命中。
        let unaligned = [0x00, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x00];
        assert_eq!(find_breakpoint(&unaligned, Arch::Aarch64), None);
        assert_eq!(find_breakpoint(&[0xcc], Arch::Thumb), None);
        assert_eq!(find_breakpoint(&[0xcc], Arch::Unknown), None);
        assert!(!entry_has_breakpoint(&[0xcc], Arch::Unknown));
    }

    #[test]
    fn does_not_match_other_brk_or_nop_instructions() {
        // BRK #1 = 0xD4200020, NOP = 0xD503201F
        let bytes = [0x20, 0x00, 0x20, 0xd4, 0x1f, 0x20, 0x03, 0xd5];
        assert_eq!(find_breakpoint(&bytes, Arch::Aarch64), None);
        assert_eq!(find_breakpoint(&[], Arch::Aarch64), None);
        assert_eq!(find_breakpoint(&[0x00, 0x00], Arch::Aarch64), None);
    }
}
