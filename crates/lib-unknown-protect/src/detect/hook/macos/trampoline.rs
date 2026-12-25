//! ARM64（及 ARMv7 字面量跳板）trampoline 指令序列解码。
//!
//! 纯字节逻辑，与 [`pattern`](crate::detect::hook::pattern) 的 `decode_arm64`
//! 契约使用同一组 `PatchInfo` / `PatchShape` / `Confidence` 类型。识别的模式：
//!
//! - `LDR X16/X17, #8` + `BR`（同寄存器）或 `RET`；
//! - `ADRP X16/X17` + `ADD X16/X17, X16/X17, #imm` + `BR` / `RET`；
//! - ARM32 `LDR PC, [PC, #-4]`（编码 `0xE51FF004`）；
//! - ARM64 `B imm26` 无条件分支（置信度低，函数入口处可能只是合法 thunk）。
//!
//! 解码器不读取指令地址，因此 `PatchInfo::target` 恒为 `None`；框架签名字段
//! 也不做猜测。所有读取均有边界检查，不会 panic。

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{Confidence, PatchInfo, PatchShape};

/// ARM64 `LDR X16, #8`（`ldr x16, literal`，PC+8）。
pub const LDR_X16_8: u32 = 0x5800_0050;
/// ARM64 `LDR X17, #8`。
pub const LDR_X17_8: u32 = 0x5800_0051;
/// ARM64 `BR X16`。
pub const BR_X16: u32 = 0xD61F_0200;
/// ARM64 `BR X17`。
pub const BR_X17: u32 = 0xD61F_0220;
/// ARM64 `RET`（`RET X30`）。
pub const RET_X30: u32 = 0xD65F_03C0;
/// ARM32 `LDR PC, [PC, #-4]`。
pub const ARM32_LDR_PC_PC_NEG4: u32 = 0xE51F_F004;

/// 读取从 `offset` 开始的 4 字节小端指令字。
#[must_use]
#[poly]
fn read_word(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

/// 若指令为 `LDR X16/X17, #8`，返回目标寄存器号（16 或 17）。
#[must_use]
#[poly]
fn ldr_literal_8_reg(word: u32) -> Option<u8> {
    // LDR (literal) 64-bit：opc=01, 011000, imm19, Rt；imm19 == 8 / 4 == 2。
    if word & 0xFFFF_FFE0 != 0x5800_0040 {
        return None;
    }
    let reg = (word & 0x1f) as u8;
    if reg == 16 || reg == 17 {
        Some(reg)
    } else {
        None
    }
}

/// 若指令为 `ADRP X16/X17`，返回目标寄存器号。
#[must_use]
#[poly]
fn adrp_reg(word: u32) -> Option<u8> {
    if word & 0x9F00_0000 != 0x9000_0000 {
        return None;
    }
    let reg = (word & 0x1f) as u8;
    if reg == 16 || reg == 17 {
        Some(reg)
    } else {
        None
    }
}

/// 判断指令是否为 `ADD Xreg, Xreg, #imm12`（64 位，目标/源均为 `reg`）。
#[must_use]
#[poly]
fn add_imm_same_reg(word: u32, reg: u8) -> bool {
    if word & 0xFF80_0000 != 0x9100_0000 {
        return false;
    }
    let rn = ((word >> 5) & 0x1f) as u8;
    let rd = (word & 0x1f) as u8;
    rn == reg && rd == reg
}

/// 判断指令是否通过给定寄存器分支/返回：`BR Xreg`、`RET Xreg` 或 `RET`。
#[must_use]
#[poly]
fn branch_or_ret_uses(word: u32, reg: u8) -> bool {
    let rn = ((word >> 5) & 0x1f) as u8;
    if word & 0xFFFF_FC1F == 0xD61F_0000 {
        return rn == reg;
    }
    if word & 0xFFFF_FC1F == 0xD65F_0000 {
        return rn == reg || rn == 30;
    }
    false
}

/// 解码 `B imm26` 的相对偏移（字节，相对当前指令地址）。
#[must_use]
#[poly]
fn branch_imm26_offset(word: u32) -> Option<i32> {
    if word & 0xFC00_0000 != 0x1400_0000 {
        return None;
    }
    let imm26 = word & 0x03FF_FFFF;
    let signed = if imm26 & 0x0200_0000 != 0 {
        (imm26 | 0xFC00_0000) as i32
    } else {
        imm26 as i32
    };
    signed.checked_mul(4)
}

/// 解码函数入口字节中的 trampoline 模式。
///
/// 返回 `Some(PatchInfo)` 表示识别出至少一种模式：
///
/// - `LDR X16/X17, #8` + `BR`/`RET`：`AbsRegJump`，`patch_len = 8`，高置信度；
/// - `ADRP X16/X17` + `ADD` + `BR`/`RET`：`AbsRegJump`，`patch_len = 12`，高置信度；
/// - ARM32 `LDR PC, [PC, #-4]`：`RipIndirectJump`，`patch_len = 4`，高置信度；
/// - `B imm26`：`Rel32Jump`，`patch_len = 4`，低置信度。
///
/// 无匹配或字节不足时返回 `None`。
#[must_use]
#[poly]
pub fn decode_trampoline(bytes: &[u8]) -> Option<PatchInfo> {
    let first = read_word(bytes, 0)?;

    if let Some(reg) = ldr_literal_8_reg(first)
        && let Some(second) = read_word(bytes, 4)
        && branch_or_ret_uses(second, reg)
    {
        return Some(PatchInfo {
            shape: PatchShape::AbsRegJump,
            patch_len: 8,
            target: None,
            confidence: Confidence::High,
            framework: None,
        });
    }

    if let Some(reg) = adrp_reg(first)
        && let Some(second) = read_word(bytes, 4)
        && add_imm_same_reg(second, reg)
        && let Some(third) = read_word(bytes, 8)
        && branch_or_ret_uses(third, reg)
    {
        return Some(PatchInfo {
            shape: PatchShape::AbsRegJump,
            patch_len: 12,
            target: None,
            confidence: Confidence::High,
            framework: None,
        });
    }

    if first == ARM32_LDR_PC_PC_NEG4 {
        return Some(PatchInfo {
            shape: PatchShape::RipIndirectJump,
            patch_len: 4,
            target: None,
            confidence: Confidence::High,
            framework: None,
        });
    }

    if branch_imm26_offset(first).is_some() {
        return Some(PatchInfo {
            shape: PatchShape::Rel32Jump,
            patch_len: 4,
            target: None,
            confidence: Confidence::Low,
            framework: None,
        });
    }

    None
}

/// 判断节名是否属于合法跳转桩（stub）节。
///
/// `__stubs`、`__stub_helper`、`__auth_stubs`、`__objc_stubs`、
/// `__symbol_stubs` 天然包含 `BR` / 间接跳转序列；扫描函数入口时应排除这些
/// 节以避免把正常动态链接桩误判为 hook trampoline。
#[must_use]
#[poly]
pub fn is_stub_section(name: &[u8]) -> bool {
    let names: [&[u8]; 5] = [
        &hide_bytes!(b"__stubs")[..],
        &hide_bytes!(b"__stub_helper")[..],
        &hide_bytes!(b"__auth_stubs")[..],
        &hide_bytes!(b"__objc_stubs")[..],
        &hide_bytes!(b"__symbol_stubs")[..],
    ];
    names.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_known_stub_sections() {
        assert!(is_stub_section(b"__stubs"));
        assert!(is_stub_section(b"__stub_helper"));
        assert!(is_stub_section(b"__auth_stubs"));
        assert!(is_stub_section(b"__objc_stubs"));
        assert!(is_stub_section(b"__symbol_stubs"));
        assert!(!is_stub_section(b"__text"));
        assert!(!is_stub_section(b"__text_exec"));
        assert!(!is_stub_section(b""));
    }

    fn words(words: &[u32]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(words.len() * 4);
        for word in words {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[test]
    fn decodes_ldr_x16_or_x17_then_br() {
        let info = decode_trampoline(&words(&[LDR_X16_8, BR_X16])).unwrap();
        assert_eq!(info.shape, PatchShape::AbsRegJump);
        assert_eq!(info.patch_len, 8);
        assert_eq!(info.confidence, Confidence::High);
        assert_eq!(info.target, None);

        let info = decode_trampoline(&words(&[LDR_X17_8, BR_X17])).unwrap();
        assert_eq!(info.shape, PatchShape::AbsRegJump);
        assert_eq!(info.patch_len, 8);

        // 不匹配的寄存器组合（加载 X16 却 BR X17）不命中。
        assert!(decode_trampoline(&words(&[LDR_X16_8, BR_X17])).is_none());
    }

    #[test]
    fn decodes_ldr_then_ret() {
        let ret_x16 = 0xD65F_0200;
        assert_eq!(
            decode_trampoline(&words(&[LDR_X16_8, ret_x16]))
                .unwrap()
                .patch_len,
            8
        );
        assert_eq!(
            decode_trampoline(&words(&[LDR_X17_8, RET_X30]))
                .unwrap()
                .patch_len,
            8
        );
    }

    #[test]
    fn decodes_adrp_add_br() {
        let adrp_x17 = 0x9000_0011; // ADRP X17, page 0
        let add_x17 = 0x9100_B231; // ADD X17, X17, #0x2c
        let info = decode_trampoline(&words(&[adrp_x17, add_x17, BR_X17])).unwrap();
        assert_eq!(info.shape, PatchShape::AbsRegJump);
        assert_eq!(info.patch_len, 12);
        assert_eq!(info.confidence, Confidence::High);

        let adrp_x16 = 0x9000_0010;
        let add_x16 = 0x9100_B210;
        assert_eq!(
            decode_trampoline(&words(&[adrp_x16, add_x16, BR_X16]))
                .unwrap()
                .patch_len,
            12
        );
        // ADD 使用不同寄存器不命中。
        let add_other = 0x9100_B230;
        assert!(decode_trampoline(&words(&[adrp_x17, add_other, BR_X17])).is_none());
    }

    #[test]
    fn decodes_arm32_literal_pc_jump() {
        let info = decode_trampoline(&words(&[ARM32_LDR_PC_PC_NEG4])).unwrap();
        assert_eq!(info.shape, PatchShape::RipIndirectJump);
        assert_eq!(info.patch_len, 4);
        assert_eq!(info.confidence, Confidence::High);
    }

    #[test]
    fn decodes_branch_imm26_with_low_confidence() {
        let info = decode_trampoline(&words(&[0x1400_0000])).unwrap();
        assert_eq!(info.shape, PatchShape::Rel32Jump);
        assert_eq!(info.patch_len, 4);
        assert_eq!(info.confidence, Confidence::Low);

        assert_eq!(branch_imm26_offset(0x1400_0000), Some(0), "B #0");
        assert_eq!(branch_imm26_offset(0x1400_0004), Some(16));
        assert_eq!(branch_imm26_offset(0x17FF_FFFF), Some(-4));
        assert_eq!(branch_imm26_offset(0x9400_0000), None); // BL 不是 B
    }

    #[test]
    fn rejects_non_matching_and_truncated_bytes() {
        assert!(decode_trampoline(&[]).is_none());
        assert!(decode_trampoline(&[0x00, 0x00, 0x20]).is_none());
        // LDR X16,#8 截断，缺少第二条指令。
        let truncated = &words(&[LDR_X16_8])[..];
        assert!(decode_trampoline(truncated).is_none());
        // NOP / 普通 ADD 等指令。
        let nop = 0xD503_201F;
        let mov_x0_x0 = 0xAA00_03E0;
        assert!(decode_trampoline(&words(&[nop, mov_x0_x0])).is_none());
    }
}
