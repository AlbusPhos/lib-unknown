// SPDX-License-Identifier: MPL-2.0

//! ARM64 / ARM / Thumb 入口跳转序列解码。

use lib_unknown_polymorphism::poly;

use super::super::contracts::{Confidence, PatchInfo, PatchShape};
use super::util::{add_signed, read_u16_le_at, read_u32_le_at, read_u64_le_at, sign_extend};

/// `BR Xn` 右移 10 位后的固定编码魔数（等价于 `(insn & BR_MASK) == BR_ENCODING`）。
///
/// 报告实测纠正过的值是 `0x3587C0`，不是 `0x35B7C0`。
pub(super) const BR_SHIFT_MAGIC: u32 = 0x0035_87C0;
/// `RET Xn` 右移 10 位后的固定编码魔数。
pub(super) const RET_SHIFT_MAGIC: u32 = 0x0035_97C0;
/// `BR Xn` 的寄存器无关掩码。
pub(super) const BR_MASK: u32 = 0xFFFF_FC1F;
/// `BR Xn` 的固定编码基值。
pub(super) const BR_ENCODING: u32 = 0xD61F_0000;

/// 解码 ARM64 入口跳转序列（基址为 0，目标地址相对 buffer 起点）。
#[poly]
pub(super) fn decode_arm64_at(bytes: &[u8], addr: usize) -> Option<PatchInfo> {
    let w0 = read_u32_le_at(bytes, 0)?;

    if bytes.len() >= 8 {
        let w1 = read_u32_le_at(bytes, 4)?;
        if let Some((_is_ret, rn)) = decode_register_branch(w1) {
            for rt in [16u32, 17u32] {
                if is_ldr_literal_x8(w0, rt) && rn == rt {
                    let target = if bytes.len() >= 16 {
                        read_u64_le_at(bytes, 8).and_then(|value| usize::try_from(value).ok())
                    } else {
                        None
                    };
                    return Some(PatchInfo {
                        shape: PatchShape::AbsRegJump,
                        patch_len: if bytes.len() >= 16 { 16 } else { 8 },
                        target,
                        confidence: Confidence::High,
                        framework: None,
                    });
                }
            }
        }
    }

    if bytes.len() >= 12 {
        let w1 = read_u32_le_at(bytes, 4)?;
        let w2 = read_u32_le_at(bytes, 8)?;
        if let Some((rd, pages)) = decode_adrp(w0)
            && (rd == 16 || rd == 17)
            && let Some(add_imm) = decode_add_imm_same_reg(w1, rd)
            && let Some((false, rn)) = decode_register_branch(w2)
            && rn == rd
        {
            let target = compute_adrp_target(addr, pages, add_imm);
            return Some(PatchInfo {
                shape: PatchShape::AbsRegJump,
                patch_len: 12,
                target,
                confidence: Confidence::High,
                framework: None,
            });
        }
    }

    if (w0 & 0xFC00_0000) == 0x1400_0000 {
        let offset = sign_extend((w0 & 0x03FF_FFFF) as u64, 26) << 2;
        let target = add_signed(addr, offset);
        return Some(PatchInfo {
            shape: PatchShape::Rel32Jump,
            patch_len: 4,
            target,
            confidence: Confidence::Medium,
            framework: None,
        });
    }

    if (w0 & 0xFFE0_001F) == 0xD420_0000 {
        return Some(PatchInfo {
            shape: PatchShape::Int3,
            patch_len: 4,
            target: None,
            confidence: Confidence::Low,
            framework: None,
        });
    }

    None
}

/// 判定 `LDR Xt, #8`（literal，64 位）。
#[poly]
fn is_ldr_literal_x8(insn: u32, rt: u32) -> bool {
    (insn & 0xFF00_0000) == 0x5800_0000 && (insn & 0x1F) == rt && ((insn >> 5) & 0x0007_FFFF) == 2
}

/// 解码 `BR Xn` / `RET Xn`，返回 `(是否 RET, 目标寄存器号)`。
#[poly]
fn decode_register_branch(insn: u32) -> Option<(bool, u32)> {
    if (insn & 0x1F) != 0 {
        return None;
    }
    let magic = insn >> 10;
    if magic == BR_SHIFT_MAGIC {
        return Some((false, (insn >> 5) & 31));
    }
    if magic == RET_SHIFT_MAGIC {
        return Some((true, (insn >> 5) & 31));
    }
    None
}

/// 解码 ADRP 指令，返回 `(Rd, 有符号页数)`。
#[poly]
fn decode_adrp(insn: u32) -> Option<(u32, i64)> {
    if (insn & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    let rd = insn & 31;
    let immlo = (insn >> 29) & 3;
    let immhi = (insn >> 5) & 0x0007_FFFF;
    let raw = ((immhi as u64) << 2) | immlo as u64;
    Some((rd, sign_extend(raw, 21)))
}

/// 判定 `ADD Xd, Xn, #imm{, lsl #12}` 且源/目的均为 `reg`。
#[poly]
fn decode_add_imm_same_reg(insn: u32, reg: u32) -> Option<u64> {
    if (insn >> 24) != 0x91 {
        return None;
    }
    let shift = (insn >> 22) & 3;
    if shift > 1 {
        return None;
    }
    let rn = (insn >> 5) & 31;
    let rd = insn & 31;
    if rn != reg || rd != reg {
        return None;
    }
    let imm12 = ((insn >> 10) & 0x0FFF) as u64;
    Some(imm12 << (shift * 12))
}

/// 将 ADRP 页基址与 ADD 页内偏移合成为绝对目标。
#[poly]
fn compute_adrp_target(addr: usize, pages: i64, add_imm: u64) -> Option<usize> {
    let page_base = addr & !0xFFF;
    let total = page_base as i128 + ((pages as i128) << 12) + add_imm as i128;
    usize::try_from(total).ok()
}

/// 解码 ARM（A32）入口跳转：`LDR PC, [PC, #-4]` 与 `B imm24`。
#[poly]
pub(super) fn decode_arm_at(bytes: &[u8], addr: usize) -> Option<PatchInfo> {
    let w0 = read_u32_le_at(bytes, 0)?;

    if w0 == 0xE51F_F004 {
        let target = read_u32_le_at(bytes, 4).and_then(|value| usize::try_from(value).ok());
        return Some(PatchInfo {
            shape: PatchShape::RipIndirectJump,
            patch_len: if bytes.len() >= 8 { 8 } else { 4 },
            target,
            confidence: Confidence::High,
            framework: None,
        });
    }

    if (w0 & 0xFF00_0000) == 0xEA00_0000 {
        let offset = sign_extend((w0 & 0x00FF_FFFF) as u64, 24) << 2;
        let target = addr
            .checked_add(8)
            .and_then(|base| add_signed(base, offset));
        return Some(PatchInfo {
            shape: PatchShape::Rel32Jump,
            patch_len: 4,
            target,
            confidence: Confidence::Medium,
            framework: None,
        });
    }

    if w0 == 0xE7FF_DEFE {
        return Some(PatchInfo {
            shape: PatchShape::Int3,
            patch_len: 4,
            target: None,
            confidence: Confidence::Low,
            framework: None,
        });
    }

    None
}

/// 解码 Thumb / Thumb-2 入口跳转：`LDR.W PC, [PC, #imm]`、`B` 与 `B.W`。
#[poly]
pub(super) fn decode_thumb_at(bytes: &[u8], addr: usize) -> Option<PatchInfo> {
    let hw0 = read_u16_le_at(bytes, 0)?;

    if bytes.len() >= 4 {
        let hw1 = read_u16_le_at(bytes, 2)?;
        if (hw0 & 0xFF7F) == 0xF85F && (hw1 & 0xF000) == 0xF000 {
            let add = (hw0 >> 7) & 1 == 1;
            // Thumb-2 T2 编码 `LDR.W PC,[PC,#imm12]` 的 imm12 为零扩展字节偏移（未缩放）。
            let imm = i64::from((hw1 & 0x0FFF) as u32);
            let base = addr.wrapping_add(4) & !0x3;
            let literal_addr = if add {
                add_signed(base, imm)
            } else {
                add_signed(base, -imm)
            };
            let offset = literal_addr
                .and_then(|literal| literal.checked_sub(addr))
                .filter(|&offset| offset >= 4 && offset % 4 == 0)?;
            let target = if offset.checked_add(4).is_some_and(|end| end <= bytes.len()) {
                read_u32_le_at(bytes, offset).and_then(|value| usize::try_from(value).ok())
            } else {
                None
            };
            let patch_len = match offset.checked_add(4) {
                Some(end) if end <= bytes.len() && end <= usize::from(u8::MAX) => end as u8,
                _ => 4,
            };
            return Some(PatchInfo {
                shape: PatchShape::RipIndirectJump,
                patch_len,
                target,
                confidence: Confidence::High,
                framework: None,
            });
        }

        if (hw0 & 0xF800) == 0xF000 && (hw1 & 0xD000) == 0x9000 {
            let s = ((hw0 >> 10) & 1) as u64;
            let imm10 = (hw0 & 0x03FF) as u64;
            let j1 = ((hw1 >> 13) & 1) as u64;
            let j2 = ((hw1 >> 11) & 1) as u64;
            let imm11 = (hw1 & 0x07FF) as u64;
            let i1 = (j1 ^ s ^ 1) & 1;
            let i2 = (j2 ^ s ^ 1) & 1;
            let raw = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
            let offset = sign_extend(raw, 25);
            let target = addr
                .checked_add(4)
                .and_then(|base| add_signed(base, offset));
            return Some(PatchInfo {
                shape: PatchShape::Rel32Jump,
                patch_len: 4,
                target,
                confidence: Confidence::Medium,
                framework: None,
            });
        }
    }

    if (hw0 & 0xF800) == 0xE000 {
        let offset = sign_extend((hw0 & 0x07FF) as u64, 11) << 1;
        let target = addr
            .checked_add(4)
            .and_then(|base| add_signed(base, offset));
        return Some(PatchInfo {
            shape: PatchShape::Rel8Jump,
            patch_len: 2,
            target,
            confidence: Confidence::Medium,
            framework: None,
        });
    }

    None
}
