// SPDX-License-Identifier: MPL-2.0

//! x86 / x86_64 入口 patch 形态分类。

use lib_unknown_polymorphism::poly;

use super::super::contracts::{Arch, Confidence, Framework, PatchInfo, PatchShape};
use super::Decoded;
use super::util::{
    add_signed, nop_padding_prefix, read_i32_le_at, read_inline_pointer, read_u32_le_at,
    read_u64_le_at,
};

/// 识别 x86 / x86_64 入口处的 patch 形态并计算目标地址。
#[poly]
pub(super) fn classify_x86_at(bytes: &[u8], arch: Arch, addr: usize) -> Decoded {
    if bytes.is_empty() {
        return Decoded::from_info(PatchInfo {
            shape: PatchShape::None,
            patch_len: 0,
            target: None,
            confidence: Confidence::Low,
            framework: None,
        });
    }
    const MAX_PREFIX_SKIPS: usize = 4;
    let mut prefix_len = 0usize;
    if arch != Arch::X86 {
        while prefix_len / 3 < MAX_PREFIX_SKIPS
            && prefix_len + 3 <= bytes.len()
            && bytes[prefix_len..prefix_len + 3] == [0x4C, 0x8B, 0xD1]
        {
            prefix_len += 3;
        }
    }
    let body = &bytes[prefix_len..];
    let mut decoded = classify_x86_body(body, arch, addr.saturating_add(prefix_len));
    if prefix_len > 0 {
        if decoded.info.shape == PatchShape::Unknown || decoded.info.shape == PatchShape::None {
            return unknown_x86(bytes);
        }
        decoded.info.patch_len = decoded
            .info
            .patch_len
            .saturating_add(u8::try_from(prefix_len).unwrap_or(u8::MAX));
    }
    decoded
}

#[poly]
fn classify_x86_body(bytes: &[u8], arch: Arch, addr: usize) -> Decoded {
    if bytes.is_empty() {
        return unknown_x86(bytes);
    }
    if arch != Arch::X86
        && let Some(decoded) = match_unique_templates(bytes)
    {
        return decoded;
    }

    match bytes[0] {
        0xE9 if bytes.len() >= 5 => relative_jump32(bytes, addr),
        0xEB if bytes.len() >= 2 => short_jump(bytes, addr),
        0x68 if bytes.len() >= 6 => push_ret(bytes, arch),
        0xCC => Decoded::from_info(PatchInfo {
            shape: PatchShape::Int3,
            patch_len: 1,
            target: None,
            confidence: Confidence::Medium,
            framework: None,
        }),
        0xFF if bytes.len() >= 2 => match bytes[1] {
            0x25 => indirect_transfer(bytes, arch, addr, false),
            0x15 => indirect_transfer(bytes, arch, addr, true),
            _ => unknown_x86(bytes),
        },
        0x48..=0x4F if arch != Arch::X86 && bytes.len() >= 2 && matches!(bytes[1], 0xB8..=0xBF) => {
            mov_imm64_jump_reg(bytes, arch)
        }
        0xB8..=0xBF if bytes.len() >= 5 => mov_imm32_jump_reg(bytes, arch),
        _ => unknown_x86(bytes),
    }
}

/// 匹配具有唯一框架指纹的 x86_64 模板。
#[poly]
fn match_unique_templates(bytes: &[u8]) -> Option<Decoded> {
    // subhook 远距 14B：68 <lo32> C7 44 24 04 <hi32> C3
    if bytes.len() >= 14
        && bytes[0] == 0x68
        && bytes[5..9] == [0xC7, 0x44, 0x24, 0x04]
        && bytes[13] == 0xC3
    {
        let lo = read_u32_le_at(bytes, 1)? as u64;
        let hi = read_u32_le_at(bytes, 9)? as u64;
        let target = usize::try_from((hi << 32) | lo).ok();
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::SubhookJmp64,
            patch_len: 14,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::Subhook),
        }));
    }

    // frida-gum FULL 16B：FF 25 02 00 00 00 0F 0B <abs64>
    if bytes.len() >= 16
        && bytes[0..6] == [0xFF, 0x25, 0x02, 0x00, 0x00, 0x00]
        && bytes[6..8] == [0x0F, 0x0B]
    {
        let target = read_u64_le_at(bytes, 8).and_then(|value| usize::try_from(value).ok());
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::FridaGumFull,
            patch_len: 16,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::FridaGum),
        }));
    }

    // SafetyHook 就地 FF-hook 14B：FF 25 00 00 00 00 <abs64>
    if bytes.len() >= 14 && bytes[0..6] == [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00] {
        let target = read_u64_le_at(bytes, 6).and_then(|value| usize::try_from(value).ok());
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::SafetyHookFf,
            patch_len: 14,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::SafetyHook),
        }));
    }

    // PolyHook INPLACE_SHORT 12B：48 B8 <abs64> 50 C3
    if bytes.len() >= 12 && bytes[0..2] == [0x48, 0xB8] && bytes[10..12] == [0x50, 0xC3] {
        let target = read_u64_le_at(bytes, 2).and_then(|value| usize::try_from(value).ok());
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::PolyHookShort,
            patch_len: 12,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::PolyHook),
        }));
    }

    // PolyHook INPLACE 23B：48 8D 64 24 80 50 48 B8 <abs64> 48 87 04 24 C2 80 00
    if bytes.len() >= 23
        && bytes[0..8] == [0x48, 0x8D, 0x64, 0x24, 0x80, 0x50, 0x48, 0xB8]
        && bytes[16..23] == [0x48, 0x87, 0x04, 0x24, 0xC2, 0x80, 0x00]
    {
        let target = read_u64_le_at(bytes, 8).and_then(|value| usize::try_from(value).ok());
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::PolyHookInplace,
            patch_len: 23,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::PolyHook),
        }));
    }

    // Dobby x64 closure 模板：FF 35 06 00 00 00 FF 25 08 00 00 00
    if bytes.len() >= 12
        && bytes[0..12]
            == [
                0xFF, 0x35, 0x06, 0x00, 0x00, 0x00, 0xFF, 0x25, 0x08, 0x00, 0x00, 0x00,
            ]
    {
        let target = if bytes.len() >= 28 {
            read_u64_le_at(bytes, 20).and_then(|value| usize::try_from(value).ok())
        } else {
            None
        };
        return Some(Decoded::from_info(PatchInfo {
            shape: PatchShape::RipIndirectJump,
            patch_len: 12,
            target,
            confidence: Confidence::High,
            framework: Some(Framework::Dobby),
        }));
    }

    None
}

/// 分类 `E9 rel32`，并在可见时识别二级填充特征。
#[poly]
fn relative_jump32(bytes: &[u8], addr: usize) -> Decoded {
    let rel = match read_i32_le_at(bytes, 1) {
        Some(value) => value,
        None => return unknown_x86(bytes),
    };
    let target = addr
        .checked_add(5)
        .and_then(|next| add_signed(next, rel as i64));

    if bytes.len() >= 7 && bytes[5] == 0xEB && bytes[6] == 0xF9 {
        return Decoded::from_info(PatchInfo {
            shape: PatchShape::HotPatch,
            patch_len: 7,
            target,
            confidence: Confidence::Medium,
            framework: None,
        });
    }

    let trailing = bytes.get(5..).unwrap_or(&[]);
    let cc_len = trailing.iter().take_while(|&&byte| byte == 0xCC).count();
    let (nop_bytes, has_multi_byte) = nop_padding_prefix(trailing);
    let (confidence, framework) = if cc_len >= 4 {
        (Confidence::High, Some(Framework::Detours))
    } else if cc_len >= 1 {
        (Confidence::Medium, Some(Framework::Detours))
    } else if has_multi_byte && nop_bytes >= 4 {
        (Confidence::High, Some(Framework::PolyHook))
    } else if has_multi_byte {
        (Confidence::Medium, Some(Framework::PolyHook))
    } else {
        (Confidence::Medium, None)
    };

    Decoded::from_info(PatchInfo {
        shape: PatchShape::Rel32Jump,
        patch_len: 5,
        target,
        confidence,
        framework,
    })
}

/// 分类 `EB rel8` 与 hot-patch `EB F9`。
#[poly]
fn short_jump(bytes: &[u8], addr: usize) -> Decoded {
    let rel = bytes[1] as i8 as i64;
    let target = addr.checked_add(2).and_then(|next| add_signed(next, rel));
    let shape = if bytes[1] == 0xF9 {
        PatchShape::HotPatch
    } else {
        PatchShape::Rel8Jump
    };
    Decoded::from_info(PatchInfo {
        shape,
        patch_len: 2,
        target,
        confidence: Confidence::Medium,
        framework: None,
    })
}

/// 分类 `68 imm32 C3`（PUSH imm32; RET）。
#[poly]
fn push_ret(bytes: &[u8], arch: Arch) -> Decoded {
    if bytes.len() < 6 || bytes[5] != 0xC3 {
        return unknown_x86(bytes);
    }
    let target = read_u32_le_at(bytes, 1).and_then(|value| {
        if arch == Arch::X86 {
            usize::try_from(value).ok()
        } else {
            let signed = i64::from(value as i32);
            usize::try_from(signed as u64).ok()
        }
    });
    Decoded::from_info(PatchInfo {
        shape: PatchShape::PushRet,
        patch_len: 6,
        target,
        confidence: Confidence::Medium,
        framework: None,
    })
}

/// 分类 `FF 25`（jmp）/ `FF 15`（call）间接跳转，并解析内联指针槽。
#[poly]
fn indirect_transfer(bytes: &[u8], arch: Arch, addr: usize, is_call: bool) -> Decoded {
    let disp = match read_i32_le_at(bytes, 2) {
        Some(value) => value,
        None => return unknown_x86(bytes),
    };
    let slot = if arch == Arch::X86 {
        Some(disp as u32 as usize)
    } else {
        addr.checked_add(6)
            .and_then(|next| add_signed(next, disp as i64))
    };
    let width = if arch == Arch::X86 { 4 } else { 8 };
    let target = slot.and_then(|slot_addr| read_inline_pointer(bytes, addr, slot_addr, width));
    Decoded {
        info: PatchInfo {
            shape: if is_call {
                PatchShape::RipIndirectCall
            } else {
                PatchShape::RipIndirectJump
            },
            patch_len: 6,
            target,
            confidence: Confidence::Medium,
            framework: None,
        },
        indirect_slot: slot,
    }
}

/// 分类 x64 `MOV reg, imm64` + 同寄存器 `JMP/CALL reg`。
#[poly]
fn mov_imm64_jump_reg(bytes: &[u8], arch: Arch) -> Decoded {
    if bytes.len() < 10 {
        return unknown_x86(bytes);
    }
    let reg = (((bytes[0] & 1) as usize) << 3) | ((bytes[1] & 7) as usize);
    let rest = bytes.get(10..).unwrap_or(&[]);
    let Some((is_jmp, consumed)) = match_reg_branch(rest, reg, arch != Arch::X86) else {
        return unknown_x86(bytes);
    };
    if !is_jmp {
        return unknown_x86(bytes);
    }
    let target = read_u64_le_at(bytes, 2).and_then(|value| usize::try_from(value).ok());
    Decoded::from_info(PatchInfo {
        shape: PatchShape::AbsRegJump,
        patch_len: 10u8.saturating_add(consumed as u8),
        target,
        confidence: Confidence::Medium,
        framework: None,
    })
}

/// 分类 32 位 `MOV reg, imm32` + 同寄存器 `JMP/CALL reg`。
#[poly]
fn mov_imm32_jump_reg(bytes: &[u8], arch: Arch) -> Decoded {
    let reg = (bytes[0] & 7) as usize;
    let rest = bytes.get(5..).unwrap_or(&[]);
    let Some((is_jmp, consumed)) = match_reg_branch(rest, reg, arch != Arch::X86) else {
        return unknown_x86(bytes);
    };
    if !is_jmp {
        return unknown_x86(bytes);
    }
    let target = read_u32_le_at(bytes, 1).and_then(|value| usize::try_from(value).ok());
    Decoded::from_info(PatchInfo {
        shape: PatchShape::AbsRegJump,
        patch_len: 5u8.saturating_add(consumed as u8),
        target,
        confidence: Confidence::Medium,
        framework: None,
    })
}

/// 匹配同寄存器的 `FF /4`（JMP）或 `FF /2`（CALL），返回是否为 JMP 与消耗字节数。
#[poly]
fn match_reg_branch(rest: &[u8], reg: usize, allow_rex: bool) -> Option<(bool, usize)> {
    let mut index = 0usize;
    let mut rex_b = 0usize;
    if allow_rex
        && let Some(&byte) = rest.first()
        && matches!(byte, 0x40..=0x4F)
    {
        rex_b = (byte & 1) as usize;
        index = 1;
    }
    if (reg >> 3) != rex_b {
        return None;
    }
    let opcode = *rest.get(index)?;
    let modrm = *rest.get(index.checked_add(1)?)?;
    if opcode != 0xFF {
        return None;
    }
    let low = (reg & 7) as u8;
    let is_jmp = modrm == (0xE0 | low);
    let is_call = modrm == (0xD0 | low);
    if is_jmp || is_call {
        Some((is_jmp, index + 2))
    } else {
        None
    }
}

/// 未识别字节窗口的默认结果。
#[poly]
fn unknown_x86(bytes: &[u8]) -> Decoded {
    Decoded::from_info(PatchInfo {
        shape: if bytes.is_empty() {
            PatchShape::None
        } else {
            PatchShape::Unknown
        },
        patch_len: 0,
        target: None,
        confidence: Confidence::Low,
        framework: None,
    })
}
