// SPDX-License-Identifier: MPL-2.0

//! `pattern` 模块的合成字节单元测试。

use alloc::vec;
use alloc::vec::Vec;

use super::super::contracts::ByteReader;
use super::arm;
use super::*;

struct Memory {
    base: usize,
    bytes: Vec<u8>,
}

impl Memory {
    fn new(base: usize, size: usize) -> Self {
        Self {
            base,
            bytes: vec![0u8; size],
        }
    }

    fn write(&mut self, addr: usize, data: &[u8]) {
        let offset = addr.checked_sub(self.base).expect("address in range");
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }
}

impl ByteReader for Memory {
    fn read(&self, addr: usize, out: &mut [u8]) -> Option<usize> {
        let offset = addr.checked_sub(self.base)?;
        if offset >= self.bytes.len() {
            return Some(0);
        }
        let count = (self.bytes.len() - offset).min(out.len());
        out[..count].copy_from_slice(&self.bytes[offset..offset + count]);
        Some(count)
    }
}

fn write_jmp32(memory: &mut Memory, addr: usize, target: usize) {
    let rel =
        i64::try_from(target).expect("target fits") - i64::try_from(addr + 5).expect("addr fits");
    let rel = i32::try_from(rel).expect("rel32 fits");
    let mut code = [0u8; 5];
    code[0] = 0xE9;
    code[1..].copy_from_slice(&rel.to_le_bytes());
    memory.write(addr, &code);
}

fn push_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn words(values: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for &value in values {
        push_u32(&mut bytes, value);
    }
    bytes
}

#[test]
fn x86_relative_and_indirect_shapes() {
    let mut e9 = vec![0xE9];
    push_u32(&mut e9, 0x10);
    let info = classify_patch(&e9, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.patch_len, 5);
    assert_eq!(info.target, Some(0x15));
    assert_eq!(info.framework, None);
    assert!(matches!(
        info.confidence,
        Confidence::Low | Confidence::Medium
    ));

    let at = classify_patch_at(&e9, Arch::X86_64, 0x1000);
    assert_eq!(at.target, Some(0x1015));

    let eb = [0xEB, 0x7F];
    let info = classify_patch(&eb, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Rel8Jump);
    assert_eq!(info.patch_len, 2);
    assert_eq!(info.target, Some(0x81));

    let mut ff25 = vec![0xFF, 0x25];
    push_u32(&mut ff25, 4);
    ff25.resize(10, 0);
    let target = 0x1122_3344_5566_7788u64;
    push_u64(&mut ff25, target);
    let info = classify_patch(&ff25, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 6);
    assert_eq!(info.target, usize::try_from(target).ok());

    let mut ff15 = vec![0xFF, 0x15];
    push_u32(&mut ff15, 4);
    ff15.resize(10, 0);
    let target = 0xCAFE_BABE_DEAD_BEEFu64;
    push_u64(&mut ff15, target);
    let info = classify_patch(&ff15, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::RipIndirectCall);
    assert_eq!(info.patch_len, 6);
    assert_eq!(info.target, usize::try_from(target).ok());
}

#[test]
fn x86_mov_imm_jump_and_call_register() {
    let imm = 0x1122_3344_5566_7788u64;
    let mut rax_jmp = vec![0x48, 0xB8];
    push_u64(&mut rax_jmp, imm);
    rax_jmp.extend_from_slice(&[0xFF, 0xE0]);
    let info = classify_patch(&rax_jmp, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, usize::try_from(imm).ok());

    let mut rax_call = vec![0x48, 0xB8];
    push_u64(&mut rax_call, imm);
    rax_call.extend_from_slice(&[0xFF, 0xD0]);
    let info = classify_patch(&rax_call, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Unknown);
    assert_eq!(info.patch_len, 0);
    assert_eq!(info.target, None);

    let mut r10 = vec![0x49, 0xBA];
    push_u64(&mut r10, imm);
    r10.extend_from_slice(&[0x41, 0xFF, 0xE2]);
    let info = classify_patch(&r10, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 13);
    assert_eq!(info.target, usize::try_from(imm).ok());

    let mut prefixed = vec![0x4C, 0x8B, 0xD1, 0x49, 0xBA];
    push_u64(&mut prefixed, imm);
    prefixed.extend_from_slice(&[0x41, 0xFF, 0xE2]);
    let info = classify_patch(&prefixed, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 16);
    assert_eq!(info.target, usize::try_from(imm).ok());

    let mut prefixed_e9 = vec![0x4C, 0x8B, 0xD1, 0xE9];
    push_u32(&mut prefixed_e9, 0x100);
    let info = classify_patch(&prefixed_e9, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.patch_len, 8);
    assert_eq!(info.target, Some(0x108));

    let mut x86_mov = vec![0xB8];
    push_u32(&mut x86_mov, 0x1234_5678);
    x86_mov.extend_from_slice(&[0xFF, 0xE0]);
    let info = classify_patch(&x86_mov, Arch::X86);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 7);
    assert_eq!(info.target, Some(0x1234_5678));
}

#[test]
fn x86_prefix_recursion_and_push_ret_sign_are_bounded() {
    let mut four_prefixes = Vec::new();
    for _ in 0..4 {
        four_prefixes.extend_from_slice(&[0x4C, 0x8B, 0xD1]);
    }
    four_prefixes.push(0xE9);
    push_u32(&mut four_prefixes, 4);
    let info = classify_patch(&four_prefixes, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.patch_len, 17);
    assert_eq!(info.target, Some(21));

    let mut five_prefixes = Vec::new();
    for _ in 0..5 {
        five_prefixes.extend_from_slice(&[0x4C, 0x8B, 0xD1]);
    }
    five_prefixes.push(0xE9);
    push_u32(&mut five_prefixes, 4);
    let info = classify_patch(&five_prefixes, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Unknown);
    assert_eq!(info.patch_len, 0);

    // 仅由前缀组成、body 为空的输入必须安全归类为 Unknown（不得 panic）。
    for count in 1..=4 {
        let mut prefix_only = Vec::new();
        for _ in 0..count {
            prefix_only.extend_from_slice(&[0x4C, 0x8B, 0xD1]);
        }
        let info = classify_patch(&prefix_only, Arch::X86_64);
        assert_eq!(info.shape, PatchShape::Unknown);
        assert_eq!(info.patch_len, 0);
    }

    let push_negative = [0x68, 0x00, 0x00, 0x00, 0x80, 0xC3];
    let x86_64 = classify_patch(&push_negative, Arch::X86_64);
    assert_eq!(x86_64.shape, PatchShape::PushRet);
    assert_eq!(x86_64.patch_len, 6);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(x86_64.target, Some(0xffff_ffff_8000_0000usize));
    #[cfg(target_pointer_width = "32")]
    assert_eq!(x86_64.target, None);
    let x86 = classify_patch(&push_negative, Arch::X86);
    assert_eq!(x86.shape, PatchShape::PushRet);
    assert_eq!(x86.target, Some(0x8000_0000usize));
}

#[test]
fn truncated_frida_template_is_not_misclassified() {
    let truncated = [0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B];
    let info = classify_patch(&truncated, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 6);
    assert_eq!(info.target, None);
    assert_eq!(info.framework, None);

    let mut almost = truncated.to_vec();
    almost.extend_from_slice(&[0x11; 7]);
    let info = classify_patch(&almost, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 6);
    assert_eq!(info.target, None);
}

#[test]
fn x86_push_ret_int3_and_normal_prologue() {
    let info = classify_patch(&[0x68, 0x78, 0x56, 0x34, 0x12, 0xC3], Arch::X86_64);
    assert_eq!(info.shape, PatchShape::PushRet);
    assert_eq!(info.patch_len, 6);
    assert_eq!(info.target, Some(0x1234_5678));

    let info = classify_patch(&[0xCC], Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Int3);
    assert_eq!(info.patch_len, 1);

    let info = classify_patch(&[0x55, 0x48, 0x89, 0xE5], Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Unknown);
    assert_eq!(info.target, None);
    assert_eq!(info.framework, None);

    let empty = classify_patch(&[], Arch::X86_64);
    assert_eq!(empty.shape, PatchShape::None);
    assert_eq!(empty.patch_len, 0);
}

#[test]
fn x86_unique_framework_templates() {
    let mut subhook = vec![0x68];
    push_u32(&mut subhook, 0);
    subhook.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
    push_u32(&mut subhook, 0x1000);
    subhook.push(0xC3);
    let info = classify_patch(&subhook, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::SubhookJmp64);
    assert_eq!(info.patch_len, 14);
    assert_eq!(info.target, usize::try_from(0x1000_0000_0000u64).ok());
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.framework, Some(Framework::Subhook));

    let abs64 = 0x1122_3344_5566_7788u64;
    let mut frida = vec![0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B];
    push_u64(&mut frida, abs64);
    let info = classify_patch(&frida, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::FridaGumFull);
    assert_eq!(info.patch_len, 16);
    assert_eq!(info.target, usize::try_from(abs64).ok());
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.framework, Some(Framework::FridaGum));

    let mut safety = vec![0xFF, 0x25, 0x00, 0x00, 0x00, 0x00];
    push_u64(&mut safety, abs64);
    let info = classify_patch(&safety, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::SafetyHookFf);
    assert_eq!(info.patch_len, 14);
    assert_eq!(info.target, usize::try_from(abs64).ok());
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.framework, Some(Framework::SafetyHook));

    let mut poly_short = vec![0x48, 0xB8];
    push_u64(&mut poly_short, abs64);
    poly_short.extend_from_slice(&[0x50, 0xC3]);
    let info = classify_patch(&poly_short, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::PolyHookShort);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, usize::try_from(abs64).ok());
    assert_eq!(info.framework, Some(Framework::PolyHook));

    let mut poly_inplace = vec![0x48, 0x8D, 0x64, 0x24, 0x80, 0x50, 0x48, 0xB8];
    push_u64(&mut poly_inplace, abs64);
    poly_inplace.extend_from_slice(&[0x48, 0x87, 0x04, 0x24, 0xC2, 0x80, 0x00]);
    let info = classify_patch(&poly_inplace, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::PolyHookInplace);
    assert_eq!(info.patch_len, 23);
    assert_eq!(info.target, usize::try_from(abs64).ok());
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.framework, Some(Framework::PolyHook));

    let mut dobby = vec![
        0xFF, 0x35, 0x06, 0x00, 0x00, 0x00, 0xFF, 0x25, 0x08, 0x00, 0x00, 0x00,
    ];
    let info = classify_patch(&dobby, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, None);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.framework, Some(Framework::Dobby));

    push_u64(&mut dobby, 0x1000);
    push_u64(&mut dobby, 0x2000);
    let info = classify_patch(&dobby, Arch::X86_64);
    assert_eq!(info.target, Some(0x2000));
}

#[test]
fn x86_hotpatch_window_and_eb_f9() {
    let mut window = vec![0u8; 32];
    window[11] = 0xE9;
    window[12..16].copy_from_slice(&0x30i32.to_le_bytes());
    window[16] = 0xEB;
    window[17] = 0xF9;
    let info = classify_patch_window(&window, 16, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::HotPatch);
    assert_eq!(info.patch_len, 7);
    assert_eq!(info.target, Some(0x40));

    let info = classify_patch_window_at(&window, 16, Arch::X86_64, 0x1000);
    assert_eq!(info.shape, PatchShape::HotPatch);
    assert_eq!(info.target, Some(0x1040));

    let info = classify_patch(&[0xEB, 0xF9], Arch::X86_64);
    assert_eq!(info.shape, PatchShape::HotPatch);
    assert_eq!(info.patch_len, 2);
    assert_eq!(info.target, None);

    let info = classify_patch_at(&[0xEB, 0xF9], Arch::X86_64, 0x1000);
    assert_eq!(info.shape, PatchShape::HotPatch);
    assert_eq!(info.target, Some(0xFFB));
}

#[test]
fn framework_secondary_evidence_and_conservative_matching() {
    let mut e9 = vec![0xE9];
    push_u32(&mut e9, 0x10);

    let generic = match_framework(&e9, &FrameworkContext::default()).expect("generic jump shape");
    assert_eq!(generic.framework, None);
    assert!(matches!(
        generic.confidence,
        Confidence::Low | Confidence::Medium
    ));
    assert_eq!(generic.shape, PatchShape::Rel32Jump);

    let mut e9_cc = e9.clone();
    e9_cc.extend_from_slice(&[0xCC, 0xCC, 0xCC, 0xCC]);
    let info = classify_patch(&e9_cc, Arch::X86_64);
    assert_eq!(info.framework, Some(Framework::Detours));
    assert_eq!(info.confidence, Confidence::High);
    let matched = match_framework(&e9_cc, &FrameworkContext::default()).expect("detours match");
    assert_eq!(matched.framework, Some(Framework::Detours));
    assert_eq!(matched.confidence, Confidence::High);

    let mut e9_single_cc = e9.clone();
    e9_single_cc.push(0xCC);
    let matched =
        match_framework(&e9_single_cc, &FrameworkContext::default()).expect("single cc match");
    assert_eq!(matched.framework, Some(Framework::Detours));
    assert_eq!(matched.confidence, Confidence::Medium);

    let mut e9_nop = e9.clone();
    e9_nop.extend_from_slice(&[0x66, 0x90]);
    let matched = match_framework(&e9_nop, &FrameworkContext::default()).expect("polyhook match");
    assert_eq!(matched.framework, Some(Framework::PolyHook));
    assert_eq!(matched.confidence, Confidence::Medium);

    let mut e9_nop_long = e9.clone();
    e9_nop_long.extend_from_slice(&[0x0F, 0x1F, 0x40, 0x00]);
    let matched =
        match_framework(&e9_nop_long, &FrameworkContext::default()).expect("polyhook high match");
    assert_eq!(matched.framework, Some(Framework::PolyHook));
    assert_eq!(matched.confidence, Confidence::High);

    let mut relay = vec![0xFF, 0x25, 0x00, 0x00, 0x00, 0x00];
    push_u64(&mut relay, 0x1234);
    let relay_ctx = FrameworkContext {
        target_bytes: &relay,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &relay_ctx).expect("minhook match");
    assert_eq!(matched.framework, Some(Framework::MinHook));
    assert!(matches!(
        matched.confidence,
        Confidence::Medium | Confidence::High
    ));

    let relay_high_ctx = FrameworkContext {
        target_bytes: &relay,
        minhook_slot: true,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &relay_high_ctx).expect("minhook high match");
    assert_eq!(matched.framework, Some(Framework::MinHook));
    assert_eq!(matched.confidence, Confidence::High);

    let mut subhook = vec![0x68];
    push_u32(&mut subhook, 0);
    subhook.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
    push_u32(&mut subhook, 0x1000);
    subhook.push(0xC3);
    let chain_ctx = FrameworkContext {
        target_bytes: &subhook,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &chain_ctx).expect("chained generic");
    assert_eq!(matched.framework, None);

    let conflict_ctx = FrameworkContext {
        padding: &[0xCC, 0xCC],
        target_bytes: &relay,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &conflict_ctx).expect("conflicting evidence");
    assert_eq!(matched.framework, None);

    let bytehook_ctx = FrameworkContext {
        page_name: b"[bytehook-plt-trampolines]",
        ..FrameworkContext::default()
    };
    let matched = match_framework(&[], &bytehook_ctx).expect("bytehook page");
    assert_eq!(matched.framework, Some(Framework::ByteHook));
    assert_eq!(matched.confidence, Confidence::High);

    let shadow_ctx = FrameworkContext {
        page_name: b"[shadowhook-enter]",
        ..FrameworkContext::default()
    };
    let matched = match_framework(&[0x55], &shadow_ctx).expect("shadowhook page");
    assert_eq!(matched.framework, Some(Framework::ShadowHook));
    assert_eq!(matched.confidence, Confidence::High);

    let detours_ctx = FrameworkContext {
        region_header: b"Rrtd\x00\x00\x00\x00",
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &detours_ctx).expect("detours region");
    assert_eq!(matched.framework, Some(Framework::Detours));
    assert_eq!(matched.confidence, Confidence::High);

    let hot = match_framework(&[0xEB, 0xF9], &FrameworkContext::default()).expect("hotpatch");
    assert_eq!(hot.framework, None);
    assert_eq!(hot.shape, PatchShape::HotPatch);

    let hot_ctx = FrameworkContext {
        hot_patch: true,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&e9, &hot_ctx).expect("hotpatch context");
    assert_eq!(matched.shape, PatchShape::HotPatch);
    assert_eq!(matched.framework, None);
}

#[test]
fn arm64_patterns_and_corrected_br_magic() {
    assert_eq!(arm::BR_SHIFT_MAGIC, 0x3587C0);
    assert_ne!(arm::BR_SHIFT_MAGIC, 0x35B7C0);
    assert_eq!(0xD61F_0200u32 >> 10, arm::BR_SHIFT_MAGIC);
    assert_eq!(0xD61F_0220u32 >> 10, arm::BR_SHIFT_MAGIC);
    assert_eq!(0xD61F_0200u32 & arm::BR_MASK, arm::BR_ENCODING);
    assert_eq!(0xD65F_0200u32 >> 10, arm::RET_SHIFT_MAGIC);

    let abs64 = 0x1122_3344_5566_7788u64;
    let mut ldr_x16_br = words(&[0x5800_0050, 0xD61F_0200]);
    push_u64(&mut ldr_x16_br, abs64);
    let info = decode_arm64(&ldr_x16_br).expect("ldr x16 + br x16");
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 16);
    assert_eq!(info.target, usize::try_from(abs64).ok());
    assert_eq!(info.confidence, Confidence::High);

    let mut ldr_x17_br = words(&[0x5800_0051, 0xD61F_0220]);
    push_u64(&mut ldr_x17_br, 0x2000);
    let info = decode_arm64(&ldr_x17_br).expect("ldr x17 + br x17");
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.target, Some(0x2000));

    let mut ldr_x16_ret = words(&[0x5800_0050, 0xD65F_0200]);
    push_u64(&mut ldr_x16_ret, 0x3000);
    let info = decode_arm64(&ldr_x16_ret).expect("ldr x16 + ret x16");
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.target, Some(0x3000));

    let mut ldr_x17_ret = words(&[0x5800_0051, 0xD65F_0220]);
    push_u64(&mut ldr_x17_ret, 0x4000);
    let info = decode_arm64(&ldr_x17_ret).expect("ldr x17 + ret x17");
    assert_eq!(info.target, Some(0x4000));

    let mismatch = words(&[0x5800_0050, 0xD61F_0220]);
    assert!(decode_arm64(&mismatch).is_none());

    let wrong_magic = words(&[0x5800_0050, 0xD61B_0200]);
    assert!(decode_arm64(&wrong_magic).is_none());

    let adrp_add_br = words(&[0x9000_0051, 0x9100_2231, 0xD61F_0220]);
    let info = decode_arm64(&adrp_add_br).expect("adrp + add + br");
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, Some(0x8008));
    assert_eq!(info.confidence, Confidence::High);

    let b_imm26 = words(&[0x1400_0004]);
    let info = decode_arm64(&b_imm26).expect("b imm26");
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.patch_len, 4);
    assert_eq!(info.target, Some(0x10));

    let normal = words(&[0xA9BF_7BFD, 0xF900_0BF3, 0x9100_03FD]);
    assert!(decode_arm64(&normal).is_none());

    let brk = words(&[0xD420_0000]);
    let info = decode_arm64(&brk).expect("brk");
    assert_eq!(info.shape, PatchShape::Int3);
}

#[test]
fn arm_and_thumb_patterns() {
    let mut arm_ldr_pc = words(&[0xE51F_F004]);
    push_u32(&mut arm_ldr_pc, 0x1234_5678);
    let info = classify_patch(&arm_ldr_pc, Arch::Arm);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 8);
    assert_eq!(info.target, Some(0x1234_5678));
    assert_eq!(info.confidence, Confidence::High);

    let arm_b = words(&[0xEA00_0002]);
    let info = classify_patch(&arm_b, Arch::Arm);
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.target, Some(0x10));

    let normal_arm = words(&[0xE1A0_0000]);
    assert_eq!(
        classify_patch(&normal_arm, Arch::Arm).shape,
        PatchShape::Unknown
    );

    let mut thumb_ldr = vec![0xDF, 0xF8, 0x00, 0xF0];
    push_u32(&mut thumb_ldr, 0x1122_3344);
    let info = classify_patch(&thumb_ldr, Arch::Thumb);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 8);
    assert_eq!(info.target, Some(0x1122_3344));
    assert_eq!(info.confidence, Confidence::High);

    let info = classify_patch(&[0x01, 0xE0], Arch::Thumb);
    assert_eq!(info.shape, PatchShape::Rel8Jump);
    assert_eq!(info.patch_len, 2);
    assert_eq!(info.target, Some(6));

    let info = classify_patch(&[0x00, 0xF0, 0x00, 0xB8], Arch::Thumb);
    assert_eq!(info.shape, PatchShape::Rel32Jump);
    assert_eq!(info.patch_len, 4);
    assert_eq!(info.target, Some(4));

    assert_eq!(
        classify_patch(&[0x00, 0xB5], Arch::Thumb).shape,
        PatchShape::Unknown
    );

    // 非零 imm12（未缩放字节偏移）：`LDR.W PC,[PC,#4]` 的字面量位于调用点 + 4 + 4。
    let mut thumb_ldr_imm4 = vec![0xDF, 0xF8, 0x04, 0xF0];
    thumb_ldr_imm4.extend_from_slice(&[0u8; 4]);
    push_u32(&mut thumb_ldr_imm4, 0x5566_7788);
    let info = classify_patch(&thumb_ldr_imm4, Arch::Thumb);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, Some(0x5566_7788));

    // 4 字节输入没有字面量池目标：target 为 None，patch_len 保持指令长度 4。
    let short_thumb = [0xDF, 0xF8, 0x00, 0xF0];
    let info = classify_patch(&short_thumb, Arch::Thumb);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.target, None);
    assert_eq!(info.patch_len, 4);
}

#[test]
fn jump_chain_follows_indirect_and_detects_cycles_and_depth() {
    let mut memory = Memory::new(0x1000, 0x4000);
    write_jmp32(&mut memory, 0x1000, 0x2000);
    write_jmp32(&mut memory, 0x2000, 0x3000);
    memory.write(0x3000, &[0x55, 0x48, 0x89, 0xE5, 0xC3]);

    let chain = resolve_jump_chain(&memory, 0x1000, Arch::X86_64, 8);
    assert_eq!(chain.nodes.len(), 2);
    assert_eq!(chain.nodes[0].addr, 0x1000);
    assert_eq!(chain.nodes[0].patch.shape, PatchShape::Rel32Jump);
    assert_eq!(chain.nodes[0].patch.target, Some(0x2000));
    assert_eq!(chain.nodes[1].addr, 0x2000);
    assert_eq!(chain.nodes[1].patch.target, Some(0x3000));
    assert_eq!(chain.target, Some(0x3000));
    assert!(!chain.truncated);

    let addr = 0x1100usize;
    let slot = 0x1500usize;
    let rel = i32::try_from(i64::try_from(slot).expect("slot fits") - 0x1106).expect("rel fits");
    let mut ff25 = vec![0xFF, 0x25];
    push_u32(&mut ff25, rel as u32);
    memory.write(addr, &ff25);
    memory.write(slot, &0x2200u64.to_le_bytes());
    memory.write(0x2200, &[0xC3]);
    let chain = resolve_jump_chain(&memory, addr, Arch::X86_64, 4);
    assert_eq!(chain.nodes.len(), 1);
    assert_eq!(chain.nodes[0].patch.shape, PatchShape::RipIndirectJump);
    assert_eq!(chain.nodes[0].patch.target, Some(0x2200));
    assert_eq!(chain.target, Some(0x2200));
    assert!(!chain.truncated);

    memory.write(0x1400, &[0x68, 0x00, 0x20, 0x00, 0x00, 0xC3]);
    write_jmp32(&mut memory, 0x2000, 0x3000);
    let chain = resolve_jump_chain(&memory, 0x1400, Arch::X86_64, 4);
    assert_eq!(chain.nodes.len(), 2);
    assert_eq!(chain.nodes[0].patch.shape, PatchShape::PushRet);
    assert_eq!(chain.nodes[0].patch.target, Some(0x2000));
    assert_eq!(chain.target, Some(0x3000));

    write_jmp32(&mut memory, 0x1200, 0x2100);
    write_jmp32(&mut memory, 0x2100, 0x1200);
    let chain = resolve_jump_chain(&memory, 0x1200, Arch::X86_64, 8);
    assert_eq!(chain.nodes.len(), 2);
    assert!(chain.truncated);
    assert_eq!(chain.target, Some(0x1200));

    write_jmp32(&mut memory, 0x1300, 0x2300);
    write_jmp32(&mut memory, 0x2300, 0x3300);
    write_jmp32(&mut memory, 0x3300, 0x4300);
    memory.write(0x4300, &[0xC3]);
    let chain = resolve_jump_chain(&memory, 0x1300, Arch::X86_64, 2);
    assert_eq!(chain.nodes.len(), 2);
    assert!(chain.truncated);
    assert_eq!(chain.target, Some(0x3300));

    let empty = resolve_jump_chain(&memory, 0x1300, Arch::X86_64, 0);
    assert!(empty.nodes.is_empty());
    assert_eq!(empty.target, None);
    assert!(!empty.truncated);

    memory.write(0x1000, &0x1400_0004u32.to_le_bytes());
    memory.write(0x1010, &0x1400_0004u32.to_le_bytes());
    let chain = resolve_jump_chain(&memory, 0x1000, Arch::Aarch64, 4);
    assert_eq!(chain.nodes.len(), 2);
    assert_eq!(chain.nodes[0].patch.target, Some(0x1010));
    assert_eq!(chain.target, Some(0x1020));
    assert!(!chain.truncated);
}

#[test]
fn trampoline_validation_accepts_returns_and_rejects_false_hits() {
    let mut memory = Memory::new(0x4000, 0x1000);
    let original = [0x55u8, 0x48, 0x89, 0xE5, 0x90];
    let resume = 0x5000usize;

    memory.write(0x4000, &original);
    write_jmp32(&mut memory, 0x4005, resume);
    assert!(validate_trampoline(0x4000, &original, resume, &memory));

    memory.write(0x4108, &original);
    write_jmp32(&mut memory, 0x410D, resume);
    assert!(validate_trampoline(0x4100, &original, resume, &memory));

    memory.write(0x4200, &original);
    write_jmp32(&mut memory, 0x4205, resume + 0x100);
    assert!(!validate_trampoline(0x4200, &original, resume, &memory));

    write_jmp32(&mut memory, 0x4300, resume);
    assert!(!validate_trampoline(0x4300, &original, resume, &memory));

    memory.write(0x4400, &original);
    let mut subhook = vec![0x68];
    push_u32(&mut subhook, resume as u32);
    subhook.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
    push_u32(&mut subhook, 0);
    subhook.push(0xC3);
    memory.write(0x4405, &subhook);
    assert!(validate_trampoline(0x4400, &original, resume, &memory));

    memory.write(0x4500, &original);
    let mut wrong_subhook = vec![0x68];
    push_u32(&mut wrong_subhook, (resume + 0x20) as u32);
    wrong_subhook.extend_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
    push_u32(&mut wrong_subhook, 0);
    wrong_subhook.push(0xC3);
    memory.write(0x4505, &wrong_subhook);
    assert!(!validate_trampoline(0x4500, &original, resume, &memory));

    assert!(!validate_trampoline(0, &original, resume, &memory));
    assert!(!validate_trampoline(0x4000, &[], resume, &memory));

    let mut zero_memory = Memory::new(0, 0x100);
    zero_memory.write(0, &original);
    write_jmp32(&mut zero_memory, 5, 0x80);
    assert!(validate_trampoline(0, &original, 0x80, &zero_memory));
}
