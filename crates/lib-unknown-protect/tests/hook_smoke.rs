// SPDX-License-Identifier: MPL-2.0

//! `detect::hook` 公开 API 冒烟测试。
//!
//! 这些测试只验证公开 API 的可调用性、`Option<u64>` 令牌契约、纯分类函数不
//! panic 以及夹具可用性；具体黄金向量断言由对应模块的单元测试覆盖。

#![cfg(feature = "protect-hook")]
#![allow(missing_docs)]

#[path = "fixtures/golden_patches.rs"]
mod golden_patches;
#[path = "fixtures/headers.rs"]
mod headers;

use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::hook::pattern::{
    Arch, Confidence, Framework, PatchInfo, PatchShape, classify_patch,
};

const ARCHES: [Arch; 6] = [
    Arch::X86,
    Arch::X86_64,
    Arch::Aarch64,
    Arch::Arm,
    Arch::Thumb,
    Arch::Unknown,
];

fn assert_patch_info_fields(info: PatchInfo) {
    let PatchInfo {
        shape,
        patch_len,
        target,
        confidence,
        framework,
    } = info;
    let _: PatchShape = shape;
    let _: u8 = patch_len;
    let _: Option<usize> = target;
    let _: Confidence = confidence;
    let _: Option<Framework> = framework;
}

type ProbeCase = (&'static str, fn() -> Option<u64>);

#[test]
fn independent_probes_return_none_or_valid_tokens() {
    let probes: &[ProbeCase] = &[
        (
            "hook.unix.maps",
            lib_unknown_protect::detect::hook::unix::maps::maps,
        ),
        (
            "hook.unix.maps_suspicious",
            lib_unknown_protect::detect::hook::unix::maps::maps_suspicious,
        ),
        (
            "hook.unix.anonymous_rwx",
            lib_unknown_protect::detect::hook::unix::maps::anonymous_rwx,
        ),
        (
            "hook.unix.unexpected_libs",
            lib_unknown_protect::detect::hook::unix::maps::unexpected_libs,
        ),
        (
            "hook.unix.fd",
            lib_unknown_protect::detect::hook::unix::fd::fd,
        ),
        (
            "hook.linux.prologue_self",
            lib_unknown_protect::detect::hook::linux::integrity::prologue_self,
        ),
        (
            "hook.linux.prologue_libs",
            lib_unknown_protect::detect::hook::linux::integrity::prologue_libs,
        ),
        (
            "hook.linux.text_integrity",
            lib_unknown_protect::detect::hook::linux::integrity::text_integrity,
        ),
        (
            "hook.linux.page_private",
            lib_unknown_protect::detect::hook::linux::smaps::page_private,
        ),
        (
            "hook.linux.got",
            lib_unknown_protect::detect::hook::linux::got::got,
        ),
        (
            "hook.android.named_pages",
            lib_unknown_protect::detect::hook::android::named_pages,
        ),
        (
            "hook.android.maps_features",
            lib_unknown_protect::detect::hook::android::maps_features,
        ),
        (
            "hook.android.plt_got",
            lib_unknown_protect::detect::hook::android::plt_got,
        ),
        (
            "hook.macos.text_permissions",
            lib_unknown_protect::detect::hook::macos::text_permissions,
        ),
        (
            "hook.macos.dyld_images",
            lib_unknown_protect::detect::hook::macos::dyld_images,
        ),
        (
            "hook.macos.csops_status",
            lib_unknown_protect::detect::hook::macos::csops_status,
        ),
        (
            "hook.windows.ntdll_stubs",
            lib_unknown_protect::detect::hook::windows::exports::ntdll_stubs,
        ),
        (
            "hook.windows.export_prologue",
            lib_unknown_protect::detect::hook::windows::exports::export_prologue,
        ),
        (
            "hook.windows.dbg_api_integrity",
            lib_unknown_protect::detect::hook::windows::exports::dbg_api_integrity,
        ),
        (
            "hook.windows.eat",
            lib_unknown_protect::detect::hook::windows::tables::eat,
        ),
        (
            "hook.windows.iat",
            lib_unknown_protect::detect::hook::windows::tables::iat,
        ),
        (
            "hook.windows.private_exec_pages",
            lib_unknown_protect::detect::hook::windows::memory::private_exec_pages,
        ),
        (
            "hook.windows.text_integrity",
            lib_unknown_protect::detect::hook::windows::memory::text_integrity,
        ),
    ];
    for (name, probe) in probes {
        if let Some(token) = probe() {
            assert!(
                verify(token).is_ok(),
                "{name} returned a token that failed verification"
            );
        }
    }
}

#[test]
fn classify_patch_handles_golden_vectors_without_panicking() {
    let vectors: &[(&str, &[u8], Arch)] = &[
        ("subhook_14b", &golden_patches::SUBHOOK_14B, Arch::X86_64),
        (
            "frida_gum_16b",
            &golden_patches::FRIDA_GUM_16B,
            Arch::X86_64,
        ),
        (
            "polyhook_inplace_23b",
            &golden_patches::POLYHOOK_INPLACE_23B,
            Arch::X86_64,
        ),
        (
            "safetyhook_ff_14b",
            &golden_patches::SAFETYHOOK_FF_14B,
            Arch::X86_64,
        ),
        (
            "minhook_relay_14b",
            &golden_patches::MINHOOK_RELAY_14B,
            Arch::X86_64,
        ),
        (
            "arm64_ldr_x16_br_x16",
            &golden_patches::ARM64_LDR_X16_BR_X16_8B,
            Arch::Aarch64,
        ),
        (
            "arm64_ldr_x16_ret_x16",
            &golden_patches::ARM64_LDR_X16_RET_X16_8B,
            Arch::Aarch64,
        ),
        (
            "arm64_adrp_x17_add_x17_br_x17",
            &golden_patches::ARM64_ADRP_X17_ADD_X17_BR_X17_12B,
            Arch::Aarch64,
        ),
        (
            "arm_ldr_pc_pc_m4",
            &golden_patches::ARM_LDR_PC_PC_M4_4B,
            Arch::Arm,
        ),
        (
            "clean_x64_prologue",
            &golden_patches::CLEAN_X64_PROLOGUE_16B,
            Arch::X86_64,
        ),
        (
            "clean_arm64_prologue",
            &golden_patches::CLEAN_ARM64_PROLOGUE_16B,
            Arch::Aarch64,
        ),
    ];

    for &(name, bytes, arch) in vectors {
        let info = classify_patch(bytes, arch);
        assert_patch_info_fields(info);
        assert!(
            usize::from(info.patch_len) <= bytes.len(),
            "{name}: patch_len {} exceeds input length {}",
            info.patch_len,
            bytes.len()
        );
    }
}

#[test]
fn classify_patch_accepts_empty_short_and_unknown_inputs() {
    for arch in ARCHES {
        let empty = classify_patch(&[], arch);
        let copy = empty;
        assert_eq!(copy, empty);

        for len in 1..=4 {
            let bytes = vec![0x90u8; len];
            let info = classify_patch(&bytes, arch);
            assert_patch_info_fields(info);
        }
    }
}

#[test]
fn golden_patch_fixtures_match_documented_prefixes() {
    assert_eq!(golden_patches::SUBHOOK_14B.len(), 14);
    assert_eq!(
        &golden_patches::SUBHOOK_14B[..5],
        &[0x68, 0x00, 0x00, 0x00, 0x00]
    );

    assert_eq!(golden_patches::FRIDA_GUM_16B.len(), 16);
    assert_eq!(
        &golden_patches::FRIDA_GUM_16B[..8],
        &[0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B]
    );

    assert_eq!(golden_patches::POLYHOOK_INPLACE_23B.len(), 23);
    assert_eq!(
        &golden_patches::POLYHOOK_INPLACE_23B[..8],
        &[0x48, 0x8D, 0x64, 0x24, 0x80, 0x50, 0x48, 0xB8]
    );

    assert_eq!(golden_patches::SAFETYHOOK_FF_14B.len(), 14);
    assert_eq!(
        &golden_patches::SAFETYHOOK_FF_14B[..6],
        &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]
    );

    assert_eq!(golden_patches::MINHOOK_RELAY_14B.len(), 14);
    assert_eq!(
        &golden_patches::MINHOOK_RELAY_14B[..6],
        &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]
    );

    assert_eq!(
        golden_patches::ARM64_LDR_X16_BR_X16_8B,
        [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6]
    );
    assert_eq!(
        golden_patches::ARM64_LDR_X16_RET_X16_8B,
        [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x5F, 0xD6]
    );
    assert_eq!(
        golden_patches::ARM64_ADRP_X17_ADD_X17_BR_X17_12B,
        [
            0x51, 0x00, 0x00, 0x90, 0x31, 0x22, 0x00, 0x91, 0x20, 0x02, 0x1F, 0xD6
        ]
    );
    assert_eq!(
        golden_patches::ARM_LDR_PC_PC_M4_4B,
        [0x04, 0xF0, 0x1F, 0xE5]
    );
}

#[test]
fn header_fixtures_have_expected_magic_and_lengths() {
    assert_eq!(headers::ELF64_HEADER_64B.len(), 64);
    assert_eq!(&headers::ELF64_HEADER_64B[..4], &b"\x7FELF"[..]);
    assert_eq!(&headers::ELF64_HEADER_64B[16..18], &[0x02, 0x00]);
    assert_eq!(&headers::ELF64_HEADER_64B[18..20], &[0x3E, 0x00]);

    assert_eq!(headers::PE32_PLUS_HEADER_432B.len(), 432);
    assert_eq!(&headers::PE32_PLUS_HEADER_432B[..2], &b"MZ"[..]);
    assert_eq!(&headers::PE32_PLUS_HEADER_432B[0x80..0x84], &b"PE\0\0"[..]);
    assert_eq!(&headers::PE32_PLUS_HEADER_432B[0x84..0x86], &[0x64, 0x86]);

    assert_eq!(headers::MACHO64_ARM64_HEADER_32B.len(), 32);
    assert_eq!(
        &headers::MACHO64_ARM64_HEADER_32B[..4],
        &[0xCF, 0xFA, 0xED, 0xFE]
    );
}

#[test]
fn text_fixtures_cover_required_markers() {
    const SELF_MAPS: &str = include_str!("fixtures/self_maps.txt");
    const SELF_MAPS_CLEAN: &str = include_str!("fixtures/self_maps_clean.txt");
    const SMAPS_CLEAN: &str = include_str!("fixtures/smaps_clean.txt");
    const SMAPS_ANOMALOUS: &str = include_str!("fixtures/smaps_anomalous.txt");

    for marker in [
        "/memfd:frida-agent-64.so",
        "[bytehook-plt-trampolines]",
        "[bytehook-stack]",
        "[shadowhook-enter]",
        "rwxp",
        "/memfd:jit-cache",
        "[anon:dalvik-jit-code-cache]",
        "[vdso]",
    ] {
        assert!(SELF_MAPS.contains(marker), "self_maps missing {marker}");
    }
    assert!(
        SELF_MAPS
            .lines()
            .any(|l| l.contains("/memfd:jit-cache") && l.contains("r-xp"))
    );

    assert!(SELF_MAPS_CLEAN.contains("/usr/lib/libc.so.6"));
    assert!(SELF_MAPS_CLEAN.contains("[stack]"));
    assert!(!SELF_MAPS_CLEAN.contains("rwxp"));

    assert!(SMAPS_CLEAN.contains("r-xp"));
    assert!(SMAPS_CLEAN.contains("rw-p"));
    assert!(SMAPS_CLEAN.contains("Private_Dirty:          0 kB"));

    assert!(SMAPS_ANOMALOUS.contains("r-xp"));
    assert!(SMAPS_ANOMALOUS.contains("Private_Dirty:          4 kB"));
    assert!(SMAPS_ANOMALOUS.contains("Anonymous:              4 kB"));
}
