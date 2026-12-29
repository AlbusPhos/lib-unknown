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
    Arch, Confidence, Framework, FrameworkContext, PatchInfo, PatchShape, classify_patch,
    decode_arm64, match_framework,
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
    let mut probes: Vec<ProbeCase> = Vec::new();

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    probes.extend([
        (
            "hook.unix.maps",
            lib_unknown_protect::detect::hook::unix::maps::maps as fn() -> Option<u64>,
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
    ]);

    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    probes.extend([
        (
            "hook.macos.text_permissions",
            lib_unknown_protect::detect::hook::macos::text_permissions as fn() -> Option<u64>,
        ),
        (
            "hook.macos.dyld_images",
            lib_unknown_protect::detect::hook::macos::dyld_images,
        ),
        (
            "hook.macos.csops_status",
            lib_unknown_protect::detect::hook::macos::csops_status,
        ),
    ]);

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    probes.extend([
        (
            "hook.windows.ntdll_stubs",
            lib_unknown_protect::detect::hook::windows::exports::ntdll_stubs as fn() -> Option<u64>,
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
    ]);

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
fn golden_patch_fixtures_match_expected_shapes_and_frameworks() {
    struct Expected {
        name: &'static str,
        bytes: &'static [u8],
        arch: Arch,
        shape: PatchShape,
        patch_len: u8,
        target: Option<usize>,
        framework: Option<Framework>,
        confidence: Confidence,
    }

    fn target(value: u64) -> Option<usize> {
        usize::try_from(value).ok()
    }

    let cases = [
        Expected {
            name: "subhook_14b",
            bytes: &golden_patches::SUBHOOK_14B,
            arch: Arch::X86_64,
            shape: PatchShape::SubhookJmp64,
            patch_len: 14,
            target: target(0x0000_1000_0000_0000),
            framework: Some(Framework::Subhook),
            confidence: Confidence::High,
        },
        Expected {
            name: "frida_gum_16b",
            bytes: &golden_patches::FRIDA_GUM_16B,
            arch: Arch::X86_64,
            shape: PatchShape::FridaGumFull,
            patch_len: 16,
            target: target(0x0000_7F12_3456_7890),
            framework: Some(Framework::FridaGum),
            confidence: Confidence::High,
        },
        Expected {
            name: "polyhook_inplace_23b",
            bytes: &golden_patches::POLYHOOK_INPLACE_23B,
            arch: Arch::X86_64,
            shape: PatchShape::PolyHookInplace,
            patch_len: 23,
            target: target(0x0000_7F12_3456_78A0),
            framework: Some(Framework::PolyHook),
            confidence: Confidence::High,
        },
        Expected {
            name: "safetyhook_ff_14b",
            bytes: &golden_patches::SAFETYHOOK_FF_14B,
            arch: Arch::X86_64,
            shape: PatchShape::SafetyHookFf,
            patch_len: 14,
            target: target(0x0000_7F12_3456_78B0),
            framework: Some(Framework::SafetyHook),
            confidence: Confidence::High,
        },
        Expected {
            name: "minhook_relay_14b",
            bytes: &golden_patches::MINHOOK_RELAY_14B,
            arch: Arch::X86_64,
            shape: PatchShape::SafetyHookFf,
            patch_len: 14,
            target: target(0x0000_7F12_3456_78C0),
            framework: Some(Framework::SafetyHook),
            confidence: Confidence::High,
        },
    ];
    for case in cases {
        let info = classify_patch(case.bytes, case.arch);
        assert_eq!(info.shape, case.shape, "{}", case.name);
        assert_eq!(info.patch_len, case.patch_len, "{}", case.name);
        assert_eq!(info.target, case.target, "{}", case.name);
        assert_eq!(info.framework, case.framework, "{}", case.name);
        assert_eq!(info.confidence, case.confidence, "{}", case.name);
    }

    // FF 25 00..00 <abs64> 在字节层面同时匹配 SafetyHook 与 MinHook relay：
    // 缺少槽位上下文时不得强行定名；明确 minhook_slot 才归为 MinHook。
    let generic = FrameworkContext {
        arch: Arch::X86_64,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&golden_patches::SAFETYHOOK_FF_14B, &generic)
        .expect("ambiguous FF shape still matches a shape");
    assert_eq!(matched.shape, PatchShape::SafetyHookFf);
    assert_eq!(matched.framework, None);
    assert_eq!(matched.confidence, Confidence::Medium);

    let minhook_ctx = FrameworkContext {
        arch: Arch::X86_64,
        minhook_slot: true,
        ..FrameworkContext::default()
    };
    let matched = match_framework(&golden_patches::MINHOOK_RELAY_14B, &minhook_ctx)
        .expect("minhook slot context");
    assert_eq!(matched.shape, PatchShape::SafetyHookFf);
    assert_eq!(matched.framework, Some(Framework::MinHook));
    assert_eq!(matched.confidence, Confidence::High);

    // ARM64 黄金前缀仅 8 字节，不含尾部 abs64；ADRP 模板可独立解出目标。
    let info = classify_patch(&golden_patches::ARM64_LDR_X16_BR_X16_8B, Arch::Aarch64);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 8);
    assert_eq!(info.target, None);
    assert_eq!(info.confidence, Confidence::High);

    let info = classify_patch(&golden_patches::ARM64_LDR_X16_RET_X16_8B, Arch::Aarch64);
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 8);
    assert_eq!(info.target, None);

    let info = classify_patch(
        &golden_patches::ARM64_ADRP_X17_ADD_X17_BR_X17_12B,
        Arch::Aarch64,
    );
    assert_eq!(info.shape, PatchShape::AbsRegJump);
    assert_eq!(info.patch_len, 12);
    assert_eq!(info.target, Some(0x8008));
    assert_eq!(
        decode_arm64(&golden_patches::ARM64_ADRP_X17_ADD_X17_BR_X17_12B)
            .expect("decode_arm64")
            .target,
        Some(0x8008)
    );

    let info = classify_patch(&golden_patches::ARM_LDR_PC_PC_M4_4B, Arch::Arm);
    assert_eq!(info.shape, PatchShape::RipIndirectJump);
    assert_eq!(info.patch_len, 4);
    assert_eq!(info.target, None);
    assert_eq!(info.confidence, Confidence::High);

    let info = classify_patch(&golden_patches::CLEAN_X64_PROLOGUE_16B, Arch::X86_64);
    assert_eq!(info.shape, PatchShape::Unknown);
    assert_eq!(info.patch_len, 0);
    assert_eq!(info.target, None);
    assert_eq!(info.framework, None);

    let info = classify_patch(&golden_patches::CLEAN_ARM64_PROLOGUE_16B, Arch::Aarch64);
    assert_eq!(info.shape, PatchShape::Unknown);
    assert_eq!(info.patch_len, 0);
    assert_eq!(info.target, None);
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
fn header_fixtures_parse_with_shared_binfmt_parsers() {
    use lib_unknown_binfmt::elf::{ElfFile, PF_R, PF_X, PT_LOAD};
    use lib_unknown_binfmt::macho;
    use lib_unknown_binfmt::pe::PeHeaderView;

    // ELF 夹具只有 64 字节头，声明 1 个程序头但缺少表体，必须被解析器拒绝。
    assert!(ElfFile::parse(&headers::ELF64_HEADER_64B).is_none());
    // 补上一个最小 PT_LOAD 程序头后即可通过解析器读取头部字段。
    let mut elf = headers::ELF64_HEADER_64B.to_vec();
    elf.resize(64 + 56, 0);
    let ph = &mut elf[64..120];
    ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    ph[4..8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    ph[8..16].copy_from_slice(&0u64.to_le_bytes());
    ph[16..24].copy_from_slice(&0x40_0000u64.to_le_bytes());
    ph[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    ph[32..40].copy_from_slice(&64u64.to_le_bytes());
    ph[40..48].copy_from_slice(&64u64.to_le_bytes());
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
    let image = ElfFile::parse(&elf).expect("ELF header + PT_LOAD parses");
    assert_eq!(image.header().entry, 0x40_1000);
    assert_eq!(image.header().phnum, 1);
    assert_eq!(image.program_headers().len(), 1);
    assert_eq!(image.program_headers().get(0).unwrap().p_type, PT_LOAD);
    assert_eq!(image.program_headers().get(0).unwrap().p_flags, PF_R | PF_X);

    let pe = PeHeaderView::parse(&headers::PE32_PLUS_HEADER_432B).expect("PE headers parse");
    assert!(pe.is_pe32_plus);
    assert_eq!(pe.image_base, 0x1_4000_0000);
    assert_eq!(pe.size_of_image, 0x2000);
    assert_eq!(pe.entry_point, 0x1000);
    let text = pe.section_by_name(b".text").expect(".text section present");
    assert_eq!(text.virtual_address, 0x1000);
    assert_eq!(text.virtual_size, 0x200);
    assert_eq!(text.raw_size, 0x200);
    assert_eq!(text.raw_offset, 0x400);

    let macho =
        macho::MachOFile::parse(&headers::MACHO64_ARM64_HEADER_32B).expect("Mach-O header parses");
    assert_eq!(macho.header().cputype, 0x0100_000C);
    assert_eq!(macho.header().filetype, 2);
    assert_eq!(macho.header().ncmds, 0);
    assert!(macho.segments().next().is_none());
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[test]
fn maps_fixtures_drive_android_parsers() {
    use lib_unknown_protect::detect::hook::android::{
        has_maps_features, has_named_pages, parse_maps,
    };

    let suspicious = parse_maps(include_bytes!("fixtures/self_maps.txt")).expect("maps fixture");
    assert!(has_named_pages(&suspicious));
    assert!(has_maps_features(&suspicious, None));

    let clean =
        parse_maps(include_bytes!("fixtures/self_maps_clean.txt")).expect("clean maps fixture");
    assert!(!has_named_pages(&clean));
    assert!(!has_maps_features(&clean, Some("/usr/bin/app")));
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[test]
fn unix_baseline_requires_explicit_init_and_reset() {
    use lib_unknown_protect::detect::hook::unix::maps::{
        init_baseline, reset_baseline, unexpected_libs,
    };

    let _ = reset_baseline();
    assert!(unexpected_libs().is_none());
    if init_baseline().is_some() {
        let token = unexpected_libs().expect("initialized baseline yields token");
        assert!(verify(token).is_ok());
    }
    let _ = reset_baseline();
    assert!(unexpected_libs().is_none());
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
