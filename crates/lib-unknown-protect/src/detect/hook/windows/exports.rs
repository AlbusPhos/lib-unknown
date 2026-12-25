//! Windows ntdll stub、导出序言与调试 API 完整性探针。

#![allow(dead_code)]

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::pattern::{Arch, PatchShape, classify_patch};
use super::pe;
use super::pe::ExportInfo;

/// 比较的导出函数入口字节数（位于任务要求的 16–32 字节范围内）。
const PROLOGUE_LEN: usize = 24;
/// 单次 ntdll stub 探针最多比较的导出数量。
const MAX_STUB_EXPORTS: usize = 4096;
/// `export_prologue` 最多扫描的系统模块数量。
const MAX_MODULES: usize = 16;
/// 每个模块最多比较的导出数量。
const MAX_EXPORTS_PER_MODULE: usize = 1024;
/// 单次 `export_prologue` 最多比较的导出总数。
const MAX_TOTAL_EXPORTS: usize = 4096;

/// `dbg_api_integrity` 固定清单：ntdll 调试/进程查询相关导出。
const NTDLL_DBG_APIS: &[&str] = &[
    "NtQueryInformationProcess",
    "NtSetInformationThread",
    "NtQuerySystemInformation",
    "NtQueryObject",
    "NtClose",
    "NtCreateDebugObject",
    "NtDebugActiveProcess",
    "NtRemoveProcessDebug",
    "NtSetInformationProcess",
    "NtGetContextThread",
    "NtSetContextThread",
    "NtContinue",
    "NtYieldExecution",
    "NtQueryVirtualMemory",
];

/// `dbg_api_integrity` 固定清单：kernel32 调试相关导出。
const KERNEL32_DBG_APIS: &[&str] = &[
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "DebugBreak",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "GetThreadContext",
    "SetThreadContext",
];

/// `dbg_api_integrity` 固定清单：kernelbase 调试相关导出。
const KERNELBASE_DBG_APIS: &[&str] = &[
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "DebugBreak",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "GetThreadContext",
    "SetThreadContext",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrologueDiff {
    compared: usize,
    differing: usize,
    first_diff: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrologueStatus {
    Clean,
    Patched(PatchShape),
    Changed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrologueCheck {
    status: PrologueStatus,
    first_diff: Option<usize>,
    compared: usize,
}

/// 比较内存与磁盘序言字节，忽略 `masked` 标记的重定位字节偏移。
#[poly]
fn diff_prologue(mem: &[u8], disk: &[u8], masked: &[usize]) -> Option<PrologueDiff> {
    let compared = mem.len().min(disk.len());
    if compared == 0 {
        return None;
    }
    let mut differing = 0usize;
    let mut first_diff = None;
    for index in 0..compared {
        if mem[index] != disk[index] && !masked.contains(&index) {
            if first_diff.is_none() {
                first_diff = Some(index);
            }
            differing += 1;
        }
    }
    Some(PrologueDiff {
        compared,
        differing,
        first_diff,
    })
}

/// 调用平台无关的 `pattern::classify_patch` 契约对入口字节做形态分类。
#[poly]
fn classify_prologue_shape(bytes: &[u8], arch: Arch) -> PatchShape {
    classify_patch(bytes, arch).shape
}

/// 综合字节比较与 patch 形态分类评估一个导出序言。
#[poly]
fn check_prologue(mem: &[u8], disk: &[u8], masked: &[usize], arch: Arch) -> Option<PrologueCheck> {
    let diff = diff_prologue(mem, disk, masked)?;
    let status = if diff.differing == 0 {
        PrologueStatus::Clean
    } else {
        let shape = classify_prologue_shape(&mem[..diff.compared], arch);
        if matches!(shape, PatchShape::Unknown | PatchShape::None) {
            PrologueStatus::Changed
        } else {
            PrologueStatus::Patched(shape)
        }
    };
    Some(PrologueCheck {
        status,
        first_diff: diff.first_diff,
        compared: diff.compared,
    })
}

/// 把差异地址归属于最近的导出名称（优先地址之前的最近导出）。
///
/// 用于内部诊断与后续全 `.text` diff 报告；未匹配任何导出时返回 `None`。
#[poly]
pub(crate) fn attribute_address(exports: &[ExportInfo], rva: u32) -> Option<&ExportInfo> {
    pe::nearest_export_in(exports, rva)
}

#[poly]
fn bytes_contain_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

#[poly]
fn has_parent_component(path: &[u8]) -> bool {
    let mut index = 0usize;
    while index + 1 < path.len() {
        if path[index] == b'.' && path[index + 1] == b'.' {
            let before = index == 0 || matches!(path[index - 1], b'\\' | b'/');
            let after = index + 2 >= path.len() || matches!(path[index + 2], b'\\' | b'/');
            if before && after {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// 判断路径是否位于受信任的 Windows 系统目录。
#[poly]
fn is_trusted_system_path(path: &str) -> bool {
    if path.is_empty() || has_parent_component(path.as_bytes()) {
        return false;
    }
    let m32 = hide_bytes!(b"\\windows\\system32\\");
    let m64 = hide_bytes!(b"\\windows\\syswow64\\");
    let mwinsxs = hide_bytes!(b"\\windows\\winsxs\\");
    let msys32 = hide_bytes!(b"\\systemroot\\system32\\");
    let msys64 = hide_bytes!(b"\\systemroot\\syswow64\\");
    let markers: [&[u8]; 5] = [&m32, &m64, &mwinsxs, &msys32, &msys64];
    let bytes = path.as_bytes();
    markers
        .iter()
        .any(|marker| bytes_contain_ignore_ascii_case(bytes, marker))
}

#[poly]
fn ends_with_dll(name: &str) -> bool {
    let suffix = hide_bytes!(b".dll");
    let bytes = name.as_bytes();
    bytes.len() > suffix.len() && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(&suffix)
}

#[poly]
fn module_matches_name(module_name: &str, target: &[u8]) -> bool {
    let base = module_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(module_name);
    base.as_bytes().eq_ignore_ascii_case(target)
}

#[poly]
fn is_nt_or_zw_export(name: &str) -> bool {
    let bytes = name.as_bytes();
    let nt = hide_bytes!(b"Nt");
    let zw = hide_bytes!(b"Zw");
    bytes.len() > nt.len() && (bytes.starts_with(&nt) || bytes.starts_with(&zw))
}

#[poly]
fn current_arch() -> Arch {
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
    #[cfg(target_arch = "x86")]
    {
        Arch::X86
    }
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(target_arch = "arm")]
    {
        Arch::Arm
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm"
    )))]
    {
        Arch::Unknown
    }
}

#[poly]
fn token_for(pass: bool) -> Option<u64> {
    Some(crate::step_token(pass))
}

#[cfg(windows)]
#[poly]
fn disk_baseline_matches(module: &pe::LoadedModule, disk: &pe::PeImage) -> Option<bool> {
    if module.size < 0x40 {
        return None;
    }
    let header_len = module.size.min(0x2000);
    let mut header = alloc::vec![0u8; header_len];
    if pe::read_process_memory(module.base, &mut header) != Some(header_len) {
        return None;
    }
    let memory_headers = pe::parse_pe_headers(&header)?;
    Some(pe::version_gate_matches(&memory_headers, &disk.headers()))
}

#[cfg(windows)]
#[poly]
fn compare_export_prologue(
    module: &pe::LoadedModule,
    disk: &pe::PeImage,
    export: &ExportInfo,
    arch: Arch,
) -> Option<bool> {
    if export.forwarded || export.rva == 0 {
        return None;
    }
    if !pe::rva_is_executable(disk, export.rva) {
        return None;
    }
    let disk_offset = pe::rva_to_offset(disk, export.rva)?;
    let disk_end = disk_offset.checked_add(PROLOGUE_LEN)?;
    let disk_bytes = disk.raw.get(disk_offset..disk_end)?;
    let mut memory = [0u8; PROLOGUE_LEN];
    let addr = module.base.checked_add(export.rva as usize)?;
    let read = pe::read_process_memory(addr, &mut memory)?;
    if read < PROLOGUE_LEN {
        return None;
    }
    let masked = pe::relocation_offsets(disk, export.rva, PROLOGUE_LEN);
    let check = check_prologue(&memory, disk_bytes, &masked, arch)?;
    if check.status != PrologueStatus::Clean {
        if let Some(diff_index) = check.first_diff {
            let diff_rva = export.rva.saturating_add(diff_index as u32);
            let _diagnostic_owner = attribute_address(&disk.exports, diff_rva);
        }
        return Some(false);
    }
    Some(true)
}

#[cfg(windows)]
#[poly]
fn ntdll_stubs_windows() -> Option<u64> {
    use alloc::collections::BTreeSet;

    let dll_name = hide_bytes!(b"ntdll.dll");
    let module = pe::module_by_name(&dll_name[..])?;
    if !is_trusted_system_path(&module.path) {
        return None;
    }
    let disk_raw = pe::read_disk_image(&module.path)?;
    let disk = pe::parse_pe(&disk_raw)?;
    if disk_baseline_matches(&module, &disk) != Some(true) {
        return None;
    }
    let arch = current_arch();
    let mut seen_rvas = BTreeSet::new();
    let mut compared = 0usize;
    let mut risky = false;

    for export in &disk.exports {
        if export.forwarded || export.rva == 0 || !is_nt_or_zw_export(&export.name) {
            continue;
        }
        if !pe::rva_is_executable(&disk, export.rva) {
            continue;
        }
        if seen_rvas.len() >= MAX_STUB_EXPORTS {
            break;
        }
        if !seen_rvas.insert(export.rva) {
            continue;
        }
        if let Some(pass) = compare_export_prologue(&module, &disk, export, arch) {
            compared += 1;
            if !pass {
                risky = true;
                break;
            }
        }
    }

    if risky {
        return token_for(false);
    }
    if compared == 0 {
        return None;
    }
    token_for(true)
}

#[cfg(windows)]
#[poly]
fn export_prologue_windows() -> Option<u64> {
    let modules = pe::enumerate_modules()?;
    let arch = current_arch();
    let mut compared = 0usize;
    let mut scanned_modules = 0usize;
    let mut risky = false;

    for module in &modules {
        if !is_trusted_system_path(&module.path) {
            continue;
        }
        if !ends_with_dll(&module.name) && !ends_with_dll(&module.path) {
            continue;
        }
        if scanned_modules >= MAX_MODULES {
            break;
        }
        scanned_modules += 1;
        let Some(disk_raw) = pe::read_disk_image(&module.path) else {
            continue;
        };
        let Some(disk) = pe::parse_pe(&disk_raw) else {
            continue;
        };
        if disk_baseline_matches(module, &disk) != Some(true) {
            continue;
        }
        let mut module_compared = 0usize;
        for export in &disk.exports {
            if export.forwarded || export.rva == 0 {
                continue;
            }
            if !pe::rva_is_executable(&disk, export.rva) {
                continue;
            }
            if module_compared >= MAX_EXPORTS_PER_MODULE || compared >= MAX_TOTAL_EXPORTS {
                break;
            }
            module_compared += 1;
            if let Some(pass) = compare_export_prologue(module, &disk, export, arch) {
                compared += 1;
                if !pass {
                    risky = true;
                    break;
                }
            }
        }
        if risky || compared >= MAX_TOTAL_EXPORTS {
            break;
        }
    }

    if risky {
        return token_for(false);
    }
    if compared == 0 {
        return None;
    }
    token_for(true)
}

/// 固定清单调试相关 API 序言完整性探针。
#[cfg(windows)]
#[poly]
fn dbg_api_integrity_windows() -> Option<u64> {
    let modules = pe::enumerate_modules()?;
    let arch = current_arch();
    let targets: [(&[u8], &[&str]); 3] = [
        (b"ntdll.dll", NTDLL_DBG_APIS),
        (b"kernel32.dll", KERNEL32_DBG_APIS),
        (b"kernelbase.dll", KERNELBASE_DBG_APIS),
    ];
    let mut compared = 0usize;
    let mut risky = false;
    for (module_name, apis) in targets {
        let Some(module) = modules.iter().find(|module| {
            is_trusted_system_path(&module.path)
                && ((ends_with_dll(&module.name) && module_matches_name(&module.name, module_name))
                    || (ends_with_dll(&module.path)
                        && module_matches_name(&module.path, module_name)))
        }) else {
            continue;
        };
        let Some(disk_raw) = pe::read_disk_image(&module.path) else {
            continue;
        };
        let Some(disk) = pe::parse_pe(&disk_raw) else {
            continue;
        };
        if disk_baseline_matches(module, &disk) != Some(true) {
            continue;
        }
        for api in apis {
            let Some(export) = pe::export_by_name(&disk, api.as_bytes()) else {
                continue;
            };
            if export.forwarded || export.rva == 0 {
                continue;
            }
            if let Some(pass) = compare_export_prologue(module, &disk, &export, arch) {
                compared += 1;
                if !pass {
                    risky = true;
                    break;
                }
            }
        }
        if risky {
            break;
        }
    }
    if risky {
        return token_for(false);
    }
    if compared == 0 {
        return None;
    }
    token_for(true)
}

/// 检测 ntdll `Nt*` / `Zw*` 导出入口是否与磁盘基线一致。
#[must_use]
#[poly]
pub fn ntdll_stubs() -> Option<u64> {
    #[cfg(windows)]
    {
        ntdll_stubs_windows()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 比较已加载系统 DLL 导出入口前 24 字节与磁盘基线。
#[must_use]
#[poly]
pub fn export_prologue() -> Option<u64> {
    #[cfg(windows)]
    {
        export_prologue_windows()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 比较固定调试 API 清单的导出序言与磁盘基线。
#[must_use]
#[poly]
pub fn dbg_api_integrity() -> Option<u64> {
    #[cfg(windows)]
    {
        dbg_api_integrity_windows()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    fn baseline_prologue() -> [u8; PROLOGUE_LEN] {
        let mut bytes = [0u8; PROLOGUE_LEN];
        bytes[..16].copy_from_slice(&[
            0x4c, 0x8b, 0xd1, 0xb8, 0x19, 0x00, 0x00, 0x00, 0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe,
            0x7f, 0x75,
        ]);
        bytes[16..22].copy_from_slice(&[0x03, 0x0f, 0x05, 0xc3, 0xcd, 0x2e]);
        bytes
    }

    #[test]
    fn diff_and_check_detect_identical_and_modified_prologues() {
        let disk = baseline_prologue();
        let mem = disk;

        let diff = diff_prologue(&mem, &disk, &[]).unwrap();
        assert_eq!(diff.compared, PROLOGUE_LEN);
        assert_eq!(diff.differing, 0);
        assert_eq!(diff.first_diff, None);

        let clean = check_prologue(&mem, &disk, &[], Arch::X86_64).unwrap();
        assert_eq!(clean.status, PrologueStatus::Clean);
        assert_eq!(clean.first_diff, None);

        let mut patched = disk;
        patched[0] = 0xe9;
        patched[1] = 0x0c;
        let check = check_prologue(&patched, &disk, &[], Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        assert_eq!(check.first_diff, Some(0));

        let mut tail_patched = disk;
        tail_patched[20] = 0x90;
        let check = check_prologue(&tail_patched, &disk, &[], Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        assert_eq!(check.first_diff, Some(20));
    }

    #[test]
    fn masked_relocation_bytes_are_ignored() {
        let disk = baseline_prologue();
        let mut loaded = disk;
        loaded[3] ^= 0x55;
        loaded[4] ^= 0xaa;

        let diff = diff_prologue(&loaded, &disk, &[3, 4]).unwrap();
        assert_eq!(diff.differing, 0);
        let check = check_prologue(&loaded, &disk, &[3, 4], Arch::X86_64).unwrap();
        assert_eq!(check.status, PrologueStatus::Clean);

        let unmasked = check_prologue(&loaded, &disk, &[3], Arch::X86_64).unwrap();
        assert_ne!(unmasked.status, PrologueStatus::Clean);
        assert_eq!(unmasked.first_diff, Some(4));
    }

    #[test]
    fn hook_shapes_are_never_classified_clean() {
        let disk = baseline_prologue();

        let mut ff25 = disk;
        ff25[..6].copy_from_slice(&[0xff, 0x25, 0x10, 0x00, 0x00, 0x00]);
        let check = check_prologue(&ff25, &disk, &[], Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        let _shape = classify_prologue_shape(&ff25, Arch::X86_64);

        let mut hotpatch = disk;
        hotpatch[..2].copy_from_slice(&[0xeb, 0xf9]);
        let check = check_prologue(&hotpatch, &disk, &[], Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);

        assert!(diff_prologue(&[], &disk, &[]).is_none());
        assert!(diff_prologue(&disk, &[], &[]).is_none());
    }

    #[test]
    fn attributes_diff_to_nearest_preceding_export() {
        let exports = vec![
            ExportInfo {
                name: String::from("First"),
                rva: 0x1000,
                ordinal: 1,
                forwarded: false,
            },
            ExportInfo {
                name: String::from("Forwarded"),
                rva: 0x1100,
                ordinal: 2,
                forwarded: true,
            },
            ExportInfo {
                name: String::from("Second"),
                rva: 0x1200,
                ordinal: 3,
                forwarded: false,
            },
            ExportInfo {
                name: String::from("Third"),
                rva: 0x1300,
                ordinal: 4,
                forwarded: false,
            },
        ];

        assert_eq!(attribute_address(&exports, 0x0f00).unwrap().name, "First");
        assert_eq!(attribute_address(&exports, 0x1004).unwrap().name, "First");
        assert_eq!(attribute_address(&exports, 0x1104).unwrap().name, "First");
        assert_eq!(attribute_address(&exports, 0x1208).unwrap().name, "Second");
        assert_eq!(attribute_address(&exports, 0x1400).unwrap().name, "Third");
        let empty: Vec<ExportInfo> = Vec::new();
        assert!(attribute_address(&empty, 0x1000).is_none());
    }

    #[test]
    fn classifies_nt_zw_names_and_system_paths() {
        assert!(is_nt_or_zw_export("NtCreateFile"));
        assert!(is_nt_or_zw_export("ZwClose"));
        assert!(is_nt_or_zw_export("NtQueryInformationProcess"));
        assert!(!is_nt_or_zw_export("RtlAllocateHeap"));
        assert!(!is_nt_or_zw_export("LdrLoadDll"));
        assert!(!is_nt_or_zw_export("ntdll"));
        assert!(!is_nt_or_zw_export("Nt"));
        assert!(!is_nt_or_zw_export(""));

        assert!(is_trusted_system_path(r"C:\Windows\System32\ntdll.dll"));
        assert!(is_trusted_system_path(r"c:\windows\syswow64\kernel32.dll"));
        assert!(is_trusted_system_path(
            r"\\?\C:\Windows\WinSxS\amd64_ntdll\ntdll.dll"
        ));
        assert!(is_trusted_system_path(r"\SystemRoot\System32\ntdll.dll"));
        assert!(!is_trusted_system_path(r"C:\Tools\ntdll.dll"));
        assert!(!is_trusted_system_path(r"C:\Windows\System32\..\evil.dll"));
        assert!(!is_trusted_system_path(r"D:\Windows\Temp\evil.dll"));
        assert!(!is_trusted_system_path(""));

        assert!(ends_with_dll("ntdll.dll"));
        assert!(ends_with_dll("KERNEL32.DLL"));
        assert!(!ends_with_dll("ntdll"));
        assert!(!ends_with_dll("dll"));
    }

    #[cfg(not(windows))]
    #[test]
    fn public_probes_return_none_off_windows() {
        assert!(ntdll_stubs().is_none());
        assert!(export_prologue().is_none());
        assert!(dbg_api_integrity().is_none());
    }
}
