// SPDX-License-Identifier: MPL-2.0

//! Windows ntdll stub、导出序言与调试 API 完整性探针。

#![allow(dead_code)]

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::pattern::{Arch, PatchShape, classify_patch};
use super::fothk;
use super::pe;
use super::pe::{ExportRef, PeFile, current_arch};
#[cfg(windows)]
use crate::detect::hook::contracts::ScanState;

use crate::detect::util::starts_with_ignore_ascii_case;

/// 比较的导出函数入口字节数（位于任务要求的 16–32 字节范围内）。
const PROLOGUE_LEN: usize = 24;
/// 单次 ntdll stub 探针最多比较的导出数量。
const MAX_STUB_EXPORTS: usize = 8192;
/// `export_prologue` 最多扫描的系统模块数量。
const MAX_MODULES: usize = 128;
/// 每个模块最多比较的导出数量。
///
/// 覆盖真实 Windows 系统 DLL 的导出规模（如 `ntdll.dll`/`ucrtbase.dll` 可达
/// 2500+ 导出），避免干净系统因预算截断返回无法判定。
const MAX_EXPORTS_PER_MODULE: usize = 8192;
/// 单次 `export_prologue` 最多比较的导出总数。
const MAX_TOTAL_EXPORTS: usize = 65536;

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
fn diff_prologue(mem: &[u8], disk: &[u8], masked: u128) -> Option<PrologueDiff> {
    let compared = mem.len().min(disk.len());
    if compared == 0 {
        return None;
    }
    let mut differing = 0usize;
    let mut first_diff = None;
    for index in 0..compared {
        if mem[index] != disk[index] && masked & (1u128 << index) == 0 {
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
fn check_prologue(mem: &[u8], disk: &[u8], masked: u128, arch: Arch) -> Option<PrologueCheck> {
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
pub(crate) fn attribute_address<'a>(exports: &[ExportRef<'a>], rva: u32) -> Option<ExportRef<'a>> {
    let mut before: Option<ExportRef<'a>> = None;
    let mut after: Option<ExportRef<'a>> = None;
    for export in exports {
        if export.forwarded || export.rva == 0 {
            continue;
        }
        if export.rva <= rva {
            if before.is_none_or(|current| export.rva > current.rva) {
                before = Some(*export);
            }
        } else if after.is_none_or(|current| export.rva < current.rva) {
            after = Some(*export);
        }
    }
    before.or(after)
}

#[cfg(windows)]
#[poly]
fn attribute_disk_address<'a>(disk: &PeFile<'a>, rva: u32) -> Option<ExportRef<'a>> {
    let mut scratch = alloc::vec![0u64; disk.export_scratch_words()];
    disk.nearest_export(&mut scratch, rva)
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
///
/// 仅接受绝对本机路径：可选 `\\?\\` / `\??\` 前缀后必须以盘符根目录
/// （`X:\Windows\System32|SysWOW64|WinSxS\`）或 `\SystemRoot\System32|
/// SysWOW64\` 开头；拒绝 UNC、相对路径、`..` 组件与仅含标记的伪造子串。
#[poly]
fn is_trusted_system_path(path: &str) -> bool {
    if path.is_empty() || has_parent_component(path.as_bytes()) {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.contains(&b'/') {
        return false;
    }
    let bytes = if bytes.starts_with(b"\\\\?\\") || bytes.starts_with(b"\\??\\") {
        &bytes[4..]
    } else {
        bytes
    };
    // 拒绝剩余 UNC / device 路径。
    if bytes.starts_with(b"\\\\") || bytes.starts_with(b"\\??\\") {
        return false;
    }
    let markers: [&[u8]; 3] = [
        &hide_bytes!(b"\\windows\\system32\\")[..],
        &hide_bytes!(b"\\windows\\syswow64\\")[..],
        &hide_bytes!(b"\\windows\\winsxs\\")[..],
    ];
    // \SystemRoot\... 形式。
    if starts_with_ignore_ascii_case(bytes, b"\\systemroot\\") {
        let rest = &bytes[b"\\systemroot".len()..];
        let sys_markers: [&[u8]; 2] = [
            &hide_bytes!(b"\\system32\\")[..],
            &hide_bytes!(b"\\syswow64\\")[..],
        ];
        return sys_markers
            .iter()
            .any(|marker| starts_with_ignore_ascii_case(rest, marker));
    }
    // 盘符绝对路径：X:\Windows\...
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let after_drive = &bytes[2..];
    markers
        .iter()
        .any(|marker| starts_with_ignore_ascii_case(after_drive, marker))
}

#[poly]
fn rva_exec_span_valid(disk: &PeFile<'_>, rva: u32, len: usize) -> bool {
    let Ok(len) = u32::try_from(len) else {
        return false;
    };
    disk.sections().iter().any(|section| {
        if section.characteristics & 0x2000_0000 == 0 {
            return false;
        }
        let mapped_len = section.virtual_size.min(section.raw_size);
        let Some(delta) = rva.checked_sub(section.virtual_address) else {
            return false;
        };
        delta.checked_add(len).is_some_and(|end| end <= mapped_len)
    })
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
fn is_nt_or_zw_export(bytes: &[u8]) -> bool {
    let nt = hide_bytes!(b"Nt");
    let zw = hide_bytes!(b"Zw");
    bytes.len() > nt.len() && (bytes.starts_with(&nt) || bytes.starts_with(&zw))
}

#[cfg(windows)]
#[poly]
fn disk_baseline_matches(module: &pe::LoadedModule, disk: &PeFile<'_>) -> Option<bool> {
    if module.size < 0x40 {
        return None;
    }
    let header_len = module.size.min(0x2000);
    let mut header = alloc::vec![0u8; header_len];
    if pe::read_process_memory(module.base, &mut header) != Some(header_len) {
        return None;
    }
    let memory_headers = pe::PeHeaderView::parse(&header)?;
    let disk_headers = disk.headers();
    Some(memory_headers.version_gate_matches(&disk_headers))
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FothkExportCheck {
    Clean,
    Fallback,
    Unreadable,
}

/// 校验位于 `fothk` 节的导出：仅接受合法跳板重定向，其余回退原序言比较。
#[cfg(windows)]
#[poly]
fn check_fothk_export(
    module: &pe::LoadedModule,
    disk: &PeFile<'_>,
    export_rva: u32,
    disk_sections: &[pe::PeSection],
    extension_pages: &[(usize, usize)],
) -> FothkExportCheck {
    let Some(section) = fothk::fothk_section_for_rva(disk, export_rva) else {
        return FothkExportCheck::Fallback;
    };
    let mapped_len = if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    };
    if mapped_len == 0 {
        return FothkExportCheck::Fallback;
    }
    let mapped_len = mapped_len as usize;
    let compare_len = usize::try_from(section.raw_size.min(mapped_len as u32)).unwrap_or(0);
    let Some(raw_start) = usize::try_from(section.raw_offset).ok() else {
        return FothkExportCheck::Unreadable;
    };
    let Some(raw_end) = raw_start.checked_add(compare_len) else {
        return FothkExportCheck::Unreadable;
    };
    let Some(raw) = disk.raw().get(raw_start..raw_end) else {
        return FothkExportCheck::Unreadable;
    };
    let mut disk_bytes = alloc::vec![0u8; mapped_len];
    disk_bytes[..compare_len].copy_from_slice(raw);
    let Some(address) = module.base.checked_add(section.virtual_address as usize) else {
        return FothkExportCheck::Unreadable;
    };
    let mut memory_bytes = alloc::vec![0u8; mapped_len];
    match pe::read_process_memory(address, &mut memory_bytes) {
        Some(read) if read == mapped_len => {}
        _ => return FothkExportCheck::Unreadable,
    }
    match fothk::validate_fothk_section(
        module.base,
        disk.size_of_image(),
        &section,
        &disk_bytes,
        &memory_bytes,
        disk_sections,
        extension_pages,
    ) {
        fothk::FothkVerdict::Clean => FothkExportCheck::Clean,
        fothk::FothkVerdict::Strict => FothkExportCheck::Fallback,
    }
}

#[cfg(windows)]
#[poly]
fn compare_export_prologue(
    module: &pe::LoadedModule,
    disk: &PeFile<'_>,
    export: &ExportRef<'_>,
    arch: Arch,
    disk_sections: &[pe::PeSection],
    extension_pages: &[(usize, usize)],
) -> Option<bool> {
    if export.forwarded || export.rva == 0 {
        return None;
    }
    match check_fothk_export(module, disk, export.rva, disk_sections, extension_pages) {
        FothkExportCheck::Clean => return Some(true),
        FothkExportCheck::Unreadable => return None,
        FothkExportCheck::Fallback => {}
    }
    if !disk.rva_is_executable(export.rva) || !rva_exec_span_valid(disk, export.rva, PROLOGUE_LEN) {
        return None;
    }
    let disk_offset = disk.rva_to_offset(export.rva)?;
    let disk_end = disk_offset.checked_add(PROLOGUE_LEN)?;
    let disk_bytes = disk.raw().get(disk_offset..disk_end)?;
    let mut memory = [0u8; PROLOGUE_LEN];
    let addr = module.base.checked_add(export.rva as usize)?;
    let read = pe::read_process_memory(addr, &mut memory)?;
    if read < PROLOGUE_LEN {
        return None;
    }
    let masked = disk.relocation_mask(export.rva, PROLOGUE_LEN).unwrap_or(0);
    let check = check_prologue(&memory, disk_bytes, masked, arch)?;
    if check.status != PrologueStatus::Clean {
        if let Some(diff_index) = check.first_diff {
            let diff_rva = export.rva.saturating_add(diff_index as u32);
            let _diagnostic_owner = attribute_disk_address(disk, diff_rva);
        }
        return Some(false);
    }
    Some(true)
}

#[cfg(windows)]
#[poly]
fn core_failure_token() -> Option<u64> {
    Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE))
}

#[cfg(windows)]
#[poly]
fn ntdll_stubs_windows() -> Option<u64> {
    use alloc::collections::BTreeSet;

    let dll_name = hide_bytes!(b"ntdll.dll");
    let Some(module) = pe::module_by_name(&dll_name[..]) else {
        return None;
    };
    let mut state = ScanState::new();
    if !is_trusted_system_path(&module.path) {
        state.record_undecidable();
        return state.finish(
            crate::scores::HOOK_WINDOWS_NTDLL_STUBS,
            crate::scores::TRUNCATED_SCORE,
        );
    }
    let Some(disk_raw) = pe::read_disk_image(&module.path) else {
        state.record_undecidable();
        return state.finish(
            crate::scores::HOOK_WINDOWS_NTDLL_STUBS,
            crate::scores::TRUNCATED_SCORE,
        );
    };
    let Some(disk) = PeFile::parse(&disk_raw) else {
        state.record_undecidable();
        return state.finish(
            crate::scores::HOOK_WINDOWS_NTDLL_STUBS,
            crate::scores::TRUNCATED_SCORE,
        );
    };
    if disk_baseline_matches(&module, &disk) != Some(true) {
        state.record_undecidable();
        return state.finish(
            crate::scores::HOOK_WINDOWS_NTDLL_STUBS,
            crate::scores::TRUNCATED_SCORE,
        );
    }
    let arch = current_arch();
    let extension_pages = fothk::extension_pages_from_modules(core::slice::from_ref(&module));
    let disk_sections: alloc::vec::Vec<pe::PeSection> = disk.sections().iter().collect();
    let mut seen_rvas = BTreeSet::new();
    let mut scratch = alloc::vec![0u64; disk.export_scratch_words()];
    let mut stop = false;
    let enumerated = disk.for_each_export(&mut scratch, |export| {
        if stop {
            return;
        }
        if export.forwarded || export.rva == 0 || !is_nt_or_zw_export(export.name) {
            return;
        }
        if !disk.rva_is_executable(export.rva) {
            return;
        }
        if seen_rvas.len() >= MAX_STUB_EXPORTS {
            state.record_truncated();
            stop = true;
            return;
        }
        if !seen_rvas.insert(export.rva) {
            return;
        }
        match compare_export_prologue(
            &module,
            &disk,
            &export,
            arch,
            &disk_sections,
            &extension_pages,
        ) {
            Some(true) => state.record_examined(),
            Some(false) => {
                state.record_examined();
                state.record_risk();
                stop = true;
            }
            None => state.record_undecidable(),
        }
    });
    if !enumerated {
        state.record_undecidable();
    }
    state.finish(
        crate::scores::HOOK_WINDOWS_NTDLL_STUBS,
        crate::scores::TRUNCATED_SCORE,
    )
}

#[cfg(windows)]
#[poly]
fn export_prologue_windows() -> Option<u64> {
    let Some(modules) = pe::enumerate_modules() else {
        return core_failure_token();
    };
    let arch = current_arch();
    let extension_pages = fothk::extension_pages_from_modules(&modules);
    let mut state = ScanState::new();
    let mut scanned_modules = 0usize;
    let mut compared = 0usize;
    let mut stop = false;

    for module in &modules {
        if !is_trusted_system_path(&module.path) {
            continue;
        }
        if !ends_with_dll(&module.name) && !ends_with_dll(&module.path) {
            continue;
        }
        if scanned_modules >= MAX_MODULES {
            state.record_truncated();
            break;
        }
        scanned_modules += 1;
        let Some(disk_raw) = pe::read_disk_image(&module.path) else {
            state.record_undecidable();
            continue;
        };
        let Some(disk) = PeFile::parse(&disk_raw) else {
            state.record_undecidable();
            continue;
        };
        if disk_baseline_matches(module, &disk) != Some(true) {
            state.record_undecidable();
            continue;
        }
        let mut module_compared = 0usize;
        let mut truncated = false;
        let disk_sections: alloc::vec::Vec<pe::PeSection> = disk.sections().iter().collect();
        let mut scratch = alloc::vec![0u64; disk.export_scratch_words()];
        let enumerated = disk.for_each_export(&mut scratch, |export| {
            if truncated || stop {
                return;
            }
            if export.forwarded || export.rva == 0 {
                return;
            }
            if !disk.rva_is_executable(export.rva) {
                return;
            }
            if module_compared >= MAX_EXPORTS_PER_MODULE || compared >= MAX_TOTAL_EXPORTS {
                state.record_truncated();
                truncated = true;
                return;
            }
            module_compared += 1;
            match compare_export_prologue(
                module,
                &disk,
                &export,
                arch,
                &disk_sections,
                &extension_pages,
            ) {
                Some(true) => {
                    compared += 1;
                    state.record_examined();
                }
                Some(false) => {
                    compared += 1;
                    state.record_examined();
                    state.record_risk();
                    stop = true;
                }
                None => state.record_undecidable(),
            }
        });
        if !enumerated {
            state.record_undecidable();
        }
        if truncated || stop {
            break;
        }
    }
    state.finish_truncation_undecidable(crate::scores::HOOK_WINDOWS_EXPORT_PROLOGUE)
}

/// 固定清单调试相关 API 序言完整性探针。
#[cfg(windows)]
#[poly]
fn dbg_api_integrity_windows() -> Option<u64> {
    let Some(modules) = pe::enumerate_modules() else {
        return core_failure_token();
    };
    let arch = current_arch();
    let extension_pages = fothk::extension_pages_from_modules(&modules);
    let targets: [(&[u8], &[&str]); 3] = [
        (b"ntdll.dll", NTDLL_DBG_APIS),
        (b"kernel32.dll", KERNEL32_DBG_APIS),
        (b"kernelbase.dll", KERNELBASE_DBG_APIS),
    ];
    let mut state = ScanState::new();
    for (module_name, apis) in targets {
        let Some(module) = modules.iter().find(|module| {
            is_trusted_system_path(&module.path)
                && ((ends_with_dll(&module.name) && module_matches_name(&module.name, module_name))
                    || (ends_with_dll(&module.path)
                        && module_matches_name(&module.path, module_name)))
        }) else {
            state.record_undecidable();
            continue;
        };
        let Some(disk_raw) = pe::read_disk_image(&module.path) else {
            state.record_undecidable();
            continue;
        };
        let Some(disk) = PeFile::parse(&disk_raw) else {
            state.record_undecidable();
            continue;
        };
        if disk_baseline_matches(module, &disk) != Some(true) {
            state.record_undecidable();
            continue;
        }
        let disk_sections: alloc::vec::Vec<pe::PeSection> = disk.sections().iter().collect();
        for api in apis {
            let Some(export) = disk.lookup_export_by_name(api.as_bytes()) else {
                state.record_undecidable();
                continue;
            };
            if export.forwarded || export.rva == 0 {
                state.record_undecidable();
                continue;
            }
            match compare_export_prologue(
                module,
                &disk,
                &export,
                arch,
                &disk_sections,
                &extension_pages,
            ) {
                Some(true) => state.record_examined(),
                Some(false) => {
                    state.record_examined();
                    state.record_risk();
                    break;
                }
                None => state.record_undecidable(),
            }
        }
    }
    state.finish(
        crate::scores::HOOK_WINDOWS_DBG_API_INTEGRITY,
        crate::scores::TRUNCATED_SCORE,
    )
}

/// 检测 ntdll `Nt*` / `Zw*` 导出入口是否与磁盘基线一致。
#[must_use]
#[poly]
pub fn ntdll_stubs() -> Option<u64> {
    ntdll_stubs_windows()
}

/// 比较已加载系统 DLL 导出入口前 24 字节与磁盘基线。
///
/// 确认序言差异返回风险令牌；模块/导出预算截断表示未能完整检查，返回 `None`
///（与其它探针“截断按风险编码”的默认规则不同）。
#[must_use]
#[poly]
pub fn export_prologue() -> Option<u64> {
    export_prologue_windows()
}

/// 比较固定调试 API 清单的导出序言与磁盘基线。
#[must_use]
#[poly]
pub fn dbg_api_integrity() -> Option<u64> {
    dbg_api_integrity_windows()
}

#[cfg(test)]
mod tests {
    use super::*;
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

        let diff = diff_prologue(&mem, &disk, 0).unwrap();
        assert_eq!(diff.compared, PROLOGUE_LEN);
        assert_eq!(diff.differing, 0);
        assert_eq!(diff.first_diff, None);

        let clean = check_prologue(&mem, &disk, 0, Arch::X86_64).unwrap();
        assert_eq!(clean.status, PrologueStatus::Clean);
        assert_eq!(clean.first_diff, None);

        let mut patched = disk;
        patched[0] = 0xe9;
        patched[1] = 0x0c;
        let check = check_prologue(&patched, &disk, 0, Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        assert_eq!(check.first_diff, Some(0));

        let mut tail_patched = disk;
        tail_patched[20] = 0x90;
        let check = check_prologue(&tail_patched, &disk, 0, Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        assert_eq!(check.first_diff, Some(20));
    }

    #[test]
    fn masked_relocation_bytes_are_ignored() {
        let disk = baseline_prologue();
        let mut loaded = disk;
        loaded[3] ^= 0x55;
        loaded[4] ^= 0xaa;

        let diff = diff_prologue(&loaded, &disk, (1u128 << 3) | (1u128 << 4)).unwrap();
        assert_eq!(diff.differing, 0);
        let check =
            check_prologue(&loaded, &disk, (1u128 << 3) | (1u128 << 4), Arch::X86_64).unwrap();
        assert_eq!(check.status, PrologueStatus::Clean);

        let unmasked = check_prologue(&loaded, &disk, 1u128 << 3, Arch::X86_64).unwrap();
        assert_ne!(unmasked.status, PrologueStatus::Clean);
        assert_eq!(unmasked.first_diff, Some(4));
    }

    #[test]
    fn hook_shapes_are_never_classified_clean() {
        let disk = baseline_prologue();

        let mut ff25 = disk;
        ff25[..6].copy_from_slice(&[0xff, 0x25, 0x10, 0x00, 0x00, 0x00]);
        let check = check_prologue(&ff25, &disk, 0, Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);
        let _shape = classify_prologue_shape(&ff25, Arch::X86_64);

        let mut hotpatch = disk;
        hotpatch[..2].copy_from_slice(&[0xeb, 0xf9]);
        let check = check_prologue(&hotpatch, &disk, 0, Arch::X86_64).unwrap();
        assert_ne!(check.status, PrologueStatus::Clean);

        assert!(diff_prologue(&[], &disk, 0).is_none());
        assert!(diff_prologue(&disk, &[], 0).is_none());
    }

    #[test]
    fn attributes_diff_to_nearest_preceding_export() {
        let exports = vec![
            ExportRef {
                name: b"First",
                rva: 0x1000,
                ordinal: 1,
                forwarded: false,
            },
            ExportRef {
                name: b"Forwarded",
                rva: 0x1100,
                ordinal: 2,
                forwarded: true,
            },
            ExportRef {
                name: b"Second",
                rva: 0x1200,
                ordinal: 3,
                forwarded: false,
            },
            ExportRef {
                name: b"Third",
                rva: 0x1300,
                ordinal: 4,
                forwarded: false,
            },
        ];

        assert_eq!(attribute_address(&exports, 0x0f00).unwrap().name, b"First");
        assert_eq!(attribute_address(&exports, 0x1004).unwrap().name, b"First");
        assert_eq!(attribute_address(&exports, 0x1104).unwrap().name, b"First");
        assert_eq!(attribute_address(&exports, 0x1208).unwrap().name, b"Second");
        assert_eq!(attribute_address(&exports, 0x1400).unwrap().name, b"Third");
        let empty: Vec<ExportRef<'_>> = Vec::new();
        assert!(attribute_address(&empty, 0x1000).is_none());
    }

    /// [SMOKE] 仅校验常量阈值下限，不加载真实系统 DLL；真实导出规模验证由人工在不同 Windows 版本运行 report 对比。
    #[test]
    fn export_prologue_budget_constants_meet_minimums() {
        assert!(MAX_EXPORTS_PER_MODULE >= 4096);
        assert!(MAX_TOTAL_EXPORTS >= MAX_EXPORTS_PER_MODULE * 4);
        assert!(MAX_MODULES >= 64);
    }

    #[test]
    fn export_prologue_truncation_is_undecidable_but_risk_wins() {
        use crate::detect::hook::contracts::ScanState;
        use lib_unknown_opaque::verify;

        let mut truncated = ScanState::new();
        truncated.record_examined();
        truncated.record_truncated();
        assert!(
            truncated
                .finish_truncation_undecidable(crate::scores::HOOK_WINDOWS_EXPORT_PROLOGUE)
                .is_none()
        );

        let mut risky = ScanState::new();
        risky.record_examined();
        risky.record_truncated();
        risky.record_risk();
        let (pass, (_, score)) = verify(
            risky
                .finish_truncation_undecidable(crate::scores::HOOK_WINDOWS_EXPORT_PROLOGUE)
                .expect("risk token"),
        )
        .unwrap();
        assert!(!pass);
        assert_eq!(score, crate::scores::HOOK_WINDOWS_EXPORT_PROLOGUE);
    }

    #[test]
    fn classifies_nt_zw_names_and_system_paths() {
        assert!(is_nt_or_zw_export(b"NtCreateFile"));
        assert!(is_nt_or_zw_export(b"ZwClose"));
        assert!(is_nt_or_zw_export(b"NtQueryInformationProcess"));
        assert!(!is_nt_or_zw_export(b"RtlAllocateHeap"));
        assert!(!is_nt_or_zw_export(b"LdrLoadDll"));
        assert!(!is_nt_or_zw_export(b"ntdll"));
        assert!(!is_nt_or_zw_export(b"Nt"));
        assert!(!is_nt_or_zw_export(b""));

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
        // 未锚定的标记子串、UNC、正斜杠与越界前缀不得通过。
        assert!(!is_trusted_system_path(
            r"C:\Users\evil\windows\system32\ntdll.dll"
        ));
        assert!(!is_trusted_system_path(
            r"\\server\share\Windows\System32\ntdll.dll"
        ));
        assert!(!is_trusted_system_path(
            r"\SystemRoot\Windows\System32\ntdll.dll"
        ));
        assert!(!is_trusted_system_path(r"C:/Windows/System32/ntdll.dll"));
        assert!(!is_trusted_system_path(r"\\?\UNC\server\share\ntdll.dll"));

        assert!(ends_with_dll("ntdll.dll"));
        assert!(ends_with_dll("KERNEL32.DLL"));
        assert!(!ends_with_dll("ntdll"));
        assert!(!ends_with_dll("dll"));
    }
}
