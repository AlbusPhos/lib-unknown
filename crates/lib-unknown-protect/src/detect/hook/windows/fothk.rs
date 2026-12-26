//! Windows 11 `fothk`（Function Override Thunk）节合法性校验。
//!
//! Windows 11 24H2+ 系统镜像由新版 MSVC 链接器生成可执行的 `fothk` 节，
//! loader/内核会在加载期合法改写其中的 `e9 rel32` 跳板目标（CFG/SCPFG 扩展页
//! 或 CRT 指令集分发实现）。本模块只放行满足严格布局与目标白名单的重定向，
//! 其余差异由调用方回退到原始逐字节比较。

#![allow(dead_code)]

use alloc::vec::Vec;

use lib_unknown_binfmt::pe::{PeImage, PeSection};
use lib_unknown_polymorphism::poly;

use super::pe::LoadedModule;

/// `fothk` 节名（忽略 ASCII 大小写比较）。
const FOTHK_SECTION_NAME: &[u8] = b"fothk";
/// 单个跳板槽位大小。
const THUNK_SLOT_SIZE: usize = 16;
/// `e9 rel32` 跳转指令长度。
const THUNK_LEN: usize = 5;
/// `e9` 操作码。
const JUMP_OPCODE: u8 = 0xE9;
/// 跳板填充字节。
const PADDING_BYTE: u8 = 0xCC;
/// `IMAGE_SCN_MEM_EXECUTE`。
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// Windows 映像尾部 SCPCFG 扩展页大小（单页）。
const IMAGE_EXTENSION_SIZE: usize = 0x1000;

/// `fothk` 节校验结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FothkVerdict {
    /// 差异全部为合法的 `fothk` 运行期跳板重定向（或没有差异）。
    Clean,
    /// 非 `fothk` 布局 / 存在非法改动 / 非 x86 架构：调用方回退逐字节比较。
    Strict,
}

/// 判断节名是否为 `fothk`（忽略 ASCII 大小写）。
#[poly]
pub(crate) fn is_fothk_section(section: &PeSection) -> bool {
    section
        .name_bytes()
        .eq_ignore_ascii_case(FOTHK_SECTION_NAME)
}

/// 返回包含指定 RVA 的 PE 节。
#[poly]
pub(crate) fn section_for_rva(sections: &[PeSection], rva: u32) -> Option<&PeSection> {
    sections.iter().find(|section| {
        let span = section.virtual_size.max(section.raw_size);
        let Some(delta) = rva.checked_sub(section.virtual_address) else {
            return false;
        };
        span != 0 && delta < span
    })
}

/// 由已加载模块计算映像尾部 SCPCFG 扩展页地址范围 `[start, end)`。
#[poly]
pub(crate) fn extension_pages_from_modules(modules: &[LoadedModule]) -> Vec<(usize, usize)> {
    let mut pages = Vec::new();
    for module in modules {
        if module.base == 0 || module.size == 0 {
            continue;
        }
        let Some(start) = module.base.checked_add(module.size) else {
            continue;
        };
        let Some(end) = start.checked_add(IMAGE_EXTENSION_SIZE) else {
            continue;
        };
        pages.push((start, end));
    }
    pages
}

/// 判断 `fothk` 重定向目标是否在白名单内。
///
/// 允许两类目标：
/// 1. 同模块内非 `fothk` 的可执行节；
/// 2. 任一已加载模块映像尾部映射的 SCPCFG 扩展页
///    `[module.base + module.size, module.base + module.size + 0x1000)`。
#[poly]
fn target_allowed(
    target: usize,
    module_base: usize,
    size_of_image: u32,
    disk_sections: &[PeSection],
    extension_pages: &[(usize, usize)],
) -> bool {
    if let Some(rva) = target.checked_sub(module_base)
        && rva <= u32::MAX as usize
    {
        let rva = rva as u32;
        if size_of_image == 0 || rva < size_of_image {
            for section in disk_sections {
                if is_fothk_section(section)
                    || section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0
                {
                    continue;
                }
                let span = section.virtual_size.max(section.raw_size);
                if span != 0
                    && rva >= section.virtual_address
                    && rva - section.virtual_address < span
                {
                    return true;
                }
            }
        }
    }
    extension_pages
        .iter()
        .any(|&(start, end)| target >= start && target < end)
}

/// 校验整个 `fothk` 节：仅允许 `e9 rel32` 槽位的 `rel32` 字节被改写为白名单目标。
///
/// 磁盘与内存输入必须等长（通常为节 `VirtualSize` 字节）。任何非标准布局、
/// 操作码/填充改动、或非法目标均返回 [`FothkVerdict::Strict`]，调用方应按原
/// 逐字节差异逻辑处理。
#[poly]
pub(crate) fn validate_fothk_section(
    module_base: usize,
    size_of_image: u32,
    section: &PeSection,
    disk: &[u8],
    memory: &[u8],
    disk_sections: &[PeSection],
    extension_pages: &[(usize, usize)],
) -> FothkVerdict {
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = (
            module_base,
            size_of_image,
            section,
            disk,
            memory,
            disk_sections,
            extension_pages,
        );
        return FothkVerdict::Strict;
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if !is_fothk_section(section)
            || section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0
            || disk.is_empty()
            || disk.len() != memory.len()
            || !disk.len().is_multiple_of(THUNK_SLOT_SIZE)
        {
            return FothkVerdict::Strict;
        }

        for offset in (0..disk.len()).step_by(THUNK_SLOT_SIZE) {
            let disk_slot = &disk[offset..offset + THUNK_SLOT_SIZE];
            let memory_slot = &memory[offset..offset + THUNK_SLOT_SIZE];

            if disk_slot.iter().all(|&byte| byte == PADDING_BYTE) {
                if memory_slot != disk_slot {
                    return FothkVerdict::Strict;
                }
                continue;
            }

            let is_disk_thunk = disk_slot[0] == JUMP_OPCODE
                && disk_slot[THUNK_LEN..]
                    .iter()
                    .all(|&byte| byte == PADDING_BYTE);
            if !is_disk_thunk {
                return FothkVerdict::Strict;
            }
            let is_memory_thunk = memory_slot[0] == JUMP_OPCODE
                && memory_slot[THUNK_LEN..]
                    .iter()
                    .all(|&byte| byte == PADDING_BYTE);
            if !is_memory_thunk {
                return FothkVerdict::Strict;
            }
            if memory_slot[1..THUNK_LEN] == disk_slot[1..THUNK_LEN] {
                continue;
            }

            let Some(slot_rva) = section.virtual_address.checked_add(offset as u32) else {
                return FothkVerdict::Strict;
            };
            let Some(slot_addr) = module_base.checked_add(slot_rva as usize) else {
                return FothkVerdict::Strict;
            };
            let rel32 = i32::from_le_bytes([
                memory_slot[1],
                memory_slot[2],
                memory_slot[3],
                memory_slot[4],
            ]);
            let Some(target_i64) = (slot_addr as i64)
                .checked_add(THUNK_LEN as i64)
                .and_then(|value| value.checked_add(i64::from(rel32)))
            else {
                return FothkVerdict::Strict;
            };
            let Ok(target) = usize::try_from(target_i64) else {
                return FothkVerdict::Strict;
            };
            if !target_allowed(
                target,
                module_base,
                size_of_image,
                disk_sections,
                extension_pages,
            ) {
                return FothkVerdict::Strict;
            }
        }

        FothkVerdict::Clean
    }
}

/// 返回导出 RVA 所在节（若该节是 `fothk`）。
#[poly]
pub(crate) fn fothk_section_for_rva(disk: &PeImage, rva: u32) -> Option<&PeSection> {
    let section = section_for_rva(&disk.sections, rva)?;
    is_fothk_section(section).then_some(section)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    const MODULE_BASE: usize = 0x1_4000_0000;

    fn section(
        name: &str,
        virtual_address: u32,
        virtual_size: u32,
        raw_size: u32,
        characteristics: u32,
    ) -> PeSection {
        let mut name_raw = [0u8; 8];
        let bytes = name.as_bytes();
        let len = bytes.len().min(name_raw.len());
        name_raw[..len].copy_from_slice(&bytes[..len]);
        PeSection {
            name: String::from(name),
            name_raw,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset: 0x1000,
            characteristics,
        }
    }

    fn code_section() -> PeSection {
        section(".text", 0x1000, 0x1_0000, 0x1_0000, 0x6000_0020)
    }

    fn fothk_section() -> PeSection {
        section("fothk", 0x2_0000, 0x1000, 0x1000, 0x6000_0020)
    }

    fn make_fothk_disk() -> Vec<u8> {
        let mut bytes = vec![0xCCu8; 0x1000];
        // entry 0 全部 0xCC（与 Windows 11 实际布局一致），entry 1 为初始跳板。
        write_thunk(&mut bytes, 0x10, 0x1000);
        bytes
    }

    fn write_thunk(bytes: &mut [u8], offset: usize, target_rva: u32) {
        let slot_rva = 0x2_0000u32 + offset as u32;
        let rel = (target_rva as i64 - (slot_rva as i64 + 5)) as i32;
        bytes[offset] = 0xE9;
        bytes[offset + 1..offset + 5].copy_from_slice(&rel.to_le_bytes());
        bytes[offset + 5..offset + 16].copy_from_slice(&[0xCC; 11]);
    }

    fn write_thunk_target_addr(bytes: &mut [u8], offset: usize, target: usize) {
        let slot_addr = MODULE_BASE + 0x2_0000 + offset;
        let rel = (target as i64 - (slot_addr as i64 + 5)) as i32;
        bytes[offset] = 0xE9;
        bytes[offset + 1..offset + 5].copy_from_slice(&rel.to_le_bytes());
        bytes[offset + 5..offset + 16].copy_from_slice(&[0xCC; 11]);
    }

    #[test]
    fn identifies_fothk_section_and_rva() {
        let fothk = fothk_section();
        assert!(is_fothk_section(&fothk));
        let upper = section("FOTHK", 0x2_0000, 0x1000, 0x1000, 0x6000_0020);
        assert!(is_fothk_section(&upper));
        assert!(!is_fothk_section(&code_section()));
        let sections = [code_section(), fothk];
        assert!(!is_fothk_section(
            section_for_rva(&sections, 0x1100).expect("text")
        ));
        assert!(is_fothk_section(
            section_for_rva(&sections, 0x2_0100).expect("fothk")
        ));
        let disk = PeImage {
            raw: Vec::new(),
            is_pe32_plus: true,
            image_base: 0,
            size_of_image: 0x3_0000,
            size_of_headers: 0x400,
            time_date_stamp: 0,
            entry_point: 0,
            sections: sections.to_vec(),
            directories: [lib_unknown_binfmt::pe::DataDirectory::default(); 16],
            exports: Vec::new(),
            imports: Vec::new(),
            imports_truncated: false,
            relocations: Vec::new(),
            export_directory: None,
            import_directory: None,
            reloc_directory: None,
        };
        assert!(fothk_section_for_rva(&disk, 0x2_0010).is_some());
        assert!(fothk_section_for_rva(&disk, 0x1100).is_none());
    }

    #[test]
    fn accepts_retarget_to_same_module_text() {
        let sections = [code_section(), fothk_section()];
        let disk = make_fothk_disk();
        let mut memory = disk.clone();
        write_thunk(&mut memory, 0x10, 0x1200);
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[],
            ),
            FothkVerdict::Clean
        );
    }

    #[test]
    fn accepts_retarget_to_loaded_image_extension_page() {
        let sections = [code_section(), fothk_section()];
        let disk = make_fothk_disk();
        let extension = (MODULE_BASE + 0x3_0000, MODULE_BASE + 0x3_1000);
        let mut memory = disk.clone();
        write_thunk_target_addr(&mut memory, 0x10, MODULE_BASE + 0x3_00C0);
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[extension],
            ),
            FothkVerdict::Clean
        );
    }

    #[test]
    fn rejects_invalid_targets_layout_and_padding() {
        let sections = [code_section(), fothk_section()];
        let disk = make_fothk_disk();
        let mut memory = disk.clone();
        // 目标落在其它模块/私有地址（不在同模块 .text 或扩展页）。
        write_thunk_target_addr(&mut memory, 0x10, 0x7FFA_0000_0000);
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[(MODULE_BASE + 0x3_0000, MODULE_BASE + 0x3_1000)],
            ),
            FothkVerdict::Strict
        );

        // 操作码被改写。
        let mut memory = disk.clone();
        write_thunk(&mut memory, 0x10, 0x1200);
        memory[0x10] = 0xEB;
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[],
            ),
            FothkVerdict::Strict
        );

        // 填充字节被改写。
        let mut memory = disk.clone();
        write_thunk(&mut memory, 0x10, 0x1200);
        memory[0x10 + 15] = 0x90;
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[],
            ),
            FothkVerdict::Strict
        );

        // 空槽位被写入。
        let mut memory = disk.clone();
        memory[0] = 0xE9;
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &memory,
                &sections,
                &[],
            ),
            FothkVerdict::Strict
        );

        // 非标准磁盘布局不豁免。
        let mut weird_disk = disk.clone();
        weird_disk[0x15] = 0x00;
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &weird_disk,
                &weird_disk,
                &sections,
                &[],
            ),
            FothkVerdict::Strict
        );

        // 非 fothk 节永不豁免。
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[0],
                &disk,
                &disk,
                &sections,
                &[],
            ),
            FothkVerdict::Strict
        );
    }

    #[test]
    fn unchanged_fothk_is_clean() {
        let sections = [code_section(), fothk_section()];
        let disk = make_fothk_disk();
        assert_eq!(
            validate_fothk_section(
                MODULE_BASE,
                0x3_0000,
                &sections[1],
                &disk,
                &disk,
                &sections,
                &[],
            ),
            FothkVerdict::Clean
        );
    }

    #[test]
    fn extension_pages_skip_invalid_modules() {
        let module = LoadedModule {
            base: 0x1000_0000,
            size: 0x1000,
            name: String::from("a.dll"),
            path: String::from("C:\\Windows\\System32\\a.dll"),
        };
        let zero = LoadedModule {
            base: 0,
            size: 0,
            name: String::from("b.dll"),
            path: String::new(),
        };
        assert_eq!(
            extension_pages_from_modules(&[module, zero]),
            vec![(0x1000_1000, 0x1000_2000)]
        );
    }
}
