//! ARM / Thumb / ARM64 inline hook trampoline 字节特征与自身 text 扫描。
//!
//! 纯解码函数接受任意字节切片，不依赖 ELF 或系统调用；真实扫描仅在
//! Linux / Android 的 ARM / AArch64 目标执行，并在读取自身可执行映射前
//! 校验 `/proc/self/maps` 权限。execute-only（不可读）映射不会被解引用，
//! 存在无法检查的映射时返回 `None` 而非通过。

use super::super::contracts::Arch;

/// 识别出的 trampoline / 跳转字节形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trampoline {
    /// ARM：`LDR PC, [PC, #-4]`（`0xE51FF004`，字节 `04 F0 1F E5`）。
    ArmLdrPcMinus4,
    /// ARM 无条件 `B imm24`。
    ArmBranch,
    /// AArch64：`LDR X16, #8` 后接 `BR/BLR X16`。
    Arm64LdrX16Branch,
    /// AArch64：`LDR X17, #8` 后接 `BR/BLR X17`。
    Arm64LdrX17Branch,
    /// AArch64：`LDR X16/X17, #8` 后接 `RET`。
    Arm64LdrLiteralRet,
    /// AArch64：`ADRP Xn; ADD Xn, Xn, #imm; BR Xn`（`Xn` 为 X16/X17）。
    Arm64AdrpAddBr,
    /// AArch64 无条件 `B imm26`。
    Arm64Branch,
    /// Thumb 16 位 `LDR PC, [PC, #imm8*4]`。
    ThumbLdrPc,
    /// Thumb-2 `LDR.W PC, [PC, #±imm12]`。
    ThumbLdrWidePc,
    /// Thumb 16 位无条件 `B`。
    ThumbBranch,
    /// Thumb-2 无条件 `B.W`。
    ThumbWideBranch,
}

impl Trampoline {
    /// 该形态是否依赖目标地址范围判断（无条件分支）。
    #[lib_unknown_polymorphism::poly]
    fn is_branch(self) -> bool {
        matches!(
            self,
            Trampoline::ArmBranch
                | Trampoline::Arm64Branch
                | Trampoline::ThumbBranch
                | Trampoline::ThumbWideBranch
        )
    }
}

/// 读取小端 `u16`。
#[lib_unknown_polymorphism::poly]
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// 读取小端 `u32`。
#[lib_unknown_polymorphism::poly]
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 符号扩展 `bits` 位无符号值到 `i64`。
#[lib_unknown_polymorphism::poly]
fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// 分类切片起始处的 trampoline 形态。
///
/// 只检查切片开头的指令字节；切片长度不足或目标架构非 ARM/Thumb/ARM64 时
/// 返回 `None`。`B imm26` 等无条件分支仍需调用方结合目标地址范围判断。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn classify_trampoline(bytes: &[u8], arch: Arch) -> Option<Trampoline> {
    match arch {
        Arch::Aarch64 => classify_aarch64(bytes),
        Arch::Arm => classify_arm(bytes),
        Arch::Thumb => classify_thumb(bytes),
        Arch::X86 | Arch::X86_64 | Arch::Unknown => None,
    }
}

/// AArch64 解码。
#[lib_unknown_polymorphism::poly]
fn classify_aarch64(bytes: &[u8]) -> Option<Trampoline> {
    let w0 = read_u32(bytes, 0)?;
    if (w0 & 0xFC00_0000) == 0x1400_0000 {
        return Some(Trampoline::Arm64Branch);
    }
    if (w0 & 0xFF00_0000) == 0x5800_0000 {
        let rt = w0 & 0x1F;
        let imm19 = (w0 >> 5) & 0x7FFFF;
        if (rt == 16 || rt == 17) && imm19 == 2 {
            let w1 = read_u32(bytes, 4)?;
            let is_br = (w1 & 0xFFFF_FC1F) == 0xD61F_0000;
            let is_blr = (w1 & 0xFFFF_FC1F) == 0xD63F_0000;
            let branch_reg = (w1 >> 5) & 0x1F;
            if (is_br || is_blr) && branch_reg == rt {
                return Some(if rt == 16 {
                    Trampoline::Arm64LdrX16Branch
                } else {
                    Trampoline::Arm64LdrX17Branch
                });
            }
            if w1 == 0xD65F_03C0 {
                return Some(Trampoline::Arm64LdrLiteralRet);
            }
        }
    }
    if (w0 & 0x9F00_0000) == 0x9000_0000 {
        let rt = w0 & 0x1F;
        if rt == 16 || rt == 17 {
            let w1 = read_u32(bytes, 4)?;
            let w2 = read_u32(bytes, 8)?;
            let add_ok =
                (w1 & 0xFF80_0000) == 0x9100_0000 && (w1 & 0x1F) == rt && ((w1 >> 5) & 0x1F) == rt;
            let br_ok = (w2 & 0xFFFF_FC1F) == 0xD61F_0000 && ((w2 >> 5) & 0x1F) == rt;
            if add_ok && br_ok {
                return Some(Trampoline::Arm64AdrpAddBr);
            }
        }
    }
    None
}

/// ARM 32 位解码。
#[lib_unknown_polymorphism::poly]
fn classify_arm(bytes: &[u8]) -> Option<Trampoline> {
    let w0 = read_u32(bytes, 0)?;
    if w0 == 0xE51F_F004 {
        return Some(Trampoline::ArmLdrPcMinus4);
    }
    if (w0 & 0xFF00_0000) == 0xEA00_0000 {
        return Some(Trampoline::ArmBranch);
    }
    None
}

/// Thumb / Thumb-2 解码（小端）。
#[lib_unknown_polymorphism::poly]
fn classify_thumb(bytes: &[u8]) -> Option<Trampoline> {
    let h0 = read_u16(bytes, 0)?;
    if let Some(h1) = read_u16(bytes, 2) {
        let wide_ldr = (h0 & 0xFF7F) == 0xF85F && (h1 & 0xF000) == 0xF000;
        if wide_ldr {
            return Some(Trampoline::ThumbLdrWidePc);
        }
        let wide_branch = (h0 & 0xF800) == 0xF000 && (h1 & 0xD000) == 0x9000;
        if wide_branch {
            return Some(Trampoline::ThumbWideBranch);
        }
    }
    if (h0 & 0xFF00) == 0x4F00 {
        return Some(Trampoline::ThumbLdrPc);
    }
    if (h0 & 0xF800) == 0xE000 {
        return Some(Trampoline::ThumbBranch);
    }
    None
}

/// 计算分支类 trampoline 的绝对目标地址。
#[lib_unknown_polymorphism::poly]
fn branch_target(bytes: &[u8], addr: usize, arch: Arch) -> Option<usize> {
    let base = i128::try_from(addr).ok()?;
    let target = match arch {
        Arch::Aarch64 => {
            let w0 = read_u32(bytes, 0)?;
            if (w0 & 0xFC00_0000) != 0x1400_0000 {
                return None;
            }
            let offset = i128::from(sign_extend(u64::from(w0 & 0x03FF_FFFF), 26)) << 2;
            base.checked_add(offset)?
        }
        Arch::Arm => {
            let w0 = read_u32(bytes, 0)?;
            if (w0 & 0xFF00_0000) != 0xEA00_0000 {
                return None;
            }
            let offset = i128::from(sign_extend(u64::from(w0 & 0x00FF_FFFF), 24)) << 2;
            base.checked_add(8)?.checked_add(offset)?
        }
        Arch::Thumb => {
            let h0 = read_u16(bytes, 0)?;
            if (h0 & 0xF800) == 0xF000 {
                let h1 = read_u16(bytes, 2)?;
                if (h1 & 0xD000) != 0x9000 {
                    return None;
                }
                let s = i64::from((h0 >> 10) & 1);
                let imm10 = i64::from(h0 & 0x03FF);
                let j1 = i64::from((h1 >> 13) & 1);
                let j2 = i64::from((h1 >> 11) & 1);
                let imm11 = i64::from(h1 & 0x07FF);
                let i1 = 1 - (j1 ^ s);
                let i2 = 1 - (j2 ^ s);
                let value = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                let offset = i128::from(sign_extend(value as u64, 25));
                base.checked_add(4)?.checked_add(offset)?
            } else if (h0 & 0xF800) == 0xE000 {
                let offset = i128::from(sign_extend(u64::from(h0 & 0x07FF), 11)) << 1;
                base.checked_add(4)?.checked_add(offset)?
            } else {
                return None;
            }
        }
        Arch::X86 | Arch::X86_64 | Arch::Unknown => return None,
    };
    usize::try_from(target).ok()
}

/// 在字节切片中扫描 trampoline 形态（纯函数）。
///
/// 以切片自身为允许的执行范围，无条件分支跳转到切片外时视为可疑；
/// 高特征序列（LDR literal + BR、ADRP+ADD+BR、LDR PC 等）直接视为命中。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn scan_trampolines(bytes: &[u8], arch: Arch) -> bool {
    let allowed = [(0usize, bytes.len())];
    scan_region(bytes, 0, &allowed, arch)
}

/// 在 `[base, base + bytes.len())` 中扫描，允许分支目标落在 `allowed` 内。
#[lib_unknown_polymorphism::poly]
fn scan_region(bytes: &[u8], base: usize, allowed: &[(usize, usize)], arch: Arch) -> bool {
    let step = match arch {
        Arch::Aarch64 | Arch::Arm => 4,
        Arch::Thumb => 2,
        Arch::X86 | Arch::X86_64 | Arch::Unknown => return false,
    };
    let mut offset = 0usize;
    while offset + step <= bytes.len() {
        let window = &bytes[offset..];
        if let Some(kind) = classify_trampoline(window, arch) {
            if kind.is_branch() {
                if let Some(target) = branch_target(window, base.saturating_add(offset), arch) {
                    let inside = allowed
                        .iter()
                        .any(|&(start, end)| start <= target && target < end);
                    if !inside {
                        return true;
                    }
                }
            } else {
                return true;
            }
        }
        offset += step;
    }
    false
}

/// 扫描自身可执行映射中的 inline hook trampoline。
///
/// 仅 Linux / Android 的 ARM 与 AArch64 目标执行真实扫描；其它目标返回 `None`。
/// 读取前通过 `/proc/self/maps` 确认映射可读，execute-only 映射不会被解引用；
/// 存在不可读或无法完整扫描的自身映射且未发现风险时返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn trampolines() -> Option<u64> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        runtime::trampolines()
    }
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    )))]
    {
        None
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
mod runtime {
    use super::super::maps::{self, ScannedMaps};
    use super::*;
    use alloc::vec::Vec;

    /// 单个映射扫描上限（32 MiB）。
    const MAX_REGION_SCAN: usize = 32 * 1024 * 1024;
    /// 单次探针扫描总量上限（64 MiB）。
    const MAX_TOTAL_SCAN: usize = 64 * 1024 * 1024;

    /// 当前目标架构集合。
    #[cfg(target_arch = "aarch64")]
    const ARCHES: &[Arch] = &[Arch::Aarch64];
    #[cfg(target_arch = "arm")]
    const ARCHES: &[Arch] = &[Arch::Arm, Arch::Thumb];

    /// 用于定位自身代码所在映射的锚点函数。
    #[lib_unknown_polymorphism::poly]
    fn anchor() {}

    /// 执行扫描。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn trampolines() -> Option<u64> {
        let scanned = maps::read_self_maps()?;
        // 映射不完整时无法确认自身全部 text 已检查。
        if !scanned.complete {
            return None;
        }
        let anchor_fn: fn() = anchor;
        let anchor_addr = anchor_fn as usize;
        let containing = maps::region_containing(&scanned.regions, anchor_addr)?;
        let own_path = containing.path.as_deref();
        scan_scanned(&scanned, own_path, anchor_addr)
    }

    /// 依据 maps 结果扫描自身可执行映射。
    #[lib_unknown_polymorphism::poly]
    fn scan_scanned(
        scanned: &ScannedMaps,
        own_path: Option<&str>,
        anchor_addr: usize,
    ) -> Option<u64> {
        let own_regions: Vec<&super::super::super::contracts::MemoryRegion> = match own_path {
            Some(path) => scanned
                .regions
                .iter()
                .filter(|region| region.path.as_deref() == Some(path))
                .collect(),
            None => scanned
                .regions
                .iter()
                .filter(|region| region.start <= anchor_addr && anchor_addr < region.end)
                .collect(),
        };
        let allowed: Vec<(usize, usize)> = own_regions
            .iter()
            .filter(|region| region.perms.exec)
            .map(|region| (region.start, region.end))
            .collect();
        if allowed.is_empty() {
            return None;
        }
        let mut incomplete = false;
        let mut total = 0usize;
        for region in &own_regions {
            if !region.perms.exec {
                continue;
            }
            if !region.perms.read {
                // execute-only / XOM 映射不可直接读取，跳过并标记无法完整判定。
                incomplete = true;
                continue;
            }
            let size = region.end.checked_sub(region.start)?;
            if size == 0 {
                continue;
            }
            if size > MAX_REGION_SCAN || total.saturating_add(size) > MAX_TOTAL_SCAN {
                incomplete = true;
                continue;
            }
            // SAFETY: `/proc/self/maps` 报告该区间具有读权限且处于可执行映射内；
            // 仅在本次调用期间借用，长度经 `checked_sub` 与上限约束，不跨越映射边界。
            let bytes = unsafe { core::slice::from_raw_parts(region.start as *const u8, size) };
            for &arch in ARCHES {
                if scan_region(bytes, region.start, &allowed, arch) {
                    return Some(crate::step_token(false));
                }
            }
            total = total.saturating_add(size);
        }
        if incomplete || total == 0 {
            return None;
        }
        Some(crate::step_token(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_ldr_pc_minus4_signature() {
        let bytes = [0x04, 0xF0, 0x1F, 0xE5];
        assert_eq!(
            classify_trampoline(&bytes, Arch::Arm),
            Some(Trampoline::ArmLdrPcMinus4)
        );
        assert!(scan_trampolines(&bytes, Arch::Arm));
    }

    #[test]
    fn arm_conditional_and_unrelated_bytes_do_not_match() {
        let unrelated = [0x00, 0x00, 0xA0, 0xE1];
        assert_eq!(classify_trampoline(&unrelated, Arch::Arm), None);
        assert!(!scan_trampolines(&unrelated, Arch::Arm));
    }

    #[test]
    fn arm_unconditional_branch_signature_requires_al_condition() {
        // b +8（AL 条件，目标越过 4 字节切片）。
        let branch = [0x02, 0x00, 0x00, 0xEA];
        assert_eq!(
            classify_trampoline(&branch, Arch::Arm),
            Some(Trampoline::ArmBranch)
        );
        assert!(scan_trampolines(&branch, Arch::Arm));

        // 条件分支（EQ）不应被当作无条件 trampoline。
        let conditional = [0x02, 0x00, 0x00, 0x0A];
        assert_eq!(classify_trampoline(&conditional, Arch::Arm), None);
    }

    #[test]
    fn arm64_ldr_x16_x17_branch_signatures() {
        let x16 = [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6];
        assert_eq!(
            classify_trampoline(&x16, Arch::Aarch64),
            Some(Trampoline::Arm64LdrX16Branch)
        );
        assert!(scan_trampolines(&x16, Arch::Aarch64));

        let x17 = [0x51, 0x00, 0x00, 0x58, 0x20, 0x02, 0x1F, 0xD6];
        assert_eq!(
            classify_trampoline(&x17, Arch::Aarch64),
            Some(Trampoline::Arm64LdrX17Branch)
        );
        assert!(scan_trampolines(&x17, Arch::Aarch64));
    }

    #[test]
    fn arm64_ldr_literal_requires_offset_eight_and_matching_branch() {
        // LDR X16, #4（imm19 = 1）不是 #8 trampoline 形态。
        let wrong_offset = [0x30, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6];
        assert_eq!(classify_trampoline(&wrong_offset, Arch::Aarch64), None);

        // BR X16 与 LDR X17 不匹配。
        let wrong_reg = [0x51, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6];
        assert_eq!(classify_trampoline(&wrong_reg, Arch::Aarch64), None);
    }

    #[test]
    fn arm64_adrp_add_br_signature() {
        let bytes = [
            0x10, 0x00, 0x00, 0x90, // adrp x16, 0
            0x10, 0x02, 0x00, 0x91, // add x16, x16, #0
            0x00, 0x02, 0x1F, 0xD6, // br x16
        ];
        assert_eq!(
            classify_trampoline(&bytes, Arch::Aarch64),
            Some(Trampoline::Arm64AdrpAddBr)
        );
        assert!(scan_trampolines(&bytes, Arch::Aarch64));

        let mut wrong = bytes;
        wrong[8] = 0xE0; // br x23，X 寄存器不匹配
        assert_ne!(
            classify_trampoline(&wrong, Arch::Aarch64),
            Some(Trampoline::Arm64AdrpAddBr)
        );
    }

    #[test]
    fn arm64_branch_out_of_range_is_flagged_but_internal_branch_is_not() {
        // b +8（目标 = 当前地址 + 8）
        let branch = [0x02, 0x00, 0x00, 0x14];
        assert_eq!(
            classify_trampoline(&branch, Arch::Aarch64),
            Some(Trampoline::Arm64Branch)
        );
        assert!(scan_trampolines(&branch, Arch::Aarch64));

        // 目标落在切片内部的 B 不报风险：b +4 到紧随其后的地址。
        let mut bytes = [0x01, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00];
        assert!(!scan_trampolines(&bytes, Arch::Aarch64));
        bytes[0] = 0x02; // 目标 +8 落在 8 字节切片末尾之外
        assert!(scan_trampolines(&bytes, Arch::Aarch64));
    }

    #[test]
    fn thumb_ldr_and_branch_signatures() {
        let ldr_pc = [0x00, 0x4F];
        assert_eq!(
            classify_trampoline(&ldr_pc, Arch::Thumb),
            Some(Trampoline::ThumbLdrPc)
        );
        assert!(scan_trampolines(&ldr_pc, Arch::Thumb));

        let ldr_wide = [0xDF, 0xF8, 0x00, 0xF0];
        assert_eq!(
            classify_trampoline(&ldr_wide, Arch::Thumb),
            Some(Trampoline::ThumbLdrWidePc)
        );
        assert!(scan_trampolines(&ldr_wide, Arch::Thumb));

        let branch = [0x04, 0xE0];
        assert_eq!(
            classify_trampoline(&branch, Arch::Thumb),
            Some(Trampoline::ThumbBranch)
        );
        assert!(scan_trampolines(&branch, Arch::Thumb));

        let wide_branch = [0x00, 0xF0, 0x00, 0xB8];
        assert_eq!(
            classify_trampoline(&wide_branch, Arch::Thumb),
            Some(Trampoline::ThumbWideBranch)
        );
        assert!(scan_trampolines(&wide_branch, Arch::Thumb));
    }

    #[test]
    fn thumb_out_of_range_branch_in_longer_slice_is_flagged() {
        // 16 位 B 在后续仍有字节时也必须计算目标并判定越界。
        let bytes = [0x04, 0xE0, 0x00, 0xBF, 0x00, 0xBF, 0x00, 0xBF];
        assert_eq!(
            classify_trampoline(&bytes, Arch::Thumb),
            Some(Trampoline::ThumbBranch)
        );
        assert!(scan_trampolines(&bytes, Arch::Thumb));
    }

    #[test]
    fn thumb_internal_branch_is_not_flagged() {
        // b +0 目标为 addr + 4，落在切片内部。
        let bytes = [0x00, 0xE0, 0x00, 0xBF, 0x00, 0xBF];
        assert_eq!(
            classify_trampoline(&bytes, Arch::Thumb),
            Some(Trampoline::ThumbBranch)
        );
        assert!(!scan_trampolines(&bytes, Arch::Thumb));
    }

    #[test]
    fn other_arches_are_unsupported() {
        let bytes = [0x90, 0x90, 0x90];
        assert_eq!(classify_trampoline(&bytes, Arch::X86_64), None);
        assert!(!scan_trampolines(&bytes, Arch::X86));
        assert!(!scan_trampolines(&bytes, Arch::Unknown));
    }
}
