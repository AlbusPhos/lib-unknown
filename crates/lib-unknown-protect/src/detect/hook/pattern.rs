//! 平台无关的 patch 形态分类、跳转链解析、框架签名与 trampoline 验证。
//!
//! 本模块为纯逻辑实现，不执行系统调用；所有输入均来自调用方提供的字节
//! 窗口或 `ByteReader` 抽象。

#![allow(dead_code)]

mod arm;
mod chain;
mod framework;
mod trampoline;
mod util;
mod x86;

#[cfg(test)]
mod tests;

use lib_unknown_polymorphism::poly;

pub use super::contracts::{
    Arch, Confidence, Framework, JumpChain, JumpNode, PatchInfo, PatchShape,
};
#[allow(unused_imports)]
pub(crate) use chain::resolve_jump_chain;
pub use framework::{FrameworkContext, FrameworkMatch, match_framework};
#[allow(unused_imports)]
pub(crate) use trampoline::validate_trampoline;

/// 分类过程中保留的内部中间结果（含间接跳转指针槽地址）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Decoded {
    pub(super) info: PatchInfo,
    pub(super) indirect_slot: Option<usize>,
}

impl Decoded {
    /// 由 `PatchInfo` 构造无间接槽的结果。
    #[poly]
    pub(super) fn from_info(info: PatchInfo) -> Self {
        Self {
            info,
            indirect_slot: None,
        }
    }
}

/// 对函数入口字节做 patch 形态分类。
///
/// 字节窗口被视为起始于地址 0：`E9 rel32`、`EB rel8` 等相对跳转的 `target`
/// 为相对窗口起始的地址；若相对偏移为负则为 `None`。需要真实基址时使用
/// [`classify_patch_at`]。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn classify_patch(bytes: &[u8], arch: Arch) -> PatchInfo {
    classify_patch_at(bytes, arch, 0)
}

/// 对位于 `addr` 的函数入口字节做 patch 形态分类，目标地址按基址绝对化。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn classify_patch_at(bytes: &[u8], arch: Arch, addr: usize) -> PatchInfo {
    decode_at(bytes, arch, addr).info
}

/// 对覆盖 `entry - 16 .. entry + 16` 的窗口做入口分类，识别 hot-patch。
///
/// `entry_offset` 为入口在 `window` 中的偏移，`target` 相对 `window` 起始
/// 位置计算。对于 x86/x86_64，当入口为 `EB F9` 且入口上方 5 字节存在
/// `E9 rel32` 时返回 `HotPatch`；否则退化为对入口窗口的分类。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn classify_patch_window(window: &[u8], entry_offset: usize, arch: Arch) -> PatchInfo {
    classify_patch_window_at(window, entry_offset, arch, 0)
}

/// 对覆盖 `entry - 16 .. entry + 16` 的窗口做入口分类，并按 `base_addr`
/// 将目标地址绝对化。
///
/// `entry_offset` 为入口在 `window` 中的偏移，`base_addr` 为 `window[0]`
/// 的运行时地址。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn classify_patch_window_at(
    window: &[u8],
    entry_offset: usize,
    arch: Arch,
    base_addr: usize,
) -> PatchInfo {
    if entry_offset >= window.len() {
        return unknown_for(window);
    }
    if matches!(arch, Arch::X86 | Arch::X86_64)
        && entry_offset >= 5
        && window.get(entry_offset) == Some(&0xEB)
        && window.get(entry_offset + 1) == Some(&0xF9)
        && window.get(entry_offset - 5) == Some(&0xE9)
    {
        let e9_addr = base_addr.saturating_add(entry_offset - 5);
        let inner = x86::classify_x86_at(&window[entry_offset - 5..], arch, e9_addr).info;
        if inner.shape == PatchShape::HotPatch {
            return inner;
        }
        return PatchInfo {
            shape: PatchShape::HotPatch,
            patch_len: 7,
            target: inner.target,
            confidence: Confidence::Medium,
            framework: None,
        };
    }
    classify_patch_at(
        &window[entry_offset..],
        arch,
        base_addr.saturating_add(entry_offset),
    )
}

/// 解码 ARM64 入口跳转指令序列。
///
/// 识别 `LDR X16/X17, #8 + BR/RET Xn`、`ADRP X16/X17 + ADD Xn + BR Xn`、
/// `B imm26` 以及 `BRK`。需要 16 字节以上才能从 `LDR+BR` 尾部读取绝对目标。
/// 字节窗口按地址 0 处理。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn decode_arm64(bytes: &[u8]) -> Option<PatchInfo> {
    arm::decode_arm64_at(bytes, 0)
}

/// 按指定架构解码入口字节，保留内部间接槽信息。
#[poly]
pub(super) fn decode_at(bytes: &[u8], arch: Arch, addr: usize) -> Decoded {
    match arch {
        Arch::X86 | Arch::X86_64 => x86::classify_x86_at(bytes, arch, addr),
        Arch::Aarch64 => Decoded::from_info(
            arm::decode_arm64_at(bytes, addr).unwrap_or_else(|| unknown_for(bytes)),
        ),
        Arch::Arm => Decoded::from_info(
            arm::decode_arm_at(bytes, addr).unwrap_or_else(|| unknown_for(bytes)),
        ),
        Arch::Thumb => Decoded::from_info(
            arm::decode_thumb_at(bytes, addr).unwrap_or_else(|| unknown_for(bytes)),
        ),
        Arch::Unknown => Decoded::from_info(unknown_for(bytes)),
    }
}

/// 上下文匹配使用的自动架构分类：未知架构时依次尝试 x86_64、ARM64、ARM、Thumb。
#[poly]
pub(super) fn classify_auto(bytes: &[u8], arch: Arch) -> PatchInfo {
    if arch != Arch::Unknown {
        return classify_patch_at(bytes, arch, 0);
    }
    let x86_info = x86::classify_x86_at(bytes, Arch::X86_64, 0).info;
    if x86_info.shape != PatchShape::Unknown && x86_info.shape != PatchShape::None {
        return x86_info;
    }
    if let Some(info) = arm::decode_arm64_at(bytes, 0) {
        return info;
    }
    if let Some(info) = arm::decode_arm_at(bytes, 0) {
        return info;
    }
    if let Some(info) = arm::decode_thumb_at(bytes, 0) {
        return info;
    }
    x86_info
}

/// 生成未识别窗口的默认结果。
#[poly]
fn unknown_for(bytes: &[u8]) -> PatchInfo {
    PatchInfo {
        shape: if bytes.is_empty() {
            PatchShape::None
        } else {
            PatchShape::Unknown
        },
        patch_len: 0,
        target: None,
        confidence: Confidence::Low,
        framework: None,
    }
}
