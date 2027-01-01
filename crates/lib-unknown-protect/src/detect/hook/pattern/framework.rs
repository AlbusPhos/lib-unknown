// SPDX-License-Identifier: MPL-2.0

//! Hook 框架签名匹配（保守的多级证据策略）。

use alloc::vec::Vec;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{Arch, Confidence, Framework, PatchInfo, PatchShape};
use super::classify_auto;
use super::util::nop_padding_prefix;

/// 框架签名匹配时附带的二级证据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameworkContext<'a> {
    /// 调用方已知的架构；`Arch::Unknown` 表示自动探测。
    pub arch: Arch,
    /// patch 窗口之后的填充/重定位字节样本。
    pub padding: &'a [u8],
    /// 分配区域头部字节（例如 Detours 的 `Rrtd`）。
    pub region_header: &'a [u8],
    /// 映射名称字节（例如 Android 命名页 `[bytehook-plt-trampolines]`）。
    pub page_name: &'a [u8],
    /// 主跳转目标处读取到的 relay/trampoline 字节样本。
    pub target_bytes: &'a [u8],
    /// 是否已确认 hot-patch 布局（入口上方 `E9` + 入口 `EB F9`）。
    pub hot_patch: bool,
    /// 跳转目标是否位于 MinHook 风格的 64 字节对齐槽/4KB 块内。
    pub minhook_slot: bool,
}

impl Default for FrameworkContext<'_> {
    #[poly]
    fn default() -> Self {
        Self {
            arch: Arch::Unknown,
            padding: &[],
            region_header: &[],
            page_name: &[],
            target_bytes: &[],
            hot_patch: false,
            minhook_slot: false,
        }
    }
}

/// 框架签名匹配结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameworkMatch {
    /// 可定名的框架；仅基础形态（如单一 `E9`）无法定名时为 `None`。
    pub framework: Option<Framework>,
    /// 本次匹配的置信度。
    pub confidence: Confidence,
    /// 识别到的入口 patch 形态。
    pub shape: PatchShape,
}

/// 结合入口字节与二级上下文匹配 hook 框架。
///
/// 单一 `E9`/`FF 25` 等共用基础形态不会定名到具体框架，只会给出
/// `Low`/`Medium` 置信度；高置信度依赖唯一模板、命名页、区域头、填充物
/// 或 relay 等二级特征。存在多个冲突二级特征时不强行定名，返回
/// `framework: None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn match_framework(bytes: &[u8], context: &FrameworkContext<'_>) -> Option<FrameworkMatch> {
    let info: PatchInfo = classify_auto(bytes, context.arch);
    let shape = info.shape;
    let is_x86 = matches!(context.arch, Arch::X86 | Arch::X86_64 | Arch::Unknown);

    let mut signals: Vec<(Framework, Confidence)> = Vec::new();
    let mut ambiguous = false;

    let push_signal =
        |list: &mut Vec<(Framework, Confidence)>, framework: Framework, confidence: Confidence| {
            if let Some(existing) = list.iter_mut().find(|(fw, _)| *fw == framework) {
                if confidence_rank(confidence) > confidence_rank(existing.1) {
                    existing.1 = confidence;
                }
            } else {
                list.push((framework, confidence));
            }
        };

    if is_x86 {
        if let Some(framework) = unique_template_framework(info) {
            push_signal(&mut signals, framework, Confidence::High);
        }
        // SafetyHookFf 与 MinHook relay 具有相同 FF 25 00 00 00 00 <abs64> 前缀，
        // 缺少 minhook_slot 上下文时视为歧义。
        if shape == PatchShape::SafetyHookFf {
            if context.minhook_slot {
                push_signal(&mut signals, Framework::MinHook, Confidence::High);
            } else {
                ambiguous = true;
            }
        }
    }

    if contains(context.page_name, b"bytehook-plt-trampolines")
        || contains(context.page_name, b"bytehook-stack")
    {
        push_signal(&mut signals, Framework::ByteHook, Confidence::High);
    }
    if contains(context.page_name, b"shadowhook-") {
        push_signal(&mut signals, Framework::ShadowHook, Confidence::High);
    }
    if is_x86
        && (contains(context.region_header, b"Rrtd") || contains(context.region_header, b"Dtr!"))
    {
        push_signal(&mut signals, Framework::Detours, Confidence::High);
    }

    if is_x86 {
        if is_minhook_relay(context.target_bytes) {
            if shape == PatchShape::SafetyHookFf {
                ambiguous = true;
            } else {
                push_signal(
                    &mut signals,
                    Framework::MinHook,
                    if context.minhook_slot {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                );
            }
        }

        // E9 rel32（含 4C 8B D1 前缀）的填充证据。
        let e9_pos = if shape == PatchShape::Rel32Jump && bytes.len() >= 5 {
            if bytes[0] == 0xE9 {
                Some(0usize)
            } else if bytes.len() >= 8 && bytes[0..3] == [0x4C, 0x8B, 0xD1] && bytes[3] == 0xE9 {
                Some(3usize)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(pos) = e9_pos {
            let trailing = bytes.get(pos + 5..).unwrap_or(&[]);
            let trailing_cc = cc_run_len(trailing);
            let context_cc = cc_run_len(context.padding);
            let cc_len = trailing_cc.max(context_cc);
            if cc_len >= 4 {
                push_signal(&mut signals, Framework::Detours, Confidence::High);
            } else if cc_len >= 1 {
                push_signal(&mut signals, Framework::Detours, Confidence::Medium);
            }
            let trailing_nops = nop_padding_prefix(trailing);
            let context_nops = nop_padding_prefix(context.padding);
            let has_multi_byte = (trailing_nops.0 >= 2 && trailing_nops.1)
                || (context_nops.0 >= 2 && context_nops.1);
            let max_nops = trailing_nops.0.max(context_nops.0);
            if has_multi_byte {
                let confidence = if max_nops >= 4 {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                push_signal(&mut signals, Framework::PolyHook, confidence);
            }
        }
    }

    let effective_shape = if context.hot_patch && shape == PatchShape::Rel32Jump {
        PatchShape::HotPatch
    } else {
        shape
    };

    if signals.len() > 1 {
        return Some(FrameworkMatch {
            framework: None,
            confidence: Confidence::Medium,
            shape: effective_shape,
        });
    }
    if let Some((framework, confidence)) = signals.first().copied() {
        return Some(FrameworkMatch {
            framework: Some(framework),
            confidence,
            shape: effective_shape,
        });
    }
    if ambiguous {
        return Some(FrameworkMatch {
            framework: None,
            confidence: Confidence::Medium,
            shape: effective_shape,
        });
    }
    if shape == PatchShape::None || shape == PatchShape::Unknown {
        return None;
    }
    Some(FrameworkMatch {
        framework: info.framework,
        confidence: info.confidence,
        shape: effective_shape,
    })
}

#[poly]
fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

#[poly]
fn cc_run_len(slice: &[u8]) -> usize {
    slice.iter().take_while(|&&byte| byte == 0xCC).count()
}

/// 唯一模板形态可立即确定框架（高置信度）。
#[poly]
fn unique_template_framework(info: PatchInfo) -> Option<Framework> {
    if info.confidence != Confidence::High {
        return None;
    }
    match (info.shape, info.framework) {
        (PatchShape::SubhookJmp64, Some(Framework::Subhook))
        | (PatchShape::PolyHookInplace, Some(Framework::PolyHook))
        | (PatchShape::PolyHookShort, Some(Framework::PolyHook))
        | (PatchShape::FridaGumFull, Some(Framework::FridaGum))
        | (PatchShape::RipIndirectJump, Some(Framework::Dobby)) => info.framework,
        _ => None,
    }
}

/// 判定目标处是否为 MinHook `FF 25 00 00 00 00 <abs64>` relay。
#[poly]
fn is_minhook_relay(target_bytes: &[u8]) -> bool {
    target_bytes.len() >= 14 && target_bytes[0..6] == [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]
}

/// 子串查找（无分配）。
#[poly]
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
