//! Hook 框架签名匹配（保守的多级证据策略）。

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

    if let Some(framework) = unique_template_framework(info) {
        return Some(FrameworkMatch {
            framework: Some(framework),
            confidence: Confidence::High,
            shape,
        });
    }

    if let Some(framework) = named_page_framework(context.page_name) {
        return Some(FrameworkMatch {
            framework: Some(framework),
            confidence: Confidence::High,
            shape,
        });
    }

    if is_detours_region_header(context.region_header) {
        return Some(FrameworkMatch {
            framework: Some(Framework::Detours),
            confidence: Confidence::High,
            shape,
        });
    }

    if shape == PatchShape::None || shape == PatchShape::Unknown {
        return None;
    }

    if bytes.first() == Some(&0xE9) && shape == PatchShape::Rel32Jump {
        let trailing = bytes.get(5..).unwrap_or(&[]);
        let cc_strength = cc_padding_strength(trailing, context.padding);
        let has_cc_padding = cc_strength > 0;
        let trailing_nops = nop_padding_prefix(trailing);
        let context_nops = nop_padding_prefix(context.padding);
        let has_nop_padding =
            (trailing_nops.0 >= 2 && trailing_nops.1) || (context_nops.0 >= 2 && context_nops.1);
        let has_relay = is_minhook_relay(context.target_bytes);
        let evidence =
            usize::from(has_relay) + usize::from(has_cc_padding) + usize::from(has_nop_padding);

        if evidence > 1 {
            return Some(FrameworkMatch {
                framework: None,
                confidence: Confidence::Medium,
                shape,
            });
        }
        if has_relay {
            let confidence = if context.minhook_slot {
                Confidence::High
            } else {
                Confidence::Medium
            };
            return Some(FrameworkMatch {
                framework: Some(Framework::MinHook),
                confidence,
                shape,
            });
        }
        if has_cc_padding {
            return Some(FrameworkMatch {
                framework: Some(Framework::Detours),
                confidence: if cc_strength >= 2 {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
                shape,
            });
        }
        if has_nop_padding {
            return Some(FrameworkMatch {
                framework: Some(Framework::PolyHook),
                confidence: Confidence::High,
                shape,
            });
        }
    }

    let effective_shape = if context.hot_patch && shape == PatchShape::Rel32Jump {
        PatchShape::HotPatch
    } else {
        shape
    };
    Some(FrameworkMatch {
        framework: info.framework,
        confidence: info.confidence,
        shape: effective_shape,
    })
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
        | (PatchShape::SafetyHookFf, Some(Framework::SafetyHook))
        | (PatchShape::RipIndirectJump, Some(Framework::Dobby)) => info.framework,
        _ => None,
    }
}

/// 解析 Android 命名页特征。
#[poly]
fn named_page_framework(page_name: &[u8]) -> Option<Framework> {
    if contains(page_name, b"bytehook-plt-trampolines") || contains(page_name, b"bytehook-stack") {
        Some(Framework::ByteHook)
    } else if contains(page_name, b"shadowhook-") {
        Some(Framework::ShadowHook)
    } else {
        None
    }
}

/// 判定 Detours 分配区域头（`Rrtd` 或遗留 `Dtr!`）。
#[poly]
fn is_detours_region_header(header: &[u8]) -> bool {
    contains(header, b"Rrtd") || contains(header, b"Dtr!")
}

/// 判定目标处是否为 MinHook `FF 25 00 00 00 00 <abs64>` relay。
#[poly]
fn is_minhook_relay(target_bytes: &[u8]) -> bool {
    target_bytes.len() >= 14 && target_bytes[0..6] == [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]
}

/// 统计 `0xCC` 填充强度：0 无、1 单个、2 至少两个。
#[poly]
fn cc_padding_strength(trailing: &[u8], padding: &[u8]) -> u8 {
    #[poly]
    fn strength(slice: &[u8]) -> u8 {
        if slice.starts_with(&[0xCC, 0xCC]) {
            2
        } else if slice.starts_with(&[0xCC]) {
            1
        } else {
            0
        }
    }
    strength(trailing).max(strength(padding))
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
