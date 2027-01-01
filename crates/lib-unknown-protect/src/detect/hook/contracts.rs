// SPDX-License-Identifier: MPL-2.0

//! 跨模块共享类型、读取接口与单探针扫描结果收尾规则。

#![allow(dead_code, missing_docs)]

use alloc::string::String;
use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

/// 单个探针的扫描状态，用于统一 `risk` / `None` / `pass` 收尾语义。
///
/// 默认 [`finish`](Self::finish) 语义：
///
/// - 确认风险或扫描预算截断：`Some(false)` 风险令牌；
/// - 辅助数据缺失/不匹配/无法判定（且无 risk/截断）：`None`；
/// - 完成至少一次检查且无上述情况：`Some(true)` 通过令牌。
///
/// 需要将“预算截断”视为无法完整判定而非直接风险的探针（如
/// `detect::hook::windows::export_prologue`）应使用
/// [`finish_truncation_undecidable`](Self::finish_truncation_undecidable)。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScanState {
    risk: bool,
    truncated: bool,
    undecidable: bool,
    examined: usize,
}

impl ScanState {
    /// 新建空扫描状态。
    #[poly]
    pub(crate) const fn new() -> Self {
        Self {
            risk: false,
            truncated: false,
            undecidable: false,
            examined: 0,
        }
    }

    /// 记录确认命中风险（`false` 令牌语义）。
    #[poly]
    pub(crate) fn record_risk(&mut self) {
        self.risk = true;
    }

    /// 记录扫描预算/上限导致的截断（按风险编码）。
    #[poly]
    pub(crate) fn record_truncated(&mut self) {
        self.truncated = true;
    }

    /// 记录不可判定原因（辅助模块缺失、版本不匹配、解析失败等）。
    #[poly]
    pub(crate) fn record_undecidable(&mut self) {
        self.undecidable = true;
    }

    /// 记录一次完成的对象检查。
    #[poly]
    pub(crate) fn record_examined(&mut self) {
        self.examined = self.examined.saturating_add(1);
    }

    /// 合并另一个状态（仅用于同一探针内部多个分支的汇总）。
    #[poly]
    pub(crate) fn merge(&mut self, other: Self) {
        self.risk |= other.risk;
        self.truncated |= other.truncated;
        self.undecidable |= other.undecidable;
        self.examined = self.examined.saturating_add(other.examined);
    }

    /// 按统一规则收尾为带分数的探针返回值。
    ///
    /// - 确认风险：`Some(false)`，分数 `risk_score`；
    /// - 仅扫描截断：`Some(false)`，分数 `truncated_score`（低分兜底）；
    /// - 不可判定或未完成任何检查：`None`；
    /// - 完成至少一次检查且无上述情况：`Some(true)`，分数 `risk_score`。
    #[poly]
    pub(crate) fn finish(self, risk_score: u8, truncated_score: u8) -> Option<u64> {
        if self.risk {
            Some(crate::step_token(false, risk_score))
        } else if self.truncated {
            Some(crate::step_token(false, truncated_score))
        } else if self.undecidable || self.examined == 0 {
            None
        } else {
            Some(crate::step_token(true, risk_score))
        }
    }

    /// 将预算截断视为无法完整判定（`None`）的带分数收尾规则。
    ///
    /// - 确认风险：`Some(false)` 风险令牌（即使同时发生截断），分数 `risk_score`；
    /// - 预算截断、辅助数据不可判定或未完成任何检查：`None`；
    /// - 完成至少一次检查且无上述情况：`Some(true)` 通过令牌，分数 `risk_score`。
    #[poly]
    pub(crate) fn finish_truncation_undecidable(self, risk_score: u8) -> Option<u64> {
        if self.risk {
            Some(crate::step_token(false, risk_score))
        } else if self.truncated || self.undecidable || self.examined == 0 {
            None
        } else {
            Some(crate::step_token(true, risk_score))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X86_64,
    Aarch64,
    Arm,
    Thumb,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framework {
    MinHook,
    Detours,
    PolyHook,
    SafetyHook,
    Dobby,
    Subhook,
    FridaGum,
    ByteHook,
    ShadowHook,
    XHook,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchShape {
    None,
    Rel32Jump,
    Rel8Jump,
    RipIndirectJump,
    RipIndirectCall,
    AbsRegJump,
    PushRet,
    Int3,
    HotPatch,
    SubhookJmp64,
    PolyHookInplace,
    PolyHookShort,
    FridaGumFull,
    SafetyHookFf,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchInfo {
    pub shape: PatchShape,
    pub patch_len: u8,
    pub target: Option<usize>,
    pub confidence: Confidence,
    pub framework: Option<Framework>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JumpNode {
    pub addr: usize,
    pub patch: PatchInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpChain {
    pub nodes: Vec<JumpNode>,
    pub target: Option<usize>,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionKind {
    ModuleImage,
    OtherFileImage,
    PrivateRwx,
    PrivateRx,
    Anonymous,
    Memfd,
    Deleted,
    NonExecutable,
    Unmapped,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: usize,
    pub end: usize,
    pub perms: Perms,
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    pub path: Option<String>,
}

pub(crate) trait ByteReader {
    fn read(&self, addr: usize, out: &mut [u8]) -> Option<usize>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn scan_state_finish_semantics() {
        use crate::scores::TRUNCATED_SCORE;
        const RISK: u8 = 200;

        assert!(ScanState::new().finish(RISK, TRUNCATED_SCORE).is_none());

        let mut pass = ScanState::new();
        pass.record_examined();
        let token = pass.finish(RISK, TRUNCATED_SCORE).expect("pass token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(is_pass);
        assert_eq!(score, RISK);

        let mut undecided = ScanState::new();
        undecided.record_examined();
        undecided.record_undecidable();
        assert!(undecided.finish(RISK, TRUNCATED_SCORE).is_none());

        let mut trunc = ScanState::new();
        trunc.record_examined();
        trunc.record_truncated();
        let token = trunc.finish(RISK, TRUNCATED_SCORE).expect("risk token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(!is_pass);
        assert_eq!(score, TRUNCATED_SCORE);

        let mut risk = ScanState::new();
        risk.record_risk();
        risk.record_undecidable();
        let token = risk.finish(RISK, TRUNCATED_SCORE).expect("risk token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(!is_pass);
        assert_eq!(score, RISK);

        let mut risk_trunc = ScanState::new();
        risk_trunc.record_examined();
        risk_trunc.record_truncated();
        risk_trunc.record_risk();
        let token = risk_trunc
            .finish(RISK, TRUNCATED_SCORE)
            .expect("risk token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(!is_pass);
        assert_eq!(score, RISK);

        // 截断视为不可判定的收尾规则：仅截断 -> None；risk 仍优先 -> risk token。
        let mut pass = ScanState::new();
        pass.record_examined();
        let token = pass
            .finish_truncation_undecidable(RISK)
            .expect("pass token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(is_pass);
        assert_eq!(score, RISK);

        let mut trunc = ScanState::new();
        trunc.record_examined();
        trunc.record_truncated();
        assert!(trunc.finish_truncation_undecidable(RISK).is_none());

        let mut risk_trunc = ScanState::new();
        risk_trunc.record_examined();
        risk_trunc.record_truncated();
        risk_trunc.record_risk();
        let token = risk_trunc
            .finish_truncation_undecidable(RISK)
            .expect("risk token");
        let (is_pass, (_, score)) = verify(token).unwrap();
        assert!(!is_pass);
        assert_eq!(score, RISK);

        let mut undecided = ScanState::new();
        undecided.record_examined();
        undecided.record_undecidable();
        assert!(undecided.finish_truncation_undecidable(RISK).is_none());

        assert!(
            ScanState::new()
                .finish_truncation_undecidable(RISK)
                .is_none()
        );
    }
}
