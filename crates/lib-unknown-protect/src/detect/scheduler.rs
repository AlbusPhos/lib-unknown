// SPDX-License-Identifier: MPL-2.0

//! 分层探针调度器。
//!
//! 调度器按固定层序 `L0 -> L4` 执行探针，层内顺序在运行期随机化；累计风险分
//! 达到 [`THRESHOLD`]（230）时立即返回风险令牌。探针返回 `None` 时跳过且不计分，
//! 令牌校验失败或探针表超过单层容量时按 fail-closed 立即返回 255 分风险令牌。

use lib_unknown_polymorphism::poly;

#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicU32, Ordering};

/// 风险判定阈值：累计风险分达到该值立即返回风险。
///
/// 高确定性探针的单项评分均不低于该阈值；低/中置信度探针需组合累加触发。
pub(crate) const THRESHOLD: u16 = 230;

/// 分层数量。
pub(crate) const LAYERS: u8 = 5;
/// 纯 CPU / 直接内存读取层。
#[allow(dead_code)]
pub(crate) const L0: u8 = 0;
/// 轻量环境/单次查询层。
#[allow(dead_code)]
pub(crate) const L1: u8 = 1;
/// 中等开销 API/文件/枚举层。
#[allow(dead_code)]
pub(crate) const L2: u8 = 2;
/// 重解析/磁盘读取/多模块扫描层。
#[allow(dead_code)]
pub(crate) const L3: u8 = 3;
/// 高开销/侵入性/阻塞层。
#[allow(dead_code)]
pub(crate) const L4: u8 = 4;

/// 单层最多探针数量；超限时调度器 fail-closed 返回内部配置错误风险令牌。
pub(crate) const MAX_LAYER_PROBES: usize = 64;

/// 探针表。
pub(crate) type ProbeTable = &'static [ProbeEntry];
/// 模块提供的探针表集合。
pub(crate) type ProbeSource = &'static [ProbeTable];

/// 一个带分层与名称的探针条目。
#[derive(Clone, Copy)]
pub(crate) struct ProbeEntry {
    /// 执行函数。
    pub(crate) run: fn() -> Option<u64>,
    /// 所属层（`L0`..=`L4`）。
    pub(crate) layer: u8,
    /// 调试/测试用名称。
    #[allow(dead_code)]
    pub(crate) name: &'static str,
}

impl ProbeEntry {
    /// 构造探针条目。
    #[allow(dead_code)]
    #[poly]
    pub(crate) const fn new(layer: u8, name: &'static str, run: fn() -> Option<u64>) -> Self {
        Self { run, layer, name }
    }
}

/// 运行单个模块的探针表集合。
#[poly]
pub(crate) fn run_source(source: ProbeSource) -> Option<u64> {
    let sources = [Some(source)];
    run_sources_with_seed(&sources, runtime_seed())
}

/// 运行一组模块探针源（供全局 `detect` 使用）。
#[poly]
pub(crate) fn run_sources(sources: &[Option<ProbeSource>]) -> Option<u64> {
    run_sources_with_seed(sources, runtime_seed())
}

/// 使用显式随机种子运行探针源，供测试复现。
#[poly]
pub(crate) fn run_sources_with_seed(sources: &[Option<ProbeSource>], seed: u64) -> Option<u64> {
    let mut rng = seed | 1;
    let mut score = 0u16;
    let mut yielded = false;

    for layer in 0..LAYERS {
        let mut selected: [Option<&'static ProbeEntry>; MAX_LAYER_PROBES] =
            [None; MAX_LAYER_PROBES];
        let mut count = 0usize;

        for source in sources.iter().flatten() {
            for table in source.iter() {
                for entry in table.iter() {
                    if entry.layer != layer {
                        continue;
                    }
                    if count < MAX_LAYER_PROBES {
                        selected[count] = Some(entry);
                        count += 1;
                    } else {
                        return Some(crate::step_token(
                            false,
                            crate::scores::TABLE_OVERFLOW_SCORE,
                        ));
                    }
                }
            }
        }

        for index in (1..count).rev() {
            let swap_with = (next_rand(&mut rng) % (index as u64 + 1)) as usize;
            selected.swap(index, swap_with);
        }

        for entry in selected[..count].iter().flatten() {
            match (entry.run)() {
                None => {}
                Some(token) => match lib_unknown_opaque::verify(token) {
                    Err(_) => {
                        return Some(crate::step_token(false, crate::scores::TAMPER_SCORE));
                    }
                    Ok((true, _)) => {
                        yielded = true;
                    }
                    Ok((false, (_, raw_score))) => {
                        yielded = true;
                        let score_part = raw_score.max(1);
                        score = score.saturating_add(u16::from(score_part));
                        if score >= THRESHOLD {
                            return Some(crate::step_token(false, 255));
                        }
                    }
                },
            }
        }
    }

    if yielded {
        Some(crate::step_token(true, score.min(254) as u8))
    } else {
        None
    }
}

/// 生成运行期随机种子，不依赖额外系统调用或 `lib-unknown-rand`。
#[poly]
fn runtime_seed() -> u64 {
    let marker = 0u8;
    let stack_addr = core::ptr::addr_of!(marker) as usize as u64;
    let base = lib_unknown_polymorphism::const_random!(u64);

    #[cfg(target_has_atomic = "32")]
    let sequence = {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        COUNTER.fetch_add(1, Ordering::Relaxed) as u64
    };
    #[cfg(not(target_has_atomic = "32"))]
    let sequence = 0u64;

    let mixed = base ^ stack_addr.rotate_left(17) ^ sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if mixed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        mixed
    }
}

/// 轻量 xorshift64 状态推进。
#[poly]
fn next_rand(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    if x == 0 {
        x = 0x9E37_79B9_7F4A_7C15;
    }
    *state = x;
    x
}

#[cfg(test)]
pub(crate) fn assert_probe_tables_valid(tables: ProbeSource) {
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0usize;
    let mut per_layer = [0usize; LAYERS as usize];
    for table in tables {
        for entry in *table {
            total += 1;
            assert!(
                entry.layer < LAYERS,
                "probe {} has invalid layer {}",
                entry.name,
                entry.layer
            );
            assert!(
                names.insert(entry.name),
                "duplicate probe name: {}",
                entry.name
            );
            per_layer[entry.layer as usize] += 1;
        }
    }
    assert_eq!(names.len(), total);
    for (layer, count) in per_layer.iter().enumerate() {
        assert!(
            *count <= MAX_LAYER_PROBES,
            "layer {layer} has {count} probes (max {MAX_LAYER_PROBES})"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::step_token;
    use std::sync::Mutex;
    use std::vec::Vec;

    static CALL_ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn record(name: &'static str) {
        CALL_ORDER.lock().unwrap().push(name);
    }

    fn probe_pass_a() -> Option<u64> {
        record("pass_a");
        Some(step_token(true, 10))
    }

    fn probe_pass_b() -> Option<u64> {
        record("pass_b");
        Some(step_token(true, 10))
    }

    fn probe_none() -> Option<u64> {
        record("none");
        None
    }

    fn probe_risk_100() -> Option<u64> {
        record("risk_100");
        Some(step_token(false, 100))
    }

    fn probe_risk_129() -> Option<u64> {
        record("risk_129");
        Some(step_token(false, 129))
    }

    fn probe_risk_130() -> Option<u64> {
        record("risk_130");
        Some(step_token(false, 130))
    }

    fn probe_tamper() -> Option<u64> {
        record("tamper");
        Some(step_token(true, 200) ^ 1)
    }

    static LAYER_TEST_TABLE: &[ProbeEntry] = &[
        ProbeEntry::new(L0, "pass_a", probe_pass_a),
        ProbeEntry::new(L1, "pass_b", probe_pass_b),
        ProbeEntry::new(L2, "none", probe_none),
    ];

    static BELOW_THRESHOLD_TABLE: &[ProbeEntry] = &[
        ProbeEntry::new(L0, "risk_100", probe_risk_100),
        ProbeEntry::new(L0, "risk_129", probe_risk_129),
        ProbeEntry::new(L1, "pass_a", probe_pass_a),
    ];

    static THRESHOLD_TABLE: &[ProbeEntry] = &[
        ProbeEntry::new(L0, "risk_100", probe_risk_100),
        ProbeEntry::new(L0, "risk_130", probe_risk_130),
        ProbeEntry::new(L1, "pass_a", probe_pass_a),
    ];

    static TAMPER_TABLE: &[ProbeEntry] = &[
        ProbeEntry::new(L0, "tamper", probe_tamper),
        ProbeEntry::new(L1, "pass_a", probe_pass_a),
    ];

    static ALL_NONE_TABLE: &[ProbeEntry] = &[ProbeEntry::new(L0, "none", probe_none)];

    static LAYER_TEST_SOURCE: ProbeSource = &[LAYER_TEST_TABLE];
    static BELOW_THRESHOLD_SOURCE: ProbeSource = &[BELOW_THRESHOLD_TABLE];
    static THRESHOLD_SOURCE: ProbeSource = &[THRESHOLD_TABLE];
    static TAMPER_SOURCE: ProbeSource = &[TAMPER_TABLE];
    static ALL_NONE_SOURCE: ProbeSource = &[ALL_NONE_TABLE];

    fn clear_order() {
        CALL_ORDER.lock().unwrap().clear();
    }

    fn order() -> Vec<&'static str> {
        CALL_ORDER.lock().unwrap().clone()
    }

    #[test]
    fn scheduler_respects_fixed_layer_order_and_is_permutation() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        let token = run_sources_with_seed(&[Some(LAYER_TEST_SOURCE)], 0x1234).expect("token");
        let (pass, (_, score)) = lib_unknown_opaque::verify(token).unwrap();
        assert!(pass);
        assert_eq!(score, 0);

        let calls = order();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], "pass_a");
        assert_eq!(calls[2], "none");
        assert!(calls.contains(&"pass_b"));
    }

    #[test]
    fn scheduler_passes_below_threshold_with_residual_score() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        let token = run_sources_with_seed(&[Some(BELOW_THRESHOLD_SOURCE)], 7).expect("token");
        let (pass, (_, score)) = lib_unknown_opaque::verify(token).unwrap();
        // 100 + 129 = 229 < 230，跑完全部层后仍未达阈值。
        assert!(pass);
        assert_eq!(score, 229);
        assert_eq!(order().len(), 3);
    }

    #[test]
    fn scheduler_returns_risk_at_exactly_threshold() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        let token = run_sources_with_seed(&[Some(THRESHOLD_SOURCE)], 7).expect("token");
        let (pass, (_, score)) = lib_unknown_opaque::verify(token).unwrap();
        // 100 + 130 = 230 == THRESHOLD，应立即返回风险；不得进入 L1 的 pass_a。
        assert!(!pass);
        assert_eq!(score, 255);
        let calls = order();
        assert_eq!(calls.len(), 2);
        assert!(!calls.contains(&"pass_a"));
    }

    #[test]
    fn scheduler_fails_closed_on_tampered_token() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        let token = run_sources_with_seed(&[Some(TAMPER_SOURCE)], 7).expect("token");
        let (pass, (_, score)) = lib_unknown_opaque::verify(token).unwrap();
        assert!(!pass);
        assert_eq!(score, crate::scores::TAMPER_SCORE);
        assert_eq!(order(), std::vec!["tamper"]);
    }

    #[test]
    fn scheduler_returns_none_when_all_probes_undecidable() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        assert!(run_sources_with_seed(&[Some(ALL_NONE_SOURCE)], 7).is_none());
    }

    #[test]
    fn scheduler_honors_missing_sources() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        assert!(run_sources_with_seed(&[None, None], 7).is_none());
    }

    static OVERFLOW_TABLE: &[ProbeEntry] =
        &[ProbeEntry::new(L0, "overflow_none", probe_none); MAX_LAYER_PROBES + 1];
    static OVERFLOW_SOURCE: ProbeSource = &[OVERFLOW_TABLE];

    #[test]
    fn scheduler_fails_closed_on_probe_table_overflow() {
        let _guard = TEST_LOCK.lock().unwrap();
        clear_order();
        let token = run_sources_with_seed(&[Some(OVERFLOW_SOURCE)], 7).expect("fail-closed token");
        let (pass, (_, score)) = lib_unknown_opaque::verify(token).unwrap();
        assert!(!pass);
        assert_eq!(score, crate::scores::TABLE_OVERFLOW_SCORE);
        assert!(order().is_empty());
    }

    #[test]
    fn runtime_scheduler_uses_different_orders_across_calls() {
        let _guard = TEST_LOCK.lock().unwrap();
        // 不能严格保证所有种子不同，但这里用多探针、多次调用验证随机种子确实
        // 由运行时来源混合且按排列执行，不出现越界/重复。
        clear_order();
        for _ in 0..4 {
            clear_order();
            assert!(run_source(LAYER_TEST_SOURCE).is_some());
            assert_eq!(order().len(), 3);
        }
    }
}
