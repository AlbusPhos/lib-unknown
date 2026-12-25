//! 固定工作量时延基线探针（实验性）。
//!
//! Stalker 等 DBI 跟踪器会显著放慢被跟踪线程，实测时延可达到约 8 倍；但系统
//! 负载漂移、CPU 频率调节、调度抢占、页错误或电源状态变化都可能让时延成倍
//! 波动，实测误报率可达 100%。因此本探针不内置固定判定阈值、不进入默认聚合：
//! 调用方必须先由 [`calibrate_timing`] 在干净且负载可控的场景记录基线，再用
//! [`timing_check_with`] 指定倍率或在相同场景分组内比较；[`timing_check`] 只是
//! 使用 4 倍作为起始默认值的便捷封装。
//!
//! 校准与检查均在同一进程内同步自旋执行固定工作量，通常耗时亚毫秒到数毫秒
//! （受 CPU 与被跟踪状态影响），不应在实时线程调用。未校准或时钟不可用时返回
//! `None`，调用方不得把 `None` 当作通过。

use lib_unknown_lock::Mutex;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::time::Instant;

/// 固定工作量自旋的循环次数。
const WORKLOAD_ITERATIONS: u32 = 200_000;
/// 工作量混合初值（奇数，避免乘零或平凡状态）。
const WORKLOAD_SEED: u64 = 0x9e37_79b9_7f4a_7c15;
/// 每轮混合乘数。
const WORKLOAD_MULTIPLIER: u64 = 0x2545_f491_4f6c_dd1d;
/// [`timing_check`] 的默认倍率；仅作起点，调用方应按场景调整。
const DEFAULT_MULTIPLIER: u32 = 4;

/// 最近一次校准记录的固定工作量耗时（纳秒）；`None` 表示尚未校准。
static TIMING_BASELINE: Mutex<Option<u64>> = Mutex::new(None);

/// 执行固定工作量自旋并返回耗时（纳秒）。
///
/// 单调时钟不可用、发生倒退或耗时不足 1ns 时返回 `None`。
#[poly]
fn measure_workload_nanos() -> Option<u64> {
    let start = Instant::now();
    let mut state = WORKLOAD_SEED;
    let mut index = 0u32;
    while index < WORKLOAD_ITERATIONS {
        state = state.wrapping_mul(WORKLOAD_MULTIPLIER).rotate_left(13) ^ u64::from(index);
        index += 1;
    }
    core::hint::black_box(state);
    let end = Instant::now();

    let elapsed = end.checked_duration_since(start)?;
    let nanos = u64::try_from(elapsed.as_nanos()).ok()?;
    if nanos == 0 { None } else { Some(nanos) }
}

/// 判断当前耗时是否在基线耗时的 `multiplier` 倍以内。
///
/// 返回 `Some(true)` 表示通过（`current <= baseline * multiplier`），
/// `Some(false)` 表示超过阈值；任一时间值为 0 或 `multiplier == 0` 时无法判定，
/// 返回 `None`。乘法使用饱和运算，不会因极大基线或倍率溢出。
#[poly]
fn timing_pass(current_nanos: u64, baseline_nanos: u64, multiplier: u32) -> Option<bool> {
    if current_nanos == 0 || baseline_nanos == 0 || multiplier == 0 {
        return None;
    }
    let limit = baseline_nanos.saturating_mul(u64::from(multiplier));
    Some(current_nanos <= limit)
}

/// 测量并记录当前固定工作量的时延基线（覆盖旧基线）。
///
/// 成功返回 `Some(token)`（校验为 `true`，仅表示基线已记录，不代表环境干净或
/// 检测通过）；时钟不可用、测量耗时异常为 0 或基线锁被占用时返回 `None`，旧基线
/// 保持不变。
///
/// 必须在已知干净、负载可控且未被 DBI 跟踪的场景下调用；若校准本身已被 Stalker
/// 放慢，后续检查会把放慢后的耗时当作基线，从而漏报。
#[must_use]
#[poly]
pub fn calibrate_timing() -> Option<u64> {
    let baseline = measure_workload_nanos()?;
    let mut guard = TIMING_BASELINE.try_lock()?;
    *guard = Some(baseline);
    drop(guard);
    Some(crate::step_token(true))
}

/// 以调用方指定的倍率检查当前耗时是否超过校准基线。
///
/// `multiplier` 是允许的最大倍数（例如 `4` 表示当前耗时不得超过基线的 4 倍）；
/// 传 `0` 返回 `None`。未校准时返回 `None`；当前或基线时间值不可用时返回
/// `None`。通过返回 `Some(token)` 校验为 `true`，超出阈值返回 `Some(token)`
/// 校验为 `false`。
///
/// 该判定只是时序弱信号：Stalker 跟踪通常造成约 8 倍时延，但正常负载漂移也
/// 可能造成数倍变化甚至 100% 误报，必须结合场景分组基线与其它独立证据使用，
/// 不得单独定罪。
#[must_use]
#[poly]
pub fn timing_check_with(multiplier: u32) -> Option<u64> {
    let baseline = {
        let guard = TIMING_BASELINE.try_lock()?;
        (*guard)?
    };
    let current = measure_workload_nanos()?;
    let pass = timing_pass(current, baseline, multiplier)?;

    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(pass));
    Some(ret)
}

/// 使用默认 4 倍倍率检查当前耗时是否超过校准基线。
///
/// 等价于 `timing_check_with(4)`；4 倍仅是可配置的起始默认值，并非可靠判据，
/// 生产使用请优先调用 [`timing_check_with`] 并按场景校准阈值。未校准时返回
/// `None`；其余令牌语义与 [`timing_check_with`] 相同。
///
/// 固定工作量自旋会短暂占用调用线程，不应在实时线程调用。
#[must_use]
#[poly]
pub fn timing_check() -> Option<u64> {
    timing_check_with(DEFAULT_MULTIPLIER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_timing_against_multiplier() {
        assert_eq!(timing_pass(1_000, 1_000, 4), Some(true));
        assert_eq!(timing_pass(4_000, 1_000, 4), Some(true));
        assert_eq!(timing_pass(4_001, 1_000, 4), Some(false));
        assert_eq!(timing_pass(1, 1_000, 4), Some(true));

        assert_eq!(timing_pass(1_000, 1_000, 1), Some(true));
        assert_eq!(timing_pass(1_001, 1_000, 1), Some(false));
    }

    #[test]
    fn timing_ratio_rejects_invalid_inputs() {
        assert_eq!(timing_pass(0, 1_000, 4), None);
        assert_eq!(timing_pass(1_000, 0, 4), None);
        assert_eq!(timing_pass(1_000, 1_000, 0), None);
        assert_eq!(timing_pass(0, 0, 0), None);
    }

    #[test]
    fn timing_ratio_saturates_on_large_values() {
        assert_eq!(timing_pass(u64::MAX, u64::MAX, u32::MAX), Some(true));
        assert_eq!(timing_pass(u64::MAX, 1, 1), Some(false));
    }

    #[test]
    fn measures_positive_workload_duration() {
        let elapsed = measure_workload_nanos();
        assert!(matches!(elapsed, Some(nanos) if nanos > 0));
    }
}
