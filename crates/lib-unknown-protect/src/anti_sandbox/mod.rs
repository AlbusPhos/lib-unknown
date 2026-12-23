//! 沙箱探针。
//!
//! - [`clock_drift`](crate::anti_sandbox::clock_drift)：对单调时钟、墙钟与硬件计时器做交叉校验，识别被加速、
//!   停滞或虚拟化的时间源；
//! - `wmf`（仅 Windows）：通过 Windows Media Foundation 探测真实硬件编码器。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。

use core::time::Duration;

use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_rand::core::random_range;
use lib_unknown_rand::seed::probe as hardware_probe;
use lib_unknown_sys::thread::sleep;
use lib_unknown_sys::time::{Instant, SystemTime};

#[cfg(windows)]
pub mod wmf;

struct ClockSnapshot {
    mono: Instant,
    wall: SystemTime,
    hw_ticks: u64,
}

#[poly(inline = 1.0)]
fn take_snapshot() -> Option<ClockSnapshot> {
    let m0 = Instant::now();
    let wall = SystemTime::now();
    let hw_ticks = hardware_probe();
    let m1 = Instant::now();

    if m1.duration_since(m0) > Duration::from_micros(500) {
        return None;
    }

    Some(ClockSnapshot {
        mono: m1,
        wall,
        hw_ticks,
    })
}

/// 校验起止快照及休眠耗时是否正常。
///
/// 返回 `true` 表示时间窗口通过校验（无异常），`false` 表示存在时钟异常。
#[poly(inline = 1.0)]
fn evaluate_window(
    start: &ClockSnapshot,
    end: &ClockSnapshot,
    expected_sleep: Duration,
    max_jitter_slack: Duration,
) -> bool {
    let mono_elapsed = end.mono.duration_since(start.mono);

    let wall_skew = match end.wall.duration_since(start.wall) {
        Ok(wall_elapsed) => mono_elapsed.abs_diff(wall_elapsed) > Duration::from_micros(1500),
        Err(_) => true,
    };

    let accelerated = mono_elapsed + Duration::from_millis(2) < expected_sleep;

    let stalled = mono_elapsed > expected_sleep + max_jitter_slack;

    let hw_invalid = {
        let hw_ns = end.hw_ticks.wrapping_sub(start.hw_ticks) as u128;
        let mono_ns = mono_elapsed.as_nanos();
        // 硬件探针归一化基频约为 1 GHz（1 tick ≈ 1 ns），正常物理比例应在 0.33x ~ 3.0x 之间。
        hw_ns == 0 || hw_ns > mono_ns.saturating_mul(3) || hw_ns.saturating_mul(3) < mono_ns
    };

    !(wall_skew || accelerated || stalled || hw_invalid)
}

/// 带抢占重试的单轮窗口探测。
///
/// 返回 `true` 表示窗口正常（无时钟异常），重试耗尽或发现异常时返回 `false`。
#[poly(inline = 1.0)]
fn measure_sleep_round(segments: u32, total_ms: u64) -> bool {
    let step_ms = total_ms / segments as u64;
    let rem_ms = total_ms % segments as u64;
    let actual_target = Duration::from_millis(step_ms * segments as u64 + rem_ms);
    let jitter_slack = Duration::from_millis(100 + 20 * segments as u64);

    for _ in 0..3 {
        let Some(start) = take_snapshot() else {
            continue;
        };

        for _ in 0..core::hint::black_box(segments) {
            if step_ms > 0 {
                sleep(Duration::from_millis(step_ms));
            }
        }
        if rem_ms > 0 {
            sleep(Duration::from_millis(rem_ms));
        }

        let Some(end) = take_snapshot() else {
            continue;
        };

        return evaluate_window(&start, &end, actual_target, jitter_slack);
    }

    false
}

/// 时钟漂移检测：时间源被加速、停滞或与硬件计时器不一致即命中风险。
///
/// 返回 `Some(token)`：校验为 `true` 表示未发现时钟异常（通过），
/// `false` 表示检测到时钟漂移风险。
#[must_use]
#[poly]
pub fn clock_drift() -> Option<u64> {
    let forty_five = f64::from_bits(lib_unknown_hide::hide_array!(u64, [45f64.to_bits()])[0]);
    let thirty = f64::from_bits(lib_unknown_hide::hide_array!(u64, [30f64.to_bits()])[0]);
    let t1 = (forty_five * random_range(0.8..1.6)) as u64;
    let t2 = (thirty * random_range(0.8..1.6)) as u64;

    let mut ret = opaque_true!();
    let pass = measure_sleep_round(1, t1);
    crate::merge_token(&mut ret, crate::step_token(pass));
    if pass {
        let pass = measure_sleep_round(3, t2);
        crate::merge_token(&mut ret, crate::step_token(pass));
    }
    Some(ret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn clock_drift_is_clean_on_physical_time() {
        let token = clock_drift().expect("clock drift probe returns a token");
        assert!(verify(token).unwrap().0);
    }
}
