//! 沙箱探针。
//!
//! - [`clock_drift`](crate::anti_sandbox::clock_drift)：对单调时钟、墙钟与硬件计时器做交叉校验，识别被加速、
//!   停滞或虚拟化的时间源；
//! - `wmf`（仅 Windows）：通过 Windows Media Foundation 探测真实硬件编码器。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。
//!
//! # 平台支持
//!
//! 时钟漂移探针依赖 `lib-unknown-sys` 的 `time` / `thread` 模块，仅在
//! `lib-unknown-sys` 支持的 Linux / Android / macOS / Windows 目标上有真实实现；
//! 其它目标（如 `wasm32-unknown-unknown`、`x86_64-unknown-none` 等裸机目标）
//! 上 [`clock_drift`](crate::anti_sandbox::clock_drift) 仍可正常编译，但返回
//! `None`（无法判定）。

#[cfg(windows)]
pub mod wmf;

/// 时钟探针的真实实现。
///
/// 仅在 `lib-unknown-sys` 的 `time` / `thread` 模块可用的目标上编译；
/// 下方门控与 `lib-unknown-sys` 的目标门控保持一致。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
))]
mod imp {
    use core::time::Duration;

    use lib_unknown_opaque::opaque_true;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_rand::core::random_range;
    use lib_unknown_rand::seed::probe as hardware_probe;
    use lib_unknown_sys::thread::sleep;
    use lib_unknown_sys::time::{Instant, SystemTime};

    /// 一次时钟采样：单调时钟、墙钟与归一化后的硬件计时器读数。
    struct ClockSnapshot {
        mono: Instant,
        wall: SystemTime,
        hw_ticks: u64,
    }

    /// 采集一次时钟快照；快照耗时超过 500µs 或单调时钟倒退时返回 `None`。
    ///
    /// 使用 [`Instant::checked_duration_since`] 而非会 panic 的
    /// [`Instant::duration_since`]：对抗环境中单调时钟可能被拦截、回拨或
    /// 在系统调用失败时退化为 0，`m1 < m0` 必须作为「采样无效」处理。
    #[poly(inline = 1.0)]
    fn take_snapshot() -> Option<ClockSnapshot> {
        let m0 = Instant::now();
        let wall = SystemTime::now();
        let hw_ticks = hardware_probe();
        let m1 = Instant::now();

        // 单调时钟倒退说明时间源不可信，放弃本次采样。
        if m1.checked_duration_since(m0)? > Duration::from_micros(500) {
            return None;
        }

        Some(ClockSnapshot {
            mono: m1,
            wall,
            hw_ticks,
        })
    }

    /// 计算墙钟与单调时钟之间允许的偏差上限。
    ///
    /// 下限固定为 1.5ms，覆盖毫秒级墙钟粒度、快照期间的调度抖动与常见的
    /// 虚拟化时钟噪声；随后随窗口长度放宽 2%：NTP slew 的最大速率约
    /// ±500ppm（0.05%），粗粒度时钟与高负载抖动也随窗口线性增长，2% 仍保留
    /// 约 40 倍 slew 余量。被加速或冻结的沙箱时钟通常与单调时钟相差数倍，
    /// 会远超该阈值，检测意义不受影响。
    #[poly(inline = 1.0)]
    fn wall_slack(expected_sleep: Duration) -> Duration {
        Duration::from_micros(1500).max(expected_sleep / 50)
    }

    /// 校验起止快照及休眠耗时是否正常。
    ///
    /// 返回 `true` 表示时间窗口通过校验（无异常），`false` 表示存在时钟异常。
    /// 所有时间差都经 `checked_*` / `saturating_*` 处理：时间源在对抗环境中
    /// 可能回拨或跳变，探测结果绝不能以 panic 形式暴露。
    #[poly(inline = 1.0)]
    fn evaluate_window(
        start: &ClockSnapshot,
        end: &ClockSnapshot,
        expected_sleep: Duration,
        max_jitter_slack: Duration,
    ) -> bool {
        // 单调时钟倒退（被回拨或拦截后跳变）：直接视为风险。
        let Some(mono_elapsed) = end.mono.checked_duration_since(start.mono) else {
            return false;
        };

        // 墙钟倒退同样视为风险；否则要求它与单调时钟的偏差在自适应容差内。
        let wall_skew = match end.wall.checked_duration_since(start.wall) {
            Some(wall_elapsed) => mono_elapsed.abs_diff(wall_elapsed) > wall_slack(expected_sleep),
            None => true,
        };

        // 单调时钟明显短于目标休眠时长：时间被加速或休眠被跳过。
        let accelerated = mono_elapsed + Duration::from_millis(2) < expected_sleep;

        // 单调时钟远超目标休眠时长与抖动余量：时间被拖慢或线程被长期抢占。
        let stalled = mono_elapsed > expected_sleep + max_jitter_slack;

        // 硬件计时器交叉校验。
        //
        // `hardware_probe` 按架构归一化到约 1GHz，但归一化依赖的基频并不总是
        // 准确：x86 的频率自动探测硬编码回退到 2.5GHz，riscv64 的 mtime 常见为
        // MHz 级。因此：
        // - 任一端读数为 0 表示探针不可用或读数无效：无法判定，不构成风险；
        // - 有读数但窗口内没有前进：硬件时钟停滞，视为风险；
        // - 只保留 3x 上界：真实基频偏低时归一化比例可能远小于 1，无法与
        //   「硬件时钟变慢」区分，故不设下界；硬件时钟快于单调时钟 3 倍则难以
        //   用归一化误差解释。x86 上界约对应实际 TSC 频率 7.5GHz，更高时可能误报。
        let hw_invalid = {
            let hw_ns = end.hw_ticks.wrapping_sub(start.hw_ticks) as u128;
            let mono_ns = mono_elapsed.as_nanos();
            if start.hw_ticks == 0 || end.hw_ticks == 0 {
                false
            } else if hw_ns == 0 {
                true
            } else {
                hw_ns > mono_ns.saturating_mul(3)
            }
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
    ///
    /// # 阻塞
    ///
    /// 本函数通过同步休眠采样（两轮，每轮最多重试 3 次快照）：典型阻塞约
    /// 60–120ms，最坏情况约 360ms。不要在异步执行器线程、实时线程或 UI 线程
    /// 调用；需要时请放到专用阻塞线程。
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

        /// 物理时钟下探针应通过。
        ///
        /// 高负载 CI 上调度抖动可能让单次采样偶发超差，因此允许最多 3 次重试；
        /// 系统性回归（例如时钟判定恒为风险）仍会在所有重试中稳定失败。
        #[test]
        fn clock_drift_is_clean_on_physical_time() {
            let mut passed = false;
            for _ in 0..3 {
                let token = clock_drift().expect("clock drift probe returns a token");
                let (pass, _) = verify(token).expect("clock drift token verifies");
                if pass {
                    passed = true;
                    break;
                }
            }
            assert!(passed, "clock drift probe reported risk on physical time");
        }

        /// 单调时钟倒退时窗口判定为风险且不 panic。
        #[test]
        fn evaluate_window_treats_backward_mono_clock_as_risk() {
            let now = Instant::now();
            let start = ClockSnapshot {
                mono: now + Duration::from_millis(10),
                wall: SystemTime::now(),
                hw_ticks: 1,
            };
            let end = ClockSnapshot {
                mono: now,
                wall: SystemTime::now(),
                hw_ticks: 2,
            };
            assert!(!evaluate_window(
                &start,
                &end,
                Duration::from_millis(1),
                Duration::from_millis(1),
            ));
        }
    }
}

/// 时钟探针的降级实现：当前目标没有可用的时钟与休眠原语。
#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
)))]
mod imp {
    use lib_unknown_polymorphism::poly;

    /// 时钟漂移检测：当前目标无法判定，返回 `None`。
    ///
    /// `lib-unknown-sys` 的 `time` / `thread` 模块在当前目标不可用，无法采样
    /// 单调时钟、墙钟或休眠时长。支持的目标上会返回不透明谓词令牌。
    #[must_use]
    #[poly]
    pub fn clock_drift() -> Option<u64> {
        None
    }
}

pub use imp::clock_drift;
