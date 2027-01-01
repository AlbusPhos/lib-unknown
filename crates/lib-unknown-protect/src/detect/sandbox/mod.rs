// SPDX-License-Identifier: MPL-2.0

//! 沙箱探针。
//!
//! 提供两个沙箱探针：
//! - [`clock_drift()`](crate::detect::sandbox::clock_drift)：对单调时钟、墙钟与硬件
//!   计时器做交叉校验，识别被加速、停滞或虚拟化的时间源；
//! - [`env_identity_mismatch()`](crate::detect::sandbox::env_identity_mismatch)：
//!   比较环境变量用户名/主机名与系统 API 当前值的一致性。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。
//! 时钟漂移探针两轮窗口各自最多尝试 3 次；仅当某一轮全部尝试均无法判定时
//! 返回 `None`（不会把采样失败误报为风险或通过）。模块提供 [`detect()`] 分层
//! 聚合入口（`clock_drift` 位于最末 L4 层）。
//!
//! # 平台支持
//!
//! 时钟漂移探针依赖 `lib-unknown-sys` 的 `time` / `thread` 模块，
//! `env_identity_mismatch` 依赖 `env` / `fs` / 条件性 `resolve`；两个探针均仅在受支持
//! 的 Linux / Android / macOS / Windows 架构上编译并导出，其它目标不提供该探针。

// 显式引用可选依赖，避免在不受支持的目标上启用 protect-detect-sandbox 时被判定为
// 未使用依赖。
use lib_unknown_rand as _;
use lib_unknown_sys as _;

/// 环境变量用户名/主机名与系统 API 不一致检测。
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
mod env_identity;

/// 检查环境变量用户名/主机名是否与系统 API 不一致。
///
/// 在支持的 Linux / Android / macOS / Windows 目标上编译：比较环境变量用户名
/// （Windows `USERNAME`/`USER`；Unix `USER`/`LOGNAME`）与主机名（Windows
/// `COMPUTERNAME`/`HOSTNAME`；Unix `HOSTNAME`）和当前系统 API 返回值（Windows
/// `GetUserNameW`/`GetComputerNameW`；Unix `getuid`+`/etc/passwd`/`getpwuid` 与
/// `gethostname`，Linux/Android 回退 `/proc/sys/kernel/hostname`），按 ASCII
/// 大小写不敏感比较（主机名归一化为短主机名）。任一值不一致返回风险令牌；
/// 至少完成一次比较且无风险无错误返回通过令牌；无环境变量可比较、系统值不可用
/// 或读取错误且无风险命中时返回 `None`。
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
#[lib_unknown_polymorphism::poly]
pub fn env_identity_mismatch() -> Option<u64> {
    env_identity::env_identity_mismatch()
}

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

    use lib_unknown_polymorphism::poly;
    use lib_unknown_rand::core::random_range;
    use lib_unknown_rand::seed::probe as hardware_probe;
    use lib_unknown_sys::thread::sleep;
    use lib_unknown_sys::time::{Instant, SystemTime, UNIX_EPOCH};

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
    /// 下限固定为 20ms，覆盖旧 Windows `GetSystemTimeAsFileTime` 约 15.6ms 的
    /// 墙钟粒度、毫秒级墙钟粒度、快照期间的调度抖动与常见的虚拟化时钟噪声；
    /// 随后随窗口长度放宽 2%：NTP slew 的最大速率约 ±500ppm（0.05%），粗粒度
    /// 时钟与高负载抖动也随窗口线性增长，2% 仍保留约 40 倍 slew 余量。被加速
    /// 或冻结的沙箱时钟通常与单调时钟相差数倍，会远超该阈值，检测意义不受影响。
    #[poly(inline = 1.0)]
    fn wall_slack(expected_sleep: Duration) -> Duration {
        Duration::from_millis(20).saturating_add(expected_sleep / 50)
    }

    /// 校验起止快照及休眠耗时是否正常。
    ///
    /// 返回 `Some(true)` 表示窗口通过，`Some(false)` 表示存在时钟异常；
    /// `None` 表示样本无效/时钟不可用（全部时钟为 0 或仅单端硬件计数为 0），
    /// 由调用方重试或按无法判定处理。
    #[poly(inline = 1.0)]
    fn evaluate_window(
        start: &ClockSnapshot,
        end: &ClockSnapshot,
        expected_sleep: Duration,
        max_jitter_slack: Duration,
    ) -> Option<bool> {
        let wall_zero = |wall: SystemTime| {
            wall.duration_since(UNIX_EPOCH)
                .is_ok_and(|since| since.is_zero())
        };
        let clocks_all_zero = start.mono.as_nanos() == 0
            && end.mono.as_nanos() == 0
            && start.hw_ticks == 0
            && end.hw_ticks == 0
            && wall_zero(start.wall)
            && wall_zero(end.wall);
        if clocks_all_zero {
            return None;
        }
        if (start.hw_ticks == 0) != (end.hw_ticks == 0) {
            // 仅单端硬件计时器为 0：读数无效，不静默关闭交叉校验。
            return None;
        }

        // 单调时钟倒退（被回拨或拦截后跳变）：直接视为风险。
        let mono_elapsed = match end.mono.checked_duration_since(start.mono) {
            Some(elapsed) => elapsed,
            None => return Some(false),
        };

        // 墙钟倒退同样视为风险；否则要求它与单调时钟的偏差在自适应容差内。
        let wall_skew = match end.wall.checked_duration_since(start.wall) {
            Some(wall_elapsed) => mono_elapsed.abs_diff(wall_elapsed) > wall_slack(expected_sleep),
            None => true,
        };

        // 单调时钟明显短于目标休眠时长：时间被加速或休眠被跳过。
        let accelerated = mono_elapsed.saturating_add(Duration::from_millis(2)) < expected_sleep;

        // 单调时钟远超目标休眠时长与抖动余量：时间被拖慢或线程被长期抢占。
        let stalled = mono_elapsed > expected_sleep.saturating_add(max_jitter_slack);

        // 硬件计时器交叉校验：两端均为 0 表示平台不提供硬件时钟，跳过；
        // 非零但无前进为停滞风险；只保留 3x 上界（无下界）。
        let hw_invalid = if start.hw_ticks == 0 && end.hw_ticks == 0 {
            false
        } else {
            let hw_ns = end.hw_ticks.wrapping_sub(start.hw_ticks) as u128;
            let mono_ns = mono_elapsed.as_nanos();
            hw_ns == 0 || hw_ns > mono_ns.saturating_mul(3)
        };

        Some(!(wall_skew || accelerated || stalled || hw_invalid))
    }

    /// 带抢占重试的单轮窗口探测。
    ///
    /// 每个窗口最多尝试 3 次：任一次判定通过即返回 `Some(true)`；没有通过但
    /// 至少一次发现时钟异常时返回 `Some(false)`；全部尝试均无法判定（快照
    /// 采样失败或时钟全零/单端硬件计数为 0）时返回 `None`，不把采样失败当作
    /// 风险或通过。
    #[poly(inline = 1.0)]
    fn measure_sleep_round(segments: u32, total_ms: u64) -> Option<bool> {
        let step_ms = total_ms / segments as u64;
        let rem_ms = total_ms % segments as u64;
        let actual_target = Duration::from_millis(step_ms * segments as u64 + rem_ms);
        let jitter_slack = Duration::from_millis(100 + 20 * segments as u64);

        let mut saw_risk = false;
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

            match evaluate_window(&start, &end, actual_target, jitter_slack) {
                Some(true) => return Some(true),
                Some(false) => saw_risk = true,
                None => {}
            }
        }

        if saw_risk { Some(false) } else { None }
    }

    /// 时钟漂移检测：时间源被加速、停滞或与硬件计时器不一致即命中风险。
    ///
    /// 返回 `Some(token)`：校验为 `true` 表示未发现时钟异常（通过），
    /// `false` 表示检测到时钟漂移风险。每轮最多尝试 3 次，任一次通过即通过、
    /// 无通过但有风险则为风险；某轮全部尝试均无法判定时返回 `None`，不会在
    /// 缺少有效窗口时生成令牌：
    ///
    /// - 第一轮为风险立即返回风险令牌，第一轮无法判定返回 `None`；
    /// - 仅第一轮通过后执行第二轮：风险、通过或无法判定按同上规则返回。
    ///
    /// # 已知边界
    ///
    /// 墙钟与单调时钟的允许偏差为 `20ms + expected/50`（窗口长度的 2%），
    /// 用于覆盖旧 Windows 15.6ms 墙钟粒度、调度抖动与 NTP slew。硬件计时器
    /// 读数来自 [`lib_unknown_rand::seed::probe`] 的固定标称频率归一化，未做
    /// 运行时频率校准；若沙箱/虚拟化同时按相同比例缩放单调时钟、墙钟与硬件
    /// 计数（或同步加速休眠与所有时钟），三者保持一致且单调耗时仍匹配请求
    /// 休眠时长时无法识别，存在均匀加速盲区。时钟倒退、停滞、显著快于或慢于
    /// 请求休眠、墙钟与单调时钟偏差超限、硬件计数不前进或超过 3 倍单调时钟
    /// 时仍会命中风险。
    ///
    /// # 阻塞
    ///
    /// 本函数通过同步休眠采样（两轮，每轮最多尝试 3 次）：典型阻塞约
    /// 60–120ms，最坏情况约 360ms（另加少量调度/快照开销）。不要在异步执行器
    /// 线程、实时线程或 UI 线程调用；需要时请放到专用阻塞线程。
    #[must_use]
    #[poly]
    pub fn clock_drift() -> Option<u64> {
        let forty_five = f64::from_bits(lib_unknown_hide::hide_array!(u64, [45f64.to_bits()])[0]);
        let thirty = f64::from_bits(lib_unknown_hide::hide_array!(u64, [30f64.to_bits()])[0]);
        let t1 = (forty_five * random_range(0.8..1.6)) as u64;
        let t2 = (thirty * random_range(0.8..1.6)) as u64;

        let first = measure_sleep_round(1, t1)?;
        if !first {
            return Some(crate::step_token(false, crate::scores::SANDBOX_CLOCK_DRIFT));
        }
        let second = measure_sleep_round(3, t2)?;
        Some(crate::step_token(
            second,
            crate::scores::SANDBOX_CLOCK_DRIFT,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use lib_unknown_opaque::verify;

        /// 在给定窗口偏移和硬件计时器读数下调用 `evaluate_window`。
        fn eval(
            mono_ms: u64,
            wall_ms: u64,
            hw: (u64, u64),
            expected_ms: u64,
            jitter_ms: u64,
        ) -> Option<bool> {
            let base_mono = Instant::now();
            let base_wall = SystemTime::now();
            let start = ClockSnapshot {
                mono: base_mono,
                wall: base_wall,
                hw_ticks: hw.0,
            };
            let end = ClockSnapshot {
                mono: base_mono + Duration::from_millis(mono_ms),
                wall: base_wall + Duration::from_millis(wall_ms),
                hw_ticks: hw.1,
            };
            evaluate_window(
                &start,
                &end,
                Duration::from_millis(expected_ms),
                Duration::from_millis(jitter_ms),
            )
        }

        /// 物理时钟下探针应通过。
        ///
        /// 高负载 CI 上调度抖动可能让单次采样偶发超差或采样失败，因此允许最多
        /// 3 次重试；系统性回归（例如时钟判定恒为风险）仍会在所有重试中稳定失败。
        #[test]
        // [SMOKE] 仅验证当前主机可判定且未误报，不代表检出能力；真实判定由 examples/report.rs 人工对比。
        fn smoke_host_clock_drift_clean_on_physical_time() {
            let mut passed = false;
            for _ in 0..3 {
                let Some(token) = clock_drift() else {
                    continue;
                };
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
            assert_eq!(
                evaluate_window(
                    &start,
                    &end,
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                ),
                Some(false)
            );
        }

        /// 墙钟倒退或与单调时钟偏差超过容差时判定为风险。
        #[test]
        fn evaluate_window_treats_wall_backward_and_skew_as_risk() {
            let base_mono = Instant::now();
            let base_wall = SystemTime::now();
            let start = ClockSnapshot {
                mono: base_mono,
                wall: base_wall + Duration::from_millis(10),
                hw_ticks: 0,
            };
            let end = ClockSnapshot {
                mono: base_mono + Duration::from_millis(100),
                wall: base_wall,
                hw_ticks: 0,
            };
            assert_eq!(
                evaluate_window(
                    &start,
                    &end,
                    Duration::from_millis(100),
                    Duration::from_millis(10),
                ),
                Some(false)
            );

            // 100ms 窗口的墙钟容差为 20ms + 2% = 22ms：121ms 通过，140ms 命中风险。
            assert_eq!(eval(100, 121, (0, 0), 100, 10), Some(true));
            assert_eq!(eval(100, 123, (0, 0), 100, 10), Some(false));
            assert_eq!(eval(100, 140, (0, 0), 100, 10), Some(false));
        }

        /// 单调时钟明显短于目标休眠时长判定为加速风险；正常窗口通过。
        #[test]
        fn evaluate_window_detects_accelerated_clock() {
            assert_eq!(eval(10, 10, (0, 0), 100, 10), Some(false));
            assert_eq!(eval(97, 97, (0, 0), 100, 10), Some(false));
            assert_eq!(eval(100, 100, (0, 0), 100, 10), Some(true));
        }

        /// 单调时钟超过目标时长与抖动余量判定为停滞风险。
        #[test]
        fn evaluate_window_detects_stalled_clock() {
            assert_eq!(eval(120, 120, (0, 0), 100, 10), Some(false));
            assert_eq!(eval(110, 110, (0, 0), 100, 10), Some(true));
        }

        /// 仅单端硬件计时器为 0 属无效样本；两端均为 0 跳过交叉校验；
        /// 非零但不前进视为停滞风险。
        #[test]
        fn evaluate_window_handles_zero_and_stalled_hardware_clock() {
            // 仅单端为 0 属无效样本，不静默关闭硬件校验。
            assert_eq!(eval(100, 100, (0, 1), 100, 10), None);
            assert_eq!(eval(100, 100, (1, 0), 100, 10), None);
            // 两端均为 0 跳过硬件校验。
            assert_eq!(eval(100, 100, (0, 0), 100, 10), Some(true));
            assert_eq!(eval(100, 100, (5, 5), 100, 10), Some(false));
        }

        /// 硬件计时器回绕或快于单调时钟 3 倍以上时判定为风险，正常比例通过。
        #[test]
        fn evaluate_window_detects_hardware_clock_wrap_and_excess_rate() {
            let mono_ns = Duration::from_millis(100).as_nanos() as u64;
            assert_eq!(eval(100, 100, (1000, 10), 100, 10), Some(false));
            assert_eq!(eval(100, 100, (1, 1 + 4 * mono_ns), 100, 10), Some(false));
            assert_eq!(eval(100, 100, (1, 1 + mono_ns), 100, 10), Some(true));
            assert_eq!(eval(100, 100, (1, 1 + mono_ns / 10), 100, 10), Some(true));
        }

        #[test]
        fn evaluate_window_returns_none_when_all_clocks_are_zero() {
            let now = Instant::now();
            let zero = now
                .checked_sub(Duration::from_nanos(now.as_nanos()))
                .expect("subtract monotonic uptime");
            let start = ClockSnapshot {
                mono: zero,
                wall: UNIX_EPOCH,
                hw_ticks: 0,
            };
            let end = ClockSnapshot {
                mono: zero,
                wall: UNIX_EPOCH,
                hw_ticks: 0,
            };
            assert_eq!(
                evaluate_window(
                    &start,
                    &end,
                    Duration::from_millis(100),
                    Duration::from_millis(10),
                ),
                None
            );
        }

        #[test]
        fn wall_slack_is_20ms_plus_two_percent() {
            assert_eq!(
                wall_slack(Duration::from_millis(0)),
                Duration::from_millis(20)
            );
            assert_eq!(
                wall_slack(Duration::from_millis(100)),
                Duration::from_millis(22)
            );
            assert_eq!(
                wall_slack(Duration::from_millis(1000)),
                Duration::from_millis(40)
            );
        }
    }
}

/// 导出时钟漂移探针（仅受支持目标）。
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
pub use imp::clock_drift;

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
const SANDBOX_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "sandbox.env_identity_mismatch",
        env_identity_mismatch,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L4,
        "sandbox.clock_drift",
        clock_drift,
    ),
];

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
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[SANDBOX_PROBES];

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
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[];

/// 按分层顺序运行当前平台的沙箱探针。
///
/// 层内顺序运行期随机化；累计风险分达到 230 时立即返回风险令牌。
#[lib_unknown_polymorphism::poly]
pub fn detect() -> Option<u64> {
    crate::detect::scheduler::run_source(PROBE_TABLES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_probe_tables_are_valid() {
        crate::detect::scheduler::assert_probe_tables_valid(PROBE_TABLES);
    }
}
