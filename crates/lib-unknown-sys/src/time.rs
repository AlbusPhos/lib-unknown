// SPDX-License-Identifier: MPL-2.0

//! 稳定、std 风格的时钟类型（零分配）。
//!
//! - [`Instant`]：单调时钟，适合测量耗时；
//! - [`SystemTime`]：墙钟时间，可转换为自 [`UNIX_EPOCH`] 起的 [`Duration`]；
//! - [`Duration`]：直接重导出 [`core::time::Duration`]。
//!
//! # Feature flags
//!
//! 需要启用 `"time"` 特性（`"fs"` 的时间戳接口会自动启用它）。
//!
//! # Examples
//!
//! ```rust,no_run
//! use lib_unknown_sys::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
//!
//! let start = Instant::now();
//! // ... 工作 ...
//! let _elapsed = start.elapsed();
//!
//! let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
//! let _ = since_epoch + Duration::from_secs(1);
//! ```

use core::fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};
pub use core::time::Duration;

/// 单调时钟时间点。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: u64,
}

impl Instant {
    /// 返回当前单调时钟时间点。
    ///
    /// 底层时钟不可用时返回 0（单调性仍然保持，但起点无意义）。
    #[must_use]
    pub fn now() -> Self {
        #[cfg(unix)]
        {
            Self {
                nanos: crate::os::unix::time::monotonic_nanos(),
            }
        }
        #[cfg(windows)]
        {
            Self {
                nanos: crate::os::win::time::monotonic_nanos(),
            }
        }
    }

    /// 返回从 `earlier` 到当前时间点的时长（`earlier` 晚于当前时 panic）。
    ///
    /// # Panics
    ///
    /// `earlier` 晚于 `self` 时 panic；需要非 panic 版本请使用
    /// [`Instant::checked_duration_since`] 或 [`Instant::saturating_duration_since`]。
    #[must_use]
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        self.checked_duration_since(earlier)
            .expect("supplied instant is later than self")
    }

    /// 返回从 `earlier` 到当前时间点的时长；`earlier` 晚于当前时返回 `None`。
    #[must_use]
    pub fn checked_duration_since(&self, earlier: Instant) -> Option<Duration> {
        self.nanos
            .checked_sub(earlier.nanos)
            .map(Duration::from_nanos)
    }

    /// 返回从 `earlier` 到当前时间点的时长；`earlier` 晚于当前时返回零。
    #[must_use]
    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.checked_duration_since(earlier).unwrap_or_default()
    }

    /// 返回自创建该 `Instant` 以来经过的时长。
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }

    /// 以纳秒为单位返回内部时间戳（调试/序列化用）。
    #[must_use]
    pub fn as_nanos(&self) -> u64 {
        self.nanos
    }
}

impl fmt::Debug for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Instant")
            .field("nanos", &self.nanos)
            .finish()
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, other: Duration) -> Instant {
        let nanos = self
            .nanos
            .checked_add(other.as_nanos().min(u128::from(u64::MAX)) as u64)
            .expect("overflow when adding duration to instant");
        Instant { nanos }
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, other: Duration) {
        *self = *self + other;
    }
}

impl Sub<Duration> for Instant {
    type Output = Instant;

    fn sub(self, other: Duration) -> Instant {
        let nanos = self
            .nanos
            .checked_sub(other.as_nanos().min(u128::from(u64::MAX)) as u64)
            .expect("overflow when subtracting duration from instant");
        Instant { nanos }
    }
}

impl SubAssign<Duration> for Instant {
    fn sub_assign(&mut self, other: Duration) {
        *self = *self - other;
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;

    fn sub(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

/// 自 Unix 纪元（1970-01-01 00:00:00 UTC）起的墙钟时间点。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime {
    secs: i64,
    nanos: u32,
}

/// Unix 纪元。
pub const UNIX_EPOCH: SystemTime = SystemTime { secs: 0, nanos: 0 };

impl SystemTime {
    /// 返回当前墙钟时间。
    #[must_use]
    pub fn now() -> Self {
        #[cfg(unix)]
        {
            let (secs, nanos) = crate::os::unix::time::realtime_parts();
            Self::from_parts(secs, nanos)
        }
        #[cfg(windows)]
        {
            Self::from_filetime(crate::os::win::time::realtime_filetime())
        }
    }

    /// 由 Unix 秒与纳秒构造并规范化。
    #[cfg(unix)]
    pub(crate) fn from_parts(secs: i64, nanos: u32) -> Self {
        Self::from_unix_nanos(i128::from(secs) * 1_000_000_000 + i128::from(nanos))
    }

    /// 由自 Unix 纪元起的纳秒数构造。
    pub(crate) fn from_unix_nanos(total: i128) -> Self {
        let secs = total.div_euclid(1_000_000_000);
        let nanos = total.rem_euclid(1_000_000_000) as u32;
        let secs = secs.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        Self { secs, nanos }
    }

    /// 返回自 Unix 纪元起的纳秒数（可为负）。
    pub(crate) fn to_unix_nanos(self) -> i128 {
        i128::from(self.secs) * 1_000_000_000 + i128::from(self.nanos)
    }

    /// 由 Windows `FILETIME`（自 1601-01-01 起的 100ns 数）构造。
    #[cfg(windows)]
    pub(crate) fn from_filetime(ticks: u64) -> Self {
        const EPOCH_DIFF_NANOS: i128 = 11_644_473_600i128 * 1_000_000_000;
        Self::from_unix_nanos(i128::from(ticks) * 100 - EPOCH_DIFF_NANOS)
    }

    /// 返回从 `earlier` 到 `self` 的时长。
    ///
    /// # Errors
    ///
    /// `earlier` 晚于 `self` 时返回 [`SystemTimeError`]。
    pub fn duration_since(&self, earlier: SystemTime) -> Result<Duration, SystemTimeError> {
        self.checked_duration_since(earlier).ok_or(SystemTimeError {
            duration: earlier.saturating_duration_since(*self),
        })
    }

    /// 返回从 `earlier` 到 `self` 的时长；`earlier` 晚于 `self` 时返回 `None`。
    #[must_use]
    pub fn checked_duration_since(&self, earlier: SystemTime) -> Option<Duration> {
        let diff = self.to_unix_nanos() - earlier.to_unix_nanos();
        (diff >= 0).then(|| nanos_to_duration(diff))
    }

    /// 返回从 `earlier` 到 `self` 的时长；`earlier` 晚于 `self` 时返回零。
    #[must_use]
    pub fn saturating_duration_since(&self, earlier: SystemTime) -> Duration {
        self.checked_duration_since(earlier).unwrap_or_default()
    }

    /// 返回自该时间点以来经过的时长。
    ///
    /// # Errors
    ///
    /// 当前墙钟早于 `self` 时返回 [`SystemTimeError`]。
    pub fn elapsed(&self) -> Result<Duration, SystemTimeError> {
        SystemTime::now().duration_since(*self)
    }
}

impl fmt::Debug for SystemTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemTime")
            .field("secs", &self.secs)
            .field("nanos", &self.nanos)
            .finish()
    }
}

/// 把非负纳秒数转换为 [`Duration`]。
fn nanos_to_duration(nanos: i128) -> Duration {
    let secs = (nanos / 1_000_000_000).min(i128::from(u64::MAX)) as u64;
    let subsec = (nanos % 1_000_000_000) as u32;
    Duration::new(secs, subsec)
}

impl Add<Duration> for SystemTime {
    type Output = SystemTime;

    fn add(self, other: Duration) -> SystemTime {
        SystemTime::from_unix_nanos(self.to_unix_nanos() + other.as_nanos() as i128)
    }
}

impl AddAssign<Duration> for SystemTime {
    fn add_assign(&mut self, other: Duration) {
        *self = *self + other;
    }
}

impl Sub<Duration> for SystemTime {
    type Output = SystemTime;

    fn sub(self, other: Duration) -> SystemTime {
        SystemTime::from_unix_nanos(self.to_unix_nanos() - other.as_nanos() as i128)
    }
}

impl SubAssign<Duration> for SystemTime {
    fn sub_assign(&mut self, other: Duration) {
        *self = *self - other;
    }
}

impl Sub<SystemTime> for SystemTime {
    type Output = Result<Duration, SystemTimeError>;

    fn sub(self, earlier: SystemTime) -> Result<Duration, SystemTimeError> {
        self.duration_since(earlier)
    }
}

/// [`SystemTime::duration_since`] 在时间顺序颠倒时返回的错误。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SystemTimeError {
    duration: Duration,
}

impl SystemTimeError {
    /// 返回两个时间点之间的正差值的绝对值。
    #[must_use]
    pub fn duration(&self) -> Duration {
        self.duration
    }
}

impl fmt::Debug for SystemTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemTimeError")
            .field("duration", &self.duration)
            .finish()
    }
}

impl fmt::Display for SystemTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "second time was before first time by {}ns",
            self.duration.as_nanos()
        )
    }
}

impl core::error::Error for SystemTimeError {}
