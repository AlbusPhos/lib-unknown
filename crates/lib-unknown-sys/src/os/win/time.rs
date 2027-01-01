// SPDX-License-Identifier: MPL-2.0

//! Windows 时钟、休眠与线程原语（crate 内部使用，全部经 [`crate::resolve`]）。

use super::handle;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(feature = "sys-thread")]
use super::abi::{GetCurrentThreadIdFn, SleepFn, SwitchToThreadFn};
#[cfg(feature = "sys-thread")]
use core::time::Duration;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(feature = "sys-time")]
use super::abi::{
    FileTime, GetSystemTimeAsFileTimeFn, GetSystemTimePreciseAsFileTimeFn,
    QueryPerformanceCounterFn, QueryPerformanceFrequencyFn,
};
#[cfg(feature = "sys-time")]
use core::sync::atomic::{AtomicU64, Ordering};

/// 未初始化标记（QPC 频率在进程生命周期内固定）。
#[cfg(feature = "sys-time")]
static QPC_FREQUENCY: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "sys-time")]
pub(crate) fn monotonic_nanos() -> u64 {
    let mut frequency = QPC_FREQUENCY.load(Ordering::Relaxed);
    if frequency == 0 {
        let Some(query_frequency) =
            handle::symbol::<QueryPerformanceFrequencyFn>(c"QueryPerformanceFrequency").ok()
        else {
            return 0;
        };
        let mut value: i64 = 0;
        // SAFETY: `value` 指向栈上有效可写的 `i64`。
        let ok = unsafe { query_frequency(&mut value) };
        if ok == 0 || value <= 0 {
            return 0;
        }
        frequency = value as u64;
        QPC_FREQUENCY.store(frequency, Ordering::Relaxed);
    }
    let Some(query_counter) =
        handle::symbol::<QueryPerformanceCounterFn>(c"QueryPerformanceCounter").ok()
    else {
        return 0;
    };
    let mut counter: i64 = 0;
    // SAFETY: `counter` 指向栈上有效可写的 `i64`。
    let ok = unsafe { query_counter(&mut counter) };
    if ok == 0 || counter < 0 {
        return 0;
    }
    (u128::from(counter as u64) * 1_000_000_000 / u128::from(frequency)).min(u128::from(u64::MAX))
        as u64
}

#[cfg(feature = "sys-time")]
pub(crate) fn realtime_filetime() -> Option<u64> {
    let mut time = FileTime { low: 0, high: 0 };
    if let Ok(get_time) =
        handle::symbol::<GetSystemTimePreciseAsFileTimeFn>(c"GetSystemTimePreciseAsFileTime")
    {
        // SAFETY: `time` 指向栈上有效可写的 `FILETIME`。
        unsafe {
            get_time(&mut time);
        }
    } else {
        // Windows 7 等旧系统没有 `GetSystemTimePreciseAsFileTime`；
        // `GetSystemTimeAsFileTime` 自 Windows 2000 起可用，精度较低但语义相同。
        let Ok(get_time) = handle::symbol::<GetSystemTimeAsFileTimeFn>(c"GetSystemTimeAsFileTime")
        else {
            return None;
        };
        // SAFETY: 同上。
        unsafe {
            get_time(&mut time);
        }
    }
    Some((u64::from(time.high) << 32) | u64::from(time.low))
}

#[cfg(feature = "sys-thread")]
pub(crate) fn sleep(duration: Duration) {
    // `Sleep` 以毫秒为单位：不足 1ms 的部分向上取整，避免
    // `Duration::from_nanos(1)` 被截断成 `Sleep(0)` 而立即返回。
    // `u32::MAX` 即 `INFINITE`，与 std 处理超长时长的方式一致。
    let millis = duration
        .as_millis()
        .saturating_add(u128::from(
            !duration.subsec_nanos().is_multiple_of(1_000_000),
        ))
        .min(u128::from(u32::MAX)) as u32;
    let Ok(sleep) = handle::symbol::<SleepFn>(c"Sleep") else {
        return;
    };
    // SAFETY: 只有按值传递的毫秒数，无指针参数。
    unsafe {
        sleep(millis);
    }
}

#[cfg(feature = "sys-thread")]
pub(crate) fn yield_now() {
    let Ok(switch_to_thread) = handle::symbol::<SwitchToThreadFn>(c"SwitchToThread") else {
        return;
    };
    // SAFETY: 无参数；返回值表示是否切换到其他线程。
    unsafe {
        let _ = switch_to_thread();
    }
}

#[cfg(feature = "sys-thread")]
pub(crate) fn thread_id() -> u64 {
    let Ok(get_current_thread_id) = handle::symbol::<GetCurrentThreadIdFn>(c"GetCurrentThreadId")
    else {
        return 0;
    };
    // SAFETY: 无参数。
    u64::from(unsafe { get_current_thread_id() })
}
