// SPDX-License-Identifier: MPL-2.0

//! Windows 时钟、休眠与线程原语（crate 内部使用，全部经 [`crate::resolve`]）。

use super::handle;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(feature = "thread")]
use super::abi::{GetCurrentThreadIdFn, SleepFn, SwitchToThreadFn};
#[cfg(feature = "thread")]
use core::time::Duration;

// 带 `#[cfg]` 的导入单独成组：rustfmt 重排相邻导入时会把属性错移到同组首项。
#[cfg(feature = "time")]
use super::abi::{
    FileTime, GetSystemTimePreciseAsFileTimeFn, QueryPerformanceCounterFn,
    QueryPerformanceFrequencyFn,
};
#[cfg(feature = "time")]
use core::sync::atomic::{AtomicU64, Ordering};

/// 未初始化标记（QPC 频率在进程生命周期内固定）。
#[cfg(feature = "time")]
static QPC_FREQUENCY: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "time")]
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

#[cfg(feature = "time")]
pub(crate) fn realtime_filetime() -> u64 {
    let Ok(get_time) =
        handle::symbol::<GetSystemTimePreciseAsFileTimeFn>(c"GetSystemTimePreciseAsFileTime")
    else {
        return 0;
    };
    let mut time = FileTime { low: 0, high: 0 };
    // SAFETY: `time` 指向栈上有效可写的 `FILETIME`。
    unsafe {
        get_time(&mut time);
    }
    (u64::from(time.high) << 32) | u64::from(time.low)
}

#[cfg(feature = "thread")]
pub(crate) fn sleep(duration: Duration) {
    let millis = duration.as_millis().min(u128::from(u32::MAX)) as u32;
    let Ok(sleep) = handle::symbol::<SleepFn>(c"Sleep") else {
        return;
    };
    // SAFETY: 只有按值传递的毫秒数，无指针参数。
    unsafe {
        sleep(millis);
    }
}

#[cfg(feature = "thread")]
pub(crate) fn yield_now() {
    let Ok(switch_to_thread) = handle::symbol::<SwitchToThreadFn>(c"SwitchToThread") else {
        return;
    };
    // SAFETY: 无参数；返回值表示是否切换到其他线程。
    unsafe {
        let _ = switch_to_thread();
    }
}

#[cfg(feature = "thread")]
pub(crate) fn thread_id() -> u64 {
    let Ok(get_current_thread_id) = handle::symbol::<GetCurrentThreadIdFn>(c"GetCurrentThreadId")
    else {
        return 0;
    };
    // SAFETY: 无参数。
    u64::from(unsafe { get_current_thread_id() })
}
