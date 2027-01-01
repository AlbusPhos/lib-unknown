// SPDX-License-Identifier: MPL-2.0

//! 时钟、休眠与线程原语（crate 内部使用）。
//!
//! Linux / Android 走裸系统调用；macOS 通过 [`crate::resolve`] 零导入解析
//! libSystem 的 `mach_absolute_time` / `mach_timebase_info` / `gettimeofday` /
//! `nanosleep` / `sched_yield`。

#[cfg(feature = "sys-time")]
pub(crate) fn monotonic_nanos() -> u64 {
    imp::monotonic_nanos()
}

#[cfg(feature = "sys-time")]
pub(crate) fn realtime_parts() -> (i64, u32) {
    imp::realtime_parts()
}

#[cfg(feature = "sys-thread")]
pub(crate) fn sleep(duration: core::time::Duration) {
    imp::sleep(duration);
}

#[cfg(feature = "sys-thread")]
pub(crate) fn yield_now() {
    imp::yield_now();
}

#[cfg(feature = "sys-thread")]
pub(crate) fn thread_id() -> u64 {
    imp::thread_id()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use crate::syscall::constants;
    #[cfg(feature = "sys-thread")]
    use crate::syscall::syscall0;
    use crate::syscall::syscall2;
    #[cfg(feature = "sys-time")]
    use core::mem::MaybeUninit;
    #[cfg(feature = "sys-thread")]
    use core::time::Duration;

    /// `struct timespec`（64 位目标使用 64 位 `time_t`）。
    #[cfg(target_pointer_width = "64")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }

    /// `struct timespec`（i686 的 `time_t` 为 32 位）。
    #[cfg(target_pointer_width = "32")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        sec: i32,
        nsec: i32,
    }

    #[cfg(feature = "sys-thread")]
    impl Timespec {
        #[cfg(target_pointer_width = "64")]
        fn from_duration(duration: Duration) -> (Self, Duration) {
            let sec = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
            let nsec = i64::from(duration.subsec_nanos());
            let total = Duration::new(sec as u64, nsec as u32);
            (Self { sec, nsec }, duration.saturating_sub(total))
        }

        #[cfg(target_pointer_width = "32")]
        fn from_duration(duration: Duration) -> (Self, Duration) {
            let sec = duration.as_secs().min(i32::MAX as u64) as i32;
            let nsec = duration.subsec_nanos() as i32;
            let total = Duration::new(sec as u64, nsec as u32);
            (Self { sec, nsec }, duration.saturating_sub(total))
        }

        fn to_duration(self) -> Duration {
            Duration::new(self.sec.max(0) as u64, self.nsec.max(0) as u32)
        }
    }

    #[cfg(feature = "sys-time")]
    pub(super) fn monotonic_nanos() -> u64 {
        let mut ts = MaybeUninit::<Timespec>::uninit();
        // SAFETY: `CLOCK_GETTIME` 为合法调用号；`CLOCK_MONOTONIC` 为合法时钟 id；
        // `ts` 指向栈上足够容纳 `struct timespec` 的可写内存，调用期间有效。
        let ret = unsafe {
            syscall2(
                constants::CLOCK_GETTIME,
                crate::syscall::flags::CLOCK_MONOTONIC,
                ts.as_mut_ptr() as usize,
            )
        };
        if ret < 0 {
            return 0;
        }
        // SAFETY: 调用成功时内核已完整写入 `struct timespec`。
        let ts = unsafe { ts.assume_init() };
        (ts.sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.nsec.max(0) as u64)
    }

    #[cfg(feature = "sys-time")]
    pub(super) fn realtime_parts() -> (i64, u32) {
        let mut ts = MaybeUninit::<Timespec>::uninit();
        // SAFETY: 同上；`CLOCK_REALTIME` 为合法时钟 id。
        let ret = unsafe {
            syscall2(
                constants::CLOCK_GETTIME,
                crate::syscall::flags::CLOCK_REALTIME,
                ts.as_mut_ptr() as usize,
            )
        };
        if ret < 0 {
            return (0, 0);
        }
        // SAFETY: 调用成功时内核已完整写入 `struct timespec`。
        let ts = unsafe { ts.assume_init() };
        #[cfg(target_pointer_width = "64")]
        let sec = ts.sec;
        #[cfg(target_pointer_width = "32")]
        let sec = i64::from(ts.sec);
        (sec, ts.nsec.max(0) as u32)
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn sleep(duration: Duration) {
        let mut remaining = duration;
        while !remaining.is_zero() {
            let (mut req, overflow) = Timespec::from_duration(remaining);
            let mut rem = req;
            // SAFETY: `NANOSLEEP` 为合法调用号；`req` 与 `rem` 均指向栈上有效
            // 可写的 `struct timespec`，调用期间内存有效。第二个参数不能为
            // NULL：只有非空时内核才会在 `EINTR` 时写回剩余时间。
            let ret = unsafe {
                syscall2(
                    constants::NANOSLEEP,
                    &mut req as *mut Timespec as usize,
                    &mut rem as *mut Timespec as usize,
                )
            };
            if ret == -(crate::os::linux::errno::EINTR as isize) {
                // EINTR：内核把剩余时间写回 `rem`（`req` 保持不变），继续等待。
                remaining = rem.to_duration().saturating_add(overflow);
                continue;
            }
            if ret < 0 {
                return;
            }
            remaining = overflow;
        }
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn yield_now() {
        // SAFETY: `SCHED_YIELD` 为合法调用号，无参数。
        let _ = unsafe { syscall0(constants::SCHED_YIELD) };
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn thread_id() -> u64 {
        super::super::process::gettid() as u64
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use crate::resolve::resolve_now;
    #[cfg(feature = "sys-time")]
    use core::ffi::{c_int, c_void};
    #[cfg(feature = "sys-time")]
    use core::sync::atomic::{AtomicU64, Ordering};
    #[cfg(feature = "sys-thread")]
    use core::time::Duration;

    #[cfg(feature = "sys-time")]
    #[repr(C)]
    struct Timeval {
        sec: i64,
        usec: i32,
        _padding: i32,
    }

    #[cfg(feature = "sys-thread")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }

    #[cfg(feature = "sys-time")]
    type MachAbsoluteTimeFn = unsafe extern "C" fn() -> u64;
    #[cfg(feature = "sys-time")]
    type MachTimebaseInfoFn = unsafe extern "C" fn(*mut u32, *mut u32) -> c_int;
    #[cfg(feature = "sys-time")]
    type GettimeofdayFn = unsafe extern "C" fn(*mut Timeval, *mut c_void) -> c_int;
    #[cfg(feature = "sys-thread")]
    type NanosleepFn = unsafe extern "C" fn(*mut Timespec, *mut Timespec) -> c_int;
    #[cfg(feature = "sys-thread")]
    type SchedYieldFn = unsafe extern "C" fn() -> c_int;

    /// `mach_timebase_info` 的 `(numer << 32) | denom` 缓存；0 表示未初始化。
    #[cfg(feature = "sys-time")]
    static TIMEBASE: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "sys-time")]
    fn timebase() -> (u64, u64) {
        let cached = TIMEBASE.load(Ordering::Relaxed);
        if cached != 0 {
            return (cached >> 32, cached & 0xffff_ffff);
        }
        let mut numer: u32 = 0;
        let mut denom: u32 = 0;
        // SAFETY: `mach_timebase_info` 的签名为 `kern_return_t fn(mach_timebase_info_data_t *)`，
        // 两个输出参数指向栈上可写的 `u32`。
        if let Some(function) = unsafe { resolve_now::<MachTimebaseInfoFn>(c"mach_timebase_info") }
        {
            // SAFETY: 同上。
            unsafe {
                let _ = function(&mut numer, &mut denom);
            }
        }
        if numer == 0 || denom == 0 {
            numer = 1;
            denom = 1;
        }
        TIMEBASE.store(
            (u64::from(numer) << 32) | u64::from(denom),
            Ordering::Relaxed,
        );
        (u64::from(numer), u64::from(denom))
    }

    #[cfg(feature = "sys-time")]
    pub(super) fn monotonic_nanos() -> u64 {
        // SAFETY: `mach_absolute_time` 的真实签名为 `u64 fn(void)`。
        let Some(absolute_time) =
            (unsafe { resolve_now::<MachAbsoluteTimeFn>(c"mach_absolute_time") })
        else {
            return 0;
        };
        // SAFETY: `mach_absolute_time` 无参数，返回单调递增的绝对时间。
        let ticks = unsafe { absolute_time() };
        let (numer, denom) = timebase();
        let nanos =
            (u128::from(ticks) * u128::from(numer) / u128::from(denom)).min(u128::from(u64::MAX));
        nanos as u64
    }

    #[cfg(feature = "sys-time")]
    pub(super) fn realtime_parts() -> (i64, u32) {
        // SAFETY: `gettimeofday` 的真实签名为 `int fn(struct timeval *, void *)`。
        let Some(gettimeofday) = (unsafe { resolve_now::<GettimeofdayFn>(c"gettimeofday") }) else {
            return (0, 0);
        };
        let mut tv = Timeval {
            sec: 0,
            usec: 0,
            _padding: 0,
        };
        // SAFETY: `gettimeofday` 的第二个参数传空表示不关心时区；`tv` 指向栈上
        // 有效可写的 `struct timeval`。
        let ret = unsafe { gettimeofday(&mut tv, core::ptr::null_mut()) };
        if ret != 0 {
            return (0, 0);
        }
        (tv.sec, tv.usec.max(0) as u32 * 1000)
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn sleep(mut duration: Duration) {
        // SAFETY: `nanosleep` 的真实签名为
        // `int fn(const struct timespec *, struct timespec *)`。
        let Some(nanosleep) = (unsafe { resolve_now::<NanosleepFn>(c"nanosleep") }) else {
            return;
        };
        while !duration.is_zero() {
            let mut req = Timespec {
                sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
                nsec: i64::from(duration.subsec_nanos()),
            };
            let mut rem = req;
            // SAFETY: 两个参数均指向栈上有效可写的 `struct timespec`。
            let ret = unsafe { nanosleep(&mut req, &mut rem) };
            if ret == 0 {
                return;
            }
            if crate::os::unix::errno::current_errno() != crate::os::macos::errno::EINTR {
                return;
            }
            duration = Duration::new(rem.sec.max(0) as u64, rem.nsec.max(0) as u32);
        }
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn yield_now() {
        // SAFETY: `sched_yield` 无参数，返回调度结果，可安全忽略。
        if let Some(yield_fn) = unsafe { resolve_now::<SchedYieldFn>(c"sched_yield") } {
            // SAFETY: 同上。
            unsafe {
                let _ = yield_fn();
            }
        }
    }

    #[cfg(feature = "sys-thread")]
    pub(super) fn thread_id() -> u64 {
        // SAFETY: `THREAD_SELFID` 为合法调用号，无参数，不触碰用户内存。
        unsafe { crate::syscall::syscall0(crate::syscall::constants::THREAD_SELFID) as u64 }
    }
}
