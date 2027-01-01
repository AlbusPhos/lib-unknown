// SPDX-License-Identifier: MPL-2.0

//! 稳定、std 风格的线程原语（休眠 / 让出 / 当前线程 ID）。
//!
//! 本模块不提供线程创建（`no_std` 下需要调用方提供栈与 TLS 初始化）。
//!
//! # Feature flags
//!
//! 需要启用 `"sys-thread"` 特性。

use core::time::Duration;

/// 当前线程的标识符，仅用于比较与调试输出。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ThreadId(u64);

impl ThreadId {
    /// 返回平台原始的线程 ID 数值（调试/日志用，不保证跨进程可比）。
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl core::fmt::Debug for ThreadId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ThreadId").field(&self.0).finish()
    }
}

/// 返回当前线程的标识符。
#[must_use]
pub fn current_id() -> ThreadId {
    #[cfg(unix)]
    {
        ThreadId(crate::os::unix::time::thread_id())
    }
    #[cfg(windows)]
    {
        ThreadId(crate::os::win::time::thread_id())
    }
}

/// 使当前线程休眠 `duration`。
///
/// Unix 上被信号打断时会继续等待剩余时间；Windows 使用毫秒精度的 `Sleep`，
/// 不足 1ms 会向上取整，实际时长受系统时钟精度影响。底层调用失败时静默返回。
pub fn sleep(duration: Duration) {
    #[cfg(unix)]
    {
        crate::os::unix::time::sleep(duration);
    }
    #[cfg(windows)]
    {
        crate::os::win::time::sleep(duration);
    }
}

/// 提示调度器让出当前线程的时间片。
pub fn yield_now() {
    #[cfg(unix)]
    {
        crate::os::unix::time::yield_now();
    }
    #[cfg(windows)]
    {
        crate::os::win::time::yield_now();
    }
}
