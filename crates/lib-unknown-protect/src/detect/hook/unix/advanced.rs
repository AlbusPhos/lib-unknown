//! 高级 / 实验性 Unix 探针（端口、线程数、时延基线）。
//!
//! 本模块仅在 `protect-hook-advanced` 特性下编译，提供三个**辅助 / 实验性**信号：
//!
//! - [`port`]：探测 Frida 默认端口 `127.0.0.1:27042` 与 `27043` 是否开放；
//! - [`thread_count`]：比较当前进程线程数与首次调用记录的基线；
//! - [`timing_check`] / [`timing_check_with`]：固定自旋工作量的耗时是否超过
//!   校准基线的指定倍数（[`calibrate_timing`] 记录基线）。
//!
//! 这些探针均不进入默认聚合检查：端口、线程数与时延都容易被自定义配置绕过，
//! 也容易因其它本地服务、正常线程创建或系统负载产生误报。调用方必须结合场景
//! 基线、阈值与其它独立证据判断，不得凭单一结果定罪。
//!
//! # 令牌语义
//!
//! 返回 `Some(token)` 时，令牌校验为 `true` 表示本次检查通过（未发现风险），
//! 校验为 `false` 表示命中风险；`None` 表示平台不支持、权限不足、尚未校准或
//! 无法安全判定，调用方不得将 `None` 当作通过。
//!
//! 非 Unix 目标上所有函数均存在但返回 `None`（[`reset_thread_baseline`] 返回
//! `false`）。

#[cfg(unix)]
mod common;
#[cfg(unix)]
mod port;
#[cfg(unix)]
mod thread;
#[cfg(unix)]
mod timing;

#[cfg(unix)]
pub use port::port;
#[cfg(unix)]
pub use thread::{calibrate_thread_count, reset_thread_baseline, thread_count};
#[cfg(unix)]
pub use timing::{calibrate_timing, timing_check, timing_check_with};

/// 非 Unix 目标上的降级实现：全部探针均无法判定。
#[cfg(not(unix))]
mod unsupported {
    use lib_unknown_polymorphism::poly;

    /// Frida 默认端口探针：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn port() -> Option<u64> {
        None
    }

    /// 线程数基线探针：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn thread_count() -> Option<u64> {
        None
    }

    /// 记录线程数基线：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn calibrate_thread_count() -> Option<u64> {
        None
    }

    /// 重置线程数基线：当前目标不是 Unix，没有可清除的基线，返回 `false`。
    #[poly]
    pub fn reset_thread_baseline() -> bool {
        false
    }

    /// 校准时延基线：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn calibrate_timing() -> Option<u64> {
        None
    }

    /// 时延基线检查：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn timing_check() -> Option<u64> {
        None
    }

    /// 指定倍率的时延基线检查：当前目标不是 Unix，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn timing_check_with(multiplier: u32) -> Option<u64> {
        let _ = multiplier;
        None
    }
}

#[cfg(not(unix))]
pub use unsupported::{
    calibrate_thread_count, calibrate_timing, port, reset_thread_baseline, thread_count,
    timing_check, timing_check_with,
};
