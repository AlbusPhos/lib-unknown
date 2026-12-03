// SPDX-License-Identifier: MPL-2.0

//! Windows 系统封装：基于 PEB + PE 导出表的零导入动态符号解析（[`resolve`]）。
//!
//! 不依赖任何 `unsafe extern "system"` 或 IAT 导入表；当前阶段仅在进程内**已加载**
//! 模块中查找导出符号（支持已加载模块之间的导出转发），不触发新 DLL 的加载。
//!
//! 需要启用 `"sys-win"` 特性，仅 Windows 目标有效。`docs.rs` 在非 Windows 目标
//! 构建文档时使用占位实现，仅用于呈现 API 文档。

#[cfg(windows)]
mod resolve;

/// 非 Windows 目标（`docs.rs`）的占位实现，用于展示 Windows API 文档。
#[cfg(not(windows))]
mod resolve {
    use core::ffi::CStr;

    /// 占位实现：始终返回 `None`。
    ///
    /// 真实 Windows 实现遍历 PEB 已加载模块并直接解析 PE 导出表（无需指定模块名），
    /// 并经内部 32 槽位无锁读 LRU 缓存加速重复查询。
    ///
    /// # Safety
    ///
    /// 真实 Windows 实现中 `T` 必须与该导出符号真实 ABI/签名一致。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use lib_unknown_sys::win::resolve;
    ///
    /// let f: Option<unsafe extern "system" fn() -> u32> =
    ///     unsafe { resolve(c"GetTickCount") };
    /// let _ = f;
    /// ```
    pub unsafe fn resolve<T: Sized + Copy>(_name: impl AsRef<CStr>) -> Option<T> {
        None
    }
}

pub use resolve::resolve;
