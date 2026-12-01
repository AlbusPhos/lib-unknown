// SPDX-License-Identifier: MPL-2.0

//! Windows 系统封装：经 `GetModuleHandleA` / `LoadLibraryA` / `GetProcAddress`
//! 动态解析 DLL 导出（[`resolve`] / [`Library`]）。
//!
//! 需要启用 `"sys-win"` 特性，仅 Windows 目标有效。`docs.rs` 在非 Windows 目标
//! 构建文档时使用占位实现，仅用于呈现 API 文档。

#[cfg(windows)]
mod resolve;

/// 非 Windows 目标（`docs.rs`）的占位实现，用于展示 Windows API 文档。
#[cfg(not(windows))]
mod resolve {
    use core::ffi::CStr;

    /// 已加载的 DLL 模块句柄（非 Windows 目标占位类型）。
    ///
    /// 占位实现不会真正加载模块，[`Library::open`] 始终返回 `None`。
    pub struct Library;

    impl Library {
        /// 占位实现：始终返回 `None`。
        ///
        /// # Safety
        ///
        /// 真实 Windows 实现中加载 DLL 会执行 `DllMain`，可能产生任意副作用。
        ///
        /// # Examples
        ///
        /// ```rust,no_run
        /// use lib_unknown_sys::win::Library;
        ///
        /// let lib = unsafe { Library::open(c"kernel32.dll") };
        /// let _ = lib;
        /// ```
        pub unsafe fn open(_name: impl AsRef<CStr>) -> Option<Self> {
            None
        }

        /// 占位实现：始终返回 `None`。
        ///
        /// # Safety
        ///
        /// 真实 Windows 实现中 `T` 必须与该导出符号真实 ABI/签名一致。
        ///
        /// # Examples
        ///
        /// ```rust,no_run
        /// use lib_unknown_sys::win::Library;
        ///
        /// let lib = unsafe { Library::open(c"kernel32.dll") }.unwrap();
        /// let tick = unsafe {
        ///     lib.symbol::<unsafe extern "system" fn() -> u32>(c"GetTickCount")
        /// };
        /// let _ = tick;
        /// ```
        pub unsafe fn symbol<T: Sized + Copy>(&self, _name: impl AsRef<CStr>) -> Option<T> {
            None
        }
    }

    /// 占位实现：始终返回 `None`。
    ///
    /// 真实 Windows 实现先尝试 `GetModuleHandleA`，失败后 `LoadLibraryA`，再经
    /// `GetProcAddress` 解析符号。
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
    ///     unsafe { resolve(c"kernel32.dll", c"GetTickCount") };
    /// let _ = f;
    /// ```
    pub unsafe fn resolve<T: Sized + Copy>(
        _dll: impl AsRef<CStr>,
        _name: impl AsRef<CStr>,
    ) -> Option<T> {
        None
    }
}

pub use resolve::{Library, resolve};
