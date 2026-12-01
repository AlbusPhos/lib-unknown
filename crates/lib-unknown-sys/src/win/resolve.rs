// SPDX-License-Identifier: MPL-2.0

//! 通过 Win32 模块 API 动态解析 DLL 导出符号。

use crate::ffi::ptr_to_symbol;
use core::ffi::{CStr, c_void};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[cfg(target_arch = "x86")]
macro_rules! __winlink {
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]
        unsafe extern $abi { $(#[link_name=$link_name])? pub fn $($function)*; }
    )
}

#[cfg(not(target_arch = "x86"))]
macro_rules! __winlink {
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]
        unsafe extern $abi { $(#[link_name=$link_name])? pub fn $($function)*; }
    )
}

/// 已加载的 DLL 模块句柄，用于批量解析同一模块内的多个符号。
///
/// 句柄会保持加载状态直到进程退出，因此由 `symbol` 返回的函数指针在进程生命
/// 周期内有效。
pub struct Library(*mut c_void);

impl Library {
    /// 通过 `GetModuleHandleA` 获取已加载模块，失败时用 `LoadLibraryA` 加载。
    ///
    /// 名称接受任何可解引用为 [`CStr`] 的类型，例如 C 字符串字面量、`&CStr`、
    /// `CString` 及 `lib_unknown_types::cstr::StackCStr` 等容器。
    ///
    /// # Safety
    ///
    /// 加载 DLL 会执行其 `DllMain`，可能产生任意副作用。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use lib_unknown_sys::win::Library;
    ///
    /// let lib = unsafe { Library::open(c"kernel32.dll") };
    /// let _ = lib;
    /// ```
    pub unsafe fn open(name: impl AsRef<CStr>) -> Option<Self> {
        __winlink!("kernel32.dll" "system" fn GetModuleHandleA(lpmodulename: *const core::ffi::c_char) -> *mut c_void);
        __winlink!("kernel32.dll" "system" fn LoadLibraryA(lplibfilename: *const core::ffi::c_char) -> *mut c_void);

        let name = name.as_ref();
        // SAFETY: `name` 为合法的 NUL 结尾字符串，调用期间有效；两个 API 均为系统
        // 提供函数。
        let module = unsafe {
            let mut h = GetModuleHandleA(name.as_ptr());
            if h.is_null() {
                h = LoadLibraryA(name.as_ptr());
            }
            h
        };

        (!module.is_null()).then_some(Self(module))
    }

    /// 通过 `GetProcAddress` 查找符号并转换为 `T`。
    ///
    /// 名称接受任何可解引用为 [`CStr`] 的类型；符号不存在或 `T` 与指针大小不一致
    /// 时返回 `None`。
    ///
    /// # Safety
    ///
    /// `T` 必须与该导出符号真实 ABI/签名一致。若签名不匹配，调用返回的函数
    /// 指针会导致未定义行为。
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
    pub unsafe fn symbol<T: Sized + Copy>(&self, name: impl AsRef<CStr>) -> Option<T> {
        __winlink!("kernel32.dll" "system" fn GetProcAddress(hmodule: *mut c_void, lpprocname: *const core::ffi::c_char) -> *const c_void);

        // SAFETY: `self.0` 来自成功的 `GetModuleHandleA`/`LoadLibraryA`；`name` 为
        // 合法的 NUL 结尾字符串，调用期间有效。
        let proc = unsafe { GetProcAddress(self.0, name.as_ref().as_ptr()) };
        // SAFETY: 指针可能为空，由 `ptr_to_symbol` 统一检查尺寸与空值；`T` 的 ABI
        // 正确性由调用方保证。
        unsafe { ptr_to_symbol(proc) }
    }
}

/// 通过 `GetModuleHandleA`/`LoadLibraryA`/`GetProcAddress` 动态解析单个 DLL 导出。
///
/// 这是单次解析的便捷入口；需要从同一模块批量解析多个符号时，请先调用
/// [`Library::open`]，再对返回的句柄多次调用 [`Library::symbol`]。
///
/// `dll` 与 `name` 接受任何可解引用为 [`CStr`] 的类型，例如 C 字符串字面量、
/// `&CStr`、`CString` 以及 `lib_unknown_types::cstr::StackCStr` 等容器。
/// 先尝试已加载模块，失败则 `LoadLibraryA`；`T` 的大小与指针不一致或解析失败时
/// 返回 `None`。
///
/// # Safety
///
/// `T` 必须与该导出符号的真实 ABI/签名一致。若签名不匹配，调用返回的函数
/// 指针会导致未定义行为。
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
#[poly(inline = 0.2, cold = 0.15)]
pub unsafe fn resolve<T: Sized + Copy>(dll: impl AsRef<CStr>, name: impl AsRef<CStr>) -> Option<T> {
    // SAFETY: 加载 DLL 的副作用由调用方承担。
    let lib = unsafe { Library::open(dll) }?;
    // SAFETY: `T` 的 ABI 正确性由调用方保证。
    unsafe { lib.symbol(name) }
}
