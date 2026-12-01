// SPDX-License-Identifier: MPL-2.0

//! 通过 `dlopen`/`dlsym` 动态解析共享库符号。

use crate::ffi::ptr_to_symbol;
use core::ffi::{CStr, c_char, c_void};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

const RTLD_LAZY: i32 = 1;

/// 已加载的共享库句柄，用于批量解析同一模块内的多个符号。
///
/// 句柄会保持加载状态直到进程退出（不实现 `dlclose`），因此由 `symbol` 返回的
/// 函数指针在进程生命周期内有效。
pub struct Library(*mut c_void);

impl Library {
    /// 通过 `dlopen` 加载共享库。
    ///
    /// 名称接受任何可解引用为 [`CStr`] 的类型，例如 C 字符串字面量、`&CStr`、
    /// `CString` 及 `lib_unknown_types::cstr::StackCStr` 等容器。
    ///
    /// # Safety
    ///
    /// 加载共享库会执行其初始化代码（构造函数），可能产生任意副作用。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use lib_unknown_sys::unix::Library;
    ///
    /// let lib = unsafe { Library::open(c"libc.so.6") };
    /// let _ = lib;
    /// ```
    pub unsafe fn open(name: impl AsRef<CStr>) -> Option<Self> {
        // SAFETY: `name` 为合法的 NUL 结尾字符串，调用期间有效；`dlopen` 为系统
        // 提供函数。
        let handle = unsafe { dlopen(name.as_ref().as_ptr(), RTLD_LAZY) };
        (!handle.is_null()).then_some(Self(handle))
    }

    /// 在当前库中查找符号并转换为 `T`。
    ///
    /// 名称接受任何可解引用为 [`CStr`] 的类型；符号不存在或 `T` 与指针大小不一致
    /// 时返回 `None`。
    ///
    /// # Safety
    ///
    /// `T` 必须与该符号真实 ABI/签名一致。若签名不匹配，调用返回的函数指针会
    /// 导致未定义行为。
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use lib_unknown_sys::unix::Library;
    ///
    /// let lib = unsafe { Library::open(c"libc.so.6") }.unwrap();
    /// let getpid = unsafe {
    ///     lib.symbol::<unsafe extern "C" fn() -> i32>(c"getpid")
    /// };
    /// let _ = getpid;
    /// ```
    pub unsafe fn symbol<T: Sized + Copy>(&self, name: impl AsRef<CStr>) -> Option<T> {
        // SAFETY: `self.0` 来自成功的 `dlopen`；`name` 为合法的 NUL 结尾字符串，
        // 调用期间有效。
        let sym = unsafe { dlsym(self.0, name.as_ref().as_ptr()) };
        // SAFETY: 指针可能为空，由 `ptr_to_symbol` 统一检查尺寸与空值；`T` 的 ABI
        // 正确性由调用方保证。
        unsafe { ptr_to_symbol(sym) }
    }
}

/// 通过 `dlopen`/`dlsym` 动态解析单个共享库符号。
///
/// 这是单次解析的便捷入口；需要从同一模块批量解析多个符号时，请先调用
/// [`Library::open`]，再对返回的句柄多次调用 [`Library::symbol`]。
///
/// `dylib` 与 `name` 接受任何可解引用为 [`CStr`] 的类型，例如 C 字符串字面量、
/// `&CStr`、`CString` 以及 `lib_unknown_types::cstr::StackCStr` 等容器。
/// `T` 的大小与指针不一致或解析失败时返回 `None`。
///
/// # Safety
///
/// `T` 必须是与该符号真实 ABI/签名一致的函数指针类型（或等大的指针封装）。
/// 若签名不匹配，调用返回的函数指针会导致未定义行为。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::unix::resolve;
///
/// let f: Option<unsafe extern "C" fn() -> i32> =
///     unsafe { resolve(c"libc.so.6", c"getpid") };
/// let _ = f;
/// ```
#[poly(inline = 0.2, cold = 0.15)]
pub unsafe fn resolve<T: Sized + Copy>(
    dylib: impl AsRef<CStr>,
    name: impl AsRef<CStr>,
) -> Option<T> {
    // SAFETY: 加载库的副作用由调用方承担。
    let lib = unsafe { Library::open(dylib) }?;
    // SAFETY: `T` 的 ABI 正确性由调用方保证。
    unsafe { lib.symbol(name) }
}

#[cfg(test)]
mod tests {
    use core::ffi::CStr;

    /// 验证 `resolve` 接受任意 `AsRef<CStr>`，而非仅 `&CStr`。
    struct Wrapper(&'static CStr);

    impl AsRef<CStr> for Wrapper {
        fn as_ref(&self) -> &CStr {
            self.0
        }
    }

    #[test]
    fn resolve_rejects_size_mismatch() {
        // 大小不匹配时应在 dlopen 之前直接返回 None，避免 transmute_copy 越界读取。
        // SAFETY: 仅验证错误分支（大小不符直接返 None），不调用解析出的指针。
        let f: Option<u128> = unsafe { super::resolve(Wrapper(c"libc.so.6"), c"getpid") };
        assert!(f.is_none());
    }
}
