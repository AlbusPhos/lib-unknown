// SPDX-License-Identifier: MPL-2.0

//! macOS `sysctl` / `sysctlbyname` 封装。
//!
//! 通过 [`crate::resolve::resolve_now`] 零导入解析 libSystem 导出的 `sysctl`
//! 与 `sysctlbyname`，直接以切片描述旧值/新值缓冲区，不分配内存。
//!
//! - [`sysctlbyname`]：按 `"hw.ncpu"` 等点分名称查询或设置；
//! - [`sysctl`]：按 MIB 整数数组查询或设置。
//!
//! 两者在 `old` 为 `None` 时仍会传入非空 `oldlenp`（初值 0），因此可用于
//! 查询所需缓冲区大小：成功时返回内核写回的所需字节数。

use crate::os::unix::errno::{SysResult, current_errno};
use crate::resolve::resolve_now;
use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

type SysctlbynameFn =
    unsafe extern "C" fn(*const c_char, *mut c_void, *mut usize, *const c_void, usize) -> c_int;
type SysctlFn = unsafe extern "C" fn(
    *const c_int,
    c_uint,
    *mut c_void,
    *mut usize,
    *const c_void,
    usize,
) -> c_int;

const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::macos::sysctl");

fn missing(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

fn syscall_failed() -> Error {
    Error::new(MODULE, ErrType::SysCallRet(current_errno() as isize))
}

/// 按名称查询或设置内核状态（Darwin `sysctlbyname`）。
///
/// `old` 为 `Some` 时把旧值写入该切片，并以切片长度作为输入容量；`old` 为
/// `None` 时仍传入初值为 0 的长度指针，由内核写回查询所需字节数。`new` 为
/// `Some` 时用该切片设置新值，`None` 表示只读查询。成功时返回内核写回的
/// 长度（`oldlenp` 输出值）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - `name` 对应的 sysctl 不存在、权限不足或缓冲区不足时返回
///   [`ErrType::SysCallRet`]（正值 errno）；
/// - 解析不到 libSystem 的 `sysctlbyname` 时返回 [`ErrType::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::sysctl::sysctlbyname;
///
/// let mut ncpu = [0u8; 4];
/// let len = sysctlbyname(c"hw.ncpu", Some(&mut ncpu), None).expect("sysctlbyname");
/// assert!(len >= 4);
/// ```
#[poly]
pub fn sysctlbyname(name: &CStr, old: Option<&mut [u8]>, new: Option<&[u8]>) -> SysResult<usize> {
    // SAFETY: 解析到的符号为 libSystem `sysctlbyname`，ABI 签名一致。
    let function = unsafe { resolve_now::<SysctlbynameFn>(c"sysctlbyname") }
        .ok_or_else(|| missing("sysctlbyname"))?;
    let (old_ptr, mut old_len) = match old {
        Some(slice) => (slice.as_mut_ptr().cast::<c_void>(), slice.len()),
        None => (core::ptr::null_mut(), 0),
    };
    let (new_ptr, new_len) = match new {
        Some(slice) => (slice.as_ptr().cast::<c_void>(), slice.len()),
        None => (core::ptr::null(), 0),
    };
    // SAFETY: `name` 为合法 NUL 结尾 C 字符串；`old_ptr`/`old_len` 与
    // `new_ptr`/`new_len` 来自有效切片（空切片传入空指针与 0），内核只会按
    // 传入容量写入。
    let ret = unsafe { function(name.as_ptr(), old_ptr, &mut old_len, new_ptr, new_len) };
    if ret != 0 {
        return Err(syscall_failed());
    }
    Ok(old_len)
}

/// 按 MIB 查询或设置内核状态（Darwin `sysctl`）。
///
/// `mib` 为 MIB 整数数组（例如 `[CTL_KERN, KERN_OSTYPE]`）；`old` 与 `new`
/// 的语义与 [`sysctlbyname`] 相同。成功时返回内核写回的长度（`oldlenp` 输出值）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - `mib` 为空或长度超出 `u32` 时返回 [`ErrType::InvalidArg`]；
/// - MIB 不存在、权限不足或缓冲区不足时返回 [`ErrType::SysCallRet`]（正值 errno）；
/// - 解析不到 libSystem 的 `sysctl` 时返回 [`ErrType::Other`]。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::sysctl::sysctl;
///
/// let mut os_type = [0u8; 32];
/// // CTL_KERN = 1，KERN_OSTYPE = 1。
/// let len = sysctl(&[1, 1], Some(&mut os_type), None).expect("sysctl");
/// assert!(len > 0);
/// ```
#[poly]
pub fn sysctl(mib: &[c_int], old: Option<&mut [u8]>, new: Option<&[u8]>) -> SysResult<usize> {
    if mib.is_empty() {
        return Err(Error::new(MODULE, ErrType::InvalidArg)
            .with_fmt_context(core::format_args!("mib slice must not be empty")));
    }
    let mib_len = u32::try_from(mib.len()).map_err(|_| {
        Error::new(MODULE, ErrType::InvalidArg)
            .with_fmt_context(core::format_args!("mib length exceeds u32"))
    })?;
    // SAFETY: 解析到的符号为 libSystem `sysctl`，ABI 签名一致。
    let function =
        unsafe { resolve_now::<SysctlFn>(c"sysctl") }.ok_or_else(|| missing("sysctl"))?;
    let (old_ptr, mut old_len) = match old {
        Some(slice) => (slice.as_mut_ptr().cast::<c_void>(), slice.len()),
        None => (core::ptr::null_mut(), 0),
    };
    let (new_ptr, new_len) = match new {
        Some(slice) => (slice.as_ptr().cast::<c_void>(), slice.len()),
        None => (core::ptr::null(), 0),
    };
    // SAFETY: `mib` 为非空切片且长度已收窄为 `u32`；`old_ptr`/`old_len` 与
    // `new_ptr`/`new_len` 来自有效切片（空切片传入空指针与 0），内核只会按
    // 传入容量写入。
    let ret = unsafe {
        function(
            mib.as_ptr(),
            mib_len,
            old_ptr,
            &mut old_len,
            new_ptr,
            new_len,
        )
    };
    if ret != 0 {
        return Err(syscall_failed());
    }
    Ok(old_len)
}
