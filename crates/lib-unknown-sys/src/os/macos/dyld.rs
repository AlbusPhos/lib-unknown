// SPDX-License-Identifier: MPL-2.0

//! macOS dyld 已加载镜像枚举封装。
//!
//! 通过 [`crate::resolve::resolve_now`] 零导入解析 libSystem/dyld 导出的
//! `_dyld_image_count`、`_dyld_get_image_header` 与 `_dyld_get_image_name`，
//! 不触发自动加载、不链接 libc。下标从 0 开始；越界、无法解析或返回空指针时
//! 返回 `None`。
//!
//! 返回的名称与 Mach-O 头指针由 dyld 持有，仅在对应镜像保持加载期间有效；
//! 主可执行文件与 dyld 共享缓存中的系统镜像在进程生命周期内有效。

use crate::resolve::resolve_now;
use core::ffi::{CStr, c_char, c_void};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 返回当前进程已加载的 Mach-O 镜像数量（`_dyld_image_count`）。
///
/// 下标范围为 `0..count`；无法解析符号时返回 `None`。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::dyld;
///
/// assert!(dyld::image_count().is_some_and(|count| count > 0));
/// ```
#[poly]
pub fn image_count() -> Option<usize> {
    type Fn = unsafe extern "C" fn() -> u32;
    // SAFETY: 解析到的符号为 dyld `_dyld_image_count`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"_dyld_image_count") }?;
    // SAFETY: 该函数无参数且无调用方前置条件，仅返回当前镜像数量。
    let count = unsafe { function() };
    Some(count as usize)
}

/// 返回下标 `index` 对应镜像的 Mach-O 头指针（`_dyld_get_image_header`）。
///
/// `index` 超出 `u32` 范围、dyld 无对应镜像或无法解析符号时返回 `None`。
/// 返回的指针由 dyld 持有，仅在对应镜像保持加载期间有效；读取其内容前调用方
/// 需确认非空并按 Mach-O 头布局对齐访问。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::dyld;
///
/// if let Some(header) = dyld::image_header(0) {
///     assert!(!header.is_null());
/// }
/// ```
#[poly]
pub fn image_header(index: usize) -> Option<*const c_void> {
    type Fn = unsafe extern "C" fn(u32) -> *const c_void;
    let index = u32::try_from(index).ok()?;
    // SAFETY: 解析到的符号为 dyld `_dyld_get_image_header`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"_dyld_get_image_header") }?;
    // SAFETY: 下标已收窄为 `u32`；dyld 对越界下标返回空指针。
    let header = unsafe { function(index) };
    if header.is_null() {
        return None;
    }
    Some(header)
}

/// 返回下标 `index` 对应镜像的路径名（`_dyld_get_image_name`）。
///
/// `index` 超出 `u32` 范围、dyld 无对应镜像、名称为空或无法解析符号时返回
/// `None`。返回的 `&'static CStr` 指向 dyld 持有的字符串：主可执行文件与系统
/// 镜像的名称在进程生命周期内有效，动态卸载镜像的名称不得在卸载后继续使用。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::dyld;
///
/// if let Some(name) = dyld::image_name(0) {
///     assert!(!name.to_bytes().is_empty());
/// }
/// ```
#[poly]
pub fn image_name(index: usize) -> Option<&'static CStr> {
    type Fn = unsafe extern "C" fn(u32) -> *const c_char;
    let index = u32::try_from(index).ok()?;
    // SAFETY: 解析到的符号为 dyld `_dyld_get_image_name`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"_dyld_get_image_name") }?;
    // SAFETY: 下标已收窄为 `u32`；dyld 对越界下标返回空指针。
    let pointer = unsafe { function(index) };
    if pointer.is_null() {
        return None;
    }
    // SAFETY: 非空返回值为 dyld 持有的 NUL 结尾路径字符串，生命周期见函数文档。
    let name = unsafe { CStr::from_ptr(pointer) };
    Some(name)
}
