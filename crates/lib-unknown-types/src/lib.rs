// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

/// 定容擦除式字节容器（`StackBytes`/`HeapBytes`）、`ct_eq` 常数时间比较与字节序视图。
#[cfg(feature = "types-buffer")]
pub mod buffer;
/// NUL 终止 C 字符串容器（`StackCStr`/`HeapCStr`），写入校验、清除换容器清零。
#[cfg(feature = "types-cstr")]
pub mod cstr;
/// UTF-8 字符串容器（`StackStr`/`HeapStr`），搬运与销毁时 volatile 清零。
#[cfg(feature = "types-str")]
pub mod str;

lib_unknown_polymorphism::poly_track_env!();
