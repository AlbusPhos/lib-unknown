// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

/// Base64（RFC 4648 标准字母表与 URL-safe 变体；URL-safe 省略 `=`，解码为宽松模式），定容缓冲接口 + `alloc` 向量封装。
#[cfg(feature = "encoding-base64")]
pub mod base64;
/// E2612181：每字节展开为 8 个二值符号（默认表 `\0\n`），定容缓冲接口 + `alloc` 向量封装。
#[cfg(feature = "encoding-e2612181")]
pub mod e2612181;
/// 十六进制（可选大写）编解码，定容缓冲接口 + `alloc` 向量封装。
#[cfg(feature = "encoding-hex")]
pub mod hex;

#[cfg(any(
    feature = "encoding-hex",
    feature = "encoding-base64",
    feature = "encoding-e2612181"
))]
lib_unknown_polymorphism::poly_track_env!();
