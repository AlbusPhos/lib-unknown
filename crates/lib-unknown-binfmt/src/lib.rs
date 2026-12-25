// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

mod arch;
mod error;
mod reader;

pub use arch::{Arch, Bitness, Endian};
pub use error::{ParseError, Result};
pub use reader::{
    ReadAt, SliceReader, checked_range, read_exact_at, read_u8, read_u16, read_u32, read_u64,
};

/// ELF32/ELF64 小端解析。
#[cfg(feature = "binfmt-elf")]
pub mod elf;

/// PE32/PE32+ 解析。
#[cfg(feature = "binfmt-pe")]
pub mod pe;

/// Mach-O 64 位小端解析。
#[cfg(feature = "binfmt-macho")]
pub mod macho;

lib_unknown_polymorphism::poly_track_env!();
