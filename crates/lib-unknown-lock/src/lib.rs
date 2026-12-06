// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(not(feature = "std"))]
#[path = "spin/mod.rs"]
mod imp;

#[cfg(feature = "std")]
#[path = "blocking/mod.rs"]
mod imp;

pub use imp::{LazyLock, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

lib_unknown_polymorphism::poly_track_env!();
