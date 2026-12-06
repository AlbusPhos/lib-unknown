// SPDX-License-Identifier: MPL-2.0

//! `std` implementation that reuses blocking primitives from `std::sync`.

mod lazy;
mod mutex;
mod once;
mod rwlock;

pub use lazy::LazyLock;
pub use mutex::{Mutex, MutexGuard};
pub use once::OnceLock;
pub use rwlock::{RwLock, RwLockReadGuard, RwLockWriteGuard};
