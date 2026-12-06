// SPDX-License-Identifier: MPL-2.0

//! Default `no_std` implementation based on atomic state machines and spinning.

mod lazy;
mod mutex;
mod once;
mod rwlock;

pub use lazy::LazyLock;
pub use mutex::{Mutex, MutexGuard};
pub use once::OnceLock;
pub use rwlock::{RwLock, RwLockReadGuard, RwLockWriteGuard};
