// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::fmt;
use core::ops::{Deref, DerefMut};
use std::sync::{self, TryLockError};

// ===================== Mutex (std) =====================

/// 复用 [`std::sync::Mutex`] 的互斥锁包装。
///
/// 与 `no_std` 版本保持一致的公开签名：`lock` 直接返回守卫，锁中毒时 panic。
pub struct Mutex<T: ?Sized> {
    inner: sync::Mutex<T>,
}

impl<T> Mutex<T> {
    /// 创建一个未锁定的 `Mutex`，可在 `const` 上下文中使用。
    #[poly]
    pub const fn new(value: T) -> Self {
        Self {
            inner: sync::Mutex::new(value),
        }
    }

    /// 消费互斥锁并返回内部值。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.9)]
    pub fn into_inner(self) -> T {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        self.inner.into_inner().unwrap()
    }
}

impl<T: ?Sized> Mutex<T> {
    /// 获取互斥锁，阻塞当前线程直至获取成功。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        MutexGuard {
            inner: self.inner.lock().unwrap(),
        }
    }

    /// 尝试立即获取互斥锁，若已被占用则返回 `None`。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        match self.inner.try_lock() {
            Ok(inner) => Some(MutexGuard { inner }),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(e)) => panic!("Mutex poisoned: {e}"),
        }
    }

    /// 返回当前锁是否处于被持有状态（瞬时状态参考）。
    #[poly(inline = 0.9)]
    pub fn is_locked(&self) -> bool {
        self.inner.try_lock().is_err()
    }

    /// 获取内部数据的可变引用。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.9)]
    pub fn get_mut(&mut self) -> &mut T {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        self.inner.get_mut().unwrap()
    }
}

impl<T: Default> Default for Mutex<T> {
    #[poly(inline = 0.9)]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for Mutex<T> {
    #[poly(inline = 0.9)]
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Mutex<T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// 复用 [`std::sync::MutexGuard`] 的 RAII 守卫。
#[must_use = "if unused the Mutex will immediately unlock"]
pub struct MutexGuard<'a, T: ?Sized + 'a> {
    inner: sync::MutexGuard<'a, T>,
}

impl<T: ?Sized> Deref for MutexGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T: ?Sized> DerefMut for MutexGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for MutexGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}
