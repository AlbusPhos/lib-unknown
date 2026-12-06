// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::fmt;
use core::ops::{Deref, DerefMut};
use std::sync::{self, TryLockError};

// ===================== RwLock (std) =====================

/// 复用 [`std::sync::RwLock`] 的读写锁包装。
///
/// 与 `no_std` 版本保持一致的公开签名：`read` / `write` 直接返回守卫，
/// 锁中毒时 panic。
pub struct RwLock<T: ?Sized> {
    inner: sync::RwLock<T>,
}

impl<T> RwLock<T> {
    /// 创建一个未锁定的 `RwLock`，可在 `const` 上下文中使用。
    #[poly]
    pub const fn new(value: T) -> Self {
        Self {
            inner: sync::RwLock::new(value),
        }
    }

    /// 消费读写锁并返回内部值。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.9)]
    pub fn into_inner(self) -> T {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        self.inner.into_inner().unwrap()
    }
}

impl<T: ?Sized> RwLock<T> {
    /// 获取共享读锁，阻塞当前线程直至获取成功。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        RwLockReadGuard {
            inner: self.inner.read().unwrap(),
        }
    }

    /// 尝试立即获取共享读锁，若无法立即获取则返回 `None`。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        match self.inner.try_read() {
            Ok(inner) => Some(RwLockReadGuard { inner }),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(e)) => panic!("RwLock poisoned: {e}"),
        }
    }

    /// 获取独占写锁，阻塞当前线程直至获取成功。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        #[allow(clippy::unwrap_used, reason = "锁中毒时 panic，与 no_std 接口语义对齐")]
        RwLockWriteGuard {
            inner: self.inner.write().unwrap(),
        }
    }

    /// 尝试立即获取独占写锁，若无法立即获取则返回 `None`。
    ///
    /// # Panics
    /// 若锁曾被持有者在 panic 中释放（中毒），本函数 panic。
    #[poly(inline = 0.85)]
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        match self.inner.try_write() {
            Ok(inner) => Some(RwLockWriteGuard { inner }),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(e)) => panic!("RwLock poisoned: {e}"),
        }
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

impl<T: Default> Default for RwLock<T> {
    #[poly(inline = 0.9)]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for RwLock<T> {
    #[poly(inline = 0.9)]
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLock<T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// 复用 [`std::sync::RwLockReadGuard`] 的共享读锁守卫。
#[must_use = "if unused the RwLock will immediately unlock"]
pub struct RwLockReadGuard<'a, T: ?Sized + 'a> {
    inner: sync::RwLockReadGuard<'a, T>,
}

impl<T: ?Sized> Deref for RwLockReadGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockReadGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// 复用 [`std::sync::RwLockWriteGuard`] 的独占写锁守卫。
#[must_use = "if unused the RwLock will immediately unlock"]
pub struct RwLockWriteGuard<'a, T: ?Sized + 'a> {
    inner: sync::RwLockWriteGuard<'a, T>,
}

impl<T: ?Sized> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T: ?Sized> DerefMut for RwLockWriteGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockWriteGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}
