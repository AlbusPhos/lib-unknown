// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::cell::UnsafeCell;
use core::fmt;
use core::hint;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

// ===================== Mutex =====================

/// 基于原子自旋的互斥锁，适用于 `#![no_std]` 环境。
pub struct Mutex<T: ?Sized> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: 互斥锁保证同一时刻只有一个线程能通过 MutexGuard 访问内部数据。
unsafe impl<T: ?Sized + Send> Send for Mutex<T> {}
// SAFETY: 同上；`T: Send` 已足以支持通过 `&Mutex<T>` 的跨线程独占访问。
unsafe impl<T: ?Sized + Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    /// 创建一个未锁定的 `Mutex`，可在 `const` 上下文中使用。
    #[poly]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// 消费互斥锁并返回内部值。
    #[poly(inline = 0.9)]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> Mutex<T> {
    /// 获取互斥锁，若已被占用则自旋等待直至释放。
    #[poly(inline = 0.85)]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                hint::spin_loop();
            }
        }
        MutexGuard {
            lock: self,
            _not_send: PhantomData,
        }
    }

    /// 尝试立即获取互斥锁，若已被占用则返回 `None`。
    #[poly(inline = 0.85)]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(MutexGuard {
                lock: self,
                _not_send: PhantomData,
            })
        } else {
            None
        }
    }

    /// 返回当前锁是否处于被持有状态。
    #[poly(inline = 0.9)]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }

    /// 获取内部数据的可变引用。
    #[poly(inline = 0.9)]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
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
        match self.try_lock() {
            Some(guard) => f.debug_struct("Mutex").field("data", &&*guard).finish(),
            None => f
                .debug_struct("Mutex")
                .field("data", &format_args!("<locked>"))
                .finish(),
        }
    }
}

// ===================== MutexGuard =====================

/// 互斥锁的 RAII 守卫，离开作用域时自动释放锁。
#[must_use = "if unused the Mutex will immediately unlock"]
pub struct MutexGuard<'a, T: ?Sized + 'a> {
    lock: &'a Mutex<T>,
    _not_send: PhantomData<*const ()>,
}

// SAFETY: 当 `T: Sync` 时，允许多个线程同时持有 `&MutexGuard<T>`。
unsafe impl<T: ?Sized + Sync> Sync for MutexGuard<'_, T> {}

impl<T: ?Sized> Deref for MutexGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        // SAFETY: 持有 MutexGuard 期间，原子状态保证没有其他线程访问 `data`。
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for MutexGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: 持有 MutexGuard 期间，原子状态保证对 `data` 的独占可变访问。
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for MutexGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for MutexGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}
