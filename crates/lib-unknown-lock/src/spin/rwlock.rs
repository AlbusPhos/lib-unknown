// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::cell::UnsafeCell;
use core::fmt;
use core::hint;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

// ===================== RwLock 状态定义 =====================

const WRITER_BIT: usize = 1 << (usize::BITS - 1);
const WRITER_WAITING_BIT: usize = 1 << (usize::BITS - 2);
const READER_MASK: usize = !(WRITER_BIT | WRITER_WAITING_BIT);

// ===================== RwLock =====================

/// 基于原子自旋的读写锁，支持多读者共享或单写者独占，适用于 `#![no_std]` 环境。
pub struct RwLock<T: ?Sized> {
    state: AtomicUsize,
    data: UnsafeCell<T>,
}

// SAFETY: 写锁保证独占访问，读锁允许多个线程同时持有限制为不可变的 `&T`。
unsafe impl<T: ?Sized + Send> Send for RwLock<T> {}
// SAFETY: 同上；`T: Send + Sync` 允许跨线程共享读引用。
unsafe impl<T: ?Sized + Send + Sync> Sync for RwLock<T> {}

impl<T> RwLock<T> {
    /// 创建一个未锁定的 `RwLock`，可在 `const` 上下文中使用。
    #[poly]
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicUsize::new(0),
            data: UnsafeCell::new(value),
        }
    }

    /// 消费读写锁并返回内部值。
    #[poly(inline = 0.9)]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> RwLock<T> {
    /// 获取共享读锁。若当前有写锁持有或写者正在排队等待，则自旋等待。
    ///
    /// # Panics
    ///
    /// 读者计数达到 `usize` 可表示上限时 panic。
    #[poly(inline = 0.85)]
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if (s & (WRITER_BIT | WRITER_WAITING_BIT)) == 0 {
                let readers = s & READER_MASK;
                assert!(readers < READER_MASK, "RwLock reader count overflow");

                if self
                    .state
                    .compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return RwLockReadGuard {
                        lock: self,
                        _not_send: PhantomData,
                    };
                }
            } else {
                hint::spin_loop();
            }
        }
    }

    /// 尝试立即获取共享读锁，若存在写锁或写者等待则返回 `None`。
    ///
    /// # Panics
    ///
    /// 读者计数达到 `usize` 可表示上限时 panic。
    #[poly(inline = 0.85)]
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        let s = self.state.load(Ordering::Relaxed);
        if (s & (WRITER_BIT | WRITER_WAITING_BIT)) == 0 {
            let readers = s & READER_MASK;
            assert!(readers < READER_MASK, "RwLock reader count overflow");

            if self
                .state
                .compare_exchange(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Some(RwLockReadGuard {
                    lock: self,
                    _not_send: PhantomData,
                });
            }
        }
        None
    }

    /// 获取独占写锁。若有活跃读者或其他写者，设置等待标记并自旋等待。
    #[poly(inline = 0.85)]
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if (s & (WRITER_BIT | READER_MASK)) == 0 {
                if self
                    .state
                    .compare_exchange_weak(s, WRITER_BIT, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return RwLockWriteGuard {
                        lock: self,
                        _not_send: PhantomData,
                    };
                }
            } else {
                if (s & WRITER_WAITING_BIT) == 0 {
                    let _ = self.state.compare_exchange_weak(
                        s,
                        s | WRITER_WAITING_BIT,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                hint::spin_loop();
            }
        }
    }

    /// 尝试立即获取独占写锁，若锁当前被任何读者或写者持有则返回 `None`。
    #[poly(inline = 0.85)]
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        let s = self.state.load(Ordering::Relaxed);
        if (s & (WRITER_BIT | READER_MASK)) == 0
            && self
                .state
                .compare_exchange(s, WRITER_BIT, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            Some(RwLockWriteGuard {
                lock: self,
                _not_send: PhantomData,
            })
        } else {
            None
        }
    }

    /// 获取内部数据的可变引用。
    #[poly(inline = 0.9)]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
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
        match self.try_read() {
            Some(guard) => f.debug_struct("RwLock").field("data", &&*guard).finish(),
            None => f
                .debug_struct("RwLock")
                .field("data", &format_args!("<locked>"))
                .finish(),
        }
    }
}

// ===================== RwLock Guards =====================

/// 共享读锁的 RAII 守卫。
#[must_use = "if unused the RwLock will immediately unlock"]
pub struct RwLockReadGuard<'a, T: ?Sized + 'a> {
    lock: &'a RwLock<T>,
    _not_send: PhantomData<*const ()>,
}

// SAFETY: 多个线程持有 `&RwLockReadGuard<T>` 只会访问 `&T`。
unsafe impl<T: ?Sized + Sync> Sync for RwLockReadGuard<'_, T> {}

impl<T: ?Sized> Deref for RwLockReadGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        // SAFETY: 读锁持有期间不存在活跃的写者。
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for RwLockReadGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn drop(&mut self) {
        self.lock.state.fetch_sub(1, Ordering::Release);
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockReadGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// 独占写锁的 RAII 守卫。
#[must_use = "if unused the RwLock will immediately unlock"]
pub struct RwLockWriteGuard<'a, T: ?Sized + 'a> {
    lock: &'a RwLock<T>,
    _not_send: PhantomData<*const ()>,
}

// SAFETY: 持有 `&RwLockWriteGuard<T>` 仅暴露 `&T`。
unsafe impl<T: ?Sized + Sync> Sync for RwLockWriteGuard<'_, T> {}

impl<'a, T: ?Sized> RwLockWriteGuard<'a, T> {
    /// 将当前独占写锁原子降级为共享读锁，期间不会释放锁从而防止其他写者插队。
    #[poly(inline = 0.85)]
    pub fn downgrade(self) -> RwLockReadGuard<'a, T> {
        let lock = self.lock;
        core::mem::forget(self);
        lock.state.store(1, Ordering::Release);
        RwLockReadGuard {
            lock,
            _not_send: PhantomData,
        }
    }
}

impl<T: ?Sized> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        // SAFETY: 写锁持有期间不存在其他读者或写者。
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for RwLockWriteGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: 写锁持有期间保证对 `data` 的唯一可变访问。
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for RwLockWriteGuard<'_, T> {
    #[poly(inline = 0.9)]
    fn drop(&mut self) {
        self.lock.state.fetch_and(!WRITER_BIT, Ordering::Release);
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockWriteGuard<'_, T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}
