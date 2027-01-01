// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::fmt;
use core::hint::black_box;
use std::sync;

// ===================== OnceLock (std) =====================

/// 复用 [`std::sync::OnceLock`] 的一次性初始化容器。
///
/// 额外的 `phase` 互斥锁 + 条件变量用于提供与 `no_std` 版本一致的中毒与等待语义：
/// 初始化闭包发生 panic 后，后续调用会 panic；`wait()` 会阻塞直到初始化成功
/// （返回引用）或初始化 panic 导致中毒（panic）。
pub struct OnceLock<T> {
    inner: sync::OnceLock<T>,
    phase: sync::Mutex<Phase>,
    ready: sync::Condvar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Uninit,
    Done,
}

const POISONED_MSG: &str = "OnceLock previously poisoned by a panicked initializer";

impl<T> OnceLock<T> {
    /// 创建一个未初始化的 `OnceLock`，可在 const 上下文使用。
    #[poly]
    pub const fn new() -> Self {
        Self {
            inner: sync::OnceLock::new(),
            phase: sync::Mutex::new(Phase::Uninit),
            ready: sync::Condvar::new(),
        }
    }

    /// 创建一个已经初始化好的 `OnceLock`。
    ///
    /// 与 `no_std` 版本不同，受 [`std::sync::OnceLock`] 稳定 API 限制，
    /// 本构造函数不是 `const fn`。
    #[poly(inline = 0.85)]
    pub fn with_value(value: T) -> Self {
        Self {
            inner: sync::OnceLock::from(value),
            phase: sync::Mutex::new(Phase::Done),
            ready: sync::Condvar::new(),
        }
    }

    /// 如果尚未初始化，调用 `f` 完成初始化；否则直接返回已有值的引用。
    ///
    /// 多线程同时调用时，只有一个线程真正执行 `f`，其余线程阻塞等待
    /// 直至初始化完成，然后返回同一个值的引用。
    ///
    /// # Panics
    /// 如果之前的初始化曾经 panic（中毒状态），再次调用会 panic。
    #[poly(inline = 0.85)]
    pub fn call_once<F: FnOnce() -> T>(&self, f: F) -> &T {
        match self.try_call_once(|| Ok::<T, core::convert::Infallible>(black_box(black_box(f)()))) {
            Ok(v) => v,
            Err(never) => match never {},
        }
    }

    /// 与 `call_once` 类似，但允许初始化函数失败。
    ///
    /// 若 `f` 返回 `Err`，`OnceLock` 回退到未初始化状态，允许之后重试。
    /// 若 `f` panic，则进入中毒状态，之后所有调用都会 panic。
    ///
    /// # Errors
    ///
    /// - 当 `f` 返回 `Err(e)` 时原样返回该错误（含 `E` 类型对调用方的深层条件）。
    ///
    /// # Panics
    ///
    /// - `f` 本身 panic 时进入中毒状态；
    /// - 此前初始化已 panic 过（中毒状态）时，本次调用直接 panic。
    #[poly]
    pub fn try_call_once<F, E>(&self, f: F) -> Result<&T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        if let Some(v) = self.inner.get() {
            return Ok(v);
        }
        self.try_call_once_slow(f)
    }

    #[poly(inline = 0.2)]
    fn try_call_once_slow<F, E>(&self, f: F) -> Result<&T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        // 初始化期间持有 `phase` 锁：其他线程阻塞于此；若 `f` panic，
        // 锁在展开时被标记中毒，等待者随之 panic（不会永久阻塞）。
        let mut phase = self
            .phase
            .lock()
            .unwrap_or_else(|_| panic!("{POISONED_MSG}"));

        if let Some(v) = self.inner.get() {
            return Ok(v);
        }

        let value = f()?;
        let _ = self.inner.set(value);
        *phase = Phase::Done;
        self.ready.notify_all();
        match self.inner.get() {
            Some(v) => Ok(v),
            None => unreachable!("OnceLock::set must succeed under the exclusive init lock"),
        }
    }

    /// 尝试用 `value` 完成初始化；若已被抢先完成则返回 `Err(value)`。
    ///
    /// 与 [`OnceLock::call_once`] 不同，本方法从不阻塞等待初始化完成：
    /// 竞争时立即返回 `Err(value)`。实现上通过 `try_lock` 探测内部初始化锁，
    /// 因此与 [`OnceLock::try_call_once`] 的进行中状态互斥。
    ///
    /// # Errors
    ///
    /// 容器已被初始化，或正被其他线程初始化时返回 `Err(value)`，其中 `value`
    /// 是调用方传入但未被存储的值。
    ///
    /// # Panics
    ///
    /// 若此前初始化闭包 panic 过（中毒状态），本方法会 panic，与
    /// [`OnceLock::call_once`] 保持一致。
    #[poly(inline = 0.85)]
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut phase = match self.phase.try_lock() {
            Ok(guard) => guard,
            Err(sync::TryLockError::Poisoned(_)) => panic!("{POISONED_MSG}"),
            Err(sync::TryLockError::WouldBlock) => return Err(value),
        };
        let result = self.inner.set(value);
        if result.is_ok() {
            *phase = Phase::Done;
            self.ready.notify_all();
        }
        result
    }

    /// 如果已初始化，返回其引用；否则返回 `None`（不触发初始化，也不等待）。
    #[poly(inline = 0.85)]
    pub fn get(&self) -> Option<&T> {
        self.inner.get()
    }

    /// 如果已初始化，返回可变引用。
    #[poly(inline = 0.85)]
    pub fn get_mut(&mut self) -> Option<&mut T> {
        self.inner.get_mut()
    }

    /// 阻塞当前线程直到初始化完成并返回引用。
    ///
    /// 若初始化尚未开始（或仅调用过返回 `Err` 的 `try_call_once`），本函数会持续
    /// 阻塞直到后续某次初始化成功或发生 panic 中毒。
    ///
    /// # Panics
    /// 若初始化过程 panic 过（中毒状态），本函数会 panic。
    #[poly(inline = 0.85)]
    pub fn wait(&self) -> &T {
        if let Some(v) = self.inner.get() {
            return v;
        }
        let mut phase = self
            .phase
            .lock()
            .unwrap_or_else(|_| panic!("{POISONED_MSG}"));
        loop {
            if let Some(v) = self.inner.get() {
                return v;
            }
            match *phase {
                Phase::Done => {
                    return self
                        .inner
                        .get()
                        .expect("OnceLock phase Done implies initialized value");
                }
                Phase::Uninit => {
                    phase = self
                        .ready
                        .wait(phase)
                        .unwrap_or_else(|_| panic!("{POISONED_MSG}"));
                }
            }
        }
    }

    /// 是否已完成初始化。
    #[poly(inline = 0.9)]
    pub fn is_completed(&self) -> bool {
        self.inner.get().is_some()
    }

    /// 消费 `self`，若已初始化则返回内部值。
    #[poly(inline = 0.85)]
    pub fn into_inner(self) -> Option<T> {
        self.inner.into_inner()
    }
}

impl<T> Default for OnceLock<T> {
    #[poly(inline = 0.9)]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> From<T> for OnceLock<T> {
    #[poly(inline = 0.9)]
    fn from(value: T) -> Self {
        Self::with_value(value)
    }
}

impl<T: fmt::Debug> fmt::Debug for OnceLock<T> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl<T> From<OnceLock<T>> for Option<T> {
    fn from(lock: OnceLock<T>) -> Self {
        lock.into_inner()
    }
}
