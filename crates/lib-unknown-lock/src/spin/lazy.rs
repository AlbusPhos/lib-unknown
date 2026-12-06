// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::cell::UnsafeCell;
use core::fmt;
use core::hint::black_box;
use core::ops::{Deref, DerefMut};

use super::once::OnceLock;

// ===================== LazyLock =====================

/// 延迟初始化容器：首次解引用时才会调用传入的闭包完成初始化。
///
/// 基于 [`OnceLock`] 实现，线程安全，可以安全地作为 `static` 使用。
pub struct LazyLock<T, F = fn() -> T> {
    once: OnceLock<T>,
    // 只有赢得 OnceLock 初始化权的那个线程才会 take 它，因此这里的并发
    // 访问是安全的（由 OnceLock 内部状态机间接保护）。
    init: UnsafeCell<Option<F>>,
}

// SAFETY: 初始化闭包只会被成功抢占 OnceLock 的那一个线程 take 并调用一次，
// 竞争由 OnceLock 内部的原子状态机保护，因此跨线程共享是安全的。
unsafe impl<T: Send + Sync, F: Send> Sync for LazyLock<T, F> {}
// SAFETY: `F: Send` 允许初始化闭包跨线程传递，`T: Send` 保证值可跨线程转移；
// 二者组合后容器所有权转移是安全的。
unsafe impl<T: Send, F: Send> Send for LazyLock<T, F> {}

impl<T, F: FnOnce() -> T> LazyLock<T, F> {
    /// 创建一个新的 `LazyLock`，可在 const 上下文使用，适合声明为 `static`。
    #[poly(inline = 0.7, cold = 0.05)]
    pub const fn new(f: F) -> Self {
        LazyLock {
            once: OnceLock::new(),
            init: UnsafeCell::new(Some(black_box(f))),
        }
    }

    /// 强制完成初始化（如果尚未完成）并返回内部值的引用。
    ///
    /// # Panics
    ///
    /// - 初始化器曾被消费过（理论上不会发生，防御性断言）时 panic；
    /// - 初始化闭包本身 panic 时，`OnceLock` 进入中毒状态；
    /// - 此前初始化已 panic（中毒状态）时，本次调用 panic。
    #[poly(inline = 0.85)]
    pub fn force(this: &Self) -> &T {
        this.once.call_once(|| {
            #[allow(
                clippy::expect_used,
                reason = "与 std::sync::LazyLock 同构的防御性断言；None 只能表示初始化器被 take 两次，属实现级 bug"
            )]
            let f =
                // SAFETY: 只有赢得 OnceLock 初始化权的那一个线程会执行这个闭包，
                // 因此此刻对 `init` 的访问是独占的。
                unsafe { (*this.init.get()).take() }
                    .expect("LazyLock initializer already consumed");
            f()
        })
    }

    /// 如果已初始化，返回引用；否则返回 `None`（不触发初始化）。
    #[poly(inline = 0.9)]
    pub fn get(this: &Self) -> Option<&T> {
        this.once.get()
    }

    /// 是否已完成初始化。
    #[poly(inline = 0.9)]
    pub fn is_completed(this: &Self) -> bool {
        this.once.is_completed()
    }

    /// 创建一个已完成初始化的 `LazyLock`（可在 const 上下文中使用）。
    #[poly]
    pub const fn with_value(value: T) -> Self {
        LazyLock {
            once: OnceLock::with_value(value),
            init: UnsafeCell::new(None),
        }
    }

    /// 仅适用于通过 [`LazyLock::with_value`] 在编译期就已初始化的实例。
    ///
    /// # Safety
    ///
    /// 调用者必须保证 `self` 是通过 [`LazyLock::with_value`] 构造的，或以其他
    /// 方式保证内部 [`OnceLock`] 此刻确实处于已初始化状态；否则会读取未初始化
    /// 内存，属于未定义行为。
    #[poly(inline = 0.9)]
    pub const unsafe fn deref_const(&self) -> &T {
        // SAFETY: 本函数 `# Safety` 条件（内部 OnceLock 已处于 COMPLETE）
        // 直接传递给 [`OnceLock::deref_const`]，由其承担同样的前置保证。
        unsafe { self.once.deref_const() }
    }
}

impl<T, F: FnOnce() -> T> Deref for LazyLock<T, F> {
    type Target = T;

    #[poly(inline = 0.9)]
    fn deref(&self) -> &T {
        Self::force(self)
    }
}

impl<T, F: FnOnce() -> T> DerefMut for LazyLock<T, F> {
    /// 完成惰性初始化后返回可变引用。
    ///
    /// # Panics
    ///
    /// 若此前的初始化发生过 panic（中毒状态），本调用会 panic；
    /// 首次调用时若初始化闭包 panic，同样进入中毒状态。
    #[poly(inline = 0.85)]
    fn deref_mut(&mut self) -> &mut T {
        Self::force(self);
        #[allow(
            clippy::expect_used,
            reason = "force 已保证完成初始化；None 只能表示初始化器未写状态，属于实现级 bug 的防御性断言"
        )]
        self.once
            .get_mut()
            .expect("LazyLock initialization should have completed")
    }
}

impl<T: fmt::Debug, F> fmt::Debug for LazyLock<T, F> {
    #[poly(inline = 0.85)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.once.get() {
            Some(v) => f.debug_tuple("LazyLock").field(v).finish(),
            None => f
                .debug_tuple("LazyLock")
                .field(&format_args!("<uninit>"))
                .finish(),
        }
    }
}

impl<T: Default> Default for LazyLock<T> {
    #[poly(inline = 0.9)]
    fn default() -> Self {
        LazyLock::new(T::default)
    }
}
