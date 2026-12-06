// SPDX-License-Identifier: MPL-2.0

use lib_unknown_polymorphism::poly;

use core::cell::UnsafeCell;
use core::fmt;
use core::hint;
use core::hint::black_box;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::sync::atomic::{AtomicUsize, Ordering};

// ===================== OnceLock 状态定义 =====================

const INCOMPLETE: usize = 0;
const RUNNING: usize = 1;
const COMPLETE: usize = 2;
const PANICKED: usize = 3;

// ===================== OnceLock =====================

/// 一个只能被成功初始化一次的容器，线程安全。
pub struct OnceLock<T> {
    status: AtomicUsize,
    data: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `status` 原子量负责同步；`data` 仅在状态机确认 COMPLETE 后才会被
// 对外共享（get / call_once / wait 已加 Acquire 屏障）。因此 `T: Send` 时
// 转移所有权、`T: Send + Sync` 时跨线程共享都是安全的。
unsafe impl<T: Send> Send for OnceLock<T> {}
// SAFETY: 同上 —— 除初始化竞态窗口（由状态机独占保护，见 call_once 内注释）
// 外，共享访问仅发生在 COMPLETE 之后，`T: Send + Sync` 保证引用安全。
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}

impl<T> OnceLock<T> {
    /// 创建一个未初始化的 `OnceLock`，可在 const 上下文使用。
    #[poly]
    pub const fn new() -> Self {
        OnceLock {
            status: AtomicUsize::new(INCOMPLETE),
            data: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// 创建一个已经初始化好的 `OnceLock`。
    #[poly(inline = 0.85)]
    pub const fn with_value(value: T) -> Self {
        OnceLock {
            status: AtomicUsize::new(COMPLETE),
            data: UnsafeCell::new(MaybeUninit::new(value)),
        }
    }

    /// 如果尚未初始化，调用 `f` 完成初始化；否则直接返回已有值的引用。
    ///
    /// 多线程同时调用时，只有一个线程真正执行 `f`，其余线程自旋等待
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
    /// - 当 `f` 返回 `Err(e)` 时原样返回该错误（含 `E` 类型对调用方的深层条件）；
    /// - 当此前的初始化曾 panic（中毒）时 panic 而非返回 `Err`。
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
        if let Some(v) = self.get() {
            return Ok(v);
        }
        self.try_call_once_slow(f)
    }

    #[poly(inline = 0.2)]
    fn try_call_once_slow<F, E>(&self, f: F) -> Result<&T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        loop {
            match self.status.compare_exchange(
                INCOMPLETE,
                RUNNING,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => break, // 本线程赢得初始化权
                Err(COMPLETE) => {
                    // SAFETY: 分支条件保证此刻状态为 COMPLETE，数据已初始化。
                    return Ok(unsafe { self.force_get() });
                }
                Err(PANICKED) => {
                    panic!("OnceLock previously poisoned by a panicked initializer")
                }
                Err(RUNNING) => {
                    self.spin_until_settled();
                    continue;
                }
                Err(INCOMPLETE) => continue, // CAS 虚假失败，重试
                Err(_) => unreachable!("invalid OnceLock status"),
            }
        }

        // RAII guard：如果 f() panic，guard 的 Drop 会把状态置为 PANICKED
        let guard = PoisonGuard {
            status: &self.status,
        };

        let value = match f() {
            Ok(v) => v,
            Err(e) => {
                // 正常的业务失败（非 panic）：跳过中毒，允许之后重试
                core::mem::forget(guard);
                self.status.store(INCOMPLETE, Ordering::Release);
                return Err(e);
            }
        };

        // SAFETY: 当前状态为 RUNNING，只有本线程可以访问 data
        unsafe {
            (*self.data.get()).write(value);
        }
        core::mem::forget(guard);

        // Release：保证上面对 data 的写入，在其它线程 Acquire 到 COMPLETE 后可见
        self.status.store(COMPLETE, Ordering::Release);

        // SAFETY: 本线程刚完成写入并置 COMPLETE，数据确定已初始化。
        Ok(unsafe { self.force_get() })
    }

    /// 尝试用 `value` 完成初始化；若已被抢先完成则返回 `Err(value)`。
    ///
    /// 与 [`OnceLock::call_once`] 不同，本方法**从不等待**：
    /// - 若容器已完成初始化，立即返回 `Err(value)`；
    /// - 若其他线程正在执行初始化（`RUNNING`），同样立即返回 `Err(value)`；
    /// - 若此前初始化曾 panic（中毒状态），立即 panic（与 `call_once` 一致）。
    ///
    /// 适合在信号处理、重入路径或延迟敏感场景中做「尽力而为」的一次性发布。
    ///
    /// # Errors
    ///
    /// 容器已被初始化或正被其他线程初始化时返回 `Err(value)`，其中 `value`
    /// 是调用方传入但未被存储的值。
    ///
    /// # Panics
    ///
    /// 若此前初始化闭包 panic 过（中毒状态），本方法会 panic。
    #[poly(inline = 0.85)]
    pub fn set(&self, value: T) -> Result<(), T> {
        // 先抢占 `INCOMPLETE -> RUNNING`：CAS 失败说明已有值或初始化正在进行，
        // 此时不做任何等待，直接把所有权交还调用方。
        match self.status.compare_exchange(
            INCOMPLETE,
            RUNNING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(PANICKED) => panic!("OnceLock previously poisoned by a panicked initializer"),
            Err(_) => return Err(value),
        }

        // SAFETY: 本线程赢得 `INCOMPLETE -> RUNNING`，独占 `data` 的写入权；
        // 随后的 `COMPLETE` Release 发布该写入，读取方以 Acquire 观察到数据。
        unsafe {
            (*self.data.get()).write(value);
        }
        self.status.store(COMPLETE, Ordering::Release);
        Ok(())
    }

    #[poly(inline = 0.85)]
    fn spin_until_settled(&self) {
        loop {
            match self.status.load(Ordering::Acquire) {
                RUNNING => hint::spin_loop(),
                _ => return,
            }
        }
    }

    /// 如果已初始化，返回其引用；否则返回 `None`（不触发初始化，也不等待）。
    #[poly(inline = 0.85)]
    pub fn get(&self) -> Option<&T> {
        match self.status.load(Ordering::Acquire) {
            // SAFETY: 分支条件保证状态为 COMPLETE，数据已初始化。
            COMPLETE => Some(unsafe { self.force_get() }),
            _ => None,
        }
    }

    /// 如果已初始化，返回可变引用。因要求 `&mut self`，不需要原子同步。
    #[poly(inline = 0.85)]
    pub fn get_mut(&mut self) -> Option<&mut T> {
        match *self.status.get_mut() {
            // SAFETY: `&mut self` 独占访问移除了并发可能；状态 COMPLETE
            // 保证数据已初始化。
            COMPLETE => Some(unsafe { self.force_get_mut() }),
            _ => None,
        }
    }

    /// 自旋等待直到初始化完成并返回引用。
    ///
    /// 注意：如果从未有线程调用 `call_once`，本函数会永远自旋。
    ///
    /// # Panics
    /// 若初始化过程 panic 过，本函数会 panic。
    #[poly(inline = 0.85)]
    pub fn wait(&self) -> &T {
        loop {
            match self.status.load(Ordering::Acquire) {
                // SAFETY: 分支条件保证状态为 COMPLETE，数据已初始化。
                COMPLETE => return unsafe { self.force_get() },
                PANICKED => {
                    panic!("OnceLock previously poisoned by a panicked initializer")
                }
                _ => hint::spin_loop(),
            }
        }
    }

    /// 是否已完成初始化。
    #[poly(inline = 0.9)]
    pub fn is_completed(&self) -> bool {
        self.status.load(Ordering::Acquire) == COMPLETE
    }

    /// 消费 `self`，若已初始化则返回内部值。
    #[poly(inline = 0.85)]
    pub fn into_inner(mut self) -> Option<T> {
        match *self.status.get_mut() {
            COMPLETE => {
                let this = ManuallyDrop::new(self);
                // SAFETY: 状态为 COMPLETE，数据已初始化；用 ManuallyDrop
                // 阻止 self 的 Drop 实现再次释放数据，避免二次释放。
                Some(unsafe { core::ptr::read(this.data.get()).assume_init() })
            }
            _ => None,
        }
    }

    #[poly(inline = 0.9)]
    unsafe fn force_get(&self) -> &T {
        // SAFETY: 调用方（本 unsafe fn 的前置条件）必须已保证状态为 COMPLETE，
        // 即数据已初始化。
        unsafe { (*self.data.get()).assume_init_ref() }
    }

    #[poly(inline = 0.9)]
    unsafe fn force_get_mut(&mut self) -> &mut T {
        // SAFETY: 调用方必须已保证状态为 COMPLETE，即数据已初始化，且
        // `&mut self` 保证无别名。
        unsafe { self.data.get_mut().assume_init_mut() }
    }

    /// 仅适用于通过 `with_value` 在编译期就已经完成初始化的实例。
    ///
    /// # Safety
    /// 调用者必须保证 `self` 是通过 [`OnceLock::with_value`] 构造的，
    /// 或者以其他方式保证此刻状态确实是 `COMPLETE`，
    /// 否则会读到未初始化内存，属于 UB。
    #[poly(inline = 0.9)]
    pub const unsafe fn deref_const(&self) -> &T {
        // SAFETY: 本函数 `# Safety` 条件（状态为 COMPLETE）直接传递给
        // [`OnceLock::deref_const`]，由其承担同样的前置保证。
        unsafe { (*self.data.get()).assume_init_ref() }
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
        match self.get() {
            Some(v) => f.debug_tuple("OnceLock").field(v).finish(),
            None => f
                .debug_tuple("OnceLock")
                .field(&format_args!("<uninit>"))
                .finish(),
        }
    }
}

impl<T> Drop for OnceLock<T> {
    #[poly(inline = 0.85)]
    fn drop(&mut self) {
        // &mut self 独占访问，不需要原子操作
        if *self.status.get_mut() == COMPLETE {
            // SAFETY: `&mut self` 独占访问；状态为 COMPLETE 表示数据已初始化，
            // 必须以值语义释放 T。
            unsafe {
                self.data.get_mut().assume_init_drop();
            }
        }
    }
}

/// panic 安全守卫：如果在持有期间发生 unwind，则把状态置为 `PANICKED`。
/// 正常路径需要显式 `mem::forget` 跳过这个行为。
struct PoisonGuard<'a> {
    status: &'a AtomicUsize,
}

impl<'a> Drop for PoisonGuard<'a> {
    #[poly(inline = 0.9)]
    fn drop(&mut self) {
        // panic 路径不追求性能，用 SeqCst 防御潜在的重排序问题
        self.status.store(PANICKED, Ordering::SeqCst);
    }
}
