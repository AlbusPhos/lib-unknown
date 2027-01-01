# lib-unknown-lock

> **no_std lazy initialization and synchronization primitives for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-lock?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-lock)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-lock?logo=docs.rs)](https://docs.rs/lib-unknown-lock)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-lock)](#开源协议-license)

---

`lib-unknown-lock` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供无标准库、无 `alloc` 依赖的线程安全惰性初始化与同步原语（在门面启用 `"lock"` feature 时经 `lib_unknown::lock` 导出）。

默认（`no_std`）模式下，`OnceLock` / `LazyLock` 通过四态原子状态机（`INCOMPLETE` / `RUNNING` / `COMPLETE` / `PANICKED`）与 RAII 中毒守卫实现多线程互斥初始化；`Mutex` / `RwLock` 基于原子操作与 `core::hint::spin_loop()` 自旋。支持可失败初始化（`try_call_once` 返回 `Err` 时回退允许重试）与**非阻塞** `OnceLock::set`（竞争时立即返回 `Err`，从不等待），并在初始化闭包发生 panic 时进入中毒状态以保证内存与并发安全。

启用 `"std"` feature 后，crate 自动切换为 `std::sync` 包装实现：等待与加锁复用操作系统级阻塞原语（futex / pthread），避免多核竞争下的 CPU 空转；常用运行时锁接口与默认模式保持一致，少数编译期接口与 `const fn` 能力仅在默认（`no_std`）模式提供，详见下文。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-lock = "0.10"
```

基本用法：

```rust
use lib_unknown_lock::{LazyLock, Mutex, OnceLock, RwLock};

static TABLE: LazyLock<[u8; 4]> = LazyLock::new(|| [1, 2, 3, 4]);

fn main() {
    assert_eq!(*TABLE, [1, 2, 3, 4]);

    let cell = OnceLock::new();
    assert_eq!(*cell.call_once(|| 42u32), 42);
    assert_eq!(cell.get(), Some(&42));

    let mutex = Mutex::new(0u32);
    *mutex.lock() += 1;
    assert_eq!(*mutex.lock(), 1);

    let rw = RwLock::new(7u32);
    assert_eq!(*rw.read(), 7);
    *rw.write() = 8;
}
```

## 核心接口

| 类型 / 方法 | 职责说明 |
|:------------|:---------|
| `OnceLock<T>` | 线程安全单次初始化容器；支持 `const fn new`、`with_value`、`call_once`、`try_call_once`、**非阻塞** `set`、`get` / `get_mut`、`wait`、`into_inner` |
| `LazyLock<T, F>` | 基于 `OnceLock` 的延迟求值封装，实现 `Deref` / `DerefMut`；支持 `const fn new`、`force`、`get`、`is_completed` |
| `Mutex<T>` / `MutexGuard<T>` | 互斥锁；支持 `const fn new`、`lock`、`try_lock`、`is_locked`、`get_mut`、`into_inner` |
| `RwLock<T>` / `RwLockReadGuard<T>` / `RwLockWriteGuard<T>` | 读写锁；支持 `const fn new`、`read`、`try_read`、`write`、`try_write`、`get_mut`、`into_inner` |

### `no_std` 模式额外提供的编译期接口

以下接口依赖自旋实现的内部内存布局，`std::sync` 尚未在稳定版公开对应能力，因此仅在未启用 `"std"` 时存在：

| 类型 / 方法 | 职责说明 |
|:------------|:---------|
| `OnceLock::with_value` / `OnceLock::deref_const` | 编译期完成初始化并以 `const` 上下文读取（`std` 模式下 `with_value` 仍存在但不是 `const fn`，`deref_const` 不存在） |
| `LazyLock::with_value` / `LazyLock::deref_const` | 编译期完成初始化的惰性容器（仅 `no_std` 模式） |
| `RwLockWriteGuard::downgrade` | 将独占写锁原子降级为共享读锁（仅 `no_std` 模式） |

`std` 模式下的 `OnceLock::with_value` 仍然可用，但受 `std::sync::OnceLock` 稳定 API 限制不是 `const fn`；`LazyLock::with_value` / `deref_const` 与 `RwLockWriteGuard::downgrade` 在 `std` 模式下不存在。

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `std` | ❌ | 关闭 `no_std`，改用 `std::sync` 的阻塞原语实现 `OnceLock` / `LazyLock` / `Mutex` / `RwLock` |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]` 与无 `alloc` 环境；仅依赖 `core::sync::atomic`、`core::hint::spin_loop()` 与 `core::cell::UnsafeCell`。
- **`std`**：可选启用；启用后使用 `std::sync` 原语阻塞等待，适用于常规桌面 / 服务器环境。

## 安全性边界

- `OnceLock::deref_const`、`LazyLock::deref_const` 为 `unsafe fn`，仅限对通过 `with_value` 编译期完成初始化的实例调用；
- 默认（`no_std`）模式争用期间后发线程执行自旋等待（`spin_loop`），请避免在初始化闭包内长期阻塞或重入自身；
- 常用运行时锁接口（`lock` / `read` / `write` 等）在两种模式下签名一致并直接返回守卫；`std` 包装在遇到锁中毒状态时 panic，而不是返回 `Result`。默认自旋锁没有 RAII 中毒检测，panic 时仅通过守卫的 `Drop` 释放锁。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
