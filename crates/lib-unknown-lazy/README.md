# lib-unknown-lazy

> **no_std OnceLock / LazyLock primitives for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-lazy?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-lazy)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-lazy?logo=docs.rs)](https://docs.rs/lib-unknown-lazy)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-lazy)](#开源协议-license)

---

`lib-unknown-lazy` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供无标准库、无 `alloc` 依赖的线程安全惰性初始化原语 `OnceLock` 与 `LazyLock`（在门面启用 `"lazy"` feature 时经 `lib_unknown::lazy` 导出）。

通过四态原子状态机（`INCOMPLETE` / `RUNNING` / `COMPLETE` / `PANICKED`）与 RAII 中毒守卫实现多线程互斥初始化：支持可失败初始化（`try_call_once` 返回 `Err` 时回退允许重试），并在初始化闭包发生 panic 时进入中毒状态以保证内存与并发安全。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-lazy = "0.6"
```

基本用法：

```rust
use lib_unknown_lazy::{LazyLock, OnceLock};

static TABLE: LazyLock<[u8; 4]> = LazyLock::new(|| [1, 2, 3, 4]);

fn main() {
    assert_eq!(*TABLE, [1, 2, 3, 4]);

    let cell = OnceLock::new();
    assert_eq!(*cell.call_once(|| 42u32), 42);
    assert_eq!(cell.get(), Some(&42));
}
```

## 核心接口

| 类型 / 方法 | 职责说明 |
|:------------|:---------|
| `OnceLock<T>` | 线程安全单次初始化容器；支持 `const fn new`、`with_value`、`call_once`、`try_call_once`、`get` / `get_mut`、`wait`、`into_inner`、`deref_const` |
| `LazyLock<T, F>` | 基于 `OnceLock` 的延迟求值封装，实现 `Deref` / `DerefMut`；支持 `const fn new`、`with_value`、`force`、`get`、`is_completed`、`deref_const` |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `reproducible` | ❌ | 固定内部 `#[poly]` 过程宏的编译期多态决策，实现可复现构建 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：完全支持 `#![no_std]` 与无 `alloc` 环境；内部仅依赖 `core::sync::atomic` 与 `core::hint::spin_loop()`。

## 安全性边界

- `OnceLock::deref_const` 与 `LazyLock::deref_const` 为 `unsafe fn`，仅限对通过 `with_value` 编译期完成初始化的实例调用；
- 争用期间后发线程执行自旋等待（`spin_loop`），请避免在初始化闭包内长期阻塞或重入自身。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
