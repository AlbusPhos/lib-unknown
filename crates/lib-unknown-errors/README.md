# lib-unknown-errors

> **Unified error type and macros for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-errors?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-errors)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-errors?logo=docs.rs)](https://docs.rs/lib-unknown-errors)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-errors)](#开源协议-license)

---

`lib-unknown-errors` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 工作区提供统一的错误类型（`Error` / `ErrType` / `Result`）、链式上下文 trait（`Context`）及构造宏（`err!`、`bail!`、`ensure!`），在门面中经 `lib_unknown::errors` 导出，保证全库错误语义、`Display` 格式与模块溯源一致。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-errors = "0.7"
```

基本用法：

```rust
use lib_unknown_errors::{Context, ErrType, Error, Result};

fn check_len(len: usize, max: usize) -> Result<usize> {
    if len > max {
        return Err(Error::new(
            module_path!(),
            ErrType::CapacityExceeded { requested: len, max },
        ));
    }
    Ok(len)
}

fn main() {
    let err = check_len(8, 4).context("failed to validate packet").unwrap_err();
    assert_eq!(err.err_type(), ErrType::CapacityExceeded { requested: 8, max: 4 });
    assert_eq!(err.context(), Some("failed to validate packet"));
}
```

## 核心接口

| 导出项 | 职责说明 |
|:-------|:---------|
| `Error` | 携带模块路径、调用位置（`#[track_caller]`）、`ErrType` 与可选上下文的统一错误结构体 |
| `ErrType` | 覆盖缓冲区/编码/密码/系统调用/并发/校验等场景的标准错误分类枚举 |
| `Result<T, E = Error>` | 全库默认错误返回别名 |
| `Context` | 为 `core::result::Result` 提供 `.context("...")`（零分配）与 `.with_context(\|\| ...)` 链式上下文附加 |
| `err!` / `bail!` / `ensure!` | 按当前 `module_path!()` 快速构造错误、提前返回与条件断言宏 |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `alloc` | ❌ | 启用堆分配上下文（`String`），支持任意长度的动态格式化上下文；未启用时动态文本截断为最多 62 字节内联栈缓冲（纯字面量永远零分配） |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]` 且零第三方依赖、不依赖 `alloc`。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
