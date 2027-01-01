# lib-unknown-errors

> **Unified error type and macros for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-errors?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-errors)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-errors?logo=docs.rs)](https://docs.rs/lib-unknown-errors)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-errors)](#开源协议-license)

---

`lib-unknown-errors` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 工作区提供统一的错误类型（`Error` / `ErrType` / `Result` / `DecodedStr`）、链式上下文 trait（`Context`）及构造与编码宏（`err!`、`bail!`、`ensure!`、`enc_str!`），在门面中经 `lib_unknown::errors` 导出，保证全库错误语义、`Display` 格式与模块溯源一致。`err!` / `bail!` / `ensure!` 的模块路径、纯静态字面量上下文与 `ensure!` 条件后缀以及 `enc_str!` 编码路径在编译期编码，显示、比较与哈希时流式解码；显式 `Error::new_with_static_context` / `Error::with_static_context` / `ErrorMessage::from_static` 仍直接保存明文 `&'static str`。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-errors = "0.10"
```

基本用法：

```rust
use lib_unknown_errors::{enc_str, Context, ErrType, Error, Result};

fn check_len(len: usize, max: usize) -> Result<usize> {
    if len > max {
        return Err(Error::new(
            enc_str!(module_path!()),
            ErrType::CapacityExceeded { requested: len, max },
        ));
    }
    Ok(len)
}

fn main() {
    let err = check_len(8, 4).context("failed to validate packet").unwrap_err();
    assert_eq!(err.err_type(), ErrType::CapacityExceeded { requested: 8, max: 4 });
    assert_eq!(err.context().as_deref(), Some("failed to validate packet"));
}
```

## 核心接口

| 导出项 | 职责说明 |
|:-------|:---------|
| `Error` | 携带编码后的模块路径、调用位置（`#[track_caller]`）、`ErrType` 与可选上下文的统一错误结构体；`module()` / `context()` 返回解码视图 `DecodedStr` |
| `ErrType` | 覆盖缓冲区/编码/密码/系统调用/并发/校验等场景的标准错误分类枚举 |
| `Result<T, E = Error>` | 全库默认错误返回别名 |
| `DecodedStr` | 解码后文本的只读视图；`alloc` 下持有完整 `String`，无 `alloc` 下内联保存最多 255 字节（按 UTF-8 字符边界截断） |
| `Context` | 为 `core::result::Result` 提供 `.context("...")`、`.encoded_context(enc_str!("..."))` 与 `.with_context(\|\| ...)` 链式上下文附加；首次附加且未启用 `alloc` 时零分配，已有上下文串联在启用 `alloc` 时会分配 `String` |
| `err!` / `bail!` / `ensure!` | 按当前 `module_path!()` 快速构造错误、提前返回与条件断言宏；模块路径、纯静态字面量上下文与 `ensure!` 条件后缀在编译期编码 |
| `enc_str!` | 编译期将字符串字面量编码为 `&'static [u8]`，供 `Error::new`、`encoded_context` 等接口使用 |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `alloc` | ❌ | 启用堆分配上下文（`String`），支持任意长度的动态格式化上下文与完整 `DecodedStr` 解码；未启用时动态文本截断为最多 62 字节内联栈缓冲（无已有上下文的单次字面量附加零分配），`DecodedStr` 截断为最多 255 字节 |

静态字面量上下文（`err!` / `bail!` / `ensure!` 纯字面量路径）、模块路径与 `ensure!` 条件后缀通过 `enc_str!` 在编译期编码，避免明文进入 `.rodata`；这只做混淆而非加密。显式 `Error::new_with_static_context` / `Error::with_static_context` / `ErrorMessage::from_static` 直接保存明文 `&'static str`；动态格式化字符串、`Context::context` 的明文消息、`ErrType` 内置文本与 `Location` 源文件路径仍可能以明文出现。

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]` 且零第三方依赖、不依赖 `alloc`。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
