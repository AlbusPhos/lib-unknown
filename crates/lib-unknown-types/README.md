# lib-unknown-types

> **Wiping stack/heap byte, str and CStr containers for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-types?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-types)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-types?logo=docs.rs)](https://docs.rs/lib-unknown-types)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-types)](#开源协议-license)

---

`lib-unknown-types` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供在销毁与搬运时自动执行 `volatile` 擦除的定容安全内存容器（在门面启用 `"types"` 系列 feature 时经 `lib_unknown::types` 导出）。

包含栈上（`StackBuffer` / `StackBytes` / `StackStr` / `StackCStr`）与堆上（`HeapBuffer` / `HeapBytes` / `HeapStr` / `HeapCStr`，需 `"alloc"`）两套实现，提供常量时间比较（`ct_eq`）、宽位宽字节序视图与源缓冲自动清零的 `TryFrom` 转换。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-types = "0.10"
```

基本用法（默认启用 `"types"`；示例的 `#[cfg]` 供本 crate 的 doctest 使用，复制到下游项目时可去掉它和空入口）：

```rust
#[cfg(feature = "types-buffer")]
fn main() {
    use lib_unknown_types::buffer::StackBytes;

    let mut secret = StackBytes::<32>::new();
    secret.extend_from_slice(b"sensitive payload").unwrap();
    assert!(secret.ct_eq(b"sensitive payload"));

    secret.wipe_data();
    assert!(secret.is_empty());
}

#[cfg(not(feature = "types-buffer"))]
fn main() {}
```

## 核心模块与类型

| 模块     | Feature 要求   | 核心导出                                                                                               | 职责说明                                                                                   |
|:---------|:---------------|:-------------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------|
| `buffer` | `types-buffer` | `Buffer`、`StackBuffer`、`StackBytes`、`HeapBuffer`、`HeapBytes`、`volatile_zero`、`ZeroablePrimitive`、`FixedWidthPrimitive` | 多位宽（`u8`–`u128`）擦除式定容字节/整数容器与常量时间比较 `ct_eq`；跨类型字节流/端序转换仅接受固定位宽类型（排除 `usize` / `isize`） |
| `str`    | `types-str`    | `Str`、`StackStr`、`HeapStr`                                                                           | 保证内部恒为合法 UTF-8 的擦除式定容字符串容器，解析失败时仍清零源缓冲                      |
| `cstr`   | `types-cstr`   | `CStr`、`StackCStr`、`HeapCStr`                                                                        | 恒以 `\0` 结尾、容量 `N` 含 NUL 位且 `N >= 1`（`N == 0` 时 `new()` panic）、可直接传入系统调用的 C 字符串容器（允许非 UTF-8 字节） |

## 特性标志 (Feature Flags)

| Feature        | 默认启用 | 说明                                                                  |
|:---------------|:--------:|:----------------------------------------------------------------------|
| `alloc`        |    ❌    | 为已启用的容器模块提供分配支持（需同时启用 `types-buffer`；`HeapStr` / `HeapCStr` 还需对应模块特性；仅启用 `alloc` 不会自动启用模块） |
| `types`        |    ✅    | 聚合启用 `types-buffer`、`types-str` 与 `types-cstr`                  |
| `types-buffer` |    ✅    | 启用 `buffer` 模块                                                    |
| `types-str`    |    ✅    | 启用 `str` 模块（蕴含 `types-buffer`）                                |
| `types-cstr`   |    ✅    | 启用 `cstr` 模块（蕴含 `types-buffer`）                               |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`；栈容器无需 `alloc` 与 `libc`。

## 安全性边界

- 容器在 `Drop`、`wipe_data`、`truncate`（被丢弃尾部）、`pop`（被移除槽位）、`push`（入参副本）及 `TryFrom` 跨容器搬运时，均通过 `volatile_zero` 对实际受影响区间/槽位与源缓冲执行防死存储消除清零；定容容器初始化时整块存储已全零，不存在扩容；未使用尾部不会被原地变更逐字节重写（具体范围见各方法文档）；
- `ct_eq` 仅对等长内容执行常量时间比较；长度不等时提前返回 `false`，不隐藏长度差异；
- `ZeroablePrimitive` 为封闭（Sealed）`unsafe trait`，外部 crate 不可实现；
- 若通过移动语义或引用将明文拷贝至标准容器（如 `Vec`/`String`），外部副本不受本 crate 擦除生命周期管理。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
