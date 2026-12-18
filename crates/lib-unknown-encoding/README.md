# lib-unknown-encoding

> **hex, base64 and e2612181 encodings for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-encoding?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-encoding)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-encoding?logo=docs.rs)](https://docs.rs/lib-unknown-encoding)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-encoding)](#开源协议-license)

---

`lib-unknown-encoding` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供面向 `no_std` 定容缓冲与可选 `alloc` 堆分配的轻量编解码原语（在门面启用 `"encoding"` 系列 feature 时经 `lib_unknown::encoding` 导出）。

提供十六进制（`hex`）、RFC 4648 标准与 URL-safe `base64`，以及面向空白字符隐写的二值符号按索引扰动编码 `e2612181`。

## 快速开始

添加依赖（默认启用 `encoding` 聚合，含 hex / base64 / e2612181）：

```toml
[dependencies]
lib-unknown-encoding = "0.9"
```

基本用法（示例的 `#[cfg]` 供本 crate 的 doctest 使用，复制到下游项目时可去掉它和空入口）：

```rust
#[cfg(feature = "encoding-hex")]
fn main() {
    use lib_unknown_encoding::hex::{hex_decode, hex_encode};

    let mut encoded = [0u8; 4];
    let (_, n) = hex_encode(b"hi", &mut encoded, false);
    assert_eq!(&encoded[..n], b"6869");

    let mut decoded = [0u8; 2];
    let (_, m) = hex_decode(&encoded[..n], &mut decoded);
    assert_eq!(&decoded[..m], b"hi");
}

#[cfg(not(feature = "encoding-hex"))]
fn main() {}
```

## 核心模块

| 模块 | Feature 要求 | 职责说明 |
|:-----|:-------------|:---------|
| `hex` | `encoding-hex` | 十六进制大小写编解码与长度计算（解码自动跳过非十六进制空白/分隔符） |
| `base64` | `encoding-base64` | RFC 4648 标准与 URL-safe Base64 编解码（支持定容切片与 `alloc` `Vec` 接口） |
| `e2612181` | `encoding-e2612181` | 将每个字节按大端序展开为 8 个二值符号并叠加索引扰动与 `mix8_2612183` 双射置换（默认符号表 `\0\n`） |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `alloc` | ❌ | 为各模块启用返回 `Vec<u8>` / `String` 的堆分配便捷接口 |
| `encoding` | ✅ | 聚合启用 `encoding-hex`、`encoding-base64` 与 `encoding-e2612181` |
| `encoding-hex` | ✅ | 启用 `hex` 模块 |
| `encoding-base64` | ✅ | 启用 `base64` 模块 |
| `encoding-e2612181` | ✅ | 启用 `e2612181` 模块（依赖 `lib-unknown-crypto/crypto-core`） |
| `reproducible` | ❌ | 固定内部 `#[poly]` 编译期多态决策 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`；定容缓冲区接口无需 `alloc` 与 `libc`。

## 安全性边界

- 所有解码器对恶意长度、表外字符与截断输入均保持内存安全且不 panic，按 `(已消耗输入字节, 已写入输出字节)` 截断或跳过非法符号；
- `e2612181` 为格式混淆与隐写编码，**不提供机密性或完整性保护**；
- `e2612181`（及 Feature `encoding-e2612181`）中的 `2612181` 为开发日期编号（`26` 年 `12` 月 `18` 日第 `1` 个同类实现，格式 `年年月月日日X`）。该非标准自研实现**不承诺跨版本稳定**，编码格式与输出可能随版本变化，跨版本传输或持久化数据应固定版本或提供适配层。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
