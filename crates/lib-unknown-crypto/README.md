# lib-unknown-crypto

> **密钥/Nonce 长度**：ChaCha20 使用严格长度校验（密钥/nonce 长度不符返回 `InvalidKeyLength`，不补零或截断）；AAC2612181/AAC2612182 使用宽松模式（密钥不足时高位补 `0`，超出时截断）；ChaCha20 块计数器超限返回 `CounterOverflow`。`AAC2612182` 亦提供 64 字节块密码原语。

> **ChaCha20, AAC2612181 obfuscation ciphers and cryptographic primitives for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-crypto?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-crypto)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-crypto?logo=docs.rs)](https://docs.rs/lib-unknown-crypto)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-crypto)](#开源协议-license)

---

`lib-unknown-crypto` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供纯 Rust、`no_std` 的流加密、自定义混淆密码与底层代数原语（在门面启用 `"crypto"` 系列 feature 时经 `lib_unknown::crypto` 导出）。

包含 RFC 8439 标准 ChaCha20 实现、面向软件保护与抗符号执行的 AAC2612181 / AAC2612182 混淆密码族，以及基于 IEEE-754 浮点代数重构的循环移位 / 异或替身算子与可逆置换原语。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-crypto = "0.10"
```

基本用法（默认启用 `"crypto"` 聚合（含 `"crypto-chacha20"`）；示例的 `#[cfg]` 供本 crate 的 doctest 使用，复制到下游项目时可去掉它和空入口）：

```rust
#[cfg(feature = "crypto-chacha20")]
fn main() {
    use lib_unknown_crypto::chacha20::chacha20_0;

    let mut buf = *b"hello world";
    let key: &[u8; 32] = &[0u8; 32];
    let nonce: &[u8; 12] = &[0u8; 12];
    chacha20_0(&mut buf, key, nonce).unwrap();
    chacha20_0(&mut buf, key, nonce).unwrap();
    assert_eq!(&buf, b"hello world");
}

#[cfg(not(feature = "crypto-chacha20"))]
fn main() {}
```

## 核心模块

| 模块 | Feature 要求 | 职责说明 |
|:-----|:-------------|:---------|
| `core` | `crypto-core` | `boxs`（S/P 置换盒与 `DYB`）、`inv_mul`、`mix` / `mix2612183` 可逆混合族、`padding`（PKCS#7 / ISO 7816-4）、`rotate` / `xor` 浮点替身算子、`rp2612181` 伪随机置换、`shuffle_with` |
| `chacha20` | `crypto-chacha20` | RFC 8439 ChaCha20 流加密（标准形态 + 编译期多态替身形态） |
| `aac2612181` | `crypto-aac2612181` | AAC2612181 第一代字节级 CFB 链式混淆密码：`aac2612181` / `iaac2612181`（完整版，动态 P/S 盒）、`aac2612181_no_s` / `iaac2612181_no_s`（无 S 盒，保留动态 P 盒）、`aac2612181_no_ps` / `iaac2612181_no_ps`（无 P/S 盒）及对应逆变换 |
| `aac2612182` | `crypto-aac2612182` | AAC2612182 64 字节分组混淆密码（32 字节密钥、64 位 nonce、PKCS#7 对齐） |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `crypto` | ✅ | 聚合启用 `crypto-core`、`crypto-aac2612181`、`crypto-aac2612182` 与 `crypto-chacha20` |
| `crypto-core` | ✅ | 启用基础置换、填充、混洗与浮点替身原语（由 `crypto-chacha20` 启用） |
| `crypto-chacha20` | ✅ | 启用 ChaCha20 模块 |
| `crypto-aac2612181` | ✅ | 启用 AAC2612181 字节级混淆模块 |
| `crypto-aac2612182` | ✅ | 启用 AAC2612182 分组混淆模块 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：完全支持 `#![no_std]` 且零 `alloc` 与 `libc` 依赖。

## 安全性边界

- **ChaCha20** 遵循 RFC 8439，但多态替身与浮点分支仅用于改变静态特征，未对所有平台目标做恒定时间汇编验证；
- **AAC2612181 / AAC2612182** 是面向软件保护与逆向/符号执行对抗的**自定义混淆密码**，明确**不保证侧信道安全**，不应替代经过密码学同行评审的标准认证加密（如 AEAD）用于高安全网络通信；
- `AAC2612181` / `AAC2612182` / `mix2612183` / `rp2612181`（及其对应函数、模块）中的 `261218x` 为开发日期编号（`26` 年 `12` 月 `18` 日开发的实现，尾号用于区分同一天开发的同一类算法，格式 `年年月月日日X`）。这类非标准自研实现**不承诺跨版本稳定**，密文格式、输出结果与 API 可能随版本变化；跨版本持久化或通信应固定版本或通过适配层转换。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
