# lib-unknown-hash

> **Lightweight multi-lane hash and fixed-capacity hash map for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-hash?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-hash)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-hash?logo=docs.rs)](https://docs.rs/lib-unknown-hash)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-hash)](#开源协议-license)

---

`lib-unknown-hash` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供 32 字节分块多泳道乘法链哈希器 `Hasher2612181`、128 位轻量模糊哈希 `fh2612241` 与无 `std` / 无 `alloc` 定容开放寻址哈希表 `SHashMap`（在门面启用 `"hash"` 系列 feature 时经 `lib_unknown::hash` 导出）。

内部轮常数通过 `hide_array_lazy!` 在编译期混淆存储、首次使用时还原；在启用 `"hash-seed"` 特性时，`SHashMap::new()` 会调用 `lib-unknown-seed` 动态采样运行时种子以缓解哈希碰撞攻击。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-hash = "0.9"
```

基本用法（默认启用 `"hash"`；示例的 `#[cfg]` 供本 crate 的 doctest 使用，复制到下游项目时可去掉它和空入口）：

```rust
#[cfg(feature = "hash-hashmap")]
fn main() {
    use lib_unknown_hash::{Hasher2612181, hashmap::SHashMap};

    let h = Hasher2612181::hash(b"hello");
    assert_ne!(h, 0);

    let mut map: SHashMap<&str, u32, 16> = SHashMap::with_seed(42);
    assert!(map.insert("answer", 42).is_ok());
    assert_eq!(map.get(&"answer"), Some(&42));
}

#[cfg(not(feature = "hash-hashmap"))]
fn main() {}
```

模糊哈希示例（需 `"hash-fh2612241"`，默认 `"hash"` 聚合已包含）：

```rust
#[cfg(feature = "hash-fh2612241")]
fn main() {
    use lib_unknown_hash::fh2612241::{fh2612241_calc, fh2612241_diff};

    let h1 = fh2612241_calc(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-")
        .unwrap();
    let h2 = fh2612241_calc(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+!")
        .unwrap();
    assert_ne!(h1, h2);
    assert!(fh2612241_diff(h1, h2) > 0);
    assert!(fh2612241_calc(b"short").is_none());
    // 纯重复/短周期输入桶计数退化，与 TLSH TNULL 一致返回 None。
    assert!(fh2612241_calc(&[b'A'; 128]).is_none());
}

#[cfg(not(feature = "hash-fh2612241"))]
fn main() {}
```

## 核心接口

| 导出项 | Feature 要求 | 职责说明 |
|:-------|:-------------|:---------|
| `Hasher2612181` | `hash-core` | 实现 `core::hash::Hasher` 的 4 泳道 32 字节分块哈希器；提供 `new`、`hash`、`hash_with_seed` |
| `BuildHasher2612181` | `hash-core` | 实现 `core::hash::BuildHasher` 的种子构造器 |
| `fh2612241::fh2612241_calc` / `fh2612241_diff` | `hash-fh2612241` | 128 位轻量模糊哈希（5 字节滑窗 + 56 桶四分位 2 位量化 + 长度/分位数比值头；长度 < 32 字节或桶计数退化时返回 `None`）与 `0..=255` 差异度度量 |
| `hashmap::SHashMap<K, V, N>` | `hash-hashmap` | 编译期校验容量 `N` 为非零 2 的幂的线性探测开放寻址表（支持 `insert`/`get`/`remove`） |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `hash` | ✅ | 聚合启用 `hash-core`、`hash-fh2612241`、`hash-hashmap` 与 `hash-seed` |
| `hash-core` | ✅ | 启用 `Hasher2612181` 与 `BuildHasher2612181` |
| `hash-fh2612241` | ✅ | 启用 128 位轻量模糊哈希模块 `fh2612241`（蕴含 `hash-core`） |
| `hash-hashmap` | ✅ | 启用 `SHashMap` 定容哈希表（蕴含 `hash-core`） |
| `hash-seed` | ✅ | 使 `SHashMap::new()` 使用 `lib-unknown-seed` 动态播种（蕴含 `hash-hashmap`） |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`，无 `alloc` 与 `libc` 依赖。

## 安全性边界

- `Hasher2612181` 为非密码学哈希，不得用于签名、MAC 或口令存储；
- `Hasher2612181` / `BuildHasher2612181` 中的 `2612181` 为开发日期编号（`26` 年 `12` 月 `18` 日第 `1` 个同类实现，格式 `年年月月日日X`）。该非标准自研实现**不承诺跨版本稳定**，哈希算法与输出结果可能随版本变化，持久化校验值或跨版本协议须固定版本或提供转换层；
- `fh2612241` 为轻量模糊哈希，不是密码学哈希；`2612241` 为开发日期编号（`26` 年 `12` 月 `24` 日第 `1` 个同类实现），该非标准自研实现的输出与量化参数**不承诺跨版本稳定**，持久化摘要或跨版本比较须固定版本或提供转换层。纯重复、短周期等低多样性输入的桶计数退化时会返回 `None`（语义对应 TLSH 的 `TNULL`），不产生摘要；
- `SHashMap` 面向泛型 `K`/`V`，`Drop` 时不会对其做按位清零；存储敏感数据时请配合 `lib-unknown-types` 中的擦除式容器使用。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
