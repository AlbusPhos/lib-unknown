# lib-unknown-rand

> **no_std entropy sources and PRNG families for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-rand?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-rand)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-rand?logo=docs.rs)](https://docs.rs/lib-unknown-rand)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-rand)](#开源协议-license)

---

`lib-unknown-rand` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供统一的随机数 trait、全局/线程级随机源与四族纯 Rust PRNG 实现（在门面启用 `"rand"` 系列 feature 时经 `lib_unknown::rand` 导出）。

支持 `SplitMix64`（单线程与原子共享）、`CWG`（`Cwg64` / `Cwg128` / `Cwg128x64`）、`Xoshiro`（xoshiro256 / xoroshiro128 `++`/`**`）与 `ChaCha`（8 / 12 / 14 / 20 轮），并转发 `lib-unknown-seed` 的微架构硬件熵源。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-rand = "0.10"
```

基本用法（默认启用 `"rand"` 聚合；示例的 `#[cfg]` 供本 crate 的 doctest 使用，复制到下游项目时可去掉它和空入口）：

```rust
#[cfg(all(feature = "rand-core", feature = "rand-cwg", feature = "rand-seed"))]
fn main() {
    use lib_unknown_rand::core::{choose, random, random_bool, random_bytes, random_range};

    let x: u64 = random();
    let y: f64 = random_range(0.0..1.0);
    let key: [u8; 16] = random_bytes();
    let coin = random_bool(0.5);
    let pick = choose(&[1u8, 2, 3]);
    let _ = (x, y, key, coin, pick);
}

#[cfg(not(all(feature = "rand-core", feature = "rand-cwg", feature = "rand-seed")))]
fn main() {}
```

## 核心模块与接口

| 模块 / 导出项 | Feature 要求 | 职责说明 |
|:--------------|:-------------|:---------|
| `seed` | `rand-seed` | 转发 `lib-unknown-seed`（`probe`、`trng`、`seed`、`seed128`） |
| `core` | `rand-core` | `Seed128` / `RngCore` / `Rng` trait，全局便捷函数（`random`、`random_range`、`random_bytes`、`random_bool`、`choose`、`shuffle` 等） |
| `rngs::splitmix64` | `rand-splitmix64` | `SplitMix64` 与 `SplitMix64Atomic`（支持 64 位原子的平台无锁，其余 32 位目标使用原子自旋锁） |
| `rngs::cwg` | `rand-cwg` | `Cwg64`、`Cwg128` 与 `Cwg128x64` 非线性步进 PRNG |
| `rngs::xoshiro` | `rand-xoshiro` | `Xoshiro256PlusPlus`、`Xoshiro256StarStar`、`Xoroshiro128PlusPlus`、`Xoroshiro128StarStar` |
| `rngs::chacha` | `rand-chacha` | `ChaCha8` / `ChaCha12` / `ChaCha14` / `ChaCha20` |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `std` | ❌ | 启用标准库并蕴含 `alloc`；同时启用 `rand-cwg` 时全局默认接口切换为 `thread_local!` 每线程独立 `Cwg128x64`，否则（包括 `no_std`）回退为原子 `SplitMix64Atomic` |
| `alloc` | ❌ | 为 `Rng` 启用依赖 `Vec` 的分配辅助方法 |
| `rand` | ✅ | 聚合启用 `rand-default`、`rand-chacha`、`rand-xoshiro`、`rand-cwg` |
| `rand-default` | ✅ | 聚合启用 `rand-seed`、`rand-core`、`rand-cwg` |
| `rand-seed` | ✅ | 启用运行时硬件熵源 `lib-unknown-seed` |
| `rand-core` | ✅ | 启用核心 trait 与全局便捷接口 |
| `rand-splitmix64` / `rand-cwg` | ✅ | 启用 SplitMix64 和 CWG 生成器 |
| `rand-chacha` / `rand-xoshiro` | ✅ | ChaCha 和 Xoshiro 生成器（由 `rand` 聚合启用） |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`，不依赖 `alloc` 与 `libc`。
- **WASM**：支持 `wasm32-unknown-unknown` 与 WASI 0.2（通过 `rand-seed` 中的条件依赖获取时间熵）。

## 安全性边界

- `SplitMix64`、`CWG`、`Xoshiro` 属于非密码学 PRNG，禁止用于密钥派生或签名；
- 需要密码学强度流生成器时应显式使用 `ChaCha20` 并配合高质量外部/硬件种子。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
