# lib-unknown-polymorphism

> **Compile-time polymorphism and reproducible randomness proc-macros for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-polymorphism?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-polymorphism)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-polymorphism?logo=docs.rs)](https://docs.rs/lib-unknown-polymorphism)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-polymorphism)](#开源协议-license)

---

`lib-unknown-polymorphism` 是 [`lib-unknown`](https://crates.io/crates/lib-unknown) 的编译期多态过程宏引擎（在门面经 `lib_unknown::polymorphism` 导出）。

宏内部自研实现 `Xoshiro256++` + `SplitMix64` PRNG，无需外部随机数库或 `build.rs`：每次构建默认为每个调用点独立选择内联策略、冷热路径、等价分支与随机常量；当设置环境变量 `POLY_SEED` 或启用 `reproducible` feature 时，所有编译期决策完全固定。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-polymorphism = "0.7"
```

基本用法：

```rust
use lib_unknown_polymorphism::{const_random, poly, poly_branch, poly_select};

#[poly(inline = 0.6, cold = 0.1)]
fn add_obfuscated(x: u64) -> u64 {
    let salt: u64 = const_random!();
    let base = poly_select!(x.wrapping_add(1), (!x).wrapping_neg());
    poly_branch!(
        weight(2) => base.wrapping_add(salt).wrapping_sub(salt),
        weight(1) => (base ^ salt) ^ salt,
    )
}

fn main() {
    assert_eq!(add_obfuscated(41), 42);
}
```

## 核心过程宏

| 宏                | 类型   | 职责说明                                                                                                                     |
|:------------------|:-------|:-----------------------------------------------------------------------------------------------------------------------------|
| `#[poly]`         | 属性宏 | 按概率为函数添加 `#[inline(always)]` / `#[inline(never)]`（默认 `0.4`）与 `#[cold]`（默认 `0.15`）                           |
| `#[poly_attr]`    | 属性宏 | 按 `weight(...) => [...]` 或 `prob(...) => [...]` 规则为条目随机附加任意属性                                                 |
| `poly_branch!`    | 函数宏 | 按 `weight(w) => expr` 权重选取一条分支，未选中的分支进入 `else if false` 完整参与类型、生命周期与借用检查，随后被编译器消除 |
| `poly_select!`    | 函数宏 | 等概率从多个表达式中选取一条执行，其余同样经过完整类型与借用检查                                                             |
| `const_random!`   | 函数宏 | 在编译期生成随机整数或 `bool`（支持 `const_random!()`、`const_random!(Type)`、`const_random!(Type, "salt")`）                |
| `poly_track_env!` | 函数宏 | 在目标 crate 根植入对 `POLY_SEED` 的 `option_env!` 追踪，确保环境变量变化时触发 Cargo 重编译                                 |

## 特性标志 (Feature Flags)

| Feature        | 默认启用 | 说明                                                                                     |
|:---------------|:--------:|:-----------------------------------------------------------------------------------------|
| `reproducible` |    ❌    | 使用固定内部种子（`0x1234_5678_9ABC_DEF0`），使过程宏在无 `POLY_SEED` 时也产出可复现结果 |

## 可复现与调用点隔离机制

- **环境变量优先**：设置 `POLY_SEED=<任意字符串>` 会覆盖默认随机种子与 `reproducible` 固定种子；
- **局部指纹分片**：每个调用点按 `(kind, crate_name, 归一化 token, 调用序号)` 独立派生随机流（忽略空白与 CRLF 转义差异），局部代码或 `#[cfg]` 增删不会扰动无关函数。

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- 仅在编译期依赖 `proc-macro2`、`quote`、`syn`；生成的展开代码不依赖 `std` 或外部运行时 crate，完全兼容 `#![no_std]` 目标。

## 安全性边界

- 编译期多态与 `const_random!` 旨在改变代码布局与降低静态特征/模糊哈希命中率，**不提供密码学密钥保护**；`const_random!` 生成的值在产物二进制中可通过逆向提取。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
