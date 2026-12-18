# lib-unknown-opaque

> **Compile-time randomized opaque predicates and verification helpers for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-opaque?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-opaque)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-opaque?logo=docs.rs)](https://docs.rs/lib-unknown-opaque)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-opaque)](#开源协议-license)

---

`lib-unknown-opaque` 是 [`lib-unknown`](https://crates.io/crates/lib-unknown) 的不透明谓词子 crate，可在完整 `#![no_std]` 环境下工作（启用门面 `"opaque"` feature 时经 `lib_unknown::opaque` 导出）。

每个 `opaque_*!` 宏在编译期通过 `const_random!` 与 `poly_branch!` 随机选取一条数学恒真或恒假谓词分支，返回带校验头和滚动 nonce 掩码的 `u64` 令牌；调用方再经 `verify` 或 `verify_with` 系列函数还原布尔结果并完成抗优化分发，防止静态分析或编译器轻易将条件折叠为常量。另可经 `token_and` / `token_or` 在不短路的情况下聚合一组令牌的布尔结果，再统一还原。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-opaque = "0.9"
```

基本用法：

```rust
use lib_unknown_opaque::{opaque_true, verify_with};

fn main() {
    let mut out = 0u32;
    verify_with(
        opaque_true!(42),
        &mut out,
        |out| *out = 1,
        |out| *out = 2,
    );
    assert_eq!(out, 1);
}
```

## 核心接口与谓词层级

### 不透明谓词宏

所有谓词宏均接受可选的 `u64` 输入（如 `opaque_true!(val)`）；省略时自动使用 `const_random!()` 生成。返回的 `u64` 必须交给校验接口还原，直接比较数值本身没有意义。

| 层级 | 恒真 / 恒假宏 | 典型耗时 | 覆盖算法与适用位置 |
|:-----|:--------------|:---------|:-------------------|
| `fast` | `opaque_true_fast!` / `opaque_false_fast!` | ~10–120 ns | MBA 恒等式、斐波那契 GCD、奇平方模 8、佩尔方程；适合高频热路径与循环内部 |
| `medium` | `opaque_true_medium!` / `opaque_false_medium!` | ~60–1000 ns | 卡普雷卡尔 6174、考拉兹收敛、拉格朗日四平方和、4k+3 两平方和；适合常规业务分支 |
| `heavy` | `opaque_true_heavy!` / `opaque_false_heavy!` | ~1.2–4.5 µs | 相邻立方间质数、有界哥德巴赫分解；适合初始化、鉴权与解密入口等关键校验点 |
| `mixed` | `opaque_true!` / `opaque_false!` | 加权混合 | 默认入口，按 `fast : medium : heavy = 4 : 2 : 1` 概率随机抽取全量谓词 |

### 校验分发与工具接口

| 模块 / 导出项 | 职责说明 |
|:--------------|:---------|
| `verify(r)` | 解码并校验掩码令牌，返回 `Result<(bool, (u8, u8))>`：首项为布尔值，次项为 `mask` 输入的 16 位摘要 `(o 全字折叠高 8 位, o 原始低 8 位)`；校验头遭篡改时返回 `ErrType::DataTampered`。只关心结果时用 `.0` 取布尔值 |
| `token_and(&[u64])` / `token_or(&[u64])` | 对一组令牌归约求与 / 或并重新签发聚合令牌：逐一校验全部令牌（布尔维度不短路），摘要逐字节异或累积；空切片返回 `ErrType::EmptyInput`，任一令牌被篡改则于首个失败处返回 `ErrType::DataTampered` |
| `verify_with_true` / `verify_with_false` | 单分支校验分发（校验失败则进入自旋阻断，防止攻击者篡改令牌跳过判断） |
| `verify_with(r, i, tf, ff)` | 同构双分支校验分发，依据还原的布尔值调用 `tf` 或 `ff` |
| `cfg_if!` / `cfg_match!` | 基于函数指针表的抗优化运行时分发宏（支持非 `Copy` 捕获值） |
| `utils` | 确定性 Miller–Rabin `is_prime`、`isqrt`、`fib_u64`、`gcd_u32` / `gcd_u64`、`inv_mul64` 与令牌 `mask` |
| `calc` | `fast` / `medium` / `heavy` 三层底层谓词函数集合 |

聚合多个谓词令牌后再统一校验（任一为假则聚合结果为假；摘要为各输入摘要的逐字节异或）：

```rust
use lib_unknown_opaque::{mask, token_and, verify};

fn main() {
    let a = mask(42, true);
    let b = mask(7, true);
    let (value, _digest) = verify(token_and(&[a, b]).unwrap()).unwrap();
    assert!(value);
}
```

> **迁移提示**：旧版本 `verify` 返回 `Result<bool>`，现返回 `Result<(bool, (u8, u8))>`——将原有 `verify(r).unwrap()` 布尔判断改为 `verify(r).unwrap().0`；校验头由 14 位扩至 18 位，旧格式令牌不兼容，须以新格式重新签发。

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `reproducible` | ❌ | 固定过程宏随机种子，使谓词选择与掩码生成在不同构建间保持一致；也可通过环境变量 `POLY_SEED` 固定 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]` 且不依赖 `alloc` 与 `libc`。
- **架构兼容**：`cfg_if!` / `cfg_match!` 在 `x86` / `x86_64` 使用内联汇编查表，在其余目标架构自动回退到 `read_volatile` 查表。

## 安全性边界

- 不透明谓词仅用于提升逆向与静态符号执行分析成本，**不构成密码学级密钥保护**；
- `verify` 返回的第二项仅为 `mask` 输入 `o` 的 16 位有损摘要（全字折叠 + 低字节）：它会泄漏输入的低字节信息且存在大量碰撞，只适用于上述令牌聚合语境，**不得用作密码学指纹或机密数据的比较依据**；
- `verify_with*` 在检测到令牌被篡改（`ErrType::DataTampered`）时会进入 `spin_loop()` 死循环，直接面向不可信输入的容错路径请使用 `verify()` 并显式处理 `Result`。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
