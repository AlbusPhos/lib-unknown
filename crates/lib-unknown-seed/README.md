# lib-unknown-seed

> **aarch64 TRNG**：硬件 `RNDR` 仅在编译期启用 `+rand`（`-C target-feature=+rand`）时使用；未启用时 `trng()` 返回 `None`，随机源回退到计时器/其它熵源，不会在旧内核或裸机上读取 ID 寄存器。

> **Runtime entropy sources for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-seed?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-seed)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-seed?logo=docs.rs)](https://docs.rs/lib-unknown-seed)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-seed)](#开源协议-license)

---

`lib-unknown-seed` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供无标准库、无 libc 的运行时硬件熵采集与种子派生能力（在门面启用 `"rand-seed"` / `"rand"` 时经 `lib_unknown::rand::seed` 导出，亦可在 `"hash"` 的 `"hash-seed"` 特性下使用）。

它通过内联汇编直接读取多架构时间戳/计数器（`probe`）、ASLR 寄存器与栈地址特征、以及硬件 TRNG 指令（`trng`），再经多轮缓存读写抖动与混淆混合生成 64 位与 128 位种子（`seed` / `seed128`）。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-seed = "0.10"
```

基本用法：

```rust
use lib_unknown_seed::{probe, seed, seed128, trng};

fn main() {
    let tick = probe();
    let hw_rand = trng(); // 若 CPU/平台不支持用户态 TRNG，则返回 None
    let s64 = seed();
    let s128 = seed128();
    let _ = (tick, hw_rand, s64, s128);
}
```

## 核心接口

| 函数 | 职责说明 |
|:-----|:---------|
| `probe() -> u64` | 采样硬件计时器并归一到近似 1 GHz（1 tick ≈ 1 ns）：仅 `aarch64` / `loongarch64` / `arm` (v7) 读取硬件频率寄存器（`wasm32` 按 1 GHz 计），其余架构（含 `x86_64` / `x86` / RISC-V / PowerPC）按 2.5 GHz 固定假设换算；未覆盖架构回退为原子递增计数器 |
| `trng() -> Option<u64>` | 采样硬件真随机数指令（x86 `RDSEED`/`RDRAND`、AArch64 `RNDR`、RISC-V `zkr`、POWER9 `darn`、WASI `random`）；RISC-V 需目标启用 `+zkr`、PowerPC64 需启用 `+power9-vector`，未满足编译期条件或平台不支持时返回 `None` |
| `seed() -> u64` | 混合 `probe()`、寄存器/ASLR 签名、`trng()` 与局部 `scratch` 缓冲区挥发性读写抖动生成 64 位种子 |
| `seed128() -> u128` | 组合两次 `seed()` 采样生成 128 位种子 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`；常规桌面/服务器/嵌入式目标零第三方依赖、不链接 libc。
- **支持架构**：
  - 计数器探针：`x86_64`、`x86`、`aarch64`、`arm` (v7)、`riscv64`、`riscv32`、`loongarch64`、`powerpc64`、`powerpc`；其余架构使用软件原子计数器降级。
  - **WebAssembly**：
    - `wasm32-unknown-unknown`：引入 `wasm-bindgen`，通过浏览器 `performance.now()` 采样；
    - `wasm32-wasip1` / `wasm32-wasip2`：引入 `wasi 0.14`（WASI 0.2），读取单调时钟与 `wasi::random`（运行期需宿主提供 `wasi:clocks/monotonic-clock@0.2` 与 `wasi:random/random@0.2` 组件导入）。

## 安全性边界

- 本 crate 面向 PRNG 初始播种、哈希种子盐化等用途；在不支持硬件 `trng()` 的架构或虚拟化/确定性沙箱环境下，熵质量取决于宿主计时器与地址随机化抖动，不能替代操作系统 CSPRNG（如 `getrandom`）用于长期密钥生成。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
