# lib-unknown

> **A no_std library with compile-time randomized system calls, random number generation, cryptography, and encoding.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown?logo=docs.rs)](https://docs.rs/lib-unknown)
[![CI](https://img.shields.io/github/actions/workflow/status/AlbusPhos/lib-unknown/ci.yml?label=CI&logo=githubactions&logoColor=white)](https://github.com/AlbusPhos/lib-unknown/actions)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持-platform-support)
[![Type](https://img.shields.io/badge/Type-Library-informational)](#快速开始-quick-start)
[![Downloads](https://img.shields.io/crates/d/lib-unknown?color=blue)](https://crates.io/crates/lib-unknown)
[![License](https://img.shields.io/crates/l/lib-unknown)](#开源协议-license)

---

`lib-unknown` 是一个纯 Rust 实现的底层工具库，不依赖标准库与 libc，可完整在 `no_std`
环境下工作。它把裸系统调用、多源熵随机数、ChaCha20 / MSE 混淆原语、擦除式内存容器、
编译期数据混淆与轻量编码集中在同一套细粒度 Feature 之下。库的默认构建不引入任何
`crates.io` 依赖，面向对二进制体积、运行环境与静态特征敏感的场景。所有敏感容器在销毁时
都会对整块存储执行 `volatile` 清零，并在需要时提供常量时间比较与原地擦除接口。

## 目录

- [快速开始](#快速开始-quick-start)
- [设计哲学](#设计哲学-design-philosophy)
- [工作区架构](#工作区架构-workspace-architecture)
- [API 预览](#api-预览-api-overview)
- [适用场景](#适用场景-when-to-use)
- [特性标志](#特性标志-feature-flags)
- [平台与环境支持](#平台与环境支持-platform-support)
- [安全性](#安全性-security)
- [贡献](#贡献-contributing)
- [变更日志](#变更日志-changelog)
- [开源协议](#开源协议-license)

---

## 快速开始 (Quick Start)


添加依赖：

```bash
cargo add lib-unknown
```

或在 `Cargo.toml` 中手动添加：

```toml
[dependencies]
lib-unknown = "0.7"
```

基本用法（默认特性已包含 `types`）：

```rust
#[cfg(feature = "types")]
fn main() {
    use lib_unknown::types::buffer::StackBytes;

    let mut packet = StackBytes::<32>::new();
    packet.extend_from_slice(b"sensitive payload").unwrap();
    assert!(packet.ct_eq(b"sensitive payload"));

    // 作用域结束或显式调用：整块容量 volatile 清零
    packet.wipe_data();
    assert!(packet.is_empty());
}

#[cfg(not(feature = "types"))]
fn main() {}
```

更多场景：

#### 编译期数据混淆

```rust
fn main() {
    let hidden = lib_unknown::hide_array!(
        u64,
        [0x1122_3344_5566_7788, 0x9900_aabb_ccdd_eeff]
    );
    assert_eq!(hidden[0], 0x1122_3344_5566_7788);
}
```

#### 不透明谓词（需 `"opaque"` Feature）

```rust
#[cfg(feature = "opaque")]
fn main() {
    use lib_unknown::opaque::{opaque_true, verify_with};

    let mut out = 0u32;
    verify_with(opaque_true!(42), &mut out, |out| *out = 1, |out| *out = 2);
    assert_eq!(out, 1);
}

#[cfg(not(feature = "opaque"))]
fn main() {}
```

#### ChaCha20（RFC 8439 兼容，需 `"crypto"` Feature）

```rust
#[cfg(feature = "crypto")]
fn main() {
    use lib_unknown::crypto::chacha20::chacha20_0;

    let mut buf = *b"hello world";
    let key: &[u8; 32] = &[0u8; 32];
    let nonce: &[u8; 12] = &[0u8; 12];
    chacha20_0(&mut buf, key, nonce).unwrap();
}

#[cfg(not(feature = "crypto"))]
fn main() {}
```

#### 随机数（需 `"rand"` Feature）

```rust
#[cfg(feature = "rand")]
fn main() {
    use lib_unknown::rand::core::{random,random_range,random_bytes,random_bool,choose};
    
    let x: u64 = random();
    let y: f64 = random_range(0.0..1.0);
    let key: [u8; 16] = random_bytes();
    let coin = random_bool(0.5);
    let pick = choose(&[1u8, 2, 3]);
    let _ = (x, y, key, coin, pick);
}

#[cfg(not(feature = "rand"))]
fn main() {}
```

#### 裸系统调用（以 Linux 为例，`"sys"` + `"sys-unix"` 提供带 errno 映射的高层封装；裸 `syscall0`–`syscall6` 在受支持目标上无需额外 feature）

```rust
#[cfg(all(feature = "sys", feature = "sys-unix", target_os = "linux"))]
fn main() {
    use lib_unknown::sys::unix::syscall::sys_getpid;

    let pid = sys_getpid();
    assert!(pid > 0);
}

#[cfg(not(all(feature = "sys", feature = "sys-unix", target_os = "linux")))]
fn main() {}
```

#### 空白编码 HB2（需 `"encoding"` Feature）

```rust
#[cfg(feature = "encoding")]
fn main() {
    use lib_unknown::encoding::hb2::{DEFAULT_TABLE, hb2_decode, hb2_encode};

    let mut encoded = [0u8; 16];
    let (_, n) = hb2_encode(b"hi", &mut encoded, DEFAULT_TABLE);
    assert_eq!(n, 16); // 每字节展开为 8 个二值符号（含按索引扰动的混淆）

    let mut decoded = [0u8; 2];
    let (_, m) = hb2_decode(&encoded[..n], &mut decoded, DEFAULT_TABLE);
    assert_eq!(&decoded[..m], b"hi");
}

#[cfg(not(feature = "encoding"))]
fn main() {}
```

---

## 设计哲学 (Design Philosophy)

### 核心原则

1. **常规目标零第三方依赖，体积最小化。** 非 WASM 目标上的 `no_std` 构建不引入任何
   `crates.io` 依赖；只有启用运行时熵源（`rand-seed` / `hash` 的 `hash-seed`）时，
   `wasm32-unknown-unknown` 才在 `lib-unknown-seed` 中引入 `wasm-bindgen`，
   `wasm32-wasip1` / `wasm32-wasip2` 通过 `wasi`（WASI 0.2）绑定读取单调时钟。
2. **编译期多态，逐次构建差异化。** 过程宏在编译期使用内部 Xoshiro256++ 为每个调用点
   独立选择内联策略、冷热路径、代码分支与常量，不再依赖 `build.rs` 生成 `coin*` / `dice*`。
   默认逐构建差异化；设置 `POLY_SEED=<任意字符串>` 或启用 `reproducible` 特性即可固定
   全部编译期决策；`POLY_SEED` 变化会自动触发受影响 crate 重编译。
3. **抗符号与特征分析的数据处理。** 常量通过 XOR 掩码在编译期加密、运行时经
   `black_box` 还原；部分位运算提供基于 IEEE-754 浮点代数的等价实现，避免
   `rol` / `xor` 等典型指令模式直出。
4. **安全的内存生命周期。** 敏感容器在 `Drop` 与 `wipe_data` 时对整块存储执行
   `volatile` 清零，跨类型搬运、未对齐拷贝与 `TryFrom` 转换均会清零源数据。

### 权衡取舍 (Trade-offs)

> 好的工程设计不是没有缺点，而是清楚知道自己放弃了什么。

| 我们选择了           | 而不是         | 原因                                                                                                                    |
|:---------------------|:---------------|:------------------------------------------------------------------------------------------------------------------------|
| 零默认依赖与自研实现 | 复用生态 crate | 减少特征、降低供应链面、便于审计，并保证无 libc 的 `no_std` 构建                                                        |
| 构建期随机化         | 默认可复现构建 | 换取函数布局、常量与实现形态的逐构建差异，用于干扰静态分析与 TLSH 等模糊哈希；需要可复现时可 opt-in `reproducible` 特性 |
| `no_std` 优先        | 默认启用 `std` | 适配嵌入式、受控客户端与无 libc 环境；`std` / `alloc` 需显式开启                                                        |

---

## 工作区架构 (Workspace Architecture)

本仓库采用 **门面 crate（`lib-unknown`）+ 13 个职责独立的子 crate** 组织；每个子 crate 均提供独立 `README.md` 描述自身接口、特性标志与安全边界，并通过 `#![doc = include_str!("../README.md")]` 绑定为 crate 级文档：

| 子 Crate                                                               | 门面模块 / 默认启用           | 职责说明                                                                                                               |
|:-----------------------------------------------------------------------|:------------------------------|:-----------------------------------------------------------------------------------------------------------------------|
| [`lib-unknown-errors`](https://docs.rs/lib-unknown-errors)             | `errors`（始终启用）          | 统一 `Error` / `ErrType` / `Result` / `Context` 与 `err!` / `bail!` / `ensure!` 宏                                     |
| [`lib-unknown-polymorphism`](https://docs.rs/lib-unknown-polymorphism) | `polymorphism`（始终启用）    | 编译期多态过程宏（`#[poly]` / `#[poly_attr]` / `poly_branch!` / `poly_select!` / `const_random!` / `poly_track_env!`） |
| [`lib-unknown-hide`](https://docs.rs/lib-unknown-hide)                 | `hide`（始终启用）            | 编译期常量隐藏宏（`const_random!` / `hide_array!` / `hide_array_lazy!`）                                               |
| [`lib-unknown-lock`](https://docs.rs/lib-unknown-lock)                 | `lock`（✅）                  | 线程安全 `OnceLock` / `LazyLock` / `Mutex` / `RwLock`；默认原子自旋，`std` 下切换阻塞包装                              |
| [`lib-unknown-seed`](https://docs.rs/lib-unknown-seed)                 | `rand::seed`（✅）            | 跨架构硬件计时器探针、TRNG 与混合运行时种子派生（`probe` / `trng` / `seed` / `seed128`）                               |
| [`lib-unknown-rand`](https://docs.rs/lib-unknown-rand)                 | `rand`（✅）                  | `Seed128` / `RngCore` / `Rng` trait 与 SplitMix64 / CWG / Xoshiro / ChaCha 四族 PRNG                                   |
| [`lib-unknown-sys`](https://docs.rs/lib-unknown-sys)                   | `sys`（✅）                   | 多架构内联汇编裸系统调用 `syscall0`–`syscall6`、调用号/标志常量与 Unix/Windows 动态符号解析                            |
| [`lib-unknown-types`](https://docs.rs/lib-unknown-types)               | `types`（✅）                 | `volatile` 擦除式定容字节 / UTF-8 / C 字符串容器与常量时间比较 `ct_eq`                                                 |
| [`lib-unknown-crypto`](https://docs.rs/lib-unknown-crypto)             | `crypto`（✅）                | RFC 8439 ChaCha20、MSE / MSE2 混淆密码、S/P 盒、填充与浮点替身原语                                                     |
| [`lib-unknown-hash`](https://docs.rs/lib-unknown-hash)                 | `hash`（✅）                  | 32 字节分块多泳道乘法链 `LightHasher` 与无 `std` 定容开放寻址 `SHashMap`                                               |
| [`lib-unknown-encoding`](https://docs.rs/lib-unknown-encoding)         | `encoding`（✅）              | `hex` / `base64`（标准 & URL-safe）/ `hb2`（二值空白隐写）编解码                                                       |
| [`lib-unknown-opaque`](https://docs.rs/lib-unknown-opaque)             | `opaque`（❌）                | 编译期随机不透明谓词（`fast` / `medium` / `heavy`）、`verify_with` 与 `cfg_if!` / `cfg_match!`                         |
| [`lib-unknown-compiletest`](https://docs.rs/lib-unknown-compiletest)   | `compiletest`（❌，需 `std`） | 开发期动态生成临时 Cargo 工程并编译运行测试片段的运行器                                                                |

直接依赖子 crate 时，其默认 Feature 与门面默认集合不同：`types` 默认启用全部栈容器，
`encoding` 默认启用 `encoding` 聚合（hex / base64 / hb2），`hash` 默认启用 `hash`
聚合（含 `hash-seed`），`rand` 默认启用 `rand` 聚合，`crypto` 默认启用 `crypto`
聚合；`sys` 默认不启用平台功能。门面及工作区内部
依赖关闭子 crate 默认 Feature，按门面所选功能显式启用。Cargo 会合并依赖图中同一 crate 的
Feature，因此其他依赖仍可能额外启用功能。

---

## API 预览 (API Overview)

完整 API 文档请参阅 [docs.rs/lib-unknown](https://docs.rs/lib-unknown)。

### 核心组件速查

| 核心入口 / 类型  | 角色定位           | 职责说明                                                                                   |
|:-----------------|:-------------------|:-------------------------------------------------------------------------------------------|
| [`rand`]         | **随机源**         | 多源熵混合与 SplitMix64 / Xoshiro / CWG / ChaCha 四族 PRNG；`std` 下默认每线程 CWG128 取数 |
| [`sys`]          | **系统接口**       | 裸系统调用（多架构内联汇编）、零导入 ELF / Mach-O 符号解析与 Windows DLL 动态符号解析      |
| [`crypto`]       | **密码与混淆**     | RFC 8439 ChaCha20、MSE / MSE2 混淆密码、常数时间 PKCS#7 / ISO-7816 填充                    |
| [`types`]        | **安全内存**       | `StackBytes` / `StackStr` / `StackCStr` 等擦除式定容容器，`ct_eq`、零拷贝转换与跨位宽视图  |
| [`hide`]         | **编译期混淆**     | `const_random!` / `hide_array!` 及惰性变体                                                 |
| [`lock`]         | **惰性初始化**     | `OnceLock` / `LazyLock` / `Mutex` / `RwLock`；默认自旋，`std` 下自动切换阻塞包装           |
| [`opaque`]       | **不透明谓词**     | 编译期随机恒真 / 恒假谓词、`verify` 校验分发与 `cfg_if!` / `cfg_match!` 宏                 |
| [`polymorphism`] | **编译期多态**     | `#[poly]` 内联 / 冷热属性与 `poly_branch!` / `poly_select!` / `const_random!` 过程宏       |
| [`hash`]         | **轻量哈希**       | 混淆轮函数强化的 `LightHasher` 与无 std 定容 `SHashMap`                                    |
| [`encoding`]     | **编码**           | hex / base64 / HB2 编解码辅助                                                              |
| [`errors`]       | **统一错误**       | `Error` / `ErrType` 与 `ensure!` / `bail!` / `err!` 宏                                     |
| [`compiletest`]  | **开发期编译测试** | 将代码片段生成临时 Cargo 工程并编译执行，支持超时与缓存                                    |

[`rand`]: https://docs.rs/lib-unknown/latest/lib_unknown/rand/index.html
[`sys`]: https://docs.rs/lib-unknown/latest/lib_unknown/sys/index.html
[`crypto`]: https://docs.rs/lib-unknown/latest/lib_unknown/crypto/index.html
[`types`]: https://docs.rs/lib-unknown/latest/lib_unknown/types/index.html
[`hide`]: https://docs.rs/lib-unknown/latest/lib_unknown/hide/index.html
[`lock`]: https://docs.rs/lib-unknown/latest/lib_unknown/lock/index.html
[`opaque`]: https://docs.rs/lib-unknown/latest/lib_unknown/opaque/index.html
[`polymorphism`]: https://docs.rs/lib-unknown/latest/lib_unknown/polymorphism/index.html
[`hash`]: https://docs.rs/lib-unknown/latest/lib_unknown/hash/index.html
[`encoding`]: https://docs.rs/lib-unknown/latest/lib_unknown/encoding/index.html
[`errors`]: https://docs.rs/lib-unknown/latest/lib_unknown/errors/index.html
[`compiletest`]: https://docs.rs/lib-unknown/latest/lib_unknown/compiletest/index.html


---

## 适用场景 (When to Use)

**适合：**

- **安全研究与授权渗透测试**：需要规避静态特征识别、支持动态 API 解析的对抗性评估框架；
- **受控客户端 / 载荷开发**：希望在无 libc 环境下运行、且对二进制体积与特征敏感的可执行组件；
- **场景受限的嵌入式 / 无标准库环境**：需要轻量随机数、编码与缓冲容器的普通 `no_std` 开发。

---

## 特性标志 (Feature Flags)

本项目支持以下 [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)：

| Feature                    | 默认启用 | 依赖                                                                                                             | 说明                                                                                  |
|:---------------------------|:--------:|:-----------------------------------------------------------------------------------------------------------------|:--------------------------------------------------------------------------------------|
| `default`                  |    ✅    | `rand`, `sys`, `types`, `crypto`, `hash`, `lock`, `encoding`                                                     | 默认启用的标准特性集合                                                                |
| `std`                      |    ❌    | `alloc`, `lib-unknown-lock?/std`, `lib-unknown-rand?/std`                                                        | 启用标准库；关闭 `no_std`，同步原语切换为 `std::sync` 阻塞实现                        |
| `alloc`                    |    ❌    | `lib-unknown-errors/alloc`, `lib-unknown-rand?/alloc`, `lib-unknown-types?/alloc`, `lib-unknown-encoding?/alloc` | 为已启用的组件提供堆分配支持，不单独激活可选组件                                      |
| `rand`                     |    ✅    | `rand-default`, `rand-chacha`, `rand-xoshiro`                                                                    | 全部随机数能力；`rand-cwg` 由 `rand-default` 启用                                     |
| `rand-default`             |    ✅    | `rand-seed`, `rand-core`, `rand-cwg`                                                                             | `rand` 的默认源组合（熵源 + 核心 trait + 线程级 CWG）                                 |
| `rand-seed`                |    ✅    | `lib-unknown-rand/rand-seed`, `lib-unknown-hash?/hash-seed`                                                      | 微架构熵源（TSC / 寄存器签名 / 栈混合）；WASM 平台绑定在 `lib-unknown-seed`           |
| `rand-core`                |    ✅    | `rand-splitmix64`, `crypto-core`, `lib-unknown-rand/rand-core`                                                   | `RngCore` / `Rng` 等核心 trait 与全局便捷接口                                         |
| `rand-splitmix64`          |    ✅    | `crypto-core`                                                                                                    | SplitMix64 生成器（含原子共享变体）                                                   |
| `rand-cwg`                 |    ✅    | `crypto-core`                                                                                                    | CWG 64 / 128 位生成器                                                                 |
| `rand-chacha`              |    ✅    | `crypto-core`                                                                                                    | ChaCha 8 / 12 / 14 / 20 轮生成器                                                      |
| `rand-xoshiro`             |    ✅    | `crypto-core`                                                                                                    | xoshiro256 / xoroshiro128 四种变体                                                    |
| `sys`                      |    ✅    | `sys-win`, `sys-unix`                                                                                            | 全部系统接口                                                                          |
| `sys-syscall`              |    ✅    | `dep:lib-unknown-sys`                                                                                            | 兼容别名：裸 `syscall0`–`syscall6` 已随 crate 始终可用                                |
| `sys-win`                  |    ✅    | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-win`                                                                 | Windows DLL 动态符号解析（仅 Windows 目标编译）                                       |
| `sys-unix`                 |    ✅    | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-unix`                                                                | Unix 动态解析（Linux/Android ELF、macOS Mach-O 零导入查找）与高层封装                 |
| `sys-auto-open`           |    ✅    | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-auto-open`                                                            | `resolve` 未命中时自动加载系统目录未加载库；关闭后直接转发 `resolve_now`               |
| `sys-win-evasion-fsgsbase` |    ❌    | `sys-win`, `lib-unknown-sys/sys-win-evasion-fsgsbase`                                                            | 仅 Windows x86_64：用 `RDGSBASE` 取代 `gs:[0x60]` 读取 PEB；需 FSGSBASE，无运行时回退 |
| `types`                    |    ✅    | `types-str`, `types-buffer`, `types-cstr`                                                                        | 全部擦除式安全容器                                                                    |
| `types-buffer`             |    ✅    | `dep:lib-unknown-types`, `lib-unknown-types/types-buffer`                                                        | 定容字节 / 宽位宽容器（`StackBytes` / `HeapBytes` 等）                                |
| `types-str`                |    ✅    | `types-buffer`                                                                                                   | UTF-8 安全字符串容器                                                                  |
| `types-cstr`               |    ✅    | `types-buffer`                                                                                                   | NUL 结尾 C 字符串容器                                                                 |
| `crypto`                   |    ✅    | `crypto-core`, `crypto-mse`, `crypto-chacha20`, `crypto-mse2`                                                    | 全部密码与混淆能力                                                                    |
| `crypto-core`              |    ✅    | `lock`, `dep:lib-unknown-crypto`, `lib-unknown-crypto/crypto-core`                                               | S/P 盒、填充、置换与混合原语（`mix` / `mix2` 可逆置换族）                             |
| `crypto-mse`               |    ✅    | `crypto-core`                                                                                                    | MSE 第一代字节级混淆                                                                  |
| `crypto-mse2`              |    ✅    | `crypto-core`                                                                                                    | MSE2 64 字节分组混淆                                                                  |
| `crypto-chacha20`          |    ✅    | `crypto-core`                                                                                                    | RFC 8439 ChaCha20                                                                     |
| `hash`                     |    ✅    | `hash-core`, `hash-hashmap`, `lib-unknown-hash/hash-seed`                                                        | 轻量哈希与定容哈希表                                                                  |
| `hash-core`                |    ✅    | `lock`, `dep:lib-unknown-hash`, `lib-unknown-hash/hash-core`                                                     | `LightHasher` 轻量哈希与 `BuildHasher` 便捷接口                                       |
| `hash-hashmap`             |    ✅    | `hash-core`, `lib-unknown-hash/hash-hashmap`                                                                     | 无 std 定容 `SHashMap`                                                                |
| `lock`                     |    ✅    | `dep:lib-unknown-lock`, `lib-unknown-hide/hide-lazy`                                                             | `OnceLock` / `LazyLock` / `Mutex` / `RwLock`；`std` 下切换阻塞包装                    |
| `opaque`                   |    ❌    | `dep:lib-unknown-opaque`                                                                                         | 编译期随机不透明谓词与 `verify` 校验分发                                              |
| `reproducible`             |    ❌    | `lib-unknown-hide/reproducible` 及已启用子 crate 的 `reproducible`                                               | 固定编译期随机决策，不单独激活可选组件                                                |
| `encoding`                 |    ✅    | `encoding-hb2`, `encoding-hex`, `encoding-base64`                                                                | hex / base64 / HB2 编解码                                                             |
| `encoding-hex`             |    ✅    | —                                                                                                                | 十六进制编解码                                                                        |
| `encoding-hb2`             |    ✅    | `crypto-core`                                                                                                    | HB2 二值符号编码（每字节 8 符号 + 按索引扰动，空白隐写）                              |
| `encoding-base64`          |    ✅    | —                                                                                                                | Base64 编解码（含 URL-safe 字母表）                                                   |
| `compiletest`              |    ❌    | `dep:lib-unknown-compiletest`, `std`                                                                             | 动态编译运行代码片段（仅开发期）                                                      |

最小化构建示例：

```bash
cargo build --release --no-default-features \
  --features rand,types
```

---

## 平台与环境支持 (Platform Support)

- **MSRV**：`1.92`。
- **支持操作系统**：
    - Linux / Android：`x86_64`、`x86`、`AArch64`、`RISC-V64`、`LoongArch64`；
    - macOS：`x86_64`、`AArch64`；
    - Windows：`x86`、`x86_64`、`AArch64`（裸 syscall 与 DLL 解析）。
    - 验证级别：Linux `x86_64` 在 MSRV `1.92` 上执行 fmt / clippy（默认与全特性）/
      no_std 检查 / test（默认与全特性）/ doctest / doc；Windows `x86_64` / `i686` 与
      macOS `x86_64` / `arm64` 在原生 runner 上执行完整 test / doctest / doc；
      其余受支持目标在 CI `check-targets` 与发布流程中执行交叉编译 `cargo check`。
      详见下方矩阵。
- **`no_std` 支持**：是。默认不启用 `std`（`#![no_std]`）；开启 `std` 会传递启用 `alloc`，
  也可单独开启 `alloc`。`types` 的 `HeapBuffer` / `HeapStr` / `HeapCStr`、`compiletest` 与
  `std` 特性需要堆/标准库支持；`no_std` 环境不链接 libc。
- **WebAssembly**：
    - `wasm32-unknown-unknown`：支持非 `sys` 模块；需使用 `--no-default-features`，
      启用 `rand` 时通过 `wasm-bindgen` 获取浏览器 `performance.now()` 熵源。
    - `wasm32-wasip1`：支持非 `sys` 模块；需使用 `--no-default-features`，
      `rand-seed` 通过 `wasi 0.14`（WASI 0.2 / preview2 绑定）读取单调时钟。
      目标本体可编译，但运行期需宿主提供 `wasi:clocks/monotonic-clock@0.2` 组件导入；
      仅支持 preview1 的运行时兼容性尚未验证。
    - `wasm32-wasip2`：非 `sys` 模块可编译；`rand-seed` 使用同一套 WASI 0.2 绑定，
      仅在支持 Component Model / WASI 0.2 的运行时下可用。
- **系统与外部依赖**：非 WASM 目标为纯 Rust 实现，默认零第三方依赖、不链接 libc，
  无需 C 工具链或 `pkg-config`；`sys` 的裸系统调用依赖目标架构内联汇编。
  WASM 目标按需引入 `wasm-bindgen`（非 WASI）或 `wasi`（WASI 0.2 / preview2）。

<details>
<summary><b>目标三元组支持矩阵 (Target Support Matrix)</b></summary>

<br>

| 目标三元组 (Target Triple)      | 架构        | 等级 (Tier) | CI 验证  | 备注                                                            |
|:--------------------------------|:------------|:-----------:|:--------:|:----------------------------------------------------------------|
| `x86_64-unknown-linux-gnu`      | x86_64      | **Tier 1**  | ✅ 测试  | fmt / clippy / no_std / test / doctest / doc（MSRV 1.92）       |
| `x86_64-unknown-linux-musl`     | x86_64      | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `i686-unknown-linux-gnu`        | x86         | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `aarch64-unknown-linux-gnu`     | ARM64       | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `riscv64gc-unknown-linux-gnu`   | RISC-V64    | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `loongarch64-unknown-linux-gnu` | LoongArch64 | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `x86_64-linux-android`          | x86_64      | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `aarch64-linux-android`         | ARM64       | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `i686-linux-android`            | x86         | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `armv7-linux-androideabi`       | ARM         | **Tier 3**  | ✅ check | `sys` 不支持该架构；CI / 发布流程以非 `sys` 特性集合 check      |
| `x86_64-pc-windows-gnu`         | x86_64      | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `x86_64-pc-windows-gnullvm`     | x86_64      | **Tier 2**  | ✅ check | CI / 发布流程交叉 check（默认与全特性）                         |
| `x86_64-pc-windows-msvc`        | x86_64      | **Tier 1**  | ✅ 测试  | 原生 Windows x86_64：test / doctest / doc                       |
| `i686-pc-windows-msvc`          | x86         | **Tier 1**  | ✅ 测试  | 原生 Windows 32 位（i686）：test / doctest / doc                |
| `aarch64-pc-windows-msvc`       | ARM64       | **Tier 2**  | ✅ check | CI / 发布流程 `cargo check`（x64 runner 无法运行 arm64 二进制） |
| `x86_64-apple-darwin`           | x86_64      | **Tier 1**  | ✅ 测试  | 原生 macOS x86_64：test / doctest / doc                         |
| `aarch64-apple-darwin`          | ARM64       | **Tier 1**  | ✅ 测试  | 原生 macOS arm64：test / doctest / doc                          |
| `x86_64-unknown-none`           | x86_64      | **Tier 3**  | ✅ check | 非 `sys` + `alloc` 特性集合交叉 check                           |
| `wasm32-unknown-unknown`        | Wasm        | **Tier 2**  | ✅ check | CI / 发布流程以非 `sys` 特性集合 check                          |
| `wasm32-wasip1`                 | Wasm        | **Tier 2**  | ✅ check | CI / 发布流程非 `sys` check；`rand-seed` 需 WASI 0.2 运行时     |
| `wasm32-wasip2`                 | Wasm        | **Tier 3**  | ✅ check | CI / 发布流程非 `sys` check；`rand-seed` 需 WASI 0.2 运行时     |

**CI 验证说明**：

- `✅ 测试`：CI 在原生 runner 上执行完整 `cargo test`（默认与 `--all-features`）、doctest 与文档构建。
- `✅ check`：CI `check-targets` 与发布流程执行交叉编译 `cargo check`（必要时使用受限特性集合）。


**等级定义说明**：

- **Tier 1**：核心支持目标。CI 在原生 runner 上执行完整 test / doctest / doc，发布前阻断。
- **Tier 2**：次级支持目标。CI `check-targets` 与发布流程执行交叉编译 `cargo check`，
  不承诺覆盖全部运行期用例。
- **Tier 3**：兼容目标。部分目标仅做受限特性 check 或尚未纳入 CI，不纳入发布阻断。


</details>

---

## 安全性 (Security)

- **`unsafe` 代码政策**：`unsafe` 仅限于 syscall 内联汇编、擦除式容器、惰性初始化（`lock`）、
  哈希未对齐读取、编码指针运算、MSE 混淆原语及 `hide_array!` 展开等受控边界，相关代码块均附
  `SAFETY` 前置条件注释；核心公开接口的 `unsafe` 契约在 rustdoc `# Safety` 中说明。
- **敏感数据擦除**：`types` 模块容器在 `Drop` 与显式 `wipe_data` 时对整块存储执行
  `volatile` 清零，并覆盖未使用区域（详见[设计哲学](#设计哲学-design-philosophy)）；
  `truncate` / `pop` / `push` / `resize` 等原地操作同样会立即清零被丢弃或临时副本。
- **常量时间比较**：`types` 容器提供 `ct_eq` / `ct_eq_cstr` 等常量时间比较接口，避免逐字节
  提前返回造成的时序侧信道；`Str` 与 `CStr` trait 均暴露对应的 `ct_eq`。
- **漏洞披露**：若发现安全隐患，请通过
  [GitHub Private Vulnerability Reporting](https://github.com/AlbusPhos/lib-unknown/security/advisories/new)
  提交，或发送邮件至 `owo.zzz@proton.me`。**请勿**为未公开的安全漏洞创建公开 Issue 或 Pull Request。

### 威胁模型 (Threat Model)

- **信任边界**：`types` 容器、`encoding` 解码器与哈希表将任意外部字节序列视为不可信输入，
  保证不因畸形长度、非法 UTF-8 或表外字符触发未定义行为；`sys` 裸系统调用假定调用方
  已校验参数与指针有效性。
- **构建期混淆的边界**：过程宏多态、`poly_branch!`、`const_random!` 与 `opaque` 不透明谓词
  用于提升静态分析与特征匹配成本，不构成密钥保护；默认逐构建差异化、不可复现，启用
  `reproducible` 特性或设置 `POLY_SEED` 可使编译期决策固定。
- **不在防御范围内**：MSE / MSE2 明确不保证侧信道安全；不防御内核已被攻破、物理侧信道、
  调试器或内存取证等宿主级攻击。

---

## 贡献 (Contributing)

欢迎提交 Issue 报告问题或发起 Pull Request 贡献代码！

- 提交新功能 PR 前，请先阅读本项目的[设计哲学](#设计哲学-design-philosophy)与完整开发规范 [CONTRIBUTING.md](CONTRIBUTING.md)；
  与核心定位冲突的功能特性可能不会被合入，建议先通过 Issue 讨论。
- 提交 PR 前请确保在本地通过以下检查：

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps --all-features
```

- 改动涉及 `feature` 或 `pub` API 时，请同时更新 README 与 CHANGELOG。
- CI 在 MSRV `1.92` 上依次执行 `fmt` / `clippy` / `test` / `doctest` / `doc`。

---

## 变更日志 (Changelog)

本项目遵循 [语义化版本 2.0.0 (SemVer)](https://semver.org/lang/zh-CN/) 规范。
各版本的详细变更记录请查阅 [CHANGELOG.md](CHANGELOG.md)。

---

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。除非另有明确声明，您提交的任何贡献默认按同等协议条款授权。
