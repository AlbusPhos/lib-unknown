# lib-unknown-hide

> **Compile-time constant hiding macros for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-hide?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-hide)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-hide?logo=docs.rs)](https://docs.rs/lib-unknown-hide)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-hide)](#开源协议-license)

---

`lib-unknown-hide` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供编译期常量生成与静态数组混淆宏（在门面经 `lib_unknown::hide` 导出；核心宏 `const_random!` / `hide_array!` / `hide_bytes!` 亦直接重导出到门面根路径 `lib_unknown::{const_random, hide_array, hide_bytes}`，`hide_array_lazy!` / `hide_bytes_lazy!` 在门面 `lock` 特性下重导出）。

通过 `const_random!` 在编译期生成掩码，并在 `const` 求值阶段对目标整数数组按索引步长异或加密后写入 `.rodata`，运行时再经 `core::hint::black_box` 逐元素还原，从而避免明文特征常量直接暴露在只读数据段中。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-hide = "0.10"
```

基本用法：

```rust
use lib_unknown_hide::{const_random, hide_array, hide_bytes};

fn main() {
    let mask: u32 = const_random!(u32, "demo");
    let hidden = hide_array!(u64, [0x1122_3344_5566_7788, 0x9900_aabb_ccdd_eeff]);
    let bytes = hide_bytes!(b"hidden");

    assert_eq!(hidden, [0x1122_3344_5566_7788, 0x9900_aabb_ccdd_eeff]);
    assert_eq!(&bytes, b"hidden");
    let _ = mask;
}
```

## 核心接口

| 导出项 | Feature 要求 | 职责说明 |
|:-------|:-------------|:---------|
| `const_random!` | 无 | 转发自 `lib-unknown-polymorphism`，在编译期生成随机整数或 `bool` |
| `hide_array!(T, [...])` | 无 | 将整数数组以编译期 XOR 掩码存入 `.rodata`，运行时经 `black_box` 还原为 `[T; N]` |
| `hide_bytes!(b"...")` | 无 | 将字节串字面量（含空串）以编译期 XOR 掩码存入 `.rodata`，运行时经 `black_box` 还原为 `[u8; N]`；索引掩码按 `u8` 回绕（超过 255 字节时对 256 取模），掩码与密文使用 `static` 项 |
| `hide_array_lazy!` | `"hide-lazy"` | 声明或构造 `LazyLock<[T; N]>`，延迟到首次解引用时才在运行时解密还原 |
| `hide_bytes_lazy!` | `"hide-lazy"` | 声明或构造 `LazyLock<[u8; N]>`（字节串字面量），首次解引用时解密并缓存；`static` 声明形式首次访问后明文驻留静态内存，表达式形式仅驻留于返回的局部容器 |
| `lazy` | `"hide-lazy"` | 重导出 `lib-unknown-lock` 模块，供 `hide_array_lazy!` / `hide_bytes_lazy!` 展开路径使用 |

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `hide-lazy` | ❌ | 启用 `lib-unknown-lock` 并暴露 `hide_array_lazy!` / `hide_bytes_lazy!` 宏 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`，无 `alloc` 与 `libc` 依赖。
- **测试覆盖**：单元测试/doctest 覆盖空串、全字节值、超过 255 字节的索引回绕、`static` 上下文以及 `hide_bytes_lazy!` 表达式/声明形式与并发首次访问。

## 安全性边界

- `hide_bytes!` 仅接受字节串字面量参数（如 `b"..."`，空串返回 `[u8; 0]`），编译期 XOR 掩码处理后返回 `[u8; N]`；超过 255 字节时索引步长按 `u8` 回绕。它只降低明文在只读数据段的可见性，**不是加密**，也不提供抗逆向密钥保护：掩码与密文同样存在于目标二进制中。
- `hide_array!` 与 `hide_array_lazy!` 用于阻断基于明文常量字节序列的静态扫描与规则匹配，**不提供抗逆向密钥保护**；掩码同样存在于目标二进制中，且 `hide_array_lazy!` 在 `static` 声明形式首次求值后明文会驻留于静态内存（表达式形式仅驻留于返回的局部容器）。
- `hide_bytes_lazy!` 与 `hide_bytes!` 同为编译期异或混淆，**不是加密**；表达式形式仅在交由 `static`（或生命周期足够长的容器）持有时才能复用解密结果，否则每次调用都会重新创建并解密；`static` 声明形式首次求值后明文驻留静态内存，表达式形式仅在持有容器生命周期内驻留，不适合存放秘密。
- `hide_array!` / `hide_bytes!` 的掩码与密文实现为 `static` 项，便于在各类上下文中稳定生成；运行时还原结果不得视为秘密隔离边界。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
