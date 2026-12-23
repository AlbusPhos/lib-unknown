# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging and anti-sandbox for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

---

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试（Linux / macOS / Windows）与沙箱检测（时钟漂移与 Windows Media Foundation 硬件编码器）。

探针直接返回不透明谓词令牌 `Option<u64>`（不封装额外令牌类型）：`Some(token)` 经 [`lib_unknown_opaque::verify`](https://docs.rs/lib-unknown-opaque/latest/lib_unknown_opaque/fn.verify.html) 校验后，布尔值 `true` 表示检查通过、无风险，`false` 表示命中风险；校验返回错误表示令牌被篡改。`None` 表示当前环境无法判定。多个令牌可通过 `lib_unknown_opaque::token_and` 按逻辑与合并，合并失败时探针内部强制回退为 `false` 语义令牌（fail-closed）。

crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作，测试模块才使用标准库。

## 快速开始 (Quick Start)

添加依赖：

```toml
[dependencies]
lib-unknown-protect = "0.9"
```

### 解码与聚合令牌

```rust
# #[cfg(any(feature = "anti-dbg", feature = "anti-sandbox"))]
# {
use lib_unknown_opaque::{opaque_true, token_and, verify};

let token = token_and(&[opaque_true!(), opaque_true!()]).unwrap();
assert!(verify(token).unwrap().0);
# }
```

### 反调试检查（默认特性 `anti-dbg`）

```rust
# #[cfg(feature = "anti-dbg")]
# {
use lib_unknown_opaque::verify;
use lib_unknown_protect::anti_dbg;

let token = anti_dbg::check(1).expect("check 返回聚合令牌");
// 令牌必须可验证；布尔结果取决于运行环境（true = 通过、无风险）。
assert!(verify(token).is_ok());
# }
```

### 沙箱探针（需 `"anti-sandbox"` 特性）

```rust
# #[cfg(feature = "anti-sandbox")]
# {
use lib_unknown_opaque::verify;
use lib_unknown_protect::anti_sandbox;

let token = anti_sandbox::clock_drift().expect("clock_drift 返回令牌");
assert!(verify(token).is_ok());
# }
```

## 核心接口

| 导出项 | Feature 要求 | 职责说明 |
|:-------|:-------------|:---------|
| `anti_dbg::check` | `"anti-dbg"` | 执行一轮反调试检查并返回聚合令牌 `Option<u64>`（Linux/macOS/Windows 自动分派） |
| `anti_dbg::*` | `"anti-dbg"` | 单探针入口（TracerPid、wchan、maps、env、ptrace、PEB、硬件断点等），均返回 `Option<u64>` |
| `anti_sandbox::clock_drift` | `"anti-sandbox"` | 时钟漂移检测（单调时钟 / 墙钟 / 硬件计时器三方交叉校验），返回 `Option<u64>` |
| `anti_sandbox::wmf` | `"anti-sandbox"`（仅 Windows） | Windows Media Foundation 硬件编码器真实性检测，返回 `Option<u64>` |

**令牌语义**：`Some(token)` 经 `verify(token)` 校验后，`true` 表示检查通过、无风险；`false` 表示命中风险；`Err(_)` 表示令牌被篡改或损坏，调用方应 fail-closed。`None` 表示当前环境无法判定（例如 `/proc` 不可读、系统调用失败或探测权限受限）。

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `anti-dbg` | ✅ | 反调试探针；Linux / macOS / Windows 实现按目标平台自动选择 |
| `anti-sandbox` | ❌ | 沙箱探针：时钟漂移（全平台）+ Windows Media Foundation 硬件编码器检测（仅 Windows 编译） |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：始终以 `#![no_std]` 编译；不链接 libc。探针通过 `alloc`、`lib-unknown-sys` 的裸系统调用 / 原生 ABI 完成工作。测试模块使用标准库。
- **目标平台**：与 `lib-unknown-sys` 一致。`anti-dbg` 的 Linux 探针面向 Linux/Android，Windows 探针面向 Windows，macOS 仅提供环境变量探针。`anti-sandbox` 的时钟漂移依赖 `sys-time` / `sys-thread`，WMF 探针仅 Windows 编译。
- **WMF 探针**：会初始化 COM / Media Foundation 并写临时文件，应在专用阻塞线程执行，不要在 UI 线程或信号处理函数中调用。

## 安全性 (Security)

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。

- **令牌不可伪造**：探针结果以 `lib-unknown-opaque` 的不透明谓词令牌表示；篡改或损坏会使 `verify` 返回错误，调用方应 fail-closed。内部多步检测通过 `token_and` 合并，合并失败时强制回退为 `false` 语义令牌（命中风险）。
- **`anti_dbg::ptrace_traceme`**：会 `fork` 子进程并尝试 attach 父进程，只应在进程初始化、尚未启动多线程时调用。
- **WMF 探针**：仅做能力探测，失败（虚拟机、无硬件编码器、COM 初始化失败）会返回 `false` 语义令牌（命中风险），不保证在所有 Windows 环境给出通过结论。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
