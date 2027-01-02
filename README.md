# lib-unknown

> **A no_std library with compile-time randomized system calls, random number generation, cryptography, and encoding.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown?logo=docs.rs)](https://docs.rs/lib-unknown)
[![CI](https://img.shields.io/github/actions/workflow/status/AlbusPhos/lib-unknown/ci.yml?label=CI&logo=githubactions&logoColor=white)](https://github.com/AlbusPhos/lib-unknown/actions)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持-platform-support)
[![Downloads](https://img.shields.io/crates/d/lib-unknown?color=blue)](https://crates.io/crates/lib-unknown)
[![License](https://img.shields.io/crates/l/lib-unknown)](#开源协议-license)

---

`lib-unknown` 是一个纯 Rust 实现的底层工具库，不依赖标准库与 libc，可完整在 `no_std` 环境下工作。它将裸系统调用、多源熵随机数、ChaCha20 / AAC2612181 混淆原语、擦除式内存容器、编译期数据混淆与轻量编码集中在同一套细粒度 Feature 之下。

---

## 快速开始 (Quick Start)

添加依赖：

```bash
cargo add lib-unknown
```

或在 `Cargo.toml` 中手动添加：

```toml
[dependencies]
lib-unknown = "0.10"
```

### 核心用法：擦除式容器与编译期数据混淆

默认特性已包含 `types`，`hide` 模块则随 crate 始终可用：

```rust
# #[cfg(feature = "types")]
# fn main() {
use lib_unknown::types::buffer::StackBytes;

// 1. 敏感数据容器：常量时间比较与 volatile 自动/显式擦除
let mut packet = StackBytes::<32>::new();
packet.extend_from_slice(b"sensitive payload").unwrap();
assert!(packet.ct_eq(b"sensitive payload"));

packet.wipe_data();
assert!(packet.is_empty());

// 2. 编译期常量隐藏：运行时经 XOR 掩码与 black_box 动态还原
let hidden = lib_unknown::hide_array!(
    u64,
    [0x1122_3344_5566_7788, 0x9900_aabb_ccdd_eeff]
);
assert_eq!(hidden[0], 0x1122_3344_5566_7788);
# }
# #[cfg(not(feature = "types"))]
# fn main() {}
```

<details>
<summary><b>更多场景示例（不透明谓词 / 密码 / 随机数 / 裸系统调用 / 编码）</b></summary>
<br>

#### 不透明谓词（需 `"opaque"` Feature）

```rust
# #[cfg(feature = "opaque")]
# fn main() {
use lib_unknown::opaque::{opaque_true, verify_with};

let mut out = 0u32;
verify_with(opaque_true!(42), &mut out, |out| *out = 1, |out| *out = 2);
assert_eq!(out, 1);
# }
# #[cfg(not(feature = "opaque"))]
# fn main() {}
```

#### ChaCha20（RFC 8439 兼容，需 `"crypto"` Feature）

```rust
# #[cfg(feature = "crypto")]
# fn main() {
use lib_unknown::crypto::chacha20::chacha20_0;

let mut buf = *b"hello world";
let key: &[u8; 32] = &[0u8; 32];
let nonce: &[u8; 12] = &[0u8; 12];
chacha20_0(&mut buf, key, nonce).unwrap();
# }
# #[cfg(not(feature = "crypto"))]
# fn main() {}
```

#### 随机数（需 `"rand"` Feature）

```rust
# #[cfg(feature = "rand")]
# fn main() {
use lib_unknown::rand::core::{choose, random, random_bool, random_bytes, random_range};

let x: u64 = random();
let y: f64 = random_range(0.0..1.0);
let key: [u8; 16] = random_bytes();
let coin = random_bool(0.5);
let pick = choose(&[1u8, 2, 3]);
let _ = (x, y, key, coin, pick);
# }
# #[cfg(not(feature = "rand"))]
# fn main() {}
```

#### 裸系统调用（以 Linux 为例，`"sys"` + `"sys-unix"` 提供带 errno 映射的高层封装；裸 `syscall0`–`syscall6` 在受支持目标上无需额外 Feature）

```rust
# #[cfg(all(feature = "sys", feature = "sys-unix", target_os = "linux"))]
# fn main() {
use lib_unknown::sys::os::unix::process::getpid;

let pid = getpid();
assert!(pid > 0);
# }
# #[cfg(not(all(feature = "sys", feature = "sys-unix", target_os = "linux")))]
# fn main() {}
```

#### 空白编码 E2612181（需 `"encoding"` Feature）

```rust
# #[cfg(feature = "encoding")]
# fn main() {
use lib_unknown::encoding::e2612181::{DEFAULT_TABLE, e2612181_decode, e2612181_encode};

let mut encoded = [0u8; 16];
let (_, n) = e2612181_encode(b"hi", &mut encoded, DEFAULT_TABLE);
assert_eq!(n, 16); // 每字节展开为 8 个二值符号（含按索引扰动的混淆）

let mut decoded = [0u8; 2];
let (_, m) = e2612181_decode(&encoded[..n], &mut decoded, DEFAULT_TABLE);
assert_eq!(&decoded[..m], b"hi");
# }
# #[cfg(not(feature = "encoding"))]
# fn main() {}
```

</details>

---

## 设计哲学 (Design Philosophy)

1. **常规目标零运行时第三方依赖，体积最小化。** 非 WASM 目标上的 `no_std` 运行时不引入任何 `crates.io` 运行时依赖且不链接 libc（过程宏仅在编译期依赖 `proc-macro2` / `quote` / `syn`）；仅在启用运行时熵源（`rand-seed` / `hash` 的 `hash-seed`）时，`wasm32-unknown-unknown` 才在 `lib-unknown-seed` 中按需引入 `wasm-bindgen`，`wasm32-wasip1` / `wasm32-wasip2` 通过 `wasi`（WASI 0.2）绑定读取单调时钟与硬件随机数。
2. **编译期多态，逐次构建差异化。** 过程宏在编译期使用内部 Xoshiro256++ 为每个调用点独立选择内联策略、冷热路径、代码分支与常量，不再依赖 `build.rs` 生成 `coin*` / `dice*`。默认逐构建差异化；设置 `POLY_SEED=<任意字符串>` 即可固定全部编译期决策（`POLY_SEED` 变化会自动触发受影响 crate 重编译），可复现构建仅通过该环境变量控制。
3. **抗符号与特征分析的数据处理。** 常量通过 XOR 掩码在编译期加密、运行时经 `black_box` 还原；部分位运算提供基于 IEEE-754 浮点代数的等价实现，避免 `rol` / `xor` 等典型指令模式直出。
4. **内存生命周期零残留。** 敏感容器在释放与原地变更时主动擦除底层存储，杜绝明文在栈、堆或跨类型转换路径中残留（具体擦除机制见[安全性](#安全性-security)）。

---

## 工作区架构 (Workspace Architecture)

完整 API 文档请参阅 [docs.rs/lib-unknown](https://docs.rs/lib-unknown)。本仓库采用 **门面 crate（`lib-unknown`）+ 15 个职责独立的子 crate** 组织；每个子 crate 均提供独立 `README.md` 描述自身接口、特性标志与安全边界，并通过 `#![doc = include_str!("../README.md")]` 绑定为 crate 级文档：

| 门面模块 | 子 Crate | 默认启用 | 角色定位与职责说明 |
|:---|:---|:---:|:---|
| [`errors`] | [`lib-unknown-errors`](https://docs.rs/lib-unknown-errors) | 始终 | **统一错误**：`Error` / `ErrType` / `Result` / `DecodedStr` / `Context` 与 `err!` / `bail!` / `ensure!` / `enc_str!` 宏；模块路径与纯静态错误文本编译期编码、流式解码 |
| [`polymorphism`] | [`lib-unknown-polymorphism`](https://docs.rs/lib-unknown-polymorphism) | 始终 | **编译期多态**：`#[poly]` / `#[poly_attr]` 内联与冷热属性及 `poly_branch!` / `poly_select!` / `const_random!` / `poly_track_env!` 过程宏 |
| [`hide`] | [`lib-unknown-hide`](https://docs.rs/lib-unknown-hide) | 始终 | **编译期混淆**：常量隐藏宏 `const_random!` / `hide_array!` / `hide_bytes!`、惰性变体 `hide_array_lazy!` / `hide_bytes_lazy!`（`lock` / `hide-lazy` 特性）及静态单切片 xref 阻断宏 `xref_str!` / `xref_array!`（`hide-xref` 特性）；核心宏同时在门面根路径重导出 |
| [`lock`] | [`lib-unknown-lock`](https://docs.rs/lib-unknown-lock) | ✅ | **同步原语**：线程安全 `OnceLock` / `LazyLock` / `Mutex` / `RwLock`（默认原子自旋，`std` 下切换阻塞包装） |
| [`rand::seed`] | [`lib-unknown-seed`](https://docs.rs/lib-unknown-seed) | ✅ | **熵源采集**：跨架构硬件计时器探针、TRNG 与混合运行时种子派生（`probe` / `trng` / `seed` / `seed128`） |
| [`rand`] | [`lib-unknown-rand`](https://docs.rs/lib-unknown-rand) | ✅ | **随机源**：`Seed128` / `RngCore` / `Rng` trait 与 SplitMix64 / CWG / Xoshiro / ChaCha 四族 PRNG（`std` 且启用 `rand-cwg` 时默认每线程 `Cwg128x64` 取数，否则回退原子 `SplitMix64`） |
| [`sys`] | [`lib-unknown-sys`](https://docs.rs/lib-unknown-sys) | ✅ | **系统接口**：多架构内联汇编裸系统调用 `syscall0`–`syscall6`、调用号/标志常量、零导入 ELF / Mach-O / Windows DLL 动态符号解析，以及低层信号/VEH/Mach 异常原语和 Unix/Linux/macOS/Windows `os` 薄封装（`poll`/`epoll`、FD/网络/文件/内存/环境控制、Unix `dlopen`/`dlsym`/`dlclose`、macOS `sysctl`/Mach VM/dyld、Windows 模块加载/进程/虚拟内存/文件映射/`DeviceIoControl`、可选 `sys-heap` 全局分配器适配器：`OsAllocator` / `LibcAllocator` / `MmapAllocator` / `ProcessHeapAllocator` 与 libc/Win32 堆原语） |
| [`types`] | [`lib-unknown-types`](https://docs.rs/lib-unknown-types) | ✅ | **安全内存**：`StackBytes` / `StackStr` / `StackCStr` 等 `volatile` 擦除式定容容器，常量时间比较 `ct_eq`、零拷贝转换与跨位宽视图 |
| [`crypto`] | [`lib-unknown-crypto`](https://docs.rs/lib-unknown-crypto) | ✅ | **密码与混淆**：RFC 8439 ChaCha20、AAC2612181 / AAC2612182 混淆密码、S/P 盒、常数时间 PKCS#7 / ISO-7816 填充与浮点替身原语 |
| [`hash`] | [`lib-unknown-hash`](https://docs.rs/lib-unknown-hash) | ✅ | **轻量哈希**：32 字节分块多泳道乘法链 `Hasher2612181`、128 位模糊哈希 `fh2612241`（5 字节滑窗 + 四分位 2 位量化）、6 种 128 位轻量雪崩混合 `hmix2612301`（`h1`–`h6`）与无 `std` 定容开放寻址 `SHashMap` |
| [`binfmt`] | [`lib-unknown-binfmt`](https://docs.rs/lib-unknown-binfmt) | ❌ | **二进制格式解析**：安全的 `no_std` ELF32/64、PE32/PE32+、Mach-O64 解析（头/段/节/符号/导入导出/重定位/Export Trie），零分配 Reader 核心与可选 `alloc` 拥有型接口，供 `sys` 与 `protect` 共用 |
| [`encoding`] | [`lib-unknown-encoding`](https://docs.rs/lib-unknown-encoding) | ✅ | **编码**：`hex` / `base64`（标准 & URL-safe）/ `e2612181`（二值空白隐写）编解码 |
| [`opaque`] | [`lib-unknown-opaque`](https://docs.rs/lib-unknown-opaque) | ❌ | **不透明谓词**：编译期随机恒真 / 恒假谓词（`fast` / `medium` / `heavy`）、`verify_with` 校验分发、`cfg_if!` / `cfg_match!` 宏 |
| [`protect`] | [`lib-unknown-protect`](https://docs.rs/lib-unknown-protect) | ❌ | **运行时保护**：默认 `protect` 聚合启用全部四个探针特性：`protect-detect-dbg`（Linux/Android 反调试探针；macOS `sysctl_ptrace` / dyld `suspicious_dylibs` / 环境变量探针；Windows 独立反调试探针；其它目标不编译探针）、`protect-detect-sandbox`（时钟漂移、环境变量用户名/主机名与系统 API 不一致检测 `env_identity_mismatch`）、`protect-detect-vm`（按当前 OS/架构条件编译的 CPUID hypervisor/品牌/自洽性、`VBoxVBoxVBox`+`Hv#1`、环境变量用户名/主机名特征 `env_fingerprint`、x87/BT/SIMD/LSE 指令语义、DMI 云指纹/VirtualBox 扩展字段、PCI/SCSI/USB/存储设备描述符、ACPI FADT 与 OEM 原始表、Guest Additions 注册表/文件、Windows MAC OUI/共享卷/GA ISO 卷标、ARM64 设备树、sysfs、macOS sysctl、Windows Media Foundation 硬件编码器、Wine 特有导出检测）与 `protect-detect-hook`（进程内只读 hook/完整性探针：patch 分类/框架签名/trampoline 验证、Unix maps/fd、Linux 序言/全可执行段/smaps/GOT、Windows ntdll/导出/固定调试 API/EAT/IAT/私有页/全 `.text`、macOS `__TEXT` 权限/dyld/csops、Android 命名页/maps/PLT-GOT）；各探针独立返回 `Option<u64>` 不透明令牌（校验 `true` 表示通过无风险；`false` 表示风险或核心截断/缺失，且 `verify(token)?.1.1` 为 `1..=255` 命中确定性评分；`None` 表示无法判定）；提供根入口 `detect()` 与四模块 `detect()` 分层聚合（L0→L4 固定层序、层内运行期随机、累计 230 分立即返回风险，高确定性探针可单项触发）；`protect` 聚合默认包含 `protect-runtime-lock`，后者提供双帧运行时锁/单向熔断状态机及基于 `detect()` 的全局门禁与周期调度（`RUNTIME_LOCK` / `advance_detect` / `fast_check` / `periodic_detect*`，因此需 `target_has_atomic = "64"`）；始终 `no_std` |
| [`compiletest`] | [`lib-unknown-compiletest`](https://docs.rs/lib-unknown-compiletest) | ❌（需 `std`） | **开发期编译测试**：动态生成临时 Cargo 工程并编译运行代码片段，支持超时与缓存 |

[`errors`]: https://docs.rs/lib-unknown-errors
[`polymorphism`]: https://docs.rs/lib-unknown-polymorphism
[`hide`]: https://docs.rs/lib-unknown-hide
[`lock`]: https://docs.rs/lib-unknown-lock
[`rand::seed`]: https://docs.rs/lib-unknown-seed
[`rand`]: https://docs.rs/lib-unknown-rand
[`sys`]: https://docs.rs/lib-unknown-sys
[`types`]: https://docs.rs/lib-unknown-types
[`crypto`]: https://docs.rs/lib-unknown-crypto
[`hash`]: https://docs.rs/lib-unknown-hash
[`encoding`]: https://docs.rs/lib-unknown-encoding
[`opaque`]: https://docs.rs/lib-unknown-opaque
[`protect`]: https://docs.rs/lib-unknown-protect
[`compiletest`]: https://docs.rs/lib-unknown-compiletest
[`binfmt`]: https://docs.rs/lib-unknown-binfmt

> **特性隔离说明**：直接依赖子 crate 时，其默认 Feature 与门面默认集合不同——`types` 默认启用全部栈容器，`encoding` 默认启用 `encoding` 聚合（hex / base64 / e2612181），`hash` 默认启用 `hash` 聚合（含 `hash-fh2612241`、`hash-hashmap`、`hash-hmix2612301` 与 `hash-seed`），`rand` 默认启用 `rand` 聚合，`crypto` 默认启用 `crypto` 聚合，`opaque` 默认不启用额外特性（`default = []`），`protect` 默认启用 `protect` 聚合（包含 `protect-detect-dbg`、`protect-detect-sandbox`、`protect-detect-vm`、`protect-detect-hook` 全部四个探针特性以及 `protect-runtime-lock`），`binfmt` 默认启用全部格式解析，`sys` 子 crate 的 `default = ["sys", "sys-auto-open", "sys-io", "sys-fs"]`（`sys` 聚合包含 `sys-win` / `sys-unix`；`sys-io`、`sys-fs` 与由 `sys-fs` 传递启用的 `sys-time` 同属默认集合）。门面及工作区内部依赖均关闭子 crate 默认 Feature，按门面所选功能显式启用；由于 Cargo 会合并依赖图中同一 crate 的 Feature，上游其他依赖仍可能额外激活功能。

---

## 适用场景 (When to Use)

**适合：**
- **安全研究与授权渗透测试**：需要规避静态特征识别、支持零导入动态 API 解析的对抗性评估框架；
- **受控客户端 / 载荷开发**：希望在无 libc 环境下运行、且对二进制体积与静态特征敏感的可执行组件；
- **资源受限的嵌入式 / 无标准库环境**：需要轻量随机数、定容编码与自动擦除缓冲容器的 `no_std` 开发。

**不适合：**
- 依赖 Tokio 等标准异步运行时或重型 `std` 网络/文件系统生态的常规业务服务；
- 目标架构不在 `sys` 内联汇编支持列表（如 `armv7`）且必须执行系统调用的原生项目。

---

## 特性标志 (Feature Flags)

本项目支持以下 [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)：

### 全局与构建控制特性

| Feature | 默认启用 | 依赖 | 说明 |
|:---|:---:|:---|:---|
| `default` | ✅ | `rand`, `sys`, `types`, `crypto`, `hash`, `lock`, `encoding` | 默认启用的标准特性集合 |
| `std` | ❌ | `alloc`, `lib-unknown-lock?/std`, `lib-unknown-rand?/std` | 启用标准库；关闭 `no_std`，`lock` 同步原语切换为 `std::sync` 阻塞实现；同时启用 `rand-cwg` 时 `rand` 全局默认源切换为每线程 `Cwg128x64` |
| `alloc` | ❌ | `lib-unknown-errors/alloc`, `lib-unknown-protect?/alloc`, `lib-unknown-rand?/alloc`, `lib-unknown-types?/alloc`, `lib-unknown-encoding?/alloc`, `lib-unknown-sys?/alloc`, `lib-unknown-binfmt?/alloc` | 为已启用的组件提供堆分配支持，不单独激活可选组件 |
| `compiletest` | ❌ | `dep:lib-unknown-compiletest`, `std` | 动态编译运行代码片段（仅开发期） |

### 核心功能模块与子特性

| Feature | 默认启用 | 依赖 | 说明 |
|:---|:---:|:---|:---|
| `rand` | ✅ | `rand-default`, `rand-chacha`, `rand-xoshiro` | 全部随机数能力（`rand-cwg` 由 `rand-default` 启用） |
| `rand-default` | ✅ | `rand-seed`, `rand-core`, `rand-cwg` | `rand` 的默认源组合（熵源 + 核心 trait + 线程级 CWG） |
| `rand-seed` | ✅ | `dep:lib-unknown-rand`, `lib-unknown-rand/rand-seed` | 微架构熵源（TSC / 寄存器签名 / 栈混合）；WASM 平台绑定在 `lib-unknown-seed` |
| `rand-core` | ✅ | `rand-splitmix64`, `dep:lib-unknown-rand`, `lib-unknown-rand/rand-core`, `crypto-core` | `RngCore` / `Rng` 等核心 trait 与全局便捷接口 |
| `rand-splitmix64` | ✅ | `dep:lib-unknown-rand`, `lib-unknown-rand/rand-splitmix64`, `crypto-core` | SplitMix64 生成器（含原子共享变体） |
| `rand-cwg` | ✅ | `dep:lib-unknown-rand`, `lib-unknown-rand/rand-cwg`, `crypto-core` | CWG 64 / 128 位及 `Cwg128x64` 生成器 |
| `rand-chacha` | ✅ | `dep:lib-unknown-rand`, `lib-unknown-rand/rand-chacha`, `crypto-core` | ChaCha 8 / 12 / 14 / 20 轮生成器 |
| `rand-xoshiro` | ✅ | `dep:lib-unknown-rand`, `lib-unknown-rand/rand-xoshiro`, `crypto-core` | xoshiro256 / xoroshiro128 四种变体 |
| `sys` | ✅ | `sys-win`, `sys-unix` | 全部系统接口 |
| `sys-win` | ✅ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-win` | Windows DLL 动态符号解析（仅 Windows 目标编译） |
| `sys-unix` | ✅ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-unix` | Unix 动态解析（Linux/Android ELF、macOS Mach-O 零导入查找）与高层封装 |
| `sys-auto-open` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-auto-open` | `resolve` 未命中时自动加载系统目录未加载库；关闭后直接转发 `resolve_now`（子 crate 默认启用，门面默认不启用） |
| `sys-io` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-io` | 稳定、std 风格的高层 `io` 层（`Read` / `Write` / `Seek`、`Error` / `ErrorKind`、`print` / `eprint`；Unix fd + Windows Win32 句柄） |
| `sys-fs` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-fs` | 稳定、std 风格的 `fs` 层（`File` / `OpenOptions`、元数据 / 权限、目录迭代、复制 / 递归删除 / 硬链接；平台原生借用路径；`alloc` 下含 `PathBuf` / `read` / `read_to_string` / `read_link` / `canonicalize`） |
| `sys-time` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-time` | 跨平台时钟：`Instant` / `SystemTime` / `Duration`（零分配） |
| `sys-thread` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-thread` | 线程原语：`sleep` / `yield_now` / `current_id` |
| `sys-env` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-env` | 环境变量与命令行参数（零分配核心 `for_each_arg` / `for_each_var` / `with_var` / `var_into` / `set_var_bounded` / `remove_var_bounded` 及 `*_with_scratch` 变体；`alloc` 下额外提供拥有型 `args` / `vars` / `var` 与 `unsafe` 的 `set_var` / `remove_var`） |
| `sys-heap` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-heap` | 高层全局分配器适配器与平台堆原语（`OsAllocator` / `LibcAllocator` / `MmapAllocator` / `ProcessHeapAllocator` 实现 `GlobalAlloc`，以及 `os::unix::heap` / `os::win::heap` 原始封装）；不自动注册 `#[global_allocator]`，由最终二进制显式声明 |
| `types` | ✅ | `types-str`, `types-buffer`, `types-cstr` | 全部擦除式安全容器 |
| `types-buffer` | ✅ | `dep:lib-unknown-types`, `lib-unknown-types/types-buffer` | 定容字节 / 宽位宽容器（`StackBytes` / `HeapBytes` 等） |
| `types-str` | ✅ | `types-buffer`, `lib-unknown-types/types-str` | UTF-8 安全字符串容器 |
| `types-cstr` | ✅ | `types-buffer`, `lib-unknown-types/types-cstr` | NUL 结尾 C 字符串容器 |
| `crypto` | ✅ | `crypto-core`, `crypto-aac2612181`, `crypto-chacha20`, `crypto-aac2612182` | 全部密码与混淆能力 |
| `crypto-core` | ✅ | `lock`, `dep:lib-unknown-crypto`, `lib-unknown-crypto/crypto-core` | S/P 盒、填充、置换与混合原语（`mix` / `mix2612183` 可逆置换族） |
| `crypto-aac2612181` | ✅ | `crypto-core`, `lib-unknown-crypto/crypto-aac2612181` | AAC2612181 第一代字节级混淆 |
| `crypto-aac2612182` | ✅ | `crypto-core`, `lib-unknown-crypto/crypto-aac2612182` | AAC2612182 64 字节分组混淆 |
| `crypto-chacha20` | ✅ | `crypto-core`, `lib-unknown-crypto/crypto-chacha20` | RFC 8439 ChaCha20 |
| `hash` | ✅ | `hash-core`, `hash-fh2612241`, `hash-hashmap`, `hash-hmix2612301`, `hash-seed` | 轻量哈希、模糊哈希、128 位雪崩混合与定容哈希表 |
| `hash-core` | ✅ | `lock`, `dep:lib-unknown-hash`, `lib-unknown-hash/hash-core` | `Hasher2612181` 轻量哈希与 `BuildHasher` 便捷接口 |
| `hash-fh2612241` | ✅ | `hash-core`, `lib-unknown-hash/hash-fh2612241` | 128 位轻量模糊哈希 `fh2612241`（5 字节滑窗/四分位量化，`fh2612241_calc` / `fh2612241_diff`） |
| `hash-hashmap` | ✅ | `hash-core`, `lib-unknown-hash/hash-hashmap` | 无 `std` 定容 `SHashMap` |
| `hash-hmix2612301` | ✅ | `hash-core`, `lib-unknown-hash/hash-hmix2612301` | 6 种 128 位轻量雪崩混合函数 `hmix2612301`（`h1`–`h6`，`u128 -> u128` 双射混合） |
| `hash-seed` | ✅ | `dep:lib-unknown-hash`, `lib-unknown-hash/hash-seed` | 使 `SHashMap::new()` 使用 `lib-unknown-seed` 动态播种（蕴含 `hash-hashmap`） |
| `binfmt` | ❌ | `binfmt-elf`, `binfmt-pe`, `binfmt-macho` | ELF / PE / Mach-O 二进制解析原语（子 crate 默认启用，门面默认不启用） |
| `binfmt-elf` | ❌ | `dep:lib-unknown-binfmt`, `lib-unknown-binfmt/binfmt-elf` | ELF32/ELF64 小端解析与运行时内存符号解析 |
| `binfmt-pe` | ❌ | `dep:lib-unknown-binfmt`, `lib-unknown-binfmt/binfmt-pe` | PE32/PE32+ 头、导出、导入与重定位解析 |
| `binfmt-macho` | ❌ | `dep:lib-unknown-binfmt`, `lib-unknown-binfmt/binfmt-macho` | Mach-O 64 位小端与 Export Trie 解析 |
| `hide-lazy` | ✅ | `lib-unknown-hide/hide-lazy` | 启用 `hide_array_lazy!` / `hide_bytes_lazy!` 惰性混淆宏（`lock` 自动包含本特性） |
| `hide-xref` | ❌ | `lib-unknown-hide/hide-xref` | 启用静态单切片 xref 阻断模块与 `xref_str!` / `xref_array!` 宏（蕴含 `hide-lazy`） |
| `lock` | ✅ | `dep:lib-unknown-lock`, `hide-lazy` | `OnceLock` / `LazyLock` / `Mutex` / `RwLock`；`std` 下切换阻塞包装 |
| `encoding` | ✅ | `encoding-e2612181`, `encoding-hex`, `encoding-base64` | hex / base64 / E2612181 编解码 |
| `encoding-hex` | ✅ | `dep:lib-unknown-encoding`, `lib-unknown-encoding/encoding-hex` | 十六进制编解码 |
| `encoding-e2612181` | ✅ | `dep:lib-unknown-encoding`, `lib-unknown-encoding/encoding-e2612181`, `crypto-core` | E2612181 二值符号编码（每字节 8 符号 + 按索引扰动，空白隐写） |
| `encoding-base64` | ✅ | `dep:lib-unknown-encoding`, `lib-unknown-encoding/encoding-base64` | Base64 编解码（含 URL-safe 字母表） |
| `opaque` | ❌ | `dep:lib-unknown-opaque` | 编译期随机不透明谓词与 `verify` 校验分发 |
| `protect` | ❌ | `protect-detect-dbg`, `protect-detect-sandbox`, `protect-detect-vm`, `protect-detect-hook`, `protect-runtime-lock` | 运行时保护探针聚合（默认包含四类探针与运行时锁，因此需要 `target_has_atomic = "64"`）；只需部分探针时可在门面显式启用对应 `protect-*` 子特性或直接依赖子 crate |
| `protect-detect-dbg` | ❌ | `alloc`, `dep:lib-unknown-protect`, `lib-unknown-protect/protect-detect-dbg` | 反调试探针 |
| `protect-detect-sandbox` | ❌ | `alloc`, `dep:lib-unknown-protect`, `lib-unknown-protect/protect-detect-sandbox` | 沙箱探针：时钟漂移、用户名/主机名不一致检测 |
| `protect-detect-vm` | ❌ | `alloc`, `dep:lib-unknown-protect`, `lib-unknown-protect/protect-detect-vm` | 虚拟化 / 模拟执行探针与 Windows WMF 硬件编码器探针 |
| `protect-detect-hook` | ❌ | `alloc`, `dep:lib-unknown-protect`, `lib-unknown-protect/protect-detect-hook` | 运行时 hook / 完整性探针 |
| `protect-runtime-lock` | ❌ | `dep:lib-unknown-protect`, `lib-unknown-protect/protect-runtime-lock` | 双帧运行时锁与单向熔断状态机（`peek()` / `LockState` 区分瞬态竞争与终态、`try_is_primed()`、`checkpoint()` / `check_anchor()` 锚点校验、纯锁与熔断）；同时启用任一 `protect-detect-*` 探针特性时提供 `detect()` 驱动的全局门禁 `RUNTIME_LOCK` 与 `advance_detect` / `fast_check` / `periodic_detect*` 周期调度（`detect()` 返回 `None` 按 fail-closed 处理）；依赖 `crypto-core`、`lib-unknown-lock` 与 `lib-unknown-opaque`，要求 64 位原子操作 |

### 高级与平台专属特性

| Feature | 默认启用 | 依赖 | 说明 |
|:---|:---:|:---|:---|
| `sys-win-evasion-fsgsbase` | ❌ | `sys-win`, `lib-unknown-sys/sys-win-evasion-fsgsbase` | 仅 Windows x86_64：用 `RDGSBASE` 取代 `gs:[0x60]` 读取 PEB；需硬件与系统支持 FSGSBASE，无运行时回退 |
| `sys-cache-{48,64,96,128}` | ❌ | `dep:lib-unknown-sys`, `lib-unknown-sys/sys-cache-{48,64,96,128}` | 控制 `resolve` 的 LRU 缓存槽位大小（默认 48，多特性取最大值） |

最小化构建示例：

```bash
cargo build --release --no-default-features --features rand,types
```

---

## 平台与环境支持 (Platform Support)

- **MSRV**：`1.92`。
- **`no_std` 支持**：默认不启用 `std`（`#![no_std]`），不链接 libc，无需 C 工具链或 `pkg-config`。开启 `std` 会传递启用 `alloc`，也可单独开启 `alloc`；启用 `alloc` 的特性与接口（包括 `HeapBuffer` / `HeapBytes` / `HeapStr` / `HeapCStr` 等堆容器、`sys-env` 的拥有型 `String` 接口、部分 `sys` 文件/路径接口、`protect` 探针、编码/哈希/随机数的分配辅助接口等）需要全局分配器，`compiletest` 与 `std` 需要标准库支持。`sys-env` 核心接口零分配、不要求全局分配器；`protect` 等特性仍会传递启用 `alloc`，在无全局分配器的 `no_std` 目标上会因此不满足构建条件。门面默认不启用可选 `sys-heap`；需要内置分配器适配时可显式启用 `sys-heap` 并自行注册 `lib_unknown::sys::heap::OsAllocator`（或其他 `GlobalAlloc` 类型）。
- **WebAssembly**：均支持非 `sys` 模块（需使用 `--no-default-features`）：
  - `wasm32-unknown-unknown`：启用 `rand` 时通过 `wasm-bindgen` 获取浏览器 `performance.now()` 熵源。
  - `wasm32-wasip1` / `wasm32-wasip2`：`rand-seed` 通过 `wasi 0.14`（WASI 0.2 / preview2 绑定）读取单调时钟与 `wasi::random`，运行期需宿主提供 `wasi:clocks/monotonic-clock@0.2` 与 `wasi:random/random@0.2` 组件导入（仅支持 preview1 的运行时兼容性尚未验证）。

<details>
<summary><b>目标三元组支持矩阵与 CI 验证说明 (Target Support Matrix)</b></summary>
<br>

| 目标三元组 (Target Triple) | 架构 | 等级 (Tier) | CI 验证 | 备注 |
|:---|:---|:---:|:---:|:---|
| `x86_64-unknown-linux-gnu` | x86_64 | **Tier 1** | ✅ 测试 | fmt / clippy / no_std / test / doctest / doc（MSRV 1.92） |
| `x86_64-unknown-linux-musl` | x86_64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `i686-unknown-linux-gnu` | x86 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `aarch64-unknown-linux-gnu` | ARM64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `riscv64gc-unknown-linux-gnu` | RISC-V64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `loongarch64-unknown-linux-gnu` | LoongArch64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `x86_64-linux-android` | x86_64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `aarch64-linux-android` | ARM64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `i686-linux-android` | x86 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `armv7-linux-androideabi` | ARM | **Tier 3** | ✅ check | `sys` 不支持该架构；CI 以非 `sys` 特性集合 check |
| `x86_64-pc-windows-gnu` | x86_64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `x86_64-pc-windows-gnullvm` | x86_64 | **Tier 2** | ✅ check | CI 交叉 check（默认与全特性） |
| `x86_64-pc-windows-msvc` | x86_64 | **Tier 1** | ✅ 测试 | 原生 Windows x86_64：test / doctest / doc |
| `i686-pc-windows-msvc` | x86 | **Tier 1** | ✅ 测试 | 原生 Windows 32 位（i686）：test / doctest / doc |
| `aarch64-pc-windows-msvc` | ARM64 | **Tier 2** | ✅ check | CI `cargo check`（x64 runner 无法运行 arm64 二进制） |
| `x86_64-apple-darwin` | x86_64 | **Tier 1** | ✅ 测试 | 原生 macOS x86_64：test / doctest / doc |
| `aarch64-apple-darwin` | ARM64 | **Tier 1** | ✅ 测试 | 原生 macOS arm64：test / doctest / doc |
| `x86_64-unknown-none` | x86_64 | **Tier 3** | ✅ check | 非 `sys` + `alloc` 特性集合交叉 check |
| `powerpc64le-unknown-linux-gnu` | PowerPC64 (LE) | **Tier 3** | ✅ check | `sys` 不支持该架构；CI 以非 `sys` 特性集合 check |
| `powerpc-unknown-linux-gnu` | PowerPC | **Tier 3** | ✅ check | `sys` 不支持该架构；CI 以非 `sys` 特性集合 check |
| `riscv32imac-unknown-none-elf` | RISC-V32 | **Tier 3** | ✅ check | 裸机非 `sys` + `alloc` 特性集合 check |
| `wasm32-unknown-unknown` | Wasm | **Tier 2** | ✅ check | CI 以非 `sys` 特性集合 check |
| `wasm32-wasip1` | Wasm | **Tier 2** | ✅ check | CI 非 `sys` check；`rand-seed` 需 WASI 0.2 运行时 |
| `wasm32-wasip2` | Wasm | **Tier 3** | ✅ check | CI 非 `sys` check；`rand-seed` 需 WASI 0.2 运行时 |

**验证与等级说明：**
- **Tier 1（核心支持）**：CI 在原生 runner 上执行完整 `cargo test`（默认与 `--all-features`）、doctest 与文档构建。
- **Tier 2（次级支持）**：CI `check-targets` 执行交叉编译 `cargo check`，不承诺覆盖全部运行期用例。
- **Tier 3（兼容支持）**：部分目标仅做受限特性 `cargo check` 或尚未纳入 CI，不构成阻断门禁。

</details>

---

## 安全性 (Security)

- **`unsafe` 代码政策**：`unsafe` 仅限于 syscall 内联汇编、擦除式容器、惰性初始化（`lock`）、哈希未对齐读取、编码指针运算、AAC2612181 混淆原语、硬件计时器/TRNG 内联汇编、`rand` 线程局部存储、`protect` WinAPI 与崩溃处置、`hide_array!` 展开及 `xref` 指针重建等受控边界，相关代码块均附 `SAFETY` 前置条件注释；核心公开接口的 `unsafe` 契约在 rustdoc `# Safety` 中说明。
- **敏感数据擦除**：擦除式容器在 `Drop`、显式 wipe 与原地变更时通过 volatile 写入与编译器屏障清零受影响区间/槽位，避免优化器消除；定容容器在初始化时已全零，`truncate`/`pop`/`push` 等按实际受影响区间或入参副本擦除，字符串/`CStr` 解析失败路径及跨容器 `TryFrom` 搬运同样先擦除源缓冲。具体保证与限制见 `lib-unknown-types` 文档。
- **漏洞披露**：若发现安全隐患，请通过 [GitHub Private Vulnerability Reporting](https://github.com/AlbusPhos/lib-unknown/security/advisories/new) 提交，或发送邮件至 `owo.zzz@proton.me`。**请勿**为未公开的安全漏洞创建公开 Issue 或 Pull Request。

---

## 贡献 (Contributing)

欢迎提交 Issue 报告问题或发起 Pull Request 贡献代码！

- 提交新功能 PR 前，请先阅读本项目的[设计哲学](#设计哲学-design-philosophy)与完整开发规范 [CONTRIBUTING.md](https://github.com/AlbusPhos/lib-unknown/blob/main/CONTRIBUTING.md)；与核心定位冲突的功能特性可能不会被合入，建议先通过 Issue 讨论。
- 提交 PR 前请确保在本地（MSRV `1.92`）通过以下检查（完整清单见 `CONTRIBUTING.md` §6）：

```bash
cargo fmt --all -- --check
cargo +1.92 clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test --workspace --doc --all-features --locked
cargo test -p lib-unknown --no-default-features --locked
RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" \
  cargo doc --workspace --no-deps --all-features --locked
cargo publish --workspace --dry-run --locked
```

- 改动涉及 `feature` 或 `pub` API 时，请同时更新 README 与 CHANGELOG。

---

## 变更日志 (Changelog)

本项目遵循 [语义化版本 2.0.0 (SemVer)](https://semver.org/lang/zh-CN/) 规范。各版本的详细变更记录请查阅 [CHANGELOG.md](https://github.com/AlbusPhos/lib-unknown/blob/main/CHANGELOG.md)。

---

## 开源协议 (License)

本项目基于 [MPL-2.0](https://github.com/AlbusPhos/lib-unknown/blob/main/LICENSE) 协议开源。除非另有明确声明，您提交的任何贡献默认按同等协议条款授权。
