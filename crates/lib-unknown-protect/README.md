# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

---

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试（Linux / macOS / Windows）、沙箱检测（时钟漂移与 Windows Media Foundation 硬件编码器）以及虚拟化 / 模拟执行纯探针（`anti-vm`，默认关闭）。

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

// `check` 返回 `Option<u64>`：`None` 表示没有任何探针可判定（不要当作通过）。
if let Some(token) = anti_dbg::check(1) {
    // 令牌必须可验证；布尔结果取决于运行环境（true = 通过、无风险）。
    assert!(verify(token).is_ok());
}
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

### 虚拟化 / 模拟执行纯探针（需 `"anti-vm"` 特性）

```rust
# #[cfg(feature = "anti-vm")]
# {
use lib_unknown_opaque::verify;
use lib_unknown_protect::anti_vm;

// 纯探针返回 `Option<u64>`：`None` 表示平台/CPU 特性不支持或无法判定，不能当作通过。
if let Some(token) = anti_vm::hypervisor_signature() {
    // 校验 `true` 表示未发现 hypervisor 签名，`false` 表示命中风险。
    assert!(verify(token).is_ok());
}
# }
```

## 核心接口

| 导出项 | Feature 要求 | 职责说明 |
|:-------|:-------------|:---------|
| `anti_dbg::check` | `"anti-dbg"` | 执行一轮反调试检查并返回聚合令牌 `Option<u64>`（Linux/Android、Windows 自动分派；无可判定探针时返回 `None`） |
| `anti_dbg::*` | `"anti-dbg"` | 单探针入口（TracerPid、wchan、maps、env、PEB、硬件断点等），均返回 `Option<u64>`；`ptrace_traceme` 需单线程启动阶段单独调用，不在 `check` 中 |
| `anti_sandbox::clock_drift` | `"anti-sandbox"` | 时钟漂移检测（单调时钟 / 墙钟 / 硬件计时器三方交叉校验），返回 `Option<u64>`；不支持的时钟目标返回 `None` |
| `anti_sandbox::wmf` | `"anti-sandbox"`（仅 Windows） | Windows Media Foundation 硬件编码器真实性检测，返回 `Option<u64>` |
| `anti_vm::hypervisor_signature` / `anti_vm::hypervisor_leaf_consistent` | `"anti-vm"` | x86/x86_64 CPUID hypervisor 签名与 hypervisor 叶自洽性探针，返回 `Option<u64>`；非 x86/x86_64 返回 `None`；`hypervisor_signature` 在 hypervisor 叶无效时返回 `None`，`hypervisor_leaf_consistent` 将其以及 `bit31=0` 时仍暴露的 hidden hypervisor 叶签名判为命中（`false`） |
| `anti_vm::cpuid_virtual_brand` / `anti_vm::cpuid_identity_consistent` | `"anti-vm"` | x86/x86_64 CPUID 品牌串与身份自洽性探针，返回 `Option<u64>`；`cpuid_virtual_brand` 匹配已知虚拟/模拟器品牌串（如 QEMU TCG / QEMU Virtual CPU / Bochs / VirtualBox），`cpuid_identity_consistent` 检查厂商、品牌串与 VMX/SVM 特性位是否自洽；非 x86/x86_64 或无法判定返回 `None` |
| `anti_vm::bt_flags` | `"anti-vm"` | x86_64 `BT` 指令标志保留探针，返回 `Option<u64>`；非 x86_64 返回 `None` |
| `anti_vm::fsin_inf` / `anti_vm::fprem_pc` / `anti_vm::stack_overflow` / `anti_vm::x87_control_word_anomaly` | `"anti-vm"` | 仅 x86_64 的 x87 语义与控制字探针，返回 `Option<u64>`；`fsin_inf` 检查 `FSIN(±∞)`、`FCOS(±∞)` 与 `FSQRT(-1)`，`fprem_pc` 检查 `FPREM` 精度控制，`stack_overflow` 检查 x87 栈上溢与空栈下溢，`x87_control_word_anomaly` 检查 x87 控制字异常初值（如 `0x0000` 对比原生 `0x037f`）；执行型探针返回前恢复 x87/MXCSR 状态；其它架构返回 `None` |
| `anti_vm::vex_three_operand` / `anti_vm::vminss_daz` | `"anti-vm"` | 仅 x86_64 且 CPU 与 OS 支持 AVX（OSXSAVE/AVX 与 XCR0.SSE/AVX）时执行的 VEX / DAZ SIMD 语义探针，否则返回 `None`；`vminss_daz` 恢复 MXCSR |
| `anti_vm::lse_signed_minmax` | `"anti-vm"` | AArch64 LSE 窄宽度有符号 min/max 语义探针（仅 AArch64 且 LSE 可用时执行），否则返回 `None` |
| `anti_vm::dmi_fingerprint` | `"anti-vm"` | Linux/Android 读取 `/sys/class/dmi/id/*`、Windows 解析 SMBIOS（`GetSystemFirmwareTable('RSMB')`）匹配虚拟平台标识的 DMI 探针；含云平台精确 DMI 指纹（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2，EC2 `.metal` 排除，Google 标识单独不命中），其它平台或读取失败返回 `None` |
| `anti_vm::pci_virtual_device` | `"anti-vm"` | Linux/Android 只读 `/sys/bus/pci/devices/*` 的 `vendor` / `device`，Windows 枚举注册表 PCI 设备匹配虚拟 PCI 设备组合；其它平台或读取失败返回 `None` |
| `anti_vm::arm64_dt_hypervisor` | `"anti-vm"` | AArch64 Linux/Android 读取 `/proc/device-tree/hypervisor/compatible` 与 `compatible` 并精确匹配 `linux,dummy-virt`；非 Linux/Android AArch64 或读取失败返回 `None` |
| `anti_vm::sysfs_hypervisor_type` | `"anti-vm"` | Linux/Android 读取 `/sys/hypervisor/type` 检查是否暴露 hypervisor 类型；非 Linux/Android、路径不存在或读取失败返回 `None` |
| `anti_vm::windows_acpi_hypervisor_vendor` | `"anti-vm"` | Windows 读取 ACPI FADT 偏移 268 的 8 字节 Hypervisor Vendor Identity 并检查是否非零；非 Windows 或读取失败返回 `None` |
| `anti_vm::hypervisor_present` | `"anti-vm"` | macOS sysctl 虚拟化检测探针；非 macOS 平台返回 `None` |

**令牌语义**：`Some(token)` 经 `verify(token)` 校验后，`true` 表示检查通过、无风险；`false` 表示命中风险；`Err(_)` 表示令牌被篡改或损坏，调用方应 fail-closed。`None` 表示当前环境无法判定（例如 `/proc` 不可读、系统调用失败或探测权限受限）。

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `anti-dbg` | ✅ | 反调试探针；Linux / macOS / Windows 实现按目标平台自动选择 |
| `anti-sandbox` | ❌ | 沙箱探针：时钟漂移（全平台）+ Windows Media Foundation 硬件编码器检测（仅 Windows 编译） |
| `anti-vm` | ❌ | 虚拟化 / 模拟执行纯探针：CPUID（hypervisor / 品牌 / 自洽性）/ BT / x87 / AVX SIMD / AArch64 LSE / DMI（含云指纹）/ PCI（含 Windows 注册表）/ ACPI / 设备树 / sysfs / macOS sysctl；仅独立探针，不含权重、评分或聚合 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：始终以 `#![no_std]` 编译；不链接 libc。探针通过 `alloc`、`lib-unknown-sys` 的裸系统调用 / 原生 ABI 完成工作。测试模块使用标准库。
- **目标平台**：与 `lib-unknown-sys` 一致。`anti-dbg` 的 Linux 探针面向 Linux/Android，Windows 探针面向 Windows，macOS 仅提供环境变量探针；`armv7` 等 `sys` 不支持的架构无法启用默认 `anti-dbg`。`anti-sandbox` 的时钟漂移依赖 `sys-time` / `sys-thread`，在其它目标上编译并返回 `None`；WMF 探针仅 Windows 编译。
- **WMF 探针**：会初始化 COM / Media Foundation 并以独占随机名写临时文件，应在专用阻塞线程执行，不要在 UI 线程或信号处理函数中调用。
- **时钟漂移探针**：同步休眠采样，典型阻塞 60–120ms、最坏约 360ms，不要放在异步执行器或实时线程。
- **`anti-vm` 纯探针范围**：默认关闭，仅在启用 `anti-vm` 特性时编译。所有公开探针均为独立纯探针，统一返回 `Option<u64>`：`Some(token)` 经 `verify` 校验后 `true` 表示未发现目标特征（pass），`false` 表示命中风险；`None` 表示平台不支持、CPU 特性不满足、系统只读路径不可读或无法安全判定，调用方不得将 `None` 当作通过。模块不提供权重、评分、阈值、聚合或策略判定，需要组合时由调用方自行合并令牌（如 `lib_unknown_opaque::token_and`）。
- **CPU 语义门控与状态恢复**：x87 语义探针（`fsin_inf` / `fprem_pc` / `stack_overflow`）仅 x86_64 执行，运行前经 `FXSAVE` 保存当前线程 x87/MXCSR 状态并在返回前用 `FXRSTOR` 恢复（异常屏蔽下执行）；`fsin_inf` 覆盖 `FSIN(±∞)`、`FCOS(±∞)` 与 `FSQRT(-1)`，`stack_overflow` 覆盖栈上溢与空栈下溢；`x87_control_word_anomaly` 仅 x86_64 读取当前线程 x87 控制字以发现异常初值（如 `0x0000` 对比原生 `0x037f`）；AVX 探针（`vex_three_operand` / `vminss_daz`）仅 x86_64 且 CPUID 报告 OSXSAVE/AVX、`XGETBV(0)` 确认 XCR0.SSE/AVX 时执行，否则返回 `None`（默认 Unicorn 等模拟环境因 AVX 门控返回 `None`），`vminss_daz` 保存并恢复 MXCSR；`bt_flags` 仅 x86_64；`lse_signed_minmax` 仅 AArch64 且 LSE 可用时执行；不支持的目标全部返回 `None`。
- **事实型探针与误报边界**：CPUID 探针只报告 hypervisor 位与 hypervisor 叶 / 厂商、品牌串与虚拟化特性位是否自洽，或是否命中已知虚拟品牌；`hypervisor_leaf_consistent` 在 `bit31=0` 时也检查 hidden hypervisor 叶签名。启用 VBS / Hyper-V 的 Windows 裸机（或嵌套虚拟化）同样会命中 hypervisor 签名，这是环境事实而非“恶意虚拟机”策略结论，判定由调用方完成。`dmi_fingerprint`（Linux/Android 读取 `/sys/class/dmi/id/*`，Windows 解析 SMBIOS）增加云平台精确 DMI 指纹（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2，EC2 `.metal` 排除，Google 标识单独不命中）与 `pci_virtual_device`（Linux/Android 只读 `/sys/bus/pci/devices/*`，Windows 枚举注册表 PCI 设备）同样只返回事实匹配结果；`arm64_dt_hypervisor`（Linux/Android AArch64 设备树 `/proc/device-tree/hypervisor/compatible` 与 `compatible` 的 `linux,dummy-virt` 精确匹配）、`sysfs_hypervisor_type`（Linux/Android `/sys/hypervisor/type`）、`windows_acpi_hypervisor_vendor`（Windows ACPI FADT 偏移 268 的 8 字节 Hypervisor Vendor Identity 非零检查）与 `hypervisor_present`（macOS sysctl）为对应平台固件/环境探针。路径不存在、读取失败或无法判定时返回 `None`，不把缺失当作命中或通过。
- **低权限用户态**：`anti-vm` 探针全部在用户态运行，不修改系统配置、不写文件、不加载库、不需要特权；仅使用 CPUID/浮点与寄存器指令、sysfs / procfs / 设备树只读文件、SMBIOS / 注册表 / ACPI 只读查询或 macOS sysctl。crate 始终 `#![no_std]` 且不链接 libc。

## 安全性 (Security)

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。

- **令牌不可伪造**：探针结果以 `lib-unknown-opaque` 的不透明谓词令牌表示；篡改或损坏会使 `verify` 返回错误，调用方应 fail-closed。内部多步检测通过 `token_and` 合并，合并失败时强制回退为 `false` 语义令牌（命中风险）。
- **`anti_dbg::ptrace_traceme`**：会 `fork` 子进程并尝试 `PTRACE_SEIZE` 父进程，只应在进程初始化、尚未启动多线程时调用；函数会自行检查线程数、非阻塞加锁并有界等待，但仍应避免与安装 `SIGCHLD` 处理器的代码并发。
- **环境变量探针**：Unix 上直接遍历 `environ`，调用期间不得由其他线程执行 `setenv` / `unsetenv`；非 UTF-8 值按“已设置”保守处理。
- **WMF 探针**：仅做能力探测，失败（虚拟机、无硬件编码器、COM 初始化失败）会返回 `false` 语义令牌（命中风险），不保证在所有 Windows 环境给出通过结论。
- **`anti-vm` 探针**：仅做用户态、不改动系统配置的事实探测，不提供权重、评分、聚合或策略结论；x87 / AVX 探针会临时切换线程浮点控制状态但保证返回前恢复原 `FXSAVE` 快照 / MXCSR，`x87_control_word_anomaly` 只读当前控制字；Windows ACPI FADT 按固定偏移读取 Hypervisor Vendor Identity，长度或读取失败时返回 `None`。CPUID 品牌/自洽性、hidden hypervisor 叶与云 DMI 规则可能因内核、固件或 VBS/Hyper-V 配置变化，VBS / Hyper-V 裸机会命中 CPUID hypervisor 签名，调用方需结合场景解释结果。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
