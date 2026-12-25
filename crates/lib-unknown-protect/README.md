# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

---

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试（Linux / Android / Windows；其它 Unix 仅环境变量探针）、时钟漂移沙箱检测（`protect-sandbox`）、虚拟化 / 模拟执行与 Windows Media Foundation 硬件编码器探针（`protect-vm`，默认关闭），以及进程内只读 hook / 完整性探针（`protect-hook` / `protect-hook-advanced`，默认关闭）。

特性围绕 `protect` 聚合组织：`default = ["protect"]`，聚合 `protect = ["protect-dbg"]` 仅默认启用反调试探针；`protect-sandbox`、`protect-vm` 与 `protect-hook` 是默认关闭、需显式启用的 opt-in 高危对抗特性，不进入 `protect` 聚合或 `default`；`protect-hook-advanced` 在 `protect-hook` 之上提供端口、线程数与固定负载时延基线等实验性探针。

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
# #[cfg(any(feature = "protect-dbg", feature = "protect-sandbox", feature = "protect-vm"))]
# fn main() {
use lib_unknown_opaque::{opaque_true, token_and, verify};

let token = token_and(&[opaque_true!(), opaque_true!()]).unwrap();
assert!(verify(token).unwrap().0);
# }
# #[cfg(not(any(feature = "protect-dbg", feature = "protect-sandbox", feature = "protect-vm")))]
# fn main() {}
```

### 反调试检查（默认特性 `protect-dbg`）

```rust
# #[cfg(feature = "protect-dbg")]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::dbg;

// `check` 返回 `Option<u64>`：`None` 表示没有任何探针可判定（不要当作通过）。
if let Some(token) = dbg::check(1) {
    // 令牌必须可验证；布尔结果取决于运行环境（true = 通过、无风险）。
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(feature = "protect-dbg"))]
# fn main() {}
```

### 沙箱探针（需 `"protect-sandbox"` 特性）

```rust
# #[cfg(feature = "protect-sandbox")]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::sandbox;

// 采样失败或当前目标不支持时返回 `None`（无法判定，不要当作通过）。
if let Some(token) = sandbox::clock_drift() {
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(feature = "protect-sandbox"))]
# fn main() {}
```

### 虚拟化 / 模拟执行纯探针（需 `"protect-vm"` 特性）

```rust
# #[cfg(feature = "protect-vm")]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::vm;

// 纯探针返回 `Option<u64>`：`None` 表示平台/CPU 特性不支持或无法判定，不能当作通过。
if let Some(token) = vm::hypervisor_signature() {
    // 校验 `true` 表示未发现 hypervisor 签名，`false` 表示命中风险。
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(feature = "protect-vm"))]
# fn main() {}
```

### Hook / 完整性探针（需 `"protect-hook"` 特性）

```rust
# #[cfg(feature = "protect-hook")]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::hook;

// 聚合入口：`None` 表示当前环境没有任何可判定探针，不能当作通过。
if let Some(token) = hook::check(1) {
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(feature = "protect-hook"))]
# fn main() {}
```

### 全探针报告示例

`examples/report.rs` 分批依次执行并打印 `lib-unknown-protect` 中已启用特性下的全部公开探针（每批结束后刷新标准输出）：

```bash
# 全部探针（detect::dbg + detect::sandbox + detect::vm）
cargo run -p lib-unknown-protect --example report --all-features

# 也可仅启用部分特性运行，例如只报告虚拟化 / 模拟执行探针
cargo run -p lib-unknown-protect --example report --features protect-vm

# hook 探针与 pattern 分类示例
cargo run -p lib-unknown-protect --example hook_report --features protect-hook
```

输出按 `== detect::dbg ==` / `== detect::sandbox ==` / `== detect::vm ==` 分批，每批以对齐表格打印 `probe` 与 `status` 两列：`pass`（检查通过、无风险）、`risk`（命中风险）、`none`（无法判定，不得当作通过）、`error`（令牌校验失败）。部分探针依赖运行环境与平台（详见下方接口表与平台支持说明）；Linux/Android 上 `ptrace_traceme` 应在单线程启动阶段调用，本示例为单线程顺序执行。

## 核心接口

| 导出项 | Feature 要求 | 职责说明 |
|:-------|:-------------|:---------|
| `detect::dbg::check` | `"protect-dbg"` | 执行一轮反调试检查并返回聚合令牌 `Option<u64>`：Linux/Android 始终运行 `TracerPid`，并从 `wchan` / `suspicious_dylibs` / `env` 中随机抽取至多 `n`（`u8` 参数）个补充探针；macOS 与其它 Unix 仅运行 `env`；Windows 以随机顺序运行 8 个独立探针（`is_debugger_present` / `remote_debugger_present` / `debug_port` / `debug_object` / `debug_flags` / `peb_being_debugged` / `peb_nt_global_flag` / `hardware_breakpoints`）；其它目标返回 `None`。没有任何可判定探针时返回 `None`，`ptrace_traceme` 不参与聚合。 |
| `detect::dbg::tracer_pid` / `detect::dbg::wchan` / `detect::dbg::suspicious_dylibs` / `detect::dbg::env` | `"protect-dbg"` | Linux/Android 单探针：`tracer_pid` 读取 `/proc/self/status` 的 `TracerPid`；`wchan` 读取 `/proc/thread-self/wchan`；`suspicious_dylibs` 读取 `/proc/self/maps`（`open` 带 `O_CLOEXEC`），关键字按每行路径 basename 匹配（保留 `libfrida-*`、`memfd:frida`、`(deleted)` 等，避免目录名误报），读取截断（未到 EOF 即达上限）或读取/解析失败返回 `None`（fail-closed，不再把截断 maps 判为通过）；`env` 遍历 Unix `environ` 检查注入环境变量，空值按未设置处理（不判风险），macOS 变量表包含 `DYLD_INSERT_LIBRARIES`，非 UTF-8 值按已设置保守处理，读取失败的变量不参与聚合。 |
| `detect::dbg::ptrace_traceme` | `"protect-dbg"` | Linux/Android 单独调用探针：先读 `TracerPid`，非 0 直接判 `risk`（能识别已附着的调试器）；随后 `fork` 子进程尝试以 `PTRACE_PEEKTEXT(-1)` / `PTRACE_SEIZE` 检测父进程：`PTRACE_PEEKTEXT(-1)` 的 `ESRCH` 视为未跟踪并继续，`EPERM` / `ENOSYS` 等其它错误或子进程 seize 失败（如 Yama `ptrace_scope=1`）返回 `None`（不误报风险）；仅成功 seize 判 `pass`。要求进程初始化、尚未多线程时调用，并避免与 `SIGCHLD` 处理器并发；子进程回收为尽力而为，不保证所有路径绝无僵尸。 |
| `detect::dbg::*`（Windows） | `"protect-dbg"` | Windows 独立探针：`is_debugger_present`、`remote_debugger_present`、`debug_port`、`debug_object`、`debug_flags`、`peb_being_debugged`、`peb_nt_global_flag`、`hardware_breakpoints`，均返回 `Option<u64>`。`debug_object` 在未调试进程查询返回 `STATUS_PORT_NOT_SET` 时判 `pass`、存在调试对象判 `risk`、其它错误返回 `None`；`peb_being_debugged` 支持 x86 / x86_64 / aarch64，`peb_nt_global_flag` 仅 x86 / x86_64；`hardware_breakpoints` 仅 x86_64（通过 VEH + `RaiseException` 捕获当前线程异常并读取 `CONTEXT` 的 `DR0–DR3` / `DR7` 使能位），x86 / aarch64 返回 `None`。 |
| `detect::sandbox::clock_drift` | `"protect-sandbox"` | 时钟漂移检测（单调时钟 / 墙钟 / 硬件计时器三方交叉校验），返回 `Option<u64>`；墙钟容差下限 20ms，覆盖旧 Windows 15.6ms 墙钟粒度；采样失败（含快照超时、单调时钟倒退或重试耗尽）返回 `None`（无法判定），不再编码为风险；真实检测到时钟异常返回 `risk`；不支持的时钟目标返回 `None`。 |
| `detect::vm::hypervisor_signature` / `detect::vm::hypervisor_leaf_consistent` | `"protect-vm"` | x86/x86_64 CPUID hypervisor 签名与 hypervisor 叶自洽性探针，返回 `Option<u64>`；非 x86/x86_64 返回 `None`；`hypervisor_signature` 在 hypervisor 叶无效时返回 `None`，`hypervisor_leaf_consistent` 将其以及 `bit31=0` 时仍暴露的 hidden hypervisor 叶签名判为命中（`false`）。 |
| `detect::vm::cpuid_virtual_brand` / `detect::vm::cpuid_identity_consistent` | `"protect-vm"` | x86/x86_64 CPUID 品牌串与身份自洽性探针，返回 `Option<u64>`；`cpuid_virtual_brand` 匹配已知虚拟/模拟器品牌串（如 QEMU TCG / QEMU Virtual CPU / Bochs / VirtualBox），`cpuid_identity_consistent` 检查厂商、品牌串与 VMX/SVM 特性位是否自洽；非 x86/x86_64 或无法判定返回 `None`。 |
| `detect::vm::bt_flags` | `"protect-vm"` | x86_64 `BT` 未定义标志行为指纹，返回 `Option<u64>`；Intel SDM 仅定义 `BT` 的 CF 为所选位、ZF 不受影响，OF/SF/AF/PF 为 undefined；本探针按原生实现保留的 OF/SF/AF/PF 值作为通过条件，存在合规实现行为不同导致误报的边界；非 x86_64 返回 `None`。 |
| `detect::vm::fsin_inf` / `detect::vm::fprem_pc` / `detect::vm::stack_overflow` / `detect::vm::x87_control_word_anomaly` | `"protect-vm"` | 仅 x86_64 的 x87 语义与控制字探针，返回 `Option<u64>`：`fsin_inf` 要求 `FSIN(±∞)` / `FCOS(±∞)` 返回 real indefinite + IE=1 + C2=0，`FSQRT(-1)` 仅要求 real indefinite + IE=1（SDM 中 C2 未定义，不再要求 C2=0）；`fprem_pc` 检查 `FPREM` 精度控制，`stack_overflow` 检查 x87 栈上溢与空栈下溢；执行型探针使用 `FXSAVE64` / `FXRSTOR64` 恢复完整 x87（含 FIP/FDP）、MXCSR 与异常屏蔽状态；`x87_control_word_anomaly` 仅只读 `FNSTCW`（不保存/恢复），检查 x87 控制字异常初值（如 `0x0000` 对比原生 `0x037f`）；其它架构返回 `None`。 |
| `detect::vm::vex_three_operand` / `detect::vm::vminss_daz` | `"protect-vm"` | 仅 x86_64 且 CPU 与 OS 支持 AVX（OSXSAVE/AVX 与 XCR0.SSE/AVX）时执行的 VEX / DAZ SIMD 语义探针，否则返回 `None`；`vminss_daz` 保存并恢复 MXCSR。 |
| `detect::vm::lse_signed_minmax` | `"protect-vm"` | AArch64 LSE 窄宽度有符号 min/max 语义探针（仅 AArch64 且 LSE 可用时执行），否则返回 `None`。 |
| `detect::vm::dmi_fingerprint` | `"protect-vm"` | Linux/Android 读取 `/sys/class/dmi/id/*`、Windows 解析 SMBIOS（`GetSystemFirmwareTable('RSMB')`）匹配虚拟平台标识的 DMI 探针；至少一个关键字段（`sys_vendor` / `product_name` / `bios_vendor` / `bios_version`）成功且非空才判定，关键字段读取错误或可能截断返回 `None`，缺失/空字段按空值，仅 `board_vendor` 可读不足以下结论（`board_vendor` 为辅助字段；Windows 解析含 `board_product` 用于 Parallels 规则）；SMBIOS/ACPI 读取长度按保守上限处理；含云平台精确 DMI 指纹（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2，EC2 `.metal` 排除，Google 标识单独不命中），其它平台或读取失败返回 `None`。 |
| `detect::vm::pci_virtual_device` | `"protect-vm"` | Linux/Android 只读 `/sys/bus/pci/devices/*` 的 `vendor` / `device`，任一目录项或属性读取/解析失败立即返回 `None`（fail-closed，不跳过条目后返回通过，也不因持续目录错误忙循环）；Windows 通过 CfgMgr32 `CM_Get_Device_ID_ListW`（`CM_GETIDLIST_FILTER_PRESENT` 与 `CM_GETIDLIST_FILTER_ENUMERATOR` 按位或，Filter=`PCI`）枚举当前存在的 PCI 设备并匹配虚拟 PCI 设备组合，`cfgmgr32.dll` 经 `resolve`（`sys-auto-open`）从系统目录按需解析，不再读取 `Enum\PCI` 注册表（消除历史幽灵设备误报）；API 缺失/读取失败/畸形列表返回 `None`；其它平台返回 `None`。 |
| `detect::vm::arm64_dt_hypervisor` | `"protect-vm"` | 仅 AArch64 Linux/Android 小端运行真实探针，读取 `/proc/device-tree/hypervisor/compatible` 与 `/proc/device-tree/compatible`：前者去除尾部 NUL/空白后非空即判 `risk`；后者按 NUL 拆分的完整条目精确等于 `linux,dummy-virt` 或 `apple,virtualization-generic-platform` 时判 `risk`；有非空条目但未命中判 `pass`；两文件均缺失/空返回 `None`；读错误或超过 1 MiB 上限返回 `None`；其它平台返回 `None`。 |
| `detect::vm::sysfs_hypervisor_type` | `"protect-vm"` | Linux/Android 读取 `/sys/hypervisor/type` 检查是否暴露 hypervisor 类型：路径不存在（`NotFound`）或权限/IO 读取错误返回 `None`；文件存在且去除两端 NUL/空白后为空判 `pass`（未暴露）；非空判 `risk`（暴露）；其它平台返回 `None`。 |
| `detect::vm::windows_acpi_hypervisor_vendor` | `"protect-vm"` | Windows 通过 `GetSystemFirmwareTable('ACPI', 'FACP')`（表 ID 按小端 `FACP` / `'PCAF'`，数值 `0x50434146`）读取 ACPI FADT，检查偏移 268 的 8 字节 Hypervisor Vendor Identity：任意非零字节（包括仅 ASCII 空白）即视为填有内容/判 `risk`，全 NUL 判 `pass`；FADT 签名须为 `FACP`，表长度 < 276、损坏、读取失败或超过保守读取上限返回 `None`；非 Windows 返回 `None`。 |
| `detect::vm::hypervisor_present` | `"protect-vm"` | macOS sysctl 虚拟化检测探针；非 macOS 平台返回 `None`。 |
| `detect::vm::wmf::check` | `"protect-vm"`（仅 Windows x86/x86_64/aarch64） | Windows Media Foundation 硬件编码器真实性检测的唯一公开入口（`check_hardware_authenticity` 已改为私有）：枚举到硬件 MFT 后验证 SinkWriter 输入配置（`SetInputMediaType` 失败视为失败）与 `BeginWriting` 成功，不再宣称完成真实硬件编码帧验证；随机名独占临时文件创建在临时目录（`C:\Windows\Temp\...` 或 `%TEMP%\...`）中；COM/MF 初始化与 RAII 释放需在专用阻塞线程执行；其它平台/架构返回 `None`。 |
| `detect::hook::check` | `"protect-hook"` | 执行一轮 hook 检测并返回聚合令牌 `Option<u64>`：按平台运行核心探针并从可判定补充探针中随机抽取至多 `n` 个（Linux：DBI 组合 + 函数序言，补充 smaps 私有页/内存快照/GOT；Android：DBI + 序言 + 命名页，补充 maps/trampoline/PLT-GOT/smaps/快照/GOT；Windows：ntdll stub + 导出序言，补充 EAT/IAT/私有可执行页/全 `.text`；macOS 委托 `macos::check`）；`None` 不参与聚合，全部不可判定返回 `None`。 |
| `detect::hook::pattern::classify_patch` / `decode_arm64` / `match_framework` / `resolve_jump_chain` / `validate_trampoline` | `"protect-hook"` | 平台无关纯逻辑原语：x86/x86_64 与 ARM/Thumb/ARM64 入口 patch 分类、跳转链追踪、hook 框架签名（MinHook/Detours/PolyHook/SafetyHook/Dobby/subhook/frida-gum/ByteHook/ShadowHook 等二级特征）与 trampoline 回跳验证；不执行系统调用，不直接返回令牌。 |
| `detect::hook::unix::*` | `"protect-hook"` | `maps` / `maps_suspicious` / `anonymous_rwx` / `unexpected_libs`（`/proc/self/maps` 解析、关键词 basename 匹配、命名页、匿名 RWX、JIT 豁免、启动模块基线差集）、`fd`（`/proc/self/fd` 具体 Frida/注入残留名）、`dbi` / `check`（组合聚合）。高级探针 `unix::advanced::{port, thread_count, calibrate_thread_count, calibrate_timing, timing_check, timing_check_with}` 需 `protect-hook-advanced`，不进入默认聚合。 |
| `detect::hook::linux::*` | `"protect-hook"` | `integrity::{prologue, prologue_self, prologue_libs}`（函数序言磁盘↔内存比对）、`snapshot::text_snapshot`（首次建立内存快照基线，后续全量/分块比对）、`smaps::page_private`（可执行映射 CoW/私有页残留）、`got::got`（ELF64 动态段/RELA/RELR/GOT 槽校验，lazy `.plt` 范围/弱符号豁免与自解析对照）。 |
| `detect::hook::windows::*` | `"protect-hook"` | `exports::{ntdll_stubs, export_prologue}`（ntdll/系统 DLL 导出序言磁盘↔内存 diff，重定位屏蔽与导出归属）、`tables::{eat, iat}`（导出/导入表校验，api-set/forwarder/同模块重定向）、`memory::{private_exec_pages, text_integrity}`（私有可执行页扫描、全 `.text` 版本闸门/重定位感知/loader 写入豁免）；非 Windows 返回 `None`。 |
| `detect::hook::macos::*` | `"protect-hook"` | `breakpoints`（ARM64/ARMv7/x86 断点字）、`trampolines`（ARM64 入口跳板模板）、`dyld_images`（可疑 dyld 镜像）、`csops_status`（CS_OPS_STATUS 签名/调试标志）、`anon_rwx`（`vm_region_recurse_64` 匿名 RWX）、`check`；非 macOS 返回 `None`。 |
| `detect::hook::android::*` | `"protect-hook"` | `named_pages`（ByteHook/ShadowHook 命名匿名页）、`maps_features`（Android maps 特征并集/JIT 豁免）、`trampolines`（ARM/Thumb/ARM64 字节表扫描，XOM 安全）、`plt_got`（PLT/GOT 三重校验，默认仅 app/第三方库）、`thread_names`（低置信弱信号，不进聚合）、`check`；不做 ART/Java 层。 |

**令牌语义**：`Some(token)` 经 `verify(token)` 校验后，`true` 表示检查通过、无风险；`false` 表示命中风险；`Err(_)` 表示令牌被篡改或损坏，调用方应 fail-closed。`None` 表示当前环境无法判定（例如平台不支持、`/proc` 不可读、读取/解析失败、采样失败或探测权限受限）；调用方不得将 `None` 当作通过。

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `default` | ✅ | 等于 `["protect"]`，启用 `protect` 聚合（当前即 `protect-dbg`） |
| `protect` | ✅ | 聚合特性，仅包含 `protect-dbg`；不包含 `protect-sandbox` / `protect-vm` |
| `protect-dbg` | ✅（经 `protect`） | 反调试探针；Linux/Android 与 Windows 有独立实现，macOS 与其它 Unix 仅环境变量探针，其它目标返回 `None` |
| `protect-sandbox` | ❌ | 沙箱探针（默认关闭、opt-in 高危对抗特性）：时钟漂移（支持时钟的目标，其它目标返回 `None`）；不进入 `protect` 聚合与 `default` |
| `protect-vm` | ❌ | 虚拟化 / 模拟执行与 Windows 硬件编码器探针（默认关闭、opt-in 高危对抗特性）：CPUID（hypervisor / 品牌 / 自洽性）/ x86_64 BT / x87 / AVX SIMD / AArch64 LSE / DMI（含云指纹）/ PCI（Linux/Android sysfs 与 Windows CfgMgr32）/ ACPI / 设备树 / sysfs / macOS sysctl / Windows Media Foundation 硬件编码器检测（`detect::vm::wmf::check`，仅 Windows x86/x86_64/aarch64 实现）；不含权重、评分或聚合；不进入 `protect` 聚合与 `default` |
| `protect-hook` | ❌ | 进程内只读 hook / 完整性探针（默认关闭、opt-in 高危对抗特性）：`pattern` 分类/跳转链/框架签名/trampoline 验证；Unix maps/fd/DBI/意外库；Linux 序言/快照/smaps/GOT；Windows ntdll/导出/EAT/IAT/私有页/全 `.text`；macOS Mach-O/断点字/dyld/csops/匿名 RWX；Android 命名页/maps/trampoline/PLT-GOT；不进入 `protect` 聚合与 `default` |
| `protect-hook-advanced` | ❌ | 高级 / 实验性 hook 探针（隐含 `protect-hook`）：本地端口 27042/27043 非阻塞探活、线程数基线、固定负载时延基线；高误报/受环境影响，不进入 `detect::hook::check` 默认聚合 |
| `alloc` | ❌ | 堆分配支持，弱转发 `lib-unknown-errors?/alloc`、`lib-unknown-rand?/alloc`、`lib-unknown-sys?/alloc`；各探针特性会自行启用 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：始终以 `#![no_std]` 编译；不链接 libc。探针通过 `alloc`、`lib-unknown-sys` 的裸系统调用 / 原生 ABI 完成工作。测试模块使用标准库。
- **目标平台**：与 `lib-unknown-sys` 一致。`protect-dbg` 的 Linux/Android 探针面向 Linux/Android，Windows 探针面向 Windows（`peb_being_debugged` 支持 x86/x86_64/aarch64，`peb_nt_global_flag` 仅 x86/x86_64，`hardware_breakpoints` 仅 x86_64），macOS 与其它 Unix 仅提供环境变量探针（macOS 变量表包含 `DYLD_INSERT_LIBRARIES`）；其它目标返回 `None`。`armv7` 等 `lib-unknown-sys` 不支持的架构无法启用默认 `protect-dbg`。`protect-sandbox` 的时钟漂移依赖 `sys-time` / `sys-thread`，在其它目标上编译并返回 `None`。`protect-vm` 依赖 `lib-unknown-sys`（含 `fs` 等）与 `lib-unknown-rand`（`rand-core`，供 Windows WMF 临时文件随机名使用），在 `lib-unknown-sys` 不支持的架构（如 armv7 / powerpc）上可能无法编译，而不是笼统返回 `None`；WMF 探针仅 Windows x86/x86_64/aarch64 编译实现。
- **`check` 分派**：Linux/Android 固定读取 `TracerPid` 并随机抽样补充探针；macOS 与其它 Unix 仅运行 `env`；Windows 随机顺序执行 8 个独立探针；其它目标返回 `None`。`ptrace_traceme` 要求单线程启动阶段，始终单独调用，不进入 `check`。
- **WMF 探针（`protect-vm`，仅 Windows）**：唯一公开入口为 `detect::vm::wmf::check()`，仅验证枚举到硬件 MFT 且 SinkWriter 输入配置（`SetInputMediaType` 失败视为失败）与 `BeginWriting` 成功，不再宣称完成真实硬件编码帧验证；会在临时目录（`C:\Windows\Temp\...` 或 `%TEMP%\...`）内以 64 位随机名独占创建临时文件，只有创建成功才删除；会初始化 COM / Media Foundation，应在专用阻塞线程执行，不要在 UI 线程或信号处理函数中调用。Windows WMF/VEH 行为需 Windows CI 验证。
- **时钟漂移探针**：同步休眠采样，典型阻塞 60–120ms、最坏约 360ms，不要放在异步执行器或实时线程；墙钟容差下限 20ms 以覆盖旧 Windows 15.6ms 墙钟粒度；采样失败或重试耗尽返回 `None`（无法判定），真实时钟异常返回风险。
- **`protect-vm` 探针范围**：默认关闭，仅在启用 `protect-vm` 特性时编译。除 Windows `wmf::check`（会初始化 COM / Media Foundation 并在临时目录创建临时文件）外，其余公开探针均为独立纯探针；统一返回 `Option<u64>`：`Some(token)` 经 `verify` 校验后 `true` 表示未发现目标特征（pass），`false` 表示命中风险；`None` 表示平台不支持、CPU 特性不满足、系统只读路径不可读或无法安全判定，调用方不得将 `None` 当作通过。模块不提供权重、评分、阈值、聚合或策略判定，需要组合时由调用方自行合并令牌（如 `lib_unknown_opaque::token_and`）。
- **`protect-hook` 探针范围**：默认关闭，仅在启用 `protect-hook` 时编译；全部为当前进程内的只读检查（不扫描其它进程、不加载内核模块、不改内存权限或写内存、不安装信号/VEH 处理器），不提供权重、评分、阈值或阻断策略。探针目录、每项误报边界、与 `dbg` 的分工及验证状态见 [HOOK_PROBES.md](HOOK_PROBES.md)。Linux 上 `maps`/`smaps`/`fd`/GOT/序言/快照等路径已通过单元测试与 `hook_report` 示例验证；Windows/macOS/Android 路径仅完成交叉编译/静态检查，需对应平台 CI 或真机验证。`None` 表示平台不支持、读取截断/失败、基线缺失或无法安全判定，不得当作通过；`unix::advanced` 实验性探针需 `protect-hook-advanced`，不进入默认 `check` 聚合。
- **CPU 语义门控与状态恢复**：x87 语义探针（`fsin_inf` / `fprem_pc` / `stack_overflow`）仅 x86_64 执行，运行前经 `FXSAVE64` 保存当前线程状态并在返回前用 `FXRSTOR64` 恢复完整 x87（含 FIP/FDP）、MXCSR 与异常屏蔽状态（测试覆盖 `[0..160]` 状态区域）；`x87_control_word_anomaly` 仅 x86_64 且只读 `FNSTCW`，不保存/恢复；`fsin_inf` 对 `FSIN(±∞)` / `FCOS(±∞)` 要求 real indefinite + IE=1 + C2=0，对 `FSQRT(-1)` 仅要求 real indefinite + IE=1（SDM 中 C2 未定义，不再要求 C2=0）；`stack_overflow` 覆盖栈上溢与空栈下溢；`fprem_pc` 检查精度控制；`bt_flags` 仅 x86_64，是 `BT` 未定义标志行为指纹（Intel SDM 仅定义 CF 为所选位、ZF 不受影响，OF/SF/AF/PF 未定义），原生实现保留值作为通过条件，存在合规实现差异导致误报的边界（测试覆盖 CF=0 与 CF=1）；AVX 探针（`vex_three_operand` / `vminss_daz`）仅 x86_64 且 CPUID 报告 OSXSAVE/AVX、`XGETBV(0)` 确认 XCR0.SSE/AVX 时执行，否则返回 `None`（默认 Unicorn 等模拟环境因 AVX 门控返回 `None`），`vminss_daz` 保存并恢复 MXCSR；`lse_signed_minmax` 仅 AArch64 且 LSE 可用时执行；不支持的目标全部返回 `None`。
- **事实型探针与误报边界**：CPUID 探针只报告 hypervisor 位与 hypervisor 叶 / 厂商、品牌串与虚拟化特性位是否自洽，或是否命中已知虚拟品牌；`hypervisor_leaf_consistent` 在 `bit31=0` 时也检查 hidden hypervisor 叶签名。启用 VBS / Hyper-V 的 Windows 裸机（或嵌套虚拟化）同样会命中 hypervisor 签名，这是环境事实而非“恶意虚拟机”策略结论，判定由调用方完成。`dmi_fingerprint`（Linux/Android 读取 `/sys/class/dmi/id/*`，Windows 解析 SMBIOS）仅在至少一个关键 DMI 字段（`sys_vendor` / `product_name` / `bios_vendor` / `bios_version`）成功非空时判定，关键字段读取错误或可能截断返回 `None`，仅 `board_vendor` 可读不足以下结论，并增加云平台精确 DMI 指纹（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2，EC2 `.metal` 排除，Google 标识单独不命中）；`pci_virtual_device`（Linux/Android sysfs 只读 `/sys/bus/pci/devices/*`；Windows 用 CfgMgr32 枚举当前存在设备）同样只返回事实匹配结果；`arm64_dt_hypervisor`（仅 AArch64 Linux/Android 小端；`/proc/device-tree/hypervisor/compatible` 去尾部 NUL/空白非空即命中，或 `/proc/device-tree/compatible` 的 NUL 分隔完整条目精确等于 `linux,dummy-virt` / `apple,virtualization-generic-platform` 时命中；有非空条目但未命中判通过；两文件缺失/空或读错误/超 1 MiB 返回 `None`）、`sysfs_hypervisor_type`（Linux/Android `/sys/hypervisor/type`；缺失或读取失败返回 `None`，存在但裁剪两端 NUL/空白为空判通过、非空判风险）、`windows_acpi_hypervisor_vendor`（Windows ACPI FADT 偏移 268 的 8 字节 Hypervisor Vendor Identity，任意非零字节含仅 ASCII 空白即风险，全 NUL 通过；签名/长度异常或读取失败返回 `None`）与 `hypervisor_present`（macOS sysctl）为对应平台固件/环境探针。路径不存在、读取失败或无法判定时返回 `None`，不把缺失或采样失败当作通过。
- **低权限用户态**：`protect-vm` 探针全部在用户态运行，不修改系统配置、不写文件、不需要特权；仅使用 CPUID/浮点与寄存器指令、sysfs / procfs / 设备树只读文件、SMBIOS / ACPI 只读查询或 macOS sysctl。Windows 路径可能经 `lib-unknown-sys::resolve`（`sys-auto-open`）从系统目录按需加载/解析系统 DLL（如 `cfgmgr32.dll`、`kernel32` 等，可能执行系统 DLL 的 `DllMain`），不加载第三方库，也不搜索 `PATH` 或当前目录。crate 始终 `#![no_std]` 且不链接 libc。

## 安全性 (Security)

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。

- **`unsafe` 与 SAFETY 契约**：crate 内所有 `unsafe` 块均逐块附带 `// SAFETY:` 注释，并通过 `clippy::undocumented_unsafe_blocks`（`deny`）校验；公开 `unsafe` 接口在 rustdoc 中提供 `# Safety` 契约。
- **令牌不可伪造**：探针结果以 `lib-unknown-opaque` 的不透明谓词令牌表示；篡改或损坏会使 `verify` 返回错误，调用方应 fail-closed。内部多步检测通过 `token_and` 合并，合并失败时强制回退为 `false` 语义令牌（命中风险）。
- **`detect::dbg` 探针与 `ptrace_traceme`**：`suspicious_dylibs` 读取 `/proc/self/maps` 使用 `O_CLOEXEC`，按路径 basename 匹配且在上限截断/读取失败时返回 `None`（fail-closed）；`ptrace_traceme` 会 `fork` 子进程并尝试 `PTRACE_SEIZE` 父进程，先读 `TracerPid`（非 0 直接判风险），`PTRACE_PEEKTEXT(-1)` 的 `ESRCH` 继续，`EPERM` / `ENOSYS` 等受限错误或子进程 seize 失败（Yama `ptrace_scope=1` 等）返回 `None` 而不误报风险；只应在进程初始化、尚未启动多线程时调用，函数会检查线程数、非阻塞加锁并有界等待，但仍应避免与安装 `SIGCHLD` 处理器的代码并发；子进程回收为尽力而为，不保证所有路径绝无僵尸。
- **环境变量探针**：Unix 上直接遍历 `environ`，调用期间不得由其他线程执行 `setenv` / `unsetenv`；非 UTF-8 值按“已设置”保守处理；空值按未设置处理（不判风险）；macOS 变量表额外包含 `DYLD_INSERT_LIBRARIES`。
- **WMF 与 Windows 探针**：`detect::vm::wmf::check()` 只验证枚举到硬件 MFT 且 SinkWriter 输入配置（`SetInputMediaType` 失败视为失败）与 `BeginWriting` 成功，不验证真实硬件编码帧；WMF 临时文件在临时目录内以随机名独占创建，仍存在创建后到使用前的 TOCTOU 边界，且 WMF/VEH 行为需 Windows CI 实测验证。Windows `hardware_breakpoints` 仅 x86_64（VEH + `RaiseException` 捕获当前线程异常 `CONTEXT` 读取 `DR0–DR3`/`DR7` 使能位），x86/aarch64 返回 `None`；`peb_being_debugged` 支持 x86/x86_64/aarch64，`peb_nt_global_flag` 仅 x86/x86_64；`NtGlobalFlag` 等传统标志可能受外部工具或系统配置影响，属事实型信号；`debug_object` 在未调试进程收到 `STATUS_PORT_NOT_SET` 判通过，其它错误返回 `None`。
- **时钟漂移探针**：采样失败或重试耗尽返回 `None`（无法判定），不会把采样失败误编码为风险；检测到真实时钟异常（时间加速、停滞、倒退或与硬件计时器不一致）才判风险；墙钟容差下限 20ms 以覆盖旧 Windows 15.6ms 墙钟粒度。
- **`protect-vm` 探针**：仅做用户态、不改动系统配置的事实探测，不提供权重、评分、聚合或策略结论；x87 / AVX 探针会临时切换线程浮点控制状态但保证返回前恢复原 `FXSAVE64` 快照 / MXCSR（`x87_control_word_anomaly` 只读 `FNSTCW`）；`bt_flags` 与 `x87_control_word_anomaly` 属于实现行为指纹，存在合规实现差异导致误报的边界；Windows ACPI FADT 按固定偏移读取 Hypervisor Vendor Identity，签名/长度异常或读取失败时返回 `None`；Windows `pci_virtual_device` 经 `resolve` 在系统目录按需加载/解析 `cfgmgr32.dll`（可能执行 `DllMain`，不加载第三方库，不搜索 `PATH`/当前目录）；`dmi_fingerprint`、`pci_virtual_device`、`arm64_dt_hypervisor`、`sysfs_hypervisor_type` 与 Windows `hardware_breakpoints` 均按各自平台/读取失败边界返回 `None`。CPUID 品牌/自洽性、hidden hypervisor 叶、BT 未定义标志指纹与云 DMI 规则可能因内核、固件或 VBS/Hyper-V 配置变化，VBS / Hyper-V 裸机会命中 CPUID hypervisor 签名，调用方需结合场景解释结果。
- **`protect-hook` 探针**：保持只读、进程内、有界读取；`/proc` 截断/解析失败、无基线、不可读页、非支持平台返回 `None`；不把普通 `pipe:`/`socket:` fd、合法 JIT 匿名 RWX、lazy binding GOT 槽、弱符号或合法 `dlopen` 库单独定罪；`pattern` 的基础 `E9`/`FF25` 形态只表示“存在 inline patch”，框架定名依赖二级特征；`protect-hook-advanced` 的端口/线程数/时延基线为弱信号且可能产生误报，需要调用方按场景校准与组合策略。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
