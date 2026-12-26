# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试、沙箱时钟漂移、虚拟化 / 模拟执行，以及进程内只读 hook / 完整性检测。

所有探针独立返回 `Option<u64>`：

- `Some(token)`：`lib_unknown_opaque::verify(token)` 返回 `Ok((true, _))` 表示检查通过，`Ok((false, _))` 表示命中风险或核心输入被截断/缺失，`Err(_)` 表示令牌损坏或被篡改。
- `None`：运行时无法判定（辅助模块缺失、CPU 特性不足、视图不可读等），**不要当作通过**。平台/架构专属探针仅在受支持的当前 OS/架构上编译与导出，不提供总是返回 `None` 的桩函数。

本 crate 不提供跨探针聚合、评分或策略阻断入口；每个探针都是独立 API，需要组合时由调用方自行处理各探针结果。

crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作。

## 快速开始

```toml
[dependencies]
lib-unknown-protect = "0.9"
```

```rust
# #[cfg(all(
#     feature = "protect-dbg",
#     unix,
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         )
#     )
# ))]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::dbg;

// 独立探针示例：检查 LD_PRELOAD / FRIDA_SERVER / QEMU_SET_ENV 等注入环境变量。
if let Some(token) = dbg::env() {
    // 验证令牌并读取结果；`false` 表示命中风险。
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(all(
#     feature = "protect-dbg",
#     unix,
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         )
#     )
# )))]
# fn main() {}
```

其它特性示例：

```rust
# #[cfg(all(
#     feature = "protect-sandbox",
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         ),
#         all(
#             windows,
#             any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
#         )
#     )
# ))]
# fn main() {
use lib_unknown_protect::detect::sandbox;
let _ = sandbox::clock_drift();
# }
# #[cfg(not(all(
#     feature = "protect-sandbox",
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         ),
#         all(
#             windows,
#             any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
#         )
#     )
# )))]
# fn main() {}
```

```rust
# #[cfg(all(feature = "protect-vm", any(target_arch = "x86", target_arch = "x86_64")))]
# fn main() {
use lib_unknown_protect::detect::vm;
let _ = vm::hypervisor_signature();
# }
# #[cfg(not(all(feature = "protect-vm", any(target_arch = "x86", target_arch = "x86_64"))))]
# fn main() {}
```

```rust
# #[cfg(all(
#     feature = "protect-hook",
#     any(target_os = "linux", target_os = "android"),
#     any(
#         target_arch = "x86_64",
#         target_arch = "x86",
#         target_arch = "aarch64",
#         target_arch = "riscv64",
#         target_arch = "loongarch64"
#     )
# ))]
# fn main() {
use lib_unknown_protect::detect::hook;
let _ = hook::unix::maps::maps();
let _ = hook::unix::fd::fd();
# }
# #[cfg(not(all(
#     feature = "protect-hook",
#     any(target_os = "linux", target_os = "android"),
#     any(
#         target_arch = "x86_64",
#         target_arch = "x86",
#         target_arch = "aarch64",
#         target_arch = "riscv64",
#         target_arch = "loongarch64"
#     )
# )))]
# fn main() {}
```

可运行示例报告已启用探针：

```bash
# detect::dbg / detect::sandbox / detect::vm / detect::hook 探针
# 性能计时请使用 --release；REPORT_THREADS=1 可跳过并发校验
# （ptrace_traceme 要求单线程启动阶段，并发列显示 n/a）
cargo run --release -p lib-unknown-protect --example report --all-features
```

## 探针概览

| 模块 | 特性 | 探针 |
|:-----|:-----|:-----|
| `detect::dbg` | `protect-dbg` | Linux/Android 受支持架构：`tracer_pid`、`wchan`、`suspicious_dylibs`、`ptrace_traceme`、`env`；macOS x86_64/aarch64：`sysctl_ptrace`、`suspicious_dylibs`、`env`；Windows 受支持架构：`is_debugger_present`、`remote_debugger_present`、`debug_port`、`debug_object`、`debug_flags`、`peb_being_debugged`（`peb_nt_global_flag` 仅 x86_64/x86，`hardware_breakpoints` 仅 x86_64） |
| `detect::sandbox` | `protect-sandbox` | `clock_drift`、`env_identity_mismatch`（Linux/Android/macOS/Windows 受支持架构） |
| `detect::vm` | `protect-vm` | 按当前 OS/架构条件编译：x86/x86_64：`hypervisor_signature`、`hypervisor_leaf_consistent`、`cpuid_vbox_hypervisor`、`cpuid_virtual_brand`、`cpuid_identity_consistent`；x86_64：`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`；AArch64 小端 Linux/Android：`lse_signed_minmax`、`arm64_dt_hypervisor`；Linux/Android 受支持架构：`sysfs_hypervisor_type`；Linux/Android 或 Windows：`dmi_fingerprint`、`pci_virtual_device`；Linux/Android/macOS/Windows 受支持架构：`env_fingerprint`；Windows x86_64/x86/aarch64：`windows_scsi_vbox_device`、`windows_vbox_usb_device`、`windows_storage_vbox_ident`、`windows_acpi_hypervisor_vendor`、`windows_acpi_oem_fingerprint`、`windows_guest_additions_registry`、`windows_guest_additions_files`、`windows_mac_oui_virtualbox`、`windows_vbox_shared_folder`、`windows_vbox_ga_iso_label`、`wine_signature`、`wmf::check`；macOS：`hypervisor_present` |
| `detect::hook::pattern` | `protect-hook` | `classify_patch` 等平台无关纯逻辑函数（不返回令牌；跳转链/trampoline 校验为内部实现） |
| `detect::hook::unix` | `protect-hook` | 仅 Linux/Android 受支持架构：`maps::maps`、`maps::maps_suspicious`、`maps::anonymous_rwx`、`maps::unexpected_libs`、`maps::init_baseline`、`maps::reset_baseline`、`fd::fd` |
| `detect::hook::linux` | `protect-hook` | 仅 Linux/Android 受支持架构：`integrity::{prologue_self, prologue_libs, text_integrity}`、`smaps::page_private`、`got::got` |
| `detect::hook::android` | `protect-hook` | 仅 Linux/Android 受支持架构：`named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy` |
| `detect::hook::macos` | `protect-hook` | 仅 macOS x86_64/aarch64：`text_permissions`、`dyld_images`、`csops_status` |
| `detect::hook::windows` | `protect-hook` | 仅 Windows x86_64/x86/aarch64：`exports::{ntdll_stubs, export_prologue, dbg_api_integrity}`、`tables::{eat, iat}`、`memory::{private_exec_pages, text_integrity}` |


## 特性标志

| Feature | 默认 | 说明 |
|:--------|:----:|:-----|
| `default` | ✅ | 等于 `["protect"]` |
| `protect` | ✅ | 等于 `["protect-dbg"]` |
| `protect-dbg` | ✅ | 反调试探针 |
| `protect-sandbox` | ❌ | 沙箱探针：时钟漂移、用户名/主机名不一致检测 |
| `protect-vm` | ❌ | 虚拟化 / 模拟执行探针与 Windows WMF 硬件编码器探针 |
| `protect-hook` | ❌ | 运行时 hook / 完整性探针 |
| `alloc` | ❌ | 堆分配支持，各探针特性会自动启用 |

## 平台支持

- **MSRV**：1.92（Edition 2024）；始终 `#![no_std]`，测试使用标准库。
- **`detect::dbg`**：Linux / Android 受支持架构（`tracer_pid`、`wchan`、`suspicious_dylibs`、`ptrace_traceme`、`env`）、Windows 受支持架构（独立反调试探针；`peb_nt_global_flag` 仅 x86_64/x86，`hardware_breakpoints` 仅 x86_64）与 macOS x86_64/aarch64（`sysctl_ptrace`、`suspicious_dylibs`、`env`）按目标 OS/架构条件编译导出；不支持的平台不提供桩探针。`ptrace_traceme` 需在单线程启动阶段调用；Windows x86_64 `hardware_breakpoints` 通过 `ntdll!NtGetContextThread` 读取当前线程调试寄存器，可安全并发调用，API 解析/调用失败或上下文未包含调试寄存器时返回 `None`。macOS `sysctl_ptrace` 优先走裸 `SYS_sysctl`（202）读取 `kern.proc.pid` 的 `P_TRACED`，失败时回退到 `resolve_now` 解析的 `sysctl`；`suspicious_dylibs` 通过 `resolve_now` 解析 `_dyld_image_count` / `_dyld_get_image_name` 扫描已加载镜像路径（跳过主镜像），命中旧 `anti-dbg` 的 macOS 注入框架关键字表即判风险，dyld 导出缺失、镜像数异常或路径不可读/超长返回 `None`。macOS `env` 除通用变量与 `DYLD_INSERT_LIBRARIES` 外，还检查 `MallocStackLogging`、`MallocScribble`、`MallocPreScribble`、`MallocGuardEdges`、`OS_ACTIVITY_DT_MODE` 与 `NSZombiesEnabled`。
- **`detect::sandbox`**：时钟漂移探针仅在受支持的 Linux / Android / macOS / Windows 架构上编译导出，会同步休眠并在失败时重试（两轮各至多 3 次，典型约 60–120ms，最坏约 360ms），不要放在异步执行器或实时线程中。`env_identity_mismatch` 在相同受支持目标上编译：比较环境变量用户名/主机名与系统 API（Windows `GetUserNameW`/`GetComputerNameW`；Unix `getuid`+`/etc/passwd`/`getpwuid` 与 `gethostname`，Linux/Android 回退 `/proc/sys/kernel/hostname`），不一致返回 risk，无法比较或读取失败且无风险时返回 `None`。
- **`detect::vm`**：仅做用户态只读探测；x87 / AVX 探针会保存并恢复线程浮点状态。`wmf::check` 会初始化 COM / Media Foundation，在用户临时目录的随机私有子目录创建并清理临时文件（创建后立即关闭探针文件句柄），并在缺少硬件编码器/初始化失败时返回 risk（`false`），应在专用阻塞线程调用。所有 VM 探针按当前 OS/架构条件编译导出：CPUID 仅 x86/x86_64；x87/SIMD/BT 仅 x86_64；AArch64 LSE 与设备树仅 AArch64 小端 Linux/Android；sysfs/DMI/PCI 按平台可用；Windows 探针（`windows_*`）仅 Windows x86_64/x86/aarch64；macOS `hypervisor_present` 仅 macOS；不支持的 OS/架构不编译桩函数。Windows VM 探针按需从 `System32`/`SysWOW64` 加载 `cfgmgr32.dll`、`advapi32.dll`、`iphlpapi.dll` 并精确解析导出，不搜索 `PATH`/当前目录、不依赖 `sys-auto-open`；`env_fingerprint` 读取 `USERNAME`/`USER`/`LOGNAME` 与 `COMPUTERNAME`/`HOSTNAME`，仅按 ASCII 大小写不敏感整值精确匹配高确信度特征用户名/主机名（不做子串/正则匹配，不含 Kali、Docker 等低确信度模式）；无任何相关非空变量或仅读取错误且无命中时返回 `None`；其中 `windows_acpi_oem_fingerprint` 读取原始 ACPI 多表并校验 checksum，`windows_acpi_hypervisor_vendor` 在 ACPI 6.0 之前（如 rev4/244 字节 FADT）合法返回 `None`；`windows_vbox_shared_folder`/`windows_vbox_ga_iso_label` 仅在对应共享卷或 GA ISO 挂载时命中；`wine_signature` 通过 `resolve_now` 仅解析已加载模块中的 Wine 特有导出（`wine_get_version`、`wine_get_build_id`、`wine_get_host_version`、`wine_get_unix_file_name`、`wine_get_dos_file_name`），任一命中返回 risk，全部未命中返回 pass，不调用导出且不自动加载模块。
- **`detect::hook`**：只读、有界读取，不修改内存或安装信号处理器。核心进程视图被截断/畸形或扫描预算耗尽时返回风险令牌（`false`）；单个辅助模块缺失/版本漂移或解析失败时返回 `None`。例外：`windows::exports::export_prologue` 的模块/导出预算截断表示无法完整比对，返回 `None`（仅确认的序言差异返回风险令牌）。`pattern` 为全平台纯逻辑；`unix`/`linux`/`android` 仅 Linux/Android 受支持架构，`macos` 仅 macOS x86_64/aarch64，`windows` 仅 Windows x86_64/x86/aarch64，不支持的平台不编译桩探针。`unexpected_libs` 需先显式调用 `unix::maps::init_baseline()`，未初始化时返回 `None`；基线读取/存储在阻塞短临界区锁内完成，比较时仅取基线快照并在锁外读取 maps，支持并发调用。Linux/Android 的 `got`、`android::plt_got*` 与 `integrity` 探针对 GNU IFUNC/`IRELATIVE` 槽位做可执行模块归属校验而非整探针判为不可判定；磁盘文件与 `/proc/self/maps` 的 dev 编号不一致但 inode 相同（如 btrfs 子卷）时视为同一文件继续比对，inode 不同或为 0 仍按不可判定处理。

## 探针语义勘误与已知边界

- **`bt_flags` 与 Intel SDM 勘误**：Intel SDM 对 `BT` 仅定义 `CF = 所选位`、`ZF` 不受影响，`OF`/`SF`/`AF`/`PF` 均为 **undefined**；此前研究材料中“SDM 要求 `BT` 保持这些标志不变”的表述是规范误读。本探针仍保留既定 risk 语义，比较的是原生 x86_64 实现恰好保留前序算术指令未定义标志的行为指纹，因此任何合法实现（其它物理 CPU 或模拟器）改写这些未定义位都可能得到 `false`，应视为弱证据而非规范违例。x86_64 上入口先检查 `CPUID.80000001H:ECX[0]`（LAHF_LM），未声明 64 位 `LAHF/SAHF` 时返回 `None`。
- **`x87_control_word_anomaly`**：仅把全零控制字 `0x0000` 判为风险并保留 risk 语义；但 `0x0000` 本身是合法 x87 配置（24 位精度、异常未屏蔽），应用主动设置时会产生误报，不能单独作为虚拟化结论。
- **`hypervisor_signature`**：`CPUID.1:ECX[31]` 未置位，或置位且 `0x4000_0000` 厂商串去除尾部填充后精确等于 `Microsoft Hv` 时编码为通过（`true`）；该豁免用于消除 VBS/HVCI 开启的 Windows 真机（Hyper-V 根分区）误报，代价是 Hyper-V 虚拟机 guest 不再由本探针报风险，需结合 `dmi_fingerprint`、`windows_acpi_hypervisor_vendor` 等其它探针识别。其它/无效/空 hypervisor 厂商串仍编码为风险（`false`）。`cpuid_vbox_hypervisor` 额外检查 `VBoxVBoxVBox` 与 `Hv#1` 精确组合。
- **`clock_drift` 加速盲区**：墙钟容差为 `20ms + expected/50`；未做硬件计时器频率运行时校准。若沙箱/虚拟化按同一比例缩放单调时钟、墙钟、硬件计数与休眠时长，三者保持一致且单调耗时仍匹配请求休眠时长时无法识别，存在均匀加速盲区。详见源码文档 `detect::sandbox`。
- **`env_fingerprint`**：仅读取 `USERNAME`/`USER`/`LOGNAME` 与 `COMPUTERNAME`/`HOSTNAME` 五个环境变量并做整值精确匹配（ASCII 大小写不敏感）；用户名精确名单为 `vboxuser`/`vbox`/`virtualbox`/`vmware`/`sandbox`/`sandboxie`/`cuckoo`/`malware`/`virus`/`wdagutilityaccount`/`wdagutility`/`maltest`/`vagrant`，主机名精确名单为 `sandbox`/`cuckoo`/`cuckoo1`/`tequilaboomboom`/`maltest`/`klone`/`kloned`/`vbox`/`virtualbox`/`vmware`/`qemu`/`parallels`/`vagrant`/`analysis`/`malware`/`virus`/`vmray`/`vxstream`/`anyrun`；不做子串/正则/Docker/Kali 等启发式匹配，不含低确信度 `administrator`/`test`/`joe` 等名字；不读取系统 API/文件系统，其他沙箱环境变量不在本探针范围。
- **`env_identity_mismatch`（`detect::sandbox`）**：仅比较环境变量用户名/主机名与系统 API 当前值：Windows 用户名 `USERNAME`/`USER`、主机名 `COMPUTERNAME`/`HOSTNAME` 对 `GetUserNameW`/`GetComputerNameW`；Unix 用户名 `USER`/`LOGNAME` 对 `getuid`+`/etc/passwd`（macOS `getpwuid`）用户名、主机名 `HOSTNAME` 对 `gethostname`（Linux/Android 回退 `/proc/sys/kernel/hostname`）。ASCII 大小写不敏感、主机名仅比较短主机名（去尾点与首个 `.` 后后缀）；不检查可执行文件路径或其它环境变量；环境变量缺失/系统 API 不可用/读取错误且无命中时返回 `None`；`su`/`sudo` 等导致的环境变量残留可能产生不一致风险。
- **`wine_signature`**：仅通过 `resolve_now` 在已加载模块中解析 Wine 特有导出，任一命中即判风险；不调用返回的函数指针，也不自动加载未加载 DLL；第三方模块伪造同名导出可能触发命中。
- **`wmf::check`**：仅验证枚举到硬件 H.264 MFT 且 SinkWriter 输入配置与 `BeginWriting` 成功，不验证真实硬件编码帧输出；能力缺失、COM/MF 初始化失败或管线失败均编码为 risk（`false`），`check()` 永不返回 `None`。探针文件以 `CREATE_NEW` 独占创建后立即关闭句柄，再由 Media Foundation 打开同一路径，避免共享冲突导致管线误报。
- **hook 探针**：`detect::hook` 只读、有界，核心视图失败/预算截断按风险编码（`export_prologue` 的扫描预算截断例外，返回 `None`）；单个辅助模块缺失/版本漂移/解析失败返回 `None`。Linux/Android 完整性/PLT 探针在 btrfs 子卷等 dev 号与 maps 不一致但同一路径 inode 一致时继续比对；overlayfs 等 inode 也变化的文件系统仍可能返回 `None`。`sysfs_hypervisor_type` 在非 Xen 主机上通常不存在 `/sys/hypervisor/type`，返回 `None` 属预期。Windows 11 24H2+ 系统 DLL 的 `fothk` 节仅按严格跳板布局与目标白名单（同模块可执行节或已加载模块映像尾 SCPCFG 扩展页）放行合法运行期重定向，其它差异仍按原逐字节逻辑判定。Windows `iat` 对静态候选表/全模块扫描推断的 API-set 宿主按非权威处理：槽值落在已加载模块内但不匹配期望时计为未知并最终返回 `None`（不报 `Mismatch`），槽值为 0 或落在模块外仍按风险处理。

## 安全性

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。所有 `unsafe` 块均附带 `// SAFETY:` 注释；探针结果是由 `lib-unknown-opaque` 生成的不透明谓词令牌（非密码学 MAC，不抵抗可主动读写进程内存的攻击者），校验失败时应按 fail-closed 处理。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
