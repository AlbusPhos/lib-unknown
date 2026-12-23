# anti-vm 探针辅助验证

本目录是供 `lib-unknown-protect` 的 `protect-anti-vm` 纯探针使用的独立验证工具，不属于仓库默认 workspace 构建，也不修改库代码或系统配置。

## 运行方法

```bash
bash scripts/anti-vm/verify.sh
```

脚本会：

1. 使用独立 `CARGO_TARGET_DIR`（默认 `/tmp/opencode/cargo-target/anti-vm/verify-runner`）构建并运行 `probe-runner`；
2. 在原生运行环境执行探针，并根据当前平台/架构检测结果校验输出；
3. 若 `qemu-x86_64` 可用，再分别以默认 CPU 和 `-cpu max` 运行同一二进制，并输出对比表；
4. 将临时输出放在 `/tmp/opencode/`，不写入仓库或系统目录，也不需要 root。

也可以直接运行 probe-runner（需要先按上述方式指定 `CARGO_TARGET_DIR`）：

```bash
CARGO_TARGET_DIR=/tmp/opencode/cargo-target/anti-vm/verify-runner \
  cargo run --manifest-path scripts/anti-vm/probe-runner/Cargo.toml --locked
```

`probe-runner` 是带 `[workspace]` 的独立 crate，只通过 path 依赖引用仓库内的 `lib-unknown-protect`（`default-features = false, features = ["protect-anti-vm"]`）和 `lib-unknown-opaque`；它自己的 `Cargo.lock` 用于支持 `--locked`，与根 workspace 的 `Cargo.lock` 无关。

## 输出语义

每个探针输出一行 `<name>=<status>`：

| 状态 | 含义 |
| --- | --- |
| `pass` | 探针返回 `Some(token)`，`lib_unknown_opaque::verify` 校验为 `true`：未发现目标特征。 |
| `risk` | 探针返回 `Some(token)`，`lib_unknown_opaque::verify` 校验布尔值为 `false`：命中目标特征。 |
| `none` | 探针返回 `None`：平台不支持、CPU 特性门控不满足、读取/解析失败或环境无法安全判定，调用方不得当作通过。 |
| `error` | 令牌校验返回错误（例如令牌被篡改或种子不匹配）。 |

## 覆盖探针与当前已知预期

`probe-runner` / `verify.sh` 当前覆盖 18 个 `protect-anti-vm` 纯探针：

- CPUID：`cpuid_hypervisor_signature`、`cpuid_hypervisor_leaf_consistent`（含 `bit31=0` 时 hidden hypervisor 叶签名检查）、`cpuid_virtual_brand`、`cpuid_identity_consistent`。
- x87 / 指令语义：`bt_flags`、`fprem_pc`、`fsin_inf`（`FSIN(±∞)`、`FCOS(±∞)` 要求 real indefinite + IE=1 + C2=0，`FSQRT(-1)` 只要求 real indefinite + IE=1）、`stack_overflow`（上溢与空栈下溢）、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`、`lse_signed_minmax`。
- 固件 / 设备 / 平台标识：`dmi_fingerprint`（含云平台精确 DMI 指纹）、`pci_virtual_device`（Linux/Android sysfs 与 Windows CfgMgr32 当前存在设备枚举）、`arm64_dt_hypervisor`（AArch64 Linux/Android 设备树：`linux,dummy-virt` 或 `apple,virtualization-generic-platform` 精确条目及 hypervisor 节点规则）、`sysfs_hypervisor_type`、`windows_acpi_hypervisor_vendor`、`macos_hypervisor_present`。

以下为最终实现的参考预期（`verify.sh` 只自动校验原生 x86_64 适用性/平台不适用性、基本预期表与输出格式，不验证全部探针语义）：

- 原生 x86_64 Linux：适用的强制探针应输出 `pass` 或 `risk`（不得为 `none`）；仅对应平台可用的探针 `lse_signed_minmax`（AArch64）、`arm64_dt_hypervisor`（Linux/Android AArch64）、`windows_acpi_hypervisor_vendor`（Windows）与 `macos_hypervisor_present`（macOS）为 `none`。`cpuid_virtual_brand`、`cpuid_identity_consistent`、`x87_control_word_anomaly` 与 `bt_flags` 在原生 x86_64 裸机预期为 `pass`；其中 `bt_flags` 是 `BT` 未定义标志行为指纹（Intel SDM 仅定义 CF 为所选位、ZF 不受影响，OF/SF/AF/PF 未定义；原生实现保留值作为通过条件，存在合规实现差异导致误报的边界）。`sysfs_hypervisor_type`：`/sys/hypervisor/type` 不存在或读取失败为 `none`，文件存在且裁剪两端 NUL/空白后为空为 `pass`，非空为 `risk`。`dmi_fingerprint` 与 `pci_virtual_device` 结果依赖实际 sysfs 环境：裸机通常为 `pass`，可识别的虚拟机或命中精确规则为 `risk`，读取失败为 `none`；`dmi_fingerprint` 的云规则仅在精确 DMI 指纹组合下命中（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2；EC2 `.metal` 排除，Google 标识单独不命中）。
- QEMU TCG（`qemu-x86_64`，默认 CPU 或 `-cpu max`）：`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`vminss_daz` 预期为 `risk`；`bt_flags` 命中属于未定义标志行为指纹；`vex_three_operand` 在暴露 AVX/OSXSAVE 时预期为 `pass`（否则受 AVX 门控输出 `none`）；`cpuid_hypervisor_signature` 为 `risk`，`cpuid_hypervisor_leaf_consistent` 为 `pass`；`cpuid_virtual_brand` 预期为 `risk`（QEMU 品牌串命中）；`cpuid_identity_consistent` 与 `x87_control_word_anomaly` 按最终实现及 QEMU 暴露的厂商/品牌/特性位或 x87 控制字状态判定；`lse_signed_minmax`、`arm64_dt_hypervisor`、`windows_acpi_hypervisor_vendor`、`macos_hypervisor_present` 为 `none`；`sysfs_hypervisor_type` 按宿主机 `/sys/hypervisor/type` 是否存在及是否为空判定（缺失/读取失败为 `none`、空为 `pass`、非空为 `risk`）。若所用 QEMU CPU 模型未暴露 AVX/OSXSAVE，SIMD 探针经 AVX 门控输出 `none`。
- 默认 Unicorn（未显式配置 AVX 时）：SIMD 探针不通过 AVX 门控，`vex_three_operand` / `vminss_daz` 预期为 `none`；`x87_control_word_anomaly` 用于识别异常 x87 控制字初值（例如 `0x0000` 对比原生 `0x037f`）。Unicorn 相关预期为手工推断，未纳入 `verify.sh` 自动验证。
- 其它平台 / 架构：不支持的平台/架构探针返回 `none`；`protect-anti-vm` 在 `lib-unknown-sys` 不支持的架构（如 armv7 / powerpc）上可能无法编译。
- QEMU 运行失败（例如动态链接器在模拟文件系统中不可见）只会输出警告和提示，不会让脚本硬编码为失败；脚本仅对原生运行的输出格式、令牌校验与断言失败返回非零。

## 脚本断言范围与平台检测

- `verify.sh` 在原生 Linux x86_64 上强制校验：18 个探针输出齐全、每行格式为 `<name>=<pass|risk|none>`、无 token 校验 `error`、平台不适用探针为 `none`、原生适用探针不得为 `none`，并检查上述参考预期中的固定项。`sysfs_hypervisor_type`、`dmi_fingerprint` 与 `pci_virtual_device` 等环境相关探针按实际输出接受 `pass` / `risk` 及对应的 `none` 边界。
- `verify.sh` 检测当前平台/架构：非 x86_64（或非匹配平台）运行时放宽 x86_64 专属预期，仅做输出格式/令牌校验等通用检查，不把平台不支持的 `none` 当作失败。
- 若 `qemu-x86_64` 不存在，脚本跳过 QEMU 对比并输出 `[skip]` 提示，但原生运行及校验仍为强制项，失败时脚本返回非零。
- 脚本只验证原生 x86_64 下的平台适用性、基本预期表与输出格式，不验证全部探针语义（如内部判定边界、误报边界或平台特有规则）；完整语义仍以单元测试、实现与平台实测为准。

本脚本和 `probe-runner` 是辅助验证工具，不属于库的默认构建步骤、运行时策略或自动化判定；结果仅供参考。
