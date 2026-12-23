# anti-vm 探针辅助验证

本目录是供 `lib-unknown-protect` 的 `anti-vm` 纯探针使用的独立验证工具，不属于仓库默认 workspace 构建，也不修改库代码或系统配置。

## 运行方法

```bash
bash scripts/anti-vm/verify.sh
```

脚本会：

1. 使用独立 `CARGO_TARGET_DIR`（默认 `/tmp/opencode/cargo-target/anti-vm/verify-runner`）构建并运行 `probe-runner`；
2. 在原生 x86_64 上运行探针；
3. 若 `qemu-x86_64` 可用，再分别以默认 CPU 和 `-cpu max` 运行同一二进制，并输出对比表；
4. 将临时输出放在 `/tmp/opencode/`，不写入仓库或系统目录，也不需要 root。

也可以直接运行 probe-runner（需要先按上述方式指定 `CARGO_TARGET_DIR`）：

```bash
CARGO_TARGET_DIR=/tmp/opencode/cargo-target/anti-vm/verify-runner \
  cargo run --manifest-path scripts/anti-vm/probe-runner/Cargo.toml --locked
```

`probe-runner` 是带 `[workspace]` 的独立 crate，只通过 path 依赖引用仓库内的 `lib-unknown-protect`（`default-features = false, features = ["anti-vm"]`）和 `lib-unknown-opaque`；它自己的 `Cargo.lock` 用于支持 `--locked`，与根 workspace 的 `Cargo.lock` 无关。

## 输出语义

每个探针输出一行 `<name>=<status>`：

| 状态 | 含义 |
| --- | --- |
| `pass` | 探针返回 `Some(token)`，`lib_unknown_opaque::verify` 校验为 `true`：未发现目标特征。 |
| `risk` | 探针返回 `Some(token)`，`lib_unknown_opaque::verify` 校验布尔值为 `false`：命中目标特征。 |
| `none` | 探针返回 `None`：平台不支持、CPU 特性门控不满足或环境无法安全判定，调用方不得当作通过。 |
| `error` | 令牌校验返回错误（例如令牌被篡改或种子不匹配）。 |

## 覆盖探针与当前已知预期

`probe-runner` / `verify.sh` 当前覆盖 18 个 `anti-vm` 纯探针：

- CPUID：`cpuid_hypervisor_signature`、`cpuid_hypervisor_leaf_consistent`（含 `bit31=0` 时 hidden hypervisor 叶签名检查）、`cpuid_virtual_brand`、`cpuid_identity_consistent`。
- x87 / 指令语义：`bt_flags`、`fprem_pc`、`fsin_inf`（`FSIN(±∞)`、`FCOS(±∞)`、`FSQRT(-1)`）、`stack_overflow`（上溢与空栈下溢）、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`、`lse_signed_minmax`。
- 固件 / 设备 / 平台标识：`dmi_fingerprint`（含云平台精确 DMI 指纹）、`pci_virtual_device`（Linux/Android sysfs 与 Windows 注册表）、`arm64_dt_hypervisor`、`sysfs_hypervisor_type`、`windows_acpi_hypervisor_vendor`、`macos_hypervisor_present`。

以下为最终实现的参考预期。当前 bootstrap 分支上新增探针仍为返回 `None` 的 stub，因此 `cpuid_virtual_brand`、`cpuid_identity_consistent`、`x87_control_word_anomaly`、`arm64_dt_hypervisor`、`sysfs_hypervisor_type`、`windows_acpi_hypervisor_vendor` 在该分支均输出 `none`，集成后需重新核对。

- 原生 x86_64 Linux：适用探针应输出 `pass`；其中 `cpuid_virtual_brand` 应为 `pass`、`cpuid_identity_consistent` 应为 `pass`、`x87_control_word_anomaly` 应为 `pass`。`lse_signed_minmax`（仅 AArch64）、`arm64_dt_hypervisor`（仅 Linux/Android AArch64）、`windows_acpi_hypervisor_vendor`（仅 Windows）和 `macos_hypervisor_present`（仅 macOS）为 `none`。`sysfs_hypervisor_type` 取决于 `/sys/hypervisor/type` 是否存在且可读：路径不存在或读取失败时为 `none`。`dmi_fingerprint` 与 `pci_virtual_device` 依赖实际 sysfs 环境：裸机通常为 `pass`，可识别的虚拟机为 `risk`，sysfs 不可读时为 `none`。
- QEMU TCG（`qemu-x86_64`，默认 CPU 或 `-cpu max`）：`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`vminss_daz` 应为 `risk`；`vex_three_operand` 在暴露 AVX 时应为 `pass`；`cpuid_hypervisor_signature` 为 `risk`，`cpuid_hypervisor_leaf_consistent` 为 `pass`；`cpuid_virtual_brand` 应为 `risk`（QEMU 品牌串如 `QEMU TCG CPU...` 命中虚拟品牌）；`cpuid_identity_consistent` 与 `x87_control_word_anomaly` 按最终实现及 QEMU 暴露的厂商/品牌/特性位或 x87 控制字状态判定；`lse_signed_minmax`、`arm64_dt_hypervisor`、`windows_acpi_hypervisor_vendor` 与 `macos_hypervisor_present` 为 `none`；`sysfs_hypervisor_type` 视宿主机 `/sys/hypervisor/type` 是否存在。若所用 QEMU CPU 模型未暴露 AVX/OSXSAVE，SIMD 探针经 AVX 门控后输出 `none`。
- 默认 Unicorn（未显式配置 AVX 时）：SIMD 探针不通过 AVX 门控，`vex_three_operand` / `vminss_daz` 为 `none`；`x87_control_word_anomaly` 用于识别异常 x87 控制字初值（例如 `0x0000` 对比原生 `0x037f`）。
- `dmi_fingerprint` 的云平台规则仅在精确 DMI 指纹组合下命中（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2），其中 Amazon EC2 的 `.metal` 裸金属实例排除，Google 标识单独不命中；`pci_virtual_device` 的 Windows 实现枚举注册表 PCI 虚拟设备。两者结果始终依赖运行环境。
- 新探针受平台门控与 stub 状态影响；除上面的原生 Linux 预期外，非对应平台/架构通常输出 `none`。
- QEMU 运行失败（例如动态链接器在模拟文件系统中不可见）只会输出警告和提示，不会让脚本硬编码为失败；脚本仅对原生运行的输出格式和令牌校验错误返回非零。

本脚本和 `probe-runner` 是辅助验证工具，不属于库的默认构建步骤、运行时策略或自动化判定；结果仅供参考。
