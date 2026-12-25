//! 固件 / 平台标识探针。

use lib_unknown_polymorphism::poly;

#[cfg(windows)]
mod acpi_oem_windows;
#[cfg(windows)]
mod acpi_windows;
#[cfg(any(
    all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ),
    all(test, unix)
))]
mod arm64_dt;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod linux;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod sysfs_hypervisor;
#[cfg(windows)]
mod windows;

/// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台 compatible。
///
/// 仅在 AArch64 小端 Linux / Android 上运行真实探针，只读读取
/// `/proc/device-tree/hypervisor/compatible` 与 `/proc/device-tree/compatible`：
/// hypervisor 节点描述非空，或 compatible 精确条目等于 `linux,dummy-virt` /
/// `apple,virtualization-generic-platform` 时返回风险令牌（校验为 `false`）；
/// 存在非空 compatible 条目但未命中时返回通过令牌（校验为 `true`）。
/// 文件缺失、非 `NotFound` 读取错误、超过 1 MiB 读取上限或没有有效条目时
/// 返回 `None`（无法判定）。
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
#[poly]
pub fn arm64_dt_hypervisor() -> Option<u64> {
    arm64_dt::arm64_dt_hypervisor()
}

/// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台 compatible。
///
/// 当前目标不是 AArch64 小端 Linux / Android，无法运行真实设备树探针，返回
/// `None`（无法判定）。
#[cfg(not(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
)))]
#[poly]
pub fn arm64_dt_hypervisor() -> Option<u64> {
    None
}

/// 检查 Linux/Android `/sys/hypervisor/type` 是否暴露 hypervisor 类型。
///
/// 文件存在且裁剪首尾 NUL / ASCII 空白后非空时返回风险令牌（校验为
/// `false`）；文件存在且为空 / 全空白时返回通过令牌（校验为 `true`，未暴露）。
/// 路径不存在、读取失败、非 Linux/Android 平台或截断导致无法判定时返回
/// `None`。
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[poly]
pub fn sysfs_hypervisor_type() -> Option<u64> {
    sysfs_hypervisor::sysfs_hypervisor_type()
}

/// 检查 Linux/Android `/sys/hypervisor/type` 是否暴露 hypervisor 类型。
///
/// 当前平台不是受支持的 Linux / Android 架构，返回 `None`（无法判定）。
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
)))]
#[poly]
pub fn sysfs_hypervisor_type() -> Option<u64> {
    None
}

/// 检查 Windows ACPI FADT 是否填写非零 Hypervisor Vendor Identity。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_acpi_hypervisor_vendor() -> Option<u64> {
    acpi_windows::windows_acpi_hypervisor_vendor()
}

/// 检查 Windows ACPI FADT 是否填写非零 Hypervisor Vendor Identity。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_acpi_hypervisor_vendor() -> Option<u64> {
    None
}

/// 检查 Windows 原始 ACPI 表的 OEM ID / OEM Table ID 是否命中 VirtualBox。
///
/// 仅 Windows 上运行真实探针：只读读取 FACP/DSDT/XSDT/APIC/TPM2/SSDT，校验
/// 签名、长度、revision 与 checksum，精确匹配 `VBOX  ` OEM ID 或 `VBOX*`
/// Table ID（保留尾空格，不匹配 `VBOX__` 注册表表示）；API 失败、表畸形或全部
/// 表缺失返回 `None`。非 Windows 平台返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_acpi_oem_fingerprint() -> Option<u64> {
    acpi_oem_windows::windows_acpi_oem_fingerprint()
}

/// 检查 Windows 原始 ACPI 表的 OEM ID / OEM Table ID 是否命中 VirtualBox。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_acpi_oem_fingerprint() -> Option<u64> {
    None
}

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// Linux / Android 读取 `/sys/class/dmi/id/*`：关键字段读取失败（`NotFound`
/// 除外）或可能截断时返回 `None`（无法判定）；缺失或空字段按空值参与；
/// `board_vendor` 读取失败忽略并按空值处理。至少一个关键字段成功读取且非空
/// 时才给出判定，否则返回 `None`。
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    linux::dmi_fingerprint()
}

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// Windows 解析 SMBIOS；读取失败或不可判定时返回 `None`。
#[cfg(windows)]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    windows::dmi_fingerprint()
}

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// 当前实现平台不可用或无法判定时返回 `None`。
#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    windows
)))]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    None
}
