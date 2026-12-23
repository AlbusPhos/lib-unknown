//! 固件 / 平台标识探针。

use lib_unknown_polymorphism::poly;

#[cfg(windows)]
mod acpi_windows;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod arm64_dt;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod sysfs_hypervisor;
#[cfg(windows)]
mod windows;

/// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台 compatible。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn arm64_dt_hypervisor() -> Option<u64> {
    arm64_dt::arm64_dt_hypervisor()
}

/// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台 compatible。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[poly]
pub fn arm64_dt_hypervisor() -> Option<u64> {
    None
}

/// 检查 Linux/Android `/sys/hypervisor/type` 是否暴露 hypervisor 类型。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn sysfs_hypervisor_type() -> Option<u64> {
    sysfs_hypervisor::sysfs_hypervisor_type()
}

/// 检查 Linux/Android `/sys/hypervisor/type` 是否暴露 hypervisor 类型。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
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

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    linux::dmi_fingerprint()
}

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(windows)]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    windows::dmi_fingerprint()
}

/// 检查 DMI/SMBIOS 是否暴露已知虚拟平台标识。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
#[poly]
pub fn dmi_fingerprint() -> Option<u64> {
    None
}
