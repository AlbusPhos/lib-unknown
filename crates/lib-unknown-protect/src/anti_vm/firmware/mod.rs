//! 固件 / 平台标识探针。

use lib_unknown_polymorphism::poly;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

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
