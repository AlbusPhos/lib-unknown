//! 虚拟设备探针。

use lib_unknown_polymorphism::poly;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

/// 检查是否存在已知虚拟 PCI 设备组合。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub fn pci_virtual_device() -> Option<u64> {
    linux::pci_virtual_device()
}

/// 检查是否存在已知虚拟 PCI 设备组合。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(windows)]
#[poly]
pub fn pci_virtual_device() -> Option<u64> {
    windows::pci_virtual_device()
}

/// 检查是否存在已知虚拟 PCI 设备组合。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
#[poly]
pub fn pci_virtual_device() -> Option<u64> {
    None
}
