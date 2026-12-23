//! Windows 虚拟 PCI 设备探针。

use lib_unknown_polymorphism::poly;

/// 枚举 Windows PCI 设备并匹配已知虚拟设备 ID。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    None
}
