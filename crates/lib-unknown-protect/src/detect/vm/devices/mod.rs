//! 虚拟设备探针。

use lib_unknown_polymorphism::poly;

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
#[cfg(windows)]
mod windows;

/// 检查是否存在已知虚拟 PCI 设备组合。
///
/// 当前实现平台不可用或读取失败时返回 `None`。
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
pub fn pci_virtual_device() -> Option<u64> {
    None
}

/// 检查 Windows 当前存在的 SCSI 设备中是否有 VirtualBox 磁盘/光驱 ID。
///
/// 仅 Windows 上运行真实探针：CfgMgr32 枚举当前存在的 SCSI 设备，精确匹配
/// `SCSI\DISK&VEN_VBOX&PROD_HARDDISK` / `SCSI\CDROM&VEN_VBOX&PROD_CD-ROM`
/// 前缀；非法/缺失列表返回 `None`。非 Windows 平台返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_scsi_vbox_device() -> Option<u64> {
    windows::scsi_vbox_device()
}

/// 检查 Windows 当前存在的 SCSI 设备中是否有 VirtualBox 磁盘/光驱 ID。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_scsi_vbox_device() -> Option<u64> {
    None
}

/// 检查 Windows 当前是否存在 VirtualBox USB vendor `80EE` 设备。
///
/// 仅 Windows 上运行真实探针：CfgMgr32 枚举当前存在的 USB 设备，匹配
/// `USB\VID_80EE&` 前缀（实测为 `PID_0021` USB Tablet）；API/列表异常返回
/// `None`。非 Windows 平台返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_vbox_usb_device() -> Option<u64> {
    windows::vbox_usb_device()
}

/// 检查 Windows 当前是否存在 VirtualBox USB vendor `80EE` 设备。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_vbox_usb_device() -> Option<u64> {
    None
}

/// 检查 Windows 存储设备描述符是否暴露 VirtualBox 磁盘/光驱型号。
///
/// 仅 Windows 上运行真实探针：对 `PhysicalDrive0..3` / `CdRom0..3` 调用
/// `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)`，匹配 `VBOX HARDDISK` 或
/// `VBOX`/`CD-ROM`；API/设备访问失败或描述符畸形返回 `None`。非 Windows
/// 平台返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_storage_vbox_ident() -> Option<u64> {
    windows::storage_vbox_ident()
}

/// 检查 Windows 存储设备描述符是否暴露 VirtualBox 磁盘/光驱型号。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_storage_vbox_ident() -> Option<u64> {
    None
}
