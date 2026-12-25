//! 虚拟化、模拟执行与 Windows 硬件编码器探针。
//!
//! 除 Windows 独有的 `wmf::check`（会初始化 COM / Media Foundation 并在用户
//! 临时目录创建临时文件；能力缺失或初始化失败编码为 risk，永不返回 `None`）
//! 外，其余公开函数均为独立用户态纯探针，统一返回 `Option<u64>`：
//! `Some(token)` 经 [`lib_unknown_opaque::verify`] 校验后，`true` 表示未发现
//! 目标特征，`false` 表示命中目标特征；`None` 表示平台不支持、CPU 特性不满足
//! 或环境无法安全判定，调用方不得将 `None` 当作检查通过。
//!
//! 本模块不提供权重、评分、启发式阈值或聚合函数；需要组合多个探针时，
//! 由调用方自行合并令牌并决定策略。

use lib_unknown_polymorphism::poly;
use lib_unknown_sys as _;

mod cpuid;
mod devices;
mod firmware;
#[cfg(windows)]
mod guest_additions;
mod insn_aarch64;
mod insn_bt;
mod insn_simd;
mod insn_x87;
mod macos;
#[cfg(windows)]
mod network_windows;
#[cfg(windows)]
mod volumes_windows;
#[cfg(windows)]
mod winapi;
#[cfg(windows)]
pub mod wmf;

pub use cpuid::{
    cpuid_identity_consistent, cpuid_vbox_hypervisor, cpuid_virtual_brand,
    hypervisor_leaf_consistent, hypervisor_signature,
};
pub use devices::{
    pci_virtual_device, windows_scsi_vbox_device, windows_storage_vbox_ident,
    windows_vbox_usb_device,
};
pub use firmware::{
    arm64_dt_hypervisor, dmi_fingerprint, sysfs_hypervisor_type, windows_acpi_hypervisor_vendor,
    windows_acpi_oem_fingerprint,
};
pub use insn_aarch64::lse_signed_minmax;
pub use insn_bt::bt_flags;
pub use insn_simd::{vex_three_operand, vminss_daz};
pub use insn_x87::{fprem_pc, fsin_inf, stack_overflow, x87_control_word_anomaly};
pub use macos::hypervisor_present;

/// 检查 Windows Guest Additions 的注册表安装/服务痕迹。
///
/// 仅 Windows 上运行真实探针：只读检查精确服务键的 `ImagePath` 与 Oracle
/// Guest Additions 产品/卸载键；任意命中返回风险令牌，全部查询成功且未命中
/// 返回通过令牌，API/权限/值畸形返回 `None`。非 Windows 平台返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_guest_additions_registry() -> Option<u64> {
    guest_additions::windows_guest_additions_registry()
}

/// 检查 Windows Guest Additions 的注册表安装/服务痕迹。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_guest_additions_registry() -> Option<u64> {
    None
}

/// 检查 Windows `System32` 下 Guest Additions 核心文件是否存在。
///
/// 仅 Windows 上运行真实探针：只读检查 `System32\drivers\VBox*.sys` 与
/// `System32\VBoxService.exe`/`VBoxTray.exe`；任一存在返回风险令牌，全部不
/// 存在返回通过令牌，API/系统目录/访问错误返回 `None`。非 Windows 返回
/// `None`。
#[cfg(windows)]
#[poly]
pub fn windows_guest_additions_files() -> Option<u64> {
    guest_additions::windows_guest_additions_files()
}

/// 检查 Windows `System32` 下 Guest Additions 核心文件是否存在。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_guest_additions_files() -> Option<u64> {
    None
}

/// 检查 Windows 活动网络适配器是否使用 VirtualBox 默认 MAC OUI `08:00:27`。
///
/// 仅 Windows 上运行真实探针：`GetAdaptersAddresses(AF_UNSPEC, flags=0)` 解析
/// 活动适配器链表，仅接受长度 6 的 Ethernet MAC；命中返回风险令牌，未命中返回
/// 通过令牌，API 失败/链表畸形返回 `None`。非 Windows 返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_mac_oui_virtualbox() -> Option<u64> {
    network_windows::mac_oui_virtualbox()
}

/// 检查 Windows 活动网络适配器是否使用 VirtualBox 默认 MAC OUI `08:00:27`。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_mac_oui_virtualbox() -> Option<u64> {
    None
}

/// 检查 Windows 是否挂载 VirtualBox 共享文件夹卷 `VBoxSharedFolderFS`。
///
/// 仅 Windows 上运行真实探针：枚举驱动器并以 `GetVolumeInformationW` 精确
/// 匹配文件系统名；命中返回风险令牌，成功枚举且未命中返回通过令牌，API/
/// 枚举失败返回 `None`。非 Windows 返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_vbox_shared_folder() -> Option<u64> {
    volumes_windows::vbox_shared_folder()
}

/// 检查 Windows 是否挂载 VirtualBox 共享文件夹卷 `VBoxSharedFolderFS`。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_vbox_shared_folder() -> Option<u64> {
    None
}

/// 检查 Windows 是否存在卷标以 `VBox_GAs_` 开头的 CD-ROM（Guest Additions ISO）。
///
/// 仅 Windows 上运行真实探针：仅检查 `DRIVE_CDROM` 卷标，未插盘/未就绪卷被
/// 跳过；命中返回风险令牌，无命中返回通过令牌，API/枚举失败返回 `None`。
/// 非 Windows 返回 `None`。
#[cfg(windows)]
#[poly]
pub fn windows_vbox_ga_iso_label() -> Option<u64> {
    volumes_windows::vbox_ga_iso_label()
}

/// 检查 Windows 是否存在卷标以 `VBox_GAs_` 开头的 CD-ROM（Guest Additions ISO）。
///
/// 当前平台不是 Windows，返回 `None`。
#[cfg(not(windows))]
#[poly]
pub fn windows_vbox_ga_iso_label() -> Option<u64> {
    None
}
