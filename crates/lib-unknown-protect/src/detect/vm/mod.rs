// SPDX-License-Identifier: MPL-2.0

//! 虚拟化、模拟执行与 Windows 硬件编码器探针。
//!
//! 除 Windows 独有的 `wmf::check`（会初始化 COM / Media Foundation 并在用户
//! 临时目录创建临时文件；能力缺失或初始化失败编码为 risk，永不返回 `None`）
//! 外，其余公开函数均为独立用户态纯探针，统一返回 `Option<u64>`：
//! `Some(token)` 经 [`lib_unknown_opaque::verify`] 校验后，`true` 表示未发现
//! 目标特征，`false` 表示命中目标特征；`None` 表示运行时 CPU 特性不满足或
//! 环境无法安全判定，调用方不得将 `None` 当作检查通过。
//!
//! 探针按当前目标 OS/架构条件编译并导出：不支持的平台不会编译桩函数，也不会
//! 出现在示例报告中。各探针在 `false` 令牌摘要低字节编码 `1..=255` 的命中确定性
//! 评分（仅在 `false` 时有意义）；模块提供 [`detect()`] 分层聚合入口（层内随机、
//! 累计 230 分早退），顶层 [`crate::detect()`] 可跨模块统一调度。

use lib_unknown_sys as _;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod cpuid;
mod devices;
#[cfg(any(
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
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
))]
mod env_fingerprint;
mod firmware;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
mod guest_additions;
#[cfg(any(
    all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ),
    test
))]
mod insn_aarch64;
#[cfg(target_arch = "x86_64")]
mod insn_bt;
#[cfg(target_arch = "x86_64")]
mod insn_simd;
#[cfg(target_arch = "x86_64")]
mod insn_x87;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
mod network_windows;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
mod volumes_windows;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
mod wine;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
pub mod wmf;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub use cpuid::{
    cpuid_identity_consistent, cpuid_vbox_hypervisor, cpuid_virtual_brand,
    hypervisor_leaf_consistent, hypervisor_signature,
};
#[cfg(any(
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
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
))]
pub use devices::pci_virtual_device;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
pub use devices::{windows_scsi_vbox_device, windows_storage_vbox_ident, windows_vbox_usb_device};
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
pub use firmware::arm64_dt_hypervisor;
#[cfg(any(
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
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
))]
pub use firmware::dmi_fingerprint;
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
pub use firmware::sysfs_hypervisor_type;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
pub use firmware::{windows_acpi_hypervisor_vendor, windows_acpi_oem_fingerprint};
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
pub use insn_aarch64::lse_signed_minmax;
#[cfg(target_arch = "x86_64")]
pub use insn_bt::bt_flags;
#[cfg(target_arch = "x86_64")]
pub use insn_simd::{vex_three_operand, vminss_daz};
#[cfg(target_arch = "x86_64")]
pub use insn_x87::{fprem_pc, fsin_inf, stack_overflow, x87_control_word_anomaly};
/// 检查用户名 / 主机名环境变量是否命中虚拟机、沙箱或分析环境特征。
///
/// 在支持的 Linux / Android / macOS / Windows 目标上编译：读取 `USERNAME` /
/// `USER` / `LOGNAME` 与 `COMPUTERNAME` / `HOSTNAME`，仅按 ASCII 大小写不敏感
/// 整值精确匹配高确信度特征用户名/主机名（不做子串、前缀、正则或 Docker/Kali
/// 等启发式匹配）。任一精确命中返回风险令牌（校验为 `false`）；读取到非空且
/// 无风险无错误时返回通过令牌（`true`）；没有任何相关非空环境变量或仅存在读取
/// 错误且无命中时返回 `None`。
#[cfg(any(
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
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
))]
#[lib_unknown_polymorphism::poly]
pub fn env_fingerprint() -> Option<u64> {
    env_fingerprint::env_fingerprint()
}

#[cfg(target_os = "macos")]
pub use macos::hypervisor_present;

/// 检查 Windows Guest Additions 的注册表安装/服务痕迹。
///
/// 仅 Windows 上编译：只读检查精确服务键的 `ImagePath` 与 Oracle Guest
/// Additions 产品/卸载键；任意命中返回风险令牌，全部查询成功且未命中返回通过
/// 令牌，API/权限/值畸形返回 `None`。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn windows_guest_additions_registry() -> Option<u64> {
    guest_additions::windows_guest_additions_registry()
}

/// 检查 Windows `System32` 下 Guest Additions 核心文件是否存在。
///
/// 仅 Windows 上编译：只读检查 `System32\drivers\VBox*.sys` 与
/// `System32\VBoxService.exe`/`VBoxTray.exe`；任一存在返回风险令牌，全部不
/// 存在返回通过令牌，API/系统目录/访问错误返回 `None`。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn windows_guest_additions_files() -> Option<u64> {
    guest_additions::windows_guest_additions_files()
}

/// 检查 Windows 活动网络适配器是否使用 VirtualBox 默认 MAC OUI `08:00:27`。
///
/// 仅 Windows 上编译：`GetAdaptersAddresses(AF_UNSPEC, flags=0)` 解析活动适配器
/// 链表，仅接受长度 6 的 Ethernet MAC；命中返回风险令牌，未命中返回通过令牌，
/// API 失败/链表畸形返回 `None`。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn windows_mac_oui_virtualbox() -> Option<u64> {
    network_windows::mac_oui_virtualbox()
}

/// 检查 Windows 是否挂载 VirtualBox 共享文件夹卷 `VBoxSharedFolderFS`。
///
/// 仅 Windows 上编译：枚举驱动器并以 `GetVolumeInformationW` 精确匹配文件系统
/// 名；命中返回风险令牌，成功枚举且未命中返回通过令牌，API/枚举失败返回
/// `None`。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn windows_vbox_shared_folder() -> Option<u64> {
    volumes_windows::vbox_shared_folder()
}

/// 检查 Windows 是否存在卷标以 `VBox_GAs_` 开头的 CD-ROM（Guest Additions ISO）。
///
/// 仅 Windows 上编译：仅检查 `DRIVE_CDROM` 卷标，未插盘/未就绪卷被跳过；命中
/// 返回风险令牌，无命中返回通过令牌，API/枚举失败返回 `None`。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn windows_vbox_ga_iso_label() -> Option<u64> {
    volumes_windows::vbox_ga_iso_label()
}

/// 检查当前 Windows 进程是否运行在 Wine 兼容层下。
///
/// 仅 Windows x86_64/x86/aarch64 编译：通过
/// [`resolve_now`](lib_unknown_sys::resolve::resolve_now) 在当前已加载模块中
/// 解析 Wine 特有导出 `wine_get_version`、`wine_get_build_id`、
/// `wine_get_host_version`（`ntdll.dll`）以及 `wine_get_unix_file_name`、
/// `wine_get_dos_file_name`（`kernel32.dll`）；任一解析成功返回风险令牌，
/// 全部未命中返回通过令牌。仅解析导出地址，不调用函数、不自动加载 DLL。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[lib_unknown_polymorphism::poly]
pub fn wine_signature() -> Option<u64> {
    wine::wine_signature()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[allow(dead_code)]
const CPUID_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.hypervisor_signature",
        hypervisor_signature,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.hypervisor_leaf_consistent",
        hypervisor_leaf_consistent,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.cpuid_vbox_hypervisor",
        cpuid_vbox_hypervisor,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.cpuid_virtual_brand",
        cpuid_virtual_brand,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.cpuid_identity_consistent",
        cpuid_identity_consistent,
    ),
];

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
const INSN_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.bt_flags",
        bt_flags,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.fprem_pc",
        fprem_pc,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.fsin_inf",
        fsin_inf,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.stack_overflow",
        stack_overflow,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.x87_control_word_anomaly",
        x87_control_word_anomaly,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.vex_three_operand",
        vex_three_operand,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.vminss_daz",
        vminss_daz,
    ),
];

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
const AARCH64_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "vm.lse_signed_minmax",
        lse_signed_minmax,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.arm64_dt_hypervisor",
        arm64_dt_hypervisor,
    ),
];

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
const LINUX_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.env_fingerprint",
        env_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.sysfs_hypervisor_type",
        sysfs_hypervisor_type,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.dmi_fingerprint",
        dmi_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.pci_virtual_device",
        pci_virtual_device,
    ),
];

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MACOS_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.env_fingerprint",
        env_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.hypervisor_present",
        hypervisor_present,
    ),
];

#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
const WINDOWS_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "vm.env_fingerprint",
        env_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.dmi_fingerprint",
        dmi_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.pci_virtual_device",
        pci_virtual_device,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_scsi_vbox_device",
        windows_scsi_vbox_device,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_vbox_usb_device",
        windows_vbox_usb_device,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_acpi_hypervisor_vendor",
        windows_acpi_hypervisor_vendor,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_acpi_oem_fingerprint",
        windows_acpi_oem_fingerprint,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_guest_additions_registry",
        windows_guest_additions_registry,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_guest_additions_files",
        windows_guest_additions_files,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.windows_mac_oui_virtualbox",
        windows_mac_oui_virtualbox,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "vm.windows_storage_vbox_ident",
        windows_storage_vbox_ident,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "vm.windows_vbox_shared_folder",
        windows_vbox_shared_folder,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "vm.windows_vbox_ga_iso_label",
        windows_vbox_ga_iso_label,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "vm.wine_signature",
        wine_signature,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L4,
        "vm.wmf_check",
        wmf::check,
    ),
];

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "x86_64"
))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[CPUID_PROBES, INSN_PROBES, LINUX_PROBES];

#[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[CPUID_PROBES, LINUX_PROBES];

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "aarch64",
    target_endian = "little"
))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[AARCH64_PROBES, LINUX_PROBES];

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[LINUX_PROBES];

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[CPUID_PROBES, INSN_PROBES, MACOS_PROBES];

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[MACOS_PROBES];

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[CPUID_PROBES, INSN_PROBES, WINDOWS_PROBES];

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[CPUID_PROBES, WINDOWS_PROBES];

#[cfg(all(windows, target_arch = "aarch64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[WINDOWS_PROBES];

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
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, target_arch = "x86_64"),
    all(windows, target_arch = "x86"),
    all(windows, target_arch = "aarch64")
)))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[];

/// 按分层顺序运行当前平台的虚拟化 / 模拟执行探针。
///
/// 层内顺序运行期随机化；累计风险分达到 230 时立即返回风险令牌。
#[lib_unknown_polymorphism::poly]
pub fn detect() -> Option<u64> {
    crate::detect::scheduler::run_source(PROBE_TABLES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_probe_tables_are_valid() {
        crate::detect::scheduler::assert_probe_tables_valid(PROBE_TABLES);
    }
}
