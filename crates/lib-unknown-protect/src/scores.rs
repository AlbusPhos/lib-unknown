// SPDX-License-Identifier: MPL-2.0

//! 探针风险命中评分常量。
//!
//! 评分表示“当探针返回 `false`（命中风险）时，该结论为真实风险而非误报/环境
//! 失败的确定性”。建议按 `clamp(round(255 * (1 - p_fp)), 1, 255)` 估算，其中
//! `p_fp` 为在干净/合法环境中错误触发风险条件的概率。只有 `false` 语义的令牌
//! 才使用该分数；`pass` 令牌中的低字节不承诺语义。
//!
//! 1 分保留给核心输入不可读、解析失败或 API 枚举失败等 fail-closed 路径，
//! 2 分保留给扫描预算截断路径，255 分保留给内部令牌完整性校验失败与探针表
//! 溢出等内部配置错误。分层聚合阈值为 230：高确定性探针评分不低于该阈值，
//! 可单项触发风险；低/中置信度探针保留在阈值之下，通过组合累加触发。

#![allow(dead_code)]

/// fail-closed 兼容性失败（核心视图不可读/解析失败/枚举失败）的兜底分数。
pub(crate) const FAIL_CLOSED_SCORE: u8 = 1;
/// 扫描预算截断按风险编码时的兜底分数。
pub(crate) const TRUNCATED_SCORE: u8 = 2;
/// 内部令牌校验失败（被篡改/损坏）时的 fail-closed 分数。
pub(crate) const TAMPER_SCORE: u8 = 255;
/// 单层探针数量超过调度器容量（内部配置错误）时的 fail-closed 分数。
pub(crate) const TABLE_OVERFLOW_SCORE: u8 = 255;

// ---------------------------------------------------------------------------
// detect::dbg
// ---------------------------------------------------------------------------

/// `dbg::tracer_pid`：`TracerPid != 0` 几乎只可能来自已附着调试器。
/// 反例：容器检查点恢复或 ptrace 附加的合法调试/性能分析场景；对反调试
/// 目标而言仍属命中，误报主要来自 `/proc` 视图失败（由 fail-closed 低分处理）。
pub(crate) const DBG_TRACER_PID: u8 = 250;
/// `dbg::wchan`：`ptrace_stop` 为内核跟踪停驻状态，但读取存在竞态且
/// 内核配置/容器可能使 wchan 不可见。
pub(crate) const DBG_WCHAN: u8 = 235;
/// `dbg::suspicious_dylibs`：basename 精确命中注入/框架关键词；
/// 反例：合法安装的 frida/qemu/valgrind 工具被显式加载。
pub(crate) const DBG_SUSPICIOUS_DYLIBS: u8 = 230;
/// `dbg::ptrace_traceme`：确认进程已有 tracer 或 `PTRACE_PEEKTEXT` ABI 异常。
pub(crate) const DBG_PTRACE_TRACEME: u8 = 250;
/// `dbg::ptrace_traceme`：ptrace 对无效 PID 的异常成功（系统调用被 hook/模拟）。
pub(crate) const DBG_PTRACE_ABI_ANOMALY: u8 = 245;
/// `dbg::env`：注入相关环境变量非空；反例：合法 `LD_PRELOAD`/调试分配器变量。
pub(crate) const DBG_ENV: u8 = 232;
/// `dbg::is_debugger_present`：PEB BeingDebugged 直读。
pub(crate) const DBG_IS_DEBUGGER_PRESENT: u8 = 250;
/// `dbg::remote_debugger_present`：`CheckRemoteDebuggerPresent`。
pub(crate) const DBG_REMOTE_DEBUGGER_PRESENT: u8 = 250;
/// `dbg::debug_port`：`ProcessDebugPort` 非零。
pub(crate) const DBG_DEBUG_PORT: u8 = 248;
/// `dbg::debug_object`：存在调试对象句柄。
pub(crate) const DBG_DEBUG_OBJECT: u8 = 248;
/// `dbg::debug_flags`：`ProcessDebugFlags` 为 0。
pub(crate) const DBG_DEBUG_FLAGS: u8 = 248;
/// `dbg::peb_being_debugged`：PEB `BeingDebugged` 字节非零。
pub(crate) const DBG_PEB_BEING_DEBUGGED: u8 = 250;
/// `dbg::peb_nt_global_flag`：heap 调试全局标志位命中；反例：合法调试器
/// 启动的进程同样置位。
pub(crate) const DBG_PEB_NT_GLOBAL_FLAG: u8 = 240;
/// `dbg::hardware_breakpoints`：调试寄存器 Dr0–Dr7 非空。
pub(crate) const DBG_HARDWARE_BREAKPOINTS: u8 = 250;
/// `dbg::macos::sysctl_ptrace`：`P_TRACED` 置位。
pub(crate) const DBG_MACOS_SYSCTL_PTRACE: u8 = 250;
/// `dbg::macos::suspicious_dylibs`：dyld 镜像精确命中 hook 框架关键词。
pub(crate) const DBG_MACOS_SUSPICIOUS_DYLIBS: u8 = 235;

// ---------------------------------------------------------------------------
// detect::sandbox
// ---------------------------------------------------------------------------

/// `sandbox::clock_drift`：时间源异常；反例：高负载/挂起恢复/VM 时钟抖动。
pub(crate) const SANDBOX_CLOCK_DRIFT: u8 = 185;
/// `sandbox::env_identity_mismatch`：环境变量与系统 API 不一致；
/// 反例：`sudo`、容器、CI 运行器常用不同的 USER/HOSTNAME。
pub(crate) const SANDBOX_ENV_IDENTITY_MISMATCH: u8 = 120;

// ---------------------------------------------------------------------------
// detect::vm
// ---------------------------------------------------------------------------

/// `vm::hypervisor_signature`：非 Microsoft hypervisor 签名；
/// 反例：合法云主机/开发 VM，Microsoft Hv 已显式放行。
pub(crate) const VM_CPUID_HYPERVISOR_SIGNATURE: u8 = 232;
/// `vm::hypervisor_leaf_consistent`：hypervisor 位与叶自洽性异常。
pub(crate) const VM_CPUID_HYPERVISOR_LEAF_CONSISTENT: u8 = 232;
/// `vm::cpuid_vbox_hypervisor`：精确 `VBoxVBoxVBox` + `Hv#1`。
pub(crate) const VM_CPUID_VBOX_HYPERVISOR: u8 = 250;
/// `vm::cpuid_virtual_brand`：CPUID 品牌串命中已知虚拟/模拟器前缀。
pub(crate) const VM_CPUID_VIRTUAL_BRAND: u8 = 235;
/// `vm::cpuid_identity_consistent`：厂商/品牌/虚拟化特性位相互矛盾。
pub(crate) const VM_CPUID_IDENTITY_CONSISTENT: u8 = 235;
/// `vm::pci_virtual_device`：PCI 设备描述符命中常见虚拟设备；
/// 反例：合法 VM/云主机或透传设备。
pub(crate) const VM_PCI_VIRTUAL_DEVICE: u8 = 232;
/// `vm::windows_scsi_vbox_device`：VirtualBox SCSI 设备描述符。
pub(crate) const VM_WINDOWS_SCSI_VBOX_DEVICE: u8 = 242;
/// `vm::windows_vbox_usb_device`：VirtualBox USB 设备描述符。
pub(crate) const VM_WINDOWS_VBOX_USB_DEVICE: u8 = 242;
/// `vm::windows_storage_vbox_ident`：VirtualBox 存储标识。
pub(crate) const VM_WINDOWS_STORAGE_VBOX_IDENT: u8 = 242;
/// `vm::env_fingerprint`：用户名/主机名整值精确命中特征名；
/// 反例：用户自行设置 sandbox/vm 等名称。
pub(crate) const VM_ENV_FINGERPRINT: u8 = 195;
/// `vm::arm64_dt_hypervisor`：ARM64 设备树暴露 hypervisor。
pub(crate) const VM_ARM64_DT_HYPERVISOR: u8 = 235;
/// `vm::dmi_fingerprint`：DMI 字段命中虚拟化厂商/产品特征。
pub(crate) const VM_DMI_FINGERPRINT: u8 = 232;
/// `vm::sysfs_hypervisor_type`：`/sys/hypervisor/type` 非空；
/// 反例：Xen/KVM 等合法云主机。
pub(crate) const VM_SYSFS_HYPERVISOR_TYPE: u8 = 230;
/// `vm::windows_acpi_hypervisor_vendor`：ACPI FADT hypervisor 厂商字段命中。
pub(crate) const VM_WINDOWS_ACPI_HYPERVISOR_VENDOR: u8 = 235;
/// `vm::windows_acpi_oem_fingerprint`：ACPI OEM 表命中虚拟化特征。
pub(crate) const VM_WINDOWS_ACPI_OEM_FINGERPRINT: u8 = 232;
/// `vm::lse_signed_minmax`：AArch64 LSE 指令语义异常。
pub(crate) const VM_INSN_AARCH64_LSE_SIGNED_MINMAX: u8 = 232;
/// `vm::bt_flags`：x86 BT 未定义标志行为指纹偏离原生语义。
pub(crate) const VM_INSN_BT_FLAGS: u8 = 232;
/// `vm::vex_three_operand`：VEX 三操作数标量指令语义异常。
pub(crate) const VM_INSN_SIMD_VEX_THREE_OPERAND: u8 = 232;
/// `vm::vminss_daz`：`VMINSS` 在 DAZ 下处理 denormal 异常。
pub(crate) const VM_INSN_SIMD_VMINSS_DAZ: u8 = 232;
/// `vm::fsin_inf`：x87 无效操作语义异常。
pub(crate) const VM_INSN_X87_FSIN_INF: u8 = 232;
/// `vm::fprem_pc`：x87 FPREM 精度控制语义异常。
pub(crate) const VM_INSN_X87_FPREM_PC: u8 = 232;
/// `vm::stack_overflow`：x87 栈上溢/下溢状态异常。
pub(crate) const VM_INSN_X87_STACK_OVERFLOW: u8 = 232;
/// `vm::x87_control_word_anomaly`：x87 控制字为全零等异常初值。
pub(crate) const VM_INSN_X87_CONTROL_WORD_ANOMALY: u8 = 230;
/// `vm::macos::hypervisor_present`：macOS 报告 VMM present 或 VirtualMac。
pub(crate) const VM_MACOS_HYPERVISOR_PRESENT: u8 = 232;
/// `vm::windows_guest_additions_registry`：Guest Additions 注册表/服务痕迹。
pub(crate) const VM_GUEST_ADDITIONS_REGISTRY: u8 = 246;
/// `vm::windows_guest_additions_files`：Guest Additions 核心文件存在。
pub(crate) const VM_GUEST_ADDITIONS_FILES: u8 = 246;
/// `vm::windows_mac_oui_virtualbox`：VirtualBox 默认 MAC OUI `08:00:27`。
pub(crate) const VM_WINDOWS_MAC_OUI_VIRTUALBOX: u8 = 238;
/// `vm::windows_vbox_shared_folder`：`VBoxSharedFolderFS` 共享卷。
pub(crate) const VM_WINDOWS_VBOX_SHARED_FOLDER: u8 = 240;
/// `vm::windows_vbox_ga_iso_label`：`VBox_GAs_` CD-ROM 卷标。
pub(crate) const VM_WINDOWS_VBOX_GA_ISO_LABEL: u8 = 240;
/// `vm::wine_signature`：已加载模块存在 Wine 特有导出；
/// 反例：合法 Wine 兼容层用户。
pub(crate) const VM_WINE_SIGNATURE: u8 = 230;
/// `vm::wmf::check`：缺少硬件编码器或管线失败。
pub(crate) const VM_WMF_CHECK: u8 = 120;

// ---------------------------------------------------------------------------
// detect::hook
// ---------------------------------------------------------------------------

/// `hook::android::named_pages`：ByteHook/ShadowHook 命名匿名页。
pub(crate) const HOOK_ANDROID_NAMED_PAGES: u8 = 240;
/// `hook::android::maps_features`：maps 综合异常（关键词/rwx/memfd/命名页）。
pub(crate) const HOOK_ANDROID_MAPS_FEATURES: u8 = 150;
/// `hook::android::plt_got`：PLT/GOT 槽被重定向到非法目标。
pub(crate) const HOOK_ANDROID_PLT_GOT: u8 = 235;
/// `hook::linux::got::got`：GOT/PLT 槽目标与定义不一致。
pub(crate) const HOOK_LINUX_GOT: u8 = 230;
/// `hook::linux::integrity::prologue_self`：自身哨兵函数序言与磁盘不一致。
pub(crate) const HOOK_LINUX_PROLOGUE_SELF: u8 = 242;
/// `hook::linux::integrity::prologue_libs`：关键 libc 序言与磁盘不一致。
pub(crate) const HOOK_LINUX_PROLOGUE_LIBS: u8 = 242;
/// `hook::linux::integrity::text_integrity`：可执行段与磁盘镜像差异。
pub(crate) const HOOK_LINUX_TEXT_INTEGRITY: u8 = 245;
/// `hook::linux::smaps::page_private`：可执行映射私有脏页/CoW/rwx；
/// 反例：JIT、GC 与写时复制运行库。
pub(crate) const HOOK_LINUX_SMAPS_PAGE_PRIVATE: u8 = 135;
/// `hook::macos::text_permissions`：主镜像 `__TEXT` 权限异常。
pub(crate) const HOOK_MACOS_TEXT_PERMISSIONS: u8 = 240;
/// `hook::macos::dyld_images`：dyld 镜像路径命中 hook 框架关键词。
pub(crate) const HOOK_MACOS_DYLD_IMAGES: u8 = 235;
/// `hook::macos::csops_status`：`CS_DEBUGGED` 等代码签名状态异常。
pub(crate) const HOOK_MACOS_CSOPS_STATUS: u8 = 245;
/// `hook::unix::fd::fd`：fd 目标 basename 命中注入工具关键词。
pub(crate) const HOOK_UNIX_FD: u8 = 235;
/// `hook::unix::maps::maps`：maps 中的可疑映射/命名页/memfd/deleted。
pub(crate) const HOOK_UNIX_MAPS: u8 = 150;
/// `hook::unix::maps::maps_suspicious`：`maps` 的显式别名，同分。
pub(crate) const HOOK_UNIX_MAPS_SUSPICIOUS: u8 = 150;
/// `hook::unix::maps::anonymous_rwx`：匿名私有 rwxp 映射；
/// 反例：JIT 引擎、部分语言运行时。
pub(crate) const HOOK_UNIX_ANONYMOUS_RWX: u8 = 125;
/// `hook::unix::maps::unexpected_libs`：基线之外的新可执行模块；
/// 反例：基线建立后正常 dlopen 的插件/库。
pub(crate) const HOOK_UNIX_UNEXPECTED_LIBS: u8 = 140;
/// `hook::windows::exports::ntdll_stubs`：ntdll Nt/Zw 导出入口与磁盘不一致。
pub(crate) const HOOK_WINDOWS_NTDLL_STUBS: u8 = 245;
/// `hook::windows::exports::export_prologue`：系统 DLL 导出序言差异。
pub(crate) const HOOK_WINDOWS_EXPORT_PROLOGUE: u8 = 242;
/// `hook::windows::exports::dbg_api_integrity`：固定调试 API 序言差异。
pub(crate) const HOOK_WINDOWS_DBG_API_INTEGRITY: u8 = 248;
/// `hook::windows::tables::eat`：内存 EAT 与磁盘基线不一致。
pub(crate) const HOOK_WINDOWS_EAT: u8 = 245;
/// `hook::windows::tables::iat`：IAT 槽值偏离期望地址。
pub(crate) const HOOK_WINDOWS_IAT: u8 = 235;
/// `hook::windows::memory::private_exec_pages`：私有可执行页；
/// 反例：JIT 宿主以外的合法可执行内存分配器。
pub(crate) const HOOK_WINDOWS_PRIVATE_EXEC_PAGES: u8 = 135;
/// `hook::windows::memory::text_integrity`：模块可执行节与磁盘基线差异。
pub(crate) const HOOK_WINDOWS_TEXT_INTEGRITY: u8 = 245;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_score_constants_are_nonzero() {
        let scores = [
            FAIL_CLOSED_SCORE,
            TRUNCATED_SCORE,
            TAMPER_SCORE,
            TABLE_OVERFLOW_SCORE,
            DBG_TRACER_PID,
            DBG_WCHAN,
            DBG_SUSPICIOUS_DYLIBS,
            DBG_PTRACE_TRACEME,
            DBG_PTRACE_ABI_ANOMALY,
            DBG_ENV,
            DBG_IS_DEBUGGER_PRESENT,
            DBG_REMOTE_DEBUGGER_PRESENT,
            DBG_DEBUG_PORT,
            DBG_DEBUG_OBJECT,
            DBG_DEBUG_FLAGS,
            DBG_PEB_BEING_DEBUGGED,
            DBG_PEB_NT_GLOBAL_FLAG,
            DBG_HARDWARE_BREAKPOINTS,
            DBG_MACOS_SYSCTL_PTRACE,
            DBG_MACOS_SUSPICIOUS_DYLIBS,
            SANDBOX_CLOCK_DRIFT,
            SANDBOX_ENV_IDENTITY_MISMATCH,
            VM_CPUID_HYPERVISOR_SIGNATURE,
            VM_CPUID_HYPERVISOR_LEAF_CONSISTENT,
            VM_CPUID_VBOX_HYPERVISOR,
            VM_CPUID_VIRTUAL_BRAND,
            VM_CPUID_IDENTITY_CONSISTENT,
            VM_PCI_VIRTUAL_DEVICE,
            VM_WINDOWS_SCSI_VBOX_DEVICE,
            VM_WINDOWS_VBOX_USB_DEVICE,
            VM_WINDOWS_STORAGE_VBOX_IDENT,
            VM_ENV_FINGERPRINT,
            VM_ARM64_DT_HYPERVISOR,
            VM_DMI_FINGERPRINT,
            VM_SYSFS_HYPERVISOR_TYPE,
            VM_WINDOWS_ACPI_HYPERVISOR_VENDOR,
            VM_WINDOWS_ACPI_OEM_FINGERPRINT,
            VM_INSN_AARCH64_LSE_SIGNED_MINMAX,
            VM_INSN_BT_FLAGS,
            VM_INSN_SIMD_VEX_THREE_OPERAND,
            VM_INSN_SIMD_VMINSS_DAZ,
            VM_INSN_X87_FSIN_INF,
            VM_INSN_X87_FPREM_PC,
            VM_INSN_X87_STACK_OVERFLOW,
            VM_INSN_X87_CONTROL_WORD_ANOMALY,
            VM_MACOS_HYPERVISOR_PRESENT,
            VM_GUEST_ADDITIONS_REGISTRY,
            VM_GUEST_ADDITIONS_FILES,
            VM_WINDOWS_MAC_OUI_VIRTUALBOX,
            VM_WINDOWS_VBOX_SHARED_FOLDER,
            VM_WINDOWS_VBOX_GA_ISO_LABEL,
            VM_WINE_SIGNATURE,
            VM_WMF_CHECK,
            HOOK_ANDROID_NAMED_PAGES,
            HOOK_ANDROID_MAPS_FEATURES,
            HOOK_ANDROID_PLT_GOT,
            HOOK_LINUX_GOT,
            HOOK_LINUX_PROLOGUE_SELF,
            HOOK_LINUX_PROLOGUE_LIBS,
            HOOK_LINUX_TEXT_INTEGRITY,
            HOOK_LINUX_SMAPS_PAGE_PRIVATE,
            HOOK_MACOS_TEXT_PERMISSIONS,
            HOOK_MACOS_DYLD_IMAGES,
            HOOK_MACOS_CSOPS_STATUS,
            HOOK_UNIX_FD,
            HOOK_UNIX_MAPS,
            HOOK_UNIX_MAPS_SUSPICIOUS,
            HOOK_UNIX_ANONYMOUS_RWX,
            HOOK_UNIX_UNEXPECTED_LIBS,
            HOOK_WINDOWS_NTDLL_STUBS,
            HOOK_WINDOWS_EXPORT_PROLOGUE,
            HOOK_WINDOWS_DBG_API_INTEGRITY,
            HOOK_WINDOWS_EAT,
            HOOK_WINDOWS_IAT,
            HOOK_WINDOWS_PRIVATE_EXEC_PAGES,
            HOOK_WINDOWS_TEXT_INTEGRITY,
        ];
        for score in scores {
            assert!(score > 0, "score constants must be in 1..=255");
        }
    }

    #[test]
    fn high_confidence_scores_reach_threshold() {
        let threshold = crate::detect::scheduler::THRESHOLD;
        let strong = [
            DBG_TRACER_PID,
            DBG_ENV,
            DBG_SUSPICIOUS_DYLIBS,
            DBG_PTRACE_TRACEME,
            DBG_PTRACE_ABI_ANOMALY,
            DBG_IS_DEBUGGER_PRESENT,
            DBG_REMOTE_DEBUGGER_PRESENT,
            DBG_DEBUG_PORT,
            DBG_DEBUG_OBJECT,
            DBG_DEBUG_FLAGS,
            DBG_PEB_BEING_DEBUGGED,
            DBG_PEB_NT_GLOBAL_FLAG,
            DBG_HARDWARE_BREAKPOINTS,
            DBG_MACOS_SYSCTL_PTRACE,
            DBG_MACOS_SUSPICIOUS_DYLIBS,
            VM_CPUID_HYPERVISOR_SIGNATURE,
            VM_CPUID_HYPERVISOR_LEAF_CONSISTENT,
            VM_CPUID_VBOX_HYPERVISOR,
            VM_CPUID_VIRTUAL_BRAND,
            VM_CPUID_IDENTITY_CONSISTENT,
            VM_PCI_VIRTUAL_DEVICE,
            VM_WINDOWS_SCSI_VBOX_DEVICE,
            VM_WINDOWS_VBOX_USB_DEVICE,
            VM_WINDOWS_STORAGE_VBOX_IDENT,
            VM_ARM64_DT_HYPERVISOR,
            VM_DMI_FINGERPRINT,
            VM_SYSFS_HYPERVISOR_TYPE,
            VM_WINDOWS_ACPI_HYPERVISOR_VENDOR,
            VM_WINDOWS_ACPI_OEM_FINGERPRINT,
            VM_INSN_AARCH64_LSE_SIGNED_MINMAX,
            VM_INSN_BT_FLAGS,
            VM_INSN_SIMD_VEX_THREE_OPERAND,
            VM_INSN_SIMD_VMINSS_DAZ,
            VM_INSN_X87_FSIN_INF,
            VM_INSN_X87_FPREM_PC,
            VM_INSN_X87_STACK_OVERFLOW,
            VM_INSN_X87_CONTROL_WORD_ANOMALY,
            VM_MACOS_HYPERVISOR_PRESENT,
            VM_GUEST_ADDITIONS_REGISTRY,
            VM_GUEST_ADDITIONS_FILES,
            VM_WINDOWS_MAC_OUI_VIRTUALBOX,
            VM_WINDOWS_VBOX_SHARED_FOLDER,
            VM_WINDOWS_VBOX_GA_ISO_LABEL,
            VM_WINE_SIGNATURE,
            HOOK_ANDROID_NAMED_PAGES,
            HOOK_ANDROID_PLT_GOT,
            HOOK_LINUX_GOT,
            HOOK_LINUX_PROLOGUE_SELF,
            HOOK_LINUX_PROLOGUE_LIBS,
            HOOK_LINUX_TEXT_INTEGRITY,
            HOOK_MACOS_TEXT_PERMISSIONS,
            HOOK_MACOS_DYLD_IMAGES,
            HOOK_MACOS_CSOPS_STATUS,
            HOOK_UNIX_FD,
            HOOK_WINDOWS_NTDLL_STUBS,
            HOOK_WINDOWS_EXPORT_PROLOGUE,
            HOOK_WINDOWS_DBG_API_INTEGRITY,
            HOOK_WINDOWS_EAT,
            HOOK_WINDOWS_IAT,
            HOOK_WINDOWS_TEXT_INTEGRITY,
        ];
        for score in strong {
            assert!(
                u16::from(score) >= threshold,
                "strong probe score {score} must reach threshold {threshold}"
            );
        }
        for score in [FAIL_CLOSED_SCORE, TRUNCATED_SCORE] {
            assert!(u16::from(score) < threshold);
        }
        let _ = TAMPER_SCORE;
        let _ = TABLE_OVERFLOW_SCORE;
    }
}
