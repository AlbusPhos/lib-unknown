// SPDX-License-Identifier: MPL-2.0

//! 运行时 hook 与完整性探针。
//!
//! 所有探针均独立返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明
//! 谓词令牌，经校验后布尔值为 `true` 表示检查通过、未发现风险，`false` 表示
//! 命中风险或核心输入被截断/缺失；`None` 表示平台不支持、权限不足、辅助数据
//! 缺失或环境无法安全判定，调用方不得将 `None` 当作检查通过。
//!
//! 本模块提供 [`detect()`] 分层聚合入口（层内随机、累计 230 分早退）。
//!
//! 本模块为高危对抗特性，由 `protect-detect-hook` 启用（`protect` 聚合默认包含）。
//!
//! # 探针分组
//!
//! - `pattern` 模块：平台无关的 patch 形态分类、跳转链解析、框架签名与 trampoline
//!   验证纯逻辑原语；
//! - `unix` 模块（Linux / Android 受支持架构）：`/proc/self/maps` 与 fd 探针；
//! - `linux` 模块（Linux / Android 受支持架构）：函数序言与全可执行段磁盘↔内存比对、
//!   smaps 私有页与 GOT/PLT 校验；
//! - `android` 模块（Linux / Android 受支持架构）：命名页、maps 特征与 PLT/GOT
//!   三重校验；
//! - `windows` 模块（Windows x86_64/x86/aarch64）：ntdll/导出序言 diff、固定调试
//!   API 清单完整性、EAT/IAT 校验、私有可执行页与全 `.text` 完整性；
//! - `macos` 模块（macOS x86_64/aarch64）：`__TEXT` 权限、dyld 镜像与 csops。
//!
//! 平台专属模块仅在对应 OS/架构上编译与导出，不支持的平台不会编译桩探针。
//! 每个探针的详细语义与误报边界见 crate 级 README 的探针概览及各探针函数文档。
//! 各探针在 `false` 令牌摘要低字节编码 `1..=255` 的命中确定性评分（仅在 `false`
//! 时有意义）；[`detect()`] 按分层顺序随机执行并累计评分，达到 230 分立即返回风险。

use lib_unknown_sys as _;
mod contracts;

pub mod pattern;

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
pub mod android;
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
pub mod linux;
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod macos;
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
pub mod unix;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
pub mod windows;

pub use pattern::classify_patch;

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
const UNIX_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.unix.maps",
        unix::maps::maps,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.unix.fd",
        unix::fd::fd,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.unix.anonymous_rwx",
        unix::maps::anonymous_rwx,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.android.named_pages",
        android::named_pages,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.android.maps_features",
        android::maps_features,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.linux.prologue_self",
        linux::integrity::prologue_self,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.linux.prologue_libs",
        linux::integrity::prologue_libs,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.linux.page_private",
        linux::smaps::page_private,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.unix.unexpected_libs",
        unix::maps::unexpected_libs,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.linux.text_integrity",
        linux::integrity::text_integrity,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.linux.got",
        linux::got::got,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.android.plt_got",
        android::plt_got,
    ),
];

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MACOS_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.macos.csops_status",
        macos::csops_status,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "hook.macos.text_permissions",
        macos::text_permissions,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.macos.dyld_images",
        macos::dyld_images,
    ),
];

#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
const WINDOWS_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "hook.windows.private_exec_pages",
        windows::memory::private_exec_pages,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.windows.ntdll_stubs",
        windows::exports::ntdll_stubs,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.windows.dbg_api_integrity",
        windows::exports::dbg_api_integrity,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.windows.eat",
        windows::tables::eat,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L3,
        "hook.windows.iat",
        windows::tables::iat,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L4,
        "hook.windows.export_prologue",
        windows::exports::export_prologue,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L4,
        "hook.windows.text_integrity",
        windows::memory::text_integrity,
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
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[UNIX_PROBES];

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[MACOS_PROBES];

#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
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
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    )
)))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[];

/// 按分层顺序运行当前平台的 hook / 完整性探针。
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
    fn hook_probe_tables_are_valid() {
        crate::detect::scheduler::assert_probe_tables_valid(PROBE_TABLES);
        let names: std::vec::Vec<&'static str> = PROBE_TABLES
            .iter()
            .flat_map(|table| table.iter())
            .map(|entry| entry.name)
            .collect();
        assert!(!names.contains(&"hook.unix.maps_suspicious"));
        assert!(!names.contains(&"hook.android.plt_got_with_policy"));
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
        assert!(names.contains(&"hook.unix.anonymous_rwx"));
    }
}
