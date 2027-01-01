// SPDX-License-Identifier: MPL-2.0

//! 运行时检测探针分组。
//!
//! 各子模块按 Cargo 特性独立编译：
//! `dbg`（`protect-detect-dbg`）：反调试探针；
//! `sandbox`（`protect-detect-sandbox`）：沙箱探针（时钟漂移、用户名/主机名不一致）；
//! `vm`（`protect-detect-vm`）：虚拟化 / 模拟执行与 Windows 硬件编码器探针；
//! `hook`（`protect-detect-hook`）：运行时 hook 与完整性探针。
//!
//! [`run()`] 提供跨模块分层聚合调度：固定 L0→L4 层序、层内运行期随机、风险分
//! 累计达到 230 立即返回；各模块亦提供对应的 `detect()` 入口。

/// 分层探针调度器与探针表类型。
pub(crate) mod scheduler;

/// 探针公共的无分配字节 / 宽字符串匹配与裁剪工具。
pub(crate) mod util;

/// Windows 系统 DLL 显式加载与导出解析辅助（`protect-detect-sandbox` / `protect-detect-vm` 共用）。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    any(feature = "protect-detect-sandbox", feature = "protect-detect-vm")
))]
mod winapi;

/// 测试用临时文件/目录夹具与路径辅助。
#[cfg(test)]
pub(crate) mod test_support;

/// 反调试探针：Linux / Android / macOS / Windows 按目标平台自动选择实现。
#[cfg(feature = "protect-detect-dbg")]
pub mod dbg;

/// Unix `/proc` 有界读取与 errno 解析公共原语（`protect-detect-dbg` / `protect-detect-hook` 共用）。
#[cfg(all(
    any(feature = "protect-detect-dbg", feature = "protect-detect-hook"),
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
pub(crate) mod unix_procfs;

/// 沙箱探针：时钟漂移检测。
#[cfg(feature = "protect-detect-sandbox")]
pub mod sandbox;

/// 虚拟化与模拟执行纯探针及 Windows Media Foundation 硬件编码器检测。
#[cfg(feature = "protect-detect-vm")]
pub mod vm;

/// 运行时 hook / 完整性探针（由 `protect-detect-hook` 启用，`protect` 聚合默认包含）。
#[cfg(feature = "protect-detect-hook")]
pub mod hook;

/// 按分层顺序运行当前启用的全部探针。
///
/// 从低开销、低可观测性的 `L0` 开始逐层执行，层内顺序在运行期随机化；风险语义
/// 令牌的评分会累加，累计达到 230（高确定性探针单项即可达到）时立即返回风险
/// 令牌（`false`，分数 255），不再执行后续探针。内部令牌校验失败或探针表溢出
/// 同样 fail-closed 返回 255 分风险令牌。
///
/// 全部层执行完且未达到阈值时返回通过语义令牌（`true`，低字节携带剩余累计分，
/// 仅诊断用途）；若所有探针均返回 `None`，返回 `None`。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
#[lib_unknown_polymorphism::poly]
pub fn run() -> Option<u64> {
    #[cfg(feature = "protect-detect-dbg")]
    let dbg_source = Some(dbg::PROBE_TABLES);
    #[cfg(not(feature = "protect-detect-dbg"))]
    let dbg_source: Option<scheduler::ProbeSource> = None;

    #[cfg(feature = "protect-detect-sandbox")]
    let sandbox_source = Some(sandbox::PROBE_TABLES);
    #[cfg(not(feature = "protect-detect-sandbox"))]
    let sandbox_source: Option<scheduler::ProbeSource> = None;

    #[cfg(feature = "protect-detect-vm")]
    let vm_source = Some(vm::PROBE_TABLES);
    #[cfg(not(feature = "protect-detect-vm"))]
    let vm_source: Option<scheduler::ProbeSource> = None;

    #[cfg(feature = "protect-detect-hook")]
    let hook_source = Some(hook::PROBE_TABLES);
    #[cfg(not(feature = "protect-detect-hook"))]
    let hook_source: Option<scheduler::ProbeSource> = None;

    scheduler::run_sources(&[dbg_source, sandbox_source, vm_source, hook_source])
}
