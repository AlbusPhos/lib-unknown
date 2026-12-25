//! 运行时 hook 与完整性探针。
//!
//! 所有探针返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明
//! 谓词令牌，经校验后布尔值为 `true` 表示检查通过、未发现风险，`false` 表示
//! 命中风险；`None` 表示平台不支持、权限不足或环境无法安全判定，调用方不得将
//! `None` 当作检查通过。
//!
//! 本模块为默认关闭的高危对抗特性，需启用 `protect-hook`；高级/实验性探针需
//! 额外启用 `protect-hook-advanced`。
//!
//! # 探针分组
//!
//! - [`pattern`](crate::detect::hook::pattern)：平台无关的 patch 形态分类、跳转链解析、框架签名与 trampoline
//!   验证纯逻辑原语；
//! - [`unix`](crate::detect::hook::unix)：`/proc/self/maps`、fd、意外库与 DBI 痕迹（`protect-hook-advanced`
//!   下额外提供端口、线程数与时延基线）；
//! - [`linux`](crate::detect::hook::linux)：函数序言磁盘↔内存比对、内存快照基线、smaps 私有页与 GOT/PLT
//!   校验；
//! - [`windows`](crate::detect::hook::windows)：ntdll/导出序言 diff、EAT/IAT 校验、私有可执行页与全 `.text`
//!   完整性；
//! - [`macos`](crate::detect::hook::macos)：Mach-O/`__TEXT`、断点字、trampoline、dyld 镜像、csops 与匿名
//!   RWX；
//! - [`android`](crate::detect::hook::android)：命名页、maps 特征、trampoline 与 PLT/GOT 三重校验。
//!
//! 每个探针的详细语义、误报边界与验证状态见 `HOOK_PROBES.md`。

mod contracts;

pub mod pattern;

pub mod android;
pub mod linux;
pub mod macos;
pub mod unix;
pub mod windows;

pub use pattern::classify_patch;

use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_rand as _;
use lib_unknown_sys as _;

/// 执行一轮 hook 检测并返回聚合令牌。
///
/// 按当前目标平台聚合核心探针，并从可判定的补充探针中随机抽取至多 `n` 个：
///
/// - Linux：核心为 DBI 组合探针（maps/fd/意外库）与函数序言完整性；补充为
///   smaps 私有页、内存快照基线与 GOT/PLT 校验；
/// - Android：核心为 DBI 组合探针、函数序言完整性与命名页；补充为 Android
///   maps 特征、trampoline、PLT/GOT、smaps 私有页、内存快照基线与 GOT/PLT
///   校验；
/// - Windows：核心为 ntdll stub 与导出序言完整性；补充为 EAT、IAT、私有可执行
///   页与全 `.text` 完整性；
/// - macOS：委托 [`macos::check`]；
/// - 其它目标：没有可判定探针，返回 `None`。
///
/// 所有可判定探针令牌按逻辑与合并，任一探针命中风险则整体为 `false`；
/// 不可判定的探针（`None`）不参与聚合；没有任何可判定探针时返回 `None`。
/// `protect-hook-advanced` 下的实验性探针不进入本聚合，需要时单独调用。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn check(n: u8) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        use lib_unknown_rand::core::shuffle;

        let mut ret = opaque_true!();
        let mut decided = false;
        for token in [unix::dbi::check(), linux::integrity::prologue()]
            .into_iter()
            .flatten()
        {
            crate::merge_token(&mut ret, token);
            decided = true;
        }
        let mut supplemental: [fn() -> Option<u64>; 3] = [
            linux::smaps::page_private,
            linux::snapshot::text_snapshot,
            linux::got::got,
        ];
        shuffle(&mut supplemental);
        let count = (n as usize).min(supplemental.len());
        for probe in &supplemental[..count] {
            if let Some(token) = probe() {
                crate::merge_token(&mut ret, token);
                decided = true;
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(target_os = "android")]
    {
        use lib_unknown_rand::core::shuffle;

        let mut ret = opaque_true!();
        let mut decided = false;
        for token in [
            unix::dbi::check(),
            linux::integrity::prologue(),
            android::named_pages(),
        ]
        .into_iter()
        .flatten()
        {
            crate::merge_token(&mut ret, token);
            decided = true;
        }
        let mut supplemental: [fn() -> Option<u64>; 6] = [
            android::maps_features,
            android::trampolines,
            android::plt_got,
            linux::smaps::page_private,
            linux::snapshot::text_snapshot,
            linux::got::got,
        ];
        shuffle(&mut supplemental);
        let count = (n as usize).min(supplemental.len());
        for probe in &supplemental[..count] {
            if let Some(token) = probe() {
                crate::merge_token(&mut ret, token);
                decided = true;
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(windows)]
    {
        use lib_unknown_rand::core::shuffle;

        let mut ret = opaque_true!();
        let mut decided = false;
        for token in [
            windows::exports::ntdll_stubs(),
            windows::exports::export_prologue(),
        ]
        .into_iter()
        .flatten()
        {
            crate::merge_token(&mut ret, token);
            decided = true;
        }
        let mut supplemental: [fn() -> Option<u64>; 4] = [
            windows::tables::eat,
            windows::tables::iat,
            windows::memory::private_exec_pages,
            windows::memory::text_integrity,
        ];
        shuffle(&mut supplemental);
        let count = (n as usize).min(supplemental.len());
        for probe in &supplemental[..count] {
            if let Some(token) = probe() {
                crate::merge_token(&mut ret, token);
                decided = true;
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(target_os = "macos")]
    {
        macos::check(n)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        windows,
        target_os = "macos"
    )))]
    {
        let _ = n;
        None
    }
}
