//! Android 运行时 hook 探针。
//!
//! 本模块面向 Android 原生层（无 ART / Java 层检测），提供以下独立探针，统一
//! 返回 `Option<u64>`：
//!
//! - [`named_pages`]：检测 ByteHook / ShadowHook 命名匿名页
//!   （`[anon:bytehook-*]`、`[anon:shadowhook-*]`）；
//! - [`maps_features`]：`/proc/self/maps` 特征并集，包含框架关键词 basename
//!   匹配、匿名 rwx、`memfd:`、`(deleted)` 文件映射，并对
//!   `[anon:dalvik-*]` 与符合条件（非 rwxp 或 ≤ 8 MiB）的 `memfd:jit-cache`
//!   做 JIT 豁免；
//! - [`trampolines`]：扫描自身可执行映射中的 ARM / Thumb / ARM64 inline hook
//!   trampoline 字节序列；读取 text 前校验 maps 读权限，execute-only（XOM）
//!   映射不会被解引用；
//! - [`plt_got`]：PLT/GOT 三重校验（跨 so 槽一致 + `DT_SYMTAB` 自解对照 +
//!   模块归属），默认仅检查 app / 第三方共享库以避开 Android linker
//!   namespace 对平台 libc / APEX 的合法差异；
//! - [`thread_names`]：`/proc/self/task/*/comm` 线程名弱信号，仅作旧版本 /
//!   低置信辅助（Frida 17.32 起已伪装为宿主线程名），不进入 [`check`] 默认
//!   聚合。
//!
//! # 令牌语义
//!
//! `Some(token)` 经 `lib_unknown_opaque::verify` 校验后，`true` 表示检查通过、
//! 未发现风险，`false` 表示命中风险；`None` 表示平台不支持、`/proc` 不可读、
//! 数据截断/解析失败或无法安全判定，调用方不得将 `None` 当作通过。
//!
//! # 明确不做的范围
//!
//! 本模块不检测 ART / Java 层 hook：不做 Xposed 类反射、`ArtMethod` 入口替换、
//! GC root / 堆栈扫描、APK 签名校验，也不做 `dlsym` Frida 符号、D-Bus 特征或
//! canary 探针。所有纯规则函数接受合成数据（`&[u8]`、`&[MemoryRegion]`）以便
//! 单元测试，不依赖 foundation 契约模块的真实实现；字符串特征经
//! `hide_bytes!` 混淆。
//!
//! # 读取边界
//!
//! 真实读取仅覆盖 Linux / Android 目标的 `/proc` 与自身文件映射；`/proc` 与
//! 内存读取均设长度上限。可执行映射在解引用前通过 maps 确认可读权限，
//! execute-only（XOM）映射不解引用并导致探针返回 `None`。maps 快照与随后
//! 的内存读取之间若被其他线程卸载映射仍存在 TOCTOU 边界；PLT/GOT 解析跳过
//! 已删除、`memfd:`、APK 归档内直接映射等无法按普通 ELF 文件读取的模块，
//! 无法确定时返回 `None`。

mod elf;
mod maps;
mod plt;
mod sys;
mod threads;
mod trampoline;

use lib_unknown_opaque::opaque_true;

pub use maps::{
    MapsRisk, NamedPage, classify_maps_region, has_maps_features, has_named_pages, named_page_of,
    parse_maps,
};
pub use plt::{
    DPtrSemantics, ModuleNamespace, NamespacePolicy, SlotObservation, classify_module_namespace,
    namespace_in_scope, normalize_code_pointer, plt_got, plt_got_with_policy, resolve_d_ptr,
    validate_symbol_slots,
};
pub use threads::{has_suspicious_thread_name, suspicious_thread_name, thread_names};
pub use trampoline::{Trampoline, classify_trampoline, scan_trampolines, trampolines};

/// 检测 ByteHook / ShadowHook 命名匿名页。
///
/// 读取并解析 `/proc/self/maps`；命中 `[anon:bytehook-plt-trampolines]`、
/// `[anon:bytehook-stack]`、`[anon:shadowhook-enter]`、
/// `[anon:shadowhook-hub-trampo]`、`[anon:shadowhook-hub-stack]`、
/// `[anon:shadowhook-island]`（以及不带 `anon:` 前缀的等价写法）时返回风险
/// 令牌。读取失败、解析失败，或 maps 截断且未命中时返回 `None`。
/// 非 Linux / Android 目标返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn named_pages() -> Option<u64> {
    let scanned = maps::read_self_maps()?;
    if maps::has_named_pages(&scanned.regions) {
        return Some(crate::step_token(false));
    }
    if !scanned.complete {
        return None;
    }
    Some(crate::step_token(true))
}

/// 检测 `/proc/self/maps` 特征并集。
///
/// 命中任一风险即返回风险令牌：已知 hook / 注入框架关键词（仅在路径
/// basename 中匹配，避免目录与自身包名误报；自身可执行文件路径跳过）、
/// 匿名 rwx 映射、`memfd:` 映射、文件型 `(deleted)` 映射或命名 hook 页。
///
/// JIT 豁免：`[anon:dalvik-*]` 整体排除；`memfd:jit-cache` 仅在同时具备
/// rwx 权限且长度大于 8 MiB 时判风险；`/dev/ashmem` 与 `/dev/zero` 等共享
/// 伪文件仅在 rwx 时判匿名风险。读取失败、解析失败，或 maps 截断且未命中时
/// 返回 `None`；非 Linux / Android 目标返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn maps_features() -> Option<u64> {
    let scanned = maps::read_self_maps()?;
    if maps::has_maps_features(&scanned.regions, scanned.own_exe.as_deref()) {
        return Some(crate::step_token(false));
    }
    if !scanned.complete {
        return None;
    }
    Some(crate::step_token(true))
}

/// 执行一轮 Android hook 探针聚合检测。
///
/// 始终运行 [`named_pages`]；`n` 控制从
/// [`maps_features`]、[`trampolines`]、[`plt_got`] 中随机抽取的补充探针数量
/// （上限 3 个）。所有可判定探针令牌按逻辑与合并，任一命中风险则整体为
/// `false`；不可判定的探针（`None`）不参与聚合。
///
/// [`thread_names`] 为低置信弱信号，**不进入**本聚合；需要时请单独调用。
/// 没有任何可判定探针时返回 `None`，调用方不得将其当作通过。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn check(n: u8) -> Option<u64> {
    use lib_unknown_rand::core::shuffle;

    let mut ret = opaque_true!();
    let mut decided = false;
    if let Some(token) = named_pages() {
        crate::merge_token(&mut ret, token);
        decided = true;
    }
    let mut supplemental: [fn() -> Option<u64>; 3] = [maps_features, trampolines, plt_got];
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

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn probes_return_verifiable_tokens_when_decided() {
        for token in [
            named_pages(),
            maps_features(),
            trampolines(),
            plt_got(),
            thread_names(),
            check(3),
        ]
        .into_iter()
        .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
