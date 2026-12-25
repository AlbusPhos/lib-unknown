//! Android 运行时 hook 探针（`named_pages`、`maps_features`、`plt_got`）。

mod maps;
mod plt;
mod sys;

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

/// 检测 ByteHook / ShadowHook 命名匿名页。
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

/// 检测 `/proc/self/maps` 中的框架关键词、匿名 rwx、`memfd:`、`(deleted)` 与命名页。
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
/// 始终运行 [`named_pages`]；`n` 控制从 [`maps_features`]、[`plt_got`] 中
/// 随机抽取的补充探针数量（上限 2 个）。所有可判定探针令牌按逻辑与合并，
/// 任一命中风险则整体为 `false`；不可判定的探针（`None`）不参与聚合。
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
    let mut supplemental: [fn() -> Option<u64>; 2] = [maps_features, plt_got];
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
        for token in [named_pages(), maps_features(), plt_got(), check(3)]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
