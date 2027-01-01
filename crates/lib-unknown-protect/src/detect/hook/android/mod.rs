// SPDX-License-Identifier: MPL-2.0

//! Android 运行时 hook 探针（`named_pages`、`maps_features`、`plt_got`）。

mod maps;
mod plt;
mod sys;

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
    let Some(scanned) = maps::read_self_maps() else {
        return maps::core_failure();
    };
    if maps::has_named_pages(&scanned.regions) {
        return Some(crate::step_token(
            false,
            crate::scores::HOOK_ANDROID_NAMED_PAGES,
        ));
    }
    Some(crate::step_token(
        true,
        crate::scores::HOOK_ANDROID_NAMED_PAGES,
    ))
}

/// 检测 `/proc/self/maps` 中的框架关键词、匿名 rwx、`memfd:`、`(deleted)` 与命名页。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn maps_features() -> Option<u64> {
    let Some(scanned) = maps::read_self_maps() else {
        return maps::core_failure();
    };
    if maps::has_maps_features(&scanned.regions, scanned.own_exe.as_deref()) {
        return Some(crate::step_token(
            false,
            crate::scores::HOOK_ANDROID_MAPS_FEATURES,
        ));
    }
    Some(crate::step_token(
        true,
        crate::scores::HOOK_ANDROID_MAPS_FEATURES,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_probes_return_verifiable_tokens() {
        for token in [named_pages(), maps_features(), plt_got()]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
