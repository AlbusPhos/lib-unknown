//! DBI / 注入痕迹组合探针（maps、fd、意外库）。

#![allow(dead_code)]

use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

use super::fd;
use super::maps;

/// 单个 DBI 组合探针的各子探针结果集合。
///
/// 每个字段保存对应子探针返回的 `Option<u64>` 令牌；`None` 表示该子探针在当前
/// 环境无法判定，不参与聚合。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DbiProbe {
    /// [`maps::maps()`] 结果。
    pub(crate) maps: Option<u64>,
    /// [`fd::fd()`] 结果。
    pub(crate) fd: Option<u64>,
    /// [`maps::unexpected_libs()`] 结果。
    pub(crate) unexpected_libs: Option<u64>,
}

impl DbiProbe {
    /// 依次运行 maps、fd 与意外库子探针并收集各自治令牌。
    #[poly]
    pub(crate) fn collect() -> Self {
        Self {
            maps: maps::maps(),
            fd: fd::fd(),
            unexpected_libs: maps::unexpected_libs(),
        }
    }

    /// 将可判定子探针令牌按逻辑与合并。
    ///
    /// `None` 子探针不参与；全部为 `None` 时返回 `None`（无法判定）。任意子探针
    /// 令牌校验失败（被篡改）时由 `merge_token` 按 fail-closed 保持风险。
    #[poly]
    pub(crate) fn aggregate(&self) -> Option<u64> {
        let mut ret = opaque_true!();
        let mut decided = false;
        for token in [self.maps, self.fd, self.unexpected_libs]
            .into_iter()
            .flatten()
        {
            crate::merge_token(&mut ret, token);
            decided = true;
        }
        if decided { Some(ret) } else { None }
    }
}

/// DBI / 注入痕迹聚合探针。
///
/// 组合 [`maps::maps()`]（`/proc/self/maps` 高置信度异常扫描）、[`fd::fd()`]
/// （`/proc/self/fd` 注入目标扫描）与 [`maps::unexpected_libs()`]（启动模块基线
/// 之外的意外库差集）：
///
/// - 任一子探针返回 `Some(token)` 时按逻辑与合并进聚合令牌，任一命中风险则整体
///   校验为 `false`；
/// - 返回 `None` 的子探针（平台不支持、权限不足、读取不完整等无法判定）不参与
///   聚合；
/// - 所有子探针均为 `None` 时返回 `None`，调用方不得把 `None` 当作通过。
///
/// 首次调用时 [`maps::unexpected_libs()`] 只建立启动模块基线并返回 `None`，因此
/// 首次调用仅聚合 maps 与 fd 的判定结果。普通匿名 `rwxp` 映射不在 `maps()` 中
/// 单独定罪，其独立信号由 [`maps::anonymous_rwx()`] 提供。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn dbi() -> Option<u64> {
    DbiProbe::collect().aggregate()
}

/// [`dbi()`] 的别名，便于探针表以 `check` 统一命名调用。
///
/// 语义、误报边界与 [`dbi()`] 完全一致。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn check() -> Option<u64> {
    dbi()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn aggregate_ignores_none_and_preserves_risk() {
        let empty = DbiProbe {
            maps: None,
            fd: None,
            unexpected_libs: None,
        };
        assert!(empty.aggregate().is_none());

        let pass = crate::step_token(true);
        let risk = crate::step_token(false);
        let mut probe = DbiProbe {
            maps: Some(pass),
            fd: None,
            unexpected_libs: Some(pass),
        };
        assert!(verify(probe.aggregate().expect("decidable")).unwrap().0);

        probe.fd = Some(risk);
        assert!(!verify(probe.aggregate().expect("decidable")).unwrap().0);

        probe.maps = None;
        probe.unexpected_libs = None;
        probe.fd = Some(pass);
        assert!(verify(probe.aggregate().expect("decidable")).unwrap().0);
    }

    #[test]
    fn dbi_and_check_verify_when_decidable() {
        for token in [dbi(), check()].into_iter().flatten() {
            assert!(verify(token).is_ok());
        }
    }
}
