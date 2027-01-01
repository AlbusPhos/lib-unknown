// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(clippy::needless_doctest_main)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

lib_unknown_polymorphism::poly_track_env!();

#[cfg(any(
    feature = "protect-detect-dbg",
    all(windows, feature = "protect-detect-vm"),
    feature = "protect-detect-hook"
))]
use lib_unknown_opaque::token_and;
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
use lib_unknown_opaque::{opaque_false, opaque_true};
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
use lib_unknown_polymorphism::poly;

#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
mod scores;

#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
const SCORE_MASK: u64 = 0xFF;

/// 将布尔结果与低 8 位评分编码为不透明谓词令牌。
///
/// 评分为 `score`，写入 `mask` 输入 `o` 的原始低 8 位；经
/// [`verify`](lib_unknown_opaque::verify) 校验后可通过返回摘要的第二个字节
/// 读取。高 56 位由编译期随机数填充，使摘要的折叠高字节保持随机，
/// 不影响低字节评分。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
#[poly]
fn encode_token(pass: bool, score: u8) -> u64 {
    let o = (lib_unknown_polymorphism::const_random!(u64) & !SCORE_MASK) | u64::from(score);
    lib_unknown_opaque::cfg_if!(pass, { opaque_true!(o) }, { opaque_false!(o) })
}

/// 把「通过 / 风险」布尔结果编码为带风险评分的不透明谓词令牌。
///
/// `pass == true` 表示检查通过、未发现风险，对应令牌经
/// [`verify`](lib_unknown_opaque::verify) 校验后布尔值为 `true`；
/// `pass == false` 表示命中风险，且保证分数至少为 1。只有 `false` 语义的
/// 令牌才使用该评分；`pass` 令牌的分数不承诺语义。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
#[poly]
fn step_token(pass: bool, score: u8) -> u64 {
    let score = if pass { score } else { score.max(1) };
    encode_token(pass, score)
}

/// 生成 0 分的内部步骤令牌，供复合探针的 `token_and` 合并使用。
///
/// `token_and` 的摘要按逐字节异或累积；步骤令牌固定为 0 分可确保合并链中
/// 只有 base 令牌的评分进入最终结果，不会发生分数异或抵消或污染。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
#[poly]
fn step_token_unscored(pass: bool) -> u64 {
    encode_token(pass, 0)
}

/// 生成复合探针的带分 base 令牌（布尔值为通过，低 8 位携带探针级评分）。
#[cfg(any(
    feature = "protect-detect-dbg",
    all(windows, feature = "protect-detect-vm"),
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
#[poly]
fn scored_base(score: u8) -> u64 {
    encode_token(true, score.max(1))
}

/// 合并单个复合探针内部的一个无分步骤。
///
/// 本函数仅供单个探针内部组合多个子步骤结果使用（不跨探针聚合），且步骤
/// 令牌固定为 0 分，因此 [`token_and`] 的异或摘要不会改变 base 的评分：
/// 任意一步为 `false`（发现风险）时合并结果保持 `false`；令牌校验失败
/// （例如被篡改）时强制回退为 `false` 语义令牌（fail-closed，255 分）。
#[cfg(any(
    feature = "protect-detect-dbg",
    all(windows, feature = "protect-detect-vm"),
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
#[poly]
fn merge_step(ret: &mut u64, pass: bool) {
    let step = step_token_unscored(pass);
    *ret = token_and(&[*ret, step]).unwrap_or_else(|_| step_token(false, scores::TAMPER_SCORE));
}

#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
#[allow(dead_code)]
mod crash;
/// 运行时检测探针分组（反调试 / 沙箱 / 虚拟化与模拟执行）。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
pub mod detect;
#[cfg(all(feature = "protect-runtime-lock", target_has_atomic = "64"))]
pub mod runtime_lock;
#[cfg(all(feature = "protect-runtime-lock", not(target_has_atomic = "64")))]
compile_error!(
    "lib-unknown-protect feature `protect-runtime-lock` requires 64-bit atomics (target_has_atomic = \"64\")"
);

/// 按分层顺序运行当前启用的全部检测探针。
///
/// 这是 [`detect::run`] 的 crate 根便捷重导出。
#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
pub use detect::run as detect;

/// 与 [`mod@detect`] 组合的全局运行时锁。
///
/// 这是 [`runtime_lock::RUNTIME_LOCK`] 的 crate 根便捷重导出，
/// 仅在启用 `protect-runtime-lock`、目标支持 64 位原子操作且启用任一
/// `protect-detect-*` 探针特性时可用。
#[cfg(all(
    feature = "protect-runtime-lock",
    target_has_atomic = "64",
    any(
        feature = "protect-detect-dbg",
        feature = "protect-detect-sandbox",
        feature = "protect-detect-vm",
        feature = "protect-detect-hook"
    )
))]
pub use runtime_lock::RUNTIME_LOCK;

#[cfg(all(
    test,
    any(
        feature = "protect-detect-dbg",
        feature = "protect-detect-sandbox",
        feature = "protect-detect-vm",
        feature = "protect-detect-hook"
    )
))]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn detect_entry_points_have_expected_signature() {
        let root_detect: fn() -> Option<u64> = detect;
        let module_detect: fn() -> Option<u64> = detect::run;
        let _ = (root_detect, module_detect);
    }

    #[cfg(all(feature = "protect-runtime-lock", target_has_atomic = "64"))]
    #[test]
    fn runtime_lock_is_reexported_at_root() {
        let root_lock: &'static lib_unknown_lock::LazyLock<runtime_lock::RuntimeLock> =
            &crate::RUNTIME_LOCK;
        let module_lock: &'static lib_unknown_lock::LazyLock<runtime_lock::RuntimeLock> =
            &runtime_lock::RUNTIME_LOCK;
        assert!(core::ptr::eq(root_lock, module_lock));
    }

    #[test]
    fn step_token_encodes_pass_risk_and_score() {
        assert!(verify(step_token(true, 200)).unwrap().0);
        for score in [1u8, 2, 127, 200, 254, 255] {
            let (pass, (_, low8)) = verify(step_token(false, score)).unwrap();
            assert!(!pass);
            assert_eq!(low8, score);
            let (pass, (_, low8)) = verify(step_token(true, score)).unwrap();
            assert!(pass);
            assert_eq!(low8, score);
        }
        let (pass, (_, low8)) = verify(step_token(false, 0)).unwrap();
        assert!(!pass);
        assert_eq!(low8, 1);
        assert_eq!(verify(step_token_unscored(false)).unwrap().1.1, 0);
    }

    #[cfg(any(
        feature = "protect-detect-dbg",
        all(windows, feature = "protect-detect-vm"),
        feature = "protect-detect-hook"
    ))]
    #[test]
    fn merge_step_accumulates_risk_and_preserves_base_score() {
        let mut ret = scored_base(200);
        merge_step(&mut ret, true);
        let (pass, (_, score)) = verify(ret).unwrap();
        assert!(pass);
        assert_eq!(score, 200);

        merge_step(&mut ret, false);
        let (pass, (_, score)) = verify(ret).unwrap();
        assert!(!pass);
        assert_eq!(score, 200);

        merge_step(&mut ret, true);
        let (pass, (_, score)) = verify(ret).unwrap();
        assert!(!pass);
        assert_eq!(score, 200);
    }

    #[cfg(any(
        feature = "protect-detect-dbg",
        all(windows, feature = "protect-detect-vm"),
        feature = "protect-detect-hook"
    ))]
    #[test]
    fn merge_step_fails_closed_on_tamper() {
        let mut ret = scored_base(200) ^ 1;
        merge_step(&mut ret, true);
        let (pass, (_, score)) = verify(ret).unwrap();
        assert!(!pass);
        assert_eq!(score, scores::TAMPER_SCORE);
    }

    #[cfg(any(
        feature = "protect-detect-dbg",
        all(windows, feature = "protect-detect-vm"),
        feature = "protect-detect-hook"
    ))]
    #[test]
    fn opaque_token_not_preserves_score() {
        let scored = step_token(false, 200);
        let flipped = lib_unknown_opaque::token_not(scored).unwrap();
        let (pass, (_, score)) = verify(flipped).unwrap();
        assert!(pass);
        assert_eq!(score, 200);

        let back = lib_unknown_opaque::token_not(flipped).unwrap();
        let (pass, (_, score)) = verify(back).unwrap();
        assert!(!pass);
        assert_eq!(score, 200);
    }
}
