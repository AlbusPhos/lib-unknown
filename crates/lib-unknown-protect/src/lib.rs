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
    feature = "protect-dbg",
    all(windows, feature = "protect-vm"),
    feature = "protect-hook"
))]
use lib_unknown_opaque::token_and;
#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
use lib_unknown_opaque::{opaque_false, opaque_true};
#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
use lib_unknown_polymorphism::poly;

/// 把「通过 / 风险」布尔结果编码为不透明谓词令牌。
///
/// `pass == true` 表示检查通过、未发现风险，对应令牌经
/// [`verify`](lib_unknown_opaque::verify) 校验后布尔值为 `true`；
/// `pass == false` 表示命中风险。
#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
#[allow(dead_code)]
#[poly]
fn step_token(pass: bool) -> u64 {
    lib_unknown_opaque::cfg_if!(pass, { opaque_true!() }, { opaque_false!() })
}

/// 合并单个复合探针内部多个步骤的令牌。
///
/// 本函数仅供单个探针内部组合多个子步骤结果使用（不跨探针聚合）：
/// 任意一步为 `false`（发现风险）时合并结果保持 `false`；令牌校验失败
/// （例如被篡改）时强制回退为 `false` 语义令牌（fail-closed）。
#[cfg(any(
    feature = "protect-dbg",
    all(windows, feature = "protect-vm"),
    feature = "protect-hook"
))]
#[allow(dead_code)]
#[poly]
fn merge_token(ret: &mut u64, token: u64) {
    *ret = match token_and(&[*ret, token]) {
        Ok(merged) => merged,
        Err(_) => opaque_false!(),
    };
}

/// 运行时检测探针分组（反调试 / 沙箱 / 虚拟化与模拟执行）。
#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
pub mod detect;

#[cfg(all(
    test,
    any(
        feature = "protect-dbg",
        feature = "protect-sandbox",
        feature = "protect-vm",
        feature = "protect-hook"
    )
))]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn step_token_encodes_pass_and_risk() {
        assert!(verify(step_token(true)).unwrap().0);
        assert!(!verify(step_token(false)).unwrap().0);
    }

    #[cfg(any(
        feature = "protect-dbg",
        all(windows, feature = "protect-vm"),
        feature = "protect-hook"
    ))]
    #[test]
    fn merge_token_accumulates_risk() {
        let mut ret = opaque_true!();
        merge_token(&mut ret, step_token(true));
        assert!(verify(ret).unwrap().0);

        merge_token(&mut ret, step_token(false));
        assert!(!verify(ret).unwrap().0);
    }

    #[cfg(any(
        feature = "protect-dbg",
        all(windows, feature = "protect-vm"),
        feature = "protect-hook"
    ))]
    #[test]
    fn merge_token_fails_closed_on_tamper() {
        let tampered = opaque_true!() ^ 1;
        let mut ret = opaque_true!();
        merge_token(&mut ret, tampered);
        assert!(!verify(ret).unwrap().0);
    }
}
