// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

lib_unknown_polymorphism::poly_track_env!();

#[cfg(any(feature = "anti-dbg", feature = "anti-sandbox"))]
use lib_unknown_opaque::token_and;
#[cfg(any(feature = "anti-dbg", feature = "anti-sandbox", feature = "anti-vm"))]
use lib_unknown_opaque::{opaque_false, opaque_true};
#[cfg(any(feature = "anti-dbg", feature = "anti-sandbox", feature = "anti-vm"))]
use lib_unknown_polymorphism::poly;

/// 把「通过 / 风险」布尔结果编码为不透明谓词令牌。
///
/// `pass == true` 表示检查通过、未发现风险，对应令牌经
/// [`verify`](lib_unknown_opaque::verify) 校验后布尔值为 `true`；
/// `pass == false` 表示命中风险。
#[cfg(any(feature = "anti-dbg", feature = "anti-sandbox", feature = "anti-vm"))]
#[poly]
fn step_token(pass: bool) -> u64 {
    lib_unknown_opaque::cfg_if!(pass, { opaque_true!() }, { opaque_false!() })
}

/// 将一步探针令牌按逻辑与合并进聚合令牌。
///
/// 任意一步为 `false`（发现风险）时合并结果保持 `false`；令牌校验失败
/// （例如被篡改）时强制回退为 `false` 语义令牌（fail-closed）。
#[cfg(any(feature = "anti-dbg", feature = "anti-sandbox"))]
#[poly]
fn merge_token(ret: &mut u64, token: u64) {
    *ret = match token_and(&[*ret, token]) {
        Ok(merged) => merged,
        Err(_) => opaque_false!(),
    };
}

/// 反调试探针：Linux / macOS / Windows 实现按目标平台自动选择。
#[cfg(feature = "anti-dbg")]
pub mod anti_dbg;

/// 沙箱探针：时钟漂移与 Windows Media Foundation 硬件编码器检测。
#[cfg(feature = "anti-sandbox")]
pub mod anti_sandbox;

/// 虚拟化与模拟执行探针。
#[cfg(feature = "anti-vm")]
pub mod anti_vm;

#[cfg(all(test, any(feature = "anti-dbg", feature = "anti-sandbox")))]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn step_token_encodes_pass_and_risk() {
        assert!(verify(step_token(true)).unwrap().0);
        assert!(!verify(step_token(false)).unwrap().0);
    }

    #[test]
    fn merge_token_accumulates_risk() {
        let mut ret = opaque_true!();
        merge_token(&mut ret, step_token(true));
        assert!(verify(ret).unwrap().0);

        merge_token(&mut ret, step_token(false));
        assert!(!verify(ret).unwrap().0);
    }

    #[test]
    fn merge_token_fails_closed_on_tamper() {
        let tampered = opaque_true!() ^ 1;
        let mut ret = opaque_true!();
        merge_token(&mut ret, tampered);
        assert!(!verify(ret).unwrap().0);
    }
}
