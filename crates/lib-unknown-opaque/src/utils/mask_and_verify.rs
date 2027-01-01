// SPDX-License-Identifier: MPL-2.0

//! 不透明谓词令牌掩码生成与验证分发原语。

use crate::cfg_match;
use crate::utils::inv_mul64;
use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering};
use lib_unknown_errors::{ErrType, bail};
use lib_unknown_polymorphism::{const_random, poly};

static SEED: u64 = const_random!();
static NONCE: AtomicU32 = AtomicU32::new(const_random!(u32));

const HEADER_BITS: u32 = 18;
const PAYLOAD_BITS: u32 = 64 - HEADER_BITS; // 46 bits (16b o_digest + 30b nonce)
const HEADER_MASK: u64 = (1u64 << HEADER_BITS) - 1; // 0x3_FFFF
static TRUE_DIFF_MASK: u64 = 0x2_AAAA; // 18-bit 交替位掩码 (汉明距离 = 9)

/// 将 64 位 `o` 全位折叠为 8 位摘要
#[inline(always)]
fn fold_o_u8(o: u64) -> u8 {
    let x = o ^ (o >> 32);
    let x = x ^ (x >> 16);
    let x = x ^ (x >> 8);
    (x & 0xFF) as u8
}

/// 使用显式种子 `s` 将布尔谓词结果 `b`、原始 `o` 的 16 位摘要及 30 位滚动 nonce
/// 混洗为带 18 位校验头的 `u64` 令牌。
#[poly(inline = 0.05)]
pub fn mask_use_seed(o: u64, b: bool, s: u64) -> u64 {
    let cnt = NONCE.fetch_add(1, Ordering::Relaxed);

    // 1. 提取原始 o 的 16 位摘要：高 8 位为全字折叠，低 8 位为原始低字节
    let fold8 = fold_o_u8(o) as u64;
    let low8 = o & 0xFF;
    let o_digest = (fold8 << 8) | low8; // 16 bits

    // 2. 生成 30 位滚动随机 nonce (Bits 29..0)
    let nonce_mix = (cnt as u64).wrapping_mul(s | 1) ^ o.rotate_right(13);
    let nonce30 = black_box((nonce_mix << 34) >> 34);

    // 3. 拼装低 46 位载荷 (Bits 45..30 为 o_digest, Bits 29..0 为 nonce30)
    let payload46 = (o_digest << 30) | nonce30;

    // 4. 生成 18 位无分支布尔状态头 (Bits 63..46)
    let state_f = ((s >> PAYLOAD_BITS) & HEADER_MASK) << PAYLOAD_BITS;
    let state_t = state_f ^ (TRUE_DIFF_MASK << PAYLOAD_BITS);
    let b_mask = 0u64.wrapping_sub(b as u64);
    let state = black_box((state_t & b_mask) | (state_f & !b_mask));

    let mut m = payload46 ^ state;

    // 5. 计算覆盖全部低 46 位载荷的 18 位完整性标签并嵌入高 18 位
    let lo = m << HEADER_BITS;
    let tag = (lo ^ (lo >> (PAYLOAD_BITS / 2))).wrapping_mul(s | 5) & (HEADER_MASK << PAYLOAD_BITS);
    m ^= tag;

    // 6. 外层仿射置换扩散
    let k0 = s | 3;
    let k = inv_mul64(k0);
    m ^= s;
    m = m.rotate_left(17);
    m.wrapping_add(k0).wrapping_mul(k)
}
/// 将布尔谓词结果 `b`、原始 `o` 的 16 位摘要及 30 位滚动 nonce 混洗为带 18 位校验头的 `u64` 令牌。
#[poly(inline = 0.05)]
pub fn mask(o: u64, b: bool) -> u64 {
    let s = black_box(SEED);
    mask_use_seed(o, b, s)
}

/// 使用显式种子 `s` 解码并校验由 [`mask_use_seed`] 生成的不透明谓词令牌，
/// 还原 `(布尔值, (o折叠高8位, o原始低8位))`。
///
/// # Errors
///
/// - 当 18 位令牌校验头与种子 `s` 的期望标签不匹配时，返回 [`ErrType::DataTampered`]。
#[poly(inline = 0.8)]
pub fn verify_use_seed(r: u64, s: u64) -> lib_unknown_errors::Result<(bool, (u8, u8))> {
    let r = black_box(r);
    let k = s | 3;

    // 1. 逆仿射变换还原内部布局 m
    let mut m = r.wrapping_mul(k).wrapping_sub(k);
    m = m.rotate_right(17);
    m ^= s;

    // 2. 重算并剥离高 18 位校验标签
    let lo = m << HEADER_BITS;
    let tag = (lo ^ (lo >> (PAYLOAD_BITS / 2))).wrapping_mul(s | 5) >> PAYLOAD_BITS;
    let header = (m >> PAYLOAD_BITS) ^ tag;

    // 3. 从 Bits 45..30 提取 16 位原始 o 摘要
    let fold8 = ((m >> 38) & 0xFF) as u8;
    let low8 = ((m >> 30) & 0xFF) as u8;
    let digest = (fold8, low8);

    // 4. 比对 18 位状态特征头
    let expect_f = (s >> PAYLOAD_BITS) & HEADER_MASK;
    let expect_t = expect_f ^ TRUE_DIFF_MASK;

    cfg_match!(&header, {
        h if *h == expect_f => Ok((false, digest)),
        h if *h == expect_t => Ok((true, digest)),
        _ => bail!(ErrType::DataTampered),
    })
}
/// 解码并校验由 [`mask`] 生成的不透明谓词令牌，还原 `(布尔值, (o折叠高8位, o原始低8位))`。
///
/// 第二项是 [`mask`] 输入 `o` 的 16 位有损摘要（首字节为全 64 位折叠值、
/// 次字节为原始低字节），仅供 [`token_and`] / [`token_or`] 聚合多个令牌时
/// 组合使用，并非 `o` 的完整还原；不同 `o` 可能共享同一摘要。
/// 只关心布尔结果时可用 `.0` 取首项。
///
/// # Errors
///
/// - 当 18 位令牌校验头与当前进程内 `SEED` 期望标签不匹配时，返回 [`ErrType::DataTampered`]。
#[poly(inline = 0.8)]
pub fn verify(r: u64) -> lib_unknown_errors::Result<(bool, (u8, u8))> {
    let s = black_box(SEED);
    verify_use_seed(r, s)
}

/// 单分支校验分发（true 生效）
#[poly]
pub fn verify_with_true<F, I, R>(r: u64, i: I, f: F) -> Option<R>
where
    F: FnOnce(I) -> R,
{
    cfg_match!(verify(r), {
        Ok((false, _)) => {
            let dummy = black_box(r.rotate_left(const_random!(u32)) ^ SEED);
            black_box(dummy);
            None
        },
        Ok((true, _)) => Some(f(i)),
        Err(_) => loop {
            core::hint::spin_loop();
        },
    })
}

/// 单分支校验分发（false 生效）
#[poly]
pub fn verify_with_false<F, I, R>(r: u64, i: I, f: F) -> Option<R>
where
    F: FnOnce(I) -> R,
{
    cfg_match!(verify(r), {
        Err(_) => loop {
            core::hint::spin_loop();
        },
        Ok((true, _)) => {
            let dummy = black_box(r.rotate_left(const_random!(u32)) ^ SEED);
            black_box(dummy);
            None
        },
        Ok((false, _)) => Some(f(i)),
    })
}

/// 同构双分支分发
#[poly]
pub fn verify_with<TF, FF, I, R>(r: u64, i: I, tf: TF, ff: FF) -> R
where
    TF: FnOnce(I) -> R,
    FF: FnOnce(I) -> R,
{
    let i_cell = core::cell::Cell::new(Some(i));
    let i_ref = &i_cell;

    cfg_match!(verify(r), {
        Err(_) => loop {
            core::hint::spin_loop();
        },
        Ok((true, _)) => match i_ref.take() {
            Some(val) => tf(val),
            None => loop {
                core::hint::spin_loop();
            },
        },
        Ok((false, _)) => match i_ref.take() {
            Some(val) => ff(val),
            None => loop {
                core::hint::spin_loop();
            },
        },
    })
}

/// 将聚合后的 `(acc_f8, acc_l8)` 与混淆熵重构为 64 位 `o`，
/// 确保传入 [`mask`] 后生成的令牌在 [`verify`] 时仍精确还原 `(acc_f8, acc_l8)`。
#[inline(always)]
fn rebuild_o(acc_f8: u8, acc_l8: u8, salt: u64) -> u64 {
    let sym24 = salt & 0x00FF_FFFF;
    let upper_neutral = (sym24 << 40) | (sym24 << 16);
    let digest_embed = (((acc_f8 ^ acc_l8) as u64) << 8) | (acc_l8 as u64);
    upper_neutral | digest_embed
}

/// 对一组不透明谓词令牌执行逻辑与（AND）归约，并重新签发聚合令牌。
///
/// 逐一校验全部令牌后取布尔值之与：即使结果已注定为假，剩余令牌仍会
/// 被校验（布尔维度不短路）；但遇首个校验失败的令牌即返回错误。
/// 聚合令牌经 [`verify`] 还原时，摘要为各输入令牌摘要的逐字节异或。
///
/// # Errors
///
/// - 当输入切片 `x` 为空时，返回 [`ErrType::EmptyInput`]。
/// - 当切片中任意令牌校验失败时，返回 [`ErrType::DataTampered`]（在首个失败令牌处返回）。
#[poly(inline = 0.2)]
pub fn token_and(x: &[u64]) -> lib_unknown_errors::Result<u64> {
    let Some((&first, rest)) = x.split_first() else {
        bail!(ErrType::EmptyInput);
    };

    let (b0, (mut acc_f8, mut acc_l8)) = verify(first)?;
    let mut acc_b = black_box(b0 as u8);
    let mut salt = black_box(SEED) ^ first;

    for &token in rest {
        let (b, (f8, l8)) = verify(token)?;
        acc_b = black_box(acc_b & (b as u8));
        acc_f8 ^= f8;
        acc_l8 ^= l8;
        salt = salt.rotate_left(7) ^ token;
    }

    let merged_o = rebuild_o(acc_f8, acc_l8, salt);
    Ok(mask(merged_o, black_box(acc_b != 0)))
}

/// 对一组不透明谓词令牌执行逻辑或（OR）归约，并重新签发聚合令牌。
///
/// 逐一校验全部令牌后取布尔值之或：即使结果已注定为真，剩余令牌仍会
/// 被校验（布尔维度不短路）；但遇首个校验失败的令牌即返回错误。
/// 聚合令牌经 [`verify`] 还原时，摘要为各输入令牌摘要的逐字节异或。
///
/// # Errors
///
/// - 当输入切片 `x` 为空时，返回 [`ErrType::EmptyInput`]。
/// - 当切片中任意令牌校验失败时，返回 [`ErrType::DataTampered`]（在首个失败令牌处返回）。
#[poly(inline = 0.2)]
pub fn token_or(x: &[u64]) -> lib_unknown_errors::Result<u64> {
    let Some((&first, rest)) = x.split_first() else {
        bail!(ErrType::EmptyInput);
    };

    let (b0, (mut acc_f8, mut acc_l8)) = verify(first)?;
    let mut acc_b = black_box(b0 as u8);
    let mut salt = black_box(SEED) ^ first;

    for &token in rest {
        let (b, (f8, l8)) = verify(token)?;
        acc_b = black_box(acc_b | (b as u8));
        acc_f8 ^= f8;
        acc_l8 ^= l8;
        salt = salt.rotate_left(11) ^ token;
    }

    let merged_o = rebuild_o(acc_f8, acc_l8, salt);
    Ok(mask(merged_o, black_box(acc_b != 0)))
}

/// 对不透明谓词令牌执行逻辑取反（NOT），并重新签发保留摘要的令牌。
///
/// 校验输入令牌后翻转布尔值；输入 `o` 的 16 位摘要
/// `(o 全字折叠高 8 位, o 原始低 8 位)` 保持不变，因此可用于在取反时保留
/// 聚合摘要或低字节负载。由于每次重新签发都会消耗滚动 nonce，结果令牌的
/// 字面值与输入不强求相等；只保证经 [`verify`] 还原的布尔值取反且摘要相同。
///
/// # Errors
///
/// - 当输入令牌校验失败时，返回 [`ErrType::DataTampered`]。
#[poly(inline = 0.4)]
pub fn token_not(r: u64) -> lib_unknown_errors::Result<u64> {
    let (b, (f8, l8)) = verify(r)?;
    let salt = black_box(SEED) ^ r;
    Ok(mask(rebuild_o(f8, l8, salt), black_box(!b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按 `mask` 的定义独立计算期望摘要（全字折叠高 8 位 + 原始低 8 位）。
    fn expected_digest(o: u64) -> (u8, u8) {
        let x = o ^ (o >> 32);
        let x = x ^ (x >> 16);
        let x = x ^ (x >> 8);
        ((x & 0xFF) as u8, (o & 0xFF) as u8)
    }

    #[test]
    fn mask_verify_roundtrips_bool_and_digest() {
        for o in [0u64, 1, 42, 9999, 0xDEAD_BEEF_CAFE_F00D, u64::MAX] {
            assert_eq!(verify(mask(o, true)).unwrap(), (true, expected_digest(o)));
            assert_eq!(verify(mask(o, false)).unwrap(), (false, expected_digest(o)));
        }
    }

    #[test]
    fn rebuild_o_preserves_target_digest() {
        for (acc_f8, acc_l8) in [(0u8, 0u8), (0xFF, 0x12), (0x5A, 0xA5), (42, 7)] {
            for salt in [0u64, 1, SEED, u64::MAX, 0x0123_4567_89AB_CDEF] {
                assert_eq!(
                    expected_digest(rebuild_o(acc_f8, acc_l8, salt)),
                    (acc_f8, acc_l8)
                );
            }
        }
    }

    #[test]
    fn token_and_or_truth_table() {
        let t = mask(0x1111_2222_3333_4444, true);
        let f = mask(0x5555_6666_7777_8888, false);

        assert!(verify(token_and(&[t, t]).unwrap()).unwrap().0);
        assert!(!verify(token_and(&[t, f]).unwrap()).unwrap().0);
        assert!(!verify(token_and(&[f, t]).unwrap()).unwrap().0);
        assert!(!verify(token_and(&[f, f]).unwrap()).unwrap().0);

        assert!(verify(token_or(&[t, t]).unwrap()).unwrap().0);
        assert!(verify(token_or(&[t, f]).unwrap()).unwrap().0);
        assert!(verify(token_or(&[f, t]).unwrap()).unwrap().0);
        assert!(!verify(token_or(&[f, f]).unwrap()).unwrap().0);
    }

    #[test]
    fn token_aggregators_preserve_single_token_and_xor_digest() {
        let a = mask(0x0123_4567_89AB_CDEF, true);
        let b = mask(0xFEDC_BA98_7654_3210, false);
        let c = mask(42, true);

        // 单元素聚合不改变布尔值与摘要。
        assert_eq!(
            verify(token_and(&[a]).unwrap()).unwrap(),
            verify(a).unwrap()
        );
        assert_eq!(verify(token_or(&[b]).unwrap()).unwrap(), verify(b).unwrap());

        // 多元素聚合的摘要为各输入摘要的逐字节异或。
        let (da, db, dc) = (
            verify(a).unwrap().1,
            verify(b).unwrap().1,
            verify(c).unwrap().1,
        );
        let expect = (da.0 ^ db.0 ^ dc.0, da.1 ^ db.1 ^ dc.1);
        assert_eq!(verify(token_and(&[a, b, c]).unwrap()).unwrap().1, expect);
        assert_eq!(verify(token_or(&[a, b, c]).unwrap()).unwrap().1, expect);
    }

    #[test]
    fn token_not_flips_bool_and_preserves_digest() {
        for (o, b) in [
            (0u64, false),
            (1, true),
            (0xFF, false),
            (0x0123_4567_89AB_CDEF, true),
            (u64::MAX, false),
        ] {
            let original = mask(o, b);
            let negated = token_not(original).unwrap();
            let (orig_b, orig_digest) = verify(original).unwrap();
            let (neg_b, neg_digest) = verify(negated).unwrap();
            assert_eq!(neg_b, !orig_b);
            assert_eq!(neg_digest, orig_digest);

            let restored = token_not(negated).unwrap();
            assert_eq!(verify(restored).unwrap(), (orig_b, orig_digest));
        }
    }

    #[test]
    fn token_not_preserves_low8_through_aggregation() {
        let base = mask((0xA5A5_A5A5_A5A5_5A00u64) | 200, true);
        let step1 = mask(0x1111_2222_3333_4400u64, true);
        let step2 = mask(0x5555_6666_7777_8800u64, false);
        let merged = token_and(&[base, step1, step2]).unwrap();
        let (b, (_, low8)) = verify(merged).unwrap();
        assert!(!b);
        assert_eq!(low8, 200);

        let flipped = token_not(merged).unwrap();
        let (fb, (_, flow8)) = verify(flipped).unwrap();
        assert!(fb);
        assert_eq!(flow8, 200);

        let back = token_not(flipped).unwrap();
        let (bb, (_, blow8)) = verify(back).unwrap();
        assert!(!bb);
        assert_eq!(blow8, 200);
    }

    #[test]
    fn token_not_propagates_tamper_error() {
        let t = mask(42, true);
        assert_eq!(
            token_not(t ^ 1).unwrap_err().err_type(),
            ErrType::DataTampered
        );
    }

    #[test]
    fn token_aggregators_reject_empty_input() {
        assert_eq!(token_and(&[]).unwrap_err().err_type(), ErrType::EmptyInput);
        assert_eq!(token_or(&[]).unwrap_err().err_type(), ErrType::EmptyInput);
    }

    #[test]
    fn token_aggregators_propagate_tamper_error() {
        let t = mask(42, true);
        assert_eq!(
            token_and(&[t, t ^ 1]).unwrap_err().err_type(),
            ErrType::DataTampered
        );
        assert_eq!(
            token_or(&[t ^ 1, t]).unwrap_err().err_type(),
            ErrType::DataTampered
        );
    }
}
