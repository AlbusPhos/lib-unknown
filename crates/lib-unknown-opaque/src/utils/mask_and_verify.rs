//! 不透明谓词令牌掩码生成与验证分发原语。

use crate::cfg_match;
use crate::utils::inv_mul64;
use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering};
use lib_unknown_errors::{ErrType, bail};
use lib_unknown_polymorphism::{const_random, poly};

static SEED: u64 = const_random!();
static NONCE: AtomicU32 = AtomicU32::new(const_random!(u32));

/// 将布尔谓词结果 `b` 与种子派生标签及滚动 nonce 混洗为带校验头的 `u64` 令牌。
#[poly(inline = 0.05)]
pub fn mask(o: u64, b: bool) -> u64 {
    let cnt = NONCE.fetch_add(1, Ordering::Relaxed);
    let s = black_box(SEED);
    let o = black_box(((o ^ cnt.wrapping_mul((s | 1) as u32) as u64) << 14) >> 14);
    let k0 = s | 3;
    let k = inv_mul64(k0);

    let state_f = ((s >> 50) & 0x3FFF) << 50;
    let state_t = state_f ^ (0x2AAAu64 << 50);
    let b_mask = 0u64.wrapping_sub(b as u64);
    let state = black_box((state_t & b_mask) | (state_f & !b_mask));

    let mut m = o ^ state;

    let lo = m << 14;
    let tag = (lo ^ (lo >> 25)).wrapping_mul(s | 5) & (0x3FFF << 50);
    m ^= tag;

    m ^= s;
    m = m.rotate_left(17);
    m.wrapping_add(k0).wrapping_mul(k)
}

/// 解码并校验由 [`mask`] 生成的不透明谓词令牌，还原布尔值。
///
/// # Errors
///
/// - 当令牌校验头与当前进程内 `SEED` 期望标签不匹配（疑似数据篡改或伪造令牌）时，
///   返回 [`ErrType::DataTampered`]。
#[poly(inline = 0.8)]
pub fn verify(r: u64) -> lib_unknown_errors::Result<bool> {
    let r = black_box(r);
    let s = black_box(SEED);
    let k = s | 3;

    let mut m = r.wrapping_mul(k).wrapping_sub(k);
    m = m.rotate_right(17);
    m ^= s;

    let lo = m << 14;
    let tag = (lo ^ (lo >> 25)).wrapping_mul(s | 5) >> 50;
    let header = (m >> 50) ^ tag;

    let expect_f = (s >> 50) & 0x3FFF;
    let expect_t = expect_f ^ 0x2AAA;

    cfg_match!(&header, {
        h if *h == expect_f => Ok(false),
        h if *h == expect_t => Ok(true),
        _ => bail!(ErrType::DataTampered),
    })
}

/// 单分支校验分发（true 生效）
#[poly]
pub fn verify_with_true<F, I, R>(r: u64, i: I, f: F) -> Option<R>
where
    F: FnOnce(I) -> R,
{
    cfg_match!(verify(r), {
        Ok(false) => {
            let dummy = black_box(r.rotate_left(const_random!(u32)) ^ SEED);
            black_box(dummy);
            None
        },
        Ok(true) => Some(f(i)),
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
        Ok(true) => {
            let dummy = black_box(r.rotate_left(const_random!(u32)) ^ SEED);
            black_box(dummy);
            None
        },
        Ok(false) => Some(f(i)),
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
        Ok(true) => match i_ref.take() {
            Some(val) => tf(val),
            None => loop {
                core::hint::spin_loop();
            },
        },
        Ok(false) => match i_ref.take() {
            Some(val) => ff(val),
            None => loop {
                core::hint::spin_loop();
            },
        },
    })
}
