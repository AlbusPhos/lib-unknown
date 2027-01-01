// SPDX-License-Identifier: MPL-2.0

// crates/lib-unknown-opaque/src/calc/fast.rs
use crate::utils::{fib_u64, gcd_u32, gcd_u64, isqrt, mask_and_verify::mask};
use core::hint::black_box;
use lib_unknown_polymorphism::poly;

/// 混合布尔算术（MBA）双重恒等式 ~14 ns
#[poly(inline = 0.3)]
pub fn t_mba_identity(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let a = black_box(x as u32);
    let b = black_box((x >> 32).rotate_left(7) as u32);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let lhs1 = black_box(a ^ b).wrapping_add(black_box((a & b) << 1));
    let rhs1 = a.wrapping_add(b);

    let lhs2 = black_box(a | b).wrapping_add(black_box(a & b));
    let rhs2 = a.wrapping_add(b);

    mask(x, not((lhs1 == rhs1) & (lhs2 == rhs2)))
}

/// 斐波那契最大公约数恒等式 gcd(F_m, F_n) == F_{gcd(m, n)} ~117 ns
#[poly(inline = 0.2)]
pub fn f_fib_gcd_identity(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    // 映射到 [1, 92]，确保 F_92 < 2^63 绝不溢出 u64
    let m = ((x as u32) % 92) + 1;
    let n = (((x >> 32) as u32) % 92) + 1;

    let fm = fib_u64(m);
    let fn_val = fib_u64(n);
    let g = gcd_u32(m, n);

    mask(x, not(gcd_u64(fm, fn_val) != fib_u64(g)))
}

/// 任意奇数平方模 8 恒等于 1 ~12 ns
#[poly(inline = 0.3)]
pub fn t_odd_square_mod8(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    // 阻断 KnownBits 对 bit 0 的追踪
    let odd = black_box((x << 1) | 1);
    let sq = black_box(odd.wrapping_mul(odd));
    mask(x, not((sq & 7) == 1))
}

/// 佩尔方程 p^2 - D*q^2 = 1 连分数最小正整数解求解 ~63 ns
/// 注：D ∈ [2, 60] 时最小解 p ≤ 1.76×10^9，p^2 < 2^64 不会在 Debug 下触发乘法溢出
#[poly(inline = 0.1)]
pub fn f_pell_equation(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let mut d = (x % 58) + 2; // D ∈ [2, 59]
    let mut a0 = isqrt(d);
    if a0 * a0 == d {
        d += 1;
        a0 = isqrt(d);
    }

    let mut m = 0u64;
    let mut den = 1u64;
    let mut a = a0;

    let mut p_prev = 1u64;
    let mut p = a0;
    let mut q_prev = 0u64;
    let mut q = 1u64;

    let mut guard = 0u32;
    while p * p != d * q * q + 1 && guard < 64 {
        m = den * a - m;
        den = (d - m * m) / den;
        a = (a0 + m) / den;

        let p_next = a * p + p_prev;
        let q_next = a * q + q_prev;
        p_prev = p;
        p = p_next;
        q_prev = q;
        q = q_next;
        guard += 1;
    }

    mask(x, not(p * p != d * q * q + 1))
}
