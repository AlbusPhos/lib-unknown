// SPDX-License-Identifier: MPL-2.0

//! 不透明谓词辅助工具：数论原语、令牌掩码校验与抗优化分支分发。

use core::hint::black_box;
use lib_unknown_hide::hide_array_lazy;
use lib_unknown_polymorphism::poly;

/// 抗优化分支分发宏（[`cfg_if!`](crate::cfg_if) / [`cfg_match!`](crate::cfg_match)）。
pub mod cfg;
/// 谓词结果令牌加掩码与校验分发原语。
pub mod mask_and_verify;

/// 计算奇数 `a` 在模 `2^64` 下的乘法逆元（牛顿迭代 6 轮）。
pub const fn inv_mul64(a: u64) -> u64 {
    let mut x = a;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x
}

/// 使用小素数试除与 7 个确定性 Miller–Rabin 基判断 `u64` 是否为素数。
#[poly(inline = 0.03)]
pub fn is_prime(n: u64) -> bool {
    let n = black_box(n);
    if n < 2 {
        return false;
    }

    hide_array_lazy!(static SMALL_PRIMES: u64 = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]);

    for &p in &*SMALL_PRIMES {
        if n == p {
            return true;
        }
        if n.is_multiple_of(p) {
            return false;
        }
    }
    if n < 53 * 53 {
        return true;
    }

    let d = (n - 1).trailing_zeros();
    let s = (n - 1) >> d;

    hide_array_lazy!(static BASES: u64 = [2, 325, 9375, 28178, 450775, 9780504, 1795265022]);

    for &a in &*BASES {
        let a = a % n;
        if a == 0 {
            continue;
        }

        let mut x = mod_pow(a, s, n);
        if x == 1 || x == n - 1 {
            continue;
        }

        let mut composite = true;
        for _ in 1..d {
            x = mod_mul(x, x, n);
            if x == n - 1 {
                composite = false;
                break;
            }
            if x == 1 {
                return false;
            }
        }

        if composite {
            return false;
        }
    }

    true
}

#[inline(always)]
fn mod_mul(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % (m as u128)) as u64
}

#[inline]
fn mod_pow(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut res = 1 % m;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mod_mul(res, base, m);
        }
        base = mod_mul(base, base, m);
        exp >>= 1;
    }
    res
}

/// 计算 `n` 的整数平方根（向下取整）。
pub const fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << ((64 - n.leading_zeros() + 1) >> 1);
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// 迭代计算第 `n` 个斐波那契数（模 `2^64` 回绕）。
#[inline(always)]
pub fn fib_u64(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        let next = a.wrapping_add(b);
        a = b;
        b = next;
    }
    a
}

/// 使用欧几里得算法计算两个 `u32` 的最大公约数。
#[inline(always)]
pub fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// 使用欧几里得算法计算两个 `u64` 的最大公约数。
#[inline(always)]
pub fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}
