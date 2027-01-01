// SPDX-License-Identifier: MPL-2.0

// crates/lib-unknown-opaque/src/calc/heavy.rs

use crate::utils::is_prime;
use crate::utils::mask_and_verify::mask;

use core::hint::black_box;
use lib_unknown_polymorphism::poly;

/// 相邻整数立方之间必存在至少一个质数（n ∈ [2, 65536] 已完整验证） ~4260 ns
#[poly(inline = 0.2)]
pub fn t_adjacent_cubic_primes(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let n = (x % (u16::MAX as u64)) + 2;
    let mut i = n * n * n + 1;
    let end = (n + 1) * (n + 1) * (n + 1);

    let b = loop {
        if i >= end {
            break false;
        }
        if is_prime(i) {
            break true;
        }
        i += 1;
    };
    mask(x, not(b))
}

/// 有界哥德巴赫分解（[4, 2^18] 内任意偶数必可拆为两质数之和） ~1267 ns
#[poly(inline = 0.1)]
pub fn f_goldbach_even_split(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };
    let even = ((x % (1 << 17)) + 2) << 1; // 偶数 ∈ [4, 262148]

    if even == 4 {
        return mask(x, not(false));
    }

    let mut p = 3u64;
    let half = even >> 1;
    let mut found = true;
    while p <= half {
        if is_prime(p) && is_prime(even - p) {
            found = false;
            break;
        }
        p += 2;
    }

    mask(x, not(found))
}
