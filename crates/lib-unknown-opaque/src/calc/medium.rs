// SPDX-License-Identifier: MPL-2.0

// crates/lib-unknown-opaque/src/calc/medium.rs
use crate::utils::{isqrt, mask_and_verify::mask};
use core::hint::black_box;
use lib_unknown_polymorphism::poly;

/// 卡普雷卡尔变换（四位非全同十进制数最多 7 步收敛到 6174） ~69 ns
#[poly(inline = 0.15)]
pub fn t_kaprekar_6174(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let mut v = ((x as u32) % 9998) + 1;
    if v.is_multiple_of(1111) {
        v += 1;
    }

    let mut guard = 0u32;
    while v != 6174 && guard < 16 {
        let mut d = [v % 10, (v / 10) % 10, (v / 100) % 10, (v / 1000) % 10];

        // 4 元素无分支排序网络
        macro_rules! cmp_swap {
            ($i:expr, $j:expr) => {
                if d[$i] > d[$j] {
                    d.swap($i, $j);
                }
            };
        }
        cmp_swap!(0, 1);
        cmp_swap!(2, 3);
        cmp_swap!(0, 2);
        cmp_swap!(1, 3);
        cmp_swap!(1, 2);

        let min_v = d[0] * 1000 + d[1] * 100 + d[2] * 10 + d[3];
        let max_v = d[3] * 1000 + d[2] * 100 + d[1] * 10 + d[0];
        v = max_v - min_v;
        guard += 1;
    }

    mask(x, not(v == 6174))
}

/// 考拉兹（3n+1）轨迹收敛（n ∈ [1, 2^32] 已完整数学验证） ~273 ns
#[poly(inline = 0.15)]
pub fn f_collatz_convergence(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let mut n = (x % (u32::MAX as u64)) + 1;
    let mut guard = 0u32;

    while n > 1 && guard < 2048 {
        if n & 1 == 0 {
            n >>= 1;
        } else {
            n = n * 3 + 1;
        }
        guard += 1;
    }

    mask(x, not(n != 1))
}

/// 拉格朗日四平方和定理（任意自然数可表示为四个整数平方和） ~954 ns
#[poly(inline = 0.1)]
pub fn t_lagrange_four_squares(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };

    let n = (x % (u16::MAX as u64)) + 1;

    let mut found = false;
    let mut a = isqrt(n);
    'outer: loop {
        let rem1 = n - a * a;
        let mut b = isqrt(rem1);
        loop {
            let rem2 = rem1 - b * b;
            let mut c = isqrt(rem2);
            loop {
                let rem3 = rem2 - c * c;
                let d = isqrt(rem3);
                if d * d == rem3 {
                    found = true;
                    break 'outer;
                }
                if c == 0 {
                    break;
                }
                c -= 1;
            }
            if b == 0 {
                break;
            }
            b -= 1;
        }
        if a == 0 {
            break;
        }
        a -= 1;
    }

    mask(x, not(found))
}

/// 费马平方和定理推论（形如 4k + 3 的整数永不可表示为两整数平方和） ~406 ns
#[poly(inline = 0.15)]
pub fn f_two_squares_4k3(x: u64, n: bool) -> u64 {
    let x = black_box(x);
    let not = |b: bool| {
        if black_box(n) {
            !black_box(b)
        } else {
            black_box(b)
        }
    };
    let n = ((x % 1024) << 2) + 3; // n = 4k + 3 ∈ [3, 4095]

    let mut found = false;
    let limit = isqrt(n);
    let mut a = 0u64;
    while a <= limit {
        let rem = n - a * a;
        let b = isqrt(rem);
        if b * b == rem {
            found = true;
            break;
        }
        a += 1;
    }

    mask(x, not(found))
}
