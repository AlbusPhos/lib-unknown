#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

/// 分层不透明谓词实现（`fast` / `medium` / `heavy`）。
pub mod calc;
/// 双帧运行时锁与单向熔断状态机（默认启用 `runtime-lock` feature，且目标须支持 64 位原子操作；通过 [`runtime_lock::LockState`] / [`runtime_lock::RuntimeLock::peek`] 区分瞬态竞争与终态）。
#[cfg(all(feature = "runtime-lock", target_has_atomic = "64"))]
pub mod runtime_lock;
#[cfg(all(feature = "runtime-lock", not(target_has_atomic = "64")))]
compile_error!(
    "lib-unknown-opaque feature `runtime-lock` requires 64-bit atomics (target_has_atomic = \"64\")"
);
/// 数论辅助、掩码校验与抗优化分支分发宏。
pub mod utils;

pub use utils::mask_and_verify::*;

#[doc(hidden)]
pub use lib_unknown_polymorphism::{const_random, poly_branch};

lib_unknown_polymorphism::poly_track_env!();

// ============================================================================
// 1. Fast 层（约 10~120 ns）：适合高频热路径与循环内部
// ============================================================================

/// 编译期随机选取 fast 层的恒真谓词（约 10~120 ns）
#[macro_export]
macro_rules! opaque_true_fast {
    () => {
        $crate::opaque_true_fast!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::fast::t_mba_identity(_x, false) },
            weight(1) => { $crate::calc::fast::f_fib_gcd_identity(_x, true) },
            weight(1) => { $crate::calc::fast::t_odd_square_mod8(_x, false) },
            weight(1) => { $crate::calc::fast::f_pell_equation(_x, true) },
        )
    }};
}

/// 编译期随机选取 fast 层的恒假谓词（约 10~120 ns）
#[macro_export]
macro_rules! opaque_false_fast {
    () => {
        $crate::opaque_false_fast!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::fast::t_mba_identity(_x, true) },
            weight(1) => { $crate::calc::fast::f_fib_gcd_identity(_x, false) },
            weight(1) => { $crate::calc::fast::t_odd_square_mod8(_x, true) },
            weight(1) => { $crate::calc::fast::f_pell_equation(_x, false) },
        )
    }};
}

// ============================================================================
// 2. Medium 层（约 60~1000 ns）：适合常规业务逻辑分支
// ============================================================================

/// 编译期随机选取 medium 层的恒真谓词（约 60~1000 ns）
#[macro_export]
macro_rules! opaque_true_medium {
    () => {
        $crate::opaque_true_medium!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::medium::t_kaprekar_6174(_x, false) },
            weight(1) => { $crate::calc::medium::f_collatz_convergence(_x, true) },
            weight(1) => { $crate::calc::medium::t_lagrange_four_squares(_x, false) },
            weight(1) => { $crate::calc::medium::f_two_squares_4k3(_x, true) },
        )
    }};
}

/// 编译期随机选取 medium 层的恒假谓词（约 60~1000 ns）
#[macro_export]
macro_rules! opaque_false_medium {
    () => {
        $crate::opaque_false_medium!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::medium::t_kaprekar_6174(_x, true) },
            weight(1) => { $crate::calc::medium::f_collatz_convergence(_x, false) },
            weight(1) => { $crate::calc::medium::t_lagrange_four_squares(_x, true) },
            weight(1) => { $crate::calc::medium::f_two_squares_4k3(_x, false) },
        )
    }};
}

// ============================================================================
// 3. Heavy 层（约 1.2~4.5 µs）：适合关键校验点（初始化、鉴权、解密入口）
// ============================================================================

/// 编译期随机选取 heavy 层的恒真谓词（约 1.2~4.5 µs）
#[macro_export]
macro_rules! opaque_true_heavy {
    () => {
        $crate::opaque_true_heavy!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::heavy::t_adjacent_cubic_primes(_x, false) },
            weight(1) => { $crate::calc::heavy::f_goldbach_even_split(_x, true) },
        )
    }};
}

/// 编译期随机选取 heavy 层的恒假谓词（约 1.2~4.5 µs）
#[macro_export]
macro_rules! opaque_false_heavy {
    () => {
        $crate::opaque_false_heavy!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            weight(1) => { $crate::calc::heavy::t_adjacent_cubic_primes(_x, true) },
            weight(1) => { $crate::calc::heavy::f_goldbach_even_split(_x, false) },
        )
    }};
}

// ============================================================================
// 4. 全混合默认入口（加权覆盖全部 10 个谓词）
// ============================================================================

/// 编译期加权随机选取全量恒真谓词（fast:medium:heavy 权重 4:2:1）
#[macro_export]
macro_rules! opaque_true {
    () => {
        $crate::opaque_true!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            // fast (61.5%)
            weight(4) => { $crate::calc::fast::t_mba_identity(_x, false) },
            weight(4) => { $crate::calc::fast::f_fib_gcd_identity(_x, true) },
            weight(4) => { $crate::calc::fast::t_odd_square_mod8(_x, false) },
            weight(4) => { $crate::calc::fast::f_pell_equation(_x, true) },
            // medium (30.8%)
            weight(2) => { $crate::calc::medium::t_kaprekar_6174(_x, false) },
            weight(2) => { $crate::calc::medium::f_collatz_convergence(_x, true) },
            weight(2) => { $crate::calc::medium::t_lagrange_four_squares(_x, false) },
            weight(2) => { $crate::calc::medium::f_two_squares_4k3(_x, true) },
            // heavy (7.7%)
            weight(1) => { $crate::calc::heavy::t_adjacent_cubic_primes(_x, false) },
            weight(1) => { $crate::calc::heavy::f_goldbach_even_split(_x, true) },
        )
    }};
}

/// 编译期加权随机选取全量恒假谓词（fast:medium:heavy 权重 4:2:1）
#[macro_export]
macro_rules! opaque_false {
    () => {
        $crate::opaque_false!($crate::const_random!())
    };
    ($x:expr) => {{
        let _x: u64 = $x;
        $crate::poly_branch!(
            // fast (61.5%)
            weight(4) => { $crate::calc::fast::t_mba_identity(_x, true) },
            weight(4) => { $crate::calc::fast::f_fib_gcd_identity(_x, false) },
            weight(4) => { $crate::calc::fast::t_odd_square_mod8(_x, true) },
            weight(4) => { $crate::calc::fast::f_pell_equation(_x, false) },
            // medium (30.8%)
            weight(2) => { $crate::calc::medium::t_kaprekar_6174(_x, true) },
            weight(2) => { $crate::calc::medium::f_collatz_convergence(_x, false) },
            weight(2) => { $crate::calc::medium::t_lagrange_four_squares(_x, true) },
            weight(2) => { $crate::calc::medium::f_two_squares_4k3(_x, false) },
            // heavy (7.7%)
            weight(1) => { $crate::calc::heavy::t_adjacent_cubic_primes(_x, true) },
            weight(1) => { $crate::calc::heavy::f_goldbach_even_split(_x, false) },
        )
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_entry_macros() {
        for x in [0u64, 1, 42, 9999, u64::MAX] {
            assert!(verify(opaque_true_fast!()).unwrap().0);
            assert!(verify(opaque_true_fast!(x)).unwrap().0);
            assert!(!verify(opaque_false_fast!()).unwrap().0);
            assert!(!verify(opaque_false_fast!(x)).unwrap().0);

            assert!(verify(opaque_true_medium!()).unwrap().0);
            assert!(verify(opaque_true_medium!(x)).unwrap().0);
            assert!(!verify(opaque_false_medium!()).unwrap().0);
            assert!(!verify(opaque_false_medium!(x)).unwrap().0);

            assert!(verify(opaque_true_heavy!()).unwrap().0);
            assert!(verify(opaque_true_heavy!(x)).unwrap().0);
            assert!(!verify(opaque_false_heavy!()).unwrap().0);
            assert!(!verify(opaque_false_heavy!(x)).unwrap().0);

            assert!(verify(opaque_true!()).unwrap().0);
            assert!(verify(opaque_true!(x)).unwrap().0);
            assert!(!verify(opaque_false!()).unwrap().0);
            assert!(!verify(opaque_false!(x)).unwrap().0);
        }
    }
}
