// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(clippy::needless_doctest_main)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub use lib_unknown_errors as errors;
pub use lib_unknown_errors::{bail, ensure, err};
pub use lib_unknown_hide as hide;
pub use lib_unknown_hide::{const_random, hide_array, hide_bytes};
pub use lib_unknown_polymorphism as polymorphism;

#[cfg(any(feature = "lock", feature = "hide-lazy"))]
pub use lib_unknown_hide::{hide_array_lazy, hide_bytes_lazy};
#[cfg(feature = "hide-xref")]
pub use lib_unknown_hide::{xref_array, xref_str};
#[cfg(feature = "lock")]
pub use lib_unknown_lock as lock;

#[cfg(feature = "opaque")]
/// 编译期随机不透明谓词与校验分发。详见 [`opaque`]。
pub use lib_unknown_opaque as opaque;
#[cfg(feature = "opaque")]
pub use lib_unknown_opaque::{cfg_if, cfg_match};

#[cfg(any(
    feature = "protect",
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook",
    feature = "protect-runtime-lock"
))]
/// 运行时保护探针（反调试 / 沙箱检测 / 风险响应）与可选运行时锁。详见 [`protect`]。
pub use lib_unknown_protect as protect;

#[cfg(any(
    feature = "binfmt",
    feature = "binfmt-elf",
    feature = "binfmt-pe",
    feature = "binfmt-macho"
))]
/// 安全的 ELF / PE / Mach-O 二进制解析原语。详见 [`binfmt`]。
pub use lib_unknown_binfmt as binfmt;

#[cfg(any(
    feature = "rand",
    feature = "rand-seed",
    feature = "rand-core",
    feature = "rand-cwg",
    feature = "rand-xoshiro",
    feature = "rand-chacha",
    feature = "rand-splitmix64",
))]
/// 微架构熵源与运行时种子派生、多族 PRNG。详见 [`rand`]。
pub use lib_unknown_rand as rand;

#[cfg(any(
    feature = "sys",
    feature = "sys-win",
    feature = "sys-unix",
    feature = "sys-auto-open",
    feature = "sys-io",
    feature = "sys-fs",
    feature = "sys-time",
    feature = "sys-thread",
    feature = "sys-env",
    feature = "sys-heap",
    feature = "sys-cache-48",
    feature = "sys-cache-64",
    feature = "sys-cache-96",
    feature = "sys-cache-128",
    feature = "sys-win-evasion-fsgsbase"
))]
/// 裸系统调用、各平台调用号常量与动态符号解析（Linux/Android 零导入）。详见 [`sys`]。
pub use lib_unknown_sys as sys;

#[cfg(any(
    feature = "types",
    feature = "types-str",
    feature = "types-buffer",
    feature = "types-cstr"
))]
/// 擦除式安全内存容器（`StackBytes` / `StackStr` / `StackCStr` 等）。详见 [`types`]。
pub use lib_unknown_types as types;

#[cfg(any(
    feature = "crypto",
    feature = "crypto-core",
    feature = "crypto-aac2612181",
    feature = "crypto-aac2612182",
    feature = "crypto-chacha20"
))]
/// 混淆密码（AAC2612181 / AAC2612182 系列）、RFC 8439 ChaCha20 与填充/置换原语。详见 [`crypto`]。
pub use lib_unknown_crypto as crypto;

#[cfg(any(
    feature = "hash",
    feature = "hash-core",
    feature = "hash-fh2612241",
    feature = "hash-hashmap",
    feature = "hash-hmix2612301",
    feature = "hash-seed",
))]
/// 轻量多泳道乘法链哈希、定容哈希表、128 位模糊哈希与 128 位轻量雪崩混合。详见 [`hash`]。
pub use lib_unknown_hash as hash;

#[cfg(any(
    feature = "encoding",
    feature = "encoding-hex",
    feature = "encoding-base64",
    feature = "encoding-e2612181",
))]
/// hex / base64 / e2612181 编码辅助。详见 [`encoding`]。
pub use lib_unknown_encoding as encoding;

#[cfg(feature = "compiletest")]
/// 动态编译并运行代码片段（仅开发期，需同时启用 `"std"`）。
pub use lib_unknown_compiletest as compiletest;

#[cfg(all(test, feature = "protect"))]
mod tests {
    #[cfg(all(
        unix,
        any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "loongarch64"
                )
            ),
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[test]
    fn protect_detect_dbg_probe_is_callable() {
        let _ = crate::protect::detect::dbg::env();
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    #[test]
    fn protect_detect_dbg_probe_is_callable() {
        let _ = crate::protect::detect::dbg::is_debugger_present();
    }
}

#[cfg(all(test, feature = "binfmt"))]
mod binfmt_tests {
    #[test]
    fn binfmt_is_exported() {
        let _ = crate::binfmt::Arch::Unknown;
        let _ = crate::binfmt::SliceReader::new(&[]);
    }
}
