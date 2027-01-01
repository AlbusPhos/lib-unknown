// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(any(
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
    ),
    all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ),
))]
pub mod syscall;

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        all(
            feature = "sys-unix",
            any(target_os = "linux", target_os = "android", target_os = "macos")
        ),
        all(feature = "sys-win", windows)
    )))
)]
pub mod resolve;

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ),
        feature = "sys-unix"
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "sys-unix"
    ),
    all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
        feature = "sys-win"
    )
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        all(
            feature = "sys-unix",
            any(target_os = "linux", target_os = "android", target_os = "macos")
        ),
        all(feature = "sys-win", windows)
    )))
)]
pub mod os;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-io"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-io")))]
pub mod io;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-fs"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-fs")))]
pub mod fs;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-time"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-time")))]
pub mod time;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-thread"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-thread")))]
pub mod thread;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-env"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-env")))]
pub mod env;

#[cfg(all(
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
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ),
    feature = "sys-heap"
))]
#[cfg_attr(docsrs, doc(cfg(feature = "sys-heap")))]
pub mod heap;

// `lib-unknown-errors` / `lib-unknown-lock` 是始终依赖：部分目标 / 特性组合下没有
// 实际使用点，这里显式引用以避免 `unused_crate_dependencies` 告警。
use lib_unknown_errors as _;
use lib_unknown_lock as _;

// 裸系统调用与动态解析均在支持的平台上使用 `#[poly]`，因此无条件植入
// `POLY_SEED` 环境依赖。
lib_unknown_polymorphism::poly_track_env!();
