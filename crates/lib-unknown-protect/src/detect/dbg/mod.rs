//! 反调试探针。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明谓词令牌，
//! 经校验后布尔值为 `true` 表示检查通过、无风险，`false` 表示命中风险；
//! `None` 表示当前环境无法判定。聚合函数 [聚合函数 check](crate::detect::dbg::check)
//! 在没有任何探针可判定时同样返回 `None`，调用方不应把 `None` 当作「检查通过」。
//! 平台实现按目标自动选择：
//!
//! - Linux / Android：`TracerPid`、`wchan`、可疑映射库、注入环境变量；`ptrace`
//!   探针需要 fork 子进程并要求单线程启动阶段，只能单独调用，不参与
//!   [聚合函数 check](crate::detect::dbg::check) 聚合；
//! - Windows：`IsDebuggerPresent`、远程调试器、调试端口 / 对象 / 标志、
//!   PEB `BeingDebugged` / `NtGlobalFlag`、硬件断点；
//! - 其它 Unix：注入环境变量探针（macOS 额外检查 `DYLD_INSERT_LIBRARIES`）。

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
use lib_unknown_hide::hide_bytes;
#[cfg(any(
    all(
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
    ),
    windows
))]
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
pub use linux::{ptrace_traceme, suspicious_dylibs, tracer_pid, wchan};

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))
))]
mod linux_fallback {
    //! 不受 `lib-unknown-sys` 支持的 Linux / Android 架构上的降级探针。

    use lib_unknown_polymorphism::poly;

    /// 读取 `TracerPid`（当前架构不支持，返回 `None`）。
    #[poly]
    pub fn tracer_pid() -> Option<u64> {
        None
    }

    /// 读取 `wchan`（当前架构不支持，返回 `None`）。
    #[poly]
    pub fn wchan() -> Option<u64> {
        None
    }

    /// 扫描 `/proc/self/maps` 可疑映射（当前架构不支持，返回 `None`）。
    #[poly]
    pub fn suspicious_dylibs() -> Option<u64> {
        None
    }

    /// `ptrace_traceme`（当前架构不支持，返回 `None`）。
    #[poly]
    pub fn ptrace_traceme() -> Option<u64> {
        None
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))
))]
pub use linux_fallback::{ptrace_traceme, suspicious_dylibs, tracer_pid, wchan};

#[cfg(windows)]
pub use windows::{
    debug_flags, debug_object, debug_port, hardware_breakpoints, is_debugger_present,
    peb_being_debugged, peb_nt_global_flag, remote_debugger_present,
};

/// 检查环境变量是否含注入痕迹。
///
/// 在 Unix 上通过原生 `environ` 读取，不依赖标准库。变量值不是合法 UTF-8 时
/// 按「已设置」保守处理；空值按未启用（未注入）处理；读取失败（无法判定）的
/// 变量不参与聚合。全部变量都无法判定时返回 `None`。
///
/// 检查的变量包括 `LD_PRELOAD`、`LD_AUDIT`、`LD_DEBUG`、`FRIDA_SERVER`、
/// `_JAVA_OPTIONS`、`QEMU_SET_ENV`；macOS 上额外检查 `DYLD_INSERT_LIBRARIES`。
///
/// # 并发注意
///
/// Unix 上 `lib_unknown_sys::env::var` 直接遍历进程的 `environ`，调用期间由其
/// 他线程执行 `setenv` / `unsetenv` 属于数据竞争。调用方必须保证读取期间没有
/// 其他线程修改环境变量（Windows 读取环境块快照，不受影响）。
#[poly]
pub fn env() -> Option<u64> {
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
    {
        // 可判定时返回 `Some(is_enabled)`：非空值为已启用，缺失或空值为未启用，
        // 非 UTF-8 值按「已启用」保守处理，其余错误（如 `environ` 不可读）视为
        // 无法判定。
        let is_set = |name: &[u8]| -> Option<bool> {
            let name = core::str::from_utf8(name).ok()?;
            env_injection_enabled(lib_unknown_sys::env::var(name))
        };
        #[cfg(target_os = "macos")]
        let names: [&[u8]; 7] = [
            &hide_bytes!(b"LD_PRELOAD")[..],
            &hide_bytes!(b"LD_AUDIT")[..],
            &hide_bytes!(b"LD_DEBUG")[..],
            &hide_bytes!(b"FRIDA_SERVER")[..],
            &hide_bytes!(b"_JAVA_OPTIONS")[..],
            &hide_bytes!(b"QEMU_SET_ENV")[..],
            &hide_bytes!(b"DYLD_INSERT_LIBRARIES")[..],
        ];
        #[cfg(not(target_os = "macos"))]
        let names: [&[u8]; 6] = [
            &hide_bytes!(b"LD_PRELOAD")[..],
            &hide_bytes!(b"LD_AUDIT")[..],
            &hide_bytes!(b"LD_DEBUG")[..],
            &hide_bytes!(b"FRIDA_SERVER")[..],
            &hide_bytes!(b"_JAVA_OPTIONS")[..],
            &hide_bytes!(b"QEMU_SET_ENV")[..],
        ];
        let mut ret = opaque_true!();
        let mut decided = false;
        for name in names {
            if let Some(set) = is_set(name) {
                decided = true;
                crate::merge_token(&mut ret, crate::step_token(!set));
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(not(all(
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
    )))]
    {
        None
    }
}

/// 把环境变量读取结果映射为「是否检测到注入启用」。
///
/// - `Ok(Some(value))`：值非空视为已启用（`Some(true)`），空字符串按未启用
///   （`Some(false)`）处理；
/// - `Ok(None)`：变量未设置（`Some(false)`）；
/// - `Err(InvalidData)`：值不是合法 UTF-8，保守视为已启用（`Some(true)`）；
/// - 其它错误：无法判定（`None`）。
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
#[poly]
fn env_injection_enabled(
    result: Result<Option<alloc::string::String>, lib_unknown_sys::io::Error>,
) -> Option<bool> {
    use lib_unknown_sys::io::ErrorKind;

    match result {
        Ok(Some(value)) => Some(!value.is_empty()),
        Ok(None) => Some(false),
        Err(error) if error.kind() == ErrorKind::InvalidData => Some(true),
        Err(_) => None,
    }
}

/// 执行一轮反调试检查并返回聚合令牌。
///
/// Linux / Android 上 `n` 控制参与的补充探针数量（`TracerPid` 始终参与，
/// 其余探针随机抽取至多 `n` 个）；其它平台忽略该参数。
/// 所有可判定的探针令牌按逻辑与合并，任一探针命中风险则整体为 `false`；
/// 不可判定的探针（`None`）不参与聚合。
///
/// 没有任何探针给出可判定结果时返回 `None`（无法判定），包括不支持的目标
/// 平台；调用方不应把 `None` 当作「检查通过」。
///
/// `ptrace_traceme` 会 fork 子进程且要求单线程启动阶段，因此不在本函数的
/// 默认聚合中，需要单独调用。
///
/// # 并发注意
///
/// Unix 上环境变量探针直接遍历 `environ`，调用期间不得由其他线程修改环境
/// 变量（详见 [`env()`]）。
#[must_use]
#[poly]
pub fn check(n: u8) -> Option<u64> {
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
    {
        use lib_unknown_rand::core::shuffle;

        let mut ret = opaque_true!();
        let mut decided = false;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ))]
        {
            if let Some(token) = linux::tracer_pid() {
                crate::merge_token(&mut ret, token);
                decided = true;
            }
            let mut supplemental = [linux::wchan, linux::suspicious_dylibs, env];
            shuffle(&mut supplemental);
            let count = (n as usize).min(supplemental.len());
            for probe in &supplemental[..count] {
                if let Some(token) = probe() {
                    crate::merge_token(&mut ret, token);
                    decided = true;
                }
            }
        }
        #[cfg(not(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        )))]
        {
            let _ = n;
            let mut supplemental = [env];
            shuffle(&mut supplemental);
            for probe in &supplemental {
                if let Some(token) = probe() {
                    crate::merge_token(&mut ret, token);
                    decided = true;
                }
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(windows)]
    {
        use lib_unknown_rand::core::shuffle;

        let _ = n;
        let mut ret = opaque_true!();
        let mut decided = false;
        let mut probes: [fn() -> Option<u64>; 8] = [
            windows::is_debugger_present,
            windows::remote_debugger_present,
            windows::debug_port,
            windows::debug_object,
            windows::debug_flags,
            windows::peb_being_debugged,
            windows::peb_nt_global_flag,
            windows::hardware_breakpoints,
        ];
        shuffle(&mut probes);
        for probe in probes {
            if let Some(token) = probe() {
                crate::merge_token(&mut ret, token);
                decided = true;
            }
        }
        if decided { Some(ret) } else { None }
    }
    #[cfg(not(any(
        all(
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
        ),
        windows
    )))]
    {
        let _ = n;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn check_returns_verifiable_token() {
        // 运行环境可能有探针不可判定，只要求「有令牌时必须可校验」。
        for n in [0, 1, 2, 3, u8::MAX] {
            if let Some(token) = check(n) {
                assert!(verify(token).is_ok());
            }
        }
    }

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
    fn env_injection_mapping_handles_values_and_errors() {
        use lib_unknown_sys::io::{Error, ErrorKind};

        assert_eq!(env_injection_enabled(Ok(None)), Some(false));
        assert_eq!(
            env_injection_enabled(Ok(Some(alloc::string::String::new()))),
            Some(false)
        );
        assert_eq!(
            env_injection_enabled(Ok(Some(alloc::string::String::from("lib.so")))),
            Some(true)
        );
        assert_eq!(
            env_injection_enabled(Err(Error::new(ErrorKind::InvalidData))),
            Some(true)
        );
        assert_eq!(
            env_injection_enabled(Err(Error::new(ErrorKind::NotFound))),
            None
        );
        assert_eq!(
            env_injection_enabled(Err(Error::new(ErrorKind::PermissionDenied))),
            None
        );
    }
}
