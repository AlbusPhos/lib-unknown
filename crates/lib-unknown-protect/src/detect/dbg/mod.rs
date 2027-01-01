// SPDX-License-Identifier: MPL-2.0

//! 反调试探针。
//!
//! 每个探针独立返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明谓词令牌，
//! 经校验后布尔值为 `true` 表示检查通过、无风险，`false` 表示命中风险，摘要低字节给出
//! `1..=255` 的命中确定性评分（仅在 `false` 时有意义）；
//! `None` 表示当前环境无法判定，调用方不应把 `None` 当作「检查通过」。
//! 本模块提供 [`detect()`] 分层聚合入口（层内随机、累计 230 分早退）。平台实现按目标自动选择：
//!
//! - Linux / Android 受支持架构：`TracerPid`、`wchan`、可疑映射库、注入环境变量；
//!   `ptrace` 探针需要 fork 子进程并要求单线程启动阶段，需单独调用；
//! - Windows 受支持架构：`IsDebuggerPresent`、远程调试器、调试端口 / 对象 / 标志、
//!   PEB `BeingDebugged`；`NtGlobalFlag` 仅 x86_64/x86，硬件断点仅 x86_64；
//! - macOS x86_64 / aarch64：`sysctl(KERN_PROC_PID)` `P_TRACED`、dyld 可疑镜像库、
//!   注入环境变量（含 `DYLD_INSERT_LIBRARIES` 与 Apple 调试/分配器变量）。
//!
//! 不支持当前目标 OS/架构的探针不会编译或导出。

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
use lib_unknown_polymorphism::poly;
use lib_unknown_sys as _;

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
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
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
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use macos::{suspicious_dylibs, sysctl_ptrace};

#[cfg(all(windows, target_arch = "x86_64"))]
pub use windows::hardware_breakpoints;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
pub use windows::peb_nt_global_flag;
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
pub use windows::{
    debug_flags, debug_object, debug_port, is_debugger_present, peb_being_debugged,
    remote_debugger_present,
};

/// 检查环境变量是否含注入痕迹。
///
/// 仅在受支持的 Linux / Android 架构与 macOS x86_64 / aarch64 上编译并通过
/// 原生 `environ` 读取，不依赖标准库。变量值不是合法 UTF-8 时按「已设置」保守
/// 处理；空值按未启用（未注入）处理；读取失败（无法判定）的变量不参与组合。
/// 全部变量都无法判定时返回 `None`。
///
/// 检查的变量包括 `LD_PRELOAD`、`LD_AUDIT`、`LD_DEBUG`、`FRIDA_SERVER`、
/// `_JAVA_OPTIONS`、`QEMU_SET_ENV`；macOS 上额外检查 `DYLD_INSERT_LIBRARIES`、
/// `MallocStackLogging`、`MallocScribble`、`MallocPreScribble`、`MallocGuardEdges`、
/// `OS_ACTIVITY_DT_MODE` 与 `NSZombiesEnabled`。
///
/// # 并发注意
///
/// 受支持的 Unix 上 `lib_unknown_sys::env::var` 直接遍历进程的 `environ`，调用
/// 期间由其他线程执行 `setenv` / `unsetenv` 属于数据竞争。调用方必须保证读取
/// 期间没有其他线程修改环境变量。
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
pub fn env() -> Option<u64> {
    // 可判定时返回 `Some(is_enabled)`：非空值为已启用，缺失或空值为未启用，
    // 非 UTF-8 值按「已启用」保守处理，其余错误（如 `environ` 不可读）视为
    // 无法判定。
    let is_set = |name: &[u8]| -> Option<bool> {
        let name = core::str::from_utf8(name).ok()?;
        env_injection_enabled(lib_unknown_sys::env::var(name))
    };
    #[cfg(target_os = "macos")]
    let names: [&[u8]; 13] = [
        &hide_bytes!(b"LD_PRELOAD")[..],
        &hide_bytes!(b"LD_AUDIT")[..],
        &hide_bytes!(b"LD_DEBUG")[..],
        &hide_bytes!(b"FRIDA_SERVER")[..],
        &hide_bytes!(b"_JAVA_OPTIONS")[..],
        &hide_bytes!(b"QEMU_SET_ENV")[..],
        &hide_bytes!(b"DYLD_INSERT_LIBRARIES")[..],
        &hide_bytes!(b"MallocStackLogging")[..],
        &hide_bytes!(b"MallocScribble")[..],
        &hide_bytes!(b"MallocPreScribble")[..],
        &hide_bytes!(b"MallocGuardEdges")[..],
        &hide_bytes!(b"OS_ACTIVITY_DT_MODE")[..],
        &hide_bytes!(b"NSZombiesEnabled")[..],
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
    let mut ret = crate::scored_base(crate::scores::DBG_ENV);
    let mut decided = false;
    for name in names {
        if let Some(set) = is_set(name) {
            decided = true;
            crate::merge_step(&mut ret, !set);
        }
    }
    if decided { Some(ret) } else { None }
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
const LINUX_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(crate::detect::scheduler::L1, "dbg.env", env),
    crate::detect::scheduler::ProbeEntry::new(crate::detect::scheduler::L1, "dbg.wchan", wchan),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "dbg.suspicious_dylibs",
        suspicious_dylibs,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.tracer_pid",
        tracer_pid,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L4,
        "dbg.ptrace_traceme",
        ptrace_traceme,
    ),
];

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MACOS_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(crate::detect::scheduler::L1, "dbg.env", env),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L1,
        "dbg.sysctl_ptrace",
        sysctl_ptrace,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.suspicious_dylibs",
        suspicious_dylibs,
    ),
];

#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
const WINDOWS_COMMON_PROBES: &[crate::detect::scheduler::ProbeEntry] = &[
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.is_debugger_present",
        is_debugger_present,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.remote_debugger_present",
        remote_debugger_present,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.debug_port",
        debug_port,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.debug_object",
        debug_object,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.debug_flags",
        debug_flags,
    ),
    crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "dbg.peb_being_debugged",
        peb_being_debugged,
    ),
];

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
const WINDOWS_X86_EXTRA_PROBES: &[crate::detect::scheduler::ProbeEntry] =
    &[crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L0,
        "dbg.peb_nt_global_flag",
        peb_nt_global_flag,
    )];

#[cfg(all(windows, target_arch = "x86_64"))]
const WINDOWS_X64_EXTRA_PROBES: &[crate::detect::scheduler::ProbeEntry] =
    &[crate::detect::scheduler::ProbeEntry::new(
        crate::detect::scheduler::L2,
        "dbg.hardware_breakpoints",
        hardware_breakpoints,
    )];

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
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[LINUX_PROBES];

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[MACOS_PROBES];

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[
    WINDOWS_COMMON_PROBES,
    WINDOWS_X86_EXTRA_PROBES,
    WINDOWS_X64_EXTRA_PROBES,
];

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource =
    &[WINDOWS_COMMON_PROBES, WINDOWS_X86_EXTRA_PROBES];

#[cfg(all(windows, target_arch = "aarch64"))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[WINDOWS_COMMON_PROBES];

#[cfg(not(any(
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
    all(windows, target_arch = "x86_64"),
    all(windows, target_arch = "x86"),
    all(windows, target_arch = "aarch64")
)))]
pub(crate) const PROBE_TABLES: crate::detect::scheduler::ProbeSource = &[];

/// 按分层顺序运行当前平台的反调试探针。
///
/// 层内顺序运行期随机化；累计风险分达到 230 时立即返回风险令牌。
#[lib_unknown_polymorphism::poly]
pub fn detect() -> Option<u64> {
    crate::detect::scheduler::run_source(PROBE_TABLES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbg_probe_tables_are_valid() {
        crate::detect::scheduler::assert_probe_tables_valid(PROBE_TABLES);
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
        use super::env_injection_enabled;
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
