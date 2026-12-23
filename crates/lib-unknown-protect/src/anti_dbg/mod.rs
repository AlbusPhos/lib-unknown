//! 反调试探针。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明谓词令牌，
//! 经校验后布尔值为 `true` 表示检查通过、无风险，`false` 表示命中风险；
//! `None` 表示当前环境无法判定。平台实现按目标自动选择：
//!
//! - Linux / Android：`TracerPid`、`wchan`、可疑映射库、注入环境变量、ptrace；
//! - Windows：`IsDebuggerPresent`、远程调试器、调试端口 / 对象 / 标志、
//!   PEB `BeingDebugged` / `NtGlobalFlag`、硬件断点；
//! - 其它 Unix：注入环境变量探针。

#[cfg(unix)]
use lib_unknown_hide::hide_bytes;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{ptrace_traceme, suspicious_dylibs, tracer_pid, wchan};

#[cfg(windows)]
pub use windows::{
    debug_flags, debug_object, debug_port, hardware_breakpoints, is_debugger_present,
    peb_being_debugged, peb_nt_global_flag, remote_debugger_present,
};

/// 检查环境变量是否含注入痕迹。
///
/// 在 Unix 上通过原生 `environ` 读取，不依赖标准库。
#[cfg(unix)]
#[poly]
pub fn env() -> Option<u64> {
    let is_set = |name: &[u8]| {
        core::str::from_utf8(name)
            .ok()
            .is_some_and(|name| matches!(lib_unknown_sys::env::var(name), Ok(Some(_))))
    };
    let mut ret = opaque_true!();
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"LD_PRELOAD"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"LD_AUDIT"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"LD_DEBUG"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"FRIDA_SERVER"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"_JAVA_OPTIONS"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!is_set(&hide_bytes!(b"QEMU_SET_ENV"))),
    );
    Some(ret)
}

/// 执行一轮反调试检查并返回聚合令牌。
///
/// Linux 上 `n` 控制参与的补充探针数量（`TracerPid` 始终参与，
/// 其余探针随机抽取至多 `n` 个）；其它平台忽略该参数。
/// 所有可判定的探针令牌按逻辑与合并，任一探针命中风险则整体为 `false`；
/// 不可判定的探针（`None`）不参与聚合。
#[must_use]
#[poly]
pub fn check(n: u8) -> Option<u64> {
    #[cfg(unix)]
    {
        use lib_unknown_rand::core::shuffle;

        let mut ret = opaque_true!();
        #[cfg(target_os = "linux")]
        {
            if let Some(token) = linux::tracer_pid() {
                crate::merge_token(&mut ret, token);
            }
            let mut supplemental = [linux::wchan, linux::suspicious_dylibs, env];
            shuffle(&mut supplemental);
            let count = (n as usize).min(supplemental.len());
            for probe in &supplemental[..count] {
                if let Some(token) = probe() {
                    crate::merge_token(&mut ret, token);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = n;
            let mut supplemental = [env];
            shuffle(&mut supplemental);
            for probe in &supplemental {
                if let Some(token) = probe() {
                    crate::merge_token(&mut ret, token);
                }
            }
        }
        Some(ret)
    }
    #[cfg(windows)]
    {
        use lib_unknown_rand::core::shuffle;

        let _ = n;
        let mut ret = opaque_true!();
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
            }
        }
        Some(ret)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = n;
        Some(opaque_true!())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn check_returns_verifiable_token() {
        assert!(verify(check(1).unwrap()).is_ok());
        assert!(verify(check(u8::MAX).unwrap()).is_ok());
    }
}
