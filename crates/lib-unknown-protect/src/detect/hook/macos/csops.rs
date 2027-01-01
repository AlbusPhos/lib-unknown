// SPDX-License-Identifier: MPL-2.0

//! `csops(CS_OPS_STATUS)` 代码签名状态探针。
//!
//! 纯函数 [`csops_verdict`] 根据 status 标志位判定：`CS_DEBUGGED` 置位表示
//! 当前进程曾被调试器附加（风险）；未置 `CS_VALID` 表示代码签名无效或缺失
//! （风险）。`CS_ADHOC` 仅作为状态信息保留：大量合法开发构建使用 ad-hoc
//! 签名，不单独判风险；其通常与 `CS_VALID` 同时出现。
//!
//! macOS 上优先通过裸系统调用号 `SYS_csops = 169` 查询自身进程，失败时回退
//! 到 `resolve_now` 解析的 libSystem `csops`。调用失败或参数无法读取返回
//! `None`（无法判定）。本模块仅在 macOS x86_64/aarch64 编译。

use lib_unknown_polymorphism::poly;

/// `csops` 操作：读取代码签名状态。
pub const CS_OPS_STATUS: u32 = 0;
/// `csops` 系统调用号（Darwin `SYS_csops`）。
pub const CSOPS_SYSCALL: usize = 169;

/// 代码签名有效。
pub const CS_VALID: u32 = 0x0000_0001;
/// ad-hoc 签名。
pub const CS_ADHOC: u32 = 0x0000_0002;
/// 硬限制（hard flag）。
pub const CS_HARD: u32 = 0x0000_0100;
/// 违反约束将被杀死。
pub const CS_KILL: u32 = 0x0000_0200;
/// 限制模式。
pub const CS_RESTRICT: u32 = 0x0000_0800;
/// 强制执行。
pub const CS_ENFORCEMENT: u32 = 0x0000_1000;
/// 硬运行时（Hardened Runtime）。
pub const CS_RUNTIME: u32 = 0x0001_0000;
/// 链接器签名。
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
/// 进程曾被调试（或标记为可调试）。
pub const CS_DEBUGGED: u32 = 0x1000_0000;

/// 根据 `csops(CS_OPS_STATUS)` 返回的 flags 判定是否通过。
///
/// 通过（`true`）要求：未置 `CS_DEBUGGED` 且置位 `CS_VALID`。
/// `CS_ADHOC` 不单独影响结果。
#[must_use]
#[poly]
pub fn csops_verdict(flags: u32) -> bool {
    flags & CS_DEBUGGED == 0 && flags & CS_VALID != 0
}

/// 读取当前进程的 `csops(CS_OPS_STATUS)` 原始标志位。
///
/// macOS 上返回 `Some(flags)` 表示查询成功；系统调用返回非零时尝试调用
/// libSystem 导出的 `csops`，两者都失败或参数无法读取返回 `None`。
#[cfg(target_os = "macos")]
#[poly]
pub(crate) fn read_self_status() -> Option<u32> {
    let pid = lib_unknown_sys::os::unix::process::getpid();
    if pid <= 0 {
        return None;
    }
    let size = core::mem::size_of::<u32>();
    let mut flags: u32 = 0;

    // SAFETY: `CSOPS_SYSCALL` 为合法的 Darwin `SYS_csops`（169）调用号；参数依次为
    // `pid`、`CS_OPS_STATUS`、指向栈上可写 `u32` 的指针与 4 字节长度，与 `csops`
    // ABI 一致；内核最多写入 `size` 字节，写入失败时不读取 `flags`。
    let rc = unsafe {
        lib_unknown_sys::syscall::syscall4(
            CSOPS_SYSCALL,
            pid as usize,
            CS_OPS_STATUS as usize,
            core::ptr::from_mut(&mut flags).cast::<u8>() as usize,
            size,
        )
    };
    if rc == 0 {
        return Some(flags);
    }

    type CsopsFn = unsafe extern "C" fn(
        core::ffi::c_int,
        u32,
        *mut core::ffi::c_void,
        usize,
    ) -> core::ffi::c_int;
    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；`csops` 的 C ABI 为
    // `int csops(pid_t, unsigned int, void *, size_t)`，与 `CsopsFn` 一致。
    let csops = unsafe { lib_unknown_sys::resolve::resolve_now::<CsopsFn>(c"csops") }?;
    // SAFETY: 已解析的 `csops` 签名与调用参数一致；`flags` 为栈上有效可写 `u32`，
    // 长度参数为 4，内核最多写入 4 字节；仅在返回值为 0 时读取 `flags`。
    let rc = unsafe {
        csops(
            pid,
            CS_OPS_STATUS,
            core::ptr::from_mut(&mut flags).cast::<core::ffi::c_void>(),
            size,
        )
    };
    if rc == 0 { Some(flags) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_not_debugged_passes() {
        assert!(csops_verdict(CS_VALID));
        assert!(csops_verdict(CS_VALID | CS_ADHOC));
        assert!(csops_verdict(
            CS_VALID | CS_RUNTIME | CS_LINKER_SIGNED | CS_HARD
        ));
    }

    #[test]
    fn debugged_or_invalid_flags_fail() {
        assert!(!csops_verdict(CS_VALID | CS_DEBUGGED));
        assert!(!csops_verdict(CS_DEBUGGED));
        assert!(!csops_verdict(0));
        assert!(!csops_verdict(CS_ADHOC));
        assert!(!csops_verdict(CS_ADHOC | CS_RUNTIME));
    }
}
