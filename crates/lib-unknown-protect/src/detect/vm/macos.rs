//! macOS 平台虚拟化信号探针。
//!
//! 通过已加载镜像解析 `sysctlbyname`，以只读方式查询 `kern.hv_vmm_present`
//! 与 `hw.model`：不执行外部命令、不分配堆内存、不修改系统状态。

#[cfg(target_os = "macos")]
use core::ffi::{c_char, c_int, c_void};

use lib_unknown_polymorphism::poly;

/// `sysctlbyname` 的 C ABI 函数指针类型。
#[cfg(target_os = "macos")]
type SysctlbynameFn =
    unsafe extern "C" fn(*const c_char, *mut c_void, *mut usize, *const c_void, usize) -> c_int;

/// `hw.model` 查询使用的栈上固定缓冲长度。
#[cfg(target_os = "macos")]
const MODEL_BUFFER_LEN: usize = 256;

/// Apple Virtualization 框架暴露的 macOS 虚拟机型前缀。
#[cfg(any(target_os = "macos", test))]
const VIRTUAL_MODEL_PREFIX: &[u8] = b"VirtualMac";

/// 将 `kern.hv_vmm_present` 的整数结果转换为通过语义。
///
/// `0` 表示内核未报告 hypervisor（通过），任何非 `0` 值表示存在 hypervisor
/// （风险）。
#[cfg(any(target_os = "macos", test))]
#[poly]
fn vmm_present_passes(present: i32) -> bool {
    present == 0
}

/// 判定 `hw.model` 字节串是否命中 Apple Virtualization 机型前缀。
///
/// 先去除尾部 NUL 与 ASCII 空白；去除后为空时返回 `None`（无法判定），
/// 以 `VirtualMac` 开头（大小写敏感）时返回 `Some(true)`，其余非空型号返回
/// `Some(false)`。
#[cfg(any(target_os = "macos", test))]
#[poly]
fn model_verdict(bytes: &[u8]) -> Option<bool> {
    let mut end = bytes.len();
    while end > 0 {
        let last = bytes[end - 1];
        if last == 0 || last.is_ascii_whitespace() {
            end -= 1;
        } else {
            break;
        }
    }
    let trimmed = &bytes[..end];
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.starts_with(VIRTUAL_MODEL_PREFIX))
    }
}

/// 读取 `kern.hv_vmm_present`，仅当调用成功且写入完整 `int` 时返回值。
#[cfg(target_os = "macos")]
#[poly]
fn read_vmm_present(sysctlbyname: SysctlbynameFn) -> Option<i32> {
    let mut present: c_int = 0;
    let mut len = core::mem::size_of::<c_int>();
    // SAFETY: `sysctlbyname` 是已解析的同名 C 导出，ABI 与 `SysctlbynameFn`
    // 一致；`c"kern.hv_vmm_present"` 为静态 NUL 结尾字符串；`present` 与 `len`
    // 为栈上有效可写对象，`len` 初值等于 `present` 的字节长度，内核最多写入
    // `size_of::<c_int>()` 字节并回填实际长度；`newp` 为空、`newlen` 为 0，
    // 表示只读查询。
    let rc = unsafe {
        sysctlbyname(
            c"kern.hv_vmm_present".as_ptr(),
            core::ptr::from_mut(&mut present).cast::<c_void>(),
            &mut len,
            core::ptr::null(),
            0,
        )
    };
    if rc == 0 && len == core::mem::size_of::<c_int>() {
        Some(present)
    } else {
        None
    }
}

/// 读取 `hw.model` 并返回是否命中虚拟机型标识。
///
/// 调用失败、写入长度越界或去除尾部填充后为空时返回 `None`。
#[cfg(target_os = "macos")]
#[poly]
fn read_model_verdict(sysctlbyname: SysctlbynameFn) -> Option<bool> {
    let mut buffer = [0u8; MODEL_BUFFER_LEN];
    let mut len = buffer.len();
    // SAFETY: `sysctlbyname` 是已解析的同名 C 导出，ABI 与 `SysctlbynameFn`
    // 一致；`c"hw.model"` 为静态 NUL 结尾字符串；`buffer` 为栈上 256 字节有效
    // 可写数组，`len` 初值为缓冲长度，内核最多写入 256 字节并回填实际长度；
    // `newp` 为空、`newlen` 为 0，表示只读查询。
    let rc = unsafe {
        sysctlbyname(
            c"hw.model".as_ptr(),
            buffer.as_mut_ptr().cast::<c_void>(),
            &mut len,
            core::ptr::null(),
            0,
        )
    };
    if rc != 0 || len > buffer.len() {
        return None;
    }
    model_verdict(&buffer[..len])
}

/// 检查 macOS 是否报告当前进程运行在虚拟化环境中。
///
/// 先通过已加载镜像解析 `sysctlbyname`，同时评估 `kern.hv_vmm_present`
/// （仅 `0` 为安全，非 `0` 为风险）与 `hw.model`（`VirtualMac` 前缀为风险）：
/// 任一信号命中即判风险；两个键都不可用（解析/调用失败、值不可读或为空）时
/// 返回 `None`，仅一个可用且未命中时按未发现风险通过。
///
/// 返回 `Some(token)` 时，令牌校验为 `true` 表示未发现虚拟化，`false` 表示
/// 检测到 hypervisor 或 Apple Virtualization 机型标识；`sysctlbyname`
/// 无法解析或两个键都不可判定时返回 `None`。非 macOS 平台返回 `None`。
#[poly]
pub fn hypervisor_present() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `sysctlbyname` 的真实 ABI 为
        // `int sysctlbyname(const char *, void *, size_t *, const void *, size_t)`，
        // 与 `SysctlbynameFn` 的参数、返回类型及 C 调用约定完全一致；
        // `resolve_now` 仅返回已加载导出地址的函数指针。
        let sysctlbyname =
            unsafe { lib_unknown_sys::resolve::resolve_now::<SysctlbynameFn>(c"sysctlbyname") }?;

        let vmm = read_vmm_present(sysctlbyname);
        let model = read_model_verdict(sysctlbyname);
        let risk = vmm.is_some_and(|present| !vmm_present_passes(present)) || model == Some(true);
        if vmm.is_none() && model.is_none() {
            return None;
        }
        Some(crate::step_token(!risk))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// `kern.hv_vmm_present` 仅 `0` 判定为未虚拟化。
    #[test]
    fn vmm_present_passes_only_zero() {
        assert!(vmm_present_passes(0));
        assert!(!vmm_present_passes(1));
        assert!(!vmm_present_passes(-1));
        assert!(!vmm_present_passes(i32::MAX));
        assert!(!vmm_present_passes(i32::MIN));
    }

    /// 以 `VirtualMac` 前缀开头（允许尾部 NUL 与空白）视为虚拟机型。
    #[test]
    fn model_verdict_matches_virtualmac_prefix() {
        assert_eq!(model_verdict(b"VirtualMac2,1"), Some(true));
        assert_eq!(model_verdict(b"VirtualMac2,1\0"), Some(true));
        assert_eq!(model_verdict(b"VirtualMac2,1 \r\n\0"), Some(true));
        assert_eq!(model_verdict(b"MacBookPro18,3"), Some(false));
        assert_eq!(model_verdict(b"MacBookPro18,3\n"), Some(false));
        assert_eq!(model_verdict(b"VirtualMac2,10"), Some(true));
        assert_eq!(model_verdict(b"VirtualMac2,2"), Some(true));
        assert_eq!(model_verdict(b"VirtualMac"), Some(true));
        assert_eq!(model_verdict(b"virtualmac2,1"), Some(false));
        assert_eq!(model_verdict(b" VirtualMac2,1"), Some(false));
        assert_eq!(model_verdict(b"VirtualMac2,1\0extra"), Some(true));
        assert_eq!(model_verdict(b""), None);
        assert_eq!(model_verdict(b"\0 \r\n"), None);
    }

    /// 当前平台可判定时，返回的令牌必须能通过不透明谓词校验。
    #[test]
    fn probe_returns_verifiable_token_when_present() {
        if let Some(token) = hypervisor_present() {
            assert!(verify(token).is_ok());
        }
    }

    /// 非 macOS 平台没有实现，始终返回 `None`。
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn probe_returns_none_off_macos() {
        assert!(hypervisor_present().is_none());
    }

    /// macOS 上实际查询 sysctl；不要求宿主是物理机，仅校验令牌。
    #[cfg(target_os = "macos")]
    #[test]
    fn sysctl_probe_returns_verifiable_token() {
        if let Some(token) = hypervisor_present() {
            assert!(verify(token).is_ok());
        }
    }
}
