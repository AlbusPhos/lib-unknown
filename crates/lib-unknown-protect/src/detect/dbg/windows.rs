// SPDX-License-Identifier: MPL-2.0

//! Windows 反调试探针。
//!
//! 函数通过零导入的 `resolve` 从已加载模块解析 Win32 / NT 导出，
//! 不产生导入表项；PEB 读取与硬件断点检查走原始 ABI。硬件断点探针在
//! x86_64 上通过 `ntdll!NtGetContextThread` 读取当前线程上下文的调试寄存器。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。

use core::ffi::{CStr, c_void};
use core::mem::size_of;

use lib_unknown_hide::hide_bytes;
use lib_unknown_lock::OnceLock;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::win::handle as win_handle;
#[cfg(target_arch = "x86_64")]
use lib_unknown_sys::os::win::veh::Context;
use lib_unknown_sys::resolve::resolve_now;

type Handle = *mut c_void;

type CurrentProcessFn = unsafe extern "system" fn() -> Handle;
type IsDbgFn = unsafe extern "system" fn() -> i32;
type RemoteDbgFn = unsafe extern "system" fn(Handle, *mut i32) -> i32;
type NtQueryFn = unsafe extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> i32;
#[cfg(target_arch = "x86_64")]
type GetCurrentThreadFn = unsafe extern "system" fn() -> Handle;
#[cfg(target_arch = "x86_64")]
type NtGetContextThreadFn = unsafe extern "system" fn(Handle, *mut Context) -> i32;

struct Api {
    current_process: Option<CurrentProcessFn>,
    is_debugger: Option<IsDbgFn>,
    remote_debugger: Option<RemoteDbgFn>,
    nt_query: Option<NtQueryFn>,
}

/// 解析一个隐藏的导出名。
///
/// # Safety
///
/// 调用方必须保证 `name` 指向的目标函数签名与 `T` 完全一致。
#[poly]
unsafe fn resolve_hidden<T: Copy>(name: &[u8]) -> Option<T> {
    // 所有调用方都传入函数指针类型：大小必须与指针一致，否则 `resolve` 的
    // 指针写回会被截断 / 越界。
    debug_assert_eq!(size_of::<T>(), size_of::<*const ()>());
    let name = CStr::from_bytes_with_nul(name).ok()?;
    // SAFETY: 由调用方保证签名匹配；名称已校验为 NUL 结尾 C 字符串。
    unsafe { resolve_now(name) }
}

#[poly]
fn api() -> Option<&'static Api> {
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(api) = API.get() {
        return Some(api);
    }
    // 仅从已加载模块解析（resolve_now），避免在 OnceLock 初始化中触发
    // LoadLibrary/DllMain 与 spin 死锁；只有全部必需导出成功才缓存，失败可重试。
    let current_process =
        unsafe { resolve_hidden::<CurrentProcessFn>(&hide_bytes!(b"GetCurrentProcess\0")) }?;
    let is_debugger = unsafe { resolve_hidden::<IsDbgFn>(&hide_bytes!(b"IsDebuggerPresent\0")) }?;
    let remote_debugger =
        unsafe { resolve_hidden::<RemoteDbgFn>(&hide_bytes!(b"CheckRemoteDebuggerPresent\0")) }?;
    let nt_query =
        unsafe { resolve_hidden::<NtQueryFn>(&hide_bytes!(b"NtQueryInformationProcess\0")) }?;
    let api = Api {
        current_process: Some(current_process),
        is_debugger: Some(is_debugger),
        remote_debugger: Some(remote_debugger),
        nt_query: Some(nt_query),
    };
    let _ = API.set(api);
    API.get()
}

/// 查询当前进程信息类，返回原始 NTSTATUS 与输出缓冲区。
///
/// # Safety
///
/// `T` 必须是 `info_class` 对应的原生结构布局（或其中更小的 POD 前缀）。
#[poly]
unsafe fn query_process_info_raw<T: Default>(api: &Api, info_class: u32) -> Option<(i32, T)> {
    let get_current = api.current_process?;
    let nt_query = api.nt_query?;
    let mut value = T::default();
    // SAFETY: `value` 是有效的可写 `T`，长度由 `size_of::<T>()` 给出；
    // 调用方保证 `T` 与 `info_class` 的原生布局兼容。
    let status = unsafe {
        nt_query(
            get_current(),
            info_class,
            (&mut value as *mut T).cast(),
            size_of::<T>() as u32,
            core::ptr::null_mut(),
        )
    };
    Some((status, value))
}

/// 查询当前进程信息类，仅在 `STATUS_SUCCESS` 时返回输出。
///
/// # Safety
///
/// `T` 必须是 `info_class` 对应的原生结构布局（或其中更小的 POD 前缀）。
#[poly]
unsafe fn query_process_info<T: Default>(api: &Api, info_class: u32) -> Option<T> {
    // SAFETY: `T` 与 `info_class` 的原生布局兼容由调用方保证。
    let (status, value) = unsafe { query_process_info_raw(api, info_class)? };
    (status == 0).then_some(value)
}

const PROCESS_DEBUG_PORT: u32 = 7;
const PROCESS_DEBUG_OBJECT_HANDLE: u32 = 30;
const PROCESS_DEBUG_FLAGS: u32 = 31;

/// 未调试进程查询 `ProcessDebugObjectHandle` 时的 NTSTATUS。
const STATUS_PORT_NOT_SET: i32 = 0xC000_0353u32 as i32;

/// 判定 `NtQueryInformationProcess(ProcessDebugObjectHandle)` 的结果。
///
/// - `STATUS_SUCCESS`：句柄为空表示无调试对象（`Some(true)`），非空表示存在
///   调试对象（`Some(false)`）；
/// - `STATUS_PORT_NOT_SET`：内核报告无调试对象（`Some(true)`）；
/// - 其它 NTSTATUS：无法判定（`None`）。
#[poly]
fn debug_object_verdict(status: i32, handle_non_null: bool) -> Option<bool> {
    if status == 0 {
        Some(!handle_non_null)
    } else if status == STATUS_PORT_NOT_SET {
        Some(true)
    } else {
        None
    }
}

/// `IsDebuggerPresent`。
///
/// 校验令牌为 `true` 表示未检测到调试器。
#[poly]
pub fn is_debugger_present() -> Option<u64> {
    let api = api()?;
    let is_debugger = api.is_debugger?;
    // SAFETY: 函数指针来自已加载模块的有效导出。
    let present = unsafe { is_debugger() != 0 };
    Some(crate::step_token(
        !present,
        crate::scores::DBG_IS_DEBUGGER_PRESENT,
    ))
}

/// `CheckRemoteDebuggerPresent(GetCurrentProcess(), ...)`。
///
/// 校验令牌为 `true` 表示未检测到远程调试器。
#[poly]
pub fn remote_debugger_present() -> Option<u64> {
    let api = api()?;
    let get_current = api.current_process?;
    let check_remote = api.remote_debugger?;
    let mut being_debugged: i32 = 0;
    // SAFETY: 句柄为当前进程伪句柄，输出指针指向本栈帧上的有效 i32。
    let ok = unsafe { check_remote(get_current(), &mut being_debugged) };
    (ok != 0).then(|| {
        crate::step_token(
            being_debugged == 0,
            crate::scores::DBG_REMOTE_DEBUGGER_PRESENT,
        )
    })
}

/// `NtQueryInformationProcess(ProcessDebugPort)`。
///
/// 校验令牌为 `true` 表示调试端口为 0。
#[poly]
pub fn debug_port() -> Option<u64> {
    let api = api()?;
    // SAFETY: ProcessDebugPort 的原生类型为 ULONG_PTR（usize）。
    let port: usize = unsafe { query_process_info(api, PROCESS_DEBUG_PORT)? };
    Some(crate::step_token(port == 0, crate::scores::DBG_DEBUG_PORT))
}

/// `NtQueryInformationProcess(ProcessDebugObjectHandle)`。
///
/// 未调试进程通常返回 `STATUS_PORT_NOT_SET`（无调试对象）；若内核通过
/// `ObOpenObjectByPointer` 在当前进程句柄表中打开了调试对象句柄，则返回
/// `STATUS_SUCCESS` 与非空句柄。句柄所有权归调用方，因此判定前立即
/// `CloseHandle`；这只关闭本探针的引用，不会影响调试器持有的引用或调试会话。
///
/// 校验令牌为 `true` 表示不存在调试对象（句柄为空或 `STATUS_PORT_NOT_SET`）；
/// 其它 NTSTATUS 返回 `None`。
#[poly]
pub fn debug_object() -> Option<u64> {
    let api = api()?;
    // SAFETY: ProcessDebugObjectHandle 的原生类型为 HANDLE（指针）；
    // 输出写入本栈帧上的可写指针变量，长度与指针类型一致。
    let (status, handle) =
        unsafe { query_process_info_raw::<*mut c_void>(api, PROCESS_DEBUG_OBJECT_HANDLE)? };
    let handle_non_null = !handle.is_null();
    let owned_handle = status == 0 && handle_non_null;
    if owned_handle {
        // SAFETY: 仅在 STATUS_SUCCESS 且句柄非空时关闭由本探针打开的引用。
        let _ = win_handle::close(win_handle::Handle::from_raw(handle));
    }
    let pass = debug_object_verdict(status, owned_handle)?;
    Some(crate::step_token(pass, crate::scores::DBG_DEBUG_OBJECT))
}

/// `NtQueryInformationProcess(ProcessDebugFlags)`。
///
/// 该信息类返回 `BeingDebugged` 的反值：`0` 表示正在被调试。
/// 校验令牌为 `true` 表示 `flags != 0`（未被调试）。
#[poly]
pub fn debug_flags() -> Option<u64> {
    let api = api()?;
    // SAFETY: ProcessDebugFlags 的原生类型为 ULONG（u32）。
    let flags: u32 = unsafe { query_process_info(api, PROCESS_DEBUG_FLAGS)? };
    Some(crate::step_token(
        flags != 0,
        crate::scores::DBG_DEBUG_FLAGS,
    ))
}

#[cfg(target_arch = "x86_64")]
const NT_GLOBAL_FLAG_OFFSET: usize = 0xBC;
#[cfg(target_arch = "x86")]
const NT_GLOBAL_FLAG_OFFSET: usize = 0x68;
/// `FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS`。
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const DEBUG_GLOBAL_FLAGS: u32 = 0x70;

/// 读取当前线程的 PEB 指针。
///
/// Windows x86_64 / x86 通过段寄存器读取，ARM64 通过 `x18`（TEB）偏移 `0x60`
/// 读取；其它 Windows 架构返回空指针。
///
/// # Safety
///
/// 依赖当前进程已初始化 TEB/PEB；在 Windows 用户态正常执行时成立。
#[poly]
unsafe fn peb_ptr() -> *const u8 {
    #[cfg(target_arch = "x86_64")]
    {
        let peb: usize;
        // SAFETY: gs:[0x60] 在当前进程上下文中恒指向有效 PEB。
        unsafe {
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
        }
        peb as *const u8
    }
    #[cfg(target_arch = "x86")]
    {
        let peb: usize;
        // SAFETY: fs:[0x30] 在当前进程上下文中恒指向有效 PEB。
        unsafe {
            core::arch::asm!("mov {}, fs:[0x30]", out(reg) peb, options(nostack, preserves_flags));
        }
        peb as *const u8
    }
    #[cfg(target_arch = "aarch64")]
    {
        let peb: usize;
        // SAFETY: Windows ARM64 ABI 下 `x18` 指向当前线程 TEB，偏移 `0x60` 为 PEB*。
        unsafe {
            core::arch::asm!("ldr {}, [x18, #0x60]", out(reg) peb, options(nostack, pure, readonly));
        }
        peb as *const u8
    }
}

/// PEB `BeingDebugged` 字节。
///
/// 支持 x86_64 / x86 / ARM64；校验令牌为 `true` 表示 `BeingDebugged == 0`。
#[poly]
pub fn peb_being_debugged() -> Option<u64> {
    // SAFETY: peb_ptr 在当前进程内有效，偏移 2 为 BeingDebugged。
    let peb = unsafe { peb_ptr() };
    if peb.is_null() {
        return None;
    }
    // SAFETY: 同上；读取单个字节。
    let being_debugged = unsafe { *peb.add(2) };
    Some(crate::step_token(
        being_debugged == 0,
        crate::scores::DBG_PEB_BEING_DEBUGGED,
    ))
}

/// PEB `NtGlobalFlag` 中的调试位。
///
/// 仅 Windows x86_64 / x86 编译；校验令牌为 `true` 表示未设置调试标志位。
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[poly]
pub fn peb_nt_global_flag() -> Option<u64> {
    // SAFETY: peb_ptr 在当前进程内有效。
    let peb = unsafe { peb_ptr() };
    if peb.is_null() {
        return None;
    }
    // SAFETY: NtGlobalFlag 是 PEB 内的 u32，可能未对齐。
    let flag = unsafe { core::ptr::read_unaligned(peb.add(NT_GLOBAL_FLAG_OFFSET) as *const u32) };
    Some(crate::step_token(
        flag & DEBUG_GLOBAL_FLAGS == 0,
        crate::scores::DBG_PEB_NT_GLOBAL_FLAG,
    ))
}

/// x86_64 `CONTEXT.ContextFlags` 中的调试寄存器有效位
/// （`CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS`）。
#[cfg(target_arch = "x86_64")]
const CONTEXT_DEBUG_REGISTERS: u32 = 0x0010_0010;

/// `DR7` 低 8 位：`L0`/`G0`–`L3`/`G3` 硬件断点使能位掩码。
#[cfg(target_arch = "x86_64")]
const DR7_ENABLE_MASK: u64 = 0xFF;

/// 判定调试寄存器是否表明未设置硬件断点（`true` 表示通过）。
///
/// `DR0`–`DR3` 任一非零（断点地址已设置），或 `DR7` 低 8 位任一使能位
/// （`L0`/`G0`–`L3`/`G3`）被置位，即视为存在硬件断点风险。
#[cfg(target_arch = "x86_64")]
#[poly]
fn hardware_breakpoint_verdict(dr0: u64, dr1: u64, dr2: u64, dr3: u64, dr7: u64) -> bool {
    dr0 == 0 && dr1 == 0 && dr2 == 0 && dr3 == 0 && (dr7 & DR7_ENABLE_MASK) == 0
}

/// 通过 `ntdll!NtGetContextThread` 读取当前线程的调试寄存器。
///
/// 不依赖异常上下文（`RtlCaptureContext` 默认不保存调试寄存器），每次调用
/// 使用独立栈上 `Context`，无全局共享状态，可安全并发调用。任一隐藏导出
/// 解析失败、系统调用返回失败或返回的 `ContextFlags` 未包含调试寄存器位时
/// 返回 `None`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn probe_hardware_breakpoints() -> Option<bool> {
    let name_bytes = hide_bytes!(b"NtGetContextThread\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: `NtGetContextThreadFn` 与 ntdll!NtGetContextThread 的 system ABI 一致。
    let nt_get_context: NtGetContextThreadFn = unsafe { resolve_now(name) }?;
    let thread_name_bytes = hide_bytes!(b"GetCurrentThread\0");
    let thread_name = CStr::from_bytes_with_nul(&thread_name_bytes).ok()?;
    // SAFETY: `GetCurrentThreadFn` 与 kernel32!GetCurrentThread 的 system ABI 一致。
    let get_current_thread: GetCurrentThreadFn = unsafe { resolve_now(thread_name) }?;
    // SAFETY: `Context` 是纯 C 布局 POD 结构，全零位模式有效。
    let mut context: Context = unsafe { core::mem::zeroed() };
    context.context_flags = CONTEXT_DEBUG_REGISTERS;
    // SAFETY: `get_current_thread` 返回当前线程伪句柄；`context` 对齐且为完整
    // 的 `Context` 可写缓冲，类型与 `NtGetContextThread` 的 `PCONTEXT` 参数匹配。
    let status = unsafe { nt_get_context(get_current_thread(), &mut context) };
    if status < 0 {
        return None;
    }
    if context.context_flags & CONTEXT_DEBUG_REGISTERS != CONTEXT_DEBUG_REGISTERS {
        return None;
    }
    Some(hardware_breakpoint_verdict(
        context.dr0,
        context.dr1,
        context.dr2,
        context.dr3,
        context.dr7,
    ))
}

/// 通过 `ntdll!NtGetContextThread` 检查当前线程的硬件断点调试寄存器。
///
/// 仅 Windows x86_64 编译：解析 `ntdll!NtGetContextThread` 与
/// `kernel32!GetCurrentThread`，以 `CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS`
/// 读取当前线程的 `DR0`–`DR3`、`DR7`。`DR0`–`DR3` 任一非零或 `DR7` 低 8 位
/// （`L0`/`G0`–`L3`/`G3`）任一使能位被置位即命中风险；导出解析失败、系统
/// 调用失败或上下文未包含调试寄存器时返回 `None`。
///
/// 校验令牌为 `true` 表示未发现硬件断点。
/// 校验令牌为 `true` 表示未发现硬件断点。
#[cfg(target_arch = "x86_64")]
#[poly]
pub fn hardware_breakpoints() -> Option<u64> {
    let pass = probe_hardware_breakpoints()?;
    Some(crate::step_token(
        pass,
        crate::scores::DBG_HARDWARE_BREAKPOINTS,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// `ProcessDebugObjectHandle` 的 NTSTATUS 与句柄空值判定。
    #[test]
    fn debug_object_verdict_matches_ntstatus_semantics() {
        assert_eq!(STATUS_PORT_NOT_SET, -1_073_740_973);
        assert_eq!(debug_object_verdict(0, false), Some(true));
        assert_eq!(debug_object_verdict(0, true), Some(false));
        assert_eq!(debug_object_verdict(STATUS_PORT_NOT_SET, false), Some(true));
        assert_eq!(debug_object_verdict(STATUS_PORT_NOT_SET, true), Some(true));
        assert_eq!(debug_object_verdict(0xC000_0001u32 as i32, false), None);
        assert_eq!(debug_object_verdict(i32::MIN, true), None);
    }

    /// 调试寄存器任一地址或 `DR7` 使能位被设置均视为风险。
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn hardware_breakpoint_verdict_detects_debug_registers() {
        assert!(hardware_breakpoint_verdict(0, 0, 0, 0, 0));
        assert!(hardware_breakpoint_verdict(0, 0, 0, 0, 0x400));

        assert!(!hardware_breakpoint_verdict(0x1000, 0, 0, 0, 0));
        assert!(!hardware_breakpoint_verdict(0, 0x2000, 0, 0, 0));
        assert!(!hardware_breakpoint_verdict(0, 0, 0x3000, 0, 0));
        assert!(!hardware_breakpoint_verdict(0, 0, 0, 0x4000, 0));

        for enable_bit in 0..8 {
            assert!(
                !hardware_breakpoint_verdict(0, 0, 0, 0, 1u64 << enable_bit),
                "DR7 enable bit {enable_bit} must be detected"
            );
        }
        assert!(hardware_breakpoint_verdict(0, 0, 0, 0, 0xFFFF_FF00));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn debug_context_flags_and_layout_match_windows_abi() {
        assert_eq!(CONTEXT_DEBUG_REGISTERS, 0x0010_0010);
        assert_eq!(core::mem::size_of::<Context>(), 1232);
        assert_eq!(core::mem::align_of::<Context>(), 16);
    }

    /// 当前 Windows 架构上实际编译的探针集合。
    fn windows_probe_results() -> alloc::vec::Vec<(&'static str, Option<u64>)> {
        #[allow(unused_mut)]
        let mut probes = alloc::vec![
            ("is_debugger_present", is_debugger_present()),
            ("remote_debugger_present", remote_debugger_present()),
            ("debug_port", debug_port()),
            ("debug_object", debug_object()),
            ("debug_flags", debug_flags()),
            ("peb_being_debugged", peb_being_debugged()),
        ];
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        probes.push(("peb_nt_global_flag", peb_nt_global_flag()));
        #[cfg(target_arch = "x86_64")]
        probes.push(("hardware_breakpoints", hardware_breakpoints()));
        probes
    }

    #[cfg(windows)]
    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_windows_probes_return_verifiable_tokens() {
        for (name, token) in windows_probe_results() {
            if let Some(token) = token {
                let (pass, (_, score)) =
                    verify(token).unwrap_or_else(|_| panic!("{name} token must verify"));
                if !pass {
                    assert!(score > 0, "{name} risk token must carry a positive score");
                }
            }
        }
    }

    #[cfg(windows)]
    #[ignore = "requires a clean native Windows environment without debugger/Wine"]
    #[test]
    fn windows_probes_pass_in_clean_native_environment() {
        let mut decided = 0usize;
        for (name, token) in windows_probe_results() {
            if let Some(token) = token {
                let verified = verify(token).unwrap_or_else(|_| panic!("{name} token must verify"));
                assert!(verified.0, "{name} must pass in a clean environment");
                decided += 1;
            }
        }
        assert!(decided > 0);
    }
}
