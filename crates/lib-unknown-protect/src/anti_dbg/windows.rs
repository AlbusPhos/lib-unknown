//! Windows 反调试探针。
//!
//! 函数通过零导入的 `resolve` 从已加载模块解析 Win32 / NT 导出，
//! 不产生导入表项；PEB 读取与硬件断点检查走原始 ABI。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。

use core::ffi::{CStr, c_void};
use core::mem::size_of;

use lib_unknown_hide::hide_bytes;
use lib_unknown_lock::OnceLock;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::win::handle as win_handle;
use lib_unknown_sys::resolve::resolve;

type Handle = *mut c_void;

type CurrentProcessFn = unsafe extern "system" fn() -> Handle;
#[cfg(target_arch = "x86_64")]
type CurrentThreadFn = unsafe extern "system" fn() -> Handle;
type IsDbgFn = unsafe extern "system" fn() -> i32;
type RemoteDbgFn = unsafe extern "system" fn(Handle, *mut i32) -> i32;
type NtQueryFn = unsafe extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> i32;
#[cfg(target_arch = "x86_64")]
type ThreadCtxFn = unsafe extern "system" fn(Handle, *mut c_void) -> i32;

struct Api {
    current_process: Option<CurrentProcessFn>,
    /// 仅 x86_64 的硬件断点探针使用。
    #[cfg(target_arch = "x86_64")]
    current_thread: Option<CurrentThreadFn>,
    is_debugger: Option<IsDbgFn>,
    remote_debugger: Option<RemoteDbgFn>,
    nt_query: Option<NtQueryFn>,
    /// 仅 x86_64 的硬件断点探针使用。
    #[cfg(target_arch = "x86_64")]
    thread_context: Option<ThreadCtxFn>,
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
    unsafe { resolve(name) }
}

#[poly]
fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    // SAFETY: 仅在已加载模块中解析稳定导出；函数签名由各字段类型保证。
    API.call_once(|| unsafe {
        Some(Api {
            current_process: resolve_hidden(&hide_bytes!(b"GetCurrentProcess\0")),
            #[cfg(target_arch = "x86_64")]
            current_thread: resolve_hidden(&hide_bytes!(b"GetCurrentThread\0")),
            is_debugger: resolve_hidden(&hide_bytes!(b"IsDebuggerPresent\0")),
            remote_debugger: resolve_hidden(&hide_bytes!(b"CheckRemoteDebuggerPresent\0")),
            nt_query: resolve_hidden(&hide_bytes!(b"NtQueryInformationProcess\0")),
            #[cfg(target_arch = "x86_64")]
            thread_context: resolve_hidden(&hide_bytes!(b"GetThreadContext\0")),
        })
    })
    .as_ref()
}

/// 查询当前进程信息类。
///
/// # Safety
///
/// `T` 必须是 `info_class` 对应的原生结构布局（或其中更小的 POD 前缀）。
#[poly]
unsafe fn query_process_info<T: Default>(api: &Api, info_class: u32) -> Option<T> {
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
    (status == 0).then_some(value)
}

const PROCESS_DEBUG_PORT: u32 = 7;
const PROCESS_DEBUG_OBJECT_HANDLE: u32 = 30;
const PROCESS_DEBUG_FLAGS: u32 = 31;

/// `IsDebuggerPresent`。
///
/// 校验令牌为 `true` 表示未检测到调试器。
#[poly]
pub fn is_debugger_present() -> Option<u64> {
    let api = api()?;
    let is_debugger = api.is_debugger?;
    // SAFETY: 函数指针来自已加载模块的有效导出。
    let present = unsafe { is_debugger() != 0 };
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(!present));
    Some(ret)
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
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(being_debugged == 0));
        ret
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
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(port == 0));
    Some(ret)
}

/// `NtQueryInformationProcess(ProcessDebugObjectHandle)`。
///
/// 内核通过 `ObOpenObjectByPointer` 在当前进程句柄表中打开调试对象句柄，
/// 所有权归调用方，因此判定后立即 `CloseHandle`；这只关闭本探针的引用，
/// 不会影响调试器持有的引用或调试会话本身。
///
/// 校验令牌为 `true` 表示调试对象句柄为空。
#[poly]
pub fn debug_object() -> Option<u64> {
    let api = api()?;
    // SAFETY: ProcessDebugObjectHandle 的原生类型为 HANDLE（指针）。
    let handle: *mut c_void = unsafe { query_process_info(api, PROCESS_DEBUG_OBJECT_HANDLE)? };
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(handle.is_null()));
    if !handle.is_null() {
        // SAFETY: 非空句柄由 NtQueryInformationProcess 在当前进程句柄表中打开，
        // 所有权归调用方；CloseHandle 只关闭本探针的引用。
        let _ = win_handle::close(win_handle::Handle::from_raw(handle));
    }
    Some(ret)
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
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(flags != 0));
    Some(ret)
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
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        core::ptr::null()
    }
}

/// PEB `BeingDebugged` 字节。
///
/// 校验令牌为 `true` 表示 `BeingDebugged == 0`。
#[poly]
pub fn peb_being_debugged() -> Option<u64> {
    // SAFETY: peb_ptr 在当前进程内有效，偏移 2 为 BeingDebugged。
    let peb = unsafe { peb_ptr() };
    if peb.is_null() {
        return None;
    }
    // SAFETY: 同上；读取单个字节。
    let being_debugged = unsafe { *peb.add(2) };
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(being_debugged == 0));
    Some(ret)
}

/// PEB `NtGlobalFlag` 中的调试位。
///
/// 校验令牌为 `true` 表示未设置调试标志位。
#[poly]
pub fn peb_nt_global_flag() -> Option<u64> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        None
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // SAFETY: peb_ptr 在当前进程内有效。
        let peb = unsafe { peb_ptr() };
        if peb.is_null() {
            return None;
        }
        // SAFETY: NtGlobalFlag 是 PEB 内的 u32，可能未对齐。
        let flag =
            unsafe { core::ptr::read_unaligned(peb.add(NT_GLOBAL_FLAG_OFFSET) as *const u32) };
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(flag & DEBUG_GLOBAL_FLAGS == 0));
        Some(ret)
    }
}

/// `CONTEXT` 的调试寄存器前缀（x86_64）。
///
/// 显式 `align(16)` 与 Windows `CONTEXT` 的对齐要求一致（`M128A` 字段为 16 字节对齐）。
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
#[allow(dead_code)] // 仅用于对齐调试寄存器偏移，其余字段不读取。
struct Context64 {
    p1_home: u64,
    p2_home: u64,
    p3_home: u64,
    p4_home: u64,
    p5_home: u64,
    p6_home: u64,
    context_flags: u32,
    mx_csr: u32,
    seg_cs: u16,
    seg_ds: u16,
    seg_es: u16,
    seg_fs: u16,
    seg_gs: u16,
    seg_ss: u16,
    eflags: u32,
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
    dr6: u64,
    dr7: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rbx: u64,
    rsp: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    anonymous: [u64; 64],
    vector_register: [u128; 26],
    vector_control: u64,
    debug_control: u64,
    last_branch_to_rip: u64,
    last_branch_from_rip: u64,
    last_exception_to_rip: u64,
    last_exception_from_rip: u64,
}

/// 硬件断点（调试寄存器 `DR0`–`DR3` 非零）。
///
/// 校验令牌为 `true` 表示四个调试地址寄存器均为 0。
#[poly]
pub fn hardware_breakpoints() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let api = api()?;
        let get_current_thread = api.current_thread?;
        let get_thread_context = api.thread_context?;
        // SAFETY: Context64 全为整数 / 数组字段，零值是有效位模式。
        let mut context: Context64 = unsafe { core::mem::zeroed() };
        context.context_flags = 0x100010; // CONTEXT_DEBUG_REGISTERS
        // SAFETY: 当前线程伪句柄有效，context 为本栈帧上足够大的可写缓冲。
        let ok = unsafe {
            get_thread_context(
                get_current_thread(),
                (&mut context as *mut Context64).cast(),
            )
        };
        if ok == 0 {
            return None;
        }
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(context.dr0 == 0));
        crate::merge_token(&mut ret, crate::step_token(context.dr1 == 0));
        crate::merge_token(&mut ret, crate::step_token(context.dr2 == 0));
        crate::merge_token(&mut ret, crate::step_token(context.dr3 == 0));
        Some(ret)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[cfg(windows)]
    #[test]
    fn windows_probes_return_verifiable_tokens() {
        for token in [
            is_debugger_present(),
            remote_debugger_present(),
            debug_port(),
            debug_object(),
            debug_flags(),
            peb_being_debugged(),
            peb_nt_global_flag(),
            hardware_breakpoints(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(verify(token).is_ok());
        }
        assert!(verify(is_debugger_present().unwrap()).unwrap().0);
        assert!(verify(peb_being_debugged().unwrap()).unwrap().0);
    }
}
