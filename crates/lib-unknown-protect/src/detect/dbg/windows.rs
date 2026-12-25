//! Windows 反调试探针。
//!
//! 函数通过零导入的 `resolve` 从已加载模块解析 Win32 / NT 导出，
//! 不产生导入表项；PEB 读取与硬件断点检查走原始 ABI。硬件断点探针在
//! x86_64 上通过 VEH 捕获自定义异常，读取异常上下文的调试寄存器。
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
#[cfg(target_arch = "x86_64")]
use lib_unknown_sys::os::win::veh::{self, ExceptionPointers, consts as veh_consts};
use lib_unknown_sys::resolve::resolve_now;

type Handle = *mut c_void;

type CurrentProcessFn = unsafe extern "system" fn() -> Handle;
type IsDbgFn = unsafe extern "system" fn() -> i32;
type RemoteDbgFn = unsafe extern "system" fn(Handle, *mut i32) -> i32;
type NtQueryFn = unsafe extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> i32;
#[cfg(target_arch = "x86_64")]
type RaiseExceptionFn = unsafe extern "system" fn(u32, u32, u32, *const usize);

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
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(pass));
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
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        core::ptr::null()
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
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(being_debugged == 0));
    Some(ret)
}

/// PEB `NtGlobalFlag` 中的调试位。
///
/// 仅 x86_64 / x86 提供实现（ARM64 的 `NtGlobalFlag` 偏移未在此确认，返回
/// `None`）。校验令牌为 `true` 表示未设置调试标志位。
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

/// 自定义可继续异常码（`0xE0000000` 应用保留区间内），仅用于读取异常上下文。
#[cfg(target_arch = "x86_64")]
const HARDWARE_BREAKPOINT_EXCEPTION_CODE: u32 = 0xE000_0001;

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

#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_BUSY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_CAPTURED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_OWNER_THREAD: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_GET_THREAD_ID: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_DR0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_DR1: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_DR2: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_DR3: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static HW_BP_PROBE_DR7: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// 异常回调中保存的调试寄存器状态。
#[cfg(target_arch = "x86_64")]
struct CapturedDebugRegisters {
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
    dr7: u64,
}

/// VEH 回调：仅过滤自定义异常码并保存上下文的调试寄存器。
///
/// 回调运行在异常派发上下文，只做原始只读访问与原子写，不分配、不加锁、
/// 不解析符号；匹配异常返回 `EXCEPTION_CONTINUE_EXECUTION` 使调用点继续执行，
/// 其余异常返回 `EXCEPTION_CONTINUE_SEARCH`。
#[cfg(target_arch = "x86_64")]
type GetCurrentThreadIdFn = unsafe extern "system" fn() -> u32;

#[cfg(target_arch = "x86_64")]
unsafe extern "system" fn hardware_breakpoint_veh(info: *mut ExceptionPointers) -> i32 {
    use core::sync::atomic::Ordering;

    if info.is_null() {
        return veh_consts::EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: 系统在回调期间保证 `info` 非空且指向有效的 EXCEPTION_POINTERS。
    let info = unsafe { &*info };
    if info.exception_record.is_null() {
        return veh_consts::EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: 非空 `exception_record` 在回调期间指向有效的 EXCEPTION_RECORD。
    let record = unsafe { &*info.exception_record };
    if record.exception_code != HARDWARE_BREAKPOINT_EXCEPTION_CODE
        || record.exception_flags & veh_consts::EXCEPTION_NONCONTINUABLE != 0
    {
        return veh_consts::EXCEPTION_CONTINUE_SEARCH;
    }
    // 仅接受本探针发起线程抛出的异常，避免吞掉其他线程/组件的同码异常。
    let get_tid_ptr = HW_BP_GET_THREAD_ID.load(Ordering::Acquire);
    if get_tid_ptr == 0 {
        return veh_consts::EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: 指针仅在探针激活期间由 resolve_now 得到的 GetCurrentThreadId 函数指针写入，
    // 读取前 owner 与指针均已发布；类型匹配 system ABI。
    let get_tid: GetCurrentThreadIdFn = unsafe { core::mem::transmute(get_tid_ptr) };
    // SAFETY: GetCurrentThreadId 无参数、线程安全且不分配。
    let current_tid = unsafe { get_tid() };
    if current_tid != HW_BP_PROBE_OWNER_THREAD.load(Ordering::Acquire) {
        return veh_consts::EXCEPTION_CONTINUE_SEARCH;
    }
    if info.context_record.is_null() {
        return veh_consts::EXCEPTION_CONTINUE_EXECUTION;
    }
    // SAFETY: 非空 `context_record` 在回调期间指向有效的 CONTEXT。
    let context = unsafe { &*info.context_record };
    // 先验证 ContextFlags 再读取调试寄存器字段，避免读取未保存/未初始化的值。
    if context.context_flags & CONTEXT_DEBUG_REGISTERS == CONTEXT_DEBUG_REGISTERS {
        HW_BP_PROBE_DR0.store(context.dr0, Ordering::Relaxed);
        HW_BP_PROBE_DR1.store(context.dr1, Ordering::Relaxed);
        HW_BP_PROBE_DR2.store(context.dr2, Ordering::Relaxed);
        HW_BP_PROBE_DR3.store(context.dr3, Ordering::Relaxed);
        HW_BP_PROBE_DR7.store(context.dr7, Ordering::Relaxed);
        HW_BP_PROBE_CAPTURED.store(true, Ordering::Release);
    }
    veh_consts::EXCEPTION_CONTINUE_EXECUTION
}

/// 并发探测保护：同一时刻只允许一个线程使用全局调试寄存器捕获槽。
#[cfg(target_arch = "x86_64")]
struct HardwareBreakpointProbeGuard;

#[cfg(target_arch = "x86_64")]
impl Drop for HardwareBreakpointProbeGuard {
    #[poly]
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;

        HW_BP_PROBE_BUSY.store(false, Ordering::Release);
    }
}

/// VEH 注册句柄的 RAII 守卫：任意返回/早退路径都尝试卸载，避免永久残留处理器。
#[cfg(target_arch = "x86_64")]
struct VehGuard {
    handle: *mut c_void,
}

#[cfg(target_arch = "x86_64")]
impl VehGuard {
    #[poly]
    fn remove(mut self) -> bool {
        // SAFETY: `handle` 来自成功的 add 调用且本函数只调用一次；调用后置空
        // 避免 Drop 重复卸载。
        let ok = unsafe { veh::remove_vectored_exception_handler(self.handle) }.is_ok();
        self.handle = core::ptr::null_mut();
        ok
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for VehGuard {
    #[poly]
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `handle` 来自成功的 add 调用且尚未卸载。
            let _ = unsafe { veh::remove_vectored_exception_handler(self.handle) };
        }
    }
}

/// 安装 VEH、触发自定义异常并读取捕获的调试寄存器。
#[cfg(target_arch = "x86_64")]
#[poly]
fn probe_hardware_breakpoints() -> Option<bool> {
    use core::sync::atomic::Ordering;

    let name_bytes = hide_bytes!(b"RaiseException\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: `RaiseExceptionFn` 与 kernel32!RaiseException 的 system ABI 签名一致。
    let raise_exception: RaiseExceptionFn = unsafe { resolve_now(name) }?;
    let tid_name = hide_bytes!(b"GetCurrentThreadId\0");
    let tid_cstr = CStr::from_bytes_with_nul(&tid_name).ok()?;
    // SAFETY: `GetCurrentThreadIdFn` 与 kernel32!GetCurrentThreadId 的 system ABI 一致。
    let get_tid: GetCurrentThreadIdFn = unsafe { resolve_now(tid_cstr) }?;

    if HW_BP_PROBE_BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return None;
    }
    let _busy = HardwareBreakpointProbeGuard;

    HW_BP_PROBE_CAPTURED.store(false, Ordering::Relaxed);
    HW_BP_PROBE_DR0.store(0, Ordering::Relaxed);
    HW_BP_PROBE_DR1.store(0, Ordering::Relaxed);
    HW_BP_PROBE_DR2.store(0, Ordering::Relaxed);
    HW_BP_PROBE_DR3.store(0, Ordering::Relaxed);
    HW_BP_PROBE_DR7.store(0, Ordering::Relaxed);
    // SAFETY: GetCurrentThreadId 无参数且线程安全。
    let owner_tid = unsafe { get_tid() };
    HW_BP_PROBE_OWNER_THREAD.store(owner_tid, Ordering::Relaxed);
    HW_BP_GET_THREAD_ID.store(get_tid as usize, Ordering::Release);

    // SAFETY: 回调使用 system ABI、签名与 VectoredExceptionHandlerFn 一致，
    // 且只执行原子写与只读结构访问，满足 VEH 回调的异步安全约束。
    let Ok(handle) =
        (unsafe { veh::add_vectored_exception_handler(true, hardware_breakpoint_veh) })
    else {
        HW_BP_GET_THREAD_ID.store(0, Ordering::Release);
        HW_BP_PROBE_OWNER_THREAD.store(0, Ordering::Relaxed);
        return None;
    };
    let guard = VehGuard { handle };

    // SAFETY: 自定义异常码不带 EXCEPTION_NONCONTINUABLE，参数个数为 0 且参数
    // 指针为空；匹配异常的 VEH 回调返回 EXCEPTION_CONTINUE_EXECUTION，使本调用
    // 点继续执行而不是再次抛出异常。
    unsafe {
        raise_exception(HARDWARE_BREAKPOINT_EXCEPTION_CODE, 0, 0, core::ptr::null());
    }

    let removed = guard.remove();
    HW_BP_GET_THREAD_ID.store(0, Ordering::Release);
    HW_BP_PROBE_OWNER_THREAD.store(0, Ordering::Relaxed);
    if !removed {
        return None;
    }
    if !HW_BP_PROBE_CAPTURED.swap(false, Ordering::Acquire) {
        return None;
    }
    let registers = CapturedDebugRegisters {
        dr0: HW_BP_PROBE_DR0.load(Ordering::Relaxed),
        dr1: HW_BP_PROBE_DR1.load(Ordering::Relaxed),
        dr2: HW_BP_PROBE_DR2.load(Ordering::Relaxed),
        dr3: HW_BP_PROBE_DR3.load(Ordering::Relaxed),
        dr7: HW_BP_PROBE_DR7.load(Ordering::Relaxed),
    };
    Some(hardware_breakpoint_verdict(
        registers.dr0,
        registers.dr1,
        registers.dr2,
        registers.dr3,
        registers.dr7,
    ))
}

/// 通过 VEH + `RaiseException` 检查硬件断点调试寄存器。
///
/// 仅 x86_64 Windows 实现：解析 `kernel32!RaiseException`，安装 VEH 并触发自定义
/// 异常码 `0xE000_0001`，在回调中从异常上下文读取 `DR0`–`DR3`、`DR6`、`DR7`，
/// 返回 `EXCEPTION_CONTINUE_EXECUTION` 后移除 VEH。`DR0`–`DR3` 任一非零或
/// `DR7` 低 8 位（`L0`/`G0`–`L3`/`G3`）任一使能位被置位即命中风险。
/// 其它 Windows 架构（x86 / ARM64）不提供该探针，返回 `None`；VEH 无法安装、
/// 异常未被捕获或卸载失败时同样返回 `None`。
///
/// 校验令牌为 `true` 表示未发现硬件断点。
#[poly]
pub fn hardware_breakpoints() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let pass = probe_hardware_breakpoints()?;
        let mut ret = opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(pass));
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

    #[cfg(windows)]
    #[test]
    fn windows_probes_return_verifiable_tokens() {
        let probes: [(&str, Option<u64>); 8] = [
            ("is_debugger_present", is_debugger_present()),
            ("remote_debugger_present", remote_debugger_present()),
            ("debug_port", debug_port()),
            ("debug_object", debug_object()),
            ("debug_flags", debug_flags()),
            ("peb_being_debugged", peb_being_debugged()),
            ("peb_nt_global_flag", peb_nt_global_flag()),
            ("hardware_breakpoints", hardware_breakpoints()),
        ];
        for (name, token) in probes {
            if let Some(token) = token {
                assert!(verify(token).is_ok(), "{name} token must verify");
            }
        }
    }

    #[cfg(windows)]
    #[ignore = "requires a clean native Windows environment without debugger/Wine"]
    #[test]
    fn windows_probes_pass_in_clean_native_environment() {
        let probes: [(&str, Option<u64>); 8] = [
            ("is_debugger_present", is_debugger_present()),
            ("remote_debugger_present", remote_debugger_present()),
            ("debug_port", debug_port()),
            ("debug_object", debug_object()),
            ("debug_flags", debug_flags()),
            ("peb_being_debugged", peb_being_debugged()),
            ("peb_nt_global_flag", peb_nt_global_flag()),
            ("hardware_breakpoints", hardware_breakpoints()),
        ];
        let mut decided = 0usize;
        for (name, token) in probes {
            if let Some(token) = token {
                let verified = verify(token).unwrap_or_else(|_| panic!("{name} token must verify"));
                assert!(verified.0, "{name} must pass in a clean environment");
                decided += 1;
            }
        }
        assert!(decided > 0);
    }
}
