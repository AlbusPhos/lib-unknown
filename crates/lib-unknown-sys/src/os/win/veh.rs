// SPDX-License-Identifier: MPL-2.0

//! Windows Vectored Exception Handler（VEH）低层封装。
//!
//! 通过 [`crate::resolve`] 零导入解析 `kernel32!AddVectoredExceptionHandler` 与
//! `RemoveVectoredExceptionHandler`，不依赖 IAT 或 `unsafe extern "system"`
//! 链接声明。本模块只提供原始安装/卸载接口与系统 ABI 结构布局：
//!
//! - 不自动过滤异常码、不管理处理器链（Windows 自身维护 VEH 链，回调返回
//!   [`consts::EXCEPTION_CONTINUE_SEARCH`] 即交给后续 VEH/SEH/未处理异常过滤器）；
//! - 不自动解析回调内使用的其它 API——回调运行在异常上下文，可能处于加载器锁、
//!   堆锁或栈损坏状态，调用方应在安装前完成解析并避免在回调内调用
//!   [`crate::resolve`] / [`crate::resolve::resolve_now`]；
//! - 不提供 `SetUnhandledExceptionFilter`。
//!
//! # 限制
//!
//! VEH 先于 SEH 收到 first-chance 异常，会看到部分最终被 SEH 正常处理的异常，
//! 应保守过滤；`__fastfail`（int 29）、部分 CFG/堆损坏终止绕过 VEH；调试器
//! 会先于 VEH 观察异常；内核异常与其他进程异常不可见。对标记了
//! [`consts::EXCEPTION_NONCONTINUABLE`] 的异常返回继续执行会导致二次异常。
//!
//! # Examples
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "sys-win", windows))]
//! # fn main() {
//! use lib_unknown_sys::os::win::veh::{
//!     self, ExceptionPointers, VectoredExceptionHandlerFn, consts,
//! };
//!
//! unsafe extern "system" fn handler(_info: *mut ExceptionPointers) -> i32 {
//!     // 低层接口仅提供原始异常记录/上下文指针；这里不处理，交回系统链。
//!     consts::EXCEPTION_CONTINUE_SEARCH
//! }
//!
//! let f: VectoredExceptionHandlerFn = handler;
//! // SAFETY: `handler` 使用 system ABI，签名与 VEH 回调一致，且不执行不安全操作。
//! let guard = unsafe { veh::add_vectored_exception_handler(true, f).unwrap() };
//! // SAFETY: `guard` 来自上方成功注册，且对应回调已不再执行。
//! unsafe { veh::remove_vectored_exception_handler(guard) }.unwrap();
//! # }
//! # #[cfg(not(all(feature = "sys-win", windows)))]
//! # fn main() {}
//! ```

use super::SysResult;
use super::abi::RawHandle;
use super::handle;
use core::ffi::c_void;

/// Vectored Exception Handler 回调类型（`PVECTORED_EXCEPTION_HANDLER`）。
///
/// 参数指向系统拥有的 [`ExceptionPointers`]（仅在回调执行期间有效）；返回
/// [`consts::EXCEPTION_CONTINUE_EXECUTION`] 或 [`consts::EXCEPTION_CONTINUE_SEARCH`]。
pub type VectoredExceptionHandlerFn =
    unsafe extern "system" fn(info: *mut ExceptionPointers) -> i32;

type AddVectoredExceptionHandlerFn =
    unsafe extern "system" fn(first: u32, handler: VectoredExceptionHandlerFn) -> RawHandle;
type RemoveVectoredExceptionHandlerFn = unsafe extern "system" fn(handle: RawHandle) -> u32;

/// 异常相关原始常量。
pub mod consts {
    #![allow(missing_docs)]

    /// 继续使用（可能已修改的）上下文执行。
    pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
    /// 不处理，继续寻找后续处理器/系统默认处理。
    pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

    /// EXCEPTION_RECORD.ExceptionFlags 中的不可继续标志位。
    pub const EXCEPTION_NONCONTINUABLE: u32 = 0x0000_0001;

    pub const EXCEPTION_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
    pub const EXCEPTION_BREAKPOINT: u32 = 0x8000_0003;
    pub const EXCEPTION_SINGLE_STEP: u32 = 0x8000_0004;
    pub const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
    pub const EXCEPTION_IN_PAGE_ERROR: u32 = 0xC000_0006;
    pub const EXCEPTION_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
    pub const EXCEPTION_PRIV_INSTRUCTION: u32 = 0xC000_0096;
    pub const EXCEPTION_INT_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
    pub const EXCEPTION_INT_OVERFLOW: u32 = 0xC000_0095;
    pub const EXCEPTION_FLT_DENORMAL_OPERAND: u32 = 0xC000_008D;
    pub const EXCEPTION_FLT_DIVIDE_BY_ZERO: u32 = 0xC000_008E;
    pub const EXCEPTION_FLT_INEXACT_RESULT: u32 = 0xC000_008F;
    pub const EXCEPTION_FLT_INVALID_OPERATION: u32 = 0xC000_0090;
    pub const EXCEPTION_FLT_OVERFLOW: u32 = 0xC000_0091;
    pub const EXCEPTION_FLT_STACK_CHECK: u32 = 0xC000_0092;
    pub const EXCEPTION_FLT_UNDERFLOW: u32 = 0xC000_0093;
    pub const EXCEPTION_FLT_MULTIPLE_FAULTS: u32 = 0xC000_02B4;
    pub const EXCEPTION_FLT_MULTIPLE_TRAPS: u32 = 0xC000_02B5;
    pub const EXCEPTION_STACK_OVERFLOW: u32 = 0xC000_00FD;
}

/// `EXCEPTION_MAXIMUM_PARAMETERS`。
pub const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;

/// `EXCEPTION_POINTERS`：指向异常记录与线程上下文。
///
/// 由系统在异常派发期间构造，指针仅在该次派发（回调执行期间）有效。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExceptionPointers {
    /// 异常描述记录。
    pub exception_record: *mut ExceptionRecord,
    /// 线程 CPU 上下文（可修改后返回继续执行）。
    pub context_record: *mut Context,
}

/// `EXCEPTION_RECORD` 原始布局（各 Windows 架构字段相同，仅指针宽度不同）。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExceptionRecord {
    /// 异常码（[`consts`] 中的 `EXCEPTION_*`）。
    pub exception_code: u32,
    /// 异常标志（含 [`consts::EXCEPTION_NONCONTINUABLE`]）。
    pub exception_flags: u32,
    /// 嵌套异常记录指针。
    pub exception_record: *mut ExceptionRecord,
    /// 触发异常的指令地址。
    pub exception_address: *mut c_void,
    /// `exception_information` 中有效项数。
    pub number_parameters: u32,
    /// 对齐填充（仅 64 位架构；32 位布局无此字段，见下方架构分支）。
    #[cfg(target_pointer_width = "64")]
    pub _pad: u32,
    /// 异常附加参数（访问冲突时 `[0]` 为操作类型，`[1]` 为地址）。
    pub exception_information: [usize; EXCEPTION_MAXIMUM_PARAMETERS],
}

/// 线程 CPU 上下文原始布局（x86_64）。
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct Context {
    /// P1Home。
    pub p1_home: u64,
    /// P2Home。
    pub p2_home: u64,
    /// P3Home。
    pub p3_home: u64,
    /// P4Home。
    pub p4_home: u64,
    /// P5Home。
    pub p5_home: u64,
    /// P6Home。
    pub p6_home: u64,
    /// 上下文标志（`CONTEXT_*`）。
    pub context_flags: u32,
    /// MXCSR 寄存器。
    pub mx_csr: u32,
    /// CS 段选择子。
    pub seg_cs: u16,
    /// DS 段选择子。
    pub seg_ds: u16,
    /// ES 段选择子。
    pub seg_es: u16,
    /// FS 段选择子。
    pub seg_fs: u16,
    /// GS 段选择子。
    pub seg_gs: u16,
    /// SS 段选择子。
    pub seg_ss: u16,
    /// RFLAGS。
    pub eflags: u32,
    /// 调试寄存器 DR0。
    pub dr0: u64,
    /// 调试寄存器 DR1。
    pub dr1: u64,
    /// 调试寄存器 DR2。
    pub dr2: u64,
    /// 调试寄存器 DR3。
    pub dr3: u64,
    /// 调试寄存器 DR6。
    pub dr6: u64,
    /// 调试寄存器 DR7。
    pub dr7: u64,
    /// RAX。
    pub rax: u64,
    /// RCX。
    pub rcx: u64,
    /// RDX。
    pub rdx: u64,
    /// RBX。
    pub rbx: u64,
    /// RSP。
    pub rsp: u64,
    /// RBP。
    pub rbp: u64,
    /// RSI。
    pub rsi: u64,
    /// RDI。
    pub rdi: u64,
    /// R8。
    pub r8: u64,
    /// R9。
    pub r9: u64,
    /// R10。
    pub r10: u64,
    /// R11。
    pub r11: u64,
    /// R12。
    pub r12: u64,
    /// R13。
    pub r13: u64,
    /// R14。
    pub r14: u64,
    /// R15。
    pub r15: u64,
    /// RIP（指令指针）。
    pub rip: u64,
    /// 浮点/SSE 保存区（`XMM_SAVE_AREA32`）。
    pub flt_save: [u8; 512],
    /// 向量寄存器保存区（`M128A[26]`）。
    pub vector_register: [u128; 26],
    /// 向量控制寄存器。
    pub vector_control: u64,
    /// 调试控制寄存器。
    pub debug_control: u64,
    /// 最后分支目标 RIP。
    pub last_branch_to_rip: u64,
    /// 最后分支来源 RIP。
    pub last_branch_from_rip: u64,
    /// 最后异常目标 RIP。
    pub last_exception_to_rip: u64,
    /// 最后异常来源 RIP。
    pub last_exception_from_rip: u64,
}

/// 线程 CPU 上下文原始布局（x86 32 位）。
#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Context {
    /// 上下文标志。
    pub context_flags: u32,
    /// 调试寄存器 DR0。
    pub dr0: u32,
    /// 调试寄存器 DR1。
    pub dr1: u32,
    /// 调试寄存器 DR2。
    pub dr2: u32,
    /// 调试寄存器 DR3。
    pub dr3: u32,
    /// 调试寄存器 DR6。
    pub dr6: u32,
    /// 调试寄存器 DR7。
    pub dr7: u32,
    /// 浮点保存区（`FLOATING_SAVE_AREA`，112 字节）。
    pub float_save: [u8; 112],
    /// GS 段。
    pub seg_gs: u32,
    /// FS 段。
    pub seg_fs: u32,
    /// ES 段。
    pub seg_es: u32,
    /// DS 段。
    pub seg_ds: u32,
    /// EDI。
    pub edi: u32,
    /// ESI。
    pub esi: u32,
    /// EBX。
    pub ebx: u32,
    /// EDX。
    pub edx: u32,
    /// ECX。
    pub ecx: u32,
    /// EAX。
    pub eax: u32,
    /// EBP。
    pub ebp: u32,
    /// EIP（指令指针）。
    pub eip: u32,
    /// CS 段。
    pub seg_cs: u32,
    /// EFLAGS。
    pub eflags: u32,
    /// ESP（栈指针）。
    pub esp: u32,
    /// SS 段。
    pub seg_ss: u32,
    /// 扩展寄存器区（`MAXIMUM_SUPPORTED_EXTENSION`）。
    pub extended_registers: [u8; 512],
}

/// 线程 CPU 上下文原始布局（AArch64）。
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct Context {
    /// 上下文标志。
    pub context_flags: u32,
    /// CPSR。
    pub cpsr: u32,
    /// 通用寄存器：索引 0–28 为 X0–X28，29 为 FP，30 为 LR。
    pub x: [u64; 31],
    /// 栈指针 SP。
    pub sp: u64,
    /// 程序计数器 PC。
    pub pc: u64,
    /// NEON 寄存器 V0–V31（每个为 128 位）。
    pub v: [u128; 32],
    /// 浮点控制寄存器 FPCR。
    pub fpcr: u32,
    /// 浮点状态寄存器 FPSR。
    pub fpsr: u32,
    /// 断点控制寄存器 Bcr（8 项）。
    pub bcr: [u32; 8],
    /// 断点地址寄存器 Bvr（8 项）。
    pub bvr: [u64; 8],
    /// 观察点控制寄存器 Wcr（2 项）。
    pub wcr: [u32; 2],
    /// 观察点地址寄存器 Wvr（2 项）。
    pub wvr: [u64; 2],
}

fn resolve_error(name: &'static str) -> lib_unknown_errors::Error {
    lib_unknown_errors::Error::new(
        lib_unknown_errors::enc_str!("os::win::veh"),
        lib_unknown_errors::ErrType::Other,
    )
    .with_fmt_context(core::format_args!(
        "failed to resolve Win32 export `{name}`"
    ))
}

/// 注册一个向量异常处理器，返回系统分配的不透明句柄。
///
/// `first` 为真时插入 VEH 链首（`First = 1`），否则追加到链尾。注册/卸载不会
/// 自动调用 [`crate::resolve`] 以外的任何系统状态变更。
///
/// # Safety
///
/// - `handler` 必须使用 `extern "system"` ABI、签名与
///   [`VectoredExceptionHandlerFn`] 一致，且只能执行 async-signal-safe 级操作
///   （不得 panic、分配、加锁、加载库或调用 [`crate::resolve`] / [`crate::resolve::resolve_now`]）；
/// - 返回 `CONTINUE_EXECUTION` 前必须确认异常可继续且已按需修正上下文；
/// - 卸载前需保证没有线程正在执行该回调，且对应可执行代码与所需数据仍有效。
///
/// # Errors
///
/// - 解析不到 `AddVectoredExceptionHandler` 时返回 `ErrType::Other`；
/// - 注册失败（返回空句柄）时返回 `SysCallRet(GetLastError)`。
pub unsafe fn add_vectored_exception_handler(
    first: bool,
    handler: VectoredExceptionHandlerFn,
) -> SysResult<RawHandle> {
    let add = handle::symbol::<AddVectoredExceptionHandlerFn>(c"AddVectoredExceptionHandler")
        .map_err(|_| resolve_error("AddVectoredExceptionHandler"))?;
    // SAFETY: 函数指针由 `resolve` 按导出名解析；`handler` 的 ABI/契约由调用方保证；
    // `first` 按 Win32 BOOLEAN 传入 0/1。
    let raw = unsafe { add(u32::from(first), handler) };
    if raw.is_null() {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "AddVectoredExceptionHandler failed"),
            Err(err) => err,
        });
    }
    Ok(raw)
}

/// 卸载由 [`add_vectored_exception_handler`] 注册的 VEH。
///
/// # Safety
///
/// `handle` 必须是此前由 [`add_vectored_exception_handler`] 返回且尚未移除的有效
/// 句柄；调用时不得有线程正在执行对应回调（或调用方自行保证同步）。
///
/// # Errors
///
/// - 解析不到 `RemoveVectoredExceptionHandler` 时返回 `ErrType::Other`；
/// - 卸载失败（返回 0）时返回 `SysCallRet(GetLastError)`。
pub unsafe fn remove_vectored_exception_handler(handle: RawHandle) -> SysResult {
    let remove =
        handle::symbol::<RemoveVectoredExceptionHandlerFn>(c"RemoveVectoredExceptionHandler")
            .map_err(|_| resolve_error("RemoveVectoredExceptionHandler"))?;
    // SAFETY: `handle` 由调用方保证来自成功的 add 调用且有效。
    let ok = unsafe { remove(handle) };
    if ok == 0 {
        return Err(match handle::last_error() {
            Ok(code) => handle::call_error(code, "RemoveVectoredExceptionHandler failed"),
            Err(err) => err,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn exception_record_layout() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<ExceptionRecord>(), 152);
            assert_eq!(offset_of!(ExceptionRecord, exception_code), 0);
            assert_eq!(offset_of!(ExceptionRecord, exception_flags), 4);
            assert_eq!(offset_of!(ExceptionRecord, exception_address), 16);
            assert_eq!(offset_of!(ExceptionRecord, number_parameters), 24);
            assert_eq!(offset_of!(ExceptionRecord, exception_information), 32);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(size_of::<ExceptionRecord>(), 80);
            assert_eq!(offset_of!(ExceptionRecord, exception_address), 12);
            assert_eq!(offset_of!(ExceptionRecord, number_parameters), 16);
            assert_eq!(offset_of!(ExceptionRecord, exception_information), 20);
        }
        assert_eq!(size_of::<ExceptionPointers>(), 2 * size_of::<usize>());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn context_layout_x86_64() {
        assert_eq!(size_of::<Context>(), 1232);
        assert_eq!(offset_of!(Context, context_flags), 0x30);
        assert_eq!(offset_of!(Context, eflags), 0x44);
        assert_eq!(offset_of!(Context, rax), 0x78);
        assert_eq!(offset_of!(Context, rsp), 0x98);
        assert_eq!(offset_of!(Context, rip), 0xF8);
        assert_eq!(offset_of!(Context, vector_register), 0x300);
        assert_eq!(offset_of!(Context, last_exception_from_rip), 0x4C8);
    }

    #[cfg(target_arch = "x86")]
    #[test]
    fn context_layout_x86() {
        assert_eq!(size_of::<Context>(), 716);
        assert_eq!(offset_of!(Context, seg_gs), 0x8C);
        assert_eq!(offset_of!(Context, eip), 0xB8);
        assert_eq!(offset_of!(Context, eflags), 0xC0);
        assert_eq!(offset_of!(Context, esp), 0xC4);
        assert_eq!(offset_of!(Context, extended_registers), 0xCC);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn context_layout_aarch64() {
        assert_eq!(size_of::<Context>(), 0x390);
        assert_eq!(offset_of!(Context, x), 8);
        assert_eq!(offset_of!(Context, sp), 0x100);
        assert_eq!(offset_of!(Context, pc), 0x108);
        assert_eq!(offset_of!(Context, v), 0x110);
        assert_eq!(offset_of!(Context, bcr), 0x318);
        assert_eq!(offset_of!(Context, wvr), 0x380);
    }
}
