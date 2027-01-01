// SPDX-License-Identifier: MPL-2.0

//! macOS Mach 异常端口与消息低层原语。
//!
//! 本模块只封装 Mach 异常机制所需的系统调用/符号，不提供异常服务线程、
//! 自动消息分发、端口转发或跨平台抽象：
//!
//! - 端口：`mach_port_allocate` / `mach_port_insert_right` / `mach_port_deallocate`；
//! - 异常端口配置/查询：`task_set_exception_ports` / `task_get_exception_ports` /
//!   `thread_set_exception_ports` / `thread_get_exception_ports`；
//! - 消息：`mach_msg` 原始收发包装与 [`MachMsgHeader`] 布局；
//! - 常量：[`consts`] 中的 `EXC_*`、`EXC_MASK_*`、`EXCEPTION_*`、线程状态
//!   flavor/计数与消息选项；
//! - 原始线程状态布局 [`ThreadState64`]。
//!
//! 大部分 libSystem 导出的 Mach MIG 包装函数通过 [`crate::resolve::resolve_now`]
//! 零导入解析后调用（libSystem 已在进程内加载，不触发自动加载）；`mach_task_self` /
//! `mach_thread_self` 使用 `task_self_trap` / `thread_self_trap` Mach trap。
//!
//! # 使用约束
//!
//! - 异常端口只应在**独立的处理线程**上 `mach_msg` 接收：发生异常的线程会被
//!   内核挂起等待回复，不能自行接收处理自己的异常；
//! - 安装前应通过 `task_get_exception_ports` / `thread_get_exception_ports` 保存
//!   旧端口/behavior/flavor，以便恢复或转发给调试器/CrashReporter；
//! - 本模块不负责端口权利生命周期、不自动回复异常消息；调用方需按 XNU
//!   `mach_exc.defs` 构造/解析消息并发送回复；
//! - 所有函数返回 `SysResult<kern_return_t>`：成功解析到的 Mach 调用结果保留
//!   原始 `kern_return_t`（`Ok(KERN_SUCCESS)` 等），仅在符号解析失败时返回
//!   `Err(ErrType::Other)`；
//! - 函数可能改变进程全局异常端口状态，依赖调用方同步，均为 `unsafe` 或
//!   需要传入有效端口/缓冲区。

use crate::os::SysResult;
use crate::resolve::resolve_now;
use crate::syscall::constants::mach::{TASK_SELF, THREAD_SELF};
use lib_unknown_errors::{ErrType, Error};

/// Mach 内核调用返回值（`kern_return_t`）。
pub type KernReturn = i32;
/// Mach 端口名 / 端口类型（`mach_port_t` / `mach_port_name_t`）。
pub type MachPort = u32;
/// 异常类型掩码（`exception_mask_t`）。
pub type ExceptionMask = u32;
/// 异常行为标志（`exception_behavior_t`）。
pub type ExceptionBehavior = i32;
/// 线程状态 flavor（`thread_state_flavor_t`）。
pub type ThreadStateFlavor = i32;

const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::macos::mach_exc");

fn resolve_error(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

/// Mach 异常相关原始常量。
pub mod consts {
    #![allow(missing_docs, non_upper_case_globals)]

    pub type KernReturn = super::KernReturn;
    pub type MachPort = super::MachPort;
    pub type ExceptionMask = super::ExceptionMask;
    pub type ExceptionBehavior = super::ExceptionBehavior;
    pub type ThreadStateFlavor = super::ThreadStateFlavor;

    // kern_return_t
    pub const KERN_SUCCESS: KernReturn = 0;
    pub const KERN_INVALID_ARGUMENT: KernReturn = 4;
    pub const KERN_FAILURE: KernReturn = 5;

    // mach_port_right_t / mach_msg_type_name_t
    pub const MACH_PORT_NULL: MachPort = 0;
    pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
    pub const MACH_MSG_TYPE_MOVE_RECEIVE: u32 = 16;
    pub const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
    pub const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;

    // mach_msg_option_t
    pub const MACH_SEND_MSG: i32 = 0x0000_0001;
    pub const MACH_RCV_MSG: i32 = 0x0000_0002;
    pub const MACH_SEND_TIMEOUT: i32 = 0x0000_0010;
    pub const MACH_RCV_TIMEOUT: i32 = 0x0000_0100;
    pub const MACH_MSG_TIMEOUT_NONE: u32 = 0;

    // mach_msg_bits_t
    pub const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;

    // 异常类型
    pub const EXC_BAD_ACCESS: u32 = 1;
    pub const EXC_BAD_INSTRUCTION: u32 = 2;
    pub const EXC_ARITHMETIC: u32 = 3;
    pub const EXC_EMULATION: u32 = 4;
    pub const EXC_SOFTWARE: u32 = 5;
    pub const EXC_BREAKPOINT: u32 = 6;
    pub const EXC_SYSCALL: u32 = 7;
    pub const EXC_MACH_SYSCALL: u32 = 8;
    pub const EXC_RPC_ALERT: u32 = 9;
    pub const EXC_CRASH: u32 = 10;
    pub const EXC_RESOURCE: u32 = 11;
    pub const EXC_GUARD: u32 = 12;
    pub const EXC_CORPSE_NOTIFY: u32 = 13;

    // 异常掩码
    pub const EXC_MASK_BAD_ACCESS: ExceptionMask = 1 << EXC_BAD_ACCESS;
    pub const EXC_MASK_BAD_INSTRUCTION: ExceptionMask = 1 << EXC_BAD_INSTRUCTION;
    pub const EXC_MASK_ARITHMETIC: ExceptionMask = 1 << EXC_ARITHMETIC;
    pub const EXC_MASK_EMULATION: ExceptionMask = 1 << EXC_EMULATION;
    pub const EXC_MASK_SOFTWARE: ExceptionMask = 1 << EXC_SOFTWARE;
    pub const EXC_MASK_BREAKPOINT: ExceptionMask = 1 << EXC_BREAKPOINT;
    pub const EXC_MASK_SYSCALL: ExceptionMask = 1 << EXC_SYSCALL;
    pub const EXC_MASK_MACH_SYSCALL: ExceptionMask = 1 << EXC_MACH_SYSCALL;
    pub const EXC_MASK_RPC_ALERT: ExceptionMask = 1 << EXC_RPC_ALERT;
    pub const EXC_MASK_CRASH: ExceptionMask = 1 << EXC_CRASH;
    pub const EXC_MASK_RESOURCE: ExceptionMask = 1 << EXC_RESOURCE;
    pub const EXC_MASK_GUARD: ExceptionMask = 1 << EXC_GUARD;
    pub const EXC_MASK_CORPSE_NOTIFY: ExceptionMask = 1 << EXC_CORPSE_NOTIFY;

    // 异常 behavior
    pub const EXCEPTION_DEFAULT: ExceptionBehavior = 1;
    pub const EXCEPTION_STATE: ExceptionBehavior = 2;
    pub const EXCEPTION_STATE_IDENTITY: ExceptionBehavior = 3;
    pub const EXCEPTION_IDENTITY_PROTECTED: ExceptionBehavior = 4;
    pub const EXCEPTION_STATE_IDENTITY_PROTECTED: ExceptionBehavior = 5;
    pub const MACH_EXCEPTION_CODES: ExceptionBehavior = 0x8000_0000u32 as i32;

    // 线程状态 flavor 与 count
    #[cfg(target_arch = "x86_64")]
    pub const x86_THREAD_STATE64: ThreadStateFlavor = 4;
    #[cfg(target_arch = "x86_64")]
    pub const x86_THREAD_STATE64_COUNT: u32 = 42;
    #[cfg(target_arch = "aarch64")]
    pub const ARM_THREAD_STATE64: ThreadStateFlavor = 6;
    #[cfg(target_arch = "aarch64")]
    pub const ARM_THREAD_STATE64_COUNT: u32 = 68;

    /// `EXC_TYPES_COUNT`：`task_get_exception_ports` 等接口建议提供的数组长度。
    pub const EXC_TYPES_COUNT: usize = 14;
}

/// `mach_msg_header_t`（64 位 24 字节布局）。
///
/// 消息体紧随该头之后；复杂消息（`MACH_MSGH_BITS_COMPLEX`）后面还有描述符与
/// 内核内联数据，布局由 XNU MIG 定义。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MachMsgHeader {
    /// 消息位与端口传输类型（remote/local/voucher）。
    pub msgh_bits: u32,
    /// 消息总字节数（发送时）或接收到的消息大小。
    pub msgh_size: u32,
    /// 消息目标端口（发送时）或收到消息的本地端口。
    pub msgh_remote_port: MachPort,
    /// 回复端口（接收时可用于回复发送方）。
    pub msgh_local_port: MachPort,
    /// voucher 端口名。
    pub msgh_voucher_port: u32,
    /// MIG 消息 ID。
    pub msgh_id: i32,
}

/// `x86_thread_state64_t`（x86_64 线程状态布局）。
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ThreadState64 {
    /// RAX。
    pub rax: u64,
    /// RBX。
    pub rbx: u64,
    /// RCX。
    pub rcx: u64,
    /// RDX。
    pub rdx: u64,
    /// RDI。
    pub rdi: u64,
    /// RSI。
    pub rsi: u64,
    /// RBP。
    pub rbp: u64,
    /// RSP。
    pub rsp: u64,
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
    /// RIP。
    pub rip: u64,
    /// RFLAGS。
    pub rflags: u64,
    /// CS。
    pub cs: u64,
    /// FS。
    pub fs: u64,
    /// GS。
    pub gs: u64,
}

/// `arm_thread_state64_t`（aarch64 线程状态布局，非 opaque 形式）。
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ThreadState64 {
    /// 通用寄存器 x0–x28。
    pub x: [u64; 29],
    /// 帧指针 x29。
    pub fp: u64,
    /// 链接寄存器 x30。
    pub lr: u64,
    /// 栈指针。
    pub sp: u64,
    /// 程序计数器。
    pub pc: u64,
    /// 处理器状态寄存器。
    pub cpsr: u32,
    /// 保留对齐字段。
    pub _pad: u32,
}

/// 获取当前任务的 Mach port 名（`task_self_trap`）。
///
/// 该端口是任务内有效名称，不需要调用方释放引用。
#[must_use]
pub fn mach_task_self() -> MachPort {
    // SAFETY: `TASK_SELF` 为合法 Mach trap 编号，无参数。
    unsafe { crate::syscall::mach_trap0(TASK_SELF) as MachPort }
}

/// 获取当前线程的 send right 端口名（`thread_self_trap`）。
///
/// 调用方用完后应通过 [`mach_port_deallocate`] 释放该 send right，避免端口名
/// 泄漏。
#[must_use]
pub fn mach_thread_self() -> MachPort {
    // SAFETY: `THREAD_SELF` 为合法 Mach trap 编号，无参数。
    unsafe { crate::syscall::mach_trap0(THREAD_SELF) as MachPort }
}

/// 分配一个新的 Mach 端口名（`mach_port_allocate`）。
///
/// 返回值保留原始 `kern_return_t`；成功时端口名写入 `name`。
///
/// # Safety
///
/// `task` 必须是当前任务有效端口名；`name` 必须指向可写且对齐的 `u32`。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
pub unsafe fn mach_port_allocate(
    task: MachPort,
    right: u32,
    name: &mut MachPort,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(MachPort, u32, *mut MachPort) -> KernReturn;
    // SAFETY: 解析到的符号为 libSystem `mach_port_allocate`，签名一致。
    let function = unsafe { resolve_now::<Fn>(c"mach_port_allocate") }
        .ok_or_else(|| resolve_error("mach_port_allocate"))?;
    // SAFETY: `name` 为有效可写引用；`task` 由调用方保证。
    Ok(unsafe { function(task, right, name) })
}

/// 释放端口名上的一个引用（`mach_port_deallocate`）。
///
/// # Safety
///
/// `task` 必须是当前任务有效端口名；`name` 必须是调用方在 `task` 中持有的端口名。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
pub unsafe fn mach_port_deallocate(task: MachPort, name: MachPort) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(MachPort, MachPort) -> KernReturn;
    // SAFETY: 符号为 `mach_port_deallocate`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"mach_port_deallocate") }
        .ok_or_else(|| resolve_error("mach_port_deallocate"))?;
    // SAFETY: 端口名由调用方保证有效；无指针参数。
    Ok(unsafe { function(task, name) })
}

/// 向端口名插入指定类型的端口权利（`mach_port_insert_right`）。
///
/// # Safety
///
/// `task` 必须是当前任务有效端口名；`name` 必须指向已存在的端口名且具备插入
/// `poly` 对应权利的权限；端口权利类型由调用方按 Mach IPC 规则传入。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
pub unsafe fn mach_port_insert_right(
    task: MachPort,
    name: MachPort,
    poly: MachPort,
    right_type: u32,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(MachPort, MachPort, MachPort, u32) -> KernReturn;
    // SAFETY: 符号为 `mach_port_insert_right`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"mach_port_insert_right") }
        .ok_or_else(|| resolve_error("mach_port_insert_right"))?;
    // SAFETY: 参数有效性由调用方保证。
    Ok(unsafe { function(task, name, poly, right_type) })
}

/// 设置 task 级异常端口（`task_set_exception_ports`）。
///
/// 通常以 `behavior = EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES`、对应架构
/// 的线程状态 flavor 配置；成功时内核把命中掩码的异常转为发送到 `port` 的
/// Mach 异常消息。`port` 为 0 表示清除该类异常的端口。
///
/// # Safety
///
/// `task`、`port` 必须是当前任务内有效且具备相应权利的 Mach 端口名；修改
/// task 级异常端口会影响进程内所有线程（线程级端口优先），调用方需同步并
/// 保存旧端口以便卸载/转发。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
pub unsafe fn task_set_exception_ports(
    task: MachPort,
    mask: ExceptionMask,
    port: MachPort,
    behavior: ExceptionBehavior,
    flavor: ThreadStateFlavor,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(
        MachPort,
        ExceptionMask,
        MachPort,
        ExceptionBehavior,
        ThreadStateFlavor,
    ) -> KernReturn;
    // SAFETY: 符号为 `task_set_exception_ports`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"task_set_exception_ports") }
        .ok_or_else(|| resolve_error("task_set_exception_ports"))?;
    // SAFETY: 参数按调用方安全契约有效。
    Ok(unsafe { function(task, mask, port, behavior, flavor) })
}

/// 查询 task 级异常端口（`task_get_exception_ports`）。
///
/// 各输出数组长度必须至少为 `EXC_TYPES_COUNT`；`masks_count` 输入容量、输出
/// 实际条目数。调用方负责保存返回端口权利并在不再需要时释放。
///
/// # Safety
///
/// 所有指针必须指向足够大且对齐的可写数组（长度至少 `EXC_TYPES_COUNT`），
/// `masks_count` 必须指向可读写 `u32`；`task` 为当前任务有效端口名。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
#[allow(clippy::too_many_arguments)]
pub unsafe fn task_get_exception_ports(
    task: MachPort,
    mask: ExceptionMask,
    masks: *mut ExceptionMask,
    masks_count: *mut u32,
    handlers: *mut MachPort,
    behaviors: *mut ExceptionBehavior,
    flavors: *mut ThreadStateFlavor,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(
        MachPort,
        ExceptionMask,
        *mut ExceptionMask,
        *mut u32,
        *mut MachPort,
        *mut ExceptionBehavior,
        *mut ThreadStateFlavor,
    ) -> KernReturn;
    // SAFETY: 符号为 `task_get_exception_ports`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"task_get_exception_ports") }
        .ok_or_else(|| resolve_error("task_get_exception_ports"))?;
    // SAFETY: 缓冲区有效性由调用方保证。
    Ok(unsafe { function(task, mask, masks, masks_count, handlers, behaviors, flavors) })
}

/// 设置 thread 级异常端口（`thread_set_exception_ports`）。
///
/// 线程级端口优先于 task 级端口；处理自身线程时通常应将其清除或避免递归。
///
/// # Safety
///
/// `thread`、`port` 必须是有效 Mach 端口名；修改端口影响目标线程，调用方需
/// 同步并保存旧端口。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
pub unsafe fn thread_set_exception_ports(
    thread: MachPort,
    mask: ExceptionMask,
    port: MachPort,
    behavior: ExceptionBehavior,
    flavor: ThreadStateFlavor,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(
        MachPort,
        ExceptionMask,
        MachPort,
        ExceptionBehavior,
        ThreadStateFlavor,
    ) -> KernReturn;
    // SAFETY: 符号为 `thread_set_exception_ports`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"thread_set_exception_ports") }
        .ok_or_else(|| resolve_error("thread_set_exception_ports"))?;
    // SAFETY: 参数按调用方安全契约有效。
    Ok(unsafe { function(thread, mask, port, behavior, flavor) })
}

/// 查询 thread 级异常端口（`thread_get_exception_ports`）。
///
/// 输出数组要求与 [`task_get_exception_ports`] 相同。
///
/// # Safety
///
/// 所有指针必须指向足够大且对齐的可写数组（长度至少 `EXC_TYPES_COUNT`），
/// `thread` 为有效线程端口名。
///
/// # Errors
///
/// - 解析不到 libSystem 导出时返回 `ErrType::Other`。
#[allow(clippy::too_many_arguments)]
pub unsafe fn thread_get_exception_ports(
    thread: MachPort,
    mask: ExceptionMask,
    masks: *mut ExceptionMask,
    masks_count: *mut u32,
    handlers: *mut MachPort,
    behaviors: *mut ExceptionBehavior,
    flavors: *mut ThreadStateFlavor,
) -> SysResult<KernReturn> {
    type Fn = unsafe extern "C" fn(
        MachPort,
        ExceptionMask,
        *mut ExceptionMask,
        *mut u32,
        *mut MachPort,
        *mut ExceptionBehavior,
        *mut ThreadStateFlavor,
    ) -> KernReturn;
    // SAFETY: 符号为 `thread_get_exception_ports`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"thread_get_exception_ports") }
        .ok_or_else(|| resolve_error("thread_get_exception_ports"))?;
    // SAFETY: 缓冲区有效性由调用方保证。
    Ok(unsafe {
        function(
            thread,
            mask,
            masks,
            masks_count,
            handlers,
            behaviors,
            flavors,
        )
    })
}

/// 收发 Mach 消息（`mach_msg`）。
///
/// 保留原始 `mach_msg_return_t`；`msg` 指向由调用方按 MIG 消息布局准备/接收的
/// 缓冲区，`option` 为 [`consts`] 中 `MACH_SEND_MSG` / `MACH_RCV_MSG` 等组合。
///
/// # Safety
///
/// - `msg` 必须指向至少 `max(send_size, rcv_size)` 字节、对齐满足 `mach_msg_header_t`
///   的可读写内存；
/// - `send_size` / `rcv_size` 必须与实际 MIG 消息布局一致；
/// - `rcv_name` / `notify` 必须是当前任务内有效或为 0 的端口名；
/// - 若 `msg` 包含复杂消息描述符，其内联/内联端口数据需满足 Mach IPC 规则。
///
/// # Errors
///
/// - 解析不到 libSystem `mach_msg` 时返回 `ErrType::Other`；
/// - 其余 Mach 返回值在 `Ok(...)` 中保留。
pub unsafe fn mach_msg(
    msg: *mut MachMsgHeader,
    option: i32,
    send_size: u32,
    rcv_size: u32,
    rcv_name: MachPort,
    timeout: u32,
    notify: MachPort,
) -> SysResult<i32> {
    type Fn =
        unsafe extern "C" fn(*mut MachMsgHeader, i32, u32, u32, MachPort, u32, MachPort) -> i32;
    // SAFETY: 符号为 `mach_msg`，ABI 签名一致。
    let function =
        unsafe { resolve_now::<Fn>(c"mach_msg") }.ok_or_else(|| resolve_error("mach_msg"))?;
    // SAFETY: 消息缓冲区与端口参数由调用方保证。
    Ok(unsafe { function(msg, option, send_size, rcv_size, rcv_name, timeout, notify) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn message_header_and_thread_state_layout() {
        assert_eq!(size_of::<MachMsgHeader>(), 24);
        assert_eq!(offset_of!(MachMsgHeader, msgh_bits), 0);
        assert_eq!(offset_of!(MachMsgHeader, msgh_size), 4);
        assert_eq!(offset_of!(MachMsgHeader, msgh_remote_port), 8);
        assert_eq!(offset_of!(MachMsgHeader, msgh_local_port), 12);
        assert_eq!(offset_of!(MachMsgHeader, msgh_voucher_port), 16);
        assert_eq!(offset_of!(MachMsgHeader, msgh_id), 20);

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(size_of::<ThreadState64>(), 168);
            assert_eq!(
                size_of::<ThreadState64>(),
                consts::x86_THREAD_STATE64_COUNT as usize * size_of::<u32>()
            );
            assert_eq!(offset_of!(ThreadState64, rax), 0);
            assert_eq!(offset_of!(ThreadState64, rbx), 8);
            assert_eq!(offset_of!(ThreadState64, rcx), 16);
            assert_eq!(offset_of!(ThreadState64, rsp), 56);
            assert_eq!(offset_of!(ThreadState64, r8), 64);
            assert_eq!(offset_of!(ThreadState64, rip), 128);
            assert_eq!(offset_of!(ThreadState64, rflags), 136);
            assert_eq!(offset_of!(ThreadState64, cs), 144);
            assert_eq!(offset_of!(ThreadState64, fs), 152);
            assert_eq!(offset_of!(ThreadState64, gs), 160);
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(size_of::<ThreadState64>(), 272);
            assert_eq!(
                size_of::<ThreadState64>(),
                consts::ARM_THREAD_STATE64_COUNT as usize * size_of::<u32>()
            );
            assert_eq!(offset_of!(ThreadState64, x), 0);
            assert_eq!(offset_of!(ThreadState64, fp), 232);
            assert_eq!(offset_of!(ThreadState64, lr), 240);
            assert_eq!(offset_of!(ThreadState64, sp), 248);
            assert_eq!(offset_of!(ThreadState64, pc), 256);
            assert_eq!(offset_of!(ThreadState64, cpsr), 264);
            assert_eq!(offset_of!(ThreadState64, _pad), 268);
        }
    }
}
