// SPDX-License-Identifier: MPL-2.0

//! `os::macos::mach_exc` 低层 Mach 异常/端口原语测试（macOS）。
//!
//! 在真实 macOS 进程内验证 Mach trap、端口分配/释放、`mach_msg` 基础消息往返
//! 以及 `task_get_exception_ports` / `thread_get_exception_ports` 查询接口。

#![cfg(all(feature = "sys-unix", target_os = "macos"))]

use core::mem::size_of;

use lib_unknown_sys::os::macos::mach_exc::{
    self, MachMsgHeader,
    consts::{self, MACH_PORT_NULL},
};

#[repr(C)]
struct RecvBuf {
    header: MachMsgHeader,
    trailer: [u8; 64],
}

fn zeroed_header() -> MachMsgHeader {
    MachMsgHeader {
        msgh_bits: 0,
        msgh_size: 0,
        msgh_remote_port: MACH_PORT_NULL,
        msgh_local_port: MACH_PORT_NULL,
        msgh_voucher_port: MACH_PORT_NULL,
        msgh_id: 0,
    }
}

#[test]
fn self_traps_and_port_deallocate() {
    let task = mach_exc::mach_task_self();
    assert_ne!(task, MACH_PORT_NULL);

    let thread = mach_exc::mach_thread_self();
    assert_ne!(thread, MACH_PORT_NULL);
    // SAFETY: `task` 为当前任务端口名，`thread` 由 `mach_thread_self` 返回的 send right。
    let kr = unsafe { mach_exc::mach_port_deallocate(task, thread) }.unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
}

#[test]
fn port_allocate_and_message_roundtrip() {
    let task = mach_exc::mach_task_self();
    let mut port = MACH_PORT_NULL;
    // SAFETY: `task` 为当前任务端口名，`port` 为栈上可写端口名变量。
    let kr =
        unsafe { mach_exc::mach_port_allocate(task, consts::MACH_PORT_RIGHT_RECEIVE, &mut port) }
            .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
    assert_ne!(port, MACH_PORT_NULL);

    // SAFETY: `task` 为当前任务端口名，`port` 持有刚分配的 receive right。
    let kr = unsafe {
        mach_exc::mach_port_insert_right(task, port, port, consts::MACH_MSG_TYPE_MAKE_SEND)
    }
    .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);

    let header_size = size_of::<MachMsgHeader>() as u32;
    let mut message = MachMsgHeader {
        msgh_bits: consts::MACH_MSG_TYPE_COPY_SEND,
        msgh_size: header_size,
        msgh_remote_port: port,
        msgh_local_port: MACH_PORT_NULL,
        msgh_voucher_port: MACH_PORT_NULL,
        msgh_id: 0x1234_5678,
    };
    // SAFETY: `message` 为有效且已初始化的 24 字节简单消息头，目标端口 `port`
    // 已插入 send right；`send_size` 与消息大小一致且无接收缓冲区。
    let kr = unsafe {
        mach_exc::mach_msg(
            &mut message,
            consts::MACH_SEND_MSG,
            header_size,
            0,
            MACH_PORT_NULL,
            consts::MACH_MSG_TIMEOUT_NONE,
            MACH_PORT_NULL,
        )
    }
    .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);

    let mut received = RecvBuf {
        header: zeroed_header(),
        trailer: [0; 64],
    };
    // SAFETY: `received` 提供足够容纳消息头与 trailer 的可写缓冲区，大小已传入
    // `rcv_size`；`port` 为有效 receive right 名称。
    let kr = unsafe {
        mach_exc::mach_msg(
            &mut received.header,
            consts::MACH_RCV_MSG,
            0,
            size_of::<RecvBuf>() as u32,
            port,
            consts::MACH_MSG_TIMEOUT_NONE,
            MACH_PORT_NULL,
        )
    }
    .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
    assert_eq!(received.header.msgh_id, 0x1234_5678);
    assert_eq!(received.header.msgh_size, header_size);

    // SAFETY: `port` 是当前任务内通过 `mach_port_insert_right` 创建的 send right。
    let kr = unsafe { mach_exc::mach_port_deallocate(task, port) }.unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
}

#[test]
fn exception_ports_query_smoke() {
    let task = mach_exc::mach_task_self();

    let mut masks = [0u32; consts::EXC_TYPES_COUNT];
    let mut handlers = [MACH_PORT_NULL; consts::EXC_TYPES_COUNT];
    let mut behaviors = [0i32; consts::EXC_TYPES_COUNT];
    let mut flavors = [0i32; consts::EXC_TYPES_COUNT];
    let mut count = consts::EXC_TYPES_COUNT as u32;
    // SAFETY: `task` 为当前任务端口名，四个输出数组长度均为 `EXC_TYPES_COUNT`，
    // `count` 初值为数组容量且为可写的栈上变量；mask 为 0 的只读查询不修改进程状态。
    let kr = unsafe {
        mach_exc::task_get_exception_ports(
            task,
            0,
            masks.as_mut_ptr(),
            &mut count,
            handlers.as_mut_ptr(),
            behaviors.as_mut_ptr(),
            flavors.as_mut_ptr(),
        )
    }
    .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
    assert!(count as usize <= consts::EXC_TYPES_COUNT);

    let thread = mach_exc::mach_thread_self();
    assert_ne!(thread, MACH_PORT_NULL);
    let mut masks = [0u32; consts::EXC_TYPES_COUNT];
    let mut handlers = [MACH_PORT_NULL; consts::EXC_TYPES_COUNT];
    let mut behaviors = [0i32; consts::EXC_TYPES_COUNT];
    let mut flavors = [0i32; consts::EXC_TYPES_COUNT];
    let mut count = consts::EXC_TYPES_COUNT as u32;
    // SAFETY: `thread` 为当前线程有效 send right 端口名，四个输出数组长度均为
    // `EXC_TYPES_COUNT`，`count` 初值为数组容量；mask 为 0 的只读查询不修改状态。
    let kr = unsafe {
        mach_exc::thread_get_exception_ports(
            thread,
            0,
            masks.as_mut_ptr(),
            &mut count,
            handlers.as_mut_ptr(),
            behaviors.as_mut_ptr(),
            flavors.as_mut_ptr(),
        )
    }
    .unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
    assert!(count as usize <= consts::EXC_TYPES_COUNT);

    // SAFETY: `thread` 由 `mach_thread_self` 返回的 send right，调用方负责释放。
    let kr = unsafe { mach_exc::mach_port_deallocate(task, thread) }.unwrap();
    assert_eq!(kr, consts::KERN_SUCCESS);
}
