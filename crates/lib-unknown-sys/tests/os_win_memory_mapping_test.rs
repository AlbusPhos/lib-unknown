// SPDX-License-Identifier: MPL-2.0

//! `os::win` 虚拟内存、文件映射与 `DeviceIoControl` 原语测试。

#![cfg(all(windows, feature = "sys-win"))]

use core::ffi::c_void;
use core::mem::size_of;

use lib_unknown_sys::os::win::device;
use lib_unknown_sys::os::win::handle::{self, Handle};
use lib_unknown_sys::os::win::mapping;
use lib_unknown_sys::os::win::memory::{self, MemoryBasicInformation};

fn empty_memory_info() -> MemoryBasicInformation {
    MemoryBasicInformation {
        base_address: core::ptr::null_mut(),
        allocation_base: core::ptr::null_mut(),
        allocation_protect: 0,
        #[cfg(target_pointer_width = "64")]
        partition_id: 0,
        region_size: 0,
        state: 0,
        protect: 0,
        region_type: 0,
    }
}

#[test]
fn virtual_memory_alloc_query_protect_free() {
    const SIZE: usize = 4096;

    // SAFETY: 请求全新的匿名内存，地址为空，不会覆盖任何现有映射。
    let ptr = unsafe {
        memory::virtual_alloc(
            core::ptr::null_mut(),
            SIZE,
            memory::MEM_COMMIT | memory::MEM_RESERVE,
            memory::PAGE_READWRITE,
        )
    }
    .expect("VirtualAlloc failed");
    assert!(!ptr.is_null());

    // SAFETY: `ptr` 指向刚分配、可读写且至少 `SIZE` 字节的区域。
    unsafe {
        let byte_ptr = ptr.cast::<u8>();
        byte_ptr.write(0x5A);
        assert_eq!(byte_ptr.read(), 0x5A);
    }

    memory::flush_instruction_cache(ptr.cast_const(), 16).expect("FlushInstructionCache failed");

    let mut info = empty_memory_info();
    // SAFETY: `ptr` 是刚分配的有效地址；`info` 独占可写。
    let bytes =
        unsafe { memory::virtual_query(ptr.cast_const(), &mut info) }.expect("VirtualQuery failed");
    assert!(
        bytes >= size_of::<MemoryBasicInformation>(),
        "VirtualQuery wrote {bytes} bytes, expected at least {}",
        size_of::<MemoryBasicInformation>()
    );
    let base = info.base_address as usize;
    let addr = ptr as usize;
    assert!(addr >= base, "region base {base:#x} > address {addr:#x}");
    assert!(
        addr - base < info.region_size,
        "address {addr:#x} outside region [{base:#x}, +{:#x})",
        info.region_size
    );
    assert_ne!(info.state & memory::MEM_COMMIT, 0);
    assert_eq!(info.protect & 0xff, memory::PAGE_READWRITE);

    // SAFETY: `ptr` 指向已提交页面，范围恰好是一页；没有与新保护属性冲突的引用。
    let old_protect = unsafe { memory::virtual_protect(ptr, SIZE, memory::PAGE_READONLY) }
        .expect("VirtualProtect to PAGE_READONLY failed");
    assert_eq!(old_protect & 0xff, memory::PAGE_READWRITE);

    let mut info = empty_memory_info();
    // SAFETY: 页面仍处于已提交状态；只查询属性，不读取页面内容。
    let bytes = unsafe { memory::virtual_query(ptr.cast_const(), &mut info) }
        .expect("VirtualQuery after protect failed");
    assert!(bytes >= size_of::<MemoryBasicInformation>());
    assert_eq!(info.protect & 0xff, memory::PAGE_READONLY);

    // SAFETY: 同上，恢复为可读写且范围恰好一页；当前没有写入。
    let old_protect = unsafe { memory::virtual_protect(ptr, SIZE, memory::PAGE_READWRITE) }
        .expect("VirtualProtect restore failed");
    assert_eq!(old_protect & 0xff, memory::PAGE_READONLY);

    // SAFETY: `ptr` 来自上方成功的 `VirtualAlloc`，`MEM_RELEASE` 要求 `size` 为 0，
    // 且已无任何指向该区域的引用。
    unsafe { memory::virtual_free(ptr, 0, memory::MEM_RELEASE) }.expect("VirtualFree failed");
}

#[test]
fn virtual_memory_rejects_invalid_arguments() {
    // SAFETY: 长度为 0 的请求不会映射内存，Win32 返回错误。
    let alloc = unsafe {
        memory::virtual_alloc(
            core::ptr::null_mut(),
            0,
            memory::MEM_COMMIT,
            memory::PAGE_READWRITE,
        )
    };
    assert!(alloc.is_err(), "VirtualAlloc(size = 0) should fail");

    // SAFETY: 空指针与 `MEM_RELEASE` 会被 Win32 拒绝，不会解引用任何内存。
    let free = unsafe { memory::virtual_free(core::ptr::null_mut(), 0, memory::MEM_RELEASE) };
    assert!(free.is_err(), "VirtualFree(NULL, MEM_RELEASE) should fail");
}

#[test]
fn pagefile_mapping_view_roundtrip() {
    const SIZE: usize = 4096;

    let mapping_handle =
        mapping::create_file_mapping_w(None, mapping::PAGE_READWRITE, SIZE as u64, None)
            .expect("CreateFileMappingW failed");

    // SAFETY: `mapping_handle` 刚创建且未关闭，`FILE_MAP_ALL_ACCESS` 与
    // `PAGE_READWRITE` 兼容，偏移与长度在节大小范围内。
    let view =
        unsafe { mapping::map_view_of_file(mapping_handle, mapping::FILE_MAP_ALL_ACCESS, 0, SIZE) }
            .expect("MapViewOfFile failed");
    assert!(!view.is_null());

    let bytes_ptr = view.cast_mut().cast::<u8>();
    // SAFETY: `view` 映射了 `SIZE` 字节且具有读写权限，偏移均在视图范围内。
    unsafe {
        bytes_ptr.write(0xA5);
        bytes_ptr.add(SIZE - 1).write(0x5A);
        assert_eq!(bytes_ptr.read(), 0xA5);
        assert_eq!(bytes_ptr.add(SIZE - 1).read(), 0x5A);
    }

    // SAFETY: `view` 来自上方成功的 `MapViewOfFile`，且已无任何引用/指针访问。
    unsafe { mapping::unmap_view_of_file(view) }.expect("UnmapViewOfFile failed");
    handle::close(mapping_handle).expect("CloseHandle failed");
}

#[test]
fn mapping_rejects_invalid_handle_and_zero_pagefile_size() {
    // SAFETY: `INVALID_HANDLE_VALUE` 不是有效的节句柄；Win32 在系统调用边界
    // 拒绝它，不会解引用任何内存。
    let view = unsafe {
        mapping::map_view_of_file(
            handle::INVALID_HANDLE_VALUE,
            mapping::FILE_MAP_READ,
            0,
            4096,
        )
    };
    assert!(view.is_err(), "MapViewOfFile(invalid handle) should fail");

    let created = mapping::create_file_mapping_w(None, mapping::PAGE_READWRITE, 0, None);
    assert!(
        created.is_err(),
        "pagefile-backed CreateFileMappingW(max_size = 0) should fail"
    );
}

#[test]
fn get_file_size_ex_reads_length_and_rejects_invalid_handle() {
    use std::os::windows::io::AsRawHandle;

    let path = std::env::temp_dir().join(format!(
        "lib-unknown-w8-get-file-size-{}.tmp",
        std::process::id()
    ));
    std::fs::write(&path, b"0123456789abcdef").expect("write temp file");
    let file = std::fs::File::open(&path).expect("open temp file");
    let raw: *mut c_void = file.as_raw_handle();
    let size = mapping::get_file_size_ex(Handle::from_raw(raw)).expect("GetFileSizeEx failed");
    assert_eq!(size, 16);
    drop(file);
    let _ = std::fs::remove_file(&path);

    let invalid = mapping::get_file_size_ex(handle::INVALID_HANDLE_VALUE);
    assert!(
        invalid.is_err(),
        "GetFileSizeEx(invalid handle) should fail"
    );
}

#[test]
fn device_io_control_rejects_invalid_handle() {
    let input: [u8; 0] = [];
    let mut output: [u8; 0] = [];
    // SAFETY: 无效句柄会被 Win32 拒绝；空切片不提供任何可解引用缓冲区。
    let result =
        unsafe { device::device_io_control(handle::INVALID_HANDLE_VALUE, 0, &input, &mut output) };
    assert!(
        result.is_err(),
        "DeviceIoControl(invalid handle) should fail"
    );
}
