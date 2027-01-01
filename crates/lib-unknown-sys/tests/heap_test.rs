// SPDX-License-Identifier: MPL-2.0

//! `heap` 高层全局分配器与平台堆原语测试。
//!
//! - 进程内用例：`os::unix::heap` / `os::win::heap` 原始封装以及各
//!   `GlobalAlloc` 适配器的对齐、清零、realloc 与释放路径；
//! - 动态编译用例（`lib-unknown-compiletest`）：在独立临时工程中把分配器注册为
//!   `#[global_allocator]`，验证真实 `Vec` / `Box` / `format!` 分配行为。

#![cfg(all(feature = "sys-heap", any(unix, windows)))]

use core::alloc::{GlobalAlloc, Layout};
use std::time::Duration;

use lib_unknown_compiletest::{BatchRunner, RunnerResult, Task};

fn exercise_allocator<A: GlobalAlloc>(alloc: A) {
    // SAFETY: 全部指针均来自本分配器的对应 `alloc` / `realloc` 调用，访问范围不越过
    // 请求的布局大小，且释放后不再使用。
    unsafe {
        let layout = Layout::from_size_align(24, 8).expect("layout");
        let ptr = alloc.alloc(layout);
        assert!(!ptr.is_null(), "alloc returned null");
        for i in 0..24 {
            ptr.add(i).write(i as u8);
        }
        let ptr = alloc.realloc(ptr, layout, 64);
        assert!(!ptr.is_null(), "realloc returned null");
        for i in 0..24 {
            assert_eq!(ptr.add(i).read(), i as u8, "realloc lost byte {i}");
        }
        let new_layout = Layout::from_size_align(64, 8).expect("new layout");
        alloc.dealloc(ptr, new_layout);

        let zero_layout = Layout::from_size_align(256, 64).expect("zero layout");
        let zeroed = alloc.alloc_zeroed(zero_layout);
        assert!(!zeroed.is_null(), "alloc_zeroed returned null");
        assert_eq!(zeroed as usize % 64, 0, "alloc_zeroed alignment");
        for i in 0..256 {
            assert_eq!(zeroed.add(i).read(), 0, "alloc_zeroed byte {i}");
        }
        alloc.dealloc(zeroed, zero_layout);

        let big_align = Layout::from_size_align(128, 4096).expect("big align layout");
        let aligned = alloc.alloc_zeroed(big_align);
        assert!(!aligned.is_null(), "aligned alloc_zeroed returned null");
        assert_eq!(aligned as usize % 4096, 0, "aligned pointer alignment");
        for i in 0..128 {
            assert_eq!(aligned.add(i).read(), 0, "aligned byte {i}");
        }
        alloc.dealloc(aligned, big_align);
    }
}

// =========================================================================
// Unix 原始封装与分配器
// =========================================================================

#[cfg(unix)]
#[test]
fn unix_heap_raw_roundtrip() {
    use lib_unknown_sys::os::unix::heap::{calloc, free, malloc, posix_memalign, realloc};

    // SAFETY: `ptr` 来自本测试的 `malloc`，写入长度不超过请求大小，随后交由 `realloc`。
    unsafe {
        let ptr = malloc(64).expect("malloc");
        assert!(!ptr.is_null());
        let bytes = ptr.cast::<u8>();
        for i in 0..64 {
            bytes.add(i).write(i as u8);
        }

        let ptr = realloc(ptr, 128).expect("realloc");
        assert!(!ptr.is_null());
        let bytes = ptr.cast::<u8>();
        for i in 0..64 {
            assert_eq!(bytes.add(i).read(), i as u8);
        }
        free(ptr).expect("free");
    }

    // SAFETY: `ptr` 来自本测试的 `calloc`，只读取零初始化区域后立即释放。
    unsafe {
        let ptr = calloc(16, 4).expect("calloc");
        let bytes = ptr.cast::<u8>();
        for i in 0..64 {
            assert_eq!(bytes.add(i).read(), 0);
        }
        free(ptr).expect("free calloc");
    }

    // SAFETY: `ptr` 来自本测试的 `posix_memalign`，对齐验证后写入并释放。
    unsafe {
        let ptr = posix_memalign(64, 128).expect("posix_memalign");
        assert_eq!(ptr as usize % 64, 0);
        let bytes = ptr.cast::<u8>();
        bytes.write(0x5A);
        assert_eq!(bytes.read(), 0x5A);
        free(ptr).expect("free aligned");

        // `free(null)` 按 C 语义允许。
        free(core::ptr::null_mut()).expect("free null");
    }
}

#[cfg(unix)]
#[test]
fn unix_global_allocators_roundtrip() {
    use lib_unknown_sys::heap::{LibcAllocator, MmapAllocator, OsAllocator};

    exercise_allocator(LibcAllocator);
    exercise_allocator(MmapAllocator);
    exercise_allocator(OsAllocator);
}

// =========================================================================
// Windows 原始封装与分配器
// =========================================================================

#[cfg(windows)]
#[test]
fn windows_heap_raw_roundtrip() {
    use lib_unknown_sys::os::win::heap::{
        HEAP_ZERO_MEMORY, heap_alloc, heap_free, heap_realloc, heap_size, process_heap,
    };

    let heap = process_heap().expect("GetProcessHeap");
    assert!(!heap.is_null());

    // SAFETY: `heap` 来自 `process_heap`；分配后只访问请求范围内存并交回同一堆释放。
    unsafe {
        let ptr = heap_alloc(heap, HEAP_ZERO_MEMORY, 64).expect("HeapAlloc");
        let bytes = ptr.cast::<u8>();
        for i in 0..64 {
            assert_eq!(bytes.add(i).read(), 0);
        }
        assert!(heap_size(heap, 0, ptr).expect("HeapSize") >= 64);
        for i in 0..64 {
            bytes.add(i).write(i as u8);
        }
        let ptr = heap_realloc(heap, 0, ptr, 128).expect("HeapReAlloc");
        let bytes = ptr.cast::<u8>();
        for i in 0..64 {
            assert_eq!(bytes.add(i).read(), i as u8);
        }
        heap_free(heap, 0, ptr).expect("HeapFree");
    }
}

#[cfg(windows)]
#[test]
fn windows_global_allocators_roundtrip() {
    use lib_unknown_sys::heap::{OsAllocator, ProcessHeapAllocator};

    exercise_allocator(ProcessHeapAllocator);
    exercise_allocator(OsAllocator);
}

// =========================================================================
// 动态编译用例：独立 crate 注册为全局分配器
// =========================================================================

fn sys_deps() -> String {
    format!(
        r#"lib-unknown-sys = {{ path = {:?}, default-features = false, features = ["sys-heap"] }}"#,
        env!("CARGO_MANIFEST_DIR")
    )
}

fn assert_ok(tag: &str, result: &RunnerResult) {
    assert!(
        result.ok && result.system_err.is_none(),
        "任务 {tag} 失败：{result}"
    );
}

fn allocator_probe_source(allocator: &str) -> String {
    format!(
        r#"use lib_unknown_sys::heap::{allocator};

#[global_allocator]
static ALLOC: {allocator} = {allocator};

#[repr(align(64))]
struct Aligned([u8; 64]);

fn main() {{
    let mut values: Vec<u32> = Vec::new();
    for i in 0..256u32 {{
        values.push(i);
    }}
    assert_eq!(values.iter().copied().sum::<u32>(), (0..256u32).sum());

    let zeroed = vec![0u8; 8192];
    assert!(zeroed.iter().all(|&b| b == 0));

    let mut bytes = vec![0u8; 4096];
    for (i, b) in bytes.iter_mut().enumerate() {{
        *b = (i & 0xff) as u8;
    }}
    bytes.resize(16384, 0x5A);
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[123], 123);
    assert_eq!(bytes[8192], 0x5A);

    let aligned = Box::new(Aligned([0xAB; 64]));
    assert_eq!(aligned.0[0], 0xAB);

    let boxed = Box::new(0x1234_5678u64);
    assert_eq!(*boxed, 0x1234_5678);

    let text = format!("{{}}", values[255]);
    assert_eq!(text, "255");
    println!("ok");
}}
"#
    )
}

#[test]
fn global_allocator_compiletest() {
    let deps = sys_deps();
    let mut tasks = Vec::new();

    #[cfg(unix)]
    {
        tasks.push(
            Task::new("libc_allocator", allocator_probe_source("LibcAllocator"))
                .with_deps(deps.clone()),
        );
        tasks.push(
            Task::new("mmap_allocator", allocator_probe_source("MmapAllocator"))
                .with_deps(deps.clone()),
        );
        tasks.push(
            Task::new("os_allocator", allocator_probe_source("OsAllocator"))
                .with_deps(deps.clone()),
        );
    }
    #[cfg(windows)]
    {
        tasks.push(
            Task::new(
                "process_heap_allocator",
                allocator_probe_source("ProcessHeapAllocator"),
            )
            .with_deps(deps.clone()),
        );
        tasks.push(
            Task::new("os_allocator", allocator_probe_source("OsAllocator"))
                .with_deps(deps.clone()),
        );
    }

    let expected = tasks.len();
    let results = BatchRunner::new()
        .use_cache(true)
        .timeout(Duration::from_secs(600))
        .run(tasks);

    assert_eq!(results.len(), expected + 1, "结果数量不符：{results:?}");
    assert_eq!(results[0].0, "init_cache");
    assert_ok(&results[0].0, &results[0].1);

    for (tag, result) in &results[1..] {
        assert_ok(tag, result);
        assert_eq!(result.stdout, "ok\n", "{tag} 标准输出不符：{result}");
        assert_eq!(result.stderr, "", "{tag} 标准错误不符：{result}");
        assert_eq!(result.exit_code, 0, "{tag} 退出码不符：{result}");
    }
}
