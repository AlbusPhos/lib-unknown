// SPDX-License-Identifier: MPL-2.0

//! 跨平台全局分配器适配器。
//!
//! 本模块只提供实现 `core::alloc::GlobalAlloc` 的类型，**不会**在库内声明
//! `#[global_allocator]`；最终二进制需要自行选择并注册唯一的全局分配器：
//!
//! ```rust,no_run
//! use lib_unknown_sys::heap::OsAllocator;
//!
//! #[global_allocator]
//! static ALLOC: OsAllocator = OsAllocator;
//! ```
//!
//! Unix 上提供两类后端：
//!
//! - `LibcAllocator`：通过 [`crate::resolve::resolve_now`] 零导入解析 libc /
//!   libSystem 的 `malloc` / `free` / `calloc` / `realloc` / `posix_memalign`；
//!   只适用于动态加载 libc 的进程；
//! - `MmapAllocator`：基于裸 `mmap` / `munmap` 系统调用的页面分配器，适用于
//!   静态链接、freestanding 或没有 malloc 的场景；每个分配至少占用一个内存页，
//!   不适合大量小对象分配。
//!
//! `OsAllocator` 在 Unix 上首次分配时尝试解析 libc 堆 API，失败则固定退回
//! `MmapAllocator`；Windows 上使用 `ProcessHeapAllocator`（进程堆）。
//!
//! # 与 `alloc` 特性的关系
//!
//! 本模块不依赖 `alloc` crate 或现有的 `"alloc"` 特性；`"alloc"` 特性仍只控制
//! `Vec` / `String` 等拥有型便利接口。启用 `"sys-heap"` 不会自动启用 `"alloc"`
//! 或 `"std"`，反之亦然。注册后，进程内所有使用 `alloc` crate 的类型都会通过该
//! 全局分配器分配内存。
//!
//! # Feature flags
//!
//! 需要启用 `"sys-heap"` 特性。

use core::alloc::{GlobalAlloc, Layout};
use lib_unknown_polymorphism::poly;

#[cfg(unix)]
use core::ffi::c_void;
#[cfg(unix)]
use lib_unknown_lock::OnceLock;

#[cfg(unix)]
use crate::os::unix::abi::{CallocFn, FreeFn, MallocFn, PosixMemalignFn, ReallocFn};
#[cfg(unix)]
use crate::resolve::resolve_now;

#[cfg(unix)]
use crate::syscall::flags::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};

#[cfg(windows)]
use core::ffi::c_void;
#[cfg(windows)]
use lib_unknown_lock::OnceLock;

#[cfg(windows)]
use crate::os::win::abi::{GetProcessHeapFn, HeapAllocFn, HeapFreeFn, HeapReAllocFn};
#[cfg(windows)]
use crate::os::win::handle::Handle;
#[cfg(windows)]
use crate::resolve::resolve_now;

// =========================================================================
// 通用辅助函数
// =========================================================================

/// 把地址向上对齐到 `align`（`align` 必须为非零 2 的幂）；溢出返回 `None`。
#[poly(inline = 0.95)]
fn align_up(value: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

/// 逐字节复制，使用 volatile 访问避免生成 `memcpy` 等隐式 libc 调用。
///
/// # Safety
///
/// `src` 与 `dst` 各自必须指向至少 `len` 字节的有效区域，且两者在复制区间内
/// 不重叠；`dst` 可写、`src` 可读。
#[poly(inline = 0.85)]
unsafe fn copy_bytes_volatile(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        // SAFETY: 调用方保证 `src`/`dst` 在 `0..len` 范围有效且不重叠；逐字节
        // volatile 读写不会越过边界。
        unsafe {
            let byte = core::ptr::read_volatile(src.add(i));
            core::ptr::write_volatile(dst.add(i), byte);
        }
        i += 1;
    }
}

/// 逐字节清零，使用 volatile 写入避免生成 `memset` 等隐式 libc 调用。
///
/// # Safety
///
/// `dst` 必须指向至少 `len` 字节的有效可写区域。
#[cfg(unix)]
#[poly(inline = 0.85)]
unsafe fn zero_bytes_volatile(dst: *mut u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        // SAFETY: 调用方保证 `dst` 在 `0..len` 范围可写。
        unsafe {
            core::ptr::write_volatile(dst.add(i), 0);
        }
        i += 1;
    }
}

// =========================================================================
// Unix：libc 堆适配器
// =========================================================================

#[cfg(unix)]
#[derive(Clone, Copy)]
struct LibcApi {
    malloc: MallocFn,
    calloc: CallocFn,
    realloc: ReallocFn,
    free: FreeFn,
    posix_memalign: PosixMemalignFn,
}

#[cfg(unix)]
#[poly(inline = 0.1, cold = 0.9)]
fn resolve_libc_api() -> Option<LibcApi> {
    // SAFETY: `resolve_now` 只返回已加载镜像中的导出地址；下方函数指针类型与
    // libc 真实 ABI 完全一致，且只在调用对应 C 函数时使用。
    let malloc = unsafe { resolve_now::<MallocFn>(c"malloc") }?;
    // SAFETY: 同上，符号为 `calloc`。
    let calloc = unsafe { resolve_now::<CallocFn>(c"calloc") }?;
    // SAFETY: 同上，符号为 `realloc`。
    let realloc = unsafe { resolve_now::<ReallocFn>(c"realloc") }?;
    // SAFETY: 同上，符号为 `free`。
    let free = unsafe { resolve_now::<FreeFn>(c"free") }?;
    // SAFETY: 同上，符号为 `posix_memalign`。
    let posix_memalign = unsafe { resolve_now::<PosixMemalignFn>(c"posix_memalign") }?;
    Some(LibcApi {
        malloc,
        calloc,
        realloc,
        free,
        posix_memalign,
    })
}

/// Unix libc 堆适配器。
///
/// 首次分配时一次性解析并缓存 libc / libSystem 的堆函数指针；解析结果会一直保留。
/// 若目标进程没有动态加载的 libc（完全静态或 static-pie 主程序），解析失败后本
/// 分配器的所有分配都会返回空指针，此时请改用 [`MmapAllocator`] 或
/// [`OsAllocator`]。
///
/// # Feature flags
///
/// 需要启用 `"sys-heap"` 特性。
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
pub struct LibcAllocator;

#[cfg(unix)]
impl LibcAllocator {
    /// 创建 libc 分配器实例（零大小类型）。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(unix)]
#[poly(inline = 0.9)]
fn libc_api() -> Option<&'static LibcApi> {
    static API: OnceLock<Option<LibcApi>> = OnceLock::new();
    API.call_once(resolve_libc_api).as_ref()
}

/// libc 的 `malloc` / `posix_memalign` 可保证的最小对齐（按指针宽度保守取值）。
#[cfg(unix)]
const LIBC_MIN_ALIGN: usize = core::mem::size_of::<*mut c_void>();

#[cfg(unix)]
#[poly(inline = 0.9)]
unsafe fn libc_alloc(api: &LibcApi, layout: Layout, zeroed: bool) -> *mut u8 {
    if layout.size() == 0 {
        return core::ptr::null_mut();
    }
    if layout.align() > LIBC_MIN_ALIGN {
        let mut out: *mut c_void = core::ptr::null_mut();
        // SAFETY: `api.posix_memalign` 为 libc `posix_memalign` 的真实函数指针；
        // `layout.align()` 是 2 的幂且大于指针宽度，满足其对齐前提；`out` 指向
        // 栈上有效可写的指针槽位。
        let code = unsafe { (api.posix_memalign)(&mut out, layout.align(), layout.size()) };
        if code != 0 || out.is_null() {
            return core::ptr::null_mut();
        }
        let ptr = out.cast::<u8>();
        if zeroed {
            // SAFETY: `posix_memalign` 成功返回至少 `layout.size()` 字节的可写区域；
            // 使用 volatile 循环清零，避免隐式 memset 依赖。
            unsafe { zero_bytes_volatile(ptr, layout.size()) };
        }
        return ptr;
    }
    let ptr = if zeroed {
        // SAFETY: `api.calloc` 为 libc `calloc` 的真实函数指针；`1` 与
        // `layout.size()` 按值传递，避免乘法溢出。
        unsafe { (api.calloc)(1, layout.size()) }
    } else {
        // SAFETY: `api.malloc` 为 libc `malloc` 的真实函数指针；大小按值传递。
        unsafe { (api.malloc)(layout.size()) }
    };
    ptr.cast::<u8>()
}

#[cfg(unix)]
#[poly(inline = 0.9)]
unsafe fn libc_dealloc(api: &LibcApi, ptr: *mut u8, _layout: Layout) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `api.free` 为 libc `free` 的真实函数指针；`ptr` 必须由同一 libc
    // 堆分配（调用方按 `GlobalAlloc` 契约保证），`free` 可释放 malloc 与
    // posix_memalign 返回的块。
    unsafe { (api.free)(ptr.cast::<c_void>()) };
}

#[cfg(unix)]
#[poly(inline = 0.7)]
unsafe fn libc_realloc(api: &LibcApi, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    if new_size == 0 {
        return core::ptr::null_mut();
    }
    if layout.align() <= LIBC_MIN_ALIGN {
        // SAFETY: `api.realloc` 为 libc `realloc` 的真实函数指针；`ptr` 来自同一
        // libc 堆，`new_size` 按值传递。失败时返回空指针且原块保持有效。
        return unsafe { (api.realloc)(ptr.cast::<c_void>(), new_size) }.cast::<u8>();
    }
    let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: 调用方保证 `ptr` 来自本分配器且 `layout` 与分配时一致；新布局
    // 由原布局同一对齐生成。
    let new_ptr = unsafe { libc_alloc(api, new_layout, false) };
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let copy_len = layout.size().min(new_size);
    // SAFETY: `ptr` 有效可读 `layout.size()` 字节，`new_ptr` 有效可写
    // `new_size` 字节，两个区域不重叠；复制长度为两者最小值。
    unsafe { copy_bytes_volatile(new_ptr, ptr, copy_len) };
    // SAFETY: `ptr` 来自同一 libc 堆且不再被使用。
    unsafe { libc_dealloc(api, ptr, layout) };
    new_ptr
}

// SAFETY: `LibcAllocator` 的 alloc/dealloc/alloc_zeroed/realloc 均委托给同一
// libc 堆函数组；空指针结果表示失败，分配与释放使用相同后端，满足 `GlobalAlloc`
// 的安全契约。
#[cfg(unix)]
unsafe impl GlobalAlloc for LibcAllocator {
    #[poly(inline = 0.9)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match libc_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { libc_alloc(api, layout, false) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.9)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(api) = libc_api() {
            // SAFETY: `ptr` 来自本分配器的 `alloc`，且 `layout` 与分配时一致。
            unsafe { libc_dealloc(api, ptr, layout) };
        }
    }

    #[poly(inline = 0.8)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match libc_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { libc_alloc(api, layout, true) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.7)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        match libc_api() {
            // SAFETY: `ptr` 来自本分配器且 `layout` 与分配时一致；`new_size` 由
            // `GlobalAlloc` 调用方保证大于零。
            Some(api) => unsafe { libc_realloc(api, ptr, layout, new_size) },
            None => core::ptr::null_mut(),
        }
    }
}

// =========================================================================
// Unix：mmap 页面分配器
// =========================================================================

#[cfg(unix)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MmapHeader {
    base: *mut u8,
    len: usize,
}

#[cfg(unix)]
const MMAP_HEADER_SIZE: usize = core::mem::size_of::<MmapHeader>();

#[cfg(unix)]
#[poly(inline = 0.9)]
unsafe fn mmap_alloc(layout: Layout) -> *mut u8 {
    if layout.size() == 0 {
        return core::ptr::null_mut();
    }
    let Some(total) = layout
        .size()
        .checked_add(layout.align())
        .and_then(|v| v.checked_add(MMAP_HEADER_SIZE))
    else {
        return core::ptr::null_mut();
    };
    // SAFETY: `mmap` 使用匿名私有映射，不会覆盖既有映射；长度为 `total`，fd 为
    // -1 且偏移为 0，成功返回由本分配器独占管理的新映射。
    let base = match unsafe {
        crate::os::unix::mm::mmap(
            core::ptr::null_mut(),
            total,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    } {
        Ok(ptr) => ptr,
        Err(_) => return core::ptr::null_mut(),
    };
    let base_addr = base as usize;
    let Some(aligned) = base_addr
        .checked_add(MMAP_HEADER_SIZE)
        .and_then(|v| align_up(v, layout.align()))
    else {
        // SAFETY: `base` 来自上方成功的 `mmap`，总长度 `total` 与映射时一致，
        // 且还没有创建任何引用。
        let _ = unsafe { crate::os::unix::mm::munmap(base, total) };
        return core::ptr::null_mut();
    };
    let Some(header_addr) = aligned.checked_sub(MMAP_HEADER_SIZE) else {
        // SAFETY: 同上方失败分支；映射尚未暴露给调用方。
        let _ = unsafe { crate::os::unix::mm::munmap(base, total) };
        return core::ptr::null_mut();
    };
    let Some(end_limit) = base_addr.checked_add(total) else {
        // SAFETY: 同上。
        let _ = unsafe { crate::os::unix::mm::munmap(base, total) };
        return core::ptr::null_mut();
    };
    let Some(end) = aligned.checked_add(layout.size()) else {
        // SAFETY: 同上。
        let _ = unsafe { crate::os::unix::mm::munmap(base, total) };
        return core::ptr::null_mut();
    };
    if end > end_limit {
        // SAFETY: 同上。
        let _ = unsafe { crate::os::unix::mm::munmap(base, total) };
        return core::ptr::null_mut();
    }
    let header = header_addr as *mut MmapHeader;
    // SAFETY: `header_addr` 位于映射 `[base, base + total)` 内且按 `MmapHeader`
    // 对齐；`base`/`total` 记录映射信息供 dealloc 使用。返回地址 `aligned` 的
    // 用户区域位于映射内，匿名映射初始为零。
    unsafe {
        header.write(MmapHeader { base, len: total });
    }
    aligned as *mut u8
}

#[cfg(unix)]
#[poly(inline = 0.9)]
unsafe fn mmap_dealloc(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: 调用方保证 `ptr` 来自 `mmap_alloc` 且尚未释放；其前方
    // `MMAP_HEADER_SIZE` 字节处保存了有效的映射基址与长度。
    unsafe {
        let header = ptr.sub(MMAP_HEADER_SIZE).cast::<MmapHeader>().read();
        let _ = crate::os::unix::mm::munmap(header.base, header.len);
    }
}

#[cfg(unix)]
#[poly(inline = 0.7)]
unsafe fn mmap_realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    if new_size == 0 {
        return core::ptr::null_mut();
    }
    let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `new_layout` 由合法布局生成。
    let new_ptr = unsafe { mmap_alloc(new_layout) };
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let copy_len = layout.size().min(new_size);
    // SAFETY: `ptr` 与 `new_ptr` 分别来自不同的有效映射，互不重叠；长度不超过
    // 两者各自的可访问大小。
    unsafe { copy_bytes_volatile(new_ptr, ptr, copy_len) };
    // SAFETY: `ptr` 来自 `mmap_alloc` 且不再使用。
    unsafe { mmap_dealloc(ptr) };
    new_ptr
}

/// Unix `mmap` / `munmap` 页面分配器。
///
/// 每次分配建立独立的匿名私有映射，释放时解除整个映射；返回区域天然按页清零。
/// 每个分配至少占用一个内存页并产生系统调用，适合 freestanding / 静态进程的
/// 最小分配器场景，不适用于高频小对象分配。对于普通动态链接 Unix 程序应优先
/// 选择 [`LibcAllocator`] 或 [`OsAllocator`]。
///
/// # Feature flags
///
/// 需要启用 `"sys-heap"` 特性。
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MmapAllocator;

#[cfg(unix)]
impl MmapAllocator {
    /// 创建 `mmap` 分配器实例（零大小类型）。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

// SAFETY: `MmapAllocator` 为每个分配建立独立匿名映射并在 `dealloc` 中通过前置
// header 恢复基址与长度后解除映射；`realloc` 复制旧内容并按相同对齐重新分配，
// 满足 `GlobalAlloc` 契约。
#[cfg(unix)]
unsafe impl GlobalAlloc for MmapAllocator {
    #[poly(inline = 0.9)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
        unsafe { mmap_alloc(layout) }
    }

    #[poly(inline = 0.9)]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: `ptr` 来自本分配器的 `alloc`，且尚未释放。
        unsafe { mmap_dealloc(ptr) };
    }

    #[poly(inline = 0.8)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // 匿名私有映射的内容由内核保证为全零；header 写在返回区域之前，不污染
        // 返回给调用方的字节。
        // SAFETY: 同上，`layout` 合法且非零。
        unsafe { mmap_alloc(layout) }
    }

    #[poly(inline = 0.7)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: `ptr` 来自本分配器且 `layout` 与分配时一致；`new_size` 由
        // `GlobalAlloc` 调用方保证大于零。
        unsafe { mmap_realloc(ptr, layout, new_size) }
    }
}

// =========================================================================
// Windows：进程堆适配器
// =========================================================================

#[cfg(windows)]
#[derive(Clone, Copy)]
struct WinHeapApi {
    heap: Handle,
    alloc: HeapAllocFn,
    realloc: HeapReAllocFn,
    free: HeapFreeFn,
}

#[cfg(windows)]
#[poly(inline = 0.1, cold = 0.9)]
fn resolve_win_heap_api() -> Option<WinHeapApi> {
    // SAFETY: `resolve_now` 只查找已加载模块；函数指针类型与 Win32 导出签名一致。
    let get_process_heap = unsafe { resolve_now::<GetProcessHeapFn>(c"GetProcessHeap") }?;
    // SAFETY: 同上，符号为 `HeapAlloc`。
    let alloc = unsafe { resolve_now::<HeapAllocFn>(c"HeapAlloc") }?;
    // SAFETY: 同上，符号为 `HeapReAlloc`。
    let realloc = unsafe { resolve_now::<HeapReAllocFn>(c"HeapReAlloc") }?;
    // SAFETY: 同上，符号为 `HeapFree`。
    let free = unsafe { resolve_now::<HeapFreeFn>(c"HeapFree") }?;
    // SAFETY: `GetProcessHeap` 无参数，只返回当前进程堆句柄。
    let raw = unsafe { get_process_heap() };
    let heap = Handle::from_raw(raw);
    if heap.is_null() {
        return None;
    }
    Some(WinHeapApi {
        heap,
        alloc,
        realloc,
        free,
    })
}

/// Windows 进程堆适配器。
///
/// 首次分配时缓存 `GetProcessHeap` 句柄与 `HeapAlloc` / `HeapReAlloc` /
/// `HeapFree` 函数指针，使用默认的线程安全进程堆（flags 不使用
/// `HEAP_NO_SERIALIZE`，也不使用会抛出异常的 `HEAP_GENERATE_EXCEPTIONS`）。
///
/// # Feature flags
///
/// 需要启用 `"sys-heap"` 特性。
#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessHeapAllocator;

#[cfg(windows)]
impl ProcessHeapAllocator {
    /// 创建进程堆分配器实例（零大小类型）。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
#[poly(inline = 0.9)]
fn win_heap_api() -> Option<&'static WinHeapApi> {
    static API: OnceLock<Option<WinHeapApi>> = OnceLock::new();
    API.call_once(resolve_win_heap_api).as_ref()
}

/// 进程堆的 `HeapAlloc` 保证的最小对齐：x64 / ARM64 为 16 字节，x86 为 8 字节。
#[cfg(all(windows, target_pointer_width = "64"))]
const WIN_HEAP_MIN_ALIGN: usize = 16;
/// 进程堆的 `HeapAlloc` 保证的最小对齐：x86 为 8 字节。
#[cfg(all(windows, target_pointer_width = "32"))]
const WIN_HEAP_MIN_ALIGN: usize = 8;

#[cfg(windows)]
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;

#[cfg(windows)]
#[poly(inline = 0.9)]
unsafe fn win_heap_alloc(api: &WinHeapApi, layout: Layout, zeroed: bool) -> *mut u8 {
    if layout.size() == 0 {
        return core::ptr::null_mut();
    }
    let flags = if zeroed { HEAP_ZERO_MEMORY } else { 0 };
    if layout.align() <= WIN_HEAP_MIN_ALIGN {
        // SAFETY: `api.alloc` 为 `HeapAlloc` 的真实函数指针，`api.heap` 为进程堆
        // 句柄；flags 不含 `HEAP_NO_SERIALIZE` / `HEAP_GENERATE_EXCEPTIONS`。
        let ptr = unsafe { (api.alloc)(api.heap.as_raw(), flags, layout.size()) };
        return ptr.cast::<u8>();
    }
    let Some(total) = layout
        .size()
        .checked_add(layout.align())
        .and_then(|v| v.checked_add(core::mem::size_of::<*mut c_void>()))
    else {
        return core::ptr::null_mut();
    };
    // SAFETY: 同上；多分配的空间用于保存原始块地址并实现大于堆默认对齐的请求。
    let raw = unsafe { (api.alloc)(api.heap.as_raw(), flags, total) };
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    let raw_addr = raw as usize;
    let Some(aligned) = raw_addr
        .checked_add(core::mem::size_of::<*mut c_void>())
        .and_then(|v| align_up(v, layout.align()))
    else {
        // SAFETY: `raw` 来自上方成功的 `HeapAlloc`，尚未暴露给调用方。
        unsafe {
            let _ = (api.free)(api.heap.as_raw(), 0, raw);
        }
        return core::ptr::null_mut();
    };
    let Some(end_limit) = raw_addr.checked_add(total) else {
        // SAFETY: `raw` 来自上方成功的 `HeapAlloc`，尚未暴露给调用方。
        unsafe {
            let _ = (api.free)(api.heap.as_raw(), 0, raw);
        }
        return core::ptr::null_mut();
    };
    let Some(end) = aligned.checked_add(layout.size()) else {
        // SAFETY: 同上。
        unsafe {
            let _ = (api.free)(api.heap.as_raw(), 0, raw);
        }
        return core::ptr::null_mut();
    };
    if end > end_limit {
        // SAFETY: `raw` 来自上方成功的 `HeapAlloc`，尚未暴露给调用方。
        unsafe {
            let _ = (api.free)(api.heap.as_raw(), 0, raw);
        }
        return core::ptr::null_mut();
    }
    let Some(slot_addr) = aligned.checked_sub(core::mem::size_of::<*mut c_void>()) else {
        // SAFETY: 同上。
        unsafe {
            let _ = (api.free)(api.heap.as_raw(), 0, raw);
        }
        return core::ptr::null_mut();
    };
    // SAFETY: `slot_addr` 位于本次分配块内且按指针宽度对齐（`aligned` 是
    // `layout.align() > WIN_HEAP_MIN_ALIGN` 的倍数）；保存原始地址供释放使用。
    // 返回区域在 `aligned..end` 内，`HEAP_ZERO_MEMORY` 已把整块清零。
    unsafe {
        (slot_addr as *mut *mut c_void).write(raw);
    }
    aligned as *mut u8
}

#[cfg(windows)]
#[poly(inline = 0.9)]
unsafe fn win_heap_dealloc(api: &WinHeapApi, ptr: *mut u8, layout: Layout) {
    if ptr.is_null() {
        return;
    }
    let original = if layout.align() > WIN_HEAP_MIN_ALIGN {
        // SAFETY: 大对齐分配在 `ptr - size_of::<*mut c_void>()` 处保存了原始
        // 堆块地址；指针与布局由调用方按 `GlobalAlloc` 契约保证一致。
        unsafe {
            ptr.sub(core::mem::size_of::<*mut c_void>())
                .cast::<*mut c_void>()
                .read()
        }
    } else {
        ptr.cast::<c_void>()
    };
    // SAFETY: `original` 来自本分配器的 `HeapAlloc`，且尚未释放；使用同一个
    // 进程堆句柄释放。
    unsafe {
        let _ = (api.free)(api.heap.as_raw(), 0, original);
    }
}

#[cfg(windows)]
#[poly(inline = 0.7)]
unsafe fn win_heap_realloc(
    api: &WinHeapApi,
    ptr: *mut u8,
    layout: Layout,
    new_size: usize,
) -> *mut u8 {
    if new_size == 0 {
        return core::ptr::null_mut();
    }
    if layout.align() <= WIN_HEAP_MIN_ALIGN {
        // SAFETY: `api.realloc` 为 `HeapReAlloc` 真实函数指针；`ptr` 来自同一
        // 进程堆，`new_size` 按值传递。失败时原块保持有效。
        return unsafe { (api.realloc)(api.heap.as_raw(), 0, ptr.cast::<c_void>(), new_size) }
            .cast::<u8>();
    }
    let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `new_layout` 由合法布局生成。
    let new_ptr = unsafe { win_heap_alloc(api, new_layout, false) };
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let copy_len = layout.size().min(new_size);
    // SAFETY: 两个区域来自不同堆块、互不重叠；复制长度不超过两者大小。
    unsafe { copy_bytes_volatile(new_ptr, ptr, copy_len) };
    // SAFETY: `ptr` 来自本分配器且不再使用。
    unsafe { win_heap_dealloc(api, ptr, layout) };
    new_ptr
}

// SAFETY: `ProcessHeapAllocator` 始终使用同一进程堆句柄与线程安全的
// `HeapAlloc` / `HeapReAlloc` / `HeapFree` 函数，大对齐路径通过整体分配并在释放时
// 恢复原始块地址，满足 `GlobalAlloc` 契约。
#[cfg(windows)]
unsafe impl GlobalAlloc for ProcessHeapAllocator {
    #[poly(inline = 0.9)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { win_heap_alloc(api, layout, false) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.9)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(api) = win_heap_api() {
            // SAFETY: `ptr` 来自本分配器的 `alloc`，且 `layout` 与分配时一致。
            unsafe { win_heap_dealloc(api, ptr, layout) };
        }
    }

    #[poly(inline = 0.8)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { win_heap_alloc(api, layout, true) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.7)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `ptr` 来自本分配器且 `layout` 与分配时一致；`new_size` 由
            // `GlobalAlloc` 调用方保证大于零。
            Some(api) => unsafe { win_heap_realloc(api, ptr, layout, new_size) },
            None => core::ptr::null_mut(),
        }
    }
}

// =========================================================================
// 跨平台自动选择器
// =========================================================================

#[cfg(unix)]
#[derive(Clone, Copy)]
enum UnixBackend {
    Libc(LibcApi),
    Mmap,
}

#[cfg(unix)]
#[poly(inline = 0.9)]
fn unix_backend() -> &'static UnixBackend {
    static BACKEND: OnceLock<UnixBackend> = OnceLock::new();
    BACKEND.call_once(|| match resolve_libc_api() {
        Some(api) => UnixBackend::Libc(api),
        None => UnixBackend::Mmap,
    })
}

/// 跨平台自动选择全局分配器。
///
/// - **Unix**：首次分配时一次性尝试解析 libc / libSystem 堆 API；成功则固定使用
///   libc 堆（等同 `LibcAllocator`），失败则固定退回 `mmap` 页面分配器（等同
///   `MmapAllocator`）。选定后整个进程生命周期内不会切换后端，从而保证释放路径
///   能够识别来源。
/// - **Windows**：使用进程堆（等同 `ProcessHeapAllocator`）。
///
/// 初始化与后续分配都不会分配堆内存，也不会触发 `dlopen` / `LoadLibrary`；解析
/// 失败时分配返回空指针，由调用方的分配失败处理逻辑决定后续行为。
///
/// # Feature flags
///
/// 需要启用 `"sys-heap"` 特性。
#[derive(Debug, Clone, Copy, Default)]
pub struct OsAllocator;

impl OsAllocator {
    /// 创建自动选择分配器实例（零大小类型）。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

// SAFETY: 后端在首次初始化时一次性选定，之后 alloc/dealloc/realloc 始终分派到
// 同一后端，不会混用 libc 与 mmap 指针；各后端自身满足 `GlobalAlloc` 契约。
#[cfg(unix)]
unsafe impl GlobalAlloc for OsAllocator {
    #[poly(inline = 0.9)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match unix_backend() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            UnixBackend::Libc(api) => unsafe { libc_alloc(api, layout, false) },
            // SAFETY: 同上。
            UnixBackend::Mmap => unsafe { mmap_alloc(layout) },
        }
    }

    #[poly(inline = 0.9)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        match unix_backend() {
            // SAFETY: `ptr` 来自同一后端分配，且 `layout` 与分配时一致。
            UnixBackend::Libc(api) => unsafe { libc_dealloc(api, ptr, layout) },
            // SAFETY: `ptr` 来自 `mmap_alloc`，且尚未释放。
            UnixBackend::Mmap => unsafe { mmap_dealloc(ptr) },
        }
    }

    #[poly(inline = 0.8)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match unix_backend() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            UnixBackend::Libc(api) => unsafe { libc_alloc(api, layout, true) },
            // SAFETY: 同上；匿名映射天然零初始化。
            UnixBackend::Mmap => unsafe { mmap_alloc(layout) },
        }
    }

    #[poly(inline = 0.7)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        match unix_backend() {
            // SAFETY: `ptr` 来自同一后端且 `layout` 与分配时一致。
            UnixBackend::Libc(api) => unsafe { libc_realloc(api, ptr, layout, new_size) },
            // SAFETY: 同上。
            UnixBackend::Mmap => unsafe { mmap_realloc(ptr, layout, new_size) },
        }
    }
}

// SAFETY: 与 `ProcessHeapAllocator` 使用同一组进程堆函数与地址恢复逻辑，满足
// `GlobalAlloc` 契约。
#[cfg(windows)]
unsafe impl GlobalAlloc for OsAllocator {
    #[poly(inline = 0.9)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { win_heap_alloc(api, layout, false) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.9)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(api) = win_heap_api() {
            // SAFETY: `ptr` 来自本分配器且 `layout` 与分配时一致。
            unsafe { win_heap_dealloc(api, ptr, layout) };
        }
    }

    #[poly(inline = 0.8)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `layout` 由 `GlobalAlloc` 调用方保证合法且非零。
            Some(api) => unsafe { win_heap_alloc(api, layout, true) },
            None => core::ptr::null_mut(),
        }
    }

    #[poly(inline = 0.7)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        match win_heap_api() {
            // SAFETY: `ptr` 来自本分配器且 `layout` 与分配时一致。
            Some(api) => unsafe { win_heap_realloc(api, ptr, layout, new_size) },
            None => core::ptr::null_mut(),
        }
    }
}
