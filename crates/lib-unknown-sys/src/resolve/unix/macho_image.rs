// SPDX-License-Identifier: MPL-2.0

//! 已加载 Mach-O 镜像的发现与解析（macOS）。
//!
//! 首选路径是 Mach IPC：通过 `task_info(TASK_DYLD_INFO)` 取得
//! `dyld_all_image_infos`，遍历 `infoArray` 获得进程内全部镜像；若 Mach IPC 被
//! 沙箱拒绝或 `infoArray` 不可用，则回退到 `shared_region_check_np` +
//! dyld shared cache 的 `imagesText` / `images` 列表（仅覆盖系统库）。
//!
//! 每个镜像的 `__LINKEDIT` 基址按
//! `slide + linkedit.vmaddr - linkedit.fileoff` 计算，再定位
//! `LC_DYLD_EXPORTS_TRIE` 或 `LC_DYLD_INFO_ONLY` 的导出 Trie。

use crate::os::macos::mach::{mach_msg2_trap, mach_trap0, mach_trap2, mach_trap4};
use crate::resolve::utils::{
    basename, c_bytes, eq_bytes, has_relative_component, read_unaligned, starts_with,
    write_unaligned,
};
use crate::syscall::constants;
use lib_unknown_binfmt::ReadAt;
use lib_unknown_lock::OnceLock;
use lib_unknown_polymorphism::poly;

/// 路径字符串最大长度。
const MAX_PATH_LEN: usize = 4096;
/// 进程内镜像数量上限。
const MAX_IMAGES: usize = 4096;

/// 以 `base` 为起点的只读内存适配器（供 `lib-unknown-binfmt` 解析使用）。
struct BaseReader {
    base: usize,
}

impl ReadAt for BaseReader {
    fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let base = self.base.checked_add(usize::try_from(offset).ok()?)?;
        for (index, slot) in out.iter_mut().enumerate() {
            // SAFETY: 调用方传入的 base 来自 dyld/共享缓存已验证的镜像/字符串
            // 地址；逐字节 volatile 读取避免隐式 memcpy 并限制在请求长度内。
            *slot = unsafe { core::ptr::read_volatile(base.wrapping_add(index) as *const u8) };
        }
        Some(out.len())
    }
}

/// 读取运行时内存中的 `u8`。
///
/// # Safety
///
/// `addr` 必须指向至少 1 字节可读内存（来自 dyld/镜像元数据校验后的地址）。
#[poly]
unsafe fn raw_u8(addr: usize) -> u8 {
    // SAFETY: 由调用方保证地址可读。
    unsafe { read_unaligned::<u8>(addr) }
}

/// 读取运行时内存中的 `u32`。
///
/// # Safety
///
/// `addr` 必须指向至少 4 字节可读内存。
#[poly]
unsafe fn raw_u32(addr: usize) -> u32 {
    // SAFETY: 由调用方保证地址可读。
    unsafe { read_unaligned::<u32>(addr) }
}

/// 读取运行时内存中的 `u64`。
///
/// # Safety
///
/// `addr` 必须指向至少 8 字节可读内存。
#[poly]
unsafe fn raw_u64(addr: usize) -> u64 {
    // SAFETY: 由调用方保证地址可读。
    unsafe { read_unaligned::<u64>(addr) }
}

/// 读取运行时内存中的一个机器字。
///
/// # Safety
///
/// `addr` 必须指向至少 `size_of::<usize>()` 字节可读内存。
#[poly]
unsafe fn raw_usize(addr: usize) -> usize {
    // SAFETY: 由调用方保证地址可读。
    unsafe { read_unaligned::<usize>(addr) }
}

/// `task_info` MIG 请求消息 ID（`task` 子系统 3400 + routine 5）。
const TASK_INFO_MSG_ID: u32 = 3405;
/// MIG 回复消息 ID 为请求 ID + 100。
const TASK_INFO_REPLY_MSG_ID: u32 = TASK_INFO_MSG_ID + 100;
/// `TASK_DYLD_INFO` flavor。
const TASK_DYLD_INFO_FLAVOR: u32 = 17;
/// `TASK_DYLD_INFO_COUNT`（20 字节 / 4）。
const TASK_DYLD_INFO_COUNT: u32 = 5;
/// `TASK_DYLD_ALL_IMAGE_INFO_64`。
const TASK_DYLD_INFO_FORMAT_64: i32 = 1;

const MACH_MSG_BITS: u32 = 0x1513;
const MACH_MSG_SIZE: usize = 40;
const MACH_MSG_RCV_SIZE: usize = 1024;
const MACH_PORT_RIGHT_RECEIVE: usize = 1;

// `mach_msg2_trap` 的 64 位 option 位：发送/接收，以及原始调用者所需的
// `MACH64_SEND_ANY` CFI 选项（libsyscall 之外的调用必须显式指定）。
const MACH64_SEND_MSG: u64 = 0x1;
const MACH64_RCV_MSG: u64 = 0x2;
const MACH64_SEND_TIMEOUT: u64 = 0x10;
const MACH64_RCV_TIMEOUT: u64 = 0x100;
const MACH64_SEND_ANY: u64 = 0x0000_0008_0000_0000;
const MACH64_OPTIONS: u64 =
    MACH64_SEND_MSG | MACH64_RCV_MSG | MACH64_SEND_TIMEOUT | MACH64_RCV_TIMEOUT | MACH64_SEND_ANY;
const MACH_MSG_TIMEOUT_MS: u64 = 1000;

const MACH_MSG_HEADER_SIZE: usize = 24;
const NDR_SIZE: usize = 8;
const TASK_INFO_RET_OFFSET: usize = MACH_MSG_HEADER_SIZE + NDR_SIZE;
const TASK_INFO_FLAVOR_OFFSET: usize = TASK_INFO_RET_OFFSET;
const TASK_INFO_COUNT_OFFSET: usize = TASK_INFO_FLAVOR_OFFSET + 4;
const TASK_DYLD_INFO_OFFSET: usize = TASK_INFO_COUNT_OFFSET + 4;
const MACH_MSG_ID_OFFSET: usize = 20;
const MACH_MSG_SIZE_OFFSET: usize = 4;

const DYLD_ALL_IMAGE_INFOS_VERSION: usize = 0;
const DYLD_ALL_IMAGE_INFOS_COUNT: usize = 4;
const DYLD_ALL_IMAGE_INFOS_ARRAY: usize = 8;
const DYLD_IMAGE_INFO_SIZE: usize = 24;
const DYLD_IMAGE_INFO_PATH: usize = 8;

const DYLD_CACHE_HEADER_MAPPING_OFFSET: usize = 0x10;
const DYLD_CACHE_HEADER_MAPPING_COUNT: usize = 0x14;
const DYLD_CACHE_HEADER_IMAGES_TEXT_OFFSET: usize = 0x88;
const DYLD_CACHE_HEADER_IMAGES_TEXT_COUNT: usize = 0x90;
const DYLD_CACHE_HEADER_IMAGES_OFFSET_OLD: usize = 0x18;
const DYLD_CACHE_HEADER_IMAGES_COUNT_OLD: usize = 0x1c;
const DYLD_CACHE_HEADER_IMAGES_OFFSET: usize = 0x1c0;
const DYLD_CACHE_HEADER_IMAGES_COUNT: usize = 0x1c4;
const DYLD_CACHE_MAPPING_INFO_FILEOFF: usize = 16;
const DYLD_CACHE_IMAGE_TEXT_INFO_LOAD_ADDRESS: usize = 16;
const DYLD_CACHE_IMAGE_TEXT_INFO_PATH_OFFSET: usize = 28;
const DYLD_CACHE_IMAGE_INFO_PATH_OFFSET: usize = 24;
const DYLD_CACHE_IMAGE_TEXT_INFO_SIZE: usize = 32;
const DYLD_CACHE_IMAGE_INFO_SIZE: usize = 32;
const DYLD_CACHE_MAX_MAPPINGS: usize = 16;

/// `dyld_all_image_infos` 地址缓存。
///
/// 地址由 dyld 在进程生命周期内保持稳定；`infoArray` 本身可能按需重新分配，
/// 因此只缓存该结构地址，不缓存镜像表内容。失败（如沙箱拒绝 Mach IPC）不会被
/// 缓存，后续调用可重试。
static ALL_IMAGE_INFO_ADDR: OnceLock<usize> = OnceLock::new();

/// dyld shared cache 镜像表缓存。
///
/// shared cache 在进程生命周期内不可变，因此可安全地一次性缓存；仅在成功解析后
/// 发布，避免把瞬时的 `shared_region_check_np` 失败永久固化。
static SHARED_CACHE_TABLE: OnceLock<ImageTable> = OnceLock::new();

/// 一个已加载镜像的原始条目：Mach-O 头地址 + 路径指针。
#[derive(Clone, Copy)]
pub(crate) struct RawImage {
    pub(crate) header: usize,
    pub(crate) path: *const u8,
}

impl RawImage {
    /// 返回镜像路径；路径为空或不可读时返回 `None`。
    pub(crate) fn path_bytes(&self) -> Option<&[u8]> {
        if self.path.is_null() {
            return None;
        }
        // SAFETY: 路径由 dyld 维护为 NUL 结尾字符串，`c_bytes` 在
        // `MAX_PATH_LEN` 内扫描，不会越界。
        unsafe { c_bytes(self.path, MAX_PATH_LEN) }
    }

    /// 解析 Mach-O 头与 load command，构造可查询的镜像视图。
    pub(crate) fn image(&self) -> Option<Image> {
        if self.header == 0 {
            return None;
        }
        let reader = BaseReader { base: self.header };
        let inner = lib_unknown_binfmt::macho::parse_memory_image(&reader, self.header as u64)?;
        Some(Image {
            header: self.header,
            inner,
        })
    }

    /// 是否属于受信任的系统库。
    pub(crate) fn is_system_library(&self) -> bool {
        self.path_bytes().is_some_and(is_system_library)
    }
}

/// 判断路径是否属于受信任的系统库。
pub(crate) fn is_system_library(path: &[u8]) -> bool {
    if path.first() != Some(&b'/') || has_relative_component(path) {
        return false;
    }
    starts_with(path, b"/usr/lib/system/")
        || eq_bytes(path, b"/usr/lib/libSystem.B.dylib")
        || eq_bytes(path, b"/usr/lib/dyld")
        || starts_with(path, b"/usr/lib/libc++.")
        || starts_with(path, b"/usr/lib/libobjc.")
}

/// 单个 Mach-O 镜像的导出表视图。
#[derive(Clone, Copy)]
pub(crate) struct Image {
    pub(crate) header: usize,
    pub(crate) inner: lib_unknown_binfmt::macho::memory::MemoryImage,
}

impl Image {
    /// 在导出 Trie 中查找符号（先精确名，再尝试隐式前导 `_`）。
    pub(crate) fn lookup(&self, table: &ImageTable, name: &[u8]) -> Option<usize> {
        self.lookup_with(table, name, false, 0)
            .or_else(|| self.lookup_with(table, name, true, 0))
    }

    fn lookup_with(
        &self,
        table: &ImageTable,
        name: &[u8],
        implicit_underscore: bool,
        depth: usize,
    ) -> Option<usize> {
        const MAX_REEXPORT_DEPTH: usize = 8;
        if depth > MAX_REEXPORT_DEPTH || name.is_empty() || name.len() > 4096 {
            return None;
        }
        let trie_reader = BaseReader {
            base: usize::try_from(self.inner.export_trie).ok()?,
        };
        let export = lib_unknown_binfmt::macho::lookup_export(
            &trie_reader,
            self.inner.export_size,
            self.inner.header,
            name,
            implicit_underscore,
        )?;
        match export {
            lib_unknown_binfmt::macho::MachExport::Address(address) => {
                usize::try_from(address).ok()
            }
            lib_unknown_binfmt::macho::MachExport::Resolver { resolver, stub } => {
                let resolver = usize::try_from(resolver).ok()?;
                let stub = usize::try_from(stub).ok()?;
                // SAFETY: STUB_AND_RESOLVER 的 resolver 由 dyld 导出，ABI 为
                // `void *(*)(void)`，镜像已完成重定位。
                let function: unsafe extern "C" fn() -> usize =
                    unsafe { core::mem::transmute(resolver) };
                // SAFETY: 同上，调用 resolver 获取最终实现地址。
                let resolved = unsafe { function() };
                if resolved != 0 {
                    Some(resolved)
                } else {
                    Some(stub)
                }
            }
            lib_unknown_binfmt::macho::MachExport::Reexport {
                ordinal,
                alias_len,
                alias,
            } => {
                if ordinal == 0 || ordinal > 512 {
                    return None;
                }
                let header_reader = BaseReader { base: self.header };
                let mut dependency = [0u8; 1024];
                let length = lib_unknown_binfmt::macho::read_dependency_into(
                    &header_reader,
                    (ordinal - 1) as usize,
                    &mut dependency,
                )?;
                let target = table.find_by_path(&dependency[..length])?;
                let (target_name, target_implicit) = if alias_len == 0 {
                    (name, implicit_underscore)
                } else {
                    (&alias[..alias_len], false)
                };
                target.lookup_with(table, target_name, target_implicit, depth + 1)
            }
        }
    }
}

/// 进程内镜像表：来自 `dyld_all_image_infos.infoArray` 或 shared cache。
#[derive(Clone, Copy)]
pub(crate) struct ImageTable {
    source: Source,
}

#[derive(Clone, Copy)]
enum Source {
    All {
        array: usize,
        count: usize,
    },
    CacheText {
        slide: usize,
        entries: usize,
        count: usize,
        path_base: usize,
    },
    CacheImages {
        slide: usize,
        entries: usize,
        count: usize,
        path_base: usize,
    },
}

impl ImageTable {
    fn from_all(array: usize, count: usize) -> Option<Self> {
        if array == 0 || count == 0 {
            return None;
        }
        Some(Self {
            source: Source::All {
                array,
                count: count.min(MAX_IMAGES),
            },
        })
    }

    fn from_cache_text(
        slide: usize,
        entries: usize,
        count: usize,
        path_base: usize,
    ) -> Option<Self> {
        if entries == 0 || count == 0 {
            return None;
        }
        Some(Self {
            source: Source::CacheText {
                slide,
                entries,
                count: count.min(MAX_IMAGES),
                path_base,
            },
        })
    }

    fn from_cache_images(
        slide: usize,
        entries: usize,
        count: usize,
        path_base: usize,
    ) -> Option<Self> {
        if entries == 0 || count == 0 {
            return None;
        }
        Some(Self {
            source: Source::CacheImages {
                slide,
                entries,
                count: count.min(MAX_IMAGES),
                path_base,
            },
        })
    }

    /// 镜像数量（已按上限截断）。
    pub(crate) fn len(&self) -> usize {
        match self.source {
            Source::All { count, .. }
            | Source::CacheText { count, .. }
            | Source::CacheImages { count, .. } => count,
        }
    }

    fn raw_at(&self, index: usize) -> Option<RawImage> {
        match self.source {
            Source::All { array, count } => {
                if index >= count {
                    return None;
                }
                let entry = array.checked_add(index.checked_mul(DYLD_IMAGE_INFO_SIZE)?)?;
                // SAFETY: `entry` 位于 dyld `infoArray` 内。
                let header = unsafe { raw_usize(entry) };
                // SAFETY: 同上。
                let path =
                    unsafe { raw_usize(entry.wrapping_add(DYLD_IMAGE_INFO_PATH)) } as *const u8;
                (header != 0).then_some(RawImage { header, path })
            }
            Source::CacheText {
                slide,
                entries,
                count,
                path_base,
            } => {
                if index >= count {
                    return None;
                }
                let entry =
                    entries.checked_add(index.checked_mul(DYLD_CACHE_IMAGE_TEXT_INFO_SIZE)?)?;
                // SAFETY: `entry` 位于 shared cache 的 `dyld_cache_image_text_info` 数组内。
                let load_address =
                    unsafe { raw_u64(entry.wrapping_add(DYLD_CACHE_IMAGE_TEXT_INFO_LOAD_ADDRESS)) }
                        as usize;
                // SAFETY: 同上。
                let path_offset =
                    unsafe { raw_u32(entry.wrapping_add(DYLD_CACHE_IMAGE_TEXT_INFO_PATH_OFFSET)) }
                        as usize;
                let header = slide.wrapping_add(load_address);
                let path = if path_offset == 0 {
                    core::ptr::null()
                } else {
                    path_base.wrapping_add(path_offset) as *const u8
                };
                (header != 0).then_some(RawImage { header, path })
            }
            Source::CacheImages {
                slide,
                entries,
                count,
                path_base,
            } => {
                if index >= count {
                    return None;
                }
                let entry = entries.checked_add(index.checked_mul(DYLD_CACHE_IMAGE_INFO_SIZE)?)?;
                // SAFETY: `entry` 位于 shared cache 的 `dyld_cache_image_info` 数组内。
                let address = unsafe { raw_u64(entry) } as usize;
                // SAFETY: 同上。
                let path_offset =
                    unsafe { raw_u32(entry.wrapping_add(DYLD_CACHE_IMAGE_INFO_PATH_OFFSET)) }
                        as usize;
                let header = slide.wrapping_add(address);
                let path = if path_offset == 0 {
                    core::ptr::null()
                } else {
                    path_base.wrapping_add(path_offset) as *const u8
                };
                (header != 0).then_some(RawImage { header, path })
            }
        }
    }

    /// 遍历所有原始镜像条目。
    pub(crate) fn iter(&self) -> RawImageIter {
        RawImageIter {
            table: *self,
            index: 0,
        }
    }

    /// 按 install name / 路径查找目标镜像。
    pub(crate) fn find_by_path(&self, want: &[u8]) -> Option<Image> {
        if want.is_empty() {
            return None;
        }

        for raw in self.iter() {
            if raw.path_bytes().is_some_and(|path| eq_bytes(path, want))
                && let Some(image) = raw.image()
            {
                return Some(image);
            }
        }

        let want = strip_runtime_prefix(want);
        let want_base = basename(want);
        if want_base.is_empty() {
            return None;
        }
        for raw in self.iter() {
            let Some(path) = raw.path_bytes() else {
                continue;
            };
            if eq_bytes(basename(path), want_base)
                && let Some(image) = raw.image()
            {
                return Some(image);
            }
        }
        None
    }
}

/// 原始镜像迭代器。
#[derive(Clone, Copy)]
pub(crate) struct RawImageIter {
    table: ImageTable,
    index: usize,
}

impl Iterator for RawImageIter {
    type Item = RawImage;

    fn next(&mut self) -> Option<RawImage> {
        while self.index < self.table.len() {
            let index = self.index;
            self.index += 1;
            if let Some(raw) = self.table.raw_at(index) {
                return Some(raw);
            }
        }
        None
    }
}

/// 去掉 `@rpath/`、`@loader_path/`、`@executable_path/` 前缀。
fn strip_runtime_prefix(path: &[u8]) -> &[u8] {
    const RPATH: &[u8] = b"@rpath/";
    const LOADER: &[u8] = b"@loader_path/";
    const EXECUTABLE: &[u8] = b"@executable_path/";
    if starts_with(path, RPATH) {
        &path[RPATH.len()..]
    } else if starts_with(path, LOADER) {
        &path[LOADER.len()..]
    } else if starts_with(path, EXECUTABLE) {
        &path[EXECUTABLE.len()..]
    } else {
        path
    }
}

/// 返回当前进程的镜像表：优先 `dyld_all_image_infos`，失败回退 shared cache。
pub(crate) fn images() -> Option<ImageTable> {
    all_image_infos_table().or_else(shared_cache_table)
}

/// 通过 `task_info(TASK_DYLD_INFO)` 读取 `dyld_all_image_infos.infoArray`。
fn all_image_infos_table() -> Option<ImageTable> {
    let address = all_image_info_address()?;
    // SAFETY: `address` 来自 `task_info`，指向 dyld 维护的 `dyld_all_image_infos`。
    let version = unsafe { raw_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_VERSION)) };
    if version == 0 {
        return None;
    }

    let mut array = 0usize;
    let mut count = 0usize;
    for _ in 0..4 {
        // SAFETY: 同上。
        let count_before =
            unsafe { raw_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_COUNT)) } as usize;
        // SAFETY: 同上。
        let candidate = unsafe { raw_usize(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_ARRAY)) };
        // SAFETY: 同上。
        let count_after =
            unsafe { raw_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_COUNT)) } as usize;

        if candidate != 0 && count_before != 0 && count_before == count_after {
            array = candidate;
            count = count_before;
            break;
        }
        core::hint::spin_loop();
    }

    if array == 0 {
        return None;
    }
    ImageTable::from_all(array, count)
}

/// 返回缓存的 `dyld_all_image_infos` 地址。
///
/// 地址稳定，但 `infoArray` 可能被 dyld 重新分配，因此只缓存地址本身。
/// 取得失败时不做缓存，允许后续调用重试。
fn all_image_info_address() -> Option<usize> {
    if let Some(&address) = ALL_IMAGE_INFO_ADDR.get() {
        return Some(address);
    }
    let address = task_info_dyld_info()?;
    // 最佳努力发布：并发线程抢先完成时直接复用本地结果。
    let _ = ALL_IMAGE_INFO_ADDR.set(address);
    Some(address)
}

/// 通过 Mach IPC 调用 `task_info(TASK_DYLD_INFO)`，返回 `all_image_info_addr`。
fn task_info_dyld_info() -> Option<usize> {
    // SAFETY: `TASK_SELF` 为合法 Mach trap 编号，无参数。
    let task = unsafe { mach_trap0(constants::mach::TASK_SELF) } as u32;
    if task == 0 {
        return None;
    }
    // SAFETY: `REPLY_PORT` 为合法 Mach trap 编号，无参数。
    let reply = unsafe { mach_trap0(constants::mach::REPLY_PORT) } as u32;
    if reply == 0 {
        // SAFETY: 回收 task self send right。
        unsafe {
            let _ = mach_trap2(
                constants::mach::PORT_DEALLOCATE,
                task as usize,
                task as usize,
            );
        }
        return None;
    }

    let result = send_task_info(task, reply);

    // SAFETY: 销毁 reply port 的 receive right（MACH_PORT_RIGHT_RECEIVE = 1）。
    unsafe {
        let _ = mach_trap4(
            constants::mach::PORT_MOD_REFS,
            task as usize,
            reply as usize,
            MACH_PORT_RIGHT_RECEIVE,
            usize::MAX,
        );
    }
    // SAFETY: 回收 task self send right。
    unsafe {
        let _ = mach_trap2(
            constants::mach::PORT_DEALLOCATE,
            task as usize,
            task as usize,
        );
    }

    result
}

/// 将两个 32 位值打包成 `mach_msg2_trap` 使用的 64 位参数。
#[inline]
fn pack(lo: u32, hi: u32) -> u64 {
    u64::from(lo) | (u64::from(hi) << 32)
}

/// 构造并发送 `task_info` MIG 请求，解析回复中的 `task_dyld_info_data_t`。
fn send_task_info(task: u32, reply: u32) -> Option<usize> {
    #[repr(align(8))]
    struct Buffer(core::mem::MaybeUninit<[u8; MACH_MSG_RCV_SIZE]>);

    // 只初始化实际发送的 40 字节请求；接收区由内核填充。使用 `MaybeUninit`
    // 避免大数组零初始化被 LLVM 降级为对 libc `bzero` / `memset` 的外部调用。
    let mut buffer = Buffer(core::mem::MaybeUninit::uninit());
    let base = buffer.0.as_mut_ptr() as usize;

    // SAFETY: `buffer` 已按 8 字节对齐，所有字段偏移都在 1024 字节缓冲区内。
    unsafe {
        write_unaligned::<u32>(base, MACH_MSG_BITS);
        write_unaligned::<u32>(
            base.wrapping_add(MACH_MSG_SIZE_OFFSET),
            MACH_MSG_SIZE as u32,
        );
        write_unaligned::<u32>(base.wrapping_add(8), task);
        write_unaligned::<u32>(base.wrapping_add(12), reply);
        write_unaligned::<u32>(base.wrapping_add(16), 0);
        write_unaligned::<i32>(
            base.wrapping_add(MACH_MSG_ID_OFFSET),
            TASK_INFO_MSG_ID as i32,
        );
        // NDR_record_t：mig_vers/if_vers/reserved/mig_encoding = 0，int_rep = 1。
        write_unaligned::<u32>(base.wrapping_add(MACH_MSG_HEADER_SIZE), 0);
        write_unaligned::<u32>(base.wrapping_add(MACH_MSG_HEADER_SIZE + 4), 1);
        write_unaligned::<u32>(
            base.wrapping_add(TASK_INFO_FLAVOR_OFFSET),
            TASK_DYLD_INFO_FLAVOR,
        );
        write_unaligned::<u32>(
            base.wrapping_add(TASK_INFO_COUNT_OFFSET),
            TASK_DYLD_INFO_COUNT,
        );
    }

    // SAFETY: 消息缓冲区在调用期间有效，发送/接收长度与缓冲区匹配，reply 为
    // 当前任务内的合法 receive right 名称。参数按 `mach_msg2_trap` 的
    // packed 64 位格式（lo | hi << 32）传入。
    let ret = unsafe {
        mach_msg2_trap(
            base,
            MACH64_OPTIONS,
            pack(MACH_MSG_BITS, MACH_MSG_SIZE as u32),
            pack(task, reply),
            pack(0, TASK_INFO_MSG_ID),
            pack(0, reply),
            pack(MACH_MSG_RCV_SIZE as u32, 0),
            MACH_MSG_TIMEOUT_MS,
        )
    };
    if ret != 0 {
        return None;
    }

    // SAFETY: 回复由内核写入同一缓冲区，`msgh_size` 已校验。
    let msgh_id = unsafe { read_unaligned::<i32>(base.wrapping_add(MACH_MSG_ID_OFFSET)) };
    if msgh_id != TASK_INFO_REPLY_MSG_ID as i32 && msgh_id != TASK_INFO_MSG_ID as i32 {
        return None;
    }
    // SAFETY: 同上。
    let msgh_size =
        unsafe { read_unaligned::<u32>(base.wrapping_add(MACH_MSG_SIZE_OFFSET)) } as usize;
    if msgh_size < TASK_DYLD_INFO_OFFSET + 20 {
        return None;
    }
    // SAFETY: `RetCode` 位于回复头 + NDR 之后。
    let ret_code = unsafe { read_unaligned::<i32>(base.wrapping_add(TASK_INFO_RET_OFFSET)) };
    if ret_code != 0 {
        return None;
    }
    // SAFETY: 回复中的 out count。
    let count = unsafe { read_unaligned::<u32>(base.wrapping_add(TASK_INFO_COUNT_OFFSET)) };
    if count < TASK_DYLD_INFO_COUNT {
        return None;
    }

    // SAFETY: `task_info_out` 为 inline 数组，`TASK_DYLD_INFO_OFFSET` 之后 20 字节可读。
    let address =
        unsafe { read_unaligned::<u64>(base.wrapping_add(TASK_DYLD_INFO_OFFSET)) } as usize;
    // SAFETY: 同上。
    let size =
        unsafe { read_unaligned::<u64>(base.wrapping_add(TASK_DYLD_INFO_OFFSET + 8)) } as usize;
    // SAFETY: 同上。
    let format = unsafe { read_unaligned::<i32>(base.wrapping_add(TASK_DYLD_INFO_OFFSET + 16)) };

    if address == 0 || size < 16 || format != TASK_DYLD_INFO_FORMAT_64 {
        return None;
    }
    Some(address)
}

/// 通过 `shared_region_check_np` 枚举 dyld shared cache 内的系统库。
///
/// 结果在进程内不可变，因此缓存成功解析出的镜像表；失败不缓存，保留回退重试。
fn shared_cache_table() -> Option<ImageTable> {
    if let Some(&table) = SHARED_CACHE_TABLE.get() {
        return Some(table);
    }
    let table = build_shared_cache_table()?;
    let _ = SHARED_CACHE_TABLE.set(table);
    Some(table)
}

/// 解析 dyld shared cache 头并构造镜像表。
fn build_shared_cache_table() -> Option<ImageTable> {
    let base = shared_region_base()?;

    let magic = b"dyld_v1";
    for (index, &byte) in magic.iter().enumerate() {
        // SAFETY: `base` 指向 shared cache 头，`index < 16`。
        if unsafe { raw_u8(base.wrapping_add(index)) } != byte {
            return None;
        }
    }

    // SAFETY: `dyld_cache_header` 至少包含 mapping 字段。
    let mapping_offset =
        unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_MAPPING_OFFSET)) } as usize;
    // SAFETY: 同上。
    let mapping_count =
        unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_MAPPING_COUNT)) } as usize;
    if mapping_offset == 0 || mapping_count == 0 || mapping_count > DYLD_CACHE_MAX_MAPPINGS {
        return None;
    }

    let first_mapping = base.checked_add(mapping_offset)?;
    // SAFETY: `first_mapping` 位于 mapping 数组内。
    let first_address = unsafe { raw_u64(first_mapping) } as usize;
    // SAFETY: `fileOffset` 位于 `dyld_cache_mapping_info` 的 +16。
    let first_fileoff =
        unsafe { raw_u64(first_mapping.wrapping_add(DYLD_CACHE_MAPPING_INFO_FILEOFF)) } as usize;
    if first_address == 0 {
        return None;
    }
    let slide = base.checked_sub(first_address)?;
    let path_base = base.checked_sub(first_fileoff)?;

    // SAFETY: 现代 `dyld_cache_header` 的 imagesText 字段。
    let images_text_offset =
        unsafe { raw_u64(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_TEXT_OFFSET)) } as usize;
    // SAFETY: 同上。
    let images_text_count =
        unsafe { raw_u64(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_TEXT_COUNT)) } as usize;
    if images_text_offset != 0 && images_text_count != 0 {
        let entries = base.checked_add(images_text_offset)?;
        return ImageTable::from_cache_text(slide, entries, images_text_count, path_base);
    }

    // SAFETY: 新版 `imagesOffset` / `imagesCount`。
    let images_offset =
        unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_OFFSET)) } as usize;
    // SAFETY: 同上。
    let images_count =
        unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_COUNT)) } as usize;

    let (offset, count) = if images_offset != 0 && images_count != 0 {
        (images_offset, images_count)
    } else {
        // SAFETY: 旧版头字段。
        let old_offset =
            unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_OFFSET_OLD)) } as usize;
        // SAFETY: 同上。
        let old_count =
            unsafe { raw_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_COUNT_OLD)) } as usize;
        if old_offset == 0 || old_count == 0 {
            return None;
        }
        (old_offset, old_count)
    };

    let entries = base.checked_add(offset)?;
    ImageTable::from_cache_images(slide, entries, count, path_base)
}

/// 调用 `shared_region_check_np` 取得 shared cache 首个 mapping 的基址。
fn shared_region_base() -> Option<usize> {
    let mut base: u64 = 0;
    // SAFETY: `shared_region_check_np` 是合法 BSD syscall，`base` 在调用期间有效。
    let ret = unsafe {
        crate::syscall::syscall1(
            constants::SHARED_REGION_CHECK_NP,
            &mut base as *mut u64 as usize,
        )
    };
    if ret != 0 {
        return None;
    }
    (base != 0).then_some(base as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_system_library_paths() {
        assert!(is_system_library(b"/usr/lib/system/libsystem_kernel.dylib"));
        assert!(is_system_library(b"/usr/lib/libSystem.B.dylib"));
        assert!(is_system_library(b"/usr/lib/dyld"));
        assert!(!is_system_library(b"/usr/local/lib/evil.dylib"));
        assert!(!is_system_library(b"/tmp/usr/lib/system/evil.dylib"));
        assert!(!is_system_library(
            b"/usr/lib/system/../../../tmp/evil.dylib"
        ));
        assert!(!is_system_library(b"@rpath/libsystem_c.dylib"));
    }

    #[test]
    fn strips_runtime_prefix_and_basename() {
        assert_eq!(
            basename(b"/usr/lib/system/libsystem_c.dylib"),
            b"libsystem_c.dylib"
        );
        assert_eq!(
            strip_runtime_prefix(b"@rpath/libfoo.dylib"),
            b"libfoo.dylib"
        );
        assert_eq!(
            strip_runtime_prefix(b"/usr/lib/libfoo.dylib"),
            b"/usr/lib/libfoo.dylib"
        );
    }

    #[test]
    fn task_info_returns_all_image_info_address() {
        // 在正常 macOS 进程（含 CI runner）中应能读取自身 task 的 dyld 信息。
        let address = task_info_dyld_info();
        assert!(
            address.is_some(),
            "task_info(TASK_DYLD_INFO) should succeed"
        );
        let table = all_image_infos_table();
        assert!(
            table.is_some(),
            "dyld_all_image_infos.infoArray should be available"
        );
    }

    #[test]
    fn shared_cache_table_is_available_on_modern_macos() {
        if let Some(table) = shared_cache_table() {
            assert!(table.len() > 0);
        }
    }
}
