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

use super::macho;
use super::trie;
use crate::os::macos::mach::{mach_msg2_trap, mach_trap0, mach_trap2, mach_trap4};
use crate::resolve::utils::{
    basename, c_bytes, eq_bytes, has_relative_component, read_unaligned, starts_with,
    write_unaligned,
};
use crate::syscall::constants;
use lib_unknown_lock::OnceLock;

/// 路径字符串最大长度。
const MAX_PATH_LEN: usize = 4096;
/// 依赖库 install name 最大长度。
const MAX_DEP_NAME_LEN: usize = 1024;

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
        // SAFETY: `header` 来自 dyld 的已加载镜像列表或 shared cache。
        unsafe { Image::from_header(self.header) }
    }

    /// 是否属于受信任的系统库。
    pub(crate) fn is_system_library(&self) -> bool {
        self.path_bytes().is_some_and(is_system_library)
    }
}

/// 判断路径是否属于受信任的系统库。
///
/// 优先匹配 `/usr/lib/system/`（`libsystem_kernel`、`libsystem_c`、
/// `libsystem_malloc`、`libsystem_pthread`、`libdyld` 等）以及
/// `/usr/lib/libSystem.B.dylib` / dyld 自身，以规避 `DYLD_INSERT_LIBRARIES`
/// 注入同名符号。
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
    pub(crate) export_trie: usize,
    pub(crate) export_size: usize,
}

impl Image {
    /// 解析 Mach-O 64 位头、`__TEXT` / `__LINKEDIT` 与导出 Trie 位置。
    ///
    /// # Safety
    ///
    /// `header` 必须指向已映射的 `mach_header_64`，且在镜像生命周期内保持有效。
    pub(crate) unsafe fn from_header(header: usize) -> Option<Self> {
        if header == 0 {
            return None;
        }
        // SAFETY: 调用方保证 `header` 指向已映射的 Mach-O 头。
        let magic = unsafe { macho::read_u32(header) };
        if magic != macho::MH_MAGIC_64 {
            return None;
        }
        // SAFETY: `mach_header_64` 至少 32 字节。
        let ncmds =
            unsafe { macho::read_u32(header.wrapping_add(macho::MACH_HEADER_64_NCMDS)) } as usize;
        // SAFETY: 同上。
        let sizeofcmds =
            unsafe { macho::read_u32(header.wrapping_add(macho::MACH_HEADER_64_SIZEOFCMDS)) }
                as usize;
        if ncmds == 0 || ncmds > macho::MAX_LOAD_COMMANDS || sizeofcmds > macho::MAX_SIZEOFCMDS {
            return None;
        }
        let cmd_start = header.checked_add(macho::MACH_HEADER_64_SIZE)?;
        let cmd_end = cmd_start.checked_add(sizeofcmds)?;

        let mut cursor = cmd_start;
        let mut text_vmaddr = None;
        let mut linkedit_vmaddr = None;
        let mut linkedit_fileoff = None;
        let mut exports_trie = None;
        let mut dyld_info = None;

        for _ in 0..ncmds {
            if cursor.checked_add(8)? > cmd_end {
                return None;
            }
            // SAFETY: `cursor` 位于 load command 区间内。
            let cmd = unsafe { macho::read_u32(cursor) };
            // SAFETY: 同上。
            let cmdsize = unsafe { macho::read_u32(cursor.wrapping_add(4)) } as usize;
            if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
                return None;
            }
            let next = cursor.checked_add(cmdsize)?;
            if next > cmd_end {
                return None;
            }

            match cmd {
                macho::LC_SEGMENT_64 => {
                    if cmdsize >= macho::SEGMENT_CMD_64_MIN_SIZE {
                        // SAFETY: 段命令至少 72 字节，`segname` 位于命令内。
                        if unsafe { macho::segname_is(cursor, b"__TEXT") } {
                            // SAFETY: `vmaddr` 位于段命令内。
                            text_vmaddr = Some(unsafe {
                                macho::read_u64(cursor.wrapping_add(macho::SEGMENT_CMD_64_VMADDR))
                            } as usize);
                        } else {
                            // SAFETY: 段命令至少 72 字节，`segname` 位于命令内。
                            if unsafe { macho::segname_is(cursor, b"__LINKEDIT") } {
                                // SAFETY: `vmaddr` / `fileoff` 位于段命令内。
                                linkedit_vmaddr = Some(unsafe {
                                    macho::read_u64(
                                        cursor.wrapping_add(macho::SEGMENT_CMD_64_VMADDR),
                                    )
                                } as usize);
                                // SAFETY: 同上。
                                linkedit_fileoff = Some(unsafe {
                                    macho::read_u64(
                                        cursor.wrapping_add(macho::SEGMENT_CMD_64_FILEOFF),
                                    )
                                } as usize);
                            }
                        }
                    }
                }
                macho::LC_DYLD_EXPORTS_TRIE => {
                    if cmdsize >= 16 {
                        // SAFETY: `linkedit_data_command` 字段位于命令内。
                        let dataoff = unsafe {
                            macho::read_u32(cursor.wrapping_add(macho::LINKEDIT_DATA_CMD_DATAOFF))
                        } as usize;
                        // SAFETY: 同上。
                        let datasize = unsafe {
                            macho::read_u32(cursor.wrapping_add(macho::LINKEDIT_DATA_CMD_DATASIZE))
                        } as usize;
                        if datasize != 0 {
                            exports_trie = Some((dataoff, datasize));
                        }
                    }
                }
                macho::LC_DYLD_INFO | macho::LC_DYLD_INFO_ONLY if cmdsize >= 48 => {
                    // SAFETY: `dyld_info_command.export_off` 位于命令内。
                    let export_off = unsafe {
                        macho::read_u32(cursor.wrapping_add(macho::DYLD_INFO_CMD_EXPORT_OFF))
                    } as usize;
                    // SAFETY: 同上。
                    let export_size = unsafe {
                        macho::read_u32(cursor.wrapping_add(macho::DYLD_INFO_CMD_EXPORT_SIZE))
                    } as usize;
                    if export_size != 0 {
                        dyld_info = Some((export_off, export_size));
                    }
                }
                _ => {}
            }

            cursor = next;
        }

        let text_vmaddr = text_vmaddr?;
        let linkedit_vmaddr = linkedit_vmaddr?;
        let linkedit_fileoff = linkedit_fileoff?;
        let (export_off, export_size) = exports_trie.or(dyld_info)?;
        if export_size == 0 || export_size > macho::MAX_TRIE_SIZE {
            return None;
        }

        let slide = header.wrapping_sub(text_vmaddr);
        let linkedit_base = slide
            .wrapping_add(linkedit_vmaddr)
            .wrapping_sub(linkedit_fileoff);
        let export_trie = linkedit_base.wrapping_add(export_off);
        if export_trie == 0 {
            return None;
        }

        Some(Self {
            header,
            export_trie,
            export_size,
        })
    }

    /// 返回第 `ordinal`（0-based）个依赖库的 install name。
    ///
    /// 依赖库顺序与 Mach-O 的 library ordinal 一致：只统计
    /// `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` /
    /// `LC_LOAD_UPWARD_DYLIB` / `LC_LAZY_LOAD_DYLIB`，不包含 `LC_ID_DYLIB`。
    ///
    /// # Safety
    ///
    /// `self.header` 必须指向已映射的 `mach_header_64`。
    pub(crate) unsafe fn dependency(&self, ordinal: usize) -> Option<&[u8]> {
        if ordinal >= macho::MAX_DEPS {
            return None;
        }
        // SAFETY: 调用方保证 header 指向有效的 Mach-O 头。
        let ncmds =
            unsafe { macho::read_u32(self.header.wrapping_add(macho::MACH_HEADER_64_NCMDS)) }
                as usize;
        // SAFETY: 同上。
        let sizeofcmds =
            unsafe { macho::read_u32(self.header.wrapping_add(macho::MACH_HEADER_64_SIZEOFCMDS)) }
                as usize;
        if ncmds == 0 || ncmds > macho::MAX_LOAD_COMMANDS || sizeofcmds > macho::MAX_SIZEOFCMDS {
            return None;
        }
        let cmd_start = self.header.checked_add(macho::MACH_HEADER_64_SIZE)?;
        let cmd_end = cmd_start.checked_add(sizeofcmds)?;

        let mut cursor = cmd_start;
        let mut dependency_index = 0usize;
        for _ in 0..ncmds {
            if cursor.checked_add(8)? > cmd_end {
                return None;
            }
            // SAFETY: `cursor` 位于 load command 区间内。
            let cmd = unsafe { macho::read_u32(cursor) };
            // SAFETY: 同上。
            let cmdsize = unsafe { macho::read_u32(cursor.wrapping_add(4)) } as usize;
            if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
                return None;
            }
            let next = cursor.checked_add(cmdsize)?;
            if next > cmd_end {
                return None;
            }

            if is_dependency_command(cmd) {
                if dependency_index == ordinal {
                    // SAFETY: `dylib.name.offset` 位于 dylib_command 内。
                    let name_offset = unsafe {
                        macho::read_u32(cursor.wrapping_add(macho::DYLIB_CMD_NAME_OFFSET))
                    } as usize;
                    if name_offset < 24 || name_offset >= cmdsize {
                        return None;
                    }
                    let name_ptr = cursor.checked_add(name_offset)?;
                    let max_len = (cmdsize - name_offset).min(MAX_DEP_NAME_LEN);
                    // SAFETY: 名称位于命令内且以 NUL 结尾，`c_bytes` 有界扫描。
                    return unsafe { c_bytes(name_ptr as *const u8, max_len) };
                }
                dependency_index += 1;
            }

            cursor = next;
        }
        None
    }

    /// 在导出 Trie 中查找符号（先精确名，再尝试隐式前导 `_`）。
    pub(crate) fn lookup(&self, table: &ImageTable, name: &[u8]) -> Option<usize> {
        if name.is_empty() || name.len() > macho::MAX_NAME_LEN {
            return None;
        }
        if let Some(address) = trie::lookup(table, self, name, false, 0) {
            return Some(address);
        }
        trie::lookup(table, self, name, true, 0)
    }
}

/// 判断 load command 是否计入依赖库 ordinal。
fn is_dependency_command(cmd: u32) -> bool {
    matches!(
        cmd,
        macho::LC_LOAD_DYLIB
            | macho::LC_LOAD_WEAK_DYLIB
            | macho::LC_REEXPORT_DYLIB
            | macho::LC_LOAD_UPWARD_DYLIB
            | macho::LC_LAZY_LOAD_DYLIB
    )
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
                count: count.min(macho::MAX_IMAGES),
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
                count: count.min(macho::MAX_IMAGES),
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
                count: count.min(macho::MAX_IMAGES),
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
                let header = unsafe { macho::read_usize(entry) };
                // SAFETY: 同上。
                let path = unsafe { macho::read_usize(entry.wrapping_add(DYLD_IMAGE_INFO_PATH)) }
                    as *const u8;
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
                let load_address = unsafe {
                    macho::read_u64(entry.wrapping_add(DYLD_CACHE_IMAGE_TEXT_INFO_LOAD_ADDRESS))
                } as usize;
                // SAFETY: 同上。
                let path_offset = unsafe {
                    macho::read_u32(entry.wrapping_add(DYLD_CACHE_IMAGE_TEXT_INFO_PATH_OFFSET))
                } as usize;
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
                let address = unsafe { macho::read_u64(entry) } as usize;
                // SAFETY: 同上。
                let path_offset = unsafe {
                    macho::read_u32(entry.wrapping_add(DYLD_CACHE_IMAGE_INFO_PATH_OFFSET))
                } as usize;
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

    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self {
            source: Source::All { array: 0, count: 0 },
        }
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
    let version = unsafe { macho::read_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_VERSION)) };
    if version == 0 {
        return None;
    }

    let mut array = 0usize;
    let mut count = 0usize;
    for _ in 0..4 {
        // SAFETY: 同上。
        let count_before =
            unsafe { macho::read_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_COUNT)) } as usize;
        // SAFETY: 同上。
        let candidate =
            unsafe { macho::read_usize(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_ARRAY)) };
        // SAFETY: 同上。
        let count_after =
            unsafe { macho::read_u32(address.wrapping_add(DYLD_ALL_IMAGE_INFOS_COUNT)) } as usize;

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
        if unsafe { macho::read_u8(base.wrapping_add(index)) } != byte {
            return None;
        }
    }

    // SAFETY: `dyld_cache_header` 至少包含 mapping 字段。
    let mapping_offset =
        unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_MAPPING_OFFSET)) } as usize;
    // SAFETY: 同上。
    let mapping_count =
        unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_MAPPING_COUNT)) } as usize;
    if mapping_offset == 0 || mapping_count == 0 || mapping_count > DYLD_CACHE_MAX_MAPPINGS {
        return None;
    }

    let first_mapping = base.checked_add(mapping_offset)?;
    // SAFETY: `first_mapping` 位于 mapping 数组内。
    let first_address = unsafe { macho::read_u64(first_mapping) } as usize;
    // SAFETY: `fileOffset` 位于 `dyld_cache_mapping_info` 的 +16。
    let first_fileoff =
        unsafe { macho::read_u64(first_mapping.wrapping_add(DYLD_CACHE_MAPPING_INFO_FILEOFF)) }
            as usize;
    if first_address == 0 {
        return None;
    }
    let slide = base.checked_sub(first_address)?;
    let path_base = base.checked_sub(first_fileoff)?;

    // SAFETY: 现代 `dyld_cache_header` 的 imagesText 字段。
    let images_text_offset =
        unsafe { macho::read_u64(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_TEXT_OFFSET)) }
            as usize;
    // SAFETY: 同上。
    let images_text_count =
        unsafe { macho::read_u64(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_TEXT_COUNT)) } as usize;
    if images_text_offset != 0 && images_text_count != 0 {
        let entries = base.checked_add(images_text_offset)?;
        return ImageTable::from_cache_text(slide, entries, images_text_count, path_base);
    }

    // SAFETY: 新版 `imagesOffset` / `imagesCount`。
    let images_offset =
        unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_OFFSET)) } as usize;
    // SAFETY: 同上。
    let images_count =
        unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_COUNT)) } as usize;

    let (offset, count) = if images_offset != 0 && images_count != 0 {
        (images_offset, images_count)
    } else {
        // SAFETY: 旧版头字段。
        let old_offset =
            unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_OFFSET_OLD)) }
                as usize;
        // SAFETY: 同上。
        let old_count =
            unsafe { macho::read_u32(base.wrapping_add(DYLD_CACHE_HEADER_IMAGES_COUNT_OLD)) }
                as usize;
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
