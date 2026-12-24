//! Windows Media Foundation 硬件编码器真实性探针（虚拟化 / 沙箱信号）。
//!
//! 通过 COM 接口枚举系统是否存在可用的硬件 H.264 编码器（MFT），并通过
//! `IMFSinkWriter` 配置输入媒体类型与开始写入，确认硬件编码管线可以建立。
//! 该探针较重（COM / MF 初始化、临时文件写入），调用方应在专用阻塞线程执行。
//!
//! 本模块只依赖 `alloc` 与 `lib-unknown-sys` 的 Windows 原生接口，
//! 不依赖标准库。
//!
//! # 并发与临时文件
//!
//! 每次探测都用 64 位随机数生成文件名，并以独占方式（`CREATE_NEW` / `O_EXCL`）
//! 在系统临时目录（优先 `C:\Windows\Temp`，不可写时回退 `%TEMP%`）创建探针文件，
//! 只在创建成功后删除该文件；目录与文件名拼接时自动补齐路径分隔符。因此并发
//! 线程 / 进程各自持有不同路径，不会截断、覆盖或误删其它实例（或调用前已存在）
//! 的文件。
//!
//! # 模块加载
//!
//! 每个导出符号都先取得目标 DLL 的系统目录句柄（`LoadLibraryExW` +
//! `LOAD_LIBRARY_SEARCH_SYSTEM32`，旧系统回退 `LoadLibraryW`）并把模块句柄缓存到
//! 静态槽位，再对目标模块调用 `GetProcAddress`；不按函数名跨模块扫描，避免第三方
//! 同名导出顶替，重复调用也不再累积引用计数。
#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
#![allow(clippy::upper_case_acronyms)]

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use lib_unknown_errors::{ErrType, Error, Result};
use lib_unknown_hide::hide_bytes;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;
use lib_unknown_sys::os::win::path::WideStr;
use lib_unknown_sys::resolve::resolve_now;

// ============= GUID / HRESULT =============

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl GUID {
    #[poly]
    const fn from_u128(uuid: u128) -> Self {
        Self {
            data1: (uuid >> 96) as u32,
            data2: (uuid >> 80) as u16,
            data3: (uuid >> 64) as u16,
            data4: [
                (uuid >> 56) as u8,
                (uuid >> 48) as u8,
                (uuid >> 40) as u8,
                (uuid >> 32) as u8,
                (uuid >> 24) as u8,
                (uuid >> 16) as u8,
                (uuid >> 8) as u8,
                uuid as u8,
            ],
        }
    }
}

#[repr(transparent)]
#[derive(Copy, Clone)]
struct HRESULT(i32);

impl HRESULT {
    #[poly]
    fn ok(self) -> Result<()> {
        if self.0 >= 0 {
            Ok(())
        } else {
            Err(hresult_error(self.0))
        }
    }
}

#[poly]
fn hresult_error(code: i32) -> Error {
    Error::new(module_path!(), ErrType::Other)
        .with_fmt_context(format_args!("HRESULT 0x{:08X}", code as u32))
}

// ============= 按模块解析导出函数 =============

type FnLoadLibraryW = unsafe extern "system" fn(*const u16) -> *mut c_void;
type FnLoadLibraryExW = unsafe extern "system" fn(*const u16, *mut c_void, u32) -> *mut c_void;
type FnFreeLibrary = unsafe extern "system" fn(*mut c_void) -> i32;
type FnGetProcAddress = unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void;
type FnCoInitializeEx = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnCoUninitialize = unsafe extern "system" fn();
type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);
type FnMFStartup = unsafe extern "system" fn(u32, u32) -> i32;
type FnMFShutdown = unsafe extern "system" fn() -> i32;
type FnMFCreateAttributes = unsafe extern "system" fn(*mut *mut c_void, u32) -> i32;
type FnMFCreateMediaType = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type FnMFCreateSinkWriterFromURL = unsafe extern "system" fn(
    *const u16,
    *const c_void,
    *const c_void,
    *mut *mut IMFSinkWriter,
) -> i32;
type FnMFTEnumEx = unsafe extern "system" fn(
    GUID,
    u32,
    *const c_void,
    *const c_void,
    *mut *mut *mut c_void,
    *mut u32,
) -> i32;
type FnGetTempPathW = unsafe extern "system" fn(u32, *mut u16) -> u32;

/// 由隐藏的 NUL 结尾字节串构造 `CStr`。
#[poly]
fn hidden_cstr(bytes: &[u8]) -> Option<&CStr> {
    CStr::from_bytes_with_nul(bytes).ok()
}

/// 先把 UTF-8 文本编码为 NUL 结尾 UTF-16。
#[poly]
fn wide_with_nul(text: &[u8]) -> Option<Vec<u16>> {
    let text = core::str::from_utf8(text).ok()?;
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    Some(wide)
}

/// 把目录与文件名拼接为 UTF-16 路径（不含结尾 NUL）。
///
/// 目录非空且末位不是 `\` 或 `/` 时补一个 `\`；已带尾部分隔符的目录
/// （如 `C:\`、`%TEMP%\`）与空目录不重复补分隔符。
#[poly]
fn join_probe_path(dir: &[u16], file_name: &[u16]) -> Vec<u16> {
    let backslash = u16::from(b'\\');
    let needs_separator = match dir.last() {
        Some(&last) => last != backslash && last != u16::from(b'/'),
        None => false,
    };
    let mut path = Vec::with_capacity(dir.len() + usize::from(needs_separator) + file_name.len());
    path.extend_from_slice(dir);
    if needs_separator {
        path.push(backslash);
    }
    path.extend_from_slice(file_name);
    path
}

/// `LoadLibraryExW` 的 `LOAD_LIBRARY_SEARCH_SYSTEM32`：只在系统目录（System32）中查找。
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// 按需加载的 DLL 模块句柄缓存。
///
/// 每个 DLL 在进程生命周期内最多保留一次 `LoadLibrary` 引用；并发竞争失败的一方
/// 立即 `FreeLibrary` 自己多余的引用，因此重复调用不会累积引用计数。
static OLE32_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MFPLAT_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MFREADWRITE_MODULE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// 把 DLL 名映射到模块句柄缓存槽；只支持本模块用到的三个系统 DLL。
#[poly]
fn module_slot(dll: &[u8]) -> Option<&'static AtomicPtr<c_void>> {
    if dll.eq_ignore_ascii_case(&hide_bytes!(b"ole32.dll")) {
        Some(&OLE32_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"mfplat.dll")) {
        Some(&MFPLAT_MODULE)
    } else if dll.eq_ignore_ascii_case(&hide_bytes!(b"mfreadwrite.dll")) {
        Some(&MFREADWRITE_MODULE)
    } else {
        None
    }
}

/// 在系统目录语义下加载 `dll` 并缓存模块句柄。
///
/// 优先 `LoadLibraryExW` + [`LOAD_LIBRARY_SEARCH_SYSTEM32`]，不搜索应用目录、
/// 当前目录或 `PATH`；旧系统不支持该标志时回退 `LoadLibraryW` 的默认搜索顺序，
/// 此时同名 DLL 劫持风险依然存在。
#[poly]
fn load_module_cached(dll: &[u8]) -> Option<*mut c_void> {
    let slot = module_slot(dll)?;
    let cached = slot.load(Ordering::Acquire);
    if !cached.is_null() {
        return Some(cached);
    }

    // 加载 / 释放原语都来自始终已加载的 kernel32，不需要再加载其它模块。
    // SAFETY: `FnLoadLibraryExW` 与 kernel32!LoadLibraryExW 的 system ABI 签名一致。
    let load_library_ex: Option<FnLoadLibraryExW> =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"LoadLibraryExW\0"))?) };
    // SAFETY: `FnLoadLibraryW` 与 kernel32!LoadLibraryW 的 system ABI 签名一致。
    let load_library: FnLoadLibraryW =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"LoadLibraryW\0"))?) }?;
    // SAFETY: `FnFreeLibrary` 与 kernel32!FreeLibrary 的 system ABI 签名一致。
    let free_library: FnFreeLibrary =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"FreeLibrary\0"))?) }?;

    let wide_name = wide_with_nul(dll)?;

    let mut module = match load_library_ex {
        // SAFETY: `wide_name` 是 NUL 结尾的 UTF-16 路径；属性与模板为空；
        // `LOAD_LIBRARY_SEARCH_SYSTEM32` 只搜索系统目录。
        Some(load_ex) => unsafe {
            load_ex(
                wide_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        },
        None => ptr::null_mut(),
    };
    if module.is_null() {
        // 旧系统不支持 LOAD_LIBRARY_SEARCH_SYSTEM32 时回退默认搜索顺序。
        // SAFETY: `wide_name` 是 NUL 结尾的 UTF-16 路径，函数指针已按
        // `LoadLibraryW` 的签名解析。
        module = unsafe { load_library(wide_name.as_ptr()) };
    }
    if module.is_null() {
        return None;
    }

    match slot.compare_exchange(ptr::null_mut(), module, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(module),
        Err(existing) => {
            // 竞争失败：缓存中的句柄保留一次有界引用，释放本次多加载的引用。
            // SAFETY: `module` 来自上方成功的 LoadLibrary 调用，尚未缓存，需释放
            // 本次多取得的引用；`free_library` 签名与 FreeLibrary 一致。
            unsafe { free_library(module) };
            Some(existing)
        }
    }
}

/// 在目标 `dll` 模块内解析 `func`。
///
/// 先通过 [`load_module_cached`] 取得目标 DLL 的系统目录模块句柄（已加载时
/// `LoadLibraryExW` 返回同一句柄并增加一次引用，句柄缓存于静态槽位），再对该
/// 句柄调用 `GetProcAddress`。不会按函数名在其它已加载模块中扫描，避免第三方
/// 同名导出顶替目标系统 DLL 的导出。
#[poly]
fn resolve_in_module<T: Copy>(dll: &[u8], func: &[u8]) -> Option<T> {
    let func = hidden_cstr(func)?;
    let module = load_module_cached(dll)?;
    // SAFETY: `FnGetProcAddress` 与 kernel32!GetProcAddress 的 system ABI 签名一致。
    let get_proc_address: FnGetProcAddress =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"GetProcAddress\0"))?) }?;
    // SAFETY: `module` 来自成功的 LoadLibraryExW / LoadLibraryW；`func` 是 NUL
    // 结尾的 ASCII 导出名指针；GetProcAddress 返回该模块导出的地址或 NULL。
    let proc = unsafe { get_proc_address(module, func.as_ptr() as *const u8) };
    if proc.is_null() {
        None
    } else {
        // SAFETY: 由调用方保证 `T` 与该导出的真实 ABI 一致；非空导出地址是有效
        // 函数指针，且 `T: Copy` 与指针大小相同（所有调用方均以函数指针类型实例化）。
        Some(unsafe { mem::transmute_copy(&proc) })
    }
}

// ============= COM 初始化标志 =============

const COINIT_MULTITHREADED: u32 = 0x0;

// ============= 版本常量 =============

const MF_API_VERSION: u32 = 0x0070;
const MF_SDK_VERSION: u32 = 0x0002;
const MF_VERSION: u32 = (MF_SDK_VERSION << 16) | MF_API_VERSION;
const MFSTARTUP_FULL: u32 = 0;

// ============= GUID 常量 =============

// Media Types
const MFMediaType_Video: GUID = GUID::from_u128(0x73646976_0000_0010_8000_00aa00389b71);
const MFMediaType_Audio: GUID = GUID::from_u128(0x73647561_0000_0010_8000_00aa00389b71);

// Video Formats
const MFVideoFormat_H264: GUID = GUID::from_u128(0x34363248_0000_0010_8000_00aa00389b71);
const MFVideoFormat_RGB32: GUID = GUID::from_u128(0x00000016_0000_0010_8000_00aa00389b71);
const MFVideoFormat_NV12: GUID = GUID::from_u128(0x3231564e_0000_0010_8000_00aa00389b71);

// MFT Categories
const MFT_CATEGORY_VIDEO_ENCODER: GUID = GUID::from_u128(0xf79eac7d_e545_4387_bdee_d647d7bde42a);

// Media Type Attributes
const MF_MT_MAJOR_TYPE: GUID = GUID::from_u128(0x48eba18e_f8c9_4687_bf11_0a74c9f96a8f);
const MF_MT_SUBTYPE: GUID = GUID::from_u128(0xf7e34c9a_42e8_4714_b74b_cb29d72c35e5);
const MF_MT_AVG_BITRATE: GUID = GUID::from_u128(0x20332624_fb0d_4d9e_bd0d_cbf6786c102e);
const MF_MT_FRAME_SIZE: GUID = GUID::from_u128(0x1652c33d_d6b2_4012_b834_72030849a37d);
const MF_MT_FRAME_RATE: GUID = GUID::from_u128(0xc459a2e8_3d2c_4e44_b132_fee5156c7bb0);
const MF_MT_INTERLACE_MODE: GUID = GUID::from_u128(0xe2724bb8_e676_4806_b4b2_a8d6efb44ccd);

// Sink Writer Attributes
const MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS: GUID =
    GUID::from_u128(0xa634a91c_822b_41b9_a494_4de4643612b0);

// ============= 枚举和标志 =============

const MFT_ENUM_FLAG_HARDWARE: u32 = 0x00000004;

// ============= 视频隔行模式 =============

#[repr(C)]
#[derive(Clone, Copy)]
struct MFVideoInterlaceMode(i32);

impl MFVideoInterlaceMode {
    const Progressive: Self = Self(2);
}

const MFVideoInterlace_Progressive: MFVideoInterlaceMode = MFVideoInterlaceMode::Progressive;

// ============= 结构体定义 =============

#[repr(C)]
struct MFT_REGISTER_TYPE_INFO {
    guidMajorType: GUID,
    guidSubtype: GUID,
}

// ============= COM 接口定义 =============

// IMFActivate
#[repr(C)]
struct IMFActivate {
    vtable: *const IMFActivateVtbl,
}

#[repr(C)]
struct IMFActivateVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IMFActivate, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IMFActivate) -> u32,
    release: unsafe extern "system" fn(*mut IMFActivate) -> u32,
}

// IMFAttributes
#[repr(C)]
struct IMFAttributes {
    vtable: *const IMFAttributesVtbl,
}

#[repr(C)]
struct IMFAttributesVtbl {
    // IUnknown
    query_interface:
        unsafe extern "system" fn(*mut IMFAttributes, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IMFAttributes) -> u32,
    release: unsafe extern "system" fn(*mut IMFAttributes) -> u32,

    // IMFAttributes methods
    get_item: usize,
    get_item_type: usize,
    compare_item: usize,
    compare: usize,
    get_uint32: usize,
    get_uint64: usize,
    get_double: usize,
    get_guid: usize,
    get_string_length: usize,
    get_string: usize,
    get_allocated_string: usize,
    get_blob_size: usize,
    get_blob: usize,
    get_allocatedblob: usize,
    get_unknown: usize,
    set_item: usize,
    delete_item: usize,
    delete_all_items: usize,
    set_uint32: unsafe extern "system" fn(*mut IMFAttributes, *const GUID, u32) -> i32,
    set_uint64: unsafe extern "system" fn(*mut IMFAttributes, *const GUID, u64) -> i32,
    set_double: usize,
    set_guid: usize,
    set_string: usize,
    set_blob: usize,
    set_unknown: usize,
    lock_store: usize,
    unlock_store: usize,
    get_count: usize,
    get_item_by_index: usize,
    copy_all_items: usize,
}

impl IMFAttributes {
    #[poly]
    unsafe fn set_u32(&self, key: &GUID, value: u32) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFAttributes COM 对象；`key` 指向合法 GUID；
        // vtable 槽位 `set_uint32` 的签名与调用一致，`this` 仅透传对象指针。
        unsafe {
            HRESULT(((*self.vtable).set_uint32)(
                self as *const _ as *mut _,
                key,
                value,
            ))
            .ok()
        }
    }

    #[poly]
    unsafe fn set_u64(&self, key: &GUID, value: u64) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFAttributes COM 对象；`key` 指向合法 GUID；
        // vtable 槽位 `set_uint64` 的签名与调用一致，`this` 仅透传对象指针。
        unsafe {
            HRESULT(((*self.vtable).set_uint64)(
                self as *const _ as *mut _,
                key,
                value,
            ))
            .ok()
        }
    }
}

// IMFMediaType
#[repr(C)]
struct IMFMediaType {
    vtable: *const IMFMediaTypeVtbl,
}

#[repr(C)]
struct IMFMediaTypeVtbl {
    // IUnknown
    query_interface:
        unsafe extern "system" fn(*mut IMFMediaType, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IMFMediaType) -> u32,
    release: unsafe extern "system" fn(*mut IMFMediaType) -> u32,

    // IMFAttributes methods (继承自 IMFAttributes)
    get_item: usize,
    get_item_type: usize,
    compare_item: usize,
    compare: usize,
    get_uint32: usize,
    get_uint64: usize,
    get_double: usize,
    get_guid: usize,
    get_string_length: usize,
    get_string: usize,
    get_allocated_string: usize,
    get_blob_size: usize,
    get_blob: usize,
    get_allocatedblob: usize,
    get_unknown: usize,
    set_item: usize,
    delete_item: usize,
    delete_all_items: usize,
    set_uint32: unsafe extern "system" fn(*mut IMFMediaType, *const GUID, u32) -> i32,
    set_uint64: unsafe extern "system" fn(*mut IMFMediaType, *const GUID, u64) -> i32,
    set_double: usize,
    set_guid: unsafe extern "system" fn(*mut IMFMediaType, *const GUID, *const GUID) -> i32,
    set_string: usize,
    set_blob: usize,
    set_unknown: usize,
    lock_store: usize,
    unlock_store: usize,
    get_count: usize,
    get_item_by_index: usize,
    copy_all_items: usize,

    // IMFMediaType methods
    get_major_type: usize,
    is_compressed_format: usize,
    is_equal: usize,
    get_representation: usize,
    free_representation: usize,
}

impl IMFMediaType {
    #[poly]
    unsafe fn set_guid(&self, key: &GUID, value: &GUID) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFMediaType COM 对象；`key`/`value` 指向合法
        // GUID；vtable 槽位 `set_guid` 的签名与调用一致。
        unsafe {
            HRESULT(((*self.vtable).set_guid)(
                self as *const _ as *mut _,
                key,
                value,
            ))
            .ok()
        }
    }

    #[poly]
    unsafe fn set_u32(&self, key: &GUID, value: u32) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFMediaType COM 对象；`key` 指向合法 GUID；
        // vtable 槽位 `set_uint32` 的签名与调用一致。
        unsafe {
            HRESULT(((*self.vtable).set_uint32)(
                self as *const _ as *mut _,
                key,
                value,
            ))
            .ok()
        }
    }

    #[poly]
    unsafe fn set_u64(&self, key: &GUID, value: u64) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFMediaType COM 对象；`key` 指向合法 GUID；
        // vtable 槽位 `set_uint64` 的签名与调用一致。
        unsafe {
            HRESULT(((*self.vtable).set_uint64)(
                self as *const _ as *mut _,
                key,
                value,
            ))
            .ok()
        }
    }
}

// IMFSinkWriter
#[repr(C)]
struct IMFSinkWriter {
    vtable: *const IMFSinkWriterVtbl,
}

#[repr(C)]
struct IMFSinkWriterVtbl {
    // IUnknown
    query_interface:
        unsafe extern "system" fn(*mut IMFSinkWriter, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IMFSinkWriter) -> u32,
    release: unsafe extern "system" fn(*mut IMFSinkWriter) -> u32,

    // IMFSinkWriter methods
    add_stream: unsafe extern "system" fn(*mut IMFSinkWriter, *const IMFMediaType, *mut u32) -> i32,
    set_input_media_type: unsafe extern "system" fn(
        *mut IMFSinkWriter,
        u32,
        *const IMFMediaType,
        *const IMFAttributes,
    ) -> i32,
    begin_writing: unsafe extern "system" fn(*mut IMFSinkWriter) -> i32,
    write_sample: usize,
    send_stream_tick: usize,
    place_marker: usize,
    flush: usize,
    finalize: usize,
    get_service_for_stream: usize,
    get_statistics: usize,
}

impl IMFSinkWriter {
    #[poly]
    unsafe fn add_stream(&self, media_type: &IMFMediaType) -> Result<u32> {
        let mut stream_index = 0u32;
        // SAFETY: `self` 指向有效的 IMFSinkWriter COM 对象；`media_type` 指向有效
        // 的 IMFMediaType；`stream_index` 是栈上可写输出位置，vtable `add_stream`
        // 的签名与调用一致。
        unsafe {
            HRESULT(((*self.vtable).add_stream)(
                self as *const _ as *mut _,
                media_type,
                &mut stream_index,
            ))
            .ok()?;
        }
        Ok(stream_index)
    }

    #[poly]
    unsafe fn set_input_media_type(
        &self,
        stream_index: u32,
        media_type: &IMFMediaType,
        encoding_params: Option<&IMFAttributes>,
    ) -> Result<()> {
        let params_ptr = encoding_params.map_or(ptr::null(), |p| p as *const _);
        // SAFETY: `self` 指向有效的 IMFSinkWriter COM 对象；`media_type` 与可选
        // `encoding_params` 指向有效 COM 接口（或为空）；vtable 槽位
        // `set_input_media_type` 的签名与调用一致。
        unsafe {
            HRESULT(((*self.vtable).set_input_media_type)(
                self as *const _ as *mut _,
                stream_index,
                media_type,
                params_ptr,
            ))
            .ok()
        }
    }

    #[poly]
    unsafe fn begin_writing(&self) -> Result<()> {
        // SAFETY: `self` 指向有效的 IMFSinkWriter COM 对象，`begin_writing` 的
        // vtable 槽位签名与调用一致。
        unsafe { HRESULT(((*self.vtable).begin_writing)(self as *const _ as *mut _)).ok() }
    }
}

// ============= COM 接口所有权守卫 =============

/// COM 接口的统一释放操作。
trait ComInterface {
    /// 通过 vtable 的 `Release` 释放一个引用。
    ///
    /// # Safety
    ///
    /// `ptr` 必须指向有效对象，且调用方拥有它的一个引用。
    unsafe fn release(ptr: *mut Self) -> u32;
}

impl ComInterface for IMFActivate {
    #[poly]
    unsafe fn release(ptr: *mut Self) -> u32 {
        // SAFETY: 调用方保证 `ptr` 指向有效对象并持有一个引用；vtable 槽位
        // `release` 是 IUnknown::Release 且签名一致。
        unsafe { ((*(*ptr).vtable).release)(ptr) }
    }
}

impl ComInterface for IMFAttributes {
    #[poly]
    unsafe fn release(ptr: *mut Self) -> u32 {
        // SAFETY: 调用方保证 `ptr` 指向有效对象并持有一个引用；vtable 槽位
        // `release` 是 IUnknown::Release 且签名一致。
        unsafe { ((*(*ptr).vtable).release)(ptr) }
    }
}

impl ComInterface for IMFMediaType {
    #[poly]
    unsafe fn release(ptr: *mut Self) -> u32 {
        // SAFETY: 调用方保证 `ptr` 指向有效对象并持有一个引用；vtable 槽位
        // `release` 是 IUnknown::Release 且签名一致。
        unsafe { ((*(*ptr).vtable).release)(ptr) }
    }
}

impl ComInterface for IMFSinkWriter {
    #[poly]
    unsafe fn release(ptr: *mut Self) -> u32 {
        // SAFETY: 调用方保证 `ptr` 指向有效对象并持有一个引用；vtable 槽位
        // `release` 是 IUnknown::Release 且签名一致。
        unsafe { ((*(*ptr).vtable).release)(ptr) }
    }
}

/// COM 接口指针的 RAII 所有权守卫。
///
/// 持有一个 COM 引用，`Drop` 时（包括 `?` 提前返回与 panic 展开路径）调用 vtable
/// 的 `Release`；空指针不调用。成功路径可用 [`ComGuard::into_raw`] 转移所有权。
struct ComGuard<T: ComInterface> {
    ptr: *mut T,
}

impl<T: ComInterface> ComGuard<T> {
    /// 接管 `ptr` 的一个引用（允许空指针）。
    ///
    /// # Safety
    ///
    /// 非空时 `ptr` 必须指向有效 COM 对象，且调用方把它的一个引用转移给本守卫。
    #[poly]
    unsafe fn new(ptr: *mut T) -> Self {
        Self { ptr }
    }

    /// 返回裸指针（不转移所有权）。
    #[poly]
    fn as_ptr(&self) -> *mut T {
        self.ptr
    }

    /// 借用接口；守卫持有空指针时返回 `None`。
    #[poly]
    fn as_ref(&self) -> Option<&T> {
        if self.ptr.is_null() {
            None
        } else {
            // SAFETY: 非空指针由构造函数的安全契约保证指向有效对象，且守卫持有引用，
            // 返回的借用不超出 `&self` 的生命周期。
            Some(unsafe { &*self.ptr })
        }
    }

    /// 放弃所有权并返回裸指针，之后由调用方负责释放。
    #[poly]
    fn into_raw(self) -> *mut T {
        let ptr = self.ptr;
        mem::forget(self);
        ptr
    }
}

impl<T: ComInterface> Drop for ComGuard<T> {
    #[poly]
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: 构造时接管了一个引用且未转移，非空指针有效。
            unsafe { T::release(self.ptr) };
        }
    }
}

// ============= 临时文件管理 =============

/// 独占创建探针文件的最大重试次数（仅随机名碰撞时重试）。
const PROBE_PATH_ATTEMPTS: usize = 8;

/// 探针临时文件：唯一路径，`Drop` 时删除。
///
/// 只有 [`ProbeFile::claim_in`] 以独占方式成功创建文件后才会存在，因此
/// `Drop` 删除的一定是本次探测创建的文件，不会误删调用前已存在的同名文件；
/// 并发探测各自持有不同路径，互不覆盖。
struct ProbeFile {
    path: Vec<u16>,
}

impl ProbeFile {
    /// 在 `dir`（不含结尾 NUL 的 UTF-16 目录）中独占创建唯一文件。
    ///
    /// 目录与文件名经 [`join_probe_path`] 拼接（目录末尾缺少分隔符时补齐）。
    /// 文件名由 64 位随机数生成，并以 `CREATE_NEW` / `O_EXCL` 打开：名称已存在时
    /// 换随机名重试，绝不截断或复用已有文件。
    #[poly]
    fn claim_in(dir: &[u16]) -> Option<Self> {
        use lib_unknown_sys::fs::OpenOptions;
        use lib_unknown_sys::io::ErrorKind;

        for _ in 0..PROBE_PATH_ATTEMPTS {
            let mut path = join_probe_path(dir, &probe_file_name());
            path.resize(path.len() + 1, 0);
            let wide = WideStr::from_slice_with_nul(&path)?;
            match OpenOptions::new().write(true).create_new(true).open(wide) {
                Ok(file) => {
                    // 立即关闭：Media Foundation 随后以自己的句柄打开同一路径。
                    drop(file);
                    return Some(Self { path });
                }
                // 随机名碰撞：换一个名字重试，绝不复用已有文件。
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }

    /// NUL 结尾 UTF-16 路径。
    #[poly]
    fn path(&self) -> &[u16] {
        &self.path
    }
}

impl Drop for ProbeFile {
    #[poly]
    fn drop(&mut self) {
        if let Some(path) = WideStr::from_slice_with_nul(&self.path) {
            let _ = fs::remove_file(path);
        }
    }
}

/// 生成 `hw_probe_<16 位十六进制>.mp4`（ASCII 转为 UTF-16，不含 NUL）。
///
/// 只使用 `core` 的 UTF-16 编码能力，不依赖标准库。
#[poly]
fn probe_file_name() -> Vec<u16> {
    let random: u64 = lib_unknown_rand::core::random();
    let prefix = hide_bytes!(b"hw_probe_");
    let suffix = hide_bytes!(b".mp4");

    let mut name = Vec::with_capacity(prefix.len() + 16 + suffix.len());
    name.extend(prefix.iter().map(|&byte| u16::from(byte)));
    for shift in (0..16).rev() {
        let nibble = ((random >> (shift * 4)) & 0xF) as u8;
        let digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + nibble - 10
        };
        name.push(u16::from(digit));
    }
    name.extend(suffix.iter().map(|&byte| u16::from(byte)));
    name
}

/// 选择目录并以独占方式创建探针文件（NUL 结尾 UTF-16 路径）。
///
/// 优先 `C:\Windows\Temp`，不可写时回退 `GetTempPathW`（`%TEMP%`）；目录与
/// 文件名交给 [`join_probe_path`] 补齐分隔符。文件名每次随机，因此并发探测不会
/// 互相覆盖或误删。
#[poly]
fn claim_probe_path() -> Option<ProbeFile> {
    let windows_temp = wide_with_nul(&hide_bytes!(b"C:\\Windows\\Temp"))?;
    if let Some(probe) = ProbeFile::claim_in(&windows_temp[..windows_temp.len() - 1]) {
        return Some(probe);
    }

    // SAFETY: `FnGetTempPathW` 与 kernel32!GetTempPathW 的 system ABI 签名一致。
    let get_temp_path: FnGetTempPathW =
        unsafe { resolve_now(hidden_cstr(&hide_bytes!(b"GetTempPathW\0"))?) }?;
    let mut buffer = alloc::vec![0u16; 1024];
    // SAFETY: `buffer` 提供可写的 `buffer.len()` 个 u16 单元（可转换为 u32，初始
    // 为 1024），函数按 `GetTempPathW` 约定最多写入缓冲区长度个 UTF-16 单元。
    let mut len = unsafe { get_temp_path(buffer.len() as u32, buffer.as_mut_ptr()) };
    if len as usize >= buffer.len() {
        buffer.resize(len as usize, 0);
        // SAFETY: `buffer` 已扩容到 `len` 个可写 u16 单元，长度来自上一次
        // `GetTempPathW` 返回的 u32 需求值。
        len = unsafe { get_temp_path(buffer.len() as u32, buffer.as_mut_ptr()) };
    }
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    buffer.truncate(len as usize);
    // 保留 `GetTempPathW` 返回的尾部路径分隔符（若有）；缺少时由
    // `join_probe_path` 补齐，避免拼出 `...\Temphw_probe_...` 或双分隔符。
    ProbeFile::claim_in(&buffer)
}

// ============= 主要逻辑 =============

/// 探测硬件编码器真实性的探针入口。
///
/// 返回 `Some(token)`：校验为 `true` 表示枚举到硬件 H.264 编码 MFT，且
/// SinkWriter 成功配置输入媒体类型并进入 `BeginWriting` 状态（通过、无风险）；
/// `false` 表示未枚举到硬件编码器、管线配置或写入启动失败、或命中沙箱信号。
#[must_use]
#[poly]
pub fn check() -> Option<u64> {
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(check_hardware_authenticity()));
    Some(ret)
}

/// 检测当前系统是否具备真实的硬件 H.264 编码能力。
///
/// 仅当枚举到硬件视频编码 MFT，且 `IMFSinkWriter` 的输入媒体类型配置与
/// `BeginWriting` 均成功时返回 `true`；虚拟机、沙箱、缺少编码器或管线配置
/// 失败时返回 `false`。
#[must_use]
#[poly]
fn check_hardware_authenticity() -> bool {
    // SAFETY: 内部只调用按精确签名解析的 COM/MF 函数与本模块自有的独占临时
    // 文件逻辑，不要求额外前置条件。
    unsafe { check_hardware_authenticity_inner() }
}

#[poly]
unsafe fn check_hardware_authenticity_inner() -> bool {
    // SAFETY: `MfSession::new` 只调用按精确签名解析的 COM/MF 初始化入口，并
    // 由 Drop 对称清理已完成的初始化。
    let _guard = match unsafe { MfSession::new() } {
        Ok(g) => g,
        Err(_) => return false,
    };

    // SAFETY: `check_hw_encoders` 只调用按精确签名解析的 MFT 枚举入口，并释放
    // 返回的所有 COM 引用与任务内存。
    let has_hw_encoder = unsafe { check_hw_encoders() }
        .map(|count| count > 0)
        .unwrap_or(false);
    if !has_hw_encoder {
        return false;
    }

    // SAFETY: `try_hw_h264_pipeline` 只使用按精确签名解析的 MF 入口与 RAII COM
    // 守卫，失败路径返回 `false` 或错误，不泄漏接口。
    unsafe { try_hw_h264_pipeline() }.unwrap_or(false)
}

struct MfSession {
    com_initialized: bool,
    mf_started: bool,
}

impl MfSession {
    #[poly]
    unsafe fn new() -> Result<Self> {
        let co_init: FnCoInitializeEx = resolve_in_module(
            &hide_bytes!(b"ole32.dll"),
            &hide_bytes!(b"CoInitializeEx\0"),
        )
        .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
        let mf_startup: FnMFStartup =
            resolve_in_module(&hide_bytes!(b"mfplat.dll"), &hide_bytes!(b"MFStartup\0"))
                .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;

        // SAFETY: `co_init` 按 `FnCoInitializeEx` 解析自 `ole32!CoInitializeEx`；
        // 保留参数为空、并发模型为 `COINIT_MULTITHREADED`，符合函数契约。
        HRESULT(unsafe { co_init(ptr::null_mut(), COINIT_MULTITHREADED) }).ok()?;

        // SAFETY: `mf_startup` 按 `FnMFStartup` 解析自 `mfplat!MFStartup`；
        // `MF_VERSION`/`MFSTARTUP_FULL` 为文档定义的有效参数。
        match HRESULT(unsafe { mf_startup(MF_VERSION, MFSTARTUP_FULL) }).ok() {
            Ok(_) => Ok(Self {
                com_initialized: true,
                mf_started: true,
            }),
            Err(e) => {
                if let Some(co_uninit) = resolve_in_module::<FnCoUninitialize>(
                    &hide_bytes!(b"ole32.dll"),
                    &hide_bytes!(b"CoUninitialize\0"),
                ) {
                    // SAFETY: `CoInitializeEx` 已成功，且 `MFStartup` 失败需回退
                    // COM 初始化；`co_uninit` 按 `FnCoUninitialize` 解析。
                    unsafe { co_uninit() };
                }
                Err(e)
            }
        }
    }
}

impl Drop for MfSession {
    #[poly]
    fn drop(&mut self) {
        if self.mf_started
            && let Some(mf_shutdown) = resolve_in_module::<FnMFShutdown>(
                &hide_bytes!(b"mfplat.dll"),
                &hide_bytes!(b"MFShutdown\0"),
            )
        {
            // SAFETY: `MFStartup` 已成功且尚未关闭；`mf_shutdown` 按
            // `FnMFShutdown` 解析自 `mfplat!MFShutdown`。
            let _ = unsafe { mf_shutdown() };
        }
        if self.com_initialized
            && let Some(co_uninit) = resolve_in_module::<FnCoUninitialize>(
                &hide_bytes!(b"ole32.dll"),
                &hide_bytes!(b"CoUninitialize\0"),
            )
        {
            // SAFETY: 本线程上 `CoInitializeEx` 已成功且尚未反初始化；
            // `co_uninit` 按 `FnCoUninitialize` 解析。
            unsafe { co_uninit() };
        }
    }
}

#[poly]
unsafe fn check_hw_encoders() -> Result<u32> {
    let mut count: u32 = 0;
    let mut activates: *mut *mut IMFActivate = ptr::null_mut();

    let output_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: MFVideoFormat_H264,
    };

    let mft_enum_ex: FnMFTEnumEx =
        resolve_in_module(&hide_bytes!(b"mfplat.dll"), &hide_bytes!(b"MFTEnumEx\0"))
            .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;

    // SAFETY: `mft_enum_ex` 按 `FnMFTEnumEx` 解析自 `mfplat!MFTEnumEx`；
    // `output_info` 为栈上有效结构，`activates`/`count` 为可写输出位置。
    let hr = unsafe {
        mft_enum_ex(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE,
            ptr::null(),
            &output_info as *const _ as *const c_void,
            &mut activates as *mut _ as *mut *mut *mut c_void,
            &mut count,
        )
    };

    let res = HRESULT(hr).ok();

    // `MFTEnumEx` 只要返回了 activate 数组，调用方就拥有每个 `IMFActivate`
    // 引用以及数组本身的 `CoTaskMem` 所有权，必须全部释放（无论 HRESULT 成功与否）。
    if !activates.is_null() {
        for i in 0..count as usize {
            // SAFETY: `MFTEnumEx` 成功返回非空数组时，`activates` 指向 `count`
            // 个指针元素；`i < count` 保证元素可读，非空指针交给守卫释放。
            let _activate = unsafe { ComGuard::new(*activates.add(i)) };
        }
        if let Some(co_task_mem_free) = resolve_in_module::<FnCoTaskMemFree>(
            &hide_bytes!(b"ole32.dll"),
            &hide_bytes!(b"CoTaskMemFree\0"),
        ) {
            // SAFETY: `activates` 数组由 `MFTEnumEx` 以任务内存分配器分配，
            // `co_task_mem_free` 按 `FnCoTaskMemFree` 解析自 `ole32!CoTaskMemFree`。
            unsafe { co_task_mem_free(activates as *mut c_void) };
        }
        // 解析不到 `CoTaskMemFree` 时：所有 `IMFActivate` 已释放，但数组本身可能残留。
    }
    res.map(|_| count)
}

#[poly]
unsafe fn try_hw_h264_pipeline() -> Result<bool> {
    let mf_create_attrs: FnMFCreateAttributes = resolve_in_module(
        &hide_bytes!(b"mfplat.dll"),
        &hide_bytes!(b"MFCreateAttributes\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
    let mf_create_sink_writer: FnMFCreateSinkWriterFromURL = resolve_in_module(
        &hide_bytes!(b"mfreadwrite.dll"),
        &hide_bytes!(b"MFCreateSinkWriterFromURL\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;

    // 先接管所有权再检查 HRESULT：失败时即使 out 参数非空也不会泄漏接口。
    let mut attributes: *mut IMFAttributes = ptr::null_mut();
    // SAFETY: `mf_create_attrs` 按 `FnMFCreateAttributes` 解析自
    // `mfplat!MFCreateAttributes`；输出指针指向栈上可写位置，初始化标志为 1。
    let created =
        HRESULT(unsafe { mf_create_attrs(&mut attributes as *mut _ as *mut *mut c_void, 1) });
    // SAFETY: out 参数由 API 写入有效 COM 对象指针或空指针；本守卫接管该引用，
    // 在 `created.ok()?` 失败时释放非空对象。
    let attributes = unsafe { ComGuard::new(attributes) };
    created.ok()?;

    let Some(attributes_ref) = attributes.as_ref() else {
        return Ok(false);
    };
    // SAFETY: `attributes_ref` 指向守卫持有的有效 IMFAttributes 对象，属性键为
    // 合法 GUID。
    unsafe { attributes_ref.set_u32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, 1) }?;

    // 探针文件守卫只删除本次探测独占创建的文件，且在 writer 之后释放。
    let Some(probe) = claim_probe_path() else {
        return Ok(false);
    };

    let mut writer: *mut IMFSinkWriter = ptr::null_mut();
    // SAFETY: `probe.path()` 是以 NUL 结尾的 UTF-16 路径；`attributes` 是有效
    // IMFAttributes 接口指针；`writer` 为栈上可写输出位置；
    // `mf_create_sink_writer` 按 `FnMFCreateSinkWriterFromURL` 解析。
    let created = HRESULT(unsafe {
        mf_create_sink_writer(
            probe.path().as_ptr(),
            ptr::null(),
            attributes.as_ptr() as *const c_void,
            &mut writer,
        )
    });
    // SAFETY: out 参数由 API 写入有效 IMFSinkWriter 指针或空指针；本守卫接管
    // 引用，失败路径自动释放。
    let writer = unsafe { ComGuard::new(writer) };
    created.ok()?;

    let Some(writer_ref) = writer.as_ref() else {
        return Ok(false);
    };

    // 所有 `?` / panic 路径都由 ComGuard 释放接口，成功路径无需手工 Release。
    // SAFETY: `create_h264_type` 成功时返回通过 `into_raw` 转移所有权的新
    // IMFMediaType 引用，交由守卫接管。
    let output_mt = unsafe { ComGuard::new(create_h264_type()?) };
    let Some(output_mt_ref) = output_mt.as_ref() else {
        return Ok(false);
    };
    // SAFETY: `writer_ref` 与 `output_mt_ref` 均为守卫持有的有效 COM 接口。
    let stream_idx = unsafe { writer_ref.add_stream(output_mt_ref) }?;

    // SAFETY: `create_input_type` 成功时返回通过 `into_raw` 转移所有权的新
    // IMFMediaType 引用，交由守卫接管。
    let input_mt = unsafe { ComGuard::new(create_input_type()?) };
    let Some(input_mt_ref) = input_mt.as_ref() else {
        return Ok(false);
    };
    // SAFETY: `writer_ref` 与 `input_mt_ref` 均为有效 COM 接口；输入媒体类型
    // 配置失败按错误传播，不继续 `BeginWriting`。
    unsafe { writer_ref.set_input_media_type(stream_idx, input_mt_ref, None) }?;

    // SAFETY: `writer_ref` 指向有效 IMFSinkWriter，输入流与媒体类型已成功配置。
    Ok(unsafe { writer_ref.begin_writing() }.is_ok())
}

#[poly]
unsafe fn create_h264_type() -> Result<*mut IMFMediaType> {
    let mf_create_media_type: FnMFCreateMediaType = resolve_in_module(
        &hide_bytes!(b"mfplat.dll"),
        &hide_bytes!(b"MFCreateMediaType\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
    let mut mt: *mut IMFMediaType = ptr::null_mut();

    // 先接管所有权：HRESULT 失败或属性设置失败时也不会泄漏 `IMFMediaType`。
    // SAFETY: `mf_create_media_type` 按 `FnMFCreateMediaType` 解析自
    // `mfplat!MFCreateMediaType`；输出指针指向栈上可写位置。
    let created = HRESULT(unsafe { mf_create_media_type(&mut mt as *mut _ as *mut *mut c_void) });
    // SAFETY: out 参数由 API 写入有效 IMFMediaType 指针或空指针；守卫接管引用，
    // 失败或属性设置出错时自动释放。
    let mt = unsafe { ComGuard::new(mt) };
    created.ok()?;

    let Some(media_type) = mt.as_ref() else {
        return Err(hresult_error(0x80004005u32 as i32));
    };

    // SAFETY: `media_type` 指向守卫持有的有效 IMFMediaType；各属性键与值均为
    // 合法 GUID / 整数值，setter 失败通过 `?` 返回错误并由守卫释放接口。
    unsafe {
        media_type.set_guid(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        media_type.set_guid(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
        media_type.set_u32(&MF_MT_AVG_BITRATE, 4_000_000)?;
        media_type.set_u64(&MF_MT_FRAME_SIZE, (1280u64) << 32 | 720u64)?;
        media_type.set_u64(&MF_MT_FRAME_RATE, (30u64) << 32 | 1u64)?;
        media_type.set_u32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
    }

    Ok(mt.into_raw())
}

#[poly]
unsafe fn create_input_type() -> Result<*mut IMFMediaType> {
    let mf_create_media_type: FnMFCreateMediaType = resolve_in_module(
        &hide_bytes!(b"mfplat.dll"),
        &hide_bytes!(b"MFCreateMediaType\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
    let mut mt: *mut IMFMediaType = ptr::null_mut();

    // 先接管所有权：HRESULT 失败或属性设置失败时也不会泄漏 `IMFMediaType`。
    // SAFETY: `mf_create_media_type` 按 `FnMFCreateMediaType` 解析自
    // `mfplat!MFCreateMediaType`；输出指针指向栈上可写位置。
    let created = HRESULT(unsafe { mf_create_media_type(&mut mt as *mut _ as *mut *mut c_void) });
    // SAFETY: out 参数由 API 写入有效 IMFMediaType 指针或空指针；守卫接管引用，
    // 失败或属性设置出错时自动释放。
    let mt = unsafe { ComGuard::new(mt) };
    created.ok()?;

    let Some(media_type) = mt.as_ref() else {
        return Err(hresult_error(0x80004005u32 as i32));
    };

    // SAFETY: `media_type` 指向守卫持有的有效 IMFMediaType；各属性键与值均为
    // 合法 GUID / 整数值，setter 失败通过 `?` 返回错误并由守卫释放接口。
    // 帧率与逐行扫描模式与输出类型保持一致，避免 SinkWriter 协商失败。
    unsafe {
        media_type.set_guid(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        media_type.set_guid(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)?;
        media_type.set_u64(&MF_MT_FRAME_SIZE, (1280u64) << 32 | 720u64)?;
        media_type.set_u64(&MF_MT_FRAME_RATE, (30u64) << 32 | 1u64)?;
        media_type.set_u32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
    }

    Ok(mt.into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// 将 UTF-8 测试文本转换为 UTF-16 单元序列。
    #[poly]
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn token_is_well_formed() {
        // 虚拟机 / 无硬件编码器环境下结论可为风险（false），但 token 必须可验证。
        assert!(verify(check().unwrap()).is_ok());
    }

    /// 目录与文件名拼接时在缺少尾部分隔符的目录后补 `\`，并正确处理根目录。
    #[test]
    fn join_probe_path_inserts_missing_separator() {
        let name = "hw_probe_0123456789abcdef.mp4";
        for (dir, expected) in [
            (
                r"C:\Windows\Temp",
                r"C:\Windows\Temp\hw_probe_0123456789abcdef.mp4",
            ),
            (
                r"C:\Windows\Temp\",
                r"C:\Windows\Temp\hw_probe_0123456789abcdef.mp4",
            ),
            (r"C:\", r"C:\hw_probe_0123456789abcdef.mp4"),
            (r"C:", r"C:\hw_probe_0123456789abcdef.mp4"),
            (
                r"C:\Users\user\AppData\Local\Temp\",
                r"C:\Users\user\AppData\Local\Temp\hw_probe_0123456789abcdef.mp4",
            ),
            (
                r"C:/Windows/Temp/",
                r"C:/Windows/Temp/hw_probe_0123456789abcdef.mp4",
            ),
            (
                r"C:/Windows/Temp",
                r"C:/Windows/Temp\hw_probe_0123456789abcdef.mp4",
            ),
        ] {
            assert_eq!(
                join_probe_path(&wide(dir), &wide(name)),
                wide(expected),
                "{dir}"
            );
        }
        assert_eq!(join_probe_path(&[], &wide(name)), wide(name));
    }
}
