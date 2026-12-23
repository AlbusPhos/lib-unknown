//! Windows Media Foundation 硬件编码器真实性探针（沙箱信号）。
//!
//! 通过 COM 接口探测系统是否存在可用的硬件 H.264 编码器，并尝试建立一条
//! 真实的编码管线。该探针较重（COM / MF 初始化、临时文件写入），
//! 调用方应在专用阻塞线程执行。
//!
//! 本模块只依赖 `alloc` 与 `lib-unknown-sys` 的 Windows 原生接口，
//! 不依赖标准库。
#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
#![allow(clippy::upper_case_acronyms)]
// COM vtable 调用集中在本模块：指针有效性由 Media Foundation 的 COM 契约保证，
// 逐块 SAFETY 注释会掩盖真正的调用契约，故在此统一豁免并集中说明。
#![allow(clippy::undocumented_unsafe_blocks)]

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::mem;
use core::ptr;

use lib_unknown_errors::{ErrType, Error, Result};
use lib_unknown_hide::hide_bytes;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;
use lib_unknown_sys::os::win::path::WideStr;
use lib_unknown_sys::resolve::resolve;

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
    *mut *mut *mut c_void,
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

/// 先 `LoadLibraryW(dll)` 再取导出函数；模块未加载时也能确定性解析。
#[poly]
fn resolve_in_module<T: Copy>(dll: &[u8], func: &[u8]) -> Option<T> {
    let load_library: FnLoadLibraryW =
        unsafe { resolve(hidden_cstr(&hide_bytes!(b"LoadLibraryW\0"))?) }?;
    let get_proc_address: FnGetProcAddress =
        unsafe { resolve(hidden_cstr(&hide_bytes!(b"GetProcAddress\0"))?) }?;

    let dll = core::str::from_utf8(dll).ok()?;
    let wide_name: Vec<u16> = dll.encode_utf16().chain(Some(0)).collect();
    let func = hidden_cstr(func)?;

    let module = unsafe { load_library(wide_name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let proc = unsafe { get_proc_address(module, func.as_ptr() as *const u8) };
    if proc.is_null() {
        None
    } else {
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
        unsafe { HRESULT(((*self.vtable).begin_writing)(self as *const _ as *mut _)).ok() }
    }
}

// ============= 临时文件管理 =============

struct FileDeleteGuard {
    path: Vec<u16>,
}

impl FileDeleteGuard {
    #[poly]
    fn new(path: Vec<u16>) -> Self {
        Self { path }
    }
}

impl Drop for FileDeleteGuard {
    #[poly]
    fn drop(&mut self) {
        if let Some(path) = WideStr::from_slice_with_nul(&self.path) {
            let _ = fs::remove_file(path);
        }
    }
}

/// 选择可写的临时文件路径（NUL 结尾 UTF-16）。
#[poly]
fn pick_probe_path() -> Option<Vec<u16>> {
    let preferred = wide_with_nul(&hide_bytes!(b"C:\\Windows\\Temp\\hw_probe.mp4"))?;
    if let Some(path) = WideStr::from_slice_with_nul(&preferred)
        && fs::write(path, b"").is_ok()
    {
        let _ = fs::remove_file(path);
        return Some(preferred);
    }

    let get_temp_path: FnGetTempPathW =
        unsafe { resolve(hidden_cstr(&hide_bytes!(b"GetTempPathW\0"))?) }?;
    let mut buffer = alloc::vec![0u16; 1024];
    let mut len = unsafe { get_temp_path(buffer.len() as u32, buffer.as_mut_ptr()) };
    if len as usize >= buffer.len() {
        buffer.resize(len as usize, 0);
        len = unsafe { get_temp_path(buffer.len() as u32, buffer.as_mut_ptr()) };
    }
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    buffer.truncate(len as usize);
    if buffer.last() != Some(&(b'\\' as u16)) {
        buffer.push(b'\\' as u16);
    }
    buffer.extend_from_slice(&wide_with_nul(&hide_bytes!(b"hw_probe.mp4"))?);
    Some(buffer)
}

// ============= 主要逻辑 =============

/// 探测真实硬件编码器的探针入口。
///
/// 返回 `Some(token)`：校验为 `true` 表示成功建立硬件编码管线（通过、无风险），
/// `false` 表示缺少硬件编码器或沙箱信号（命中风险）。
#[must_use]
#[poly]
pub fn check() -> Option<u64> {
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(check_hardware_authenticity()));
    Some(ret)
}

/// 检测当前系统是否具备真实的硬件 H.264 编码能力。
///
/// 返回 `true` 表示成功建立硬件编码管线；虚拟机、沙箱或缺少编码器时返回 `false`。
#[must_use]
#[poly]
pub fn check_hardware_authenticity() -> bool {
    unsafe { check_hardware_authenticity_inner() }
}

#[poly]
unsafe fn check_hardware_authenticity_inner() -> bool {
    let _guard = match unsafe { MfSession::new() } {
        Ok(g) => g,
        Err(_) => return false,
    };

    let has_hw_encoder = unsafe { check_hw_encoders() }
        .map(|count| count > 0)
        .unwrap_or(false);
    if !has_hw_encoder {
        return false;
    }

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

        HRESULT(unsafe { co_init(ptr::null_mut(), COINIT_MULTITHREADED) }).ok()?;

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
            let _ = unsafe { mf_shutdown() };
        }
        if self.com_initialized
            && let Some(co_uninit) = resolve_in_module::<FnCoUninitialize>(
                &hide_bytes!(b"ole32.dll"),
                &hide_bytes!(b"CoUninitialize\0"),
            )
        {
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

    if res.is_ok() && !activates.is_null() {
        for i in 0..count as usize {
            let activate = unsafe { *activates.add(i) };
            if !activate.is_null() {
                unsafe { ((*(*activate).vtable).release)(activate) };
            }
        }
        if let Some(co_task_mem_free) = resolve_in_module::<FnCoTaskMemFree>(
            &hide_bytes!(b"ole32.dll"),
            &hide_bytes!(b"CoTaskMemFree\0"),
        ) {
            unsafe { co_task_mem_free(activates as *mut c_void) };
        }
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

    let mut attributes: *mut IMFAttributes = ptr::null_mut();
    HRESULT(unsafe { mf_create_attrs(&mut attributes as *mut _ as *mut *mut c_void, 1) }).ok()?;

    if attributes.is_null() {
        return Ok(false);
    }

    if let Err(error) =
        unsafe { (*attributes).set_u32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, 1) }
    {
        unsafe { ((*(*attributes).vtable).release)(attributes) };
        return Err(error);
    }

    let Some(path_to_use) = pick_probe_path() else {
        unsafe { ((*(*attributes).vtable).release)(attributes) };
        return Ok(false);
    };
    let _delete_probe = FileDeleteGuard::new(path_to_use.clone());

    let mut writer: *mut IMFSinkWriter = ptr::null_mut();

    let hr = unsafe {
        mf_create_sink_writer(
            path_to_use.as_ptr(),
            ptr::null(),
            attributes as *mut c_void,
            &mut writer as *mut _ as *mut *mut *mut c_void,
        )
    };

    unsafe { ((*(*attributes).vtable).release)(attributes) };

    HRESULT(hr).ok()?;

    if writer.is_null() {
        return Ok(false);
    }

    let output_mt = unsafe { create_h264_type() }?;
    let stream_idx = unsafe { (*writer).add_stream(&*output_mt) }?;

    let input_mt = unsafe { create_input_type() }?;
    let _ = unsafe { (*writer).set_input_media_type(stream_idx, &*input_mt, None) };

    let result = unsafe { (*writer).begin_writing() }.is_ok();

    unsafe {
        ((*(*writer).vtable).release)(writer);
        ((*(*output_mt).vtable).release)(output_mt as *mut _);
        ((*(*input_mt).vtable).release)(input_mt as *mut _);
    }

    Ok(result)
}

#[poly]
unsafe fn create_h264_type() -> Result<*mut IMFMediaType> {
    let mf_create_media_type: FnMFCreateMediaType = resolve_in_module(
        &hide_bytes!(b"mfplat.dll"),
        &hide_bytes!(b"MFCreateMediaType\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
    let mut mt: *mut IMFMediaType = ptr::null_mut();

    HRESULT(unsafe { mf_create_media_type(&mut mt as *mut _ as *mut *mut c_void) }).ok()?;

    if mt.is_null() {
        return Err(hresult_error(0x80004005u32 as i32));
    }

    unsafe {
        (*mt).set_guid(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        (*mt).set_guid(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
        (*mt).set_u32(&MF_MT_AVG_BITRATE, 4_000_000)?;
        (*mt).set_u64(&MF_MT_FRAME_SIZE, (1280u64) << 32 | 720u64)?;
        (*mt).set_u64(&MF_MT_FRAME_RATE, (30u64) << 32 | 1u64)?;
        (*mt).set_u32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
    }

    Ok(mt)
}

#[poly]
unsafe fn create_input_type() -> Result<*mut IMFMediaType> {
    let mf_create_media_type: FnMFCreateMediaType = resolve_in_module(
        &hide_bytes!(b"mfplat.dll"),
        &hide_bytes!(b"MFCreateMediaType\0"),
    )
    .ok_or_else(|| hresult_error(0x80004005u32 as i32))?;
    let mut mt: *mut IMFMediaType = ptr::null_mut();

    HRESULT(unsafe { mf_create_media_type(&mut mt as *mut _ as *mut *mut c_void) }).ok()?;

    if mt.is_null() {
        return Err(hresult_error(0x80004005u32 as i32));
    }

    unsafe {
        (*mt).set_guid(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        (*mt).set_guid(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)?;
        (*mt).set_u64(&MF_MT_FRAME_SIZE, (1280u64) << 32 | 720u64)?;
    }

    Ok(mt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn token_is_well_formed() {
        // 虚拟机 / 无硬件编码器环境下结论可为风险（false），但 token 必须可验证。
        assert!(verify(check().unwrap()).is_ok());
    }
}
