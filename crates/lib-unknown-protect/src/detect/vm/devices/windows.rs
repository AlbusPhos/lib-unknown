// SPDX-License-Identifier: MPL-2.0

//! Windows 虚拟 PCI 设备探针。
//!
//! 通过只读调用 CfgMgr32（`cfgmgr32.dll`）的 `CM_Get_Device_ID_List_SizeW` /
//! `CM_Get_Device_ID_ListW`，枚举当前存在的 PCI 设备并匹配已知虚拟化厂商 /
//! 设备组合。全程只读、无需管理员权限，不依赖外部命令，也不修改注册表或系统
//! 配置；`cfgmgr32.dll` 的导出通过 `winapi` 按需从系统目录加载
//! 目标模块后精确解析，避免全新进程未预加载 `cfgmgr32.dll` 时返回 `None`。

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::win::abi::{
    CloseHandleFn, CreateFileWFn, DeviceIoControlFn, GetLastErrorFn,
};
use lib_unknown_sys::os::win::error::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_NOT_READY, ERROR_PATH_NOT_FOUND,
};

use crate::detect::util::wide_starts_with_ascii_ignore_case as wide_starts_with_ascii;

/// `CM_Get_Device_ID_List_SizeW` 的函数指针类型。
type CmGetDeviceIdListSizeWFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;

/// `CM_Get_Device_ID_ListW` 的函数指针类型。
type CmGetDeviceIdListWFn = unsafe extern "system" fn(*const u16, *mut u16, u32, u32) -> u32;

/// `CM_GETIDLIST_FILTER_ENUMERATOR`：筛选由指定枚举器枚举的设备。
const CM_GETIDLIST_FILTER_ENUMERATOR: u32 = 0x0000_0001;

/// `CM_GETIDLIST_FILTER_PRESENT`：仅返回当前存在的设备。
const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;

/// 筛选指定枚举器下当前存在的设备。
const CM_GETIDLIST_FILTER_PRESENT_ENUMERATOR: u32 =
    CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;

/// 设备 ID 规则的内部选择器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceIdRule {
    /// PCI 虚拟化厂商/设备组合。
    Pci,
    /// VirtualBox 的 SCSI 磁盘/光驱 ID。
    ScsiVirtualBox,
    /// VirtualBox 的 USB 设备 vendor ID。
    UsbVirtualBox,
}

/// `CONFIGRET` 成功码（`CR_SUCCESS`）。
const CR_SUCCESS: u32 = 0;

/// `CONFIGRET` 缓冲区不足（`CR_BUFFER_SMALL`）。
const CR_BUFFER_SMALL: u32 = 0x1A;

/// 设备 ID 列表的字符数上限（1 Mi 字符，约 2 MiB），防止异常大小导致巨额分配。
const MAX_DEVICE_ID_LIST_CHARS: usize = 1024 * 1024;

/// 列表查询与分配的最大尝试次数（含 `CR_BUFFER_SMALL` 后的一次重试）。
const DEVICE_LIST_QUERY_ATTEMPTS: usize = 2;

/// 解析隐藏的 Windows 导出符号。
///
/// # Safety
///
/// 调用方必须保证 `name` 指向的导出符号真实 ABI 与签名与 `T` 一致。
#[poly]
unsafe fn resolve_hidden<T: Copy>(name: &[u8]) -> Option<T> {
    // SAFETY: 调用方保证 `T` 与目标导出签名一致；解析路径固定在系统目录的
    // cfgmgr32.dll 中精确查找导出，缺失时按需加载该 DLL。
    unsafe { crate::detect::winapi::resolve_system_dll(&hide_bytes!(b"cfgmgr32.dll\0"), name) }
}

/// `PCI` 过滤器的 NUL 结尾 UTF-16 单元序列。
#[poly]
fn pci_filter() -> [u16; 4] {
    let bytes = hide_bytes!(b"PCI\0");
    [
        u16::from(bytes[0]),
        u16::from(bytes[1]),
        u16::from(bytes[2]),
        u16::from(bytes[3]),
    ]
}

/// `SCSI` 过滤器的 NUL 结尾 UTF-16 单元序列。
#[poly]
fn scsi_filter() -> [u16; 5] {
    let bytes = hide_bytes!(b"SCSI\0");
    [
        u16::from(bytes[0]),
        u16::from(bytes[1]),
        u16::from(bytes[2]),
        u16::from(bytes[3]),
        u16::from(bytes[4]),
    ]
}

/// `USB` 过滤器的 NUL 结尾 UTF-16 单元序列。
#[poly]
fn usb_filter() -> [u16; 4] {
    let bytes = hide_bytes!(b"USB\0");
    [
        u16::from(bytes[0]),
        u16::from(bytes[1]),
        u16::from(bytes[2]),
        u16::from(bytes[3]),
    ]
}

/// 判断单个 PCI device ID 是否命中已知虚拟化厂商 / 设备组合。
///
/// 要求以 `PCI\` 开头（ASCII 大小写不敏感）：随后匹配虚拟化专属 vendor
/// （`VEN_80EE`、`VEN_15AD`、`VEN_1AF4`、`VEN_1AB8`、`VEN_1B36`，且紧跟 `&`
/// 分隔符），或精确组合 `VEN_1234&DEV_1111`（后接 `&` 或恰好结束）。
/// `VEN_1234` 的其他设备与普通厂商不匹配。允许输入带结尾 NUL 单元。
#[poly]
fn is_virtual_pci_device_id(name: &[u16]) -> bool {
    let mut end = name.len();
    while end > 0 && name[end - 1] == 0 {
        end -= 1;
    }
    let name = &name[..end];

    let pci_prefix = hide_bytes!(b"PCI\\");
    if !wide_starts_with_ascii(name, &pci_prefix) {
        return false;
    }
    let id = &name[pci_prefix.len()..];

    if wide_starts_with_ascii(id, &hide_bytes!(b"VEN_80EE&"))
        || wide_starts_with_ascii(id, &hide_bytes!(b"VEN_15AD&"))
        || wide_starts_with_ascii(id, &hide_bytes!(b"VEN_1AF4&"))
        || wide_starts_with_ascii(id, &hide_bytes!(b"VEN_1AB8&"))
        || wide_starts_with_ascii(id, &hide_bytes!(b"VEN_1B36&"))
    {
        return true;
    }

    let qemu_prefix = hide_bytes!(b"VEN_1234&DEV_1111");
    if !wide_starts_with_ascii(id, &qemu_prefix) {
        return false;
    }
    id.get(qemu_prefix.len())
        .is_none_or(|&unit| unit == u16::from(b'&'))
}

/// 去除结尾 NUL 单元并返回有效 UTF-16 切片。
#[poly]
fn trim_wide_nuls(name: &[u16]) -> &[u16] {
    let mut end = name.len();
    while end > 0 && name[end - 1] == 0 {
        end -= 1;
    }
    &name[..end]
}

/// 判断宽字符串是否以 ASCII 前缀开头，且前缀之后为结束或 `\` 边界。
#[poly]
fn wide_starts_with_ascii_bounded(name: &[u16], prefix: &[u8], boundary: u8) -> bool {
    if !wide_starts_with_ascii(name, prefix) {
        return false;
    }
    name.get(prefix.len())
        .is_none_or(|&unit| unit == u16::from(boundary))
}

/// 判断单个设备 ID 是否命中 VirtualBox SCSI 磁盘/光驱。
///
/// 要求精确前缀 `SCSI\DISK&VEN_VBOX&PROD_HARDDISK` 或
/// `SCSI\CDROM&VEN_VBOX&PROD_CD-ROM`（ASCII 大小写不敏感），且前缀后为结束或
/// 实例分隔符 `\`，避免匹配更长的产品名。
#[poly]
fn is_vbox_scsi_device_id(name: &[u16]) -> bool {
    let name = trim_wide_nuls(name);
    wide_starts_with_ascii_bounded(
        name,
        &hide_bytes!(b"SCSI\\DISK&VEN_VBOX&PROD_HARDDISK"),
        b'\\',
    ) || wide_starts_with_ascii_bounded(
        name,
        &hide_bytes!(b"SCSI\\CDROM&VEN_VBOX&PROD_CD-ROM"),
        b'\\',
    )
}

/// 判断单个设备 ID 是否命中 VirtualBox USB vendor `0x80EE`。
///
/// 要求以 `USB\VID_80EE&` 开头且后面至少有一个 ASCII 字母数字字符（PID 等），
/// 大小写不敏感。
#[poly]
fn is_vbox_usb_device_id(name: &[u16]) -> bool {
    let name = trim_wide_nuls(name);
    let prefix = hide_bytes!(b"USB\\VID_80EE&");
    if !wide_starts_with_ascii(name, &prefix) || name.len() <= prefix.len() {
        return false;
    }
    let next = name[prefix.len()];
    next <= 0x7f && (next as u8).is_ascii_alphanumeric()
}

/// 按规则判断单个完整设备 ID 是否命中。
#[poly]
fn device_id_matches(rule: DeviceIdRule, name: &[u16]) -> bool {
    match rule {
        DeviceIdRule::Pci => is_virtual_pci_device_id(name),
        DeviceIdRule::ScsiVirtualBox => is_vbox_scsi_device_id(name),
        DeviceIdRule::UsbVirtualBox => is_vbox_usb_device_id(name),
    }
}

/// 检查 REG_MULTI_SZ 形式的设备 ID 列表是否包含命中规则的设备。
///
/// 列表由 NUL 分隔的 UTF-16 device ID 组成并以双 NUL 结尾。`Some(true)` 表示
/// 至少一个完整条目命中，`Some(false)` 表示列表格式完整且未命中（空列表兼容
/// 单 NUL 返回的 Wine 等实现）。缺少终止符、单个 NUL 后还有非零数据、双 NUL
/// 终止符后仍有非零数据等畸形情况返回 `None`。所有完整条目都会被检查，单个
/// 条目内容畸形不会中断后续条目的匹配。
#[poly]
fn device_id_list_has_match(list: &[u16], rule: DeviceIdRule) -> Option<bool> {
    let mut start = 0usize;
    let mut hit = false;
    loop {
        let tail = list.get(start..)?;
        let terminator = tail.iter().position(|&unit| unit == 0)?;
        let end = start + terminator;
        if end == start {
            if start == 0 {
                // 部分实现（含 Wine）空列表仅返回单个 NUL；按空列表处理。
                if list.len() == 1 {
                    return Some(false);
                }
                if list.get(1) != Some(&0) {
                    return None;
                }
            }
            if list[start + 1..].iter().any(|&unit| unit != 0) {
                return None;
            }
            return Some(hit);
        }
        hit |= device_id_matches(rule, &list[start..end]);
        start = end + 1;
    }
}

/// 检查 REG_MULTI_SZ 形式的设备 ID 列表是否包含虚拟 PCI 设备。
#[cfg(test)]
#[poly]
fn device_id_list_has_virtual_pci(list: &[u16]) -> Option<bool> {
    device_id_list_has_match(list, DeviceIdRule::Pci)
}

/// 检查 REG_MULTI_SZ 形式的设备 ID 列表是否包含 VirtualBox SCSI 磁盘/光驱。
#[cfg(test)]
#[poly]
fn device_id_list_has_vbox_scsi(list: &[u16]) -> Option<bool> {
    device_id_list_has_match(list, DeviceIdRule::ScsiVirtualBox)
}

/// 检查 REG_MULTI_SZ 形式的设备 ID 列表是否包含 VirtualBox USB 设备。
#[cfg(test)]
#[poly]
fn device_id_list_has_vbox_usb(list: &[u16]) -> Option<bool> {
    device_id_list_has_match(list, DeviceIdRule::UsbVirtualBox)
}

/// 查询当前存在的指定枚举器设备 ID 列表，返回 `REG_MULTI_SZ` 原始 UTF-16 缓冲。
///
/// 先经 `CM_Get_Device_ID_List_SizeW` 查询字符数并做上限保护，再分配缓冲并调用
/// `CM_Get_Device_ID_ListW`；返回 `CR_BUFFER_SMALL` 时按重新查询的长度重试一次。
///
/// # Safety
///
/// `get_size` 与 `get_list` 必须分别指向真实的 `CM_Get_Device_ID_List_SizeW` /
/// `CM_Get_Device_ID_ListW` 导出；`filter` 必须以 NUL 结尾。
#[poly]
unsafe fn query_device_id_list(
    get_size: CmGetDeviceIdListSizeWFn,
    get_list: CmGetDeviceIdListWFn,
    filter: &[u16],
) -> Option<Vec<u16>> {
    for _ in 0..DEVICE_LIST_QUERY_ATTEMPTS {
        let mut chars: u32 = 0;
        // SAFETY: `filter` 以 NUL 结尾；`chars` 是栈上可写输出位置；函数指针
        // 由调用方保证与 CM_Get_Device_ID_List_SizeW 的 ABI 一致。
        let status = unsafe {
            get_size(
                &mut chars,
                filter.as_ptr(),
                CM_GETIDLIST_FILTER_PRESENT_ENUMERATOR,
            )
        };
        if status != CR_SUCCESS {
            return None;
        }
        let len = usize::try_from(chars).ok()?;
        if len == 0 || len > MAX_DEVICE_ID_LIST_CHARS {
            return None;
        }
        let mut buffer: Vec<u16> = Vec::new();
        buffer.try_reserve_exact(len).ok()?;
        buffer.resize(len, 0);
        let buffer_len = u32::try_from(len).ok()?;
        // SAFETY: `filter` 以 NUL 结尾；`buffer` 拥有 `len` 个可写 u16 单元，
        // `buffer_len` 与其容量一致且不超过 u32::MAX；函数指针由调用方保证与
        // CM_Get_Device_ID_ListW 的 ABI 一致。
        let status = unsafe {
            get_list(
                filter.as_ptr(),
                buffer.as_mut_ptr(),
                buffer_len,
                CM_GETIDLIST_FILTER_PRESENT_ENUMERATOR,
            )
        };
        if status == CR_SUCCESS {
            return Some(buffer);
        }
        if status != CR_BUFFER_SMALL {
            return None;
        }
    }
    None
}

/// 解析 CfgMgr32 导出、枚举指定 filter 并应用规则。
#[poly]
fn enumerate_device_rule(filter: &[u16], rule: DeviceIdRule, score: u8) -> Option<u64> {
    // SAFETY: `CmGetDeviceIdListSizeWFn` 与 cfgmgr32!CM_Get_Device_ID_List_SizeW
    // 的 system ABI 签名一致。
    let get_size: CmGetDeviceIdListSizeWFn =
        unsafe { resolve_hidden(&hide_bytes!(b"CM_Get_Device_ID_List_SizeW\0")) }?;
    // SAFETY: `CmGetDeviceIdListWFn` 与 cfgmgr32!CM_Get_Device_ID_ListW 的
    // system ABI 签名一致。
    let get_list: CmGetDeviceIdListWFn =
        unsafe { resolve_hidden(&hide_bytes!(b"CM_Get_Device_ID_ListW\0")) }?;
    // SAFETY: 两个函数指针分别解析自目标导出；`filter` 是 NUL 结尾的 UTF-16
    // 枚举器序列。
    let list = unsafe { query_device_id_list(get_size, get_list, filter) }?;
    let hit = device_id_list_has_match(&list, rule)?;
    Some(crate::step_token(!hit, score))
}

/// 通过 CfgMgr32 枚举当前存在的 PCI 设备并匹配已知虚拟设备 ID。
///
/// 成功枚举并解析完整列表时返回 `Some(token)`：令牌校验为 `true` 表示未发现
/// 已知虚拟 PCI 设备，`false` 表示命中。API 解析失败、`Size` / `List` 调用失败、
/// 列表超出上限、分配失败或列表畸形（缺少双 NUL 终止等）时返回 `None`。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    let filter = pci_filter();
    enumerate_device_rule(
        &filter,
        DeviceIdRule::Pci,
        crate::scores::VM_PCI_VIRTUAL_DEVICE,
    )
}

/// 通过 CfgMgr32 枚举当前存在的 SCSI 设备并匹配 VirtualBox 磁盘/光驱 ID。
///
/// 精确匹配 `SCSI\DISK&VEN_VBOX&PROD_HARDDISK` / `SCSI\CDROM&VEN_VBOX&PROD_CD-ROM`
/// 前缀（后接 `\` 或结束）。`Some(token)` 校验 `true` 表示未命中，`false` 表示
/// 命中；API 解析/调用失败、列表超限或畸形时返回 `None`。
#[poly]
pub(super) fn scsi_vbox_device() -> Option<u64> {
    let filter = scsi_filter();
    enumerate_device_rule(
        &filter,
        DeviceIdRule::ScsiVirtualBox,
        crate::scores::VM_WINDOWS_SCSI_VBOX_DEVICE,
    )
}

/// 通过 CfgMgr32 枚举当前存在的 USB 设备并匹配 VirtualBox vendor `80EE`。
///
/// 精确匹配 `USB\VID_80EE&` 前缀且后接 PID。`Some(token)` 校验 `true` 表示未
/// 命中，`false` 表示命中；API 解析/调用失败、列表超限或畸形时返回 `None`。
#[poly]
pub(super) fn vbox_usb_device() -> Option<u64> {
    let filter = usb_filter();
    enumerate_device_rule(
        &filter,
        DeviceIdRule::UsbVirtualBox,
        crate::scores::VM_WINDOWS_VBOX_USB_DEVICE,
    )
}

/// `IOCTL_STORAGE_QUERY_PROPERTY` 控制码。
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

/// `STORAGE_DEVICE_DESCRIPTOR` 前缀最小长度（到 `RawPropertiesLength` 为止）。
const STORAGE_DESCRIPTOR_MIN_LEN: usize = 36;

/// 单个存储设备描述符输出缓冲区上限。
const STORAGE_DESCRIPTOR_BUFFER_LEN: usize = 1024;

/// 探测的磁盘/光驱索引上限（0..=3）。
const STORAGE_DEVICE_INDEX_LIMIT: u8 = 4;

/// `STORAGE_PROPERTY_QUERY` 输入结构（`PropertyStandardQuery`、`StorageDeviceProperty`）。
#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 4],
}

const _: () = assert!(core::mem::size_of::<StoragePropertyQuery>() == 12);

/// 读取小端 `u32`。
#[poly]
fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 读取 `STORAGE_DEVICE_DESCRIPTOR` 中偏移指向的 NUL 结尾 ASCII 字段。
///
/// 偏移 0 视为缺失并返回空切片；越界、无 NUL 终止或非 ASCII 返回 `None`。
/// 尾部 ASCII 空格会被裁剪，便于与固定产品名比较。
#[poly]
fn storage_descriptor_field(buf: &[u8], offset: u32) -> Option<&[u8]> {
    if offset == 0 {
        return Some(&[]);
    }
    let start = usize::try_from(offset).ok()?;
    let rest = buf.get(start..)?;
    let nul = rest.iter().position(|&byte| byte == 0)?;
    let mut end = nul;
    while end > 0 && rest[end - 1] == b' ' {
        end -= 1;
    }
    let field = &rest[..end];
    let mut index = 0usize;
    while index < field.len() {
        if !field[index].is_ascii() {
            return None;
        }
        index += 1;
    }
    Some(field)
}

/// 解析 `STORAGE_DEVICE_DESCRIPTOR` 并判定是否为 VirtualBox 磁盘/光驱。
///
/// 校验描述符长度、`Size` 字段及字符串偏移边界；命中
/// `ProductId == "VBOX HARDDISK"`，或 `VendorId == "VBOX"` 且
/// `ProductId == "CD-ROM"` 时返回 `Some(true)`；合法但未命中返回 `Some(false)`；
/// 截断、越界、缺 NUL 或非 ASCII 字段返回 `None`。
#[poly]
fn evaluate_storage_descriptor(buffer: &[u8]) -> Option<bool> {
    if buffer.len() < STORAGE_DESCRIPTOR_MIN_LEN {
        return None;
    }
    let size = usize::try_from(read_le_u32(buffer, 4)?).ok()?;
    if size < STORAGE_DESCRIPTOR_MIN_LEN || size > buffer.len() {
        return None;
    }
    let descriptor = &buffer[..size];
    let vendor_offset = read_le_u32(descriptor, 12)?;
    let product_offset = read_le_u32(descriptor, 16)?;
    let vendor = storage_descriptor_field(descriptor, vendor_offset)?;
    let product = storage_descriptor_field(descriptor, product_offset)?;
    let hit = product.eq_ignore_ascii_case(&hide_bytes!(b"VBOX HARDDISK"))
        || (vendor.eq_ignore_ascii_case(&hide_bytes!(b"VBOX"))
            && product.eq_ignore_ascii_case(&hide_bytes!(b"CD-ROM")));
    Some(hit)
}

/// 构造 `\\.\PhysicalDriveN` 或 `\\.\CdRomN` 的 NUL 结尾 UTF-16 路径。
#[poly]
fn write_storage_device_path(prefix: &[u8], index: u8, out: &mut [u16]) -> Option<usize> {
    if prefix.is_empty() || index >= 10 || prefix.len() + 2 > out.len() {
        return None;
    }
    let mut pos = 0usize;
    while pos < prefix.len() {
        let byte = prefix[pos];
        if !byte.is_ascii() || byte == 0 {
            return None;
        }
        out[pos] = u16::from(byte);
        pos += 1;
    }
    out[pos] = u16::from(b'0' + index);
    out[pos + 1] = 0;
    Some(pos + 2)
}

/// 探测一类存储设备（PhysicalDrive 或 CdRom）的 0..3 号设备。
///
/// 返回 `(saw_device, hit)`：`saw_device` 表示成功打开至少一个设备；
/// `None` 表示解析到的 API 调用失败、设备访问被拒绝或描述符畸形。
///
/// # Safety
///
/// 函数指针必须分别指向真实且 ABI 一致的 `CreateFileW`、`DeviceIoControl`、
/// `CloseHandle`、`GetLastError` 导出；`prefix` 为 ASCII 设备路径前缀。
#[poly]
unsafe fn probe_storage_devices(
    prefix: &[u8],
    create_file: CreateFileWFn,
    device_io: DeviceIoControlFn,
    close_handle: CloseHandleFn,
    get_last_error: GetLastErrorFn,
) -> Option<(bool, bool)> {
    let invalid_handle = usize::MAX as *mut c_void;
    let mut saw_device = false;
    let mut index = 0u8;
    while index < STORAGE_DEVICE_INDEX_LIMIT {
        let mut path = [0u16; 64];
        write_storage_device_path(prefix, index, &mut path)?;
        // SAFETY: `path` 为 NUL 结尾 UTF-16 路径；访问权限为 0（仅查询属性），
        // 共享模式为读写，创建方式为 OPEN_EXISTING，属性/模板为空。
        let raw = unsafe {
            create_file(
                path.as_ptr(),
                0,
                0x0000_0003,
                ptr::null_mut(),
                3,
                0,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == invalid_handle {
            // SAFETY: `GetLastError` 无参数且只读取线程局部错误码。
            let error = unsafe { get_last_error() };
            if matches!(
                error,
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_INVALID_DRIVE | ERROR_NOT_READY
            ) {
                index += 1;
                continue;
            }
            return None;
        }
        saw_device = true;
        let mut query = StoragePropertyQuery {
            property_id: 0,
            query_type: 0,
            additional_parameters: [0; 4],
        };
        let mut output = [0u8; STORAGE_DESCRIPTOR_BUFFER_LEN];
        let mut returned: u32 = 0;
        // SAFETY: 句柄来自成功的 CreateFileW；`query` 为有效只读输入缓冲，
        // `output` 为有效可写输出缓冲且长度如实传递；`returned` 为栈上可写
        // 输出位置；overlapped 为空表示同步调用。
        let ok = unsafe {
            device_io(
                raw,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&mut query as *mut StoragePropertyQuery).cast::<c_void>(),
                core::mem::size_of::<StoragePropertyQuery>() as u32,
                output.as_mut_ptr().cast::<c_void>(),
                output.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // SAFETY: `raw` 来自成功打开的设备句柄，调用结束立即关闭一次。
        let _ = unsafe { close_handle(raw) };
        if ok == 0 {
            return None;
        }
        let returned_len = usize::try_from(returned).ok()?;
        if returned_len > output.len() {
            return None;
        }
        if evaluate_storage_descriptor(&output[..returned_len])? {
            return Some((true, true));
        }
        index += 1;
    }
    Some((saw_device, false))
}

/// 通过存储设备描述符检查是否存在 VirtualBox 磁盘/光驱。
///
/// 对 `\\.\PhysicalDrive0..3` 与 `\\.\CdRom0..3` 以只读属性查询方式打开并调用
/// `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY, StorageDeviceProperty)`：
/// 命中 `VBOX HARDDISK` 或 `VBOX`/`CD-ROM` 组合返回风险令牌；成功查询但未命中
/// 返回通过令牌；无法打开设备集合（权限错误等）、API 解析失败、调用失败或描述符
/// 畸形时返回 `None`。
#[poly]
pub(super) fn storage_vbox_ident() -> Option<u64> {
    // SAFETY: 解析 kernel32 导出并与对应 ABI 类型一致。
    let create_file: CreateFileWFn =
        unsafe { crate::detect::winapi::resolve_kernel32(&hide_bytes!(b"CreateFileW\0")) }?;
    // SAFETY: 同上。
    let device_io: DeviceIoControlFn =
        unsafe { crate::detect::winapi::resolve_kernel32(&hide_bytes!(b"DeviceIoControl\0")) }?;
    // SAFETY: 同上。
    let close_handle: CloseHandleFn =
        unsafe { crate::detect::winapi::resolve_kernel32(&hide_bytes!(b"CloseHandle\0")) }?;
    // SAFETY: 同上。
    let get_last_error: GetLastErrorFn =
        unsafe { crate::detect::winapi::resolve_kernel32(&hide_bytes!(b"GetLastError\0")) }?;

    let disk_prefix = hide_bytes!(b"\\\\.\\PhysicalDrive");
    let cdrom_prefix = hide_bytes!(b"\\\\.\\CdRom");
    // SAFETY: 函数指针已解析为真实导出；前缀为 ASCII 设备路径。
    let (saw_disk, hit_disk) = unsafe {
        probe_storage_devices(
            &disk_prefix,
            create_file,
            device_io,
            close_handle,
            get_last_error,
        )
    }?;
    // SAFETY: 同上。
    let (saw_cdrom, hit_cdrom) = unsafe {
        probe_storage_devices(
            &cdrom_prefix,
            create_file,
            device_io,
            close_handle,
            get_last_error,
        )
    }?;
    if hit_disk || hit_cdrom {
        Some(crate::step_token(
            false,
            crate::scores::VM_WINDOWS_STORAGE_VBOX_IDENT,
        ))
    } else if saw_disk || saw_cdrom {
        Some(crate::step_token(
            true,
            crate::scores::VM_WINDOWS_STORAGE_VBOX_IDENT,
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use lib_unknown_opaque::verify;

    /// 将测试字符串转换为 UTF-16 单元序列（不含结尾 NUL）。
    #[poly]
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// 构造双 NUL 结尾的 `REG_MULTI_SZ` 设备 ID 列表。
    #[poly]
    fn device_list(entries: &[&str]) -> Vec<u16> {
        let mut list = Vec::new();
        for &entry in entries {
            list.extend(entry.encode_utf16());
            list.push(0);
        }
        list.push(0);
        list
    }

    /// 虚拟化专属 vendor 与 QEMU/Bochs 精确设备组合均命中。
    #[test]
    fn device_matcher_detects_known_virtual_devices() {
        for name in [
            r"PCI\VEN_80EE&DEV_CAFE&SUBSYS_00000000&REV_00",
            r"PCI\VEN_80EE&DEV_BEEF&SUBSYS_00000000&REV_00",
            r"PCI\VEN_15AD&DEV_0740&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1AF4&DEV_1041&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1AB8&DEV_0001&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1B36&DEV_000D&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_1111&SUBSYS_00000000&REV_02",
            r"PCI\VEN_1234&DEV_1111",
        ] {
            assert!(is_virtual_pci_device_id(&wide(name)), "{name}");
        }

        let mut nul_terminated = wide(r"PCI\VEN_1234&DEV_1111");
        nul_terminated.push(0);
        assert!(is_virtual_pci_device_id(&nul_terminated));
    }

    /// device ID 匹配忽略 ASCII 大小写。
    #[test]
    fn device_matcher_ignores_ascii_case() {
        assert!(is_virtual_pci_device_id(&wide(r"pci\ven_80ee&dev_cafe")));
        assert!(is_virtual_pci_device_id(&wide(r"Pci\Ven_15aD&Dev_0740")));
        assert!(is_virtual_pci_device_id(&wide(r"pCi\vEn_1Af4&dEv_1041")));
        assert!(is_virtual_pci_device_id(&wide(
            r"PCI\ven_1234&dev_1111&subsys_0000"
        )));
        assert!(!is_virtual_pci_device_id(&wide(r"pci\ven_8086&dev_1234")));
        assert!(!is_virtual_pci_device_id(&wide(
            r"PCI\ven_1234&dev_1112&subsys_0000"
        )));
    }

    /// 普通厂商、其他 QEMU/Bochs 设备、缺少 `PCI\` 前缀与额外字符不得误判。
    #[test]
    fn device_matcher_rejects_unrelated_devices() {
        for name in [
            r"PCI\VEN_8086&DEV_1234&SUBSYS_00000000&REV_00",
            r"PCI\VEN_8086&DEV_1111&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1414&DEV_0001&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_0001&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_1110&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_11110&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_1111A&SUBSYS_00000000&REV_00",
            r"PCI\VEN_8086&DEV_1111",
            r"PCI\VEN_1234",
            r"PCI\VEN_15ADX&DEV_0740",
            r"PCI\VEN_FFFF&DEV_FFFF",
            r"VEN_15AD&DEV_0740",
            r"ACPI\VEN_15AD&DEV_0740",
            r"PCI\VEN_1234&DEV_1111X",
        ] {
            assert!(!is_virtual_pci_device_id(&wide(name)), "{name}");
        }
    }

    /// 空、过短、缺少分隔符及前缀包含非 ASCII 的输入均不命中。
    #[test]
    fn device_matcher_rejects_malformed_input() {
        assert!(!is_virtual_pci_device_id(&[]));
        assert!(!is_virtual_pci_device_id(&[0]));
        assert!(!is_virtual_pci_device_id(&[u16::from(b'P')]));
        assert!(!is_virtual_pci_device_id(&wide(r"PCI\")));
        assert!(!is_virtual_pci_device_id(&wide(r"PCI\VEN_")));
        assert!(!is_virtual_pci_device_id(&wide(r"PCI\VEN_80EE")));
        assert!(!is_virtual_pci_device_id(&wide(r"PCI\VEN_80E")));
        assert!(!is_virtual_pci_device_id(&wide(r"PCI\VEN_1234&DEV_111")));
        assert!(!is_virtual_pci_device_id(&wide("PCI\\VEN_80EÉ&DEV_CAFE")));
        assert!(!is_virtual_pci_device_id(&wide("PCI\\VEN_1234&DEV_1111é")));
    }

    /// 完整列表逐条解析：命中、未命中、非 ASCII 条目与零填充。
    #[test]
    fn device_id_list_parses_entries_and_finds_hits() {
        let clean = device_list(&[
            r"PCI\VEN_8086&DEV_1234&SUBSYS_00000000&REV_00",
            r"PCI\VEN_1234&DEV_0001&SUBSYS_00000000&REV_00",
        ]);
        assert_eq!(device_id_list_has_virtual_pci(&clean), Some(false));

        let hit = device_list(&[
            r"PCI\VEN_8086&DEV_1234&SUBSYS_00000000&REV_00",
            r"PCI\VEN_15AD&DEV_0740&SUBSYS_00000000&REV_00",
            r"PCI\VEN_80EE&DEV_CAFE&SUBSYS_00000000&REV_00",
        ]);
        assert_eq!(device_id_list_has_virtual_pci(&hit), Some(true));

        let single = device_list(&[r"PCI\VEN_1234&DEV_1111"]);
        assert_eq!(device_id_list_has_virtual_pci(&single), Some(true));

        let mixed = device_list(&[
            "PCI\\VEN_8086é&DEV_1234",
            r"PCI\VEN_1B36&DEV_000D&SUBSYS_00000000&REV_00",
        ]);
        assert_eq!(device_id_list_has_virtual_pci(&mixed), Some(true));

        let mut padded = device_list(&[r"PCI\VEN_8086&DEV_1234"]);
        padded.extend_from_slice(&[0, 0, 0]);
        assert_eq!(device_id_list_has_virtual_pci(&padded), Some(false));

        assert_eq!(device_id_list_has_virtual_pci(&[0, 0]), Some(false));
        assert_eq!(device_id_list_has_virtual_pci(&[0, 0, 0, 0]), Some(false));
    }

    /// 非空列表缺少双 NUL 终止、尾随非零数据或命中后终止畸形均返回 `None`。
    #[test]
    fn device_id_list_rejects_malformed_termination() {
        assert_eq!(device_id_list_has_virtual_pci(&[]), None);
        assert_eq!(device_id_list_has_virtual_pci(&[0]), Some(false));
        // `device_list(&[])` 只生成单个 NUL，按兼容空列表返回 Some(false)。
        assert_eq!(
            device_id_list_has_virtual_pci(&device_list(&[])),
            Some(false)
        );
        // 但单 NUL 后仍有非零数据仍属畸形。
        assert_eq!(device_id_list_has_virtual_pci(&[0, 0, 1]), None);
        assert_eq!(
            device_id_list_has_virtual_pci(&wide(r"PCI\VEN_80EE&DEV_CAFE")),
            None
        );

        let mut single_nul = wide(r"PCI\VEN_80EE&DEV_CAFE");
        single_nul.push(0);
        assert_eq!(device_id_list_has_virtual_pci(&single_nul), None);

        let mut trailing = device_list(&[r"PCI\VEN_8086&DEV_1234"]);
        trailing.push(u16::from(b'X'));
        assert_eq!(device_id_list_has_virtual_pci(&trailing), None);

        let mut middle_terminator = device_list(&[r"PCI\VEN_8086&DEV_1234"]);
        middle_terminator.extend(wide(r"PCI\VEN_80EE&DEV_CAFE"));
        middle_terminator.push(0);
        assert_eq!(device_id_list_has_virtual_pci(&middle_terminator), None);

        let mut hit_with_trailing = device_list(&[r"PCI\VEN_80EE&DEV_CAFE"]);
        hit_with_trailing.push(1);
        assert_eq!(device_id_list_has_virtual_pci(&hit_with_trailing), None);
    }

    /// 当前环境可判定时，返回的令牌必须能通过校验。
    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_pci_virtual_device_token_verifies() {
        if let Some(token) = pci_virtual_device() {
            assert!(verify(token).is_ok());
        }
    }

    /// SCSI/USB VirtualBox 设备 ID 精确匹配，拒绝相近或残缺字符串。
    #[test]
    fn scsi_and_usb_matchers_are_strict() {
        for name in [
            r"SCSI\DISK&VEN_VBOX&PROD_HARDDISK\4&2617AEAE&0&000000",
            r"scsi\disk&ven_vbox&prod_harddisk\4&2617aeae&0&000000",
            r"SCSI\CDROM&VEN_VBOX&PROD_CD-ROM\4&2617AEAE&0&010000",
        ] {
            assert!(is_vbox_scsi_device_id(&wide(name)), "{name}");
        }
        // 完整前缀后直接结束也属于命中；但附加非分隔字符必须拒绝。
        assert!(is_vbox_scsi_device_id(&wide(
            r"SCSI\DISK&VEN_VBOX&PROD_HARDDISK"
        )));
        for name in [
            r"SCSI\DISK&VEN_VBOX&PROD_HARDDISKX\4&1",
            r"SCSI\DISK&VEN_VBOX&PROD_HARDDISKPLUS\4&1",
            r"SCSI\DISK&VEN_OTHER&PROD_HARDDISK\4&1",
            r"PCI\VEN_80EE&DEV_CAFE",
        ] {
            assert!(!is_vbox_scsi_device_id(&wide(name)), "{name}");
        }
        assert!(!is_vbox_scsi_device_id(&wide(
            r"SCSI\CDROM&VEN_VBOX&PROD_CD-ROMPLUS\4&1"
        )));

        for name in [
            r"USB\VID_80EE&PID_0021\5&12C8F4C0&0&1",
            r"usb\vid_80ee&pid_0021\5&1",
            r"USB\VID_80EE&PID_9999",
        ] {
            assert!(is_vbox_usb_device_id(&wide(name)), "{name}");
        }
        for name in [
            r"USB\VID_80EE&",
            r"USB\VID_80EF&PID_0021",
            r"USB\VID_80EE",
            r"HID\VID_80EE&PID_0021",
            r"PCI\VEN_80EE&DEV_BEEF",
        ] {
            assert!(!is_vbox_usb_device_id(&wide(name)), "{name}");
        }

        let scsi_hit = device_list(&[
            r"SCSI\CDROM&VEN_VBOX&PROD_CD-ROM\4&2617AEAE&0&010000",
            r"SCSI\DISK&VEN_VBOX&PROD_HARDDISK\4&2617AEAE&0&000000",
        ]);
        assert_eq!(device_id_list_has_vbox_scsi(&scsi_hit), Some(true));
        let scsi_clean = device_list(&[r"SCSI\DISK&VEN_OTHER&PROD_DISK\4&1"]);
        assert_eq!(device_id_list_has_vbox_scsi(&scsi_clean), Some(false));
        let usb_hit = device_list(&[
            r"USB\ROOT_HUB30\4&1",
            r"USB\VID_80EE&PID_0021\5&12C8F4C0&0&1",
        ]);
        assert_eq!(device_id_list_has_vbox_usb(&usb_hit), Some(true));
        let usb_clean = device_list(&[r"USB\VID_8086&PID_0021\5&1"]);
        assert_eq!(device_id_list_has_vbox_usb(&usb_clean), Some(false));
    }

    /// 构造带厂商/产品字段的存储设备描述符夹具。
    #[poly]
    fn storage_descriptor(vendor: &[u8], product: &[u8]) -> Vec<u8> {
        let mut buffer = vec![0u8; STORAGE_DESCRIPTOR_MIN_LEN];
        let mut vendor_offset = 0u32;
        let mut product_offset = 0u32;
        if !vendor.is_empty() {
            vendor_offset = buffer.len() as u32;
            buffer.extend_from_slice(vendor);
            buffer.push(0);
        }
        if !product.is_empty() {
            product_offset = buffer.len() as u32;
            buffer.extend_from_slice(product);
            buffer.push(0);
        }
        let size = buffer.len() as u32;
        buffer[0..4].copy_from_slice(&40u32.to_le_bytes());
        buffer[4..8].copy_from_slice(&size.to_le_bytes());
        buffer[12..16].copy_from_slice(&vendor_offset.to_le_bytes());
        buffer[16..20].copy_from_slice(&product_offset.to_le_bytes());
        buffer[28..32].copy_from_slice(&11u32.to_le_bytes());
        buffer
    }

    /// 存储描述符匹配 VirtualBox 磁盘/光驱并检查边界。
    #[test]
    fn storage_descriptor_rules_and_bounds() {
        assert_eq!(
            evaluate_storage_descriptor(&storage_descriptor(b"", b"VBOX HARDDISK")),
            Some(true)
        );
        assert_eq!(
            evaluate_storage_descriptor(&storage_descriptor(b"VBOX", b"CD-ROM")),
            Some(true)
        );
        assert_eq!(
            evaluate_storage_descriptor(&storage_descriptor(b"VBOX", b"HARDDISK")),
            Some(false)
        );
        assert_eq!(
            evaluate_storage_descriptor(&storage_descriptor(b"INTEL", b"PRO/1000")),
            Some(false)
        );
        assert_eq!(
            evaluate_storage_descriptor(&storage_descriptor(b"", b"VBOX HARDDISK   ")),
            Some(true)
        );
        assert_eq!(evaluate_storage_descriptor(&[]), None);
        let mut truncated = storage_descriptor(b"", b"VBOX HARDDISK");
        truncated.truncate(STORAGE_DESCRIPTOR_MIN_LEN - 1);
        assert_eq!(evaluate_storage_descriptor(&truncated), None);
        let mut bad_size = storage_descriptor(b"", b"VBOX HARDDISK");
        let bad_size_value = bad_size.len() as u32 + 1;
        bad_size[4..8].copy_from_slice(&bad_size_value.to_le_bytes());
        assert_eq!(evaluate_storage_descriptor(&bad_size), None);
        let mut bad_offset = storage_descriptor(b"", b"VBOX HARDDISK");
        bad_offset[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(evaluate_storage_descriptor(&bad_offset), None);
        let mut no_nul = storage_descriptor(b"", b"VBOX HARDDISK");
        let size = no_nul.len();
        no_nul[size - 1] = b'X';
        assert_eq!(evaluate_storage_descriptor(&no_nul), None);
        let mut non_ascii = storage_descriptor(b"", b"VBOX HARDDISK");
        non_ascii[STORAGE_DESCRIPTOR_MIN_LEN] = 0xff;
        assert_eq!(evaluate_storage_descriptor(&non_ascii), None);

        let mut path = [0u16; 32];
        let len = write_storage_device_path(br"\\.\PhysicalDrive", 2, &mut path)
            .expect("device path fits");
        assert_eq!(len, 19);
        let mut expected = wide(r"\\.\PhysicalDrive2");
        expected.push(0);
        assert_eq!(&path[..len], expected.as_slice());
        assert!(write_storage_device_path(br"\\.\CdRom", 10, &mut path).is_none());
    }

    /// 可判定的 Windows 环境下，SCSI/USB/存储探针令牌必须可校验。
    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_extra_windows_probes_return_verifiable_tokens() {
        for token in [scsi_vbox_device(), vbox_usb_device(), storage_vbox_ident()]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
