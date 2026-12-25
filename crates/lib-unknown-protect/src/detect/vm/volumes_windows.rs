//! Windows 卷/驱动器辅助探针：VirtualBox 共享文件夹与 Guest Additions ISO 卷标。
//!
//! 仅使用 `kernel32` 的 `GetLogicalDriveStringsW` / `GetDriveTypeW` /
//! `GetVolumeInformationW` 只读枚举驱动器与卷信息；不访问共享内容、不打开文件。

use alloc::vec::Vec;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::win::abi::GetLastErrorFn;
use lib_unknown_sys::os::win::error::{ERROR_BAD_NET_NAME, ERROR_BAD_NETPATH, ERROR_NOT_READY};

use super::winapi;

/// `GetLogicalDriveStringsW` 的函数指针类型。
type GetLogicalDriveStringsWFn = unsafe extern "system" fn(u32, *mut u16) -> u32;
/// `GetDriveTypeW` 的函数指针类型。
type GetDriveTypeWFn = unsafe extern "system" fn(*const u16) -> u32;
/// `GetVolumeInformationW` 的函数指针类型。
type GetVolumeInformationWFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    u32,
    *mut u32,
    *mut u32,
    *mut u32,
    *mut u16,
    u32,
) -> i32;

/// `DRIVE_FIXED`。
const DRIVE_FIXED: u32 = 3;
/// `DRIVE_REMOTE`。
const DRIVE_REMOTE: u32 = 4;
/// `DRIVE_CDROM`。
const DRIVE_CDROM: u32 = 5;
/// 驱动器枚举缓冲区大小（26 个盘符 * 4 单元 + 额外 NUL，128 充足）。
const DRIVE_ROOT_BUFFER_UNITS: usize = 128;
/// 文件系统名缓冲区大小。
const FILE_SYSTEM_NAME_UNITS: usize = 64;
/// 卷标缓冲区大小。
const VOLUME_LABEL_UNITS: usize = 64;

/// 判断宽字符串与 ASCII 期望值完全相等（忽略 ASCII 大小写）。
#[poly]
fn wide_eq_ascii_ignore_case(text: &[u16], expected: &[u8]) -> bool {
    if text.len() != expected.len() {
        return false;
    }
    let mut index = 0usize;
    while index < text.len() {
        let unit = text[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&expected[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断宽字符串是否以 ASCII 前缀开头（忽略 ASCII 大小写）。
#[poly]
fn wide_starts_with_ascii_ignore_case(text: &[u16], prefix: &[u8]) -> bool {
    if prefix.is_empty() || text.len() < prefix.len() {
        return false;
    }
    let mut index = 0usize;
    while index < prefix.len() {
        let unit = text[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&prefix[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 在固定缓冲中查找第一个 NUL 并返回其前切片；无 NUL 返回 `None`。
#[poly]
fn wide_before_nul(buffer: &[u16]) -> Option<&[u16]> {
    let pos = buffer.iter().position(|&unit| unit == 0)?;
    Some(&buffer[..pos])
}

/// 判断共享文件夹文件系统名是否为 `VBoxSharedFolderFS`。
#[poly]
fn is_vbox_shared_folder_fs(fs_name: &[u16]) -> bool {
    wide_eq_ascii_ignore_case(fs_name, &hide_bytes!(b"VBoxSharedFolderFS"))
}

/// 判断卷标是否以 `VBox_GAs_` 开头（忽略 ASCII 大小写）。
#[poly]
fn is_ga_iso_label(label: &[u16]) -> bool {
    wide_starts_with_ascii_ignore_case(label, &hide_bytes!(b"VBox_GAs_"))
}

/// 枚举逻辑驱动器根并返回含结尾 NUL 的 NUL 结尾根路径。
///
/// `GetLogicalDriveStringsW` 返回 0、缓冲区不足、解析不到根或根路径畸形时
/// 返回 `None`。
#[poly]
fn logical_drive_roots(get_logical: GetLogicalDriveStringsWFn) -> Option<Vec<[u16; 4]>> {
    let mut buffer = [0u16; DRIVE_ROOT_BUFFER_UNITS];
    // SAFETY: `buffer` 为有效可写缓冲，容量如实传递。
    let len = unsafe { get_logical(DRIVE_ROOT_BUFFER_UNITS as u32, buffer.as_mut_ptr()) } as usize;
    if len == 0 || len > buffer.len() {
        return None;
    }
    let mut roots: Vec<[u16; 4]> = Vec::new();
    let mut offset = 0usize;
    while offset < buffer.len() && buffer[offset] != 0 {
        let mut end = offset;
        while end < buffer.len() && buffer[end] != 0 {
            end += 1;
        }
        if end >= buffer.len() || end - offset < 2 || end - offset > 3 {
            return None;
        }
        let drive_letter = buffer[offset];
        if !(u16::from(b'A')..=u16::from(b'Z')).contains(&drive_letter)
            && !(u16::from(b'a')..=u16::from(b'z')).contains(&drive_letter)
        {
            return None;
        }
        if buffer[offset + 1] != u16::from(b':') {
            return None;
        }
        let units = end - offset + 1;
        let mut root = [0u16; 4];
        root[..units].copy_from_slice(&buffer[offset..=end]);
        roots.try_reserve(1).ok()?;
        roots.push(root);
        offset = end + 1;
    }
    if roots.is_empty() {
        return None;
    }
    Some(roots)
}

/// 检查 Windows 是否存在 `VBoxSharedFolderFS` 卷（VirtualBox 共享文件夹挂载）。
///
/// 枚举 `GetLogicalDriveStringsW` 返回的驱动器，只对 `DRIVE_FIXED` / `DRIVE_REMOTE`
/// 调用 `GetVolumeInformationW`，精确匹配文件系统名 `VBoxSharedFolderFS`
/// （忽略 ASCII 大小写）。命中返回风险令牌（`false`）；所有固定卷查询成功且
/// 未命中返回通过令牌（`true`）；API 缺失、枚举/查询失败或畸形返回 `None`。
/// 断开的远程卷/未就绪卷会被跳过，不把未就绪当作命中或通过依据。
#[poly]
pub(super) fn vbox_shared_folder() -> Option<u64> {
    // SAFETY: kernel32 导出签名与本地 ABI 类型一致。
    let get_logical: GetLogicalDriveStringsWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetLogicalDriveStringsW\0")) }?;
    // SAFETY: 同上。
    let get_drive_type: GetDriveTypeWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetDriveTypeW\0")) }?;
    // SAFETY: 同上。
    let get_volume_information: GetVolumeInformationWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetVolumeInformationW\0")) }?;
    // SAFETY: 同上。
    let get_last_error: GetLastErrorFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetLastError\0")) }?;

    let roots = logical_drive_roots(get_logical)?;
    let mut hit = false;
    for root in &roots {
        // SAFETY: `root` 为 NUL 结尾根路径。
        let drive_type = unsafe { get_drive_type(root.as_ptr()) };
        if drive_type == DRIVE_FIXED || drive_type == DRIVE_REMOTE {
            let mut fs_buffer = [0u16; FILE_SYSTEM_NAME_UNITS];
            // SAFETY: `root` 为 NUL 结尾根路径；卷标/序列号/属性输出为空；
            // `fs_buffer` 为有效可写缓冲且容量如实传递。
            let ok = unsafe {
                get_volume_information(
                    root.as_ptr(),
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    fs_buffer.as_mut_ptr(),
                    fs_buffer.len() as u32,
                )
            };
            if ok == 0 {
                // SAFETY: `GetLastError` 无参数且读取线程局部错误码。
                let error = unsafe { get_last_error() };
                if drive_type == DRIVE_REMOTE
                    || error == ERROR_NOT_READY
                    || error == ERROR_BAD_NETPATH
                    || error == ERROR_BAD_NET_NAME
                {
                    continue;
                }
                return None;
            }
            let fs_name = wide_before_nul(&fs_buffer)?;
            if is_vbox_shared_folder_fs(fs_name) {
                hit = true;
                break;
            }
        }
    }
    Some(crate::step_token(!hit))
}

/// 检查 Windows 是否存在卷标以 `VBox_GAs_` 开头的 CD-ROM（Guest Additions ISO）。
///
/// 枚举逻辑驱动器，仅对 `DRIVE_CDROM` 调用 `GetVolumeInformationW` 读取卷标；
/// 未插盘/未就绪或读取失败的 CD-ROM 会被跳过。命中返回风险令牌（`false`）；
/// 没有命中返回通过令牌（`true`）；API 缺失或驱动器枚举畸形返回 `None`。
#[poly]
pub(super) fn vbox_ga_iso_label() -> Option<u64> {
    // SAFETY: kernel32 导出签名与本地 ABI 类型一致。
    let get_logical: GetLogicalDriveStringsWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetLogicalDriveStringsW\0")) }?;
    // SAFETY: 同上。
    let get_drive_type: GetDriveTypeWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetDriveTypeW\0")) }?;
    // SAFETY: 同上。
    let get_volume_information: GetVolumeInformationWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetVolumeInformationW\0")) }?;

    let roots = logical_drive_roots(get_logical)?;
    let mut hit = false;
    for root in &roots {
        // SAFETY: `root` 为 NUL 结尾根路径。
        let drive_type = unsafe { get_drive_type(root.as_ptr()) };
        if drive_type == DRIVE_CDROM {
            let mut label = [0u16; VOLUME_LABEL_UNITS];
            // SAFETY: `root` 为 NUL 结尾根路径；卷标/文件系统/序列号输出缓冲区
            // 有效或为空且长度如实传递。
            let ok = unsafe {
                get_volume_information(
                    root.as_ptr(),
                    label.as_mut_ptr(),
                    label.len() as u32,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    0,
                )
            };
            if ok != 0 {
                if let Some(label_text) = wide_before_nul(&label) {
                    if is_ga_iso_label(label_text) {
                        hit = true;
                        break;
                    }
                }
            }
        }
    }
    Some(crate::step_token(!hit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    fn wide(text: &str) -> alloc::vec::Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn fs_name_and_label_matchers() {
        assert!(is_vbox_shared_folder_fs(&wide("VBoxSharedFolderFS")));
        assert!(is_vbox_shared_folder_fs(&wide("vboxsharedfolderfs")));
        assert!(!is_vbox_shared_folder_fs(&wide("VBoxSharedFolderFSX")));
        assert!(!is_vbox_shared_folder_fs(&wide("NTFS")));
        assert!(!is_vbox_shared_folder_fs(&wide("VBoxSharedFolderF")));
        assert!(!is_vbox_shared_folder_fs(&[]));

        assert!(is_ga_iso_label(&wide("VBox_GAs_7.2.8")));
        assert!(is_ga_iso_label(&wide("vbox_gas_7.2.8")));
        assert!(is_ga_iso_label(&wide("VBox_GAs_")));
        assert!(!is_ga_iso_label(&wide("VBox_GAs")));
        assert!(!is_ga_iso_label(&wide("VBox_Other_7.2.8")));
        assert!(!is_ga_iso_label(&[]));
    }

    #[test]
    fn nul_termination_helpers() {
        let text = wide("VBox_GAs_7.2.8");
        let mut buffer = text.clone();
        buffer.push(0);
        assert_eq!(wide_before_nul(&buffer), Some(text.as_slice()));
        assert_eq!(wide_before_nul(&text), None);

        let abc = wide("abc");
        assert!(wide_eq_ascii_ignore_case(&abc, b"ABC"));
        assert!(!wide_eq_ascii_ignore_case(&[], b"a"));
        assert!(wide_starts_with_ascii_ignore_case(&wide("VBox"), b"vb"));
        assert!(!wide_starts_with_ascii_ignore_case(&wide("VBo"), b"VBox"));
        assert!(!wide_starts_with_ascii_ignore_case(&wide("VBox"), b""));
    }

    #[test]
    fn probes_return_verifiable_tokens() {
        for token in [vbox_shared_folder(), vbox_ga_iso_label()]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
