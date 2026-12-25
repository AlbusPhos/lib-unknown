//! Windows Guest Additions 注册表与文件痕迹探针。
//!
//! 分为两个独立探针：一个只读检查精确服务/安装注册表键，另一个只读检查
//! `System32` 下精确的 Guest Additions 核心文件。两者均不启动进程、不加载
//! 驱动、不写文件；API 缺失、访问被拒或键值畸形时返回 `None`。

use core::ffi::c_void;
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::win::abi::{GetFileAttributesWFn, GetLastErrorFn, GetSystemDirectoryWFn};
use lib_unknown_sys::os::win::error::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

use super::winapi;

/// Windows 注册表键句柄。
type Hkey = *mut c_void;

/// `RegOpenKeyExW` 的函数指针类型。
type RegOpenKeyExWFn = unsafe extern "system" fn(Hkey, *const u16, u32, u32, *mut Hkey) -> i32;

/// `RegQueryValueExW` 的函数指针类型。
type RegQueryValueExWFn =
    unsafe extern "system" fn(Hkey, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;

/// `RegCloseKey` 的函数指针类型。
type RegCloseKeyFn = unsafe extern "system" fn(Hkey) -> i32;

/// `HKEY_LOCAL_MACHINE`。
#[poly]
fn hkey_local_machine() -> Hkey {
    0x8000_0002usize as Hkey
}

/// `KEY_READ | KEY_WOW64_64KEY`。
const KEY_READ_WOW64_64: u32 = 0x0002_0019 | 0x0100;
/// `ERROR_SUCCESS`。
const ERROR_SUCCESS: i32 = 0;
/// `ERROR_FILE_NOT_FOUND`（LSTATUS 形式）。
const REG_ERROR_FILE_NOT_FOUND: i32 = 2;
/// `REG_SZ`。
const REG_SZ: u32 = 1;
/// `REG_EXPAND_SZ`。
const REG_EXPAND_SZ: u32 = 2;
/// `INVALID_FILE_ATTRIBUTES`。
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
/// `FILE_ATTRIBUTE_DIRECTORY`。
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// 单次系统文件路径缓冲长度。
const MAX_PATH_UNITS: usize = 520;

/// 读取注册表字符串值到 UTF-16 缓冲。
///
/// 返回值数据在第一个 NUL 之前的单元数；值类型不是 `REG_SZ`/`REG_EXPAND_SZ`、
/// 查询失败、字节长度非法、未找到 NUL 或超长返回 `None`。
///
/// # Safety
///
/// `query` 必须指向真实 `RegQueryValueExW`；`key` 必须是打开的注册表键句柄；
/// `value_name` 为 NUL 结尾 ASCII 字节串。
#[poly]
unsafe fn query_registry_string(
    query: RegQueryValueExWFn,
    key: Hkey,
    value_name: &[u8],
    out: &mut [u16],
) -> Option<usize> {
    let mut name_wide = [0u16; 64];
    winapi::ascii_z_to_wide(value_name, &mut name_wide)?;
    let mut value_type: u32 = 0;
    let mut size_bytes = u32::try_from(out.len().checked_mul(2)?).ok()?;
    // SAFETY: `key` 为有效打开的键；`name_wide` 为 NUL 结尾 UTF-16 值名；
    // 保留/类型参数可为空或栈上可写；`out` 为有效可写缓冲且字节数如实传递。
    let status = unsafe {
        query(
            key,
            name_wide.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            out.as_mut_ptr().cast::<u8>(),
            &mut size_bytes,
        )
    };
    if status != ERROR_SUCCESS || (value_type != REG_SZ && value_type != REG_EXPAND_SZ) {
        return None;
    }
    let size_bytes = usize::try_from(size_bytes).ok()?;
    if size_bytes == 0 || size_bytes % 2 != 0 {
        return None;
    }
    let units = size_bytes / 2;
    if units > out.len() {
        return None;
    }
    let nul = out[..units].iter().position(|&unit| unit == 0)?;
    Some(nul)
}

/// 判断 UTF-16 文本是否包含 ASCII 字节串（忽略 ASCII 大小写）。
#[poly]
fn wide_contains_ascii_ignore_case(text: &[u16], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > text.len() {
        return false;
    }
    let last_start = text.len() - needle.len();
    let mut start = 0usize;
    while start <= last_start {
        let mut index = 0usize;
        let mut matched = true;
        while index < needle.len() {
            let unit = text[start + index];
            if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&needle[index]) {
                matched = false;
                break;
            }
            index += 1;
        }
        if matched {
            return true;
        }
        start += 1;
    }
    false
}

/// 检查一个精确服务键是否存在且 `ImagePath` 含 `VBox`。
///
/// 返回 `Some(true)` 命中、`Some(false)` 键不存在、`None` 查询失败/值畸形。
///
/// # Safety
///
/// 函数指针必须为真实且 ABI 一致的 advapi32 导出；`key_path` 为 NUL 结尾 ASCII。
#[poly]
unsafe fn check_service_key(
    open_key: RegOpenKeyExWFn,
    query_value: RegQueryValueExWFn,
    close_key: RegCloseKeyFn,
    key_path: &[u8],
) -> Option<bool> {
    let mut path_wide = [0u16; 160];
    winapi::ascii_z_to_wide(key_path, &mut path_wide)?;
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: `path_wide` 为 NUL 结尾 UTF-16 子键；`key` 为栈上可写输出位置。
    let status = unsafe {
        open_key(
            hkey_local_machine(),
            path_wide.as_ptr(),
            0,
            KEY_READ_WOW64_64,
            &mut key,
        )
    };
    if status == REG_ERROR_FILE_NOT_FOUND {
        return Some(false);
    }
    if status != ERROR_SUCCESS || key.is_null() {
        return None;
    }
    let mut value = [0u16; 512];
    // SAFETY: `key` 为成功打开的键句柄；`value_name` 为 NUL 结尾 ASCII；
    // `value` 为有效可写缓冲。
    let value_result = unsafe {
        query_registry_string(query_value, key, &hide_bytes!(b"ImagePath\0"), &mut value)
    };
    // SAFETY: `key` 为成功打开且不再使用的键句柄，关闭一次。
    let _ = unsafe { close_key(key) };
    let len = value_result?;
    Some(wide_contains_ascii_ignore_case(
        &value[..len],
        &hide_bytes!(b"vbox"),
    ))
}

/// 检查精确注册表键是否存在。
///
/// 返回 `Some(true)` 存在、`Some(false)` 不存在、`None` 其它错误/路径异常。
///
/// # Safety
///
/// 函数指针必须为真实且 ABI 一致的 `RegOpenKeyExW`/`RegCloseKey`。
#[poly]
unsafe fn check_key_exists(
    open_key: RegOpenKeyExWFn,
    close_key: RegCloseKeyFn,
    key_path: &[u8],
) -> Option<bool> {
    let mut path_wide = [0u16; 160];
    winapi::ascii_z_to_wide(key_path, &mut path_wide)?;
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: `path_wide` 为 NUL 结尾 UTF-16 子键；`key` 为栈上可写输出位置。
    let status = unsafe {
        open_key(
            hkey_local_machine(),
            path_wide.as_ptr(),
            0,
            KEY_READ_WOW64_64,
            &mut key,
        )
    };
    if status == REG_ERROR_FILE_NOT_FOUND {
        return Some(false);
    }
    if status != ERROR_SUCCESS || key.is_null() {
        return None;
    }
    // SAFETY: `key` 为成功打开的键句柄，仅关闭一次。
    let _ = unsafe { close_key(key) };
    Some(true)
}

/// 检查 `HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions` 的 `Version` 值。
///
/// 返回 `Some(true)` 键存在且版本字符串非空、`Some(false)` 键不存在、
/// `None` 查询失败/值畸形。
///
/// # Safety
///
/// 函数指针必须为真实且 ABI 一致的 advapi32 导出。
#[poly]
unsafe fn check_guest_additions_product_key(
    open_key: RegOpenKeyExWFn,
    query_value: RegQueryValueExWFn,
    close_key: RegCloseKeyFn,
) -> Option<bool> {
    let path = hide_bytes!(b"SOFTWARE\\Oracle\\VirtualBox Guest Additions\0");
    let mut path_wide = [0u16; 160];
    winapi::ascii_z_to_wide(&path, &mut path_wide)?;
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: `path_wide` 为 NUL 结尾 UTF-16 子键；`key` 为栈上可写输出位置。
    let status = unsafe {
        open_key(
            hkey_local_machine(),
            path_wide.as_ptr(),
            0,
            KEY_READ_WOW64_64,
            &mut key,
        )
    };
    if status == REG_ERROR_FILE_NOT_FOUND {
        return Some(false);
    }
    if status != ERROR_SUCCESS || key.is_null() {
        return None;
    }
    let mut value = [0u16; 128];
    // SAFETY: `key` 为成功打开的键句柄；`value_name` 为 NUL 结尾 ASCII。
    let value_result =
        unsafe { query_registry_string(query_value, key, &hide_bytes!(b"Version\0"), &mut value) };
    // SAFETY: `key` 为成功打开且不再使用的键句柄，关闭一次。
    let _ = unsafe { close_key(key) };
    let len = value_result?;
    Some(len > 0)
}

/// 通过精确注册表键检查 Windows Guest Additions 安装痕迹。
///
/// 检查 `HKLM\SYSTEM\CurrentControlSet\Services` 下 `VBoxGuest`、`VBoxMouse`、
/// `VBoxService`、`VBoxSF`、`VBoxWddm`、`VBoxVideo` 六个精确服务键的
/// `ImagePath` 是否含 `VBox`，以及 `HKLM\SOFTWARE\Oracle\VirtualBox Guest
/// Additions` 的非空 `Version` 或精确卸载键是否存在。任一命中返回风险令牌
/// （校验 `false`）；全部查询成功且均未命中返回通过令牌（校验 `true`）；API
/// 解析/读取失败、权限错误或值畸形返回 `None`。
#[poly]
pub(super) fn windows_guest_additions_registry() -> Option<u64> {
    // SAFETY: advapi32 导出签名与本地函数指针类型一致；缺失时按需加载。
    let open_key: RegOpenKeyExWFn = unsafe {
        winapi::resolve_system_dll(
            &hide_bytes!(b"advapi32.dll\0"),
            &hide_bytes!(b"RegOpenKeyExW\0"),
        )
    }?;
    // SAFETY: 同上。
    let query_value: RegQueryValueExWFn = unsafe {
        winapi::resolve_system_dll(
            &hide_bytes!(b"advapi32.dll\0"),
            &hide_bytes!(b"RegQueryValueExW\0"),
        )
    }?;
    // SAFETY: 同上。
    let close_key: RegCloseKeyFn = unsafe {
        winapi::resolve_system_dll(
            &hide_bytes!(b"advapi32.dll\0"),
            &hide_bytes!(b"RegCloseKey\0"),
        )
    }?;

    // SAFETY: 函数指针已解析为真实 advapi32 导出；各路径为 NUL 结尾 ASCII。
    let service_hit = unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxGuest\0"),
        )?
    } || unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxMouse\0"),
        )?
    } || unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxService\0"),
        )?
    } || unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxSF\0"),
        )?
    } || unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxWddm\0"),
        )?
    } || unsafe {
        check_service_key(
            open_key,
            query_value,
            close_key,
            &hide_bytes!(b"SYSTEM\\CurrentControlSet\\Services\\VBoxVideo\0"),
        )?
    };

    // SAFETY: 同上。
    let product_hit =
        unsafe { check_guest_additions_product_key(open_key, query_value, close_key)? };
    // SAFETY: 同上。
    let uninstall_hit = unsafe {
        check_key_exists(
            open_key,
            close_key,
            &hide_bytes!(
                b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Oracle VirtualBox Guest Additions\0"
            ),
        )?
    };
    Some(crate::step_token(
        !(service_hit || product_hit || uninstall_hit),
    ))
}

/// 拼接系统目录与 ASCII 文件后缀为 NUL 结尾 UTF-16 路径。
#[poly]
fn build_system_file_path(dir: &[u16], suffix: &[u8], out: &mut [u16]) -> Option<usize> {
    let body = suffix.strip_suffix(&[0])?;
    if dir.is_empty() || body.is_empty() || dir.len() + body.len() + 1 > out.len() {
        return None;
    }
    out[..dir.len()].copy_from_slice(dir);
    let mut pos = dir.len();
    let mut index = 0usize;
    while index < body.len() {
        let byte = body[index];
        if !byte.is_ascii() || byte == 0 {
            return None;
        }
        out[pos] = u16::from(byte);
        pos += 1;
        index += 1;
    }
    out[pos] = 0;
    Some(pos + 1)
}

/// 检查一个系统目录下精确文件是否存在。
///
/// 返回 `Some(true)` 文件存在、`Some(false)` 不存在/是目录、`None` 其它错误。
///
/// # Safety
///
/// 函数指针必须为真实且 ABI 一致的 `GetFileAttributesW`/`GetLastError`。
#[poly]
unsafe fn check_system_file(
    dir: &[u16],
    suffix: &[u8],
    get_attributes: GetFileAttributesWFn,
    get_last_error: GetLastErrorFn,
) -> Option<bool> {
    let mut path = [0u16; MAX_PATH_UNITS];
    build_system_file_path(dir, suffix, &mut path)?;
    // SAFETY: `path` 为 NUL 结尾 UTF-16 绝对系统文件路径。
    let attributes = unsafe { get_attributes(path.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        // SAFETY: `GetLastError` 无参数且读取线程局部错误码。
        let error = unsafe { get_last_error() };
        if matches!(error, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Some(false);
        }
        return None;
    }
    Some(attributes & FILE_ATTRIBUTE_DIRECTORY == 0)
}

/// 通过 `System32` 下精确文件检查 Windows Guest Additions 痕迹。
///
/// 检查 `System32\drivers\VBoxGuest.sys`、`VBoxMouse.sys`、`VBoxSF.sys`、
/// `VBoxWddm.sys`、`VBoxVideo.sys` 与 `System32\VBoxService.exe`、
/// `VBoxTray.exe`。任一文件存在返回风险令牌（校验 `false`）；API 成功且均不
/// 存在返回通过令牌（校验 `true`）；系统目录/API 失败或访问错误返回 `None`。
#[poly]
pub(super) fn windows_guest_additions_files() -> Option<u64> {
    // SAFETY: kernel32 导出签名与 ABI 类型一致。
    let get_system_directory: GetSystemDirectoryWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetSystemDirectoryW\0")) }?;
    // SAFETY: 同上。
    let get_attributes: GetFileAttributesWFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetFileAttributesW\0")) }?;
    // SAFETY: 同上。
    let get_last_error: GetLastErrorFn =
        unsafe { winapi::resolve_kernel32(&hide_bytes!(b"GetLastError\0")) }?;

    let mut system_dir = [0u16; MAX_PATH_UNITS];
    // SAFETY: `system_dir` 为可写缓冲，长度参数等于容量。
    let dir_len =
        unsafe { get_system_directory(system_dir.as_mut_ptr(), system_dir.len() as u32) } as usize;
    if dir_len == 0 || dir_len >= system_dir.len() {
        return None;
    }
    let dir = &system_dir[..dir_len];

    // SAFETY: 函数指针已解析为真实 kernel32 导出；各后缀为 NUL 结尾 ASCII。
    let hit = unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\drivers\\VBoxGuest.sys\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\drivers\\VBoxMouse.sys\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\drivers\\VBoxSF.sys\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\drivers\\VBoxWddm.sys\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\drivers\\VBoxVideo.sys\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\VBoxService.exe\0"),
            get_attributes,
            get_last_error,
        )?
    } || unsafe {
        check_system_file(
            dir,
            &hide_bytes!(b"\\VBoxTray.exe\0"),
            get_attributes,
            get_last_error,
        )?
    };
    Some(crate::step_token(!hit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// ASCII 子串匹配忽略大小写并检查空串/边界。
    #[test]
    fn wide_contains_ascii_cases() {
        let text: alloc::vec::Vec<u16> = "C:\\Windows\\System32\\VBoxService.exe"
            .encode_utf16()
            .collect();
        assert!(wide_contains_ascii_ignore_case(&text, b"vboxservice"));
        assert!(wide_contains_ascii_ignore_case(&text, b"VBOX"));
        assert!(wide_contains_ascii_ignore_case(&text, b"System32\\VBox"));
        assert!(!wide_contains_ascii_ignore_case(&text, b"vboxguest"));
        assert!(!wide_contains_ascii_ignore_case(&text, b""));
        assert!(!wide_contains_ascii_ignore_case(&[], b"vbox"));
        let non_ascii = [0x4e2du16, u16::from(b'v'), u16::from(b'b')];
        assert!(wide_contains_ascii_ignore_case(&non_ascii, b"vb"));
    }

    /// 系统文件路径拼接处理长度、非 ASCII 与边界。
    #[test]
    fn build_system_file_path_cases() {
        let dir = ['C' as u16, ':' as u16, '\\' as u16, 'W' as u16];
        let mut out = [0u16; 32];
        let len =
            build_system_file_path(&dir, b"\\VBoxService.exe\0", &mut out).expect("path fits");
        let expected: alloc::vec::Vec<u16> = "C:\\W\\VBoxService.exe\0".encode_utf16().collect();
        assert_eq!(&out[..len], expected.as_slice());
        assert!(build_system_file_path(&[], b"\\x\0", &mut out).is_none());
        assert!(build_system_file_path(&dir, b"\\x\0extra", &mut out).is_none());
        assert!(build_system_file_path(&dir, b"\\\xff\0", &mut out).is_none());
        assert!(build_system_file_path(&dir, b"\\VBoxService.exe", &mut out).is_none());
        let mut tiny = [0u16; 5];
        assert!(build_system_file_path(&dir, b"\\VBoxService.exe\0", &mut tiny).is_none());
    }

    /// 可判定时探针令牌必须可校验。
    #[test]
    fn guest_additions_probes_return_verifiable_tokens() {
        for token in [
            windows_guest_additions_registry(),
            windows_guest_additions_files(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}
