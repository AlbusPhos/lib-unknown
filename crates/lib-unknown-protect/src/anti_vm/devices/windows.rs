//! Windows 虚拟 PCI 设备探针。
//!
//! 通过只读打开注册表 `HKLM\SYSTEM\CurrentControlSet\Enum\PCI` 并枚举其子键名，
//! 匹配已知虚拟化厂商 / 设备组合。全程仅需普通用户权限，不依赖外部命令，也不修改
//! 注册表；注册表 API 经 [`lib_unknown_sys::resolve::resolve`] 动态解析。

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve;

/// Windows 注册表键句柄（`HKEY`）。
type Hkey = *mut c_void;

/// `RegOpenKeyExW` 的函数指针类型。
type RegOpenKeyExWFn = unsafe extern "system" fn(Hkey, *const u16, u32, u32, *mut Hkey) -> i32;

/// `RegEnumKeyExW` 的函数指针类型。
type RegEnumKeyExWFn = unsafe extern "system" fn(
    Hkey,
    u32,
    *mut u16,
    *mut u32,
    *mut u32,
    *mut u16,
    *mut u32,
    *mut c_void,
) -> i32;

/// `RegCloseKey` 的函数指针类型。
type RegCloseKeyFn = unsafe extern "system" fn(Hkey) -> i32;

/// `HKEY_LOCAL_MACHINE` 预定义根键；与 Win32 头文件一致，在 64 位目标上做符号扩展。
const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as i32 as isize as Hkey;

/// `KEY_READ` 注册表访问掩码。
const KEY_READ: u32 = 0x0002_0019;

/// 注册表操作成功状态码。
const ERROR_SUCCESS: i32 = 0;

/// `RegEnumKeyExW` 枚举结束状态码。
const ERROR_NO_MORE_ITEMS: i32 = 259;

/// 单个子键名的 UTF-16 缓冲区长度（注册表键名最多 255 个字符，另加结尾 NUL）。
const SUBKEY_NAME_MAX: usize = 256;

/// 解析隐藏的 Windows 导出符号。
///
/// # Safety
///
/// 调用方必须保证 `name` 指向的导出符号真实 ABI 与签名与 `T` 一致。
#[poly]
unsafe fn resolve_hidden<T: Copy>(name: &[u8]) -> Option<T> {
    let name = CStr::from_bytes_with_nul(name).ok()?;
    // SAFETY: 名称已校验为 NUL 结尾 C 字符串；调用方保证 `T` 与目标导出签名一致。
    unsafe { resolve(name) }
}

/// 将纯 ASCII 字节串转换为以 NUL 结尾的 UTF-16 序列。
///
/// 输入包含 NUL 或非 ASCII 字节时返回 `None`。
#[poly]
fn encode_wide(bytes: &[u8]) -> Option<Vec<u16>> {
    let capacity = bytes.len().checked_add(1)?;
    let mut wide = Vec::new();
    wide.try_reserve_exact(capacity).ok()?;
    for &byte in bytes {
        if byte == 0 || !byte.is_ascii() {
            return None;
        }
        wide.push(u16::from(byte));
    }
    wide.push(0);
    Some(wide)
}

/// 判断 UTF-16 子键名是否以给定 ASCII 前缀开头，忽略 ASCII 大小写。
///
/// 空前缀、长度不足、前缀范围内包含非 ASCII 单元或字符不匹配时返回 `false`。
#[poly]
fn wide_starts_with_ascii(name: &[u16], prefix: &[u8]) -> bool {
    if prefix.is_empty() || name.len() < prefix.len() {
        return false;
    }
    let mut index = 0usize;
    while index < prefix.len() {
        let unit = name[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&prefix[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断 `Enum\PCI` 子键名是否命中已知虚拟化 PCI 设备标识。
///
/// 匹配虚拟化专属 vendor（`VEN_80EE`、`VEN_15AD`、`VEN_1AF4`、`VEN_1AB8`、
/// `VEN_1B36`，测试大小写不敏感），以及精确组合 `VEN_1234&DEV_1111`（允许
/// 后接 `&` 分隔符或恰好结束）；`VEN_1234` 的其他设备与普通厂商不匹配。
/// 允许输入带结尾 NUL 单元。
#[poly]
fn is_virtual_pci_subkey(name: &[u16]) -> bool {
    let mut end = name.len();
    while end > 0 && name[end - 1] == 0 {
        end -= 1;
    }
    let name = &name[..end];

    if wide_starts_with_ascii(name, &hide_bytes!(b"VEN_80EE&"))
        || wide_starts_with_ascii(name, &hide_bytes!(b"VEN_15AD&"))
        || wide_starts_with_ascii(name, &hide_bytes!(b"VEN_1AF4&"))
        || wide_starts_with_ascii(name, &hide_bytes!(b"VEN_1AB8&"))
        || wide_starts_with_ascii(name, &hide_bytes!(b"VEN_1B36&"))
    {
        return true;
    }

    let qemu_prefix = hide_bytes!(b"VEN_1234&DEV_1111");
    if !wide_starts_with_ascii(name, &qemu_prefix) {
        return false;
    }
    name.get(qemu_prefix.len())
        .is_none_or(|&unit| unit == u16::from(b'&'))
}

/// 已打开注册表键的 RAII 守卫，离开作用域时始终调用 `RegCloseKey`。
struct KeyGuard {
    key: Hkey,
    close: RegCloseKeyFn,
}

impl Drop for KeyGuard {
    fn drop(&mut self) {
        // SAFETY: `self.key` 由成功的 `RegOpenKeyExW` 返回且尚未关闭；
        // `self.close` 是 `RegCloseKey` 的有效导出地址，签名一致。
        let _ = unsafe { (self.close)(self.key) };
    }
}

/// 通过注册表枚举 Windows PCI 设备并匹配已知虚拟设备 ID。
///
/// 成功打开键并完成枚举时返回 `Some(token)`：令牌校验为 `true` 表示未发现
/// 已知虚拟设备，`false` 表示命中。API 解析失败、打开键失败，或枚举中途出现
/// 非 `ERROR_NO_MORE_ITEMS` 的错误且尚未命中时返回 `None`。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    let path_bytes = hide_bytes!(b"SYSTEM\\CurrentControlSet\\Enum\\PCI");
    let path = encode_wide(&path_bytes)?;

    // SAFETY: `RegOpenKeyExWFn` 与 `RegOpenKeyExW` 的签名和系统调用约定一致。
    let open: RegOpenKeyExWFn = unsafe { resolve_hidden(&hide_bytes!(b"RegOpenKeyExW\0")) }?;
    // SAFETY: `RegEnumKeyExWFn` 与 `RegEnumKeyExW` 的签名和系统调用约定一致。
    let enum_key: RegEnumKeyExWFn = unsafe { resolve_hidden(&hide_bytes!(b"RegEnumKeyExW\0")) }?;
    // SAFETY: `RegCloseKeyFn` 与 `RegCloseKey` 的签名和系统调用约定一致。
    let close: RegCloseKeyFn = unsafe { resolve_hidden(&hide_bytes!(b"RegCloseKey\0")) }?;

    let mut key: Hkey = ptr::null_mut();
    // SAFETY: `path` 是以 NUL 结尾的 UTF-16 路径；`key` 是有效的可写输出位置；
    // 函数指针签名与 `RegOpenKeyExW` 一致，且仅以只读权限打开固定系统键。
    let status = unsafe { open(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let guard = KeyGuard { key, close };

    let mut name = [0u16; SUBKEY_NAME_MAX];
    let mut index = 0u32;
    loop {
        let mut name_len = name.len() as u32;
        // SAFETY: `guard.key` 是成功打开且尚未关闭的键；`name` 提供
        // `SUBKEY_NAME_MAX` 个可写 UTF-16 单元，`name_len` 为缓冲区容量；
        // 其余可选输出参数均为空指针且与 `RegEnumKeyExW` 约定一致。
        let status = unsafe {
            enum_key(
                guard.key,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match status {
            ERROR_SUCCESS => {
                let Ok(len) = usize::try_from(name_len) else {
                    return None;
                };
                if len > name.len() {
                    return None;
                }
                if is_virtual_pci_subkey(&name[..len]) {
                    return Some(crate::step_token(false));
                }
                index = index.checked_add(1)?;
            }
            ERROR_NO_MORE_ITEMS => return Some(crate::step_token(true)),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// 将测试字符串转换为 UTF-16 单元序列（不含结尾 NUL）。
    #[poly]
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// 虚拟化专属 vendor 与 QEMU/Bochs 精确设备组合均命中。
    #[test]
    fn subkey_matcher_detects_known_virtual_devices() {
        for name in [
            "VEN_80EE&DEV_CAFE&SUBSYS_00000000&REV_00",
            "VEN_80EE&DEV_BEEF&SUBSYS_00000000&REV_00",
            "VEN_15AD&DEV_0740&SUBSYS_00000000&REV_00",
            "VEN_1AF4&DEV_1041&SUBSYS_00000000&REV_00",
            "VEN_1AB8&DEV_0001&SUBSYS_00000000&REV_00",
            "VEN_1B36&DEV_000D&SUBSYS_00000000&REV_00",
            "VEN_1234&DEV_1111&SUBSYS_00000000&REV_02",
            "VEN_1234&DEV_1111",
        ] {
            assert!(is_virtual_pci_subkey(&wide(name)), "{name}");
        }

        let mut nul_terminated = wide("VEN_1234&DEV_1111");
        nul_terminated.push(0);
        assert!(is_virtual_pci_subkey(&nul_terminated));
    }

    /// 子键匹配忽略 ASCII 大小写。
    #[test]
    fn subkey_matcher_ignores_ascii_case() {
        assert!(is_virtual_pci_subkey(&wide("ven_80ee&dev_cafe")));
        assert!(is_virtual_pci_subkey(&wide("Ven_15aD&Dev_0740")));
        assert!(is_virtual_pci_subkey(&wide("vEn_1Af4&dEv_1041")));
        assert!(is_virtual_pci_subkey(&wide(
            "ven_1234&dev_1111&subsys_0000"
        )));
        assert!(!is_virtual_pci_subkey(&wide("ven_8086&dev_1234")));
        assert!(!is_virtual_pci_subkey(&wide(
            "ven_1234&dev_1112&subsys_0000"
        )));
    }

    /// 普通厂商、其他 QEMU/Bochs 设备与额外字符不得误判。
    #[test]
    fn subkey_matcher_rejects_unrelated_devices() {
        for name in [
            "VEN_8086&DEV_1234&SUBSYS_00000000&REV_00",
            "VEN_8086&DEV_1111&SUBSYS_00000000&REV_00",
            "VEN_1414&DEV_0001&SUBSYS_00000000&REV_00",
            "VEN_1234&DEV_0001&SUBSYS_00000000&REV_00",
            "VEN_1234&DEV_1110&SUBSYS_00000000&REV_00",
            "VEN_1234&DEV_11110&SUBSYS_00000000&REV_00",
            "VEN_1234&DEV_1111A&SUBSYS_00000000&REV_00",
            "VEN_8086&DEV_1111",
            "VEN_1234",
            "VEN_15ADX&DEV_0740",
            "VEN_FFFF&DEV_FFFF",
            "PCI\\VEN_15AD&DEV_0740",
        ] {
            assert!(!is_virtual_pci_subkey(&wide(name)), "{name}");
        }
    }

    /// 空、过短、缺少分隔符及前缀包含非 ASCII 的输入均不命中。
    #[test]
    fn subkey_matcher_rejects_malformed_input() {
        assert!(!is_virtual_pci_subkey(&[]));
        assert!(!is_virtual_pci_subkey(&[0]));
        assert!(!is_virtual_pci_subkey(&[u16::from(b'V')]));
        assert!(!is_virtual_pci_subkey(&wide("VEN_")));
        assert!(!is_virtual_pci_subkey(&wide("VEN_80EE")));
        assert!(!is_virtual_pci_subkey(&wide("VEN_80E")));
        assert!(!is_virtual_pci_subkey(&wide("VEN_1234&DEV_111")));
        assert!(!is_virtual_pci_subkey(&wide("VEN_80EÉ&DEV_CAFE")));
        assert!(!is_virtual_pci_subkey(&wide("VEN_1234&DEV_1111é")));
    }

    /// 宽字符构造追加 NUL，并拒绝内部 NUL 与非 ASCII 字节。
    #[test]
    fn encode_wide_converts_ascii_and_rejects_invalid_bytes() {
        let text = b"SYSTEM\\CurrentControlSet\\Enum\\PCI";
        let expected = text
            .iter()
            .copied()
            .map(u16::from)
            .chain([0u16])
            .collect::<Vec<u16>>();
        assert_eq!(encode_wide(text), Some(expected));
        assert_eq!(encode_wide(b""), Some(Vec::from([0u16])));
        assert_eq!(encode_wide(b"A\0B"), None);
        assert_eq!(encode_wide(&[b'A', 0x80]), None);
        assert_eq!(encode_wide(&[b'A', 0xff]), None);
    }

    /// 当前环境可判定时，返回的令牌必须能通过校验。
    #[test]
    fn pci_virtual_device_token_verifies_when_present() {
        if let Some(token) = pci_virtual_device() {
            assert!(verify(token).is_ok());
        }
    }
}
