//! Windows 虚拟 PCI 设备探针。
//!
//! 通过只读调用 CfgMgr32（`cfgmgr32.dll`）的 `CM_Get_Device_ID_List_SizeW` /
//! `CM_Get_Device_ID_ListW`，枚举当前存在的 PCI 设备并匹配已知虚拟化厂商 /
//! 设备组合。全程只读、无需管理员权限，不依赖外部命令，也不修改注册表或系统
//! 配置；`cfgmgr32.dll` 的导出通过 [`super::super::winapi`] 按需从系统目录加载
//! 目标模块后精确解析，避免全新进程未预加载 `cfgmgr32.dll` 时返回 `None`。

use alloc::vec::Vec;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

/// `CM_Get_Device_ID_List_SizeW` 的函数指针类型。
type CmGetDeviceIdListSizeWFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;

/// `CM_Get_Device_ID_ListW` 的函数指针类型。
type CmGetDeviceIdListWFn = unsafe extern "system" fn(*const u16, *mut u16, u32, u32) -> u32;

/// `CM_GETIDLIST_FILTER_ENUMERATOR`：筛选由指定枚举器枚举的设备。
const CM_GETIDLIST_FILTER_ENUMERATOR: u32 = 0x0000_0001;

/// `CM_GETIDLIST_FILTER_PRESENT`：仅返回当前存在的设备。
const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;

/// 枚举当前存在的 PCI 设备。
const CM_GETIDLIST_FILTER_PCI: u32 = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;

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
    unsafe { super::super::winapi::resolve_system_dll(&hide_bytes!(b"cfgmgr32.dll\0"), name) }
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

/// 判断 UTF-16 字符串是否以给定 ASCII 前缀开头，忽略 ASCII 大小写。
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

/// 检查 REG_MULTI_SZ 形式的设备 ID 列表是否包含虚拟 PCI 设备。
///
/// 列表由 NUL 分隔的 UTF-16 device ID 组成并以双 NUL 结尾。`Some(true)` 表示
/// 至少一个完整条目命中，`Some(false)` 表示列表格式完整且未命中（空列表兼容
/// 单 NUL 返回的 Wine 等实现）。缺少终止符、单个 NUL 后还有非零数据、双 NUL
/// 终止符后仍有非零数据等畸形情况返回 `None`。所有完整条目都会被检查，单个
/// 条目内容畸形不会中断后续条目的匹配。
#[poly]
fn device_id_list_has_virtual_pci(list: &[u16]) -> Option<bool> {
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
        hit |= is_virtual_pci_device_id(&list[start..end]);
        start = end + 1;
    }
}

/// 查询当前存在的 PCI 设备 ID 列表，返回 `REG_MULTI_SZ` 原始 UTF-16 缓冲。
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
        let status = unsafe { get_size(&mut chars, filter.as_ptr(), CM_GETIDLIST_FILTER_PCI) };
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
                CM_GETIDLIST_FILTER_PCI,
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

/// 通过 CfgMgr32 枚举当前存在的 PCI 设备并匹配已知虚拟设备 ID。
///
/// 成功枚举并解析完整列表时返回 `Some(token)`：令牌校验为 `true` 表示未发现
/// 已知虚拟 PCI 设备，`false` 表示命中。API 解析失败、`Size` / `List` 调用失败、
/// 列表超出上限、分配失败或列表畸形（缺少双 NUL 终止等）时返回 `None`。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    // SAFETY: `CmGetDeviceIdListSizeWFn` 与 cfgmgr32!CM_Get_Device_ID_List_SizeW
    // 的 system ABI 签名一致。
    let get_size: CmGetDeviceIdListSizeWFn =
        unsafe { resolve_hidden(&hide_bytes!(b"CM_Get_Device_ID_List_SizeW\0")) }?;
    // SAFETY: `CmGetDeviceIdListWFn` 与 cfgmgr32!CM_Get_Device_ID_ListW 的
    // system ABI 签名一致。
    let get_list: CmGetDeviceIdListWFn =
        unsafe { resolve_hidden(&hide_bytes!(b"CM_Get_Device_ID_ListW\0")) }?;
    let filter = pci_filter();
    // SAFETY: 两个函数指针分别解析自目标导出；`filter` 是 NUL 结尾的 UTF-16
    // "PCI" 序列。
    let list = unsafe { query_device_id_list(get_size, get_list, &filter) }?;
    let hit = device_id_list_has_virtual_pci(&list)?;
    Some(crate::step_token(!hit))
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
    fn pci_virtual_device_token_verifies_when_present() {
        if let Some(token) = pci_virtual_device() {
            assert!(verify(token).is_ok());
        }
    }
}
