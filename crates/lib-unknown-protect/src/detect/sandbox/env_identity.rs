// SPDX-License-Identifier: MPL-2.0

//! 环境变量用户名 / 主机名与系统 API 不一致检测。
//!
//! 读取环境变量中的用户名/主机名，并与当前系统 API 返回的当前用户名与主机名
//! 做精确（ASCII 大小写不敏感）一致性比较；检测到不一致时返回风险令牌。
//! 仅当存在可比较的非空环境变量值时给出通过或风险，缺少系统 API 结果、环境变量
//! 全部缺失或读取失败等无法判定的情况返回 `None`。

use alloc::string::String;
use alloc::vec::Vec;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

/// 去除字节串首尾的 NUL 与 ASCII 空白。
#[poly]
fn trim_ascii_nul_whitespace(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < bytes.len() && (bytes[start] == 0 || bytes[start].is_ascii_whitespace()) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && (bytes[end - 1] == 0 || bytes[end - 1].is_ascii_whitespace()) {
        end -= 1;
    }
    &bytes[start..end]
}

/// 主机名比较前缩短为短主机名（去除首尾空白、尾部 `.` 并截取第一个 `.` 之前）。
#[poly]
fn normalize_hostname(bytes: &[u8]) -> &[u8] {
    let trimmed = trim_ascii_nul_whitespace(bytes);
    let mut end = trimmed.len();
    while end > 0 && trimmed[end - 1] == b'.' {
        end -= 1;
    }
    let trimmed = &trimmed[..end];
    match trimmed.iter().position(|&byte| byte == b'.') {
        Some(index) => &trimmed[..index],
        None => trimmed,
    }
}

/// 判断环境变量值是否与系统 API 值一致（ASCII 大小写不敏感）。
#[poly]
fn identity_value_matches(env_value: &[u8], system_value: &[u8], hostname: bool) -> bool {
    let left = if hostname {
        normalize_hostname(env_value)
    } else {
        trim_ascii_nul_whitespace(env_value)
    };
    let right = if hostname {
        normalize_hostname(system_value)
    } else {
        trim_ascii_nul_whitespace(system_value)
    };
    !left.is_empty() && !right.is_empty() && left.eq_ignore_ascii_case(right)
}

/// 一个维度的不一致检测结果。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct IdentityCheck {
    risk: bool,
    compared: usize,
    undecidable: bool,
}

/// 对单个维度（用户名或主机名）的环境变量候选值与系统 API 值做一致性检查。
#[poly]
fn compare_dimension(
    values: &[String],
    system_value: Option<&str>,
    hostname: bool,
) -> IdentityCheck {
    let mut check = IdentityCheck::default();
    if values.is_empty() {
        return check;
    }
    let Some(system_value) = system_value else {
        check.undecidable = true;
        return check;
    };
    for value in values {
        check.compared += 1;
        if !identity_value_matches(value.as_bytes(), system_value.as_bytes(), hostname) {
            check.risk = true;
        }
    }
    check
}

/// 收集指定环境变量名的非空值；读取错误标记为不可判定。
#[poly]
fn collect_env_values(names: &[&[u8]], values: &mut Vec<String>, undecidable: &mut bool) {
    for name in names {
        let Ok(name) = core::str::from_utf8(name) else {
            *undecidable = true;
            continue;
        };
        match lib_unknown_sys::env::var(name) {
            Ok(Some(value)) => {
                let trimmed = trim_ascii_nul_whitespace(value.as_bytes());
                if trimmed.is_empty() {
                    continue;
                }
                match core::str::from_utf8(trimmed) {
                    Ok(text) => values.push(String::from(text)),
                    Err(_) => *undecidable = true,
                }
            }
            Ok(None) => {}
            Err(_) => *undecidable = true,
        }
    }
}

/// Linux / Android：解析 `/etc/passwd` 中指定 UID 对应的用户名。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
fn parse_passwd_username(data: &str, uid: u32) -> Option<&str> {
    for line in data.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if fields.next().is_none() {
            continue;
        }
        let Some(uid_field) = fields.next() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if uid_field.parse::<u32>().ok() == Some(uid) {
            return Some(name);
        }
    }
    None
}

/// Windows 系统 API 用户名：`advapi32!GetUserNameW`。
#[cfg(windows)]
#[poly]
fn system_username() -> Option<String> {
    type GetUserNameWFn = unsafe extern "system" fn(*mut u16, *mut u32) -> i32;
    // SAFETY: 从 System32 精确解析 advapi32!GetUserNameW，函数指针 ABI 与
    // `GetUserNameWFn` 一致。
    let get_user_name: GetUserNameWFn = unsafe {
        crate::detect::winapi::resolve_system_dll(
            &hide_bytes!(b"advapi32.dll\0"),
            &hide_bytes!(b"GetUserNameW\0"),
        )
    }?;
    let mut buffer = alloc::vec![0u16; 256];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` 是有效的 256 个 u16 可写缓冲区，`size` 初值为容量；API 返回
    // 成功时写入以 NUL 结尾的用户名并回填包含 NUL 的字符数。
    let ok = unsafe { get_user_name(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 || size as usize > buffer.len() {
        return None;
    }
    let len = (size as usize).saturating_sub(1);
    let text = String::from_utf16(&buffer[..len]).ok()?;
    let trimmed = trim_ascii_nul_whitespace(text.as_bytes());
    (!trimmed.is_empty()).then(|| String::from_utf8_lossy(trimmed).into_owned())
}

/// Windows 系统 API 主机名：`kernel32!GetComputerNameW`。
#[cfg(windows)]
#[poly]
fn system_hostname() -> Option<String> {
    type GetComputerNameWFn = unsafe extern "system" fn(*mut u16, *mut u32) -> i32;
    // SAFETY: 从已加载的 kernel32 解析 GetComputerNameW，函数指针 ABI 与
    // `GetComputerNameWFn` 一致。
    let get_computer_name: GetComputerNameWFn =
        unsafe { crate::detect::winapi::resolve_kernel32(&hide_bytes!(b"GetComputerNameW\0")) }?;
    let mut buffer = alloc::vec![0u16; 256];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` 是有效的 256 个 u16 可写缓冲区，`size` 初值为容量；API 返回
    // 成功时写入不含结尾 NUL 的主机名并回填字符数。
    let ok = unsafe { get_computer_name(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 || size as usize > buffer.len() {
        return None;
    }
    let text = String::from_utf16(&buffer[..size as usize]).ok()?;
    let trimmed = trim_ascii_nul_whitespace(text.as_bytes());
    (!trimmed.is_empty()).then(|| String::from_utf8_lossy(trimmed).into_owned())
}

/// Unix 系统 API 用户名：Linux/Android 经 `getuid` + `/etc/passwd`；macOS 经
/// `getuid` + `getpwuid`。
#[cfg(all(unix, not(target_os = "macos")))]
#[poly]
fn system_username() -> Option<String> {
    // SAFETY: `GETUID` 为当前目标合法无参系统调用号，不触碰用户内存。
    let uid = unsafe {
        lib_unknown_sys::syscall::syscall0(lib_unknown_sys::syscall::constants::GETUID) as u32
    };
    let passwd = lib_unknown_sys::fs::read_to_string(c"/etc/passwd").ok()?;
    parse_passwd_username(&passwd, uid).map(String::from)
}

/// macOS 系统 API 用户名：`getuid` + `getpwuid`（`struct passwd.pw_name` 在首字段）。
#[cfg(target_os = "macos")]
#[poly]
fn system_username() -> Option<String> {
    use core::ffi::{CStr, c_char};

    #[repr(C)]
    struct Passwd {
        pw_name: *const c_char,
    }
    type GetuidFn = unsafe extern "C" fn() -> u32;
    type GetpwuidFn = unsafe extern "C" fn(u32) -> *const Passwd;

    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出；`getuid` 的 ABI 为
    // `uid_t getuid(void)`，与 `GetuidFn` 一致。
    let getuid = unsafe { lib_unknown_sys::resolve::resolve_now::<GetuidFn>(c"getuid") }?;
    // SAFETY: `getuid` 已按 `uid_t getuid(void)` 的 C ABI 解析，无参数且无副作用。
    let uid = unsafe { getuid() };
    // SAFETY: 同上；`getpwuid` 的 ABI 为
    // `struct passwd *getpwuid(uid_t)`，与 `GetpwuidFn` 一致。
    let getpwuid = unsafe { lib_unknown_sys::resolve::resolve_now::<GetpwuidFn>(c"getpwuid") }?;
    // SAFETY: `getpwuid` 返回指向 libc 内部静态 passwd 结构的指针或空指针；
    // 该指针在下次调用前有效，调用方立即读取首字段 `pw_name`。
    let passwd = unsafe { getpwuid(uid) };
    if passwd.is_null() {
        return None;
    }
    // SAFETY: 非空 `passwd` 指向有效结构，首字段为 NUL 结尾用户名指针。
    let name_ptr = unsafe { (*passwd).pw_name };
    if name_ptr.is_null() {
        return None;
    }
    // SAFETY: `name_ptr` 为有效 NUL 结尾字符串。
    let name = unsafe { CStr::from_ptr(name_ptr) }.to_str().ok()?;
    let trimmed = trim_ascii_nul_whitespace(name.as_bytes());
    if trimmed.is_empty() {
        return None;
    }
    let text = core::str::from_utf8(trimmed).ok()?;
    Some(String::from(text))
}

/// Unix 系统 API 主机名：优先 `gethostname`（已加载 libc/libSystem），Linux/Android
/// 失败时回退读取 `/proc/sys/kernel/hostname`。
#[cfg(unix)]
#[poly]
fn system_hostname() -> Option<String> {
    use core::ffi::{c_char, c_int};

    type GethostnameFn = unsafe extern "C" fn(*mut c_char, usize) -> c_int;
    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出；`gethostname` 的 C ABI 为
    // `int gethostname(char *, size_t)`，与 `GethostnameFn` 一致。
    let gethostname =
        unsafe { lib_unknown_sys::resolve::resolve_now::<GethostnameFn>(c"gethostname") };
    if let Some(gethostname) = gethostname {
        let mut buffer = [0u8; 256];
        // SAFETY: `buffer` 为栈上 256 字节可写缓冲区，长度参数等于容量；
        // `gethostname` 成功时写入 NUL 结尾主机名。
        let rc = unsafe { gethostname(buffer.as_mut_ptr().cast::<c_char>(), buffer.len()) };
        if rc == 0
            && let Some(nul) = buffer.iter().position(|&byte| byte == 0)
        {
            let trimmed = trim_ascii_nul_whitespace(&buffer[..nul]);
            if !trimmed.is_empty() {
                return core::str::from_utf8(trimmed).ok().map(String::from);
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let text = lib_unknown_sys::fs::read_to_string(c"/proc/sys/kernel/hostname").ok()?;
        let trimmed = trim_ascii_nul_whitespace(text.as_bytes());
        if !trimmed.is_empty() {
            return core::str::from_utf8(trimmed).ok().map(String::from);
        }
    }
    None
}

/// 检查环境变量用户名/主机名是否与当前系统 API 不一致。
///
/// 用户名环境变量：Windows 读取 `USERNAME` 与 `USER`；Unix 读取 `USER` 与
/// `LOGNAME`。主机名环境变量：Windows 读取 `COMPUTERNAME` 与 `HOSTNAME`；Unix
/// 读取 `HOSTNAME`。系统值来自 Windows `GetUserNameW`/`GetComputerNameW` 或
/// Unix `getuid`+`/etc/passwd`/`getpwuid` 与 `gethostname`（Linux/Android 回退
/// `/proc/sys/kernel/hostname`）。
///
/// 比较使用 ASCII 大小写不敏感匹配；主机名在比较前归一化为短主机名（去除尾部
/// 点并截取第一个 `.` 之前部分）。任一非空环境变量值与系统值不一致返回风险
/// 令牌（`false`）；至少完成一次比较、无风险且无读取/系统 API 不可用错误时
/// 返回通过令牌（`true`）；无环境变量可比较、系统值不可用或环境变量读取错误
/// 且无风险命中时返回 `None`（不可判定）。风险命中优先于读取错误。
#[must_use]
#[poly]
pub fn env_identity_mismatch() -> Option<u64> {
    #[cfg(windows)]
    let username_vars: [&[u8]; 2] = [&hide_bytes!(b"USERNAME")[..], &hide_bytes!(b"USER")[..]];
    #[cfg(not(windows))]
    let username_vars: [&[u8]; 2] = [&hide_bytes!(b"USER")[..], &hide_bytes!(b"LOGNAME")[..]];
    #[cfg(windows)]
    let hostname_vars: [&[u8]; 2] = [
        &hide_bytes!(b"COMPUTERNAME")[..],
        &hide_bytes!(b"HOSTNAME")[..],
    ];
    #[cfg(not(windows))]
    let hostname_vars: [&[u8]; 1] = [&hide_bytes!(b"HOSTNAME")[..]];

    let mut undecidable = false;
    let mut username_values = Vec::new();
    let mut hostname_values = Vec::new();
    collect_env_values(&username_vars, &mut username_values, &mut undecidable);
    collect_env_values(&hostname_vars, &mut hostname_values, &mut undecidable);

    let username_check = compare_dimension(&username_values, system_username().as_deref(), false);
    let hostname_check = compare_dimension(&hostname_values, system_hostname().as_deref(), true);
    let risk = username_check.risk || hostname_check.risk;
    let compared = username_check.compared + hostname_check.compared;
    undecidable = undecidable || username_check.undecidable || hostname_check.undecidable;

    if risk {
        Some(crate::step_token(
            false,
            crate::scores::SANDBOX_ENV_IDENTITY_MISMATCH,
        ))
    } else if compared > 0 && !undecidable {
        Some(crate::step_token(
            true,
            crate::scores::SANDBOX_ENV_IDENTITY_MISMATCH,
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_normalizes_case_and_hostname_suffix() {
        assert!(identity_value_matches(b" Alice ", b"alice", false));
        assert!(!identity_value_matches(b"alice", b"bob", false));
        assert!(identity_value_matches(b"Host.Example.COM", b"host", true));
        assert!(identity_value_matches(b"host.", b"host", true));
        assert!(!identity_value_matches(b"sandbox", b"host", true));
        assert!(!identity_value_matches(b"", b"host", true));
    }

    #[test]
    fn dimension_compare_reports_match_mismatch_and_undecidable() {
        let matching = [String::from("sandbox"), String::from("SANDBOX")];
        assert_eq!(
            compare_dimension(&matching, Some("sandbox"), false),
            IdentityCheck {
                risk: false,
                compared: 2,
                undecidable: false
            }
        );

        let mismatched = [String::from("sandbox"), String::from("other")];
        assert_eq!(
            compare_dimension(&mismatched, Some("sandbox"), false),
            IdentityCheck {
                risk: true,
                compared: 2,
                undecidable: false
            }
        );

        let missing_system = [String::from("sandbox")];
        assert_eq!(
            compare_dimension(&missing_system, None, false),
            IdentityCheck {
                risk: false,
                compared: 0,
                undecidable: true
            }
        );

        assert_eq!(
            compare_dimension(&[], Some("sandbox"), false),
            IdentityCheck::default()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn passwd_parser_matches_exact_uid_field() {
        let data = "# comment\nroot:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\nbroken\n";
        assert_eq!(parse_passwd_username(data, 0), Some("root"));
        assert_eq!(parse_passwd_username(data, 1000), Some("alice"));
        assert_eq!(parse_passwd_username(data, 1001), Some("bob"));
        assert_eq!(parse_passwd_username(data, 1002), None);
        assert_eq!(parse_passwd_username(data, 10000), None);
    }

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_token_is_well_formed() {
        if let Some(token) = env_identity_mismatch() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
    }
}
