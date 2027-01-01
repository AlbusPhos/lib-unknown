// SPDX-License-Identifier: MPL-2.0

//! 通用环境变量用户名 / 主机名特征探针。

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use crate::detect::util::equals_ignore_ascii_case;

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

/// 判断用户名环境变量值是否精确命中高确信度特征用户名。
///
/// 仅整值精确匹配（ASCII 大小写不敏感）：`vboxuser`、`vbox`、`virtualbox`、
/// `vmware`、`sandbox`、`sandboxie`、`cuckoo`、`malware`、`virus`、
/// `wdagutilityaccount`、`wdagutility`、`maltest`、`vagrant`。
#[poly]
fn is_suspicious_username(value: &[u8]) -> bool {
    let value = trim_ascii_nul_whitespace(value);
    if value.is_empty() {
        return false;
    }
    let exact: [&[u8]; 13] = [
        &hide_bytes!(b"vboxuser")[..],
        &hide_bytes!(b"vbox")[..],
        &hide_bytes!(b"virtualbox")[..],
        &hide_bytes!(b"vmware")[..],
        &hide_bytes!(b"sandbox")[..],
        &hide_bytes!(b"sandboxie")[..],
        &hide_bytes!(b"cuckoo")[..],
        &hide_bytes!(b"malware")[..],
        &hide_bytes!(b"virus")[..],
        &hide_bytes!(b"wdagutilityaccount")[..],
        &hide_bytes!(b"wdagutility")[..],
        &hide_bytes!(b"maltest")[..],
        &hide_bytes!(b"vagrant")[..],
    ];
    exact
        .iter()
        .any(|needle| equals_ignore_ascii_case(value, needle))
}

/// 判断主机名环境变量值是否精确命中高确信度特征主机名。
///
/// 仅整值精确匹配（ASCII 大小写不敏感）：`sandbox`、`cuckoo`、`cuckoo1`、
/// `tequilaboomboom`、`maltest`、`klone`、`kloned`、`vbox`、`virtualbox`、
/// `vmware`、`qemu`、`parallels`、`vagrant`、`analysis`、`malware`、`virus`、
/// `vmray`、`vxstream`、`anyrun`。不匹配 Kali、Docker 12 位十六进制主机名、
/// 通用 `win7-`/`*-pc`/`desktop-*` 等低确信度模式或任何子串。
#[poly]
fn is_suspicious_hostname(value: &[u8]) -> bool {
    let value = trim_ascii_nul_whitespace(value);
    if value.is_empty() {
        return false;
    }
    let exact: [&[u8]; 19] = [
        &hide_bytes!(b"sandbox")[..],
        &hide_bytes!(b"cuckoo")[..],
        &hide_bytes!(b"cuckoo1")[..],
        &hide_bytes!(b"tequilaboomboom")[..],
        &hide_bytes!(b"maltest")[..],
        &hide_bytes!(b"klone")[..],
        &hide_bytes!(b"kloned")[..],
        &hide_bytes!(b"vbox")[..],
        &hide_bytes!(b"virtualbox")[..],
        &hide_bytes!(b"vmware")[..],
        &hide_bytes!(b"qemu")[..],
        &hide_bytes!(b"parallels")[..],
        &hide_bytes!(b"vagrant")[..],
        &hide_bytes!(b"analysis")[..],
        &hide_bytes!(b"malware")[..],
        &hide_bytes!(b"virus")[..],
        &hide_bytes!(b"vmray")[..],
        &hide_bytes!(b"vxstream")[..],
        &hide_bytes!(b"anyrun")[..],
    ];
    exact
        .iter()
        .any(|needle| equals_ignore_ascii_case(value, needle))
}

/// 读取一个分类（用户名或主机名）的全部环境变量。
///
/// 返回 `(risk, saw_value, undecidable)`：`risk` 表示命中；`saw_value` 表示至少
/// 读到一个非空值；`undecidable` 表示存在变量读取错误（如非 UTF-8 值或环境
/// 不可读）。
#[poly]
fn inspect_env_vars(
    names: &[&[u8]],
    username: bool,
    risk: &mut bool,
    saw_value: &mut bool,
    undecidable: &mut bool,
) {
    for name in names {
        let Ok(name) = core::str::from_utf8(name) else {
            *undecidable = true;
            continue;
        };
        match lib_unknown_sys::env::var(name) {
            Ok(Some(value)) => {
                let value = trim_ascii_nul_whitespace(value.as_bytes());
                if value.is_empty() {
                    continue;
                }
                *saw_value = true;
                let suspicious = if username {
                    is_suspicious_username(value)
                } else {
                    is_suspicious_hostname(value)
                };
                if suspicious {
                    *risk = true;
                }
            }
            Ok(None) => {}
            Err(_) => *undecidable = true,
        }
    }
}

/// 检查环境变量中的特征用户名 / 主机名。
///
/// 读取用户名变量 `USERNAME` / `USER` / `LOGNAME` 与主机名变量 `COMPUTERNAME` /
/// `HOSTNAME`（仅在当前平台上存在的变量会被读取，缺失变量忽略），仅按整值精确
/// 匹配高确信度特征用户名/主机名（不做子串、正则或 Docker/Kali 等启发式匹配）。
/// 返回 `Some(token)`：任一值精确命中时令牌校验为 `false`（风险）；风险命中优先
/// 于读取错误；读到非空值且无风险且无读取错误时为 `true`（通过）。没有任何相关
/// 非空环境变量、或仅存在读取错误且无命中时返回 `None`（无法判定）。
#[must_use]
#[poly]
pub fn env_fingerprint() -> Option<u64> {
    let username_vars: [&[u8]; 3] = [
        &hide_bytes!(b"USERNAME")[..],
        &hide_bytes!(b"USER")[..],
        &hide_bytes!(b"LOGNAME")[..],
    ];
    let hostname_vars: [&[u8]; 2] = [
        &hide_bytes!(b"COMPUTERNAME")[..],
        &hide_bytes!(b"HOSTNAME")[..],
    ];
    let mut risk = false;
    let mut saw_value = false;
    let mut undecidable = false;
    inspect_env_vars(
        &username_vars,
        true,
        &mut risk,
        &mut saw_value,
        &mut undecidable,
    );
    if !risk {
        inspect_env_vars(
            &hostname_vars,
            false,
            &mut risk,
            &mut saw_value,
            &mut undecidable,
        );
    }
    if risk {
        Some(crate::step_token(false, crate::scores::VM_ENV_FINGERPRINT))
    } else if saw_value && !undecidable {
        Some(crate::step_token(true, crate::scores::VM_ENV_FINGERPRINT))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_matcher_only_matches_exact_characteristic_names() {
        let suspicious = [
            "vboxuser",
            "VBOXUSER",
            "vbox",
            "virtualbox",
            "vmware",
            "sandbox",
            "sandboxie",
            "cuckoo",
            "malware",
            "virus",
            "WDAGUtilityAccount",
            "wdagutility",
            "maltest",
            "vagrant",
            " \tVBoxUser\0 ",
        ];
        for value in suspicious {
            assert!(is_suspicious_username(value.as_bytes()), "{value:?}");
        }
        let benign = [
            "cc",
            "normaluser",
            "john",
            "root",
            "user",
            "ubuntu",
            "administrator",
            "test",
            "joe",
            "vboxuser123",
            "my-sandbox-user",
            "vmware-user",
            "testing",
            "kali",
            "",
            "   ",
        ];
        for value in benign {
            assert!(!is_suspicious_username(value.as_bytes()), "{value:?}");
        }
    }

    #[test]
    fn hostname_matcher_only_matches_exact_characteristic_names() {
        let suspicious = [
            "sandbox",
            "cuckoo",
            "cuckoo1",
            "tequilaboomboom",
            "maltest",
            "klone",
            "kloned",
            "VBox",
            "VirtualBox",
            "vmware",
            "qemu",
            "parallels",
            "vagrant",
            "analysis",
            "malware",
            "virus",
            "vmray",
            "vxstream",
            "anyrun",
        ];
        for value in suspicious {
            assert!(is_suspicious_hostname(value.as_bytes()), "{value:?}");
        }
        let benign = [
            "DESKTOP-ABC1234",
            "my-laptop",
            "localhost",
            "normal-host",
            "raspberrypi",
            "kali",
            "kali-linux",
            "0123456789ab",
            "0123456789ag",
            "0123456789AB",
            "sandbox-host",
            "cuckoo-pc",
            "vmray-host",
            "win7-x64",
            "user-pc",
            "DESKTOP-SYSTEM",
            "",
            "   ",
        ];
        for value in benign {
            assert!(!is_suspicious_hostname(value.as_bytes()), "{value:?}");
        }
    }

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_token_is_well_formed() {
        if let Some(token) = env_fingerprint() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
    }
}
