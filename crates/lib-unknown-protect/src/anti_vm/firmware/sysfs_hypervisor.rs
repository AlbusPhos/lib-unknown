//! Linux/Android `/sys/hypervisor/type` 探针。
//!
//! 以只读、低权限方式读取 `/sys/hypervisor/type`，判断内核是否暴露
//! hypervisor 类型（典型 Xen 返回 `xen`）。文件内容去除首尾 NUL 与 ASCII
//! 空白后非空即视为暴露；文件不存在或内容为空视为未暴露；其他读取错误
//! 视为无法判定。

use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;
use lib_unknown_sys::io::ErrorKind;

/// 读取 `/sys/hypervisor/type` 的固定缓冲区上限（字节）。
const TYPE_LIMIT: usize = 128;

/// 去除字节切片首尾的 NUL 与 ASCII 空白。
///
/// 仅裁剪两端，内部字节保持原样；全部为 NUL / ASCII 空白或空切片时返回
/// 空切片。
#[poly]
fn trim_content(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && (bytes[start] == 0 || bytes[start].is_ascii_whitespace()) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == 0 || bytes[end - 1].is_ascii_whitespace()) {
        end -= 1;
    }
    &bytes[start..end]
}

/// 判断读取到的内容是否暴露了 hypervisor 类型。
///
/// 去除首尾 NUL 与 ASCII 空白后非空即返回 `true`。
#[poly]
fn exposes_hypervisor_type(bytes: &[u8]) -> bool {
    !trim_content(bytes).is_empty()
}

/// 结合截断状态判定读取结果是否暴露 hypervisor 类型。
///
/// - 裁剪后非空：返回 `Some(true)`，确定为暴露（即使缓冲区已填满）；
/// - 裁剪后为空且 `truncated` 为 `true`：返回 `None`，无法排除缓冲区之外
///   仍有非空内容；
/// - 裁剪后为空且 `truncated` 为 `false`：返回 `Some(false)`，确定为空白
///   或全 NUL。
#[poly]
fn classify(bytes: &[u8], truncated: bool) -> Option<bool> {
    if exposes_hypervisor_type(bytes) {
        Some(true)
    } else if truncated {
        None
    } else {
        Some(false)
    }
}

/// 读取 `/sys/hypervisor/type` 并检查是否暴露 hypervisor 类型。
///
/// 返回 `Some(token)` 时，令牌校验为 `true` 表示未暴露该 sysfs 类型
/// （文件不存在或内容为空），`false` 表示文件存在、读取成功且裁剪后内容
/// 非空；权限不足、读取失败或固定缓冲被全空白内容填满而无法判定时返回
/// `None`。
#[poly]
pub(super) fn sysfs_hypervisor_type() -> Option<u64> {
    let path_bytes = hide_bytes!(b"/sys/hypervisor/type\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let mut buffer = [0u8; TYPE_LIMIT];

    match fs::read_into(path, &mut buffer) {
        Ok(len) => {
            let truncated = len == buffer.len();
            let exposed = classify(&buffer[..len], truncated)?;
            Some(crate::step_token(!exposed))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Some(crate::step_token(true)),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// `xen` 及任意非空类型内容均判定为暴露。
    #[test]
    fn non_empty_content_exposes_hypervisor_type() {
        assert!(exposes_hypervisor_type(b"xen\n"));
        assert!(exposes_hypervisor_type(b"xen"));
        assert!(exposes_hypervisor_type(b"kvm\n"));
        assert!(exposes_hypervisor_type(b"Xen\0"));
        assert!(exposes_hypervisor_type(b" \t xen \r\n"));
    }

    /// 空内容、全 ASCII 空白与全 NUL 均判定为未暴露。
    #[test]
    fn empty_whitespace_and_nul_do_not_expose() {
        assert!(!exposes_hypervisor_type(b""));
        assert!(!exposes_hypervisor_type(b" \t\r\n"));
        assert!(!exposes_hypervisor_type(b"\0"));
        assert!(!exposes_hypervisor_type(b"\0\0\0"));
        assert!(!exposes_hypervisor_type(b" \0\n\t "));
    }

    /// 裁剪仅作用于两端并保留内部内容。
    #[test]
    fn trim_content_strips_edges_only() {
        assert_eq!(trim_content(b"  xen\n\0"), b"xen");
        assert_eq!(trim_content(b"\0\tkvm\r\n"), b"kvm");
        assert_eq!(trim_content(b" xen type \n"), b"xen type");
        assert_eq!(trim_content(b" \t \n\0"), b"");
    }

    /// 截断状态只影响全空白 / 全 NUL 的判定，非空内容始终判为暴露。
    #[test]
    fn classify_handles_truncation_conservatively() {
        assert_eq!(classify(b"xen\n", false), Some(true));
        assert_eq!(classify(b"xen\n", true), Some(true));
        assert_eq!(classify(b"kvm\n", false), Some(true));
        assert_eq!(classify(b"", false), Some(false));
        assert_eq!(classify(b" \0\n", false), Some(false));
        assert_eq!(classify(b" \0\n", true), None);
    }

    /// 当前 Linux 环境可判定时，返回的令牌必须能通过校验。
    #[test]
    fn sysfs_hypervisor_type_token_verifies_when_present() {
        if let Some(token) = sysfs_hypervisor_type() {
            assert!(verify(token).is_ok());
        }
    }
}
