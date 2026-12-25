//! 高级探针共享的 errno 提取工具。

use lib_unknown_errors::{ErrType, Error};
use lib_unknown_polymorphism::poly;

/// 从 `lib-unknown-sys` 的调用错误中提取 Unix errno。
///
/// 仅 `ErrType::SysCallRet` 携带内核 errno；其它错误类型或非法负值返回 `0`，
/// 调用方应将 `0` 视为无法判定。
#[poly]
pub(super) fn syscall_errno(error: &Error) -> usize {
    match error.err_type() {
        ErrType::SysCallRet(code) => usize::try_from(code).unwrap_or(0),
        _ => 0,
    }
}
