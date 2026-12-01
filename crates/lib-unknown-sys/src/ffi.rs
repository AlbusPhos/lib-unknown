// SPDX-License-Identifier: MPL-2.0

//! 内部共享的 FFI 辅助：裸符号指针到函数指针类型的转换。

use core::ffi::c_void;
use core::mem;

/// 将动态解析得到的裸符号指针转换为 `T`。
///
/// 空指针或 `T` 的大小与指针不一致时返回 `None`。
///
/// # Safety
///
/// `T` 必须与该符号的真实 ABI/签名一致；否则调用转换后的值会导致未定义行为。
pub(crate) unsafe fn ptr_to_symbol<T: Sized + Copy>(ptr: *const c_void) -> Option<T> {
    if ptr.is_null() || mem::size_of::<T>() != mem::size_of::<*mut c_void>() {
        return None;
    }

    // SAFETY: 上方已检查 `ptr` 非空且 `T` 与指针等大；`transmute_copy` 只复制
    // 指针的位模式，转换后的 ABI/签名正确性由调用方保证。
    Some(unsafe { mem::transmute_copy(&ptr) })
}

#[cfg(test)]
mod tests {
    use super::ptr_to_symbol;
    use core::ffi::c_void;

    #[test]
    fn rejects_null_and_size_mismatch() {
        // SAFETY: 仅验证空指针与尺寸检查分支，不转换或调用符号。
        unsafe {
            assert!(ptr_to_symbol::<usize>(core::ptr::null()).is_none());
        }

        let value = 42usize;
        let ptr = &value as *const usize as *const c_void;
        let expected = ptr as usize;

        // SAFETY: `usize` 与指针等大，测试只比较地址位模式，不解引用或调用。
        unsafe {
            assert!(ptr_to_symbol::<u8>(ptr).is_none());
            assert_eq!(ptr_to_symbol::<usize>(ptr), Some(expected));
        }
    }
}
