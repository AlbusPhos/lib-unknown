//! macOS hook 探针（`__TEXT` 权限、dyld 镜像与 csops）。
//!
//! 仅在 macOS x86_64 / aarch64 提供实现，其它目标返回 `None`。

pub mod csops;
pub mod dyld;

#[cfg(target_os = "macos")]
use alloc::vec::Vec;
use lib_unknown_binfmt::macho;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

/// 自身主镜像的解析结果与 slide。
#[cfg(target_os = "macos")]
struct OwnImage {
    image: macho::MachOImage,
    slide: u64,
}

/// 判断 Mach-O 图像中 `__TEXT`（及可选 `__TEXT_EXEC`）段权限是否符合预期。
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[poly]
fn text_permissions_ok(image: &macho::MachOImage) -> Option<bool> {
    let text = image.segment(b"__TEXT")?;
    if !text.permissions_ok() {
        return Some(false);
    }
    if let Some(exec) = image.segment(b"__TEXT_EXEC")
        && !exec.permissions_ok()
    {
        return Some(false);
    }
    Some(true)
}

/// 解析自身主镜像（`_dyld_get_image_header(0)`）。
#[cfg(target_os = "macos")]
#[poly]
fn own_image() -> Option<OwnImage> {
    type DyldGetImageHeaderFn = unsafe extern "C" fn(u32) -> *const core::ffi::c_void;
    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；`_dyld_get_image_header`
    // 的 C ABI 与 `DyldGetImageHeaderFn` 一致。
    let get_header = unsafe {
        lib_unknown_sys::resolve::resolve_now::<DyldGetImageHeaderFn>(c"_dyld_get_image_header")
    }?;
    // SAFETY: index 0 为 dyld 约定的主可执行镜像；返回主镜像 Mach-O 头指针。
    let header = unsafe { get_header(0) }.cast::<u8>();
    if header.is_null() {
        return None;
    }
    // SAFETY: 主镜像头位于已映射的 Mach-O 映射起始处；至少包含 32 字节
    // （64 位头 32 字节且后接 load command）。
    let prefix = unsafe { core::slice::from_raw_parts(header, 32) };
    let total = macho::image_len(prefix)?;
    let mut buffer = alloc::vec![0u8; total];
    // SAFETY: `total` 由 `image_len` 基于已读取的 Mach-O 头校验为
    // header_size + sizeofcmds（<= 4 MiB + 32），主镜像头与 load commands 在
    // __TEXT 映射中连续存放；`buffer` 为独立分配的可写内存，源/目标不重叠。
    unsafe {
        core::ptr::copy_nonoverlapping(header, buffer.as_mut_ptr(), total);
    }
    let image = macho::parse(&buffer)?;
    let text = image.segment(b"__TEXT")?;
    let header_addr = u64::try_from(header as usize).ok()?;
    let slide = header_addr.checked_sub(text.vmaddr)?;
    Some(OwnImage { image, slide })
}

/// 执行 `__TEXT` 权限检查；`Some(true)` 表示通过，`Some(false)` 表示权限异常。
#[cfg(target_os = "macos")]
#[poly]
fn macos_text_permissions() -> Option<bool> {
    let own = own_image()?;
    // slide 字段保留用于核对自身镜像布局；权限检查只依赖 unslid 段权限位。
    let _ = own.slide;
    text_permissions_ok(&own.image)
}

#[cfg(not(target_os = "macos"))]
#[poly]
fn macos_text_permissions() -> Option<bool> {
    None
}

/// 读取 dyld 提供的 NUL 结尾镜像路径（有界）。
///
/// # Safety
///
/// `ptr` 必须为空或指向 dyld 返回的、在进程生命周期内有效且以 NUL 结尾的
/// C 字符串；函数最多读取 [`dyld::MAX_IMAGE_PATH_LEN`] 字节。
#[cfg(target_os = "macos")]
#[poly]
unsafe fn read_image_path(ptr: *const core::ffi::c_char) -> Option<Vec<u8>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for index in 0..dyld::MAX_IMAGE_PATH_LEN {
        // SAFETY: 调用方保证 `ptr` 指向以 NUL 结尾的有效路径字符串；循环上限
        // 为 MAX_IMAGE_PATH_LEN，遇到 NUL 立即停止；`.cast::<u8>()` 读取原始
        // 字节不改变内容。
        let byte = unsafe { *ptr.add(index).cast::<u8>() };
        if byte == 0 {
            if out.is_empty() {
                return None;
            }
            return Some(out);
        }
        out.push(byte);
    }
    None
}

/// 执行 dyld 已加载镜像枚举与可疑路径检查。
#[cfg(target_os = "macos")]
#[poly]
fn macos_dyld_images() -> Option<bool> {
    type DyldImageCountFn = unsafe extern "C" fn() -> u32;
    type DyldGetImageHeaderFn = unsafe extern "C" fn(u32) -> *const core::ffi::c_void;
    type DyldGetImageNameFn = unsafe extern "C" fn(u32) -> *const core::ffi::c_char;

    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；三个 `_dyld_*` 导出
    // 的 C ABI 分别与上述函数指针类型一致。
    let count_fn =
        unsafe { lib_unknown_sys::resolve::resolve_now::<DyldImageCountFn>(c"_dyld_image_count") }?;
    // SAFETY: 同上。
    let header_fn = unsafe {
        lib_unknown_sys::resolve::resolve_now::<DyldGetImageHeaderFn>(c"_dyld_get_image_header")
    }?;
    // SAFETY: 同上。
    let name_fn = unsafe {
        lib_unknown_sys::resolve::resolve_now::<DyldGetImageNameFn>(c"_dyld_get_image_name")
    }?;

    // SAFETY: `_dyld_image_count` 无参数，返回当前已加载镜像数量。
    let count = unsafe { count_fn() };
    if count == 0 || count > dyld::MAX_IMAGE_COUNT {
        return None;
    }
    let mut checked = 0usize;
    for index in 0..count {
        // SAFETY: `index < count`，`_dyld_get_image_header` 返回对应镜像的头指针
        // （无效索引或未加载时为空）；仅检查非空。
        let header = unsafe { header_fn(index) };
        if header.is_null() {
            return None;
        }
        checked = checked.checked_add(1)?;
        // index 0 为自身主镜像；其路径可能位于临时构建目录，不据此判风险，也
        // 不要求 dyld 为非主镜像同样提供可读路径。
        if index == 0 {
            continue;
        }
        // SAFETY: `index < count`，`_dyld_get_image_name` 返回对应镜像的路径
        // 指针或空指针。
        let name_ptr = unsafe { name_fn(index) };
        // SAFETY: dyld 返回的路径指针要么为空，要么指向进程生命周期内有效的
        // NUL 结尾字符串。
        let path = unsafe { read_image_path(name_ptr) }?;
        if dyld::is_suspicious_image_path(&path) {
            return Some(false);
        }
    }
    if checked == 0 { None } else { Some(true) }
}

#[cfg(not(target_os = "macos"))]
#[poly]
fn macos_dyld_images() -> Option<bool> {
    None
}

/// 读取 `csops(CS_OPS_STATUS)` 并判定签名 / 调试状态。
#[cfg(target_os = "macos")]
#[poly]
fn macos_csops_status() -> Option<bool> {
    Some(csops::csops_verdict(csops::read_self_status()?))
}

#[cfg(not(target_os = "macos"))]
#[poly]
fn macos_csops_status() -> Option<bool> {
    None
}

/// 把三态判定编码为不透明谓词令牌。
#[poly]
fn encode(decision: Option<bool>) -> Option<u64> {
    decision.map(crate::step_token)
}

/// 检查自身主镜像 `__TEXT` / `__TEXT_EXEC` 段是否为 `R+X`。
#[poly]
pub fn text_permissions() -> Option<u64> {
    encode(macos_text_permissions())
}

/// 检查 dyld 已加载镜像的路径与 hook 框架关键词。
#[poly]
pub fn dyld_images() -> Option<u64> {
    encode(macos_dyld_images())
}

/// 通过 `csops(CS_OPS_STATUS)` 检查 `CS_DEBUGGED` / `CS_VALID`。
#[poly]
pub fn csops_status() -> Option<u64> {
    encode(macos_csops_status())
}

/// 执行一轮 macOS hook 探针并返回聚合令牌。
///
/// 依次运行 [`text_permissions`]、[`dyld_images`] 与 [`csops_status`]，把所有
/// 可判定结果按逻辑与合并（任一命中风险则整体为 `false`）；全部不可判定或非
/// macOS 平台返回 `None`。参数 `n` 当前忽略，保留用于与其它平台聚合接口保持
/// 一致。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn check(n: u8) -> Option<u64> {
    let _ = n;
    let probes: [fn() -> Option<u64>; 3] = [text_permissions, dyld_images, csops_status];
    let mut ret = opaque_true!();
    let mut decided = false;
    for probe in probes {
        if let Some(token) = probe() {
            crate::merge_token(&mut ret, token);
            decided = true;
        }
    }
    if decided { Some(ret) } else { None }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn probes_return_verifiable_tokens_when_decidable() {
        for token in [text_permissions(), dyld_images(), csops_status(), check(3)]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn probes_return_none_off_macos() {
        assert!(text_permissions().is_none());
        assert!(dyld_images().is_none());
        assert!(csops_status().is_none());
        assert!(check(3).is_none());
    }

    fn image_with_segments(segments: alloc::vec::Vec<macho::Segment>) -> macho::MachOImage {
        macho::MachOImage {
            header: macho::MachHeader {
                is_64: true,
                cputype: 0,
                cpusubtype: 0,
                filetype: 2,
                ncmds: 0,
                sizeofcmds: 0,
                flags: 0,
                reserved: 0,
            },
            segments,
            sections: alloc::vec::Vec::new(),
            function_starts: None,
        }
    }

    fn segment(name: &[u8], initprot: u32) -> macho::Segment {
        let mut raw = [0u8; macho::NAME_LEN];
        raw[..name.len()].copy_from_slice(name);
        macho::Segment {
            name: raw,
            vmaddr: 0,
            vmsize: 0x1000,
            fileoff: 0,
            filesize: 0x1000,
            maxprot: initprot,
            initprot,
            flags: 0,
            first_section: 0,
            section_count: 0,
        }
    }

    #[test]
    fn text_permissions_helper_checks_text_and_text_exec() {
        let text = segment(b"__TEXT", macho::VM_PROT_READ | macho::VM_PROT_EXECUTE);
        assert_eq!(
            text_permissions_ok(&image_with_segments(alloc::vec![text.clone()])),
            Some(true)
        );
        let missing = image_with_segments(alloc::vec![]);
        assert_eq!(text_permissions_ok(&missing), None);

        let writable = segment(
            b"__TEXT",
            macho::VM_PROT_READ | macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE,
        );
        assert_eq!(
            text_permissions_ok(&image_with_segments(alloc::vec![writable])),
            Some(false)
        );

        let exec_bad = segment(
            b"__TEXT_EXEC",
            macho::VM_PROT_READ | macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE,
        );
        assert_eq!(
            text_permissions_ok(&image_with_segments(alloc::vec![text, exec_bad])),
            Some(false)
        );
    }
}
