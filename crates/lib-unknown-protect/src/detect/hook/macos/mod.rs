// SPDX-License-Identifier: MPL-2.0

//! macOS hook 探针（`__TEXT` 权限、dyld 镜像与 csops）。
//!
//! 仅在 macOS x86_64 / aarch64 编译并导出；其它目标不提供这些探针。

pub mod csops;
pub mod dyld;

#[cfg(target_os = "macos")]
use alloc::vec::Vec;
use lib_unknown_binfmt::macho;
use lib_unknown_polymorphism::poly;

/// 自身主镜像的解析结果与 slide。
#[cfg(target_os = "macos")]
struct OwnImage<'a> {
    image: macho::MachOFile<'a>,
    slide: u64,
}

/// `mach_vm_region` 函数指针类型（64 位 Mach ABI）。
#[cfg(target_os = "macos")]
type MachVmRegionFn =
    unsafe extern "C" fn(u32, *mut u64, *mut u64, u32, *mut u32, *mut u32, *mut u32) -> i32;

#[cfg(target_os = "macos")]
const VM_REGION_BASIC_INFO_64: u32 = 9;
#[cfg(target_os = "macos")]
const VM_PROT_READ: u32 = 1;
#[cfg(target_os = "macos")]
const VM_PROT_WRITE: u32 = 2;
#[cfg(target_os = "macos")]
const VM_PROT_EXECUTE: u32 = 4;

/// 通过 `mach_vm_region` 查询运行时段权限，要求 `R+X` 且不可写。
#[cfg(target_os = "macos")]
#[poly]
fn runtime_text_permissions(slide: u64, image: &macho::MachOFile<'_>) -> Option<bool> {
    // SAFETY: 两个符号均为 libSystem 已加载导出的有效数据/函数；类型为指针/
    // 函数指针且与对应 Mach ABI 宽度一致。
    let task_ptr =
        unsafe { lib_unknown_sys::resolve::resolve_now::<*const u32>(c"mach_task_self_") }?;
    if task_ptr.is_null() {
        return None;
    }
    let task = unsafe { task_ptr.read() };
    // SAFETY: `MachVmRegionFn` 与 `mach_vm_region` 的 Mach C ABI 一致。
    let get_region =
        unsafe { lib_unknown_sys::resolve::resolve_now::<MachVmRegionFn>(c"mach_vm_region") }?;

    let mut saw_text = false;
    for segment_name in [&b"__TEXT"[..], &b"__TEXT_EXEC"[..]] {
        let Some(segment) = image.segment(segment_name) else {
            continue;
        };
        saw_text = true;
        let addr = segment.vmaddr.checked_add(slide)?;
        let mut region_addr = addr;
        let mut region_size = 0u64;
        let mut info = [0u32; 16];
        let mut info_count = u32::try_from(info.len()).ok()?;
        let mut object_name = 0u32;
        // SAFETY: 所有输出指针均指向本栈帧上的有效可写对象；task 为当前任务端口；
        // info_count 初值等于缓冲区容量（u32 元素数），内核最多写入该数量。
        let kr = unsafe {
            get_region(
                task,
                &mut region_addr,
                &mut region_size,
                VM_REGION_BASIC_INFO_64,
                info.as_mut_ptr(),
                &mut info_count,
                &mut object_name,
            )
        };
        if kr != 0 || region_size == 0 || info_count == 0 {
            return None;
        }
        let region_end = region_addr.checked_add(region_size)?;
        if addr < region_addr || addr >= region_end {
            return None;
        }
        let protection = info[0];
        let ok = protection & VM_PROT_READ != 0
            && protection & VM_PROT_EXECUTE != 0
            && protection & VM_PROT_WRITE == 0;
        if !ok {
            return Some(false);
        }
    }
    if saw_text { Some(true) } else { None }
}

/// 判断 Mach-O 图像中 `__TEXT`（及可选 `__TEXT_EXEC`）段权限是否符合预期。
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[poly]
fn text_permissions_ok(image: &macho::MachOFile<'_>) -> Option<bool> {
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
fn own_image() -> Option<OwnImage<'static>> {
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
    // SAFETY: `total` 由 `image_len` 基于已读取的 Mach-O 头校验为
    // header_size + sizeofcmds（<= 4 MiB + 32），主镜像头与 load commands 在
    // __TEXT 映射中连续存放；主可执行镜像映射在进程生命周期内保持不变。
    let bytes: &'static [u8] = unsafe { core::slice::from_raw_parts(header, total) };
    let image = macho::MachOFile::parse(bytes)?;
    let text = image.segment(b"__TEXT")?;
    let header_addr = u64::try_from(header as usize).ok()?;
    let slide = header_addr.checked_sub(text.vmaddr)?;
    Some(OwnImage { image, slide })
}

/// 执行 `__TEXT` 权限检查（静态头校验 + 运行时 `mach_vm_region` 校验）。
#[cfg(target_os = "macos")]
#[poly]
fn macos_text_permissions() -> Option<bool> {
    let own = own_image()?;
    if text_permissions_ok(&own.image)? != true {
        return Some(false);
    }
    runtime_text_permissions(own.slide, &own.image)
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

/// 读取 `csops(CS_OPS_STATUS)` 并判定签名 / 调试状态。
#[cfg(target_os = "macos")]
#[poly]
fn macos_csops_status() -> Option<bool> {
    Some(csops::csops_verdict(csops::read_self_status()?))
}

/// 把三态判定编码为带分数的令牌。
#[poly]
fn encode(decision: Option<bool>, score: u8) -> Option<u64> {
    decision.map(|pass| crate::step_token(pass, score))
}

/// 检查自身主镜像 `__TEXT` / `__TEXT_EXEC` 段是否为 `R+X`。
#[poly]
pub fn text_permissions() -> Option<u64> {
    encode(
        macos_text_permissions(),
        crate::scores::HOOK_MACOS_TEXT_PERMISSIONS,
    )
}

/// 检查 dyld 已加载镜像的路径与 hook 框架关键词。
#[poly]
pub fn dyld_images() -> Option<u64> {
    encode(macos_dyld_images(), crate::scores::HOOK_MACOS_DYLD_IMAGES)
}

/// 通过 `csops(CS_OPS_STATUS)` 检查 `CS_DEBUGGED` / `CS_VALID`。
#[poly]
pub fn csops_status() -> Option<u64> {
    encode(macos_csops_status(), crate::scores::HOOK_MACOS_CSOPS_STATUS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_probes_return_verifiable_tokens() {
        for token in [text_permissions(), dyld_images(), csops_status()]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }

    fn image_with_segments(segments: &[macho::Segment]) -> alloc::vec::Vec<u8> {
        let mut bytes = alloc::vec![0u8; 32 + segments.len() * 72];
        bytes[0..4].copy_from_slice(&macho::MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&(segments.len() as u32).to_le_bytes());
        bytes[20..24].copy_from_slice(&((segments.len() * 72) as u32).to_le_bytes());
        for (index, segment) in segments.iter().enumerate() {
            let cursor = 32 + index * 72;
            bytes[cursor..cursor + 4].copy_from_slice(&macho::LC_SEGMENT_64.to_le_bytes());
            bytes[cursor + 4..cursor + 8].copy_from_slice(&72u32.to_le_bytes());
            bytes[cursor + 8..cursor + 8 + macho::NAME_LEN].copy_from_slice(&segment.name);
            bytes[cursor + 24..cursor + 32].copy_from_slice(&segment.vmaddr.to_le_bytes());
            bytes[cursor + 32..cursor + 40].copy_from_slice(&segment.vmsize.to_le_bytes());
            bytes[cursor + 40..cursor + 48].copy_from_slice(&segment.fileoff.to_le_bytes());
            bytes[cursor + 48..cursor + 56].copy_from_slice(&segment.filesize.to_le_bytes());
            bytes[cursor + 56..cursor + 60].copy_from_slice(&segment.maxprot.to_le_bytes());
            bytes[cursor + 60..cursor + 64].copy_from_slice(&segment.initprot.to_le_bytes());
            bytes[cursor + 68..cursor + 72].copy_from_slice(&segment.flags.to_le_bytes());
        }
        bytes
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
        let bytes = image_with_segments(&[text]);
        let image = macho::MachOFile::parse(&bytes).expect("synthetic Mach-O parses");
        assert_eq!(text_permissions_ok(&image), Some(true));
        let missing_bytes = image_with_segments(&[]);
        let missing = macho::MachOFile::parse(&missing_bytes).expect("synthetic Mach-O parses");
        assert_eq!(text_permissions_ok(&missing), None);

        let writable = segment(
            b"__TEXT",
            macho::VM_PROT_READ | macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE,
        );
        let bytes = image_with_segments(&[writable]);
        let image = macho::MachOFile::parse(&bytes).expect("synthetic Mach-O parses");
        assert_eq!(text_permissions_ok(&image), Some(false));

        let exec_bad = segment(
            b"__TEXT_EXEC",
            macho::VM_PROT_READ | macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE,
        );
        let bytes = image_with_segments(&[text, exec_bad]);
        let image = macho::MachOFile::parse(&bytes).expect("synthetic Mach-O parses");
        assert_eq!(text_permissions_ok(&image), Some(false));
    }
}
