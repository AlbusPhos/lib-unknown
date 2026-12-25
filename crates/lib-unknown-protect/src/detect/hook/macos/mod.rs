//! macOS hook 探针（Mach-O、断点字、trampoline、dyld 镜像、csops、匿名 RWX）。
//!
//! # 平台支持
//!
//! 所有系统调用 / 动态符号解析（`_dyld_*`、`csops`、`vm_region_recurse_64`、
//! `mach_task_self_`）仅在 `#[cfg(target_os = "macos")]` 下编译，且只面向
//! x86_64 / aarch64；其它目标上各公开探针直接返回 `None`（无法判定）。纯解析
//! 逻辑（[`macho`]、[`breakpoint`]、[`trampoline`]、[`dyld`]、[`csops`]、
//! [`rwx`] 的纯函数）与平台无关，可在 Linux 上用合成数据单测。
//!
//! # 令牌语义
//!
//! 所有公开探针返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的
//! 不透明谓词令牌，经校验后 `true` 表示检查通过、未发现风险，`false` 表示
//! 命中风险；`None` 表示平台不支持、符号解析 / 系统调用失败、输入畸形或无法
//! 安全判定，调用方不得把 `None` 当作通过。
//!
//! # 探针与误报边界
//!
//! - [`breakpoints()`]：扫描自身主镜像的可执行节 / 函数入口。AArch64 按 4 字节
//!   对齐查找精确 `BRK #0`（`0xD4200000`），ARMv7 查找 `0xE7FFDEFE`；x86/x64
//!   通过 `LC_FUNCTION_STARTS` 只检查每个函数入口首字节是否为 `0xCC`，避免把
//!   代码中的立即数或对齐填充误报。缺少 `LC_FUNCTION_STARTS` 或无法解析自身
//!   镜像时返回 `None`；AArch64 全代码段扫描仍可能命中编译器生成的
//!   `BRK #1` 之外的精确 `BRK #0`（极罕见）。
//! - [`trampolines()`]：仅 AArch64 生效（x86_64 与其它平台返回 `None`）。只检查
//!   `LC_FUNCTION_STARTS` 中位于可执行节且不属于 `__stubs` / `__stub_helper`
//!   等桩节的入口前 16 字节，解码 `LDR X16/X17,#8 + BR/RET`、`ADRP+ADD+BR`、
//!   ARM32 `LDR PC,[PC,#-4]` 与 `B imm26`。单个 `B imm26` 置信度低，函数入口处
//!   的合法尾调用 / thunk 可能误报；无法获得函数起始表时返回 `None`。
//! - [`dyld_images()`]：通过 `_dyld_image_count` / `_dyld_get_image_header` /
//!   `_dyld_get_image_name` 枚举已加载镜像，跳过主镜像（index 0），用
//!   [`dyld::is_suspicious_image_path`] 检查临时目录 / `/dev/fd/` 前缀及已知
//!   hook / 注入框架关键词。`DYLD_INSERT_LIBRARIES` 等环境变量由
//!   `detect::dbg::env` 负责，此处不重复。未知名称或其它位置的自定义注入库
//!   可能漏报；合法位于临时目录或名称含关键词的库会误报。
//! - [`csops_status()`]：经 `csops(CS_OPS_STATUS)` 读取代码签名状态，`CS_DEBUGGED`
//!   置位或 `CS_VALID` 未置位判风险；`CS_ADHOC` 不单独判风险。未签名 / 签名无效
//!   的开发构建因 `CS_VALID=0` 会误报；查询失败返回 `None`。
//! - [`anon_rwx()`]：用 `vm_region_recurse_64` 遍历自身 VM 区域，`R|W|X` 且未
//!   带 `VM_REGION_FLAG_JIT_ENABLED` / `VM_REGION_FLAG_TPRO_ENABLED` 的叶子区域
//!   判风险。Mach VM API 不暴露区域路径，因此不严格区分匿名与文件映射；旧系统
//!   未标记 JIT 标志的合法 JIT 区域可能误报；submap 下钻超限、信息不足或调用
//!   失败返回 `None`。
//!
//! # 暂不实现
//!
//! ObjC IMP swizzle 检测与 CodeDirectory 页哈希校验暂不实现：本 crate 当前
//! 没有可用的 SHA-256 实现，无法可靠校验 CodeDirectory 哈希槽；ObjC 方法列表
//! 解析也不在本探针范围内。相关场景请结合其它完整性校验使用。
//!
//! [`check(n)`](check) 聚合全部可用探针；参数 `n` 为接口一致性保留，当前忽略。

pub mod breakpoint;
pub mod csops;
pub mod dyld;
pub mod macho;
pub mod rwx;
pub mod trampoline;

#[cfg(target_os = "macos")]
use alloc::vec::Vec;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

/// 单个可执行节允许扫描的最大字节数（64 MiB）；超过视为无法安全判定。
#[cfg(target_os = "macos")]
const MAX_SECTION_SCAN_LEN: usize = 64 * 1024 * 1024;

/// 自身主镜像的解析结果与 slide。
#[cfg(target_os = "macos")]
struct OwnImage {
    image: macho::MachOImage,
    slide: u64,
}

#[cfg(target_os = "macos")]
impl OwnImage {
    /// 读取并解码 `LC_FUNCTION_STARTS`，返回未滑动函数起始地址列表。
    fn function_starts(&self) -> Option<Vec<u64>> {
        let text = self.image.segment(b"__TEXT")?;
        let function_starts = self.image.function_starts?;
        let data_size = usize::try_from(function_starts.data_size).ok()?;
        if !macho::function_starts_size_ok(data_size) {
            return None;
        }
        let file_off = u64::from(function_starts.data_off);
        let file_end = file_off.checked_add(u64::from(function_starts.data_size))?;
        let linkedit = self.image.segment(b"__LINKEDIT")?;
        let linkedit_end = linkedit.fileoff.checked_add(linkedit.filesize)?;
        if linkedit.initprot & macho::VM_PROT_READ == 0
            || file_off < linkedit.fileoff
            || file_end > linkedit_end
        {
            return None;
        }
        let unslid = self.image.file_to_vmaddr(file_off)?;
        let runtime = unslid.checked_add(self.slide)?;
        let ptr = usize::try_from(runtime).ok()? as *const u8;
        // SAFETY: `runtime` 指向自身主镜像 __LINKEDIT 中经校验的文件区间：
        // 数据长度在 0 < size <= 16 MiB 上限内，文件范围完整落在 __LINKEDIT
        // 的 [fileoff, fileoff+filesize] 内，段保护位包含可读；dyld 映射在
        // 进程生命周期内保持有效且只读，`from_raw_parts` 的对齐/大小约束满足。
        let data = unsafe { core::slice::from_raw_parts(ptr, data_size) };
        macho::decode_function_starts(data, text.vmaddr, text.vmsize)
    }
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
    // （64 位头 32 字节、32 位头 28 字节且后接 load command）。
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

/// 当前目标架构。
#[cfg(target_os = "macos")]
#[poly]
fn current_arch() -> Option<super::contracts::Arch> {
    use super::contracts::Arch;
    #[cfg(target_arch = "aarch64")]
    let arch = Some(Arch::Aarch64);
    #[cfg(target_arch = "x86_64")]
    let arch = Some(Arch::X86_64);
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let arch = None;
    arch
}

/// 将已解析代码节换算为可扫描的运行期地址与长度。
#[cfg(target_os = "macos")]
#[poly]
fn section_memory_range(own: &OwnImage, section: &macho::Section) -> Option<(usize, usize)> {
    if !section.is_code() || section.size == 0 {
        return None;
    }
    let (runtime, size) = own.image.section_runtime_range(own.slide, section)?;
    let size = usize::try_from(size).ok()?;
    if size == 0 || size > MAX_SECTION_SCAN_LEN {
        return None;
    }
    let addr = usize::try_from(runtime).ok()?;
    addr.checked_add(size)?;
    Some((addr, size))
}

/// 执行断点扫描；`Some(true)` 表示通过，`Some(false)` 表示命中风险。
#[cfg(target_os = "macos")]
#[poly]
fn macos_breakpoints() -> Option<bool> {
    use super::contracts::Arch;

    let own = own_image()?;
    let arch = current_arch()?;
    match arch {
        Arch::Aarch64 | Arch::Arm => {
            let mut scanned = 0usize;
            for section in &own.image.sections {
                if !section.is_code() || section.size == 0 {
                    continue;
                }
                let (addr, len) = section_memory_range(&own, section)?;
                let ptr = addr as *const u8;
                // SAFETY: `addr..addr+len` 属于自身主镜像的可执行代码节，已通过
                // 段范围、可读保护位与 64 MiB 上限校验；映射在进程生命周期内
                // 只读且保持有效，`len` 满足 slice 长度约束。
                let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
                if breakpoint::find_breakpoint(bytes, arch).is_some() {
                    return Some(false);
                }
                scanned = scanned.checked_add(1)?;
            }
            if scanned == 0 { None } else { Some(true) }
        }
        Arch::X86 | Arch::X86_64 => {
            let starts = own.function_starts()?;
            if starts.is_empty() {
                return None;
            }
            let mut checked = 0usize;
            for start in starts {
                let Some(section) = own.image.section_containing(start) else {
                    continue;
                };
                if !section.is_code() {
                    continue;
                }
                let _ = own.image.section_runtime_range(own.slide, section)?;
                let section_end = section.addr.checked_add(section.size)?;
                if start < section.addr || start >= section_end {
                    continue;
                }
                let remaining = section_end.checked_sub(start)?;
                let len = usize::try_from(remaining.min(4)).ok()?;
                if len == 0 {
                    continue;
                }
                let runtime = start.checked_add(own.slide)?;
                let ptr = usize::try_from(runtime).ok()? as *const u8;
                // SAFETY: `runtime` 是主镜像代码节内已校验函数入口的运行期地址，
                // 读取长度 `len <= 4` 且不超过节末尾；代码映射只读有效。
                let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
                if breakpoint::entry_has_breakpoint(bytes, arch) {
                    return Some(false);
                }
                checked = checked.checked_add(1)?;
            }
            if checked == 0 { None } else { Some(true) }
        }
        Arch::Thumb | Arch::Unknown => None,
    }
}

#[cfg(not(target_os = "macos"))]
#[poly]
fn macos_breakpoints() -> Option<bool> {
    None
}

/// 执行 ARM64 trampoline 扫描；`Some(true)` 表示通过，`Some(false)` 表示命中风险。
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[poly]
fn macos_trampolines() -> Option<bool> {
    let own = own_image()?;
    let starts = own.function_starts()?;
    if starts.is_empty() {
        return None;
    }
    let mut checked = 0usize;
    for start in starts {
        let Some(section) = own.image.section_containing(start) else {
            continue;
        };
        if !section.is_code() || trampoline::is_stub_section(section.sectname_bytes()) {
            continue;
        }
        let _ = own.image.section_runtime_range(own.slide, section)?;
        let section_end = section.addr.checked_add(section.size)?;
        if start < section.addr || start >= section_end {
            continue;
        }
        let remaining = section_end.checked_sub(start)?;
        let len = usize::try_from(remaining.min(16)).ok()?;
        if len < 4 {
            continue;
        }
        let runtime = start.checked_add(own.slide)?;
        let ptr = usize::try_from(runtime).ok()? as *const u8;
        // SAFETY: `runtime` 位于主镜像自身可执行代码节内，已通过段范围与可读
        // 保护位校验；读取窗口不超过节末尾且 `len <= 16`，代码映射只读有效。
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        if trampoline::decode_trampoline(bytes).is_some() {
            return Some(false);
        }
        checked = checked.checked_add(1)?;
    }
    if checked == 0 { None } else { Some(true) }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[poly]
fn macos_trampolines() -> Option<bool> {
    None
}

/// 读取 dyld 提供的 NUL 结尾镜像路径（有界）。
#[cfg(target_os = "macos")]
///
/// # Safety
///
/// `ptr` 必须为空或指向 dyld 返回的、在进程生命周期内有效且以 NUL 结尾的
/// C 字符串；函数最多读取 [`dyld::MAX_IMAGE_PATH_LEN`] 字节。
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
        // SAFETY: `index < count`，`_dyld_get_image_name` 返回对应镜像的路径
        // 指针或空指针。
        let name_ptr = unsafe { name_fn(index) };
        // SAFETY: dyld 返回的路径指针要么为空，要么指向进程生命周期内有效的
        // NUL 结尾字符串。
        let path = unsafe { read_image_path(name_ptr) }?;
        // index 0 为自身主镜像；其路径可能位于临时构建目录，不据此判风险。
        if index != 0 && dyld::is_suspicious_image_path(&path) {
            return Some(false);
        }
        checked = checked.checked_add(1)?;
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

/// 扫描自身 VM 区域并判定是否存在可疑匿名 RWX。
#[cfg(target_os = "macos")]
#[poly]
fn macos_anon_rwx() -> Option<bool> {
    Some(!rwx::risk_in_self_rwx()?)
}

#[cfg(not(target_os = "macos"))]
#[poly]
fn macos_anon_rwx() -> Option<bool> {
    None
}

/// 把三态判定编码为不透明谓词令牌。
#[poly]
fn encode(decision: Option<bool>) -> Option<u64> {
    decision.map(crate::step_token)
}

/// 扫描自身可执行段 / 函数入口的断点指令（ARM64 `BRK #0`、ARMv7 `BKPT`、
/// x86/x64 `INT3`）。
///
/// 返回 `Some(token)` 时，校验为 `true` 表示未发现断点、`false` 表示命中风险；
/// 非 macOS、无法解析自身 Mach-O、缺少 `LC_FUNCTION_STARTS`（x86/x64）或没有
/// 可扫描代码节时返回 `None`。误报边界见[模块文档](self)。
#[poly]
pub fn breakpoints() -> Option<u64> {
    encode(macos_breakpoints())
}

/// 扫描自身 AArch64 函数入口的 trampoline 模式。
///
/// 识别 `LDR X16/X17,#8 + BR/RET`、`ADRP+ADD+BR`、ARM32 `LDR PC,[PC,#-4]` 与
/// `B imm26`；排除 `__stubs` 等桩节。返回 `Some(token)` 时校验为 `true` 表示
/// 未发现、`false` 表示命中风险；非 AArch64 macOS、无法解析自身镜像 / 函数
/// 起始表或没有可检查入口时返回 `None`。误报边界见[模块文档](self)。
#[poly]
pub fn trampolines() -> Option<u64> {
    encode(macos_trampolines())
}

/// 枚举 dyld 已加载镜像并检查异常路径 / 关键词。
///
/// 跳过主镜像（index 0），检查其余镜像路径是否位于临时目录 / `/dev/fd/` 或包含
/// 已知 hook / 注入框架关键词（详见 [`dyld::is_suspicious_image_path`]）。不检查
/// `DYLD_INSERT_LIBRARIES`（由 `detect::dbg::env` 负责）。返回 `Some(token)` 时
/// 校验为 `true` 表示未发现可疑镜像、`false` 表示命中风险；非 macOS、符号解析
/// 失败或路径不可读返回 `None`。
#[poly]
pub fn dyld_images() -> Option<u64> {
    encode(macos_dyld_images())
}

/// 读取 `csops(CS_OPS_STATUS)` 并检查 `CS_DEBUGGED` / `CS_VALID`。
///
/// `CS_DEBUGGED` 置位或 `CS_VALID` 未置位判风险；`CS_ADHOC` 不单独判风险。
/// 返回 `Some(token)` 时校验为 `true` 表示通过、`false` 表示风险；非 macOS 或
/// 查询失败返回 `None`。
#[poly]
pub fn csops_status() -> Option<u64> {
    encode(macos_csops_status())
}

/// 扫描自身 VM 区域，检测缺少 JIT / TPRO 标志的 RWX 区域。
///
/// 返回 `Some(token)` 时校验为 `true` 表示未发现、`false` 表示命中风险；非
/// macOS、符号解析失败、区域遍历失败或信息不足返回 `None`。误报边界见
/// [模块文档](self)。
#[poly]
pub fn anon_rwx() -> Option<u64> {
    encode(macos_anon_rwx())
}

/// 执行一轮 macOS hook 探针并返回聚合令牌。
///
/// 依次运行 [`breakpoints`]、[`trampolines`]、[`dyld_images`]、[`csops_status`]
/// 与 [`anon_rwx`]，把所有可判定结果按逻辑与合并（任一命中风险则整体为
/// `false`）；全部不可判定或非 macOS 平台返回 `None`。参数 `n` 当前忽略，
/// 保留用于与其它平台聚合接口保持一致。
#[must_use]
#[poly]
pub fn check(n: u8) -> Option<u64> {
    let _ = n;
    let probes: [fn() -> Option<u64>; 5] = [
        breakpoints,
        trampolines,
        dyld_images,
        csops_status,
        anon_rwx,
    ];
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
        for token in [
            breakpoints(),
            trampolines(),
            dyld_images(),
            csops_status(),
            anon_rwx(),
            check(3),
        ]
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
        assert!(breakpoints().is_none());
        assert!(trampolines().is_none());
        assert!(dyld_images().is_none());
        assert!(csops_status().is_none());
        assert!(anon_rwx().is_none());
        assert!(check(3).is_none());
    }
}
