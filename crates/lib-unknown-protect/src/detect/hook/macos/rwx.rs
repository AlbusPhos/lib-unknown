//! 自身 VM 区域扫描：匿名 RWX（可读 + 可写 + 可执行）区域检测。
//!
//! macOS 侧通过 `resolve_now` 解析 `vm_region_recurse_64` 与 `mach_task_self_`，
//! 遍历自身 VM 区域并对 `vm_region_submap_info_64` 的 protection 与 flags 做
//! 判断。纯函数 [`parse_submap_info`] / [`is_suspicious_region`] 可在其它平台
//! 单测。
//!
//! 误报 / 漏报边界：
//!
//! - Mach VM API 不提供区域路径；本实现把任何 `R|W|X` 叶子区域视为可疑，
//!   而不是严格区分匿名与文件映射；
//! - 带 `VM_REGION_FLAG_JIT_ENABLED` 或 `VM_REGION_FLAG_TPRO_ENABLED` 的区域
//!   按 JIT / 翻译代码合法区域过滤；旧系统未置位的 JIT 区域可能误报；
//! - submap 会按 nesting depth 下钻，超过深度上限或返回信息不足 16 个
//!   `natural_t` 时返回 `None`（无法判定），不猜测其保护属性；
//! - 调用失败、区域数量/迭代超限或地址回绕返回 `None`。

use lib_unknown_polymorphism::poly;

/// `VM_PROT_READ`。
pub const VM_PROT_READ: u32 = 0x1;
/// `VM_PROT_WRITE`。
pub const VM_PROT_WRITE: u32 = 0x2;
/// `VM_PROT_EXECUTE`。
pub const VM_PROT_EXECUTE: u32 = 0x4;

/// `vm_region_submap_info_64` 最新版本（V2）的 `natural_t` 数量。
pub const VM_REGION_SUBMAP_INFO_WORDS: usize = 19;
/// 解析 protection / flags 所需的最小 `natural_t` 数量（V0，含 flags）。
pub const VM_REGION_SUBMAP_INFO_MIN_WORDS: usize = 16;

/// `VM_REGION_FLAG_JIT_ENABLED`：区域属于 MAP_JIT。
pub const VM_REGION_FLAG_JIT_ENABLED: u16 = 0x1;
/// `VM_REGION_FLAG_TPRO_ENABLED`：区域属于翻译代码（如 Rosetta）。
pub const VM_REGION_FLAG_TPRO_ENABLED: u16 = 0x2;

/// `KERN_SUCCESS`。
pub const KERN_SUCCESS: i32 = 0;
/// `KERN_INVALID_ADDRESS`（区域遍历正常结束）。
pub const KERN_INVALID_ADDRESS: i32 = 1;

/// 允许下钻的最大 submap nesting depth。
pub const MAX_SUBMAP_DEPTH: u32 = 16;
/// 允许的最大区域查询迭代次数（防御异常地址空间导致死循环）。
pub const MAX_REGION_ITERATIONS: usize = 1_000_000;

/// 从 `vm_region_submap_info_64` 原始字中解析出的关键字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    /// 当前保护位（`VM_PROT_*` 位组合）。
    pub protection: u32,
    /// 最大保护位。
    pub max_protection: u32,
    /// 是否为 submap（需要加深 nesting depth 继续下钻）。
    pub is_submap: bool,
    /// 区域标志（`VM_REGION_FLAG_*`）。
    pub flags: u16,
}

/// 从 `vm_region_submap_info_64` 原始 `natural_t` 数组解析关键字段。
///
/// 需要至少 [`VM_REGION_SUBMAP_INFO_MIN_WORDS`] 个字：
/// `protection` 位于字 0，`max_protection` 位于字 1，`is_submap` 位于字 12，
/// `flags` 位于字 15 的高 16 位（低 16 位为 `user_wired_count`）。
/// 长度不足返回 `None`。
#[must_use]
#[poly]
pub fn parse_submap_info(words: &[u32]) -> Option<RegionInfo> {
    if words.len() < VM_REGION_SUBMAP_INFO_MIN_WORDS {
        return None;
    }
    let protection = *words.first()?;
    let max_protection = *words.get(1)?;
    let is_submap = *words.get(12)? != 0;
    let flags_word = *words.get(15)?;
    let flags = (flags_word >> 16) as u16;
    Some(RegionInfo {
        protection,
        max_protection,
        is_submap,
        flags,
    })
}

/// 判断保护位是否同时具备读、写、执行。
#[must_use]
#[poly]
pub fn is_rwx(protection: u32) -> bool {
    protection & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)
        == (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)
}

/// 判断一个叶子区域是否应判为可疑 RWX。
///
/// submap 本身不算叶子（由调用方下钻）；带 JIT / TPRO 标志的区域按合法
/// 运行时过滤；其余 `R|W|X` 区域返回 `true`。
#[must_use]
#[poly]
pub fn is_suspicious_region(info: &RegionInfo) -> bool {
    if info.is_submap || !is_rwx(info.protection) {
        return false;
    }
    info.flags & (VM_REGION_FLAG_JIT_ENABLED | VM_REGION_FLAG_TPRO_ENABLED) == 0
}

/// 扫描当前进程的 VM 区域，返回 `Some(true)` 表示发现可疑 RWX 区域，
/// `Some(false)` 表示完整遍历后未发现，`None` 表示无法判定。
#[cfg(target_os = "macos")]
#[poly]
pub(crate) fn risk_in_self_rwx() -> Option<bool> {
    type MachTaskSelfPtr = *const u32;
    type VmRegionRecurse64Fn =
        unsafe extern "C" fn(u32, *mut u64, *mut u64, *mut u32, *mut i32, *mut u32) -> i32;

    // SAFETY: `resolve_now` 仅在已加载镜像中查找导出符号；`mach_task_self_` 是
    // libSystem 导出的 `mach_port_t` 全局变量，返回其地址。
    let task_ptr =
        unsafe { lib_unknown_sys::resolve::resolve_now::<MachTaskSelfPtr>(c"mach_task_self_") }?;
    if task_ptr.is_null() {
        return None;
    }
    // SAFETY: `task_ptr` 指向 dyld/libSystem 初始化的有效 `mach_port_t` 全局变量，
    // 进程生命周期内保持有效且只读。
    let task = unsafe { *task_ptr };
    if task == 0 {
        return None;
    }

    // SAFETY: `resolve_now` 仅返回已加载 libSystem 的导出函数地址；
    // `vm_region_recurse_64` 的 C ABI 与 `VmRegionRecurse64Fn` 一致。
    let recurse = unsafe {
        lib_unknown_sys::resolve::resolve_now::<VmRegionRecurse64Fn>(c"vm_region_recurse_64")
    }?;

    let mut address: u64 = 0;
    let mut depth: u32 = 0;
    let mut iterations = 0usize;
    let mut scanned_leaf = false;

    loop {
        if iterations >= MAX_REGION_ITERATIONS {
            return None;
        }
        iterations = iterations.checked_add(1)?;

        let mut size: u64 = 0;
        let mut info = [0u32; VM_REGION_SUBMAP_INFO_WORDS];
        let mut count: u32 = VM_REGION_SUBMAP_INFO_WORDS as u32;
        // SAFETY: `recurse` 为已解析的 `vm_region_recurse_64`；`task` 为当前任务
        // 有效端口名；`address`/`size`/`depth`/`count` 与 `info` 均为栈上有效
        // 可写对象，`info` 长度等于传入的 `count`（19 个字），内核最多写入
        // `count` 个字；`info` 以 `i32*` 传入但底层为 32 位自然数数组。
        let kr = unsafe {
            recurse(
                task,
                core::ptr::from_mut(&mut address),
                core::ptr::from_mut(&mut size),
                core::ptr::from_mut(&mut depth),
                info.as_mut_ptr().cast::<i32>(),
                core::ptr::from_mut(&mut count),
            )
        };

        if kr == KERN_INVALID_ADDRESS {
            return if scanned_leaf { Some(false) } else { None };
        }
        if kr != KERN_SUCCESS || count < VM_REGION_SUBMAP_INFO_MIN_WORDS as u32 {
            return None;
        }
        let region = parse_submap_info(&info)?;
        if region.is_submap {
            depth = depth.checked_add(1)?;
            if depth > MAX_SUBMAP_DEPTH {
                return None;
            }
            continue;
        }
        scanned_leaf = true;
        if is_suspicious_region(&region) {
            return Some(true);
        }
        if size == 0 {
            return None;
        }
        address = address.checked_add(size)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info_words(
        protection: u32,
        is_submap: bool,
        flags: u16,
    ) -> [u32; VM_REGION_SUBMAP_INFO_WORDS] {
        let mut words = [0u32; VM_REGION_SUBMAP_INFO_WORDS];
        words[0] = protection;
        words[1] = protection;
        words[12] = u32::from(is_submap);
        // user_wired_count 在低 16 位，flags 在高 16 位。
        words[15] = u32::from(flags) << 16;
        words
    }

    #[test]
    fn parses_submap_info_fields() {
        let words = info_words(
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            false,
            VM_REGION_FLAG_JIT_ENABLED,
        );
        let info = parse_submap_info(&words).unwrap();
        assert_eq!(
            info.protection,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE
        );
        assert!(!info.is_submap);
        assert_eq!(info.flags, VM_REGION_FLAG_JIT_ENABLED);

        let submap = info_words(VM_PROT_READ, true, 0);
        let info = parse_submap_info(&submap).unwrap();
        assert!(info.is_submap);
        assert_eq!(info.flags, 0);

        assert!(parse_submap_info(&[0u32; VM_REGION_SUBMAP_INFO_MIN_WORDS - 1]).is_none());
    }

    #[test]
    fn detects_rwx_but_filters_jit_and_tpro() {
        let rwx = RegionInfo {
            protection: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            max_protection: 7,
            is_submap: false,
            flags: 0,
        };
        assert!(is_rwx(rwx.protection));
        assert!(is_suspicious_region(&rwx));

        let mut jit = rwx;
        jit.flags = VM_REGION_FLAG_JIT_ENABLED;
        assert!(!is_suspicious_region(&jit));

        let mut tpro = rwx;
        tpro.flags = VM_REGION_FLAG_TPRO_ENABLED;
        assert!(!is_suspicious_region(&tpro));

        let mut submap = rwx;
        submap.is_submap = true;
        assert!(!is_suspicious_region(&submap));

        let rx = RegionInfo {
            protection: VM_PROT_READ | VM_PROT_EXECUTE,
            flags: 0,
            ..rwx
        };
        assert!(!is_suspicious_region(&rx));

        let rw = RegionInfo {
            protection: VM_PROT_READ | VM_PROT_WRITE,
            ..rwx
        };
        assert!(!is_rwx(rw.protection));
        assert!(!is_suspicious_region(&rw));
    }

    #[test]
    fn parses_flags_from_high_half_only() {
        let mut words = info_words(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, false, 0);
        // 低 16 位的 user_wired_count 不应被解释为 flags。
        words[15] = 0x0000_ffff;
        let info = parse_submap_info(&words).unwrap();
        assert_eq!(info.flags, 0);
        assert!(is_suspicious_region(&info));
    }
}
