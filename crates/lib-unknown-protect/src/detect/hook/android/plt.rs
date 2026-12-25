//! PLT/GOT 三重校验（跨 so 槽一致、DT_SYMTAB 自解对照、模块归属）。
//!
//! Android linker namespace 会让平台 libc / APEX 模块解析到与 app 不同的符号
//! 实例，因此默认策略仅检查 app / 第三方共享库，跳过 `/system`、`/apex`、
//! `/vendor` 等平台命名空间；同时保留 [`plt_got_with_policy`] 开关。
//!
//! 纯规则函数（[`classify_module_namespace`]、[`resolve_d_ptr`]、
//! [`validate_symbol_slots`]）不依赖任何 ELF 解析，可用合成数据直接测试。
//! 真实探测自包含读取模块 ELF 动态表与 GOT 槽；所有解析失败、受限映射或
//! 歧义符号均保守跳过，只有获得确定结论时才返回令牌。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use lib_unknown_hide::hide_bytes;

use super::super::contracts::{Arch, MemoryRegion};

/// 模块所属的 Android 链接命名空间分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleNamespace {
    /// 应用安装目录（`/data/app`、`/data/user`、`/data/data` 等）。
    App,
    /// 第三方路径（`/data/local/tmp`、`/tmp`、`/mnt` 等非平台路径）。
    ThirdParty,
    /// 平台分区（`/system`、`/system_ext`、`/product`、`/usr` 等）。
    Platform,
    /// 供应商分区（`/vendor`、`/odm`）。
    Vendor,
    /// APEX 模块（`/apex`、`/system/apex`）。
    Apex,
    /// 无法分类（伪路径 / 空路径 / 相对路径）。
    Unknown,
}

/// PLT/GOT 校验的命名空间策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespacePolicy {
    /// 默认：仅检查 app 与第三方共享库，跳过平台 libc / APEX / vendor 模块，
    /// 避免 Android linker namespace 合法解析差异造成误报。
    AppAndThirdPartyOnly,
    /// 检查所有有路径的模块（可能因平台 namespace 差异产生误报）。
    All,
}

/// 动态段 `d_ptr` 地址语义。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DPtrSemantics {
    /// 已重定位的绝对地址（glibc 风格）。
    Absolute,
    /// 相对加载基址的偏移（Android bionic linker 常见语义）。
    RelativeToBase,
    /// 启发式推断：`load_bias` 非零且原始值不小于基址时视为绝对地址，
    /// 否则按相对偏移处理。仅用于诊断，正式校验应显式指定语义。
    Auto,
}

/// 单个模块对同一符号的 GOT/PLT 槽观测值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotObservation {
    /// 由定义模块 `DT_SYMTAB` 自解得到的预期目标地址。
    pub expected: usize,
    /// 从调用模块 GOT/PLT 槽实际读取到的目标地址。
    pub observed: usize,
    /// 目标地址是否位于预期定义模块的映射区间内（函数符号要求可执行映射）。
    pub target_owned: bool,
}

/// 把路径分类为 Android 链接命名空间。
///
/// 忽略尾部 ` (deleted)`；路径按原样精确比较（Android 路径区分大小写）。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn classify_module_namespace(path: &str) -> ModuleNamespace {
    let suffix = hide_bytes!(b" (deleted)");
    let trimmed = path.trim();
    let stripped = match trimmed.as_bytes().strip_suffix(&suffix[..]) {
        Some(rest) => &trimmed[..rest.len()],
        None => trimmed,
    };
    if stripped.is_empty() || stripped.starts_with('[') || !stripped.starts_with('/') {
        return ModuleNamespace::Unknown;
    }
    let apex = hide_bytes!(b"/apex/");
    let system_apex = hide_bytes!(b"/system/apex/");
    if stripped.as_bytes().starts_with(&apex) || stripped.as_bytes().starts_with(&system_apex) {
        return ModuleNamespace::Apex;
    }
    let bytes = stripped.as_bytes();
    // vendor / odm 单独判定为 Vendor；其余平台前缀为 Platform。
    let vendor: [&[u8]; 2] = [&hide_bytes!(b"/vendor/")[..], &hide_bytes!(b"/odm/")[..]];
    if vendor.iter().any(|prefix| bytes.starts_with(prefix)) {
        return ModuleNamespace::Vendor;
    }
    let platform: [&[u8]; 13] = [
        &hide_bytes!(b"/system/")[..],
        &hide_bytes!(b"/system_ext/")[..],
        &hide_bytes!(b"/product/")[..],
        &hide_bytes!(b"/usr/")[..],
        &hide_bytes!(b"/lib/")[..],
        &hide_bytes!(b"/lib64/")[..],
        &hide_bytes!(b"/lib32/")[..],
        &hide_bytes!(b"/bin/")[..],
        &hide_bytes!(b"/sbin/")[..],
        &hide_bytes!(b"/etc/")[..],
        &hide_bytes!(b"/opt/")[..],
        &hide_bytes!(b"/apex")[..],
        &hide_bytes!(b"/linkerconfig/")[..],
    ];
    if platform.iter().any(|prefix| bytes.starts_with(prefix)) {
        return ModuleNamespace::Platform;
    }
    let app: [&[u8]; 5] = [
        &hide_bytes!(b"/data/app/")[..],
        &hide_bytes!(b"/data/user/")[..],
        &hide_bytes!(b"/data/user_de/")[..],
        &hide_bytes!(b"/data/data/")[..],
        &hide_bytes!(b"/mnt/expand/")[..],
    ];
    if app.iter().any(|prefix| bytes.starts_with(prefix)) {
        return ModuleNamespace::App;
    }
    ModuleNamespace::ThirdParty
}

/// 命名空间是否在策略检查范围内。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn namespace_in_scope(namespace: ModuleNamespace, policy: NamespacePolicy) -> bool {
    match policy {
        NamespacePolicy::All => true,
        NamespacePolicy::AppAndThirdPartyOnly => matches!(
            namespace,
            ModuleNamespace::App | ModuleNamespace::ThirdParty
        ),
    }
}

/// 按指定语义解析动态段 `d_ptr`（如 `DT_SYMTAB` / `DT_STRTAB` / `DT_RELA`）。
///
/// Android linker 常把 `d_ptr` 保存为相对加载基址的偏移，因此
/// [`DPtrSemantics::RelativeToBase`] 做 `load_bias + raw` 并检查溢出。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn resolve_d_ptr(raw: u64, load_bias: usize, semantics: DPtrSemantics) -> Option<usize> {
    let raw = usize::try_from(raw).ok()?;
    match semantics {
        DPtrSemantics::Absolute => Some(raw),
        DPtrSemantics::RelativeToBase => load_bias.checked_add(raw),
        DPtrSemantics::Auto => {
            if load_bias != 0 && raw >= load_bias {
                Some(raw)
            } else {
                load_bias.checked_add(raw)
            }
        }
    }
}

/// 规范化代码指针（ARM / Thumb 清除最低位 Thumb 标记）。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn normalize_code_pointer(addr: usize, arch: Arch) -> usize {
    match arch {
        Arch::Arm | Arch::Thumb => addr & !1,
        Arch::X86 | Arch::X86_64 | Arch::Aarch64 | Arch::Unknown => addr,
    }
}

/// 对同一符号跨模块的全部槽观测执行三重校验。
///
/// 三重条件：
/// 1. 跨 so 槽一致：所有模块观测到的目标地址（规范化后）相同；
/// 2. DT_SYMTAB 自解对照：每个槽的 `observed == expected`；
/// 3. 模块归属：每个槽的 `target_owned` 为真。
///
/// `expected` 或 `observed` 为 `0` 的槽视为无法判定并跳过；所有槽均无法判定或
/// 切片为空时返回 `None`。任一确定条件违反返回 `Some(false)`，全部一致返回
/// `Some(true)`。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn validate_symbol_slots(slots: &[SlotObservation], arch: Arch) -> Option<bool> {
    let mut first_observed: Option<usize> = None;
    let mut checked = 0usize;
    for slot in slots {
        let expected = normalize_code_pointer(slot.expected, arch);
        let observed = normalize_code_pointer(slot.observed, arch);
        if expected == 0 || observed == 0 {
            continue;
        }
        checked += 1;
        // DT_SYMTAB 自解对照。
        if observed != expected {
            return Some(false);
        }
        // 模块归属。
        if !slot.target_owned {
            return Some(false);
        }
        // 跨 so 槽一致。
        match first_observed {
            None => first_observed = Some(observed),
            Some(first) if first != observed => return Some(false),
            Some(_) => {}
        }
    }
    if checked == 0 { None } else { Some(true) }
}

/// 使用默认策略（仅 app / 第三方 so）执行 PLT/GOT 三重校验。
///
/// 仅 Linux / Android 目标执行真实读取，其它目标返回 `None`。无法获取完整
/// maps、无可检查模块、没有任何可判定槽或存在解析/读取失败且未发现风险时
/// 返回 `None`（无法判定）。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn plt_got() -> Option<u64> {
    plt_got_with_policy(NamespacePolicy::AppAndThirdPartyOnly)
}

/// 使用指定命名空间策略执行 PLT/GOT 三重校验。
///
/// [`NamespacePolicy::AppAndThirdPartyOnly`] 跳过平台 libc / APEX / vendor
/// 模块以避免 Android linker namespace 合法差异误报；
/// [`NamespacePolicy::All`] 检查所有可读模块。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn plt_got_with_policy(policy: NamespacePolicy) -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        runtime::plt_got(policy)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = policy;
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime {
    use super::super::{elf, maps, sys};
    use super::*;

    /// 单个模块文件读取上限（32 MiB）。
    const MAX_MODULE_FILE: usize = 32 * 1024 * 1024;
    /// 单次最多检查的候选模块数。
    const MAX_CANDIDATES: usize = 32;

    /// 已解析模块上下文。
    struct ParsedModule {
        path: String,
        load_bias: usize,
        image: elf::ModuleImage,
    }

    /// 符号定义记录。
    #[derive(Clone, Copy)]
    struct Definition {
        addr: usize,
        module: usize,
        kind: u8,
    }

    /// 真实探测入口。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn plt_got(policy: NamespacePolicy) -> Option<u64> {
        let scanned = maps::read_self_maps()?;
        if !scanned.complete {
            return None;
        }
        let paths = candidate_paths(&scanned.regions, policy)?;
        if paths.is_empty() {
            return None;
        }
        let (modules, mut all_parsed) = parse_modules(&paths, &scanned.regions);
        if modules.is_empty() {
            return None;
        }
        let arch = modules.iter().find_map(|module| module.image.arch())?;
        let definitions = collect_definitions(&modules)?;
        let mut grouped: BTreeMap<String, Vec<SlotObservation>> = BTreeMap::new();
        for module in &modules {
            match observe_module(module, &modules, &scanned.regions, &definitions, arch) {
                Some(observations) => {
                    for (name, observation) in observations {
                        grouped.entry(name).or_default().push(observation);
                    }
                }
                None => all_parsed = false,
            }
        }
        let mut validated = 0usize;
        for slots in grouped.values() {
            match validate_symbol_slots(slots, arch) {
                Some(false) => return Some(crate::step_token(false)),
                Some(true) => validated += 1,
                None => {}
            }
        }
        if all_parsed && validated > 0 {
            Some(crate::step_token(true))
        } else {
            None
        }
    }

    /// 收集符合策略、可执行且有真实文件路径的模块。
    #[lib_unknown_polymorphism::poly]
    fn candidate_paths(regions: &[MemoryRegion], policy: NamespacePolicy) -> Option<Vec<String>> {
        let memfd = hide_bytes!(b"memfd:");
        let apk = hide_bytes!(b".apk");
        let mut paths = Vec::new();
        for region in regions {
            if !region.perms.exec {
                continue;
            }
            let Some(path) = region.path.as_deref() else {
                continue;
            };
            if !path.starts_with('/') || path.starts_with('[') {
                continue;
            }
            if maps::is_deleted_path(path) {
                continue;
            }
            let base = match path.rfind('/') {
                Some(index) => &path[index + 1..],
                None => path,
            };
            if base.len() >= memfd.len()
                && base.as_bytes()[..memfd.len()].eq_ignore_ascii_case(&memfd[..])
            {
                continue;
            }
            if base.len() >= apk.len()
                && base.as_bytes()[base.len() - apk.len()..].eq_ignore_ascii_case(&apk[..])
            {
                continue;
            }
            let namespace = classify_module_namespace(path);
            if !namespace_in_scope(namespace, policy) {
                continue;
            }
            if !paths.iter().any(|known: &String| known == path) {
                paths.push(String::from(path));
                if paths.len() > MAX_CANDIDATES {
                    return None;
                }
            }
        }
        Some(paths)
    }

    /// 读取并解析候选模块。
    #[lib_unknown_polymorphism::poly]
    fn parse_modules(paths: &[String], regions: &[MemoryRegion]) -> (Vec<ParsedModule>, bool) {
        let mut modules = Vec::new();
        let mut all_ok = true;
        for path in paths {
            let Some(read) = sys::read_path_limited(path, MAX_MODULE_FILE) else {
                all_ok = false;
                continue;
            };
            if !read.complete || read.bytes.is_empty() {
                all_ok = false;
                continue;
            }
            let Some(image) = elf::ModuleImage::parse(read.bytes) else {
                all_ok = false;
                continue;
            };
            if image.arch().is_none() {
                all_ok = false;
                continue;
            }
            let Some(load_bias) = image.load_bias(path, regions) else {
                all_ok = false;
                continue;
            };
            modules.push(ParsedModule {
                path: path.clone(),
                load_bias,
                image,
            });
        }
        (modules, all_ok)
    }

    /// 汇总全部模块导出的动态符号定义。
    #[lib_unknown_polymorphism::poly]
    fn collect_definitions(modules: &[ParsedModule]) -> Option<BTreeMap<String, Vec<Definition>>> {
        let mut definitions: BTreeMap<String, Vec<Definition>> = BTreeMap::new();
        for (module_index, module) in modules.iter().enumerate() {
            let count = module.image.symbol_count()?;
            for index in 1..count {
                let sym = module.image.symbol_at(index)?;
                if sym.st_shndx == 0 || sym.st_shndx == 0xfff1 || sym.st_shndx == 0xfff2 {
                    continue;
                }
                let bind = sym.st_info >> 4;
                if bind != 1 && bind != 2 {
                    continue;
                }
                let kind = sym.st_info & 0x0f;
                if kind == 10 || kind == 6 || sym.st_value == 0 {
                    continue;
                }
                let name = module.image.symbol_name(&sym)?;
                if name.is_empty() {
                    continue;
                }
                let addr = resolve_d_ptr(
                    sym.st_value,
                    module.load_bias,
                    DPtrSemantics::RelativeToBase,
                )?;
                definitions
                    .entry(String::from(name))
                    .or_default()
                    .push(Definition {
                        addr,
                        module: module_index,
                        kind,
                    });
            }
        }
        Some(definitions)
    }

    /// 解析唯一符号定义；多定义或跨模块不同地址视为歧义并跳过。
    #[lib_unknown_polymorphism::poly]
    fn unique_definition(
        definitions: &BTreeMap<String, Vec<Definition>>,
        name: &str,
    ) -> Option<Definition> {
        let entries = definitions.get(name)?;
        let mut chosen: Option<Definition> = None;
        for &entry in entries {
            match chosen {
                None => chosen = Some(entry),
                Some(previous)
                    if previous.addr == entry.addr && previous.module == entry.module => {}
                Some(_) => return None,
            }
        }
        chosen
    }

    /// 观测单个模块的 GOT 槽。
    #[lib_unknown_polymorphism::poly]
    fn observe_module(
        module: &ParsedModule,
        modules: &[ParsedModule],
        regions: &[MemoryRegion],
        definitions: &BTreeMap<String, Vec<Definition>>,
        arch: Arch,
    ) -> Option<Vec<(String, SlotObservation)>> {
        let relocs = module.image.relocations()?;
        let slot_size = module.image.class().word_size();
        let mut observations = Vec::new();
        for reloc in relocs {
            let sym = module.image.symbol_at(reloc.symbol_index)?;
            let bind = sym.st_info >> 4;
            if bind != 1 && bind != 2 {
                continue;
            }
            let kind = sym.st_info & 0x0f;
            if kind == 10 || kind == 6 {
                continue;
            }
            let name = module.image.symbol_name(&sym)?;
            if name.is_empty() {
                continue;
            }
            let Some(definition) = unique_definition(definitions, name) else {
                continue;
            };
            if definition.kind == 10 || definition.kind == 6 {
                continue;
            }
            let expected = definition.addr;
            if expected == 0 {
                continue;
            }
            let slot_addr = resolve_d_ptr(
                reloc.offset,
                module.load_bias,
                DPtrSemantics::RelativeToBase,
            )?;
            if !maps::readable_range(regions, slot_addr, slot_size) {
                continue;
            }
            let observed_raw = read_slot(slot_addr, slot_size)?;
            if observed_raw == 0 {
                continue;
            }
            let observed = normalize_code_pointer(observed_raw, arch);
            let expected = normalize_code_pointer(expected, arch);
            if observed == 0 || expected == 0 {
                continue;
            }
            let Some(def_module) = modules.get(definition.module) else {
                continue;
            };
            let require_exec = definition.kind == 2;
            let target_owned =
                maps::range_in_path(regions, &def_module.path, observed, 1, require_exec);
            observations.push((
                String::from(name),
                SlotObservation {
                    expected,
                    observed,
                    target_owned,
                },
            ));
        }
        Some(observations)
    }

    /// 读取 GOT 槽中的机器字。
    #[lib_unknown_polymorphism::poly]
    fn read_slot(addr: usize, size: usize) -> Option<usize> {
        if size == 8 {
            let ptr = addr as *const u64;
            // SAFETY: 调用方已通过 `/proc/self/maps` 确认 `[addr, addr+8)` 位于可读
            // 映射内；`read_unaligned` 不要求指针对齐且仅在调用期间读取一次。
            let value = unsafe { ptr.read_unaligned() };
            usize::try_from(value).ok()
        } else if size == 4 {
            let ptr = addr as *const u32;
            // SAFETY: 调用方已通过 `/proc/self/maps` 确认 `[addr, addr+4)` 位于可读
            // 映射内；`read_unaligned` 不要求指针对齐且仅在调用期间读取一次。
            let value = unsafe { ptr.read_unaligned() };
            usize::try_from(value).ok()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_classification_covers_android_partitions() {
        assert_eq!(
            classify_module_namespace("/system/lib64/libc.so"),
            ModuleNamespace::Platform
        );
        assert_eq!(
            classify_module_namespace("/system/apex/com.android.runtime/lib64/libc.so"),
            ModuleNamespace::Apex
        );
        assert_eq!(
            classify_module_namespace("/apex/com.android.runtime/lib64/libc.so"),
            ModuleNamespace::Apex
        );
        assert_eq!(
            classify_module_namespace("/vendor/lib64/libfoo.so"),
            ModuleNamespace::Vendor
        );
        assert_eq!(
            classify_module_namespace("/odm/lib64/libfoo.so"),
            ModuleNamespace::Vendor
        );
        assert_eq!(
            classify_module_namespace("/data/app/~~x/com.example/lib/arm64/libapp.so"),
            ModuleNamespace::App
        );
        assert_eq!(
            classify_module_namespace("/data/local/tmp/libinject.so"),
            ModuleNamespace::ThirdParty
        );
        assert_eq!(
            classify_module_namespace("/data/local/tmp/libevil.so (deleted)"),
            ModuleNamespace::ThirdParty
        );
        assert_eq!(
            classify_module_namespace("[anon:dalvik-main space]"),
            ModuleNamespace::Unknown
        );
    }

    #[test]
    fn default_policy_skips_platform_and_keeps_app_third_party() {
        for namespace in [
            ModuleNamespace::Platform,
            ModuleNamespace::Vendor,
            ModuleNamespace::Apex,
            ModuleNamespace::Unknown,
        ] {
            assert!(!namespace_in_scope(
                namespace,
                NamespacePolicy::AppAndThirdPartyOnly
            ));
            assert!(namespace_in_scope(namespace, NamespacePolicy::All));
        }
        for namespace in [ModuleNamespace::App, ModuleNamespace::ThirdParty] {
            assert!(namespace_in_scope(
                namespace,
                NamespacePolicy::AppAndThirdPartyOnly
            ));
            assert!(namespace_in_scope(namespace, NamespacePolicy::All));
        }
    }

    #[test]
    fn d_ptr_relative_and_absolute_semantics() {
        assert_eq!(
            resolve_d_ptr(0x1234, 0x7000_0000, DPtrSemantics::RelativeToBase),
            Some(0x7000_1234)
        );
        assert_eq!(
            resolve_d_ptr(0x7000_1234, 0x7000_0000, DPtrSemantics::Absolute),
            Some(0x7000_1234)
        );
        assert_eq!(
            resolve_d_ptr(0x1234, 0x7000_0000, DPtrSemantics::Auto),
            Some(0x7000_1234)
        );
        assert_eq!(
            resolve_d_ptr(0x7000_1234, 0x7000_0000, DPtrSemantics::Auto),
            Some(0x7000_1234)
        );
        assert_eq!(
            resolve_d_ptr(0x1234, 0, DPtrSemantics::RelativeToBase),
            Some(0x1234)
        );
        assert_eq!(
            resolve_d_ptr(u64::MAX, 0x1000, DPtrSemantics::RelativeToBase),
            None
        );
        assert_eq!(
            resolve_d_ptr(u64::MAX, 0x1000, DPtrSemantics::Absolute),
            usize::try_from(u64::MAX).ok()
        );
    }

    #[test]
    fn triple_validation_accepts_consistent_slots() {
        let slots = [
            SlotObservation {
                expected: 0x1000,
                observed: 0x1000,
                target_owned: true,
            },
            SlotObservation {
                expected: 0x1000,
                observed: 0x1000,
                target_owned: true,
            },
        ];
        assert_eq!(validate_symbol_slots(&slots, Arch::Aarch64), Some(true));
    }

    #[test]
    fn triple_validation_rejects_each_violation() {
        // DT_SYMTAB 自解不一致。
        let mismatch = [SlotObservation {
            expected: 0x1000,
            observed: 0x2000,
            target_owned: true,
        }];
        assert_eq!(validate_symbol_slots(&mismatch, Arch::Aarch64), Some(false));

        // 模块归属失败。
        let not_owned = [SlotObservation {
            expected: 0x1000,
            observed: 0x1000,
            target_owned: false,
        }];
        assert_eq!(
            validate_symbol_slots(&not_owned, Arch::Aarch64),
            Some(false)
        );

        // 跨 so 槽不一致（各自都自洽）。
        let cross_mismatch = [
            SlotObservation {
                expected: 0x1000,
                observed: 0x1000,
                target_owned: true,
            },
            SlotObservation {
                expected: 0x2000,
                observed: 0x2000,
                target_owned: true,
            },
        ];
        assert_eq!(
            validate_symbol_slots(&cross_mismatch, Arch::Aarch64),
            Some(false)
        );
    }

    #[test]
    fn triple_validation_skips_undecidable_and_normalizes_thumb_bit() {
        let empty: [SlotObservation; 0] = [];
        assert_eq!(validate_symbol_slots(&empty, Arch::Aarch64), None);

        let zero = [SlotObservation {
            expected: 0,
            observed: 0x1000,
            target_owned: true,
        }];
        assert_eq!(validate_symbol_slots(&zero, Arch::Aarch64), None);

        let thumb = [
            SlotObservation {
                expected: 0x1001,
                observed: 0x1001,
                target_owned: true,
            },
            SlotObservation {
                expected: 0x1000,
                observed: 0x1001,
                target_owned: true,
            },
        ];
        assert_eq!(validate_symbol_slots(&thumb, Arch::Thumb), Some(true));
        assert_eq!(normalize_code_pointer(0x1001, Arch::Arm), 0x1000);
        assert_eq!(normalize_code_pointer(0x1001, Arch::Aarch64), 0x1001);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn runtime_plt_got_returns_verifiable_token_or_none() {
        use lib_unknown_opaque::verify;

        if let Some(token) = plt_got() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = plt_got_with_policy(NamespacePolicy::All) {
            assert!(verify(token).is_ok());
        }
    }
}
