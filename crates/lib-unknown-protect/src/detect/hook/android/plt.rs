// SPDX-License-Identifier: MPL-2.0

//! Android PLT/GOT 三重校验。

use lib_unknown_hide::hide_bytes;

use super::super::contracts::Arch;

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
#[lib_unknown_polymorphism::poly]
pub fn normalize_code_pointer(addr: usize, arch: Arch) -> usize {
    match arch {
        Arch::Arm | Arch::Thumb => addr & !1,
        Arch::X86 | Arch::X86_64 | Arch::Aarch64 | Arch::Unknown => addr,
    }
}

/// 对同一符号的槽观测执行跨模块一致、自解对照与模块归属三重校验。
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

/// 使用默认策略（仅 app / 第三方 so）执行 PLT/GOT 校验。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn plt_got() -> Option<u64> {
    plt_got_with_policy(NamespacePolicy::AppAndThirdPartyOnly)
}

/// 使用指定命名空间策略执行 PLT/GOT 校验。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn plt_got_with_policy(policy: NamespacePolicy) -> Option<u64> {
    runtime::plt_got(policy)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime {
    use super::super::maps;
    use super::*;
    use crate::detect::hook::contracts::MemoryRegion;
    use crate::detect::unix_procfs::{FileIdentity, ProcMem};
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;
    use lib_unknown_binfmt::elf::{ElfFile, PF_X, ProgramHeader, RelocKind, VERSYM_HIDDEN};

    /// 单个模块文件读取上限（32 MiB）。
    const MAX_MODULE_FILE: usize = 32 * 1024 * 1024;
    /// 单次最多检查的观察目标模块数。
    const MAX_CANDIDATES: usize = 64;
    /// 单次最多解析的定义模块数。
    const MAX_DEFINITION_MODULES: usize = 128;
    /// 单次解析总字节上限。
    const MAX_TOTAL_ELF_BYTES: usize = 256 * 1024 * 1024;

    /// 已解析模块上下文。
    struct ParsedModule {
        path: String,
        load_bias: usize,
        identity: FileIdentity,
        arch: Arch,
        bytes: Vec<u8>,
        phdrs: Vec<ProgramHeader>,
        has_android_packed_relocations: bool,
    }

    impl ParsedModule {
        #[lib_unknown_polymorphism::poly]
        fn elf(&self) -> Option<ElfFile<'_>> {
            ElfFile::parse(&self.bytes)
        }
    }

    /// 符号定义记录。
    #[derive(Clone, Copy)]
    struct Definition {
        addr: usize,
        module: usize,
        kind: u8,
        version: Option<u16>,
    }

    /// 单模块观测结果与不可判定标记。
    struct ObserveOutcome {
        observations: Vec<(Vec<u8>, SlotObservation)>,
        undecidable: bool,
    }

    #[lib_unknown_polymorphism::poly]
    fn image_arch(image: &ElfFile<'_>) -> Option<Arch> {
        match image.machine() {
            62 => Some(Arch::X86_64),
            183 => Some(Arch::Aarch64),
            40 => Some(Arch::Arm),
            3 => Some(Arch::X86),
            _ => None,
        }
    }

    /// 查找路径对应的唯一映射文件身份；路径缺失或出现多个不同 (dev, inode) 时返回 `None`。
    #[lib_unknown_polymorphism::poly]
    fn path_identity(path: &str, regions: &[MemoryRegion]) -> Option<FileIdentity> {
        let mut identity: Option<FileIdentity> = None;
        for region in regions {
            if region.path.as_deref() != Some(path) {
                continue;
            }
            if region.inode == 0 {
                return None;
            }
            let candidate = FileIdentity {
                dev_major: region.dev_major,
                dev_minor: region.dev_minor,
                inode: region.inode,
            };
            match identity {
                None => identity = Some(candidate),
                Some(existing) if existing == candidate => {}
                Some(_) => return None,
            }
        }
        identity
    }

    /// 用 `lib-unknown-binfmt` 的 ELF 视图计算映射对应的加载基址。
    #[lib_unknown_polymorphism::poly]
    fn load_bias_for_image(
        image: &ElfFile<'_>,
        path: &str,
        identity: FileIdentity,
        regions: &[MemoryRegion],
    ) -> Option<usize> {
        let mut bias: Option<usize> = None;
        for region in regions {
            if region.path.as_deref() != Some(path) {
                continue;
            }
            if !identity.matches_mapping(region.dev_major, region.dev_minor, region.inode) {
                return None;
            }
            let Some(candidate) = image.load_bias_for_region(region.start, region.offset) else {
                continue;
            };
            match bias {
                None => bias = Some(candidate),
                Some(existing) if existing == candidate => {}
                Some(_) => return None,
            }
        }
        bias
    }

    /// 目标地址是否位于定义模块的 `PT_LOAD` 内存范围（含匿名 BSS 尾部）。
    #[lib_unknown_polymorphism::poly]
    fn module_owns_address(module: &ParsedModule, addr: usize, require_exec: bool) -> bool {
        let Ok(addr_u64) = u64::try_from(addr) else {
            return false;
        };
        let Ok(base) = u64::try_from(module.load_bias) else {
            return false;
        };
        module.phdrs.iter().any(|phdr| {
            phdr.p_type == 1
                && phdr.p_memsz != 0
                && (!require_exec || phdr.p_flags & PF_X != 0)
                && base
                    .checked_add(phdr.p_vaddr)
                    .and_then(|start| start.checked_add(phdr.p_memsz).map(|end| (start, end)))
                    .is_some_and(|(start, end)| addr_u64 >= start && addr_u64 < end)
        })
    }

    /// 真实探测入口。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn plt_got(policy: NamespacePolicy) -> Option<u64> {
        let Some(scanned) = maps::read_self_maps() else {
            return maps::core_failure();
        };
        let (obs_paths, obs_truncated) = candidate_paths(&scanned.regions, policy);
        if obs_truncated {
            return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
        }
        if obs_paths.is_empty() {
            return None;
        }
        let (mut all_paths, def_truncated) = definition_paths(&scanned.regions);
        if def_truncated {
            return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
        }
        for path in &obs_paths {
            if !all_paths.iter().any(|known| known == path) {
                if all_paths.len() >= MAX_DEFINITION_MODULES {
                    return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
                }
                all_paths.push(path.clone());
            }
        }
        let (modules, parse_undecidable, parse_truncated) =
            parse_modules(&all_paths, &scanned.regions);
        if parse_truncated {
            return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
        }
        if modules.is_empty() {
            return None;
        }
        let arch = modules.first()?.arch;
        let definitions = collect_definitions(&modules);
        let mem = ProcMem::open_self()?;
        let mut grouped: BTreeMap<Vec<u8>, Vec<SlotObservation>> = BTreeMap::new();
        let mut undecidable = parse_undecidable;
        for module in &modules {
            if !obs_paths.iter().any(|path| path == &module.path) {
                continue;
            }
            let outcome =
                observe_module(module, &modules, &scanned.regions, &definitions, &mem, arch);
            undecidable |= outcome.undecidable;
            for (name, observation) in outcome.observations {
                grouped.entry(name).or_default().push(observation);
            }
        }
        let mut validated = 0usize;
        for slots in grouped.values() {
            match validate_symbol_slots(slots, arch) {
                Some(false) => {
                    return Some(crate::step_token(
                        false,
                        crate::scores::HOOK_ANDROID_PLT_GOT,
                    ));
                }
                Some(true) => validated += 1,
                None => {}
            }
        }
        if validated > 0 && !undecidable {
            Some(crate::step_token(true, crate::scores::HOOK_ANDROID_PLT_GOT))
        } else {
            None
        }
    }

    /// 收集符合策略、可执行且有真实文件路径的观察目标模块。
    ///
    /// 返回 `(paths, truncated)`；超过候选上限时 `truncated = true`（按风险编码）。
    #[lib_unknown_polymorphism::poly]
    fn candidate_paths(regions: &[MemoryRegion], policy: NamespacePolicy) -> (Vec<String>, bool) {
        let memfd = hide_bytes!(b"memfd:");
        let apk = hide_bytes!(b".apk");
        let mut paths = Vec::new();
        let mut truncated = false;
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
                if paths.len() >= MAX_CANDIDATES {
                    truncated = true;
                    break;
                }
                paths.push(String::from(path));
            }
        }
        (paths, truncated)
    }

    /// 收集所有可能提供符号定义的可执行文件模块（用于定义源，独立于观察策略）。
    #[lib_unknown_polymorphism::poly]
    fn definition_paths(regions: &[MemoryRegion]) -> (Vec<String>, bool) {
        let memfd = hide_bytes!(b"memfd:");
        let mut paths = Vec::new();
        let mut truncated = false;
        for region in regions {
            if !region.perms.exec {
                continue;
            }
            let Some(path) = region.path.as_deref() else {
                continue;
            };
            if !path.starts_with('/') || path.starts_with('[') || maps::is_deleted_path(path) {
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
            if paths.iter().any(|known: &String| known == path) {
                continue;
            }
            if paths.len() >= MAX_DEFINITION_MODULES {
                truncated = true;
                break;
            }
            paths.push(String::from(path));
        }
        (paths, truncated)
    }

    /// 读取并解析模块。
    #[lib_unknown_polymorphism::poly]
    fn parse_modules(
        paths: &[String],
        regions: &[MemoryRegion],
    ) -> (Vec<ParsedModule>, bool, bool) {
        let mut modules = Vec::new();
        let mut undecidable = false;
        let mut truncated = false;
        let mut total_bytes = 0usize;
        for path in paths {
            if modules.len() >= MAX_DEFINITION_MODULES {
                truncated = true;
                break;
            }
            let Some((bytes, identity)) =
                crate::detect::unix_procfs::read_regular_file_with_identity(path, MAX_MODULE_FILE)
            else {
                undecidable = true;
                continue;
            };
            let Some(new_total) = total_bytes.checked_add(bytes.len()) else {
                truncated = true;
                break;
            };
            if new_total > MAX_TOTAL_ELF_BYTES {
                truncated = true;
                break;
            }
            total_bytes = new_total;
            let Some(mapped_identity) = path_identity(path, regions) else {
                undecidable = true;
                continue;
            };
            if !mapped_identity.compatible_with(&identity) {
                undecidable = true;
                continue;
            }
            let Some(image) = ElfFile::parse(&bytes) else {
                undecidable = true;
                continue;
            };
            if image.has_android_packed_relocations() {
                undecidable = true;
                continue;
            }
            let Some(arch) = image_arch(&image) else {
                undecidable = true;
                continue;
            };
            let Some(load_bias) = load_bias_for_image(&image, path, mapped_identity, regions)
            else {
                undecidable = true;
                continue;
            };
            let phdrs: Vec<ProgramHeader> = image.program_headers().iter().collect();
            let has_android_packed_relocations = image.has_android_packed_relocations();
            modules.push(ParsedModule {
                path: path.clone(),
                load_bias,
                identity: mapped_identity,
                arch,
                bytes,
                phdrs,
                has_android_packed_relocations,
            });
        }
        (modules, undecidable, truncated)
    }

    /// 汇总全部模块导出的动态符号定义。
    #[lib_unknown_polymorphism::poly]
    fn collect_definitions(modules: &[ParsedModule]) -> BTreeMap<Vec<u8>, Vec<Definition>> {
        let mut definitions: BTreeMap<Vec<u8>, Vec<Definition>> = BTreeMap::new();
        for (module_index, module) in modules.iter().enumerate() {
            let Some(image) = module.elf() else {
                continue;
            };
            let count = image.symbol_count();
            for index in 1..count {
                let Some(sym) = image.symbol_at(index) else {
                    continue;
                };
                if sym.shndx == 0 || sym.shndx == 0xfff1 || sym.shndx == 0xfff2 {
                    continue;
                }
                let bind = sym.binding();
                if bind != 1 && bind != 2 {
                    continue;
                }
                let kind = sym.sym_type();
                if kind == 6 || sym.value == 0 {
                    continue;
                }
                let Some(name) = image.symbol_name(&sym) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                let Some(addr) =
                    resolve_d_ptr(sym.value, module.load_bias, DPtrSemantics::RelativeToBase)
                else {
                    continue;
                };
                definitions
                    .entry(name.to_vec())
                    .or_default()
                    .push(Definition {
                        addr,
                        module: module_index,
                        kind,
                        version: sym.version,
                    });
            }
        }
        definitions
    }

    /// 解析与引用符号版本匹配的唯一符号定义；多定义或跨模块不同地址视为歧义并跳过。
    #[lib_unknown_polymorphism::poly]
    fn unique_definition(
        definitions: &BTreeMap<Vec<u8>, Vec<Definition>>,
        name: &[u8],
        version: Option<u16>,
    ) -> Option<Definition> {
        let entries = definitions.get(name)?;
        fn pick(
            entries: &[Definition],
            pred: impl Fn(&Definition) -> bool,
        ) -> Option<Option<Definition>> {
            let mut matched = false;
            let mut chosen: Option<Definition> = None;
            for &entry in entries {
                if !pred(&entry) {
                    continue;
                }
                matched = true;
                match chosen {
                    None => chosen = Some(entry),
                    Some(previous)
                        if previous.addr == entry.addr && previous.module == entry.module => {}
                    Some(_) => return Some(None),
                }
            }
            matched.then_some(chosen)
        }
        // 同一模块内版本索引可直接比较；跨模块的版本索引属于各自版本表，
        // 回退为按“是否默认版本（VERSYM_HIDDEN）”匹配。
        if let Some(found) = pick(entries, |entry| entry.version == version) {
            return found;
        }
        let hidden = version.is_some_and(|value| value & VERSYM_HIDDEN != 0);
        pick(entries, |entry| {
            entry
                .version
                .is_some_and(|value| value & VERSYM_HIDDEN != 0)
                == hidden
        })
        .flatten()
    }

    /// 观测单个模块的 GOT 槽。
    #[lib_unknown_polymorphism::poly]
    fn observe_module(
        module: &ParsedModule,
        modules: &[ParsedModule],
        regions: &[MemoryRegion],
        definitions: &BTreeMap<Vec<u8>, Vec<Definition>>,
        mem: &ProcMem,
        arch: Arch,
    ) -> ObserveOutcome {
        let mut outcome = ObserveOutcome {
            observations: Vec::new(),
            undecidable: module.arch != arch,
        };
        if outcome.undecidable {
            return outcome;
        }
        if module.has_android_packed_relocations {
            outcome.undecidable = true;
            return outcome;
        }
        let Some(image) = module.elf() else {
            outcome.undecidable = true;
            return outcome;
        };
        let Some(relocs) = image.got_relocations() else {
            outcome.undecidable = true;
            return outcome;
        };
        let slot_size = image.class().word_size();
        let bind_now = image.dynamic().is_some_and(|dynamic| dynamic.bind_now);
        for item in relocs {
            let Ok(reloc) = item else {
                outcome.undecidable = true;
                return outcome;
            };
            if reloc.sym_index == 0 {
                continue;
            }
            let Ok(symbol_index) = usize::try_from(reloc.sym_index) else {
                outcome.undecidable = true;
                continue;
            };
            let Some(sym) = image.symbol_at(symbol_index) else {
                outcome.undecidable = true;
                continue;
            };
            let bind = sym.binding();
            if bind != 1 && bind != 2 {
                continue;
            }
            let kind = sym.sym_type();
            if kind == 6 {
                // TLS 等非代码符号不参与 PLT/GOT 代码指针比较，局部跳过。
                continue;
            }
            let Some(name) = image.symbol_name(&sym) else {
                outcome.undecidable = true;
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let Ok(rel_offset) = usize::try_from(reloc.offset) else {
                outcome.undecidable = true;
                continue;
            };
            let Some(slot_addr) = module.load_bias.checked_add(rel_offset) else {
                outcome.undecidable = true;
                continue;
            };
            if !maps::readable_range(regions, slot_addr, slot_size) {
                outcome.undecidable = true;
                continue;
            }
            let Some(observed_raw) = read_slot(mem, slot_addr, slot_size) else {
                outcome.undecidable = true;
                continue;
            };
            if observed_raw == 0 {
                // 未解析的弱符号/惰性槽按 0 跳过，不因缺少定义污染整探针。
                continue;
            }
            let observed = normalize_code_pointer(observed_raw, arch);
            if observed == 0 {
                continue;
            }
            let Some(definition) = unique_definition(definitions, name, sym.version) else {
                outcome.undecidable = true;
                continue;
            };
            if definition.kind == 6 {
                continue;
            }
            let ifunc = kind == 10 || definition.kind == 10;
            let expected = definition.addr;
            if !ifunc && expected == 0 {
                continue;
            }
            if ifunc {
                // 未解析的 lazy binding 仍指向调用模块 PLT stub，先按精确 stub 豁免。
                if !bind_now && reloc.kind == RelocKind::JumpSlot {
                    match image.lazy_plt_target_candidates(&reloc) {
                        Some(candidates) => {
                            let is_stub = candidates.iter().any(|&vaddr| {
                                usize::try_from(vaddr)
                                    .ok()
                                    .and_then(|vaddr| module.load_bias.checked_add(vaddr))
                                    == Some(observed_raw)
                            });
                            if is_stub {
                                continue;
                            }
                        }
                        None => {
                            outcome.undecidable = true;
                            continue;
                        }
                    }
                }
                // GNU IFUNC 运行期解析为实现地址，无法与磁盘 resolver 地址比较；
                // 改为校验目标必须位于定义模块可执行映射（含匿名 BSS 尾部）。
                let Some(def_module) = modules.get(definition.module) else {
                    outcome.undecidable = true;
                    continue;
                };
                let target_owned =
                    maps::region_containing(regions, observed).is_some_and(|region| {
                        let same_file = region.path.as_deref() == Some(def_module.path.as_str())
                            && def_module.identity.matches_mapping(
                                region.dev_major,
                                region.dev_minor,
                                region.inode,
                            )
                            && region.perms.exec;
                        let anonymous_tail = region.path.is_none()
                            && module_owns_address(def_module, observed, true);
                        same_file || anonymous_tail
                    });
                outcome.observations.push((
                    name.to_vec(),
                    SlotObservation {
                        expected: observed,
                        observed,
                        target_owned,
                    },
                ));
                continue;
            }
            let expected = normalize_code_pointer(expected, arch);
            if expected == 0 {
                continue;
            }
            // 未解析的 lazy binding 仅当能精确证明为当前 JUMP_SLOT 的 stub 时豁免；
            // 无节头的 stripped ELF 无法建立映射时，不将未解析槽判为风险。
            if !bind_now && reloc.kind == RelocKind::JumpSlot {
                match image.lazy_plt_target_candidates(&reloc) {
                    Some(candidates) => {
                        let is_stub = candidates.iter().any(|&vaddr| {
                            usize::try_from(vaddr)
                                .ok()
                                .and_then(|vaddr| module.load_bias.checked_add(vaddr))
                                == Some(observed_raw)
                        });
                        if is_stub {
                            continue;
                        }
                    }
                    None => {
                        if observed != expected {
                            outcome.undecidable = true;
                            continue;
                        }
                    }
                }
            }
            // 版本化符号无法可靠比较版本号时，不一致按不可判定处理。
            if sym.is_versioned() && observed != expected {
                outcome.undecidable = true;
                continue;
            }
            let Some(def_module) = modules.get(definition.module) else {
                outcome.undecidable = true;
                continue;
            };
            let require_exec = definition.kind == 2;
            let target_owned = maps::region_containing(regions, observed).is_some_and(|region| {
                let same_file = region.path.as_deref() == Some(def_module.path.as_str())
                    && def_module.identity.matches_mapping(
                        region.dev_major,
                        region.dev_minor,
                        region.inode,
                    )
                    && (!require_exec || region.perms.exec);
                let anonymous_tail = region.path.is_none()
                    && module_owns_address(def_module, observed, require_exec);
                same_file || anonymous_tail
            });
            outcome.observations.push((
                name.to_vec(),
                SlotObservation {
                    expected,
                    observed,
                    target_owned,
                },
            ));
        }
        outcome
    }

    /// 通过 `/proc/self/mem` 读取 GOT 槽中的机器字。
    #[lib_unknown_polymorphism::poly]
    fn read_slot(mem: &ProcMem, addr: usize, size: usize) -> Option<usize> {
        if size != 4 && size != 8 {
            return None;
        }
        let mut buffer = [0u8; 8];
        mem.read_at(addr, &mut buffer[..size])?;
        let mut value = 0u64;
        for (index, &byte) in buffer[..size].iter().enumerate() {
            value |= u64::from(byte) << (index * 8);
        }
        usize::try_from(value).ok()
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
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_runtime_plt_got_returns_verifiable_token_or_none() {
        use lib_unknown_opaque::verify;

        if let Some(token) = plt_got() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = plt_got_with_policy(NamespacePolicy::All) {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    // [SMOKE] 仅验证当前 Linux/glibc 宿主机上可判定且未误报，不代表 Android/bionic 环境验证；
    // Android 真实环境验证由 examples/report.rs 人工对比。
    fn smoke_android_plt_got_on_linux() {
        use lib_unknown_opaque::verify;

        let token =
            plt_got_with_policy(NamespacePolicy::All).expect("plt_got must be decidable on Linux");
        assert!(verify(token).unwrap().0, "unexpected GOT mismatch on Linux");
    }
}
