//! GOT/PLT 槽校验探针。
//!
//! 通过动态段解析 `DT_JMPREL` / `DT_RELA` 中的 `JUMP_SLOT` 与 `GLOB_DAT` 槽，
//! 读取运行期槽值并判断目标映射与符号地址是否合法。所有无法可靠判定的情况
//! 返回 `None` 或标记为不确定，不把未知状态当成检查通过。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{MemoryRegion, RegionKind};
use super::super::unix::elf::{self, ElfImage, ElfSymbol, SymbolMatch};

/// 单个槽值所在映射的粗分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegionProfile {
    /// 匿名可执行、私有 RWX、memfd、已删除或未映射等风险映射。
    Risky,
    /// 常规文件承载的模块映射。
    ModuleFile,
    /// 匿名非可执行、特殊映射或信息不足，无法判定。
    Inconclusive,
}

/// 单个 GOT 槽的分类结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotVerdict {
    /// 合法目标。
    Clean,
    /// 指向本模块 PLT 的惰性绑定占位。
    LazyBinding,
    /// 弱符号 0 值或未解析惰性绑定。
    WeakUnresolved,
    /// 命中风险。
    Risk,
    /// 无法可靠判断。
    Inconclusive,
}

/// 槽分类所需观测数据（纯函数输入，便于单元测试）。
#[derive(Clone, Debug)]
pub(crate) struct SlotObservation {
    pub(crate) value: usize,
    pub(crate) weak_symbol: bool,
    pub(crate) symbol_ifunc: bool,
    pub(crate) symbol_versioned: bool,
    pub(crate) plt_range: Option<Range<usize>>,
    pub(crate) self_match: Option<SymbolMatch>,
    pub(crate) region_profile: RegionProfile,
    pub(crate) target_same_module: bool,
    pub(crate) target_allowed: bool,
    pub(crate) target_ambiguous: bool,
    pub(crate) target_match: Option<SymbolMatch>,
}

/// 一次 GOT 扫描的统计报告。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GotReport {
    pub(crate) modules: usize,
    pub(crate) parsed_modules: usize,
    pub(crate) slots: usize,
    pub(crate) clean: usize,
    pub(crate) lazy: usize,
    pub(crate) weak_unresolved: usize,
    pub(crate) risky: usize,
    pub(crate) inconclusive: usize,
}

/// 调用方可传入的允许模块集合（路径或 inode 匹配）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AllowedModules {
    pub(crate) paths: Vec<String>,
    pub(crate) inodes: Vec<u64>,
}

impl AllowedModules {
    /// 从当前 maps 区间构造默认允许集合（覆盖当前已加载的常规文件模块）。
    #[poly]
    pub(crate) fn from_regions(regions: &[MemoryRegion]) -> Self {
        let mut out = Self::default();
        for region in regions {
            if let Some(path) = &region.path {
                let (trimmed, deleted) = strip_deleted_suffix(path);
                if !deleted
                    && !trimmed.is_empty()
                    && !trimmed.starts_with('[')
                    && !is_memfd_path(trimmed)
                    && !out.paths.iter().any(|known| known == trimmed)
                {
                    out.paths.push(String::from(trimmed));
                }
            }
            if region.inode != 0 && !out.inodes.contains(&region.inode) {
                out.inodes.push(region.inode);
            }
        }
        out
    }

    /// 判断映射区间是否属于允许集合。
    #[poly]
    pub(crate) fn allows(&self, region: &MemoryRegion) -> bool {
        if let Some(path) = &region.path {
            let (trimmed, deleted) = strip_deleted_suffix(path);
            if !deleted && self.paths.iter().any(|known| known == trimmed) {
                return true;
            }
        }
        region.inode != 0 && self.inodes.contains(&region.inode)
    }
}

#[poly]
fn is_memfd_path(path: &str) -> bool {
    let prefix = hide_bytes!(b"memfd:");
    let bytes = path.as_bytes();
    bytes.starts_with(&prefix[..])
        || (bytes.first() == Some(&b'/') && bytes[1..].starts_with(&prefix[..]))
}

#[poly]
fn strip_deleted_suffix(path: &str) -> (&str, bool) {
    let suffix = hide_bytes!(b" (deleted)");
    let bytes = path.as_bytes();
    if bytes.len() >= suffix.len() && bytes[bytes.len() - suffix.len()..] == suffix[..] {
        let end = bytes.len() - suffix.len();
        match core::str::from_utf8(&bytes[..end]) {
            Ok(trimmed) => (trimmed, true),
            Err(_) => (path, true),
        }
    } else {
        (path, false)
    }
}

#[poly]
fn profile_region(region: Option<&MemoryRegion>, kind: RegionKind) -> RegionProfile {
    let Some(region) = region else {
        return RegionProfile::Risky;
    };
    if region.start >= region.end {
        return RegionProfile::Risky;
    }
    if matches!(
        kind,
        RegionKind::PrivateRwx | RegionKind::Memfd | RegionKind::Deleted | RegionKind::Unmapped
    ) {
        return RegionProfile::Risky;
    }
    if region.perms.write && region.perms.exec {
        return RegionProfile::Risky;
    }
    if matches!(kind, RegionKind::Anonymous) {
        return if region.perms.exec {
            RegionProfile::Risky
        } else {
            RegionProfile::Inconclusive
        };
    }
    if let Some(path) = &region.path {
        let (trimmed, deleted) = strip_deleted_suffix(path);
        if deleted || is_memfd_path(trimmed) {
            return RegionProfile::Risky;
        }
        if trimmed.is_empty() || trimmed.starts_with('[') {
            return RegionProfile::Inconclusive;
        }
        return RegionProfile::ModuleFile;
    }
    if region.perms.exec {
        RegionProfile::Risky
    } else {
        RegionProfile::Inconclusive
    }
}

#[poly]
fn runtime_range(base: usize, range: Range<usize>) -> Option<Range<usize>> {
    let start = base.checked_add(range.start)?;
    let end = base.checked_add(range.end)?;
    if start >= end {
        return None;
    }
    Some(start..end)
}

#[poly]
fn classify_slot(observation: &SlotObservation) -> SlotVerdict {
    if observation.value == 0 {
        return if observation.weak_symbol {
            SlotVerdict::WeakUnresolved
        } else {
            SlotVerdict::Inconclusive
        };
    }
    if let Some(plt) = &observation.plt_range
        && observation.value >= plt.start
        && observation.value < plt.end
    {
        return SlotVerdict::LazyBinding;
    }
    match observation.region_profile {
        RegionProfile::Risky => return SlotVerdict::Risk,
        RegionProfile::Inconclusive => return SlotVerdict::Inconclusive,
        RegionProfile::ModuleFile => {}
    }
    if observation.target_ambiguous {
        return SlotVerdict::Inconclusive;
    }
    let conservative =
        observation.weak_symbol || observation.symbol_ifunc || observation.symbol_versioned;
    if observation.target_same_module {
        match observation.self_match {
            Some(SymbolMatch::Match) => SlotVerdict::Clean,
            Some(SymbolMatch::Mismatch) => {
                if conservative {
                    SlotVerdict::Inconclusive
                } else {
                    SlotVerdict::Risk
                }
            }
            Some(SymbolMatch::Unreliable) | None => SlotVerdict::Inconclusive,
        }
    } else if !observation.target_allowed {
        SlotVerdict::Inconclusive
    } else {
        match observation.target_match {
            Some(SymbolMatch::Match) => SlotVerdict::Clean,
            Some(SymbolMatch::Mismatch) => {
                if conservative {
                    SlotVerdict::Inconclusive
                } else {
                    SlotVerdict::Risk
                }
            }
            Some(SymbolMatch::Unreliable) | None => SlotVerdict::Inconclusive,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unused_imports)]
pub(crate) use platform::{got_report, got_with_allowed};

/// 把扫描报告归并为探针令牌：命中风险优先返回 `false`，存在不确定或无槽位时返回 `None`。
#[poly]
fn finish_report(report: &GotReport) -> Option<u64> {
    if report.risky > 0 {
        let mut ret = crate::step_token(true);
        crate::merge_token(&mut ret, crate::step_token(false));
        return Some(ret);
    }
    if report.inconclusive > 0 || report.slots == 0 || report.parsed_modules == 0 {
        return None;
    }
    let mut ret = crate::step_token(true);
    crate::merge_token(&mut ret, crate::step_token(true));
    Some(ret)
}

/// 校验当前进程函数的 GOT/PLT 槽是否被重定向到非法目标。
///
/// 返回 `Some(token)` 时经 `verify` 解码：`true` 表示未发现风险，`false` 表示
/// 命中匿名可执行/私有 RWX/memfd/deleted/unmapped 目标或明确符号不匹配等风险；
/// 返回 `None` 表示当前平台不支持、无法读取 maps/ELF/内存，或存在无法可靠判断
/// 的槽位。本函数不 panic。
#[poly]
pub fn got() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        platform::got_impl()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::ffi::CString;
    use alloc::vec;
    use core::ffi::CStr;

    use lib_unknown_sys::fs as sysfs;
    use lib_unknown_sys::os::unix::abi::RawFd;
    use lib_unknown_sys::os::unix::fd::{close, lseek, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_RDONLY, SEEK_SET};

    use super::super::super::unix::maps;

    const MAX_ELF_BYTES: u64 = 128 * 1024 * 1024;

    #[derive(Clone, Debug)]
    struct ModuleRecord {
        path: String,
        inode: u64,
        dev_major: u32,
        dev_minor: u32,
        region_indices: Vec<usize>,
        has_exec: bool,
        ambiguous: bool,
    }

    #[derive(Clone, Debug)]
    struct ParsedModule {
        path: String,
        inode: u64,
        dev_major: u32,
        dev_minor: u32,
        base: usize,
        image: ElfImage,
        symbols: BTreeMap<Vec<u8>, Vec<ElfSymbol>>,
        plt_range: Option<Range<usize>>,
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct ModuleEval {
        slots: usize,
        clean: usize,
        lazy: usize,
        weak_unresolved: usize,
        risky: usize,
        inconclusive: usize,
    }

    struct EvalContext<'a> {
        modules: &'a [ParsedModule],
        regions: &'a [MemoryRegion],
        allowed: &'a AllowedModules,
        mem: &'a ProcMem,
    }

    struct ProcMem {
        fd: RawFd,
    }

    impl ProcMem {
        #[poly]
        fn open_self() -> Option<Self> {
            let path_bytes = hide_bytes!(b"/proc/self/mem\0");
            let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
            let fd = open(path, O_RDONLY | O_CLOEXEC, 0).ok()?;
            Some(Self { fd })
        }

        #[poly]
        fn read_u64(&self, addr: usize) -> Option<u64> {
            let offset = isize::try_from(addr).ok()?;
            lseek(self.fd, offset, SEEK_SET).ok()?;
            let mut buffer = [0u8; 8];
            let mut filled = 0usize;
            while filled < buffer.len() {
                let count = read(self.fd, &mut buffer[filled..]).ok()?;
                if count == 0 {
                    return None;
                }
                filled = filled.checked_add(count)?;
            }
            Some(u64::from_le_bytes(buffer))
        }
    }

    impl Drop for ProcMem {
        #[poly]
        fn drop(&mut self) {
            let _ = close(self.fd);
        }
    }

    #[poly]
    fn collect_records(regions: &[MemoryRegion]) -> Vec<ModuleRecord> {
        let mut records: Vec<ModuleRecord> = Vec::new();
        for (index, region) in regions.iter().enumerate() {
            let Some(raw_path) = &region.path else {
                continue;
            };
            let (trimmed, deleted) = strip_deleted_suffix(raw_path);
            if deleted || trimmed.is_empty() || trimmed.starts_with('[') || is_memfd_path(trimmed) {
                continue;
            }
            if let Some(record) = records.iter_mut().find(|known| known.path == trimmed) {
                record.region_indices.push(index);
                record.has_exec |= region.perms.exec;
                if region.inode != 0 {
                    if record.inode == 0 {
                        record.inode = region.inode;
                    } else if record.inode != region.inode {
                        record.ambiguous = true;
                    }
                }
                if record.dev_major == 0
                    && record.dev_minor == 0
                    && (region.dev_major != 0 || region.dev_minor != 0)
                {
                    record.dev_major = region.dev_major;
                    record.dev_minor = region.dev_minor;
                } else if record.dev_major != region.dev_major
                    || record.dev_minor != region.dev_minor
                {
                    record.ambiguous = true;
                }
            } else {
                records.push(ModuleRecord {
                    path: String::from(trimmed),
                    inode: region.inode,
                    dev_major: region.dev_major,
                    dev_minor: region.dev_minor,
                    region_indices: vec![index],
                    has_exec: region.perms.exec,
                    ambiguous: false,
                });
            }
        }
        records
    }

    #[poly]
    fn read_module_bytes(path: &str) -> Option<Vec<u8>> {
        let path = CString::new(path.as_bytes()).ok()?;
        let metadata = sysfs::metadata(path.as_c_str()).ok()?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_ELF_BYTES {
            return None;
        }
        sysfs::read(path.as_c_str()).ok()
    }

    #[poly]
    fn parse_modules(
        regions: &[MemoryRegion],
        records: &[ModuleRecord],
    ) -> (Vec<ParsedModule>, usize) {
        let mut parsed = Vec::new();
        let mut inconclusive = 0usize;
        for record in records {
            if !record.has_exec {
                continue;
            }
            if record.ambiguous {
                inconclusive += 1;
                continue;
            }
            let Some(bytes) = read_module_bytes(&record.path) else {
                inconclusive += 1;
                continue;
            };
            let Some(image) = elf::parse_elf(&bytes) else {
                inconclusive += 1;
                continue;
            };
            let mut base: Option<usize> = None;
            let mut base_conflict = false;
            for &region_index in &record.region_indices {
                let Some(region) = regions.get(region_index) else {
                    continue;
                };
                if let Some(candidate) =
                    elf::load_bias_for_region(&image, region.start, region.offset)
                {
                    match base {
                        None => base = Some(candidate),
                        Some(existing) if existing == candidate => {}
                        Some(_) => base_conflict = true,
                    }
                }
            }
            if base_conflict {
                inconclusive += 1;
                continue;
            }
            let Some(base) = base else {
                inconclusive += 1;
                continue;
            };
            let symbols = elf::index_symbols(&image);
            let plt_range = elf::plt_range(&image).and_then(|range| runtime_range(base, range));
            parsed.push(ParsedModule {
                path: record.path.clone(),
                inode: record.inode,
                dev_major: record.dev_major,
                dev_minor: record.dev_minor,
                base,
                image,
                symbols,
                plt_range,
            });
        }
        (parsed, inconclusive)
    }

    #[poly]
    fn index_match(
        index: &BTreeMap<Vec<u8>, Vec<ElfSymbol>>,
        name: &[u8],
        runtime_addr: usize,
        base: usize,
    ) -> Option<SymbolMatch> {
        index
            .get(name)
            .map(|candidates| elf::match_symbol_candidates(candidates, runtime_addr, base))
    }

    #[poly]
    fn evaluate_module(module: &ParsedModule, context: &EvalContext<'_>) -> ModuleEval {
        let mut eval = ModuleEval::default();
        for relocation in elf::got_relocations(&module.image) {
            eval.slots += 1;
            let Ok(rel_offset) = usize::try_from(relocation.offset) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(slot_addr) = module.base.checked_add(rel_offset) else {
                eval.inconclusive += 1;
                continue;
            };
            let Ok(sym_index) = usize::try_from(relocation.sym_index) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(symbol) = elf::symbol_at(&module.image, sym_index) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(name) = elf::symbol_name(&module.image, &symbol) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(raw_value) = context.mem.read_u64(slot_addr) else {
                eval.inconclusive += 1;
                continue;
            };
            let Ok(value) = usize::try_from(raw_value) else {
                eval.inconclusive += 1;
                continue;
            };
            let region = maps::region_of(context.regions, value);
            let kind = maps::classify_region(context.regions, value);
            let region_profile = profile_region(region, kind);
            let self_match = index_match(&module.symbols, name, value, module.base);

            let mut same_module = false;
            let mut target_allowed = false;
            let mut target_ambiguous = false;
            let mut target_match = None;
            if let Some(target_region) = region {
                let same_path = target_region
                    .path
                    .as_deref()
                    .map(strip_deleted_suffix)
                    .map(|(trimmed, deleted)| !deleted && trimmed == module.path)
                    .unwrap_or(false);
                if same_path {
                    same_module = true;
                    target_allowed = true;
                    let inode_ok = target_region.inode == 0
                        || module.inode == 0
                        || target_region.inode == module.inode;
                    let dev_ok = target_region.dev_major == module.dev_major
                        && target_region.dev_minor == module.dev_minor;
                    if !inode_ok || !dev_ok {
                        target_ambiguous = true;
                    }
                } else {
                    target_allowed = context.allowed.allows(target_region);
                    if let Some(path) = target_region.path.as_deref()
                        && region_profile == RegionProfile::ModuleFile
                        && !target_ambiguous
                    {
                        let (trimmed, deleted) = strip_deleted_suffix(path);
                        if deleted {
                            target_ambiguous = true;
                        } else {
                            let mut found: Option<&ParsedModule> = None;
                            for candidate in context.modules {
                                if candidate.path == trimmed {
                                    if found.is_some() {
                                        target_ambiguous = true;
                                        break;
                                    }
                                    let inode_ok = target_region.inode == 0
                                        || candidate.inode == 0
                                        || target_region.inode == candidate.inode;
                                    let dev_ok = target_region.dev_major == candidate.dev_major
                                        && target_region.dev_minor == candidate.dev_minor;
                                    if !inode_ok || !dev_ok {
                                        target_ambiguous = true;
                                        break;
                                    }
                                    found = Some(candidate);
                                }
                            }
                            if !target_ambiguous && let Some(target_module) = found {
                                target_match = index_match(
                                    &target_module.symbols,
                                    name,
                                    value,
                                    target_module.base,
                                );
                            }
                        }
                    }
                }
            }

            let observation = SlotObservation {
                value,
                weak_symbol: symbol.is_weak(),
                symbol_ifunc: symbol.is_ifunc(),
                symbol_versioned: symbol.is_versioned(),
                plt_range: module.plt_range.clone(),
                self_match,
                region_profile,
                target_same_module: same_module,
                target_allowed,
                target_ambiguous,
                target_match,
            };
            match classify_slot(&observation) {
                SlotVerdict::Clean => eval.clean += 1,
                SlotVerdict::LazyBinding => eval.lazy += 1,
                SlotVerdict::WeakUnresolved => eval.weak_unresolved += 1,
                SlotVerdict::Risk => eval.risky += 1,
                SlotVerdict::Inconclusive => eval.inconclusive += 1,
            }
        }
        eval
    }

    #[poly]
    fn analyze(allowed_override: Option<&AllowedModules>) -> Option<GotReport> {
        let regions = maps::read_self_maps()?;
        if regions.is_empty() {
            return None;
        }
        let computed_allowed;
        let allowed = match allowed_override {
            Some(allowed) => allowed,
            None => {
                computed_allowed = AllowedModules::from_regions(&regions);
                &computed_allowed
            }
        };
        let records = collect_records(&regions);
        let mut report = GotReport {
            modules: records.len(),
            ..GotReport::default()
        };
        let (parsed, parse_inconclusive) = parse_modules(&regions, &records);
        report.parsed_modules = parsed.len();
        report.inconclusive = report.inconclusive.saturating_add(parse_inconclusive);
        if parsed.is_empty() {
            return Some(report);
        }
        let Some(memory) = ProcMem::open_self() else {
            report.inconclusive = report.inconclusive.saturating_add(1);
            return Some(report);
        };
        let context = EvalContext {
            modules: &parsed,
            regions: &regions,
            allowed,
            mem: &memory,
        };
        for module in &parsed {
            let eval = evaluate_module(module, &context);
            report.slots += eval.slots;
            report.clean += eval.clean;
            report.lazy += eval.lazy;
            report.weak_unresolved += eval.weak_unresolved;
            report.risky += eval.risky;
            report.inconclusive += eval.inconclusive;
        }
        Some(report)
    }

    #[poly]
    pub(crate) fn got_impl() -> Option<u64> {
        let report = analyze(None)?;
        finish_report(&report)
    }

    /// 使用调用方提供的允许模块集合运行 GOT 扫描。
    #[poly]
    pub(crate) fn got_with_allowed(allowed: Option<&AllowedModules>) -> Option<u64> {
        let report = analyze(allowed)?;
        finish_report(&report)
    }

    /// 返回最近一次 GOT 扫描的统计报告，不构造令牌。
    #[poly]
    pub(crate) fn got_report() -> Option<GotReport> {
        analyze(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::hook::contracts::Perms;
    use alloc::vec;

    fn mock_region(path: Option<&str>, read: bool, write: bool, exec: bool) -> MemoryRegion {
        MemoryRegion {
            start: 0x7f00_0000_0000,
            end: 0x7f00_0000_2000,
            perms: Perms {
                read,
                write,
                exec,
                shared: false,
            },
            offset: 0,
            dev_major: 0,
            dev_minor: 1,
            inode: 42,
            path: path.map(String::from),
        }
    }

    fn base_observation() -> SlotObservation {
        SlotObservation {
            value: 0x7f00_0000_1000,
            weak_symbol: false,
            symbol_ifunc: false,
            symbol_versioned: false,
            plt_range: None,
            self_match: Some(SymbolMatch::Match),
            region_profile: RegionProfile::ModuleFile,
            target_same_module: true,
            target_allowed: true,
            target_ambiguous: false,
            target_match: None,
        }
    }

    #[test]
    fn lazy_plt_target_is_exempt() {
        let mut observation = base_observation();
        observation.plt_range = Some(0x7f00_0000_1000..0x7f00_0000_1050);
        observation.value = 0x7f00_0000_1006;
        assert_eq!(classify_slot(&observation), SlotVerdict::LazyBinding);
        // PLT 尾部之外不再豁免。
        observation.value = 0x7f00_0000_1050;
        observation.plt_range = None;
        assert_ne!(classify_slot(&observation), SlotVerdict::LazyBinding);
    }

    #[test]
    fn weak_zero_is_separate_from_strong_zero() {
        let mut observation = base_observation();
        observation.value = 0;
        observation.weak_symbol = true;
        assert_eq!(classify_slot(&observation), SlotVerdict::WeakUnresolved);
        observation.weak_symbol = false;
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);
    }

    #[test]
    fn region_profile_flags_anonymous_rwx_and_special_mappings() {
        let rwx = mock_region(None, true, true, true);
        assert_eq!(
            profile_region(Some(&rwx), RegionKind::PrivateRwx),
            RegionProfile::Risky
        );
        let anon_exec = mock_region(None, false, false, true);
        assert_eq!(
            profile_region(Some(&anon_exec), RegionKind::Anonymous),
            RegionProfile::Risky
        );
        let anon_rw = mock_region(None, true, true, false);
        assert_eq!(
            profile_region(Some(&anon_rw), RegionKind::Anonymous),
            RegionProfile::Inconclusive
        );
        let memfd = mock_region(Some("/memfd:jit"), true, false, true);
        assert_eq!(
            profile_region(Some(&memfd), RegionKind::Memfd),
            RegionProfile::Risky
        );
        let memfd_path_only = mock_region(Some("/memfd:jit"), true, false, true);
        assert_eq!(
            profile_region(Some(&memfd_path_only), RegionKind::OtherFileImage),
            RegionProfile::Risky
        );
        let deleted = mock_region(Some("/tmp/libx.so (deleted)"), true, false, true);
        assert_eq!(
            profile_region(Some(&deleted), RegionKind::Deleted),
            RegionProfile::Risky
        );
        assert_eq!(
            profile_region(Some(&deleted), RegionKind::ModuleImage),
            RegionProfile::Risky
        );
        assert_eq!(
            profile_region(None, RegionKind::Unmapped),
            RegionProfile::Risky
        );
        let module = mock_region(Some("/usr/lib/libc.so.6"), true, false, true);
        assert_eq!(
            profile_region(Some(&module), RegionKind::ModuleImage),
            RegionProfile::ModuleFile
        );
        let data = mock_region(Some("/usr/lib/libc.so.6"), true, true, false);
        assert_eq!(
            profile_region(Some(&data), RegionKind::NonExecutable),
            RegionProfile::ModuleFile
        );
        let vdso = mock_region(Some("[vdso]"), true, false, true);
        assert_eq!(
            profile_region(Some(&vdso), RegionKind::OtherFileImage),
            RegionProfile::Inconclusive
        );
    }

    #[test]
    fn self_symbol_match_and_mismatch_classification() {
        let observation = base_observation();
        assert_eq!(classify_slot(&observation), SlotVerdict::Clean);

        let mut mismatch = base_observation();
        mismatch.self_match = Some(SymbolMatch::Mismatch);
        assert_eq!(classify_slot(&mismatch), SlotVerdict::Risk);

        for conservative in [
            SlotObservation {
                weak_symbol: true,
                ..base_observation()
            },
            SlotObservation {
                symbol_ifunc: true,
                ..base_observation()
            },
            SlotObservation {
                symbol_versioned: true,
                ..base_observation()
            },
        ] {
            let mut observation = conservative;
            observation.self_match = Some(SymbolMatch::Mismatch);
            assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);
        }

        let mut unresolved = base_observation();
        unresolved.self_match = None;
        assert_eq!(classify_slot(&unresolved), SlotVerdict::Inconclusive);
        unresolved.self_match = Some(SymbolMatch::Unreliable);
        assert_eq!(classify_slot(&unresolved), SlotVerdict::Inconclusive);
    }

    #[test]
    fn other_module_target_must_be_allowed_and_resolvable() {
        let mut observation = base_observation();
        observation.target_same_module = false;
        observation.target_allowed = false;
        observation.target_match = Some(SymbolMatch::Match);
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);

        observation.target_allowed = true;
        observation.target_match = Some(SymbolMatch::Match);
        assert_eq!(classify_slot(&observation), SlotVerdict::Clean);

        observation.target_match = Some(SymbolMatch::Mismatch);
        assert_eq!(classify_slot(&observation), SlotVerdict::Risk);

        observation.target_match = Some(SymbolMatch::Unreliable);
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);
        observation.target_match = None;
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);

        observation.target_match = Some(SymbolMatch::Match);
        observation.target_ambiguous = true;
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);

        let mut risky = base_observation();
        risky.region_profile = RegionProfile::Risky;
        assert_eq!(classify_slot(&risky), SlotVerdict::Risk);
    }

    #[test]
    fn allowed_modules_match_path_and_inode() {
        let module = mock_region(Some("/usr/lib/libfoo.so"), true, false, true);
        let deleted = mock_region(Some("/usr/lib/libfoo.so (deleted)"), true, false, true);
        let mut allowed = AllowedModules::default();
        assert!(!allowed.allows(&module));
        allowed.paths.push(String::from("/usr/lib/libfoo.so"));
        assert!(allowed.allows(&module));
        assert!(!allowed.allows(&deleted));
        allowed.inodes.push(42);
        assert!(allowed.allows(&deleted));

        let regions = vec![module, deleted];
        let computed = AllowedModules::from_regions(&regions);
        assert!(computed.allows(&regions[0]));
    }

    #[test]
    fn deleted_suffix_and_memfd_prefix_helpers() {
        let (trimmed, deleted) = strip_deleted_suffix("/tmp/lib.so (deleted)");
        assert_eq!(trimmed, "/tmp/lib.so");
        assert!(deleted);
        let (trimmed, deleted) = strip_deleted_suffix("/tmp/lib.so");
        assert_eq!(trimmed, "/tmp/lib.so");
        assert!(!deleted);
        assert!(is_memfd_path("memfd:jit"));
        assert!(!is_memfd_path("/tmp/memfd:jit"));
    }

    #[test]
    fn runtime_range_checks_overflow() {
        assert_eq!(runtime_range(0x1000, 0..0x10), Some(0x1000..0x1010));
        assert_eq!(runtime_range(usize::MAX, 1..2), None);
        assert_eq!(runtime_range(0x1000, 0x10..0x10), None);
    }

    #[test]
    fn report_verdict_returns_none_when_unresolved_or_empty() {
        use lib_unknown_opaque::verify;

        let unresolved = GotReport {
            modules: 1,
            parsed_modules: 1,
            slots: 1,
            inconclusive: 1,
            ..GotReport::default()
        };
        assert!(finish_report(&unresolved).is_none());

        let empty = GotReport {
            modules: 1,
            parsed_modules: 1,
            ..GotReport::default()
        };
        assert!(finish_report(&empty).is_none());

        let clean = GotReport {
            modules: 1,
            parsed_modules: 1,
            slots: 1,
            clean: 1,
            ..GotReport::default()
        };
        let token = finish_report(&clean).expect("clean report yields token");
        assert!(verify(token).expect("token verifies").0);

        let risky = GotReport {
            modules: 1,
            parsed_modules: 1,
            slots: 1,
            risky: 1,
            ..GotReport::default()
        };
        let token = finish_report(&risky).expect("risky report yields token");
        assert!(!verify(token).expect("token verifies").0);
    }
}
