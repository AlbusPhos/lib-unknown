// SPDX-License-Identifier: MPL-2.0

//! Linux / Android ELF GOT/PLT 槽校验探针。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{MemoryRegion, RegionKind};
use lib_unknown_binfmt::elf::SymbolMatch;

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
    pub(crate) target_ifunc: bool,
    pub(crate) symbol_versioned: bool,
    pub(crate) lazy_stub_exact: bool,
    pub(crate) lazy_unverifiable: bool,
    pub(crate) self_match: Option<SymbolMatch>,
    pub(crate) region_profile: RegionProfile,
    pub(crate) target_executable: bool,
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
    pub(crate) truncated: bool,
}

/// 模块身份（路径 + dev + inode）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModuleIdentity {
    pub(crate) path: String,
    pub(crate) dev_major: u32,
    pub(crate) dev_minor: u32,
    pub(crate) inode: u64,
}

/// 调用方可传入的允许模块集合（按路径 + 设备号 + inode 强绑定匹配）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AllowedModules {
    pub(crate) modules: Vec<ModuleIdentity>,
}

impl AllowedModules {
    /// 从当前 maps 区间构造默认允许集合（仅常规文件模块，排除 deleted/memfd/匿名）。
    #[poly]
    pub(crate) fn from_regions(regions: &[MemoryRegion]) -> Self {
        let mut out = Self::default();
        for region in regions {
            let Some(path) = &region.path else {
                continue;
            };
            let (trimmed, deleted) = strip_deleted_suffix(path);
            if deleted
                || trimmed.is_empty()
                || trimmed.starts_with('[')
                || is_memfd_path(trimmed)
                || region.inode == 0
            {
                continue;
            }
            let identity = ModuleIdentity {
                path: String::from(trimmed),
                dev_major: region.dev_major,
                dev_minor: region.dev_minor,
                inode: region.inode,
            };
            if !out.modules.iter().any(|known| known == &identity) {
                out.modules.push(identity);
            }
        }
        out
    }

    /// 判断映射区间是否属于允许集合（路径与 dev/inode 必须同时匹配）。
    #[poly]
    pub(crate) fn allows(&self, region: &MemoryRegion) -> bool {
        if region.inode == 0 {
            return false;
        }
        let Some(path) = &region.path else {
            return false;
        };
        let (trimmed, deleted) = strip_deleted_suffix(path);
        if deleted {
            return false;
        }
        self.modules.iter().any(|known| {
            known.path == trimmed
                && known.dev_major == region.dev_major
                && known.dev_minor == region.dev_minor
                && known.inode == region.inode
        })
    }

    /// 按显式模块身份判断是否允许。
    #[poly]
    pub(crate) fn allows_identity(
        &self,
        path: &str,
        dev_major: u32,
        dev_minor: u32,
        inode: u64,
    ) -> bool {
        inode != 0
            && self.modules.iter().any(|known| {
                known.path == path
                    && known.dev_major == dev_major
                    && known.dev_minor == dev_minor
                    && known.inode == inode
            })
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
        if trimmed.is_empty()
            || trimmed.starts_with('[')
            || trimmed.starts_with("anon_inode:")
            || trimmed == "/dev/zero"
            || trimmed.starts_with("/dev/ashmem")
        {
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
    match observation.region_profile {
        RegionProfile::Risky => return SlotVerdict::Risk,
        RegionProfile::Inconclusive => return SlotVerdict::Inconclusive,
        RegionProfile::ModuleFile => {}
    }
    if observation.target_ambiguous {
        return SlotVerdict::Inconclusive;
    }
    if observation.lazy_stub_exact {
        return SlotVerdict::LazyBinding;
    }
    if observation.symbol_ifunc || observation.target_ifunc {
        // GNU IFUNC 的 GOT 槽在运行期被 loader 解析为 resolver 返回的实现地址，
        // 无法与磁盘符号表地址直接比较；改为校验目标必须位于可执行模块映射
        // 且归属本模块或允许模块。
        if !observation.target_executable {
            return SlotVerdict::Risk;
        }
        if observation.target_same_module || observation.target_allowed {
            return SlotVerdict::Clean;
        }
        return SlotVerdict::Inconclusive;
    }
    let conservative =
        observation.weak_symbol || observation.symbol_versioned || observation.lazy_unverifiable;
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

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
#[allow(unused_imports)]
pub(crate) use platform::{got_report, got_with_allowed};

/// 将扫描报告转换为探针令牌：有风险返回 `false`，存在不确定或无槽位时返回 `None`。
#[poly]
fn finish_report(report: &GotReport) -> Option<u64> {
    if report.risky > 0 {
        return Some(crate::step_token(false, crate::scores::HOOK_LINUX_GOT));
    }
    if report.truncated {
        return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
    }
    if report.inconclusive > 0
        || report.slots == 0
        || report.parsed_modules == 0
        || report.clean == 0
    {
        return None;
    }
    Some(crate::step_token(true, crate::scores::HOOK_LINUX_GOT))
}

/// 校验当前进程 GOT/PLT 槽是否被重定向到非法目标。
#[poly]
pub fn got() -> Option<u64> {
    platform::got_impl()
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
mod platform {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use core::cell::RefCell;
    use core::ffi::CStr;

    use lib_unknown_sys::os::unix::abi::RawFd;
    use lib_unknown_sys::os::unix::fd::{close, lseek, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_RDONLY, SEEK_SET};

    use super::super::super::unix::maps;
    use crate::detect::unix_procfs::errno_of;
    use lib_unknown_binfmt::elf::{
        ElfFile, ElfHeader, ElfSymbol, PF_X, PT_LOAD, ProgramHeader, RelocKind,
    };

    const MAX_ELF_BYTES: u64 = 128 * 1024 * 1024;
    const MAX_GOT_MODULES: usize = 128;
    const MAX_TOTAL_ELF_BYTES: usize = 256 * 1024 * 1024;
    const MAX_GOT_SLOTS: usize = 262_144;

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
        bytes: Vec<u8>,
        header: ElfHeader,
        phdrs: Vec<ProgramHeader>,
        has_android_packed_relocations: bool,
        symbols: BTreeMap<Vec<u8>, Vec<ElfSymbol>>,
        plt_ranges: Vec<Range<usize>>,
    }

    impl ParsedModule {
        #[poly]
        fn elf(&self) -> Option<ElfFile<'_>> {
            ElfFile::parse(&self.bytes)
        }
    }

    #[poly]
    fn build_symbol_index(image: &ElfFile<'_>) -> BTreeMap<Vec<u8>, Vec<ElfSymbol>> {
        let mut map: BTreeMap<Vec<u8>, Vec<ElfSymbol>> = BTreeMap::new();
        for index in 0..image.symbol_count() {
            let Some(symbol) = image.symbol_at(index) else {
                continue;
            };
            if !symbol.is_defined() {
                continue;
            }
            let Some(name) = image.symbol_name(&symbol) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            map.entry(name.to_vec()).or_default().push(symbol);
        }
        map
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct ModuleEval {
        slots: usize,
        clean: usize,
        lazy: usize,
        weak_unresolved: usize,
        risky: usize,
        inconclusive: usize,
        truncated: bool,
    }

    struct EvalContext<'a> {
        modules: &'a [ParsedModule],
        regions: &'a [MemoryRegion],
        allowed: &'a AllowedModules,
        mem: &'a ProcMem,
    }

    struct ProcMem {
        fd: RawFd,
        page: RefCell<PageCache>,
    }

    struct PageCache {
        base: usize,
        data: [u8; 4096],
        valid: bool,
    }

    impl ProcMem {
        #[poly]
        fn open_self() -> Option<Self> {
            let path_bytes = hide_bytes!(b"/proc/self/mem\0");
            let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
            let fd = open(path, O_RDONLY | O_CLOEXEC, 0).ok()?;
            Some(Self {
                fd,
                page: RefCell::new(PageCache {
                    base: 0,
                    data: [0u8; 4096],
                    valid: false,
                }),
            })
        }

        #[poly]
        fn read_direct(&self, addr: usize, word_size: usize, out: &mut [u8]) -> Option<()> {
            let offset = isize::try_from(addr).ok()?;
            lseek(self.fd, offset, SEEK_SET).ok()?;
            let mut filled = 0usize;
            while filled < word_size {
                let mut retries = 0usize;
                let count = loop {
                    match read(self.fd, &mut out[filled..word_size]) {
                        Ok(count) => break count,
                        Err(error) if errno_of(&error) == 4 && retries < 16 => {
                            retries += 1;
                            continue;
                        }
                        Err(_) => return None,
                    }
                };
                if count == 0 {
                    return None;
                }
                filled = filled.checked_add(count)?;
            }
            Some(())
        }

        #[poly]
        fn fill_page(&self, page_base: usize) -> Option<()> {
            let offset = isize::try_from(page_base).ok()?;
            lseek(self.fd, offset, SEEK_SET).ok()?;
            let mut cache = self.page.borrow_mut();
            let mut filled = 0usize;
            while filled < cache.data.len() {
                let mut retries = 0usize;
                let count = loop {
                    match read(self.fd, &mut cache.data[filled..]) {
                        Ok(count) => break count,
                        Err(error) if errno_of(&error) == 4 && retries < 16 => {
                            retries += 1;
                            continue;
                        }
                        Err(_) => {
                            cache.valid = false;
                            return None;
                        }
                    }
                };
                if count == 0 {
                    break;
                }
                filled = filled.checked_add(count)?;
            }
            if filled < cache.data.len() {
                cache.valid = false;
                return None;
            }
            cache.base = page_base;
            cache.valid = true;
            Some(())
        }

        #[poly]
        fn read_word(&self, addr: usize, word_size: usize) -> Option<u64> {
            if word_size != 4 && word_size != 8 {
                return None;
            }
            let page_base = addr & !0xfff;
            let offset_in_page = addr - page_base;
            let mut buffer = [0u8; 8];
            if offset_in_page + word_size <= 4096 {
                let needs_fill = {
                    let cache = self.page.borrow();
                    !cache.valid || cache.base != page_base
                };
                if needs_fill {
                    let _ = self.fill_page(page_base);
                }
                let mut hit = false;
                {
                    let cache = self.page.borrow();
                    if cache.valid && cache.base == page_base {
                        buffer[..word_size].copy_from_slice(
                            &cache.data[offset_in_page..offset_in_page + word_size],
                        );
                        hit = true;
                    }
                }
                if !hit {
                    self.read_direct(addr, word_size, &mut buffer)?;
                }
            } else {
                self.read_direct(addr, word_size, &mut buffer)?;
            }
            let mut value = 0u64;
            for (index, &byte) in buffer[..word_size].iter().enumerate() {
                value |= u64::from(byte) << (index * 8);
            }
            Some(value)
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
        crate::detect::unix_procfs::read_regular_file_limited(path, MAX_ELF_BYTES as usize)
    }

    #[poly]
    fn parse_modules(
        regions: &[MemoryRegion],
        records: &[ModuleRecord],
    ) -> (Vec<ParsedModule>, usize, bool) {
        let mut parsed = Vec::new();
        let mut inconclusive = 0usize;
        let mut truncated = false;
        let mut total_bytes = 0usize;
        for record in records {
            if !record.has_exec {
                continue;
            }
            if record.ambiguous {
                inconclusive += 1;
                continue;
            }
            if parsed.len() >= MAX_GOT_MODULES {
                truncated = true;
                break;
            }
            let Some(bytes) = read_module_bytes(&record.path) else {
                inconclusive += 1;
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
            let Some(image) = ElfFile::parse(&bytes) else {
                inconclusive += 1;
                continue;
            };
            if image.has_android_packed_relocations() {
                inconclusive += 1;
                continue;
            }
            let mut base: Option<usize> = None;
            let mut base_conflict = false;
            let mut identity_conflict = false;
            for &region_index in &record.region_indices {
                let Some(region) = regions.get(region_index) else {
                    continue;
                };
                if region.inode != 0 && record.inode != 0 && region.inode != record.inode {
                    identity_conflict = true;
                    break;
                }
                if (region.dev_major != 0 || region.dev_minor != 0)
                    && (region.dev_major != record.dev_major
                        || region.dev_minor != record.dev_minor)
                {
                    identity_conflict = true;
                    break;
                }
                if let Some(candidate) = image.load_bias_for_region(region.start, region.offset) {
                    match base {
                        None => base = Some(candidate),
                        Some(existing) if existing == candidate => {}
                        Some(_) => base_conflict = true,
                    }
                }
            }
            if base_conflict || identity_conflict {
                inconclusive += 1;
                continue;
            }
            let Some(base) = base else {
                inconclusive += 1;
                continue;
            };
            let symbols = build_symbol_index(&image);
            let plt_ranges = image
                .plt_ranges()
                .filter_map(|range| runtime_range(base, range))
                .collect();
            let header = image.header();
            let phdrs: Vec<ProgramHeader> = image.program_headers().iter().collect();
            let has_android_packed_relocations = image.has_android_packed_relocations();
            parsed.push(ParsedModule {
                path: record.path.clone(),
                inode: record.inode,
                dev_major: record.dev_major,
                dev_minor: record.dev_minor,
                base,
                bytes,
                header,
                phdrs,
                has_android_packed_relocations,
                symbols,
                plt_ranges,
            });
        }
        (parsed, inconclusive, truncated)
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
            .map(|candidates| ElfFile::match_symbol_candidates(candidates, runtime_addr, base))
    }

    /// 判断运行时地址是否落在某个已解析模块任一 `PT_LOAD` 的内存范围
    /// （含匿名 BSS 尾部）。返回唯一所属模块；多个模块重叠时返回 `Err(())`。
    #[poly]
    fn module_owner(modules: &[ParsedModule], addr: usize) -> Result<Option<&ParsedModule>, ()> {
        let addr_u64 = u64::try_from(addr).map_err(|_| ())?;
        let mut owner = None;
        for module in modules {
            let Ok(base) = u64::try_from(module.base).map_err(|_| ()) else {
                continue;
            };
            for phdr in &module.phdrs {
                if phdr.p_type != 1 || phdr.p_memsz == 0 {
                    continue;
                }
                let Some(start) = base.checked_add(phdr.p_vaddr) else {
                    continue;
                };
                let Some(end) = start.checked_add(phdr.p_memsz) else {
                    continue;
                };
                if addr_u64 >= start && addr_u64 < end {
                    if owner.is_some() {
                        return Err(());
                    }
                    owner = Some(module);
                    break;
                }
            }
        }
        Ok(owner)
    }

    #[poly]
    fn module_exec_owns(module: &ParsedModule, addr: usize) -> bool {
        let Ok(addr_u64) = u64::try_from(addr) else {
            return false;
        };
        let Ok(base) = u64::try_from(module.base) else {
            return false;
        };
        module.phdrs.iter().any(|phdr| {
            phdr.p_type == PT_LOAD
                && phdr.p_memsz != 0
                && phdr.p_flags & PF_X != 0
                && base
                    .checked_add(phdr.p_vaddr)
                    .and_then(|start| start.checked_add(phdr.p_memsz).map(|end| (start, end)))
                    .is_some_and(|(start, end)| addr_u64 >= start && addr_u64 < end)
        })
    }

    #[poly]
    fn region_is_current_module(region: &MemoryRegion, module: &ParsedModule) -> bool {
        let Some(path) = region.path.as_deref() else {
            return false;
        };
        let (trimmed, deleted) = strip_deleted_suffix(path);
        !deleted
            && trimmed == module.path
            && region.perms.exec
            && (region.inode == 0 || module.inode == 0 || region.inode == module.inode)
            && (region.inode == 0
                || (region.dev_major == module.dev_major && region.dev_minor == module.dev_minor))
    }

    #[poly]
    fn evaluate_module(
        module: &ParsedModule,
        context: &EvalContext<'_>,
        slot_budget: usize,
    ) -> ModuleEval {
        let mut eval = ModuleEval::default();
        if module.has_android_packed_relocations {
            eval.inconclusive += 1;
            return eval;
        }
        let Some(image) = module.elf() else {
            eval.inconclusive += 1;
            return eval;
        };
        let Some(relocations) = image.relocations() else {
            eval.inconclusive += 1;
            return eval;
        };
        let bind_now = image.dynamic().is_some_and(|dynamic| dynamic.bind_now);
        let word_size = image.class().word_size();
        for item in relocations {
            let Ok(relocation) = item else {
                eval.inconclusive += 1;
                return eval;
            };
            let is_irelative = relocation.kind == RelocKind::IRelative;
            if !is_irelative && !relocation.kind.is_got_slot() {
                continue;
            }
            if eval.slots >= slot_budget {
                eval.truncated = true;
                break;
            }
            eval.slots += 1;
            let Ok(rel_offset) = usize::try_from(relocation.offset) else {
                eval.inconclusive += 1;
                continue;
            };
            let in_load = module.phdrs.iter().any(|phdr| {
                phdr.p_type == PT_LOAD
                    && rel_offset >= phdr.p_vaddr as usize
                    && phdr
                        .p_vaddr
                        .checked_add(phdr.p_memsz)
                        .is_some_and(|end| relocation.offset < end)
            });
            if !in_load {
                eval.inconclusive += 1;
                continue;
            }
            let Some(slot_addr) = module.base.checked_add(rel_offset) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(slot_region) = maps::region_of(context.regions, slot_addr) else {
                eval.inconclusive += 1;
                continue;
            };
            if !slot_region.perms.read {
                eval.inconclusive += 1;
                continue;
            }
            let Some(raw_value) = context.mem.read_word(slot_addr, word_size) else {
                eval.inconclusive += 1;
                continue;
            };
            let Ok(value) = usize::try_from(raw_value) else {
                eval.inconclusive += 1;
                continue;
            };
            if is_irelative {
                if value == 0 {
                    // 未解析/未使用的 IRELATIVE 槽为 0，与普通槽位的 0 值一样跳过。
                    continue;
                }
                let region = maps::region_of(context.regions, value);
                let kind = maps::classify_region(context.regions, value);
                match profile_region(region, kind) {
                    RegionProfile::Risky => eval.risky += 1,
                    RegionProfile::Inconclusive => eval.inconclusive += 1,
                    RegionProfile::ModuleFile => {
                        let valid = region.is_some_and(|target| {
                            region_is_current_module(target, module)
                                && module_exec_owns(module, value)
                        });
                        if valid {
                            eval.clean += 1;
                        } else {
                            eval.risky += 1;
                        }
                    }
                }
                continue;
            }
            let Ok(sym_index) = usize::try_from(relocation.sym_index) else {
                eval.inconclusive += 1;
                continue;
            };
            if sym_index == 0 {
                eval.inconclusive += 1;
                continue;
            }
            let Some(symbol) = image.symbol_at(sym_index) else {
                eval.inconclusive += 1;
                continue;
            };
            let Some(name) = image.symbol_name(&symbol) else {
                eval.inconclusive += 1;
                continue;
            };
            if name.is_empty() {
                eval.inconclusive += 1;
                continue;
            }
            let region = maps::region_of(context.regions, value);
            let kind = maps::classify_region(context.regions, value);
            let mut region_profile = profile_region(region, kind);
            let self_match = index_match(&module.symbols, name, value, module.base);

            let is_jump_slot = relocation.kind == RelocKind::JumpSlot;
            let lazy_candidates = image.lazy_plt_target_candidates(&relocation);
            let lazy_stub_exact = !bind_now
                && is_jump_slot
                && lazy_candidates.as_ref().is_some_and(|candidates| {
                    candidates.iter().any(|&vaddr| {
                        usize::try_from(vaddr)
                            .ok()
                            .and_then(|vaddr| module.base.checked_add(vaddr))
                            == Some(value)
                    })
                });
            let lazy_unverifiable = !bind_now && is_jump_slot && lazy_candidates.is_none();

            let mut same_module = false;
            let mut target_allowed = false;
            let mut target_ambiguous = false;
            let mut target_match = None;
            let owner = match module_owner(context.modules, value) {
                Ok(owner) => owner,
                Err(()) => {
                    target_ambiguous = true;
                    None
                }
            };
            let target_ifunc = owner.is_some_and(|target| {
                target
                    .symbols
                    .get(name)
                    .is_some_and(|candidates| candidates.iter().any(|symbol| symbol.is_ifunc()))
            });
            if let Some(target_region) = region {
                let same_path = target_region
                    .path
                    .as_deref()
                    .map(strip_deleted_suffix)
                    .map(|(trimmed, deleted)| !deleted && trimmed == module.path)
                    .unwrap_or(false);
                let owner_is_same = owner.is_some_and(|owner| owner.path == module.path);
                if same_path || owner_is_same {
                    same_module = true;
                    target_allowed = true;
                    if !target_region.perms.exec {
                        region_profile = RegionProfile::ModuleFile;
                    }
                    let inode_ok = target_region.inode == 0
                        || module.inode == 0
                        || target_region.inode == module.inode;
                    let dev_ok = target_region.inode == 0
                        || (target_region.dev_major == module.dev_major
                            && target_region.dev_minor == module.dev_minor);
                    if !inode_ok || !dev_ok {
                        target_ambiguous = true;
                    }
                } else if let Some(target_module) = owner {
                    target_allowed = context.allowed.allows_identity(
                        &target_module.path,
                        target_module.dev_major,
                        target_module.dev_minor,
                        target_module.inode,
                    );
                    if target_region.path.is_none() && !target_region.perms.exec {
                        region_profile = RegionProfile::ModuleFile;
                    }
                    if !target_ambiguous {
                        target_match =
                            index_match(&target_module.symbols, name, value, target_module.base);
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
                target_ifunc,
                symbol_versioned: symbol.is_versioned(),
                lazy_stub_exact,
                lazy_unverifiable,
                self_match,
                region_profile,
                target_executable: region.is_some_and(|region| region.perms.exec),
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
        let (parsed, parse_inconclusive, parse_truncated) = parse_modules(&regions, &records);
        report.parsed_modules = parsed.len();
        report.inconclusive = report.inconclusive.saturating_add(parse_inconclusive);
        report.truncated |= parse_truncated;
        if report.truncated {
            return Some(report);
        }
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
            let budget = MAX_GOT_SLOTS.saturating_sub(report.slots);
            let eval = evaluate_module(module, &context, budget);
            report.slots = report.slots.saturating_add(eval.slots);
            report.clean = report.clean.saturating_add(eval.clean);
            report.lazy = report.lazy.saturating_add(eval.lazy);
            report.weak_unresolved = report.weak_unresolved.saturating_add(eval.weak_unresolved);
            report.risky = report.risky.saturating_add(eval.risky);
            report.inconclusive = report.inconclusive.saturating_add(eval.inconclusive);
            if eval.truncated {
                report.truncated = true;
                break;
            }
        }
        Some(report)
    }

    #[poly]
    pub(crate) fn got_impl() -> Option<u64> {
        match analyze(None) {
            Some(report) => finish_report(&report),
            // 核心 /proc/self/maps 视图不可读/畸形/超限：按 fail-closed 低分编码。
            None => Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE)),
        }
    }

    /// 使用调用方提供的允许模块集合运行 GOT 扫描。
    #[poly]
    pub(crate) fn got_with_allowed(allowed: Option<&AllowedModules>) -> Option<u64> {
        match analyze(allowed) {
            Some(report) => finish_report(&report),
            None => Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE)),
        }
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
            start: 0x7000_0000,
            end: 0x7000_2000,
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
            value: 0x7000_1000,
            weak_symbol: false,
            symbol_ifunc: false,
            target_ifunc: false,
            symbol_versioned: false,
            lazy_stub_exact: false,
            lazy_unverifiable: false,
            self_match: Some(SymbolMatch::Match),
            region_profile: RegionProfile::ModuleFile,
            target_executable: true,
            target_same_module: true,
            target_allowed: true,
            target_ambiguous: false,
            target_match: None,
        }
    }

    #[test]
    fn lazy_plt_target_requires_exact_stub() {
        let mut observation = base_observation();
        observation.value = 0x7000_1006;
        observation.lazy_stub_exact = true;
        assert_eq!(classify_slot(&observation), SlotVerdict::LazyBinding);

        // 非精确 stub（例如仅落在 .plt 范围内的其它地址）不再豁免。
        observation.lazy_stub_exact = false;
        observation.self_match = Some(SymbolMatch::Mismatch);
        assert_eq!(classify_slot(&observation), SlotVerdict::Risk);

        // 无法建立精确 PLT 映射（stripped ELF）时不将未解析懒绑定判为风险。
        observation.lazy_unverifiable = true;
        assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);

        // 风险映射优先于 lazy 豁免。
        observation.lazy_unverifiable = false;
        observation.lazy_stub_exact = true;
        observation.region_profile = RegionProfile::Risky;
        assert_eq!(classify_slot(&observation), SlotVerdict::Risk);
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
                symbol_versioned: true,
                ..base_observation()
            },
        ] {
            let mut observation = conservative;
            observation.self_match = Some(SymbolMatch::Mismatch);
            assert_eq!(classify_slot(&observation), SlotVerdict::Inconclusive);
        }

        let mut ifunc = SlotObservation {
            symbol_ifunc: true,
            ..base_observation()
        };
        ifunc.self_match = Some(SymbolMatch::Mismatch);
        ifunc.target_match = Some(SymbolMatch::Unreliable);
        // IFUNC 目标位于可执行且允许/本模块映射时按区域校验通过。
        assert_eq!(classify_slot(&ifunc), SlotVerdict::Clean);
        ifunc.target_executable = false;
        assert_eq!(classify_slot(&ifunc), SlotVerdict::Risk);
        ifunc.target_executable = true;
        ifunc.target_same_module = false;
        ifunc.target_allowed = false;
        assert_eq!(classify_slot(&ifunc), SlotVerdict::Inconclusive);
        ifunc.region_profile = RegionProfile::Risky;
        assert_eq!(classify_slot(&ifunc), SlotVerdict::Risk);

        let mut target_ifunc = base_observation();
        target_ifunc.target_ifunc = true;
        target_ifunc.target_match = Some(SymbolMatch::Unreliable);
        assert_eq!(classify_slot(&target_ifunc), SlotVerdict::Clean);
        target_ifunc.target_executable = false;
        assert_eq!(classify_slot(&target_ifunc), SlotVerdict::Risk);
        target_ifunc.target_executable = true;
        target_ifunc.region_profile = RegionProfile::Risky;
        assert_eq!(classify_slot(&target_ifunc), SlotVerdict::Risk);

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
    fn allowed_modules_match_path_dev_and_inode() {
        let module = mock_region(Some("/usr/lib/libfoo.so"), true, false, true);
        let deleted = mock_region(Some("/usr/lib/libfoo.so (deleted)"), true, false, true);
        let mut wrong_inode = mock_region(Some("/usr/lib/libfoo.so"), true, false, true);
        wrong_inode.inode = 43;
        let mut wrong_dev = mock_region(Some("/usr/lib/libfoo.so"), true, false, true);
        wrong_dev.dev_minor = 2;
        let mut allowed = AllowedModules::default();
        assert!(!allowed.allows(&module));
        allowed.modules.push(ModuleIdentity {
            path: String::from("/usr/lib/libfoo.so"),
            dev_major: 0,
            dev_minor: 1,
            inode: 42,
        });
        assert!(allowed.allows(&module));
        assert!(!allowed.allows(&deleted));
        assert!(!allowed.allows(&wrong_inode));
        assert!(!allowed.allows(&wrong_dev));

        let regions = vec![module, deleted];
        let computed = AllowedModules::from_regions(&regions);
        assert!(computed.allows(&regions[0]));
        assert!(!computed.allows(&regions[1]));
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

    #[cfg(target_os = "linux")]
    #[test]
    // [SMOKE] 仅验证当前主机可判定且未误报，不代表检出能力；真实判定由 examples/report.rs 人工对比。
    fn smoke_host_got_clean_on_linux() {
        use lib_unknown_opaque::verify;

        let token = got().expect("got must be decidable on a clean Linux process");
        assert!(verify(token).expect("token verifies").0);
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

        let truncated = GotReport {
            modules: 1,
            parsed_modules: 1,
            slots: 1,
            clean: 1,
            truncated: true,
            ..GotReport::default()
        };
        let token = finish_report(&truncated).expect("truncated report yields risk token");
        assert!(!verify(token).expect("token verifies").0);

        let weak_only = GotReport {
            modules: 1,
            parsed_modules: 1,
            slots: 1,
            lazy: 1,
            ..GotReport::default()
        };
        assert!(finish_report(&weak_only).is_none());
    }
}
