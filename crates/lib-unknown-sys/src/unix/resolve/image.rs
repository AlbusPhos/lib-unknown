// SPDX-License-Identifier: MPL-2.0

//! 已加载 ELF 镜像的发现与动态段解析。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::elf;
use crate::utils::read_unaligned;
use core::ffi::{CStr, c_char};
use lib_unknown_lock::OnceLock;

/// `r_debug.r_map` 链表头地址缓存。
///
/// 该地址由加载器在进程生命周期内保持稳定：`dlopen` 只会向链表尾部追加节点，
/// 不会改变头指针，因此缓存后依然能发现后续新加载的镜像。
///
/// 使用 [`OnceLock::set`] 做非阻塞发布：并发首次解析时即使竞争失败也不会等待，
/// 保持 `resolve` 冷路径「绝不阻塞」的既有约束。
static R_MAP_HEAD: OnceLock<usize> = OnceLock::new();

/// 单个已加载 ELF 镜像的动态符号表视图。
///
/// 所有字段都是进程内已映射地址，视图本身不拥有任何资源，可自由复制。
#[derive(Clone, Copy)]
pub(crate) struct Image {
    /// 模块路径，来自 `link_map.l_name`；主可执行文件通常为空串。
    pub(crate) name: *const c_char,
    /// 加载基址，来自 `link_map.l_addr`。
    pub(crate) bias: usize,
    /// 字符串表起始地址（已归一化为绝对地址）。
    pub(crate) strtab: usize,
    /// 符号表起始地址（已归一化为绝对地址）。
    pub(crate) symtab: usize,
    /// 单个符号表条目字节数。
    pub(crate) syment: usize,
    /// `.gnu.hash` 起始地址，缺省为 0。
    pub(crate) gnu: usize,
    /// `.hash` 起始地址，缺省为 0。
    pub(crate) sysv: usize,
    /// `.gnu.version` 起始地址，缺省为 0。
    pub(crate) versym: usize,
    /// `DT_STRSZ`，缺省为 0（表示不做越界校验）。
    pub(crate) strsz: usize,
}

/// `link_map` 中第 `index` 个机器字字段的偏移。
#[inline]
const fn link_map_field(index: usize) -> usize {
    index * elf::word()
}

/// `r_debug` 中 `r_map` 字段的偏移。
///
/// `r_version` 为 `int`，其后紧跟指针；64 位下存在 4 字节填充，32 位下没有填充，
/// 因此该偏移恰好等于一个机器字的宽度。
#[inline]
const fn r_debug_map_offset() -> usize {
    elf::word()
}

/// 在动态段中查找单个标签 `tag` 的值。
///
/// # Safety
///
/// `dynamic` 必须指向有效的 `PT_DYNAMIC` 段，且在调用期间保持映射。
#[poly(inline = 0.3)]
unsafe fn dyn_find(dynamic: usize, tag: i64) -> Option<usize> {
    // 上限用于防御损坏的动态段；真实动态段条目数为几十量级。
    const MAX_ENTRIES: usize = 4096;
    for index in 0..MAX_ENTRIES {
        let entry = dynamic.wrapping_add(index.wrapping_mul(elf::dyn_size()));
        // SAFETY: 调用方保证 `dynamic` 指向有效动态段，索引受上限约束。
        let current = unsafe { elf::dyn_tag(entry) };
        if current == elf::DT_NULL {
            return None;
        }
        if current == tag {
            // SAFETY: 同上，`d_un` 与 `d_tag` 位于同一条目内。
            return Some(unsafe { elf::dyn_val(entry) });
        }
    }
    None
}

impl Image {
    /// 从 `link_map` 节点构造镜像视图。
    ///
    /// # Safety
    ///
    /// `link_map` 必须指向有效的 `struct link_map`，其 `l_ld` 必须指向有效的
    /// `PT_DYNAMIC` 段，且两者在本次调用期间保持映射。
    #[poly(inline = 0.2)]
    unsafe fn from_link_map(link_map: usize) -> Option<Self> {
        // SAFETY: 调用方保证 `link_map` 指向有效的 `struct link_map`。
        let bias = unsafe { read_unaligned::<usize>(link_map.wrapping_add(link_map_field(0))) };
        // SAFETY: `l_name` 是 `link_map` 的第 2 个机器字字段。
        let name = unsafe { read_unaligned::<usize>(link_map.wrapping_add(link_map_field(1))) }
            as *const c_char;
        // SAFETY: `l_ld` 是 `link_map` 的第 3 个机器字字段。
        let dynamic = unsafe { read_unaligned::<usize>(link_map.wrapping_add(link_map_field(2))) };
        if dynamic == 0 {
            return None;
        }
        // SAFETY: 调用方保证 `dynamic` 指向有效动态段。
        unsafe { Self::from_dynamic(name, bias, dynamic) }
    }

    /// 单次遍历 `PT_DYNAMIC` 构造镜像视图。
    ///
    /// # Safety
    ///
    /// `dynamic` 必须指向有效的 `PT_DYNAMIC` 段，`name` 必须为空或指向合法的
    /// NUL 结尾字符串，且在视图使用期间保持映射。
    #[poly(inline = 0.2)]
    unsafe fn from_dynamic(name: *const c_char, bias: usize, dynamic: usize) -> Option<Self> {
        const MAX_ENTRIES: usize = 4096;

        let mut strtab = None;
        let mut symtab = None;
        let mut syment = None;
        let mut gnu = None;
        let mut sysv = None;
        let mut versym = None;
        let mut strsz = 0usize;

        for index in 0..MAX_ENTRIES {
            let entry = dynamic.wrapping_add(index.wrapping_mul(elf::dyn_size()));
            // SAFETY: 调用方保证 `dynamic` 指向有效动态段，索引受上限约束。
            let tag = unsafe { elf::dyn_tag(entry) };
            if tag == elf::DT_NULL {
                break;
            }
            // SAFETY: `d_un` 与 `d_tag` 位于同一动态段条目内。
            let val = unsafe { elf::dyn_val(entry) };
            match tag {
                elf::DT_STRTAB => strtab = Some(val),
                elf::DT_SYMTAB => symtab = Some(val),
                elf::DT_SYMENT => syment = Some(val),
                elf::DT_GNU_HASH => gnu = Some(val),
                elf::DT_HASH => sysv = Some(val),
                elf::DT_VERSYM => versym = Some(val),
                elf::DT_STRSZ => strsz = val,
                _ => {}
            }
        }

        let strtab = strtab?;
        let symtab = symtab?;
        // vDSO 等内核生成的镜像在动态段中保存相对偏移，普通 `.so` 则已被加载器
        // 填成绝对地址；两种形式统一归一到绝对地址。
        let rebase = |value: usize| {
            if value < bias {
                bias.wrapping_add(value)
            } else {
                value
            }
        };
        Some(Self {
            name,
            bias,
            strtab: rebase(strtab),
            symtab: rebase(symtab),
            syment: syment.unwrap_or(2 * elf::word()).max(elf::word()),
            gnu: gnu.map_or(0, rebase),
            sysv: sysv.map_or(0, rebase),
            versym: versym.map_or(0, rebase),
            strsz,
        })
    }

    /// 返回模块路径；主可执行文件通常返回 `None`。
    #[inline]
    pub(crate) fn path(&self) -> Option<&CStr> {
        if self.name.is_null() {
            return None;
        }
        // SAFETY: `l_name` 是加载器维护的 NUL 结尾字符串，生命周期与模块一致。
        let cstr = unsafe { CStr::from_ptr(self.name) };
        (!cstr.is_empty()).then_some(cstr)
    }

    /// 在 `.dynsym` 中查找名称并返回最终可调用地址。
    #[inline]
    pub(crate) fn lookup(&self, name: &[u8], policy: super::VersionPolicy) -> Option<usize> {
        super::lookup::symbol(self, name, policy)
    }
}

/// 遍历 `link_map` 单链表的迭代器。
///
/// 实现 `Copy`，便于按多轮策略复用同一次 `/proc/self/auxv` 发现的链表头，避免重复系统调用。
#[derive(Clone, Copy)]
pub(crate) struct ImageIter {
    next: usize,
    steps: usize,
}

impl Iterator for ImageIter {
    type Item = Image;

    fn next(&mut self) -> Option<Image> {
        // 累计步数上限用于防御环形或损坏的链表；真实进程通常少于 200 个模块。
        const MAX_IMAGES: usize = 1024;
        while self.next != 0 && self.steps < MAX_IMAGES {
            self.steps += 1;
            let current = self.next;
            // SAFETY: `current` 来自 `r_debug.r_map` 链路，每个节点都是有效的
            // `struct link_map`；`l_next` 位于第 4 个机器字字段。
            self.next = unsafe { read_unaligned::<usize>(current.wrapping_add(link_map_field(3))) };
            // SAFETY: 同上，节点在进程生命周期内保持有效。
            if let Some(image) = unsafe { Image::from_link_map(current) } {
                return Some(image);
            }
        }
        None
    }
}

/// 返回进程已加载模块的迭代器。
#[poly(inline = 0.3)]
pub(crate) fn images() -> ImageIter {
    ImageIter {
        next: head().unwrap_or(0),
        steps: 0,
    }
}

/// 返回 `r_debug.r_map` 指向的链表头。
///
/// 首次调用通过内置裸系统调用读取 `/proc/self/auxv` 的 `AT_PHDR` / `AT_PHENT` /
/// `AT_PHNUM` 定位主程序动态段，不依赖链接器符号（如 `__ehdr_start`）或 `libc`；
/// 结果随后由 [`R_MAP_HEAD`] 缓存，后续未命中不再触发系统调用。
#[poly(inline = 0.2)]
fn head() -> Option<usize> {
    if let Some(&head) = R_MAP_HEAD.get() {
        return Some(head);
    }
    let head = auxv_dynamic().and_then(map_head)?;
    // 最佳努力发布：若并发线程已抢先完成，本次直接使用自己算出的值。
    let _ = R_MAP_HEAD.set(head);
    Some(head)
}

/// 从动态段读取 `r_debug.r_map`。
#[poly(inline = 0.3)]
fn map_head(dynamic: usize) -> Option<usize> {
    // SAFETY: `dynamic` 指向有效的 `PT_DYNAMIC` 段。
    let debug = unsafe { dyn_find(dynamic, elf::DT_DEBUG) }?;
    if debug == 0 {
        return None;
    }
    // SAFETY: `DT_DEBUG` 由加载器写入指向 `struct r_debug` 的指针。
    let map = unsafe { read_unaligned::<usize>(debug.wrapping_add(r_debug_map_offset())) };
    (map != 0).then_some(map)
}

/// 通过 `/proc/self/auxv` 定位主可执行文件的 `PT_DYNAMIC`。
///
/// 借助内核提供的辅助向量拿到主程序的程序头表，从而在静态链接、被 `dlopen` 加载的
/// `.so` 以及无链接脚本的 shellcode 环境中都能自举定位 `DT_DEBUG`。
#[poly(inline = 0.1, cold = 0.2)]
fn auxv_dynamic() -> Option<usize> {
    use crate::unix::syscall::{errors::ErrType, flags, sys_close, sys_open, sys_read};

    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;
    const EINTR: isize = 4;

    let fd = sys_open(c"/proc/self/auxv", flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;

    let entry_size = 2 * elf::word();
    let mut buf = [0u8; 256];
    let mut carry = 0usize;
    let mut phdr = None;
    let mut phent = None;
    let mut phnum = None;

    'read: loop {
        let cap = (buf.len() / entry_size) * entry_size;
        let n = match sys_read(fd, &mut buf[carry..cap]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.err_type(), ErrType::SysCallRet(EINTR)) => continue,
            Err(_) => break,
        };
        let total = carry + n;
        let aligned = total - (total % entry_size);
        for raw in buf[..aligned].chunks_exact(entry_size) {
            let key = read_word(raw);
            let value = read_word(&raw[elf::word()..]);
            if key == 0 {
                break 'read;
            }
            match key {
                AT_PHDR => phdr = Some(value),
                AT_PHENT => phent = Some(value),
                AT_PHNUM => phnum = Some(value),
                _ => {}
            }
            if phdr.is_some() && phent.is_some() && phnum.is_some() {
                break 'read;
            }
        }
        carry = total - aligned;
        if carry > 0 {
            buf.copy_within(aligned..total, 0);
        }
    }
    let _ = sys_close(fd);

    let phdr = usize::try_from(phdr?).ok()?;
    let phnum = usize::try_from(phnum?).ok()?;
    let default_phent = if elf::word() == 8 { 56 } else { 32 };
    let phentsize = phent
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v >= default_phent)
        .unwrap_or(default_phent);

    // SAFETY: `AT_PHDR`/`AT_PHENT`/`AT_PHNUM` 由内核写入，指向主程序已映射的程序头表。
    unsafe { dynamic_of_phdr(phdr, phentsize, phnum) }
}

/// 按小端字节序读取一个机器字（当前支持的 Linux/Android 架构均为小端）。
#[inline]
fn read_word(bytes: &[u8]) -> u64 {
    const WIDTH: usize = core::mem::size_of::<usize>();
    bytes
        .iter()
        .take(WIDTH)
        .enumerate()
        .fold(0u64, |value, (index, &byte)| {
            value | (u64::from(byte) << (8 * index))
        })
}

/// 通过程序头表地址定位 `PT_DYNAMIC`。
///
/// # Safety
///
/// `phdr` 必须指向已映射的程序头表，`phentsize` 与 `phnum` 与实际布局一致。
#[poly(inline = 0.2)]
unsafe fn dynamic_of_phdr(phdr: usize, phentsize: usize, phnum: usize) -> Option<usize> {
    let mut bias = None;
    let mut dynamic = None;
    for index in 0..phnum.min(1024) {
        let entry = phdr.wrapping_add(index.wrapping_mul(phentsize));
        // SAFETY: 调用方保证程序头表已映射且 `phnum` 准确。
        let kind = unsafe { elf::phdr_type(entry) };
        // SAFETY: 同上。
        let vaddr = unsafe { elf::phdr_vaddr(entry) };
        // `PT_PHDR` 的 p_vaddr 就是程序头表自身的链接期地址，因此
        // `AT_PHDR - p_vaddr` 直接给出加载基址。
        if kind == elf::PT_PHDR {
            bias = Some(phdr.wrapping_sub(vaddr));
        }
        if kind == elf::PT_DYNAMIC {
            dynamic = Some(vaddr);
        }
    }
    let bias = bias?;
    dynamic.map(|vaddr| bias.wrapping_add(vaddr))
}
