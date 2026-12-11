// SPDX-License-Identifier: MPL-2.0

//! 已加载 ELF 镜像的发现与动态段解析。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::elf;
use crate::resolve::utils::{MAX_PATH_LEN, c_bytes, read_unaligned};
use core::ffi::c_char;
use lib_unknown_lock::OnceLock;

/// `struct r_debug` 地址缓存。
///
/// 该地址由加载器在进程生命周期内保持稳定：`dlopen` / `dlmopen` 只会向链表或
/// `r_debug_extended.r_next` 链追加节点，不会改变主命名空间的 `r_debug` 地址，
/// 因此缓存后依然能发现后续新加载的镜像与新命名空间。
///
/// 使用 [`OnceLock::set`] 做非阻塞发布：并发首次解析时即使竞争失败也不会等待，
/// 保持 `resolve` 冷路径「绝不阻塞」的既有约束。
static R_DEBUG: OnceLock<usize> = OnceLock::new();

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

/// `r_debug_extended` 中 `r_next` 字段的偏移。
///
/// `struct r_debug` 在 64 位下为 40 字节、32 位下为 20 字节，均为 5 个机器字。
#[inline]
const fn r_debug_next_offset() -> usize {
    5 * elf::word()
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

    /// 返回模块路径字节；主可执行文件通常返回 `None`。
    ///
    /// 使用有界 `c_bytes` 而非 `CStr::from_ptr`，避免生成对 libc `strlen` 的
    /// 隐式调用；同时防止损坏的 `l_name` 导致无界扫描。
    #[inline]
    pub(crate) fn path_bytes(&self) -> Option<&[u8]> {
        if self.name.is_null() {
            return None;
        }
        // SAFETY: `l_name` 是加载器维护的 NUL 结尾字符串，`c_bytes` 严格限制在
        // `MAX_PATH_LEN` 字节内扫描。
        let bytes = unsafe { c_bytes(self.name.cast::<u8>(), MAX_PATH_LEN) }?;
        (!bytes.is_empty()).then_some(bytes)
    }

    /// 在 `.dynsym` 中查找名称，返回 `(addr, is_default_version)`。
    #[inline]
    pub(crate) fn lookup_classified(&self, name: &[u8]) -> Option<(usize, bool)> {
        super::lookup::symbol_classified(self, name)
    }
}

/// 遍历 `link_map` 单链表（含 `dlmopen` 创建的扩展命名空间）的迭代器。
///
/// 实现 `Copy`，便于按多轮策略复用同一次 `/proc/self/auxv` 发现的 `r_debug`，
/// 避免重复系统调用。
#[derive(Clone, Copy)]
pub(crate) struct ImageIter {
    /// 当前命名空间的 `struct r_debug` 地址。
    r_debug: usize,
    /// 当前命名空间的 `link_map` 节点。
    next: usize,
    /// 跨命名空间累计步数，用于防御环形/损坏链表。
    steps: usize,
    /// 已遍历的命名空间数量。
    namespaces: usize,
}

impl ImageIter {
    fn new(r_debug: usize) -> Self {
        Self {
            r_debug,
            next: map_of(r_debug),
            steps: 0,
            namespaces: 0,
        }
    }

    /// 切换到 `r_next` 指向的下一个命名空间。
    fn next_namespace(&mut self) -> bool {
        const MAX_NAMESPACES: usize = 64;
        if self.namespaces >= MAX_NAMESPACES || self.r_debug == 0 {
            return false;
        }
        // SAFETY: `r_debug` 来自加载器；`r_version` 位于结构首字段。
        let version = unsafe { read_unaligned::<i32>(self.r_debug) };
        if version < 2 {
            return false;
        }
        // SAFETY: `r_version >= 2` 时 `r_next` 字段存在，位于 `r_debug` 之后。
        let next =
            unsafe { read_unaligned::<usize>(self.r_debug.wrapping_add(r_debug_next_offset())) };
        if next == 0 || next == self.r_debug {
            return false;
        }
        self.r_debug = next;
        self.next = map_of(next);
        self.namespaces += 1;
        true
    }
}

impl Iterator for ImageIter {
    type Item = Image;

    fn next(&mut self) -> Option<Image> {
        // 累计步数上限用于防御环形或损坏的链表；真实进程通常少于 200 个模块。
        const MAX_IMAGES: usize = 1024;
        loop {
            while self.next != 0 && self.steps < MAX_IMAGES {
                self.steps += 1;
                let current = self.next;
                // SAFETY: `current` 来自 `r_debug.r_map` 链路，每个节点都是有效的
                // `struct link_map`；`l_next` 位于第 4 个机器字字段。
                self.next =
                    unsafe { read_unaligned::<usize>(current.wrapping_add(link_map_field(3))) };
                // SAFETY: 同上，节点在进程生命周期内保持有效。
                if let Some(image) = unsafe { Image::from_link_map(current) } {
                    return Some(image);
                }
            }
            if !self.next_namespace() {
                return None;
            }
        }
    }
}

/// 读取指定 `r_debug` 的 `r_map` 链表头。
#[inline]
fn map_of(r_debug: usize) -> usize {
    if r_debug == 0 {
        return 0;
    }
    // SAFETY: `r_debug` 由加载器维护；`r_map` 位于结构第 2 个机器字字段。
    unsafe { read_unaligned::<usize>(r_debug.wrapping_add(r_debug_map_offset())) }
}

/// 返回进程已加载模块的迭代器（含 `dlmopen` 扩展命名空间）。
#[poly(inline = 0.3)]
pub(crate) fn images() -> ImageIter {
    ImageIter::new(r_debug().unwrap_or(0))
}

/// 返回主命名空间的 `struct r_debug` 地址。
///
/// 首次调用通过内置裸系统调用读取 `/proc/self/auxv` 的 `AT_PHDR` / `AT_PHENT` /
/// `AT_PHNUM` 定位主程序动态段，不依赖链接器符号（如 `__ehdr_start`）或 `libc`；
/// 结果随后由 [`R_DEBUG`] 缓存，后续未命中不再触发系统调用。
#[poly(inline = 0.2)]
fn r_debug() -> Option<usize> {
    if let Some(&debug) = R_DEBUG.get() {
        return Some(debug);
    }
    let debug = auxv_dynamic().and_then(debug_of_dynamic)?;
    // 最佳努力发布：若并发线程已抢先完成，本次直接使用自己算出的值。
    let _ = R_DEBUG.set(debug);
    Some(debug)
}

/// 从动态段读取加载器写入的 `struct r_debug` 指针。
#[poly(inline = 0.3)]
fn debug_of_dynamic(dynamic: usize) -> Option<usize> {
    // SAFETY: `dynamic` 指向有效的 `PT_DYNAMIC` 段。
    let debug = unsafe { dyn_find(dynamic, elf::DT_DEBUG) }?;
    if debug == 0 {
        return None;
    }
    // SAFETY: `DT_DEBUG` 由加载器写入指向 `struct r_debug` 的指针；`r_version`
    // 在加载器完成初始化后应大于 0。
    let version = unsafe { read_unaligned::<i32>(debug) };
    (version > 0).then_some(debug)
}

/// 通过 `/proc/self/auxv` 定位主可执行文件的 `PT_DYNAMIC`。
///
/// 借助内核提供的辅助向量拿到主程序的程序头表，从而在**动态链接的主程序**
/// 以及注入到该进程中的 `.so` / shellcode 里定位 `DT_DEBUG`。
///
/// 完全静态或 static-pie 主程序没有加载器写入的非零 `DT_DEBUG`，此时返回
/// `None`；这是动态符号解析本身的边界，不是可回退的错误。
#[poly(inline = 0.1, cold = 0.2)]
fn auxv_dynamic() -> Option<usize> {
    use crate::os::linux::errno::EINTR;
    use crate::os::unix::{
        abi::AT_FDCWD,
        fd::{close, read},
        fs::{open, openat},
    };
    use crate::syscall::flags;
    use lib_unknown_errors::ErrType;

    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;

    // 优先 `openat`：现代 seccomp 策略通常只放行 `openat` 而拦截旧式 `open`；
    // 对极老内核再回退 `open`。
    let auxv = c"/proc/self/auxv";
    let open_flags = flags::O_RDONLY | flags::O_CLOEXEC;
    let fd = openat(AT_FDCWD, auxv, open_flags, 0)
        .or_else(|_| open(auxv, open_flags, 0))
        .ok()?;

    let entry_size = 2 * elf::word();
    let mut buf = [0u8; 256];
    let mut carry = 0usize;
    let mut phdr = None;
    let mut phent = None;
    let mut phnum = None;

    'read: loop {
        let cap = (buf.len() / entry_size) * entry_size;
        let n = match read(fd, &mut buf[carry..cap]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.err_type(), ErrType::SysCallRet(code) if code == EINTR as isize) =>
            {
                continue;
            }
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
        // 逐字节搬运尾部；使用 volatile 读取避免 LLVM 将循环降级为对
        // `memmove` 的外部调用（自举解析器不能依赖 libc）。
        let mut index = 0usize;
        while index < carry {
            // SAFETY: `aligned + index < total <= buf.len()`。
            buf[index] = unsafe { core::ptr::read_volatile(buf.as_ptr().add(aligned + index)) };
            index += 1;
        }
    }
    let _ = close(fd);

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
