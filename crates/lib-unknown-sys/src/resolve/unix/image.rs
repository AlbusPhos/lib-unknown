// SPDX-License-Identifier: MPL-2.0

//! 已加载 ELF 镜像的发现与动态段解析。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use crate::resolve::utils::{MAX_PATH_LEN, c_bytes, read_unaligned};
use core::ffi::c_char;
use lib_unknown_binfmt::{ReadAt, elf as binfmt_elf};
use lib_unknown_lock::OnceLock;

/// 只读地址空间读取适配器：`ReadAt::offset` 被视为运行时绝对地址。
struct AddressReader;

impl ReadAt for AddressReader {
    fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let addr = usize::try_from(offset).ok()?;
        for (index, slot) in out.iter_mut().enumerate() {
            // SAFETY: `offset` 由 ELF 解析器根据已加载镜像的动态段/符号表地址计算；
            // 与既有裸指针路径相同，调用期间镜像保持映射。逐字节 volatile 读取避免
            // 生成隐式 libc memcpy 调用。
            *slot = unsafe { core::ptr::read_volatile(addr.wrapping_add(index) as *const u8) };
        }
        Some(out.len())
    }
}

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
/// `name` 来自 `link_map.l_name`；符号表字段由 `lib-unknown-binfmt` 的
/// 零分配内存 ELF 解析器持有，可自由复制。
#[derive(Clone, Copy)]
pub(crate) struct Image {
    /// 模块路径，来自 `link_map.l_name`；主可执行文件通常为空串。
    pub(crate) name: *const c_char,
    /// 已解析的 ELF 动态符号视图。
    inner: binfmt_elf::MemoryImage,
}

/// `link_map` 中第 `index` 个机器字字段的偏移。
#[inline]
const fn link_map_field(index: usize) -> usize {
    index * core::mem::size_of::<usize>()
}

/// `r_debug` 中 `r_map` 字段的偏移。
///
/// `r_version` 为 `int`，其后紧跟指针；64 位下存在 4 字节填充，32 位下没有填充，
/// 因此该偏移恰好等于一个机器字的宽度。
#[inline]
const fn r_debug_map_offset() -> usize {
    core::mem::size_of::<usize>()
}

/// `r_debug_extended` 中 `r_next` 字段的偏移。
///
/// `struct r_debug` 在 64 位下为 40 字节、32 位下为 20 字节，均为 5 个机器字。
#[inline]
const fn r_debug_next_offset() -> usize {
    5 * core::mem::size_of::<usize>()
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
        let is_64 = cfg!(target_pointer_width = "64");
        let inner = binfmt_elf::parse_dynamic_memory(
            &AddressReader,
            u64::try_from(dynamic).ok()?,
            u64::try_from(bias).ok()?,
            is_64,
        )?;
        Some(Self { name, inner })
    }

    /// 返回模块路径字节；主可执行文件通常返回 `None`。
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
        let symbol = binfmt_elf::lookup_symbol(&AddressReader, &self.inner, name)?;
        let mut address = usize::try_from(symbol.address).ok()?;
        if symbol.is_ifunc {
            // SAFETY: IFUNC 符号的 st_value 指向无参解析器；加载器保证镜像已完成
            // 重定位后调用安全。`AddressReader` 已从动态符号表解析出该地址。
            let resolver: unsafe extern "C" fn() -> usize =
                unsafe { core::mem::transmute(address) };
            // SAFETY: 同上，resolver ABI 为 `void *(*)(void)`。
            let resolved = unsafe { resolver() };
            if resolved == 0 {
                return None;
            }
            address = resolved;
        }
        Some((address, symbol.is_default_version))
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
    let is_64 = cfg!(target_pointer_width = "64");
    let debug = usize::try_from(binfmt_elf::read_debug_pointer(
        &AddressReader,
        u64::try_from(dynamic).ok()?,
        is_64,
    )?)
    .ok()?;
    if debug == 0 {
        return None;
    }
    // SAFETY: `DT_DEBUG` 由加载器写入指向 `struct r_debug` 的指针；`r_version`
    // 在加载器完成初始化后应大于 0。
    let version = unsafe { read_unaligned::<i32>(debug) };
    (version > 0).then_some(debug)
}

/// 按小端字节序读取一个机器字（当前支持的 Linux/Android 架构均为小端）。
#[poly]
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

    let word = core::mem::size_of::<usize>();
    let entry_size = 2 * word;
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
            let value = read_word(&raw[word..]);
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
    let default_phent = if word == 8 { 56 } else { 32 };
    let phentsize = phent
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v >= default_phent)
        .unwrap_or(default_phent);

    let dynamic = binfmt_elf::find_dynamic_from_phdr(
        &AddressReader,
        u64::try_from(phdr).ok()?,
        phentsize,
        phnum,
        word == 8,
    )?;
    usize::try_from(dynamic).ok()
}
