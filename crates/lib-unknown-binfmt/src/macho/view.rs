// SPDX-License-Identifier: MPL-2.0

//! 零分配 Mach-O 64 位小端文件字节借用视图与惰性遍历接口。

use lib_unknown_polymorphism::poly;

use crate::error::ParseError;

/// 32 位小端 Mach-O 魔数（按小端读入后的主机序数值）。
pub const MH_MAGIC: u32 = 0xfeed_face;
/// 64 位小端 Mach-O 魔数（按小端读入后的主机序数值）。
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// fat / universal 镜像魔数（主机序常规值）。
pub const FAT_MAGIC: u32 = 0xcafe_babe;
/// fat / universal 镜像魔数（按小端读入后的交换值）。
pub const FAT_CIGAM: u32 = 0xbeba_feca;
/// 64 位 fat 镜像魔数（主机序常规值）。
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// 64 位 fat 镜像魔数（按小端读入后的交换值）。
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

/// `LC_SEGMENT`。
pub const LC_SEGMENT: u32 = 0x1;
/// `LC_SEGMENT_64`。
pub const LC_SEGMENT_64: u32 = 0x19;
/// `LC_FUNCTION_STARTS`。
pub const LC_FUNCTION_STARTS: u32 = 0x26;

/// 段/节名称字段长度。
pub const NAME_LEN: usize = 16;

/// Mach 虚拟内存保护位：可读。
pub const VM_PROT_READ: u32 = 0x1;
/// Mach 虚拟内存保护位：可写。
pub const VM_PROT_WRITE: u32 = 0x2;
/// Mach 虚拟内存保护位：可执行。
pub const VM_PROT_EXECUTE: u32 = 0x4;

/// 节属性：纯指令节。
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
/// 节属性：包含指令。
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// 允许解析的最大 load command 数量。
pub(crate) const MAX_LOAD_COMMANDS: usize = 4096;
/// 允许解析的最大 `sizeofcmds`。
pub const MAX_LOAD_COMMANDS_SIZE: usize = 4 * 1024 * 1024;
/// 允许解码的最大函数起始地址数量。
pub const MAX_FUNCTION_STARTS: usize = 1_000_000;
/// `LC_FUNCTION_STARTS` 数据长度上限。
const MAX_FUNCTION_STARTS_DATA: usize = 16 * 1024 * 1024;

/// 解析后的 Mach-O 头字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachHeader {
    /// 是否为 64 位 Mach-O。
    pub is_64: bool,
    /// CPU 类型（如 `CPU_TYPE_ARM64`）。
    pub cputype: u32,
    /// CPU 子类型。
    pub cpusubtype: u32,
    /// 文件类型（如可执行文件 `2`、动态库 `6`）。
    pub filetype: u32,
    /// load command 数量。
    pub ncmds: u32,
    /// load command 字节总长度。
    pub sizeofcmds: u32,
    /// 头标志位。
    pub flags: u32,
    /// 64 位头保留字段；32 位头为 `0`。
    pub reserved: u32,
}

/// 解析后的 segment 元数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// 原始 16 字节段名（NUL 填充）。
    pub name: [u8; NAME_LEN],
    /// 未滑动（unslid）虚拟基址。
    pub vmaddr: u64,
    /// 虚拟大小。
    pub vmsize: u64,
    /// 文件偏移。
    pub fileoff: u64,
    /// 文件大小。
    pub filesize: u64,
    /// 最大保护位。
    pub maxprot: u32,
    /// 初始（当前）保护位。
    pub initprot: u32,
    /// 段标志。
    pub flags: u32,
    /// 该段在节迭代顺序中的起始下标。
    pub first_section: usize,
    /// 该段包含的节数量。
    pub section_count: usize,
}

impl Segment {
    /// 返回去除 NUL 填充后的段名字节。
    #[must_use]
    #[poly]
    pub fn name_bytes(&self) -> &[u8] {
        trimmed_name(&self.name)
    }

    /// 段保护位是否符合预期（`__TEXT` / `__TEXT_EXEC` 恰为 `R+X`，其它段不得 `W+X`）。
    #[must_use]
    #[poly]
    pub fn permissions_ok(&self) -> bool {
        segment_permissions_ok(self.name_bytes(), self.initprot)
    }
}

/// 解析后的 section 元数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// 原始 16 字节节名（NUL 填充）。
    pub sectname: [u8; NAME_LEN],
    /// 原始 16 字节所属段名（NUL 填充）。
    pub segname: [u8; NAME_LEN],
    /// 未滑动（unslid）虚拟地址。
    pub addr: u64,
    /// 节大小。
    pub size: u64,
    /// 节在文件中的偏移。
    pub offset: u32,
    /// 对齐指数。
    pub align: u32,
    /// 重定位项文件偏移。
    pub reloff: u32,
    /// 重定位项数量。
    pub nreloc: u32,
    /// 节标志 / 属性位。
    pub flags: u32,
    /// 所属段在段迭代顺序中的下标。
    pub segment_index: usize,
}

impl Section {
    /// 返回去除 NUL 填充后的节名字节。
    #[must_use]
    #[poly]
    pub fn sectname_bytes(&self) -> &[u8] {
        trimmed_name(&self.sectname)
    }

    /// 返回去除 NUL 填充后的所属段名字节。
    #[must_use]
    #[poly]
    pub fn segname_bytes(&self) -> &[u8] {
        trimmed_name(&self.segname)
    }

    /// 该节是否属于可执行代码（指令属性位或位于 `__TEXT_EXEC` 段）。
    #[must_use]
    #[poly]
    pub fn is_code(&self) -> bool {
        self.segname_bytes() == b"__TEXT_EXEC"
            || self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }
}

/// `LC_FUNCTION_STARTS`（linkedit data command）的原始位置信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkeditData {
    /// 在 `__LINKEDIT` 中的文件偏移。
    pub data_off: u32,
    /// 数据字节长度。
    pub data_size: u32,
}

/// 返回原始 16 字节名称字段去除 NUL 填充后的有效字节。
#[must_use]
#[poly]
pub fn trimmed_name(raw: &[u8; NAME_LEN]) -> &[u8] {
    let len = raw.iter().position(|&byte| byte == 0).unwrap_or(NAME_LEN);
    &raw[..len]
}

/// 判断段权限是否符合预期。
///
/// `__TEXT` 与 `__TEXT_EXEC` 必须为 `R+X`（存在读、存在执行、不得可写）；
/// 其它段允许任意组合，但不得同时具有写与执行（W^X）。
#[must_use]
#[poly]
pub fn segment_permissions_ok(name: &[u8], initprot: u32) -> bool {
    let read = initprot & VM_PROT_READ != 0;
    let write = initprot & VM_PROT_WRITE != 0;
    let execute = initprot & VM_PROT_EXECUTE != 0;
    if name == b"__TEXT" || name == b"__TEXT_EXEC" {
        read && execute && !write
    } else {
        !(write && execute)
    }
}

/// 由 Mach-O 头前缀计算完整“头 + load commands”所需的字节长度。
///
/// 仅接受 32/64 位小端 Mach-O；fat/universal 与其它魔数返回 `None`。
/// 前缀至少需包含完整头（28/32 字节）；`ncmds` 或 `sizeofcmds` 超限返回 `None`。
#[must_use]
#[poly]
pub fn image_len(prefix: &[u8]) -> Option<usize> {
    let magic = read_u32(prefix, 0)?;
    if magic != MH_MAGIC_64 {
        return None;
    }
    let is_64 = true;
    let header_size = if is_64 { 32 } else { 28 };
    if prefix.len() < header_size {
        return None;
    }
    let ncmds = read_u32(prefix, 16)? as usize;
    let sizeofcmds = read_u32(prefix, 20)? as usize;
    if ncmds > MAX_LOAD_COMMANDS || sizeofcmds > MAX_LOAD_COMMANDS_SIZE {
        return None;
    }
    header_size.checked_add(sizeofcmds)
}

/// 检查 `LC_FUNCTION_STARTS` 数据长度是否在保守上限内。
#[must_use]
#[poly]
pub fn function_starts_size_ok(size: usize) -> bool {
    size > 0 && size <= MAX_FUNCTION_STARTS_DATA
}

/// Mach-O 文件借用视图（借用调用方提供的头 + load commands 字节）。
#[derive(Clone, Copy, Debug)]
pub struct MachOFile<'a> {
    raw: &'a [u8],
    header: MachHeader,
    function_starts: Option<LinkeditData>,
}

impl<'a> MachOFile<'a> {
    /// 解析 Mach-O 头、load commands、段与节。
    ///
    /// 输入必须是完整的“头 + load commands”字节；fat/universal、big-endian、
    /// 越界或畸形命令均保守返回 `None`。
    #[must_use]
    #[poly]
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let magic = read_u32(bytes, 0)?;
        if magic != MH_MAGIC_64 {
            return None;
        }
        let header_size = 32usize;
        if bytes.len() < header_size {
            return None;
        }
        let ncmds = read_u32(bytes, 16)?;
        let sizeofcmds = read_u32(bytes, 20)?;
        if ncmds as usize > MAX_LOAD_COMMANDS || sizeofcmds as usize > MAX_LOAD_COMMANDS_SIZE {
            return None;
        }
        let cmd_end = header_size.checked_add(sizeofcmds as usize)?;
        if cmd_end > bytes.len() {
            return None;
        }
        let header = MachHeader {
            is_64: true,
            cputype: read_u32(bytes, 4)?,
            cpusubtype: read_u32(bytes, 8)?,
            filetype: read_u32(bytes, 12)?,
            ncmds,
            sizeofcmds,
            flags: read_u32(bytes, 24)?,
            reserved: read_u32(bytes, 28)?,
        };
        let mut function_starts = None;
        let mut cursor = header_size;
        for _ in 0..ncmds {
            let cmd = read_u32(bytes, cursor)?;
            let cmdsize = read_u32(bytes, cursor.checked_add(4)?)? as usize;
            if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
                return None;
            }
            let command_end = cursor.checked_add(cmdsize)?;
            if command_end > cmd_end {
                return None;
            }
            if cmd == LC_SEGMENT_64 {
                if cmdsize < 72 {
                    return None;
                }
                let nsects = read_u32(bytes, cursor.checked_add(64)?)? as usize;
                let section_bytes = nsects.checked_mul(80)?;
                if 72usize.checked_add(section_bytes)? > cmdsize {
                    return None;
                }
                // 验证段与节字段可解码（与旧解析器保持一致）。
                let _ = read_name(bytes, cursor.checked_add(8)?)?;
                let _ = read_u64(bytes, cursor.checked_add(24)?)?;
                let _ = read_u64(bytes, cursor.checked_add(32)?)?;
                let _ = read_u64(bytes, cursor.checked_add(40)?)?;
                let _ = read_u64(bytes, cursor.checked_add(48)?)?;
                let _ = read_u32(bytes, cursor.checked_add(56)?)?;
                let _ = read_u32(bytes, cursor.checked_add(60)?)?;
                let _ = read_u32(bytes, cursor.checked_add(68)?)?;
                let mut section_cursor = cursor.checked_add(72)?;
                for _ in 0..nsects {
                    let _ = read_name(bytes, section_cursor)?;
                    let _ = read_name(bytes, section_cursor.checked_add(16)?)?;
                    let _ = read_u64(bytes, section_cursor.checked_add(32)?)?;
                    let _ = read_u64(bytes, section_cursor.checked_add(40)?)?;
                    let _ = read_u32(bytes, section_cursor.checked_add(48)?)?;
                    let _ = read_u32(bytes, section_cursor.checked_add(52)?)?;
                    let _ = read_u32(bytes, section_cursor.checked_add(56)?)?;
                    let _ = read_u32(bytes, section_cursor.checked_add(60)?)?;
                    let _ = read_u32(bytes, section_cursor.checked_add(64)?)?;
                    section_cursor = section_cursor.checked_add(80)?;
                }
            } else if cmd == LC_FUNCTION_STARTS {
                if cmdsize < 16 {
                    return None;
                }
                let data_off = read_u32(bytes, cursor.checked_add(8)?)?;
                let data_size = read_u32(bytes, cursor.checked_add(12)?)?;
                if function_starts.is_none() {
                    function_starts = Some(LinkeditData {
                        data_off,
                        data_size,
                    });
                }
            }
            cursor = command_end;
        }
        if cursor != cmd_end {
            return None;
        }
        Some(Self {
            raw: bytes,
            header,
            function_starts,
        })
    }

    /// 返回 Mach-O 头。
    #[must_use]
    #[poly]
    pub const fn header(&self) -> MachHeader {
        self.header
    }

    /// 返回 `LC_FUNCTION_STARTS` 原始位置（若存在）。
    #[must_use]
    #[poly]
    pub const fn function_starts(&self) -> Option<LinkeditData> {
        self.function_starts
    }

    /// 按 load command 顺序迭代全部段。
    #[must_use]
    #[poly]
    pub const fn segments(&self) -> SegmentIter<'a> {
        SegmentIter {
            raw: self.raw,
            cursor: 32,
            remaining: self.header.ncmds as usize,
            sections_seen: 0,
        }
    }

    /// 按 load command / 段内顺序迭代全部节。
    #[must_use]
    #[poly]
    pub const fn sections(&self) -> SectionIter<'a> {
        SectionIter {
            raw: self.raw,
            cursor: 32,
            remaining: self.header.ncmds as usize,
            segments_seen: 0,
            section_cursor: 0,
            section_remaining: 0,
            segment_index: 0,
        }
    }

    /// 按去 NUL 后的段名查找第一个匹配段。
    #[must_use]
    #[poly]
    pub fn segment(&self, name: &[u8]) -> Option<Segment> {
        self.segments().find(|segment| segment.name_bytes() == name)
    }

    /// 按所属段名与节名查找第一个匹配节。
    #[must_use]
    #[poly]
    pub fn section(&self, segname: &[u8], sectname: &[u8]) -> Option<Section> {
        self.sections().find(|section| {
            section.segname_bytes() == segname && section.sectname_bytes() == sectname
        })
    }

    /// 查找包含给定未滑动虚拟地址的节。
    #[must_use]
    #[poly]
    pub fn section_containing(&self, vmaddr: u64) -> Option<Section> {
        self.sections().find(|section| {
            vmaddr >= section.addr
                && section
                    .addr
                    .checked_add(section.size)
                    .is_some_and(|end| vmaddr < end)
        })
    }

    /// 将文件偏移换算为未滑动虚拟地址。
    #[must_use]
    #[poly]
    pub fn file_to_vmaddr(&self, file_off: u64) -> Option<u64> {
        for segment in self.segments() {
            if segment.filesize == 0 {
                continue;
            }
            let file_end = segment.fileoff.checked_add(segment.filesize)?;
            if file_off >= segment.fileoff && file_off < file_end {
                let delta = file_off - segment.fileoff;
                if delta >= segment.vmsize {
                    return None;
                }
                return segment.vmaddr.checked_add(delta);
            }
        }
        None
    }

    /// 将未滑动虚拟地址换算为文件偏移。
    #[must_use]
    #[poly]
    pub fn vmaddr_to_file_offset(&self, vmaddr: u64) -> Option<u64> {
        for segment in self.segments() {
            if segment.filesize == 0 {
                continue;
            }
            let vm_end = segment.vmaddr.checked_add(segment.vmsize)?;
            if vmaddr >= segment.vmaddr && vmaddr < vm_end {
                let delta = vmaddr - segment.vmaddr;
                if delta >= segment.filesize {
                    return None;
                }
                return segment.fileoff.checked_add(delta);
            }
        }
        None
    }

    /// 返回第一个权限异常段；全部正常时返回 `None`。
    #[must_use]
    #[poly]
    pub fn permission_anomaly(&self) -> Option<Segment> {
        self.segments().find(|segment| !segment.permissions_ok())
    }

    /// 计算节在应用 slide 后的运行期地址与大小。
    #[must_use]
    #[poly]
    pub fn section_runtime_range(&self, slide: u64, section: &Section) -> Option<(u64, u64)> {
        let segment = self.segments().nth(section.segment_index)?;
        if segment.initprot & VM_PROT_READ == 0 {
            return None;
        }
        let segment_end = segment.vmaddr.checked_add(segment.vmsize)?;
        let section_end = section.addr.checked_add(section.size)?;
        if section.addr < segment.vmaddr || section_end > segment_end {
            return None;
        }
        let runtime_start = section.addr.checked_add(slide)?;
        Some((runtime_start, section.size))
    }
}

/// 段惰性迭代器。
#[derive(Clone, Copy, Debug)]
pub struct SegmentIter<'a> {
    raw: &'a [u8],
    cursor: usize,
    remaining: usize,
    sections_seen: usize,
}

impl Iterator for SegmentIter<'_> {
    type Item = Segment;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let cursor = self.cursor;
            let cmd = read_u32(self.raw, cursor)?;
            let cmdsize = read_u32(self.raw, cursor.checked_add(4)?)? as usize;
            self.cursor = cursor.checked_add(cmdsize)?;
            self.remaining -= 1;
            if cmd != LC_SEGMENT_64 {
                continue;
            }
            let nsects = read_u32(self.raw, cursor.checked_add(64)?)? as usize;
            let segment = Segment {
                name: read_name(self.raw, cursor.checked_add(8)?)?,
                vmaddr: read_u64(self.raw, cursor.checked_add(24)?)?,
                vmsize: read_u64(self.raw, cursor.checked_add(32)?)?,
                fileoff: read_u64(self.raw, cursor.checked_add(40)?)?,
                filesize: read_u64(self.raw, cursor.checked_add(48)?)?,
                maxprot: read_u32(self.raw, cursor.checked_add(56)?)?,
                initprot: read_u32(self.raw, cursor.checked_add(60)?)?,
                flags: read_u32(self.raw, cursor.checked_add(68)?)?,
                first_section: self.sections_seen,
                section_count: nsects,
            };
            self.sections_seen = self.sections_seen.checked_add(nsects)?;
            return Some(segment);
        }
        None
    }
}

/// 节惰性迭代器。
#[derive(Clone, Copy, Debug)]
pub struct SectionIter<'a> {
    raw: &'a [u8],
    cursor: usize,
    remaining: usize,
    segments_seen: usize,
    section_cursor: usize,
    section_remaining: usize,
    segment_index: usize,
}

impl Iterator for SectionIter<'_> {
    type Item = Section;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.section_remaining > 0 {
                let section_cursor = self.section_cursor;
                let section = Section {
                    sectname: read_name(self.raw, section_cursor)?,
                    segname: read_name(self.raw, section_cursor.checked_add(16)?)?,
                    addr: read_u64(self.raw, section_cursor.checked_add(32)?)?,
                    size: read_u64(self.raw, section_cursor.checked_add(40)?)?,
                    offset: read_u32(self.raw, section_cursor.checked_add(48)?)?,
                    align: read_u32(self.raw, section_cursor.checked_add(52)?)?,
                    reloff: read_u32(self.raw, section_cursor.checked_add(56)?)?,
                    nreloc: read_u32(self.raw, section_cursor.checked_add(60)?)?,
                    flags: read_u32(self.raw, section_cursor.checked_add(64)?)?,
                    segment_index: self.segment_index,
                };
                self.section_cursor = section_cursor.checked_add(80)?;
                self.section_remaining -= 1;
                return Some(section);
            }
            if self.remaining == 0 {
                return None;
            }
            let cursor = self.cursor;
            let cmd = read_u32(self.raw, cursor)?;
            let cmdsize = read_u32(self.raw, cursor.checked_add(4)?)? as usize;
            self.cursor = cursor.checked_add(cmdsize)?;
            self.remaining -= 1;
            if cmd != LC_SEGMENT_64 {
                continue;
            }
            let nsects = read_u32(self.raw, cursor.checked_add(64)?)? as usize;
            self.segment_index = self.segments_seen;
            self.segments_seen = self.segments_seen.checked_add(1)?;
            if nsects == 0 {
                continue;
            }
            self.section_cursor = cursor.checked_add(72)?;
            self.section_remaining = nsects;
        }
    }
}

/// `LC_FUNCTION_STARTS` 增量 ULEB128 流式解码迭代器。
#[derive(Clone, Copy, Debug)]
pub struct FunctionStartsIter<'a> {
    data: &'a [u8],
    text_vmaddr: u64,
    text_vmsize: u64,
    cursor: usize,
    offset: u64,
    count: usize,
    done: bool,
    failed: bool,
}

/// 构造 `LC_FUNCTION_STARTS` 流式解码迭代器。
#[must_use]
#[poly]
pub const fn function_starts_iter(
    data: &[u8],
    text_vmaddr: u64,
    text_vmsize: u64,
) -> FunctionStartsIter<'_> {
    FunctionStartsIter {
        data,
        text_vmaddr,
        text_vmsize,
        cursor: 0,
        offset: 0,
        count: 0,
        done: false,
        failed: false,
    }
}

impl Iterator for FunctionStartsIter<'_> {
    type Item = Result<u64, ParseError>;

    #[poly]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.failed {
            return None;
        }
        if self.cursor >= self.data.len() {
            self.failed = true;
            return Some(Err(ParseError::Truncated));
        }
        let Some((delta, used)) = read_uleb128(&self.data[self.cursor..]) else {
            self.failed = true;
            return Some(Err(ParseError::InvalidHeader));
        };
        let Some(next_cursor) = self.cursor.checked_add(used) else {
            self.failed = true;
            return Some(Err(ParseError::Overflow));
        };
        self.cursor = next_cursor;
        if delta == 0 {
            self.done = true;
            return None;
        }
        let Some(next_offset) = self.offset.checked_add(delta) else {
            self.failed = true;
            return Some(Err(ParseError::Overflow));
        };
        if next_offset >= self.text_vmsize {
            self.failed = true;
            return Some(Err(ParseError::OutOfBounds));
        }
        if self.count >= MAX_FUNCTION_STARTS {
            self.failed = true;
            return Some(Err(ParseError::LimitExceeded));
        }
        let Some(value) = self.text_vmaddr.checked_add(next_offset) else {
            self.failed = true;
            return Some(Err(ParseError::Overflow));
        };
        self.offset = next_offset;
        self.count += 1;
        Some(Ok(value))
    }
}

/// 以回调方式解码 `LC_FUNCTION_STARTS`；任何错误或未以 `0` 终止时返回 `None`。
#[must_use]
#[poly]
pub fn try_for_each_function_start(
    data: &[u8],
    text_vmaddr: u64,
    text_vmsize: u64,
    mut f: impl FnMut(u64),
) -> Option<()> {
    if data.is_empty() {
        return None;
    }
    let mut iter = function_starts_iter(data, text_vmaddr, text_vmsize);
    loop {
        match iter.next() {
            Some(Ok(value)) => f(value),
            Some(Err(_)) => return None,
            None => return iter.done.then_some(()),
        }
    }
}

#[poly]
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

#[poly]
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(array))
}

#[poly]
fn read_name(bytes: &[u8], offset: usize) -> Option<[u8; NAME_LEN]> {
    let end = offset.checked_add(NAME_LEN)?;
    let slice = bytes.get(offset..end)?;
    let mut name = [0u8; NAME_LEN];
    name.copy_from_slice(slice);
    Some(name)
}

#[poly]
fn read_uleb128(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        if index >= 10 {
            return None;
        }
        if shift >= 64 {
            return None;
        }
        let low = u64::from(byte & 0x7f);
        if low > (u64::MAX >> shift) {
            return None;
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Some((result, index.checked_add(1)?));
        }
        shift = shift.checked_add(7)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn minimal_macho64() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_minimal_macho_view_without_alloc() {
        let bytes = minimal_macho64();
        let view = MachOFile::parse(&bytes).expect("minimal Mach-O view");
        assert!(view.header().is_64);
        assert_eq!(view.header().cputype, 0x0100_000c);
        assert_eq!(view.segment(b"__TEXT"), None);
        assert_eq!(view.segments().count(), 0);
        assert_eq!(view.sections().count(), 0);
        assert_eq!(view.section_containing(0x1000), None);
        assert!(view.function_starts().is_none());
        assert!(view.permission_anomaly().is_none());
        assert!(MachOFile::parse(&bytes[..20]).is_none());

        let starts = [0x10u8, 0x00];
        let values: Vec<u64> = function_starts_iter(&starts, 0x1000, 0x100)
            .map(|item| item.expect("function start"))
            .collect();
        assert_eq!(values, vec![0x1010]);
        assert!(try_for_each_function_start(&[0x10], 0x1000, 0x100, |_| {}).is_none());
    }
}
