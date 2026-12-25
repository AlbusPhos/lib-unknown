//! 纯字节 Mach-O（32/64 位）解析与权限诊断。
//!
//! 本模块不执行任何系统调用，也不依赖目标平台；输入为普通字节切片，
//! 在 Linux 上即可用合成镜像做单元测试。支持：
//!
//! - `MH_MAGIC`（32 位）与 `MH_MAGIC_64`（64 位）小端 Mach-O 头；
//! - `LC_SEGMENT` / `LC_SEGMENT_64` 的段与节元数据；
//! - `vmaddr` 与文件偏移的双向换算；
//! - `LC_FUNCTION_STARTS` 的 ULEB128 函数起始地址序列解码；
//! - 段权限诊断：`__TEXT` / `__TEXT_EXEC` 必须恰为 `R+X`，任意段不得 `W+X`。
//!
//! fat / universal 镜像（`FAT_MAGIC` 等）与 big-endian Mach-O 保守返回 `None`，
//! 调用方不得把解析失败视为通过。

use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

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
const MAX_LOAD_COMMANDS: usize = 4096;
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// 该段在 [`MachOImage::sections`] 中的起始下标。
    pub first_section: usize,
    /// 该段包含的节数量。
    pub section_count: usize,
}

impl Segment {
    /// 返回去除 NUL 填充后的段名字节。
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        trimmed_name(&self.name)
    }

    /// 段保护位是否符合预期（`__TEXT` / `__TEXT_EXEC` 恰为 `R+X`，其它段不得 `W+X`）。
    #[must_use]
    pub fn permissions_ok(&self) -> bool {
        segment_permissions_ok(self.name_bytes(), self.initprot)
    }
}

/// 解析后的 section 元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// 所属段在 [`MachOImage::segments`] 中的下标。
    pub segment_index: usize,
}

impl Section {
    /// 返回去除 NUL 填充后的节名字节。
    #[must_use]
    pub fn sectname_bytes(&self) -> &[u8] {
        trimmed_name(&self.sectname)
    }

    /// 返回去除 NUL 填充后的所属段名字节。
    #[must_use]
    pub fn segname_bytes(&self) -> &[u8] {
        trimmed_name(&self.segname)
    }

    /// 该节是否属于可执行代码（指令属性位或位于 `__TEXT_EXEC` 段）。
    #[must_use]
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

/// 解析后的 Mach-O 镜像元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachOImage {
    /// Mach-O 头。
    pub header: MachHeader,
    /// 按 load command 顺序排列的段。
    pub segments: Vec<Segment>,
    /// 按 load command / 段内顺序排列的节。
    pub sections: Vec<Section>,
    /// `LC_FUNCTION_STARTS` 原始位置（若存在）。
    pub function_starts: Option<LinkeditData>,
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
    let is_64 = match magic {
        MH_MAGIC_64 => true,
        MH_MAGIC => false,
        _ => return None,
    };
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

/// 解析 Mach-O 头、load commands、段与节。
///
/// 输入必须是完整的“头 + load commands”字节；fat/universal、big-endian、
/// 越界或畸形命令均保守返回 `None`。
#[must_use]
#[poly]
pub fn parse(bytes: &[u8]) -> Option<MachOImage> {
    let magic = read_u32(bytes, 0)?;
    let is_64 = match magic {
        MH_MAGIC_64 => true,
        MH_MAGIC => false,
        _ => return None,
    };
    let header_size = if is_64 { 32 } else { 28 };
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
        is_64,
        cputype: read_u32(bytes, 4)?,
        cpusubtype: read_u32(bytes, 8)?,
        filetype: read_u32(bytes, 12)?,
        ncmds,
        sizeofcmds,
        flags: read_u32(bytes, 24)?,
        reserved: if is_64 { read_u32(bytes, 28)? } else { 0 },
    };

    let mut segments = Vec::new();
    let mut sections = Vec::new();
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
        if is_64 && cmd == LC_SEGMENT_64 {
            parse_segment_64(bytes, cursor, cmdsize, &mut segments, &mut sections)?;
        } else if !is_64 && cmd == LC_SEGMENT {
            parse_segment_32(bytes, cursor, cmdsize, &mut segments, &mut sections)?;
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
    Some(MachOImage {
        header,
        segments,
        sections,
        function_starts,
    })
}

impl MachOImage {
    /// 按去 NUL 后的段名查找第一个匹配段。
    #[must_use]
    pub fn segment(&self, name: &[u8]) -> Option<&Segment> {
        self.segments
            .iter()
            .find(|segment| segment.name_bytes() == name)
    }

    /// 按所属段名与节名查找第一个匹配节。
    #[must_use]
    pub fn section(&self, segname: &[u8], sectname: &[u8]) -> Option<&Section> {
        self.sections.iter().find(|section| {
            section.segname_bytes() == segname && section.sectname_bytes() == sectname
        })
    }

    /// 查找包含给定未滑动虚拟地址的节。
    #[must_use]
    pub fn section_containing(&self, vmaddr: u64) -> Option<&Section> {
        self.sections.iter().find(|section| {
            vmaddr >= section.addr
                && section
                    .addr
                    .checked_add(section.size)
                    .is_some_and(|end| vmaddr < end)
        })
    }

    /// 将文件偏移换算为未滑动虚拟地址。
    ///
    /// 仅匹配落在某个段 `[fileoff, fileoff + filesize)` 且偏移小于 `vmsize`
    /// 的位置；否则返回 `None`。
    #[must_use]
    pub fn file_to_vmaddr(&self, file_off: u64) -> Option<u64> {
        for segment in &self.segments {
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
    ///
    /// 仅匹配落在某个段 `[vmaddr, vmaddr + vmsize)` 且偏移小于 `filesize`
    /// 的位置；否则返回 `None`。
    #[must_use]
    pub fn vmaddr_to_file_offset(&self, vmaddr: u64) -> Option<u64> {
        for segment in &self.segments {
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
    pub fn permission_anomaly(&self) -> Option<&Segment> {
        self.segments
            .iter()
            .find(|segment| !segment.permissions_ok())
    }

    /// 计算节在应用 slide 后的运行期地址与大小。
    ///
    /// 要求节完整落在所属段内且所属段至少可读；否则返回 `None`。
    #[must_use]
    pub fn section_runtime_range(&self, slide: u64, section: &Section) -> Option<(u64, u64)> {
        let segment = self.segments.get(section.segment_index)?;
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

/// 检查 `LC_FUNCTION_STARTS` 数据长度是否在保守上限内。
#[must_use]
#[poly]
pub fn function_starts_size_ok(size: usize) -> bool {
    size > 0 && size <= MAX_FUNCTION_STARTS_DATA
}

/// 解码 `LC_FUNCTION_STARTS` 的 ULEB128 增量序列。
///
/// 输入为 `__LINKEDIT` 中该命令对应的原始字节；`text_vmaddr` / `text_vmsize`
/// 为 `__TEXT` 段未滑动基址与大小。返回未滑动函数起始虚拟地址列表；
/// 数据为空、未以 `0` 终止、ULEB128 截断/溢出、地址越出 `__TEXT` 或数量超过
/// 上限时返回 `None`。
#[must_use]
#[poly]
pub fn decode_function_starts(data: &[u8], text_vmaddr: u64, text_vmsize: u64) -> Option<Vec<u64>> {
    if data.is_empty() {
        return None;
    }
    let mut starts = Vec::new();
    let mut offset = 0u64;
    let mut cursor = 0usize;
    let mut terminated = false;
    while cursor < data.len() {
        let (delta, used) = read_uleb128(&data[cursor..])?;
        cursor = cursor.checked_add(used)?;
        if delta == 0 {
            terminated = true;
            break;
        }
        offset = offset.checked_add(delta)?;
        if offset >= text_vmsize {
            return None;
        }
        if starts.len() >= MAX_FUNCTION_STARTS {
            return None;
        }
        starts.push(text_vmaddr.checked_add(offset)?);
    }
    if terminated { Some(starts) } else { None }
}

/// 解析 64 位 `LC_SEGMENT_64` 命令。
#[poly]
fn parse_segment_64(
    bytes: &[u8],
    cursor: usize,
    cmdsize: usize,
    segments: &mut Vec<Segment>,
    sections: &mut Vec<Section>,
) -> Option<()> {
    let segment_index = segments.len();
    if cmdsize < 72 {
        return None;
    }
    let nsects = read_u32(bytes, cursor.checked_add(64)?)? as usize;
    let section_bytes = nsects.checked_mul(80)?;
    if 72usize.checked_add(section_bytes)? > cmdsize {
        return None;
    }
    let segment = Segment {
        name: read_name(bytes, cursor.checked_add(8)?)?,
        vmaddr: read_u64(bytes, cursor.checked_add(24)?)?,
        vmsize: read_u64(bytes, cursor.checked_add(32)?)?,
        fileoff: read_u64(bytes, cursor.checked_add(40)?)?,
        filesize: read_u64(bytes, cursor.checked_add(48)?)?,
        maxprot: read_u32(bytes, cursor.checked_add(56)?)?,
        initprot: read_u32(bytes, cursor.checked_add(60)?)?,
        flags: read_u32(bytes, cursor.checked_add(68)?)?,
        first_section: sections.len(),
        section_count: nsects,
    };
    segments.push(segment);
    let mut section_cursor = cursor.checked_add(72)?;
    for _ in 0..nsects {
        let section = Section {
            sectname: read_name(bytes, section_cursor)?,
            segname: read_name(bytes, section_cursor.checked_add(16)?)?,
            addr: read_u64(bytes, section_cursor.checked_add(32)?)?,
            size: read_u64(bytes, section_cursor.checked_add(40)?)?,
            offset: read_u32(bytes, section_cursor.checked_add(48)?)?,
            align: read_u32(bytes, section_cursor.checked_add(52)?)?,
            reloff: read_u32(bytes, section_cursor.checked_add(56)?)?,
            nreloc: read_u32(bytes, section_cursor.checked_add(60)?)?,
            flags: read_u32(bytes, section_cursor.checked_add(64)?)?,
            segment_index,
        };
        sections.push(section);
        section_cursor = section_cursor.checked_add(80)?;
    }
    Some(())
}

/// 解析 32 位 `LC_SEGMENT` 命令。
#[poly]
fn parse_segment_32(
    bytes: &[u8],
    cursor: usize,
    cmdsize: usize,
    segments: &mut Vec<Segment>,
    sections: &mut Vec<Section>,
) -> Option<()> {
    let segment_index = segments.len();
    if cmdsize < 56 {
        return None;
    }
    let nsects = read_u32(bytes, cursor.checked_add(48)?)? as usize;
    let section_bytes = nsects.checked_mul(68)?;
    if 56usize.checked_add(section_bytes)? > cmdsize {
        return None;
    }
    let segment = Segment {
        name: read_name(bytes, cursor.checked_add(8)?)?,
        vmaddr: u64::from(read_u32(bytes, cursor.checked_add(24)?)?),
        vmsize: u64::from(read_u32(bytes, cursor.checked_add(28)?)?),
        fileoff: u64::from(read_u32(bytes, cursor.checked_add(32)?)?),
        filesize: u64::from(read_u32(bytes, cursor.checked_add(36)?)?),
        maxprot: read_u32(bytes, cursor.checked_add(40)?)?,
        initprot: read_u32(bytes, cursor.checked_add(44)?)?,
        flags: read_u32(bytes, cursor.checked_add(52)?)?,
        first_section: sections.len(),
        section_count: nsects,
    };
    segments.push(segment);
    let mut section_cursor = cursor.checked_add(56)?;
    for _ in 0..nsects {
        let section = Section {
            sectname: read_name(bytes, section_cursor)?,
            segname: read_name(bytes, section_cursor.checked_add(16)?)?,
            addr: u64::from(read_u32(bytes, section_cursor.checked_add(32)?)?),
            size: u64::from(read_u32(bytes, section_cursor.checked_add(36)?)?),
            offset: read_u32(bytes, section_cursor.checked_add(40)?)?,
            align: read_u32(bytes, section_cursor.checked_add(44)?)?,
            reloff: read_u32(bytes, section_cursor.checked_add(48)?)?,
            nreloc: read_u32(bytes, section_cursor.checked_add(52)?)?,
            flags: read_u32(bytes, section_cursor.checked_add(56)?)?,
            segment_index,
        };
        sections.push(section);
        section_cursor = section_cursor.checked_add(68)?;
    }
    Some(())
}

/// 读取 16 字节名称字段。
#[poly]
fn read_name(bytes: &[u8], offset: usize) -> Option<[u8; NAME_LEN]> {
    let end = offset.checked_add(NAME_LEN)?;
    let slice = bytes.get(offset..end)?;
    let mut name = [0u8; NAME_LEN];
    name.copy_from_slice(slice);
    Some(name)
}

/// 读取小端 `u32`。
#[poly]
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

/// 读取小端 `u64`。
#[poly]
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(array))
}

/// 解码单个 ULEB128 值，返回 `(值, 消耗字节数)`。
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
    use alloc::vec;

    /// 构造节命令字节。
    fn push_section_64(
        out: &mut Vec<u8>,
        segname: &[u8],
        sectname: &[u8],
        addr: u64,
        size: u64,
        flags: u32,
    ) {
        let start = out.len();
        out.extend_from_slice(sectname);
        out.resize(start + 16, 0);
        let seg_start = out.len();
        out.extend_from_slice(segname);
        out.resize(seg_start + 16, 0);
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // offset
        out.extend_from_slice(&0u32.to_le_bytes()); // align
        out.extend_from_slice(&0u32.to_le_bytes()); // reloff
        out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
    }

    /// 构造 64 位段命令的节描述元组。
    type SectionSpec<'a> = (&'a [u8], &'a [u8], u64, u64, u32);

    /// 构造 64 位段命令。
    fn segment_64(
        name: &[u8],
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        initprot: u32,
        sections: &[SectionSpec<'_>],
    ) -> Vec<u8> {
        let cmdsize = 72 + sections.len() * 80;
        let mut out = Vec::with_capacity(cmdsize);
        out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        out.extend_from_slice(name);
        out.resize(24, 0);
        out.extend_from_slice(&vmaddr.to_le_bytes());
        out.extend_from_slice(&vmsize.to_le_bytes());
        out.extend_from_slice(&fileoff.to_le_bytes());
        out.extend_from_slice(&filesize.to_le_bytes());
        out.extend_from_slice(&initprot.to_le_bytes()); // maxprot
        out.extend_from_slice(&initprot.to_le_bytes()); // initprot
        out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        for (segname, sectname, addr, size, flags) in sections {
            push_section_64(&mut out, segname, sectname, *addr, *size, *flags);
        }
        out
    }

    /// 构造带头与给定 load commands 的 64 位镜像。
    fn image_64(commands: &[Vec<u8>], file_len: usize) -> Vec<u8> {
        let sizeofcmds: usize = commands.iter().map(Vec::len).sum();
        let mut out = Vec::new();
        out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // cputype x86_64
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&(commands.len() as u32).to_le_bytes());
        out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for command in commands {
            out.extend_from_slice(command);
        }
        if out.len() < file_len {
            out.resize(file_len, 0);
        }
        out
    }

    #[test]
    fn parses_64_bit_segments_sections_and_offsets() {
        let text = segment_64(
            b"__TEXT",
            0x1_0000_0000,
            0x4000,
            0,
            0x4000,
            VM_PROT_READ | VM_PROT_EXECUTE,
            &[(
                b"__TEXT",
                b"__text",
                0x1_0000_1000,
                0x2000,
                S_ATTR_PURE_INSTRUCTIONS,
            )],
        );
        let data = segment_64(
            b"__DATA",
            0x1_0000_4000,
            0x4000,
            0x4000,
            0x2000,
            VM_PROT_READ | VM_PROT_WRITE,
            &[(b"__DATA", b"__data", 0x1_0000_4000, 0x1000, 0)],
        );
        let linkedit = segment_64(
            b"__LINKEDIT",
            0x1_0000_8000,
            0x4000,
            0x6000,
            0x1000,
            VM_PROT_READ,
            &[],
        );
        let bytes = image_64(&[text, data, linkedit], 0x7000);
        let image = parse(&bytes).expect("parse");
        assert_eq!(image.header.cputype, 0x0100_000c);
        assert!(image.header.is_64);
        assert_eq!(image.segments.len(), 3);
        assert_eq!(image.sections.len(), 2);
        assert_eq!(image.segment(b"__TEXT").unwrap().vmsize, 0x4000);
        let code = image.section(b"__TEXT", b"__text").unwrap();
        assert!(code.is_code());
        assert_eq!(code.segment_index, 0);
        assert_eq!(image.section_containing(0x1_0000_2000), Some(code));
        assert_eq!(image.section_containing(0x1_0000_3000), None);
        assert_eq!(image.file_to_vmaddr(0x1000), Some(0x1_0000_1000));
        assert_eq!(image.file_to_vmaddr(0x6000), Some(0x1_0000_8000));
        assert_eq!(image.file_to_vmaddr(0x8000), None);
        assert_eq!(image.vmaddr_to_file_offset(0x1_0000_1000), Some(0x1000));
        assert_eq!(image.vmaddr_to_file_offset(0x1_0000_8fff), Some(0x6fff));
        assert_eq!(image.vmaddr_to_file_offset(0x1_0000_9000), None);
        assert_eq!(image.vmaddr_to_file_offset(0x1_0000_C000), None);
        assert!(image.permission_anomaly().is_none());
        assert_eq!(
            image.section_runtime_range(0x1000, code),
            Some((0x1_0000_2000, 0x2000))
        );
    }

    #[test]
    fn detects_abnormal_permissions() {
        let bad_text = segment_64(
            b"__TEXT",
            0x1000,
            0x1000,
            0,
            0x1000,
            VM_PROT_READ | VM_PROT_WRITE,
            &[],
        );
        let bytes = image_64(&[bad_text], 0x1000);
        let image = parse(&bytes).unwrap();
        let anomaly = image.permission_anomaly().unwrap();
        assert_eq!(anomaly.name_bytes(), b"__TEXT");

        let text_exec = segment_64(
            b"__TEXT_EXEC",
            0x1000,
            0x1000,
            0,
            0x1000,
            VM_PROT_READ | VM_PROT_EXECUTE,
            &[],
        );
        let bytes = image_64(&[text_exec], 0x1000);
        assert!(parse(&bytes).unwrap().permission_anomaly().is_none());

        let wx_data = segment_64(
            b"__DATA",
            0x2000,
            0x1000,
            0,
            0x1000,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            &[],
        );
        let bytes = image_64(&[wx_data], 0x1000);
        assert!(parse(&bytes).unwrap().permission_anomaly().is_some());
    }

    #[test]
    fn permission_rules_cover_text_and_wx() {
        assert!(segment_permissions_ok(
            b"__TEXT",
            VM_PROT_READ | VM_PROT_EXECUTE
        ));
        assert!(!segment_permissions_ok(b"__TEXT", VM_PROT_READ));
        assert!(!segment_permissions_ok(
            b"__TEXT",
            VM_PROT_READ | VM_PROT_WRITE
        ));
        assert!(!segment_permissions_ok(
            b"__TEXT_EXEC",
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE
        ));
        assert!(segment_permissions_ok(
            b"__TEXT_EXEC",
            VM_PROT_READ | VM_PROT_EXECUTE
        ));
        assert!(segment_permissions_ok(
            b"__DATA",
            VM_PROT_READ | VM_PROT_WRITE
        ));
        assert!(segment_permissions_ok(b"__LINKEDIT", VM_PROT_READ));
        assert!(segment_permissions_ok(b"__PAGEZERO", 0));
        assert!(!segment_permissions_ok(
            b"__DATA",
            VM_PROT_WRITE | VM_PROT_EXECUTE
        ));
    }

    #[test]
    fn rejects_fat_and_truncated_headers() {
        let mut fat = Vec::new();
        fat.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        fat.extend_from_slice(&[0u8; 64]);
        assert!(parse(&fat).is_none());
        assert!(image_len(&fat).is_none());

        assert!(parse(&[0u8; 8]).is_none());
        let too_short = &image_64(&[], 0)[..20];
        assert!(parse(too_short).is_none());
        assert!(image_len(too_short).is_none());
    }

    #[test]
    fn rejects_malformed_load_command_size() {
        let mut command = Vec::new();
        command.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        command.extend_from_slice(&4u32.to_le_bytes());
        let bytes = image_64(&[command], 0x100);
        assert!(parse(&bytes).is_none());
    }

    #[test]
    fn parses_32_bit_segment() {
        let mut segment = Vec::new();
        segment.extend_from_slice(&LC_SEGMENT.to_le_bytes());
        segment.extend_from_slice(&56u32.to_le_bytes());
        segment.extend_from_slice(b"__TEXT");
        segment.resize(24, 0);
        segment.extend_from_slice(&0x1000u32.to_le_bytes());
        segment.extend_from_slice(&0x2000u32.to_le_bytes());
        segment.extend_from_slice(&0u32.to_le_bytes());
        segment.extend_from_slice(&0x2000u32.to_le_bytes());
        segment.extend_from_slice(&5u32.to_le_bytes());
        segment.extend_from_slice(&5u32.to_le_bytes());
        segment.extend_from_slice(&0u32.to_le_bytes());
        segment.extend_from_slice(&0u32.to_le_bytes());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MH_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&7u32.to_le_bytes());
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&(segment.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&segment);
        let image = parse(&bytes).unwrap();
        assert!(!image.header.is_64);
        assert_eq!(image.segments.len(), 1);
        assert_eq!(image.segments[0].vmaddr, 0x1000);
        assert_eq!(image.segments[0].vmsize, 0x2000);
        assert!(image.permission_anomaly().is_none());
    }

    #[test]
    fn decodes_function_starts_with_uleb128_deltas() {
        // starts: 0x100, 0x140, 0x1100 relative to __TEXT => deltas 0x100, 0x40, 0xfc0
        let data = [0x80, 0x02, 0x40, 0xc0, 0x1f, 0x00];
        let starts = decode_function_starts(&data, 0x1_0000_0000, 0x4000).unwrap();
        assert_eq!(starts, vec![0x1_0000_0100, 0x1_0000_0140, 0x1_0000_1100]);
        assert_eq!(
            decode_function_starts(&[0u8], 0x1000, 0x1000),
            Some(Vec::new())
        );
        assert!(decode_function_starts(&[], 0x1000, 0x1000).is_none());
        // no terminator
        assert!(decode_function_starts(&[0x40], 0x1000, 0x1000).is_none());
        // out of __TEXT
        assert!(decode_function_starts(&[0x80, 0x80, 0x01, 0], 0x1000, 0x1000).is_none());
        // truncated ULEB128
        assert!(decode_function_starts(&[0x80], 0x1000, 0x1000).is_none());
    }

    #[test]
    fn captures_function_starts_command() {
        let mut command = Vec::new();
        command.extend_from_slice(&LC_FUNCTION_STARTS.to_le_bytes());
        command.extend_from_slice(&16u32.to_le_bytes());
        command.extend_from_slice(&0x1234u32.to_le_bytes());
        command.extend_from_slice(&0x20u32.to_le_bytes());
        let bytes = image_64(&[command], 0x100);
        let image = parse(&bytes).unwrap();
        assert_eq!(
            image.function_starts,
            Some(LinkeditData {
                data_off: 0x1234,
                data_size: 0x20
            })
        );
        assert!(function_starts_size_ok(0x20));
        assert!(!function_starts_size_ok(0));
        assert!(!function_starts_size_ok(usize::MAX));
    }
}
