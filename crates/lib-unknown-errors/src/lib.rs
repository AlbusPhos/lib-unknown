// SPDX-License-Identifier: MPL-2.0
#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]
#![allow(rustdoc::redundant_explicit_links)]

mod enc;

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::string::String;
use core::{
    fmt,
    hash::{Hash, Hasher},
    panic::Location,
    str,
    time::Duration,
};

pub use enc::DecodedStr;

#[doc(hidden)]
pub use enc::enc_str as __enc_str;

/// 检查字符串字面量是否包含格式化花括号（含转义花括号）。
#[doc(hidden)]
#[must_use]
pub const fn __has_fmt_braces(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' || bytes[i] == b'}' {
            return true;
        }
        i += 1;
    }
    false
}

struct EncodedDisplay<'a>(&'a [u8]);

impl fmt::Display for EncodedDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enc::fmt_decoded(self.0, f, false)
    }
}

struct EncodedDebug<'a>(&'a [u8]);

impl fmt::Debug for EncodedDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enc::fmt_decoded(self.0, f, true)
    }
}

#[cfg(not(feature = "alloc"))]
const MAX_MSG_LEN: usize = 62;

/// 向下寻找小于等于 `index` 的最近 UTF-8 字符边界。
#[cfg(not(feature = "alloc"))]
#[inline]
fn floor_char_boundary(s: &str, index: usize) -> usize {
    let mut len = index.min(s.len());
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    len
}

/// 错误上下文文本（内部枚举隐藏，保证 Cargo feature 严格可加性）。
///
/// - 静态字符串直接借用（零分配）。
/// - 编译期编码的静态字节在显示、比较与哈希时按需流式解码（零分配、无长度上限）。
/// - 开启 `alloc` 特性时，动态文本使用 `String` 在堆上完整保存。
/// - 未开启 `alloc` 特性时，动态文本在固定的 62 字节内联缓冲中截断保存，
///   截断时保证落在 UTF-8 字符边界上。
#[derive(Clone)]
pub struct ErrorMessage(ErrorMessageInner);

#[derive(Clone)]
enum ErrorMessageInner {
    /// 直接借用的静态字符串（零分配）。
    Static(&'static str),
    /// 编译期编码的静态字节；仅在格式化或显式解码时还原。
    StaticEncoded(&'static [u8]),
    /// 堆上保存的动态文本（启用 `alloc` 时）。
    #[cfg(feature = "alloc")]
    Inline(String),
    /// 定长内联缓冲与已写入字节数（未启用 `alloc` 时，最多 62 字节）。
    #[cfg(not(feature = "alloc"))]
    Inline([u8; MAX_MSG_LEN], u8),
}

// 静态断言：确保在 64 位无 alloc 环境下，Option<ErrorMessage> 利用 Niche 优化严格保持 64 字节（1 个缓存行）。
#[cfg(all(target_pointer_width = "64", not(feature = "alloc")))]
const _: () = assert!(size_of::<Option<ErrorMessage>>() == 64);

impl ErrorMessage {
    /// 由静态字符串构造错误文本（零分配）。
    #[inline]
    pub const fn from_static(s: &'static str) -> Self {
        Self(ErrorMessageInner::Static(s))
    }

    /// 由编译期编码的静态字节构造错误文本（零分配，避免明文进入 `.rodata`）。
    #[inline]
    pub const fn from_static_encoded(bytes: &'static [u8]) -> Self {
        Self(ErrorMessageInner::StaticEncoded(bytes))
    }

    /// 由运行时字符串构造错误文本：`alloc` 开启时转 `String`，否则截断至 62 字节内联缓冲（保证 UTF-8 边界）。
    #[cold]
    pub fn from_str_slice(value: &str) -> Self {
        #[cfg(feature = "alloc")]
        {
            Self(ErrorMessageInner::Inline(String::from(value)))
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut buf = [0u8; MAX_MSG_LEN];
            let len = floor_char_boundary(value, MAX_MSG_LEN);
            buf[..len].copy_from_slice(&value.as_bytes()[..len]);
            Self(ErrorMessageInner::Inline(buf, len as u8))
        }
    }

    /// 由 `format_args!` 构造错误文本；纯静态字面量在编译期内联折叠为 `Static`，不触发分配与慢路径调用。
    #[inline]
    pub fn from_fmt(args: fmt::Arguments<'_>) -> Self {
        if let Some(s) = args.as_str() {
            return Self(ErrorMessageInner::Static(s));
        }
        Self::from_fmt_slow(args)
    }

    #[cold]
    #[inline(never)]
    fn from_fmt_slow(args: fmt::Arguments<'_>) -> Self {
        #[cfg(feature = "alloc")]
        {
            Self(ErrorMessageInner::Inline(alloc::fmt::format(args)))
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut writer = InlineWriter {
                buf: [0u8; MAX_MSG_LEN],
                len: 0,
            };
            let _ = fmt::write(&mut writer, args);
            Self(ErrorMessageInner::Inline(writer.buf, writer.len as u8))
        }
    }

    /// 取得未编码的明文字符串。
    ///
    /// `Static` / `Inline` 直接返回 `Some`；`StaticEncoded` 返回 `None`，
    /// 调用方应改用 [`ErrorMessage::decode`] 或 `Display`。
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match &self.0 {
            ErrorMessageInner::Static(s) => Some(s),
            ErrorMessageInner::StaticEncoded(_) => None,
            #[cfg(feature = "alloc")]
            ErrorMessageInner::Inline(s) => Some(s.as_str()),
            #[cfg(not(feature = "alloc"))]
            ErrorMessageInner::Inline(buf, len) => {
                Some(str::from_utf8(&buf[..(*len as usize)]).unwrap_or(""))
            }
        }
    }

    /// 取得解码后的文本视图；`Static` / `Inline` 零拷贝，`StaticEncoded` 按需解码。
    #[inline]
    pub fn decode(&self) -> DecodedStr<'_> {
        match &self.0 {
            ErrorMessageInner::Static(s) => DecodedStr::from_str(s),
            ErrorMessageInner::StaticEncoded(bytes) => DecodedStr::from_encoded(bytes),
            #[cfg(feature = "alloc")]
            ErrorMessageInner::Inline(s) => DecodedStr::from_str(s),
            #[cfg(not(feature = "alloc"))]
            ErrorMessageInner::Inline(buf, len) => {
                DecodedStr::from_str(str::from_utf8(&buf[..(*len as usize)]).unwrap_or(""))
            }
        }
    }
}

impl PartialEq for ErrorMessage {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self.as_str(), other.as_str()) {
            (Some(a), Some(b)) => a == b,
            (Some(a), None) => match &other.0 {
                ErrorMessageInner::StaticEncoded(enc) => enc::eq_plain_and_encoded(a, enc),
                _ => false,
            },
            (None, Some(b)) => match &self.0 {
                ErrorMessageInner::StaticEncoded(enc) => enc::eq_plain_and_encoded(b, enc),
                _ => false,
            },
            (None, None) => match (&self.0, &other.0) {
                (ErrorMessageInner::StaticEncoded(a), ErrorMessageInner::StaticEncoded(b)) => {
                    a == b
                }
                _ => false,
            },
        }
    }
}

impl Eq for ErrorMessage {}

impl Hash for ErrorMessage {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.0 {
            ErrorMessageInner::Static(s) => enc::hash_plain(s, state),
            ErrorMessageInner::StaticEncoded(enc) => enc::hash_decoded(enc, state),
            #[cfg(feature = "alloc")]
            ErrorMessageInner::Inline(s) => enc::hash_plain(s, state),
            #[cfg(not(feature = "alloc"))]
            ErrorMessageInner::Inline(buf, len) => {
                let text = str::from_utf8(&buf[..(*len as usize)]).unwrap_or("");
                enc::hash_plain(text, state);
            }
        }
    }
}

impl From<&str> for ErrorMessage {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str_slice(value)
    }
}

#[cfg(feature = "alloc")]
impl From<String> for ErrorMessage {
    #[inline]
    fn from(value: String) -> Self {
        Self(ErrorMessageInner::Inline(value))
    }
}

#[cfg(not(feature = "alloc"))]
struct InlineWriter {
    buf: [u8; MAX_MSG_LEN],
    len: usize,
}

#[cfg(not(feature = "alloc"))]
impl fmt::Write for InlineWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let remain = MAX_MSG_LEN - self.len;
        if remain < s.len() {
            let copy_len = floor_char_boundary(s, remain);
            self.buf[self.len..self.len + copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
            self.len += copy_len;
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

impl fmt::Debug for ErrorMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ErrorMessageInner::Static(s) => fmt::Debug::fmt(s, f),
            ErrorMessageInner::StaticEncoded(enc) => enc::fmt_decoded(enc, f, true),
            #[cfg(feature = "alloc")]
            ErrorMessageInner::Inline(s) => fmt::Debug::fmt(s.as_str(), f),
            #[cfg(not(feature = "alloc"))]
            ErrorMessageInner::Inline(buf, len) => {
                fmt::Debug::fmt(str::from_utf8(&buf[..(*len as usize)]).unwrap_or(""), f)
            }
        }
    }
}

impl fmt::Display for ErrorMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ErrorMessageInner::Static(s) => fmt::Display::fmt(s, f),
            ErrorMessageInner::StaticEncoded(enc) => enc::fmt_decoded(enc, f, false),
            #[cfg(feature = "alloc")]
            ErrorMessageInner::Inline(s) => fmt::Display::fmt(s.as_str(), f),
            #[cfg(not(feature = "alloc"))]
            ErrorMessageInner::Inline(buf, len) => {
                fmt::Display::fmt(str::from_utf8(&buf[..(*len as usize)]).unwrap_or(""), f)
            }
        }
    }
}

/// 全库共用的错误种类。
///
/// 未来可能新增变体，请勿依赖穷尽匹配（匹配时请保留通配分支）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrType {
    /// 请求长度超出容器最大容量。
    CapacityExceeded {
        /// 请求的元素/字节数。
        requested: usize,
        /// 容器允许的最大容量。
        max: usize,
    },
    /// 目标缓冲区长度不足。
    BufferTooSmall {
        /// 实际需要的空间。
        required: usize,
        /// 可用的空间。
        available: usize,
    },
    /// 传入的长度不匹配。
    InvalidLength {
        /// 期望的长度。
        expected: usize,
        /// 实际长度。
        actual: usize,
    },
    /// 索引或切片范围越界。
    OutOfBounds {
        /// 访问的索引。
        index: usize,
        /// 容器或切片的长度。
        len: usize,
    },
    /// 源切片的总字节数不是目标容器单个元素字节大小的整数倍（末尾字节未对齐）。
    UnalignedByteLength {
        /// 源字节总数。
        byte_len: usize,
        /// 目标元素字节大小。
        elem_size: usize,
    },
    /// 收到空指针。
    NullPointer,
    /// 源内容不是合法 UTF-8。
    InvalidUtf8(str::Utf8Error),
    /// 载荷内部含 NUL，载荷为 NUL 在载荷内的字节下标。
    InteriorNul(usize),
    /// 输入中找不到结尾 NUL。
    MissingNul,
    /// 密钥长度错误。
    InvalidKeyLength {
        /// 期望的密钥字节数。
        expected: usize,
        /// 实际密钥字节数。
        actual: usize,
    },
    /// Nonce（或 IV）长度错误。
    InvalidNonceLength {
        /// 期望的 nonce 字节数。
        expected: usize,
        /// 实际 nonce 字节数。
        actual: usize,
    },
    /// 数据校验失败，数据可能被篡改或已损坏。
    DataTampered,
    /// 编码数据格式非法（如非法的 Hex / Base64 字符或填充）。
    InvalidEncoding,
    /// 系统调用返回错误码 (errno)。
    SysCallRet(isize),
    /// 传入的参数非法。
    InvalidArg,
    /// 其他未分类错误（详细原因见 [`Error::context`]）。
    Other,
    /// 操作超时，载荷为超时阈值。
    Timeout(Duration),
    /// 编译失败。
    CompileFailed,
    /// `cargo` 命令返回非零退出码。
    CargoFailed,
    /// 子进程无法启动（详细原因见 [`Error::context`]）。
    ProcessSpawnFailed,
    /// 输入为空（如向聚合函数传入空切片）。
    EmptyInput,
    /// 流密码块计数器在本次操作中会超出 32 位上限（继续执行会导致密钥流重用）。
    CounterOverflow {
        /// 起始块计数器。
        initial: u32,
        /// 本次输入需要的块数。
        blocks: u64,
    },
    /// 解析或处理超出预算上限。
    LimitExceeded {
        /// 允许的上限。
        limit: usize,
        /// 实际需求或观测值。
        actual: usize,
    },
}

impl fmt::Display for ErrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrType::CapacityExceeded { requested, max } => {
                write!(f, "capacity exceeded (requested: {requested}, max: {max})")
            }
            ErrType::BufferTooSmall {
                required,
                available,
            } => write!(
                f,
                "destination buffer too small (required: {required}, available: {available})"
            ),
            ErrType::InvalidLength { expected, actual } => {
                write!(f, "invalid length (expected: {expected}, actual: {actual})")
            }
            ErrType::OutOfBounds { index, len } => {
                write!(f, "index out of bounds (index: {index}, len: {len})")
            }
            ErrType::UnalignedByteLength {
                byte_len,
                elem_size,
            } => write!(
                f,
                "unaligned byte length: source has {byte_len} bytes, not a multiple of element size ({elem_size} bytes)"
            ),
            ErrType::NullPointer => f.write_str("received null pointer"),
            ErrType::InvalidUtf8(e) => write!(f, "invalid UTF-8 sequence: {e}"),
            ErrType::InteriorNul(pos) => write!(f, "interior NUL at payload index {pos}"),
            ErrType::MissingNul => f.write_str("missing terminating NUL"),
            ErrType::InvalidKeyLength { expected, actual } => {
                write!(
                    f,
                    "invalid key length (expected: {expected}, actual: {actual})"
                )
            }
            ErrType::InvalidNonceLength { expected, actual } => {
                write!(
                    f,
                    "invalid nonce length (expected: {expected}, actual: {actual})"
                )
            }
            ErrType::DataTampered => {
                f.write_str("integrity check failed: data may be tampered with")
            }
            ErrType::InvalidEncoding => f.write_str("invalid data encoding"),
            ErrType::SysCallRet(code) => write!(f, "syscall failed with errno: {code}"),
            ErrType::InvalidArg => f.write_str("invalid argument"),
            ErrType::Other => f.write_str("other error"),
            ErrType::Timeout(limit) => write!(f, "operation timed out after {limit:?}"),
            ErrType::CompileFailed => f.write_str("compilation failed"),
            ErrType::CargoFailed => f.write_str("cargo command failed"),
            ErrType::ProcessSpawnFailed => f.write_str("failed to spawn process"),
            ErrType::EmptyInput => f.write_str("empty input"),
            ErrType::CounterOverflow { initial, blocks } => write!(
                f,
                "block counter overflow (initial: {initial}, blocks: {blocks})"
            ),
            ErrType::LimitExceeded { limit, actual } => {
                write!(f, "limit exceeded (limit: {limit}, actual: {actual})")
            }
        }
    }
}

/// 全库共用的错误类型，携带错误种类、来源模块、调用位置与可选上下文。
#[derive(Clone)]
pub struct Error {
    module: &'static [u8],
    location: &'static Location<'static>,
    err_type: ErrType,
    context: Option<ErrorMessage>,
}

impl Error {
    /// 以编码后的来源模块名与错误种类构造错误（无附加上下文），自动记录调用处源码位置。
    ///
    /// `module` 应为 [`enc_str!`] 生成的编译期编码字节；直接传入明文字节会在显示时被视为密文。
    #[inline]
    #[track_caller]
    pub const fn new(module: &'static [u8], err_type: ErrType) -> Self {
        Self {
            module,
            location: Location::caller(),
            err_type,
            context: None,
        }
    }

    /// 编译期以编码后的来源模块名、错误种类和明文静态上下文构造错误。
    #[inline]
    #[track_caller]
    pub const fn new_with_static_context(
        module: &'static [u8],
        err_type: ErrType,
        msg: &'static str,
    ) -> Self {
        Self {
            module,
            location: Location::caller(),
            err_type,
            context: Some(ErrorMessage::from_static(msg)),
        }
    }

    /// 编译期以编码后的来源模块名、错误种类和编码后的静态上下文构造错误。
    #[inline]
    #[track_caller]
    pub const fn new_with_encoded_context(
        module: &'static [u8],
        err_type: ErrType,
        msg: &'static [u8],
    ) -> Self {
        Self {
            module,
            location: Location::caller(),
            err_type,
            context: Some(ErrorMessage::from_static_encoded(msg)),
        }
    }

    /// 附加静态字符串上下文并返回自身。
    ///
    /// 若此前已有上下文，会以 `"{new}: {old}"` 的形式串联保留，不会丢失底层原因。
    #[inline]
    pub fn with_static_context(mut self, msg: &'static str) -> Self {
        if self.context.is_none() {
            self.context = Some(ErrorMessage::from_static(msg));
            self
        } else {
            self.chain_fmt_context(core::format_args!("{msg}"))
        }
    }

    /// 附加编译期编码的静态上下文并返回自身（已有上下文时自动串联）。
    #[inline]
    pub fn with_encoded_context(mut self, msg: &'static [u8]) -> Self {
        if self.context.is_none() {
            self.context = Some(ErrorMessage::from_static_encoded(msg));
            self
        } else {
            self.chain_fmt_context(core::format_args!("{}", EncodedDisplay(msg)))
        }
    }

    /// 附加运行时字符串上下文并返回自身（已有上下文时自动串联）。
    #[inline]
    pub fn with_str_context(mut self, msg: &str) -> Self {
        if self.context.is_none() {
            self.context = Some(ErrorMessage::from_str_slice(msg));
            self
        } else {
            self.chain_fmt_context(core::format_args!("{msg}"))
        }
    }

    /// 附加 `format_args!` 上下文并返回自身（已有上下文时自动串联）。
    #[inline]
    pub fn with_fmt_context(mut self, args: fmt::Arguments<'_>) -> Self {
        if self.context.is_none() {
            self.context = Some(ErrorMessage::from_fmt(args));
            self
        } else {
            self.chain_fmt_context(args)
        }
    }

    /// 若此前没有上下文，则以 `format_args!` 后接编码静态后缀构造；否则按通用规则串联。
    #[doc(hidden)]
    #[inline]
    pub fn with_fmt_and_encoded_suffix(
        mut self,
        args: fmt::Arguments<'_>,
        suffix: &'static [u8],
    ) -> Self {
        let suffix = EncodedDisplay(suffix);
        if self.context.is_none() {
            self.context = Some(ErrorMessage::from_fmt_slow(core::format_args!(
                "{args}{suffix}"
            )));
            self
        } else {
            self.chain_fmt_context(core::format_args!("{args}{suffix}"))
        }
    }

    #[cold]
    #[inline(never)]
    fn chain_fmt_context(mut self, args: fmt::Arguments<'_>) -> Self {
        let chained = match &self.context {
            Some(prev) => ErrorMessage::from_fmt_slow(core::format_args!("{args}: {prev}")),
            None => ErrorMessage::from_fmt(args),
        };
        self.context = Some(chained);
        self
    }

    /// 原始编码后的模块名字节（可在 `const` 上下文中使用）。
    #[inline]
    pub const fn module_encoded(&self) -> &'static [u8] {
        self.module
    }

    /// 解码后的出错模块名。
    #[inline]
    pub fn module(&self) -> DecodedStr<'static> {
        DecodedStr::from_encoded(self.module)
    }

    /// 触发错误的源码位置（文件、行号、列号）。
    #[inline]
    pub const fn location(&self) -> &'static Location<'static> {
        self.location
    }

    /// 错误类别（可 `match` 程序化处理；`Eq` 判等可直接用于测试断言）。
    #[inline]
    pub const fn err_type(&self) -> ErrType {
        self.err_type
    }

    /// 附加上下文文本视图（经 `with_*_context` 或 [`Context`] 设置时可取回）。
    #[inline]
    pub fn context(&self) -> Option<DecodedStr<'_>> {
        self.context.as_ref().map(ErrorMessage::decode)
    }
}

// 判等与哈希仅比较语义字段（module、err_type、context），忽略触发行号 location，便于单元测试 assert_eq!。
impl PartialEq for Error {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.module == other.module
            && self.err_type == other.err_type
            && self.context == other.context
    }
}

impl Eq for Error {}

impl Hash for ErrType {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        core::mem::discriminant(self).hash(state);

        match self {
            ErrType::CapacityExceeded { requested, max } => {
                requested.hash(state);
                max.hash(state);
            }
            ErrType::BufferTooSmall {
                required,
                available,
            } => {
                required.hash(state);
                available.hash(state);
            }
            ErrType::InvalidLength { expected, actual }
            | ErrType::InvalidKeyLength { expected, actual }
            | ErrType::InvalidNonceLength { expected, actual } => {
                expected.hash(state);
                actual.hash(state);
            }
            ErrType::OutOfBounds { index, len } => {
                index.hash(state);
                len.hash(state);
            }
            ErrType::UnalignedByteLength {
                byte_len,
                elem_size,
            } => {
                byte_len.hash(state);
                elem_size.hash(state);
            }
            ErrType::InvalidUtf8(e) => {
                e.valid_up_to().hash(state);
                e.error_len().hash(state);
            }
            ErrType::InteriorNul(pos) => {
                pos.hash(state);
            }
            ErrType::SysCallRet(code) => {
                code.hash(state);
            }
            ErrType::Timeout(limit) => {
                limit.hash(state);
            }
            ErrType::CounterOverflow { initial, blocks } => {
                initial.hash(state);
                blocks.hash(state);
            }
            ErrType::LimitExceeded { limit, actual } => {
                limit.hash(state);
                actual.hash(state);
            }
            ErrType::NullPointer
            | ErrType::MissingNul
            | ErrType::DataTampered
            | ErrType::InvalidEncoding
            | ErrType::InvalidArg
            | ErrType::Other
            | ErrType::CompileFailed
            | ErrType::CargoFailed
            | ErrType::ProcessSpawnFailed
            | ErrType::EmptyInput => {}
        }
    }
}
impl Hash for Error {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.module.hash(state);
        self.err_type.hash(state);
        self.context.hash(state);
    }
}

const UTF8_MODULE: [u8; 6] = enc::enc_str::<6>("<utf8>");

impl From<str::Utf8Error> for Error {
    #[cold]
    #[track_caller]
    fn from(err: str::Utf8Error) -> Self {
        Self {
            module: &UTF8_MODULE,
            location: Location::caller(),
            err_type: ErrType::InvalidUtf8(err),
            context: None,
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            // {:#?} 输出结构化字段详情
            let mut s = f.debug_struct("Error");
            s.field("module", &EncodedDebug(self.module))
                .field("location", &self.location)
                .field("err_type", &self.err_type);
            if let Some(ctx) = &self.context {
                s.field("context", ctx);
            }
            s.finish()
        } else {
            // {:?}（如 unwrap() 或 fn main() -> Result<()> 报错退出）输出高可读性信息与源码位置
            write!(
                f,
                "[{} at {file}:{line}:{col}] {err_type}",
                EncodedDisplay(self.module),
                file = self.location.file(),
                line = self.location.line(),
                col = self.location.column(),
                err_type = self.err_type,
            )?;
            if let Some(ctx) = &self.context {
                write!(f, " - context: {}", ctx)?;
            }
            Ok(())
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", EncodedDisplay(self.module), self.err_type)?;
        if let Some(ctx) = &self.context {
            write!(f, " - context: {}", ctx)?;
        }
        Ok(())
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.err_type {
            ErrType::InvalidUtf8(e) => Some(e),
            _ => None,
        }
    }
}

/// 全库共用的返回类型。
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// 为 [`Result`] 提供类似 `anyhow::Context` 的链式上下文附加能力。
pub trait Context<T> {
    /// 为错误附加静态字符串上下文（零分配）。
    ///
    /// # Errors
    ///
    /// 当 `self` 为 `Err` 时，将原错误转换为 [`Error`] 并附加静态上下文后原样返回 `Err`。
    fn context(self, msg: &'static str) -> Result<T>;

    /// 为错误附加编译期编码的静态上下文（零分配；配合 `enc_str!` 使用）。
    ///
    /// # Errors
    ///
    /// 当 `self` 为 `Err` 时，将原错误转换为 [`Error`] 并附加编码后的静态上下文后原样返回 `Err`。
    fn encoded_context(self, msg: &'static [u8]) -> Result<T>;

    /// 为错误惰性附加动态上下文（仅在 `Err` 分支执行闭包，`Ok` 路径零开销）。
    ///
    /// # Errors
    ///
    /// 当 `self` 为 `Err` 时，执行 `f` 格式化动态上下文并附加到转换后的 [`Error`] 中返回 `Err`。
    fn with_context<C, F>(self, f: F) -> Result<T>
    where
        C: fmt::Display,
        F: FnOnce() -> C;
}

impl<T, E> Context<T> for core::result::Result<T, E>
where
    E: Into<Error>,
{
    #[inline]
    #[track_caller]
    fn context(self, msg: &'static str) -> Result<T> {
        match self {
            Ok(ok) => Ok(ok),
            Err(err) => Err(err.into().with_static_context(msg)),
        }
    }

    #[inline]
    #[track_caller]
    fn encoded_context(self, msg: &'static [u8]) -> Result<T> {
        match self {
            Ok(ok) => Ok(ok),
            Err(err) => Err(err.into().with_encoded_context(msg)),
        }
    }

    #[inline]
    #[track_caller]
    fn with_context<C, F>(self, f: F) -> Result<T>
    where
        C: fmt::Display,
        F: FnOnce() -> C,
    {
        match self {
            Ok(ok) => Ok(ok),
            Err(err) => {
                let ctx = f();
                Err(err.into().with_fmt_context(core::format_args!("{ctx}")))
            }
        }
    }
}

/// 编译期编码字符串字面量为 `&'static [u8]`。
///
/// 编码仅用于避免明文字符串直接留在只读数据段，不是加密，也不提供保密性。
///
/// # Examples
///
/// ```rust
/// let encoded: &'static [u8] = lib_unknown_errors::enc_str!("hello");
/// assert_eq!(encoded.len(), 5);
/// assert_ne!(encoded, &b"hello"[..]);
/// ```
#[macro_export]
macro_rules! enc_str {
    ($s:expr $(,)?) => {{
        const __ENC_LEN: usize = ($s).len();
        const __ENC_BYTES: [u8; __ENC_LEN] = $crate::__enc_str::<__ENC_LEN>($s);
        const __ENC_SLICE: &[u8] = &__ENC_BYTES;
        __ENC_SLICE
    }};
}

/// 构造当前模块的 [`Error`]。
///
/// - `err!(kind)`：无上下文。
/// - `err!(kind, "literal")`：纯静态字面量在编译期编码（含 `{{` / `}}` 转义时回退到格式化路径）。
/// - `err!(kind, "fmt {}", arg)`：附带格式化上下文（动态文本在开启 `alloc` 时为 `String`，否则为最多 62 字节内联缓冲）。
///
/// 模块路径始终经 `enc_str!` 在编译期编码；动态格式化模板仍可能以明文保留在二进制中。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_errors::{err, ErrType};
///
/// let e = err!(ErrType::InvalidArg);
/// assert_eq!(e.err_type(), ErrType::InvalidArg);
///
/// let e = err!(ErrType::InvalidArg, "bad value");
/// assert_eq!(e.context().as_deref(), Some("bad value"));
///
/// let n = 7;
/// let e = err!(ErrType::InvalidArg, "bad value {n}");
/// assert_eq!(e.context().as_deref(), Some("bad value 7"));
/// ```
#[macro_export]
macro_rules! err {
    ($err_type:expr $(,)?) => {
        $crate::Error::new(
            $crate::enc_str!(::core::module_path!()),
            $err_type,
        )
    };
    ($err_type:expr, $msg:literal $(,)?) => {
        if const { $crate::__has_fmt_braces($msg) } {
            $crate::Error::new(
                $crate::enc_str!(::core::module_path!()),
                $err_type,
            )
            .with_fmt_context(::core::format_args!($msg))
        } else {
            $crate::Error::new_with_encoded_context(
                $crate::enc_str!(::core::module_path!()),
                $err_type,
                $crate::enc_str!($msg),
            )
        }
    };
    ($err_type:expr, $($arg:tt)+) => {
        $crate::Error::new(
            $crate::enc_str!(::core::module_path!()),
            $err_type,
        )
        .with_fmt_context(::core::format_args!($($arg)+))
    };
}

/// 返回 `Err(err!(...))`。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_errors::{bail, ErrType, Result};
///
/// fn check(n: usize) -> Result<()> {
///     if n == 0 {
///         bail!(ErrType::InvalidArg, "n must be non-zero");
///     }
///     Ok(())
/// }
///
/// assert!(check(1).is_ok());
/// assert!(check(0).is_err());
/// ```
#[macro_export]
macro_rules! bail {
    ($($tt:tt)+) => {
        return ::core::result::Result::Err($crate::err!($($tt)+))
    };
}

/// 条件不满足时返回错误，并在错误上下文中自动附带失败的条件表达式（如 `condition failed: n > 0`）。
///
/// 模块路径、条件表达式文本与纯静态消息在编译期编码。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_errors::{ensure, ErrType, Result};
///
/// fn check(n: usize) -> Result<()> {
///     ensure!(n > 0, ErrType::InvalidArg);
///     Ok(())
/// }
///
/// assert!(check(1).is_ok());
/// let err = check(0).unwrap_err();
/// assert_eq!(err.context().as_deref(), Some("condition failed: n > 0"));
/// ```
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err_type:expr $(,)?) => {
        if !($cond) {
            return ::core::result::Result::Err(
                $crate::Error::new_with_encoded_context(
                    $crate::enc_str!(::core::module_path!()),
                    $err_type,
                    $crate::enc_str!(::core::concat!(
                        "condition failed: ",
                        ::core::stringify!($cond)
                    )),
                ),
            );
        }
    };
    ($cond:expr, $err_type:expr, $msg:literal $(,)?) => {
        if !($cond) {
            return ::core::result::Result::Err(if const {
                $crate::__has_fmt_braces($msg)
            } {
                $crate::Error::new(
                    $crate::enc_str!(::core::module_path!()),
                    $err_type,
                )
                .with_fmt_and_encoded_suffix(
                    ::core::format_args!($msg),
                    $crate::enc_str!(::core::concat!(
                        " (condition failed: ",
                        ::core::stringify!($cond),
                        ")"
                    )),
                )
            } else {
                $crate::Error::new_with_encoded_context(
                    $crate::enc_str!(::core::module_path!()),
                    $err_type,
                    $crate::enc_str!(::core::concat!(
                        $msg,
                        " (condition failed: ",
                        ::core::stringify!($cond),
                        ")"
                    )),
                )
            });
        }
    };
    ($cond:expr, $err_type:expr, $($arg:tt)+) => {
        if !($cond) {
            return ::core::result::Result::Err(
                $crate::Error::new(
                    $crate::enc_str!(::core::module_path!()),
                    $err_type,
                )
                .with_fmt_and_encoded_suffix(
                    ::core::format_args!($($arg)+),
                    $crate::enc_str!(::core::concat!(
                        " (condition failed: ",
                        ::core::stringify!($cond),
                        ")"
                    )),
                ),
            );
        }
    };
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::hash::{Hash, Hasher};
    use std::{collections::hash_map::DefaultHasher, format, string::ToString};

    fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn message_hash(message: &ErrorMessage) -> u64 {
        let mut hasher = DefaultHasher::new();
        message.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn error_message_variants_compare_and_hash_equal() {
        const ENC: &[u8] = enc_str!("hello 世界");
        let plain = ErrorMessage::from_static("hello 世界");
        let encoded = ErrorMessage::from_static_encoded(ENC);
        let inline = ErrorMessage::from_str_slice("hello 世界");

        assert_eq!(plain, encoded);
        assert_eq!(plain, inline);
        assert_eq!(encoded, inline);
        assert_eq!(message_hash(&plain), message_hash(&encoded));
        assert_eq!(message_hash(&encoded), message_hash(&inline));

        assert_eq!(encoded.as_str(), None);
        assert_eq!(plain.as_str(), Some("hello 世界"));
        assert_eq!(inline.as_str(), Some("hello 世界"));
        assert_eq!(encoded.decode().as_str(), "hello 世界");
        assert_eq!(format!("{encoded}"), "hello 世界");
        assert_eq!(format!("{encoded:?}"), "\"hello 世界\"");
        assert_eq!(plain.decode(), "hello 世界");
        assert_eq!(plain.decode(), inline.decode());
    }

    #[test]
    fn error_message_long_streaming_view() {
        let text = "prefix-你好😀-".repeat(40);
        let mut bytes = text.as_bytes().to_vec();
        enc::enc_bytes(&mut bytes);
        let leaked: &'static [u8] = std::boxed::Box::leak(bytes.into_boxed_slice());
        let message = ErrorMessage::from_static_encoded(leaked);

        assert_eq!(format!("{message}"), text);
        assert_eq!(format!("{message:?}"), format!("{text:?}"));
        #[cfg(feature = "alloc")]
        assert_eq!(message.decode().as_str(), text);
        #[cfg(not(feature = "alloc"))]
        assert_eq!(message.decode().as_str().len(), 255);

        let again = ErrorMessage::from_static_encoded(leaked);
        assert_eq!(message, again);
        assert_eq!(message_hash(&message), message_hash(&again));
    }

    #[test]
    fn error_message_invalid_bytes_are_safe() {
        let raw = [0xffu8, 0x80, 0xfe, b'a'];
        let mut bytes = raw.to_vec();
        enc::enc_bytes(&mut bytes);
        let leaked: &'static [u8] = std::boxed::Box::leak(bytes.into_boxed_slice());
        let message = ErrorMessage::from_static_encoded(leaked);
        let text = format!("{message}");
        assert!(text.contains('\u{FFFD}'));
        let _ = format!("{message:?}");
        let _ = message.decode();
    }

    #[test]
    fn error_displays_decoded_module_and_context() {
        let error = Error::new_with_encoded_context(
            enc_str!("my::module"),
            ErrType::InvalidArg,
            enc_str!("bad value"),
        );

        assert_eq!(error.module_encoded(), enc_str!("my::module"));
        assert_eq!(error.module(), "my::module");
        assert_eq!(error.context().as_deref(), Some("bad value"));
        assert_eq!(
            error.to_string(),
            "[my::module] invalid argument - context: bad value"
        );

        let debug = format!("{error:?}");
        assert!(debug.starts_with("[my::module at "));
        assert!(debug.ends_with("] invalid argument - context: bad value"));
        let alternate = format!("{error:#?}");
        assert!(alternate.contains("module: \"my::module\""));
        assert!(alternate.contains("context: \"bad value\""));
    }

    #[test]
    fn error_plain_and_encoded_context_are_equivalent() {
        let plain =
            Error::new_with_static_context(enc_str!("same"), ErrType::Other, "same context");
        let encoded = Error::new_with_encoded_context(
            enc_str!("same"),
            ErrType::Other,
            enc_str!("same context"),
        );
        assert_eq!(plain, encoded);
        assert_eq!(hash_of(&plain), hash_of(&encoded));
        assert_eq!(plain.context(), encoded.context());
    }

    #[test]
    fn error_chains_encoded_context() {
        let error = Error::new(enc_str!("m"), ErrType::Other)
            .with_encoded_context(enc_str!("inner"))
            .with_encoded_context(enc_str!("outer"));
        assert_eq!(error.context().as_deref(), Some("outer: inner"));
        assert_eq!(error.to_string(), "[m] other error - context: outer: inner");

        let chained = Error::new(enc_str!("m"), ErrType::Other)
            .with_static_context("inner")
            .with_encoded_context(enc_str!("outer"));
        assert_eq!(chained.context().as_deref(), Some("outer: inner"));
    }

    #[test]
    fn utf8_error_has_encoded_module() {
        let bytes = [0xffu8];
        let utf8 = core::str::from_utf8(core::hint::black_box(&bytes)).unwrap_err();
        let error = Error::from(utf8);
        assert_eq!(error.module(), "<utf8>");
        assert_eq!(error.err_type(), ErrType::InvalidUtf8(utf8));
        assert!(error.to_string().starts_with("[<utf8>] "));
    }

    #[test]
    fn err_macro_variants() {
        let error = err!(ErrType::InvalidArg);
        assert_eq!(error.err_type(), ErrType::InvalidArg);
        assert_eq!(error.module(), module_path!());
        assert!(error.context().is_none());

        let error = err!(ErrType::InvalidArg, "plain literal");
        assert_eq!(error.context().as_deref(), Some("plain literal"));
        assert_eq!(error.module(), module_path!());

        let value = 7;
        let error = err!(ErrType::InvalidArg, "value={value}");
        assert_eq!(error.context().as_deref(), Some("value=7"));

        let error = err!(ErrType::InvalidArg, "x={} y={}", 1, 2);
        assert_eq!(error.context().as_deref(), Some("x=1 y=2"));

        let error = err!(ErrType::InvalidArg, "{{literal}}");
        assert_eq!(error.context().as_deref(), Some("{literal}"));
    }

    fn check_ensure_no_message(n: usize) -> Result<()> {
        ensure!(n > 0, ErrType::InvalidArg);
        Ok(())
    }

    fn check_ensure_literal(n: usize) -> Result<()> {
        ensure!(n > 0, ErrType::InvalidArg, "n must be positive");
        Ok(())
    }

    fn check_ensure_captured(n: usize) -> Result<()> {
        ensure!(n > 0, ErrType::InvalidArg, "n={n}");
        Ok(())
    }

    fn check_ensure_formatted(n: usize) -> Result<()> {
        ensure!(n > 0, ErrType::InvalidArg, "n={}, limit={}", n, 5);
        Ok(())
    }

    fn check_ensure_escaped(n: usize) -> Result<()> {
        ensure!(n > 0, ErrType::InvalidArg, "{{ok}}");
        Ok(())
    }

    fn check_ensure_once(calls: &core::cell::Cell<usize>) -> Result<()> {
        ensure!(
            {
                calls.set(calls.get() + 1);
                false
            },
            ErrType::Other
        );
        Ok(())
    }

    #[test]
    fn ensure_macro_variants() {
        assert!(check_ensure_no_message(1).is_ok());
        let error = check_ensure_no_message(0).unwrap_err();
        assert_eq!(error.context().as_deref(), Some("condition failed: n > 0"));
        assert_eq!(error.module(), module_path!());

        let error = check_ensure_literal(0).unwrap_err();
        assert_eq!(
            error.context().as_deref(),
            Some("n must be positive (condition failed: n > 0)")
        );

        let error = check_ensure_captured(0).unwrap_err();
        assert_eq!(
            error.context().as_deref(),
            Some("n=0 (condition failed: n > 0)")
        );

        let error = check_ensure_formatted(0).unwrap_err();
        assert_eq!(
            error.context().as_deref(),
            Some("n=0, limit=5 (condition failed: n > 0)")
        );

        let error = check_ensure_escaped(0).unwrap_err();
        assert_eq!(
            error.context().as_deref(),
            Some("{ok} (condition failed: n > 0)")
        );

        let calls = core::cell::Cell::new(0);
        let error = check_ensure_once(&calls).unwrap_err();
        assert_eq!(calls.get(), 1);
        assert!(
            error
                .context()
                .as_deref()
                .is_some_and(|text| text.starts_with("condition failed: "))
        );
    }

    fn check_bail(n: usize) -> Result<()> {
        if n == 0 {
            bail!(ErrType::InvalidArg, "n must be non-zero");
        }
        Ok(())
    }

    #[test]
    fn bail_macro_uses_encoded_context() {
        assert!(check_bail(1).is_ok());
        let error = check_bail(0).unwrap_err();
        assert_eq!(error.context().as_deref(), Some("n must be non-zero"));
        assert_eq!(error.module(), module_path!());
    }

    #[test]
    fn context_trait_encoded_and_plain() {
        let result: Result<()> = Err(err!(ErrType::Other, "inner"));
        let error = result.encoded_context(enc_str!("outer")).unwrap_err();
        assert_eq!(error.context().as_deref(), Some("outer: inner"));

        let result: Result<()> = Err(err!(ErrType::Other));
        let error = result.encoded_context(enc_str!("outer")).unwrap_err();
        assert_eq!(error.context().as_deref(), Some("outer"));

        let result: Result<()> = Err(err!(ErrType::Other));
        let error = result.context("plain").unwrap_err();
        assert_eq!(error.context().as_deref(), Some("plain"));

        let result: Result<()> = Err(err!(ErrType::Other));
        let error = result
            .with_context(|| format!("dynamic {}", 3))
            .unwrap_err();
        assert_eq!(error.context().as_deref(), Some("dynamic 3"));

        let ok: Result<u8> = Ok(1);
        assert_eq!(ok.encoded_context(enc_str!("unused")).unwrap(), 1);
    }

    #[test]
    fn option_error_message_size() {
        #[cfg(all(target_pointer_width = "64", not(feature = "alloc")))]
        assert_eq!(size_of::<Option<ErrorMessage>>(), 64);
        let _ = core::mem::size_of::<Option<ErrorMessage>>();
    }
}
