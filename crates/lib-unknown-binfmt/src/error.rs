// SPDX-License-Identifier: MPL-2.0

//! 统一的格式解析错误类型。

use core::fmt;

/// 二进制格式解析错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// 输入在所需结构结束前被截断。
    Truncated,
    /// 表、字符串或区间偏移越界。
    OutOfBounds,
    /// 魔数、类别或机器类型非法。
    InvalidMagic,
    /// 格式合法但当前不支持（如 ELF 大端、Mach-O fat）。
    Unsupported,
    /// 头字段或表字段非法。
    InvalidHeader,
    /// 表项、计数或布局畸形。
    InvalidTable,
    /// 数值换算或地址计算溢出。
    Overflow,
    /// 超出条目、名称或表大小预算。
    LimitExceeded,
    /// NUL 结尾字符串缺失或非法。
    InvalidString,
    /// 请求的条目不存在。
    NotFound,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Truncated => "truncated input",
            Self::OutOfBounds => "offset out of bounds",
            Self::InvalidMagic => "invalid magic",
            Self::Unsupported => "unsupported format variant",
            Self::InvalidHeader => "invalid header",
            Self::InvalidTable => "invalid table",
            Self::Overflow => "arithmetic overflow",
            Self::LimitExceeded => "parser limit exceeded",
            Self::InvalidString => "invalid string",
            Self::NotFound => "entry not found",
        };
        f.write_str(message)
    }
}

impl core::error::Error for ParseError {}

/// 解析结果别名。
pub type Result<T> = core::result::Result<T, ParseError>;
