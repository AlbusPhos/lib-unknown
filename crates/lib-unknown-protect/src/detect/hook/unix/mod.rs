//! Unix 公共探针：procfs 读取、maps 解析、fd 扫描与 DBI 痕迹。

pub mod dbi;
pub mod fd;
pub mod maps;
pub(crate) mod procfs;
