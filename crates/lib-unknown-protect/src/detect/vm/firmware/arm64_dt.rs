//! AArch64 Linux/Android 设备树 hypervisor 探针。
//!
//! 真实探针仅在 AArch64 小端 Linux / Android 上运行，使用只读、低权限方式
//! 读取 `/proc/device-tree/hypervisor/compatible` 与 `/proc/device-tree/compatible`，
//! 不依赖外部命令、root 权限或额外依赖；仅在 AArch64 小端 Linux/Android 编译真实探针。
//!
//! - `/proc/device-tree/hypervisor/compatible` 去除尾部 NUL / ASCII 空白后
//!   非空，说明内核对 hypervisor 节点有描述，视为命中风险。
//! - `/proc/device-tree/compatible` 是按 NUL 分隔的 compatible 字符串列表，
//!   仅在拆出的完整条目精确等于 `linux,dummy-virt` 或
//!   `apple,virtualization-generic-platform` 时视为命中风险；不做任意子串
//!   匹配，避免普通板卡名称含 `virt` 时误报。
//!
//! 单个设备树文件最多读取 1 MiB；超限、权限不足或其他非 `NotFound` 读取
//! 错误返回 `None`（无法判定）。文件不存在按缺失处理；空内容或仅含 NUL /
//! ASCII 空白的文件按没有可读证据处理；两个文件均缺失或无有效内容时返回
//! `None`。

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
use lib_unknown_polymorphism::poly;

/// 纯读取与判定辅助：在 `test` 下也编译，便于非 AArch64 主机运行单测。
#[cfg(any(
    all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ),
    test
))]
mod support {
    use alloc::vec::Vec;
    use core::ffi::CStr;

    use lib_unknown_hide::hide_bytes;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::fs;
    use lib_unknown_sys::io::{ErrorKind, Read};

    /// 单个设备树文件允许读取的最大字节数（1 MiB）。
    pub(super) const DT_FILE_LIMIT: usize = 1024 * 1024;

    /// 设备树文件读取结果。
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum DtFile {
        /// 文件存在并完整读取（内容可为空）。
        Content(Vec<u8>),
        /// 文件不存在（`NotFound`）。
        NotFound,
        /// 权限不足、IO 错误、超出上限或内存不足：无法判定。
        Error,
    }

    /// 去除字节串尾部的 NUL 与 ASCII 空白。
    #[poly]
    pub(super) fn trim_trailing(bytes: &[u8]) -> &[u8] {
        let mut end = bytes.len();
        while end > 0 {
            let last = bytes[end - 1];
            if last == 0 || last.is_ascii_whitespace() {
                end -= 1;
            } else {
                break;
            }
        }
        &bytes[..end]
    }

    /// 判断 hypervisor 节点的 `compatible` 文件是否包含有效内容。
    ///
    /// 去除尾部 NUL 与 ASCII 空白后仍有内容时返回 `true`，表示内核对
    /// hypervisor 节点提供了描述；空内容或仅含 NUL / ASCII 空白时返回 `false`。
    #[poly]
    pub(super) fn hypervisor_node_has_content(bytes: &[u8]) -> bool {
        !trim_trailing(bytes).is_empty()
    }

    /// 判断 NUL 分隔的 `compatible` 列表是否精确包含已知虚拟平台条目。
    ///
    /// 仅当按 NUL 拆分后的完整条目等于 `linux,dummy-virt` 或
    /// `apple,virtualization-generic-platform` 时返回 `true`；不做子串匹配，
    /// 因此名称仅含 `virt` 的普通板卡不会命中，空输入返回 `false`。
    #[poly]
    pub(super) fn compatible_has_virtual_platform(bytes: &[u8]) -> bool {
        let dummy_virt = hide_bytes!(b"linux,dummy-virt");
        let apple_virt = hide_bytes!(b"apple,virtualization-generic-platform");

        bytes
            .split(|&byte| byte == 0)
            .any(|entry| entry == &dummy_virt[..] || entry == &apple_virt[..])
    }

    /// 判断 `compatible` 文件是否包含至少一个非空条目。
    ///
    /// 按 NUL 拆分后忽略空条目与仅含 ASCII 空白的条目；空文件、全 NUL 或仅
    /// 空白内容返回 `false`，视为没有可用证据。
    #[poly]
    pub(super) fn compatible_has_entries(bytes: &[u8]) -> bool {
        bytes
            .split(|&byte| byte == 0)
            .any(|entry| !trim_trailing(entry).is_empty())
    }

    /// 从指定路径只读完整读取设备树文件，最多读取 `limit` 字节。
    ///
    /// 分块读入 `Vec` 并限制容量：文件不存在返回 [`DtFile::NotFound`]；
    /// 权限不足、IO 错误、路径非法、超过 `limit` 或分配失败返回
    /// [`DtFile::Error`]（调用方按无法判定处理，不部分采用已读内容）。
    /// 不做 panic 式分配或越界访问。
    #[poly]
    pub(super) fn read_dt_file(path: &CStr, limit: usize) -> DtFile {
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return DtFile::NotFound,
            Err(_) => return DtFile::Error,
        };

        let mut contents = Vec::new();
        if contents.try_reserve(limit.min(4096)).is_err() {
            return DtFile::Error;
        }
        let mut chunk = [0u8; 4096];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => return DtFile::Content(contents),
                Ok(n) => {
                    if contents.len().saturating_add(n) > limit {
                        return DtFile::Error;
                    }
                    if contents.try_reserve(n).is_err() {
                        return DtFile::Error;
                    }
                    contents.extend_from_slice(&chunk[..n]);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return DtFile::Error,
            }
        }
    }
}

/// AArch64 小端 Linux/Android 的真实设备树探针实现。
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
mod probe {
    use core::ffi::CStr;

    use lib_unknown_hide::hide_bytes;
    use lib_unknown_polymorphism::poly;

    use super::support::{
        DT_FILE_LIMIT, DtFile, compatible_has_entries, compatible_has_virtual_platform,
        hypervisor_node_has_content, read_dt_file,
    };

    /// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台标识。
    ///
    /// 判定规则：
    ///
    /// - `/proc/device-tree/hypervisor/compatible` 可读且去除尾部 NUL / ASCII
    ///   空白后非空：返回风险令牌（校验为 `false`）；
    /// - 读取该文件遇到非 `NotFound` 错误或超过上限：返回 `None`；
    /// - 否则继续读取 `/proc/device-tree/compatible`：可按 NUL 拆分为至少一个
    ///   非空条目且完整条目精确等于 `linux,dummy-virt` 或
    ///   `apple,virtualization-generic-platform` 时返回风险令牌；有非空条目
    ///   但未命中时返回通过令牌（校验为 `true`）；文件缺失、读取失败或没有
    ///   有效条目时返回 `None`。
    ///
    /// `/proc/device-tree` 不存在时（例如 x86 Linux 或未挂载设备树的容器）
    /// 返回 `None`。
    #[poly]
    pub(super) fn arm64_dt_hypervisor() -> Option<u64> {
        let hypervisor_bytes = hide_bytes!(b"/proc/device-tree/hypervisor/compatible\0");
        let hypervisor_path = CStr::from_bytes_with_nul(&hypervisor_bytes).ok()?;
        match read_dt_file(hypervisor_path, DT_FILE_LIMIT) {
            DtFile::Error => return None,
            DtFile::Content(content) if hypervisor_node_has_content(&content) => {
                return Some(crate::step_token(false));
            }
            DtFile::Content(_) | DtFile::NotFound => {}
        }

        let compatible_bytes = hide_bytes!(b"/proc/device-tree/compatible\0");
        let compatible_path = CStr::from_bytes_with_nul(&compatible_bytes).ok()?;
        let DtFile::Content(compatible) = read_dt_file(compatible_path, DT_FILE_LIMIT) else {
            // NotFound 或读取错误均无法判定（不把缺失/错误当作通过）。
            return None;
        };

        if compatible_has_virtual_platform(&compatible) {
            return Some(crate::step_token(false));
        }
        if compatible_has_entries(&compatible) {
            Some(crate::step_token(true))
        } else {
            None
        }
    }
}

/// 真实探针仅在 AArch64 小端 Linux / Android 上导出。
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
#[poly]
pub(super) fn arm64_dt_hypervisor() -> Option<u64> {
    probe::arm64_dt_hypervisor()
}

#[cfg(test)]
mod tests {
    use super::support::{
        DT_FILE_LIMIT, DtFile, compatible_has_entries, compatible_has_virtual_platform,
        hypervisor_node_has_content, read_dt_file, trim_trailing,
    };
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::ffi::CString;
    use std::path::{Path, PathBuf};

    #[test]
    fn hypervisor_node_non_empty_content_is_risk() {
        assert!(hypervisor_node_has_content(b"linux,kvm"));
        assert!(hypervisor_node_has_content(b"linux,kvm\0"));
        assert!(hypervisor_node_has_content(
            b"apple,virtualization-generic-platform\0"
        ));
        assert!(hypervisor_node_has_content(b"linux,kvm\0 \t\r\n"));
    }

    #[test]
    fn hypervisor_node_empty_or_blank_is_not_content() {
        assert!(!hypervisor_node_has_content(b""));
        assert!(!hypervisor_node_has_content(b"\0"));
        assert!(!hypervisor_node_has_content(b"\0\0"));
        assert!(!hypervisor_node_has_content(b" \t\r\n\0"));
    }

    #[test]
    fn compatible_exact_virtual_entries_match() {
        assert!(compatible_has_virtual_platform(b"linux,dummy-virt"));
        assert!(compatible_has_virtual_platform(b"linux,dummy-virt\0"));
        assert!(compatible_has_virtual_platform(
            b"vendor,board\0linux,dummy-virt\0vendor,other\0"
        ));
        assert!(compatible_has_virtual_platform(
            b"apple,virtualization-generic-platform\0"
        ));
        assert!(compatible_has_virtual_platform(
            b"apple,arm-platform\0apple,virtualization-generic-platform\0"
        ));
    }

    #[test]
    fn compatible_requires_exact_entries() {
        assert!(!compatible_has_virtual_platform(b""));
        assert!(!compatible_has_virtual_platform(b"\0\0"));
        assert!(!compatible_has_virtual_platform(b"vendor,board"));
        assert!(!compatible_has_virtual_platform(b"vendor,virt-board\0"));
        assert!(!compatible_has_virtual_platform(
            b"linux,dummy-virt-extra\0"
        ));
        assert!(!compatible_has_virtual_platform(b"xlinux,dummy-virt\0"));
        assert!(!compatible_has_virtual_platform(
            b"linux,dummy-virt-extra\0x,linux,dummy-virt\0"
        ));
        assert!(!compatible_has_virtual_platform(
            b"vendor,board\0apple,virtualization-generic\0"
        ));
    }

    #[test]
    fn compatible_entries_detect_usable_content() {
        assert!(compatible_has_entries(b"vendor,board\0"));
        assert!(compatible_has_entries(b"vendor,board"));
        assert!(!compatible_has_entries(b""));
        assert!(!compatible_has_entries(b"\0\0"));
        assert!(!compatible_has_entries(b" \t\r\n\0"));
    }

    #[test]
    fn trim_trailing_strips_only_trailing_nul_and_space() {
        assert_eq!(trim_trailing(b"linux,kvm\0 \r\n"), b"linux,kvm");
        assert_eq!(trim_trailing(b" \tlinux,kvm"), b" \tlinux,kvm");
        assert_eq!(trim_trailing(b"\0 \t"), b"");
    }

    /// 临时文件/目录辅助，析构时清理。
    struct TempEntry {
        path: PathBuf,
        is_dir: bool,
    }

    impl TempEntry {
        fn file(tag: &str, contents: &[u8]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_arm64_dt_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).expect("write temp file");
            Self {
                path,
                is_dir: false,
            }
        }

        fn dir(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_arm64_dt_dir_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path, is_dir: true }
        }

        fn c_path(&self) -> CString {
            path_to_cstring(&self.path)
        }
    }

    impl Drop for TempEntry {
        fn drop(&mut self) {
            if self.is_dir {
                let _ = std::fs::remove_dir_all(&self.path);
            } else {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    fn path_to_cstring(path: &Path) -> CString {
        CString::new(path.to_string_lossy().as_bytes()).expect("temp path contains no NUL")
    }

    #[test]
    fn read_dt_file_reads_content_up_to_limit() {
        assert_eq!(DT_FILE_LIMIT, 1024 * 1024);

        let empty = TempEntry::file("empty", b"");
        assert_eq!(
            read_dt_file(&empty.c_path(), DT_FILE_LIMIT),
            DtFile::Content(Vec::new())
        );

        let content = TempEntry::file("content", b"vendor,board\0linux,dummy-virt\0");
        assert_eq!(
            read_dt_file(&content.c_path(), DT_FILE_LIMIT),
            DtFile::Content(b"vendor,board\0linux,dummy-virt\0".to_vec())
        );

        let exact = TempEntry::file("exact", b"abcd");
        assert_eq!(
            read_dt_file(&exact.c_path(), 4),
            DtFile::Content(b"abcd".to_vec())
        );

        let over = TempEntry::file("over", b"abcde");
        assert_eq!(read_dt_file(&over.c_path(), 4), DtFile::Error);
    }

    #[test]
    fn read_dt_file_distinguishes_missing_and_read_errors() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let missing = std::env::temp_dir().join(std::format!(
            "lib_unknown_arm64_dt_missing_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&missing);
        assert_eq!(
            read_dt_file(&path_to_cstring(&missing), DT_FILE_LIMIT),
            DtFile::NotFound
        );

        let dir = TempEntry::dir("read_error");
        assert_eq!(read_dt_file(&dir.c_path(), DT_FILE_LIMIT), DtFile::Error);

        let parent = TempEntry::file("parent", b"");
        let child = path_to_cstring(&parent.path.join("child"));
        assert_eq!(read_dt_file(&child, DT_FILE_LIMIT), DtFile::Error);
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = super::arm64_dt_hypervisor() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
    }
}
