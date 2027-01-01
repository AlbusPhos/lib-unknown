// SPDX-License-Identifier: MPL-2.0

//! 测试用临时文件/目录夹具与路径辅助。

#![allow(dead_code)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::ffi::CString;
use std::path::{Path, PathBuf};

/// 把路径转换为 NUL 结尾的 `CString`。
pub(crate) fn path_to_cstring(path: &Path) -> CString {
    CString::new(path.to_string_lossy().as_bytes()).expect("temp path contains no NUL")
}

/// 生成进程内唯一的临时路径（不创建文件/目录）。
pub(crate) fn unique_temp_path(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(std::format!(
        "lib_unknown_test_{}_{}_{}",
        tag,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// 进程内唯一的临时文件或目录，析构时清理。
pub(crate) struct TempEntry {
    pub(crate) path: PathBuf,
    is_dir: bool,
}

impl TempEntry {
    /// 创建包含 `contents` 的临时文件。
    pub(crate) fn file(tag: &str, contents: &[u8]) -> Self {
        let path = unique_temp_path(tag);
        std::fs::write(&path, contents).expect("write temp file");
        Self {
            path,
            is_dir: false,
        }
    }

    /// 创建临时目录。
    pub(crate) fn dir(tag: &str) -> Self {
        let path = unique_temp_path(tag);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path, is_dir: true }
    }

    /// 返回路径的 NUL 结尾 `CString`。
    pub(crate) fn c_path(&self) -> CString {
        path_to_cstring(&self.path)
    }

    /// 返回路径的 NUL 结尾字节串。
    pub(crate) fn nul_terminated(&self) -> std::vec::Vec<u8> {
        let mut bytes = self.path.to_string_lossy().as_bytes().to_vec();
        bytes.push(0);
        bytes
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
