// SPDX-License-Identifier: MPL-2.0

//! `fs` 高层模块测试。
//!
//! - 进程内用例：打开选项、读写 / 定位、元数据、权限、目录迭代与常用文件操作；
//! - 动态编译用例（`lib-unknown-compiletest`）：在只启用 `"fs"` 的临时工程里
//!   编译并运行一个读写文件的小程序，端到端校验 Unix 与 Windows 路径处理。

#![cfg(all(feature = "sys-fs", any(unix, windows)))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use lib_unknown_compiletest::{BatchRunner, RunnerResult, Task};
#[cfg(unix)]
use lib_unknown_sys::fs::Permissions;
use lib_unknown_sys::fs::{self, File, OpenOptions, Path};
use lib_unknown_sys::io::{Read, Seek, SeekFrom, Write};

// =========================================================================
// 平台原生路径辅助
// =========================================================================

#[cfg(unix)]
#[derive(Clone)]
struct TestPath(std::ffi::CString);

#[cfg(unix)]
impl TestPath {
    fn new(text: &str) -> Self {
        Self(std::ffi::CString::new(text).unwrap())
    }

    fn as_std_string(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

#[cfg(unix)]
impl AsRef<Path> for TestPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(windows)]
#[derive(Clone)]
struct TestPath {
    units: [u16; 512],
    len: usize,
}

#[cfg(windows)]
impl TestPath {
    fn new(text: &str) -> Self {
        let mut units = [0u16; 512];
        let mut len = 0usize;
        for unit in text.encode_utf16() {
            units[len] = unit;
            len += 1;
        }
        units[len] = 0;
        Self { units, len }
    }

    fn as_path(&self) -> &Path {
        lib_unknown_sys::os::win::path::WideStr::from_slice_with_nul(&self.units[..=self.len])
            .unwrap()
    }

    fn as_std_string(&self) -> String {
        String::from_utf16_lossy(&self.units[..self.len])
    }
}

#[cfg(windows)]
impl AsRef<Path> for TestPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// 把目录项名称转换为 `String` 便于比较。
fn name_to_string(path: &Path) -> String {
    #[cfg(unix)]
    {
        path.to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        String::from_utf16_lossy(path.as_path_slice())
    }
}

/// 创建本用例独占的临时根目录。
fn temp_root() -> TestPath {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let index = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = TestPath::new(&format!("target/fs_tests/{}_{}", std::process::id(), index));
    std::fs::create_dir_all(root.as_std_string()).unwrap();
    root
}

/// 关闭并删除临时根目录（忽略失败）。
fn cleanup(root: &TestPath) {
    let _ = std::fs::remove_dir_all(root.as_std_string());
}

/// 拼接子路径。
fn child(root: &TestPath, name: &str) -> TestPath {
    TestPath::new(&format!("{}/{}", root.as_std_string(), name))
}

// =========================================================================
// 进程内用例
// =========================================================================

#[test]
fn create_write_read_and_seek() {
    let root = temp_root();
    let path = child(&root, "hello.txt");

    let mut file = File::create(&path).unwrap();
    file.write_all(b"hello world").unwrap();
    drop(file);

    assert_eq!(fs::metadata(&path).unwrap().len(), 11);
    assert!(fs::metadata(&path).unwrap().is_file());

    let mut file = File::open(&path).unwrap();
    let mut buf = [0u8; 11];
    file.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello world");

    file.seek(SeekFrom::Start(6)).unwrap();
    let mut tail = [0u8; 5];
    file.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"world");

    assert_eq!(file.stream_position().unwrap(), 11);
    assert_eq!(file.seek(SeekFrom::End(-5)).unwrap(), 6);

    cleanup(&root);
}

#[test]
fn open_options_matrix() {
    let root = temp_root();
    let path = child(&root, "options.txt");

    // 不存在的文件：只读打开失败，create_new 可以创建。
    let err = File::open(&path).unwrap_err();
    assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::NotFound);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.write_all(b"a").unwrap();
    drop(file);

    let err = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_err();
    assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::AlreadyExists);

    // truncate 需要写权限。
    let err = OpenOptions::new()
        .read(true)
        .truncate(true)
        .open(&path)
        .unwrap_err();
    assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::InvalidInput);

    // 追加写。
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"b").unwrap();
    drop(file);

    let mut file = File::open(&path).unwrap();
    let mut buf = [0u8; 2];
    file.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ab");

    cleanup(&root);
}

#[test]
fn metadata_and_permissions() {
    let root = temp_root();
    let path = child(&root, "meta.txt");
    fs::write(&path, b"12345").unwrap();

    let metadata = fs::metadata(&path).unwrap();
    assert!(metadata.is_file());
    assert!(!metadata.is_dir());
    assert_eq!(metadata.len(), 5);
    assert!(!metadata.permissions().readonly());

    let mut permissions = metadata.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions).unwrap();
    assert!(fs::metadata(&path).unwrap().permissions().readonly());

    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(false);
    fs::set_permissions(&path, permissions).unwrap();
    assert!(!fs::metadata(&path).unwrap().permissions().readonly());

    #[cfg(unix)]
    {
        use lib_unknown_sys::fs::unix::{MetadataExt, PermissionsExt};

        let mut permissions = Permissions::from_mode(0o640);
        permissions.set_readonly(true);
        assert!(permissions.readonly());
        fs::set_permissions(&path, permissions).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o440
        );
        permissions.set_readonly(false);
        fs::set_permissions(&path, permissions).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::metadata(&path).unwrap().size(), 5);
        assert_eq!(fs::metadata(&path).unwrap().nlink(), 1);
    }

    cleanup(&root);
}

#[test]
fn read_dir_names_and_types() {
    let root = temp_root();
    let dir = child(&root, "listing");
    fs::create_dir(&dir).unwrap();
    fs::write(child(&dir, "a.txt"), b"a").unwrap();
    fs::write(child(&dir, "b.txt"), b"bb").unwrap();
    fs::create_dir(child(&dir, "sub")).unwrap();

    let mut names = Vec::new();
    let mut entries = fs::read_dir(&dir).unwrap();
    while let Some(entry) = entries.next() {
        let entry = entry.unwrap();
        let name = name_to_string(entry.file_name());
        let file_type = entry.file_type().unwrap();
        if name == "sub" {
            assert!(file_type.is_dir());
        } else {
            assert!(file_type.is_file(), "unexpected type for {name}");
            assert!(entry.metadata().unwrap().is_file());
        }
        names.push(name);
    }
    names.sort();
    assert_eq!(names, ["a.txt", "b.txt", "sub"]);

    cleanup(&root);
}

#[test]
fn create_remove_and_rename() {
    let root = temp_root();
    let dir = child(&root, "work");
    fs::create_dir(&dir).unwrap();
    assert!(fs::metadata(&dir).unwrap().is_dir());

    let file = child(&dir, "old.txt");
    fs::write(&file, b"data").unwrap();
    let renamed = child(&dir, "new.txt");
    fs::rename(&file, &renamed).unwrap();
    assert!(!fs::exists(&file));
    assert!(fs::exists(&renamed));

    // 非空目录不能删除。
    let err = fs::remove_dir(&dir).unwrap_err();
    #[cfg(unix)]
    assert_eq!(
        err.kind(),
        lib_unknown_sys::io::ErrorKind::DirectoryNotEmpty
    );
    #[cfg(windows)]
    assert_eq!(
        err.kind(),
        lib_unknown_sys::io::ErrorKind::DirectoryNotEmpty
    );

    fs::remove_file(&renamed).unwrap();
    fs::remove_dir(&dir).unwrap();
    assert!(!fs::exists(&dir));

    // 对目录调用 remove_file 会失败。
    let dir2 = child(&root, "dir2");
    fs::create_dir(&dir2).unwrap();
    assert!(fs::remove_file(&dir2).is_err());
    fs::remove_dir(&dir2).unwrap();

    cleanup(&root);
}

#[test]
fn set_len_and_sync() {
    let root = temp_root();
    let path = child(&root, "len.bin");
    let mut file = File::create(&path).unwrap();
    file.write_all(b"abcdef").unwrap();
    file.sync_all().unwrap();
    file.set_len(3).unwrap();
    drop(file);

    assert_eq!(fs::metadata(&path).unwrap().len(), 3);
    let mut buf = [0u8; 8];
    let n = fs::read_into(&path, &mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], b"abc");

    cleanup(&root);
}

#[test]
fn raw_handle_roundtrip() {
    let root = temp_root();
    let path = child(&root, "raw.txt");
    fs::write(&path, b"raw").unwrap();

    let file = File::open(&path).unwrap();
    #[cfg(unix)]
    let raw = file.into_raw_fd();
    #[cfg(windows)]
    let raw = file.into_raw_handle();

    // SAFETY: `raw` 来自刚被遗忘所有权的 `File`，由新的 `File` 独占接管。
    let mut file = unsafe {
        #[cfg(unix)]
        {
            File::from_raw_fd(raw)
        }
        #[cfg(windows)]
        {
            File::from_raw_handle(raw)
        }
    };
    let mut buf = [0u8; 3];
    file.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"raw");

    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn symlink_metadata_follows_only_when_requested() {
    use std::os::unix::fs::symlink;

    let root = temp_root();
    let file = child(&root, "target.txt");
    let link = child(&root, "link.txt");
    fs::write(&file, b"target").unwrap();
    symlink("target.txt", link.as_std_string()).unwrap();

    assert!(fs::metadata(&link).unwrap().is_file());
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(fs::symlink_metadata(&link).unwrap().len(), 10);

    cleanup(&root);
}

#[test]
fn empty_path_is_rejected() {
    let path = TestPath::new("");
    assert!(File::open(&path).is_err());
    assert!(fs::metadata(&path).is_err());
}

#[test]
fn create_dir_all_and_remove_dir_all() {
    let root = temp_root();
    let nested = TestPath::new(&format!("{}/a/b/c", root.as_std_string()));
    fs::create_dir_all(&nested).unwrap();
    assert!(fs::metadata(&nested).unwrap().is_dir());

    let file = TestPath::new(&format!("{}/a/b/c/file.txt", root.as_std_string()));
    fs::write(&file, b"nested").unwrap();

    // 已存在的目录再次创建应成功。
    fs::create_dir_all(&nested).unwrap();

    let branch = TestPath::new(&format!("{}/a", root.as_std_string()));
    fs::remove_dir_all(&branch).unwrap();
    assert!(!fs::exists(&branch));
    assert!(fs::exists(&root));

    cleanup(&root);
}

#[test]
fn copy_same_file_truncates_like_std() {
    // 与 Rust 1.101 std::fs::copy 一致：同文件复制返回 Ok(0) 且文件被截断。
    let root = temp_root();
    let source = child(&root, "same.txt");
    fs::write(&source, b"hello-data").unwrap();

    let copied = fs::copy(&source, &source).unwrap();
    assert_eq!(copied, 0);
    assert_eq!(fs::metadata(&source).unwrap().len(), 0);

    // 硬链接同样指向同一文件。
    let link = child(&root, "same_hard.txt");
    if fs::hard_link(&source, &link).is_ok() {
        fs::write(&source, b"again").unwrap();
        let copied = fs::copy(&source, &link).unwrap();
        assert_eq!(copied, 0);
        assert_eq!(fs::metadata(&source).unwrap().len(), 0);
        fs::remove_file(&link).unwrap();
    }

    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn remove_dir_all_does_not_follow_symlinks() {
    let root = temp_root();
    let target = child(&root, "target");
    let link = child(&root, "link");
    fs::create_dir(&target).unwrap();
    let victim = child(&target, "victim.txt");
    fs::write(&victim, b"keep").unwrap();
    std::os::unix::fs::symlink(target.as_std_string(), link.as_std_string()).unwrap();

    // 根为符号链接：只删除链接本身并返回 Ok，目标内容保持完好。
    fs::remove_dir_all(&link).unwrap();
    assert!(!fs::exists(&link));
    assert!(fs::exists(&victim));

    // 根目录内的子符号链接同样只删除链接本身。
    let outside = TestPath::new(&format!(
        "target/fs_tests/outside_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let outside = {
        std::fs::create_dir_all(outside.as_std_string()).unwrap();
        let marker = child(&outside, "marker.txt");
        fs::write(&marker, b"safe").unwrap();
        let nested_link = child(&root, "nested_link");
        std::os::unix::fs::symlink(outside.as_std_string(), nested_link.as_std_string()).unwrap();
        (outside, marker, nested_link)
    };
    fs::remove_dir_all(&root).unwrap();
    assert!(!fs::exists(&root));
    assert!(fs::exists(&outside.1));
    assert!(!fs::exists(&outside.2));
    cleanup(&outside.0);

    // 普通文件路径返回 NotADirectory。
    let root2 = temp_root();
    let file = child(&root2, "plain.txt");
    fs::write(&file, b"x").unwrap();
    let err = fs::remove_dir_all(&file).unwrap_err();
    assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::NotADirectory);
    cleanup(&root2);
}

#[test]
fn copy_and_hard_link() {
    let root = temp_root();
    let source = child(&root, "source.txt");
    let destination = child(&root, "copy.txt");
    fs::write(&source, b"copy me").unwrap();

    let copied = fs::copy(&source, &destination).unwrap();
    assert_eq!(copied, 7);
    assert_eq!(fs::metadata(&destination).unwrap().len(), 7);
    let mut buffer = [0u8; 7];
    let read = fs::read_into(&destination, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"copy me");

    let link = child(&root, "hard.txt");
    match fs::hard_link(&source, &link) {
        Ok(()) => {
            assert!(fs::exists(&link));
            #[cfg(unix)]
            {
                use lib_unknown_sys::fs::unix::MetadataExt;
                assert_eq!(fs::metadata(&link).unwrap().nlink(), 2);
            }
            fs::remove_file(&link).unwrap();
        }
        // Windows 非 NTFS 或 Wine 环境可能不支持硬链接。
        Err(err) => assert!(
            matches!(
                err.kind(),
                lib_unknown_sys::io::ErrorKind::PermissionDenied
                    | lib_unknown_sys::io::ErrorKind::Unsupported
                    | lib_unknown_sys::io::ErrorKind::Other
            ),
            "{err}"
        ),
    }

    cleanup(&root);
}

#[test]
fn try_clone_reads_independently() {
    let root = temp_root();
    let path = child(&root, "clone.txt");
    fs::write(&path, b"0123456789").unwrap();

    let mut file = File::open(&path).unwrap();
    let mut clone = file.try_clone().unwrap();
    let mut first = [0u8; 4];
    let mut second = [0u8; 4];
    file.read_exact(&mut first).unwrap();
    clone.read_exact(&mut second).unwrap();
    // dup / DuplicateHandle 共享文件偏移。
    assert_eq!(&first, b"0123");
    assert_eq!(&second, b"4567");

    cleanup(&root);
}

#[cfg(feature = "alloc")]
#[test]
fn read_and_read_to_string() {
    use lib_unknown_sys::fs::PathBuf;

    let root = temp_root();
    let path = child(&root, "text.txt");
    fs::write(&path, "héllo".as_bytes()).unwrap();

    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes, "héllo".as_bytes());
    assert_eq!(fs::read_to_string(&path).unwrap(), "héllo");

    let invalid = child(&root, "invalid.bin");
    fs::write(&invalid, [0xff, 0xfe]).unwrap();
    let err = fs::read_to_string(&invalid).unwrap_err();
    assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::InvalidData);

    // PathBuf 拼接。
    let base = PathBuf::from_path(root.as_ref());
    let name = TestPath::new("joined.txt");
    let joined = base.join(name.as_ref());
    fs::write(&joined, b"joined").unwrap();
    assert_eq!(fs::read(&joined).unwrap(), b"joined");

    cleanup(&root);
}

#[cfg(feature = "alloc")]
#[test]
fn dir_entry_path_and_canonicalize() {
    let root = temp_root();
    let dir = child(&root, "paths");
    fs::create_dir(&dir).unwrap();
    let file = child(&dir, "entry.txt");
    fs::write(&file, b"entry").unwrap();

    let mut entries = fs::read_dir(&dir).unwrap();
    let mut found = false;
    while let Some(entry) = entries.next() {
        let entry = entry.unwrap();
        let path = entry.path();
        if name_to_string(entry.file_name()) == "entry.txt" {
            found = true;
        }
        assert!(fs::exists(&path));
    }
    assert!(found);

    let canonical = fs::canonicalize(&dir).unwrap();
    assert!(fs::exists(&canonical));
    #[cfg(unix)]
    {
        let expected = std::fs::canonicalize(dir.as_std_string()).unwrap();
        assert_eq!(
            canonical.as_path().to_bytes(),
            expected.to_string_lossy().as_bytes()
        );
    }

    cleanup(&root);
}

#[cfg(all(feature = "alloc", unix))]
#[test]
fn symlink_read_link_roundtrip() {
    use lib_unknown_sys::fs::unix::symlink;

    let root = temp_root();
    let dir = child(&root, "links");
    fs::create_dir(&dir).unwrap();
    let target = child(&dir, "target.txt");
    fs::write(&target, b"x").unwrap();
    let link = child(&dir, "link.txt");
    symlink(c"target.txt", &link).unwrap();

    let read = fs::read_link(&link).unwrap();
    assert_eq!(read.as_path().to_bytes(), b"target.txt");
    assert!(fs::metadata(&link).unwrap().is_file());
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());

    cleanup(&root);
}

#[cfg(windows)]
struct WideVecPath(Vec<u16>);

#[cfg(windows)]
impl WideVecPath {
    fn from_ascii_len(len: usize) -> Self {
        let mut units = vec![u16::from(b'a'); len];
        units.push(0);
        Self(units)
    }
}

#[cfg(windows)]
impl AsRef<Path> for WideVecPath {
    fn as_ref(&self) -> &Path {
        lib_unknown_sys::os::win::path::WideStr::from_slice_with_nul(&self.0).unwrap()
    }
}

#[cfg(windows)]
#[test]
fn windows_read_dir_error_kinds_and_path_limit() {
    use lib_unknown_sys::io::ErrorKind;

    let root = temp_root();
    let missing = child(&root, "missing_dir");
    let err = fs::read_dir(&missing).err().expect("missing dir must fail");
    assert_eq!(err.kind(), ErrorKind::NotFound);

    let file = child(&root, "plain_file.txt");
    fs::write(&file, b"x").unwrap();
    let err = fs::read_dir(&file).err().expect("file path must fail");
    assert_eq!(err.kind(), ErrorKind::NotADirectory);

    // 1024 单元路径不得 panic（此前 pattern 缓冲区越界）；1025 单元被显式拒绝。
    let p1024 = WideVecPath::from_ascii_len(1024);
    let _ = fs::read_dir(&p1024);
    let p1025 = WideVecPath::from_ascii_len(1025);
    assert!(fs::read_dir(&p1025).is_err());

    // create_dir_all 同一上限：1025 返回 InvalidFilename。
    let err = fs::create_dir_all(&p1025).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidFilename);

    cleanup(&root);
}

#[cfg(all(feature = "alloc", windows))]
#[test]
fn windows_symlink_roundtrip() {
    use lib_unknown_sys::fs::windows::symlink_file;

    let root = temp_root();
    let target = child(&root, "target.txt");
    fs::write(&target, b"x").unwrap();
    let link = child(&root, "link.txt");
    match symlink_file(&target, &link) {
        Ok(()) => {
            let read = fs::read_link(&link).unwrap();
            assert!(
                read.as_path()
                    .as_path_slice()
                    .ends_with(&[0x74, 0x2e, 0x74, 0x78, 0x74]),
                "unexpected link target"
            );
        }
        // 未启用开发者模式 / 无权限时跳过。
        Err(err) => assert!(
            matches!(
                err.kind(),
                lib_unknown_sys::io::ErrorKind::PermissionDenied
                    | lib_unknown_sys::io::ErrorKind::Unsupported
                    | lib_unknown_sys::io::ErrorKind::Other
            ),
            "{err}"
        ),
    }

    cleanup(&root);
}

// =========================================================================
// 动态编译用例
// =========================================================================

/// 临时工程的依赖声明：指向当前 crate 的绝对路径，只启用 `"fs"`。
fn sys_deps() -> String {
    format!(
        r#"lib-unknown-sys = {{ path = {:?}, default-features = false, features = ["sys-fs"] }}"#,
        env!("CARGO_MANIFEST_DIR")
    )
}

fn assert_ok(tag: &str, result: &RunnerResult) {
    assert!(
        result.ok && result.system_err.is_none(),
        "任务 {tag} 失败：{result}"
    );
}

#[test]
fn fs_roundtrip_in_fresh_project() {
    let code = r#"
use lib_unknown_sys::fs;
use lib_unknown_sys::io::Write;

#[cfg(unix)]
fn run() {
    let path = std::ffi::CString::new(format!(
        "{}/lib_unknown_fs_compiletest_{}",
        std::env::temp_dir().display(),
        std::process::id()
    ))
    .unwrap();
    fs::write(&path, b"hello").unwrap();
    let mut buf = [0u8; 5];
    let n = fs::read_into(&path, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    let mut names = 0usize;
    let dir = std::ffi::CString::new(
        std::env::temp_dir().to_string_lossy().into_owned(),
    )
    .unwrap();
    let mut entries = fs::read_dir(&dir).unwrap();
    while let Some(entry) = entries.next() {
        let _ = entry.unwrap();
        names += 1;
        if names > 4 {
            break;
        }
    }
    fs::remove_file(&path).unwrap();
}

#[cfg(windows)]
fn run() {
    let text = format!(
        "{}\\lib_unknown_fs_compiletest_{}.txt",
        std::env::temp_dir().display(),
        std::process::id()
    );
    let mut buf = [0u16; 512];
    let path = lib_unknown_sys::os::win::path::WideStr::from_utf8(&text, &mut buf).unwrap();
    fs::write(path, b"hello").unwrap();
    let mut read = [0u8; 5];
    let n = fs::read_into(path, &mut read).unwrap();
    assert_eq!(&read[..n], b"hello");
    fs::remove_file(path).unwrap();
}

fn main() {
    run();
    let mut out = lib_unknown_sys::io::stdout();
    out.write_all(b"fs-ok\n").unwrap();
}
"#;

    let results = BatchRunner::new()
        .timeout(Duration::from_secs(600))
        .run([Task::new("fs_roundtrip", code).with_deps(sys_deps())]);

    assert_eq!(results.len(), 1);
    let (tag, result) = &results[0];
    assert_ok(tag, result);
    assert_eq!(result.stdout, "fs-ok\n", "{result}");
    assert_eq!(result.exit_code, 0, "{result}");
}
