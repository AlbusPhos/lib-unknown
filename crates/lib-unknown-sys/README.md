# lib-unknown-sys

> **Raw syscalls and zero-import dynamic symbol resolution for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-sys?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-sys)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-sys?logo=docs.rs)](https://docs.rs/lib-unknown-sys)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-sys)](#开源协议-license)

---

`lib-unknown-sys` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供零 `libc`、零 `unsafe extern "C"` / 零导入表的裸系统调用封装与进程内符号自举解析接口（在门面启用 `"sys"` 系列 feature 时经 `lib_unknown::sys` 导出）。解析热路径还会主动规避编译器生成的 `strlen` / `memmove` / `bcmp` / `memcmp` 等隐式外部调用，可在真正 freestanding 的 `no_std` 产物中使用。

提供多架构内联汇编 `syscall0`–`syscall6`、Linux/Android/macOS 系统调用号与标志位常量、Unix 高层 `errno` 映射调用（`os::unix`），零导入动态符号解析 `resolve::resolve` / `resolve::resolve_now`（内置默认 48 槽位无锁读 LRU 缓存，支持 `sys-cache-{48,64,96,128}`），以及稳定、std 风格的 `io` 层（`Read` / `Write` / `Seek`、`Error` / `ErrorKind`、`print` / `eprint`）。

## 模块分层

| 层 | 模块 | 职责 |
|:---|:-----|:-----|
| L0 | `syscall` | 裸内联汇编 `syscall0`–`syscall6` 与纯数值常量，不做 errno 映射 |
| L0 | `resolve` | 零导入动态符号解析（`unix` / `win` 平台实现与 `cache` 均为内部模块） |
| L1 | `os` | 平台薄封装：`os::unix`（`abi` / `env` / `errno` / `fd` / `fs` / `mm` / `module` / `net` / `poll` / `process` / `signal`）、`os::linux`（`epoll` / `errno` / `mm`（仅 `x86`） / `process`）、`os::macos`（`dyld` / `errno` / `mach` / `mach_exc` / `process` / `sysctl`）、`os::win`（`abi` / `device` / `env` / `error` / `handle` / `mapping` / `memory` / `module` / `path` / `process` / `veh`），保留原始 OS 错误码、标量类型与函数指针类型 |
| L2 | `io` | 跨平台、零分配、std 风格的高层接口（需启用 `"sys-io"`）：trait、错误模型、标准流句柄与 `print` / `eprint`（Unix 基于 fd，Windows 基于零导入解析的 Win32 句柄 API） |
| L2 | `fs` | 跨平台、零分配、std 风格的文件系统接口（需启用 `"sys-fs"`）：`File` / `OpenOptions`、元数据 / 权限、目录迭代与常用文件操作；路径为平台原生借用类型（Unix `CStr`、Windows `WideStr`） |
| L2 | `time` | 跨平台时钟（需启用 `"sys-time"`）：`Instant`（单调）、`SystemTime`（墙钟）与 `Duration`，零分配 |
| L2 | `thread` | 线程原语（需启用 `"sys-thread"`）：`sleep` / `yield_now` / `current_id` |
| L2 | `env` | 环境变量与命令行参数（需启用 `"sys-env"`）：零分配核心 `for_each_arg` / `for_each_var` / `with_var` / `var_into` / `set_var_bounded` / `remove_var_bounded`（含 `*_with_scratch` 变体）；启用 `alloc` 后额外提供拥有型 `String` 的 `args` / `vars` / `var` 与 `unsafe` 的 `set_var` / `remove_var` |
| L2 | `heap` | 全局分配器适配器（需启用 `"sys-heap"`）：`OsAllocator` / `LibcAllocator` / `MmapAllocator` / `ProcessHeapAllocator` 实现 `core::alloc::GlobalAlloc`；不在库内自动注册 `#[global_allocator]`，由最终二进制自行声明 |

依赖方向固定为 `fs` → `io` → `os` → `syscall` / `resolve`；`resolve` 只引用 `os` 中不含逻辑的 ABI 类型定义。`os` 层中会改变进程地址空间、进程状态、信任内核修改裸指针内存或依赖调用方 ABI 契约的函数（`mmap` / `munmap` / `mprotect` / `fork` / `wait4` / `execve` / `ptrace`、`fcntl` / `ioctl`、`prctl`、`madvise` / `mlock` / `munlock` / `msync`、Mach `mach_vm_region` / `mach_vm_protect`、Windows `virtual_alloc` / `virtual_free` / `virtual_protect` / `virtual_query` / `map_view_of_file` / `unmap_view_of_file` / `device_io_control`）均为 `unsafe fn`，并以 `RawFd` / `Pid` / `Off` / `Mode` 等类型替代裸 `usize`。


## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-sys = { version = "0.10", features = ["sys", "sys-io"] }
```

基本用法（以 Linux 下调用 `getpid` 为例，需启用 `"sys-unix"`；裸系统调用本身无需 feature）：

```rust
#[cfg(all(feature = "sys-unix", target_os = "linux"))]
fn main() {
    use lib_unknown_sys::os::unix::process::getpid;

    let pid = getpid();
    assert!(pid > 0);
}

#[cfg(not(all(feature = "sys-unix", target_os = "linux")))]
fn main() {}
```

零导入自举符号解析（Linux / Android / macOS / Windows 通用 `resolve::resolve`，无需指定模块名）：

```rust
#[cfg(all(feature = "sys-unix", any(target_os = "linux", target_os = "android")))]
fn main() {
    use core::ffi::c_void;
    use lib_unknown_sys::resolve::resolve;

    // SAFETY: 只比较地址，不调用解析出的指针（Linux/Android 上始终优先系统库）。
    let getpid = unsafe { resolve::<*mut c_void>(c"getpid") };
    let _ = getpid;
}

#[cfg(not(all(feature = "sys-unix", any(target_os = "linux", target_os = "android"))))]
fn main() {}
```

解析仅有非默认版本的兼容导出（适用于 glibc 的 `pthread_atfork@GLIBC_2.2.5` 等符号；优先默认版本，仅在默认版本缺失时回退）：

```rust
#[cfg(all(feature = "sys-unix", any(target_os = "linux", target_os = "android")))]
fn main() {
    use core::ffi::c_void;
    use lib_unknown_sys::resolve::resolve;

    // SAFETY: 只比较地址，不调用解析出的指针。
    let atfork = unsafe { resolve::<*mut c_void>(c"pthread_atfork") };
    let _ = atfork;
}

#[cfg(not(all(feature = "sys-unix", any(target_os = "linux", target_os = "android"))))]
fn main() {}
```

std 风格的稳定高层接口（需启用 `"sys-io"`；`print` / `eprint` 接受任何实现 `AsRef<[u8]>` 的参数，如 `str` / `String`、`[u8]` / `Vec<u8>` / `[u8; N]`；`CStr` 请传 `.to_bytes()`）：

```rust
#[cfg(all(feature = "sys-io", any(unix, windows)))]
fn main() {
    use lib_unknown_sys::io::{eprint, print};

    print("hello\n");
    print(b"hello\n");
    print(c"hello\n".to_bytes());
    eprint("oops\n");
}

#[cfg(not(all(feature = "sys-io", any(unix, windows))))]
fn main() {}
```

std 风格的文件系统接口（需启用 `"sys-fs"`；路径为平台原生借用类型，Unix 上就是 `&CStr`）：

```rust ,no_run
#[cfg(all(feature = "sys-fs", unix))]
fn main() {
    use lib_unknown_sys::fs;
    use lib_unknown_sys::io::Write;

    let path = c"/tmp/lib_unknown_readme";
    fs::write(path, b"hello").unwrap();
    let mut buf = [0u8; 5];
    let n = fs::read_into(path, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    let mut file = fs::File::open(path).unwrap();
    file.write_all(b"!").unwrap();
    fs::remove_file(path).unwrap();
}

#[cfg(not(all(feature = "sys-fs", unix)))]
fn main() {}
```

全局分配器适配器（需启用 `"sys-heap"`；库本身不会注册全局分配器，以下由最终二进制声明）：

```rust ,no_run
#[cfg(all(feature = "sys-heap", any(unix, windows)))]
use lib_unknown_sys::heap::OsAllocator;

#[cfg(all(feature = "sys-heap", any(unix, windows)))]
#[global_allocator]
static ALLOC: OsAllocator = OsAllocator;

fn main() {}
```

## 核心模块与接口
| 模块 / 导出项 | Feature / 平台要求                                       | 职责说明                                                                                                |
|:--------------|:---------------------------------------------------------|:--------------------------------------------------------------------------------------------------------|
| `syscall`     | 受支持目标始终可用                                       | 裸内联汇编 `syscall0`–`syscall6`；Linux/Android/macOS 下含 `constants`、`flags`、`ptrace_req`           |
| `os`          | `sys-unix`（Unix）或 `sys-win`（Windows）                | 平台薄封装：`os::unix`（`abi` / `env` / `errno` / `fd` / `fs` / `heap`（`sys-heap`） / `mm` / `module` / `net` / `poll` / `process` / `signal`）、`os::linux`（`epoll` / `errno` / `mm`（仅 `x86`） / `process`）、`os::macos`（`dyld` / `errno` / `mach` / `mach_exc` / `process` / `sysctl`）、`os::win`（`abi` / `device` / `env` / `error` / `handle` / `heap`（`sys-heap`） / `mapping` / `memory` / `module` / `path` / `process` / `veh`）；保留原始 OS 错误码与平台 ABI |
| `resolve`     | `sys-unix`（Linux/Android/macOS）或 `sys-win`（Windows） | `resolve::resolve`：跨平台统一入口；无需传入库名，内置无锁读 LRU 缓存（默认 48 槽位，始终缓存非零解析结果）；默认启用自动系统库加载；ELF 上优先默认版本、默认版本缺失时回退非默认（`VERSYM_HIDDEN`）版本；接受任何实现 `AsRef<core::ffi::CStr>` 的类型 |
| `resolve_now` | 同上                                                     | `resolve::resolve_now`：仅查已加载模块的严格版本；永不 `dlopen` / `LoadLibraryW`；缓存与版本策略同 `resolve`                                                      |
| `os::unix::signal` | `sys-unix`（Linux/Android x86_64/aarch64/riscv64/loongarch64、macOS x86_64/aarch64） | 低层 POSIX 信号原语：`sigaction` / `sigaltstack`、`SigAction`/`StackT`/`SigSet`、`SigInfo`/`UContext` 原始 ABI 与 `restorer_addr`；不做处理器注册表或自动分发 |
| `os::win::veh` | `sys-win`（Windows x86_64/x86/aarch64） | 低层 VEH：`add_vectored_exception_handler` / `remove_vectored_exception_handler`、`ExceptionPointers`/`ExceptionRecord`/`Context` 原始 ABI 与异常码常量；不做异常分类或过滤 |
| `os::macos::mach_exc` | `sys-unix`（macOS x86_64/aarch64） | 低层 Mach 异常端口与消息原语（`task_set_exception_ports` / `thread_set_exception_ports` / `mach_msg` 等）及线程状态 ABI；不提供服务线程或端口转发 |
| `os::unix`（扩展封装） | `sys-unix` | `module`：`DlHandle` / `dlopen` / `dlsym` / `dlclose` 与 `RTLD_*` 标志（经 `resolve_now` 解析 libc/libSystem 动态加载器）；`env`（需 `sys-env` 特性）：`setenv` / `unsetenv`；`fd`：`dup2` / `dup3`（Linux/Android） / `pipe` / `pipe2`（Linux/Android） / `fcntl` / `ioctl` / `pread` / `pwrite`；`process`：`kill` / `getppid` / `getuid` / `geteuid` / `getgid` / `getegid` / `sched_yield`；`signal`：`sigprocmask` 与 `SigSet` 位操作；`net`：`sendto` / `recvfrom` / `setsockopt` / `getsockopt` / `shutdown` / `socketpair` / `getsockname` / `getpeername` / `accept4`（Linux/Android）；`poll`：`poll` 与 `PollFd`；`fs`：`getcwd` / `chdir` / `access` / `faccessat` / `mkdir` / `unlink` / `rmdir` / `rename`；`heap`（需 `sys-heap`）：`malloc` / `calloc` / `realloc` / `free` / `posix_memalign`（`resolve_now` 解析 libc/libSystem）；`mm`：`madvise` / `mlock` / `munlock` / `msync` |
| `os::linux` | `sys-unix`（Linux/Android） | `epoll`：`epoll_create1` / `epoll_ctl` / `epoll_wait` 与 `EpollEvent`（x86_64 packed、其余架构自然对齐）；`process`：`tgkill` / `prctl` 与常用 `PR_*` 常量 |
| `os::macos`（扩展封装） | `sys-unix`（macOS x86_64/aarch64） | `sysctl`：`sysctl` / `sysctlbyname`；`mach`：`task_info` / `mach_vm_region` / `mach_vm_protect`；`process`：`csops`；`dyld`：`image_count` / `image_header` / `image_name`；全部经 `resolve_now` 解析 libSystem，不触发自动加载 |
| `os::win`（扩展封装） | `sys-win`（Windows x86_64/x86/aarch64） | `env`（需 `sys-env` 特性）：`set_var` / `remove_var`（`SetEnvironmentVariableW`）；`error`：常用 Win32 / WinSock 错误码常量；`module`：`load_library_w` / `load_library_ex_w` / `get_module_handle_w` / `get_proc_address` / `free_library` / `get_system_directory_w`；`process`：`get_current_process` / `get_current_thread` / `get_current_process_id` / `get_current_thread_id` / `open_process` / `terminate_process` / `exit_process` / `wait_for_single_object`；`memory`：`virtual_alloc` / `virtual_free` / `virtual_protect` / `virtual_query` / `flush_instruction_cache` / `MemoryBasicInformation`；`heap`（需 `sys-heap`）：`process_heap` / `heap_alloc` / `heap_realloc` / `heap_free` / `heap_size` 与 `HEAP_*` 常量；`mapping`：`create_file_mapping_w` / `map_view_of_file` / `unmap_view_of_file` / `get_file_size_ex`；`device`：`device_io_control`；`handle`：`set_last_error` |
| `io`          | `sys-io`（Unix / Windows 受支持目标）                        | `Read` / `Write` / `Seek` / `SeekFrom`、`Error` / `ErrorKind` / `Result`、`stdin` / `stdout` / `stderr` 句柄，以及接受单个 `AsRef<[u8]>` 参数的 `print` / `eprint`；Unix 走 fd，Windows 走 `GetStdHandle` / `ReadFile` / `WriteFile` |
| `fs`          | `sys-fs`（Unix / Windows 受支持目标）                        | `File` / `OpenOptions`（实现 `Read` / `Write` / `Seek`，`Drop` 自动关闭，`try_clone`）、`Metadata` / `FileType` / `Permissions`、`ReadDir` / `DirEntry`（无分配，条目借用迭代器缓冲区）、`metadata` / `symlink_metadata` / `exists`、`read_into` / `write` / `copy`、`create_dir` / `create_dir_all` / `remove_dir` / `remove_dir_all` / `remove_file` / `rename` / `set_permissions` / `hard_link`，以及平台符号链接创建（`fs::unix::symlink` / `fs::windows::{symlink_file, symlink_dir}`）；Unix 走 `statx` / `getdents64` / `*at` 系统调用，Windows 走零导入解析的 Win32 文件 API。启用 `"alloc"` 后另有 `PathBuf`、`fs::read` / `read_to_string`、`read_link` / `canonicalize`、`DirEntry::path` |
| `heap`        | `sys-heap`（Unix / Windows 受支持目标）                  | 实现 `core::alloc::GlobalAlloc` 的分配器类型：`LibcAllocator`（Unix libc 堆，经 `resolve_now`）、`MmapAllocator`（Unix `mmap`/`munmap` 页面分配，适合静态/freestanding）、`ProcessHeapAllocator`（Windows 进程堆）、`OsAllocator`（Unix 自动选择 libc/mmap，Windows 进程堆）；不在库内注册 `#[global_allocator]`；不依赖也不自动启用现有 `"alloc"` 特性 |

## 特性标志 (Feature Flags)

| Feature                    | 默认启用 | 说明                                                                                                |
|:---------------------------|:--------:|:----------------------------------------------------------------------------------------------------|
| `sys`                      |    ✅    | 聚合启用 `sys-unix` 与 `sys-win`（默认）                                                            |
| `sys-unix`                 |    ✅    | 启用 Unix 高层系统调用与 Linux/Android/macOS 零导入符号解析（默认，经 `sys` / `sys-io` / `sys-time` / `sys-fs` 传递启用） |
| `sys-win`                  |    ✅    | 启用 Windows 零导入 PEB/PE 符号解析（默认，经 `sys` / `sys-io` / `sys-time` / `sys-fs` 传递启用）               |
| `sys-auto-open`            |    ✅    | `resolve` 未命中时自动 `dlopen` / `LoadLibraryW` **系统目录**中的未加载库；关闭后直接转发 `resolve_now`（默认） |
| `sys-io`                   |    ✅    | 启用稳定、std 风格的 `io` 层（默认；自动包含 `sys-unix` 与 `sys-win`）                              |
| `sys-time`                 |    ✅    | 启用跨平台时钟 `Instant` / `SystemTime` / `Duration`（默认经 `sys-fs` 传递启用）                          |
| `sys-thread`               |    ❌    | 启用线程原语 `sleep` / `yield_now` / `current_id`                                                   |
| `sys-env`                  |    ❌    | 启用环境变量与命令行参数读写（自动包含 `sys-io`；核心接口零分配，拥有型 `String` 接口需额外启用 `alloc`） |
| `sys-heap`                 |    ❌    | 启用高层全局分配器适配器（`GlobalAlloc` 实现）与 `os::unix::heap` / `os::win::heap` 原始堆封装；不自动注册 `#[global_allocator]`，不自动启用 `alloc` / `std` |
| `sys-fs`                   |    ✅    | 启用稳定、std 风格的 `fs` 层（默认；自动包含 `sys-io` 与 `sys-time`，零分配，平台原生借用路径）              |
| `alloc`                    |    ❌    | 为 `sys-fs` 补充拥有型路径与返回 `Vec<u8>` / `String` 的便利接口（`PathBuf`、`fs::read` / `read_to_string`、`read_link` / `canonicalize`、`DirEntry::path`），并为 `sys-env` 补充拥有型 `String` 接口（`args` / `vars` / `var` / `set_var` / `remove_var`）；启用后最终产物必须提供全局分配器 |
| `sys-cache-48`             |    ❌    | 将 `resolve` 内置 LRU 缓存槽位设为 `48`（默认值）                                                   |
| `sys-cache-64`             |    ❌    | 将 `resolve` 内置 LRU 缓存槽位设为 `64`（多特性共存时取最大值）                                     |
| `sys-cache-96`             |    ❌    | 将 `resolve` 内置 LRU 缓存槽位设为 `96`（多特性共存时取最大值）                                     |
| `sys-cache-128`            |    ❌    | 将 `resolve` 内置 LRU 缓存槽位设为 `128`（多特性共存时取最大值）                                    |
| `sys-win-evasion-fsgsbase` |    ❌    | 仅 Windows x86_64：用 `RDGSBASE` 取 TEB 基址后取 PEB，移除 `gs:[0x60]` 机器码特征；需 FSGSBASE 可用 |


## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`，不链接 `libc` 或任何导入表。
- **`syscall` 支持目标**（该模块在这些目标上无条件可用；其他目标不提供该模块）：
  - Linux / Android：`x86_64`、`x86`、`aarch64`、`riscv64`、`loongarch64`
  - macOS：`x86_64`、`aarch64`
  - Windows：`x86_64`、`x86`、`aarch64`（NT SSN 随系统版本变化，不提供静态常量表）
- **`os::unix::signal` 支持目标**（随 `sys-unix` 固有提供，无独立 feature）：Linux / Android `x86_64`、`aarch64`、`riscv64`、`loongarch64` 与 macOS `x86_64`、`aarch64`；Linux 走裸 `rt_sigaction` / `sigaltstack`，macOS 经 `resolve_now` 调用 libSystem（不触发自动加载）；仅提供原始 `SigAction` / `SigInfo` / `UContext` ABI 与跳板地址，不提供处理器注册表、自动链式调用或指令长度解码。
- **`os::win::veh` 支持目标**（随 `sys-win` 固有提供，无独立 feature）：Windows `x86_64`、`x86`、`aarch64`；通过 `resolve_now` 解析 `AddVectoredExceptionHandler` / `RemoveVectoredExceptionHandler`（不触发自动加载），不自动过滤异常码，回调在异常上下文执行。
- **`os::macos::mach_exc` 支持目标**（随 `sys-unix` 固有提供，无独立 feature）：macOS `x86_64`、`aarch64`；经 `resolve_now` 调用 libSystem 的 Mach 端口/异常端口 API（不触发自动加载）并提供 `mach_msg` 原始收发封装，不创建服务线程、不自动转发或回复异常消息。
- **`sys-io` 支持目标**：与 `syscall` 相同的 Unix / Windows 目标（启用 `"sys-io"` 特性）；Unix 直接使用 fd 0/1/2，Windows 通过 `resolve_now` 零导入解析 `GetStdHandle` / `ReadFile` / `WriteFile` / `FlushFileBuffers` / `GetLastError`。
- **`sys-time` / `sys-thread` / `sys-env` 支持目标**：与 `sys-io` / `sys-fs` 相同的 Unix / Windows 目标；Linux/Android 时钟、休眠与礼让走裸系统调用 `clock_gettime` / `nanosleep` / `sched_yield`；macOS 单调时钟走 `mach_absolute_time` + `mach_timebase_info`、墙钟 `gettimeofday`、休眠 `nanosleep`、礼让 `sched_yield`（均经 `resolve_now` 零导入解析 libSystem）；Windows 时钟走 `QueryPerformanceCounter` / `GetSystemTimePreciseAsFileTime`（旧系统回退 `GetSystemTimeAsFileTime`），环境变量读取走 `environ`（macOS 为 `_NSGetEnviron`）/ Win32 环境块与命令行 API，写入走 libc/libSystem `setenv` / `unsetenv` 或 `SetEnvironmentVariableW`（均经 `resolve_now` 零导入解析）；`sys-env` 核心接口零分配，默认栈缓冲尺寸与任意长度替代接口见模块文档。
- **`sys-fs` 支持目标**：与 `sys-io` 相同的 Unix / Windows 目标（启用 `"sys-fs"` 特性）；Unix 使用 `statx` / `fstatat` / `getdents64` / `getdirentries64` 与 `*at` 系统调用，Windows 通过 `resolve_now` 零导入解析 `CreateFileW` / `GetFileInformationByHandle` / `FindFirstFileW` 等 Win32 文件 API。
- **`sys-heap` 支持目标**：与 `sys-io` 相同的 Unix / Windows 目标。Unix 的 `LibcAllocator` 经 `resolve_now` 解析 libc/libSystem 的 `malloc` / `calloc` / `realloc` / `free` / `posix_memalign`，仅在动态加载 libc 的进程中可用；`MmapAllocator` 走裸 `mmap` / `munmap` 系统调用，适用于静态 / freestanding 场景但每个分配至少占用一页；`OsAllocator` 首次分配时在 libc 与 `mmap` 后端之间选定其一。Windows 的 `ProcessHeapAllocator` / `OsAllocator` 经 `resolve_now` 解析 `GetProcessHeap` / `HeapAlloc` / `HeapReAlloc` / `HeapFree`。使用 `"sys-heap"` 不要求启用 `"alloc"` 或 `"std"`，但启用后不会代替调用方注册 `#[global_allocator]`。

## 零导入自举的实现与约束

- **Linux / Android（启用 `"sys-unix"`）**：
  - 通过内置裸系统调用读取 `/proc/self/auxv` 的 `AT_PHDR`/`AT_PHENT`/`AT_PHNUM` 定位主程序 `PT_DYNAMIC` → `DT_DEBUG` → `r_debug.r_map`，不依赖 `__ehdr_start`、`dl_iterate_phdr` 或 `libc`；优先 `openat`，失败回退 `open`，兼容只放行 `openat` 的 seccomp 策略。
  - `r_version >= 2` 时继续遍历 `r_debug_extended.r_next`，覆盖 `dlmopen` 创建的扩展命名空间。
  - `resolve` 的同名符号优先级为：受信任系统库默认版本 > 其余镜像默认版本 > 受信任系统库隐藏版本 > 其余镜像隐藏版本（即任意默认版本优先于任意隐藏版本；同一层级内系统库优先）。可信镜像必须位于 `/lib/`、`/lib32/`、`/lib64/`、`/usr/lib/`、`/usr/lib32/`、`/usr/lib64/`、`/system/lib/`、`/system/lib64/`、`/system/bin/`、`/apex/`、`/nix/store/`、`/gnu/store/` 等系统目录，且路径不得包含 `..`；仅有 `libc.*` 文件名不再足以进入受信任组，从而规避 `LD_PRELOAD=/tmp/libc.evil.so` 之类的顶替。
  - `resolve` 的符号匹配遵循与 `dlsym` 基本一致的规则：跳过 `SHN_UNDEF`、非 `GLOBAL`/`WEAK`/`GNU_UNIQUE` 绑定、`HIDDEN`/`INTERNAL` 可见性以及 TLS 符号；`STT_GNU_IFUNC` 会调用其解析器取得最终实现地址。
  - 同名符号存在多个 ELF 符号版本时，`resolve` 始终优先默认版本：先以默认版本语义扫描整个进程的全部已加载镜像，只有整个进程都不存在默认版本时，才回退到首个带隐藏位（`VERSYM_HIDDEN`）的非默认版本。因此可解析 glibc 中只有 `@GLIBC_2.2.5` 等兼容版本的导出（如 `pthread_atfork`、`cfree`、`pthread_kill_other_threads_np`），同时不会误用 `memcpy@GLIBC_2.2.5` 之类的旧 ABI；回退版本可能对应旧语义，调用方需自行确认签名。
  - `resolve_now` 仅查找已加载模块；`resolve` 在启用 `"sys-auto-open"`（默认）时只扫描系统库目录并自动加载。
- **Windows（启用 `"sys-win"`）**：
  - 通过 `gs:[0x60]`（x64）/ `fs:[0x30]`（x86）/ `[x18 + 0x60]`（aarch64）读取 PEB 并遍历 `InMemoryOrderModuleList`（对 ASCII 大小写不敏感，且允许省略 `.dll` 后缀）。
  - 启用 `"sys-win-evasion-fsgsbase"` 后，x86_64 改用 `RDGSBASE` 读取 GS 基址（TEB）再取 `[TEB + 0x60]`，机器码中不再包含 `gs:[0x60]` 前缀；该路径依赖 CPU FSGSBASE 与操作系统置位 `CR4.FSGSBASE`（Windows 10 1607+ 通常已启用），不满足时会触发 `#UD`，且**没有运行时回退**（回退会重新引入静态特征）。x86 与 aarch64 不受该特性影响。
  - 直接解析 PE 导出表并支持已加载模块间的名称与 `#序号` 导出转发（如 `kernel32` → `ntdll` / `kernelbase`）；`api-ms-*` / `ext-ms-*` 虚拟契约经 `PEB.ApiSetMap` v6 重定向到真实宿主 DLL（支持父模块特定覆盖）。`resolve_now` 对未加载模块返回 `None`；`resolve` 默认只在 System32 / SysWOW64 中自动加载。
  - 按 `FullDllName` 判定系统模块并优先查找：仅 `X:\Windows\System32\`、`X:\Windows\SysWOW64\`、`X:\Windows\WinSxS\`、`\SystemRoot\System32\` 与 `\SystemRoot\SysWOW64\` 属于受信任组，且拒绝含 `..` 的路径。
- **macOS（启用 `"sys-unix"`）**：
  - 通过 Mach trap `task_info(TASK_DYLD_INFO)`（MIG 消息 3405、flavor 17）取得 `dyld_all_image_infos`，遍历 `infoArray` 获得进程内全部镜像；`task_info` 被沙箱拒绝或 `infoArray` 不可用时回退 `shared_region_check_np`（BSD syscall 294）读取 dyld shared cache 的 `imagesText` / `images` 列表，此时仅覆盖系统库。
  - 每个镜像解析 `mach_header_64` → `__TEXT` / `__LINKEDIT`，按 `slide + linkedit.vmaddr - linkedit.fileoff + export_off` 定位导出 Trie；支持 `LC_DYLD_EXPORTS_TRIE` 与 `LC_DYLD_INFO_ONLY` / `LC_DYLD_INFO`。
  - Export Trie 支持 regular、Absolute、Re-export（按 load command 依赖序号转发）、`STUB_AND_RESOLVER`（等价 `STT_GNU_IFUNC`），拒绝 TLS；符号名同时接受 C 名（`getpid`）与 Mach-O 名（`_getpid`）。
  - `resolve` 始终按系统库优先：先 `/usr/lib/system/`、`/usr/lib/libSystem.B.dylib`、dyld，未命中再查主程序与第三方镜像，以规避 `DYLD_INSERT_LIBRARIES` 顶替；路径判定要求绝对路径且拒绝 `..`。`resolve_now` 仅查已加载模块；`resolve` 默认只扫描 `/usr/lib`、`/usr/lib/system` 及对应的 Apple Cryptex / Library 系统目录（不递归 `.framework` bundle）。
- **自动加载（`sys-auto-open`，默认启用）**：
  - 仅枚举系统库目录：Linux/Android 的 `/lib*`、`/usr/lib*`、Multiarch 目录、Android `/system|/vendor|/product|/odm|/apex`；Windows 的 `System32` / `SysWOW64`；macOS 的 `/usr/lib`、`/usr/lib/system` 及 Apple Cryptex / Library 系统目录。**不读取** `LD_LIBRARY_PATH`、`DYLD_*`、`PATH` 或工作目录。
  - 加载前先对候选文件做只读文件映射：Linux/Android 解析 ELF `.dynsym`，macOS 解析 Mach-O Export Trie，Windows 解析 PE 导出表；只有确实导出目标名称的库才会 `dlopen` / `LoadLibraryW`，避免为每个系统库执行构造器。
  - 失败后 `dlclose` / `FreeLibrary` 并继续；Unix 侧使用 `RTLD_NODELETE`，避免带持久线程的库在卸载后访问已释放代码。成功命中的库保持加载。
  - 关闭 `sys-auto-open` 后，`resolve` 与 `resolve_now` 等价，均不触发新库加载。
- **缓存与卸载语义**：
  - 内置无锁读 LRU 缓存（默认 48 槽位，可通过 `sys-cache-{48,64,96,128}` 调整，同时启用多个时取最大值）会**始终缓存**所有非零解析结果（包括第三方模块）。
  - **禁止手动卸载动态链接库**：调用方不得对已通过 `resolve` / `resolve_now` 解析出符号的模块执行 `dlclose` / `FreeLibrary`，否则缓存命中或已返回的函数指针会变成悬空指针并引发未定义行为。
  - `resolve` 不持有加载器锁，不应与并发 `dlclose` / `FreeLibrary` 同时使用；Windows 与 macOS 的镜像链表遍历同样假设加载器处于静止状态。
- **静态链接边界**：完全静态或 static-pie 主程序没有加载器写入的非零 `DT_DEBUG`，`resolve` 返回 `None`；只有动态链接进程或注入其中的 `.so`/shellcode 可用。

## 安全性边界

- `syscall0`–`syscall6` 为 `unsafe fn`：假定调用方已校验系统调用号、参数类型、指针有效性与内存生命周期；
- `os` 层会改变进程地址空间、进程状态或读取裸指针的函数均为 `unsafe fn`：`mmap` / `munmap` / `mprotect` / `madvise` / `mlock` / `munlock` / `msync`（映射与内存驻留属性）、`fork` / `fork_via_clone`（多线程进程中的子进程约束）、`wait4` / `execve`（裸指针参数）、`ptrace`（读写目标进程）、`fcntl` / `ioctl` / `prctl`（变参或指针命令由调用方按命令解释）、macOS `mach_vm_region` / `mach_vm_protect`（任务端口与映射范围）、Windows `virtual_alloc` / `virtual_free` / `virtual_protect` / `virtual_query` / `map_view_of_file` / `unmap_view_of_file` / `device_io_control`（地址空间、映射视图与 IOCTL 缓冲区契约）；其余封装（`read` / `write` / `open` / `close` / `lseek` / 套接字调用 / `socketpair` / `poll` / `epoll` 等）在参数类型上保证内核只会访问传入切片范围内的内存，可安全调用；
- `sys-io` 层的 `print` / `eprint` 接受任何实现 `AsRef<[u8]>` 的参数（`str` / `String`、`[u8]` / `Vec<u8>` / `[u8; N]` 及其引用），会写完整个参数，但写入失败时**静默忽略错误**（与 std 的 `print!` 会 panic 不同）；需要感知失败时请使用 `stdout()` / `stderr()` 配合 `Write::write_all`。`CStr` / `CString` / `Cow<str>` 不实现 `AsRef<[u8]>`，请改传 `.to_bytes()` / `.as_bytes()`；Windows 控制台句柄上字节按控制台代码页解释（未走 `WriteConsoleW`）；
- `sys-fs` 层的路径是平台原生的**借用**类型（Unix `CStr`、Windows `WideStr`），不会做 UTF-8 / 宽字符转换或 `..` 规范化；`File::from_raw_fd` / `from_raw_handle` 会接管描述符 / 句柄所有权，调用方不得再关闭它们；`ReadDir::next` 返回的 `DirEntry` 借用迭代器缓冲区，下次迭代后失效；Windows 上 `set_permissions` 只映射只读属性，符号链接检测基于重解析点（可能包含 junction）；
- `lib-unknown-errors` 与 `lib-unknown-lock` 是**始终依赖**（不再随 `sys-unix` 变为可选依赖）；核心 crate（含 `sys-io` 与 `sys-fs` 的核心 API）零分配，不依赖任何分配器；启用 `"alloc"` 后最终产物必须提供 `#[global_allocator]`；
- `heap` 模块只导出 `GlobalAlloc` 适配器类型，不会在库内声明 `#[global_allocator]`；最终二进制只能注册一个全局分配器。分配器路径不调用 `resolve`（不自动 `dlopen` / `LoadLibrary`）、不分配堆内存，理论上也不会 panic，分配失败统一返回空指针。`LibcAllocator` 依赖动态加载的 libc，静态 / static-pie 进程应使用 `MmapAllocator` 或 `OsAllocator`；`MmapAllocator` 每个分配至少映射一页，不适合大量小对象分配；`ProcessHeapAllocator` 使用线程安全的进程堆（不设置 `HEAP_NO_SERIALIZE` / `HEAP_GENERATE_EXCEPTIONS`）。全局分配器可能在进程中任意线程与较早启动阶段被调用，调用方不应在信号处理函数中触发分配；自定义分配器的对齐、清零与释放契约见各类型文档；
- `os::unix::heap` / `os::win::heap` 为 `unsafe fn` 原始封装：指针必须来自匹配的堆分配函数且不得重复释放，`realloc` 失败时原指针仍有效；`posix_memalign` 的对齐必须是 2 的幂且为指针大小倍数；Win32 `HeapAlloc` / `HeapReAlloc` / `HeapFree` 的句柄、flags 与指针生命周期由调用方保证；
- `"sys-win-evasion-fsgsbase"` 是部署前提而非运行时探测：仅可在确认 CPU/OS 支持 FSGSBASE 的 Windows x86_64 环境启用，否则 `RDGSBASE` 会触发 `#UD`；该特性只移除 `gs:[0x60]` 机器码特征，不改变 PE/PEB 偏移与导出解析本身的其它静态特征。
- `os::unix::signal` / `os::win::veh` / `os::macos::mach_exc` 只提供 OS 原语与原始 ABI 布局：处理函数在信号/异常上下文执行，必须遵守 async-signal-safe 约束（不得 panic、分配、加锁、加载库或调用 `resolve` / `resolve_now`），且库不会自动过滤、链式调用或恢复异常指令；`mach_exc` 还需调用方提供独立处理线程并自行管理异常端口转发与消息回复。
- 自举符号解析假定进程内镜像结构未被破坏并带有合理的条目上限；`resolve` 返回的指针必须由调用方按真实 ABI 转换后使用；回退到的非默认版本可能对应旧 ABI/旧语义，调用前需自行确认；
- `env::set_var` / `env::remove_var` / `set_var_bounded` / `remove_var_bounded` 与底层 `os::unix::env::{setenv, unsetenv}` 为 `unsafe fn`：修改进程全局环境不得与其他线程读取/修改环境（包括 `var` / `vars` / `with_var` / `var_into` / `for_each_var`、`std::env`、C `getenv` / `setenv` / `unsetenv` 或直接遍历 `environ`）并发，调用方必须自行串行化；`with_var` / `for_each_var` 的回调借用只在回调期间有效，且回调内不得调用环境修改接口。Windows 的 `os::win::env::{set_var, remove_var}` 为薄 Win32 封装，同样修改进程全局环境。
- `os::unix::module` 的 `dlopen` / `dlclose` 会执行目标库的构造/析构函数并改变进程已加载模块集合；`dlsym` 返回原始符号地址，必须按真实 ABI 转换且在模块卸载前使用。禁止 `dlclose` 仍被函数指针、线程或 `resolve` 缓存引用的模块（尤其是系统库与经 `resolve` 自动加载的库），否则会产生悬空指针并引发未定义行为；
- Linux/Android/macOS 的系统库优先策略只影响同名符号的命中顺序，不对镜像内容做完整性校验。
- `sys-auto-open` 默认启用；命中系统库后仍会执行其构造器（Unix）或 `DllMain`（Windows）。只扫描系统目录不等于内容可信；高安全场景应关闭该特性并使用 `resolve_now`。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
