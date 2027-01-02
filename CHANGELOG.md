# Changelog

本文件记录本项目所有值得关注的变更。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

> **版本号说明（0.x 阶段）**：在 1.0.0 发布之前，次版本号（`0.MINOR.0`）的变更
> 也可能包含破坏性改动，请留意标注为 **[BREAKING]** 的条目。


---
## [0.10.5] - 2027-01-02

### Fixed
- `lib-unknown-compiletest`：修复 Windows 下动态测试工程链接路径超过 `MAX_PATH` 导致 MSVC `link.exe` LNK1104 失败：`id` 改为 base36 编码压缩长度，名称标签经 `sanitize_project_name` 过滤并截断到最多 16 个字符，工程目录仍与工程名一致（保留名称标签以便查阅生成的临时项目代码）。

## [0.10.3] - 2027-01-02

### Fixed
- `lib-unknown-compiletest`：临时工程名统一为 `test_{id}` / `test_{name}_{id}`，并与 `target/dyn_tests/<工程名>` 目录保持一致（此前工程名使用 `dyn_test_*` 前缀而目录固定为 `test_{id}`，未包含名称标签）。

## [0.10.2] - 2027-01-02

### Changed
- **[BREAKING]** `lib-unknown-crypto`：AAC2612181（全部 6 个加解密入口）与 AAC2612182 的 `Key<N>` 转换改为宽松模式（`lenient = true`）：密钥不足 `N` 字节时高位补 `0`，超出时截断，不再因长度不符返回 `InvalidKeyLength`；ChaCha20 保持严格长度校验。

## [0.10.1] - 2027-01-02

### Added
- `lib-unknown-hide` 新增 `hide-xref` 特性（门面同名转发，默认关闭）：提供静态单切片 xref 阻断模块 `xref` 与宏 `xref_str!` / `xref_array!`；不编码或改写原始字节，通过每调用点 `const_random!` 种子、ARX 雪崩混合偏移、三层 `LazyLock` 初始化链及 128 位 Feistel 指针编码隐藏静态引用与使用点，返回原始 `&'static str` / `&'static [T]`。
- `lib-unknown-protect` 在 crate 根重导出 `RUNTIME_LOCK`：与 `runtime_lock::RUNTIME_LOCK` 为同一静态实例，仅当同时启用 `protect-runtime-lock`、任一 `protect-detect-*` 探针特性且目标支持 64 位原子操作时可用；门面路径 `lib_unknown::protect::RUNTIME_LOCK` 同步可用。

### Changed
- **[BREAKING]** `lib-unknown` 门面不再在根路径重导出 `enc_str!`（主要供 `lib-unknown-errors` 内部及错误接口使用）；请改用 `lib_unknown::errors::enc_str!` 或直接依赖 `lib-unknown-errors`。
- **[BREAKING]** `lib-unknown-compiletest`：`Runner` 的 `Drop` 默认不再删除临时工程目录（仅释放 `TestLock` 心跳锁并保留工程以便排查），新增 `Runner::auto_cleanup(bool)` 方法；仅在显式调用 `auto_cleanup(true)` 后，`Runner` 才会在 `Drop` 时删除其独占的临时工程目录（删除失败静默忽略），历史工程仍可通过 `clear_project` 清理。

### Fixed
- `lib-unknown-protect::runtime_lock`：修复 `periodic_detect*` 共享 `countdown` 被不同 `cycle` 调用点互相消耗的问题；调度状态改为全局 `seq` + `last_hit` 与周期无关随机数映射阈值，保持单 `cycle` 下均值 `cycle`、最大间隔 `2 * cycle - 1`、`cycle <= 1` 每次完整检测与首次必定完整检测的契约，并明确多调用点共享调度状态时的语义。

## [0.10.0] - 2027-01-01

### Added
- `lib-unknown-sys` 新增 `sys-heap` 特性（门面 `sys-heap` 同名转发，默认关闭）：新增 `os::unix::heap`（经 `resolve_now` 零导入解析 libc/libSystem 的 `malloc` / `calloc` / `realloc` / `free` / `posix_memalign`）与 `os::win::heap`（`GetProcessHeap` / `HeapAlloc` / `HeapReAlloc` / `HeapFree` / `HeapSize` 及 `HEAP_*` 常量）原始封装，以及 crate 根 `heap` 模块的 `GlobalAlloc` 适配器 `LibcAllocator` / `MmapAllocator` / `ProcessHeapAllocator` / `OsAllocator`；不在库内自动注册 `#[global_allocator]`，不依赖也不自动启用现有 `alloc` / `std` 特性。Unix 的 `MmapAllocator` 基于裸 `mmap`/`munmap` 页面映射并显式规避隐式 `memcpy`/`memset` 调用，`OsAllocator` 首次分配时在 libc 与 `mmap` 后端间做一次性选择；新增 `tests/heap_test.rs` 覆盖原始堆封装、对齐/清零/realloc 与独立 crate 全局分配器端到端用例。
- `lib-unknown-errors` 新增编译期文本编码链路：`enc_str!`（门面根路径重导出，仅混淆以避免明文进入 `.rodata`）、`DecodedStr`、`ErrorMessage::from_static_encoded` / `decode`、`Error::new_with_encoded_context` / `with_encoded_context` / `module_encoded` 与 `Context::encoded_context`；`err!` / `bail!` / `ensure!` 对 `module_path!()`、纯静态字面量上下文与条件后缀做编译期编码，`ErrorMessage` 的显示、比较与哈希流式解码（无 `alloc` 时 `DecodedStr` 内联最多 255 字节）。
- 新增 `lib-unknown-binfmt` 子 crate（默认 `no_std`、零分配，`alloc` 仅用于拥有型快照）：安全只读解析 ELF32/64 小端、PE32/PE32+ 与 Mach-O 64 位小端（`SliceReader`、`ElfFile` / `PeFile` / `MachOFile` 及内存解析）；畸形输入返回错误或 `None` 不 panic。门面新增默认关闭的 `binfmt` 与 `binfmt-elf` / `binfmt-pe` / `binfmt-macho`；`sys` 与 `protect` 改用该共享解析器。
- 新增 `lib-unknown-protect` 子 crate（始终 `no_std`，各探针特性自动启用 `alloc`）：`detect::{dbg, sandbox, vm, hook}` 按 OS/架构条件编译的运行时探针，仅在受支持目标导出；令牌探针返回 `Option<u64>`（`verify` 得 `(bool, (fold8, score))`，`score` 为 `1..=255` 的确定性评分，`None` 表示无法判定）；`detect()` 按 `L0→L4` 聚合，累计评分达 `230` 立即返回风险令牌；`examples/report.rs` 支持表格与 TSV 输出（`report-schema=2`）。门面新增默认关闭的 `protect` 转发。
- `lib-unknown-protect::runtime_lock` 新增带外锚点 `Anchor` / `checkpoint()` / `check_anchor()`、状态查询 `peek()` / `try_is_primed()`，以及全局门禁 `RUNTIME_LOCK`（提供 `advance_detect()` / `fast_check()` / `periodic_detect*()` 方法：按 `cycle` 均值随机调度完整检测与快速检查，首次必定完整检测，未通过时 fail-closed）。
- `lib-unknown-hash` 新增 128 位模糊哈希 `fh2612241`（`fh2612241_calc` / `fh2612241_diff`，门面与子 crate 特性 `hash-fh2612241`）与 6 个 `u128` 轻量雪崩混合 `hmix2612301`（`h1`–`h6`，特性 `hash-hmix2612301`）；均为非密码学实现，不承诺跨版本稳定。
- `lib-unknown-hide` 新增字节串混淆宏 `hide_bytes!` 与惰性变体 `hide_bytes_lazy!`；`lib-unknown-opaque` 新增 `token_not`。
- `lib-unknown-sys` 扩展系统封装：`fs::PathBuf` 实现 `FromStr`；新增 `os::unix` 的 `fd` / `process` / `signal` / `net` / `fs` / `mm` / `poll` / `module`（`dlopen` / `dlsym` / `dlclose`）与 `env` 写入接口（`setenv` / `unsetenv`），以及 `os::linux`（`epoll`、`tgkill` / `prctl`）、`os::macos`（`sysctl`、`dyld`、`mach`、`csops`）、`os::win`（`module`、`process`、`memory`、`mapping`、`device`、`handle::set_last_error`）扩展封装与对应 `syscall` 常量；高层 `env` 新增 `unsafe` 的 `set_var` / `remove_var`。
- `lib-unknown-sys::env` 新增零分配核心接口：`for_each_arg` / `for_each_arg_with_scratch`、`for_each_var` / `for_each_var_with_scratch`、`with_var` / `with_var_with_scratch`、`var_into` 与 `unsafe` 的 `set_var_bounded` / `remove_var_bounded`；Linux/Android 改用固定缓冲流式解析 `/proc/self/cmdline`，macOS `args` 改为零分配 `Args` 迭代器，Windows 新增 RAII `EnvBlock` 环境块迭代器并移除 `GetEnvironmentVariableW` 的 `Vec` 分配；`alloc` 下原有 `args` / `vars` / `var` / `set_var` / `remove_var` 改为核心接口的拥有型封装（内部缓冲按需增长）。

### Changed
- **[BREAKING]** 统一门面与子 crate 的 Feature 命名（详见 `CONTRIBUTING.md` 第 2 节）：所有子功能统一为 `<name>-<subfeature>`，取消历史命名例外与兼容别名。
  - `lib-unknown-sys`：`io` / `fs` / `time` / `thread` / `env` / `heap` 重命名为 `sys-io` / `sys-fs` / `sys-time` / `sys-thread` / `sys-env` / `sys-heap`，`default` 同步为 `["sys", "sys-auto-open", "sys-io", "sys-fs"]`；门面同名转发。
  - `lib-unknown`：移除兼容别名 `sys-syscall`（请使用 `sys` 或具体 `sys-*` 特性）；新增 `hash-seed`、`hide-lazy` 与 `protect-detect-dbg` / `protect-detect-sandbox` / `protect-detect-vm` / `protect-detect-hook` 同名转发；`hash` 聚合改为包含 `hash-seed`，`rand-seed` 不再隐式转发 `lib-unknown-hash/hash-seed`，`lock` 改为包含 `hide-lazy`，`protect` 聚合改为由四个 `protect-detect-*` 与 `protect-runtime-lock` 组成。
- **[BREAKING]** `lib-unknown-sys` 的 `sys-env` 特性不再隐式启用 `alloc`（仅依赖 `sys-io`）：`env::args` / `env::vars` / `env::var` / `env::set_var` / `env::remove_var` 现需同时启用 `alloc`；无分配器目标可使用零分配核心接口。门面 `sys-env` 同步不再传递启用 `alloc`，需要拥有型 `String` 接口时请在门面启用 `alloc` 或 `std`。
- **[BREAKING]** `lib-unknown-errors` 将模块名改为编译期编码字节：`Error::new` / `new_with_static_context` 的 `module` 参数与模块字段改为 `&'static [u8]`，`module()` 改为返回 `DecodedStr<'static>`；`context()` 改为返回 `Option<DecodedStr<'_>>`，`ErrorMessage::as_str()` 改为返回 `Option<&str>`（`StaticEncoded` 返回 `None`）并新增 `decode()`；`Context` trait 新增必需方法 `encoded_context`，外部实现者需同步实现。
- **[BREAKING]** `lib-unknown-compiletest`：`on_result` 回调改为返回 `std::ops::ControlFlow<()>`（`Break(())` 在当前任务结束后提前终止批次），回调类型别名改为 `ResultCallback`；`Runner::new` 新增第三个参数 `name: Option<&str>` 用于工程名标签。
- **[BREAKING]** 移除 `lib-unknown-sys` 的 `signal` / `veh` / `mach-exception` 特性及门面 `sys-signal` / `sys-veh` / `sys-mach-exception` 转发；对应原语改为随 `sys-unix` / `sys-win` 固有提供，仍受目标平台与架构约束。
- **[BREAKING]** 移除全 workspace 的 `reproducible` Cargo 特性及各 crate 转发；可复现构建统一通过 `POLY_SEED` 环境变量固定全部编译期决策。
- **[BREAKING]** `runtime_lock` 从 `lib-unknown-opaque` 迁移至 `lib-unknown-protect`：移除 `opaque` 的 `runtime-lock` / `std` / `runtime-lock-std` 特性及 `lib-unknown-crypto` / `lib-unknown-lock` 可选依赖、门面 `opaque-runtime-lock`；改由 `protect-runtime-lock` 提供（`protect` 聚合默认包含，要求 `target_has_atomic = "64"`）。状态机改为 `seq` seqlock 双帧 + 自旋写互斥；移除 `status()` / `new_random()` / `is_primed()`，`advance_checked()` 重命名为 `advance_verify()`；篡改或锚点回滚后永久 `Poisoned`，`Fused` 终态推进无副作用。
- `lib-unknown` 门面 `std` 特性不再转发已移除的 `lib-unknown-opaque/std`；`lock` 在 `std` 下切换为 `std::sync` 阻塞实现。
- **[BREAKING]** `lib-unknown` 门面的 `lib_unknown::lazy` 模块重命名为 `lib_unknown::lock`（与 `"lock"` feature 对齐）。

- 门面 `protect-detect-*` 特性补充转发门面 `alloc`；`rand-core` 补充包含 `rand-splitmix64`；根 README 默认启用列同步修正（`rand-splitmix64`、`hide-lazy`）。
### Fixed
- `lib-unknown-binfmt`：ELF 磁盘/借用视图名称读取统一受 `MAX_NAME_LEN`（4096）约束（不再对超长 strtab 区间无界扫描/复制）；`index_symbols` 与动态段名称复制、拥有型 PE 导入/导出名称增加总量预算（4 MiB / 1 MiB）避免恶意输入放大分配；`read_exact_at` 循环读取以容忍非 EOF 短读；PE `rva_to_file_span` 裁剪到实际文件长度；PE 导入惰性扫描中 `thunk_rva == 0` 记为截断，避免把 DOS 头当作 thunk 解析。
- `lib-unknown-compiletest`：`bin_path` 在设置 `CARGO_TARGET_DIR` 时仍正确追加 `.cargo/config.toml` 的 `[build].target` 三元组；输出捕获上限 1 MiB（超出继续排空但丢弃，避免 OOM），子进程结束后以超时回收读取线程避免孙进程持管道永久挂起；`Runner` 实现 `Drop` 自动清理自身临时工程目录。
- `lib-unknown-errors`：无 `alloc` 的 `DecodedStr::from_encoded` 将非法 UTF-8 统一按 `U+FFFD` 替换（与 `Display`/`alloc` 路径一致）并按 UTF-8 边界截断到 255 字节。
- `lib-unknown-hide`：`hide_array!`/`hide_array_lazy!` 支持空数组 `[]` 形式并补充测试。
- `lib-unknown-polymorphism`：规范化哈希保留字符串/字符字面量内部空白（避免不同字面量碰撞）；`#[poly]` 上下文移除文件路径与行列号，源码移动/插空行不再改变随机结果。
- `lib-unknown-protect`：修复 x86 跳转模式在仅含前缀、body 为空时 `bytes[0]` 越界 panic；修正 Thumb-2 `LDR.W PC,[PC,#imm12]` 将 imm12 误左移 2 的解码；修复 Windows WMF 探针成功路径丢弃结尾 NUL 导致 `Drop` 永远无法删除临时目录；32 位 Linux/Android 的 `/proc/self/mem` 读取改用 `pread64` 以支持 ≥2 GiB 地址；修复 `arm64_dt` 重复 `#[poly]` 与错位文档注释；`integrity::text_integrity_linux` 打开 `/proc/self/mem` 失败时按 fail-closed 返回令牌；`firmware::linux::dmi_fingerprint` 的 `board_vendor` 读取失败按文档忽略。
- `lib-unknown-lock`：重做 `blocking::OnceLock` 的等待机制（`phase: Mutex + Condvar`），修复初始化 panic 时并发 `wait()` 永久阻塞的问题；`wait()` 在 `try_call_once` 返回 `Err` 后仍继续阻塞，直到某次成功初始化或中毒 panic。
- `lib-unknown-seed`：aarch64 TRNG 改为仅在编译期 `target_feature = "rand"` 时启用，移除无 `HWCAP_CPUID` 校验的 EL0 `ID_AA64ISAR0_EL1` 运行时探测（未启用 `+rand` 时 `trng()` 返回 `None`，避免旧内核/裸机 SIGILL）。
- `lib-unknown-rand`：`RngCore::next_u32` 默认改取 `next_u64` 高 32 位、`Random for bool` 使用高位；浮点区间采样对非有限边界断言并对舍入越界重采样/夹取，修复边界偏置与 NaN。
- `lib-unknown-errors` 新增 `ErrType::CounterOverflow { initial, blocks }` 与 `ErrType::LimitExceeded { limit, actual }` 变体（枚举已 `#[non_exhaustive]`）。
- `lib-unknown-crypto`：ChaCha20 与 AAC2612181/AAC2612182 改为严格密钥/nonce 长度校验（长度不符返回 `InvalidKeyLength`，不再静默补零或截断，属 **[BREAKING]**）；ChaCha20 预检查块计数器并返回 `CounterOverflow`（消除 `u32` 回绕导致的密钥流重用）；AAC2612182 nonce 相关算术改为 `u64` wrapping 运算修复 debug 溢出 panic；ChaCha20/AAC 临时密钥与状态缓冲改用 volatile 清零。
- `lib-unknown-types`：`volatile_zero` 所有分支统一为 volatile 写入（原分支 1/5 使用非 volatile `write_bytes`，存在被 DSE 消除风险）；`StackCStr/HeapCStr::from_raw_parts_mut` 在 `N == 0` 时先清零源缓冲并返回 `CapacityExceeded` 而非 panic；`from_raw_parts_mut` 的 `# Safety` 补充 `len <= isize::MAX` 与初始化要求。
- `lib-unknown-sys` 系统调用与解析：macOS x86_64/aarch64 `syscall0`–`syscall6` 及 Mach trap/Mach 消息汇编补齐内核实际写回的 `rdx`/`x1` clobber（原缺失会导致内联后调用方寄存器被静默破坏）；32 位 x86 Linux/Android 的 `net::accept` 改用 `accept4(fd, addr, len, 0)` 并移除错误的 `ACCEPT = 364` 常量；`resolve/unix/auto.rs` 修复 macOS 旧式 `readdir` 的 `d_namlen` 偏移（`u8@7`）并在 `fill()` 后重新校验记录头长度。
- `lib-unknown-sys` 文件系统：`remove_dir_all` 对齐 std 语义——根或子项为符号链接时仅删除链接本身并返回 `Ok(())`，Unix 改为基于目录 fd + `O_NOFOLLOW` 的 fd 相对遍历（不跟随链接、消除路径拼接竞态）；`copy` 文档明确与 Rust 1.101 std 一致的同文件截断行为；`read_into`/`read`/`copy`/目录读取重试 `EINTR`；Unix `File::try_clone` 改用 `F_DUPFD_CLOEXEC` 保留 CLOEXEC；Windows `File::set_len` 改用 `SetFileInformationByHandle(FileEndOfFileInfo)` 不再移动共享文件指针。
- `lib-unknown-sys` Windows 目录：`Finder::open` 修复 1024 UTF-16 单元路径 `pattern` 缓冲区越界 panic（缓冲区扩为 `MAX_PATH_UNITS + 3`），路径上限统一为 1024 个 UTF-16 单元（不含 NUL），`create_dir_all` 与 `join_child` 同步；`read_dir` 区分 `ERROR_PATH_NOT_FOUND`/`ERROR_DIRECTORY` 并在 `ERROR_FILE_NOT_FOUND` 时校验目标确为目录。
- `lib-unknown-opaque`：修复 `cfg_if!` 将任意整数条件转换为表索引导致的越界读 UB（现强制 `bool` 条件）；`cfg_match!` 在首分支命中后短路后续 `if` 守卫，并在文档中明确模式绑定仅可用于守卫、非 `Copy` 捕获不能跨分支共享。
- `lib-unknown-hash` 的 `hash-hmix2612301` 特性补齐 `hash-core` 依赖，修复仅启用该特性时 crate 内容为空的问题。
- 修复非全特性与 Windows 目标的 intra-doc 断链（`errors` / `types` / `sys` / `rand`），并校正 README 特性表、平台矩阵、API 与安全语义说明及 docs.rs / CHANGELOG 链接与记录。

## [0.9.1] - 2026-12-22

### Added
- `lib-unknown-sys` 新增三组低层平台原语（均 opt-in，不进入默认特性，不提供跨平台 `exception` 高层接口、处理器注册表或自动分发）：
  - `signal` feature（`os::unix::signal`）：POSIX 信号 `sigaction` / `sigaltstack` 封装与原始 ABI 布局（`SigAction` / `SigSet` / `StackT` / `SigInfo` / `UContext`）及平台常量；Linux/Android x86_64/aarch64/riscv64/loongarch64 走裸 `rt_sigaction` / `sigaltstack` 并提供 `rt_sigreturn` naked 跳板（`restorer_addr`），macOS x86_64/aarch64 经 `resolve_now` 调用 libSystem（不触发自动加载）；`syscall::constants` 补齐 Linux `RT_SIGRETURN` / `SIGALTSTACK` / `TGKILL` 调用号与 macOS `THREAD_SELF` Mach trap 常量。
  - `veh` feature（`os::win::veh`）：经 `resolve_now` 解析 `AddVectoredExceptionHandler` / `RemoveVectoredExceptionHandler` 的低层封装，提供 `ExceptionPointers` / `ExceptionRecord` / `Context`（x86_64 / x86 / aarch64）原始 ABI 布局与常用 `EXCEPTION_*` / `EXCEPTION_FLT_*` 异常码常量；不做异常过滤或自动链式处理。
  - `mach-exception` feature（`os::macos::mach_exc`）：经 `resolve_now` 调用 libSystem 的 Mach 端口与 task/thread 异常端口配置/查询接口（不触发自动加载），以及 `mach_msg` 原始收发封装、`MachMsgHeader` / `ThreadState64` 布局与 `EXC_*` / `EXCEPTION_*` 常量；不提供异常服务线程、自动转发或回复逻辑。
- `lib-unknown` 门面新增 `sys-signal`、`sys-veh`、`sys-mach-exception` 特性转发。
- 新增 `lib-unknown-sys/tests/signal_test.rs`（通过 `lib-unknown-compiletest` 在子进程中验证 `SIGILL` handler 修改 `ucontext` 跳过非法指令后恢复执行，以及 `sigaltstack` 设置/查询/恢复；覆盖 Linux/Android x86_64/aarch64/riscv64/loongarch64 与 macOS x86_64/aarch64）、`tests/veh_test.rs`（Windows x86_64/x86/aarch64 下 VEH 捕获非法指令并恢复；动态片段显式指定当前测试目标三元组）与 `tests/mach_exc_test.rs`（macOS 下 Mach trap、端口分配/释放、`mach_msg` 往返与异常端口查询烟雾测试）；新增信号/VEH/Mach 结构的 ABI 偏移单元测试。
- `lib-unknown-opaque` 新增 `runtime_lock` 模块（`"runtime-lock"` feature）：双副本不透明令牌锁与单向熔断状态机，仅包含纯锁与熔断逻辑（探针采集、崩溃处置与任务调度由调用方组合）。
  - 生命周期 `Unprimed` / `Active` / `Fused` 存入双副本并参与链式 hash（快照含 `prev_hash` 链接上一帧并纳入结构校验，同时校验令牌完整性及 phase-token 布尔一致性）；新增公开 `LockState` 与 `status()` 区分 `Unprimed` / `Active` / `Fused` / `Tampered` / `Contended` / `Poisoned`（`LockState::is_retryable()` 仅 `Contended` 为真）；`fast_check()` 默认严格 fail-closed，仅 `Active` 放行，首次 `advance` 失败即进入 `Fused` 不再被后续真令牌复活；另提供 `is_primed()` 判断是否已完成首次推进。
  - `advance(new_token)` 返回可交给 `verify` 校验的不透明结果令牌，`advance_checked(new_token)` 直接返回校验后的布尔结果；有效 `Fused` 状态下推进为无副作用终态，直接返回合法假令牌且不改写槽位/计数器；读路径为纯只读（仅原子读取、结构校验与 `verify`，不调用 `mask`/不触碰全局 nonce/不执行不透明谓词），快照读取后复检 `poisoned`，在竞争或异常期间由 `fast_check()`/`status()` 保守 fail-closed。
  - 写路径将不透明谓词/令牌计算移出 `seq` 奇数区间，仅在短发布阶段持写锁（`SeqWriteGuard::begin` 后补 `Release` fence 显式保证 StoreStore 顺序）；`SeqWriteGuard` 以 CAS 提交，异常 Drop 或 CAS 失败时先置 `Poisoned` 再恢复偶数 `seq`（或保持外来 `seq` 不覆盖），消除奇数 `seq` 卡死与死循环；`rec` 读取异常统一持久化/中毒处理。
  - 内部假令牌改用 `opaque_false_fast!` 生成；`runtime-lock` 要求 `target_has_atomic = "64"`（不支持目标编译期报错）；新增 `std` feature 仅转发已启用的 `lib-unknown-lock/std`，`runtime-lock-std` 切换阻塞 Mutex，门面 `std` 自动传递但不再隐式激活 `runtime-lock`；门面新增 `opaque-runtime-lock` feature。文档明确 hash 非密码学 MAC、整对历史快照回滚与旧真令牌重放边界、`new_random` 同构建共享种子等限制。
- `lib-unknown-opaque` 补上 `poly_track_env!()` 根部调用，使 `POLY_SEED` 变化触发重编译。

## [0.9.0] - 2026-12-18

### Added
- `types::buffer` 新增 `FixedWidthPrimitive` 标记 trait（覆盖 `u8`–`u128` / `i8`–`i128`，不含指针宽度的 `usize` / `isize`），用于约束跨类型字节流与端序转换接口；外部不可实现。

### Changed
- **[BREAKING]** 非标准自研实现的模块、函数、类型与 Feature 统一改用开发日期编号命名（格式 `年年月月日日X`，见 `CONTRIBUTING.md` 2.4 节）：
  - `lib-unknown-crypto`：`mse` → `aac2612181`（函数 `mse` / `imse` / `mse_no_s` / `imse_no_s` / `mse_no_ps` / `imse_no_ps` → `aac2612181` / `iaac2612181` / `aac2612181_no_s` / `iaac2612181_no_s` / `aac2612181_no_ps` / `iaac2612181_no_ps`）；`mse2` → `aac2612182`（`mse2` / `imse2` → `aac2612182` / `iaac2612182`）；Feature `crypto-mse` / `crypto-mse2` → `crypto-aac2612181` / `crypto-aac2612182`。
  - `lib-unknown-crypto::core`：`mix2` → `mix2612183`（`mix8_2` / `mix16_2` / `mix32_2` / `mix64_2` / `mix128_2` 及逆函数 `inv_mix*_2` → `mix8_2612183` / `mix16_2612183` / `mix32_2612183` / `mix64_2612183` / `mix128_2612183` 及 `inv_mix*_2612183`）；`rp` → `rp2612181`（`rp8`–`rp128`、`rpp8`–`rpp128` → `rp2612181_*`、`rpp2612181_*`）。
  - `lib-unknown-encoding`：`hb2` → `e2612181`（`hb2_encode` / `hb2_decode` / `hb2_encode_to_vec` / `hb2_decode_to_vec` → `e2612181_encode` / `e2612181_decode` / `e2612181_encode_to_vec` / `e2612181_decode_to_vec`）；Feature `encoding-hb2` → `encoding-e2612181`。
  - `lib-unknown-hash`：`LightHasher` → `Hasher2612181`，`LightBuildHasher` → `BuildHasher2612181`。
- **[BREAKING]** `crypto::core::Key` 对 `usize` / `isize` 改为固定 8 字节小端编码（`usize` 零扩展为 `u64`、`isize` 符号扩展为 `i64` 后再编码），保证同一数值在 32/64 位平台产生一致密钥字节；32 位平台上以指针宽度整数作为密钥的结果会变化。
- **[BREAKING]** `types::buffer` 的 `extend_from_zeroable_primitive_slice` / `extend_from_zeroable_primitive_slice_le` / `extend_from_zeroable_primitive_slice_be` 现要求源与目标类型均实现 `FixedWidthPrimitive`，不再接受 `usize` / `isize`；仅约束 `ZeroablePrimitive` 的泛型代码或使用指针宽度类型调用这些接口的代码需调整。
- **[BREAKING]** `hash::Hasher2612181` 的整数写入统一采用固定小端编码，`usize` 固定按 8 字节写入（切片长度前缀同步固定为 8 字节），避免主机端序与指针宽度差异；32 位及大端平台上的哈希值会变化，64 位小端平台的固定位宽整数哈希不变。
- **[BREAKING]** `rand` 的 `usize` / `isize` 区间采样（`SampleRange`、`choose` / `choose_mut` 等）统一改用固定 64 位随机源，`Random for usize/isize` 按目标位宽取数；32 位平台上相关随机序列与结果会变化，并使 32/64 位平台在可表示范围内的采样结果一致。
- 文档补充 `crypto::core::Key` 的整数编码与指针宽度类型约定，并新增 `CONTRIBUTING.md` 2.4 节“非标准自研实现的时间代号与稳定性约定”：此类实现不承诺跨版本稳定，输出结果、数据格式与公开 API 可能随版本调整。

### Fixed
- 修复 `types::buffer` 跨位宽端序转换在源与目标元素宽度不一致时的错误：此前按 `max(size_of::<M>(), size_of::<T>())` 分组反转，现依次按源、目标元素宽度反转，使 `M == T` 保持数值不变、`M > T` 按目标宽度拆分、`M < T` 按目标宽度合并且结果与主机端序无关。

## [0.8.1] - 2026-12-13

### Added
- `lib-unknown-opaque` 新增令牌聚合接口 `token_and` / `token_or`：对一组不透明谓词令牌归约求与 / 或并重新签发聚合令牌，逐一校验全部令牌（布尔维度不短路），摘要逐字节异或累积；`lib-unknown-errors` 新增 `ErrType::EmptyInput`，于空输入时返回。

### Changed
- **[BREAKING]** `lib-unknown-opaque` 的 `verify` 返回由 `Result<bool>` 改为 `Result<(bool, (u8, u8))>`：首项为布尔值，次项为输入摘要；迁移方式为以 `.0` 取布尔值。令牌格式同步变更（校验头 14 → 18 位、载荷改为 16 位摘要 + 30 位 nonce），旧格式令牌不兼容，须重新签发。

## [0.8.0] - 2026-12-12

### Added
- `lib-unknown-sys` 新增 `os` 层：`os::unix`（`abi` / `errno` / `fd` / `fs` / `mm` / `net` / `process`）、`os::linux`（`errno` / `mm` / `process`）、`os::macos`（`errno` / `mach` / `process`）、`os::win`（`abi`）。标量类型收敛为 `RawFd` / `Pid` / `Off` / `Mode`（`os::unix::abi`），Win32 与动态加载器函数指针类型集中到 `os::win::abi` / `os::unix::abi`，Linux / macOS 的常用 `errno` 数值分别由 `os::linux::errno` / `os::macos::errno` 提供。
- `lib-unknown-sys` 新增稳定、std 风格的 `io` 层（`"io"` feature，自动包含 `sys-unix` 与 `sys-win`）：`Read` / `Write` / `Seek` / `SeekFrom`、`Error` / `ErrorKind` / `Result`（保留原始 OS 错误码、零分配）、`stdin` / `stdout` / `stderr` 无缓冲句柄，以及接受单个 `AsRef<[u8]>` 参数的 `print` / `eprint`（覆盖 `str` / `String`、`[u8]` / `Vec<u8>` / `[u8; N]`、`Cow<[u8]>`、`Box<[u8]>` 及其引用；`CStr` / `CString` / `Cow<str>` 不实现 `AsRef<[u8]>`，需传 `.to_bytes()` / `.as_bytes()`）。Unix 句柄走 fd 0/1/2；Windows 句柄经 `resolve` 零导入解析 `GetStdHandle` / `ReadFile` / `WriteFile` / `FlushFileBuffers` / `GetLastError`，不使用 IAT 导入表。
- `lib-unknown-sys` 新增 `os::win::handle`（`Handle` / `RawHandle`、标准句柄、读写/刷新/关闭封装）与 `os::win::error`（Win32 / WinSock 常用错误码）；`os::SysResult` 统一为平台无关的 `lib_unknown_errors::Result` 别名（Unix errno / Windows Win32 错误码）。
- `lib-unknown-sys` 新增稳定、std 风格的 `fs` 层（`"fs"` feature，自动包含 `"io"`，零分配）：
  - 路径为平台原生借用类型：Unix 直接使用 `core::ffi::CStr`，Windows 使用 NUL 结尾 UTF-16 `os::win::path::WideStr`；所有接口接受 `P: AsRef<fs::Path>`。
  - `File` / `OpenOptions`：`read` / `write` / `append` / `truncate` / `create` / `create_new`，实现 `Read` / `Write` / `Seek`，`Drop` 自动关闭；提供 `metadata` / `sync_all` / `set_len` / `set_permissions` 与平台 raw fd / handle 转换。
  - `Metadata` / `FileType` / `Permissions`：公共访问器 + Unix 扩展 trait（`PermissionsExt` / `OpenOptionsExt` / `FileTypeExt` / `MetadataExt`）。
  - 目录与文件操作：`read_dir` / `DirEntry`（条目借用迭代器缓冲区，不实现 `Iterator`）、`metadata` / `symlink_metadata` / `exists`、`read_into` / `write`、`create_dir` / `remove_dir` / `remove_file` / `rename` / `set_permissions`。
  - Unix 基于 `statx`（Linux）、`stat64` / `fstatat64`（macOS）、`getdents64` / `getdirentries64` 与 `mkdirat` / `unlinkat` / `renameat` / `fchmodat` / `fsync` / `ftruncate` / `fchmod`；Windows 通过 `resolve` 零导入解析 `CreateFileW` / `GetFileInformationByHandle` / `SetFilePointerEx` / `FindFirstFileW` / `CreateDirectoryW` / `MoveFileExW` / `SetFileAttributesW` 等，不使用 IAT。
  - 新增 `tests/fs_test.rs`：进程内用例（打开选项矩阵、读写 / 定位、元数据与权限、目录迭代、重命名 / 删除、`set_len`、raw 句柄往返、Unix 符号链接）与基于 `lib-unknown-compiletest` 的动态编译用例；Windows 交叉编译后在 Wine 下运行进程内用例。
- `lib-unknown-sys` 的 `fs` 层完成第二批（`"alloc"` feature 重新引入，仅用于拥有型与便利接口）：
  - 新增 `fs::PathBuf`（Unix `CString` / Windows `Vec<u16>`）、`PathBuf::join` / `push` / `as_path`、`TryFrom<&str>` / `TryFrom<&[u8]>` / `TryFrom<&[u16]>`，以及 `DirEntry::path`。
  - 新增 `fs::read`（`Vec<u8>`）与 `fs::read_to_string`、`fs::read_link`、`fs::canonicalize`（Unix `realpath` + `__errno_location` / `__error`；Windows `GetFinalPathNameByHandleW` + 去除 `\\?\` 前缀）。
  - 新增零分配操作：`fs::create_dir_all` / `remove_dir_all`（不跟随符号链接）、`fs::copy`（复制内容与权限）、`fs::hard_link`、`File::try_clone`（`dup` / `DuplicateHandle`），以及平台符号链接创建 `fs::unix::symlink` / `fs::windows::{symlink_file, symlink_dir}`。
  - Windows 新增 `DeviceIoControl`（`FSCTL_GET_REPARSE_POINT`）重解析点解析、`CreateHardLinkW`、`CreateSymbolicLinkW`、`GetFinalPathNameByHandleW`、`DuplicateHandle` 的零导入封装。
  - `tests/fs_test.rs` 扩充到 16 个进程内用例，并在 Wine 下通过 14 个 Windows 用例（含 `PathBuf`、`read` / `read_to_string`、目录递归、复制、硬链接、`try_clone`、`canonicalize` 与符号链接往返）。
- `lib-unknown-sys` 新增 `time` / `thread` / `env` 三个高层模块：
  - `time::{Instant, SystemTime, Duration, UNIX_EPOCH, SystemTimeError}`：单调时钟与墙钟，支持 `duration_since` / `checked_duration_since` / `saturating_duration_since`、`Duration` 加减与错误类型；Linux/Android 走 `clock_gettime`，macOS 走 `mach_absolute_time` / `gettimeofday`（经 `resolve`），Windows 走 `QueryPerformanceCounter` / `GetSystemTimePreciseAsFileTime`。`fs::Metadata` 同时新增 `accessed` / `created` / `modified`，Unix `MetadataExt` 增加 `atime` / `mtime` / `ctime` 及纳秒分量。
  - `thread::{sleep, yield_now, current_id, ThreadId}`：Linux/Android 走 `nanosleep` / `sched_yield` / `gettid`，macOS 走 libSystem 经 `resolve` 与 `THREAD_SELFID`，Windows 走 `Sleep` / `SwitchToThread` / `GetCurrentThreadId`。
  - `env::{args, vars, var}`：Unix 通过 `environ`（macOS 优先 `_NSGetEnviron`）读取，Linux/Android 的 argv 来自 `/proc/self/cmdline`；Windows 通过 `GetEnvironmentStringsW` / `GetEnvironmentVariableW` / `GetCommandLineW` 读取，并内置 `CommandLineToArgvW` 风格的命令行解析（含单元测试）。
  - 新增 `tests/{time,thread,env}_test.rs`；Windows 交叉编译后已在 Wine 下验证（含 `args` 与 `std::env::args` 对拍、fs 时间戳、时钟与线程原语）。
- `lib-unknown-sys` 新增 `resolve` 模块：`resolve::resolve` / `resolve::resolve_now` 为规范入口，平台实现收敛为内部 `resolve/unix`、`resolve/win`，缓存与字节原语移入 `resolve/`。
- `lib-unknown-sys` 新增 `tests/io_test.rs`：进程内用例之外，另用 `lib-unknown-compiletest` 在只启用 `"io"` 的临时工程中编译并运行小程序，端到端校验 `print` / `eprint` / `stdout().write_all` 的标准输出、标准错误与退出码。

### Fixed
- `lib-unknown-sys` 审计修复 `time` / `thread` / `env` 的边界行为：
  - `thread::sleep`：Linux / Android 的 `nanosleep` 被信号打断时改为从第二个 `timespec` 读取剩余时间（此前读取的是内核未修改的请求值，会重复睡满原时长）；Windows 将不足 1ms 的时长向上取整，避免 `Duration::from_nanos(1)` 退化为 `Sleep(0)` 立即返回。
  - `time::SystemTime::now`：Windows 7 等没有 `GetSystemTimePreciseAsFileTime` 的系统回退到 `GetSystemTimeAsFileTime`，不再把当前时间误报为 1601 年。
  - `env`：macOS 优先使用 `_NSGetEnviron`；Linux / Android 读取 `/proc/self/cmdline` 时处理 `EINTR`；`environ` 符号无法解析时返回 `Unsupported` 而非静默空环境；Windows `env::var` 在查询前清零 last error，正确区分空值与 `ERROR_ENVVAR_NOT_FOUND`；`vars` 按 std / glibc 规则解析以 `=` 开头的名称（Windows 隐藏驱动器目录项也会返回）。
  - 测试：`env_test` 的环境变量读写加互斥锁，避免并发 `setenv` 数据竞争；新增空值、超长值、Unicode 与含 `=` 值的往返用例。
- `lib-unknown-sys` 的 `env` 模块修复命令行解析边界：Linux / Android 读取 `/proc/self/cmdline` 时不再丢弃显式空参数（只剥离末尾单个 NUL）；Windows 命令行解析对 `argv[0]` 应用 C 运行时的特殊规则（引号只做开关、反斜杠不转义），并补充官方示例、空参数与奇数/偶数反斜杠的单元测试；Windows `env::var("")` 与 Unix 一致直接返回 `Ok(None)`。
- `lib-unknown-sys` 的 `time` 模块修复边界行为：`Instant + Duration` / `Instant - Duration` 在时长超出 `u64` 纳秒或运算溢出时现在会 panic，不再把超范围 `Duration` 静默截断为 `u64::MAX`；`SystemTime` 加减改为基于新增的 `checked_add` / `checked_sub`，溢出时 panic 而非静默饱和；新增 `Instant::checked_add` / `checked_sub` 与 `SystemTime::checked_add` / `checked_sub`；移除 `std::time` 并不存在的 `Sub<SystemTime> for SystemTime`（保留 `duration_since` / `checked_duration_since`）。

### Changed
- **[BREAKING]** `lib-unknown-sys` 的 `lib-unknown-errors` 与 `lib-unknown-lock` 提升为始终依赖：不再随 `sys-unix` 变为可选依赖，`sys-unix = []`，`reproducible` 对 `lib-unknown-lock` 使用 `lib-unknown-lock/reproducible`。
- **[BREAKING]** `lib-unknown-sys` 移除全部兼容导出：`lib_unknown_sys::unix`（含 `unix::syscall::sys_*`）、`lib_unknown_sys::win`、crate 根 `resolve` / `resolve_now` 不再存在。迁移路径：`unix::syscall::sys_read` → `os::unix::fd::read`（其余 `sys_*` 同步去掉前缀并按 `fd` / `fs` / `mm` / `net` / `process` 归类），根 `resolve` → `resolve::resolve`。
- **[BREAKING]** `os` 层改为强类型：`fd` 参数由 `usize` 改为 `RawFd`（`c_int`），`open` / `openat` / `mmap` 增加 `Mode` / `Off` 类型，`getpid` / `gettid` / `fork` / `wait4` 返回 `Pid`，`read` / `write` 返回字节数，`close` / `bind` / `listen` / `connect` / `munmap` / `mprotect` 返回 `()`，`mmap` 返回映射起始指针；`SysResult` 的默认泛型由 `usize` 改为 `()`。
- **[BREAKING]** `os` 层中会改变进程地址空间、进程状态或读取裸指针的函数改为 `unsafe fn`：`mmap`、`munmap`、`mprotect`、`fork`、`os::linux::process::fork_via_clone`、`wait4`、`execve`、`ptrace`。
- `lib-unknown-sys` 的 `syscall` 架构实现移入私有 `syscall/arch/`，公开接口与常量表不变；`syscall` 不再导出 Mach trap，改为经 `os::macos::mach`（crate 内部）提供。
- 修正 `resolve` 文档中遗留的“32 槽位 LRU 缓存”描述，与实际默认 48 槽位保持一致。

---

## [0.7.2] - 2026-12-09

### Added
- `lib-unknown-sys` 新增 `sys-auto-open` 特性并默认启用：`resolve` 未命中已加载模块时，仅枚举系统库目录（Linux/Android `/lib*`、`/usr/lib*`、Multiarch、Android 分区/APEX；Windows System32/SysWOW64；macOS `/usr/lib` 与 Apple 系统目录），先对候选文件做 ELF `.dynsym` / Mach-O Export Trie / PE 导出表只读预筛选，只有确实导出目标名称的库才 `dlopen` / `LoadLibraryW`。失败 `dlclose`/`FreeLibrary`，成功保持加载；不读取 `LD_LIBRARY_PATH`、`DYLD_*`、`PATH` 或工作目录。
- `lib-unknown-sys` 新增公开 `resolve_now`：与旧 `resolve` 语义一致，仅查已加载模块；关闭 `sys-auto-open` 时 `resolve` 直接转发到它。
- `lib-unknown-sys` 新增 `sys-cache-{48,64,96,128}` 特性，并将 `resolve` 的 LRU 缓存默认槽位从 32 提升至 48（多特性共存时取最大值）。

### Changed
- **[BREAKING]** `lib-unknown-sys` 将 `sys-auto-open` 设为默认启用：`resolve` 在已加载模块未命中时默认扫描系统目录并自动 `dlopen` / `LoadLibraryW`，行为从“仅查已加载模块”变为“可能加载新库”；需要旧只读语义的调用方应关闭该特性或改用 `resolve_now`。

### Fixed
- `lib-unknown-sys` 的 `resolve` 热路径不再生成 `strlen` / `memmove` / `bcmp` / `memcmp` 等隐式 libc 外部调用：改用有界字节扫描、显式字节比较与 volatile 搬运，并新增 CI 脚本检查编译产物中的未定义内存/字符串符号，保证可在真正 freestanding 的 `no_std` 产物中链接并运行。
- Linux / Android 的系统库信任判定不再只看 basename：现在要求绝对路径、系统目录前缀且拒绝 `..` 组件，修复 `LD_PRELOAD=/tmp/libc.evil.so` 可伪装成受信任 libc 的问题；Windows 增加 `System32` / `SysWOW64` / `WinSxS` 系统模块优先，macOS 路径判定同样拒绝 `..`。
- `resolve` 只缓存不可卸载系统模块的结果，修复第三方模块 `dlclose` 后缓存仍返回悬空地址的问题；Linux `r_version >= 2` 时遍历 `r_debug_extended.r_next`，补齐 `dlmopen` 新命名空间；`r_state != RT_CONSISTENT` 时放弃本次遍历。
- Linux `/proc/self/auxv` 读取优先使用 `openat`，兼容只放行 `openat` 的 seccomp 策略；文档明确完全静态 / static-pie 主程序返回 `None`。
- 修复 `resolve_windows` 测试在 Wine 下对未对齐 `addrinfo` 的未对齐解引用，以及静态 musl / 32 位 glibc 环境下测试的误报。
- 修复 Linux x86 `syscall6` 内联汇编中 `a4`/`a6` 模板寄存器与 `esi`/`ebp` 别名导致 `mmap2` flags 被覆盖、自动加载预筛选在 32 位目标上失败的问题。

---

## [0.7.1] - 2026-12-07

### Changed
- `lib-unknown-sys` 的 crate 根 `resolve` 调整 Linux / Android 的 ELF 符号版本策略：始终优先默认版本，先以默认版本语义扫描整个进程的全部已加载镜像；仅当所有镜像都不存在同名默认版本时，才回退到首个非默认（`VERSYM_HIDDEN`）版本。由此可直接解析 glibc 中只有 `@GLIBC_2.2.5` 等兼容版本的导出（如 `pthread_atfork`、`cfree`、`pthread_kill_other_threads_np`），解决动态导入改写桩按 `dlsym` 语义查询时返回 NULL、跳板跳转到地址 0 的问题；只要存在默认版本，就不会误用 `memcpy@GLIBC_2.2.5` 之类的旧 ABI。macOS / Windows 无 ELF 符号版本概念，行为不变；本次未新增公开接口。

---

## [0.7.0] - 2026-12-06

### Added
- `lib-unknown-lock` 新增可选 `"std"` feature：默认 `no_std` 原子自旋实现保持不变，启用后 `OnceLock` / `LazyLock` / `Mutex` / `RwLock` 自动切换为 `std::sync` 阻塞包装，等待与加锁复用操作系统级原语；两种模式共享公开签名，`OnceLock` / `LazyLock` 的中毒语义保持一致，`std` 锁在检测到中毒时 panic。
- `lib-unknown-lock` 新增 `Mutex` / `MutexGuard` 与 `RwLock` / `RwLockReadGuard` / `RwLockWriteGuard`：默认模式基于原子自旋，`std` 模式包装 `std::sync` 对应类型；支持 `const fn new`、`try_lock` / `try_read` / `try_write`、`get_mut`、`into_inner`，并在 `no_std` 模式提供 `RwLockWriteGuard::downgrade`。
- `lib-unknown-lock` 新增覆盖两种模式的集成测试（单次初始化、失败重试、panic 中毒、惰性求值与 `Mutex` / `RwLock` 并发行为）。
- `lib-unknown-lock` 新增 `OnceLock::set`：**非阻塞**的一次性发布接口，竞争到已初始化/正在初始化状态时立即返回 `Err(value)`，从不自旋或阻塞；`no_std` 模式经 `INCOMPLETE -> RUNNING -> COMPLETE` 状态机实现，`std` 模式通过 `try_lock` 探测进行中的初始化，两者中毒语义一致（初始化曾 panic 时 panic）。
- `lib-unknown-sys` 新增 `"sys-win-evasion-fsgsbase"` feature（仅 Windows x86_64）：用 `RDGSBASE` 读取 TEB 基址后取 `[TEB + 0x60]`，替代 `mov gs:[0x60]`，机器码中不再包含该经典前缀特征。该路径依赖 CPU FSGSBASE 与操作系统置位 `CR4.FSGSBASE`（Windows 10 1607+ 通常已启用），不满足时触发 `#UD`，且不提供运行时回退；x86 / aarch64 路径不受影响。门面 `lib-unknown` 增加同名转发 feature。
- `lib-unknown-sys` 新增 `tests/` 黑盒集成测试（`resolve_unix.rs` / `resolve_macos.rs` / `resolve_windows.rs` 与共享的 `resolve_common/`），全部通过 `resolve` 取函数指针并**真实执行**，不引入任何新依赖：
  - 与系统动态加载器对拍：POSIX 侧 `dlsym(RTLD_DEFAULT)` + `dladdr` 二次校验，Windows 侧 `GetModuleHandleExW(FROM_ADDRESS)` + `GetProcAddress`；同时校验系统库优先（Trusted）策略与命中模块归属。
  - `resolve` 边界：空名 / 超长名 / 不存在符号 / 未加载库符号（不得触发 `dlopen` / `LoadLibrary`）、`T` 尺寸不符、任意 `AsRef<CStr>`、PE 导出名大小写敏感、Mach-O 前导下划线规则、TLS 符号拒绝、Linux vDSO（`__vdso_*`）解析与调用，以及 32 槽 LRU 淘汰与 8 线程并发一致性。
  - 五大领域真实调用并与 `std` / 裸系统调用交叉对拍：进程（`getpid` / `getppid` / `getuid` / `getenv` / `sysconf` / `uname` / `pthread_create` / `fork` + `waitpid` 等）、文件系统（`open` / `read` / `write` / `lseek` / `pread` / `pwrite` / `dup` / `fcntl` / `fopen` / `opendir` / `mmap` / `realpath` 及 errno 断言）、网络（loopback TCP / UDP 往返、`getsockname`、`inet_pton` / `inet_ntop`、`getaddrinfo` 与错误码）、内存分配（`malloc` / `calloc` / `realloc` / `posix_memalign` / `mem*` / `str*` / 变参 `snprintf`）、时钟（`time` / `gettimeofday` / `clock_gettime` / `nanosleep` / `gmtime_r` / `strftime` / `mktime`）。
  - 系统特有 API：macOS 的 dyld 镜像枚举与 Mach-O 头魔数交叉验证、`mach_absolute_time` / `mach_timebase_info`、`sysctlbyname`、`__error`、`arc4random` / `getentropy`、`pthread_threadid_np`；Windows 的 `RtlGetVersion`、`GlobalMemoryStatusEx`、转发导出 `InitializeSListHead` / `InterlockedPushEntrySList`、Unicode 转换与 `CompareStringOrdinal`、Winsock 全链路。
- `lib-unknown-sys` 新增 macOS Mach-O 零导入自举符号解析（`"sys-unix"`，x86_64 / aarch64）：
  - 通过 Mach trap `task_info(TASK_DYLD_INFO)`（MIG 消息 3405、flavor 17）取得 `dyld_all_image_infos` 并遍历 `infoArray`；Mach IPC 不可用时回退 `shared_region_check_np`（BSD syscall 294）+ dyld shared cache 的 `imagesText` / `images` 列表。
  - 解析 Mach-O `__TEXT` / `__LINKEDIT` 与 `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO_ONLY` 的 Export Trie，支持 regular、Absolute、Re-export、`STUB_AND_RESOLVER`（等价 `STT_GNU_IFUNC`），拒绝 TLS；C 名与 Mach-O 名（带前导 `_`）均可查询。
  - `resolve` 在 macOS 上同样按系统库优先（`/usr/lib/system/`、`libSystem.B.dylib`、dyld）查找，以规避 `DYLD_INSERT_LIBRARIES` 同名符号顶替；与 ELF / PE 实现共用 32 槽位 LRU 缓存。
- `lib-unknown-sys` 新增 macOS Mach trap 内部封装（`mach_trap0/2/4`、`mach_msg_trap`）与 `constants::macos::mach` 编号表。

### Changed
- 按 `CONTRIBUTING.md` §2.2 统一子 crate 默认聚合：`lib-unknown-crypto` / `lib-unknown-encoding` / `lib-unknown-rand` 的 `default` 分别改为 `crypto` / `encoding` / `rand` 聚合特性；`lib-unknown-seed` / `lib-unknown-compiletest` 补齐显式 `default`。
- **[BREAKING]** `lib-unknown-hash` 的 `seed` 子特性更名为 `hash-seed` 并纳入 `hash` 聚合；`lib-unknown-hide` 的 `lazy` 子特性更名为 `hide-lazy`；门面 `rand-seed` / `hash` / `lock` 与 `lib-unknown-crypto` / `hash` / `opaque` 同步更新引用。
- `lib-unknown-crypto` / `encoding` / `hash` / `rand` / `hide` 的 `reproducible` 转发补齐已启用的可选依赖（`?/reproducible`）；`lib-unknown-rand` 转发 `lib-unknown-seed?/reproducible`，确保可复现构建覆盖整条依赖链。
- `lib-unknown-sys` 的 `resolve` 冷路径引入 `lib-unknown-lock::OnceLock` 做非阻塞一次性缓存：Linux/Android 缓存 `r_debug.r_map` 链表头（后续符号缓存未命中不再触发 `/proc/self/auxv` 的 open/read/close），macOS 缓存 `dyld_all_image_infos` 地址与只读的 dyld shared cache 镜像表；全部经 `OnceLock::set` 最佳努力发布，竞争失败立即返回，保持冷路径「绝不阻塞」的既有约束。
- 门面 `lib-unknown` 的 `"std"` feature 现在转发 `lib-unknown-lock?/std`，启用标准库时惰性初始化与同步原语自动切换到 `std::sync` 阻塞实现。
- **[BREAKING]** `lib-unknown-lazy` 更名为 `lib-unknown-lock`，门面 `lib-unknown` 的 `"lazy"` feature 同步更名为 `"lock"`；`lib_unknown::lazy` 模块名保持不变，底层依赖改名为 `lib-unknown-lock`。

---

## [0.6.3] - 2026-12-03

### Added
- `lib-unknown-sys` Windows 零导入解析补齐 API Set（`api-ms-*` / `ext-ms-*`）Schema v6 重定向：读取 `PEB.ApiSetMap`（64 位 `+0x68`、32 位 `+0x38`）在有序哈希表上二分查找真实宿主 DLL，支持 `ValueCount > 1` 的父模块特定覆盖与自引用短路；导出转发按最后一个 `.` 切分模块名，并新增 UTF-16LE 模块名大小写不敏感匹配。

### Changed
- `lib-unknown-sys` 的默认 feature 改为 `sys`：独立依赖该 crate 时默认启用 `sys-unix` 与 `sys-win`；门面 `lib-unknown` 仍以 `default-features = false` 按需选择，不受影响。
- **[BREAKING]** `lib-unknown-sys` 的符号解析公开路径统一收敛为 crate 根 `resolve`：移除 `unix::resolve` 与 `win::resolve` 的公开重导出，两处实现改为 `pub(crate)`；crate 根改为手写门面函数，按目标 cfg 转发到对应实现。
- `lib-unknown-sys::win` 仅在 Windows 目标编译，移除 docs.rs 非 Windows 目标的占位模块；Windows 解析行为统一记录在根 `resolve` 文档中。

### Fixed
- 修复 docs.rs 上 `resolve` 以 “Re-exports” 形式展示、并附带冗长平台条件、容易被误读为两个独立入口的问题；现在以普通函数条目呈现，平台差异写入函数文档。

---

## [0.6.2] - 2026-12-03

### Added
- `lib-unknown-sys` 新增全平台零导入自举符号解析（不依赖任何 `unsafe extern "C"`、链接器符号或导入表），并内置 Windows/Unix 共享的 32 槽位无锁读 LRU + `u32` 原子计数缓存：
  - **Linux / Android**（`"sys-unix"`）：通过内置裸系统调用读取 `/proc/self/auxv`（`AT_PHDR` / `AT_PHENT` / `AT_PHNUM`）定位主程序 `PT_DYNAMIC` → `DT_DEBUG` → `r_debug.r_map`，直接解析已加载镜像的 `.dynsym` + GNU/SysV 哈希表，提供始终按系统库优先（Trusted）查找的 `unix::resolve`。
  - **Windows**（`"sys-win"`）：通过内联汇编读取 TEB/PEB（`gs:[0x60]` / `fs:[0x30]` / `[x18 + 0x60]`）遍历 `PEB_LDR_DATA.InMemoryOrderModuleList`，直接解析已加载 DLL 的 PE 导出表（`IMAGE_EXPORT_DIRECTORY`，支持已加载模块之间的名称与 `#序号` 导出转发），提供 `win::resolve`。

### Changed
- **[BREAKING]** `lib-unknown-sys` 移除 `sys-syscall` feature：裸系统调用 `syscall0`–`syscall6` 与 `constants` / `flags` / `ptrace_req` 在受支持目标（Linux/Android `x86_64`/`x86`/`aarch64`/`riscv64`/`loongarch64`、macOS `x86_64`/`aarch64`、Windows `x86_64`/`x86`/`aarch64`）上始终可用；不受支持的目标上该模块整体不编译，不再触发 `compile_error!`。门面 `sys-syscall` 保留为兼容别名，等价于 `dep:lib-unknown-sys`。
- **[BREAKING]** `lib-unknown-sys` 根路径及 `unix` / `win` 的符号解析 API 收敛为「仅查找进程内已加载模块，不做动态加载」：移除 `Library`，`resolve(name)` 不再需要传入库/DLL 名（直接在已加载模块中查找）。
- **[BREAKING]** 为保证全库零 `unsafe extern "C"`，macOS 暂不导出 `resolve`（保留 `syscall` 与 `unix::syscall`），待后续版本实现 Mach-O 自举解析后再补齐。

---

## [0.6.1] - 2026-12-01

### Added
- 新增仓库根目录 `CONTRIBUTING.md`，统一定义 `no_std` 架构边界、`unsafe`/`// SAFETY:` 契约、Rustdoc API 模板、Rust 1.92+ `doc_cfg` 用法及双层 README 规范。
- 根 `Cargo.toml` 新增 `[workspace.lints]` 并在全部 14 个 workspace 包（门面与 13 个子 crate）中启用 `workspace = true`，强制检查 `missing_docs`、`broken_intra_doc_links`、`undocumented_unsafe_blocks`、`missing_safety_doc`、`missing_errors_doc` 与 `missing_panics_doc`。
- 为全部 14 个 workspace 包（13 个子 crate 与门面）补齐并统一了独立 `README.md`、Cargo 元数据（`readme` / `documentation`）与 `#![doc = include_str!("../README.md")]` + `#![cfg_attr(docsrs, feature(doc_cfg))]` 绑定。
- 新增 `lib-unknown-opaque` crate（`no_std`）：基于 `const_random!` / `poly_branch!` 的
  编译期随机不透明谓词，提供 `opaque_true_fast!` / `opaque_false_fast!`、
  `opaque_true_medium!` / `opaque_false_medium!`、`opaque_true_heavy!` /
  `opaque_false_heavy!`，以及按 fast:medium:heavy = 4:2:1 加权混合的 `opaque_true!` /
  `opaque_false!`。谓词覆盖 MBA 恒等式、斐波那契 GCD、奇数平方模 8、佩尔方程、
  卡普雷卡尔 6174、考拉兹收敛、拉格朗日四平方和、4k+3 两平方和、相邻立方间质数与
  哥德巴赫分解；配合 `verify` / `verify_with_true` / `verify_with_false` / `verify_with`
  完成真实性校验与分支分发。另附确定性 Miller–Rabin `is_prime`、`isqrt`、`fib_u64`、
  `gcd_u32` / `gcd_u64`、`inv_mul64` 工具与 `expand` 扩展示例。
- `lib-unknown-sys` 新增 crate 根统一入口 `resolve` / `Library`（Unix 走 `dlopen` /
  `dlsym`，Windows 走 `GetModuleHandleA` / `LoadLibraryA` / `GetProcAddress`），
  `Library` 可复用于同一动态库的批量符号解析；裸符号指针校验与转换收敛到内部
  `ffi::ptr_to_symbol`。
- `lib-unknown-sys::syscall` 将调用号、标志位与 `ptrace` 请求号拆分为公开的
  `constants` / `flags` / `ptrace_req` 子模块，仅启用 `sys-syscall` 即可使用
  （Windows NT 的 SSN 随系统版本变化，不提供静态常量表），`unix::syscall` 继续重导出。
- `lib-unknown-sys::unix::syscall` 新增 `sys_openat`，并补齐 `SEEK_SET` / `SEEK_CUR` /
  `SEEK_END`、`O_TRUNC`、`O_APPEND` 标志位。

### Changed
- 独立依赖 `types`、`encoding`、`hash`、`rand`、`crypto` 子 crate 时默认启用各自的基础功能；`sys` 仍保持空默认 Feature。门面继续显式选择功能。
- README 中的 Rust doctest 示例统一显式声明 `fn main()`，并在各 crate 根配置对应 Clippy 例外，方便 IDE 解析。
- 根 `README.md` 新增工作区架构与子 crate 索引表，并链接 `CONTRIBUTING.md`。
- `.github/workflows/ci.yml` 新增文档断链检查、`cargo test --workspace --doc --no-default-features` 及 `nightly` 下的 `--cfg docsrs` 模拟构建验证。
- **[BREAKING]** `lib-unknown-sys::{unix,win}::resolve` 及 crate 根重导出不再接受
  `&str`，需传入实现 `AsRef<core::ffi::CStr>` 的值；`flags::AT_FDCWD` 改为 `isize`
  以配合 `sys_openat`。
- **[BREAKING]** `lib-unknown-sys::unix::errors` 移至
  `lib-unknown-sys::unix::syscall::errors`（仅 `sys-unix` + `sys-syscall` 同时启用时可用）。
- **[BREAKING]** `lib-unknown-sys::unix::syscall::sys_execve` 的 `argv` / `envp`
  元素类型由 `*const u8` 改为 `*const core::ffi::c_char`。
- **[BREAKING]** 移除门面 `lib_unknown::utils` 模块；`cfg_if!` / `cfg_match!` 随
  `cfg.rs` 迁入 `lib-unknown-opaque`，路径变为 `lib_unknown_opaque::{cfg_if, cfg_match}`。
  `cfg_if!` 的分支索引现经 `black_box` 处理，并补充非 `Copy` 值的匹配测试。
- `lib-unknown-sys` 内部重构：`syscall` 按平台拆分到 `syscall/*.rs`，Linux
  aarch64/riscv64/loongarch64 与 Windows aarch64 由 `arch_reg.rs` 声明宏统一生成；
  `unix::syscall` 按 fs/mm/net/proc 拆分，`unix.rs` / `win.rs` 迁移为目录模块；
  平台专属依赖按 target 隔离，并支持 `docs.rs` 在非 Windows 目标渲染 `win` 模块文档。
- 门面新增 `lib_unknown::polymorphism` 与 `lib_unknown::opaque` 重导出，并新增
  `opaque` feature（`dep:lib-unknown-opaque`）；`cfg_if!` / `cfg_match!` 在启用
  `opaque` 时继续从门面根路径导出，兼容旧调用点。
- `#[poly]` 的随机流种子在属性与函数体之外纳入调用点 `file` / `line` / `column`，
  同一签名在不同位置的展开不再共用随机选择，进一步降低跨调用点的可归纳性。
- 门面 `reproducible` 与 `alloc` 对可选依赖使用 `dep?/feature`，仅在依赖被启用时传递特性。

### Fixed
- 修复门面 `alloc` / `reproducible` 和 `lib-unknown-rand/reproducible` 意外激活未选择的可选依赖；加入独立依赖图回归检查，验证弱转发在功能启用时仍生效。
- 补齐 `lib-unknown-errors`、`lib-unknown-polymorphism`、`lib-unknown-hash`、`lib-unknown-crypto`、`lib-unknown-opaque`、`lib-unknown-sys`、`lib-unknown-seed`、`lib-unknown-types`、`lib-unknown-compiletest` 中缺失的 API 文档、`# Errors` 节、`// SAFETY:` 注释及机械性 clippy 告警。
- 修复 macOS `sys_fork` 的 XNU 双寄存器返回判定；`sys_execve` 在调试构建中断言参数
  数组以 `null()` 结尾，避免向内核传递未终止的 `argv` / `envp`。
- 修复 `docs.rs` 在非 Windows 目标无法为 `lib-unknown-sys::win` 生成文档的问题，
  新增占位实现仅用于呈现 API 文档，不会实际加载 DLL。


---

## [0.6.0] - 2026-11-28

### Added
- 新增 `lib-unknown-polymorphism` 过程宏 crate（仅依赖 `syn` / `quote` / `proc-macro2`），
  提供 `poly` / `poly_attr!` / `poly_branch!` / `poly_select!` / `const_random!`；内部使用
  自实现 Xoshiro256++，支持 `POLY_SEED` 与 `reproducible` feature。随机流按
  `(kind, crate, normalized_context)` 哈希分片计数，并归一化空白与 CRLF 转义，
  局部代码或 `#[cfg]` 变化不会影响无关调用点；各多态 crate 通过 `poly_track_env!`
  植入 `POLY_SEED` 环境依赖，种子变化可触发 Cargo 正确重编译。
- `lib-unknown-seed` 新增 `trng()` 硬件真随机数入口：x86 / x86_64 优先 `RDSEED`、
  失败回退 `RDRAND`，aarch64 读取 `RNDR`，RISC-V `zkr` 读取 seed CSR，POWER9 使用
  `darn`，WASI 经 `wasi::random` 取数；`seed()` 将其与硬件计数、ASLR 特征及缓存抖动混合。
- `lib-unknown-sys` 新增 Linux / Android `loongarch64` 支持：裸 `syscall0`~`syscall6`、
  高层 `unix::syscall`（`open` / `fork` 分别走 `OPENAT` / `CLONE` 路径）与
  asm-generic 调用号常量。
- CI 与发布流程改为 workspace 级：clippy 覆盖全部 workspace 包，test 作业按包过滤
  （跳过 `seed` / `lazy` / `compiletest`）并逐 feature 运行，同时保留 feature powerset
  与 WASM 目标检查；发布作业按 workspace 包集合处理。

### Changed
- **[BREAKING]** `lib-unknown-dyntest` 重命名为 `lib-unknown-compiletest`；门面模块路径与
  feature 由 `dyntest` 同步改为 `compiletest`。
- 仓库改为 Cargo Workspace，按职责拆分出 `lib-unknown-polymorphism`、`lib-unknown-seed`、
  `lib-unknown-lazy`、`lib-unknown-errors`、`lib-unknown-hide`、
  `lib-unknown-crypto`、`lib-unknown-rand`、`lib-unknown-types`、`lib-unknown-sys`、
  `lib-unknown-hash`、`lib-unknown-encoding` 与 `lib-unknown-compiletest`；`lib-unknown`
  作为门面保持原有公开模块路径与 Feature 名称（`dyntest` 除外，见上）。
- 原 `lib-unknown-core` 拆分为 `lib-unknown-errors` 与 `lib-unknown-hide`；`cfg_if!` /
  `cfg_match!` 并入门面 `src/utils/cfg.rs`，保留 `lib_unknown::utils` 模块路径及根宏路径，
  不再发布独立的 `lib-unknown-cfg` crate。`hide` 依赖 `lib-unknown-polymorphism`
  与可选的 `lib-unknown-lazy`。
- **[BREAKING]** 移除全部 crate 的 `build.rs` 以及 `coin0..coin127` / `dice0..dice9`
  cfg 体系；原手写 `cfg_attr` 多态逻辑统一改为 `poly_attr!`，结构化分支改为
  `poly_branch!` / `poly_select!`。`const_random!` 从 `lib-unknown-hide` 迁入
  `lib-unknown-polymorphism`，并由 hide / 门面重导出。
- 仅控制内联 / `#[cold]` 的 300+ 处 `poly_attr` 进一步收敛为 `#[poly(...)]`：
  热路径小函数使用高内联概率且 `cold = 0`，函数体越大内联概率越低；初始化、生成与
  动态解析路径使用较低内联概率和 `0.05..0.15` 冷路径概率。含中性 `inline` 或空属性臂、
  无法用 `#[poly]` 等价表达的组合保留为 `poly_attr`。`#[poly]` 的默认内联概率由
  `0.5` 调整为 `0.4`（`cold` 仍为 `0.15`）。
- `lib-unknown-seed` 收敛为纯运行时熵源，移除构建脚本、`__private` 常量与 `build` feature；
  `probe` / `seed` / `seed128` 始终可用，`lib-unknown-rand` 的 `rand-seed` 仅控制
  是否重导出运行时熵源。
- `OnceLock` / `LazyLock` 独立为 `lib-unknown-lazy`。
- `lib-unknown-hash` 的 `seed` 直接依赖 `lib-unknown-seed`，不再拉入
  `lib-unknown-rand` / `lib-unknown-crypto`；`lib-unknown-compiletest` 精简为仅依赖
  `lib-unknown-errors`；`lib-unknown-encoding` 的 `hb2` 依赖 `lib-unknown-crypto`
  的 `crypto-core`，hex / base64 保持独立。
- crypto / rand / hash / sys / encoding 的宏与内部依赖改为按 feature 可选，未启用
  功能时不再产生 unused dependency 警告，也避免无 feature 构建拉入空依赖。

### Fixed
- 修复无 64 位原子目标无法使用 `SplitMix64Atomic` 的问题：自动降级为 `AtomicBool`
  自旋锁保护 `UnsafeCell<SplitMix64>`，`fill_bytes_relaxed` 仅在锁内推进状态并在锁外
  批量填充，保持 `&self` 多线程取数语义与确定性序列。
- `probe()` 的 Q48 倍频缓存与回退计数器改为按目标原子宽度选择 `AtomicU64` /
  `AtomicUsize`；新增 ARMv7 `CNTFRQ` 频率探测，避免无 64 位原子或 ARMv7 目标退化到
  固定频率估算。

### Security
- `types::volatile_zero` 的 5 条清零策略现将分支索引与返回值纳入 `black_box`，
  防止优化器依据已知分支或未使用的返回值消除擦除写入。


---

## [0.5.0] - 2026-11-17

### Added
- CI：新增 `features` 作业（cargo-hack），逐 feature 执行 clippy / test，并运行
  depth 2 的 feature powerset 检查（跳过聚合 feature）与 `wasm32-unknown-unknown` /
  `wasm32-wasip1` 两个 WASM 目标的逐 feature 检查；发布流程同步引入同款
  feature 组合检查（clippy / test / powerset）。
- 新增 `crypto::core::mix2` 模块（`crypto-core`）：8 / 16 / 32 / 64 / 128 位可逆雪崩置换族
  `mix8_2` / `mix16_2` / `mix32_2` / `mix64_2` / `mix128_2` 及对应逆函数 `inv_mix*_2`，
  全部为 `const fn`；附带全空间双射、短周期环与雪崩统计（SAC 矩阵、汉明重量均值 / 方差）
  测试。
- `hash`：新增 `LightHasher::hash` / `LightHasher::hash_with_seed` 便捷函数，以及实现
  `core::hash::BuildHasher` 的 `LightBuildHasher`（可经 `hash_one` 直接求任意
  `Hash + ?Sized` 值）。
- 新增 `reproducible` feature：启用后构建脚本回退为固定种子，`SEED64` / `SEED128`、
  `coin0..coin127`、`dice0..dice9` 与 `const_random!` 输出在不同构建间保持一致，
  用于可复现构建（默认关闭，不影响逐构建差异化行为）。

### Changed
- **[BREAKING]** 移除 `encoding::hb3` 模块与 `encoding-hb3` feature。
- **[BREAKING]** `hash-base` feature 更名为 `hash-core`（现依赖 `lazy`）。`LightHasher`
  的轮函数与 `finish` 混合显著强化，内部常量改为经 `hide_array_lazy!` 在编译期隐藏；
  新版生成的哈希值与旧版不一致。
- **[BREAKING]** 移除 `hide!` 与 `hide_lazy!` 宏：单个混淆常量在 `black_box` 下仍可能以
  明文形态出现在符号级，统一改用数组版本 `hide_array!` / `hide_array_lazy!`；
  `const_random!` 的构建环境熵源同步精简为 `SCCACHE_CACHE_SIZE` / `RUSTC_WRAPPER` /
  `LIB_SEED`。
- **[BREAKING]** `encoding::hb2` 编码输出不再与旧版逐位一致：编码前对每个字节施加基于
  **逻辑字节索引**的扰动（移位 + 异或白化 + `mix8_2` 双射置换），相同字节在不同位置、
  重复的输入块不再产生相同的符号序列；解码宽松模式按输出索引同步解扰，混入表外脏字节
  仍可正确解码。`encoding-hb2` feature 现传递依赖 `crypto-core`。
- `crypto::core::inv_mul` 全系列函数（`inv_mul8` / `inv_mul16` / `inv_mul32` /
  `inv_mul64` / `inv_mul128`) 现为 `const fn`。
- 文档标注 `crypto::core::mix` 可逆雪崩映射为不再推荐使用（`mix2` 为其后继），模块
  行为未变。

### Fixed
- 修复仅启用 `rand-splitmix64`（不含 `rand-core`）的构建失败：`SplitMix64Atomic` 的
  `next_u128_relaxed` / `fill_bytes_relaxed` 依赖的 `next_u128` / `fill_bytes` 此前仅为
  `RngCore` trait 方法；现于 `SplitMix64` 提供语义一致的固有实现，确定性序列不变。
- 修复 CI 逐 feature 检查暴露的 `build.rs` 与 `mix2` 测试中的
  `needless_range_loop` 告警（改用迭代器遍历，行为不变）。

---

## [0.4.2] - 2026-11-14

### Added
- `rand::core::Rng` 新增默认方法 `random_bytes` / `random_vec` / `random_bool` / `choose` /
  `choose_mut`，并在 `rand::core` 提供同名的进程级全局便捷函数（`random_vec` 需启用
  `alloc` feature）。
- 新增 `Random for char`：在全部 Unicode 标量值上均匀取值，自动跳过
  `0xD800..=0xDFFF` 代理区。
- 新增 `Random for [T; N]`：对定长数组逐元素独立采样。
- `rand::core::GlobalRng` 由内部类型转为公开，并派生 `Clone` / `Copy` / `Default` /
  `Debug`，可作为零大小句柄传给任意 `Rng` 泛型接口。

### Changed
- `rand::core` 整数区间采样改用 Lemire 乘法取高位（nearly divisionless）算法：
  `u8`~`u64` / `usize` 及对应有符号类型的快路径不再执行除法；`u128` / `i128`
  改为惰性阈值的取模拒绝路径。区间分布仍保持无偏。
  注意：拒绝重试的时机随之改变，旧版本产生的确定性序列不再可复现。
- `f32` / `f64` 的 `Random` 实现由除法改为乘以倒数常量，输出与旧版逐位一致。
- 浮点 `Range` / `RangeInclusive` 采样改用 `(1 - r) * start + r * end` 插值，
  避免 `end - start` 溢出（如 `-MAX..MAX`）；`Range` 额外保证不返回右开边界。
- 内部重构：`DYB` 的 `apply_p8` / `apply_inv_p8` 改用迭代器遍历，消除 clippy
  `needless_range_loop` 告警，行为不变。

### Fixed
- 修复 `rand` 线程级 `Cwg128x64` 的 `next_u128` 不推进计数器，导致仅使用 128 位取数的
  场景永不触发周期重播种的问题。
- `rand::core::fill_bytes` 在未启用 `std` 的全局源路径下对空切片直接返回，
  不再为空缓冲区消耗一次随机数。

---

## [0.4.1] - 2026-11-13

### Added
- `Buffer` trait 新增带默认实现的 `new_zeroed(len)`，用于构造“长度为 `len`、内容全零”的容器；
  `StackBuffer` / `HeapBuffer` 提供同名固有实现，直接复用初始化时的全零存储、仅在容量校验
  通过后设置长度（`HeapBuffer` 在 `len > N` 时于堆分配前返回错误）。

### Fixed
- 修复 `rand` 全局随机源在未启用 `rand-seed` 的构建中，`const_random!()` 默认 `u64` 与
  `u128` 种子异或导致的类型不匹配问题（显式改用 `const_random!(u128)`）。
- 修复 `Buffer::wipe_data` 只擦除 `data[..len]`、与其“清零全部底层存储”文档及 `Drop`
  行为不一致的问题；现在显式擦除会覆盖完整容量 `data[..N]`，未使用区域不再可能残留旧数据。
  代价是该操作由 O(len) 变为 O(N)，与对象销毁时的擦除成本一致。
- 修复 macOS 平台支持：补齐 XNU 常量表的 `ACCEPT` / `LSEEK` 调用号，修正
  `OPENAT` / `RENAMEAT` / `READLINKAT` 为正确的 BSD 系统调用号；补齐 `ptrace_req`
  的 `PT_READ_U` / `PT_WRITE_U` / `PT_FORCEQUOTA` / `PT_FIRSTMACH`；将 macOS x86_64
  内联汇编局部标签由 `1`/`0` 改为 `2`；`sys_ptrace` 文档示例按平台选择
  `PT_TRACE_ME` / `PTRACE_TRACEME`，修复 macOS doctest 编译失败；新增 macOS 原生
  syscall smoke test（`getpid` / `gettid` / `open` + `close`）。

### Removed
- **[BREAKING]** 移除 macOS 的 `constants::GETCWD`：macOS 没有 `getcwd` 系统调用
  （libc 通过 `fcntl(F_GETPATH)` 实现），原值 `277` 实际指向 `open_extended`。

---

## [0.4.0] - 2026-11-13

### Added
- 新增 `encoding::hb2`（`encoding-hb2`）与 `encoding::hb3`（`encoding-hb3`）：面向空白字符
  隐写的二值 / 三进制符号编码。提供 `const fn` 定容缓冲接口、宽松模式解码（自动跳过表外
  脏字节）、默认符号表以及 `alloc` 下的 `Vec` 封装。
- 新增 `crypto::core::inv_mul` 模块：`inv_mul8` / `inv_mul16` / `inv_mul32` / `inv_mul64` /
  `inv_mul128` 统一采用 Newton–Raphson 精度倍增实现；MSE2 复用同一实现。
- `Buffer` trait 及其 `StackBytes` / `HeapBytes` 实现新增 `remaining_capacity`、`truncate`、
  `pop`、`push`、`resize`、`resize_zeroed`、`extend_zeroed`，被丢弃或临时副本均 `volatile` 清零。
- `Str` / `CStr` 容器新增全套固有方法，无需导入 trait 即可调用：容量查询、`as_buffer`、
  `ct_eq` / `ct_eq_cstr` / `ct_eq_dyn` 常量时间比较、`wipe_data` / `clear`、原地
  `push_str` / `push_bytes` / `push_cstr` / `extend_and_wipe`、`try_push` / `try_push_and_wipe`、
  `pop`、按 UTF-8 边界安全回退的 `truncate`。
- `StackCStr` / `HeapCStr` 新增与 `StackBytes` / `HeapBytes` 的零拷贝互转
  （`from_inner_with_nul` / `from_inner_payload` / `from_buffer_payload` / `into_bytes` /
  `to_*_bytes`）、`HeapCStr::into_stack`，以及 `TryFrom<StackBytes<M>>` / `TryFrom<HeapBytes<M>>`
  引用与按值转换（`&mut` 版本自动擦除源容器）。
- `StackStr` / `HeapStr` 新增 `impl core::fmt::Write`，可通过 `write!` 原地格式化，
  避免 `format!` 在堆上残留明文。
- `rand`：`std` + `rand-cwg` 下全局随机源改为每线程 `Cwg128x64`（一次 128 位步进拆分为
  两次 `u64`），并新增低频重播种；非 `std` 环境继续使用原子 `SplitMix64`。
- `SplitMix64Atomic` 新增 `next_u128_relaxed` 与 `fill_bytes_relaxed`（单次原子预留 + 本地批量填充）。
- 新增 RNG 契约测试（确定性重放、全零种子抗退化、`fill_bytes` 边界）、`SplitMix64Atomic`
  并发测试，以及默认忽略的五维 `rng_perf` 基准。
- `rand-default` 现在包含 `rand-cwg`；`encoding` 现在包含 `encoding-hb2` / `encoding-hb3`。

### Changed
- **[BREAKING]** `crypto::core::inv_mul8` 迁移至 `crypto::core::inv_mul::inv_mul8`，并扩展为
  8 / 16 / 32 / 64 / 128 位五种宽度；`mse` / `mse2` 的调用点已同步。
- **[BREAKING]** `Buffer` trait 新增必需方法 `truncate` / `pop` / `resize`，`Str` trait 新增
  必需方法 `capacity` / `ct_eq` / `wipe_data`；外部实现者需补齐实现。
- `StackCStr` / `HeapCStr` 内部改为封装 `StackBytes<N>` / `HeapBytes<N>`，清零职责统一委托
  底层容器；公开方法签名保持不变。
- `CStr` trait 的 `len` / `is_empty` 改为直接读取载荷字节；`CStr::ct_eq*` 系列新增。
- `try_grow` / `push_bytes_into` / `push_str_into` / `into_heap` 改为委托底层
  `Buffer::try_grow` / `extend_into`，移除内部 `expect("Capacity already checked")` 路径，
  消除相应的潜在 panic。
- `StackCStr::push_bytes_into` 的 `InteriorNul` 错误下标改为拼接后的绝对下标。
- 全局 `next()` 移除了 `AtomicUsize` 步进计数器与固定周期重播种，改为概率触发重播种。
- `GlobalRng::from` 不再 `unreachable!()`，`reseed_from` 改为空操作，使零大小全局句柄可正常使用。
- 清理 `rand` 各 PRNG 中已失效的 `coin*` 冷热/内联 cfg 属性；`sys::unix` 改用直接导入的
  `size_of` 并移除占位测试。

### Removed
- **[BREAKING]** 移除旧路径 `crypto::core::inv_mul8`（改用 `crypto::core::inv_mul::inv_mul8`）。
- **[BREAKING]** 移除 `SplitMix64::next` 的 `const` 能力（改用共享的 `mix64` 实现，不再是 `const fn`）。
- **[BREAKING]** 移除 `StackCStr` / `HeapCStr` 旧的自有 `len` + `data` 字段表示（字段原本私有）。
- 移除 `mse2` 内部重复的私有 `inv_mul64` 实现。

### Fixed
- 修复 `types::cstr` 模块文档中 `StackBytes` / `HeapBytes` / `StackCStr` / `HeapCStr`
  的坏 intra-doc 链接，`cargo doc -D warnings` 恢复通过。
- 修复 `crypto::core` 中已迁移函数的悬空文档注释错误挂到 `Key` trait 的问题。
- 修复 clippy `empty_line_after_doc_comments`、`redundant_slicing`、`needless_borrow` 告警。
- `TryFrom<String>`（`Str` / `CStr`）现在会易失清零原 `String` 的堆缓冲，避免明文残留。
- `StackStr` / `HeapStr` 的 `push_str_into` 增加溢出检查，拼接长度不再可能回绕。

### Security
- `types` 新增 `ct_eq` / `ct_eq_dyn` / `ct_eq_cstr` 常量时间比较，覆盖 `CStr` 与 `Str` 容器，
  降低口令、路径等敏感载荷的时序侧信道风险。
- 原地容器操作（`truncate` / `pop` / `push` / `resize`）对被丢弃字节与入参副本执行
  `volatile` 清零；容器转换路径（含 `TryFrom<String>`）同步擦除源数据。

---

## [0.3.2] - 2026-11-09

### Added
- `Cargo.toml` 补充 `authors`、`repository`、`homepage`、`documentation` 元数据。

### Changed
- `wasi` 依赖由 `0.11.1` 升级至 `0.14`，`rand-seed` 的单调时钟读取迁移到 WASI 0.2
  （preview2）API `wasi::clocks::monotonic_clock::now()`；README 的 WASM 支持说明同步更新。
- `description` 元数据移除反引号；`homepage` 指向维护者主页。
- `rand::Seed128` 文档明确整数种子扩展规则（无符号零扩展、有符号符号扩展）。

### Fixed
- 修复 `wasm32-wasip1` + `rand-seed` 构建失败（`wasi 0.14` 已移除
  `clock_time_get` / `CLOCKID_MONOTONIC`）。
- 修复 `encoding` 在 `no_std + alloc` 下缺少 `vec!` 宏导入导致的构建失败。
- 修复 rustdoc 文档构建告警：统一 `errors` / `types` / `sys::unix::syscall`
  的 intra-doc 链接在 stable 与 nightly 下的解析方式，并避免关闭 `alloc` 时
  `String` 链接失效。

---

## [0.3.1] - 2026-11-09

### Added
- 初始化变更日志基线，对应当前 `Cargo.toml` 中的版本 `0.3.1`。
- 核心定位：默认 `no_std`、非 WASM 目标零第三方依赖；支持按需启用 `std` / `alloc`；
  使用 Rust 2024 edition，MSRV 为 `1.92`，许可证为 MPL-2.0。
- 细粒度 Cargo features：`rand`、`sys`、`types`、`crypto`、`hash`、`lazy`、`encoding`
  及各自子特性，另有仅开发期使用的 `dyntest`。
- 构建期随机化：`build.rs` 采样运行时熵生成 `SEED` / `SEED64` / `SEED128` 环境常量，
  并派生 `coin0..coin127` 与 `dice0..dice9` 编译期 cfg，用于轮转等价实现、内联策略、
  冷热路径、常量掩码与算法形态。注意 Cargo 会缓存构建脚本输出，源码未变时不会重新采样。
- `rand`：微架构熵源 `probe()`、运行时种子派生 `seed()` / `seed128()`；
  `Seed128`、`RngCore`、`Rng`、`Random`、`SampleRange` trait；全局便捷接口
  `next()` / `random()` / `fill_bytes()` / `random_range()` / `shuffle()`；
  以及 `SplitMix64` / `SplitMix64Atomic`、`Cwg64` / `Cwg128x64` / `Cwg128`、
  `ChaCha8` / `ChaCha12` / `ChaCha14` / `ChaCha20`、
  `Xoshiro256PlusPlus` / `Xoshiro256StarStar` /
  `Xoroshiro128PlusPlus` / `Xoroshiro128StarStar`。
- `crypto`：核心置换与混合原语（`shuffle_with` / `unshuffle_with`、`Key` trait、
  `DYB` S/P 盒、`mix*`、`rp*`、浮点代数重构的 `f_rotate_*` / `f_xor_*`）；
  常数时间 PKCS#7 与 ISO/IEC 7816-4 填充/去填充；MSE 字节级混淆
  （`mse` / `imse` 及无 S/P 盒变体）；MSE2 64 字节分组混淆
  （`mse2` / `imse2`）；RFC 8439 兼容 ChaCha20
  （`chacha20` / `chacha20_0` / `chacha20_1`）。
- `types`：`Buffer` / `Str` / `CStr` 安全容器抽象；
  `StackBuffer` / `HeapBuffer` 与 `StackBytes`、`StackU16`、`StackU32`、`StackU64` 等别名；
  `StackStr` / `HeapStr`、`StackCStr` / `HeapCStr`；
  提供 `ct_eq`、按小端/大端跨位宽追加、`try_grow`、`push_*_into` / `concat_into`、
  `into_heap`；容器在 `Drop` 与 `wipe_data` 时对整块存储执行 `volatile` 清零。
- `sys`：裸系统调用 `syscall0`–`syscall6`，覆盖 Linux / Android 的 x86_64、x86、
  AArch64、RISC-V64，macOS 的 x86_64、AArch64，以及 Windows 的 x86、x86_64、AArch64；
  提供各平台系统调用号与常用 flags 常量；`sys::unix::syscall` 高层封装
  （进程、文件、内存、socket、ptrace 等）；Unix `dlopen` / `dlsym` 动态符号解析；
  Windows `resolve()` 通过 `GetModuleHandleA` / `LoadLibraryA` / `GetProcAddress`
  动态解析 DLL 导出。
- `hide`：编译期数据混淆宏 `const_random!`、`hide!`、`hide_array!`，
  以及依赖 `lazy` 的 `hide_lazy!`、`hide_array_lazy!`。
- `lazy`：手写无 std `OnceLock` / `LazyLock`，支持初始化失败后重试与 panic 中毒恢复。
- `hash`：32 字节分块、多泳道乘法链的 `LightHasher`，以及无 std 定容开放寻址
  `SHashMap`（容量须为非零 2 的幂）。
- `encoding`：hex 编解码；标准与 URL-safe Base64 编解码；
  均提供 `const fn` 定容缓冲接口及 `alloc` 下的 `Vec` 封装。
- `errors`：统一 `Error` / `ErrType` / `Result` / `ErrorMessage`，
  以及 `err!` / `bail!` / `ensure!` 宏。
- `dyntest`：开发期动态编译运行 harness，包含 `Runner`、`Task`、`BatchRunner`、
  `RunnerResult`，支持超时、批量执行与缓存；需要同时启用 `std`。
- 平台与目标支持：完整测试覆盖 `x86_64-unknown-linux-gnu`；多个 Linux / Android /
  Windows 目标通过 `cargo check --all-features`；WASM 目标在非 `sys` 模块下可按需使用
  `wasm-bindgen` 或 WASI preview1 绑定。

---

[Unreleased]: https://github.com/AlbusPhos/lib-unknown/compare/v0.10.5...HEAD
[0.10.5]: https://github.com/AlbusPhos/lib-unknown/compare/v0.10.5...v0.10.3
[0.10.3]: https://github.com/AlbusPhos/lib-unknown/compare/v0.10.3...v0.10.2
[0.10.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.10.2...v0.10.1
[0.10.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.10.1...v0.10.0
[0.10.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/AlbusPhos/lib-unknown/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/AlbusPhos/lib-unknown/releases/tag/v0.3.1
