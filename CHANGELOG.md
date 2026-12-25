# Changelog

本文件记录本项目所有值得关注的变更。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

> **版本号说明（0.x 阶段）**：在 1.0.0 发布之前，次版本号（`0.MINOR.0`）的变更
> 也可能包含破坏性改动，请留意标注为 **[BREAKING]** 的条目。


---

## [Unreleased]

### Added
- 新增 `lib-unknown-binfmt` 子 crate（`no_std`、零分配 Reader 核心 + 可选 `alloc`）：统一提供 ELF32/ELF64 小端、PE32/PE32+、Mach-O 64 位小端解析；涵盖 ELF 动态段/符号/哈希/版本/重定位（RELA/REL/RELR 与 `DT_ANDROID_REL/RELA/RELR` 预算化、`Relocation.plt_index` 与 lazy PLT 候选解析）、PE 头/节/导出（含 ordinal-only/forwarder）/导入（正确跳过 `IMAGE_IMPORT_BY_NAME.Hint`）/重定位、Mach-O load command/依赖/Export Trie/`__TEXT` 权限辅助；同时提供零分配运行时内存视图解析接口供 `lib-unknown-sys::resolve` 迁移使用。门面 `lib-unknown` 新增 `binfmt` 聚合与 `binfmt-elf`/`binfmt-pe`/`binfmt-macho` 特性及 `alloc` 弱转发，并补充双层 README 文档与测试。
- `lib-unknown-sys::resolve` 迁移到 `lib-unknown-binfmt`：Linux/Android ELF 动态符号解析、macOS Mach-O Export Trie 与 Windows PE 导出表/自动加载文件预筛选统一改用共享零分配解析器，删除 sys 内重复布局/哈希/导出解析；并吸收 `lib-unknown-binfmt` 的页对齐 load bias、导出偏移等边界修正。
- `lib-unknown-protect` 新增 `protect-hook`（默认关闭 opt-in）特性：进程内只读 hook / 完整性探针，均为独立 `Option<u64>` 探针（`Some(token)` 经 `verify` 校验后 `true` 表示通过、`false` 表示风险或核心输入被截断/缺失，`None` 表示平台不支持或无法判定），不进入 `default`/`protect` 聚合，不扫描其它进程、不加载内核模块、不写内存。**不提供跨探针聚合或评分入口**。
  - `detect::hook::pattern`：平台无关纯逻辑原语，支持 x86/x86_64 入口形态（`E9`/`EB`/`FF25`/`FF15`/`MOV+JMP`/`PUSH+RET`/`CC`/hot-patch `EB F9` 等，最多剥离 4 个 `4C 8B D1` 前缀）、ARM64/ARM/Thumb 跳板模板（`LDR X16/X17,#8 + BR/RET`、`ADRP+ADD+BR`、`B imm26`、`LDR PC,[PC,#-4]`、Thumb `LDR.W PC` 精确字面量范围）、跳转链解析（深度上限/环检测）、hook 框架二级签名（MinHook/Detours/PolyHook/SafetyHook/Dobby/subhook/frida-gum/ByteHook/ShadowHook 等，FF25 同形歧义保守不定名、信号冲突返回 `None`）与 trampoline 回跳落点验证；提供 `classify_patch` / `classify_patch_at` / `classify_patch_window` / `classify_patch_window_at` / `decode_arm64` / `match_framework`；跳转链解析 `resolve_jump_chain` 与 trampoline 回跳验证 `validate_trampoline` 为 `pub(crate)` 内部实现。
  - `detect::hook::unix`：有界解析 `/proc/self/maps`（严格逐行校验、关键词 basename 匹配、Android 命名页、匿名 RWX、`memfd:`/`(deleted)`、精确 Dalvik/`jit-cache` 豁免；核心视图失败/畸形/截断在受支持架构按风险编码）、`/proc/self/fd` 具体 Frida/注入残留扫描（条目/目标上限、核心失败风险、单 fd 错误不可判定）、显式 `init_baseline()` / `reset_baseline()` 与 `unexpected_libs()` 差集（未初始化返回 `None`）；`unix::procfs` 共享有界读取（精确上限判定、`O_NOFOLLOW`+fstat 身份、EINTR 上限、`/proc/self/mem` 读取）；不包含 DBI 组合聚合、端口/线程数/时延基线等探针。
  - `detect::hook::linux`：`integrity::{prologue_self, prologue_libs, text_integrity}` 函数序言与全可执行段磁盘↔内存比对（`endbr64`/`endbr32` 归一化、最后 4 项 `write/read/open/close` 必须全部可判定、文件与映射 dev+inode 强绑定、重定位屏蔽、模块/映射/字节预算、XOM/打包重定位处理）；`smaps::page_private` 捕获可执行映射的 CoW/私有页/匿名页残留（精确字段/单位、精确 JIT 与 `[vdso]`/`[vsyscall]` 豁免、自身可执行文件路径+dev+inode 身份、`Shared_Dirty` 不参与判定）；`got::got` 基于 `lib-unknown-binfmt` 解析 ELF 动态段/RELA/REL/RELR/Android 打包重定位并校验 GOT/PLT 槽（IFUNC/IRELATIVE 不可判定、精确 PLT stub lazy 豁免需 `!bind_now`、stripped ELF 返回 `None`、弱符号、版本/归属、自解析对照、允许模块路径+dev+inode 强绑定、预算截断风险、`/proc/self/mem` 读取）。
  - `detect::hook::windows`：PE32/PE32+ 解析统一使用 `lib-unknown-binfmt`（PEB 模块枚举改用 `ReadProcessMemory` 有界读取、路径/模块数上限、版本门控、导出/导入表共享解析器并正确跳过 `IMAGE_IMPORT_BY_NAME.Hint`）；`exports::{ntdll_stubs, export_prologue, dbg_api_integrity}` 对比 ntdll/系统 DLL 导出序言与固定调试 API 清单（受信任绝对系统路径锚定、可执行节 span 校验、重定位屏蔽、导出/模块预算截断风险、`4C 8B D1 B8` 仅作哨兵）；`tables::{eat, iat}` 校验 EAT/IAT（内存 EAT 锚点、导出表 blob 上限、三态查找、api-set/forwarder/delay-load/精确 WOW64 名单豁免、模块/表预算、IAT 导入截断风险）；`memory::{private_exec_pages, text_integrity}` 扫描私有可执行页（GetSystemInfo 边界完整遍历、精确 JIT 宿主名单、RWX 永不豁免、MEM_MAPPED 可执行可疑）与全可执行节 diff（版本闸门、精确重定位与 GuardCF 豁免、HotPatch/CHPE/DynamicValueReloc 不可判定、虚拟尾零填充、模块/字节/条目预算）；非 Windows 返回 `None`。
  - `detect::hook::macos`：基于 `lib-unknown-binfmt` 的 Mach-O 头/段解析，`text_permissions` 校验自身主镜像 `__TEXT`/`__TEXT_EXEC` 的静态权限并用 `mach_vm_region` 按 slide 校验运行时段权限（失败返回 `None`），`dyld_images` 枚举已加载镜像并过滤可疑路径/临时目录前缀（跳过主镜像），`csops_status` 检查 `CS_OPS_STATUS` 签名/调试标志（`CS_ADHOC` 不单独判风险）；断点字/trampoline/匿名 RWX 等探针已移除；暂不实现 ObjC IMP swizzle 与 CodeDirectory 页哈希（缺 SHA-256）。
  - `detect::hook::android`：ByteHook/ShadowHook 精确命名页、maps 特征（JIT 精确名单、memfd/deleted 需可执行、关键词优先于 JIT 豁免、核心视图失败风险）、基于 `lib-unknown-binfmt` 的 PLT/GOT 三重校验（默认仅 app/第三方模块以避开 linker namespace 差异，定义源来自全部模块、身份/版本/每槽错误处理、预算截断风险）；trampoline 扫描与线程名弱信号探针已移除；不做 ART/Java 层。
  - 删除 `detect::hook::check(n)` 等跨探针聚合入口；已删除 `protect-hook-advanced`、`linux::snapshot`、`unix::dbi`、`integrity::prologue`、Android trampoline/线程名、macOS 断点字/trampoline/匿名 RWX 探针与对应模块/文档；新增/重写 `HOOK_PROBES.md` 探针语义与验证矩阵文档、`examples/report.rs` 的 `detect::hook` 表（独立探针 + 明确标注的合成 pattern 样本）、`tests/hook_smoke.rs` 冒烟测试与 `tests/fixtures/` 黄金字节/maps/smaps/ELF/PE/Mach-O 夹具（含解析器与分类断言）。
- `lib-unknown-hash` 新增 128 位轻量模糊哈希模块 `fh2612241`：对输入按 4 字节滑窗统计 16 个桶，并将各桶计数相对均值的归一化偏差量化为 16 字节摘要；提供 `fh2612241_calc`（输入长度小于 32 字节返回 `None`）与 `fh2612241_diff`（`0..=255` 差异度）。新增子 feature `hash-fh2612241`（蕴含 `hash-core`，纳入 `hash` 聚合）及门面同名转发 feature，同步补充单元测试与双层 README 文档。该算法为自研非密码学模糊哈希，不承诺跨版本稳定。
- `lib-unknown-hide` 新增 `hide_bytes!` 宏：把字节串字面量（含空串）以编译期 XOR 掩码存入 `.rodata`，运行时经 `black_box` 还原为 `[u8; N]`；掩码与密文改存 `static`，超过 255 字节时索引步长按 `u8` 回绕；宏与 `const_random!` / `hide_array!` 一并在 `lib-unknown` 门面根路径重导出。`lib-unknown-protect` 的主要路径、导出名与指纹字符串改用该宏（CPUID 固定品牌/厂商表、ACPI 4 字节签名等保持常量）。补充空串、全字节值、>255 字节回绕与 `static` 上下文测试。
- 新增 `lib-unknown-protect` 子 crate（始终 `#![no_std]`，需堆分配的探针通过 `alloc` 工作；`alloc` 弱转发 `lib-unknown-errors?/alloc`、`lib-unknown-rand?/alloc`、`lib-unknown-sys?/alloc`）：
  - 特性组织为 `default = ["protect"]`、`protect = ["protect-dbg"]`；`protect-dbg` 默认启用，`protect-sandbox`、`protect-vm` 与 `protect-hook` 为默认关闭、显式 opt-in 的高危对抗特性，不进入 `protect` 聚合与 `default`。所有非测试生产函数（trait 声明除外）应用 `#[poly]`，`#[test]` 函数按仓库约定不标注，并在 crate 根调用 `poly_track_env!()`。
  - `protect-dbg`（默认特性）：独立反调试探针。Linux/Android 读取 `/proc/self/status` 的 `TracerPid` 并扫描 `/proc/self/task/*/status` 检查任意线程被跟踪、全线程 `wchan` 的 `ptrace_stop`、`/proc/self/maps` 注入关键字（basename 匹配、`O_CLOEXEC`、核心视图读取失败/畸形/截断按风险、单个辅助解析不可判定）与注入环境变量（空值按未设置处理；macOS 增加 `DYLD_INSERT_LIBRARIES`）；`ptrace_traceme` 先读 `TracerPid`，非 0 判风险，PTRACE trap 与子进程 seize/reap 有界超时，失败路径返回 `None` 或风险；Windows 独立检查 `IsDebuggerPresent`、远程调试器、调试端口/对象/标志、PEB `BeingDebugged`（x86/x86_64/aarch64）/`NtGlobalFlag`（x86/x86_64）与硬件断点（x86_64 VEH + `RaiseException`，RAII 注册/卸载并校验 owner thread，API 经可重试 `OnceLock` 缓存与 `resolve_now` 解析，`debug_object` 仅在成功时关闭句柄）；不提供 `check` 聚合。
  - `protect-sandbox`（默认关闭的 opt-in 高危对抗特性）：时钟漂移检测（单调时钟 / 墙钟 / 硬件计时器交叉校验；`wall_slack = 20ms + expected/50`；全零时钟或仅单端硬件计数为 0 视为无效样本返回 `None`；两轮窗口各最多尝试 3 次，全部无法判定返回 `None`；检测到真实时钟异常返回风险；不支持的时钟目标返回 `None`；文档明确未做硬件频率校准的均匀加速盲区），探针同样直接返回 `Option<u64>` 不透明令牌。
  - `protect-vm`（默认关闭的 opt-in 高危对抗特性）：虚拟化 / 模拟执行与 Windows 硬件编码器探针（除 Windows `wmf::check` 会初始化 COM / Media Foundation 并在用户临时目录创建私有临时文件外，其余为独立纯探针），统一返回 `Option<u64>`（`Some(token)` 经 `verify` 校验后 `true` 表示未发现风险、`false` 表示命中；`None` 表示平台 / 特性不支持或无法判定，不得当作通过），不提供权重、评分、阈值或聚合，全部为用户态低权限探测且不链接 libc。包括：
    - x86/x86_64 CPUID hypervisor 签名与 hypervisor 叶自洽性（`hypervisor_signature` / `hypervisor_leaf_consistent`；VBS / Hyper-V 裸机同样命中签名属事实型结果；`bit31=0` 时检查 hidden hypervisor 叶签名；读取 leaf 1 前校验基础最大叶，bit31 置位但 hypervisor 叶无效返回风险/`None` 按规则）、`cpuid_virtual_brand`（10 个大小写不敏感虚拟/模拟器品牌前缀）与 `cpuid_identity_consistent`（厂商/品牌串/VMX-SVM 特性位自洽性，扩大已知 hypervisor 厂商表并裁剪尾部空白/NUL）；
    - x86_64 `BT` 未定义标志行为指纹（`bt_flags`，执行前检查 CPUID LAHF_LM，不支持返回 `None`）：Intel SDM 仅定义 `BT` 的 CF 为所选位、ZF 不受影响，OF/SF/AF/PF 为 undefined；本探针按原生实现保留这些 undefined 位作为行为指纹，存在合规但行为不同的 CPU/模拟器误报边界（文档已勘误，不再声称 SDM 要求保留它们）；仅 x86_64，补充 CF=1 测试；
    - x86_64 x87 语义（`fsin_inf` / `fprem_pc` / `stack_overflow`）：`fsin_inf` 要求 `FSIN(±∞)` / `FCOS(±∞)` 返回 real indefinite + IE=1 + C2=0，`FSQRT(-1)` 仅要求 real indefinite + IE=1（SDM 中 C2 未定义）；`fnstsw` 在 `fstp` 之前读取状态字；执行型探针改用 `FXSAVE64` / `FXRSTOR64` 恢复完整 x87（含 FIP/FDP）、MXCSR、XMM0–15 与异常屏蔽状态（测试比较 `[0..416]` 区域并覆盖 XMM）；`x87_control_word_anomaly` 保留 risk 语义并只读 `FNSTCW`，文档明确 `0x0000` 合法配置误报边界；
    - x86_64 AVX 门控 SIMD 语义（`vex_three_operand` / `vminss_daz`，需 OSXSAVE/AVX 与 XCR0.SSE/AVX 否则返回 `None`，`vminss_daz` 恢复 MXCSR；默认 Unicorn 因 AVX 门控返回 `None`）与 AArch64 LSE 门控语义（`lse_signed_minmax`；`/proc/self/auxv` 固定缓冲有界读取、HWCAP_ATOMICS 门控、指针 provenance 修正）；
    - DMI 固件标识（`dmi_fingerprint`）：Linux/Android 读取 `/sys/class/dmi/id/*`，Windows 解析 SMBIOS（`GetSystemFirmwareTable('RSMB')`）；至少一个关键字段（`sys_vendor` / `product_name` / `bios_vendor` / `bios_version`）成功非空才判定，关键字段读取错误或可能截断返回 `None`，缺失/空按空值，`board_vendor` 为辅助字段（读取错误也保守 `None`）；QEMU 规则覆盖 `board_vendor`/`board_manufacturer` 与 `Standard PC` 大小写不敏感；Windows 第二次读取要求 `written_len == required_len`、Linux 读取缓冲支持 255 字节内容；含云平台精确 DMI 指纹（KVM / OpenStack / oVirt / Google Compute Engine / Alibaba Cloud / DigitalOcean / Amazon EC2；EC2 `.metal` 排除、Google 标识单独不命中；KVM 大小写不敏感、锚定开头）；
    - PCI 虚拟设备（`pci_virtual_device`）：Linux/Android 只读 `/sys/bus/pci/devices/*`（最多 4096 目录项，超限/任一属性读取或解析失败/`0x0000` 或 `0xffff` vendor/device 返回 `None`）；Windows 使用 CfgMgr32 `CM_Get_Device_ID_ListW`（`CM_GETIDLIST_FILTER_PRESENT | CM_GETIDLIST_FILTER_ENUMERATOR`，Filter=`PCI`）枚举当前存在设备，经内部系统 DLL 加载器从系统目录按需加载 `cfgmgr32.dll` 并精确解析导出（不依赖预加载、不搜索 `PATH`/当前目录、不读注册表）；单 NUL 空列表兼容为无虚拟设备（`Some(false)`），其余畸形/API 缺失返回 `None`；
    - 固件 / 平台探针：`arm64_dt_hypervisor` 仅 AArch64 Linux/Android 小端运行真实探针，读取 `/proc/device-tree/hypervisor/compatible` 与 `/proc/device-tree/compatible`（精确虚拟条目、有界读取）；`sysfs_hypervisor_type` 读取 `/sys/hypervisor/type`（缺失/读错误 `None`，内容为空通过、非空风险）；`windows_acpi_hypervisor_vendor` 经 `GetSystemFirmwareTable('ACPI', 'FACP')` 读取 FADT 偏移 268 的 8 字节字段（要求 revision ≥ 6、表长度 ≥ 276 且完整 checksum 为 0、第二次调用长度精确；全 NUL 通过，任意非零字节风险，损坏/读取失败/超限 `None`）；`hypervisor_present` 为 macOS sysctl 探针（同时评估 `kern.hv_vmm_present` 与 `hw.model` 的 `VirtualMac` 前缀，任一风险即风险，两者不可用才 `None`）；
    - `protect-vm` 在不被 `lib-unknown-sys` 支持的架构（如 armv7 / powerpc / powerpc64le）上按 cfg 降级并返回 `None`（可编译）；Windows 设备/DMI/WMF 路径均只使用系统目录中的系统 DLL（`cfgmgr32.dll`/`advapi32.dll`/`iphlpapi.dll` 经 `LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32)` 或绝对 System32 回退按需加载，再以 `GetProcAddress` 精确解析），不搜索 `PATH`/当前目录、不加载第三方库；Windows VEH/PEB/表探针行为需 Windows CI 验证。
    - Windows Media Foundation 硬件 H.264 编码器真实性检测（`detect::vm::wmf::check`，仅 Windows x86/x86_64/aarch64，属 `protect-vm` 特性；`check_hardware_authenticity` 为私有；仅验证枚举到硬件 MFT 且 SinkWriter 输入配置与 `BeginWriting` 成功，不宣称完成真实硬件编码帧验证；缺少硬件编码器/初始化/管线失败编码为 risk，`check()` 永不返回 `None`；使用 Windows 系统熵 `SystemFunction036` 生成随机名，在 `GetTempPathW` 返回的用户 `%TEMP%` 下创建私有随机子目录并以独占方式创建文件，句柄保持到 `Drop` 清理，不再使用共享 `C:\Windows\Temp`；`GetTempPathW` 有长度上限与 `try_reserve`，`MFTEnumEx` 校验 HRESULT/count 上限，清理函数预解析且 COM 接口经 `!Send + !Sync` RAII 守卫释放，`resolve_in_module` 为 `unsafe` 并附 `# Safety`，旧系统回退到 `GetSystemDirectoryW` 绝对 System32 路径而非常规搜索顺序；应在专用阻塞线程执行；Windows WMF 行为需 Windows CI 验证）；`protect-vm` 不再依赖 `lib-unknown-rand` 与 `sys-auto-open`。
- `lib-unknown-protect` 示例与夹具：`examples/report.rs` 分批报告 `detect::dbg` / `detect::sandbox` / `detect::vm` / `detect::hook` 已启用探针，并在 `detect::hook` 表底部保留明确标注的合成 pattern 样本（`synthetic.*` 预期 `risk`）；`tests/hook_smoke.rs` 加强黄金向量形态/框架/歧义断言、ELF/PE/Mach-O 头与 maps/smaps 夹具解析测试、显式基线契约测试。
- `lib-unknown-protect` `protect-vm` 新增 VirtualBox 痕迹独立探针（Windows 用户态只读，均返回 `Option<u64>`，不聚合）：`cpuid_vbox_hypervisor`（`VBoxVBoxVBox` + `Hv#1`）、`windows_acpi_oem_fingerprint`（FACP/DSDT/XSDT/APIC/TPM2/SSDT 原始表校验后匹配 `VBOX  ` 或 `VBOX*`）、`windows_scsi_vbox_device` / `windows_vbox_usb_device`（CfgMgr32 枚举 `SCSI\...VEN_VBOX...` / `USB\VID_80EE&`）、`windows_storage_vbox_ident`（`IOCTL_STORAGE_QUERY_PROPERTY` 匹配 `VBOX HARDDISK` / `VBOX`+`CD-ROM`）、`windows_guest_additions_registry` / `windows_guest_additions_files`（精确服务/安装键与 `System32` 文件）、`windows_mac_oui_virtualbox`（`GetAdaptersAddresses` OUI `08:00:27`）、`windows_vbox_shared_folder`（`VBoxSharedFolderFS`）与 `windows_vbox_ga_iso_label`（`VBox_GAs_` 卷标）；`examples/report.rs` 增加对应结果行。
- `lib-unknown` 门面新增 `protect` 特性转发（映射到 `lib-unknown-protect/protect`，即默认 `protect-dbg`；`protect-sandbox`、`protect-vm` 与 `protect-hook` 需直接依赖子 crate 启用），并在 `alloc` 弱转发中增加 `lib-unknown-protect?/alloc`。

### Changed
- **[BREAKING]** `lib-unknown-protect` 的公开模块路径由 `anti_dbg` / `anti_sandbox` / `anti_vm` 重组为 `detect::dbg` / `detect::sandbox` / `detect::vm`，Cargo 特性名同步由 `protect-anti-dbg` / `protect-anti-sandbox` / `protect-anti-vm` 改为 `protect-dbg` / `protect-sandbox` / `protect-vm`；聚合 `protect = ["protect-dbg"]` 与 `default = ["protect"]` 保持不变，`protect-sandbox` / `protect-vm` 仍为默认关闭且不进入聚合/default 的 opt-in 高危对抗特性；门面 `lib-unknown` 仅经 `protect` 重导出子 crate，`examples/report.rs` 的分组标题、探针名前缀与 `cfg(feature)` 同步更新。
- **[BREAKING]** 清理平台/架构桩探针：`lib-unknown-protect` 的 `dbg`、`sandbox`、`vm` 与 `hook` 平台探针改由目标 OS/架构 `cfg` 条件编译与导出，不再在不受支持的平台编译“总是返回 `None`”的桩函数。具体包括：`dbg` 的 Linux/Android 降级模块删除，`env` 仅在受支持 Unix 导出，Windows `peb_nt_global_flag`/`hardware_breakpoints` 仅 x86_64/x86 与 x86_64；`sandbox::clock_drift` 仅受支持时钟目标；`vm` 的 CPUID/x87/SIMD/BT/LSE/平台固件/设备/Windows/macOS 探针按 OS/架构导出；`hook` 的 `unix`/`linux`/`android`、`macos`、`windows` 模块仅在对应受支持 OS/架构编译（`pattern` 保持全平台）。`examples/hook_report.rs` 合并入 `examples/report.rs`（只保留一个示例文件，`detect::hook` 表底部包含 `synthetic.pattern.*` 行）；`examples/report.rs` 与 `tests/hook_smoke.rs` 仅调用/显示当前 OS/架构已编译的探针；文档与测试同步更新。
- **[BREAKING]** 移除全部跨探针聚合 API 与旧组合入口：`detect::hook::check`、`detect::dbg::check`、`detect::hook::macos::check`、`detect::hook::android::check`、`detect::hook::unix::dbi`、`detect::hook::linux::integrity::prologue` 不再存在，调用方应分别调用独立探针并按需自行组合令牌；`unexpected_libs` 改为必须显式调用 `init_baseline()`（未初始化/已 `reset_baseline()` 返回 `None`），不再在首次调用时隐式建立基线。
- **[BREAKING]** Windows Media Foundation 探针由 `detect::sandbox::wmf` 移至 `detect::vm::wmf`，特性要求由 `protect-sandbox` 改为 `protect-vm`；`protect-vm` 移除 `lib-unknown-rand`（改由 Windows 系统熵生成临时名）与多余 `lib-unknown-sys/sys-auto-open` 依赖，`protect-sandbox` 仅保留 `clock_drift`；`examples/report.rs` 中 WMF 结果行移入 `detect::vm` 表（`detect.vm.wmf.check`）。
- 移除 `scripts/anti-vm` 独立验证目录及 CI 中的 `probe-runner` 检查步骤，探针验证统一改用 `crates/lib-unknown-protect/examples/report.rs`。
- **[BREAKING]** 相对先前 [Unreleased] 快照（`lib-unknown-protect` 尚未发布，本条目仍保留在 [Unreleased] 内）：`lib-unknown-protect` 特性名由 `anti-dbg` / `anti-sandbox` / `anti-vm` 统一调整为 `protect-dbg` / `protect-sandbox` / `protect-vm`，并改为 `default = ["protect"]`、`protect = ["protect-dbg"]`；`protect-sandbox`、`protect-vm` 与 `protect-hook` 保持默认关闭，不进入 `protect` 聚合或 `default`。门面 `lib-unknown` 的 `protect` 映射到 `lib-unknown-protect/protect`（默认 `protect-dbg`），启用另外三项仍需直接依赖子 crate。
- **[BREAKING]** 移除所有 crate 的 `reproducible` Cargo feature 及跨 crate 转发；保留全部库的可复现构建能力，但仅通过设置 `POLY_SEED` 环境变量固定编译期决策，未设置时每次构建随机（不再维护独立的可复现特性开关）。
- 文档同步：根 `README.md` 修正子 crate 数量为 15、删除 `binfmt` 重复行并标明门面 `binfmt` / `sys-auto-open` 默认关闭；`lib-unknown-protect` README 增加探针语义勘误章节（`bt_flags` Intel SDM 勘误、`x87_control_word_anomaly` 合法零控制字误报边界、`clock_drift` 未校准加速盲区、WMF 契约）；`HOOK_PROBES.md` 重写为独立探针语义、边界与验证矩阵；`tests/fixtures/README.md` 移除 DBI 描述并补充解析器夹具说明。

### Fixed
- 修正 `lib-unknown-protect` 的 `alloc` 弱转发为 `lib-unknown-errors?/alloc`（配合 `lib-unknown-rand?/alloc`、`lib-unknown-sys?/alloc`），避免启用 `alloc` 时意外激活未选择的可选依赖。
- 修复 CI 平台/工具链兼容问题：`SYSTEM_INFO` 尺寸断言在 Windows 32 位改为 36 字节（64 位保持 48 字节），同步单 NUL 空 PCI 设备列表测试预期；为 `PathBuf` 补充 `FromStr` 实现并将 `runtime_lock` 内层 `map_or_else` 改为 `map_or`，兼容 Rust stable 新 Clippy lint；将 `maps`/`smaps` 测试与夹具地址调整为 32 位可表示范围，避免 i686 解析失败。
- 修复 Windows VM 探针：`pci_virtual_device` 在全新进程中因 `cfgmgr32.dll` 未预加载返回 `None` 的漏检（新增系统 DLL 加载器与独立进程回归测试）；`dmi_fingerprint` 扩展 Type 1 Serial（`VirtualBox-`）、Type 2 板卡 `Oracle Corporation`+`VirtualBox` 与 Type 11 `vboxVer_`/`vboxRev_` 严格组合；`hypervisor_signature` 文档统一为 bit31 置位即按风险编码；补充 ACPI 4.0 rev4/244 字节无字段返回 `None` 的回归测试。
- 修复 `lib-unknown-protect` 在 MSRV 1.92 与严格 Clippy 检查下的问题（含 `undocumented_unsafe_blocks` 逐块 `// SAFETY:`、公开接口文档与 `# Safety` 契约），并同步 README 示例为显式 `fn main()` / 空 fallback 与新特性名。
- Linux/Android `detect::hook` 修复与加固：
  - `unix::procfs` 修正有界读取在恰好等于上限时的截断判定，所有读取限制 EINTR 重试次数，文件读取使用 `O_NOFOLLOW` + `fstat` 身份校验并通过 `/proc/self/mem` 读取进程内存；`maps` / `fd` 核心视图失败、畸形或超条目/字节上限统一编码为风险，单条辅助错误不丢失已检查结论。
  - `linux::smaps` 仅豁免精确 JIT 名单与 `[vdso]`/`[vsyscall]`，自身可执行文件豁免绑定唯一 `(dev_major, dev_minor, inode)`；`linux::integrity` 绑定磁盘/映射身份、最后 4 个 libc 符号必须全部可解析、正确归一化 `endbr64`/`endbr32`、XOM/超预算按风险处理、修正真实 ABI 类型并加 RAII guard；`linux::got` 修正 IFUNC（不可判定）、精确 PLT lazy stub（需 `!bind_now`）、REL/RELR/IRELATIVE 与 Android 打包重定位、4/8 字节 word、dev+inode 允许模块集合、槽位/模块/字节预算、stripped ELF 返回 `None`、核心 maps 失败风险。
  - `android::plt` 定义源改为全部模块、绑定路径与 dev/inode、版本不一致不可判定、每槽错误不丢弃整个模块、精确 lazy stub、预算截断风险并在 btrfs 设备号不一致时安全返回 `None`；`android::maps` 收紧 Dalvik/JIT 精确名单、memfd/deleted 需可执行、关键词优先于 JIT 豁免、拒绝空区间并补充解析/分类夹具测试；`lib-unknown-binfmt` 补齐 `DT_ANDROID_REL/RELA/RELR` 与 lazy PLT 候选解析。
- Windows `detect::hook` 修复与加固：
  - `windows::exports` 基线路径限定为受信任系统目录绝对路径、校验导出入口位于可执行节、修正导出/模块/总比较预算截断风险、修复跳过/不可用区分与 `ScanState` 收尾；`windows::tables` 导出数/目录/模块/导入表设置保守上限，导出查找改为 Found/Absent/Unavailable 三态，EAT/IAT 按 `ScanState` 收尾，WOW64 改为精确名单，导出表缓存按模块 base 隔离并限制头部 RVA 映射；`windows::memory` 收紧 JIT 宿主精确名单（移除宽泛 fragments、RWX 永不豁免）、`MEM_MAPPED` 可执行可疑、完整 `GetSystemInfo` 边界遍历并将截断编码为风险、全可执行节 diff 取消整段目录豁免并只豁免精确重定位/GuardCF 范围、虚拟尾按零填充比较且未知 HotPatch/CHPE/DynamicValueReloc 不可判定；`windows::pe` 修正 `resolve_win_fn` 安全契约与 PE 大小/头边界。
- 反调试与 pattern 修复：
  - `detect::dbg` Linux/Android 扫描全部线程的 `TracerPid` 与 `wchan` 并检查 `ptrace_stop`，核心 `/proc` 文件不可读/畸形编码为风险，`thread_count` 要求为 1，`ptrace_traceme` 增加有界超时/回收；修正 `ptrace` 读取注释与 `env()` 平台文档/cfg。Windows 修复 `debug_object` 句柄关闭时机、VEH RAII 卸载与线程归属校验、`context_flags` 校验顺序、`hardware_breakpoints` probe 重写，API 改为可重试缓存且使用 `resolve_now`。
  - `detect::hook::pattern` 限制 x86 `4C 8B D1` 前缀递归为 4 次、修复 `PUSH imm32; RET` 在 x86_64 的符号扩展、拒绝截断的 Frida 16B 模板、修正 ARM64 BR/RET 编码魔数与 Thumb `LDR.W PC` 偏移/长度校验、trampoline 支持 E9/EB/FF25/68 imm32 C3/subhook 并检查边界、框架全信号收集与冲突/FF25 同形歧义保守处理、`classify_auto` 多架构歧义返回 `Unknown`、修正 Padding 置信度与 hot-patch 窗口边界；补充前缀/截断/REX/push 符号/框架歧义/Thumb 回归测试。
- VM / 沙箱 / WMF 修复与加固：
  - CPUID 修复基础最大叶门控、大小写不敏感品牌/厂商匹配、bit31 置位但 hypervisor 叶无效时按风险处理、扩大品牌与已知厂商名单；固件 DMI 修复字段截断/错误边界（linux `read_field` 缓冲与 `board_vendor` 错误、Windows `written_len`）、QEMU/KVM 规则与 Windows 测试同步；ACPI FADT 校验 revision ≥ 6 与 checksum 及完整读取长度；PCI 修复 Windows `resolve_now`、单 NUL 空列表与 Linux 0/ffff 及条目上限；macOS 改为同时评估两个信号并将虚拟机型改为前缀匹配。
  - x87 探针在 `fstp` 前读取 `fnstsw`，并扩展恢复测试至完整 `FXSAVE64` XMM 区域；AArch64 auxv 改为固定缓冲读取与指针 provenance 修正；`insn_bt`、`insn_x87`、`insn_simd`、`windows dbg` 的契约测试与原生/模拟器期望矩阵拆分为 `#[ignore]` 原生测试。
  - WMF 改用系统熵与用户临时目录私有随机子目录/独占文件并保持句柄到清理，修复临时路径/枚举结果上限、COM 接口 RAII 与 `!Send + !Sync` 标记、预解析清理函数、`resolve_in_module` 的 `unsafe` 安全契约和系统目录绝对路径回退；补齐 `resolve_in_module` 调用点 `SAFETY` 注释。
  - `clock_drift` 修复全零时钟与单端硬件计数为零的无效样本处理、窗口评估失败重试、墙钟容差改为 `20ms + expected/50`，并修正文档中的两轮重试/最坏阻塞时间与加速盲区说明；补充全零时钟与容差公式单测。
  - 扩充回归测试：`ScanState` 收尾矩阵、maps/smaps 夹具解析、`FXSAVE` 完整恢复、XOM/模块与映射预算、SMAPS 自路径 dev+inode 歧义、显式基线未初始化返回 `None`、ACPI revision/checksum、CPUID/设备/DMI 边界、pattern 前缀递归/截断/REX/push 符号等。
- `lib-unknown-protect/tests/fixtures` 接入共享解析器断言：ELF 头需补程序头才完整解析、PE/Mach-O 头字段、maps/smaps 夹具正负样本与 Android 解析器分类均在测试中真实执行。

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
- 修正 `resolve` 文档中遗留的“32 槽位 LRU 缓存”描述，与实际默认 48 槽位（`sys-cache-{48,64,96,128}`）保持一致。

---

## [0.7.2] - 2026-12-09

### Added
- `lib-unknown-sys` 新增 `sys-auto-open` 特性并默认启用：`resolve` 未命中已加载模块时，仅枚举系统库目录（Linux/Android `/lib*`、`/usr/lib*`、Multiarch、Android 分区/APEX；Windows System32/SysWOW64；macOS `/usr/lib` 与 Apple 系统目录），先对候选文件做 ELF `.dynsym` / Mach-O Export Trie / PE 导出表只读预筛选，只有确实导出目标名称的库才 `dlopen` / `LoadLibraryW`。失败 `dlclose`/`FreeLibrary`，成功保持加载；不读取 `LD_LIBRARY_PATH`、`DYLD_*`、`PATH` 或工作目录。
- `lib-unknown-sys` 新增公开 `resolve_now`：与旧 `resolve` 语义一致，仅查已加载模块；关闭 `sys-auto-open` 时 `resolve` 直接转发到它。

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
- 根 `Cargo.toml` 新增 `[workspace.lints]` 并在全部 14 个子 crate 中启用 `workspace = true`，强制检查 `missing_docs`、`broken_intra_doc_links`、`undocumented_unsafe_blocks`、`missing_safety_doc`、`missing_errors_doc` 与 `missing_panics_doc`。
- 为全部 13 个子 crate 补齐并统一了独立 `README.md`、Cargo 元数据（`readme` / `documentation`）与 `#![doc = include_str!("../README.md")]` + `#![cfg_attr(docsrs, feature(doc_cfg))]` 绑定。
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

## [0.4.0] - 2026-11-12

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
- **[BREAKING]** `SplitMix64::next` 不再是 `const fn`（改用共享的 `mix64` 实现），
  依赖 const 求值的下游代码需调整。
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
- **[BREAKING]** 移除 `SplitMix64::next` 的 `const` 能力。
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

### Deprecated
-

### Removed
-

### Fixed
- 修复 `wasm32-wasip1` + `rand-seed` 构建失败（`wasi 0.14` 已移除
  `clock_time_get` / `CLOCKID_MONOTONIC`）。
- 修复 `encoding` 在 `no_std + alloc` 下缺少 `vec!` 宏导入导致的构建失败。
- 修复 rustdoc 文档构建告警：统一 `errors` / `types` / `sys::unix::syscall`
  的 intra-doc 链接在 stable 与 nightly 下的解析方式，并避免关闭 `alloc` 时
  `String` 链接失效。

### Security
-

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

[Unreleased]: https://github.com/AlbusPhos/lib-unknown/compare/v0.9.1...HEAD
[0.9.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/AlbusPhos/lib-unknown/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/AlbusPhos/lib-unknown/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/AlbusPhos/lib-unknown/compare/v0.7.2...v0.7.2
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
