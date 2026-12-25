# `detect::hook` 探针说明

`protect-hook` 是默认关闭的 opt-in 特性，提供进程内、只读的 hook / 完整性独立探针。所有令牌型探针返回 `Option<u64>`：`Some(token)` 经 `lib_unknown_opaque::verify` 校验后：

- `Ok((true, _))`：检查通过，未发现风险；
- `Ok((false, _))`：命中风险，或**核心进程视图**被截断 / 畸形 / 缺失 / 扫描预算耗尽；
- `Err(_)`：令牌损坏或被篡改，应按 fail-closed 处理；
- `None`：平台不支持、权限不足、单个辅助模块不可读 / 版本漂移 / 解析失败 / 未知符号，或缺少足够证据，**不得当作通过**。

本模块**不提供跨探针聚合、评分或策略入口**；调用方按需分别调用独立探针，需要组合时自行使用 `lib_unknown_opaque::token_and` 等原语。

## 公共约定

- **只读**：不修改内存权限、不写内存、不安装信号 / VEH 处理器、不恢复 hook、不加载第三方库。
- **不 panic**：所有公开探针与纯逻辑函数对空、截断、畸形输入均返回 `None` / 默认 `PatchInfo`。
- **有界读取**：`/proc` 视图、模块文件、导出/导入表、重定位表均设硬上限；核心视图或扫描预算截断统一编码为风险令牌（`Some(false)`）。
- **辅助数据缺失语义**：单个模块缺失、版本门控不匹配、磁盘读取/解析失败、未知符号或跨模块归属歧义返回 `None`，不强行判风险。
- **身份绑定**：涉及磁盘基线的探针要求文件与映射的 `(dev_major, dev_minor, inode)` 一致（Linux/Android）或 PE 版本门控一致（Windows）；不一致按不可判定处理。
- **纯逻辑 API**（`pattern` 模块与各模块导出的 `parse_*` / `classify_*` / `validate_*` 辅助函数）不返回令牌，不执行系统调用。
- ELF / PE / Mach-O 解析统一使用 `lib-unknown-binfmt`。

## 探针目录

| 模块 | 探针 / 公开函数 | 平台 | 检测内容 |
|:-----|:----------------|:-----|:---------|
| `pattern` | `classify_patch`、`classify_patch_at`、`classify_patch_window`、`classify_patch_window_at`、`decode_arm64`、`match_framework` | 全平台（纯逻辑） | 入口 patch 形态分类、hot-patch 窗口、ARM64 解码、框架二级证据匹配 |
| `unix::maps` | `maps`、`maps_suspicious`、`anonymous_rwx`、`unexpected_libs`、`init_baseline`、`reset_baseline` | Linux / Android（其它平台 `None`） | `/proc/self/maps` 可疑映射、匿名 RWX、显式基线差集 |
| `unix::fd` | `fd` | Linux / Android 受支持架构 | `/proc/self/fd` 注入 / hook 库残留 |
| `linux::integrity` | `prologue_self`、`prologue_libs`、`text_integrity` | Linux / Android 受支持架构 | 函数序言与全可执行 `PT_LOAD` 段磁盘↔内存比对 |
| `linux::smaps` | `page_private` | Linux / Android | 可执行映射私有脏页 / 匿名页 / RWX 残留 |
| `linux::got` | `got` | Linux / Android 受支持架构 | ELF GOT/PLT 槽重定向与符号归属校验 |
| `android` | `named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy` | Linux / Android | 命名页、maps 特征、Android PLT/GOT 三重校验 |
| `macos` | `text_permissions`、`dyld_images`、`csops_status` | macOS x86_64 / aarch64 | `__TEXT` 权限、dyld 镜像路径、`csops` 状态 |
| `windows::exports` | `ntdll_stubs`、`export_prologue`、`dbg_api_integrity` | Windows | ntdll stub / 系统 DLL 导出 / 固定调试 API 序言 |
| `windows::tables` | `eat`、`iat` | Windows | 内存 EAT 对磁盘、IAT 槽对期望导出 |
| `windows::memory` | `private_exec_pages`、`text_integrity` | Windows | 私有可执行页、全可执行节磁盘↔内存 diff |

## `pattern`（纯逻辑）

- `classify_patch` 把输入窗口视为地址 0；`classify_patch_at` 按基址绝对化相对目标。识别形态：`Rel32Jump`（`E9`）、`Rel8Jump`（`EB`）、`RipIndirectJump`/`RipIndirectCall`（`FF 25`/`FF 15`）、`AbsRegJump`（`MOV imm` + `JMP reg`）、`PushRet`（`68 imm32 C3`）、`Int3`、`HotPatch`（`EB F9` / 窗口入口上方 `E9`）、`SubhookJmp64`、`PolyHookInplace`、`PolyHookShort`、`FridaGumFull`、`SafetyHookFf`；无法识别为 `Unknown`，空输入为 `None`（形态）。
- `classify_x86_at` 最多剥离 4 个 `4C 8B D1` 前缀，超过后整体返回 `Unknown`；x86_64 `PUSH imm32; RET` 按 `i32` 符号扩展（x86 32 位为零扩展的 `u32`）。
- `decode_arm64` 识别 `LDR X16/X17,#8 + BR/RET`（需至少 16 字节才能读取尾部 abs64；8 字节前缀返回 `AbsRegJump`、`patch_len=8`、`target=None`）、`ADRP X16/X17 + ADD Xn + BR Xn`、`B imm26`、`BRK`。AArch32 识别 `LDR PC,[PC,#-4]`、`B imm24` 与断点；Thumb 识别 `LDR.W PC,[PC,#imm]`（字面量偏移须 ≥4、4 对齐且在窗口内）、`B`、`B.W`。
- `classify_patch_window` / `classify_patch_window_at` 识别入口上方 5 字节 `E9` + 入口 `EB F9` 的 hot-patch 布局（`patch_len=7`，入口上方不足 5 字节或缺少入口后 2 字节时退化为普通分类）。
- `match_framework` 采用保守二级证据：唯一模板（subhook 14B、frida-gum 16B、PolyHook short/inplace、Dobby closure）高置信定名；`FF 25 00..00 <abs64>` 同时匹配 SafetyHook 与 MinHook relay，缺少 `minhook_slot` 上下文时为歧义（`framework=None`，`confidence=Medium`），仅在 `minhook_slot=true` 时归为 MinHook；命名页（bytehook / shadowhook）、区域头（`Rrtd`/`Dtr!`）、填充（连续 `CC` ≥4 高置信、1–3 中置信；多字节 NOP ≥4 高置信、2–3 中置信；单 NOP 或已知框架提示见实现）可补充证据；多个不同信号同时出现时返回 `framework=None`，不强行定名。`Arch::Unknown` 自动探测时仅唯一命中一个架构才采用，多架构同时匹配返回 `Unknown`。
- 跳转链深度、环检测与 trampoline 回跳验证为 `pub(crate)` 内部实现，不直接暴露；递归/链解析有深度上限且返回 `truncated` 标志。

## `unix`（Linux / Android）

### `unix::maps`

- 严格解析 `/proc/self/maps`：空行跳过；任一非空行字段缺失、非法（地址范围、权限、设备号、inode）或没有有效映射时解析失败。读取上限 **512 KiB**；达到上限未到 EOF 视为截断。
- 核心视图不可读/畸形/超限时，在受支持的 Linux / Android 架构上返回风险令牌（`Some(false)`）；其它平台与架构返回 `None`。
- `maps` / `maps_suspicious`（行为别名）：风险条件包括 basename 命中注入/hook 关键词（`frida*`、`gadget.so`、`linjector`、`memfd:frida`、`gum-js`、`xposed`/`lsposed`/`edxposed`、`magisk`/`riru`/`zygisk`、`sandhook`、`xhook`、`substrate`、`qemu`、`valgrind`，ASCII 大小写不敏感，按 basename 匹配）、Android 命名页（bytehook / shadowhook 精确名单）、可执行 `memfd:`（`memfd:jit-cache` 仅私有 `rwxp` 且大小严格超过 8 MiB 判可疑）、可执行 `(deleted)` 文件映射。`maps` 不把单纯匿名 RWX 归入 `maps`（由 `anonymous_rwx` 单独暴露）。
- `anonymous_rwx`：命中非 JIT 豁免的匿名私有 `rwxp` 映射（`[anon:dalvik-jit-code-cache]`、`[anon:dalvik-zygote-jit-code-cache]` 等精确名单除外；非精确 `[anon:dalvik-*]` 前缀不豁免）。
- `init_baseline` / `reset_baseline` / `unexpected_libs`：基线必须显式初始化；未初始化或已 reset 时 `unexpected_libs()` 返回 `None`。基线采集当前可执行、非匿名、非 `memfd:` 的文件映射路径并排序去重；`unexpected_libs` 报告基线之外的新模块。重复 `init_baseline` 覆盖旧基线；锁竞争返回 `None`。
- 已知边界：关键词可能对合法第三方库路径误报；进程在读取后修改 maps 存在 TOCTOU；`unexpected_libs` 仅看 exec 映射路径，不校验磁盘内容。

### `unix::fd`

- 枚举 `/proc/self/fd`（上限 **65,536** 条，单 fd 路径缓冲 64 B，符号链接目标缓冲 1024 B）。核心目录打开/枚举失败、条目名非十进制或超限、路径拼接异常编码为风险（`Some(false)`）。
- 仅匹配 basename 中明确关键词（`frida` 系列、`gadget`、`linjector`、`memfd:frida`、`gum-js`、`xposed`、`magisk`、`zygisk`、`substrate` 等，ASCII 大小写不敏感，支持 ` (deleted)` 后缀）；普通 `socket:`、`pipe:`、`anon_inode:`、`/dev/null` 与目录名含关键词的路径不命中。
- 单个 fd 在枚举后消失（`ENOENT`）跳过；其它 `readlink` 失败或目标被截断记为不可判定：若其它 fd 无风险则返回 `None`，不会给通过令牌。`EINTR` 最多重试 16 次。非 Linux/Android 或不受支持的架构返回 `None`。

## `linux` / `android`

### `linux::integrity`

- `prologue_self`：把自身哨兵函数入口 32 字节与磁盘映像对应偏移比较；核心 `/proc/self/maps` 失败直接风险（`Some(false)`）；映射/磁盘身份不一致（dev+inode）、权限不足、不可读或解析失败返回 `None`。比较前剥离可选 `endbr64` / `endbr32`，若两侧都有但类型不同视为不一致。
- `prologue_libs`：分别解析 `write`、`read`、`open`、`close` 四个 libc 符号并比较序言；**4 个全部必须可解析且可比较**，任一不可判定返回 `None`；任一不匹配返回风险；核心 maps 失败风险。
- `text_integrity`：扫描全部可执行、可读的文件型映射，按模块对每个可执行 `PT_LOAD` 段做磁盘↔内存比对（单块 64 KiB），屏蔽 ELF 重定位目标字节（`relocation_ranges`），校验文件与映射身份一致，忽略磁盘尾部未映射的零填充。预算：最多 **256** 个模块、每模块 **512** 个映射、单文件 **128 MiB**、总比较 **64 MiB**；超过或出现可执行不可读（`--xp` / XOM）文件映射、Android 打包重定位、无法确定加载基址/重定位表时按风险或不可判定处理（超预算风险，模块辅助解析失败 `None`）。至少比较一个模块且无不可判定项才返回通过。
- 已知边界：电磁 / 运行时生成的合法代码写入可执行文件映射会命中；btrfs 等映射设备号与 stat 设备号不一致时按强身份绑定返回 `None`（`#[ignore]` 原生期望测试以 `.is_ok()` 契约优先）。

### `linux::smaps`（`page_private`）

- 通过 `/proc/self/smaps` 解析（上限 **4 MiB**）检查可执行映射：可写可执行、可执行页含 `Anonymous > 0` 或 `Private_Dirty > 0` 视为风险（CoW / 瞬态 patch 残留），但精确 JIT 名单（`[anon:dalvik-jit-code-cache]`、`[anon:dalvik-zygote-jit-code-cache]`、`/memfd:jit-cache`）与 `[vdso]`/`[vsyscall]` 按规则豁免；自身可执行文件映射的私有脏页仅在路径与 **唯一 (dev_major, dev_minor, inode)** 身份匹配时豁免，同路径出现多个不同身份则禁用豁免。`.data` 等非可执行页的私有脏页不报。
- 核心 `/proc/self/smaps` 读取失败、截断或解析失败返回风险（`Some(false)`）；`self_exe` 读不到只关闭自身路径豁免，不影响判定。`Shared_Dirty` 已记录但**不参与**风险判断（共享库共享脏页常见且来源不可归因，避免误报）；非 Linux/Android 返回 `None`。
- 已知边界：瞬态 patch 若已完成 CoW 且未留私有脏页可能漏报；读取窗口与目标进程行为存在竞态。

### `linux::got`（`got`）

- 基于 `lib-unknown-binfmt` 解析当前进程可执行文件模块的 `DT_JMPREL`/`DT_RELA`/`DT_REL`/`DT_RELR` 与 GOT 槽，读取槽值通过 `/proc/self/mem`（避免并发 unmap 触发崩溃），按符号自解地址、`PT_LOAD` 归属（含 BSS 尾部）、目标模块可执行映射与跨模块槽一致性分类：
  - `Clean`：自解匹配或目标模块符号解析一致；
  - `LazyBinding`：仅当 `!bind_now` 且槽值精确等于该重定位对应的 PLT stub（`lazy_plt_target_candidates`）；stripped ELF 无法建立精确 PLT 映射时记 `lazy_unverifiable`，不把未解析懒绑定判风险；
  - `WeakUnresolved`：弱符号 0 值或未解析懒绑定；
  - `Inconclusive`：IFUNC（符号或目标 IFUNC）、IRELATIVE、弱符号/版本化符号的不匹配、未知/歧义归属、打包重定位（`DT_ANDROID_REL/RELA/RELR`）等；
  - `Risk`：可执行目标落在匿名 / 私有 RWX / memfd / deleted / 未映射等风险映射、自解不匹配、目标模块符号解析不匹配等。
- 允许模块默认由当前普通文件映射构造，按 **路径 + (dev_major, dev_minor, inode)** 强绑定；`deleted`、`memfd:`、inode=0 与匿名映射不在允许集合内。单文件 128 MiB、模块上限 128、总 ELF 读取 256 MiB、GOT 槽上限 262,144；超预算或扫描截断编码为风险。
- 最终判定：有风险或截断 → `Some(false)`；存在任何 `Inconclusive`、无槽位、无可解析模块或 clean 为 0 → `None`；否则通过。核心 `/proc/self/maps` 读取失败视为风险（`Some(false)`）。非 Linux/Android 或不受支持架构返回 `None`。
- 已知边界：IFUNC/版本化符号与 stripped 二进制只能返回 `None`；GOT 槽与磁盘节区合法写入可能产生 `Inconclusive`；`/proc/self/mem` 与 `/proc/self/maps` 的读取存在时序窗口。

### `android`

- `named_pages`：检查 ByteHook / ShadowHook 精确命名匿名页（`[anon:bytehook-plt-trampolines]`、`[anon:bytehook-stack]`、`[anon:shadowhook-enter]`、`[anon:shadowhook-hub-trampo]`、`[anon:shadowhook-hub-stack]`、`[anon:shadowhook-island]`，兼容无 `anon:` 前缀与 ` (deleted)`）；核心 `/proc/self/maps` 不可读/畸形/超限在受支持 Linux/Android 架构上返回风险，其它平台 `None`。
- `maps_features`：在解析 maps 后检查关键词（basename 匹配 20+ 框架名，含 `bytehook`/`shadowhook`/`dobby`/`sandhook`/`xhook`）、匿名 RWX、`memfd:`、`(deleted)` 可执行文件与命名页。规则优先级：已知框架关键词优先于 JIT 豁免；仅精确 ART/Dalvik JIT 匿名名与 `memfd:jit-cache`（≤8 MiB 或非私有 rwxp 时豁免，r-xp `jit-cache` 不报）豁免；普通 `memfd:` 仅可执行映射报风险；`(deleted)` 仅可执行映射报风险；`/dev/ashmem`、`/dev/zero` 与 `[anon:...]` 按匿名规则处理；自身可执行路径（忽略 `(deleted)`）豁免。核心失败风险编码同 `named_pages`。`parse_maps`、`classify_maps_region`、`has_maps_features`、`named_page_of`、`has_named_pages` 可单独使用。
- `plt_got` / `plt_got_with_policy(policy)`：默认 `AppAndThirdPartyOnly` 仅检查 app 与第三方路径模块，避免平台 linker namespace 合法解析差异误报；`All` 检查全部有路径模块。定义源来自全部可执行模块（不受观察策略限制），按路径 + dev/inode 校验身份，跨模块槽一致、DT_SYMTAB 自解对照与目标归属三重校验。单个槽错误不丢弃整个模块；版本不一致/解析失败/无候选为不可判定（`None`），候选或定义模块/文件/字节预算截断（64 候选、128 定义模块、单文件 32 MiB、总 256 MiB）与核心 maps 失败编码为风险。`parse_*` 辅助函数支持 `DPtrSemantics`、`ModuleNamespace`、`Normalize` 等纯逻辑测试。不做 ART/Java 层检测。

## `macos`

- `text_permissions`：解析自身主镜像（`_dyld_get_image_header(0)`）Mach-O 头，静态校验 `__TEXT` 与可选 `__TEXT_EXEC` 段为 `R+X`（不可写），再通过 `mach_vm_region`（`VM_REGION_BASIC_INFO_64`）按 slide 查询运行时实际保护，要求 `READ|EXECUTE` 且无 `WRITE`；任一查询失败/符号缺失返回 `None`，权限异常返回风险。非 macOS 返回 `None`。
- `dyld_images`：枚举 `_dyld_image_count`（上限 8192，单路径 4096 B），跳过主镜像（index 0）路径，按绝对路径、临时目录前缀（`/tmp/`、`/private/tmp/`、`/var/tmp/`、`/private/var/tmp/`、`/dev/fd/`）与框架关键词（`frida`、`gadget`、`dobby`、`substrate`、`substitute`、`cycript`、`libhooker`、`ellekit`、`tweak`、`inject`、`memfd`、`shadowhook`、`bytehook`，大小写不敏感）判定可疑路径；工具链/路径读取失败或未知数量超限返回 `None`，命中返回风险。
- `csops_status`：读取 `csops(CS_OPS_STATUS)`（优先裸系统调用 169，失败回退 `resolve_now` 的 libSystem `csops`）；未置 `CS_VALID` 或置位 `CS_DEBUGGED` 判风险，`CS_ADHOC` 本身不判风险。查询失败返回 `None`。
- 已知边界：`dyld_images` 是路径关键词启发式，可能漏报改名注入或对自定义目录合法库误报；`csops` 仅反映状态标志，不验证 CodeDirectory 页哈希；非 macOS 全部 `None`。

## `windows`

Windows 探针仅 Windows 编译真实实现，非 Windows 返回 `None`。模块枚举上限 **1024**、路径/宽字符串上限等由 `pe.rs` 约束；受信任系统路径仅接受绝对本机盘符或 `\SystemRoot\` 下的 `System32` / `SysWOW64` / `WinSxS`，拒绝 UNC、相对路径、`..` 与正斜杠。

### `windows::exports`

- 公共前缀 `PROLOGUE_LEN = 24` 字节，比较前屏蔽 PE 基址重定位字节；差异结合 `pattern::classify_patch` 分类形态，任何非 clean 差异均判风险（`true` 仅在全部比较一致时返回）。
- `ntdll_stubs`：仅在受信任系统路径的 `ntdll.dll` 上比较 `Nt*`/`Zw*` 导出序言（同一 RVA 去重，最多 **8192** 个）；模块缺失/路径不受信任/磁盘读取或解析失败/磁盘与内存基线不匹配返回 `None`；无比较对象 `None`；预算截断风险。
- `export_prologue`：最多 **64** 个受信任系统 DLL、每模块最多 **2048** 个、总计最多 **8192** 个可执行非转发导出；模块枚举失败风险；不匹配风险；任何模块磁盘/基线/序言不可判定返回 `None`（无风险且至少比较一次才通过）；预算截断风险。
- `dbg_api_integrity`：固定清单 `ntdll.dll`（调试/进程查询 API）、`kernel32.dll`、`kernelbase.dll` 的序言；目标模块或导出缺失/转发/磁盘基线不一致/读取失败返回 `None`；发现差异风险。`export_by_name` 大小写精确，`module_matches_name` 大小写不敏感去 `.dll`。
- 已知边界：磁盘 DLL 与内存模块的版本必须一致（`version_gate_matches`）；热补丁 / 合法 loader 写入若改变入口字节仍可能命中。

### `windows::tables`

- `eat`：逐模块把内存 PE 头/导出目录与磁盘文件比较（版本门控一致）；内存缺失而磁盘存在或反之、导出目录地址/大小变化、内存导出表解析失败、顺序/别名/转发器/函数 RVA 差异等判风险；模块磁盘文件/导出表不可读或版本漂移记不可判定；核心模块枚举失败/空列表 → 风险；模块数上限 **256**、导出数上限 **65,536**、导出目录上限 8 MiB、转发器深度 8；超限截断风险。无风险但存在不可判定或无检查对象 → `None`。
- `iat`：逐模块读取磁盘导入表与 IAT 槽，期望地址**来自内存 EAT**（`LoadedExports` 按模块 base 缓存，并对 ApiSet/转发器递归查找，深度上限 8）。延迟加载 IAT 槽与 **WOW64 精确名单**（仅在 WOW64 进程中且源模块/导入模块都在名单内）豁免；API set 多候选歧义/未知符号记不可判定，IAT 槽读取失败未知；槽值既非期望地址也非合法豁免判风险。模块枚举失败/空/超过 **256**、导入表解析截断 → 风险；验证数 0 或存在 unknown/不可判定 → `None`；否则通过。注意：**期望地址仍以内存 EAT 为锚点**，若攻击者同步篡改内存 EAT 与 IAT，单独的 `iat` 无法发现；建议同时运行 `eat`。`iat` 不跟随内存 EAT 到磁盘（`eat` 才绑定磁盘基线）。

### `windows::memory`

- `private_exec_pages`：从 `GetSystemInfo` 的应用地址范围起用 `VirtualQuery` 遍历（最大 **1,000,000** 区域；查询失败/零大小/迭代异常 → `truncated=true` 风险；遍历未成功查询任何区域或 API 解析失败返回 `None`）。已提交可执行区域分类：`MEM_PRIVATE` 的 RX 在**已知 JIT 宿主**（精确模块名单：`clr.dll`、`coreclr.dll`、`mscorwks.dll`、`mscorjit.dll`、`clrjit.dll`、`mono-2.0-sgen.dll`、`mono-2.0-bdwgc.dll`、`v8.dll`、`node.exe`/`node.dll`/`libnode.dll`、`chrome.dll`/`chrome.exe`、`msedge.dll`/`msedge.exe`、`firefox.exe`、`xul.dll`、`electron.exe`、`libcef.dll`、`jscript9.dll`、`chakra.dll`、`chakracore.dll`）中且大小 ≥ 64 KiB 时豁免，**RWX 永不豁免**；`MEM_MAPPED` 可执行为可疑；`MEM_IMAGE` 仅 RWX 可疑。解析失败返回 `None`，有可疑区域或截断风险。
- `text_integrity`：逐模块比较全部可执行节（`IMAGE_SCN_MEM_EXECUTE`）的磁盘原始数据与内存，`VirtualSize > SizeOfRawData` 的尾部按零填充比较；不以节名跳过任何可执行节。屏蔽精确 RVA 范围：基址重定位目标与 GuardCF 函数表（VA→RVA）；LoadConfig 指示 HotPatch/CHPE/DynamicValueReloc 但无法精确展开时该模块不可判定；无重定位但实际加载基址 ≠ 首选基址不可判定。版本门控、磁盘/内存头/节读取或解析失败 → 不可判定；有差异风险；模块上限 **128**、总可执行字节 **64 MiB**、单模块重定位上限 16 MiB / **262,144** 条目，超限截断风险。模块枚举失败/空列表 → 风险；无检查对象或存在不可判定 → `None`。
- 已知边界：`private_exec_pages` 依赖已知 JIT 宿主名单，自研 JIT 的 RX 页会报风险；`text_integrity` 对非 PE 可执行节、运行时自修改代码与无法映射的 loader 改写可能误报；`eat`/`iat` 与 `text_integrity` 之间不共享快照，存在竞态窗口。

## 验证矩阵

| 环境 / 目标 | 验证状态 | 说明 |
|:------------|:---------|:-----|
| Linux x86_64 | 单元测试 + 集成冒烟 + 本地运行 `examples/report.rs` / `examples/hook_report.rs` | 已覆盖解析器夹具、身份绑定、预算/截断、GOT IFUNC/lazy、模式分类黄金向量与 `ScanState` 契约；`got`/`prologue*`/`text_integrity` 在本机 btrfs 设备号不一致时返回 `None`（测试按“若可判定则必须通过”断言） |
| Linux 原生期望矩阵 | `#[ignore]` 或环境门控测试 | `vm::insn_x87`、`vm::insn_simd`、`vm::insn_aarch64` 的原生通过性测试需真机 CPU 特性（使用 `cargo test -p lib-unknown-protect --all-features -- --ignored` 手动运行）；`dbg::windows` 需干净原生 Windows |
| Android | 交叉编译检查（如 `aarch64-linux-android`）+ 纯逻辑单测 | 运行期 maps / 命名页 / PLT-GOT 需 Android 真机或模拟器验证 |
| macOS | 交叉编译检查（`x86_64-apple-darwin` / `aarch64-apple-darwin`）+ 纯逻辑单测 | `__TEXT`/runtime `mach_vm_region`、dyld、csops 需 macOS CI 或真机验证 |
| Windows | 交叉编译检查（`x86_64-pc-windows-gnu` 等）+ 纯逻辑单测 | 导出/EAT/IAT/内存/`text_integrity` 与 WMF 需 Windows CI 或真机验证 |
| `wasm32` / `none` 等裸目标 | 交叉 `cargo check` | hook 系统探针返回 `None` 或按 cfg 编译 |
| 特性组合 | 默认（`protect-dbg`）、`protect-sandbox`、`protect-vm`、`protect-hook` 单独启用检查 | `protect-hook` 本身总是启用 `alloc` 与 `binfmt` 对应格式解析 |

常用本地命令：

```bash
# 全部特性单测、集成测试与 doctest
cargo test -p lib-unknown-protect --all-features --locked
# 手动运行原生 / 模拟器期望矩阵（需满足测试注释的宿主条件）
cargo test -p lib-unknown-protect --all-features --locked -- --ignored
# 示例（hook_report 底部 synthetic.* 为合成样本，预期 risk）
cargo run -p lib-unknown-protect --example hook_report --features protect-hook
cargo run -p lib-unknown-protect --example report --all-features
```

## 已知残余边界汇总

- **非密码学保证**：令牌是 `lib-unknown-opaque` 的不透明谓词（非密码学 MAC）；能主动读写本进程内存的攻击者可篡改探针输入、映射或直接伪造/绕过结果。探针面向授权研究与对抗评估，结果应作为多信号证据之一。
- **核心视图失败 vs 辅助缺失**：核心 `/proc/self/maps`、`/proc/self/smaps`、`/proc/self/fd`、PE 模块枚举失败、畸形或预算截断在受支持平台按风险编码；单个辅助模块/符号/磁盘读取失败按 `None`。Windows `eat`/`iat`/`text_integrity` 模块空列表按风险，`export_prologue` 磁盘模块不可读按不可判定。
- **JIT / 路径豁免**：只采用精确名单与权限/归属条件（`jit-cache` 大小阈值、`memfd`/`deleted` 需可执行、Dalvik 精确名称、Windows 精确 JIT 宿主与 RX 大小、macOS 临时目录前缀），不按宽泛前缀豁免；自研 JIT 或自定义路径可能误报。
- **惰性绑定 / IFUNC**：`got` 仅在 `!bind_now` 且精确 PLT stub 可验证时豁免 lazy 槽；IFUNC/IRELATIVE/版本化符号、stripped ELF 无法建立 PLT 映射时结果为 `None`（不强行通过）。
- **Windows 表绕过**：`iat` 的期望地址来自内存 EAT，内存 EAT 与 IAT 同步篡改是已知残余绕过；`eat` 独立对照磁盘导出表，两者应组合使用但不能替代内核级监控。
- **Android linker namespace**：默认 `plt_got` 仅检查 app/第三方模块，避免平台模块合法解析差异误报；需要全量检查时调用 `plt_got_with_policy(NamespacePolicy::All)` 并接受更高误报。
- **合法修改与竞态**：热补丁、延迟绑定、loader 写入、运行时自修改代码、`LD_PRELOAD` 合法植入、btrfs 设备号差异等均可能产生风险或 `None`；探针之间的读取不是原子快照。

## 相关文档

- [README.md](README.md)：公开接口、特性标志、平台支持与 VM/沙箱探针勘误（含 `bt_flags` 的 Intel SDM 规范误读说明、`x87_control_word_anomaly` 语义、`clock_drift` 加速盲区、`wmf::check` 契约）。
- [examples/hook_report.rs](examples/hook_report.rs)：独立 hook 探针与合成 pattern 样本报告（`synthetic.*` 预期 `risk`）。
- [examples/report.rs](examples/report.rs)：`dbg` / `sandbox` / `vm` / `hook` 全部探针报告。
- [tests/hook_smoke.rs](tests/hook_smoke.rs)：公开 API 冒烟、黄金向量、头/maps/smaps 夹具与显式基线契约测试。
- [tests/fixtures/README.md](tests/fixtures/README.md)：静态夹具说明与预期语义。
