# `detect::hook` 探针目录与说明

本文档记录 `lib-unknown-protect` 中 `protect-hook` 特性的探针目录、返回契约、
特性与平台边界、误报治理约定、验证状态与夹具说明。`protect-hook` 为默认关闭的
opt-in 特性，提供进程内、只读的 hook / 完整性检测探针；各模块已实现并通过
Linux 上的单元测试、冒烟测试与示例验证，Windows / macOS / Android 的系统路径
仅完成交叉编译/静态检查，仍需对应平台 CI 或真机回归。

相关文件：

- [README.md](README.md)：crate 公开接口与特性说明。
- [src/detect/hook/mod.rs](src/detect/hook/mod.rs)：hook 模块入口、`check` 聚合与子模块声明。
- [src/detect/hook/pattern.rs](src/detect/hook/pattern.rs)：平台无关的 patch 分类、跳转链、框架签名与 ARM64 解码入口。
- [examples/hook_report.rs](examples/hook_report.rs)：`check` 与 `classify_patch` 的表格报告示例。
- [tests/hook_smoke.rs](tests/hook_smoke.rs)：公开 API 冒烟测试。
- [tests/fixtures/README.md](tests/fixtures/README.md)：黄金字节、合成 maps/smaps、最小头字节夹具说明。

> 命名约定：`pattern::classify_patch` 是公开纯函数；其余探针以下表中的模块路径
> （如 `unix::maps`、`linux::smaps`）登记，公开函数名以模块导出为准。
> 本文件使用普通 Markdown 相对链接，不参与 rustdoc 文档测试。

## 1. 返回语义与公共契约

所有对外探针统一返回 `Option<u64>`，其中 `u64` 是 `lib-unknown-opaque` 的不透明谓词令牌：

| 返回值 | 语义 | 调用方处理 |
|:-------|:-----|:-----------|
| `Some(token)` 且 `verify(token) == Ok((true, _))` | **pass**：检查通过，未发现该类风险 | 可参与聚合 |
| `Some(token)` 且 `verify(token) == Ok((false, _))` | **risk**：命中该类风险 | 可参与聚合 |
| `Some(token)` 且 `verify(token) == Err(_)` | **error**：令牌被篡改/损坏 | fail-closed，视为风险 |
| `None` | **none / 无法判定**：平台不支持、读取失败、基线缺失、权限不足、解析失败或输入不足 | **不得当作通过**；调用方自行决定是否 fail-closed |

补充约定：

- 任何探针不得 panic；遇到截断、畸形、不可读输入或超限路径时返回 `None`，而不是
  猜测通过或产生半截结果。
- 只读：探针仅做用户态查询/读取（自身进程内存、`/proc/self/*`、PE/Mach-O/ELF 只读
  解析、只读系统调用查询）。不得修改内存页权限、写入自身或他进程内存、安装信号/VEH
  处理器、执行反制或恢复 hook 的操作。
- 读取必须有界：`/proc/self/maps`、`/proc/self/smaps`、`/proc/self/fd`、模块表、导出表等
  均设置上限；达到上限且未读完（截断）时按 `None` 处理，不将截断结果判为 pass。
- `check(n)` 是聚合入口：从可判定探针中按实现策略抽样/合并 `n` 个补充探针；任意一步
  `false` 使聚合结果为 `false`（风险），令牌合并失败 fail-closed（回退 `false` 语义），
  没有任何可判定探针时返回 `None`。具体抽样顺序与覆盖范围以实现为准。
- `pattern` 中的函数是纯逻辑原语，不直接返回令牌：`classify_patch(bytes, arch)` 返回
  `PatchInfo`（`shape` / `patch_len` / `target` / `confidence` / `framework`），
  `decode_arm64` 等辅助函数返回 `Option<PatchInfo>`；跳转链可能返回 `JumpChain`。
  作为探针步骤接入时，映射语义为：识别到可疑 patch/有效链 -> `false` 风险；
  确认无 patch/链已证实无异常 -> `true`；字节不足、架构不支持或无法解析 -> `None`。
  纯分类函数的“无 patch”与“未知形态”由 `PatchShape::None` / `PatchShape::Unknown` 区分，
  调用方不得把 `Unknown` 当成 `None`（或反之）。

## 2. Feature 矩阵与平台验证状态

### 2.1 Feature 矩阵

| Feature | 进入 `default` / `protect` | 启用内容 | 说明 |
|:--------|:--------------------------:|:---------|:-----|
| `protect` | 是（`default = ["protect"]`） | 当前等于 `protect-dbg` | 不包含 hook 探针 |
| `protect-hook` | **否（显式 opt-in）** | `pattern`、`unix`、`linux`、`macos`、`android`、`windows` 探针模块；`alloc` 与所需依赖 | 默认关闭的高危对抗特性；不进入 `default` 或 `protect` |
| `protect-hook-advanced` | **否（显式 opt-in）** | `unix::advanced`（端口、线程数、时延基线）并隐含 `protect-hook` | 实验性/高误报或受环境影响的高级探针；不进入 `protect-hook` 的默认集合 |

实现要求与 Cargo 特性保持一致：依赖 `lib-unknown-sys`、`lib-unknown-opaque` 等由
`protect-hook` 开启；`protect-hook-advanced = ["protect-hook"]`。未启用对应特性时，
相关模块不编译，集成测试以 `#![cfg(feature = "protect-hook")]` 门控。

### 2.2 平台验证状态

“实测”指研究阶段在 Kali Linux x64（内核 7.2.15）上对方法做过构建/良性样本/单元级
验证（来源见第 7 节）；它不等同于本 crate 当前已通过对应平台的运行时验证。本分支
已在 Linux 上通过全部单元测试、`hook_smoke` 冒烟测试与 `hook_report` 示例，并在
可用的交叉目标上执行 `cargo check` / `cargo clippy`；不把交叉编译通过当作对应平台
运行时已验证。

| 平台 | 研究阶段证据 | 本 crate / 本分支验证状态与限制 |
|:-----|:-------------|:-------------------------------|
| Linux x64 | **实测**：Frida 17.32 五类介入 × 17 探针 × 25 批次；selfprobe 7 场景 ALL PASS；subhook 两种 patch 形态命中；CheckGotHook x64 移植正检；GOT/PLT 四工具检出矩阵；用户态时延 PoC | 单测/冒烟/示例与 clippy 已验证（`--features protect-hook`）；真实 Frida 注入回归与阈值标定仍建议在部署环境执行 |
| Linux ARM64 / 其它架构 | ARM64 trampoline 解码器在 Linux 上做过交叉验证（7/7 用例 + aarch64 交叉汇编）；其它架构仅静态分析 | `pattern` 纯逻辑可在任意宿主验证；`/proc`、GOT、smaps 等按目标架构实现，已对可用交叉目标做 check，CI 需继续覆盖 |
| Windows | 参考工具 mingw 交叉编译成功（pe-sieve/hollows_hunter 等）；Windows 用户态方法以源码级分析为主 | **无 Windows 实机运行验证**；已完成 `x86_64-pc-windows-gnu` 交叉 check/clippy；ntdll/EAT/IAT/私有页/`.text` 探针需 Windows CI 实测 |
| macOS / iOS | ARM64 trampoline 解码器已转译并在 Linux 7/7 验证；Mach-O、dyld、csops、匿名 RWX 为源码/静态分析 | **无 macOS 实机运行验证**；已完成可用目标交叉 check/clippy，Mach-O/csops/dyld/`vm_region` 路径需在 macOS CI 验证，非 macOS 目标返回 `None` |
| Android | 11 个仓库 32 方法静态提取；maps/trampoline/PLT-GOT 思想部分可迁移到 Linux；无 NDK/设备 | **无 Android 设备/NDK 验证**；已完成 `aarch64-linux-android` 交叉 check/clippy；命名页（`prctl`）、bionic `linker` namespace、ART JIT 豁免需 Android 真机回归 |
| 其它 Unix / 不支持目标 | 仅通用环境/映射逻辑可编译，平台专属实现缺失 | 返回 `None`；不作为 pass |

验证边界：`cargo test --features protect-hook` 断言 `check` 不 panic、返回 `None`
或可 `verify` 令牌、`classify_patch` 对黄金向量/未知架构不 panic、夹具结构正确，
并包含各模块对合成字节/maps/smaps/ELF/PE/Mach-O 的纯逻辑断言；不包含真实 Frida
注入或真实 Windows/macOS/Android 系统调用路径的运行时验证。

## 3. 探针目录

本节所有探针默认需要 `protect-hook`；`protect-hook-advanced` 单独标注。返回语义列
统一写成 `true=...; false=...; None=...`，其中 `true/false` 分别指 `Some(token)` 经
`verify` 后的布尔值。与 `dbg` 的分工：`dbg` 负责反调试/调试器在场证据（`TracerPid`、
`ptrace_traceme`、`wchan`、`env`、`suspicious_dylibs` 等）；hook 探针负责**运行时结构
与完整性**证据（patch 形态、跳转链、跳板、表槽、代码页、映射/框架痕迹），两者令牌
独立、由调用方按场景组合，不互相替代。

### 3.1 平台无关 `pattern`

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| PAT-1 | patch 形态分类（`pattern::classify_patch`） | 识别函数入口 `E9 rel32` / `EB rel8` / `FF 25`/`FF 15` RIP 间接跳转/调用、`mov reg, imm64 + jmp/call reg`（含 `49 BA`、`4C 8B D1` 后继）、`push imm; ret`、`CC`、hot-patch（`EB F9` + 前移 `E9`）及 x86 框架模板；提取 `patch_len`/`target` | 全平台，按 `Arch`（x86/x86_64/aarch64/arm/thumb/unknown）参数化；`protect-hook` | 纯函数返回 `PatchInfo`；作为探针步骤时 `true`=未发现可疑形态、`false`=识别到 patch 形态或框架模板、`None`=输入不足/架构不支持/无法解析（`PatchShape::Unknown` ≠ `None`） | 通用 `E9`/`FF25` 多框架共享，只能判“被 patch”，不能仅凭此定名；合法 tail-call/PLT/IFUNC/热补丁 stub 与编译器 thunk 可能呈相似前缀；短输入或未对齐指令不足以判定；`target` 在无基址/间接时可为 `None` | `dbg` 不做字节形态分类；`pattern` 为所有平台 inline hook 与 `dbg` 无重叠 |
| PAT-2 | 跳转链解析（`pattern::jump_chain` 逻辑） | 从函数入口沿 `rel32`/RIP 间接/`abs64` 跳转追踪至最终目标；检测环、记录节点与目标；标记链终点是否落在模块外/私有可执行区 | 全平台（按可解析形态）；`protect-hook` | `true`=链正常闭合在合法目标/无环且节点均属可解释范围；`false`=发现循环、过长/可疑链路或终点异常；`None`=读取失败、字节不足或架构不支持 | 合法 PLT/tail-call/IFUNC/冷热拆分 thunk 可形成多跳；仅“落点在模块外”不是单独定罪条件，需结合区域分类与 `pattern` 形态；必须设深度上限（参考 5–32 层）防环 | `dbg` 不解析控制流；`jump_chain` 解释 inline hook 去向后与 `dbg` 的调试器在场信号正交 |
| PAT-3 | 框架签名识别（`pattern` 框架签名表） | 识别 MinHook relay（`FF 25 00 00 00 00 <abs64>` + 槽/热补丁上下文）、Detours（`E9` + `0xCC` 填充/`Rrtd` 区域）、PolyHook（INPLACE 23B、SHORT 12B、规范多字节 NOP）、SafetyHook（`E9`/就地 FF 14B + `0x90`）、Dobby closure、subhook（14B `68..C7 44 24 04..C3`）、frida-gum（`FF 25 02 00 00 00 0F 0B <abs64>`）、ByteHook/ShadowHook 命名页等框架特征 | 全平台（x86/x64、ARM、ARM64 模板）；`protect-hook` | `true`=未命中任何框架特征；`false`=命中一级/二级框架特征；`None`=输入不足或无法判读上下文 | 基础 `E9`/`FF25` 同形（MinHook relay 与 SafetyHook FF 字节相同，需区域/槽上下文）；xHook 仅改 GOT 无代码痕迹；多框架串联仅最外层 patch 可见；伪造字节可造成误报（只能作证据分级，不单独定罪）；subhook PIE 下蹦床可能静默不存在 | `dbg` 不识别 hook 框架；与 `pattern.classify_patch` 联动输出 `Framework` 归属（非攻击者最终归因） |
| PAT-4 | trampoline / 序言验证（`pattern` ARM64 解码与 trampoline 校验） | 校验 `LDR X16,#8; BR X16`、`LDR X16,#8; RET X16`、`ADRP X17; ADD X17; BR X17`、`B imm26`、ARM `LDR PC,[PC,#-4]` 等跳板头部；支持与构建期序言基线比对/落点回跳验证 | ARM64/ARM（x86/x64 通用入口验证由 PAT-1 承担）；`protect-hook` | `true`=未命中跳板特征或跳板/回跳验证一致；`false`=匹配特定跳板模板或基线不一致；`None`=字节不足、不可读、非白名单函数或无法验证 | dyld shared cache/合法 tail-call 可能天然以 `ldr x16,ptr; br x16` 结尾，**只能检查指定白名单函数入口**且要求 `ldr` 立即数恰为 `#8`/首条指令；合法 Swift witness/ICF stub 也可能相似；subhook PIE 蹦床缺失不能反证无 hook；需防止 x86/ARM64 误用 `br` 掩码（注意 `0x3587C0` 逐位校验） | `dbg` 无 trampoline 校验；与 `dbg` 的 `suspicious_dylibs`/maps 注入信号互补 |

### 3.2 Unix 公共探针（Linux / Android / macOS / 其它 Unix）

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| UNIX-1 | `maps` 映射异常（`unix::maps`） | 有界解析 `/proc/self/maps`（建议 raw syscall/`open`+`O_CLOEXEC`）：关键词映射（`frida-agent`/`frida-gadget`/`frida-helper`/`linjector`/`gadget.so`/`memfd:` 等）、`rwxp` 匿名可写可执行页、`.so` 的 `rwxp` 映射、`(deleted)` 可疑数据映射；分类 `MemoryRegion` | Linux/Android（其它 Unix 无 `/proc` 时 `None`）；`protect-hook` | `true`=未命中异常映射；`false`=命中关键词/匿名 RWX/异常权限等规则；`None`=`maps` 打开失败、截断、解析失败或平台不支持 | 应用自身名字/路径含 `frida`/`gadget` 关键词；合法 GLib/JIT 线程或带标签 JIT 页；ART `/memfd:jit-cache` 为 `r-xp`/`r--p` 而非 `rwxp`，不得误报（仅 `rwxp` 且 >8MB 才是 GumJS JIT 条件）；`[anon:dalvik-*]`/`[anon:jit-*]` 豁免；匿名 RWX 还要求 `ino=0`/`dev=0`；`rw-p` 数据页或普通栈/堆不得命中；截断必须 `None` | `dbg::suspicious_dylibs` 只做窄 basename 关键词（面向 DBI）；`unix::maps` 扩展到匿名 RWX、命名页、权限与 `deleted`/memfd 结构信号，二者可交叉但不能互相替代 |
| UNIX-2 | `fd` 痕迹扫描（`unix::fd`） | 有界枚举 `/proc/self/fd`，对符号链接 `readlink` 匹配 `frida-agent`/`frida-gadget`/`frida-helper`/`linjector`/`/memfd:` 等具体特征；捕获 spawn/attach 残留的 `frida-helper-32` memfd fd | Linux/Android（`/proc` 不可用 `None`）；`protect-hook` | `true`=无特征 fd；`false`=命中具体 Frida/注入 fd；`None`=目录打不开、遍历失败或无法判定 | **通用 `pipe:`/`socket:` 不能判风险**（stdout 重定向 PIPE 会自伤），只匹配具体名称；ART 自身 `/memfd:jit-cache` 等需按已知 JIT 豁免；fd 并发关闭可能产生竞态，单个读取失败跳过、整体不可读 `None`；不要把普通日志/临时文件误报 | `dbg` 不扫描 fd；作为 DBI/注入残留证据与 `dbg` 调试器信号正交 |
| UNIX-3 | 意外库 / 残留库（`unix::dbi` 或 `unix::maps` 辅助） | 依据自身 `DT_NEEDED` 闭包/启动白名单，检测映射中出现闭包外库（典型 Frida detach 后残留 `librt`/`libpthread`/`libm`/`libdl`）或可疑路径库 | Linux/Android/Unix；`protect-hook` | `true`=映射库均在白名单/闭包内；`false`=出现闭包外可疑库；`None`=无可用基线、模块列表解析失败或平台不支持 | 合法 `dlopen` 插件、NSS/locale、凭据/图形/语言运行时按需加载库、`LD_PRELOAD` 合法场景本身也会命中；必须配合启动基线或显式白名单，无基线时 `None` 而非直接 `false`；仅作残留/辅助信号，不单独定罪 | `dbg::env` 查 `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`；意外库探针看已加载映射残留（detach 后 env 可能已清但库仍在），互补 |
| UNIX-4 | DBI 组合探针（`unix::dbi`） | 组合 maps 异常 + fd 痕迹 + 意外库 + prologue/映射基线中的多信号，输出 DBI/注入在场综合判断 | Unix（Linux/Android 主路径；macOS 使用对应平台探针）；`protect-hook` | `true`=所有可用子信号均通过；`false`=任一可用子信号命中风险；`None`=没有任何可判定子信号（若部分子信号为 `None` 且其余通过，是否放行由实现策略明确，默认不把缺失当通过） | 继承各子探针边界；优先级：maps 关键词/匿名 RWX + prologue 变化 + 意外库残留为强组合；单信号不得直接定罪；旧 Frida 线程名/D-Bus/dlsym 探针不得再计入；注意 Frida attach 首轮有约 114–164ms 滞后，需高频或多次采样 | `dbg` 的 `TracerPid`/`wchan`/`env` 管调试器与注入环境；`dbi` 管运行时结构痕迹（maps/fd/库/prologue），两者可合并为更高层策略但令牌独立 |
| UNIX-5 | 命名页检测（`unix::maps` / Android 共用） | 解析 `/proc/self/maps` 精确匹配 `[bytehook-plt-trampolines]`、`[bytehook-stack]`、`[shadowhook-enter]`、`[shadowhook-hub-trampo]`、`[shadowhook-hub-stack]`、`[shadowhook-island]` 等 `prctl(PR_SET_VMA_ANON_NAME)` 命名页 | Android（Linux 上可解析但属 Android 框架特征）；`protect-hook` | `true`=无命名页特征；`false`=命中任一精确命名页；`None`=maps 不可读/截断/不支持 | 只做精确字符串匹配，不把普通 `[anon:...]` 或应用自命名页泛化为风险；框架可改名/伪造标签（影响覆盖率与误报方向，需结合 GOT/trampoline 证据）；maps 行路径可能截断需有界解析 | `dbg` 无命名页检测；Android 上 ByteHook/ShadowHook 的 GOT/PLT 改写与命名页分别是 `AND-4` 与 `UNIX-5` 的结构证据 |

### 3.3 Linux 专项

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| LINUX-1 | 序言/代码磁盘↔内存完整性（`linux::integrity`） | 通过自身 `maps` 定位文件映射的可执行段，按 ELF 文件偏移与磁盘副本逐字节比对；重定位感知：跳过 `RELA`/`RELR`（位图解码）重定位覆盖范围、`PT_DYNAMIC`（`DT_DEBUG`）与 `.got.plt` 保留槽；差异聚类后由 `pattern` 分类 | Linux x64/ARM64 等 Linux（Android 的 `--x`/XOM 限制需按平台处理）；`protect-hook` | `true`=未发现新的可执行段差异；`false`=发现差异且聚类/形态指向 patch 或可疑改写；`None`=maps/ELF/基线不可用、版本不一致/截断、无可靠磁盘基线或读取失败 | 不处理 `RELA`/`RELR` 会海量误报（libc ~1500 个相对重定位）；glibc 载入后仍可能写 `.got`/`.data.rel.ro`（约 485B loader-written 差异）需目录化吸收；`-z separate-code` 页对齐外溢导致 vaddr/偏移算错；btrfs 多 subvol 或特殊挂载层 `maps` dev 与 `stat`/磁盘不一致会使整库基线失效（必须自检，失配显式 `None`/降级，不能伪干净）；packed/JIT/自修改/内存修改器会增加噪声；磁盘版本漂移为第一误报源 | `dbg` 不读代码字节；`dbg` 管调试器环境，本探针管持久 inline patch/SMC/stomping；与 `LINUX-3`（瞬态 CoW 残留）互补 |
| LINUX-2 | 内存快照基线（`linux::snapshot`） | 在 loader 完成重定位后对自身可执行映射建立内存快照，后续 tick 与快照比对，检测启动后任何 inline patch/代码覆写（零外部依赖、零磁盘版本漂移） | Linux（self）；其他 Unix 可按平台实现；`protect-hook` | `true`=与快照一致；`false`=发现新差异并分类为可疑改写；`None`=快照未建立/采集失败/读取失败 | 必须在 loader 重定位完成后建立（否则相对重定位差异误报）；快照前发生的持久 hook 不可见（可与磁盘基线/启动前校验组合）；JIT/合法自修改代码页需按平台命名/区域豁免；快照采集与并发改写存在竞态；采样间隙瞬态 patch 会漏（由 `LINUX-3` 补） | `dbg` 无完整性快照；与 `dbg` 的调试器检测共同覆盖“附着+改写”不同阶段 |
| LINUX-3 | `smaps` 私有代码页 / CoW 残留（`linux::smaps`） | 有界解析 `/proc/self/smaps`，对自身可执行文件映射（`r-xp`，非 `rwxp`）检查 `Private_Dirty`/`Anonymous` > 0，捕获“patch 后字节已还原”的瞬态改写留下的 CoW 页 | Linux；`protect-hook` | `true`=目标代码页无私有脏/匿名页；`false`=目标代码页出现私有脏/匿名页；`None`=`smaps` 不可读/解析失败/目标范围无法确定 | 只查自身 exe/依赖库的 `r-xp` 代码页；数据页（`rw-p` 堆/栈/匿名）绝不纳入；VDSO/VVAR、memfd/匿名映射按需排除；正常启动后代码页应共享干净，若某些环境有合法运行时改写/重定位残留需建立基线对比；`Shared_*`/THP/内核差异按字段语义处理；仅“残留”是风险信号，最好与 `LINUX-1`/`PAT-1` 结合，不单独输出攻击归因 | `dbg` 不读 `smaps`；补 `LINUX-1/2` 的 memcmp 采样盲区，与 `dbg` 的 `TracerPid` 等在时间维互补 |
| LINUX-4 | GOT/PLT 完整性（`linux::got`） | 解析自身/依赖 ELF 的 `PT_DYNAMIC`、`DT_JMPREL`/`DT_RELA`，遍历 `JUMP_SLOT`/`GLOB_DAT`；将槽值与 `DT_NEEDED` 闭包、符号解析（`DT_SYMTAB`/GNU_HASH，必要时 `dladdr`）对照；检测槽指向匿名 RWX/闭包外模块/被改成自解析地址 | Linux/Android（bionic dynamic 相对/绝对语义不同需探测）；`protect-hook` | `true`=所有可校验槽均落在预期模块/合法 PLT 范围；`false`=发现槽重定向到异常目标、闭包外或权威解析不一致；`None`=无动态段/无法解析重定位/基线或符号信息缺失 | **lazy binding 是最大误报源**：未解析槽值 ∈ 本模块 `.plt`/`.plt.got` 范围应豁免；`IFUNC`、弱未定义符号（如 `__gmon_start__` 槽为 0）、符号版本/强弱解析需处理；`dlopen` 插件不属于 `DT_NEEDED` 闭包（允许策略或归入意外库）；同模块内重定向（槽值仍指向合法模块另一函数）必须用权威解析/同名比对发现，不能只按“是否落在预期模块”放行；Android linker namespace/apex 多 libc 可能合法不一致；glibc `d_ptr` 已绝对化 vs bionic 相对地址需探测；`/proc/PID/map_files` 非特权 EPERM 不可依赖 | `dbg` 无 GOT 检查；与 `dbg` 互补覆盖预加载/转发式 hook（不改代码字节但改槽） |

### 3.4 Windows 专项

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| WIN-1 | ntdll 导出/系统调用 stub 完整性（`windows::exports`） | 对比 `ntdll.dll` 的 `Nt*`/`Zw*` 导出 stub：入口前若干字节 vs 干净副本（磁盘/KnownDlls/同版本映射）或跨进程/多 stub 共识；检测 `CC`/`E9`/RIP 间接等 stub 改写 | Windows x86/x64/aarch64（按实现）；`protect-hook` | `true`=stub 与基线一致；`false`=发现 stub 被改写/拼装异常；`None`=无法读取模块、无同版本基线、权限不足或架构不支持 | `4C 8B D1 B8` 前缀只可作为快筛/哨兵，不能单独定罪；Windows 更新/版本漂移导致磁盘 vs 内存不一致时必须以同版本干净副本或共识基线判定，不可得则 `None`；WOW64/32-on-64 需分层；合法 EDR/AV 的 ntdll hook 也会命中（本库不做归因，仅报告事实风险）；跨进程共识需防“全进程被同时 unhook/hook”的对抗（研究结论：共识失效需回退磁盘基线） | `dbg` 在 Windows 侧用 `IsDebuggerPresent`、PEB、调试对象/端口等 API 证据；本探针看 ntdll 代码完整性，覆盖 API hook，与 `dbg` 无重叠 |
| WIN-2 | EAT 导出地址表校验（`windows::tables`） | 解析 PE 导出目录（`IMAGE_EXPORT_DIRECTORY`），对比内存态 EAT 的 `AddressOfFunctions` 与磁盘/干净副本的 RVA；检测越界、指向镜像外/私有页、条目被重定向；处理 forwarder 字符串与 api-set | Windows；`protect-hook` | `true`=所有可校验 EAT 条目与磁盘/基线一致且未越界；`false`=条目被改写/越界/指向异常目标；`None`=PE 解析失败、无干净基线、模块/导出表不可读或版本不一致 | forwarder 导出（字符串 RVA 位于导出目录范围内）和 api-set 必须正确解析，不能当成越界；导出表可合法指向同一模块其他函数；版本漂移/热补丁、加壳/自解压模块会干扰磁盘对比；按名/按序号导出都要覆盖；未导出内部函数被 hook 不在此探针范围（由 `WIN-5` 补）；`live >= SizeOfImage` 为强信号 | `dbg` 不解析 EAT；与 `dbg` 的 PEB/调试 API 检测正交；与 `WIN-5` 互补（EAT 看槽、`.text` 看字节） |
| WIN-3 | IAT 导入地址表校验（`windows::tables`） | 解析自身及系统 DLL 导入表，校验 IAT thunk 值是否落在预期模块/导出地址范围；用导出解析/名称精确匹配识别同模块内重定向；处理 delay-load、forwarder、api-set、WOW64 桩 | Windows；`protect-hook` | `true`=IAT 槽均符合预期解析；`false`=发现槽被重定向/指向异常区域/权威解析不一致；`None`=PE/导入表解析失败、基线缺失、模块不可读或版本不一致 | 延迟加载/绑定导入/CFG/XFG/loader 初始化写入的槽需正确归类，不能当作篡改；转发导出/api-set/系统 DLL shim 合法解析；版本漂移会导致旧磁盘基线误报；同 DLL 内重定向若只看“是否在预期 DLL 范围”会漏检（参考 hookscan M16/M105 权威解析比对）；缺少干净副本时 `None`；IAT 只覆盖导入函数，内部函数/非导入调用不受覆盖 | `dbg` 不校验 IAT；与 `dbg` 的调试 API 证据正交；与 `WIN-1/2/5` 构成 Windows 用户态四类表/字节检查 |
| WIN-4 | 私有可执行页扫描（`windows::memory`） | 遍历自身地址空间（`VirtualQuery`/PEB 模块范围已知）：发现 `MEM_PRIVATE` 且可执行（尤其同时可写 RWX）的私有页、非映像可执行页；作为 trampoline/shellcode/注入页证据 | Windows；`protect-hook` | `true`=未发现可疑私有可执行页；`false`=发现私有可执行/RWX 页；`None`=查询失败/权限不足/平台不支持 | **JIT/托管运行时（CLR/JIT、浏览器 JS 引擎、DRM/反作弊、合法自修改）**会合法分配私有可执行页，必须用页大小/是否含跳转桩/模块上下文等启发式并降低置信，不能单页定罪；正常 DLL `.text` 是 `MEM_IMAGE` 不纳入；枚举可能被 hook 的 API 欺骗，需与字节 diff 交叉；不调用会改变保护属性的 API（重读权限只读查询） | `dbg` 不扫内存页；与 `WIN-5` 的模块内 diff 互补（私有页看外部跳板，全 `.text` 看模块内 patch） |
| WIN-5 | 全 `.text` 磁盘↔内存 diff（`windows::memory`） | 对模块全代码节逐字节比对磁盘/干净副本与内存；重定位感知（重定位字段重放/归一化），豁免 loader-written 范围（IAT/EAT/GuardCF/XFG/TLS/delay-load）；按 `.pdata`/指令边界聚类，交给 `pattern` 分类 | Windows；`protect-hook` | `true`=无新差异；`false`=发现差异且形态/位置指向 inline patch；`None`=无干净基线、模块不可读、版本不一致或解析失败 | 重定位未归一化/未豁免 load 写入会造成大量误报（参考研究阶段 6433B→485B→0B 的治理）；Windows 版本漂移、SxS、加壳/反射加载、.NET/自修改代码、memory combining 等会增加噪声；差异本身需聚类与 `pattern` 解释，不能见字节差就判 hook；hot-patch 可能在函数头 -5 字节处，diff 窗口需覆盖 `target-16..+16`；必须覆盖非导出/序号导出/函数中段（导出级探针的盲区）；`.text` 外代码段/PE 空洞按规则处理 | `dbg` 不做全节字节 diff；与 `WIN-1/2/3/4` 互补，是覆盖任意位置 inline patch 的底座；与 `dbg` 的调试器信号正交 |

### 3.5 macOS 专项

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| MAC-1 | Mach-O `__TEXT` 完整性（`macos`） | 校验自身/关键镜像 `__TEXT` 段 `initprot` 是否为 `R+X`（非可写），并可对 `__TEXT.__text` 与磁盘/加载副本做哈希/字节比对，检测段权限异常与代码改写 | macOS/iOS（`macos` crate 路径）；`protect-hook` | `true`=段保护正常且哈希/字节一致；`false`=段权限异常或发现新差异；`None`=镜像不可读/无可用基线/平台不支持 | dyld shared cache 中的系统镜像没有独立磁盘副本，需使用加载副本/共享缓存基线或只检查权限事实；JIT/签名相关合法页不在 `__TEXT`；ad-hoc/调试构建或系统更新可能造成基线差异；只查自身可见镜像，不扫其它进程；XOM 不可读需 `None`/跳过不可读段 | `dbg` 在 macOS 仅通过 env 等弱信号；`__TEXT` 完整性补齐代码改写检测，与 `dbg` 不重叠 |
| MAC-2 | 断点字扫描（`macos`） | 扫描指定/自身关键函数入口的断点指令字：ARM64 `brk #0`（`0xD4200000`）、ARMv7 `0xE7FFDEFE`、x86/x64 `0xCC`（`int3`）；检测软件断点/入口覆盖 | macOS/iOS（ARM64/ARM/x86_64 按目标）；`protect-hook` | `true`=目标入口未发现断点字；`false`=命中断点指令字；`None`=地址不可读、范围未知/过短或平台不支持 | 合法代码中可能本就有 `brk`/`int3`（Swift trap、断言/panic、调试运行时、trap 处理），因此应限制在白名单函数入口或与构建期基线比对，不能全 `.text` 裸扫；仅覆盖被扫描地址，无法发现其它位置断点；不读硬件调试寄存器（patchless 不在范围）；XOM/不可读页按 `None` | `dbg` 不扫断点字；macOS `dbg` 侧重环境，`MAC-2` 提供代码层调试/改写证据 |
| MAC-3 | ARM64 trampoline / 序言验证（`macos` + `pattern`） | 对关键函数（或基线快照）解码 `LDR X16,#8; BR X16`、`LDR X16,#8; RET X16`、`ADRP X17; ADD X17; BR X17`、`B imm26` 等 trampoline/跳转模板；支持与构建期 16B 序言基线逐字节比较 | macOS/iOS ARM64；`protect-hook` | `true`=序言与基线一致/未命中 trampoline 模板；`false`=序言变化或命中模板；`None`=字节不足、不可读或非指定函数 | dyld shared cache 系统 stub 天然可能 `ldr x16, ptr; br x16`；Swift witness table/合法 tail-call/ICF thunk 也可呈跳转形态；必须检查“函数首条指令 + 精确立即数 `#8`/寄存器对 + 仅白名单函数”，不能扫所有含 `br` 的函数；页内 `ADRP` 立即数随地址变化，应使用掩码解码而非硬编码完整 32 位；subhook/ShadowHook 等无蹦床不能反证无 hook | `dbg` 无 trampoline 检查；与 `MAC-1`（段完整性）和 `MAC-4`（镜像注入）互补 |
| MAC-4 | dyld 镜像 / 注入 artifact 扫描（`macos`） | 枚举当前进程已加载 dyld 镜像路径/名称，检测非预期镜像、Frida/Substitute/tweak/注入 dylib 痕迹（如可疑 basename/路径/未签名镜像线索）；不重复实现 `dbg` 的 env 检查 | macOS/iOS；`protect-hook` | `true`=已加载镜像均在允许集合内；`false`=发现可疑/非预期镜像；`None`=镜像列表不可用或无可信白名单 | 合法插件（系统扩展、输入法、第三方 framework、App Store/开发者签名组件）会大量出现，必须结合白名单/路径/签名上下文，不能见第三方 dylib 就判恶意；开发期 `DYLD_*`/调试注入会造成噪声（环境变量部分归 `dbg::env`）；系统更新/共享缓存路径变化；仅报告结构线索，不做签名归因（超越范围） | `dbg::env` 检查 `DYLD_INSERT_LIBRARIES` 等环境变量；`MAC-4` 看已实际加载的镜像（插件/残留），两者互补且不重复计分 |
| MAC-5 | `csops` 代码签名/调试状态（`macos`） | 通过 `csops(CS_OPS_STATUS)` 检查 `CS_VALID`、`CS_DEBUGGED`、`CS_GET_TASK_ALLOW`、`CS_ADHOC` 等标志，发现签名失效或调试/任务允许位异常暴露 | macOS（iOS 若目标支持需另评估可用性）；`protect-hook` | `true`=签名有效且当前策略下无异常调试标志；`false`=签名无效或命中配置的异常标志；`None`=`csops` 失败/平台不支持/无法安全判定 | ad-hoc 签名、开发/CI 构建、附加调试器、`get-task-allow` entitlement 等合法场景会产生标志，必须在生产策略中定义可接受集合；不同 macOS/iOS 版本标志语义差异；沙箱/权限拒绝返回 `None`；只读查询，不主动修改签名或进程状态 | `dbg` 的调试器信号侧重 `TracerPid`/ptrace；`csops` 是签名与内核暴露标志，不替代 `dbg`，但可提供调试/签名异常旁证 |
| MAC-6 | 匿名 RWX 区域（`macos`） | 通过 `vm_region_recurse_64`（或等价只读 region 枚举）查找 `R/W/X`、`user_tag==0`、`share_mode ∈ {SM_PRIVATE, SM_EMPTY}` 的匿名可写可执行区域 | macOS/iOS；`protect-hook` | `true`=未发现符合条件区域；`false`=发现匿名 RWX 区域；`None`=API 失败/权限不足/平台不支持 | 合法 JIT（JavaScriptCore 等）通常带 `user_tag` 或映射策略差异，需按 `user_tag==0` 过滤；LLVM/JIT/调试器/Rosetta/模拟器可能制造合法 RWX 噪声，需结合 `MAC-3`/`MAC-4`；只读枚举，不调用 `vm_protect`；区域列表本身可被 hook 欺骗 | `dbg` 不做区域枚举；与 `MAC-4` 注入镜像、`MAC-3` trampoline 互补 |

### 3.6 Android 专项

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| AND-1 | maps 特征与一致性（`android` / `unix::maps`） | 有界 raw-syscall 读取 `/proc/self/maps`，匹配 Android 扩展关键词集合（`frida-agent*`、`frida-helper-*`、`frida-zymbiote*`、`frida`/`gadget`、`libzygisk.so`、`xposed`/`lsposed`、`Dobby`/`shadowhook`/`whale.so`、`(deleted)`+`/data/`）；条件式匿名 `rwxp`（`ino=0`/`dev=0`）；`/memfd:jit-cache` 仅 `rwxp` 且 >8MB 视为 GumJS JIT，ART 同名 `r-xp`/`r--p` 豁免；可选与 `dl_iterate_phdr` 集合交叉 | Android（Linux 上可复用部分 `unix::maps`）；`protect-hook` | `true`=未命中特征/映射一致；`false`=命中特征或 maps 与镜像集合不一致；`None`=读取失败、截断、无权限或平台不支持 | 应用自身包名/路径含 `frida`/`gadget` 关键词；合法 GLib/JIT 线程；ART `/memfd:jit-cache` 与 `[anon:dalvik-*]` 命名映射；bionic linker namespace/apex 差异；`frida-server -l` 可改端口/路径但不改变注入痕迹；maps 读取可能被 hook，必须 raw syscall 并交叉验证；XOM 文本段不可读不代表 maps 不可读 | `dbg` 的 `suspicious_dylibs` 只是窄关键词；Android 侧 `maps` 特征并集与 `AND-2`/`UNIX-5` 命名页、`AND-3/4` 构成结构证据，和 `dbg` 的调试器信号独立 |
| AND-2 | 命名页（`android` / `unix` 共用） | 匹配 `[bytehook-plt-trampolines]`、`[bytehook-stack]`、`[shadowhook-enter]`、`[shadowhook-hub-trampo]`、`[shadowhook-hub-stack]`、`[shadowhook-island]`（`PR_SET_VMA_ANON_NAME`） | Android；`protect-hook` | `true`=未发现命名页；`false`=命中精确命名页；`None`=maps 不可读/截断/平台不支持 | 精确匹配避免普通 `[anon:...]` 误报；框架可改名/隐藏命名或伪造（漏报/误报边界）；作为高置信单特征仍需与 GOT/trampoline 交叉；不同 Android 内核是否展示 anon name 需兼容 | `dbg` 无命名页探针；与 `UNIX-5` 同源，Android 集成层可合并开关；与 `AND-4` 的 PLT/GOT 改写互补 |
| AND-3 | trampoline 字节模式扫描（`android` + `pattern`） | 扫描自身可执行/指定映射中的 inline hook 模板：ARM/Thumb `B`/`LDR PC,[PC,#-4]` 等、ARM64 `LDR Xt,#8; BR Xt`、`ADRP+ADD+BR`、`B imm26`，x86/x64 `E9`/`FF25`/`push-ret` 等；支持函数入口基线比对 | Android（ARM/ARM64/x86_64）；`protect-hook` | `true`=目标范围未命中模板/与基线一致；`false`=命中 trampoline/patch 模板；`None`=范围不可读（含 `--x` XOM）、字节不足或平台不支持 | 合法 tail-call/PLT stub/ICF/编译器 thunk 可能相似，需检查函数入口上下文/基线；`--x` 映射（Android 10+）不可读时不得崩溃，按 `None` 或仅靠可读的 ELF/表探针；ART JIT 区域属于合法动态代码，不能用裸模式扫全可执行映射；字节模板匹配不等于归因到具体框架 | `dbg` 不做字节模式扫描；与 `AND-1` maps、`AND-2` 命名页、`AND-4` PLT/GOT 互补 |
| AND-4 | PLT/GOT 三重校验（`android` / `linux::got` 复用） | 对照 `DT_JMPREL`（`JUMP_SLOT`/`GLOB_DAT`）：①跨模块槽一致性（多个 so 对同一导入符号的解析是否一致）；②`DT_SYMTAB`+hash 自解析与槽值对照（绕过被 hook 的 `dlsym`）；③`dladdr` 归属校验；发现 xHook/ByteHook 等纯 GOT 改写（无代码痕迹） | Android（bionic）；Linux 可复用相同 ELF 逻辑但 namespace 模型不同；`protect-hook` | `true`=槽值满足三重校验/合法解析；`false`=发现异常槽、跨模块不一致或自解析不一致；`None`=动态段/符号表缺失、无权限读取、namespace 不可判定或平台不支持 | lazy binding：未绑定槽值落在本模块 `.plt` 范围应豁免；bionic linker namespace/apex 多 libc 会造成合法跨模块差异（参考 `PLT_CHECK_PLT_APP` 只查 app/第三方 so）；`d_ptr` 相对 vs 绝对地址需映射范围探测；XOM 只影响代码读取，符号解析可继续；`dl_iterate_phdr` 可被 hook 隐藏 so，应与 maps 交叉；`dlopen` 插件在 `DT_NEEDED` 外，需要白名单/范围策略 | `dbg` 不查 GOT；`AND-4` 专门覆盖不改代码的 PLT/GOT hook，与 `dbg` 和 `AND-3` 的代码层证据互补 |

### 3.7 高级 / 实验性探针（`protect-hook-advanced`）

| ID | 探针（模块） | 检测目标 | 平台 / Feature | 返回语义 | 误报边界 | 与 `dbg` 的分工 |
|:---|:-------------|:---------|:---------------|:---------|:---------|:----------------|
| ADV-1 | 本地端口探活（`unix::advanced`） | 非阻塞/短超时连接本机回环 `127.0.0.1:27042`、`27043`（可配置列表扩展），检测 Frida server/gadget 监听；现代 Frida 指纹为“端口开放但对 AUTH/垃圾帧静默”，不依赖旧 D-Bus `REJECTED` 回包 | Unix（Linux/Android/macOS/其它有 socket 的目标）；**`protect-hook-advanced`** | `true`=端口拒绝连接（无监听）；`false`=连接成功/端口开放；`None`=socket 调用失败、超时/结果不确定或平台不支持 | 端口可被任意合法服务占用；只覆盖固定默认端口，`frida-server -l` 自定义端口会漏；gadget script 模式无网络端口，仍可能被 `UNIX-1/2/4` 检出；D-Bus `REJECTED` 指纹在 Frida 17.32 已失效；连接会留下探测痕迹且可能被 frida 反向检测；必须限回环地址与非阻塞短超时，否则阻塞主路径 | `dbg` 不探测端口；`ADV-1` 是在场弱/辅助信号（仅端口开放不等于 hook），与 `dbg` 的进程内调试/环境信号互补 |
| ADV-2 | 线程数基线（`unix::advanced`） | 读取 `/proc/self/task` 线程数，与启动期基线/阈值比较；检测 spawn/attach 后线程数突增（如单线程进程被 Frida 注入后线程数 1→5/7），并记录异常增量而非线程名匹配 | Linux/Android（`/proc/self/task`）；**`protect-hook-advanced`** | `true`=线程数在基线容差内；`false`=线程数超出基线容差；`None`=无基线、`/proc/self/task` 不可读或解析失败 | Frida 17.32 已将 agent 线程名伪装成宿主进程名，**线程名匹配已失效**，只能把线程总数当弱信号；异步运行时/线程池/GC/信号线程/延迟初始化会合法增加线程；必须按进程启动后的稳定基线或应用自定义容忍度判定，CI/调试环境噪声大；不单独定罪 | `dbg` 的 `TracerPid`/`wchan` 等检测调试器；注入线程数变化可出现在无 ptrace 的 spawn/gadget 场景，作为 `dbg` 的补充旁证 |
| ADV-3 | 固定负载时延基线（`unix::advanced`） | 对固定工作量微基准采样耗时（拒绝/取分位统计），与启动期/同环境基线比较，检测 Stalker/插桩带来的显著放大（研究阶段典型 1.7ms→18.7ms，约 8×） | Linux/Android/Unix（依赖可用时钟）；**`protect-hook-advanced`** | `true`=时延在基线阈值内；`false`=持续显著慢于基线/命中注入阈值；`None`=采样不足、无可靠基线、时钟不可用或环境无法判定 | DVFS/降频、调度抢占、容器 CPU 配额/噪声邻居、调试构建、CPU 迁移、频率/温度漂移都可造成慢样本；**研究阶段负载漂移曾导致 100% 误报**，必须做同场景分组基线、多轮分位判定、漂移检测/重训与保守阈值；不能把单次慢样本判风险；只作辅助/行为信号；红区 canary 对 Frida Interceptor 无检测力（107 轮 CLEAN），不得作为主判据 | `dbg` 的 `TracerPid` 在 ptrace 隐藏/瞬态窗口可能漏；时延基线能捕捉 Stalker/tracer 的持续开销，二者时间尺度/观测面互补 |

补充：`unix::procfs` 不是独立检测探针，而是 `unix`/`linux` 共用的有界只读原语
（`read_limited` / `readlink_limited`，失败/截断返回 `None`）；`windows::pe`、`unix::elf`
是解析原语，不单独作为探针返回令牌。它们的安全边界是：限长读取、不跟随不可信路径、
不写文件、不 panic。

## 4. 误报治理与组合原则

- **四流派互补**：字节/页完整性（`LINUX-1/2/3`、`WIN-5`、`MAC-1`）、表/槽完整性
  （`LINUX-4`、`AND-4`、`WIN-1/2/3`）、结构与签名（`PAT-1/3/4`、`UNIX-1/5`、`MAC-3/4/6`、
  `AND-1/3`）、行为/时序辅助（`ADV-1/2/3`）。任何单一信号都不应作为最终恶意定性。
- **基线一致性**：磁盘↔内存 diff 必须处理重定位（`RELA`/`RELR`、PE 重定位、loader-written
  范围）与版本漂移；内存快照必须在 loader 完成后建立；基线缺失或版本不一致返回 `None`，
  不得把基线缺失当作“干净”。
- **合法运行时豁免**：ART/托管 JIT、合法自修改代码、dyld shared cache/stub、懒绑定
  `.plt` 范围、IFUNC/弱符号、`dlopen` 插件、Windows 合法 EDR hook 与 JIT 私有页均有边界；
  实现应将“环境/版本/JIT/加载器写入”作为显式豁免或上下文，而不是静默忽略。
- **文件系统与观测限制**：`/proc/self/maps`、`/proc/self/fd`、`/proc/self/smaps` 可能被截断
  或局部不可读；`/proc/PID/map_files` 非特权通常 `EPERM`；btrfs/overlay/特殊挂载层会
  出现 `maps` dev 与 `stat` 不一致；Substrate/Android `--x` XOM 可执行段不可读。遇到这些
  情况必须返回 `None`/显式降级，不伪造 pass。
- **与 `dbg` 的组合**：`dbg` 的 `TracerPid`、`ptrace_traceme`、`wchan`、`env`、
  `suspicious_dylibs` 与 hook 结构信号按独立令牌返回；调用方可用
  `lib_unknown_opaque::token_and` 合并，但不要把 `None` 当 pass，也不要重复用同一弱
  信号加权。`ptrace_traceme` 等有调用时序约束（单线程启动、避免 `SIGCHLD` 并发），
  与 hook 探针的无副作用只读查询分开调度。

## 5. 明确不做项（Non-Goals）

以下内容不在 `protect-hook` 范围内，避免范围蔓延与虚假安全感：

- **内核态 / eBPF / rootkit 检测**：不加载内核模块、不读写内核内存、不枚举/挂载
  kprobe/uprobe/ftrace/BPF、不检查 SCT/IRP/SSDT/MSR/IDT、不做 LKRG/ksentinel 类内核完整性；
  不检测或对抗 rootkit。
- **跨进程扫描 / 取证 / 归因**：不做外部进程内存读取（`/proc/PID/mem`、`ptrace attach`、
  `PssCaptureSnapshot`、`map_files` 依赖）、不做全系统进程扫描、不做磁盘/内存取证、
  不构建 EDR 厂商知识库/`edr-hook-kb`、不判断“哪个安全产品/攻击者 hook 了它”、不做
  WinVerifyTrust/签名链归因。所有探针只针对**当前进程自身**（`self`）。
- **ART / Java / 托管运行时层**：不实现 Xposed/LSPosed/Epic 检测、ART GC root 遍历、
  `ArtMethod` 测量/中和、JNI 调用栈扫描、DEX/APK 签名或 Zygisk solist 私有解析。
- **已失效或高误报旧 Frida 探针**：不使用线程名匹配（gmain/gum-js-loop 等，17.32 已伪装）、
  D-Bus `REJECTED` 回包指纹（已改开放+静默）、`dlsym` 查 frida/gum 导出符号（自定义 loader
  不进入命名空间）；不把红区 canary 当作 Frida Interceptor 检测器（107 轮全 CLEAN）；不把
  普通 `pipe`/`socket` fd 或监听端口泛化为风险。端口/线程数仅作为 `protect-hook-advanced`
  的辅助信号。
- **主动改内存 / 反制 / 自愈**：不做 `mprotect` 改权限、不写自身或他进程内存、不安装
  信号 handler/VEH、不布设硬件断点或 `PAGE_GUARD`、不挂钩/反挂钩、不恢复/回滚 hook、
  不实现“检测到即自毁/自愈”。所有实现保持只读、可重复、无副作用。
- **patchless / 主动 trap 类**：不实现 Windows 硬件断点/VEH/KTHREAD.TrapFrame 组合、
  HallWatch 0xCC 陷阱、Dr7Watch VCH、instrumentation callback、syscall stub 运行期 trap；
  不做内核/用户态 syscall 层直接/间接系统调用检测（这些在研究报告中标为其他族/后续项）。
- **策略、评分与阻断**：不提供权重评分、风险阈值、策略引擎或阻断动作；探针只返回
  `Option<u64>` 事实令牌与结构化分类信息，由集成方决定失败策略与调度。

## 6. 研究来源与方法映射

以下映射引用 `/home/zz/tmp/hook/hook-detection-probes-report.md` 的探针族与
`/home/zz/tmp/hook/probe-notes/*.md`、`/home/zz/tmp/hook/probes/` 的方法编号与结论；
本文档仅作原创转述与工程映射，不复制任何受限源码或代码摘录。

| 文档中的探针族 | 方法与结论来源 | 映射到本文探针 |
|:---------------|:---------------|:---------------|
| F1 字节完整性 diff | 01 组 M01/M11/M13；04 组 M1/M8；13 组 selfprobe P1/P1b/P2/P3；F1 误差治理（重定位/loader-written/`.pdata`） | `LINUX-1/2`、`WIN-5`、`MAC-1`、`PAT-1` |
| F2 表/槽完整性 | 01 组 M06/M16/M17/M26/M34/M35/M105；04 组 M2/M9/M15；08 组 M02/M03；GOT 三重校验与 lazy binding 豁免 | `LINUX-4`、`AND-4`、`WIN-2/3` |
| F3 跳转链与形态分类 | 01 组 M04/M14/M24/M36；03 组字节逻辑单元测试 8/8；07 组 ARM64 解码器 7/7 | `PAT-1/2/4`、`MAC-3`、`AND-3` |
| F4 框架签名 | 14 组 10 框架签名库、subhook 双形态实测、框架命名页与限制 | `PAT-3`、`UNIX-5`、`AND-2` |
| F5/F6 syscall 与 patchless | 01/03/11 组 stub、HallWatch/Dr7Watch、VEH/HWBP 组合信号 | 不作实现（见第 5 节）；仅边界参考 |
| F7 DBI/注入痕迹 | 10 组 17 探针 × 5 介入 × 25 批次；三件套 maps/prologue/意外库；fd/memfd；端口 open+silent；失效探针清单 | `UNIX-1/2/3/4`、`ADV-1` |
| F9 程序自完整性 | 13 组 selfprobe 7 场景 ALL PASS；RELA/RELR、PT_DYNAMIC、GOT 归因、smaps CoW；误报量化 6433B→485B→0B | `LINUX-1/2/3/4` |
| F13 归因与误报治理 | 12 组 E1–E9 证据分级、hookscan/hookchain 检测面、同 DLL IAT 盲区、EDR hook 归因；`edr-hook-kb` 不纳入 | 误报边界与组合原则（归因/知识库明确不做） |
| 07 macOS/iOS | M1/M3/M4/M7/M8/M14/M16/M18；ARM64 trampoline 7/7；dyld/csops/匿名 RWX 静态分析 | `MAC-1` 至 `MAC-6` |
| 08 Android native | M01–M06/M19/M29；maps 特征并集 14 行、命名页、PLT/GOT、trampoline 表；ART JIT 豁免 | `AND-1` 至 `AND-4` |
| 15 eBPF/时序 | 用户态时序 PoC（TPR 100%/FPR 5%）、负载漂移 FP 100%→~20%；ebpf 部分只读 | `ADV-3`（时序辅助）；eBPF 不作实现 |

研究报告第六节的关键负结果已直接反映到边界与排除项：旧 Frida 线程名/D-Bus/dlsym
探针失效、红区 canary 对 Interceptor 无效、VerifyELF `.got` 仅覆盖缺陷、got-audit 对运行时
GOT 槽自/匿名目标盲区、lazy binding 误报、btrfs 设备号失配、subhook PIE 静默无蹦床、
非 root 静默降级应报 unknown、时序负载漂移误报、执行 `mprotect` 会留下痕迹等。实现
探针时应把这些作为回归用例/边界，而不是重新引入为检测信号。

## 7. 夹具、示例与验证

- **夹具目录** [tests/fixtures/README.md](tests/fixtures/README.md)：
  - `golden_patches.rs`：subhook 14B、frida-gum 16B、PolyHook INPLACE 23B、SafetyHook FF 14B、
    MinHook relay 14B、ARM64 `LDR X16,#8; BR X16` / `LDR X16,#8; RET X16` / `ADRP+ADD+BR`、
    ARM `LDR PC,[PC,#-4]`，以及正常 x86_64/ARM64 序言负样本。
  - `headers.rs`：最小 ELF64 头（64B）、PE32+ 头（432B，含一个 `.text` 节表项）、Mach-O 64
    ARM64 头（32B）；均非完整可加载映像。
  - `self_maps.txt` / `self_maps_clean.txt`：合成 `/proc/self/maps`，覆盖 frida-agent memfd、
    命名页、匿名 `rwxp`、JIT 豁免、deleted 数据映射与干净基线。
  - `smaps_clean.txt` / `smaps_anomalous.txt`：合成 `/proc/self/smaps` 干净与异常
    （`r-xp` 页 `Private_Dirty: 4 kB` / `Anonymous: 4 kB`）片段。
- **冒烟测试** [tests/hook_smoke.rs](tests/hook_smoke.rs)：在 `protect-hook` 下验证
  `check` 不 panic 且返回 `None` 或可 `verify` 令牌；对全部黄金向量和未知架构调用
  `classify_patch` 不 panic、`PatchInfo` 字段可访问、`patch_len <= 输入长度`；
  具体分类/框架断言由 `pattern` 模块单元测试覆盖。
- **示例** [examples/hook_report.rs](examples/hook_report.rs)：使用 `check(0/1/3)` 与
  `pattern::classify_patch` 小样本，以 `probe`/`status`（`pass`/`risk`/`none`/`error`）
  对齐表格输出。
- **本分支验证命令**（Linux 宿主）：

```text
cargo fmt --all
cargo clippy -p lib-unknown-protect --all-targets --features protect-hook --offline -- -D warnings
cargo test -p lib-unknown-protect --features protect-hook --offline
cargo check -p lib-unknown-protect --examples --features protect-hook --offline
cargo doc -p lib-unknown-protect --no-deps --features protect-hook --offline
```

限制：以上是技术验证流程，不是检测能力证明；Windows/macOS/Android 的实机/真机/CI
验证仍待对应平台流水线补齐；`protect-hook-advanced` 探针的阈值与误报治理需在各目标
环境重新标定。
