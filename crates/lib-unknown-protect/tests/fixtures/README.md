# Hook 检测夹具（`tests/fixtures/`）

本目录提供 `hook` 探针测试复用的静态数据；`tests/hook_smoke.rs` 断言黄金向量
的形态/框架/歧义与头/maps 夹具，`unix::maps`、`linux::smaps` 单元测试与
`android` 解析器测试也直接接入以下夹具。

> **合成说明**：本目录所有字节数组、maps/smaps 文本均为手写合成夹具，不来自真实
> 框架产物、真实二进制或真实系统抓取，仅用于验证解析器与分类规则的自洽性及边界
> 行为，不能作为真实环境兼容性或检出能力的证明。真实环境判定请使用
> `cargo run --release -p lib-unknown-protect --example report --all-features`
> 并在不同环境人工对比结果（建议设置 `REPORT_FORMAT=tsv` 保存）。

## 文件

| 文件 | 内容 | 预期用途 |
|:-----|:-----|:---------|
| `golden_patches.rs` | x86/x64、ARM64、ARM 的 patch / trampoline 黄金字节数组，以及干净序言负样本 | `pattern::classify_patch` / trampoline 解码测试 |
| `headers.rs` | 最小 ELF64 头、PE32+ 头（含一个 `.text` 节表项）、Mach-O 64 ARM64 头 | `lib-unknown-binfmt` 解析器与字段断言；ELF 头需补程序头才完整，不是完整可加载文件 |
| `self_maps.txt` | 合成 `/proc/self/maps`：frida-agent memfd、命名页（bytehook/shadowhook）、匿名 `rwxp`、JIT 豁免、deleted 数据映射 | `unix::maps` / Android 解析器与命名页测试 |
| `self_maps_clean.txt` | 合成干净 `/proc/self/maps`（普通库、堆、栈、vvar、vdso） | 负样本 / 低误报测试 |
| `smaps_clean.txt` | 合成 `/proc/self/smaps`：干净 `r-xp` 代码页 + 正常脏的 `rw-p` 堆页 | `linux::smaps` 负样本（不得把数据页误报为代码页 CoW） |
| `smaps_anomalous.txt` | 合成 `/proc/self/smaps`：`r-xp` 代码页 `Private_Dirty: 4 kB` / `Anonymous: 4 kB` | `linux::smaps` 瞬态 patch / 页私有残留正样本 |

## 黄金字节速查

| 名称 | 长度 | 字节（十六进制） | 备注 |
|:-----|-----:|:-----------------|:-----|
| `SUBHOOK_14B` | 14 | `68 00 00 00 00 C7 44 24 04 00 10 00 00 C3` | subhook 远距 jmp64，目标 `0x0000100000000000` |
| `FRIDA_GUM_16B` | 16 | `FF 25 02 00 00 00 0F 0B 90 78 56 34 12 7F 00 00` | 前 8B 形态 + `0F 0B` 指纹 + abs64 目标 `0x7F1234567890` |
| `POLYHOOK_INPLACE_23B` | 23 | `48 8D 64 24 80 50 48 B8 A0 78 56 34 12 7F 00 00 48 87 04 24 C2 80 00` | INPLACE 模板，abs64 目标 `0x7F12345678A0` |
| `SAFETYHOOK_FF_14B` | 14 | `FF 25 00 00 00 00 B0 78 56 34 12 7F 00 00` | 就地 FF hook，abs64 目标 `0x7F12345678B0` |
| `MINHOOK_RELAY_14B` | 14 | `FF 25 00 00 00 00 C0 78 56 34 12 7F 00 00` | 与 SafetyHook FF 字节同形；靠 relay 所在区域区分 |
| `ARM64_LDR_X16_BR_X16_8B` | 8 | `50 00 00 58 00 02 1F D6` | 通常后接 8B 绝对目标 |
| `ARM64_LDR_X16_RET_X16_8B` | 8 | `50 00 00 58 00 02 5F D6` | ShadowHook resume_ip 变体 |
| `ARM64_ADRP_X17_ADD_X17_BR_X17_12B` | 12 | `51 00 00 90 31 22 00 91 20 02 1F D6` | 页内立即数为示例 |
| `ARM_LDR_PC_PC_M4_4B` | 4 | `04 F0 1F E5` | 通常后接 4B 绝对目标 |
| `CLEAN_X64_PROLOGUE_16B` | 16 | `55 48 89 E5 48 83 EC 10 89 7D FC 89 75 F8 90 90` | 极简负样本；不构成完整函数 |
| `CLEAN_ARM64_PROLOGUE_16B` | 16 | `FD 7B BF A9 FD 03 00 91 E0 07 00 F9 C0 03 5F D6` | 极简负样本；不构成完整函数 |

## `self_maps.txt` 行的预期语义

- `frida-agent-64.so (deleted)`、`/memfd:frida-agent-64.so`：Frida agent memfd 痕迹。
- `[bytehook-plt-trampolines]`、`[bytehook-stack]`、`[shadowhook-enter]`：Android
  `prctl(PR_SET_VMA_ANON_NAME)` 命名页，高置信框架特征。
- 无路径、`ino=0`、`dev=0`、`rwxp` 的匿名行：注入 trampoline/shellcode 信号。
- `[anon:dalvik-jit-code-cache]`、`[anon:dalvik-zygote]`、`[anon:jit-code-cache]`、
  `/memfd:jit-cache`（`r-xp` 而非 `rwxp`）：合法运行时/JIT 豁免样本；探针不得
  把仅因命名或权限可执行但无写入的映射直接判为匿名 `rwxp`。
- `/data/local/tmp/libhelper.so (deleted)`：deleted 数据映射样本（`rw-p`，非可执行）；
  是否告警取决于探针规则，不应与匿名可执行页混为一谈。
- `[vdso]`/`[vvar]`/`[stack]`/`[heap]`：常规内核/加载器映射，干净负样本。

## `headers.rs` 注意事项

- `ELF64_HEADER_64B` 仅 64 字节头，声明 1 个程序头但未附程序头数据。
- `PE32_PLUS_HEADER_432B` 包含 DOS 头、PE 签名、COFF 头、PE32+ 可选头（240B）
  与一个 `.text` 节表项；`PointerToRawData = 0x400` 超出数组长度，节数据未提供。
- `MACHO64_ARM64_HEADER_32B` 仅 32 字节头，无 load command。
- `tests/hook_smoke.rs` 使用共享解析器读取 PE/Mach-O 头字段，并验证纯 ELF64 头被拒绝、
  补上一个 `PT_LOAD` 程序头后可完整解析；不要假设数组本身是完整可加载文件。
