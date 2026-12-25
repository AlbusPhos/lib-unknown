# `detect::hook` 探针说明

`protect-hook` 是默认关闭的 opt-in 特性，提供进程内、只读的 hook / 完整性探针。所有探针返回 `Option<u64>`：`Some(token)` 经 `lib_unknown_opaque::verify` 校验后，`true` 表示通过、`false` 表示命中风险；`None` 表示平台不支持、读取失败、基线缺失或无法判定，不得当作通过。聚合入口 `check(n)` 按平台合并可判定令牌：`None` 不参与聚合，任意风险令牌使整体为 `false`，全部不可判定返回 `None`。

## 公共约定

- 探针不 panic；输入截断、畸形、不可读或超限时返回 `None`。
- 只读：不修改内存权限、不写内存、不安装信号 / VEH 处理器、不恢复 hook。
- 读取有界：maps/smaps/fd、模块表与导出表均设上限，截断结果不判为通过。
- ELF / PE / Mach-O 解析使用 `lib-unknown-binfmt`。
- 聚合 `check` 保持「`None` 不参与聚合、全部不可判定返回 `None`」；不新增 `dbg` + `hook` 联合 API，调用方可用 `token_and` 组合独立探针。

## 探针目录

| 模块 | 探针 | 检测内容 |
|:-----|:-----|:---------|
| `pattern` | `classify_patch*`、`decode_arm64`、`match_framework` | 平台无关的 patch 形态分类、ARM64 解码与框架签名匹配（纯逻辑） |
| `unix::maps` | `maps`、`maps_suspicious`、`anonymous_rwx`、`unexpected_libs` | `/proc/self/maps` 可疑映射、匿名 RWX、启动模块基线外的意外库 |
| `unix::fd` | `fd` | `/proc/self/fd` 中的 Frida / 注入残留 |
| `unix::dbi` | `dbi`、`check` | maps / fd / 意外库 DBI 组合聚合 |
| `linux::integrity` | `prologue`、`prologue_self`、`prologue_libs`、`text_integrity` | 自身 / libc 函数序言、序言聚合与全部可执行段磁盘↔内存 diff |
| `linux::smaps` | `page_private` | 可执行文件映射的私有脏页 / CoW 残留 |
| `linux::got` | `got` | ELF GOT/PLT 槽校验 |
| `android` | `named_pages`、`maps_features`、`plt_got`、`check` | Android 命名页、maps 特征、PLT/GOT 三重校验与平台聚合 |
| `macos` | `text_permissions`、`dyld_images`、`csops_status`、`check` | `__TEXT` 权限、dyld 镜像、`csops` 状态与平台聚合 |
| `windows::exports` | `ntdll_stubs`、`export_prologue`、`dbg_api_integrity` | ntdll / 系统 DLL 导出序言与调试 API 完整性 |
| `windows::tables` | `eat`、`iat` | PE 导出表 / 导入表校验 |
| `windows::memory` | `private_exec_pages`、`text_integrity` | 私有可执行页与可执行节磁盘↔内存 diff |
| `hook::check` | `check` | 平台聚合入口（Linux/Android/Windows 核心 + 随机补充；macOS 委托 `macos::check`） |

## 边界与验证

- 非目标平台上的系统探针返回 `None`。
- 重定位、loader 写入、合法 JIT、lazy binding、IFUNC 与弱符号等按各探针内部规则豁免；缺失基线或版本不一致时返回 `None`。
- 历史 `protect-hook-advanced`、`linux::snapshot`、Android trampoline/线程名与 macOS 断点字/trampoline/匿名 RWX 探针已移除，不保留弃用桩。
- Linux 路径已由单元测试和 `hook_report` 示例覆盖；Windows / macOS / Android 路径仍需对应平台 CI 或真机验证。

相关文件：

- [README.md](README.md)：公开接口与特性说明
- [examples/hook_report.rs](examples/hook_report.rs)：`check` 与 patch 分类示例
- [tests/hook_smoke.rs](tests/hook_smoke.rs)：公开 API 冒烟测试
- [tests/fixtures/README.md](tests/fixtures/README.md)：测试夹具说明
