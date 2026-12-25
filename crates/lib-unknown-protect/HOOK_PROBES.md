# `detect::hook` 探针说明

`protect-hook` 是默认关闭的 opt-in 特性，提供进程内、只读的 hook / 完整性独立探针。所有令牌型探针返回 `Option<u64>`：`Some(token)` 经 `lib_unknown_opaque::verify` 校验后，`true` 表示通过、`false` 表示命中风险或核心输入被截断/缺失；`None` 表示平台不支持、辅助数据缺失或无法判定，不得当作通过。本模块**不提供跨探针聚合或评分入口**，调用方按需分别调用独立探针。

## 公共约定

- 探针不 panic；核心进程视图被截断、畸形、超限或不可读时按风险编码（`Some(false)`）；单个辅助模块文件不可读、版本门控不匹配、解析失败或未知符号返回 `None`。
- 只读：不修改内存权限、不写内存、不安装信号 / VEH 处理器、不恢复 hook。
- 读取有界：maps/smaps/fd、模块表与导出表均设上限；扫描预算耗尽/截断按风险编码。
- ELF / PE / Mach-O 解析使用 `lib-unknown-binfmt`。
- `unix::maps::unexpected_libs` 需要调用方先显式调用 `unix::maps::init_baseline()` 建立基线；未初始化或已 `reset_baseline()` 时返回 `None`。

## 探针目录

| 模块 | 探针 | 检测内容 |
|:-----|:-----|:---------|
| `pattern` | `classify_patch*`、`decode_arm64`、`match_framework` | 平台无关的 patch 形态分类、ARM64 解码与框架签名匹配（纯逻辑） |
| `unix::maps` | `maps`、`maps_suspicious`、`anonymous_rwx`、`unexpected_libs`、`init_baseline`、`reset_baseline` | `/proc/self/maps` 可疑映射、匿名 RWX、显式模块基线外的意外库 |
| `unix::fd` | `fd` | `/proc/self/fd` 中的 Frida / 注入残留 |
| `linux::integrity` | `prologue_self`、`prologue_libs`、`text_integrity` | 自身 / libc 函数序言、全部可执行段磁盘↔内存 diff |
| `linux::smaps` | `page_private` | 可执行文件映射的私有脏页 / CoW 残留 |
| `linux::got` | `got` | ELF GOT/PLT 槽校验 |
| `android` | `named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy` | Android 命名页、maps 特征、PLT/GOT 三重校验 |
| `macos` | `text_permissions`、`dyld_images`、`csops_status` | `__TEXT` 权限、dyld 镜像、`csops` 状态 |
| `windows::exports` | `ntdll_stubs`、`export_prologue`、`dbg_api_integrity` | ntdll / 系统 DLL 导出序言与调试 API 完整性 |
| `windows::tables` | `eat`、`iat` | PE 导出表 / 导入表校验 |
| `windows::memory` | `private_exec_pages`、`text_integrity` | 私有可执行页与可执行节磁盘↔内存 diff |

## 边界与验证

- 非目标平台上的系统探针返回 `None`。
- 重定位、loader 写入、合法 JIT、lazy binding、IFUNC 与弱符号等按各探针内部规则豁免；缺失辅助基线或版本不一致时返回 `None`。
- 历史 `protect-hook-advanced`、`linux::snapshot`、`unix::dbi`、聚合 `check`、Android trampoline/线程名与 macOS 断点字/trampoline/匿名 RWX 探针已整体移除，不保留弃用桩。
- Linux 路径已由单元测试与示例覆盖；Windows / macOS / Android 路径仍需对应平台 CI 或真机验证。

相关文件：

- [README.md](README.md)：公开接口与特性说明
- [examples/hook_report.rs](examples/hook_report.rs)：pattern 分类示例（含合成样本，预期 `risk`）
- [tests/hook_smoke.rs](tests/hook_smoke.rs)：公开 API 冒烟测试
- [tests/fixtures/README.md](tests/fixtures/README.md)：测试夹具说明
