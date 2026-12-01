# Pi Coding Agent 运行时维护手册（`ap pi` + `zz-ap-accelerator.ts`）

`ap` 统一维护面向 `@earendil-works/pi-coding-agent` v1.5+ 的零提示词开销扩展（`zz-ap-accelerator.ts`，经 `ap init -a pi --with-hooks --no-rules` 安装）与纯 Rust 幂等运行时补丁器（`ap pi`）。

## 常用命令

```bash
# 查看自动发现的 @earendil-works/pi-coding-agent 安装目录与 22 项补丁状态
ap pi status

# 幂等应用全部 22 项通用运行时补丁（原文件安全备份至 ~/.ap/pi-backups/<version>/，不污染 node_modules）
ap pi patch

# 仅预演不写盘
ap pi patch --dry-run

# 从 ~/.ap/pi-backups/<version>/ 一键还原原始文件
ap pi restore
```

若 Pi 安装在自定义目录，可传 `--pi-dir <path>` 或设置环境变量 `PI_PACKAGE_DIR`。

## 维护的 22 项通用 Pi v1.5+ 运行时补丁（22/22）

1. **`before_agent_start_entries`**：扩展 `emitBeforeAgentStart` 与 `AgentSession._prepareRun`，允许 `before_agent_start` 钩子返回 `entries?: SessionBoundaryDraft[]`，实现 0ms 原位清脑边界且保留完整日志与前缀缓存（兼容 esbuild 标识符重命名）。
2. **`windows_python_utf8`**：在 Windows 子进程环境中自动注入 `PYTHONUTF8=1`、`PYTHONIOENCODING=utf-8`、`LANG=C.UTF-8` 与 `LC_ALL=C.UTF-8`，根治 GBK 编解码崩溃。
3. **`codemode_sleep_and_workers`**：向 QuickJS `codemode` 沙箱注入可中止的 `await sleep(ms)`（上限 30s），并将并发 worker 上限从 `2` 提升至 `4`。
4. **`http_keepalive_and_transient_retry`**：加固 HTTP/TCP Keep-Alive（15s/28s/10s）、250ms Happy-Eyeballs 故障转移，及瞬时 TLS/DNS/Socket/网关断流（`ENOTFOUND`、`EAI_AGAIN`、`ENETUNREACH`、`EHOSTUNREACH`、`fetch failed`、`socket hang up`、`UND_ERR_*`）的抖动指数退避重试。
5. **`virtual_model_cache_warmer`**：让虚拟模型（`api === "pi-virtual"`，如 `deepseek/flash-auto`）正确匹配物理会话的 `CacheWarmer` 保温。
6. **`codemode_web_builtins`**：向 QuickJS `codemode` 沙箱注入 `setTimeout`/`clearTimeout`/`atob`/`btoa`/`TextEncoder`/`TextDecoder`/`Buffer`，且避免包装器遮蔽全局 prelude。
7. **`sequential_shell_tool_barrier`**：将 `bash`/`powershell` 作为串行屏障执行，同时保持相邻只读 `read`/搜索调用并行，消除 `bash`+`read` 竞态 `ENOENT` 并自愈早停漂移。
8. **`boundary_compaction_event`**：扩展提交边界压缩草案时同步派发 `session_compact` 事件（覆盖 bundle 与非打包 `agent-session.js`），确保缓存追踪器与扩展在自动轮换后状态干净重置。
9. **`cjk_calibrated_compaction_budget`**：对 CJK 全角字符加权并用模型实报 `prompt_tokens` 校准 `keepRecentTokens`，杜绝中文会话压缩过留 2–3 倍。
10. **`deterministic_tool_order`**：按工具名确定性字典序排列上下文工具列表，彻底杜绝 MCP 重连/重载触发的 KV-Cache 击穿。
11. **`codemode_text_returns_rendered`**：让 QuickJS `codemode` 助手函数 `text(value)` 输出并返回渲染后字符串，根除 `text(x).slice()` 的 `TypeError`。
12. **`codemode_result_output_shim`**：为 `codemode` 返回结果对象注入可写不可枚举的 `.output` 字符串兼容属性（通过 `_cloneExtensible` + 预锁定 `String.prototype.output` 兼容冻结/不可扩展容器），根除 SES/QuickJS 锁定下的 `.output.slice(...)` `TypeError`。
13. **`tool_result_preserve_codemode_structured_content`**：当扩展改写 `codemode` 子工具 `tool_result` 的 `content` 而未替换 `structuredContent` 时，完整保留原始 `structuredContent`。
14. **`windows_utf8_shell_env`**：在 `getShellEnv()`（bundle + `dist/utils/shell.js`）中锁定 Windows UTF-8 环境变量并注入跨平台非交互默认项（`GIT_TERMINAL_PROMPT=0`、`GCM_INTERACTIVE=never`、`GIT_PAGER=cat`、`PAGER=cat`、`GIT_EDITOR=true`、`GIT_MERGE_AUTOEDIT=no`、`PIP_NO_INPUT=1`、`npm_config_yes=true`，均使用 `??` 保证显式用户配置优先）。
15. **`codemode_strip_null_tool_args`**：调用 QuickJS `tools.*` 时自动剥离顶层 `null` 可选参数，防止严格 Schema 拒绝显式 `null`。
16. **`codemode_global_log_helper`**：在 QuickJS `codemode` 沙箱中暴露可写可配置的 `globalThis.log(...args)`（别名 `console.log`）。
17. **`codemode_mcp_short_aliases`**：在 worker、prelude 与执行块中提供无冲突 MCP 短别名（`tools.foo` -> `tools.mcp__server__foo`）及 `describeTool()` 后缀回退。
18. **`session_before_compact_first_wins`**：在 `ExtensionRunner.emit()` 中强制首个非空压缩结果优先（自动置位 `event.compactionClaimed = true`，保留 `cancel: true` 抢占，且后续 `{}`/`{ cancel: false }` 不覆盖先前压缩摘要）。
19. **`http_dns_stale_cache`**：向 `configureHttpDispatcher()` 中 `EnvHttpProxyAgent` 的普通 `connect` 注入 45s 新鲜 TTL + 10 分钟陈旧 IP 合并防击穿 LRU DNS 缓存（兼容 `all: true/false`、`hints`/`order`、大小写无关、并发去重且不动 `createUndiciClient()` 隧道），扛住瞬时 `ENOTFOUND`/`EAI_AGAIN`/`ETIMEDOUT`/`ESERVFAIL` 抖动。
20. **`read_eof_clamp`**：当 `read` 偏移量超过文件总行数时，返回结构化 `[Offset ... is beyond end of file ...]` 提示与 `details = { eofClamped: true, totalFileLines }`，不再抛出未捕获错误。
21. **`temp_log_cap_and_gc`**：将 Pi `OutputAccumulator` 临时日志大小封顶为 `PI_TEMP_LOG_MAX_BYTES`（默认 32 MB）并附截断标记，同时对 `os.tmpdir()` 下超 12 小时的 `pi-bash-*.log` / `pi-codemode-*.txt` 执行惰性 GC。
22. **`windows_bash_cmd_spill`**：剥离内嵌 NUL 字节并将超 20 KB 的 Windows `bash`/`powershell` 命令行透明溢出至 `%TEMP%/pi-cmd-spill/pi-cmd-*.{sh,ps1}`（`finally` 确保清理），根治 `ENAMETOOLONG` / `CreateProcess` 截断（兼容 esbuild 重命名）。

## 多扩展压缩让权协议与动态观测遮罩校准

- **压缩让权协议（Compaction Yield）**：`zz-ap-accelerator.ts` 在 `session_before_compact` 中始终先执行 `.baton` 检查点与漂移校验，随后在满足任一条件时将低推理摘要无缝让权给前序扩展或宿主：
  1. `event.compactionClaimed === true`（由补丁 #18 `session_before_compact_first_wins` 自动置位）；
  2. 环境变量设置 `AP_YIELD_COMPACT=1`；
  3. `~/.ap/profile.json` 配置 `"yield_compact": true`（或 `ap profile set --yield-compact true`）；
  4. 同伴扩展在 `pi.events` 上触发 `"ap:claim_compaction"`。
- **动态遮罩阈值校准**：`zz-ap-accelerator.ts` 读取 `~/.pi/agent/settings.json` 中当前模型的 `compaction.modelOverrides[<model>].reserveTokens`。常规模型将观测遮罩封顶至 `floor(triggerTokens * 0.85)`；高缓存折扣模型（如 DeepSeek 50:1 KV-Cache 折扣）仅在紧急高水位 `210k` 触发遮罩（永不在压缩触发线前打穿 KV-Cache），同时保持 `/ap status` 显示真实水位。

## 联动守卫感知 `ap atlas surface` 与 `ap baton frontier` 消除长任务疲劳

长会话后期仅靠上下文记忆容易误判覆盖度或重复死胡同，推荐将清脑轮换（`/ap fresh [goal]` 或 `before_agent_start` 零历史边界）与外部确定性探索前沿搭配使用：

```bash
# 1. 一次扫描源码、配置清单、归档及原生 PE/ELF/Mach-O 二进制，按 9 条正交轴线与守卫位置标注（none_nearby/guard_after/guard_before）建立前沿
ap atlas surface . --include-binaries --json | ap baton frontier seed --stdin

# 2. 按“未探轴线绝对优先”策略取出下一批 Top-K 未测目标
ap baton frontier next -k 5

# 3. 标记已测/已停项，确保每次清脑切换后绝不重跑死胡同
ap baton frontier mark <id-or-target> --status stopped --reason "已核实"
```
