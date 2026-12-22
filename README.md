# agy-qqofficialbot

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.0-339933.svg)](https://nodejs.org/)
[![Antigravity Plugin](https://img.shields.io/badge/Antigravity_Plugin-v1.3.0-1D4ED8.svg)](plugin.json)

将官方 **Google Antigravity CLI (`agy`)** 桥接到 **腾讯 QQ 官方机器人（`@tencent-connect/qqbot-nodejs`）** 的沙箱化 MCP 桥接服务，默认按频道隔离、Fail-Closed 访问控制、严格白名单配置预检、文件投递防 `E2BIG`、全工具鉴权与 SSRF 防护。

> **Sandboxed MCP bridge for Google Antigravity (`agy`) ↔ Tencent QQ Official Bot** · [English Documentation](README.en.md) · [Plugin Manifest](plugin.json) · [Setup Skill](skills/agy-qqofficialbot-setup/SKILL.md)
>
> **Antigravity Plugin（仅面向运维个人开发用户）**：仓库根目录提供官方标准 `plugin.json`、`assets/logo.svg` 与运维部署技能 `skills/agy-qqofficialbot-setup/SKILL.md`（根目录保持干净，不自动向开发者全局环境挂载默认人格 Agent；可选人格模板统一置于 `config/agents/` 下供 `qqbot` 运行用户按需部署）。请在你**个人开发 OS 用户**下通过官方 CLI 从干净源安装：`agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot`（或单独克隆一份**不含 `.env` 与 `data/` 的干净目录**后执行 `agy plugin validate --strict <clean-dir> && agy plugin install <clean-dir>`）。**切勿对包含 `.env`/`data/`/`workspace/` 的运行中部署目录执行 `agy plugin install` 或软链至 `~/.gemini/config/plugins/`**；运行无头机器人的专用 OS 用户（如 `qqbot`）无需也不要安装此插件。

## 核心特性

- **100% 官方合规路径 + 可选 `--agent` 轮次物理隔离**
  - 仅调用官方 `agy` CLI（`--sandbox --output-format json --disable-slash-commands`），不逆向私有接口、不做多账号自动轮换；对 `AGY_MODE`、`AGY_EFFORT`、`AGY_AGENT` 执行 Fail-Closed 启动与调用前正则/白名单校验。
  - **互动轮挂载人格 / 后台轮跑纯净素体**：配置 `AGY_AGENT`（如 `gemini-nyan`）时，仅在正常 QQ 聊天互动轮追加 `--agent <AGY_AGENT>`；静默归档轮与 `mw` 记忆保存轮**强制不传 `--agent`**，防止角色口癖污染 `BOT_DATA_DIR/memories/` 与摘要。仓库内置开箱即用的「双子星（Gemini娘）」原生 Agent 模板（[config/agents/gemini-nyan.md](config/agents/gemini-nyan.md)）与免配 CLI 目录的纯提示词合集版（[config/system-prompt.gemini-nyan.example.txt](config/system-prompt.gemini-nyan.example.txt)）。
- **默认按频道隔离（`SESSION_SCOPE=channel`）**
  - 每个群聊与私聊拥有**独立会话（`channel-sessions.json`）、独立工作子目录（`workspace/channels/<slug>/`）、独立 `inbox/`、独立 `stickers/` 与独立受托管长期记忆（存于工作区外的 `BOT_DATA_DIR/memories/<slug>.md`）**，每轮只处理单一频道。
  - 全量文本历史档案存于模型工作区之外的 `BOT_DATA_DIR/history/`；`qq_get_recent_messages` 强制校验当前 `turn_id` 授权频道（移除 `chat: "all"`），仅可通过显式 `CROSS_CHAT_READ_ALLOW` 策略表放行特定跨群读；`qq_recall_message` 校验单段安全 ID 与本频道机器人消息归属（防 API 路径穿越）；`channel` 模式下默认禁止跨频道读取共享 `AGY_BRAIN_DIR` 图片（`ALLOW_BRAIN_IMAGES=0`）。
  - 如在完全互信的小圈子需要跨群共享上下文，可显式设置 `SESSION_SCOPE=global`（启动时将打印边界提示）。
- **仅 `@` 触发 + 完整消息积压（可选活跃大群精简）+ 文件投递**
  - **默认模式（`PRUNE_IDLE_CHAT=0`）**：未 `@` 的普通群聊消息完整保留在积压队列中，不丢弃旧消息、不省略附件路径；受 `MAX_PROMPT_BYTES`（默认 `64 KiB`）单轮字节预算与 `MAX_GLOBAL_PENDING` 防 OOM 上限保护。当单轮积压多条 `@` 消息超出字节预算时，保底纳入最新 1 条（单条超限时按 UTF-8 字符边界安全截断），其余较早 `@` 消息自动放回本频道队列留待下一轮处理（受重试/队列上限保护，触顶时向被舍弃发送者回复“消息过多，请稍后重发。”，绝不静默丢弃）。
  - **可选活跃大群精简（`PRUNE_IDLE_CHAT=1`）**：开启定时静默归档（发送与 `mw` 均禁用）、积压/前置条数上限与早期附件路径折叠。
  - **文件投递与防注入围栏**：完整 Prompt（含随机 `turn_id` 与用随机 nonce 围栏 `<<<UNTRUSTED_CHAT_DATA_...>>>` 包裹并清洗换行/控制字符的用户消息）写入 `0600` 权限的 `.turns/prompt-<rand>.txt`，CLI `-p` 仅传极短固定指针，彻底消除 Linux 128 KiB `E2BIG` 并避免聊天内容与 `turn_id` 暴露在 `ps` 命令行；执行结束立即删除临时文件，失败时群聊与私聊均返回明确提示而不静默丢消息。
  - **裸 `@` 关联前置 & 持久化引用解析（`ref-index.json`）**：按 `(频道, 发送者)` 保留近 180 秒最多 3 条前置消息；引用解析严格限定同频道，避免跨群引用串扰；inbox 滚动清理自动保护待处理与近期引用附件。
- **16 个全鉴权 Streamable HTTP MCP 工具（`http://127.0.0.1:18791/mcp`）+ QQ API v2 进阶能力**
  - **HTTP 层**：强制校验 `Host` 头、`Origin`（存在时）与常数时间 `Authorization: Bearer` 令牌；回环地址未显式配置 `MCP_AUTH_TOKEN` 时自动持久化生成 `0600` 随机令牌至 `data/mcp-auth.token`；绑定非回环地址且未设 `MCP_AUTH_TOKEN` 时 Fail-Closed 拒绝启动；完整捕获畸形 JSON / `null` / `ECONNRESET` 避免崩溃。
  - **工具层**：**全部 16 个工具均强制校验活跃 `turn_id` 与按轮次类型限定的能力白名单**（静默归档轮禁用全部工具；记忆保存轮仅放行 `mw`，禁用 `web_fetch` 与贴纸/发送/卡牌工具）。
  - `mw`：长期记忆存于模型工作区之外的 `BOT_DATA_DIR/memories/`（杜绝模型通过 `write_file` 绕过护栏），自动备份 `.bak`，内置防误清空护栏（旧文件 `>=400` 字符且缩短超过 `50%` 需显式 `confirm_shrink: true`），支持 `MEMORY_WRITE_POLICY=owner`（要求批次内全部提问者均为管理员），注入时使用每轮随机 nonce 围栏 `<<<UNTRUSTED_MEMORY_DATA_...>>>` 防静态闭合逃逸。
  - `qq_send_image` / `qq_send_voice` / `qq_send_video` / `qq_send_file`：均校验活跃工作区 `realpath` 白名单、拒绝内部文件（`memory.md`/`memory.md.bak`/`people.md`/`.turns/`/`BOT_DATA_DIR`）或校验公网 HTTPS URL 防 SSRF，并按类型强制验证魔数（图片 jpg/png/gif/webp；语音 silk/amr/wav/mp3；视频 mp4/mov/webm/avi/flv）。
  - `qq_generate_image`：受每轮（默认 `1`）与每日（默认 `20`）独立配额（即使 `send_to_qq=false` 也计入）及 `IMAGE_API_ALLOWED_MODELS` / `IMAGE_API_ALLOWED_SIZES` 白名单约束。
  - `qq_send_text`：UTF-16/ZWJ 代理对安全切分（不劈断 emoji），超段截断时在末段追加截断提示并在返回值中显式报告 `truncated` 与 `dropped_chunks`；支持可选 `QQ_SANITIZE_TEXT=1` 气泡净化、`QQ_MARKDOWN_SUPPORT=1` 原生 Markdown（`msg_type=2`，未开通权限时自动回退纯文本 `msg_type=0`）以及安全内联键盘 `buttons`（仅允许 `command` 与正则校验 `callback`，硬拦截 URL 跳转按钮，无权限自动降级）。
  - **C2C 流式打字机、按钮交互回调、加群/加好友事件与 C2C 主动召回（全部默认关闭/按需开启）**：`C2C_STREAM_ENABLED=1` 通过 `agy --output-format stream-json` + `bot.openStream` 实现私聊实时打字机流式回复（失败自动回退纯文本，已调发送工具不重复发）；`INTERACTION_ENABLED=1` 订阅 `INTERACTION_CREATE`（`1 << 26`）安全处理按钮回调、赞踩反馈与清空会话；`rawEvent` 监听 `GROUP_ADD_ROBOT`/`GROUP_DEL_ROBOT`/`FRIEND_ADD`/`FRIEND_DEL`（可选被动欢迎语与内存队列清理）；`ALLOW_C2C_WAKEUP=1` 与管理员 `/wakeup <p_XX|user_openid> <消息>` 支持受每日配额约束的 C2C 30 天内召回（`is_wakeup=true`）。
  - `web_fetch`：逐跳 DNS 解析 + 完整 IPv4/IPv6 私网拦截 + 直连 `--resolve` 钉死 IP、`curl -q --max-filesize`、代理经 `--config -` 标准输入传递（不进 `ps`）、日志自动脱敏 URL 查询参数。
  - `sts_search_cards` / `sts_send_card`（启用 `STS_MEME_ENABLED=1` 时生效）：按卡名/职业/效果/历史版本检索并一步向群内发送《杀戮尖塔》一代/二代原版及升级版（`{卡牌名}+` 或 `upgraded: true`，如 `耸肩无视+`）高清卡图（省略 `caption` 即单发纯卡图，如发表情包般省事；历史记录仅记纯文本摘要，不往后续上下文塞图片）。
- **Fail-Closed 访问控制、防提权 `/link` 与安全前置检查**
  - 仅订阅并处理 QQ 群聊与 C2C 私聊事件（WebSocket `intents` 限定 `GROUP_AND_C2C`，入站层与 `checkGroupAccess` 双重 Fail-Closed 拒收频道 `guild` / `dm` 事件）。
  - `ALLOWED_GROUPS` 留空且未显式设置 `ALLOW_ALL_GROUPS=1` 时默认拒绝所有群聊；支持 `BLOCKED_OPENIDS` 与按 `(频道, 发送者)` 入站限流（默认 15s 冷却 / 20 次/小时，管理员豁免；对直接 `@`/私聊触发消息在下载附件与写入历史之前生效，未 `@` 群附件下载另受轻量每分钟频控保护）。
  - **`OWNER_OPENIDS` 仅直接比对原始 QQ 事件 ID**，永不信任可合并的 `person.identities`；管理员身份禁止参与 `/link` 合并；新增 `/myid` 便于首次部署获取本人原始 ID。
  - `/link` 改为**私聊生成 → 群聊消费**单向流程（群聊禁止明文发出绑定码），升级为 8 位 40-bit 高熵字符码（90 秒有效、用完即废、按发送者每小时限 5 次失败、误输格式亦被命令层拦截不落入 LLM/历史）；若在群内误未 `@机器人` 发出或被限流，码将自动作废并向创建者私聊告警，绑定成功后亦向创建者私聊发确认。
  - 启动时默认运行 Fail-Closed 预检（支持独立控制 `SANDBOX_PREFLIGHT_USERNS` 与 `SANDBOX_PREFLIGHT_SETTINGS`）：验证 Linux 非特权 user namespace 可用性与 `settings.json`（强制 `enableTerminalSandbox=true`、`toolPermission` 严格白名单 `proceed-in-sandbox|request-review|strict`、`permissions.allow` **无条件严格白名单仅放行已注册的 16 个 `mcp(qqbot/<tool>)`**、强制校验 `BOT_DATA_DIR`/`ENV_FILE`/`antigravity-oauth-token`/`AGY_CLI_HOME` 及 `~/.gemini/config`/`~/.ssh`/`~/.bashrc`/`~/.bash_profile`/`~/.bash_login`/`~/.profile`/`~/.zshrc`/`~/.config`/`~/.local` 的 `permissions.deny` 覆盖；缺失任一已注册 MCP 工具、误配会破坏 Linux `sbox` 的 `read_file(/proc)` 或缺失回环/元数据 `read_url(...)` 规则时显式打印 `[SANDBOX AUDIT WARN]` 告警），并校验 `AGY_MODE` / `AGY_EFFORT` 白名单；子进程环境变量采用**最小白名单**且强制合并回环地址进 `NO_PROXY`/`no_proxy`，并支持 systemd `LoadCredential=` 零环境变量传递密钥。

## 安全边界说明（重要）

请务必理解本桥接层的实际隔离边界，按威胁模型选择部署方式：

1. **终端沙箱依赖宿主机内核支持**：`agy --sandbox` 在 Linux 上依赖非特权 user namespace；若容器/内核禁用了 user namespace，`--sandbox` 会静默退化。本桥默认启用 `SANDBOX_PREFLIGHT=1`（可按需拆分为 `SANDBOX_PREFLIGHT_USERNS` 与 `SANDBOX_PREFLIGHT_SETTINGS`，外部容器隔离 userns 时优先设 `SANDBOX_PREFLIGHT_USERNS=0` 以保留 `settings.json` 审计）并 Fail-Closed；另提供 `npm run probe:sandbox` 做带真 `execve` `/proc/$PPID/environ` canary、`BOT_DATA_DIR` canary 与 `.turns/` 正向读取对照的实机探针验证（**请注意该 LLM 探针的固有边界**：canary 未泄露与 `.turns/` 正向读取由宿主机直接实测有效，但各项检查的“已阻止 / blocked”结论由模型自报，不能替代内核 userns 与 `settings.json` 硬预检）。
2. **内置文件工具与单 UID 共享 `agy` 的边界**：`agy` 的 `read_file`/`write_file`/`read_url` 由 `~/.gemini/antigravity-cli/settings.json` 的绝对路径 `permissions.deny` 管理，不受 OS 终端沙箱约束（参见 [config/agy-settings.example.json](config/agy-settings.example.json)，已包含对 `BOT_DATA_DIR`、`/run/credentials`、`~/.gemini/antigravity-cli`、`~/.gemini/config` 及 shell/PATH 敏感目录的读写拒止）。在**单 OS 用户共享同一 `agy` 安装**的部署下，`SESSION_SCOPE=channel` 隔离了会话上下文、MCP 频道授权、工作区外长期记忆（`DATA_DIR/memories/`）、工作区外历史档案（`DATA_DIR/history/`）以及各自 `cwd`，但**无法在 OS 层阻止模型内置 `read_file` 越过 `cwd` 读取同级 `workspace/channels/` 下其他频道的入站附件、表情包（`stickers/`）、生图产物（`generated/`）及进行中轮次的瞬时 `.turns/prompt-*.txt`**；若存在高对抗多租户需求，请为高/低信任群部署独立容器或独立 OS 用户。
3. **全局串行运行器为共享资源**：虽然会话上下文按频道隔离，但单个桥进程与底层 `agy` 账号配额仍是全局串行共享资源；任意被允许群里的成员都可能占用轮次时间与配额，入站限流（`INBOUND_MIN_INTERVAL_SEC` / `INBOUND_MAX_PER_HOUR`）仅用于压低速率而非租户级配额硬隔离。
4. **防误发护栏 vs 硬隔离**：`qq_send_image` / `qq_send_file` 对工作区内 `.turns/` 等文件的阻断属于**防误发护栏**；真正需保密的数据（`.env`、OAuth token、`BOT_DATA_DIR/history`、`BOT_DATA_DIR/memories`）已全部移出模型工作目录，并配合绝对路径 `deny`、systemd 硬化与 `LoadCredential=` 隔离。
5. **代理模式与 IP 钉死的 SSRF 边界**：配置 `AGY_PROXY` 时，直连 `--resolve` 钉死 IP 无法覆盖代理侧 DNS 解析，请在代理服务侧同步封禁回环/私网出口；入站附件与外部生图 URL 下载通过 `src/pinned-fetch.mjs` 实现兼容 Node ≥20（`autoSelectFamily` / `{ all: true }`）的原生 `lookup` IP 钉死并逐跳重校验重定向。
6. **Prompt 文件投递对 `agy` 行为的依赖**：本桥通过 `-p` 短指针引导模型调用 `read_file` 读取工作区内 `.turns/prompt-*.txt`（规则与 `turn_id` 置顶并在结尾重申，同时受 `MAX_PROMPT_BYTES` 预算约束），其可用性依赖目标宿主机 `agy` 在 headless `proceed-in-sandbox` 下自动放行当前工作目录内的 `read_file`；部署后请运行 `npm run probe:sandbox` 中的 `.turns/` 正向对照实机核验。

## 系统架构

```text
QQ 群 / 私聊
   │ (QQ Official Bot WebSocket，直连不走代理)
   ▼
agy-qqofficialbot (src/bot.mjs + security.mjs + storage-guards.mjs + pinned-fetch.mjs + mcp-server.mjs + mcp-tools.mjs + web-fetch.mjs)
   ├── 本地鉴权 Streamable HTTP MCP Server (http://127.0.0.1:18791/mcp, Bearer + Host/Origin, 16 tools)
   ├── 内部状态目录 (BOT_DATA_DIR, 0700, 置于模型工作区之外)
   │     ├── channel-sessions.json # 按频道独立会话 ID 与 token 计数（global 模式为 global-session.json）
   │     ├── memories/<slug>.md    # 按频道隔离的长期记忆（含 .bak，仅能经 mw 写入，global 模式为 global.md）
   │     ├── history/*.txt         # 分频道归档（自动 5 MiB 轮转，模型不可直接读文件）
   │     ├── mcp-auth.token        # 自动生成的 0600 MCP Bearer 令牌
   │     ├── qqbot-session.json    # QQ 网关断点续传状态
   │     ├── people.json           # 人物显示身份映射
   │     ├── ref-index.json        # 同频道引用消息双键索引 (最近 2000 条)
   │     ├── stickers-<slug>.json  # 按频道隔离的表情包元数据（global 模式为 stickers.json）
   │     ├── recent-history.json   # 防抖落盘的近期消息缓存
   │     └── system-prompt.txt     # 系统提示词
   ├── 沙箱工作目录 (BOT_WORKSPACE_DIR, 0700)
   │     └── channels/<chat_slug>/ # SESSION_SCOPE=channel 时每频道独立工作区
   │           ├── inbox/          # 本频道入站附件（SSRF 校验 + Node >=20 原生 IP 钉死）
   │           ├── stickers/       # 本频道表情包库（魔数校验 + SHA-256 去重；global 模式在 workspace/stickers/）
   │           ├── generated/      # 本频道生成图片
   │           └── .turns/         # 0600 临时本轮指令文件（用完即删，不走 argv）
   └── spawn agy --output-format json --sandbox --disable-slash-commands -p <短指针>
         ├── 最小白名单子进程环境变量 + 独立进程组超时清理
         └── 沙箱配置: ~/.gemini/antigravity-cli/settings.json（绝对路径 deny）
```

## 快速开始

### 1. 环境准备

- **Node.js** `>= 20.0.0`
- **curl**（`web_fetch` 依赖）
- **官方 Antigravity CLI (`agy`)**，并已完成目标运行用户的登录与核验（`agy --version`、`agy models`）
- **腾讯 QQ 开放平台机器人凭证**（[QQ 开放平台](https://q.qq.com/)）

### 2. 安装依赖与配置

```bash
git clone https://github.com/Twelve-eight/agy-qqofficialbot.git
cd agy-qqofficialbot
npm ci

cp .env.example .env
chmod 600 .env
# 编辑 .env：填写 QQBOT_APP_ID、QQBOT_APP_SECRET（首次部署可先留空 OWNER_OPENIDS 与 ALLOWED_GROUPS，
# 启动后按下方“首次获取 ID 流程”填入）。

mkdir -p data workspace && chmod 700 data workspace
cp config/system-prompt.example.txt data/system-prompt.txt
```

**首次部署获取 `OWNER_OPENIDS` 与 `ALLOWED_GROUPS` 流程：**
1. 先保持 `ALLOWED_GROUPS` 留空启动服务，在**私聊**中向机器人发送 `/myid`，获取你的私聊 `user_openid`。
2. 在目标群聊中发一条消息，从服务日志 `[ACCESS_DENY] kind=group group=<GROUP_OPENID> ...` 复制完整 `group_openid` 填入 `.env` 的 `ALLOWED_GROUPS` 并重启。
3. 重启后在目标群聊发送 `@机器人 /myid`，获取你在此群的 `member_openid`（如与私聊 `user_openid` 不同，可用逗号分隔一并填入 `OWNER_OPENIDS`）。

**从 `v1.0.x` 升级指引：**
- **必须重新注册本地 MCP 服务**：`v1.1+` 默认启用 `Authorization: Bearer` 鉴权（自动生成 `data/mcp-auth.token`），旧 `agy` MCP 注册不带令牌会被拒并返回 `401`（服务端会打印 `[MCP AUTH 401]` 重注册提示）。请执行 `MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh`。
- **旧工作区产物自动安全迁移**：`v1.1+` 默认切换为 `SESSION_SCOPE=channel`；启动时自动检测并以拒绝符号链接/目录联接、保留重名文件不覆盖、`0700`/`0600` 权限的方式将旧产物移出模型可读工作区并打印 `[UPGRADE NOTICE]`：
  - `workspace/memory.md(.bak)` → `data/memories/legacy-workspace-memory.md(.bak)`（按需拆分复制到对应 `data/memories/<slug>.md`，或显式设 `SESSION_SCOPE=global`）；
  - `workspace/people.md`（`channel` 模式）→ `data/legacy-workspace-people.md`；
  - `workspace/history/`（所有模式）→ `data/history/legacy-v1/`；
  - `workspace/inbox/`（`channel` 模式）→ `data/legacy-inbox/`；
  - 若希望继续共用旧表情包库，可显式设置 `STICKERS_SCOPE=global`。

### 3. 配置 `agy` 沙箱与鉴权 MCP

1. 参考 [config/agy-settings.example.json](config/agy-settings.example.json) 配置 `~/.gemini/antigravity-cli/settings.json`：
   - 保持 `enableTerminalSandbox: true`、`toolPermission: "proceed-in-sandbox"`；
   - `permissions.allow` 无条件严格白名单，仅允许精确列出的 16 个 `mcp(qqbot/<tool>)`（缺失任一工具会打印 `[SANDBOX AUDIT WARN]` 告警，避免无头模式下工具静默因确认失败）；
   - 将示例中的 `permissions.deny` 替换为本机真实绝对路径（或 `~/` 路径），强制覆盖 `.env`、`BOT_DATA_DIR`、`antigravity-oauth-token`、`~/.gemini/antigravity-cli`、`~/.gemini/config`、`~/.ssh`、`~/.bashrc`、`~/.bash_profile`、`~/.bash_login`、`~/.profile`、`~/.zshrc`、`~/.config`、`~/.local`，并保留回环/元数据 `read_url(...)` 拒止规则（缺失时触发告警）。**切勿在 Linux 上添加 `read_file(/proc)`**，否则 `agy --sandbox` 的 `sbox` 会遮蔽沙箱内 `/proc` 导致 `exec /proc/self/exe: no such file or directory`；如需防止读 `/proc/<pid>/environ`，请改用 systemd `LoadCredential=` 配合 `read_file(/run/credentials)`。
2. 先生成或设置 `MCP_AUTH_TOKEN`（首次启动会自动生成 `0600` 的 `data/mcp-auth.token`），再以实际运行用户注册带 Bearer 头的本地 MCP 服务：
   ```bash
   # agy 1.5.x 要求 --type 与 --header 位于 <name> 之前，脚本已按正确顺序封装
   MCP_TOKEN_FILE=./data/mcp-auth.token bash config/mcp-register.example.sh
   ```

3. **（可选）启用原生「双子星（Gemini娘）」Agent 与纯文本气泡净化**：
   ```bash
   # 将模板安装到运行用户（如 qqbot）的 Antigravity 全局 agents 目录并收紧权限
   mkdir -p ~/.gemini/config/agents && chmod 700 ~/.gemini/config/agents
   cp config/agents/gemini-nyan.md ~/.gemini/config/agents/gemini-nyan.md
   chmod 600 ~/.gemini/config/agents/gemini-nyan.md
   agy agents   # 确认出现 gemini-nyan
   ```
   随后在 `.env` 中配置 `AGY_AGENT=gemini-nyan`（建议同时开启 `QQ_SANITIZE_TEXT=1`）。
   - **搭配提示**：`data/system-prompt.txt` 仍负责承载底层协议与后台 `mw` 记忆保存规范；若从 `config/system-prompt.example.txt` 复制，请删改第 4 行“不是拟人化的群友”一句以免与互动人格冲突；若使用带 `ProtectHome=read-only` 的 systemd 单元，请在启动服务前预先放好 `~/.gemini/config/agents/gemini-nyan.md`；请同时确认目标 `agy` CLI 版本的自定义 Agent 配额策略。
   - 若不希望配置 CLI `agents/` 目录，也可直接 `cp config/system-prompt.gemini-nyan.example.txt data/system-prompt.txt` 并保持 `AGY_AGENT=` 留空。

### 4. 测试、探针与启动

```bash
# 离线静态与安全自检（语法、配置模板、敏感信息扫描、依赖许可证、缺凭据 fail-closed）
npm run check

# 完整单元与行为测试（S1 /link 防提权、S2 沙箱审计与白名单 env、S3 跨群隔离与 mw 保护、
# M1 MCP 鉴权、M2 畸形请求/断连防崩、M3 字节裁剪、M4 防注入、M5 白名单与限流、M7 魔数检查、M8 跨平台路径）
npm test

# （可选）运行一次真实 agy --sandbox 隔离探针（消耗 1 轮极短模型调用）
npm run probe:sandbox

# 前台启动
npm start
```

生产部署请参考加固后的 systemd 单元模板 [deploy/agy-qqofficialbot.service.example](deploy/agy-qqofficialbot.service.example)（内置 `RestartPreventExitStatus=1 2`、`ProtectSystem=strict`、`UMask=0077` 与 `LoadCredential=` 示例）。

## 内置零 Token 斜杠指令

在群聊中需 `@机器人` 触发；私聊中始终可用：

| 指令 | 权限 | 说明 |
| :--- | :--- | :--- |
| `/status` | 全员 / 管理员详版 | 普通用户仅看简要在线状态；`OWNER_OPENIDS` 查看模型、当前生效 `Agent`、队列积压、token 与会话 ID |
| `/whoami` | 全员 | 查看当前显示身份编号 `p_XX` 与关联渠道数 |
| `/myid` | 全员 | 群内仅返回发送者 `member_openid` 与当前群 `group_openid`（群内可见，不输出 `union_openid`）；私聊返回 `user_openid`/`union_openid`（仅私聊可见），便于首次配置 |
| `/nick <称呼>` | 全员 | 设置清洗后的自定义称呼（最长 24 字符，过滤换行与控制字符） |
| `/link`（仅私聊） | 非管理员 | 在私聊生成 8 位 40-bit 一次性跨群绑定码（90 秒有效、用完即废、不发往群聊） |
| `/link <8位码>`（仅群聊） | 非管理员 | 在目标群内**务必先 `@机器人` 再发送**以消费绑定码（未 `@` 发出或被限流将自动作废并私聊告警；成功后私聊确认；每小时限 5 次失败；管理员禁止合并） |
| `/reset` / `/new` | `OWNER_OPENIDS` | 重置当前频道会话（`channel` 模式下 `/reset all` 重置全部频道；保留 `memory.md`） |
| `/wakeup <p_XX\|user_openid> <消息>` | `OWNER_OPENIDS` | 向指定私聊用户发送 30 天内 C2C 召回消息（`is_wakeup=true`，受 `MAX_WAKEUP_PER_DAY` 每日上限与黑名单保护） |
| `/sts <卡牌名>[+] [--upgrade\|-u] [--version v0.xxx.x]` | 全员（需 `STS_MEME_ENABLED=1`） | 0-Token 查询《杀戮尖塔》初代/二代原版或升级版（`{卡牌名}+`）卡牌详情与卡图（支持中文/英文/别名、世代 `1`/`2` 与历史版本快照） |
| `/sts versions` / `/sts rank` / `/sts stats` | 全员（需 `STS_MEME_ENABLED=1`） | 查看已收录版本列表、本群卡牌梗 Top 10、塔批排行与当前群配置 |
| `/sts on\|off\|cd\|prob\|mode\|ban\|allow` | `OWNER_OPENIDS`（需 `STS_MEME_ENABLED=1`） | 开关本群「（卡牌名）了」/「（卡牌名）+了」0-Token 自动触发、调冷却/概率/模式与动态增删黑白名单 |

## 可选内置插件：《杀戮尖塔》塔言塔语（`sts-meme`）

默认关闭（`STS_MEME_ENABLED=0`）。启用后可在群聊中 0-Token 自动检测「（卡牌名）了」与升级版「（卡牌名）+了」（兼容全角 `＋`，反向 Trie 最长优先匹配、内置日常高频词黑名单、群级冷却/概率/黑白名单、触发榜单），并向模型开放 `sts_search_cards` 与 `sts_send_card` 两个便捷 MCP 工具（均支持 `{卡牌名}+` 后缀与 `upgraded: true` 参数）：

- **上下文降噪**：自动程序或 `sts_send_card` 发出的卡图在历史档案、引用索引与前置背景中均以纯文本（如 `自动程序发送了杀戮尖塔二代(v0.114.0)卡图【耸肩无视+】。`）记录且 `files: []`，不往 LLM 上下文注入图片。
- **图片优先级、升级卡降级与公私隔离**：原版与升级卡（`{卡牌名}+`）独立寻址——优先读取 `BOT_DATA_DIR/sts-meme/custom-images/`（升级卡支持 `<slug>__plus.png` / `<slug>_plus.png` / `<slug>+.png`），缺图时回退到 `rendered-images/by-hash/<render_hash>.png`（升级卡对应 `<render_hash_upgraded>.png`，历史 `--version` 严格按版本哈希隔离），若升级卡 PNG 尚未渲染则回退至带 `【{卡牌名}+】` 与升级数值的纯文本图鉴（绝不误发未升级卡图）。本 MIT 公仓仅包含插件代码与 3 卡结构模板（[config/sts-cards.example.json](config/sts-cards.example.json)），不含游戏原版图片资产；可使用 [scripts/build-sts-cards.mjs](scripts/build-sts-cards.mjs)（默认同时构建原版与升级绿标题/绿费 1:1 预渲染 PNG，支持 `--upgraded-only` 增量补建升级图）从你本机正版游戏副本离线生成至 gitignored 的 `data/sts-meme/` 目录。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。核心依赖 `@tencent-connect/qqbot-nodejs` 与 `ws` 均采用 MIT 许可证。
