# agy-qqofficialbot

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.0-339933.svg)](https://nodejs.org/)

将官方 **Google Antigravity CLI (`agy`)** 安全桥接到 **腾讯 QQ 官方机器人（`@tencent-connect/qqbot-nodejs`）** 的轻量、生产级、沙箱化 MCP 桥接服务。

> [English Documentation](README.en.md)

## 核心特性

- **100% 官方合规路径（1× 标准配额）**
  - 仅通过官方 `agy` CLI (`--sandbox --output-format json --disable-slash-commands`) 调用，不逆向私有接口、不做多账号自动轮换。
  - 严格不传 `--agent` 参数且不使用自定义 Agent 定义（避免 4× 配额消耗），全部规则与人格通过外部 `system-prompt.txt` 与 MCP 工具承载。
- **仅 `@` 触发 + 完整消息积压（可选开启闲聊精简）**
  - **默认模式（`PRUNE_IDLE_CHAT=0`，完整积压不省略）**：未 `@` 的普通群聊消息全部保留在队列积压中，**不丢弃旧消息、不省略任何附件路径**；待收到 `@` 时经短防抖（默认 `2.5s`，上限 `10s`）一并将完整前置消息与尾部 `=== 当前需要解答的 [已@你] 消息 ===` 交给模型。
  - **可选活跃大群精简模式（`PRUNE_IDLE_CHAT=1`）**：针对高频活跃大群一键开启防噪/省额优化——每满 `IDLE_DIGEST_COUNT`（默认 `20`）条触发一次禁发静默消化轮、限制队列积压上限（默认 `60`）与问答前置上限（默认 `12`），并折叠早期无关闲聊附件路径（仅最近 2 条与 `@` 发送者自身展开），也支持按单个环境变量分别微调。
  - **裸 `@` 自动关联前置内容**：支持“先发图/文字，再单独发一条 `@机器人`”的习惯，按 `(频道, 发送者)` 保留近 180 秒最多 3 条前置消息并跨静默归档不丢失。
  - **引用原消息持久化解析 (`ref-index.json`)**：按 `msgIdx` 与 `messageId` 双键缓存最近 2000 条入站/出站消息，并结合 QQ 官方推送的 `msgElements[0]` 自动补下载缺失附件，在尾部高优展开 `[引用原消息]` 与 `[引用附件]`。
- **全局单会话 + 跨群统一身份 + 长期记忆**
  - 所有群聊与私聊共享同一全局上下文；跨群自动合并 `union_openid` 并提供 `/whoami`、`/nick <称呼>`、`/link`（6 位 90 秒一次性绑定码）手动跨群认领。
  - **智能空闲压缩（默认 `100k` tokens + 空闲 `90s`）**：绝不打断连续长任务；空闲期自动触发一次禁发轮写入 `memory.md`（上限 `30,000` 字）并轮换新会话，另有 `480k / 500k` 硬安全上限。
  - 按频道追加落盘全量文本档案 `workspace/history/<channel>.txt`。
- **内置 11 个 Streamable HTTP MCP 工具（`http://127.0.0.1:18791/mcp`）**
  - `qq_send_text` / `qq_send_image` / `qq_send_file` / `qq_recall_message` / `qq_send_typing` / `qq_get_recent_messages`
  - `qq_save_sticker` / `qq_list_stickers`：持久化群表情包库（魔数字节识别真实格式、SHA-256 去重、容量自动淘汰）
  - `qq_generate_image`：可选 OpenAI 兼容 `/v1/images/generations` 生图通道（密钥驻留桥进程，不传入沙箱）
  - `web_fetch`：逐跳 DNS 解析 + 完整 IPv4/IPv6 私网拦截 + 直连 `--resolve` 钉死 IP 防 DNS Rebinding（若配置 `AGY_PROXY`，请同步在代理侧拒绝私网出口）、HTML 正文提取与 GitHub 仓库/README/源码智能解析
  - `mw`：整份原子更新长期记忆 `memory.md`
- **纵深安全隔离**
  - `spawn` 调用 `agy` / `curl` 前按大小写无关过滤剥离 `QQBOT_*`、`IMAGE_API_*`、`OWNER_OPENIDS`、`ENV_FILE`、`MCP_AUTH_TOKEN` 等全部敏感环境变量。
  - `qq_send_image` / `qq_send_file` 严格校验 `realpath` 白名单，防止符号链接逃逸，且禁止外发 `memory.md`、`people.md` 与 `history/` 内部档案。
  - 访问控制全量 Fail-Closed：`OWNER_OPENIDS` 留空时 `/reset`、`/new` 对所有人禁用；`C2C_LLM_MODE` 非法值自动降级为 `off`；本地 MCP 端点强制校验本地 `Host` / `Origin` 防 DNS Rebinding，并支持可选 `MCP_AUTH_TOKEN`。
  - 滑动窗口发送限速（默认 `3 条/10s`、`20 条/min`、单轮最多 `5` 条）与超时自动重置受损会话 + 兜底提示。

## 系统架构

```text
QQ 群 / 私聊
   │ (QQ Official Bot WebSocket，直连不走代理)
   ▼
agy-qqofficialbot (src/bot.mjs)
   ├── 本地 Streamable HTTP MCP Server (http://127.0.0.1:18791/mcp, 11 tools)
   ├── 状态目录 (BOT_DATA_DIR, 默认 ./data/)
   │     ├── global-session.json   # 全局会话 ID 与 token 计数
   │     ├── qqbot-session.json    # QQ 网关断点续传状态
   │     ├── people.json           # 跨群身份映射
   │     ├── ref-index.json        # 引用消息双键索引 (最近 2000 条)
   │     ├── stickers.json         # 表情包元数据
   │     ├── recent-history.json   # 最近频道消息缓存
   │     └── system-prompt.txt     # 系统提示词（支持 {{WORKSPACE_DIR}} / {{BOT_NAME}}）
   ├── 沙箱工作目录 (BOT_WORKSPACE_DIR, 默认 ./workspace/)
   │     ├── memory.md             # 长期记忆（mw 整份原子更新）
   │     ├── people.md             # 自动导出的跨群身份清单
   │     ├── history/*.txt         # 分频道永久聊天档案
   │     ├── inbox/                # 自动滚动清理的入站附件
   │     ├── stickers/             # 持久化表情包库（含 index.md）
   │     └── generated/            # 生成图片落盘目录
   └── spawn agy --output-format json --sandbox --disable-slash-commands
         ├── 凭据隔离: 启动前剥离全部 Bot / Image API 敏感环境变量
         └── 沙箱配置: ~/.gemini/antigravity-cli/settings.json
```

## 快速开始

### 1. 环境准备

- **Node.js** `>= 20.0.0`（对齐 `@tencent-connect/qqbot-nodejs` 运行时要求）
- **curl**（`web_fetch` 工具依赖系统 `curl` 执行流式安全抓取）
- **官方 Antigravity CLI (`agy`)**，并已完成目标运行用户的官方登录与模型核验：
  ```bash
  agy --version
  agy models
  ```
- **腾讯 QQ 开放平台机器人凭证**：在 [QQ 开放平台](https://q.qq.com/) 创建机器人并获取 `AppID` 与 `AppSecret`。

### 2. 安装依赖与配置

```bash
git clone https://github.com/Twelve-eight/agy-qqofficialbot.git
cd agy-qqofficialbot
npm install

# 复制环境变量模板并填写 QQBOT_APP_ID / QQBOT_APP_SECRET 等
cp .env.example .env
chmod 600 .env

# 复制系统提示词模板（可自由编辑，支持 {{WORKSPACE_DIR}} 与 {{BOT_NAME}} 占位符）
mkdir -p data
cp config/system-prompt.example.txt data/system-prompt.txt
```

### 3. 在 `agy` 中注册本地 MCP 服务与沙箱权限

1. 将本地 MCP 端点注册到 `agy`（以实际运行机器人的 OS 用户执行）：
   ```bash
   bash config/mcp-register.example.sh
   ```
2. 参考 [config/agy-settings.example.json](config/agy-settings.example.json) 配置 `~/.gemini/antigravity-cli/settings.json`：
   - 保持 `enableTerminalSandbox: true` 与 `toolPermission: "proceed-in-sandbox"`；
   - 在 `permissions.allow` 中放行 11 个 `mcp(qqbot/...)` 工具（如需沙箱终端出网可按需加入 `read_url(*)`）；
   - 在 `permissions.deny` 中显式封禁回环/元数据地址（`localhost`、`127.0.0.1`、`::1`、`0.0.0.0`、`169.254.169.254`）及凭据文件（`.env`、`/etc/agy-qqofficialbot`）。

### 4. 启动与自检

```bash
# 运行离线自检（语法、配置模板、安全隔离校验）
npm run check

# 前台试跑（自动读取当前目录 .env，不覆盖已有环境变量）
npm start
```

生产环境推荐使用 systemd 守护运行：参考 [deploy/agy-qqofficialbot.service.example](deploy/agy-qqofficialbot.service.example)，将密钥单独存于 `0600 root:root` 的 `/etc/agy-qqofficialbot/env`。

## 内置零 Token 斜杠指令

在群聊中需 `@机器人` 触发；私聊中始终可用：

| 指令 | 权限 | 说明 |
| :--- | :--- | :--- |
| `/status` | 全员 | 查看模型、触发策略、队列积压、上轮上下文 token、记忆大小与当前会话 ID |
| `/whoami` | 全员 | 查看跨群统一编号 `p_XX` 与已关联渠道数 |
| `/nick <称呼>` | 全员 | 设置自定义全局称呼（最长 24 字符） |
| `/link` / `/link <6位码>` | 全员 | 生成或消费 90 秒一次性跨群身份绑定码 |
| `/reset` / `/new` | `OWNER_OPENIDS` | 手动开启新的全局会话（保留 `memory.md`） |

## 主要环境变量

完整列表及默认值请见 [.env.example](.env.example)：

| 变量 | 必填 | 默认值 | 说明 |
| :--- | :---: | :--- | :--- |
| `QQBOT_APP_ID` | 是 | - | QQ 官方机器人 AppID |
| `QQBOT_APP_SECRET` | 是 | - | QQ 官方机器人 AppSecret |
| `BOT_NAME` | 否 | `AGYBot` | 机器人显示名（用于引用记录与指令提示） |
| `BOT_DATA_DIR` | 否 | `./data` | 内部状态 JSON 与 `system-prompt.txt` 目录 |
| `BOT_WORKSPACE_DIR` | 否 | `./workspace` | 沙箱工作目录（`memory.md`、`history/`、`inbox/`、`stickers/`、`generated/`） |
| `BOT_SYSTEM_PROMPT_FILE` | 否 | `<DATA_DIR>/system-prompt.txt` | 自定义系统提示词路径 |
| `ENV_FILE` | 否 | `./.env` | 可选自定义 `.env` 文件路径（推荐置于工作区外） |
| `AGY_BIN` | 否 | `agy` | `agy` 可执行文件路径 |
| `AGY_PROXY` | 否 | 空（直连） | 可选出网代理（同时用于 `agy` 与 `web_fetch`；启用时建议在代理侧拒绝私网出口） |
| `AGY_MODEL` | 否 | 空（CLI 默认） | 指定模型 ID（通过 `agy models` 查询） |
| `AGY_EFFORT` | 否 | 空 | 可选推理档位：`low` / `medium` / `high` / `xhigh` / `max` |
| `C2C_LLM_MODE` | 否 | `off`（`.env.example` 为 `owner`） | 私聊 LLM 闸门（fail-closed）：`off` / `owner` / `all` |
| `OWNER_OPENIDS` | 否 | 空 | 逗号分隔管理员 `openid` 列表（留空时 `/reset`、`/new` 对所有人禁用） |
| `PRUNE_IDLE_CHAT` | 否 | `0`（不省略） | 设为 `1` 开启活跃大群闲聊精简（静默消化 `20` / 积压上限 `60` / 背景上限 `12` / 折叠早期附件）；默认 `0` 保留完整积压不省略 |
| `MCP_HOST` / `MCP_PORT` | 否 | `127.0.0.1` / `18791` | 本地 Streamable HTTP MCP 监听地址与端口 |
| `MCP_AUTH_TOKEN` | 否 | 空 | 可选 MCP HTTP Bearer 鉴权令牌（多用户宿主机推荐启用） |
| `IMAGE_API_BASE` / `IMAGE_API_KEY` / `IMAGE_API_MODEL` | 否 | 空 / 空 / `gpt-image-1` | 可选外部 OpenAI 兼容生图 API |

## 安全提示

- 切勿提交已填入真实凭据的 `.env`、`data/`、`workspace/` 目录或 `~/.gemini/antigravity-cli/antigravity-oauth-token`。
- 建议为机器人创建独立非特权系统用户运行，且只将 `BOT_WORKSPACE_DIR` 加入 `agy` 的 `trustedWorkspaces`。
- 当 `C2C_LLM_MODE=all` 时，请确保在腾讯 QQ 开放平台侧配置了“开发体验用户”白名单或明确的访问边界。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。核心依赖 `@tencent-connect/qqbot-nodejs` 与 `ws` 均采用 MIT 许可证。
