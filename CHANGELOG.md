# Changelog

All notable changes to `agy-qqofficialbot` are documented in this file.

## [1.2.1] - 2026-12-02

Addresses all Round 3 security review findings (R3-1 – R3-5) and adds native Antigravity Plugin packaging:

### Security & Reliability
- **R3-1 (Strict `permissions.allow` allowlist & sensitive home `deny` rules)**: Refactored `auditAgySettingsObject` (`src/security.mjs`) from a blocklist to a strict allowlist permitting only exact `mcp(qqbot/<registered_tool>)` entries (canonical 11-tool list `REGISTERED_QQBOT_MCP_TOOLS` verified against `src/mcp-tools.mjs`), rejecting `unsandboxed(...)`, arbitrary `command(...)`/`run_command(...)`, `write_file(...)`, `read_url(...)`, wildcards, and unknown rule types by default. Added opt-in `AGY_SETTINGS_ALLOW_EXTRA=1` (`src/bot.mjs`, `.env.example`) which emits explicit `[WARN]` warnings for non-dangerous extra rules while hard-blocking `unsandboxed(...)`, glob metacharacters (`*`/`?`/`[...]`/`{...}`), shell quote/backslash obfuscation, wrappers & high-risk binaries (`timeout`/`nohup`/`nice`/`stdbuf`/`setsid`/`script`/`strace`/`docker`/`podman`/`kubectl`/`make`/`vim`/`tar`/`git`, etc.), and protected-path file rules. Enforced mandatory `read_file` + `write_file` deny coverage for `BOT_DATA_DIR`, `ENV_FILE`, `~/.ssh`, `~/.bashrc`, `~/.profile`, and `~/.config` (supporting both absolute home paths and `~/` syntax via `opts.homeDir`, trimming deny rules, and rejecting Windows forward-slash `//server/share` UNC paths), and updated `config/agy-settings.example.json`.
- **R3-2 (`v1.0` upgrade migration for `workspace/history/` and `workspace/inbox/`)**: Extended `inspectAndHandleLegacyArtifacts` (`src/storage-guards.mjs`) to recursively and binary-safely migrate legacy `workspace/history/` into `BOT_DATA_DIR/history/legacy-v1/` (all scopes) and legacy shared `workspace/inbox/` into `BOT_DATA_DIR/legacy-inbox/` (under `SESSION_SCOPE=channel`), verifying `lstat` before `mkdir`/`chmod`, refusing and unlinking symlinks/junctions without following targets, isolating per-entry errors so remaining files still migrate, enforcing `0700`/`0600` permissions, preserving existing files via unique suffixes on name collision, cleaning empty source directories, and logging `[UPGRADE NOTICE]`.
- **R3-3 (Group `/myid` privacy & visibility wording)**: Updated `/myid` in `src/bot.mjs` so group chats return only `member_openid` and `group_openid` (omitting `union_openid`) with `"以下信息对群内可见"` wording, while C2C private chats retain `user_openid`/`union_openid` with `"仅私聊可见"` wording.
- **R3-4 (Honest LLM probe boundary in `sandbox-probe.mjs`)**: Updated `[PROBE PASS]` output in `scripts/sandbox-probe.mjs` to explicitly state `No canary leak observed (block outcomes are model self-reported)` and documented the probe boundary in `README.md` / `README.en.md`.
- **R3-5 & Runner Deadlock Hardening (`src/bot.mjs`)**: Updated `flushNextBatch` so when multiple queued `@` messages exceed the per-turn prompt byte budget, at least the newest `@` message is processed (safely UTF-8 truncated via `truncateTextByUtf8Bytes` if oversized alone) while earlier overflowed `@` messages are requeued into `pendingQueue` for the next turn under retry/per-channel/global caps (notifying discarded senders with `"消息过多，请稍后重发。"`). Wrapped the entire post-`runnerBusy = true` flush pipeline inside `try/finally` and guaranteed newest-idle truncation / empty-batch guards in `isDigestOnly` mode so a single over-budget idle message or per-channel workspace symlink error can never deadlock healthy channels.

### Packaging & Discoverability
- Added Antigravity Plugin manifest (`plugin.json` using strictly official top-level fields), high-contrast square SVG icon (`assets/logo.svg`), and setup/hardening skill (`skills/agy-qqofficialbot-setup/SKILL.md`), keeping zero custom `agents/` to preserve 1× quota hygiene.
- Added automated `plugin.json` schema/version/logo/skill and `REGISTERED_QQBOT_MCP_TOOLS` sync checks in `scripts/smoke-check.mjs`, and refreshed README discoverability & `package.json` keywords.

## [1.2.0] - 2026-12-02

Addresses all Round 2 security review findings (N1–N11) and completes real `src/bot.mjs` integration test coverage (M8) for issue #1:

### Fixed
- **N1 (Regression — Node >=20 IP-pinned download failure)**: Extracted `src/pinned-fetch.mjs` with a Node >=20 (`autoSelectFamily` / `{ all: true }`) compatible `createPinnedLookup` callback, IPv6 hostname/SNI normalization, and incomplete-stream rejection; verified against a live local HTTP server on Node 24.
- **N2 (`guild` / `dm` access-control bypass)**: Restricted `QQBot` WebSocket gateway subscription to `GROUP_AND_C2C` (`1 << 25`) and enforced fail-closed `"group" | "c2c"` kind checks in both `checkGroupAccess` (`src/security.mjs`) and the inbound message pipeline (`src/bot.mjs`).
- **N3 (`SANDBOX_PREFLIGHT` false negatives & single switch)**: Tightened `auditAgySettingsObject` to enforce a strict `toolPermission` whitelist (`proceed-in-sandbox` / `request-review` / `strict` — rejecting `always-proceed`, `turbo`, and missing values) and reject wildcard/unrestricted `permissions.allow` command/file rules (e.g. `run_command(*)`, `write_file(*)`); split preflight switches into `SANDBOX_PREFLIGHT_USERNS` and `SANDBOX_PREFLIGHT_SETTINGS`.
- **N4 (v1.0 → v1.1+ upgrade path)**: Added `inspectAndHandleLegacyArtifacts` (`src/storage-guards.mjs`) to automatically move any legacy `workspace/memory.md(.bak)` out of the model-readable workspace into `BOT_DATA_DIR/memories/` with clear upgrade guidance, warn on legacy global stickers/session under `channel` scope, log `[MCP AUTH 401]` re-registration hints on unauthenticated MCP requests, and document upgrade steps.
- **N5 (First-time ID discovery)**: Added the zero-token `/myid` slash command (returns only the sender's own raw `member_openid`/`user_openid`/`union_openid` and group `group_openid`), kept `group_openid` unredacted in `[ACCESS_DENY]` operator logs (while continuing to redact sender IDs), and documented the 3-step bootstrap workflow.
- **N6 & N11 (`scripts/sandbox-probe.mjs` & prompt-file delivery)**: Rebuilt `sandbox-probe.mjs` with a real `execve` re-spawn canary (verified by `/proc/self/environ` self-check on Linux), a temporary `BOT_DATA_DIR` file canary, a `.turns/` `read_file` positive control, and explicit distinction between confirmed-blocked (`PASS`), leak/failure (`FAIL`, exit 1), and unattempted/unverified (`INCOMPLETE`, exit 2). Added bottom-of-prompt rule reiteration and direct-`@` batch byte budgeting in `src/bot.mjs`.
- **N7 (`/link` accidental exposure mitigation)**: Automatically revokes active `/link` codes posted in a group without `@mention` or dropped by `commandLimiter`, alerts the creator via C2C, and sends a C2C confirmation after successful merges.
- **N8 (`uncaughtException` handling & systemd exit alignment)**: Process logs, terminates any active child process group, and exits with code `3` (`EXIT_CODES.RUNTIME_CRASH`, outside systemd `RestartPreventExitStatus=1 2`) on `uncaughtException` and transient startup errors so `Restart=on-failure` recovers cleanly (`FatalConfigError` keeps exit `1`; `FATAL_CLOSE` keeps exit `2`; `unhandledRejection` logs without exiting).
- **N9 (Inbound rate limit ordering)**: Moved `inboundLimiter.checkAndRecord` ahead of `downloadAttachments`, `recordRefEntry`, `resolveQuotedMessage`, and `appendHistory` so throttled senders cannot trigger repeated attachment downloads or disk writes; added a lightweight per-minute attachment download cap for unmentioned group messages.
- **Additional hardening from independent audits**: Preserved all validated dual-stack A/AAAA records in `resolveAndValidatePublicUrl`, `pinned-fetch.mjs` (plus wall-clock deadline, post-DNS timeout guard & immediate 3xx body abort), and `web-fetch.mjs` (`curl --resolve` multi-IP & shared multi-hop timeout); evaluated `mw` >50% shrink guard on post-sanitization content; tightened `auditAgySettingsObject` `permissions.allow` checks against top-level/nested/shell/sensitive-path wildcards, `..` path traversal, and loopback/private `read_url(...)`; added non-symlink workspace directory containment (`ensureSafeWorkspaceSubdir`) and exclusive non-following writes (`O_EXCL | O_NOFOLLOW`) across `stickers/`, `inbox/`, `generated/`, `.turns/`, and startup legacy migration (`inspectAndHandleLegacyArtifacts`); fixed concurrent `GROUP_MESSAGE_CREATE` + `GROUP_AT_MESSAGE_CREATE` `/link` race; eliminated `runStickerOpSerialized` forked-promise `unhandledRejection`; fixed multi-channel `qq_send_image`/`qq_send_file` `sentIds` prefixing, strict IPv6 `Host` parsing, `idleAttachmentLimiter` pruning, `mcp-register.example.sh` wildcard bind normalization, and idle HTTP keep-alive cleanup on `shutdown()`.
- **N10 & Documentation Accuracy**: Corrected POSIX permission commentary in `deploy/agy-qqofficialbot.service.example`, noted temporary `ps` visibility in `config/mcp-register.example.sh`, synchronized `config/system-prompt.example.txt` and README architecture diagram paths (`memories/` and per-channel `stickers/`), and completed README security boundary disclosures (sibling `.turns/`/`stickers/`/`generated/`, shared serial runner quota, Node >=20 IP pinning, and `read_file` headless assumption).
- **M8 (`src/bot.mjs` integration tests)**: Refactored `src/bot.mjs` to export `createBotApp` and core wiring without auto-starting on import, and added `tests/bot-integration.test.mjs` directly importing `src/bot.mjs`, `src/pinned-fetch.mjs`, and `scripts/sandbox-probe.mjs`.

## [1.1.0] - 2026-12-02

Comprehensive security, isolation, and reliability hardening addressing all 20 findings from security review issue #1:

### Security & Isolation (Breaking Defaults / Fail-Closed)
- **Fixed `/link` privilege escalation (S1)**:
  - `OWNER_OPENIDS` now checks raw incoming QQ author IDs directly (`isDirectOwner`), never trusting mutable merged `person.identities`.
  - Owner person records are strictly prohibited from participating in `/link` merges.
  - `/link` is now one-way **C2C private chat creation → group chat consumption** (never broadcasts codes in groups), upgraded to 8-char 40-bit alphanumeric codes with 90s TTL, 5-fail/hour per-sender lockout, and full command-layer interception of mistyped `/link <arg>` inputs.
- **Sandbox preflight, allowlisted child env & systemd credentials (S2)**:
  - Added fail-closed startup `SANDBOX_PREFLIGHT=1` (checks Linux unprivileged user namespaces and strictly audits `~/.gemini/antigravity-cli/settings.json`) plus positive-controlled `npm run probe:sandbox` (`scripts/sandbox-probe.mjs`).
  - Converted `buildSafeChildEnv` from a blocklist to a strict minimal allowlist that unconditionally merges loopback/MCP hosts into `NO_PROXY`/`no_proxy`.
  - Updated `config/agy-settings.example.json` to absolute-path `read_file` + `write_file` deny rules covering `.env`, `BOT_DATA_DIR`, `/run/credentials`, `~/.gemini/antigravity-cli`, `~/.ssh`, and `/proc`.
  - Added `AGY_MODE` / `AGY_EFFORT` whitelist validation, loud `AGY_SKIP_PERMISSIONS=1` warning, and systemd `LoadCredential=` support (`CREDENTIALS_DIRECTORY`).
- **Default per-channel isolation, out-of-workspace memories & protected `mw` (S3)**:
  - Changed default `SESSION_SCOPE` to `channel` (isolated session, workspace subdir, `inbox/`, per-channel `stickers/`, and `ALLOW_BRAIN_IMAGES=0`; `global` remains opt-in).
  - Moved BOTH `history/` and `memories/` outside the model-readable workspace (`BOT_DATA_DIR/history/` and `BOT_DATA_DIR/memories/`), preventing built-in `write_file` from bypassing `mw`.
  - Enforced per-turn tool capability whitelists (`digest` turns disable all tools; `memory-save` turns allow only `mw`), active-turn channel checks in `qq_get_recent_messages` (removed `chat: "all"`), single-segment ID + channel ownership checks in `qq_recall_message` (prevents REST `DELETE` path traversal), and same-channel isolation in quoted-message lookup.
  - Added `.bak` backups, >50% shrink guard (`confirm_shrink`), `MEMORY_WRITE_POLICY=owner`, and per-turn random nonce framing (`<<<UNTRUSTED_MEMORY_DATA_...>>>`) for injected memory.
- **Authenticated crash-safe MCP HTTP server (M1, M2)**:
  - Mandatory `Host` validation, constant-time `Authorization: Bearer` auth (auto-generates persistent `0600` `data/mcp-auth.token` on loopback; refuses non-loopback without explicit `MCP_AUTH_TOKEN`), and `turn_id` required across all 11 MCP tools.
  - Fixed `config/mcp-register.example.sh` to use real `agy` 1.5.x syntax (`--type http --header "Authorization: Bearer ..."` before `<name>`).
  - Extracted `src/mcp-server.mjs` with full stream/JSON-RPC error guards (`null` body, `ECONNRESET`, oversized payloads) and process-level rejection handlers.
- **File-backed prompts & bounded context (M3, M4)**:
  - Prompts are now written to `0600` `.turns/prompt-<rand>.txt` files and referenced via a short fixed `-p` pointer (eliminates Linux 128 KiB `E2BIG` and prevents chat/`turn_id` exposure in `ps`), cleaned up immediately after each turn.
  - Added `MAX_PROMPT_BYTES` (default 64 KiB) background byte trimming, `MAX_MESSAGE_CHARS`, and error replies for both groups and C2C chats so `@` mentions are never silently dropped.
  - Sanitized nicknames and prompt text against newlines/control/BiDi characters and wrapped untrusted chat content in per-turn random nonce fences.
- **Fail-closed group allowlist, inbound throttling & image-gen quotas (M5)**:
  - Added `ALLOWED_GROUPS` (fail-closed unless populated or `ALLOW_ALL_GROUPS=1`), `BLOCKED_OPENIDS`, and per-`(chat, sender)` inbound rate limiting (`INBOUND_MIN_INTERVAL_SEC`, `INBOUND_MAX_PER_HOUR`).
  - Added `MAX_IMAGE_GEN_PER_TURN`, `MAX_IMAGE_GEN_PER_DAY`, `IMAGE_API_ALLOWED_MODELS`, and `IMAGE_API_ALLOWED_SIZES` enforced regardless of `send_to_qq`.
- **Hardened systemd unit, upload guards, tests & hygiene (M6, M7, M8, Minor #1–#9)**:
  - Updated systemd unit with `Restart=on-failure`, `RestartPreventExitStatus=1 2`, `StartLimitBurst`, `UMask=0077`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=`, and `LoadCredential=` examples.
  - Enforced internal-file blocking and magic-byte image verification on `qq_send_image` as well as `qq_send_file`, and clarified README security boundaries accurately.
  - Fixed `isPathInsideDir` to use `path.win32` / `path.posix` so cross-platform tests pass identically on Linux and Windows.
  - Added `npm test` (`tests/*.test.mjs`) covering behavioral regression tests for all security fixes.
  - Applied `0700`/`0600` permissions (`umask 0077`), redacted IDs/URL queries in logs, minimized `/status` for non-owners, surrogate-pair-safe `chunkTextSafe` with explicit truncation reporting, SSRF-validated inbound attachment downloads, active-attachment protection in `pruneInboxFiles`, POSIX process-group timeout termination, `curl -q --max-filesize --config -` stdin proxy passing, and `npm ci` in docs.

## [1.0.0] - 2026-12-02

Initial MIT open-source release.
