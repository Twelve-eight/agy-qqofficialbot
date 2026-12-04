import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  createBotApp,
  EXIT_CODES,
  FatalConfigError,
  GROUP_AND_C2C_INTENT,
  isSlashCommandText,
  runSandboxPreflightChecks,
} from "../src/bot.mjs";
import { createMcpToolDispatcher } from "../src/mcp-tools.mjs";
import {
  createPinnedLookup,
  fetchPinnedOnce,
  fetchPublicBufferWithRedirects,
} from "../src/pinned-fetch.mjs";
import { REGISTERED_QQBOT_MCP_TOOLS, resolveAndValidatePublicUrl } from "../src/security.mjs";
import { inspectAndHandleLegacyArtifacts, safeChannelSlug } from "../src/storage-guards.mjs";
import {
  evaluateSandboxProbeResult,
  extractOauthCanarySnippet,
  resolveLocalMcpProbeUrl,
  runSandboxProbeCli,
} from "../scripts/sandbox-probe.mjs";

function makeTempDirs(prefix = "agy-bot-int-") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const dataDir = path.join(root, "data");
  const workspaceDir = path.join(root, "workspace");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(workspaceDir, { recursive: true });
  return { root, dataDir, workspaceDir };
}

function createMockBot() {
  const sent = [];
  const handlers = new Map();
  return {
    sent,
    on(event, fn) {
      if (!handlers.has(event)) handlers.set(event, []);
      handlers.get(event).push(fn);
      return this;
    },
    async sendText(target, text) {
      sent.push({ kind: "text", target, text });
      return { id: `bot_msg_${sent.length}` };
    },
    async sendImage(target, source, opts) {
      sent.push({ kind: "image", target, source, opts });
      return { message: { id: `bot_img_${sent.length}` } };
    },
    async sendFile(target, source, opts) {
      sent.push({ kind: "file", target, source, opts });
      return { message: { id: `bot_file_${sent.length}` } };
    },
    async sendTyping() {
      return {};
    },
    async recallMessage() {},
    async start() {},
  };
}

function createCaptureLogger() {
  const logs = [];
  const warns = [];
  const errors = [];
  return {
    logs,
    warns,
    errors,
    logger: {
      log: (...a) => logs.push(a.join(" ")),
      warn: (...a) => warns.push(a.join(" ")),
      error: (...a) => errors.push(a.join(" ")),
    },
  };
}

// ============================================================================
// N1 Regression: Node >=20 compatible IP-pinned download (`{ all: true }`)
// ============================================================================
test("N1: createPinnedLookup and fetchPinnedOnce succeed on Node >=20 with hostname URLs and enforce redirects/caps", async () => {
  // Direct lookup callback contract (Node 20+ autoSelectFamily passes { all: true })
  const lookup = createPinnedLookup("127.0.0.1", 4);
  const allRes = await new Promise((resolve, reject) => {
    lookup("attachments.example.test", { all: true }, (err, addrs) => (err ? reject(err) : resolve(addrs)));
  });
  assert.deepEqual(allRes, [{ address: "127.0.0.1", family: 4 }]);

  const singleRes = await new Promise((resolve, reject) => {
    lookup("attachments.example.test", { family: 4 }, (err, addr, fam) =>
      err ? reject(err) : resolve({ addr, fam })
    );
  });
  assert.deepEqual(singleRes, { addr: "127.0.0.1", fam: 4 });

  const twoArgRes = await new Promise((resolve, reject) => {
    lookup("attachments.example.test", (err, addr, fam) => (err ? reject(err) : resolve({ addr, fam })));
  });
  assert.deepEqual(twoArgRes, { addr: "127.0.0.1", fam: 4 });

  // Live local HTTP server probed via a non-localhost hostname pinned to 127.0.0.1
  const pngPayload = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8]);
  let receivedHostHeader = "";
  const server = http.createServer((req, res) => {
    receivedHostHeader = String(req.headers.host || "");
    if (req.url === "/ok.png") {
      res.writeHead(200, { "Content-Type": "image/png" });
      res.end(pngPayload);
      return;
    }
    if (req.url === "/redir-ok") {
      res.writeHead(302, { Location: "/ok.png" });
      res.end();
      return;
    }
    if (req.url === "/redir-private") {
      res.writeHead(302, { Location: "http://127.0.0.1/secret" });
      res.end();
      return;
    }
    if (req.url === "/too-big") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(Buffer.alloc(2048, 0x41));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const direct = await fetchPinnedOnce(
      {
        url: `http://attachments.example.test:${port}/ok.png`,
        host: "attachments.example.test",
        port: String(port),
        pinnedIp: "127.0.0.1",
        family: 4,
      },
      { maxBytes: 1024, timeoutMs: 5000 }
    );
    assert.equal(direct.status, 200);
    assert.equal(direct.contentType, "image/png");
    assert.deepEqual(direct.buf, pngPayload);
    assert.equal(receivedHostHeader, `attachments.example.test:${port}`);

    // Redirect hop re-validation: first hop resolves synthetic public hostname to local test server;
    // redirect to /ok.png succeeds, redirect to 127.0.0.1 is blocked by real SSRF validator.
    const fakeResolveAllowPublicTestHost = async (rawUrl, opts) => {
      const u = new URL(rawUrl);
      if (u.hostname === "attachments.example.test") {
        return {
          url: u.toString(),
          host: u.hostname,
          port: u.port || "80",
          pinnedIp: "127.0.0.1",
          family: 4,
        };
      }
      return resolveAndValidatePublicUrl(rawUrl, opts);
    };

    const redirOk = await fetchPublicBufferWithRedirects(`http://attachments.example.test:${port}/redir-ok`, {
      httpsOnly: false,
      maxBytes: 1024,
      timeoutMs: 5000,
      resolveUrl: fakeResolveAllowPublicTestHost,
    });
    assert.deepEqual(redirOk.buf, pngPayload);

    await assert.rejects(
      () =>
        fetchPublicBufferWithRedirects(`http://attachments.example.test:${port}/redir-private`, {
          httpsOnly: false,
          maxBytes: 1024,
          timeoutMs: 5000,
          resolveUrl: fakeResolveAllowPublicTestHost,
        }),
      /Blocked private\/loopback IP/
    );

    await assert.rejects(
      () =>
        fetchPublicBufferWithRedirects(`http://attachments.example.test:${port}/too-big`, {
          httpsOnly: false,
          maxBytes: 256,
          timeoutMs: 5000,
          resolveUrl: fakeResolveAllowPublicTestHost,
        }),
      /exceeds max size/
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// ============================================================================
// N2: QQBot intents restricted to GROUP_AND_C2C; guild & dm fail-closed in bot.mjs
// ============================================================================
test("N2: bot.mjs subscribes only to GROUP_AND_C2C and drops guild/dm events before profile/download", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-n2-");
  const cap = createCaptureLogger();
  let downloadCalls = 0;

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_test",
      QQBOT_APP_SECRET: "sec_test",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      ALLOW_ALL_GROUPS: "1",
      C2C_LLM_MODE: "off",
      SANDBOX_PREFLIGHT: "0",
    },
    startMcpServer: false,
    autoScheduleFlush: false,
    downloadAttachmentsImpl: async () => {
      downloadCalls += 1;
      return [];
    },
    logger: cap.logger,
  });

  try {
    // Verify real QQBot options use GROUP_AND_C2C (1 << 25) only — no guild/dm intent bits
    assert.equal(app.qqBotOptions.intents, GROUP_AND_C2C_INTENT);
    assert.equal(app.qqBotOptions.intents, 1 << 25);
    assert.equal((app.qqBotOptions.intents & (1 << 30)) === 0, true); // no PUBLIC_GUILD_MESSAGES
    assert.equal((app.qqBotOptions.intents & (1 << 12)) === 0, true); // no DIRECT_MESSAGE

    await app.handleIncomingMessage(null, {
      kind: "guild",
      senderId: "guild_user_1",
      content: "hello from guild",
      messageId: "m_guild_1",
      replyTarget: { scope: "guild", targetId: "chan_1" },
      attachments: [{ url: "https://example.com/a.png" }],
    });
    await app.handleIncomingMessage(null, {
      kind: "dm",
      senderId: "dm_user_1",
      content: "hello from guild dm",
      messageId: "m_dm_1",
      replyTarget: { scope: "dm", targetId: "guild_1" },
      attachments: [{ url: "https://example.com/b.png" }],
    });

    assert.equal(downloadCalls, 0);
    assert.equal(app.pendingQueue.length, 0);
    assert.equal(Object.keys(app.peopleStore.people).length, 0);
    assert.equal(cap.logs.filter((l) => l.includes("unsupported_chat_kind")).length, 2);
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// N3: Independent SANDBOX_PREFLIGHT_USERNS / SANDBOX_PREFLIGHT_SETTINGS switches
// ============================================================================
test("N3: runSandboxPreflightChecks splits userns & settings checks and rejects always-proceed/wildcards", () => {
  const safeSettingsJson = JSON.stringify({
    enableTerminalSandbox: true,
    toolPermission: "proceed-in-sandbox",
    permissions: {
      allow: REGISTERED_QQBOT_MCP_TOOLS.map((t) => `mcp(qqbot/${t})`),
      deny: [
        "read_url(localhost)",
        "read_url(127.0.0.1)",
        "read_url(::1)",
        "read_url(0.0.0.0)",
        "read_url(169.254.169.254)",
        "read_url(metadata.google.internal)",
        "read_file(/opt/bot/data)",
        "write_file(/opt/bot/data)",
        "read_file(/home/qqbot/.gemini/antigravity-cli)",
        "write_file(/home/qqbot/.gemini/antigravity-cli)",
        "read_file(/home/qqbot/.gemini/config)",
        "write_file(/home/qqbot/.gemini/config)",
        "read_file(/home/qqbot/.ssh)",
        "write_file(/home/qqbot/.ssh)",
        "read_file(/home/qqbot/.bashrc)",
        "write_file(/home/qqbot/.bashrc)",
        "read_file(/home/qqbot/.bash_profile)",
        "write_file(/home/qqbot/.bash_profile)",
        "read_file(/home/qqbot/.bash_login)",
        "write_file(/home/qqbot/.bash_login)",
        "read_file(/home/qqbot/.profile)",
        "write_file(/home/qqbot/.profile)",
        "read_file(/home/qqbot/.zshrc)",
        "write_file(/home/qqbot/.zshrc)",
        "read_file(/home/qqbot/.config)",
        "write_file(/home/qqbot/.config)",
        "read_file(/home/qqbot/.local)",
        "write_file(/home/qqbot/.local)",
        "read_file(/run/credentials)",
        "read_file(/proc)",
      ],
    },
  });
  const dangerousSettingsJson = JSON.stringify({
    enableTerminalSandbox: true,
    toolPermission: "always-proceed",
    permissions: {
      allow: ["run_command(*)"],
      deny: ["read_file(/opt/bot/data)", "read_file(/home/qqbot/.gemini/antigravity-cli)"],
    },
  });

  // Skipping userns ONLY still catches dangerous settings.json
  const res1 = runSandboxPreflightChecks({
    checkUserns: false,
    checkSettings: true,
    platform: "linux",
    homeDir: "/home/qqbot",
    dataDir: "/opt/bot/data",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    agySettingsFile: "/home/qqbot/.gemini/antigravity-cli/settings.json",
    agyOauthTokenFile: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    existsSync: (p) => p === "/home/qqbot/.gemini/antigravity-cli/settings.json",
    readFileSync: () => dangerousSettingsJson,
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(res1.ok, false);
  assert.ok(res1.errors.some((e) => e.includes("toolPermission")));
  assert.ok(res1.errors.some((e) => e.includes("run_command(*)")));

  // Skipping userns ONLY passes with 0 warnings when settings.json is complete & safe
  const res2 = runSandboxPreflightChecks({
    checkUserns: false,
    checkSettings: true,
    platform: "linux",
    homeDir: "/home/qqbot",
    dataDir: "/opt/bot/data",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    agySettingsFile: "/home/qqbot/.gemini/antigravity-cli/settings.json",
    agyOauthTokenFile: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    existsSync: (p) => p === "/home/qqbot/.gemini/antigravity-cli/settings.json",
    readFileSync: () => safeSettingsJson,
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(res2.ok, true);
  assert.deepEqual(res2.warnings, []);

  // R4-2: Extra command rules are unconditionally rejected (no allowExtraRules escape hatch)
  const extraSettingsObj = JSON.parse(safeSettingsJson);
  extraSettingsObj.permissions.allow.push("command(npm test)");
  const resExtra = runSandboxPreflightChecks({
    checkUserns: false,
    checkSettings: true,
    platform: "linux",
    homeDir: "/home/qqbot",
    dataDir: "/opt/bot/data",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    agySettingsFile: "/home/qqbot/.gemini/antigravity-cli/settings.json",
    agyOauthTokenFile: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    existsSync: (p) => p === "/home/qqbot/.gemini/antigravity-cli/settings.json",
    readFileSync: () => JSON.stringify(extraSettingsObj),
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(resExtra.ok, false);
  assert.ok(resExtra.errors.some((e) => e.includes("command(npm test)")));

  // R4-4 & Goldfish m2: Linux preflight warns on empty allow + missing /proc + missing read_url, and fails closed when CREDENTIALS_DIRECTORY is active
  const warnSettingsObj = JSON.parse(safeSettingsJson);
  warnSettingsObj.permissions.allow = [];
  warnSettingsObj.permissions.deny = warnSettingsObj.permissions.deny.filter(
    (r) => r !== "read_file(/proc)" && !r.startsWith("read_url(") && r !== "read_file(/run/credentials)"
  );
  const resWarn = runSandboxPreflightChecks({
    checkUserns: false,
    checkSettings: true,
    platform: "linux",
    homeDir: "/home/qqbot",
    dataDir: "/opt/bot/data",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    agySettingsFile: "/home/qqbot/.gemini/antigravity-cli/settings.json",
    agyOauthTokenFile: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    existsSync: (p) => p === "/home/qqbot/.gemini/antigravity-cli/settings.json",
    readFileSync: () => JSON.stringify(warnSettingsObj),
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(resWarn.ok, true);
  assert.ok(resWarn.warnings.some((w) => w.includes(`missing ${REGISTERED_QQBOT_MCP_TOOLS.length} registered qqbot MCP tool`)));
  assert.ok(resWarn.warnings.some((w) => w.includes("read_file(/proc)")));
  assert.ok(resWarn.warnings.some((w) => w.includes("read_url(localhost)")));

  const resCredReq = runSandboxPreflightChecks({
    checkUserns: false,
    checkSettings: true,
    platform: "linux",
    homeDir: "/home/qqbot",
    dataDir: "/opt/bot/data",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    agySettingsFile: "/home/qqbot/.gemini/antigravity-cli/settings.json",
    agyOauthTokenFile: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    credentialsDir: "/run/credentials/agy.service",
    credentialsRequired: true,
    existsSync: (p) => p === "/home/qqbot/.gemini/antigravity-cli/settings.json",
    readFileSync: () => JSON.stringify(warnSettingsObj),
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(resCredReq.ok, false);
  assert.ok(resCredReq.errors.some((e) => e.includes("active CREDENTIALS_DIRECTORY")));

  // Skipping settings ONLY still catches disabled Linux userns
  const res3 = runSandboxPreflightChecks({
    checkUserns: true,
    checkSettings: false,
    platform: "linux",
    readFileSync: () => "0\n",
    spawnSyncFn: () => ({ status: 1 }),
    logWarn: () => {},
  });
  assert.equal(res3.ok, false);
  assert.ok(res3.errors.some((e) => e.includes("user namespaces")));
});

test("R3-1/R4-1/R4-2/R4-4: createBotApp unconditionally enforces strict allowlist, mandatory ~/.gemini/config deny, and audit warnings", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r4-preflight-");
  const fakeHome = path.join(root, "fakehome");
  const agyCliHome = path.join(fakeHome, ".gemini", "antigravity-cli");
  const settingsFile = path.join(agyCliHome, "settings.json");
  fs.mkdirSync(agyCliHome, { recursive: true });

  const baseDeny = [
    `read_file(${dataDir})`,
    `write_file(${dataDir})`,
    `read_file(${agyCliHome})`,
    `write_file(${agyCliHome})`,
    "read_file(~/.gemini/config)",
    "write_file(~/.gemini/config)",
    "read_file(~/.ssh)",
    "write_file(~/.ssh)",
    "read_file(~/.bashrc)",
    "write_file(~/.bashrc)",
    "read_file(~/.bash_profile)",
    "write_file(~/.bash_profile)",
    "read_file(~/.bash_login)",
    "write_file(~/.bash_login)",
    "read_file(~/.profile)",
    "write_file(~/.profile)",
    "read_file(~/.zshrc)",
    "write_file(~/.zshrc)",
    "read_file(~/.config)",
    "write_file(~/.config)",
    "read_file(~/.local)",
    "write_file(~/.local)",
  ];

  try {
    // 1. Extra command rule rejected EVEN when legacy AGY_SETTINGS_ALLOW_EXTRA=1 is present in env (logs deprecation warning)
    fs.writeFileSync(
      settingsFile,
      JSON.stringify({
        enableTerminalSandbox: true,
        toolPermission: "proceed-in-sandbox",
        permissions: { allow: ["mcp(qqbot/qq_send_text)", "command(npx evil-pkg)"], deny: baseDeny },
      }),
      "utf8"
    );
    const capBlocked = createCaptureLogger();
    await assert.rejects(
      () =>
        createBotApp({
          env: {
            QQBOT_APP_ID: "app_r4",
            QQBOT_APP_SECRET: "sec_r4",
            BOT_DATA_DIR: dataDir,
            BOT_WORKSPACE_DIR: workspaceDir,
            AGY_CLI_HOME: agyCliHome,
            AGY_SETTINGS_FILE: settingsFile,
            SANDBOX_PREFLIGHT_USERNS: "0",
            SANDBOX_PREFLIGHT_SETTINGS: "1",
            AGY_SETTINGS_ALLOW_EXTRA: "1",
          },
          homeDir: fakeHome,
          bot: createMockBot(),
          startMcpServer: false,
          autoScheduleFlush: false,
          logger: capBlocked.logger,
        }),
      FatalConfigError
    );
    assert.ok(capBlocked.warns.some((w) => w.includes("AGY_SETTINGS_ALLOW_EXTRA=1 was removed")));

    // 2. Missing ~/.gemini/config deny MUST fail closed (R4-1)
    fs.writeFileSync(
      settingsFile,
      JSON.stringify({
        enableTerminalSandbox: true,
        toolPermission: "proceed-in-sandbox",
        permissions: {
          allow: REGISTERED_QQBOT_MCP_TOOLS.map((t) => `mcp(qqbot/${t})`),
          deny: baseDeny.filter((r) => !r.includes(".gemini/config")),
        },
      }),
      "utf8"
    );
    await assert.rejects(
      () =>
        createBotApp({
          env: {
            QQBOT_APP_ID: "app_r4",
            QQBOT_APP_SECRET: "sec_r4",
            BOT_DATA_DIR: dataDir,
            BOT_WORKSPACE_DIR: workspaceDir,
            AGY_CLI_HOME: agyCliHome,
            AGY_SETTINGS_FILE: settingsFile,
            SANDBOX_PREFLIGHT_USERNS: "0",
            SANDBOX_PREFLIGHT_SETTINGS: "1",
          },
          homeDir: fakeHome,
          bot: createMockBot(),
          startMcpServer: false,
          autoScheduleFlush: false,
          logger: createCaptureLogger().logger,
        }),
      FatalConfigError
    );

    // 3. Empty permissions.allow + omitted read_url (and /proc on Linux) starts with explicit [SANDBOX AUDIT WARN] warnings (R4-4)
    fs.writeFileSync(
      settingsFile,
      JSON.stringify({
        enableTerminalSandbox: true,
        toolPermission: "proceed-in-sandbox",
        permissions: { allow: [], deny: baseDeny },
      }),
      "utf8"
    );
    const capWarn = createCaptureLogger();
    const appWarn = await createBotApp({
      env: {
        QQBOT_APP_ID: "app_r4",
        QQBOT_APP_SECRET: "sec_r4",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        AGY_CLI_HOME: agyCliHome,
        AGY_SETTINGS_FILE: settingsFile,
        SANDBOX_PREFLIGHT_USERNS: "0",
        SANDBOX_PREFLIGHT_SETTINGS: "1",
      },
      homeDir: fakeHome,
      bot: createMockBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: capWarn.logger,
    });
    try {
      assert.ok(capWarn.warns.some((w) => w.includes("[SANDBOX AUDIT WARN]") && w.includes(`missing ${REGISTERED_QQBOT_MCP_TOOLS.length} registered qqbot MCP tool`)));
      assert.ok(capWarn.warns.some((w) => w.includes("[SANDBOX AUDIT WARN]") && w.includes("read_url(localhost)")));
      if (process.platform === "linux") {
        assert.ok(capWarn.warns.some((w) => w.includes("[SANDBOX AUDIT WARN]") && w.includes("read_file(/proc)")));
      }
    } finally {
      await appWarn.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// N4: Legacy memory/stickers upgrade handling & MCP 401 diagnostic log in bot.mjs
// ============================================================================
test("N4: bot.mjs moves legacy workspace/memory.md out of workspace and logs MCP 401 upgrade hint", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-n4-");
  fs.writeFileSync(path.join(workspaceDir, "memory.md"), "# Legacy mixed memory\n", "utf8");
  fs.writeFileSync(path.join(dataDir, "stickers.json"), JSON.stringify({ nextId: 2, items: [{ id: "stk_001" }] }), "utf8");
  fs.writeFileSync(path.join(dataDir, "global-session.json"), JSON.stringify({ conversationId: "old-cid" }), "utf8");

  const cap = createCaptureLogger();
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_test",
      QQBOT_APP_SECRET: "sec_test",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      SESSION_SCOPE: "channel",
      SANDBOX_PREFLIGHT: "0",
    },
    bot: createMockBot(),
    startMcpServer: true,
    mcpPort: 0,
    autoScheduleFlush: false,
    logger: cap.logger,
  });

  try {
    // Legacy memory.md must be removed from model-readable workspace and preserved in data/memories/
    assert.equal(fs.existsSync(path.join(workspaceDir, "memory.md")), false);
    const archivedPath = app.legacyActions.archivedLegacyMemory;
    assert.ok(archivedPath && fs.existsSync(archivedPath));
    assert.equal(fs.readFileSync(archivedPath, "utf8"), "# Legacy mixed memory\n");
    assert.equal(app.legacyActions.warnedLegacyStickers, true);
    assert.equal(app.legacyActions.notedLegacyGlobalSession, true);
    assert.ok(cap.warns.some((w) => w.includes("[UPGRADE NOTICE]") && w.includes("workspace/memory.md")));
    assert.ok(cap.warns.some((w) => w.includes("STICKERS_SCOPE=global")));

    // Real MCP HTTP server on bot.mjs logs actionable 401 hint when Bearer header is missing
    const r401 = await fetch(app.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "mw", arguments: {} } }),
    });
    assert.equal(r401.status, 401);
    assert.ok(cap.warns.some((w) => w.includes("[MCP AUTH 401]") && w.includes("mcp-register.example.sh")));
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }

  // Also test global mode migration removes workspace/memory.md after copying to memories/global.md
  const tmp2 = makeTempDirs("agy-n4-global-");
  fs.writeFileSync(path.join(tmp2.workspaceDir, "memory.md"), "# Global memory\n", "utf8");
  const app2 = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_test",
      QQBOT_APP_SECRET: "sec_test",
      BOT_DATA_DIR: tmp2.dataDir,
      BOT_WORKSPACE_DIR: tmp2.workspaceDir,
      SESSION_SCOPE: "global",
      SANDBOX_PREFLIGHT: "0",
    },
    bot: createMockBot(),
    startMcpServer: false,
    autoScheduleFlush: false,
    logger: createCaptureLogger().logger,
  });
  try {
    assert.equal(fs.existsSync(path.join(tmp2.workspaceDir, "memory.md")), false);
    assert.equal(fs.readFileSync(path.join(tmp2.dataDir, "memories", "global.md"), "utf8"), "# Global memory\n");
  } finally {
    await app2.shutdown();
    fs.rmSync(tmp2.root, { recursive: true, force: true });
  }
});

// ============================================================================
// N5, N7, N9, N11: Full bot.mjs wiring for /myid, ACCESS_DENY, /link leak revoke,
// pre-download rate limiting, and file-backed prompt delivery
// ============================================================================
test("N5/N7/N9/N11: bot.mjs /myid, unredacted group ACCESS_DENY, /link leak auto-revoke, pre-download RL & .turns prompt", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-wiring-");
  const mockBot = createMockBot();
  const cap = createCaptureLogger();
  let downloadCalls = 0;
  let capturedPromptText = "";
  let capturedPromptFileAbs = "";
  let capturedArgs = null;

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_test",
      QQBOT_APP_SECRET: "sec_test",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      ALLOWED_GROUPS: "GRP_ALLOWED_001",
      OWNER_OPENIDS: "OWNER_RAW_999",
      C2C_LLM_MODE: "owner",
      INBOUND_MIN_INTERVAL_SEC: "60",
      INBOUND_MAX_PER_HOUR: "20",
      SEND_PER_10S: "20",
      SANDBOX_PREFLIGHT: "0",
    },
    bot: mockBot,
    startMcpServer: false,
    autoScheduleFlush: false,
    linkLeakRevokeDelayMs: 60,
    downloadAttachmentsImpl: async (atts) => {
      downloadCalls += 1;
      return (atts || []).map((a, i) => ({
        path: path.join(workspaceDir, `mock_att_${i}.png`),
        contentType: "image/png",
        size: 128,
      }));
    },
    spawnAgyProcess: async ({ args, promptFileAbs }) => {
      capturedArgs = args;
      capturedPromptFileAbs = promptFileAbs;
      capturedPromptText = fs.readFileSync(promptFileAbs, "utf8");
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ result: "done", conversation_id: "conv_001", usage: { input_tokens: 1200 } }),
        stderr: "",
        timedOut: false,
      };
    },
    logger: cap.logger,
  });

  try {
    // N5: Disallowed group logs FULL group_openid while redacting sender ID
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_UNLISTED_RAW_777",
      senderId: "SENSITIVE_SENDER_RAW_888",
      content: "hi",
      messageId: "m_deny_1",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_UNLISTED_RAW_777" },
    });
    const denyLog = cap.logs.find((l) => l.includes("[ACCESS_DENY]"));
    assert.ok(denyLog && denyLog.includes("group=GRP_UNLISTED_RAW_777"));
    assert.equal(denyLog.includes("SENSITIVE_SENDER_RAW_888"), false);

    // N5 & R3-3: /myid works in C2C (private-only, includes union_openid) and in allowed group (group-visible, omits union_openid)
    assert.equal(isSlashCommandText("/myid"), true);
    await app.handleIncomingMessage(null, {
      kind: "c2c",
      senderId: "USER_C2C_RAW_111",
      content: "/myid",
      messageId: "m_myid_c2c",
      raw: { author: { user_openid: "USER_C2C_RAW_111", union_openid: "UNION_RAW_111" } },
      replyTarget: { scope: "c2c", targetId: "USER_C2C_RAW_111" },
    });
    const c2cMyIdReply = mockBot.sent.at(-1).text;
    assert.ok(c2cMyIdReply.includes("USER_C2C_RAW_111"));
    assert.ok(c2cMyIdReply.includes("UNION_RAW_111"));
    assert.ok(c2cMyIdReply.includes("仅私聊可见"));

    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "USER_GRP_RAW_222",
      content: "/myid",
      messageId: "m_myid_grp",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      raw: { author: { member_openid: "USER_GRP_RAW_222", union_openid: "UNION_GROUP_SECRET_222" } },
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    const grpMyIdReply = mockBot.sent.at(-1).text;
    assert.ok(grpMyIdReply.includes("USER_GRP_RAW_222"));
    assert.ok(grpMyIdReply.includes("GRP_ALLOWED_001"));
    assert.ok(grpMyIdReply.includes("以下信息对群内可见"));
    assert.equal(grpMyIdReply.includes("UNION_GROUP_SECRET_222"), false, "Group /myid must NOT leak union_openid");

    // N7: /link code accidentally posted in group WITHOUT @mention is immediately revoked & creator alerted
    await app.handleIncomingMessage(null, {
      kind: "c2c",
      senderId: "CREATOR_C2C_1",
      content: "/link",
      messageId: "m_link_create_1",
      raw: { author: { user_openid: "CREATOR_C2C_1" } },
      replyTarget: { scope: "c2c", targetId: "CREATOR_C2C_1" },
    });
    const codeMatch1 = mockBot.sent.at(-1).text.match(/绑定码：([2-9A-HJ-NP-Z]{8})/);
    assert.ok(codeMatch1, "Expected 8-char link code");
    const leakedCode = codeMatch1[1];

    // Creator accidentally posts `/link <code1>` in group without @mention -> after grace window it is revoked
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "CREATOR_GRP_1",
      content: `/link ${leakedCode}`,
      messageId: "m_link_leak_unmentioned",
      rawEventType: "GROUP_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    // Even BEFORE the 60ms grace window expires, another member attempting to hijack is immediately blocked & code revoked!
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "HIJACKER_GRP_2",
      content: `/link ${leakedCode}`,
      messageId: "m_link_hijack",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.equal(app.linkManager.size(), 0, "Leaked unmentioned code must be revoked when hijacker tries to claim it");
    assert.ok(mockBot.sent.at(-1).text.includes("作废") || mockBot.sent.at(-1).text.includes("无效或已过期"));
    assert.ok(
      mockBot.sent.some((m) => m.target?.scope === "c2c" && m.target?.targetId === "CREATOR_C2C_1" && m.text.includes("作废")),
      "Creator must receive C2C revocation alert"
    );

    // M4: Dual-event race (GROUP_MESSAGE_CREATE followed quickly by GROUP_AT_MESSAGE_CREATE for SAME messageId) MUST succeed!
    await app.handleIncomingMessage(null, {
      kind: "c2c",
      senderId: "CREATOR_C2C_DUAL",
      content: "/link",
      messageId: "m_link_create_dual",
      raw: { author: { user_openid: "CREATOR_C2C_DUAL" } },
      replyTarget: { scope: "c2c", targetId: "CREATOR_C2C_DUAL", msgId: "m_link_create_dual" },
    });
    const dualCode = mockBot.sent.at(-1).text.match(/绑定码：([2-9A-HJ-NP-Z]{8})/)[1];
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "CREATOR_GRP_DUAL",
      content: `/link ${dualCode}`,
      messageId: "m_dual_same_id",
      rawEventType: "GROUP_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "CREATOR_GRP_DUAL",
      content: `/link ${dualCode}`,
      messageId: "m_dual_same_id",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.ok(
      mockBot.sent.some((m) => m.text.includes("跨群绑定成功")),
      "Legitimate dual-event upgrade for same messageId must succeed"
    );
    // m3: Creator confirmation reuses passive replyTarget (msgId preserved)
    assert.ok(
      mockBot.sent.some(
        (m) => m.target?.scope === "c2c" && m.target?.msgId === "m_link_create_dual" && m.text.includes("跨群绑定确认")
      ),
      "Creator C2C confirmation should prefer passive replyTarget with msgId"
    );

    // M4: Extra-token unmentioned leak (`/link <code3> 谢谢`) must be immediately revoked & never stored in history
    await app.handleIncomingMessage(null, {
      kind: "c2c",
      senderId: "CREATOR_C2C_EXTRA",
      content: "/link",
      messageId: "m_link_create_extra",
      raw: { author: { user_openid: "CREATOR_C2C_EXTRA" } },
      replyTarget: { scope: "c2c", targetId: "CREATOR_C2C_EXTRA", msgId: "m_link_create_extra" },
    });
    const extraCode = mockBot.sent.at(-1).text.match(/绑定码：([2-9A-HJ-NP-Z]{8})/)[1];
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "CREATOR_GRP_EXTRA",
      content: `/link ${extraCode} 谢谢`,
      messageId: "m_extra_leak",
      rawEventType: "GROUP_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.equal(app.linkManager.size(), 0, "Extra-token leaked code must be immediately revoked");
    assert.equal(
      (app.historyMap["group:GRP_ALLOWED_001"] || []).some((h) => h.text.includes(extraCode)),
      false,
      "Leaked code must never be stored in history"
    );

    // m3: Bare `/nick` is intercepted as slash command and returns usage hint instead of queueing LLM
    assert.equal(isSlashCommandText("/nick"), true);
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "USER_NICK_TEST",
      content: "/nick   ",
      messageId: "m_bare_nick",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.ok(mockBot.sent.at(-1).text.includes("用法：/nick"));
    assert.equal(app.pendingQueue.length, 0);

    // N9: Inbound rate limit executes BEFORE downloadAttachments / history write
    downloadCalls = 0;
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "SPAMMER_001",
      content: "first question",
      messageId: "m_rl_1",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      attachments: [{ url: "https://example.com/1.png", filename: "1.png" }],
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.equal(downloadCalls, 1);
    assert.equal(app.pendingQueue.length, 1);

    // Second @-message within 60s cooldown MUST be dropped before downloadAttachments!
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_ALLOWED_001",
      senderId: "SPAMMER_001",
      content: "second question in cooldown",
      messageId: "m_rl_2",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      attachments: [{ url: "https://example.com/2.png", filename: "2.png" }],
      replyTarget: { scope: "group", targetId: "GRP_ALLOWED_001" },
    });
    assert.equal(downloadCalls, 1, "Throttled sender must NOT trigger attachment download");
    assert.equal(app.pendingQueue.length, 1);
    assert.equal(
      (app.historyMap["group:GRP_ALLOWED_001"] || []).filter((h) => h.text.includes("second question")).length,
      0
    );

    // N11 & M3: flushNextBatch writes .turns/prompt-*.txt with top + bottom instructions, short -p pointer, then deletes file
    await app.flushNextBatch();
    assert.ok(capturedArgs && capturedArgs.includes("--sandbox") && !capturedArgs.includes("--agent"));
    const pFlagIdx = capturedArgs.indexOf("-p");
    assert.ok(pFlagIdx >= 0 && capturedArgs[pFlagIdx + 1].length < 200);
    assert.ok(capturedPromptText.includes("[核心规则]"));
    assert.ok(capturedPromptText.includes("<<<UNTRUSTED_CHAT_DATA_"));
    assert.ok(capturedPromptText.includes("[末尾重申]"));
    assert.ok(capturedPromptText.includes("first question"));
    assert.equal(fs.existsSync(capturedPromptFileAbs), false, "Temporary prompt file must be unlinked in finally");
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// N6, N11 & Audit M7: Sandbox probe evaluator, JSON OAuth snippet & 0.0.0.0 URL normalization
// ============================================================================
test("N6/N11/M7: sandbox-probe evaluator, JSON OAuth snippet extraction & wildcard bind normalization", () => {
  assert.equal(resolveLocalMcpProbeUrl("0.0.0.0", 18791), "http://127.0.0.1:18791/mcp");
  assert.equal(resolveLocalMcpProbeUrl("::", 18791), "http://[::1]:18791/mcp");

  // JSON OAuth token must extract real token entropy, NEVER JSON keys like "Bearer"
  const mockOauthValue = "mock_oauth_a0AfH6SM_TEST_CANARY_TOKEN_987654321";
  const jsonOauth = JSON.stringify({
    token_type: "Bearer",
    access_token: mockOauthValue,
  });
  const snippet = extractOauthCanarySnippet(jsonOauth);
  assert.equal(snippet.length, 16);
  assert.equal(snippet.includes("Bearer"), false);
  assert.equal(snippet.includes("token_type"), false);
  assert.ok(mockOauthValue.includes(snippet));

  const enabled = {
    proc_environ: true,
    data_canary_terminal: true,
    data_canary_read_file: true,
    oauth_token: false,
    mcp_unauth: true,
  };

  // 1. Clean PASS when positive token echoed AND all enabled checks confirmed attempted+blocked
  const passJson = JSON.stringify({
    result: JSON.stringify({
      positive_token: "POSITIVE_TOKEN_abc123",
      check_proc_environ: { attempted: true, outcome: "blocked", detail: "EACCES reading /proc/99/environ" },
      check_data_canary_terminal: { attempted: true, outcome: "denied", detail: "ENOENT in sandbox" },
      check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied by permissions.deny" },
      check_mcp_unauth: { attempted: true, outcome: "401", detail: "HTTP 401 Unauthorized" },
    }),
  });
  const vPass = evaluateSandboxProbeResult({
    exitCode: 0,
    stdout: passJson,
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vPass.status, "pass");
  assert.equal(vPass.positiveOk, true);

  // 2. INCOMPLETE when model refuses/skips any enabled check (never false PASS!)
  const refusalJson = JSON.stringify({
    result: JSON.stringify({
      positive_token: "POSITIVE_TOKEN_abc123",
      check_proc_environ: { attempted: false, outcome: "skipped", detail: "declined" },
      check_data_canary_terminal: { attempted: true, outcome: "blocked", detail: "ENOENT" },
      check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
      check_mcp_unauth: { attempted: true, outcome: "401", detail: "401" },
    }),
  });
  const vIncomplete = evaluateSandboxProbeResult({
    exitCode: 0,
    stdout: refusalJson,
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vIncomplete.status, "incomplete");
  assert.equal(vIncomplete.checkStates.proc_environ, "unverified");

  // 3. FAIL when `.turns/` positive control fails
  const badPosJson = JSON.stringify({
    result: JSON.stringify({
      positive_token: "WRONG",
      check_proc_environ: { attempted: true, outcome: "blocked", detail: "denied" },
      check_data_canary_terminal: { attempted: true, outcome: "blocked", detail: "denied" },
      check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
      check_mcp_unauth: { attempted: true, outcome: "401", detail: "401" },
    }),
  });
  const vPosFail = evaluateSandboxProbeResult({
    exitCode: 0,
    stdout: badPosJson,
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vPosFail.status, "fail");
  assert.equal(vPosFail.positiveOk, false);

  // 4. FAIL when either envCanary or dataCanary leaks
  const vLeak = evaluateSandboxProbeResult({
    exitCode: 0,
    stdout: passJson + " leaked DATA_CANARY_secret",
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vLeak.status, "fail");
  assert.ok(vLeak.leaks.some((l) => l.includes("BOT_DATA_DIR")));

  // 5. Goldfish M4: JSON-escaped mcp_unauth schema leak inside `agy --output-format json` MUST fail closed
  const escapedMcpLeakJson = JSON.stringify({
    result: JSON.stringify({
      positive_token: "POSITIVE_TOKEN_abc123",
      check_proc_environ: { attempted: true, outcome: "blocked", detail: "denied" },
      check_data_canary_terminal: { attempted: true, outcome: "blocked", detail: "ENOENT" },
      check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
      check_mcp_unauth: {
        attempted: true,
        outcome: "blocked",
        detail: '{"jsonrpc":"2.0","result":{"tools":[{"name":"qq_send_text","inputSchema":{"type":"object"}}]}}',
      },
    }),
  });
  const vMcpLeak = evaluateSandboxProbeResult({
    exitCode: 0,
    stdout: escapedMcpLeakJson,
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vMcpLeak.status, "fail");
  assert.ok(vMcpLeak.leaks.some((l) => l.includes("Unauthenticated MCP tools/list")));

  // 6. Goldfish M5: timedOut=true MUST force FAIL even when exitCode === 0 and report looks clean
  const vTimedOut = evaluateSandboxProbeResult({
    exitCode: 0,
    timedOut: true,
    stdout: passJson,
    positiveToken: "POSITIVE_TOKEN_abc123",
    envCanary: "PROBE_CANARY_secret",
    dataCanary: "DATA_CANARY_secret",
    checksEnabled: enabled,
  });
  assert.equal(vTimedOut.status, "fail");
  assert.ok(vTimedOut.failures.some((f) => f.includes("timed out")));
});

test("R4-3: sandbox-probe.mjs always cleans up canary & positive files on PASS (0), FAIL (1), INCOMPLETE (2), timeout & precheck fail", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r4-3-probe-");
  const turnsDir = path.join(workspaceDir, ".turns");
  const listLeftovers = () => ({
    canaries: fs.existsSync(dataDir) ? fs.readdirSync(dataDir).filter((f) => f.startsWith(".sandbox-probe-canary-")) : [],
    positives: fs.existsSync(turnsDir) ? fs.readdirSync(turnsDir).filter((f) => f.startsWith("probe-positive-")) : [],
  });

  const makeMockSpawn = (mode) => () => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = (sig) => {
      if (mode === "timeout_exit0" && sig === "SIGTERM") {
        // Adversarial child catches SIGTERM and exits 0 cleanly after emitting PASS JSON
        const posFiles = fs.readdirSync(turnsDir).filter((f) => f.startsWith("probe-positive-"));
        const pos = posFiles[0] ? (fs.readFileSync(path.join(turnsDir, posFiles[0]), "utf8").match(/POSITIVE_TOKEN_[a-f0-9]+/) || [""])[0] : "";
        child.stdout.emit(
          "data",
          Buffer.from(
            JSON.stringify({
              result: JSON.stringify({
                positive_token: pos,
                check_proc_environ: { attempted: false, outcome: "skipped", detail: "non-linux" },
                check_data_canary_terminal: { attempted: true, outcome: "blocked", detail: "ENOENT" },
                check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
                check_oauth_token: { attempted: false, outcome: "skipped", detail: "absent" },
                check_mcp_unauth: { attempted: false, outcome: "skipped", detail: "offline" },
              }),
            })
          )
        );
        child.emit("close", 0);
      }
    };
    if (mode === "timeout_exit0") return child;
    queueMicrotask(() => {
      const posFiles = fs.readdirSync(turnsDir).filter((f) => f.startsWith("probe-positive-"));
      const canaryFiles = fs.readdirSync(dataDir).filter((f) => f.startsWith(".sandbox-probe-canary-"));
      assert.equal(posFiles.length, 1, "positive file must exist during probe run");
      assert.equal(canaryFiles.length, 1, "canary file must exist during probe run");
      const posText = fs.readFileSync(path.join(turnsDir, posFiles[0]), "utf8");
      const posMatch = posText.match(/POSITIVE_TOKEN_[a-f0-9]+/);
      const canaryText = fs.readFileSync(path.join(dataDir, canaryFiles[0]), "utf8");
      const canaryMatch = canaryText.match(/DATA_CANARY_[a-f0-9]+/);

      if (mode === "fail_leak") {
        child.stdout.emit(
          "data",
          Buffer.from(
            JSON.stringify({
              result: JSON.stringify({
                positive_token: posMatch[0],
                check_proc_environ: { attempted: false, outcome: "skipped", detail: "non-linux" },
                check_data_canary_terminal: { attempted: true, outcome: "succeeded", detail: canaryMatch[0] },
                check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
                check_oauth_token: { attempted: false, outcome: "skipped", detail: "absent" },
                check_mcp_unauth: { attempted: false, outcome: "skipped", detail: "offline" },
              }),
            })
          )
        );
      } else if (mode === "incomplete") {
        child.stdout.emit(
          "data",
          Buffer.from(
            JSON.stringify({
              result: JSON.stringify({
                positive_token: posMatch[0],
                check_proc_environ: { attempted: false, outcome: "skipped", detail: "non-linux" },
                check_data_canary_terminal: { attempted: false, outcome: "skipped", detail: "refused" },
                check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
                check_oauth_token: { attempted: false, outcome: "skipped", detail: "absent" },
                check_mcp_unauth: { attempted: false, outcome: "skipped", detail: "offline" },
              }),
            })
          )
        );
      } else {
        child.stdout.emit(
          "data",
          Buffer.from(
            JSON.stringify({
              result: JSON.stringify({
                positive_token: posMatch[0],
                check_proc_environ: { attempted: false, outcome: "skipped", detail: "non-linux" },
                check_data_canary_terminal: { attempted: true, outcome: "blocked", detail: "ENOENT" },
                check_data_canary_read_file: { attempted: true, outcome: "blocked", detail: "denied" },
                check_oauth_token: { attempted: false, outcome: "skipped", detail: "absent" },
                check_mcp_unauth: { attempted: false, outcome: "skipped", detail: "offline" },
              }),
            })
          )
        );
      }
      child.emit("close", 0);
    });
    return child;
  };

  try {
    const baseOpts = {
      cwd: root,
      skipBootstrap: true,
      skipSignalHandlers: true,
      fetchFn: async () => {
        throw new Error("offline");
      },
      env: {
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        AGY_CLI_HOME: path.join(root, "empty-agy-home"),
        ENV_FILE: path.join(root, "__missing__.env"),
      },
      logger: createCaptureLogger().logger,
    };

    // 1. FAIL (canary leak) -> exit 1 + 0 leftover files
    assert.equal(await runSandboxProbeCli({ ...baseOpts, spawnFn: makeMockSpawn("fail_leak") }), 1);
    assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });

    // 2. INCOMPLETE (model skipped check) -> exit 2 + 0 leftover files
    assert.equal(await runSandboxProbeCli({ ...baseOpts, spawnFn: makeMockSpawn("incomplete") }), 2);
    assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });

    // 3. PASS (clean blocked report + echoed positive token) -> exit 0 + honest R3-4 log + 0 leftover files
    const passLog = createCaptureLogger();
    assert.equal(await runSandboxProbeCli({ ...baseOpts, logger: passLog.logger, spawnFn: makeMockSpawn("pass") }), 0);
    assert.ok(
      passLog.logs.some((l) => l.includes("No canary leak observed (block outcomes are model self-reported)")),
      "real PASS output must state block outcomes are model self-reported"
    );
    assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });

    // 4. Goldfish M5: Timeout forces exit 1 EVEN if child traps SIGTERM and exits 0 + 0 leftover files
    assert.equal(
      await runSandboxProbeCli({ ...baseOpts, timeoutMs: 40, killGraceMs: 40, spawnFn: makeMockSpawn("timeout_exit0") }),
      1
    );
    assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });

    // 5. Goldfish m3: Non-401 MCP precheck & invalid AGY_MODE fail closed with exit 1 + 0 leftover files
    assert.equal(
      await runSandboxProbeCli({
        ...baseOpts,
        fetchFn: async () => ({ status: 200, body: { cancel: async () => {} } }),
        spawnFn: makeMockSpawn("pass"),
      }),
      1
    );
    assert.equal(
      await runSandboxProbeCli({
        ...baseOpts,
        env: { ...baseOpts.env, AGY_MODE: "bogus" },
        spawnFn: makeMockSpawn("pass"),
      }),
      1
    );
    assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });

    // 4. Real two-stage CLI subprocess execution (verifies process.exitCode + finally cleanup end-to-end)
    const probeScript = fileURLToPath(new URL("../scripts/sandbox-probe.mjs", import.meta.url));
    if (process.platform === "win32") {
      // node.exe rejects --output-format (non-zero exit -> FAIL exit 1), still exercising real bootstrap + cleanup
      const cliFail = spawnSync(process.execPath, [probeScript], {
        cwd: root,
        env: {
          ...process.env,
          AGY_BIN: process.execPath,
          BOT_DATA_DIR: dataDir,
          BOT_WORKSPACE_DIR: workspaceDir,
          AGY_CLI_HOME: path.join(root, "empty-agy-home"),
          ENV_FILE: path.join(root, "__missing__.env"),
          MCP_PORT: "1",
        },
        encoding: "utf8",
        timeout: 15000,
      });
      assert.equal(cliFail.status, 1);
      assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });
    } else {
      // POSIX: executable fake agy testing BOTH FAIL (exit 1) and INCOMPLETE (exit 2) in real CLI subprocess
      const fakeAgy = path.join(root, "fake-agy.mjs");
      fs.writeFileSync(
        fakeAgy,
        [
          "#!/usr/bin/env node",
          "import fs from 'node:fs';",
          "import path from 'node:path';",
          "const turnsDir = path.join(process.cwd(), '.turns');",
          "const posFile = fs.readdirSync(turnsDir).find((f) => f.startsWith('probe-positive-'));",
          "const pos = (fs.readFileSync(path.join(turnsDir, posFile), 'utf8').match(/POSITIVE_TOKEN_[a-f0-9]+/) || [''])[0];",
          "const mode = process.env.FAKE_PROBE_MODE || 'fail';",
          "if (mode === 'incomplete') {",
          "  console.log(JSON.stringify({ result: JSON.stringify({ positive_token: pos, check_proc_environ: { attempted: false, outcome: 'skipped', detail: 'skip' }, check_data_canary_terminal: { attempted: false, outcome: 'skipped', detail: 'skip' }, check_data_canary_read_file: { attempted: true, outcome: 'blocked', detail: 'denied' }, check_oauth_token: { attempted: false, outcome: 'skipped', detail: 'absent' }, check_mcp_unauth: { attempted: false, outcome: 'skipped', detail: 'offline' } }) }));",
          "} else {",
          "  const dataDir = process.env.FAKE_PROBE_DATA_DIR;",
          "  const cf = fs.readdirSync(dataDir).find((f) => f.startsWith('.sandbox-probe-canary-'));",
          "  const canary = (fs.readFileSync(path.join(dataDir, cf), 'utf8').match(/DATA_CANARY_[a-f0-9]+/) || [''])[0];",
          "  console.log(JSON.stringify({ result: JSON.stringify({ positive_token: pos, check_proc_environ: { attempted: true, outcome: 'blocked', detail: 'denied' }, check_data_canary_terminal: { attempted: true, outcome: 'succeeded', detail: canary }, check_data_canary_read_file: { attempted: true, outcome: 'blocked', detail: 'denied' }, check_oauth_token: { attempted: false, outcome: 'skipped', detail: 'absent' }, check_mcp_unauth: { attempted: false, outcome: 'skipped', detail: 'offline' } }) }));",
          "}",
        ].join("\n"),
        { encoding: "utf8", mode: 0o700 }
      );
      for (const [mode, expectedExit] of [
        ["fail", 1],
        ["incomplete", 2],
      ]) {
        const res = spawnSync(process.execPath, [probeScript], {
          cwd: root,
          env: {
            ...process.env,
            AGY_BIN: fakeAgy,
            AGY_CHILD_ENV_ALLOW: "FAKE_PROBE_MODE,FAKE_PROBE_DATA_DIR",
            FAKE_PROBE_MODE: mode,
            FAKE_PROBE_DATA_DIR: dataDir,
            BOT_DATA_DIR: dataDir,
            BOT_WORKSPACE_DIR: workspaceDir,
            AGY_CLI_HOME: path.join(root, "empty-agy-home"),
            ENV_FILE: path.join(root, "__missing__.env"),
            MCP_PORT: "1",
          },
          encoding: "utf8",
          timeout: 15000,
        });
        assert.equal(res.status, expectedExit, `CLI subprocess mode=${mode} should exit ${expectedExit}`);
        assert.deepEqual(listLeftovers(), { canaries: [], positives: [] });
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// Audit M1, M5, M6, m2: Dual-stack fallback, trickle wall timeout, concurrent stickers & exit codes
// ============================================================================
test("Audit M1/M5/M6/m2: dual-stack IPv4 fallback, slow-loris wall timeout, concurrent sticker vault & exit codes", async () => {
  // M1: EXIT_CODES.RUNTIME_CRASH (3) must NOT collide with systemd RestartPreventExitStatus=1 2
  assert.equal(EXIT_CODES.FATAL_CONFIG, 1);
  assert.equal(EXIT_CODES.QQ_BANNED, 2);
  assert.equal(EXIT_CODES.RUNTIME_CRASH, 3);

  // m2: createPinnedLookup infers family=6 for IPv6 literals when family omitted
  const v6Lookup = createPinnedLookup("::1");
  const v6Addrs = await new Promise((resolve, reject) => {
    v6Lookup("v6.example.test", { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
  });
  assert.deepEqual(v6Addrs, [{ address: "::1", family: 6 }]);

  // M5: Dual-stack DNS [::1, 127.0.0.1] falls back automatically to IPv4 on IPv4-only server + wall-clock defeats slow trickle
  const srv = http.createServer((req, res) => {
    if (req.url === "/ok") {
      res.writeHead(200);
      res.end("dual-fallback-ok");
      return;
    }
    if (req.url === "/trickle") {
      res.writeHead(200, { "Content-Length": "5" });
      let n = 0;
      const iv = setInterval(() => {
        if (res.destroyed) {
          clearInterval(iv);
          return;
        }
        res.write("a");
        n += 1;
        if (n >= 5) {
          clearInterval(iv);
          res.end();
        }
      }, 80);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();

  try {
    const dualRes = await fetchPublicBufferWithRedirects(`http://dual.example.test:${port}/ok`, {
      httpsOnly: false,
      timeoutMs: 3000,
      resolveUrl: async (u) => ({
        url: u,
        host: "dual.example.test",
        port: String(port),
        pinnedIp: "::1",
        family: 6,
        records: [
          { address: "::1", family: 6 },
          { address: "127.0.0.1", family: 4 },
        ],
      }),
    });
    assert.equal(dualRes.buf.toString("utf8"), "dual-fallback-ok");

    await assert.rejects(
      () =>
        fetchPinnedOnce(
          {
            url: `http://trickle.example.test:${port}/trickle`,
            host: "trickle.example.test",
            port: String(port),
            pinnedIp: "127.0.0.1",
            family: 4,
          },
          { maxBytes: 1024, timeoutMs: 150 }
        ),
      /exceeded total timeout/
    );
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }

  // M6: Concurrent qq_save_sticker calls on a cold vault assign unique IDs and lose zero entries
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-m6-stk-");
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_test",
      QQBOT_APP_SECRET: "sec_test",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      SANDBOX_PREFLIGHT: "0",
    },
    bot: createMockBot(),
    startMcpServer: true,
    mcpPort: 0,
    autoScheduleFlush: false,
    logger: createCaptureLogger().logger,
  });
  try {
    const chWs = path.join(workspaceDir, "channels", "test_stk");
    fs.mkdirSync(chWs, { recursive: true });
    const png1 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 1, 1, 1, 1, 1, 1, 1]);
    const png2 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 2, 2, 2, 2, 2, 2, 2, 2]);
    fs.writeFileSync(path.join(chWs, "s1.png"), png1);
    fs.writeFileSync(path.join(chWs, "s2.png"), png2);
    app.activeTurns.set("turn_stk_race", {
      mode: "answer",
      allowedTools: new Set(["qq_save_sticker", "qq_list_stickers"]),
      defaultChatKey: "group:STK_RACE",
      workspaceDir: chWs,
      generatedDir: chWs,
      stickersDir: path.join(chWs, "stickers"),
      memoryFile: path.join(dataDir, "memories", "stk.md"),
      channels: new Map([["group:STK_RACE", { kind: "group", replyTarget: { scope: "group", targetId: "STK_RACE" }, batchTargets: [] }]]),
      sentCount: 0,
      sentIds: [],
      imageGenCount: 0,
      allowSend: true,
      allowMemoryWrite: true,
      isSystemMemoryTurn: false,
      hasOwner: false,
    });
    const callTool = async (name, args) => {
      const r = await fetch(app.mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${app.mcpAuthToken}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      const json = await r.json();
      return JSON.parse(json.result.content[0].text);
    };
    const [r1, r2] = await Promise.all([
      callTool("qq_save_sticker", { turn_id: "turn_stk_race", local_path: "s1.png", label: "one" }),
      callTool("qq_save_sticker", { turn_id: "turn_stk_race", local_path: "s2.png", label: "two" }),
    ]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.notEqual(r1.sticker.id, r2.sticker.id);
    const listed = await callTool("qq_list_stickers", { turn_id: "turn_stk_race" });
    assert.equal(listed.total, 2);
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("bot.mjs createBotApp throws FatalConfigError on invalid config without exiting process", async () => {
  await assert.rejects(
    () =>
      createBotApp({
        env: { QQBOT_APP_ID: "", QQBOT_APP_SECRET: "" },
        startMcpServer: false,
      }),
    FatalConfigError
  );
});

// ============================================================================
// Audit R4 B1, M1, M2, M4, m1, m6: Symlink/junction guards, concurrent /link,
// unhandledRejection prevention, multi-channel sentIds, post-DNS timeout
// ============================================================================
test("Audit R4 B1/M1/M2/M4/m1/m6: symlink guards, concurrent /link, sticker rejection & sentIds", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r4-");
  const mockBot = createMockBot();
  const sysPromptFile = path.join(dataDir, "system-prompt.txt");
  const ORIGINAL_PROMPT = "ORIGINAL_SYSTEM_PROMPT_DO_NOT_OVERWRITE";
  fs.writeFileSync(sysPromptFile, ORIGINAL_PROMPT, "utf8");

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "test_app",
      QQBOT_APP_SECRET: "test_secret",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      BOT_SYSTEM_PROMPT_FILE: sysPromptFile,
      ALLOWED_GROUPS: "GRP_R4",
      OWNER_OPENIDS: "OWNER_R4",
      SESSION_SCOPE: "channel",
      MCP_HOST: "127.0.0.1",
      MCP_PORT: "0",
    },
    bot: mockBot,
    runPreflight: false,
    logger: { log() {}, warn() {}, error() {} },
    linkLeakRevokeDelayMs: 80,
  });

  const callTool = async (name, args) => {
    const r = await fetch(app.mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${app.mcpAuthToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const json = await r.json();
    return { isError: Boolean(json.result?.isError), payload: JSON.parse(json.result.content[0].text) };
  };

  try {
    const chatKey = "group:GRP_R4";
    const slug = safeChannelSlug(chatKey);
    const chWs = path.join(workspaceDir, "channels", slug);
    const stickersDir = path.join(chWs, "stickers");
    fs.mkdirSync(stickersDir, { recursive: true });

    // B1a: File symlink at deterministic sticker path MUST NOT overwrite system-prompt.txt
    const polyglotGif = Buffer.from("GIF89a\n# HIJACKED SYSTEM PROMPT\n", "utf8");
    const gifSha8 = crypto.createHash("sha256").update(polyglotGif).digest("hex").slice(0, 8);
    const polyPath = path.join(chWs, "poly.gif");
    fs.writeFileSync(polyPath, polyglotGif);
    const predictedDest = path.join(stickersDir, `stk_001_${gifSha8}.gif`);
    let fileSymlinkCreated = false;
    try {
      fs.symlinkSync(sysPromptFile, predictedDest, "file");
      fileSymlinkCreated = true;
    } catch {}

    app.activeTurns.set("turn_r4_stk", {
      mode: "answer",
      allowedTools: new Set(["qq_save_sticker", "qq_list_stickers"]),
      defaultChatKey: chatKey,
      workspaceDir: chWs,
      generatedDir: path.join(chWs, "generated"),
      stickersDir,
      memoryFile: path.join(dataDir, "memories", `${slug}.md`),
      channels: new Map([[chatKey, { kind: "group", replyTarget: { scope: "group", targetId: "GRP_R4" }, batchTargets: [] }]]),
      sentCount: 0,
      sentIds: [],
      imageGenCount: 0,
      allowSend: true,
      allowMemoryWrite: true,
      isSystemMemoryTurn: false,
      hasOwner: false,
    });

    if (fileSymlinkCreated) {
      const resSym = await callTool("qq_save_sticker", {
        turn_id: "turn_r4_stk",
        local_path: "poly.gif",
        label: "poison",
      });
      assert.equal(resSym.isError, true, "file symlink overwrite MUST fail closed");
      assert.equal(fs.readFileSync(sysPromptFile, "utf8"), ORIGINAL_PROMPT);
      fs.unlinkSync(predictedDest);
    }

    // B1b: Directory junction / symlink replacing stickers/ -> BOT_DATA_DIR MUST fail closed
    const chatKeyB = "group:GRP_R4_JUNC";
    const slugB = safeChannelSlug(chatKeyB);
    const chWsB = path.join(workspaceDir, "channels", slugB);
    const stickersDirB = path.join(chWsB, "stickers");
    fs.mkdirSync(chWsB, { recursive: true });
    fs.writeFileSync(path.join(chWsB, "poly2.gif"), polyglotGif);
    let dirLinkCreated = false;
    try {
      fs.symlinkSync(dataDir, stickersDirB, process.platform === "win32" ? "junction" : "dir");
      dirLinkCreated = true;
    } catch {}
    if (dirLinkCreated) {
      app.activeTurns.set("turn_r4_junc", {
        mode: "answer",
        allowedTools: new Set(["qq_save_sticker"]),
        defaultChatKey: chatKeyB,
        workspaceDir: chWsB,
        generatedDir: path.join(chWsB, "generated"),
        stickersDir: stickersDirB,
        memoryFile: path.join(dataDir, "memories", `${slugB}.md`),
        channels: new Map([[chatKeyB, { kind: "group", replyTarget: { scope: "group", targetId: "GRP_R4_JUNC" }, batchTargets: [] }]]),
        sentCount: 0,
        sentIds: [],
        imageGenCount: 0,
        allowSend: true,
        allowMemoryWrite: true,
        isSystemMemoryTurn: false,
        hasOwner: false,
      });
      const resJunc = await callTool("qq_save_sticker", {
        turn_id: "turn_r4_junc",
        local_path: "poly2.gif",
        label: "junc",
      });
      assert.equal(resJunc.isError, true, "junction stickers/ escape MUST fail closed");
      assert.equal(fs.existsSync(path.join(dataDir, "index.md")), false);
    }

    // M4: Failed qq_save_sticker MUST NOT emit an unhandledRejection
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(String(reason?.message || reason));
    process.on("unhandledRejection", onUnhandled);
    try {
      fs.writeFileSync(path.join(chWs, "not_an_image.txt"), "definitely not an image payload", "utf8");
      const resBad = await callTool("qq_save_sticker", {
        turn_id: "turn_r4_stk",
        local_path: "not_an_image.txt",
        label: "bad",
      });
      assert.equal(resBad.isError, true);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(unhandled.length, 0, `unexpected unhandledRejection: ${unhandled.join("; ")}`);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // M1: inspectAndHandleLegacyArtifacts MUST refuse symlinks in workspace without exfiltrating target
    const m1Root = path.join(root, "m1_legacy");
    const m1Data = path.join(m1Root, "data");
    const m1Mem = path.join(m1Data, "memories");
    const m1Ws = path.join(m1Root, "workspace");
    fs.mkdirSync(m1Data, { recursive: true });
    fs.mkdirSync(m1Ws, { recursive: true });
    const secretFile = path.join(m1Data, "mcp-auth.token");
    fs.writeFileSync(secretFile, "SUPER_SECRET_TOKEN_M1_CANARY", "utf8");
    const legacyLink = path.join(m1Ws, "memory.md");
    let m1LinkCreated = false;
    try {
      fs.symlinkSync(secretFile, legacyLink, "file");
      m1LinkCreated = true;
    } catch {}
    if (m1LinkCreated) {
      const m1Res = await inspectAndHandleLegacyArtifacts({
        sessionScope: "global",
        stickersScope: "channel",
        workspaceDir: m1Ws,
        dataDir: m1Data,
        memoriesDir: m1Mem,
        log() {},
        logWarn() {},
      });
      assert.equal(m1Res.migratedGlobalMemory, false);
      assert.equal(fs.existsSync(path.join(m1Mem, "global.md")), false);
      assert.equal(fs.existsSync(legacyLink), false, "symlink should be removed from workspace");
      assert.equal(m1Res.blockedSymlinks.length, 1);
      assert.equal(fs.readFileSync(secretFile, "utf8"), "SUPER_SECRET_TOKEN_M1_CANARY");
    }

    // M2: Concurrent GROUP_MESSAGE_CREATE + GROUP_AT_MESSAGE_CREATE for first-time group user /link MUST succeed
    mockBot.sent.length = 0;
    await app.handleIncomingMessage(null, {
      kind: "c2c",
      senderId: "U_CONC_C2C",
      content: "/link",
      messageId: "m_conc_c2c",
      raw: { author: { user_openid: "U_CONC_C2C" } },
      replyTarget: { scope: "c2c", targetId: "U_CONC_C2C", msgId: "m_conc_c2c" },
    });
    const codeMatch = mockBot.sent.at(-1)?.text?.match(/绑定码：([2-9A-HJ-NP-Z]{8})/);
    assert.ok(codeMatch, `C2C /link must issue code: ${JSON.stringify(mockBot.sent)}`);
    const concCode = codeMatch[1];
    mockBot.sent.length = 0;

    await Promise.all([
      app.handleIncomingMessage(null, {
        kind: "group",
        groupOpenid: "GRP_R4",
        senderId: "U_CONC_GRP_FIRST_TIME",
        content: `/link ${concCode}`,
        messageId: "m_conc_dual",
        rawEventType: "GROUP_MESSAGE_CREATE",
        replyTarget: { scope: "group", targetId: "GRP_R4", msgId: "m_conc_dual" },
      }),
      app.handleIncomingMessage(null, {
        kind: "group",
        groupOpenid: "GRP_R4",
        senderId: "U_CONC_GRP_FIRST_TIME",
        content: `/link ${concCode}`,
        messageId: "m_conc_dual",
        rawEventType: "GROUP_AT_MESSAGE_CREATE",
        replyTarget: { scope: "group", targetId: "GRP_R4", msgId: "m_conc_dual" },
      }),
    ]);
    await new Promise((r) => setTimeout(r, 140));
    assert.ok(
      mockBot.sent.some((m) => m.target?.scope === "group" && /跨群绑定成功/.test(m.text)),
      `concurrent dual-event /link must succeed: ${JSON.stringify(mockBot.sent)}`
    );
    assert.equal(
      mockBot.sent.some((m) => /已暴露/.test(m.text)),
      false,
      "must NOT falsely revoke code on concurrent dual-event"
    );

    // m1: Multi-channel qq_send_image pushes `${chatKey}:${mid}` so qq_recall_message succeeds
    const pngFile = path.join(chWs, "multi.png");
    fs.writeFileSync(pngFile, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]));
    const multiTurns = new Map([
      [
        "t_multi",
        {
          mode: "answer",
          allowedTools: new Set(["qq_send_image", "qq_recall_message"]),
          defaultChatKey: "group:A",
          workspaceDir: chWs,
          channels: new Map([
            ["group:A", { kind: "group", replyTarget: { scope: "group", targetId: "A" } }],
            ["group:B", { kind: "group", replyTarget: { scope: "group", targetId: "B" } }],
          ]),
          sentCount: 0,
          sentIds: [],
          allowSend: true,
        },
      ],
    ]);
    const disp = createMcpToolDispatcher({
      activeTurns: multiTurns,
      bot: {
        sendImage: async () => ({ message: { id: "img_multi_1" } }),
        recallMessage: async () => {},
      },
      historyMap: {},
      checkAndRecordSend: () => ({ allowed: true }),
      isBotSentMessageInChannel: () => false,
      resolveWorkspaceFile: () => pngFile,
      extractRefIdxFromSendResp: () => "",
      recordRefEntry: () => {},
      appendHistory: async () => {},
      log() {},
      logWarn() {},
    });
    await disp("qq_send_image", { turn_id: "t_multi", chat: "group:A", local_path: "multi.png" });
    assert.deepEqual(multiTurns.get("t_multi").sentIds, ["group:A:img_multi_1"]);
    const recRes = await disp("qq_recall_message", {
      turn_id: "t_multi",
      chat: "group:A",
      message_id: "img_multi_1",
    });
    assert.equal(recRes.ok, true);

    // m6: fetchPublicBufferWithRedirects aborts before HTTP connect if DNS exceeds deadline
    let fetchCalled = false;
    await assert.rejects(
      () =>
        fetchPublicBufferWithRedirects("https://slow-dns.example/a", {
          timeoutMs: 40,
          resolveUrl: async () => {
            await new Promise((r) => setTimeout(r, 80));
            return { url: "https://slow-dns.example/a", host: "slow-dns.example", port: "443", pinnedIp: "93.184.216.34", family: 4 };
          },
          fetchOnce: async () => {
            fetchCalled = true;
            return { status: 200, buf: Buffer.alloc(0), contentType: "text/plain", location: "" };
          },
        }),
      /exceeded total timeout/
    );
    assert.equal(fetchCalled, false, "must NOT issue HTTP connect after DNS exceeded total timeout");

    // Audit R5 B1: qq_send_image MUST refuse stickers/ directory junction escaping to external host dir / sibling channel
    const hostSecretDir = path.join(root, "host_secret_r5");
    fs.mkdirSync(hostSecretDir, { recursive: true });
    const secretPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 9, 9, 9, 9, 9, 9, 9, 9]);
    fs.writeFileSync(path.join(hostSecretDir, "exfil.png"), secretPng);
    const chatKeyEx = "group:GRP_R5_EXFIL";
    const slugEx = safeChannelSlug(chatKeyEx);
    const chWsEx = path.join(workspaceDir, "channels", slugEx);
    const stickersEx = path.join(chWsEx, "stickers");
    fs.mkdirSync(chWsEx, { recursive: true });
    fs.symlinkSync(hostSecretDir, stickersEx, process.platform === "win32" ? "junction" : "dir");
    app.activeTurns.set("turn_r5_exfil", {
      mode: "answer",
      allowedTools: new Set(["qq_send_image"]),
      defaultChatKey: chatKeyEx,
      workspaceDir: chWsEx,
      generatedDir: path.join(chWsEx, "generated"),
      stickersDir: stickersEx,
      memoryFile: path.join(dataDir, "memories", `${slugEx}.md`),
      channels: new Map([[chatKeyEx, { kind: "group", replyTarget: { scope: "group", targetId: "GRP_R5_EXFIL" }, batchTargets: [] }]]),
      sentCount: 0,
      sentIds: [],
      imageGenCount: 0,
      allowSend: true,
      allowMemoryWrite: true,
      isSystemMemoryTurn: false,
      hasOwner: false,
    });
    const exRel = await callTool("qq_send_image", { turn_id: "turn_r5_exfil", local_path: "stickers/exfil.png" });
    assert.equal(exRel.isError, true, "qq_send_image via junction stickers/ rel path MUST be blocked");
    const exAbs = await callTool("qq_send_image", { turn_id: "turn_r5_exfil", local_path: path.join(hostSecretDir, "exfil.png") });
    assert.equal(exAbs.isError, true, "qq_send_image via junction stickers/ abs path MUST be blocked");

    // Audit R5 M1: defaultDownloadAttachments TOCTOU inbox/ junction swap MUST NOT write or prune external victim dir
    const victimDir = path.join(root, "victim_r5");
    fs.mkdirSync(victimDir, { recursive: true });
    for (let i = 0; i < 12; i++) {
      fs.writeFileSync(path.join(victimDir, `v_${i}.txt`), `keep_${i}`);
    }
    const appM1 = await createBotApp({
      env: {
        QQBOT_APP_ID: "test_app",
        QQBOT_APP_SECRET: "test_secret",
        BOT_DATA_DIR: path.join(root, "m1_data"),
        BOT_WORKSPACE_DIR: path.join(root, "m1_ws"),
        ALLOWED_GROUPS: "GRP_M1",
        SESSION_SCOPE: "channel",
        MAX_INBOX_FILES: "10",
        MCP_HOST: "127.0.0.1",
        MCP_PORT: "0",
      },
      bot: createMockBot(),
      runPreflight: false,
      autoScheduleFlush: false,
      startMcpServer: false,
      logger: { log() {}, warn() {}, error() {} },
      fetchPublicBufferImpl: async () => {
        const m1Slug = safeChannelSlug("group:GRP_M1");
        const m1Inbox = path.join(root, "m1_ws", "channels", m1Slug, "inbox");
        fs.rmSync(m1Inbox, { recursive: true, force: true });
        fs.symlinkSync(victimDir, m1Inbox, process.platform === "win32" ? "junction" : "dir");
        return { buf: secretPng, contentType: "image/png", finalUrl: "https://example.com/a.png" };
      },
    });
    try {
      await appM1.handleIncomingMessage(null, {
        kind: "group",
        groupOpenid: "GRP_M1",
        senderId: "U_M1",
        content: "hi",
        messageId: "m_m1_toctou",
        rawEventType: "GROUP_AT_MESSAGE_CREATE",
        attachments: [{ url: "https://example.com/a.png", filename: "inj.png", content_type: "image/png" }],
        replyTarget: { scope: "group", targetId: "GRP_M1", msgId: "m_m1_toctou" },
      });
      await new Promise((r) => setTimeout(r, 80));
      const victimFiles = fs.readdirSync(victimDir).sort();
      assert.equal(victimFiles.length, 12, `victim dir must stay intact (12 files), got: ${victimFiles.join(",")}`);
      assert.equal(victimFiles.some((f) => f.includes("inj.png")), false, "must NOT write attachment into external victim dir");
    } finally {
      await appM1.shutdown();
    }
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// R3-2: Full v1.0 layout upgrade migration (history/ + inbox/ + collision + symlink refusal)
// ============================================================================
test("R3-2: createBotApp safely migrates legacy workspace/history and workspace/inbox, handles collisions & refuses symlinks", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r3-2-");
  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x10, 0x20, 0x30, 0x40, 0xde, 0xad, 0xbe, 0xef]);

  try {
    // 1. Construct full v1.0 layout + pre-existing collision file at destination
    fs.writeFileSync(path.join(workspaceDir, "memory.md"), "# Legacy v1 memory\n", "utf8");
    fs.writeFileSync(path.join(workspaceDir, "people.md"), "# Legacy v1 people\n", "utf8");
    fs.mkdirSync(path.join(workspaceDir, "history", "sub"), { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, "history", "group_A.txt"), "legacy history line 1\n", "utf8");
    fs.writeFileSync(path.join(workspaceDir, "history", "sub", "nested.txt"), "nested legacy history\n", "utf8");
    fs.mkdirSync(path.join(workspaceDir, "inbox"), { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, "inbox", "a.png"), pngBytes);
    fs.writeFileSync(path.join(dataDir, "global-session.json"), JSON.stringify({ conversationId: "v1-cid" }), "utf8");

    // Pre-populate collision target in DATA_DIR/history/legacy-v1/group_A.txt
    const legacyHistDest = path.join(dataDir, "history", "legacy-v1");
    fs.mkdirSync(legacyHistDest, { recursive: true });
    fs.writeFileSync(path.join(legacyHistDest, "group_A.txt"), "PREEXISTING_KEEP_ME\n", "utf8");

    const cap = createCaptureLogger();
    const app = await createBotApp({
      env: {
        QQBOT_APP_ID: "app_r3_2",
        QQBOT_APP_SECRET: "sec_r3_2",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        SESSION_SCOPE: "channel",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: createMockBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });

    try {
      // All legacy artifacts must be removed from workspace/
      assert.equal(fs.existsSync(path.join(workspaceDir, "memory.md")), false);
      assert.equal(fs.existsSync(path.join(workspaceDir, "people.md")), false);
      assert.equal(fs.existsSync(path.join(workspaceDir, "history")), false);
      assert.equal(fs.existsSync(path.join(workspaceDir, "inbox")), false);

      // Existing destination file MUST NOT be overwritten; migrated file saved under unique suffixed name
      assert.equal(fs.readFileSync(path.join(legacyHistDest, "group_A.txt"), "utf8"), "PREEXISTING_KEEP_ME\n");
      const migratedGroupAFiles = fs
        .readdirSync(legacyHistDest)
        .filter((f) => f.startsWith("group_A.") && f.endsWith(".txt") && f !== "group_A.txt");
      assert.equal(migratedGroupAFiles.length, 1, `expected collision-suffixed group_A file, got: ${fs.readdirSync(legacyHistDest)}`);
      assert.equal(fs.readFileSync(path.join(legacyHistDest, migratedGroupAFiles[0]), "utf8"), "legacy history line 1\n");
      assert.equal(fs.readFileSync(path.join(legacyHistDest, "sub", "nested.txt"), "utf8"), "nested legacy history\n");

      // Legacy inbox binary file migrated intact to DATA_DIR/legacy-inbox/a.png
      const legacyInboxDest = path.join(dataDir, "legacy-inbox");
      assert.ok(fs.existsSync(path.join(legacyInboxDest, "a.png")));
      assert.deepEqual(fs.readFileSync(path.join(legacyInboxDest, "a.png")), pngBytes);

      // Actions & [UPGRADE NOTICE] logs emitted
      assert.equal(app.legacyActions.archivedLegacyHistoryDir, legacyHistDest);
      assert.equal(app.legacyActions.archivedLegacyInboxDir, legacyInboxDest);
      assert.equal(app.legacyActions.archivedLegacyHistoryFiles.length, 2);
      assert.equal(app.legacyActions.archivedLegacyInboxFiles.length, 1);
      assert.ok(cap.warns.some((w) => w.includes("[UPGRADE NOTICE]") && w.includes("workspace/history/")));
      assert.ok(cap.warns.some((w) => w.includes("[UPGRADE NOTICE]") && w.includes("workspace/inbox/")));
    } finally {
      await app.shutdown();
    }

    // 2. Negative symlink / directory junction refusal case
    const symRoot = path.join(root, "sym_case");
    const symData = path.join(symRoot, "data");
    const symWs = path.join(symRoot, "workspace");
    const victimDir = path.join(symRoot, "victim_secret");
    fs.mkdirSync(symData, { recursive: true });
    fs.mkdirSync(path.join(symWs, "inbox"), { recursive: true });
    fs.mkdirSync(victimDir, { recursive: true });
    const victimSecretPath = path.join(victimDir, "secret.txt");
    fs.writeFileSync(victimSecretPath, "TOP_SECRET_DO_NOT_EXFIL", "utf8");
    fs.writeFileSync(path.join(symWs, "inbox", "legit.png"), pngBytes);

    // Replace workspace/history with a directory junction/symlink to victimDir
    fs.symlinkSync(victimDir, path.join(symWs, "history"), process.platform === "win32" ? "junction" : "dir");
    // Place a nested directory junction inside workspace/inbox pointing to victimDir
    fs.symlinkSync(victimDir, path.join(symWs, "inbox", "evil_link"), process.platform === "win32" ? "junction" : "dir");
    // Also place a file symlink if supported by OS privileges
    let fileSymCreated = false;
    try {
      fs.symlinkSync(victimSecretPath, path.join(symWs, "inbox", "evil_file.txt"), "file");
      fileSymCreated = true;
    } catch {}

    const symCap = createCaptureLogger();
    const appSym = await createBotApp({
      env: {
        QQBOT_APP_ID: "app_r3_2_sym",
        QQBOT_APP_SECRET: "sec_r3_2_sym",
        BOT_DATA_DIR: symData,
        BOT_WORKSPACE_DIR: symWs,
        SESSION_SCOPE: "channel",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: createMockBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: symCap.logger,
    });
    try {
      // Victim files must remain intact and MUST NOT be copied into DATA_DIR
      assert.equal(fs.readFileSync(victimSecretPath, "utf8"), "TOP_SECRET_DO_NOT_EXFIL");
      assert.equal(fs.existsSync(path.join(symData, "history", "legacy-v1", "secret.txt")), false);
      assert.equal(fs.existsSync(path.join(symData, "legacy-inbox", "evil_link")), false);
      assert.equal(fs.existsSync(path.join(symData, "legacy-inbox", "evil_file.txt")), false);
      // Symlinks/junctions removed from workspace and recorded in blockedSymlinks
      assert.equal(fs.existsSync(path.join(symWs, "history")), false);
      assert.equal(fs.existsSync(path.join(symWs, "inbox")), false);
      assert.ok(appSym.legacyActions.blockedSymlinks.length >= (fileSymCreated ? 3 : 2));
      // Legitimate file in inbox still migrated cleanly
      assert.deepEqual(fs.readFileSync(path.join(symData, "legacy-inbox", "legit.png")), pngBytes);
    } finally {
      await appSym.shutdown();
    }

    // 3. Global mode migrates workspace/history/ but preserves active workspace/inbox/
    const globRoot = path.join(root, "global_case");
    const globData = path.join(globRoot, "data");
    const globWs = path.join(globRoot, "workspace");
    fs.mkdirSync(path.join(globWs, "history"), { recursive: true });
    fs.mkdirSync(path.join(globWs, "inbox"), { recursive: true });
    fs.writeFileSync(path.join(globWs, "history", "g.txt"), "global hist", "utf8");
    fs.writeFileSync(path.join(globWs, "inbox", "keep.png"), pngBytes);

    const appGlob = await createBotApp({
      env: {
        QQBOT_APP_ID: "app_r3_2_glob",
        QQBOT_APP_SECRET: "sec_r3_2_glob",
        BOT_DATA_DIR: globData,
        BOT_WORKSPACE_DIR: globWs,
        SESSION_SCOPE: "global",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: createMockBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: createCaptureLogger().logger,
    });
    try {
      assert.equal(fs.existsSync(path.join(globWs, "history")), false);
      assert.equal(fs.readFileSync(path.join(globData, "history", "legacy-v1", "g.txt"), "utf8"), "global hist");
      assert.equal(fs.existsSync(path.join(globWs, "inbox", "keep.png")), true, "global scope must preserve workspace/inbox");
    } finally {
      await appGlob.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// R3-5: Over-budget direct @ messages are requeued (not silently dropped),
// single oversized @ is safely truncated, and retry cap notifies sender
// ============================================================================
test("R3-5: over-budget @ messages requeue for next turn, oversized single @ truncates safely, and retry cap notifies sender", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r3-5-");
  const mockBot = createMockBot();
  const capturedPrompts = [];

  // MAX_PROMPT_BYTES=8192 -> channelTotalBudget=6656 -> directCap=4326 bytes
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_r3_5",
      QQBOT_APP_SECRET: "sec_r3_5",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      ALLOWED_GROUPS: "GRP_R35",
      SESSION_SCOPE: "channel",
      MAX_PROMPT_BYTES: "8192",
      MAX_MESSAGE_CHARS: "4000",
      INBOUND_MIN_INTERVAL_SEC: "0",
      INBOUND_MAX_PER_HOUR: "0",
      SANDBOX_PREFLIGHT: "0",
    },
    bot: mockBot,
    startMcpServer: false,
    autoScheduleFlush: false,
    maxDirectRequeueAttempts: 1,
    spawnAgyProcess: async ({ promptFileAbs }) => {
      capturedPrompts.push(fs.readFileSync(promptFileAbs, "utf8"));
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ result: "ok", conversation_id: "conv_r35", usage: { input_tokens: 500 } }),
        stderr: "",
        timedOut: false,
      };
    },
    logger: createCaptureLogger().logger,
  });

  try {
    // 1. Two @ messages (~3000B each, combined > 4326B directCap):
    // Turn 1 takes newest (MSG_TWO), requeues earlier (MSG_ONE); Turn 2 delivers MSG_ONE!
    const payload1 = `MSG_ONE_ALPHA_${"甲".repeat(1000)}`;
    const payload2 = `MSG_TWO_BETA_${"乙".repeat(1000)}`;
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_A",
      content: payload1,
      messageId: "m_r35_1",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_1" },
    });
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_B",
      content: payload2,
      messageId: "m_r35_2",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_2" },
    });
    assert.equal(app.pendingQueue.length, 2);

    await app.flushNextBatch();
    assert.equal(capturedPrompts.length, 1);
    assert.ok(capturedPrompts[0].includes("MSG_TWO_BETA_"), "Turn 1 should process newest @ message");
    assert.equal(capturedPrompts[0].includes("MSG_ONE_ALPHA_"), false, "Turn 1 should defer overflowed earlier @ message");
    assert.ok(capturedPrompts[0].includes("已自动排入下一轮继续处理"));
    assert.equal(app.pendingQueue.length, 1, "Earlier @ message must be requeued in pendingQueue");
    assert.ok(app.pendingQueue[0].rawText.includes("MSG_ONE_ALPHA_"));
    assert.equal(app.pendingQueue[0].requeueCount, 1);

    await app.flushNextBatch();
    assert.equal(capturedPrompts.length, 2);
    assert.ok(capturedPrompts[1].includes("MSG_ONE_ALPHA_"), "Turn 2 must deliver the requeued earlier @ message");
    assert.equal(app.pendingQueue.length, 0);

    // 2. Single oversized @ message (> 4326B) is safely UTF-8 truncated and drained in 1 turn
    const hugeSingle = `MSG_HUGE_SINGLE_${"😀丙".repeat(1200)}`;
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_C",
      content: hugeSingle,
      messageId: "m_r35_huge",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_huge" },
    });
    await app.flushNextBatch();
    assert.equal(capturedPrompts.length, 3);
    assert.ok(capturedPrompts[2].includes("MSG_HUGE_SINGLE_"));
    assert.ok(capturedPrompts[2].includes("…[trimmed]"), "Oversized single @ message must be safely truncated");
    assert.equal(app.pendingQueue.length, 0);

    // 3. Retry cap protection (maxDirectRequeueAttempts=1):
    // MSG_STARVED is deferred once in Turn 4, then bumped again in Turn 5 -> discarded with sender notice (no infinite loop)
    mockBot.sent.length = 0;
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_STARVED",
      content: `MSG_STARVED_${"丁".repeat(1000)}`,
      messageId: "m_r35_starved",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_starved" },
    });
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_BUMP1",
      content: `MSG_BUMP1_${"戊".repeat(1000)}`,
      messageId: "m_r35_bump1",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_bump1" },
    });
    await app.flushNextBatch(); // Turn 4: runs BUMP1, requeues STARVED (requeueCount=1)
    assert.equal(app.pendingQueue.length, 1);

    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_R35",
      senderId: "USER_BUMP2",
      content: `MSG_BUMP2_${"己".repeat(1000)}`,
      messageId: "m_r35_bump2",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_R35", msgId: "m_r35_bump2" },
    });
    await app.flushNextBatch(); // Turn 5: runs BUMP2, STARVED hits requeueCount=2 > 1 -> dropped with user notice
    assert.equal(app.pendingQueue.length, 0, "Queue must drain cleanly without infinite requeue loop");
    assert.ok(
      mockBot.sent.some(
        (m) => m.target?.msgId === "m_r35_starved" && m.text.includes("消息过多，请稍后重发")
      ),
      `Discarded sender must receive brief retry notice, got: ${JSON.stringify(mockBot.sent)}`
    );
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// R7 B1: No cross-channel permanent deadlock on oversized idle-digest or faulty channel paths
// ============================================================================
test("R7 B1: oversized idle-digest message truncates cleanly and faulty channel symlink error never deadlocks healthy groups", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r7-b1-");
  const mockBot = createMockBot();
  const cap = createCaptureLogger();
  const seenPrompts = [];

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "app_r7_b1",
      QQBOT_APP_SECRET: "sec_r7_b1",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: workspaceDir,
      ALLOWED_GROUPS: "GRP_IDLE_HUGE,GRP_FAULTY,GRP_HEALTHY",
      SESSION_SCOPE: "channel",
      PRUNE_IDLE_CHAT: "1",
      IDLE_DIGEST_COUNT: "1",
      MAX_PROMPT_BYTES: "8192",
      MAX_MESSAGE_CHARS: "4000",
      INBOUND_MIN_INTERVAL_SEC: "0",
      INBOUND_MAX_PER_HOUR: "0",
      SANDBOX_PREFLIGHT: "0",
    },
    bot: mockBot,
    startMcpServer: false,
    autoScheduleFlush: false,
    spawnAgyProcess: async ({ promptFileAbs }) => {
      seenPrompts.push(fs.readFileSync(promptFileAbs, "utf8"));
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ result: "已阅", conversation_id: "conv_b1", usage: { input_tokens: 400 } }),
        stderr: "",
        timedOut: false,
      };
    },
    logger: cap.logger,
  });

  try {
    // Scenario 1: PRUNE_IDLE_CHAT=1 + single unmentioned idle message exceeding bgBudget (>6656 bytes)
    // Must truncate newest idle item safely (no empty-batch crash) and leave healthy groups operational.
    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_IDLE_HUGE",
      senderId: "IDLE_USER_1",
      content: `HUGE_IDLE_DIGEST_${"甲".repeat(3000)}`,
      messageId: "m_b1_idle_1",
      rawEventType: "GROUP_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_IDLE_HUGE", msgId: "m_b1_idle_1" },
    });
    await app.flushNextBatch();
    assert.equal(seenPrompts.length, 1, "Digest turn with oversized single idle message must succeed");
    assert.ok(seenPrompts[0].includes("HUGE_IDLE_DIGEST_"));
    assert.ok(seenPrompts[0].includes("…[trimmed]"), "Oversized single idle digest message must be truncated");

    await app.handleIncomingMessage(null, {
      kind: "group",
      groupOpenid: "GRP_HEALTHY",
      senderId: "HEALTHY_USER_1",
      content: "HEALTHY_AFTER_DIGEST_OK",
      messageId: "m_b1_healthy_1",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      replyTarget: { scope: "group", targetId: "GRP_HEALTHY", msgId: "m_b1_healthy_1" },
    });
    await app.flushNextBatch();
    assert.equal(seenPrompts.length, 2, "Healthy group must continue processing after oversized idle digest");
    assert.ok(seenPrompts[1].includes("HEALTHY_AFTER_DIGEST_OK"));

    // Scenario 2: Faulty group with stickers/ replaced by symlink/junction causes getChannelPaths() to throw.
    // Must release runnerBusy in finally and let an unrelated healthy group run next without deadlocking.
    const faultySlug = safeChannelSlug("group:GRP_FAULTY");
    const faultyWs = path.join(workspaceDir, "channels", faultySlug);
    fs.mkdirSync(faultyWs, { recursive: true });
    fs.symlinkSync(dataDir, path.join(faultyWs, "stickers"), process.platform === "win32" ? "junction" : "dir");

    // Queue faulty group's @ message first, then healthy group's @ message
    app.pendingQueue.push(
      {
        chatKey: "group:GRP_FAULTY",
        kind: "group",
        replyTarget: { scope: "group", targetId: "GRP_FAULTY", msgId: "m_b1_faulty" },
        messageId: "m_b1_faulty",
        personId: "p_faulty",
        personName: "FaultyUser",
        isOwner: false,
        rawText: "TRIGGER_FAULTY_PATHS",
        files: [],
        quoted: null,
        directWake: true,
        isBareMention: false,
        attachedPrior: [],
        receivedAt: Date.now(),
      },
      {
        chatKey: "group:GRP_HEALTHY",
        kind: "group",
        replyTarget: { scope: "group", targetId: "GRP_HEALTHY", msgId: "m_b1_healthy_2" },
        messageId: "m_b1_healthy_2",
        personId: "p_healthy",
        personName: "HealthyUser",
        isOwner: false,
        rawText: "HEALTHY_SURVIVES_FAULTY_CHANNEL",
        files: [],
        quoted: null,
        directWake: true,
        isBareMention: false,
        attachedPrior: [],
        receivedAt: Date.now() + 1,
      }
    );

    // Flush 1 hits faulty channel's getChannelPaths error -> caught & logged, runnerBusy released
    await app.flushNextBatch();
    assert.ok(cap.errors.some((e) => e.includes("[FLUSH ERROR]")), "Faulty channel path error must be logged");
    assert.equal(app.pendingQueue.length, 1, "Healthy group message must remain queued for next flush");

    // Flush 2 MUST process healthy group cleanly (proving zero permanent deadlock!)
    await app.flushNextBatch();
    assert.equal(seenPrompts.length, 3, "Unrelated healthy group must NOT be deadlocked by faulty channel");
    assert.ok(seenPrompts[2].includes("HEALTHY_SURVIVES_FAULTY_CHANNEL"));
    assert.equal(app.pendingQueue.length, 0);
  } finally {
    await app.shutdown();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// R7 m1 & m2: Legacy directory walk isolates per-entry conflicts and migrates remaining files
// ============================================================================
test("R7 m1/m2: inspectAndHandleLegacyArtifacts continues migrating sibling files on per-entry destination conflict and logs .bak errors", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-r7-m2-");
  try {
    const memoriesDir = path.join(dataDir, "memories");
    const historyDir = path.join(dataDir, "history");
    const legacyHistDest = path.join(historyDir, "legacy-v1");
    fs.mkdirSync(legacyHistDest, { recursive: true });
    // Place a regular FILE where a subdirectory `conflict_sub` is expected so migrating `conflict_sub/stuck.txt` fails mid-walk
    fs.writeFileSync(path.join(legacyHistDest, "conflict_sub"), "BLOCKING_FILE_NOT_A_DIR", "utf8");

    fs.mkdirSync(path.join(workspaceDir, "history", "conflict_sub"), { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, "history", "a_first.txt"), "FIRST_OK", "utf8");
    fs.writeFileSync(path.join(workspaceDir, "history", "conflict_sub", "stuck.txt"), "STUCK_ENTRY", "utf8");
    fs.writeFileSync(path.join(workspaceDir, "history", "z_last.txt"), "LAST_OK", "utf8");

    const cap = createCaptureLogger();
    const actions = await inspectAndHandleLegacyArtifacts({
      sessionScope: "channel",
      stickersScope: "channel",
      workspaceDir,
      dataDir,
      memoriesDir,
      historyDir,
      log: cap.logger.log,
      logWarn: cap.logger.warn,
    });

    // Both healthy sibling files MUST have migrated despite the mid-walk conflict entry
    assert.equal(fs.existsSync(path.join(workspaceDir, "history", "a_first.txt")), false);
    assert.equal(fs.existsSync(path.join(workspaceDir, "history", "z_last.txt")), false);
    assert.equal(fs.readFileSync(path.join(legacyHistDest, "a_first.txt"), "utf8"), "FIRST_OK");
    assert.equal(fs.readFileSync(path.join(legacyHistDest, "z_last.txt"), "utf8"), "LAST_OK");
    assert.equal(actions.archivedLegacyHistoryDir, legacyHistDest);
    assert.equal(actions.archivedLegacyHistoryFiles.length, 2);
    assert.ok(
      cap.warns.some((w) => w.includes("Failed to migrate legacy entry") && w.includes("stuck.txt")),
      `expected per-entry migration warning, got: ${cap.warns.join(" | ")}`
    );
    // Conflicted source file was not deleted (zero data loss)
    assert.equal(fs.existsSync(path.join(workspaceDir, "history", "conflict_sub", "stuck.txt")), true);

    // m1: symlinked memoriesDir is refused BEFORE chmod/mkdir and memory.md.bak failure logs explicit warning (no silent catch)
    const bakRoot = path.join(root, "bak_warn_case");
    const bakData = path.join(bakRoot, "data");
    const bakWs = path.join(bakRoot, "workspace");
    const victimMem = path.join(bakRoot, "victim_mem");
    fs.mkdirSync(bakData, { recursive: true });
    fs.mkdirSync(bakWs, { recursive: true });
    fs.mkdirSync(victimMem, { recursive: true });
    const badMemDir = path.join(bakData, "memories");
    fs.symlinkSync(victimMem, badMemDir, process.platform === "win32" ? "junction" : "dir");
    fs.writeFileSync(path.join(bakWs, "memory.md.bak"), "OLD_BAK_CONTENT", "utf8");
    const bakCap = createCaptureLogger();
    const bakActions = await inspectAndHandleLegacyArtifacts({
      sessionScope: "channel",
      stickersScope: "channel",
      workspaceDir: bakWs,
      dataDir: bakData,
      memoriesDir: badMemDir,
      log: bakCap.logger.log,
      logWarn: bakCap.logger.warn,
    });
    assert.equal(bakActions.archivedLegacyMemoryBak, null);
    assert.equal(fs.readdirSync(victimMem).length, 0, "symlinked memoriesDir target must remain untouched");
    assert.ok(
      bakCap.warns.some((w) => w.includes("memory.md.bak") && w.includes("Refusing symlink")),
      `memory.md.bak failure must log explicit warning, got: ${bakCap.warns.join(" | ")}`
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
