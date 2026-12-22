import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createBotApp, isOwnerStopCommand } from "../src/bot.mjs";
import { createMcpToolDispatcher } from "../src/mcp-tools.mjs";

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeBot() {
  const sent = [];
  return {
    sent,
    async sendText(target, text) {
      sent.push({ target, text });
      return { id: `ROBOT1.0_test_${sent.length}!!` };
    },
    async sendMarkdown(target, text, opts) {
      sent.push({ target, text, md: true, opts });
      return { id: `ROBOT1.0_md_${sent.length}!!` };
    },
    async recallMessage() {
      return { ok: true };
    },
    on() {},
    start() {},
    stop() {},
  };
}

test("SC1: isOwnerStopCommand matches /stop and /cancel variants cleanly", () => {
  assert.equal(isOwnerStopCommand("/stop"), true);
  assert.equal(isOwnerStopCommand("/cancel"), true);
  assert.equal(isOwnerStopCommand("/stop all"), true);
  assert.equal(isOwnerStopCommand("/stop 改查另一个问题"), true);
  assert.equal(isOwnerStopCommand("/stopped"), false);
  assert.equal(isOwnerStopCommand("please /stop"), false);
});

test("SC2: OWNER /stop aborts active turn preserving cid and queues follow-up; non-owner ignored", async () => {
  const root = makeTempDir("qqbot-sc2-");
  const dataDir = path.join(root, "data");
  const wsDir = path.join(root, "ws");
  const bot = makeFakeBot();

  let spawnCount = 0;
  let resolveFirst = null;
  const seenPrompts = [];

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "dummy-secret",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: wsDir,
      OWNER_OPENIDS: "OWNER_01",
      ALLOW_ALL_GROUPS: "1",
      C2C_LLM_MODE: "all",
      SESSION_SCOPE: "global",
      SANDBOX_PREFLIGHT: "0",
      MCP_HOST: "127.0.0.1",
      DEBOUNCE_MS: "100",
      MAX_DEBOUNCE_WAIT_MS: "500",
    },
    mcpPort: 0,
    bot,
    logger: { log() {}, warn() {}, error() {} },
    spawnAgyProcess: async ({ prompt }) => {
      spawnCount += 1;
      seenPrompts.push(prompt);
      if (spawnCount === 1) {
        return new Promise((resolve) => {
          resolveFirst = resolve;
        });
      }
      return {
        ok: true,
        code: 0,
        timedOut: false,
        stderr: "",
        stdout: JSON.stringify({
          response: "ok",
          conversation_id: "cid-keep-1",
          usage: { input_tokens: 12000 },
        }),
      };
    },
  });

  try {
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      groupOpenid: "GRP_A",
      senderId: "OWNER_01",
      senderName: "Owner",
      mentionedBot: true,
      messageId: "m1",
      content: "帮我做个长任务",
      replyTarget: { scope: "group", targetId: "GRP_A", msgId: "m1" },
      raw: { author: { member_openid: "OWNER_01", member_role: "owner" } },
    });

    for (let i = 0; i < 60 && !resolveFirst; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(spawnCount, 1);

    // Non-owner /stop must be ignored
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_A",
      senderId: "USER_99",
      senderName: "Other",
      mentionedBot: false,
      messageId: "m2",
      content: "/stop",
      replyTarget: { scope: "group", targetId: "GRP_A", msgId: "m2" },
      raw: { author: { member_openid: "USER_99", member_role: "member" } },
    });
    assert.equal(bot.sent.length, 0);

    // Owner unmentioned /stop with follow-up instruction
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_A",
      senderId: "OWNER_01",
      senderName: "Owner",
      mentionedBot: false,
      messageId: "m3",
      content: "/stop 改查天气",
      replyTarget: { scope: "group", targetId: "GRP_A", msgId: "m3" },
      raw: { author: { member_openid: "OWNER_01", member_role: "owner" } },
    });
    resolveFirst({ ok: false, code: 143, timedOut: false, stderr: "SIGTERM", stdout: "" });

    for (let i = 0; i < 60 && spawnCount < 2; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(spawnCount, 2);
    assert.ok(seenPrompts[1].includes("改查天气"), "follow-up prompt must run next");
    assert.ok(bot.sent.some((s) => s.text.includes("已拦停当前任务")), "owner must get immediate stop ack");
    assert.ok(!bot.sent.some((s) => s.text.includes("内部错误")), "aborted turn must not send internal error notice");
  } finally {
    await app.shutdown({ exitProcess: false });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("SC3: mcp-tools spills large web_fetch/qq_get_recent_messages to readable workspace and injects mid-turn @ + same-channel context only", async () => {
  const wsDir = makeTempDir("qqbot-sc3-ws-");
  const activeTurns = new Map();
  const turn = {
    mode: "answer",
    allowedTools: new Set(["web_fetch", "qq_get_recent_messages"]),
    defaultChatKey: "group:GRP_A",
    workspaceDir: wsDir,
    channels: new Map([["group:GRP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GRP_A" } }]]),
    sentCount: 0,
    sentIds: [],
    allowSend: true,
    allowMemoryWrite: true,
    hasOwner: false,
    createdAt: Date.now(),
  };
  activeTurns.set("t1", turn);

  let consumedOnce = false;
  const handler = createMcpToolDispatcher({
    botName: "BotTest",
    activeTurns,
    bot: makeFakeBot(),
    historyMap: {
      "group:GRP_A": Array.from({ length: 40 }, (_, i) => ({
        tsMs: 1000 + i,
        role: "user",
        personId: "p_1",
        text: `line-${i}-${"x".repeat(220)}`,
      })),
    },
    checkAndRecordSend: () => ({ allowed: true }),
    resolveWorkspaceFile: (p) => p,
    writeMemoryFile: async () => ({}),
    saveStickerFromFile: async () => ({}),
    listStickers: () => ({}),
    markStickerUsed: () => {},
    handleWebFetch: async () => ({
      ok: true,
      mode: "html_text",
      final_url: "https://example.com/big",
      status: 200,
      total_chars: 25000,
      truncated: true,
      content: "A".repeat(12000),
      spill_full_content: `${"A".repeat(15000)}\nTAIL_MARKER_END`,
    }),
    generateExternalImage: async () => ({}),
    extractRefIdxFromSendResp: () => "",
    recordRefEntry: () => {},
    appendHistory: async () => {},
    consumeMidTurnMessages: () => {
      if (consumedOnce) return [];
      consumedOnce = true;
      return {
        messages: [{ chat: "group:GRP_A", from: "Alice", is_owner: true, text: "先停一下改查B" }],
        recent_context: [{ chat: "group:GRP_A", from: "Bob", text: "补充背景" }],
      };
    },
    log() {},
    logWarn() {},
  });

  try {
    const wf = await handler("web_fetch", { turn_id: "t1", url: "https://example.com/big" });
    assert.equal(wf.spilled, true);
    assert.ok(wf.spill_path.startsWith(".cache/mcp-spill/"));
    assert.ok(fs.existsSync(path.join(wsDir, wf.spill_path)));
    assert.ok(fs.readFileSync(path.join(wsDir, wf.spill_path), "utf8").includes("TAIL_MARKER_END"), "spill file must contain full tail past 12k");
    assert.equal(wf.spill_full_content, undefined, "internal spill_full_content must be stripped from response");
    assert.ok(wf.content.length < 6000);
    assert.equal(wf.mid_turn_user_messages.length, 1);
    assert.equal(wf.mid_turn_user_messages[0].text, "先停一下改查B");
    assert.equal(wf.mid_turn_recent_context.length, 1);
    assert.ok(wf.mid_turn_notice.includes("仅作背景参考"));
    // Security invariant: injecting an OWNER message never escalates a non-owner turn
    assert.equal(turn.hasOwner, false);

    const hist = await handler("qq_get_recent_messages", { turn_id: "t1", limit: 40, source: "memory" });
    assert.equal(hist.spilled, true);
    assert.ok(fs.existsSync(path.join(wsDir, hist.spill_path)));
    assert.ok(hist.count < 40);
    assert.equal(hist.mid_turn_user_messages, undefined, "mid-turn message must not repeat");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("SC4: warm keepalive respects minimum interval and does not wake cold on idle config", async () => {
  const root = makeTempDir("qqbot-sc4-");
  const dataDir = path.join(root, "data");
  const wsDir = path.join(root, "ws");
  const bot = makeFakeBot();

  const calls = [];
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "dummy-secret",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: wsDir,
      OWNER_OPENIDS: "OWNER_01",
      ALLOW_ALL_GROUPS: "1",
      C2C_LLM_MODE: "all",
      SESSION_SCOPE: "global",
      SANDBOX_PREFLIGHT: "0",
      MCP_HOST: "127.0.0.1",
      DEBOUNCE_MS: "100",
      MAX_DEBOUNCE_WAIT_MS: "500",
      IDLE_DIGEST_COUNT: "0",
      IDLE_ROTATE_TOKENS: "130000",
      WARM_KEEPALIVE_SEC: "15",
      WARM_KEEPALIVE_MAX_PINGS: "1",
      WARM_KEEPALIVE_WINDOW_SEC: "60",
      WARM_KEEPALIVE_MAX_GAP_MS: "88000",
      WARM_KEEPALIVE_MAX_TOKENS: "120000",
    },
    mcpPort: 0,
    bot,
    logger: { log() {}, warn() {}, error() {} },
    spawnAgyProcess: async ({ prompt, conversationId }) => {
      calls.push({ prompt, conversationId });
      return {
        ok: true,
        code: 0,
        timedOut: false,
        stderr: "",
        stdout: JSON.stringify({
          response: "已阅",
          conversation_id: "cid-warm-1",
          usage: { input_tokens: 50000 },
        }),
      };
    },
  });

  try {
    await app.handleIncomingMessage({}, {
      kind: "c2c",
      rawEventType: "C2C_MESSAGE_CREATE",
      senderId: "OWNER_01",
      senderName: "Owner",
      mentionedBot: true,
      messageId: "w1",
      content: "hi",
      replyTarget: { scope: "c2c", targetId: "OWNER_01", msgId: "w1" },
    });

    for (let i = 0; i < 60 && calls.length < 1; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(calls.length, 1);

    // Confirm warm keepalive does not fire immediately (15s minimum)
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(calls.length, 1);
  } finally {
    await app.shutdown({ exitProcess: false });
    fs.rmSync(root, { recursive: true, force: true });
  }
});
