import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AGY_EXIT_SETTLE_MS,
  AGY_SIGKILL_AFTER_MS,
  AGY_SIGKILL_SETTLE_MS,
  createBotApp,
  createDefaultSpawnAgyProcess,
  FatalConfigError,
  isModelUnavailableError,
  killChildProcessGroup,
  parseAgyModel,
  scrubSecrets,
  shouldSkipSessionReset,
} from "../src/bot.mjs";

function makeTempDirs(prefix = "agy-w28-") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const dataDir = path.join(root, "data");
  const workspaceDir = path.join(root, "workspace");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(workspaceDir, { recursive: true });
  return { root, dataDir, workspaceDir };
}

function makeFakeBot() {
  const sent = [];
  return {
    sent,
    on() {},
    async start() {},
    async sendText(target, text) {
      sent.push({ method: "sendText", target, text });
      return { id: `bot_msg_${sent.length}` };
    },
    async sendImage() {
      return { message: { id: "bot_img" } };
    },
    async sendTyping() {
      return {};
    },
  };
}

function makeCaptureLogger() {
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

function makeC2cIncoming({ senderId = "OWNER_1", content = "hi", messageId = "m_1", msgId = messageId } = {}) {
  return {
    kind: "c2c",
    senderId,
    senderName: senderId,
    content,
    messageId,
    rawEventType: "C2C_MESSAGE_CREATE",
    attachments: [],
    replyTarget: { scope: "c2c", targetId: senderId, msgId },
  };
}

function baseEnv(dataDir, workspaceDir, extra = {}) {
  return {
    QQBOT_APP_ID: "app_w28",
    QQBOT_APP_SECRET: "sec_w28",
    BOT_DATA_DIR: dataDir,
    BOT_WORKSPACE_DIR: workspaceDir,
    SESSION_SCOPE: "global",
    SANDBOX_PREFLIGHT: "0",
    ALLOW_ALL_GROUPS: "1",
    OWNER_OPENIDS: "OWNER_1",
    C2C_LLM_MODE: "all",
    ...extra,
  };
}

function okAgyResult(cid = "cid_1") {
  return {
    ok: true,
    code: 0,
    timedOut: false,
    stdout: JSON.stringify({ response: "ok", conversation_id: cid }),
    stderr: "",
  };
}

function seedGlobalSession(dataDir, conversationId = "cid_1") {
  fs.writeFileSync(
    path.join(dataDir, "global-session.json"),
    JSON.stringify({ conversationId, epoch: 0, lastWakeAt: Date.now() }),
    "utf8"
  );
}

class FakeChildStream extends EventEmitter {
  constructor() {
    super();
    this.destroyed = false;
  }
  destroy() {
    this.destroyed = true;
  }
}

function makeFakeChild(pid = 4242) {
  const child = new EventEmitter();
  child.pid = pid;
  child.stdout = new FakeChildStream();
  child.stderr = new FakeChildStream();
  child.killSignals = [];
  child.killed = false;
  child.kill = (signal) => {
    child.killSignals.push(signal);
    child.killed = true;
    return true;
  };
  return child;
}

// ============================================================================
// [AGY-M1] Model validation, model-unavailable session preservation & fallback
// ============================================================================
test("W28-M1: parseAgyModel validates AGY_MODEL/AGY_FALLBACK_MODEL fail-closed", () => {
  for (const raw of [undefined, null, "", "   "]) {
    assert.deepEqual(parseAgyModel(raw), { valid: true, value: "", warning: "" });
  }
  for (const good of [
    "gemini-2.5-pro",
    "models/gemini-3.1:latest",
    "Bot_v2.1",
    "a".repeat(128),
  ]) {
    const res = parseAgyModel(good);
    assert.equal(res.valid, true, `expected valid model: ${good}`);
    assert.equal(res.value, good.trim());
  }
  const fallbackValid = parseAgyModel("backup-model", "AGY_FALLBACK_MODEL");
  assert.deepEqual(fallbackValid, { valid: true, value: "backup-model", warning: "" });

  for (const bad of [
    "-leading-dash",
    "has space",
    "bad\nmodel",
    "bad\tmodel",
    "a".repeat(129),
    "猫娘",
    "../evil",
    true,
    123,
    Symbol("bad"),
    ["m"],
    { model: "m" },
  ]) {
    const res = parseAgyModel(bad);
    assert.equal(res.valid, false, `expected invalid model: ${String(bad)}`);
    assert.equal(res.value, "");
    assert.match(res.warning, /Invalid AGY_MODEL/);
    assert.equal(/[\r\n\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(res.warning), false);
  }
  const fallbackBad = parseAgyModel("bad model", "AGY_FALLBACK_MODEL");
  assert.equal(fallbackBad.valid, false);
  assert.match(fallbackBad.warning, /Invalid AGY_FALLBACK_MODEL/);
});

test("W28-M1: createBotApp rejects invalid AGY_MODEL / AGY_FALLBACK_MODEL and exposes valid config", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m1-config-");
  try {
    for (const badEnv of [{ AGY_MODEL: "../bad model" }, { AGY_FALLBACK_MODEL: "bad model" }]) {
      await assert.rejects(
        () =>
          createBotApp({
            env: baseEnv(dataDir, workspaceDir, badEnv),
            bot: makeFakeBot(),
            startMcpServer: false,
            autoScheduleFlush: false,
            logger: makeCaptureLogger().logger,
          }),
        (err) => err instanceof FatalConfigError && /Invalid AGY_(?:FALLBACK_)?MODEL/.test(err.message)
      );
    }

    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, {
        AGY_MODEL: "primary-model",
        AGY_FALLBACK_MODEL: "fallback-model",
        AGY_MODEL_AUTO_FALLBACK: "1",
        DIRECT_QUEUE_MAX_AGE_MS: "0",
      }),
      bot: makeFakeBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: makeCaptureLogger().logger,
    });
    try {
      assert.equal(app.config.AGY_MODEL, "primary-model");
      assert.equal(app.config.AGY_FALLBACK_MODEL, "fallback-model");
      assert.equal(app.config.AGY_MODEL_AUTO_FALLBACK, true);
      assert.equal(app.config.DIRECT_QUEUE_MAX_AGE_MS, 0);
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("W28-M1: shouldSkipSessionReset/isModelUnavailableError match model & gateway errors only", () => {
  const modelErrors = [
    "Model not found: gemini-foo",
    "model gemini-foo is deprecated",
    "model name is invalid",
    "model is currently unavailable",
    "model offline",
    "model unsupported",
    "Unknown model: abc",
    "upstream returned 502 Bad Gateway",
    "HTTP 503 Service Unavailable",
    "gateway timeout 504",
  ];
  for (const msg of modelErrors) {
    assert.equal(isModelUnavailableError(msg, ""), true, `expected model-unavailable: ${msg}`);
    assert.equal(shouldSkipSessionReset(msg, ""), true, `expected skip reset: ${msg}`);
  }
  const genericErrors = ["session not found", "exit code 1", "permission denied", "error 1503", "model output truncated"];
  for (const msg of genericErrors) {
    assert.equal(isModelUnavailableError("", msg), false, `expected not model-unavailable: ${msg}`);
    assert.equal(shouldSkipSessionReset("", msg), false, `expected not skip reset: ${msg}`);
  }
  for (const msg of ["429 Too Many Requests", "RESOURCE_EXHAUSTED", "quota exceeded", "sign in required", "authenticate first", "Eligibility check failed"]) {
    assert.equal(shouldSkipSessionReset(msg, ""), true, `expected skip reset: ${msg}`);
    assert.equal(isModelUnavailableError(msg, ""), false, `expected not model-unavailable: ${msg}`);
  }
});

test("W28-M1: model-unavailable error preserves conversationId and retries fallback once keeping cid", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m1-fallback-");
  try {
    seedGlobalSession(dataDir, "cid_keep");
    const cap = makeCaptureLogger();
    const calls = [];
    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, {
        AGY_MODEL: "primary-model",
        AGY_FALLBACK_MODEL: "fallback-model",
      }),
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ model, conversationId, args }) => {
        calls.push({ model, conversationId, args });
        if (calls.length === 1) {
          return { ok: false, code: 1, timedOut: false, stdout: "", stderr: "Model not found: primary-model" };
        }
        return okAgyResult("cid_keep");
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });
    try {
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "hello", messageId: "m_fb_1" }));
      await app.flushNextBatch();
      assert.equal(calls.length, 2);
      assert.equal(calls[0].model, "primary-model");
      assert.equal(calls[0].conversationId, "cid_keep");
      assert.equal(calls[1].model, "fallback-model");
      assert.equal(calls[1].conversationId, "cid_keep", "fallback retry must preserve existingCid");
      assert.ok(cap.warns.some((l) => l.includes("[MODEL_FALLBACK]") && l.includes("fallback-model")));
      const saved = JSON.parse(fs.readFileSync(path.join(dataDir, "global-session.json"), "utf8"));
      assert.equal(saved.conversationId, "cid_keep");
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("W28-M1: AGY_MODEL_AUTO_FALLBACK retries with default model; no fallback keeps cid without retry", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m1-auto-");
  try {
    // Auto fallback -> empty model (CLI default), same cid, exactly one retry
    seedGlobalSession(dataDir, "cid_auto");
    const autoCalls = [];
    const appAuto = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, {
        AGY_MODEL: "primary-model",
        AGY_MODEL_AUTO_FALLBACK: "1",
      }),
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ model, conversationId }) => {
        autoCalls.push({ model, conversationId });
        if (autoCalls.length === 1) {
          return { ok: false, code: 1, timedOut: false, stdout: "", stderr: "503 Service Unavailable" };
        }
        return okAgyResult("cid_auto");
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: makeCaptureLogger().logger,
    });
    try {
      await appAuto.handleIncomingMessage(null, makeC2cIncoming({ content: "auto", messageId: "m_auto_1" }));
      await appAuto.flushNextBatch();
      assert.deepEqual(
        autoCalls.map((c) => c.model),
        ["primary-model", ""]
      );
      assert.deepEqual(
        autoCalls.map((c) => c.conversationId),
        ["cid_auto", "cid_auto"]
      );
      const savedAuto = JSON.parse(fs.readFileSync(path.join(dataDir, "global-session.json"), "utf8"));
      assert.equal(savedAuto.conversationId, "cid_auto");
    } finally {
      await appAuto.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  const { root: root2, dataDir: dataDir2, workspaceDir: ws2 } = makeTempDirs("agy-w28-m1-nofb-");
  try {
    seedGlobalSession(dataDir2, "cid_nofb");
    const noFbCalls = [];
    const appNoFb = await createBotApp({
      env: baseEnv(dataDir2, ws2, { AGY_MODEL: "primary-model" }),
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ model, conversationId }) => {
        noFbCalls.push({ model, conversationId });
        return { ok: false, code: 1, timedOut: false, stdout: "", stderr: "model primary-model unavailable" };
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: makeCaptureLogger().logger,
    });
    try {
      await appNoFb.handleIncomingMessage(null, makeC2cIncoming({ content: "no fallback", messageId: "m_nofb_1" }));
      await appNoFb.flushNextBatch();
      assert.equal(noFbCalls.length, 1, "must not retry or spawn fresh session when model is unavailable");
      assert.equal(noFbCalls[0].conversationId, "cid_nofb");
      const savedNoFb = JSON.parse(fs.readFileSync(path.join(dataDir2, "global-session.json"), "utf8"));
      assert.equal(savedNoFb.conversationId, "cid_nofb", "model-unavailable failure must not wipe conversationId");
    } finally {
      await appNoFb.shutdown();
    }
  } finally {
    fs.rmSync(root2, { recursive: true, force: true });
  }
});

test("W28-M1: scheduled turn model error preserves cid and uses fallback once", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m1-sched-");
  try {
    seedGlobalSession(dataDir, "cid_sched");
    const cap = makeCaptureLogger();
    const calls = [];
    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, {
        AGY_MODEL: "primary-model",
        AGY_FALLBACK_MODEL: "fallback-model",
        ALLOW_SCHEDULES: "1",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOWED_GROUPS: "GROUP_A",
      }),
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ model, conversationId }) => {
        calls.push({ model, conversationId });
        if (calls.length === 1) {
          return { ok: false, code: 1, timedOut: false, stdout: "", stderr: "unknown model primary-model" };
        }
        return okAgyResult("cid_sched");
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });
    try {
      await app.handleLifecycleRawEvent({ eventType: "GROUP_ADD_ROBOT", data: { group_openid: "GROUP_A" } });
      const job = await app.scheduleStore.create({
        kind: "agent",
        scheduleType: "daily",
        time: "09:00",
        chats: ["group:GROUP_A"],
        prompt: "scheduled fallback check",
        createdBy: "owner",
      });
      app.pendingScheduledAgentRuns.push({ job, manual: true, enqueuedAt: Date.now() });
      await app.flushNextBatch();
      assert.equal(calls.length, 2);
      assert.equal(calls[0].model, "primary-model");
      assert.equal(calls[0].conversationId, "cid_sched");
      assert.equal(calls[1].model, "fallback-model");
      assert.equal(calls[1].conversationId, "cid_sched", "scheduled fallback retry must preserve existingCid");
      assert.ok(cap.warns.some((l) => l.includes("[MODEL_FALLBACK]") && l.includes("scheduled")));
      const saved = JSON.parse(fs.readFileSync(path.join(dataDir, "global-session.json"), "utf8"));
      assert.equal(saved.conversationId, "cid_sched");
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// [AGY-M2] directWake queue cap and stale passive msg_id drop
// ============================================================================
test("W28-M2: directWake enqueue enforces MAX_GLOBAL_PENDING by evicting idle backlog then rejecting with notice", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m2-cap-");
  try {
    const cap = makeCaptureLogger();
    const bot = makeFakeBot();
    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, { MAX_GLOBAL_PENDING: "100" }),
      bot,
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });
    try {
      // 100 idle backlog entries -> directWake enqueue evicts an idle item and fits
      for (let i = 0; i < 100; i++) {
        app.pendingQueue.push({
          chatKey: "group:IDLE",
          directWake: false,
          messageId: `idle_${i}`,
          receivedAt: Date.now(),
        });
      }
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "cap-evict", messageId: "m_cap_1" }));
      assert.equal(app.pendingQueue.length, 100);
      assert.equal(app.pendingQueue.some((x) => x.messageId === "m_cap_1" && x.directWake === true), true);
      assert.equal(app.pendingQueue.some((x) => x.messageId === "idle_0"), false, "oldest idle backlog item must be evicted");
      assert.equal(app.pendingQueue.filter((x) => !x.directWake).length, 99);

      // 100 directWake entries -> cannot evict, must reject and notify user
      app.pendingQueue.length = 0;
      for (let i = 0; i < 100; i++) {
        app.pendingQueue.push({
          chatKey: "group:FULL",
          kind: "group",
          replyTarget: { scope: "group", targetId: "FULL", msgId: `full_${i}` },
          messageId: `full_${i}`,
          personId: "p",
          personName: "p",
          isOwner: false,
          rawText: "x",
          files: [],
          quoted: null,
          directWake: true,
          isBareMention: false,
          attachedPrior: [],
          receivedAt: Date.now(),
        });
      }
      bot.sent.length = 0;
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "cap-reject", messageId: "m_cap_2", msgId: "m_cap_2" }));
      assert.equal(app.pendingQueue.length, 100);
      assert.equal(app.pendingQueue.some((x) => x.messageId === "m_cap_2"), false);
      assert.ok(
        bot.sent.some((s) => String(s.text).includes("当前排队请求过多，请稍后再试。")),
        "rejected directWake must reply with a short throttle notice"
      );
      assert.ok(cap.warns.some((l) => l.includes("[QUEUE_FULL]")));
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("W28-M2: stale passive directWake is dropped before spawn; fresh, non-passive and disabled cases still run", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m2-stale-");
  try {
    const cap = makeCaptureLogger();
    const spawnCalls = [];
    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, { DIRECT_QUEUE_MAX_AGE_MS: "1000" }),
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ conversationId }) => {
        spawnCalls.push({ conversationId });
        return okAgyResult(conversationId || "cid_stale_test");
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });
    try {
      // Stale passive directWake -> dropped with [STALE_DROP], zero spawns
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "stale", messageId: "m_stale" }));
      assert.equal(app.pendingQueue.length, 1);
      app.pendingQueue[0].receivedAt = Date.now() - 6000;
      await app.flushNextBatch();
      assert.equal(spawnCalls.length, 0, "stale passive item must not spawn agy");
      assert.equal(app.pendingQueue.length, 0);
      assert.ok(cap.logs.some((l) => l.includes("[STALE_DROP]") && l.includes("m_stale")));

      // Fresh passive directWake -> spawns normally
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "fresh", messageId: "m_fresh" }));
      await app.flushNextBatch();
      assert.equal(spawnCalls.length, 1);

      // Old non-passive item (no replyTarget.msgId) -> still processed
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "no-msgid", messageId: "m_nopassive" }));
      delete app.pendingQueue[0].replyTarget.msgId;
      app.pendingQueue[0].receivedAt = Date.now() - 6000;
      await app.flushNextBatch();
      assert.equal(spawnCalls.length, 2);
    } finally {
      await app.shutdown();
    }

    // DIRECT_QUEUE_MAX_AGE_MS=0 disables stale dropping
    const { root: root0, dataDir: dataDir0, workspaceDir: ws0 } = makeTempDirs("agy-w28-m2-disabled-");
    try {
      const spawnCalls0 = [];
      const app0 = await createBotApp({
        env: baseEnv(dataDir0, ws0, { DIRECT_QUEUE_MAX_AGE_MS: "0" }),
        bot: makeFakeBot(),
        spawnAgyProcess: async ({ conversationId }) => {
          spawnCalls0.push({ conversationId });
          return okAgyResult(conversationId || "cid_off");
        },
        startMcpServer: false,
        autoScheduleFlush: false,
        logger: makeCaptureLogger().logger,
      });
      try {
        await app0.handleIncomingMessage(null, makeC2cIncoming({ content: "disabled", messageId: "m_stale_off" }));
        app0.pendingQueue[0].receivedAt = Date.now() - 6000;
        await app0.flushNextBatch();
        assert.equal(spawnCalls0.length, 1, "DIRECT_QUEUE_MAX_AGE_MS=0 must disable stale drop");
      } finally {
        await app0.shutdown();
      }
    } finally {
      fs.rmSync(root0, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// [AGY-M3] Subprocess pipe deadlock settlement & Windows taskkill tree kill
// ============================================================================
test("W28-M3: child spawn settle guard constants and close/exit/error paths", async () => {
  assert.equal(AGY_SIGKILL_AFTER_MS, 5000);
  assert.equal(AGY_SIGKILL_SETTLE_MS, 2000);
  assert.equal(AGY_EXIT_SETTLE_MS, 1500);

  // Normal close resolves ok and destroys streams
  {
    const child = makeFakeChild(1001);
    const spawner = createDefaultSpawnAgyProcess({
      agyBin: "fake-agy",
      timeoutMs: 5000,
      platform: "linux",
      spawnFn: () => child,
    });
    const p = spawner({ args: ["--x"], cwd: ".", env: {}, onStdoutLine: null });
    child.stdout.emit("data", Buffer.from("hello\n"));
    child.stderr.emit("data", Buffer.from("err-line"));
    child.emit("close", 0);
    const res = await p;
    assert.equal(res.ok, true);
    assert.equal(res.code, 0);
    assert.equal(res.timedOut, false);
    assert.match(res.stdout, /hello/);
    assert.match(res.stderr, /err-line/);
    assert.equal(child.stdout.destroyed, true);
    assert.equal(child.stderr.destroyed, true);
  }

  // exit fires but close never arrives (descendant inherited stdio pipe) -> fallback settles ok:false
  {
    const child = makeFakeChild(1002);
    let settleCount = 0;
    const spawner = createDefaultSpawnAgyProcess({
      agyBin: "fake-agy",
      timeoutMs: 5000,
      exitSettleMs: 25,
      platform: "linux",
      spawnFn: () => child,
      onSettle: () => {
        settleCount += 1;
      },
    });
    const p = spawner({ args: [], cwd: ".", env: {} });
    child.stderr.emit("data", Buffer.from("stuck"));
    child.emit("exit", 0);
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.code, -1);
    assert.equal(res.timedOut, false);
    assert.equal(res.stderr, "stuck");
    assert.equal(child.stdout.destroyed, true);
    assert.equal(child.stderr.destroyed, true);
    assert.equal(settleCount, 1);
    // Late close must be ignored by settled guard
    child.emit("close", 0);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(settleCount, 1);
  }

  // error event resolves immediately with error text
  {
    const child = makeFakeChild(1003);
    const spawner = createDefaultSpawnAgyProcess({
      agyBin: "fake-agy",
      timeoutMs: 5000,
      platform: "linux",
      spawnFn: () => child,
    });
    const p = spawner({ args: [], cwd: ".", env: {} });
    child.emit("error", new Error("spawn ENOENT"));
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.code, -1);
    assert.match(res.stderr, /ENOENT/);
    assert.equal(child.stdout.destroyed, true);
    assert.equal(child.stderr.destroyed, true);
  }
});

test("W28-M3: timeout SIGKILL fallback destroys pipes, settles ok:false, and runs win32 taskkill /T /F", async () => {
  const child = makeFakeChild(4242);
  const spawned = [];
  const spawnFn = (cmd, args, opts) => {
    spawned.push({ cmd, args, opts });
    if (cmd === "taskkill") return { on() {}, unref() {} };
    return child;
  };
  const spawner = createDefaultSpawnAgyProcess({
    agyBin: "fake-agy",
    timeoutMs: 10,
    sigkillAfterMs: 10,
    sigkillSettleMs: 20,
    exitSettleMs: 5000,
    platform: "win32",
    spawnFn,
  });
  const start = Date.now();
  const p = spawner({ args: [], cwd: ".", env: {} });
  const res = await p;
  const elapsed = Date.now() - start;
  assert.equal(res.ok, false);
  assert.equal(res.code, -1);
  assert.equal(res.timedOut, true);
  assert.deepEqual(child.killSignals, ["SIGTERM", "SIGKILL"]);
  assert.equal(child.stdout.destroyed, true);
  assert.equal(child.stderr.destroyed, true);
  const taskkillCall = spawned.find((c) => c.cmd === "taskkill");
  assert.ok(taskkillCall, "win32 SIGKILL must invoke taskkill");
  assert.deepEqual(taskkillCall.args, ["/PID", "4242", "/T", "/F"]);
  assert.equal(taskkillCall.opts.windowsHide, true);
  assert.ok(elapsed >= 35, `expected timeout+SIGKILL+settle delay, got ${elapsed}ms`);
});

test("W28-M3: killChildProcessGroup invokes taskkill only on win32 SIGKILL", () => {
  const calls = [];
  const fakeSpawn = (cmd, args, opts) => {
    calls.push({ cmd, args, opts });
    return { on() {}, unref() {} };
  };
  const child = makeFakeChild(777);
  killChildProcessGroup(child, "SIGTERM", { platform: "win32", spawnFn: fakeSpawn });
  assert.deepEqual(child.killSignals, ["SIGTERM"]);
  assert.equal(calls.length, 0, "SIGTERM must not invoke taskkill");
  killChildProcessGroup(child, "SIGKILL", { platform: "win32", spawnFn: fakeSpawn });
  assert.deepEqual(child.killSignals, ["SIGTERM", "SIGKILL"]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, "taskkill");
  assert.deepEqual(calls[0].args, ["/PID", "777", "/T", "/F"]);
  assert.equal(calls[0].opts.windowsHide, true);
  // Missing pid / null child must be a safe no-op
  killChildProcessGroup(null, "SIGKILL", { platform: "win32", spawnFn: fakeSpawn });
  killChildProcessGroup({ pid: 0 }, "SIGKILL", { platform: "win32", spawnFn: fakeSpawn });
  assert.equal(calls.length, 1);
});

// ============================================================================
// [AGY-M4] Proxy credential scrubbing in child stderr logs
// ============================================================================
test("W28-M4: scrubSecrets redacts user:pass@ proxy credentials without altering normal URLs", () => {
  assert.equal(
    scrubSecrets("connect http://alice:s3cr3t@proxy.internal:8080/path failed"),
    "connect http://***:***@proxy.internal:8080/path failed"
  );
  assert.equal(
    scrubSecrets("HTTPS https://bob:pw@2.2.2.2/x and http://u:p@h:1/y"),
    "HTTPS https://***:***@2.2.2.2/x and http://***:***@h:1/y"
  );
  assert.equal(scrubSecrets("normal https://example.com/a?x=y@z"), "normal https://example.com/a?x=y@z");
  assert.equal(scrubSecrets("mail foo@bar.com path /a@b"), "mail foo@bar.com path /a@b");
  assert.equal(scrubSecrets(null), "");
  assert.equal(scrubSecrets(undefined), "");
});

test("W28-M4: child stderr logged by [AGY FAIL] is scrubbed of proxy credentials", async () => {
  const { root, dataDir, workspaceDir } = makeTempDirs("agy-w28-m4-log-");
  try {
    const cap = makeCaptureLogger();
    const spawnCalls = [];
    const app = await createBotApp({
      env: baseEnv(dataDir, workspaceDir, { AGY_MODEL: "primary-model" }),
      bot: makeFakeBot(),
      spawnAgyProcess: async () => {
        spawnCalls.push(1);
        return {
          ok: false,
          code: 1,
          timedOut: false,
          stdout: "",
          stderr: "fatal: proxy auth failed via http://alice:s3cr3t@proxy.internal:8080",
        };
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: cap.logger,
    });
    try {
      await app.handleIncomingMessage(null, makeC2cIncoming({ content: "scrub", messageId: "m_scrub_1" }));
      await app.flushNextBatch();
      assert.equal(spawnCalls.length, 1);
      const failLog = cap.errors.find((l) => l.includes("[AGY FAIL]"));
      assert.ok(failLog, "expected [AGY FAIL] log");
      assert.match(failLog, /http:\/\/\*\*\*:\*\*\*@proxy\.internal:8080/);
      assert.equal(failLog.includes("alice:s3cr3t"), false);
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
