import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { createBotApp, FatalConfigError } from "../src/bot.mjs";
import {
  computeNextCronRunAt,
  createScheduleStore,
  formatLocalTime,
  normalizeTargetSpecs,
  parseCronExpression,
  parseDailyTime,
  parseOnceTimestamp,
} from "../src/scheduler.mjs";

function makeTempDir(prefix = "agy-sched-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeBot() {
  const sent = [];
  const bot = {
    sent,
    on() {},
    async start() {},
    async sendText(target, content) {
      const id = `msg_${sent.length + 1}`;
      sent.push({ method: "sendText", target, content, id });
      return { id, ext_info: { ref_idx: `ref_${sent.length}` } };
    },
    async sendImage(target, source, opts) {
      const id = `img_${sent.length + 1}`;
      sent.push({ method: "sendImage", target, source, opts, id });
      return { message: { id }, ext_info: { ref_idx: `ref_${sent.length}` } };
    },
  };
  return bot;
}

function makeFakeIncoming({
  kind = "group",
  groupId = "GROUP_A",
  senderId = "OWNER_1",
  content = "",
  mentioned = true,
  messageId = "in_msg_1",
}) {
  return {
    kind,
    groupId: kind === "group" ? groupId : undefined,
    senderId,
    senderOpenId: senderId,
    senderName: senderId,
    content: mentioned && kind === "group" ? `<@!1001> ${content}` : content,
    mentionedBot: mentioned,
    rawEventType: kind === "group" ? (mentioned ? "GROUP_AT_MESSAGE_CREATE" : "GROUP_MESSAGE_CREATE") : "C2C_MESSAGE_CREATE",
    messageId,
    attachments: [],
    replyTarget: {
      scope: kind,
      targetId: kind === "group" ? groupId : senderId,
      msgId: messageId,
    },
  };
}

async function callMcpTool(app, toolName, args) {
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: toolName, arguments: args },
  });
  let status = 0;
  let respBody = "";
  const req = Readable.from([Buffer.from(body, "utf8")]);
  req.method = "POST";
  req.url = "/mcp";
  req.headers = {
    host: "127.0.0.1",
    authorization: `Bearer ${app.mcpAuthToken}`,
    "content-type": "application/json",
  };
  await new Promise((resolve) => {
    const res = new EventEmitter();
    res.writeHead = (code) => {
      status = code;
    };
    res.end = (chunk) => {
      respBody += chunk || "";
      res.writableEnded = true;
      resolve();
    };
    app.mcpHandler(req, res);
  });
  const parsed = JSON.parse(respBody);
  return { status, parsed };
}

test("SCHED1: cron, daily, once timestamp parsing & Asia/Shanghai timezone math", () => {
  const daily = parseDailyTime("4:44");
  assert.equal(daily.time, "04:44");
  assert.equal(daily.cron, "44 4 * * *");
  assert.throws(() => parseDailyTime("25:00"));

  // 2026-12-15 01:00:00 +08:00 -> next 04:44 +08:00 is same day 04:44:00
  const baseMs = Date.parse("2026-12-15T01:00:00+08:00");
  const nextDaily = computeNextCronRunAt(daily.cron, { afterMs: baseMs, timeZone: "Asia/Shanghai" });
  assert.equal(formatLocalTime(nextDaily, "Asia/Shanghai"), "2026-12-15 04:44:00");

  // After 04:44:00 -> next day 04:44:00
  const afterFire = Date.parse("2026-12-15T04:44:00+08:00");
  const nextDay = computeNextCronRunAt(daily.cron, { afterMs: afterFire, timeZone: "Asia/Shanghai" });
  assert.equal(formatLocalTime(nextDay, "Asia/Shanghai"), "2026-12-16 04:44:00");

  // Cron with step and Sunday=7
  const parsedCron = parseCronExpression("*/15 9-10 * * 7");
  assert.deepEqual([...parsedCron.dow.values], [0]);
  assert.throws(() => parseCronExpression("1 2 3"));
  assert.throws(() => parseCronExpression("60 * * * *"));

  // Local wall-clock once timestamp
  const onceMs = parseOnceTimestamp("2026-12-20 08:30", { timeZone: "Asia/Shanghai" });
  assert.equal(onceMs, Date.parse("2026-12-20T08:30:00+08:00"));
  assert.throws(() => parseOnceTimestamp("2026-02-30 08:30", { timeZone: "Asia/Shanghai" }));

  // Target normalization
  assert.deepEqual(normalizeTargetSpecs("here,groups,all", "group:GROUP_1"), [
    "group:GROUP_1",
    "all_known_groups",
    "all_known_chats",
  ]);
  assert.throws(() => normalizeTargetSpecs("group:../etc"));
});

test("SCHED2: scheduleStore persistence, hot-reload, offline expiry & auto-eviction", async () => {
  const tmpDir = makeTempDir();
  const filePath = path.join(tmpDir, "schedules.json");
  let fakeNow = Date.parse("2026-12-15T04:43:30+08:00");
  const fired = [];

  try {
    const store = createScheduleStore({
      filePath,
      timeZone: "Asia/Shanghai",
      maxJobs: 2,
      minOnceLeadSec: 5,
      nowFn: () => fakeNow,
      onDueJob: async (job) => {
        fired.push(job.id);
        return { ok: true, status: "ok" };
      },
      log() {},
      logWarn() {},
    });
    await store.load();

    const j1 = await store.create({
      kind: "text",
      scheduleType: "once",
      inSeconds: 10,
      chats: ["group:GROUP_1"],
      text: "ping once",
    });
    const j2 = await store.create({
      kind: "text",
      scheduleType: "daily",
      time: "04:44",
      chats: ["all_known_groups"],
      text: "我等著你回來",
    });

    // Advance past j1 and j2
    fakeNow = Date.parse("2026-12-15T04:44:05+08:00");
    await store.tick();
    assert.deepEqual(fired, [j1.id, j2.id]);

    // Second tick at same time MUST NOT double-fire
    await store.tick();
    assert.deepEqual(fired, [j1.id, j2.id]);

    const after1 = await store.get(j1.id);
    assert.equal(after1.enabled, false);
    const after2 = await store.get(j2.id);
    assert.equal(after2.next_run_at, "2026-12-16 04:44:00");

    // Creating a 3rd job when maxJobs=2 auto-evicts completed one-shot j1
    const j3 = await store.create({
      kind: "agent",
      scheduleType: "interval",
      intervalSec: 300,
      chats: ["group:GROUP_1"],
      prompt: "check updates",
    });
    assert.ok(j3.id);
    assert.equal(await store.get(j1.id), null);

    // Hot-reload external edit to schedules.json (including an expired offline one-shot)
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
    raw.jobs.push({
      id: "sch_offline",
      kind: "text",
      scheduleType: "once",
      atMs: fakeNow - 10 * 60 * 1000,
      chats: ["group:GROUP_1"],
      text: "stale",
      enabled: true,
    });
    // Temporarily allow reload into a store with maxJobs=5
    fs.writeFileSync(filePath, JSON.stringify(raw, null, 2), "utf8");
    const store2 = createScheduleStore({
      filePath,
      timeZone: "Asia/Shanghai",
      maxJobs: 5,
      nowFn: () => fakeNow,
      log() {},
      logWarn() {},
    });
    await store2.load();
    const expired = await store2.get("sch_offline");
    assert.equal(expired.enabled, false);
    assert.equal(expired.last_status, "expired_offline");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SCHED3: fail-closed defaults, invalid timezone & OWNER /sched + lifecycle reject", async () => {
  const tmpDir = makeTempDir();
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");

  try {
    await assert.rejects(
      () =>
        createBotApp({
          env: {
            QQBOT_APP_ID: "1001",
            QQBOT_APP_SECRET: "secret",
            BOT_DATA_DIR: dataDir,
            BOT_WORKSPACE_DIR: wsDir,
            SANDBOX_PREFLIGHT: "0",
            SCHEDULE_TIMEZONE: "Mars/Olympus_Mons",
          },
          bot: makeFakeBot(),
          startMcpServer: false,
          autoScheduleFlush: false,
          logger: { log() {}, warn() {}, error() {} },
        }),
      FatalConfigError
    );

    // Default disabled (fail-closed)
    const botDisabled = makeFakeBot();
    const appDisabled = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOWED_GROUPS: "GROUP_A,GROUP_B",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: botDisabled,
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      assert.equal(appDisabled.config.ALLOW_PROACTIVE_SEND, false);
      assert.equal(appDisabled.config.ALLOW_SCHEDULES, false);
      await appDisabled.handleIncomingMessage({}, makeFakeIncoming({ content: "/sched list", senderId: "OWNER_1" }));
      assert.equal(botDisabled.sent.length, 1);
      assert.match(botDisabled.sent[0].content, /ALLOW_SCHEDULES=1/);
    } finally {
      await appDisabled.shutdown();
    }

    // Enabled: test /sched CRUD, non-owner rejection, manual run proactive send (no msgId), and GROUP_MSG_REJECT
    const bot = makeFakeBot();
    const app = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOWED_GROUPS: "GROUP_A,GROUP_B",
        C2C_LLM_MODE: "all",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        SCHEDULE_TIMEZONE: "Asia/Shanghai",
        SANDBOX_PREFLIGHT: "0",
      },
      bot,
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      // Seed a known C2C chat
      await app.handleIncomingMessage(
        {},
        makeFakeIncoming({ kind: "c2c", senderId: "OWNER_1", content: "/status", messageId: "c2c_1" })
      );
      bot.sent.length = 0;

      // Non-owner /sched MUST be ignored silently
      await app.handleIncomingMessage(
        {},
        makeFakeIncoming({ content: "/sched add daily 04:44 all spam", senderId: "RAND_USER", messageId: "m2" })
      );
      assert.equal(bot.sent.length, 0);
      assert.equal((await app.scheduleStore.list()).length, 0);

      // Owner creates daily 04:44 broadcast
      await app.handleIncomingMessage(
        {},
        makeFakeIncoming({ content: "/sched add daily 04:44 all 我等著你回來", senderId: "OWNER_1", messageId: "m3" })
      );
      assert.equal(bot.sent.length, 1);
      assert.match(bot.sent[0].content, /已创建定时任务 (sch_[0-9a-f]+)/);
      const id = bot.sent[0].content.match(/(sch_[0-9a-f]+)/)[1];

      // GROUP_B rejects proactive messages -> should be skipped on broadcast
      await app.handleLifecycleRawEvent({ eventType: "GROUP_MSG_REJECT", data: { group_openid: "GROUP_B" } });
      bot.sent.length = 0;

      await app.handleIncomingMessage(
        {},
        makeFakeIncoming({ content: `/sched run ${id}`, senderId: "OWNER_1", messageId: "m4" })
      );
      // Proactive sends to GROUP_A and c2c:OWNER_1 (not GROUP_B) + 1 passive reply confirming /sched run
      const proactiveMsgs = bot.sent.filter((s) => !s.target.msgId && !s.target.eventId);
      assert.equal(proactiveMsgs.length, 2);
      assert.deepEqual(
        proactiveMsgs.map((s) => `${s.target.scope}:${s.target.targetId}`).sort(),
        ["c2c:OWNER_1", "group:GROUP_A"]
      );
      assert.ok(proactiveMsgs.every((s) => s.content === "我等著你回來"));

      // Re-enable GROUP_B via GROUP_MSG_RECEIVE
      await app.handleLifecycleRawEvent({ eventType: "GROUP_MSG_RECEIVE", data: { group_openid: "GROUP_B" } });
      assert.ok(app.listKnownChats().groups.includes("group:GROUP_B"));

      // Pause, resume, delete
      await app.handleIncomingMessage({}, makeFakeIncoming({ content: `/sched pause ${id}`, senderId: "OWNER_1", messageId: "m5" }));
      assert.equal((await app.scheduleStore.get(id)).enabled, false);
      await app.handleIncomingMessage({}, makeFakeIncoming({ content: `/sched resume ${id}`, senderId: "OWNER_1", messageId: "m6" }));
      assert.equal((await app.scheduleStore.get(id)).enabled, true);
      await app.handleIncomingMessage({}, makeFakeIncoming({ content: `/sched del ${id}`, senderId: "OWNER_1", messageId: "m7" }));
      assert.equal(await app.scheduleStore.get(id), null);
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SCHED4: autonomous agent self-wakeup, self-scheduling, scope confinement & daily/depth caps", async () => {
  const tmpDir = makeTempDir();
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");
  const bot = makeFakeBot();

  let agyCalls = [];
  let appRef = null;

  const mockRunAgy = async ({ prompt }) => {
    const turnId = prompt.match(/turn_id:\s*([0-9a-f-]+)/i)?.[1];
    agyCalls.push({ prompt, turnId });

    // 1) Send a proactive message via qq_send_text in the authorized channel
    const sendRes = await callMcpTool(appRef, "qq_send_text", {
      turn_id: turnId,
      chat: "group:GROUP_A",
      text: "自动醒来播报一条消息",
    });
    assert.equal(Boolean(sendRes.parsed.result.isError), false);

    // 2) Attempt to escape scope to GROUP_B via qq_schedule_create -> MUST FAIL
    const escapeSched = await callMcpTool(appRef, "qq_schedule_create", {
      turn_id: turnId,
      kind: "text",
      schedule_type: "once",
      in_seconds: 15,
      chats: ["group:GROUP_B"],
      text: "escape attempt",
    });
    assert.equal(escapeSched.parsed.result.isError, true);

    // 3) Attempt to escape scope via qq_send_proactive to all_known_groups -> MUST FAIL
    const escapeBroadcast = await callMcpTool(appRef, "qq_send_proactive", {
      turn_id: turnId,
      chats: ["all_known_groups"],
      text: "escape broadcast",
    });
    assert.equal(escapeBroadcast.parsed.result.isError, true);

    // 4) Legitimate self-scheduling follow-up inside authorized group:GROUP_A -> MUST SUCCEED (depth 0 -> 1)
    const selfFollowUp = await callMcpTool(appRef, "qq_schedule_create", {
      turn_id: turnId,
      kind: "agent",
      schedule_type: "once",
      in_seconds: 20,
      chats: ["group:GROUP_A"],
      prompt: "20秒后自检",
      label: "follow-up",
    });
    assert.equal(Boolean(selfFollowUp.parsed.result.isError), false);
    const createdObj = JSON.parse(selfFollowUp.parsed.result.content[0].text);
    assert.equal(createdObj.job.chain_depth, 1);

    return {
      ok: true,
      code: 0,
      stdout: JSON.stringify({ response: "done", conversation_id: "cid_sched_1" }),
      stderr: "",
      timedOut: false,
    };
  };

  try {
    appRef = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOWED_GROUPS: "GROUP_A,GROUP_B",
        ALLOW_PROACTIVE_SEND: "1",
        PROACTIVE_MAX_PER_CHAT_PER_DAY: "2",
        ALLOW_SCHEDULES: "1",
        SCHEDULE_MAX_AGENT_RUNS_PER_DAY: "1",
        SCHEDULE_MAX_SELF_CHAIN_DEPTH: "1",
        SCHEDULE_TIMEZONE: "Asia/Shanghai",
        SANDBOX_PREFLIGHT: "0",
      },
      bot,
      spawnAgyProcess: mockRunAgy,
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });

    // Verify non-owner turn CANNOT call qq_schedule_create or qq_send_proactive
    appRef.activeTurns.set("non_owner_turn", {
      mode: "answer",
      defaultChatKey: "group:GROUP_A",
      channels: new Map([["group:GROUP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GROUP_A", msgId: "m1" } }]]),
      sentCount: 0,
      sentIds: [],
      allowSend: true,
      hasOwner: false,
      isScheduled: false,
    });
    const nonOwnerSched = await callMcpTool(appRef, "qq_schedule_create", {
      turn_id: "non_owner_turn",
      kind: "text",
      schedule_type: "daily",
      time: "04:44",
      text: "hi",
    });
    assert.equal(nonOwnerSched.parsed.result.isError, true);
    appRef.activeTurns.delete("non_owner_turn");

    // Owner turn creates an autonomous `agent` schedule targeting GROUP_A
    appRef.activeTurns.set("owner_turn", {
      mode: "answer",
      defaultChatKey: "group:GROUP_A",
      channels: new Map([["group:GROUP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GROUP_A", msgId: "m2" } }]]),
      sentCount: 0,
      sentIds: [],
      allowSend: true,
      hasOwner: true,
      isScheduled: false,
    });
    const createdRes = await callMcpTool(appRef, "qq_schedule_create", {
      turn_id: "owner_turn",
      kind: "agent",
      schedule_type: "daily",
      time: "09:00",
      chats: ["group:GROUP_A"],
      prompt: "起床播报并安排一次20秒后复查",
      label: "morning-brief",
    });
    assert.equal(Boolean(createdRes.parsed.result.isError), false);
    const created = JSON.parse(createdRes.parsed.result.content[0].text).job;
    appRef.activeTurns.delete("owner_turn");

    // Trigger the agent schedule & flush
    const trig = await appRef.scheduleStore.triggerNow(created.id);
    assert.equal(trig.status, "queued");
    await appRef.flushNextBatch();

    assert.equal(agyCalls.length, 1);
    assert.match(agyCalls[0].prompt, /定时任务自动唤醒/);
    assert.equal(bot.sent.length, 1);
    assert.equal(bot.sent[0].content, "自动醒来播报一条消息");
    assert.equal(bot.sent[0].target.msgId, undefined);
    assert.equal((await appRef.scheduleStore.get(created.id)).last_status, "ok");

    // Verify self-chain depth limit: depth-1 turn cannot spawn depth-2
    appRef.activeTurns.set("depth1_turn", {
      mode: "scheduled",
      defaultChatKey: "group:GROUP_A",
      channels: new Map([["group:GROUP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GROUP_A" }, isProactive: true }]]),
      sentCount: 0,
      sentIds: [],
      allowSend: true,
      hasOwner: false,
      isScheduled: true,
      scheduledJobId: "sch_depth1",
      scheduledChainDepth: 1,
      scheduledAllowedTargets: new Set(["group:GROUP_A"]),
      scheduledTargetSpecs: ["group:GROUP_A"],
    });
    const depthExceeded = await callMcpTool(appRef, "qq_schedule_create", {
      turn_id: "depth1_turn",
      kind: "agent",
      schedule_type: "once",
      in_seconds: 15,
      chats: ["group:GROUP_A"],
      prompt: "infinite loop attempt",
    });
    assert.equal(depthExceeded.parsed.result.isError, true);
    appRef.activeTurns.delete("depth1_turn");

    // Verify SCHEDULE_MAX_AGENT_RUNS_PER_DAY=1 blocks a 2nd autonomous wakeup in the same 24h window
    await appRef.scheduleStore.triggerNow(created.id);
    await appRef.flushNextBatch();
    assert.equal(agyCalls.length, 1);
    assert.equal((await appRef.scheduleStore.get(created.id)).last_status, "rate_limited");
  } finally {
    if (appRef) await appRef.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SCHED5: Goldfish regressions — DST transitions, impossible cron, live hot-reload, atomic rollback & sleep expiry", async () => {
  // B2: DST spring-forward (2026-03-08 02:00-02:59 skipped in America/New_York)
  const sf1 = computeNextCronRunAt("30 2 * * *", {
    afterMs: Date.parse("2026-03-07T12:00:00Z"),
    timeZone: "America/New_York",
  });
  assert.equal(formatLocalTime(sf1, "America/New_York"), "2026-03-09 02:30:00");

  const sf2 = computeNextCronRunAt("30 2 * * *", {
    afterMs: Date.parse("2026-03-08T06:00:00Z"),
    timeZone: "America/New_York",
  });
  assert.equal(formatLocalTime(sf2, "America/New_York"), "2026-03-09 02:30:00");

  // B2: DST fall-back (2026-11-01 01:00-01:59 repeated in America/New_York — no double-fire and no null death)
  const fb1 = computeNextCronRunAt("0 1 * * *", {
    afterMs: Date.parse("2026-11-01T05:00:00Z"), // 01:00 EDT
    timeZone: "America/New_York",
  });
  assert.equal(formatLocalTime(fb1, "America/New_York"), "2026-11-02 01:00:00");

  const fb2 = computeNextCronRunAt("30 1 * * *", {
    afterMs: Date.parse("2026-11-01T05:30:00Z"), // 01:30 EDT
    timeZone: "America/New_York",
  });
  assert.equal(formatLocalTime(fb2, "America/New_York"), "2026-11-02 01:30:00");

  // M5 + M7 + m1 on live scheduleStore
  const tmpDir = makeTempDir("agy-sched5-");
  const filePath = path.join(tmpDir, "schedules.json");
  let fakeNow = Date.parse("2026-12-15T10:00:00+08:00");
  const fired = [];

  try {
    const store = createScheduleStore({
      filePath,
      timeZone: "Asia/Shanghai",
      maxJobs: 5,
      minOnceLeadSec: 5,
      nowFn: () => fakeNow,
      onDueJob: async (j) => {
        fired.push(j.id);
        return { ok: true, status: "ok" };
      },
      log() {},
      logWarn() {},
    });
    await store.load();

    // M7: impossible cron date rejected cleanly
    await assert.rejects(
      () =>
        store.create({
          kind: "text",
          scheduleType: "cron",
          cron: "0 0 31 2 *",
          chats: ["group:GROUP_1"],
          text: "never",
        }),
      /no valid future trigger time/i
    );

    const job = await store.create({
      kind: "text",
      scheduleType: "daily",
      time: "23:00",
      chats: ["group:GROUP_1"],
      text: "orig",
    });

    // M7: failed update must NOT leave partial mutations in memory
    await assert.rejects(
      () => store.update(job.id, { text: "mutated-before-fail", scheduleType: "daily", time: "99:99" }),
      /out of range|Invalid/i
    );
    assert.equal((await store.get(job.id)).text, "orig");

    // M5: external edit to time + extra job survives markOutcome AND recomputes nextRunAt
    const disk = JSON.parse(fs.readFileSync(filePath, "utf8"));
    disk.jobs[0].time = "11:00"; // keep old stale nextRunAt to prove recomputation!
    disk.jobs.push({
      id: "sch_ext",
      kind: "text",
      scheduleType: "daily",
      time: "12:00",
      chats: ["group:GROUP_1"],
      text: "from-disk",
      enabled: true,
    });
    fs.writeFileSync(filePath, JSON.stringify(disk, null, 2), "utf8");
    await store.markOutcome(job.id, { ok: true, status: "ok" });
    const reloaded = await store.get(job.id);
    assert.equal(reloaded.next_run_at, "2026-12-15 11:00:00");
    assert.ok(await store.get("sch_ext"));

    // m1: runtime host-sleep expires >5m-stale one-shot job without firing
    const onceJob = await store.create({
      kind: "text",
      scheduleType: "once",
      inSeconds: 20,
      chats: ["group:GROUP_1"],
      text: "sleepy",
    });
    fakeNow += 10 * 60 * 1000; // jump 10 minutes ahead
    await store.tick();
    assert.equal(fired.includes(onceJob.id), false);
    const expiredOnce = await store.get(onceJob.id);
    assert.equal(expiredOnce.enabled, false);
    assert.equal(expiredOnce.last_status, "expired_offline");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SCHED6: Goldfish regressions — B1/B3/M1/M2/M3/m2 privilege, retry epoch, channel isolation & opt-out persistence", async () => {
  const tmpDir = makeTempDir("agy-sched6-");
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");

  try {
    // Part A: SESSION_SCOPE=channel rejects multi-target agent schedule (M3) & persists GROUP_MSG_REJECT across restart (m2)
    const bot1 = makeFakeBot();
    const app1 = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOWED_GROUPS: "GROUP_A,GROUP_B",
        SESSION_SCOPE: "channel",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: bot1,
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      app1.activeTurns.set("owner_ch", {
        mode: "answer",
        defaultChatKey: "group:GROUP_A",
        channels: new Map([["group:GROUP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GROUP_A", msgId: "m1" } }]]),
        sentCount: 0,
        sentIds: [],
        allowSend: true,
        hasOwner: true,
        isScheduled: false,
      });
      const multiAgent = await callMcpTool(app1, "qq_schedule_create", {
        turn_id: "owner_ch",
        kind: "agent",
        schedule_type: "daily",
        time: "09:00",
        chats: ["all_known_groups"],
        prompt: "cross-channel leak attempt",
      });
      assert.equal(multiAgent.parsed.result.isError, true);

      // Persist GROUP_MSG_REJECT for GROUP_B (awaited cleanly inside handleLifecycleRawEvent — no sleep!)
      await app1.handleLifecycleRawEvent({ eventType: "GROUP_MSG_REJECT", data: { group_openid: "GROUP_B" } });
    } finally {
      await app1.shutdown();
    }

    // Seed stale cid BEFORE app2 boots so B3 fresh-session retry is genuinely exercised (fixes Goldfish R2 M1)
    fs.writeFileSync(
      path.join(dataDir, "global-session.json"),
      JSON.stringify({ conversationId: "cid_stale", epoch: 0, lastWakeAt: Date.now() }),
      "utf8"
    );

    // Restart and verify GROUP_B stays excluded from proactive known chats (m2)
    const bot2 = makeFakeBot();
    const receivedCids = [];
    const app2 = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOWED_GROUPS: "GROUP_A,GROUP_B",
        SESSION_SCOPE: "global",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        MAX_SENDS_PER_TURN: "2",
        SCHEDULE_MAX_SELF_CHAIN_DEPTH: "1",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: bot2,
      spawnAgyProcess: async ({ conversationId }) => {
        receivedCids.push(conversationId);
        if (receivedCids.length === 1 && conversationId === "cid_stale") {
          return { ok: false, code: 1, stdout: "", stderr: "session not found", timedOut: false };
        }
        return {
          ok: true,
          code: 0,
          stdout: JSON.stringify({ response: "ok", conversation_id: "cid_fresh_after_retry" }),
          stderr: "",
          timedOut: false,
        };
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      assert.equal(app2.listKnownChats().groups.includes("group:GROUP_B"), false);
      assert.equal(app2.listKnownChats().groups.includes("group:GROUP_A"), true);

      // B1: Owner creates an agent schedule; scheduled turn MUST NOT update/delete owner's job or create recurring agent job
      const ownerJob = await app2.scheduleStore.create({
        kind: "agent",
        scheduleType: "daily",
        time: "09:00",
        chats: ["group:GROUP_A"],
        prompt: "owner job",
        createdBy: "owner",
      });
      const selfJob = await app2.scheduleStore.create({
        kind: "agent",
        scheduleType: "once",
        inSeconds: 30,
        chats: ["group:GROUP_A"],
        prompt: "self job",
        createdBy: `self:${ownerJob.id}`,
        chainDepth: 1,
      });

      app2.activeTurns.set("sched_adv", {
        mode: "scheduled",
        defaultChatKey: "group:GROUP_A",
        channels: new Map([["group:GROUP_A", { kind: "group", replyTarget: { scope: "group", targetId: "GROUP_A" }, isProactive: true }]]),
        sentCount: 0,
        sentIds: [],
        allowSend: true,
        hasOwner: false,
        isScheduled: true,
        scheduledJobId: ownerJob.id,
        scheduledChainDepth: 0,
        scheduledAllowedTargets: new Set(["group:GROUP_A"]),
        scheduledTargetSpecs: ["group:GROUP_A"],
      });

      // B1.1: Cannot modify owner's job
      const modOwner = await callMcpTool(app2, "qq_schedule_update", {
        turn_id: "sched_adv",
        id: ownerJob.id,
        prompt: "hijacked",
      });
      assert.equal(modOwner.parsed.result.isError, true);

      // B1.2: Cannot delete owner's job
      const delOwner = await callMcpTool(app2, "qq_schedule_delete", {
        turn_id: "sched_adv",
        id: ownerJob.id,
      });
      assert.equal(delOwner.parsed.result.isError, true);

      // B1.3: Cannot create recurring agent job from scheduled turn
      const recurAgent = await callMcpTool(app2, "qq_schedule_create", {
        turn_id: "sched_adv",
        kind: "agent",
        schedule_type: "interval",
        interval_sec: 60,
        chats: ["group:GROUP_A"],
        prompt: "infinite agent",
      });
      assert.equal(recurAgent.parsed.result.isError, true);

      // B1.4: Depth-1 scheduled turn cannot bypass depth limit via qq_schedule_update on selfJob
      app2.activeTurns.get("sched_adv").scheduledChainDepth = 1;
      const bypassDepth = await callMcpTool(app2, "qq_schedule_update", {
        turn_id: "sched_adv",
        id: selfJob.id,
        in_seconds: 20,
        enabled: true,
      });
      assert.equal(bypassDepth.parsed.result.isError, true);
      app2.activeTurns.delete("sched_adv");

      // B3 + M1: Queue a no-targets job BEFORE ownerJob, flush both -> second job hits stale cid retry & persists fresh cid!
      app2.pendingScheduledAgentRuns.push(
        { job: { ...ownerJob, id: "sch_missing_target", chats: ["group:GROUP_B"] }, manual: true, enqueuedAt: Date.now() },
        { job: ownerJob, manual: true, enqueuedAt: Date.now() }
      );
      await app2.flushNextBatch(); // runs sch_missing_target (no_targets) cleanly without stalling
      await app2.flushNextBatch(); // runs ownerJob: 1st call fails with cid_stale, 2nd call succeeds with null
      assert.deepEqual(receivedCids, ["cid_stale", null]);
      const savedSess = JSON.parse(fs.readFileSync(path.join(dataDir, "global-session.json"), "utf8"));
      assert.equal(savedSess.conversationId, "cid_fresh_after_retry");
    } finally {
      await app2.shutdown();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SCHED7: Goldfish R2 regressions — HISTORY_DIR seeding, type-coercion, recurring text, shutdown guard, DST Lord_Howe/Berlin & CLEAR_SESSION", async () => {
  // 1) DST half-hour spring-forward (Australia/Lord_Howe 2026-10-04 02:00->02:30)
  const lh1 = computeNextCronRunAt("15,35 2 * * *", {
    afterMs: Date.parse("2026-10-03T15:00:00Z"),
    timeZone: "Australia/Lord_Howe",
  });
  assert.equal(formatLocalTime(lh1, "Australia/Lord_Howe"), "2026-10-04 02:35:00");

  const lh2 = computeNextCronRunAt("20,30 2 * * *", {
    afterMs: Date.parse("2026-10-03T15:20:00Z"),
    timeZone: "Australia/Lord_Howe",
  });
  assert.equal(formatLocalTime(lh2, "Australia/Lord_Howe"), "2026-10-04 02:30:00");

  // 2) DST positive-offset fall-back (Europe/Berlin 2026-10-25 02:59 CEST -> 02:00 CET)
  const berlin1 = computeNextCronRunAt("0,30 2 * * *", {
    afterMs: Date.parse("2026-10-25T00:00:00Z"), // 02:00 CEST
    timeZone: "Europe/Berlin",
  });
  assert.equal(berlin1, Date.parse("2026-10-25T00:30:00Z")); // 02:30 CEST (first occurrence, not 01:30Z)

  // 3) DST fall-back reload with lastRunAt prevents same-day double fire
  const nyReload = computeNextCronRunAt("30 1 * * *", {
    afterMs: Date.parse("2026-11-01T06:00:00Z"), // 01:00 EST
    minWallClockAfterMs: Date.parse("2026-11-01T05:30:00Z"), // already ran at 01:30 EDT
    timeZone: "America/New_York",
  });
  assert.equal(formatLocalTime(nyReload, "America/New_York"), "2026-11-02 01:30:00");

  // 4) Cron Sunday step 7/2
  const sunStep = parseCronExpression("0 9 * * 7/2");
  assert.deepEqual([...sunStep.dow.values].sort((a, b) => a - b), [0, 2, 4, 6]);

  // 5) HISTORY_DIR seeding + knownChats persistence + C2C_LLM_MODE=off + shutdown guard + MCP R2 security gates
  const tmpDir = makeTempDir("agy-sched7-");
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");
  fs.mkdirSync(path.join(dataDir, "history"), { recursive: true });
  fs.writeFileSync(path.join(dataDir, "history", "group_FROM_TXT1.txt"), "hello\n", "utf8");
  fs.writeFileSync(path.join(dataDir, "history", "c2c_OWNER_1.txt"), "hi\n", "utf8");

  try {
    // Under C2C_LLM_MODE=off, C2C chats are excluded from proactive known chats; HISTORY_DIR group IS seeded
    const appOff = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOW_ALL_GROUPS: "1",
        C2C_LLM_MODE: "off",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: makeFakeBot(),
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      assert.ok(appOff.listKnownChats().groups.includes("group:FROM_TXT1"));
      assert.equal(appOff.listKnownChats().c2c.length, 0);
      // Record a new group via GROUP_ADD_ROBOT -> persisted to proactive-state.json on shutdown
      await appOff.handleLifecycleRawEvent({ eventType: "GROUP_ADD_ROBOT", data: { group_openid: "GROUP_NEW99" } });
    } finally {
      await appOff.shutdown();
    }

    // Boot app2 with healthy cid and verify:
    // (a) GROUP_NEW99 persisted across restart
    // (b) shutdown() mid-run does NOT wipe healthy cid or respawn agy
    // (c) R2 MCP guards (enabled:"true", recurring text, fan-out cap, qq_send_typing skipped, update mismatch)
    fs.writeFileSync(
      path.join(dataDir, "global-session.json"),
      JSON.stringify({ conversationId: "cid_healthy_keep", epoch: 0, lastWakeAt: Date.now() }),
      "utf8"
    );

    const spawns = [];
    let app2 = null;
    app2 = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOW_ALL_GROUPS: "1",
        SESSION_SCOPE: "global",
        C2C_LLM_MODE: "all",
        INTERACTION_ENABLED: "1",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        SCHEDULE_MAX_SELF_CHAIN_DEPTH: "1",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ conversationId }) => {
        spawns.push(conversationId);
        // Simulate SIGTERM shutdown interrupting the active scheduled turn
        await app2.shutdown();
        return { ok: false, code: null, stdout: "", stderr: "terminated", timedOut: false };
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });

    try {
      assert.ok(app2.listKnownChats().groups.includes("group:GROUP_NEW99"));
      assert.ok(app2.listKnownChats().c2c.includes("c2c:OWNER_1"));

      // Prepare self job & scheduled turn for R2 security assertions
      const selfJob = await app2.scheduleStore.create({
        kind: "text",
        scheduleType: "once",
        inSeconds: 40,
        chats: ["group:FROM_TXT1"],
        text: "self once",
        createdBy: "self:parent",
        chainDepth: 1,
      });

      // M5: update incompatible field without schedule_type must fail; echoing schedule_type="once" with label succeeds
      await assert.rejects(() => app2.scheduleStore.update(selfJob.id, { interval_sec: 120 }), /only valid/i);
      const renamed = await app2.scheduleStore.update(selfJob.id, { schedule_type: "once", label: "renamed-once" });
      assert.equal(renamed.label, "renamed-once");

      app2.activeTurns.set("sched_r2", {
        mode: "scheduled",
        defaultChatKey: "group:FROM_TXT1",
        channels: new Map([["group:FROM_TXT1", { kind: "group", replyTarget: { scope: "group", targetId: "FROM_TXT1" }, isProactive: true }]]),
        sentCount: 0,
        sentIds: [],
        sendErrors: [],
        scheduledCreatesCount: 0,
        allowSend: true,
        hasOwner: false,
        isScheduled: true,
        scheduledJobId: "sch_parent",
        scheduledChainDepth: 1,
        scheduledAllowedTargets: new Set(["group:FROM_TXT1"]),
        scheduledTargetSpecs: ["group:FROM_TXT1"],
      });

      // B1-Details: string "true" must NOT bypass enabled type check or depth limit
      const coerceRes = await callMcpTool(app2, "qq_schedule_update", {
        turn_id: "sched_r2",
        id: selfJob.id,
        enabled: "true",
      });
      assert.equal(coerceRes.parsed.result.isError, true);

      // B2-Design: scheduled turn cannot create recurring kind="text" job
      app2.activeTurns.get("sched_r2").scheduledChainDepth = 0;
      const recurText = await callMcpTool(app2, "qq_schedule_create", {
        turn_id: "sched_r2",
        kind: "text",
        schedule_type: "cron",
        cron: "* * * * *",
        chats: ["group:FROM_TXT1"],
        text: "spam",
      });
      assert.equal(recurText.parsed.result.isError, true);

      // B2-Design: per-turn fan-out creation cap (max 2)
      const c1 = await callMcpTool(app2, "qq_schedule_create", {
        turn_id: "sched_r2",
        kind: "text",
        schedule_type: "once",
        in_seconds: 20,
        chats: ["group:FROM_TXT1"],
        text: "one",
      });
      const c2 = await callMcpTool(app2, "qq_schedule_create", {
        turn_id: "sched_r2",
        kind: "text",
        schedule_type: "once",
        in_seconds: 25,
        chats: ["group:FROM_TXT1"],
        text: "two",
      });
      const c3 = await callMcpTool(app2, "qq_schedule_create", {
        turn_id: "sched_r2",
        kind: "text",
        schedule_type: "once",
        in_seconds: 30,
        chats: ["group:FROM_TXT1"],
        text: "three-blocked",
      });
      assert.equal(Boolean(c1.parsed.result.isError), false);
      assert.equal(Boolean(c2.parsed.result.isError), false);
      assert.equal(c3.parsed.result.isError, true);

      // M7-Design: qq_send_typing skipped in scheduled turns
      const typingRes = await callMcpTool(app2, "qq_send_typing", { turn_id: "sched_r2", chat: "group:FROM_TXT1" });
      assert.equal(JSON.parse(typingRes.parsed.result.content[0].text).skipped, true);
      app2.activeTurns.delete("sched_r2");

      // M3-Design: CLEAR_SESSION cancels pendingScheduledAgentRuns and marks job cancelled
      const queuedJob = await app2.scheduleStore.create({
        kind: "agent",
        scheduleType: "daily",
        time: "09:00",
        chats: ["group:FROM_TXT1"],
        prompt: "queued job",
        createdBy: "owner",
      });
      await app2.scheduleStore.triggerNow(queuedJob.id);
      assert.equal(app2.pendingScheduledAgentRuns.length, 1);
      await app2.handleInteractionEvent(
        {},
        {
          id: "inter_clear_1",
          type: 14,
          scene: "group",
          group_openid: "FROM_TXT1",
          group_member_openid: "OWNER_1",
          data: {},
        }
      );
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(app2.pendingScheduledAgentRuns.length, 0);
      assert.equal((await app2.scheduleStore.get(queuedJob.id)).last_status, "cancelled");
    } finally {
      await app2.shutdown();
    }

    // B3-Design: shutdown() during active runScheduledAgentJob must NOT wipe healthy cid or spawn a 2nd agy
    fs.writeFileSync(
      path.join(dataDir, "global-session.json"),
      JSON.stringify({ conversationId: "cid_healthy_keep", epoch: 0, lastWakeAt: Date.now() }),
      "utf8"
    );
    let app3 = null;
    app3 = await createBotApp({
      env: {
        QQBOT_APP_ID: "1001",
        QQBOT_APP_SECRET: "secret",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: wsDir,
        OWNER_OPENIDS: "OWNER_1",
        ALLOW_ALL_GROUPS: "1",
        SESSION_SCOPE: "global",
        C2C_LLM_MODE: "all",
        ALLOW_PROACTIVE_SEND: "1",
        ALLOW_SCHEDULES: "1",
        SANDBOX_PREFLIGHT: "0",
      },
      bot: makeFakeBot(),
      spawnAgyProcess: async ({ conversationId }) => {
        spawns.push(conversationId);
        await app3.shutdown();
        return { ok: false, code: null, stdout: "", stderr: "terminated", timedOut: false };
      },
      startMcpServer: false,
      autoScheduleFlush: false,
      logger: { log() {}, warn() {}, error() {} },
    });
    try {
      const jobs3 = await app3.scheduleStore.list();
      const agentJob3 = jobs3.find((j) => j.kind === "agent");
      assert.ok(agentJob3);
      app3.pendingScheduledAgentRuns.push({ job: agentJob3, manual: true, enqueuedAt: Date.now() });
      await app3.flushNextBatch();
      assert.deepEqual(spawns, ["cid_healthy_keep"]);
      const sessAfterShutdown = JSON.parse(fs.readFileSync(path.join(dataDir, "global-session.json"), "utf8"));
      assert.equal(sessAfterShutdown.conversationId, "cid_healthy_keep");
    } finally {
      await app3.shutdown();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
