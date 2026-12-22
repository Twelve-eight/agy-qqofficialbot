import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createBotApp } from "../src/bot.mjs";
import {
  createGroupRoleTracker,
  createGroupVoteManager,
  parseDurationToSec,
} from "../src/group-vote.mjs";
import {
  classifyGroupMuteError,
  classifyGroupRecallError,
  isKeyboardPermissionError,
  recallGroupMessage,
  setGroupMemberMute,
  syncPanelIdempotent,
  validatePanelItems,
} from "../src/qq-admin-api.mjs";
import { buildSafeInlineKeyboard, buildVoteInlineKeyboard, isSafeMessageId } from "../src/security.mjs";

async function makeTempDir(prefix) {
  return fsp.mkdtemp(path.join(os.tmpdir(), prefix));
}

function makeFakeBot() {
  const calls = {
    text: [],
    md: [],
    kb: [],
    recall: [],
    ack: [],
    apiPost: [],
    apiGet: [],
    apiPut: [],
    apiDelete: [],
  };
  let seq = 1;
  const listeners = new Map();
  const bot = {
    on(evt, fn) {
      listeners.set(evt, fn);
    },
    api: {
      async get(p, q) {
        calls.apiGet.push({ p, q });
        return { records: [], is_end: true, next_cursor: "" };
      },
      async post(p, body) {
        calls.apiPost.push({ p, body });
        return { panel_id: "p_test_1" };
      },
      async put(p, body) {
        calls.apiPut.push({ p, body });
        return { version: body?.panel?.version || 2 };
      },
      async delete(p) {
        calls.apiDelete.push({ p });
        return {};
      },
    },
    async sendText(target, text) {
      const id = `msg_txt_${seq++}`;
      calls.text.push({ target, text, id });
      return { id, ext_info: { ref_idx: `REF_${id}` } };
    },
    async sendMarkdown(target, content, opts) {
      const id = `msg_md_${seq++}`;
      calls.md.push({ target, content, opts, id });
      return { id, ext_info: { ref_idx: `REF_${id}` } };
    },
    async sendTextWithKeyboard(target, text, keyboard) {
      const id = `msg_kb_${seq++}`;
      calls.kb.push({ target, text, keyboard, id });
      return { id, ext_info: { ref_idx: `REF_${id}` } };
    },
    async recallMessage(target, mid) {
      calls.recall.push({ target, mid });
      return {};
    },
    async acknowledgeInteraction(id, code) {
      calls.ack.push({ id, code });
    },
    async start() {},
  };
  return { bot, calls };
}

test("GOV1: buildSafeInlineKeyboard blocks forged vote: buttons; buildVoteInlineKeyboard uses type:2 reply+enter (anon falls back to type:1) <=64B", () => {
  assert.throws(
    () => buildSafeInlineKeyboard([{ label: "赞成", callback_data: "vote:y:v1a" }]),
    /reserved for internal group-vote/
  );
  // Default (non-anonymous): Option A -> type:2 reply+enter commands, cancel keeps type:1 modal
  const kb = buildVoteInlineKeyboard("v12ab");
  const btns = kb.content.rows[0].buttons;
  assert.equal(btns.length, 3);
  for (const b of btns) {
    assert.ok(Buffer.byteLength(b.action.data, "utf8") <= 64);
  }
  assert.equal(btns[0].action.type, 2);
  assert.equal(btns[0].action.data, "/vote yes v12ab");
  assert.equal(btns[0].action.reply, true);
  assert.equal(btns[0].action.enter, true);
  assert.equal(btns[1].action.type, 2);
  assert.equal(btns[1].action.data, "/vote no v12ab");
  assert.equal(btns[1].action.reply, true);
  assert.equal(btns[1].action.enter, true);
  assert.equal(btns[2].action.type, 1);
  assert.equal(btns[2].action.data, "vote:x:v12ab");
  assert.equal(btns[2].action.permission.type, 2);
  assert.ok(btns[2].action.modal?.content);

  // Anonymous fallback: Option B -> silent type:1 callbacks (no public reply leak)
  const kbAnon = buildVoteInlineKeyboard("v12ab", { anonymous: true });
  const anonBtns = kbAnon.content.rows[0].buttons;
  assert.equal(anonBtns[0].action.type, 1);
  assert.equal(anonBtns[0].action.data, "vote:y:v12ab");
  assert.equal(anonBtns[1].action.type, 1);
  assert.equal(anonBtns[1].action.data, "vote:n:v12ab");
  assert.equal(anonBtns[2].action.type, 1);
  assert.equal(anonBtns[2].action.data, "vote:x:v12ab");

  assert.throws(() => buildVoteInlineKeyboard("bad:id!"), /Invalid vote id/);
});

test("GOV2: qq-admin-api error classification, mute payload validation, and idempotent panel sync", async () => {
  assert.equal(classifyGroupRecallError({ bizCode: 40064004 }).reason, "expired_2min");
  assert.equal(classifyGroupRecallError({ bizCode: 40062003 }).reason, "forbidden");
  assert.equal(classifyGroupRecallError({ bizCode: 40064009 }).reason, "already_recalled_other");
  assert.equal(classifyGroupRecallError({ bizCode: 40064010 }).reason, "already_recalled_bot");
  assert.equal(classifyGroupMuteError({ bizCode: 40062003 }).reason, "forbidden");
  assert.equal(isKeyboardPermissionError({ bizCode: 304037 }), true);
  assert.equal(isKeyboardPermissionError({ message: "没有发消息按钮组件的权限" }), true);
  assert.equal(isKeyboardPermissionError({ message: "GET /v2/groups/123304037ABC/messages timeout" }), false);

  const { bot, calls } = makeFakeBot();
  const gid = "GROUP_OPENID_TEST_01";
  const uid = "MEMBER_OPENID_TEST_01";
  const okMute = await setGroupMemberMute(bot, gid, uid, { op: "add", durationSec: 120, nowMs: 1700000000000 });
  assert.equal(okMute.ok, true);
  assert.equal(calls.apiPost[0].p, `/v2/groups/${gid}/restrict_chat_setting`);
  assert.equal(calls.apiPost[0].body.members[0].op, "add");
  assert.equal(calls.apiPost[0].body.members[0].member_openid, uid);
  assert.equal(calls.apiPost[0].body.members[0].mute_expire_at, "2023-11-14T22:15:20Z");

  const okUnmute = await setGroupMemberMute(bot, gid, uid, { op: "del" });
  assert.equal(okUnmute.ok, true);
  assert.equal(calls.apiPost[1].body.members[0].mute_expire_at, "");

  await assert.rejects(() => setGroupMemberMute(bot, gid, uid, { op: "add", durationSec: 31 * 86400 }), /Invalid durationSec/);
  await assert.rejects(() => recallGroupMessage(bot, gid, "../evil"), /Invalid message_id/);

  assert.throws(() => validatePanelItems([{ type: "command", name: "一二三四五六七八九十一二三四五" }]), /1\.\.14 chars/);
  assert.throws(() => validatePanelItems([{ type: "link", name: "文档", link: "http://insecure.example" }]), /https:\/\//);

  const createRes = await syncPanelIdempotent(bot.api, {
    scope: "group",
    targetType: "specific",
    groupOpenIds: [gid],
    items: [{ type: "command", name: "/sts", desc: "查卡图", only_admin: false }],
    remark: "ray1nn-group-v1",
  });
  assert.equal(createRes.action, "create");
  assert.equal(createRes.panelId, "p_test_1");

  bot.api.get = async () => ({
    records: [{ panel_id: "p_test_1", target_type: "specific", version: 3, panel: { remark: "ray1nn-group-v1" } }],
    is_end: true,
    next_cursor: "",
  });
  const updateRes = await syncPanelIdempotent(bot.api, {
    scope: "group",
    targetType: "specific",
    groupOpenIds: [gid],
    items: [{ type: "command", name: "/sts", desc: "查卡图v2", only_admin: false }],
    remark: "ray1nn-group-v1",
  });
  assert.equal(updateRes.action, "update");
  assert.equal(updateRes.version, 4);
  assert.equal(calls.apiPut[0].p, "/v2/panels/p_test_1");
});

test("GOV3: group-vote enforces live admin config, 2-min recall clamp, concurrent lock, and 304037 fallback", async () => {
  const tmpDir = await makeTempDir("agy-vote-");
  try {
    let nowMs = 1_700_000_000_000;
    const { bot, calls } = makeFakeBot();
    const recalls = [];
    const mutes = [];
    const roleTracker = createGroupRoleTracker({ stateFile: path.join(tmpDir, "roles.json") });
    // Pretend USER_ADMIN was previously cached as admin, then demoted to live "member"
    roleTracker.observeMemberRole("GRP_TEST_01", "USER_DEMOTED", "admin", nowMs);

    const voteMgr = createGroupVoteManager({
      enabled: true,
      markdownSupport: true,
      interactionEnabled: true,
      stateFile: path.join(tmpDir, "votes.json"),
      roleTracker,
      bot,
      recallFn: async (_b, g, mid) => {
        recalls.push({ g, mid });
        return { ok: true };
      },
      muteFn: async (_b, g, uid, opts) => {
        mutes.push({ g, uid, opts });
        return { ok: true };
      },
      nowFn: () => nowMs,
    });

    const mkMsg = (sender, role, mentions = []) => ({
      kind: "group",
      groupOpenid: "GRP_TEST_01",
      senderId: sender,
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_cmd" },
      raw: { author: { member_openid: sender, member_role: role } },
      mentions,
    });

    // Demoted admin with live role=member must NOT be allowed to enable/configure
    await voteMgr.handleCommand({
      rawText: "/vote on",
      chatKey: "group:GRP_TEST_01",
      groupId: "GRP_TEST_01",
      msg: mkMsg("USER_DEMOTED", "member"),
      person: { id: "p_01", name: "前管理" },
      primarySenderId: "USER_DEMOTED",
      isOwner: false,
    });
    assert.equal(voteMgr.getGroupConfig("GRP_TEST_01").enabled, false);

    // Live admin enables and lowers mute threshold to 2 for test
    await voteMgr.handleCommand({
      rawText: "/vote on",
      chatKey: "group:GRP_TEST_01",
      groupId: "GRP_TEST_01",
      msg: mkMsg("USER_ADMIN", "admin"),
      person: { id: "p_02", name: "真管理" },
      primarySenderId: "USER_ADMIN",
      isOwner: false,
    });
    await voteMgr.handleCommand({
      rawText: "/vote config mute-votes 2",
      chatKey: "group:GRP_TEST_01",
      groupId: "GRP_TEST_01",
      msg: mkMsg("USER_ADMIN", "admin"),
      person: { id: "p_02", name: "真管理" },
      primarySenderId: "USER_ADMIN",
      isOwner: false,
    });
    assert.equal(voteMgr.getGroupConfig("GRP_TEST_01").enabled, true);
    assert.equal(voteMgr.getGroupConfig("GRP_TEST_01").muteThreshold, 2);
    assert.equal(parseDurationToSec("5m", { bareUnit: "s" }), 300);
    assert.equal(parseDurationToSec("10", { bareUnit: "m" }), 600);

    // Reject recall vote when <25s remains in QQ's 2-minute recall window
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_TEST_01",
      groupId: "GRP_TEST_01",
      msg: mkMsg("USER_A", "member"),
      person: { id: "p_03", name: "甲" },
      primarySenderId: "USER_A",
      isOwner: false,
      quotedModEntry: {
        messageId: "OLD_MSG_01",
        senderOpenId: "USER_TARGET",
        senderName: "目标",
        memberRole: "member",
        text: "旧消息",
        ts: nowMs - 105_000,
      },
    });
    assert.equal(voteMgr.getActiveVoteCount(), 0);
    assert.match(calls.text.at(-1).text, /不足 15 秒/);

    // Simulate 304037 on keyboard send -> must gracefully fall back to Markdown without keyboard
    let mdAttempts = 0;
    const origSendMd = bot.sendMarkdown;
    bot.sendMarkdown = async (target, content, opts) => {
      mdAttempts += 1;
      if (opts?.keyboard) {
        const err = new Error("没有发消息按钮组件的权限");
        err.bizCode = 304037;
        throw err;
      }
      return origSendMd(target, content, opts);
    };

    // Start valid mute vote (1/2 from initiator)
    await voteMgr.handleCommand({
      rawText: "/vote mute 90s",
      chatKey: "group:GRP_TEST_01",
      groupId: "GRP_TEST_01",
      msg: mkMsg("USER_A", "member", [
        { member_openid: "USER_TARGET", username: "刷屏者", member_role: "member", bot: false, is_you: false },
      ]),
      person: { id: "p_03", name: "甲" },
      primarySenderId: "USER_A",
      isOwner: false,
    });
    assert.equal(mdAttempts, 2); // 1 rejected kb attempt + 1 markdown fallback
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    const mdBody = calls.md.at(-1).content;
    const vidMatch = mdBody.match(/#(v[a-z0-9]+)/i);
    assert.ok(vidMatch, `expected vote id in: ${mdBody}`);
    const vid = vidMatch[1];

    // Duplicate vote from initiator (same OR opposite choice) -> ACK 3 (immutable after cast)
    const acks = [];
    const dupRes = await voteMgr.handleVoteCallback({
      rawData: `vote:y:${vid}`,
      groupId: "GRP_TEST_01",
      senderId: "USER_A",
      isOwner: false,
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", eventId: "evt_dup" },
      onAck: async (c) => acks.push(c),
    });
    assert.equal(dupRes.ackCode, 3);
    const flipRes = await voteMgr.handleVoteCallback({
      rawData: `vote:n:${vid}`,
      groupId: "GRP_TEST_01",
      senderId: "USER_A",
      isOwner: false,
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", eventId: "evt_flip" },
      onAck: async (c) => acks.push(c),
    });
    assert.equal(flipRes.ackCode, 3);

    // Non-admin cancel attempt -> ACK 5
    const cancelDenied = await voteMgr.handleVoteCallback({
      rawData: `vote:x:${vid}`,
      groupId: "GRP_TEST_01",
      senderId: "USER_STRANGER",
      isOwner: false,
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", eventId: "evt_x" },
      onAck: async (c) => acks.push(c),
    });
    assert.equal(cancelDenied.ackCode, 5);

    // Concurrent winning votes from USER_B and USER_C -> mute executed ONLY ONCE
    const [rB, rC] = await Promise.all([
      voteMgr.handleVoteCallback({
        rawData: `vote:y:${vid}`,
        groupId: "GRP_TEST_01",
        senderId: "USER_B",
        isOwner: false,
        replyTarget: { scope: "group", targetId: "GRP_TEST_01", eventId: "evt_b" },
        onAck: async (c) => acks.push(c),
      }),
      voteMgr.handleVoteCallback({
        rawData: `vote:y:${vid}`,
        groupId: "GRP_TEST_01",
        senderId: "USER_C",
        isOwner: false,
        replyTarget: { scope: "group", targetId: "GRP_TEST_01", eventId: "evt_c" },
        onAck: async (c) => acks.push(c),
      }),
    ]);
    assert.equal(mutes.length, 1);
    assert.equal(mutes[0].uid, "USER_TARGET");
    assert.equal(mutes[0].opts.durationSec, 90);
    assert.ok(rB.acked || rC.acked);
    assert.equal(voteMgr.getActiveVoteCount(), 0);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV4: createBotApp 3-layer ingestion captures throttled messages, allows unmentioned /vote only, upgrades history archive", async () => {
  const tmpDir = await makeTempDir("agy-gov4-");
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");
  const { bot, calls } = makeFakeBot();

  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "test_secret_not_real",
      BOT_NAME: "BotTest",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: wsDir,
      SESSION_SCOPE: "channel",
      ALLOWED_GROUPS: "GRP_TEST_01",
      OWNER_OPENIDS: "OWNER_TEST_01",
      C2C_LLM_MODE: "owner",
      SANDBOX_PREFLIGHT: "0",
      INTERACTION_ENABLED: "1",
      QQ_MARKDOWN_SUPPORT: "1",
      GROUP_VOTE_ENABLED: "1",
      GROUP_VOTE_ALLOW_UNMENTIONED_CMD: "1",
      INBOUND_MIN_INTERVAL_SEC: "60",
      INBOUND_MAX_PER_HOUR: "20",
      MCP_HOST: "127.0.0.1",
    },
    mcpPort: 0,
    bot,
    spawnAgyProcess: () => {
      throw new Error("LLM should not run in this unit test");
    },
    logger: { log() {}, warn() {}, error() {} },
  });

  try {
    // 1. Unmentioned /reset must STILL be ignored
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_TEST_01",
      senderId: "OWNER_TEST_01",
      messageId: "m_reset_nomention",
      msgIdx: "REF_RESET",
      content: "/reset",
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_reset_nomention" },
      raw: { author: { member_openid: "OWNER_TEST_01", member_role: "owner" } },
    });
    assert.equal(calls.text.length, 0);

    // 2. Unmentioned /vote on from real group admin succeeds
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_TEST_01",
      senderId: "ADMIN_01",
      messageId: "m_vote_on",
      msgIdx: "REF_VOTE_ON",
      content: "/vote on",
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_vote_on" },
      raw: { author: { member_openid: "ADMIN_01", member_role: "admin" } },
    });
    assert.match(calls.text.at(-1).text, /已开启本群风纪投票/);

    // 3. First @ mention consumes inboundLimiter slot; second @ spam gets throttled
    //    BUT connector layer MUST capture the throttled message for moderation & archive!
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      groupOpenid: "GRP_TEST_01",
      senderId: "SPAMMER_01",
      messageId: "m_spam_1",
      msgIdx: "REF_SPAM_1",
      content: "<@!BOT> 正常第一次",
      mentions: [{ is_you: true }],
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_spam_1" },
      raw: { author: { member_openid: "SPAMMER_01", member_role: "member" } },
    });
    const queueBeforeSpam2 = app.pendingQueue.length;
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      groupOpenid: "GRP_TEST_01",
      senderId: "SPAMMER_01",
      messageId: "m_spam_2",
      msgIdx: "REF_SPAM_2",
      content: "<@!BOT> 限流刷屏脏话",
      mentions: [{ is_you: true }],
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_spam_2" },
      raw: { author: { member_openid: "SPAMMER_01", member_role: "member" } },
    });
    assert.equal(app.pendingQueue.length, queueBeforeSpam2); // Did NOT wake LLM
    const ring = app.modRingByChat.get("group:GRP_TEST_01") || [];
    const throttledHit = ring.find((x) => x.messageId === "m_spam_2");
    assert.ok(throttledHit, "throttled message must stay in connector modRing");
    assert.equal(throttledHit.tag, "throttled");
    assert.equal(throttledHit.senderOpenId, "SPAMMER_01");

    // 4. Member quotes the throttled spam message and opens /vote recall (unmentioned!)
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_TEST_01",
      senderId: "VOTER_01",
      messageId: "m_vote_recall",
      msgIdx: "REF_VOTE_RECALL",
      refMsgIdx: "REF_SPAM_2",
      content: "/vote recall",
      replyTarget: { scope: "group", targetId: "GRP_TEST_01", msgId: "m_vote_recall" },
      raw: { author: { member_openid: "VOTER_01", member_role: "member" } },
    });
    assert.equal(app.groupVoteManager.getActiveVoteCount(), 1);
    const mdVote = calls.md.at(-1).content;
    const vid = mdVote.match(/#(v[a-z0-9]+)/i)[1];

    // 5. INTERACTION_CREATE button click passes recall vote -> calls bot.recallMessage on m_spam_2
    await app.handleInteractionEvent(
      { eventId: "INTERACTION_CREATE:evt_vote_2" },
      {
        id: "evt_vote_2",
        type: 11,
        scene: "group",
        chat_type: 1,
        group_openid: "GRP_TEST_01",
        group_member_openid: "VOTER_02",
        data: { resolved: { button_data: `vote:y:${vid}` } },
      }
    );
    assert.ok(calls.ack.some((a) => a.id === "evt_vote_2" && a.code === 0));
    assert.ok(calls.recall.some((r) => r.mid === "m_spam_2"));

    // 6. Lifecycle events update role tracker permissions & log scope change without error
    await app.handleLifecycleRawEvent({
      eventType: "GROUP_MEMBER_ROLE_CHANGE",
      data: {
        group_openid: "GRP_TEST_01",
        member_openid: "BOT_SELF_01",
        member_role: "admin",
        admin_permissions: [{ permission: "recall_others_message", group_authorized: true }],
      },
    });
    assert.equal(app.groupRoleTracker.getBotStatus("GRP_TEST_01").botPermissions.recall_others_message, true);
    await app.handleLifecycleRawEvent({
      eventType: "GROUP_BOT_RECV_SCOPE_CHANGE",
      data: {
        group_openid: "GRP_TEST_01",
        previous_recv_msg_setting: "only_mention",
        recv_msg_setting: "all",
      },
    });

    // 7. Archive lookup returns throttled & command records WITHOUT leaking senderOpenId
    const archived = await app.readHistoryArchive("group:GRP_TEST_01", { limit: 20, query: "刷屏脏话" });
    assert.ok(archived.length >= 1);
    assert.equal(archived[0].tag, "throttled");
    assert.equal(archived[0].messageId, "m_spam_2");
    assert.equal(archived[0].senderOpenId, undefined);

    const archivedNoCmd = await app.readHistoryArchive("group:GRP_TEST_01", {
      limit: 20,
      includeCommands: false,
      includeThrottled: false,
    });
    assert.ok(archivedNoCmd.every((x) => x.tag !== "cmd" && x.tag !== "throttled"));

    // 8. End-to-end MCP qq_get_recent_messages (default source="auto", limit=12) MUST see cmd & throttled!
    const turnId = "turn_gov4_test";
    app.activeTurns.set(turnId, {
      id: turnId,
      defaultChatKey: "group:GRP_TEST_01",
      channels: new Map([["group:GRP_TEST_01", { kind: "group", groupId: "GRP_TEST_01", replyTarget: { scope: "group", targetId: "GRP_TEST_01" } }]]),
      allowedTools: new Set(["qq_get_recent_messages"]),
      hasOwner: false,
      sentIds: [],
      sentCount: 0,
    });
    try {
      const mcpResp = await fetch(app.mcpUrl, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${app.mcpAuthToken}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "qq_get_recent_messages", arguments: { turn_id: turnId } },
        }),
      });
      assert.equal(mcpResp.status, 200);
      const rawBody = await mcpResp.text();
      const jsonLine = rawBody.startsWith("data:") || rawBody.includes("\ndata:")
        ? rawBody.split(/\r?\n/).find((l) => l.startsWith("data:")).slice(5).trim()
        : rawBody;
      const j = JSON.parse(jsonLine);
      const payload = JSON.parse(j.result.content[0].text);
      assert.equal(payload.source, "archive");
      assert.equal(payload.untrusted_data, true);
      assert.ok(payload.messages.some((m) => m.tag === "throttled"));
      assert.ok(payload.messages.some((m) => m.tag === "cmd"));
    } finally {
      app.activeTurns.delete(turnId);
    }

    // 9. GROUP_DEL_ROBOT clears connector modRingByChat for that group
    await app.handleLifecycleRawEvent({
      eventType: "GROUP_DEL_ROBOT",
      data: { group_openid: "GRP_TEST_01" },
    });
    assert.equal(app.modRingByChat.has("group:GRP_TEST_01"), false);
  } finally {
    await app.shutdown();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV5: uppercase vote:Y/N, expired admin cache TTL, /vote off abort, 429 short-circuit, and executing exception cleanup", async () => {
  assert.throws(
    () => buildSafeInlineKeyboard([{ label: "伪造", callback_data: "VOTE:y:v1a" }]),
    /reserved for internal group-vote/
  );
  assert.equal(buildVoteInlineKeyboard("v1a").content.rows[0].buttons[2].action.permission.type, 2);

  const tmpDir = await makeTempDir("agy-gov5-");
  try {
    let nowMs = 1_700_000_000_000;
    const { bot, calls } = makeFakeBot();
    const roleTracker = createGroupRoleTracker({ stateFile: path.join(tmpDir, "roles.json") });
    // Cached admin from 15 minutes ago -> must NOT authorize vote:x: cancel
    roleTracker.observeMemberRole("GRP_5", "OLD_ADMIN", "admin", nowMs - 15 * 60 * 1000);
    // Human role event carrying admin_permissions must NOT overwrite bot permissions when botSelfOpenId differs
    roleTracker.handleRoleChangeEvent(
      { group_openid: "GRP_5", member_openid: "BOT_SELF", member_role: "admin", admin_permissions: [{ permission: "recall_others_message", group_authorized: true }] },
      { botSelfOpenId: "BOT_SELF", nowMs }
    );
    roleTracker.handleRoleChangeEvent(
      { group_openid: "GRP_5", member_openid: "HUMAN_1", member_role: "member", admin_permissions: [] },
      { botSelfOpenId: "BOT_SELF", nowMs }
    );
    assert.equal(roleTracker.getBotStatus("GRP_5").botPermissions.recall_others_message, true);

    let failRecallThrow = false;
    const voteMgr = createGroupVoteManager({
      enabled: true,
      markdownSupport: true,
      interactionEnabled: true,
      stateFile: path.join(tmpDir, "votes.json"),
      roleTracker,
      ownerOpenIds: new Set(["BOT_OWNER"]),
      bot,
      recallFn: async () => {
        if (failRecallThrow) throw new Error("boom");
        return { ok: true };
      },
      muteFn: async () => ({ ok: true }),
      nowFn: () => nowMs,
    });

    const mkMsg = (sender, role, mentions = []) => ({
      kind: "group",
      groupOpenid: "GRP_5",
      senderId: sender,
      replyTarget: { scope: "group", targetId: "GRP_5", msgId: "m1" },
      raw: { author: { member_openid: sender, member_role: role } },
      mentions,
    });

    await voteMgr.handleCommand({ rawText: "/vote on", chatKey: "group:GRP_5", groupId: "GRP_5", msg: mkMsg("ADM", "admin"), person: { id: "p1", name: "管理" }, primarySenderId: "ADM", isOwner: false });
    await voteMgr.handleCommand({ rawText: "/vote config protect-owner on", chatKey: "group:GRP_5", groupId: "GRP_5", msg: mkMsg("ADM", "admin"), person: { id: "p1", name: "管理" }, primarySenderId: "ADM", isOwner: false });

    // Owner target protection when protect-owner is enabled (even when role is member)
    await voteMgr.handleCommand({
      rawText: "/vote mute",
      chatKey: "group:GRP_5",
      groupId: "GRP_5",
      msg: mkMsg("U1", "member", [{ member_openid: "BOT_OWNER", nickname: "主人", member_role: "member", bot: false, is_you: false }]),
      person: { id: "p2", name: "甲" },
      primarySenderId: "U1",
      isOwner: false,
    });
    assert.equal(voteMgr.getActiveVoteCount(), 0);
    assert.match(calls.text.at(-1).text, /OWNER/);

    // 429 on initial sendVoteCard MUST short-circuit (no fallback amplification) and roll back vote + cooldown
    const origSendMd = bot.sendMarkdown;
    let md429Calls = 0;
    bot.sendMarkdown = async () => {
      md429Calls += 1;
      const err = new Error("rate limit");
      err.httpStatus = 429;
      throw err;
    };
    await voteMgr.handleCommand({
      rawText: "/vote mute",
      chatKey: "group:GRP_5",
      groupId: "GRP_5",
      msg: mkMsg("U1", "member", [{ member_openid: "TGT_1", nickname: "目标", member_role: "member", bot: false, is_you: false }]),
      person: { id: "p2", name: "甲" },
      primarySenderId: "U1",
      isOwner: false,
    });
    assert.equal(md429Calls, 1);
    assert.equal(voteMgr.getActiveVoteCount(), 0);
    bot.sendMarkdown = origSendMd;

    // Now start recall vote (cooldown was rolled back so U1 can retry immediately!)
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_5",
      groupId: "GRP_5",
      msg: mkMsg("U1", "member"),
      person: { id: "p2", name: "甲" },
      primarySenderId: "U1",
      isOwner: false,
      quotedModEntry: { messageId: "MSG_OK", senderOpenId: "TGT_1", senderName: "目标", memberRole: "member", text: "测试", ts: nowMs - 10_000 },
    });
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    const vid = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];

    // Expired cached admin cannot cancel via vote:x:
    const denyOld = await voteMgr.handleVoteCallback({ rawData: `vote:x:${vid}`, groupId: "GRP_5", senderId: "OLD_ADMIN", isOwner: false, replyTarget: mkMsg("OLD_ADMIN", "member").replyTarget });
    assert.equal(denyOld.ackCode, 5);
    assert.equal(voteMgr.getActiveVoteCount(), 1);

    // Uppercase vote:N: casts a NO vote (NOT cancel!), bringing net votes to 1 - 1 = 0
    const upperNo = await voteMgr.handleVoteCallback({ rawData: `vote:N:${vid.toUpperCase()}`, groupId: "GRP_5", senderId: "U2", isOwner: false, replyTarget: mkMsg("U2", "member").replyTarget });
    assert.equal(upperNo.ackCode, 0);
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    // A single YES vote (2 - 1 = 1 < 2) must NOT pass when opposed!
    await voteMgr.handleVoteCallback({ rawData: `vote:Y:${vid.toUpperCase()}`, groupId: "GRP_5", senderId: "U5", isOwner: false, replyTarget: mkMsg("U5", "member").replyTarget });
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    // Second additional YES vote reaches net 3 - 1 = 2 >= 2 -> passes!
    await voteMgr.handleVoteCallback({ rawData: `vote:Y:${vid.toUpperCase()}`, groupId: "GRP_5", senderId: "U6", isOwner: false, replyTarget: mkMsg("U6", "member").replyTarget });
    assert.equal(voteMgr.getActiveVoteCount(), 0);
    // Start another vote for /vote off abort check
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_5",
      groupId: "GRP_5",
      msg: mkMsg("U7", "member"),
      person: { id: "p7", name: "丁" },
      primarySenderId: "U7",
      isOwner: false,
      quotedModEntry: { messageId: "MSG_OK2", senderOpenId: "TGT_1", senderName: "目标", memberRole: "member", text: "测试2", ts: nowMs - 8_000 },
    });
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    // Verify mobile QQ safe Markdown bold (colon outside **)
    assert.ok(calls.md.at(-1).content.includes("- **目标**："));
    assert.ok(!calls.md.at(-1).content.includes("**目标：**"));

    // /vote off immediately aborts open vote
    await voteMgr.handleCommand({ rawText: "/vote off", chatKey: "group:GRP_5", groupId: "GRP_5", msg: mkMsg("ADM", "admin"), person: { id: "p1", name: "管理" }, primarySenderId: "ADM", isOwner: false });
    assert.equal(voteMgr.getActiveVoteCount(), 0);

    // Exception inside executePassedVote cleans up activeVotes (never stuck in executing)
    await voteMgr.handleCommand({ rawText: "/vote on", chatKey: "group:GRP_5", groupId: "GRP_5", msg: mkMsg("ADM", "admin"), person: { id: "p1", name: "管理" }, primarySenderId: "ADM", isOwner: false });
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_5",
      groupId: "GRP_5",
      msg: mkMsg("U3", "member"),
      person: { id: "p3", name: "丙" },
      primarySenderId: "U3",
      isOwner: false,
      quotedModEntry: { messageId: "MSG_THROW", senderOpenId: "TGT_1", senderName: "目标", memberRole: "member", text: "异常", ts: nowMs - 5_000 },
    });
    const vid2 = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    failRecallThrow = true;
    await voteMgr.handleVoteCallback({ rawData: `vote:Y:${vid2.toUpperCase()}`, groupId: "GRP_5", senderId: "U4", isOwner: false, replyTarget: mkMsg("U4", "member").replyTarget });
    assert.equal(voteMgr.getActiveVoteCount(), 0);

    // syncPanelIdempotent rejects target_type mismatch & adds specific targets on update
    bot.api.get = async () => ({ records: [{ panel_id: "p_spec", target_type: "specific", version: 1, panel: { remark: "r1" } }], is_end: true, next_cursor: "" });
    await assert.rejects(
      () => syncPanelIdempotent(bot.api, { scope: "group", targetType: "all", items: [{ type: "command", name: "/sts", desc: "查卡" }], remark: "r1" }),
      /target_type=specific/
    );
    await syncPanelIdempotent(bot.api, { scope: "group", targetType: "specific", groupOpenIds: ["GRP_NEW_01"], items: [{ type: "command", name: "/sts", desc: "查卡" }], remark: "r1" });
    assert.ok(calls.apiPut.some((c) => c.p === "/v2/panels/p_spec/target" && c.body.op === "add"));
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV6: single start card kept (not recalled), zero mid-vote replacement cards, final report lists order/times, anon falls back to type:1", async () => {
  const tmpDir = await makeTempDir("agy-gov6-");
  try {
    let nowMs = 1_700_000_000_000;
    const { bot, calls } = makeFakeBot();
    const recalledMids = [];
    const roleTracker = createGroupRoleTracker({ stateFile: path.join(tmpDir, "roles.json") });
    const nameMap = { INIT_1: "发起人甲", VOTER_B: "群友乙", VOTER_C: "群友丙" };
    const voteMgr = createGroupVoteManager({
      enabled: true,
      markdownSupport: true,
      interactionEnabled: true,
      stateFile: path.join(tmpDir, "votes.json"),
      roleTracker,
      bot,
      refreshDebounceMs: 0,
      resolveDisplayName: (_ck, uid) => nameMap[uid] || "",
      recallFn: async (_b, _g, mid) => {
        recalledMids.push(mid);
        return { ok: true };
      },
      muteFn: async () => ({ ok: true }),
      nowFn: () => nowMs,
    });
    const mkMsg = (sender, role, mentions = []) => ({
      kind: "group",
      groupOpenid: "GRP_6",
      senderId: sender,
      replyTarget: { scope: "group", targetId: "GRP_6", msgId: "m1" },
      raw: { author: { member_openid: sender, member_role: role } },
      mentions,
    });

    await voteMgr.handleCommand({ rawText: "/vote on", chatKey: "group:GRP_6", groupId: "GRP_6", msg: mkMsg("ADMIN_6", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_6", isOwner: false });
    assert.equal(voteMgr.getGroupConfig("GRP_6").muteVoteDurationSec, 110);
    // Reject > 118s or < 30s
    await voteMgr.handleCommand({ rawText: "/vote config vote-sec 180", chatKey: "group:GRP_6", groupId: "GRP_6", msg: mkMsg("ADMIN_6", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_6", isOwner: false });
    assert.equal(voteMgr.getGroupConfig("GRP_6").muteVoteDurationSec, 110);
    await voteMgr.handleCommand({ rawText: "/vote config vote-sec 118", chatKey: "group:GRP_6", groupId: "GRP_6", msg: mkMsg("ADMIN_6", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_6", isOwner: false });
    assert.equal(voteMgr.getGroupConfig("GRP_6").muteVoteDurationSec, 118);

    // Real-name report (default anonymous=false) -> trigger message is NOT recalled
    const realNameMsg = { ...mkMsg("INIT_1", "member", [{ member_openid: "TGT_6", nickname: "倒霉蛋", member_role: "member", bot: false, is_you: false }]), messageId: "ROBOT1.0_real_trig!!" };
    await voteMgr.handleCommand({
      rawText: "/vote mute 30s",
      chatKey: "group:GRP_6",
      groupId: "GRP_6",
      msg: realNameMsg,
      person: { id: "p1", name: "发起人甲" },
      primarySenderId: "INIT_1",
      isOwner: false,
    });
    assert.ok(!recalledMids.includes("ROBOT1.0_real_trig!!"), "non-anonymous trigger message must not be recalled");
    const vid1 = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    const card1Id = calls.md.at(-1).id;
    assert.equal(calls.md.at(-1).opts.keyboard.content.rows[0].buttons[0].action.type, 2);
    assert.equal(calls.md.at(-1).opts.keyboard.content.rows[0].buttons[0].action.reply, true);
    assert.equal(calls.md.at(-1).opts.keyboard.content.rows[0].buttons[0].action.enter, true);
    const mdStartCount = calls.md.length;
    nowMs += 4000;
    await voteMgr.handleVoteCallback({ rawData: `vote:n:${vid1}`, groupId: "GRP_6", senderId: "VOTER_B", isOwner: false, replyTarget: mkMsg("VOTER_B", "member").replyTarget });
    assert.equal(calls.md.length, mdStartCount, "no replacement process card should be sent on vote");
    nowMs += 4000;
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid1}`, groupId: "GRP_6", senderId: "VOTER_C", isOwner: false, replyTarget: mkMsg("VOTER_C", "member").replyTarget });
    nowMs += 1000;
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid1}`, groupId: "GRP_6", senderId: "VOTER_D", isOwner: false, replyTarget: mkMsg("VOTER_D", "member").replyTarget });
    // Now net = 3 - 1 = 2 < 3; one more YES passes (4 - 1 = 3 >= 3)
    nowMs += 1000;
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid1}`, groupId: "GRP_6", senderId: "VOTER_E", isOwner: false, replyTarget: mkMsg("VOTER_E", "member").replyTarget });

    assert.equal(calls.md.length, mdStartCount + 1, "bot must send strictly 1 start card + 1 final report");
    assert.ok(!recalledMids.includes(card1Id), "start card must be kept (not recalled)");
    const report1 = calls.md.at(-1).content;
    assert.ok(report1.includes("【群风纪投票报告"));
    assert.ok(report1.includes("发起人甲"));
    assert.ok(report1.includes("群友乙"));
    assert.ok(report1.includes("群友丙"));
    assert.ok(report1.includes("投票顺序"));

    // Anonymous report toggle
    await voteMgr.handleCommand({ rawText: "/vote config anon on", chatKey: "group:GRP_6", groupId: "GRP_6", msg: mkMsg("ADMIN_6", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_6", isOwner: false });
    assert.equal(voteMgr.getGroupConfig("GRP_6").anonymous, true);
    nowMs += 65_000;
    const anonMuteMsg = { ...mkMsg("INIT_1", "member", [{ member_openid: "TGT_6", nickname: "倒霉蛋", member_role: "member", bot: false, is_you: false }]), messageId: "ROBOT1.0_anon_mute_trig!!" };
    await voteMgr.handleCommand({
      rawText: "/vote mute 30s",
      chatKey: "group:GRP_6",
      groupId: "GRP_6",
      msg: anonMuteMsg,
      person: { id: "p1", name: "发起人甲" },
      primarySenderId: "INIT_1",
      isOwner: false,
    });
    const vid2 = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    assert.ok(recalledMids.includes("ROBOT1.0_anon_mute_trig!!"), "anonymous /vote mute must recall trigger message after sending vote card");
    assert.equal(calls.md.at(-1).opts.keyboard.content.rows[0].buttons[0].action.type, 1, "anonymous mode must fall back to silent type:1 buttons");
    const cancelRes = await voteMgr.handleVoteCallback({ rawData: `vote:x:${vid2}`, groupId: "GRP_6", senderId: "ADMIN_6", isOwner: false, replyTarget: mkMsg("ADMIN_6", "admin").replyTarget });
    const report2 = calls.md.at(-1).content;
    assert.equal(cancelRes.ackCode, 0, `cancel failed: ${JSON.stringify(cancelRes)}`);
    assert.ok(report2.includes("匿名"), `report2 was: ${report2}`);
    assert.ok(!report2.includes("发起人甲"));
    assert.ok(report2.includes("投票人 #1"));

    // Anonymous /vote recall also recalls trigger message (but not target message prematurely)
    nowMs += 65_000;
    const anonRecallMsg = { ...mkMsg("INIT_1", "member"), messageId: "ROBOT1.0_anon_recall_trig!!" };
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_6",
      groupId: "GRP_6",
      msg: anonRecallMsg,
      person: { id: "p1", name: "发起人甲" },
      primarySenderId: "INIT_1",
      isOwner: false,
      quotedModEntry: { messageId: "ROBOT1.0_target_6!!", senderOpenId: "TGT_6", senderName: "倒霉蛋", memberRole: "member", text: "违规", ts: nowMs - 5_000 },
    });
    assert.ok(recalledMids.includes("ROBOT1.0_anon_recall_trig!!"), "anonymous /vote recall must recall trigger message");
    assert.ok(!recalledMids.includes("ROBOT1.0_target_6!!"), "target message must not be recalled until vote passes");
    voteMgr.clearAllTimers();
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV7: hybrid rolling 110s deadline + 10m hard cap, 112s fixed recall cutoff, refresh debounce, >8 fold, target self-vote", async () => {
  const tmpDir = await makeTempDir("agy-gov7-");
  try {
    let nowMs = 1_700_000_000_000;
    const { bot, calls } = makeFakeBot();
    const roleTracker = createGroupRoleTracker({ stateFile: path.join(tmpDir, "roles.json") });
    const voteMgr = createGroupVoteManager({
      enabled: true,
      markdownSupport: true,
      interactionEnabled: true,
      stateFile: path.join(tmpDir, "votes.json"),
      roleTracker,
      bot,
      refreshDebounceMs: 40,
      recallFn: async () => ({ ok: true }),
      muteFn: async () => ({ ok: true }),
      nowFn: () => nowMs,
    });
    const mkMsg = (sender, role, mentions = []) => ({
      kind: "group",
      groupOpenid: "GRP_7",
      senderId: sender,
      replyTarget: { scope: "group", targetId: "GRP_7", msgId: "m1" },
      raw: { author: { member_openid: sender, member_role: role } },
      mentions,
    });

    await voteMgr.handleCommand({ rawText: "/vote on", chatKey: "group:GRP_7", groupId: "GRP_7", msg: mkMsg("ADMIN_7", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_7", isOwner: false });
    await voteMgr.handleCommand({ rawText: "/vote config mute-votes 6", chatKey: "group:GRP_7", groupId: "GRP_7", msg: mkMsg("ADMIN_7", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_7", isOwner: false });

    // Recall vote rejects when < 15s left before fixed 112s cutoff (e.g., msg age 100s -> 12s left)
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_7",
      groupId: "GRP_7",
      msg: mkMsg("INIT_R", "member"),
      person: { id: "pr", name: "甲" },
      primarySenderId: "INIT_R",
      isOwner: false,
      quotedModEntry: { messageId: "MSG_OLD100", senderOpenId: "TGT_7", senderName: "目标", memberRole: "member", text: "老消息", ts: nowMs - 100_000 },
    });
    assert.equal(voteMgr.getActiveVoteCount(), 0);
    assert.match(calls.text.at(-1).text, /1 分 52 秒/);

    // Mute vote uses rolling 110s deadline + 10m hard cap
    const t0 = nowMs;
    await voteMgr.handleCommand({
      rawText: "/vote mute 30s",
      chatKey: "group:GRP_7",
      groupId: "GRP_7",
      msg: mkMsg("INIT_7", "member", [{ member_openid: "TGT_7", nickname: "被投人", member_role: "member", bot: false, is_you: false }]),
      person: { id: "p1", name: "发起甲" },
      primarySenderId: "INIT_7",
      isOwner: false,
    });
    const vid = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    const mdBeforeBurst = calls.md.length;

    // Target is allowed to vote against self
    const selfNo = await voteMgr.handleVoteCallback({ rawData: `vote:n:${vid}`, groupId: "GRP_7", senderId: "TGT_7", isOwner: false, replyTarget: mkMsg("TGT_7", "member").replyTarget });
    assert.equal(selfNo.ackCode, 0);

    // Burst 7 more votes -> zero mid-vote replacement cards, rolling deadline clamped to 10m hard cap
    const burst = [
      ["V_01", "y"], ["V_02", "n"], ["V_03", "y"], ["V_04", "n"],
      ["V_05", "y"], ["V_06", "n"], ["V_07", "n"],
    ];
    for (const [uid, choice] of burst) {
      nowMs += 80_000; // also test rolling reset clamped by 10m hard cap (9 * 80s > 600s)
      await voteMgr.handleVoteCallback({ rawData: `vote:${choice}:${vid}`, groupId: "GRP_7", senderId: uid, isOwner: false, replyTarget: mkMsg(uid, "member").replyTarget });
    }
    assert.equal(calls.md.length, mdBeforeBurst, "no mid-vote replacement cards during burst");
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(calls.md.length, mdBeforeBurst, "still no replacement card after debounce window");
    // Verify total hard cap = 600s from t0 (nowMs is t0 + 560s -> /vote list must show 剩余 40s, NOT 110s)
    await voteMgr.handleCommand({ rawText: "/vote list", chatKey: "group:GRP_7", groupId: "GRP_7", msg: mkMsg("ADMIN_7", "admin"), person: { id: "p0", name: "管理" }, primarySenderId: "ADMIN_7", isOwner: false });
    assert.ok(calls.text.at(-1).text.includes("剩余 40s"), `expected hard-cap remaining 40s in /vote list, got:\n${calls.text.at(-1).text}`);
    const cancelRes = await voteMgr.handleVoteCallback({ rawData: `vote:x:${vid}`, groupId: "GRP_7", senderId: "ADMIN_7", isOwner: false, replyTarget: mkMsg("ADMIN_7", "admin").replyTarget });
    assert.equal(cancelRes.ackCode, 0);
    assert.equal(calls.md.length, mdBeforeBurst + 1, "strictly 1 start card + 1 final report");
    // Final report MUST keep full timeline (unfolded, 9 entries)
    const finalReport = calls.md.at(-1).content;
    assert.ok(!finalReport.includes("已折叠"));
    assert.ok(finalReport.includes("1. "));
    assert.ok(finalReport.includes("9. "));
    voteMgr.clearAllTimers();
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV8: qq_send_text uses plain msg_type=0 unless markdown syntax, explicit markdown:true, or buttons present", async () => {
  const tmpDir = await makeTempDir("agy-gov8-");
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");
  const { bot, calls } = makeFakeBot();
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "test_secret_not_real",
      BOT_NAME: "BotTest",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: wsDir,
      SESSION_SCOPE: "channel",
      ALLOWED_GROUPS: "GRP_TEST_08",
      OWNER_OPENIDS: "OWNER_TEST_08",
      C2C_LLM_MODE: "owner",
      SANDBOX_PREFLIGHT: "0",
      INTERACTION_ENABLED: "1",
      QQ_MARKDOWN_SUPPORT: "1",
      MCP_HOST: "127.0.0.1",
    },
    mcpPort: 0,
    bot,
    spawnAgyProcess: () => { throw new Error("LLM disabled in test"); },
    logger: { log() {}, warn() {}, error() {} },
  });
  const turnId = "turn_gov8_md";
  app.activeTurns.set(turnId, {
    id: turnId,
    defaultChatKey: "group:GRP_TEST_08",
    channels: new Map([
      ["group:GRP_TEST_08", { kind: "group", groupId: "GRP_TEST_08", replyTarget: { scope: "group", targetId: "GRP_TEST_08", msgId: "m_cmd" } }],
      ["group:GRP_TEST_08B", { kind: "group", groupId: "GRP_TEST_08B", replyTarget: { scope: "group", targetId: "GRP_TEST_08B", msgId: "m_cmd2" } }],
    ]),
    allowedTools: new Set(["qq_send_text"]),
    allowOutboundSend: true,
    allowSend: true,
    hasOwner: false,
    sentIds: [],
    sentCount: 0,
  });
  const callSend = async (args) => {
    const r = await fetch(app.mcpUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${app.mcpAuthToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "qq_send_text", arguments: { turn_id: turnId, ...args } },
      }),
    });
    const raw = await r.text();
    const line = raw.startsWith("data:") || raw.includes("\ndata:")
      ? raw.split(/\r?\n/).find((l) => l.startsWith("data:")).slice(5).trim()
      : raw;
    return JSON.parse(JSON.parse(line).result.content[0].text);
  };
  try {
    const rPlain = await callSend({ text: "你好呀，今天真冷，-1 度" });
    assert.equal(rPlain.markdown, false, `rPlain=${JSON.stringify(rPlain)}`);
    assert.equal(calls.text.length, 1);
    assert.equal(calls.md.length, 0);

    const rBold = await callSend({ text: "这是**加粗**内容" });
    assert.equal(rBold.markdown, true);
    assert.equal(calls.md.length, 1);

    const rForcePlain = await callSend({ text: "强制纯文本 **不渲染**", markdown: false });
    assert.equal(rForcePlain.markdown, false);
    assert.equal(calls.text.length, 2);

    const rBtn = await callSend({ chat: "group:GRP_TEST_08B", text: "带按钮", buttons: [{ label: "看状态", action_type: "callback", callback_data: "cmd:/status" }] });
    assert.equal(rBtn.markdown, true, `rBtn=${JSON.stringify(rBtn)}`);
    assert.equal(calls.md.length, 2);
  } finally {
    app.activeTurns.delete(turnId);
    await app.shutdown();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV9: qq_usage_report enforces OWNER-only fail-closed gate and sends rendered image", async () => {
  const tmpDir = await makeTempDir("agy-gov9-");
  const dataDir = path.join(tmpDir, "data");
  const wsDir = path.join(tmpDir, "ws");
  fs.mkdirSync(wsDir, { recursive: true });
  const fakePng = path.join(wsDir, "usage.png");
  fs.writeFileSync(fakePng, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]));
  const { bot } = makeFakeBot();
  const imgCalls = [];
  bot.sendImage = async (target, file, opts) => {
    imgCalls.push({ target, file, opts });
    return { id: "img_usage_1", ext_info: { ref_idx: "REF_U1" } };
  };
  let reportCalls = 0;
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "test_secret_not_real",
      BOT_NAME: "BotTest",
      BOT_DATA_DIR: dataDir,
      BOT_WORKSPACE_DIR: wsDir,
      SESSION_SCOPE: "channel",
      ALLOWED_GROUPS: "GRP_TEST_09",
      OWNER_OPENIDS: "OWNER_TEST_09",
      C2C_LLM_MODE: "owner",
      SANDBOX_PREFLIGHT: "0",
      MCP_HOST: "127.0.0.1",
    },
    mcpPort: 0,
    bot,
    getUsageReport: async ({ range }) => {
      reportCalls += 1;
      return { ok: true, bot: "main", range, image_path: fakePng, kpi: { calls: 12, cost_usd: 1.23 } };
    },
    spawnAgyProcess: () => { throw new Error("LLM disabled"); },
    logger: { log() {}, warn() {}, error() {} },
  });
  const callTool = async (turnId, args) => {
    const r = await fetch(app.mcpUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${app.mcpAuthToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "qq_usage_report", arguments: { turn_id: turnId, ...args } },
      }),
    });
    const raw = await r.text();
    const line = raw.startsWith("data:") || raw.includes("\ndata:")
      ? raw.split(/\r?\n/).find((l) => l.startsWith("data:")).slice(5).trim()
      : raw;
    return JSON.parse(JSON.parse(line).result.content[0].text);
  };
  try {
    app.activeTurns.set("t_non_owner", {
      id: "t_non_owner",
      defaultChatKey: "group:GRP_TEST_09",
      channels: new Map([["group:GRP_TEST_09", { kind: "group", groupId: "GRP_TEST_09", replyTarget: { scope: "group", targetId: "GRP_TEST_09", msgId: "m1" } }]]),
      allowedTools: new Set(["qq_usage_report"]),
      allowOutboundSend: true,
      allowSend: true,
      hasOwner: false,
      sentIds: [],
      sentCount: 0,
    });
    const denied = await callTool("t_non_owner", { range: "7d" });
    assert.equal(denied.ok, false);
    assert.match(denied.error, /OWNER/);
    assert.equal(reportCalls, 0);

    app.activeTurns.set("t_owner", {
      id: "t_owner",
      defaultChatKey: "group:GRP_TEST_09",
      channels: new Map([["group:GRP_TEST_09", { kind: "group", groupId: "GRP_TEST_09", replyTarget: { scope: "group", targetId: "GRP_TEST_09", msgId: "m2" } }]]),
      allowedTools: new Set(["qq_usage_report"]),
      allowOutboundSend: true,
      allowSend: true,
      hasOwner: true,
      sentIds: [],
      sentCount: 0,
    });
    const okRes = await callTool("t_owner", { range: "7d", send_image: true });
    assert.equal(okRes.ok, true, `okRes=${JSON.stringify(okRes)}`);
    assert.equal(okRes.sent_image, true);
    assert.equal(reportCalls, 1);
    assert.equal(imgCalls.length, 1);
    assert.equal(imgCalls[0].file.localPath, fakePng);
  } finally {
    app.activeTurns.delete("t_non_owner");
    app.activeTurns.delete("t_owner");
    await app.shutdown();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV10: real QQ ROBOT1.0_...!! (>128 chars) message IDs pass validation, recall brake prevents spam, protectOwner defaults off, stale 180s clamped", async () => {
  const realMid1 = "ROBOT1.0_q8X7gFSXEvKTsek2jWtzBdx2zlIuP28Vh-NXYC.gLSEYPRUpGTxoAmNxpfouiO4p7N4KETtQzYFNNfD-i1kGvg_extra_padding_to_exceed_128_chars_now!!";
  const realMid2 = "ROBOT1.0_QM.CUWX.nGV1ezoWKRKyBJNwq78Bs17zRC4-5Sfp7SWHpjtuoGi5TX11RzUdlAeY-P2wlL82vZnhgRLAHzEC0A_extra_padding_to_exceed_128_chars_two!";
  assert.ok(realMid1.length > 128);
  assert.equal(isSafeMessageId(realMid1), true);
  assert.equal(isSafeMessageId(realMid2), true);
  assert.equal(isSafeMessageId("ROBOT1.0_bad/../id!!"), false);
  assert.equal(isSafeMessageId("ROBOT1.0_bad?x=1!"), false);
  assert.equal(isSafeMessageId("ROBOT1.0_bad%21"), false);

  const tmpDir = await makeTempDir("agy-gov10-");
  const votesPath = path.join(tmpDir, "votes.json");
  // Seed stale muteVoteDurationSec: 180 to verify clamp <= 118
  fs.writeFileSync(votesPath, JSON.stringify({
    version: 1,
    groups: { GRP_10: { enabled: true, muteVoteDurationSec: 180, muteThreshold: 5 } },
    seq: 1,
    auditLog: [],
  }));
  try {
    let nowMs = 1_700_000_000_000;
    let sendSeq = 0;
    const recalled = [];
    let failRecall = false;
    const { bot, calls } = makeFakeBot();
    bot.sendMarkdown = async (target, content, opts) => {
      sendSeq += 1;
      const id = sendSeq === 1 ? realMid1 : sendSeq === 2 ? realMid2 : `ROBOT1.0_CARD_${sendSeq}!!`;
      calls.md.push({ target, content, opts, id });
      return { id, ext_info: { ref_idx: `REF_${sendSeq}` } };
    };
    const voteMgr = createGroupVoteManager({
      enabled: true,
      markdownSupport: true,
      interactionEnabled: true,
      stateFile: votesPath,
      roleTracker: createGroupRoleTracker({ stateFile: path.join(tmpDir, "roles.json") }),
      ownerOpenIds: new Set(["BOT_OWNER_10"]),
      bot,
      refreshDebounceMs: 0,
      recallFn: async (_b, _g, mid) => {
        recalled.push(mid);
        if (failRecall) return { ok: false, reason: "forbidden", code: 40062003, message: "无权撤回" };
        return { ok: true };
      },
      muteFn: async () => ({ ok: true }),
      nowFn: () => nowMs,
    });
    assert.equal(voteMgr.getGroupConfig("GRP_10").protectOwner, false);
    assert.equal(voteMgr.getGroupConfig("GRP_10").muteVoteDurationSec, 118);

    const mkMsg = (sender, role, mentions = []) => ({
      kind: "group",
      groupOpenid: "GRP_10",
      senderId: sender,
      replyTarget: { scope: "group", targetId: "GRP_10", msgId: "m1" },
      raw: { author: { member_openid: sender, member_role: role } },
      mentions,
    });

    // Default protectOwner=false allows muting BOT_OWNER_10 (when member_role is member)
    await voteMgr.handleCommand({
      rawText: "/vote mute 30s",
      chatKey: "group:GRP_10",
      groupId: "GRP_10",
      msg: mkMsg("INIT_10", "member", [{ member_openid: "BOT_OWNER_10", nickname: "主人", member_role: "member", bot: false, is_you: false }]),
      person: { id: "p1", name: "甲" },
      primarySenderId: "INIT_10",
      isOwner: false,
    });
    assert.equal(voteMgr.getActiveVoteCount(), 1);
    const vid = calls.md.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];

    // Additional ballots send NO replacement cards and trigger NO card recalls
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid}`, groupId: "GRP_10", senderId: "VOTER_2", isOwner: false, replyTarget: mkMsg("VOTER_2", "member").replyTarget });
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid}`, groupId: "GRP_10", senderId: "VOTER_3", isOwner: false, replyTarget: mkMsg("VOTER_3", "member").replyTarget });
    await voteMgr.handleVoteCallback({ rawData: `vote:y:${vid}`, groupId: "GRP_10", senderId: "VOTER_4", isOwner: false, replyTarget: mkMsg("VOTER_4", "member").replyTarget });
    assert.equal(calls.md.length, 1, "start card only — zero mid-vote replacement cards");
    assert.equal(recalled.length, 0, "no process card recalls");

    // Quoted /vote recall accepts realMid1 (>128 chars + !!)
    await voteMgr.handleCommand({
      rawText: "/vote recall",
      chatKey: "group:GRP_10",
      groupId: "GRP_10",
      msg: mkMsg("INIT_R10", "member"),
      person: { id: "p2", name: "乙" },
      primarySenderId: "INIT_R10",
      isOwner: false,
      quotedModEntry: { messageId: realMid1, senderOpenId: "BOT_OWNER_10", senderName: "主人", memberRole: "member", text: "测试", ts: nowMs - 5_000 },
    });
    assert.equal(voteMgr.getActiveVoteCount(), 2);
    voteMgr.clearAllTimers();
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV11: dual GROUP_MESSAGE_CREATE + GROUP_AT_MESSAGE_CREATE events preserve alias msgIdx for /vote recall", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "qqbot-gov11-"));
  const sent = [];
  const bot = {
    async sendText(target, content) {
      sent.push({ target, content });
      return { id: `ROBOT1.0_gov11_${sent.length}!!` };
    },
    async sendMarkdown(target, content) {
      sent.push({ target, content, md: true });
      return { id: `ROBOT1.0_gov11_md_${sent.length}!!` };
    },
    async recallMessage() {
      return { ok: true };
    },
    on() {},
    start() {},
    stop() {},
  };
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "dummy-secret",
      BOT_DATA_DIR: path.join(tmpDir, "data"),
      BOT_WORKSPACE_DIR: path.join(tmpDir, "ws"),
      OWNER_OPENIDS: "OWNER_11",
      ALLOW_ALL_GROUPS: "1",
      GROUP_VOTE_ENABLED: "1",
      GROUP_VOTE_ALLOW_UNMENTIONED_CMD: "1",
      INBOUND_MIN_INTERVAL_SEC: "0",
      INBOUND_MAX_PER_HOUR: "200",
      SEND_PER_10S: "30",
      SEND_PER_MIN: "100",
      SANDBOX_PREFLIGHT: "0",
      MCP_HOST: "127.0.0.1",
    },
    mcpPort: 0,
    bot,
    spawnAgyProcess: () => { throw new Error("LLM disabled in GOV11"); },
    logger: { log() {}, warn() {}, error() {} },
  });
  try {
    // Enable vote in GRP_11
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      groupOpenid: "GRP_11",
      senderId: "OWNER_11",
      senderName: "Owner",
      mentionedBot: true,
      messageId: "ROBOT1.0_on_11!!",
      msgIdx: "REFIDX_ON_PRIMARY",
      content: "/vote on",
      replyTarget: { scope: "group", targetId: "GRP_11", msgId: "ROBOT1.0_on_11!!" },
      raw: { author: { member_openid: "OWNER_11", member_role: "owner" } },
    });
    // Target message arrives twice with same messageId but DIFFERENT msgIdx values (concurrently to catch resolvePerson race)
    await Promise.all([
      app.handleIncomingMessage({}, {
        kind: "group",
        rawEventType: "GROUP_MESSAGE_CREATE",
        groupOpenid: "GRP_11",
        senderId: "MEMBER_11",
        senderName: "Member",
        mentionedBot: true,
        messageId: "ROBOT1.0_dup_11!!",
        msgIdx: "REFIDX_DUP_FIRST",
        content: "<@!1000000000> hello",
        replyTarget: { scope: "group", targetId: "GRP_11", msgId: "ROBOT1.0_dup_11!!" },
        raw: { author: { member_openid: "MEMBER_11", member_role: "member" } },
      }),
      app.handleIncomingMessage({}, {
        kind: "group",
        rawEventType: "GROUP_AT_MESSAGE_CREATE",
        groupOpenid: "GRP_11",
        senderId: "MEMBER_11",
        senderName: "Member",
        mentionedBot: true,
        messageId: "ROBOT1.0_dup_11!!",
        msgIdx: "REFIDX_DUP_SECOND",
        content: "hello",
        replyTarget: { scope: "group", targetId: "GRP_11", msgId: "ROBOT1.0_dup_11!!" },
        raw: { author: { member_openid: "MEMBER_11", member_role: "member" } },
      }),
    ]);
    sent.length = 0;
    // Quote the SECOND (deduped) msgIdx when invoking /vote recall
    await app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_AT_MESSAGE_CREATE",
      groupOpenid: "GRP_11",
      senderId: "INIT_11",
      senderName: "Initiator",
      mentionedBot: true,
      messageId: "ROBOT1.0_recall_11!!",
      msgIdx: "REFIDX_RECALL_11",
      msgType: 103,
      refMsgIdx: "REFIDX_DUP_SECOND",
      msgElements: [{ message_type: 103, msg_idx: "REFIDX_DUP_SECOND", content: "hello" }],
      content: "/vote recall",
      replyTarget: { scope: "group", targetId: "GRP_11", msgId: "ROBOT1.0_recall_11!!" },
      raw: {
        author: { member_openid: "INIT_11", member_role: "member" },
        message_scene: { ext: ["ref_msg_idx=REFIDX_DUP_SECOND", "msg_idx=REFIDX_RECALL_11"] },
      },
    });
    assert.equal(app.groupVoteManager.getActiveVoteCount(), 1, `expected recall vote created, got sent=${JSON.stringify(sent)}`);
    assert.ok(!sent.some((s) => s.content.includes("请引用需要撤回的消息")));
  } finally {
    await app.shutdown({ exitProcess: false });
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("GOV12: anon expiry avoids recalled trigger msgId, help shows quote/anon hint, p_XX/nickname & QQ alias bind/unbind work", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "qqbot-gov12-"));
  const mdCalls = [];
  const textCalls = [];
  const recalled = [];
  const muted = [];
  const bot = {
    async sendText(target, content) {
      textCalls.push({ target, content });
      return { id: `ROBOT1.0_gov12_t_${textCalls.length}!!` };
    },
    async sendMarkdown(target, content, opts) {
      mdCalls.push({ target, content, opts });
      return { id: `ROBOT1.0_gov12_md_${mdCalls.length}!!` };
    },
    async recallMessage(_target, mid) {
      recalled.push(mid);
      return { ok: true };
    },
    async request({ method, path: apiPath, body }) {
      if (method === "PUT" && apiPath.includes("/mute")) {
        muted.push(body);
        return { code: 0 };
      }
      return {};
    },
    on() {},
    start() {},
    stop() {},
  };
  const app = await createBotApp({
    env: {
      QQBOT_APP_ID: "1000000000",
      QQBOT_APP_SECRET: "dummy-secret",
      BOT_DATA_DIR: path.join(tmpDir, "data"),
      BOT_WORKSPACE_DIR: path.join(tmpDir, "ws"),
      OWNER_OPENIDS: "OWNER_12",
      ALLOW_ALL_GROUPS: "1",
      GROUP_VOTE_ENABLED: "1",
      QQ_MARKDOWN_SUPPORT: "1",
      INTERACTION_ENABLED: "1",
      GROUP_VOTE_ALLOW_UNMENTIONED_CMD: "1",
      INBOUND_MIN_INTERVAL_SEC: "0",
      INBOUND_MAX_PER_HOUR: "200",
      SEND_PER_10S: "30",
      SEND_PER_MIN: "100",
      SANDBOX_PREFLIGHT: "0",
      MCP_HOST: "127.0.0.1",
    },
    mcpPort: 0,
    bot,
    spawnAgyProcess: () => { throw new Error("LLM disabled in GOV12"); },
    logger: { log() {}, warn() {}, error() {} },
  });
  const sendEvt = (senderId, senderName, role, mid, content, mentions = [], msgIdx = `IDX_${mid}`) =>
    app.handleIncomingMessage({}, {
      kind: "group",
      rawEventType: "GROUP_MESSAGE_CREATE",
      groupOpenid: "GRP_12",
      senderId,
      senderName,
      mentionedBot: false,
      messageId: mid,
      msgIdx,
      content,
      replyTarget: { scope: "group", targetId: "GRP_12", msgId: mid },
      mentions,
      raw: { author: { member_openid: senderId, member_role: role }, mentions },
    });

  try {
    await sendEvt("OWNER_12", "管理", "owner", "m_on_12", "/vote on");
    await sendEvt("OWNER_12", "管理", "owner", "m_cd_12", "/vote config cooldown 0");
    await sendEvt("USER_A12", "铃木", "member", "m_u1_12", "普通发言1");
    await sendEvt("USER_B12", "小红", "member", "m_u2_12", "普通发言2");
    await sendEvt("USER_C12", "小红", "member", "m_u3_12", "重名发言3");

    // 1) Help text & missing-target hint show quote-no-@ + anonymous auto-recall (distinct senders avoid per-user [CMD_RL])
    await sendEvt("USER_A12", "铃木", "member", "m_help_12", "/vote help");
    const helpTxt = textCalls.at(-1).content;
    assert.ok(helpTxt.includes("引用对方任意历史消息") && helpTxt.includes("不会 @"));
    assert.ok(helpTxt.includes("若开启匿名模式，触发消息会在投票卡发出后被立即撤回"));
    await sendEvt("USER_B12", "小红", "member", "m_miss_12", "/vote mute");
    assert.ok(textCalls.at(-1).content.startsWith("请引用对方任意历史消息") && textCalls.at(-1).content.includes("p_XX"));

    // 2) /vote members lists p_XX without leaking member_openid
    await sendEvt("USER_C12", "小红", "member", "m_mem_12", "/vote members");
    const memTxt = textCalls.at(-1).content;
    assert.ok(memTxt.includes("铃木") && memTxt.includes("p_"), `memTxt=${JSON.stringify(memTxt)} count=${textCalls.length}`);
    assert.ok(!memTxt.includes("USER_A12"));

    // 3) Ambiguous nickname refuses to guess and lists candidates
    await sendEvt("USER_D12", "游客", "member", "m_amb_12", "/vote mute 小红 30s");
    assert.ok(textCalls.at(-1).content.includes("匹配到多个成员"));

    // 4) Non-admin bind rejected; admin binds QQ alias 123456789 -> USER_A12
    await sendEvt("USER_E12", "路人", "member", "m_badbind_12", "/vote bind 123456789 铃木");
    assert.ok(textCalls.at(-1).content.includes("仅群管理员"));
    await sendEvt("OWNER_12", "管理", "owner", "m_bind_12", "/vote bind 123456789 铃木");
    assert.ok(textCalls.at(-1).content.includes("已在本群绑定：123456789"));
    await sendEvt("USER_F12", "观众", "member", "m_binds_12", "/vote binds");
    assert.ok(textCalls.at(-1).content.includes("123456789") && !textCalls.at(-1).content.includes("USER_A12"));

    // 5) /vote mute 123456789 (no duration -> default 60s, NOT 123456789 minutes!)
    await sendEvt("USER_G12", "甲", "member", "m_mqq_12", "/vote mute 123456789");
    assert.ok(mdCalls.at(-1).content.includes("禁言 1 分") && mdCalls.at(-1).content.includes("铃木"), mdCalls.at(-1).content);
    const vid1 = mdCalls.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    await sendEvt("OWNER_12", "管理", "owner", "m_c1_12", `/vote cancel ${vid1}`);

    // 6) Anonymous mode: trigger recalled & expiry report sends WITHOUT recalled msgId
    await sendEvt("OWNER_12", "管理", "owner", "m_anon_12", "/vote config anon on");
    await sendEvt("USER_H12", "乙", "member", "m_am_12", "/vote mute 123456789 30s");
    assert.ok(recalled.includes("m_am_12"), "anon trigger must be recalled");
    const vidAnon = mdCalls.at(-1).content.match(/#(v[a-z0-9]+)/i)[1];
    const mdBeforeExp = mdCalls.length;
    app.groupVoteManager.sweepExpiredVotes(Date.now() + 200_000);
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(mdCalls.length, mdBeforeExp + 1, "expired anon report must be sent");
    assert.equal(mdCalls.at(-1).target.msgId, undefined, `must not reference recalled trigger msgId, got ${JSON.stringify(mdCalls.at(-1).target)}`);
    assert.equal(mdCalls.at(-1).target.eventId, undefined);
    assert.equal(mdCalls.at(-1).target.targetId, "GRP_12");
    assert.ok(mdCalls.at(-1).content.includes(`#${vidAnon}`));

    // 7) unbind removes alias so /vote mute 123456789 no longer matches
    await sendEvt("OWNER_12", "管理", "owner", "m_unb_12", "/vote unbind 123456789");
    assert.ok(textCalls.at(-1).content.includes("已解除本群 QQ 号别名"));
    const mdBeforeUnb = mdCalls.length;
    await sendEvt("USER_I12", "丙", "member", "m_after_12", "/vote mute 123456789 30s");
    assert.equal(mdCalls.length, mdBeforeUnb, "unbound alias must not open a vote");
    assert.ok(textCalls.at(-1).content.includes("已绑定QQ号"));

    // 8) Resolve by p_XX works without @
    await sendEvt("USER_J12", "丁", "member", "m_pid_12", "/vote mute p_03 45s");
    assert.ok(mdCalls.at(-1).content.includes("禁言 45 秒") && mdCalls.at(-1).content.includes("小红"));
  } finally {
    await app.shutdown({ exitProcess: false });
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});
