import crypto from "node:crypto";
import fs from "node:fs";
import {
  isKeyboardPermissionError,
  isNonFallbackSendError,
  recallGroupMessage,
  setGroupMemberMute,
} from "./qq-admin-api.mjs";
import {
  buildVoteInlineKeyboard,
  isSafeMessageId,
  isSafeOpenId,
  sanitizeNickname,
  sanitizePromptText,
} from "./security.mjs";
import { atomicWriteJson } from "./storage-guards.mjs";

const VOTE_CMD_RE = /^\/vote(?:\s+([\s\S]*))?$/i;
const VALID_ROLES = new Set(["member", "admin", "owner"]);
const MAX_GROUPS_TRACKED = 200;
const MAX_MEMBERS_PER_GROUP = 2000;
const MAX_AUDIT_ENTRIES = 200;
const QQ_RECALL_WINDOW_SEC = 120;
const CARD_REFRESH_THROTTLE_MS = 3000;
const CARD_REFRESH_DEBOUNCE_MS = 1000;
const LIVE_TIMELINE_MAX_FULL = 8;
const LIVE_TIMELINE_TAIL = 5;
const KEYBOARD_304037_BACKOFF_MS = 10 * 60 * 1000;
const HARD_MAX_MUTE_SEC = 86400; // 24h ceiling (well below QQ's 30d limit)

export function isVoteCommandText(text) {
  return VOTE_CMD_RE.test(String(text || "").trim());
}

export function normalizeMemberRole(raw) {
  const r = String(raw || "").trim().toLowerCase();
  return VALID_ROLES.has(r) ? r : "";
}

export function parseDurationToSec(raw, { bareUnit = "s", min = 1, max = HARD_MAX_MUTE_SEC } = {}) {
  const s = String(raw || "").trim();
  if (!s) return null;
  const m = s.match(/^(\d+)([smhd])?$/i);
  if (!m) return null;
  const n = Number(m[1]);
  if (!Number.isFinite(n)) return null;
  const unit = (m[2] || bareUnit).toLowerCase();
  const mult = unit === "d" ? 86400 : unit === "h" ? 3600 : unit === "m" ? 60 : 1;
  const total = Math.floor(n * mult);
  if (total < min || total > max) return null;
  return total;
}

export function formatDurationZh(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s >= 86400 && s % 86400 === 0) return `${s / 86400} 天`;
  if (s >= 3600 && s % 3600 === 0) return `${s / 3600} 小时`;
  if (s >= 60 && s % 60 === 0) return `${s / 60} 分钟`;
  if (s >= 60) return `${Math.floor(s / 60)} 分 ${s % 60} 秒`;
  return `${s} 秒`;
}

function formatClockHms(tsMs, timeZone = "Asia/Shanghai") {
  try {
    return new Intl.DateTimeFormat("zh-CN", {
      timeZone: timeZone || "Asia/Shanghai",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(new Date(tsMs));
  } catch {
    const d = new Date(tsMs);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
}

export function createGroupRoleTracker({ stateFile = "", logger = console } = {}) {
  let state = { version: 1, groups: {} };
  let saveTimer = null;
  let dirty = false;
  let writeSeq = 0;
  let flushedSeq = 0;

  if (stateFile) {
    try {
      if (fs.existsSync(stateFile)) {
        const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
        if (parsed && typeof parsed === "object" && parsed.groups && typeof parsed.groups === "object") {
          state = { version: 1, groups: parsed.groups };
        }
      }
    } catch (err) {
      logger.warn("[GROUP_ROLE] failed to load group-roles.json:", err?.message || err);
    }
  }

  function ensureGroup(gid) {
    if (!state.groups[gid] || typeof state.groups[gid] !== "object") {
      const keys = Object.keys(state.groups);
      if (keys.length >= MAX_GROUPS_TRACKED) {
        let oldestKey = keys[0];
        let oldestTs = Number(state.groups[oldestKey]?.updatedAt || 0);
        for (const k of keys) {
          const ts = Number(state.groups[k]?.updatedAt || 0);
          if (ts < oldestTs) {
            oldestTs = ts;
            oldestKey = k;
          }
        }
        delete state.groups[oldestKey];
      }
      state.groups[gid] = { members: {}, botRole: "", botPermissions: {}, updatedAt: 0 };
    }
    if (!state.groups[gid].members || typeof state.groups[gid].members !== "object") {
      state.groups[gid].members = {};
    }
    return state.groups[gid];
  }

  function scheduleSave() {
    if (!stateFile) return;
    writeSeq += 1;
    dirty = true;
    if (saveTimer) return;
    saveTimer = setTimeout(() => {
      saveTimer = null;
      const targetSeq = writeSeq;
      void atomicWriteJson(stateFile, state)
        .then(() => {
          flushedSeq = Math.max(flushedSeq, targetSeq);
          if (flushedSeq >= writeSeq) dirty = false;
        })
        .catch((err) => {
          logger.warn("[GROUP_ROLE] save failed:", err?.message || err);
        });
    }, 1500);
    saveTimer.unref?.();
  }

  function pruneMembers(grp) {
    const entries = Object.entries(grp.members);
    if (entries.length <= MAX_MEMBERS_PER_GROUP) return;
    entries.sort((a, b) => Number(a[1]?.updatedAt || 0) - Number(b[1]?.updatedAt || 0));
    const dropCount = entries.length - MAX_MEMBERS_PER_GROUP;
    for (let i = 0; i < dropCount; i++) delete grp.members[entries[i][0]];
  }

  function observeMemberRole(groupOpenId, memberOpenId, rawRole, nowMs = Date.now()) {
    const gid = String(groupOpenId || "").trim();
    const uid = String(memberOpenId || "").trim();
    const role = normalizeMemberRole(rawRole);
    if (!isSafeOpenId(gid) || !isSafeOpenId(uid) || !role) return false;
    const grp = ensureGroup(gid);
    const prev = grp.members[uid];
    if (prev && prev.role === role && nowMs - Number(prev.updatedAt || 0) < 5 * 60 * 1000) {
      return false;
    }
    grp.members[uid] = { role, updatedAt: nowMs };
    grp.updatedAt = nowMs;
    pruneMembers(grp);
    scheduleSave();
    return true;
  }

  function handleRoleChangeEvent(data, { botSelfOpenId = "", nowMs = Date.now() } = {}) {
    if (!data || typeof data !== "object") return { changed: false };
    const gid = String(data.group_openid || "").trim();
    const uid = String(data.member_openid || "").trim();
    const role = normalizeMemberRole(data.member_role);
    if (!isSafeOpenId(gid)) return { changed: false };
    const grp = ensureGroup(gid);
    let changed = false;
    if (isSafeOpenId(uid) && role) {
      grp.members[uid] = { role, updatedAt: nowMs };
      pruneMembers(grp);
      changed = true;
    }
    const sameIdFormat =
      botSelfOpenId &&
      ((/^\d+$/.test(botSelfOpenId) && /^\d+$/.test(uid)) ||
        (!/^\d+$/.test(botSelfOpenId) && !/^\d+$/.test(uid)));
    const isSelfMatch =
      botSelfOpenId && sameIdFormat
        ? uid === botSelfOpenId
        : role !== "member" || (Array.isArray(data.admin_permissions) && data.admin_permissions.length > 0);
    if (Array.isArray(data.admin_permissions) && isSelfMatch) {
      const perms = {};
      for (const item of data.admin_permissions) {
        if (item && typeof item.permission === "string") {
          perms[item.permission] = Boolean(item.group_authorized);
        }
      }
      grp.botRole = role || grp.botRole;
      grp.botPermissions = perms;
      changed = true;
    }
    if (changed) {
      grp.updatedAt = nowMs;
      scheduleSave();
    }
    return { changed, groupOpenId: gid, memberOpenId: uid, role, botPermissions: grp.botPermissions };
  }

  function getCachedRole(groupOpenId, memberOpenId) {
    const grp = state.groups[String(groupOpenId || "").trim()];
    if (!grp?.members) return "";
    return normalizeMemberRole(grp.members[String(memberOpenId || "").trim()]?.role);
  }

  function getBotStatus(groupOpenId) {
    const grp = state.groups[String(groupOpenId || "").trim()];
    return {
      botRole: grp?.botRole || "",
      botPermissions: grp?.botPermissions && typeof grp.botPermissions === "object" ? { ...grp.botPermissions } : {},
    };
  }

  function isGroupAdmin(
    groupOpenId,
    memberOpenId,
    { liveRole = "", isOwner = false, allowCache = false, cacheMaxAgeMs = 10 * 60 * 1000, nowMs = Date.now() } = {}
  ) {
    if (isOwner) return true;
    const live = normalizeMemberRole(liveRole);
    if (live) return live === "admin" || live === "owner";
    if (!allowCache) return false;
    const rec = state.groups[String(groupOpenId || "").trim()]?.members?.[String(memberOpenId || "").trim()];
    if (!rec) return false;
    if (cacheMaxAgeMs > 0 && nowMs - Number(rec.updatedAt || 0) > cacheMaxAgeMs) return false;
    const cached = normalizeMemberRole(rec.role);
    return cached === "admin" || cached === "owner";
  }

  function flushSync() {
    if (!stateFile) return;
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (!dirty) return;
    try {
      if (fs.existsSync(stateFile) && fs.lstatSync(stateFile).isSymbolicLink()) return;
      const tmp = `${stateFile}.${process.pid}.shutdown.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, stateFile);
      flushedSeq = writeSeq;
      dirty = false;
    } catch (err) {
      logger.warn("[GROUP_ROLE] flushSync failed:", err?.message || err);
    }
  }

  return {
    observeMemberRole,
    handleRoleChangeEvent,
    getCachedRole,
    getBotStatus,
    isGroupAdmin,
    flushSync,
  };
}

export function createGroupVoteManager({
  enabled = false,
  markdownSupport = false,
  interactionEnabled = false,
  stateFile = "",
  roleTracker,
  ownerOpenIds = new Set(),
  bot,
  checkAndRecordSend = () => ({ allowed: true }),
  recallFn = recallGroupMessage,
  muteFn = setGroupMemberMute,
  resolveDisplayName = null,
  resolveMember = null,
  listMembers = null,
  onCardSent = null,
  timeZone = "Asia/Shanghai",
  refreshDebounceMs = CARD_REFRESH_DEBOUNCE_MS,
  logger = console,
  nowFn = () => Date.now(),
} = {}) {
  const DEFAULT_CONFIG = Object.freeze({
    enabled: false,
    anonymous: false,
    muteThreshold: 3,
    recallThreshold: 2,
    defaultMuteSec: 60,
    maxMuteSec: HARD_MAX_MUTE_SEC,
    // Mute votes use a rolling 1m50s (110s) idle deadline reset on each new vote,
    // capped by a 10m (600s) hard total wall-clock ceiling; recall votes never reset
    // and end at target message ts + 1m52s (112s) to keep 8s headroom before QQ's 120s cutoff.
    muteVoteDurationSec: 110,
    muteVoteMaxTotalSec: 600,
    recallVoteEndOffsetSec: 112,
    minRecallRemainingSec: 15,
    cooldownSec: 60,
    protectOwner: false,
  });

  let state = { version: 1, groups: {}, seq: 1, auditLog: [] };
  let saveTimer = null;
  let dirty = false;
  let writeSeq = 0;
  let flushedSeq = 0;
  let keyboardDisabledUntil = 0;

  // Active in-memory votes keyed by short voteId (`v1`, `v2`, ...)
  const activeVotes = new Map();
  const expiryTimers = new Map();
  const refreshTimers = new Map();
  // Per-(group, initiator) last vote creation time (ms)
  const lastVoteCreatedAt = new Map();

  if (stateFile) {
    try {
      if (fs.existsSync(stateFile)) {
        const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
        if (parsed && typeof parsed === "object") {
          state = {
            version: 1,
            groups: parsed.groups && typeof parsed.groups === "object" ? parsed.groups : {},
            seq: Math.max(1, Math.floor(Number(parsed.seq) || 1)),
            auditLog: Array.isArray(parsed.auditLog) ? parsed.auditLog.slice(-MAX_AUDIT_ENTRIES) : [],
          };
        }
      }
    } catch (err) {
      logger.warn("[GROUP_VOTE] failed to load group-votes.json:", err?.message || err);
    }
  }

  function scheduleSave() {
    if (!stateFile) return;
    writeSeq += 1;
    dirty = true;
    if (saveTimer) return;
    saveTimer = setTimeout(() => {
      saveTimer = null;
      const targetSeq = writeSeq;
      void atomicWriteJson(stateFile, state)
        .then(() => {
          flushedSeq = Math.max(flushedSeq, targetSeq);
          if (flushedSeq >= writeSeq) dirty = false;
        })
        .catch((err) => {
          logger.warn("[GROUP_VOTE] save failed:", err?.message || err);
        });
    }, 1000);
    saveTimer.unref?.();
  }

  function flushSync() {
    if (!stateFile) return;
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (!dirty) return;
    try {
      if (fs.existsSync(stateFile) && fs.lstatSync(stateFile).isSymbolicLink()) return;
      const tmp = `${stateFile}.${process.pid}.shutdown.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, stateFile);
      flushedSeq = writeSeq;
      dirty = false;
    } catch (err) {
      logger.warn("[GROUP_VOTE] flushSync failed:", err?.message || err);
    }
  }

  function getGroupConfig(groupOpenId) {
    const raw = state.groups[String(groupOpenId || "").trim()];
    const merged = {
      ...DEFAULT_CONFIG,
      ...(raw && typeof raw === "object" ? raw : {}),
    };
    merged.protectOwner = Boolean(merged.protectOwner);
    if (!merged.qqAliases || typeof merged.qqAliases !== "object" || Array.isArray(merged.qqAliases)) {
      merged.qqAliases = {};
    }
    const mv = Number(merged.muteVoteDurationSec);
    merged.muteVoteDurationSec = Number.isFinite(mv) ? Math.min(118, Math.max(30, Math.floor(mv))) : DEFAULT_CONFIG.muteVoteDurationSec;
    const rv = Number(merged.recallVoteEndOffsetSec);
    merged.recallVoteEndOffsetSec = Number.isFinite(rv) ? Math.min(118, Math.max(30, Math.floor(rv))) : DEFAULT_CONFIG.recallVoteEndOffsetSec;
    return merged;
  }

  function updateGroupConfig(groupOpenId, patch) {
    const gid = String(groupOpenId || "").trim();
    const keys = Object.keys(state.groups);
    if (!state.groups[gid] && keys.length >= MAX_GROUPS_TRACKED) {
      delete state.groups[keys[0]];
    }
    const next = { ...getGroupConfig(gid), ...patch };
    state.groups[gid] = next;
    scheduleSave();
    return next;
  }

  function pushAudit(entry) {
    state.auditLog.push({ ts: new Date(nowFn()).toISOString(), ...entry });
    if (state.auditLog.length > MAX_AUDIT_ENTRIES) {
      state.auditLog = state.auditLog.slice(-MAX_AUDIT_ENTRIES);
    }
    scheduleSave();
  }

  function nextVoteId() {
    const n = state.seq++;
    scheduleSave();
    const rand = crypto.randomBytes(1).toString("hex");
    return `v${n.toString(36)}${rand}`;
  }

  function buildBallotOverviewLines(vote, { anonymous, markdown, compact = false }) {
    const ballots = Array.isArray(vote.ballots) ? [...vote.ballots].sort((a, b) => a.seq - b.seq) : [];
    const labelOf = (b) => (anonymous ? `投票人 #${b.seq}` : sanitizeNickname(b.voterName || "群成员", 24) || "群成员");
    const yesCount = vote.yesVoters.size;
    const noCount = vote.noVoters.size;
    const yesNames = ballots.filter((b) => b.choice === "yes").map(labelOf);
    const noNames = ballots.filter((b) => b.choice === "no").map(labelOf);
    const yesSummary = anonymous ? `匿名（${yesCount} 人）` : yesNames.length ? yesNames.join("、") : "无";
    const noSummary = anonymous ? `匿名（${noCount} 人）` : noNames.length ? noNames.join("、") : "无";
    const folded = compact && ballots.length > LIVE_TIMELINE_MAX_FULL;
    const visibleBallots = folded ? ballots.slice(-LIVE_TIMELINE_TAIL) : ballots;
    const hiddenCount = folded ? ballots.length - visibleBallots.length : 0;
    const timelineLines = visibleBallots.map(
      (b) => `  ${b.seq}. ${formatClockHms(b.ts, timeZone)} ${labelOf(b)} · ${b.choice === "yes" ? "赞成" : "反对"}`
    );
    const out = markdown
      ? [`- **赞成**：${yesSummary}`, `- **反对**：${noSummary}`]
      : [`赞成：${yesSummary}`, `反对：${noSummary}`];
    if (timelineLines.length > 0) {
      const header = folded
        ? `投票顺序（已折叠更早 ${hiddenCount} 条，最近 ${visibleBallots.length} 条）`
        : "投票顺序";
      out.push(markdown ? `- **${header}**：` : `${header}：`);
      out.push(...timelineLines);
    }
    return out;
  }

  function formatVoteSummaryLines(vote, nowMs = nowFn()) {
    const cfg = getGroupConfig(vote.groupOpenId);
    const anonymous = Boolean(cfg.anonymous);
    const yesCount = vote.yesVoters.size;
    const noCount = vote.noVoters.size;
    const netCount = yesCount - noCount;
    const remSec = Math.max(0, Math.ceil((vote.expiresAt - nowMs) / 1000));
    const actionLabel =
      vote.action === "recall"
        ? "撤回消息"
        : `禁言 ${formatDurationZh(vote.muteDurationSec)}`;
    const initiatorLabel = anonymous ? "匿名" : vote.initiatorName || "群成员";
    const deadlineHint =
      vote.action === "mute"
        ? `新票重置 ${formatDurationZh(cfg.muteVoteDurationSec)}，上限 ${formatDurationZh(cfg.muteVoteMaxTotalSec)}`
        : "固定截止不重置";
    const lines = [
      `【群风纪投票 #${vote.id}】${actionLabel}`,
      `目标：${vote.targetName || "群成员"}${vote.targetExcerpt ? ` — 「${vote.targetExcerpt}」` : ""}`,
      `发起人：${initiatorLabel}`,
      `当前票数：净赞成 ${netCount}/${vote.threshold}（赞成 ${yesCount} · 反对 ${noCount}）`,
      `状态：${vote.status === "open" ? `进行中（剩余 ${remSec}s，${deadlineHint}）` : vote.statusLabel || vote.status}`,
      ...buildBallotOverviewLines(vote, { anonymous, markdown: false, compact: vote.status === "open" }),
    ];
    if (vote.status === "open") {
      lines.push(
        anonymous
          ? "投票方式：匿名模式，请点击下方静默按钮投票（不可更改）"
          : `投票方式：点击下方按钮引用本卡片发出投票（不可更改），或发 /vote yes ${vote.id} · /vote no ${vote.id}`
      );
    }
    return lines;
  }

  function renderVoteCard(vote, { markdown = false, nowMs = nowFn() } = {}) {
    if (!markdown) return formatVoteSummaryLines(vote, nowMs).join("\n");
    const cfg = getGroupConfig(vote.groupOpenId);
    const anonymous = Boolean(cfg.anonymous);
    const yesCount = vote.yesVoters.size;
    const noCount = vote.noVoters.size;
    const netCount = yesCount - noCount;
    const remSec = Math.max(0, Math.ceil((vote.expiresAt - nowMs) / 1000));
    const actionLabel =
      vote.action === "recall"
        ? "撤回消息"
        : `禁言 ${formatDurationZh(vote.muteDurationSec)}`;
    const initiatorLabel = anonymous ? "匿名" : vote.initiatorName || "群成员";
    const deadlineHint =
      vote.action === "mute"
        ? `新票重置 ${formatDurationZh(cfg.muteVoteDurationSec)}，上限 ${formatDurationZh(cfg.muteVoteMaxTotalSec)}`
        : "固定截止不重置";
    // Place full-width colon OUTSIDE `**...**` so CommonMark / Android QQ renders bold cleanly
    const mdLines = [
      `### 【群风纪投票 #${vote.id}】${actionLabel}`,
      `- **目标**：${vote.targetName || "群成员"}${vote.targetExcerpt ? ` — 「${vote.targetExcerpt}」` : ""}`,
      `- **发起人**：${initiatorLabel}`,
      `- **当前票数**：净赞成 ${netCount}/${vote.threshold}（赞成 ${yesCount} · 反对 ${noCount}）`,
      `- **状态**：${vote.status === "open" ? `进行中（剩余 ${remSec}s，${deadlineHint}）` : vote.statusLabel || vote.status}`,
      ...buildBallotOverviewLines(vote, { anonymous, markdown: true, compact: vote.status === "open" }),
    ];
    if (vote.status === "open") {
      mdLines.push(
        anonymous
          ? "> 匿名模式：请点击下方静默按钮投票（不可更改）"
          : `> 点击下方按钮引用本卡片发出投票（不可更改），或发 /vote yes ${vote.id} · /vote no ${vote.id}`
      );
    }
    return mdLines.join("\n");
  }

  function clearRefreshTimer(voteId) {
    const t = refreshTimers.get(voteId);
    if (t) {
      clearTimeout(t);
      refreshTimers.delete(voteId);
    }
  }

  function clearExpiryTimer(voteId) {
    const t = expiryTimers.get(voteId);
    if (t) {
      clearTimeout(t);
      expiryTimers.delete(voteId);
    }
    clearRefreshTimer(voteId);
  }

  function recordCardHistory(vote, messageId, sentAt) {
    if (!messageId) return;
    if (!isSafeMessageId(messageId)) {
      logger.warn(`[GROUP_VOTE] dropped unsafe card messageId vid=${vote.id} len=${String(messageId).length}`);
      return;
    }
    if (!Array.isArray(vote.cardHistory)) vote.cardHistory = [];
    if (!vote.cardHistory.some((c) => c.messageId === messageId)) {
      vote.cardHistory.push({ messageId, sentAt });
    }
  }

  async function recallAllProcessCards(vote, nowMs = nowFn()) {
    const list = Array.isArray(vote.cardHistory) ? [...vote.cardHistory] : [];
    if (vote.cardMessageId && !list.some((c) => c.messageId === vote.cardMessageId)) {
      list.push({ messageId: vote.cardMessageId, sentAt: Number(vote.cardSentAt || 0) });
    }
    const recalled = new Set(vote.recalledCardIds || []);
    vote.recalledCardIds = recalled;
    let okCount = 0;
    let failCount = 0;
    for (const item of list) {
      if (!item?.messageId || recalled.has(item.messageId)) continue;
      const ageMs = nowMs - Number(item.sentAt || 0);
      if (ageMs >= 118 * 1000) continue;
      recalled.add(item.messageId);
      try {
        const r = await recallFn(bot, vote.groupOpenId, item.messageId);
        if (r && r.ok !== false) {
          okCount += 1;
        } else if (r && (r.reason === "already_recalled_bot" || r.reason === "already_recalled_other")) {
          okCount += 1;
        } else {
          failCount += 1;
          logger.warn(`[GROUP_VOTE] recall process card failed vid=${vote.id} mid=${item.messageId.slice(-8)} reason=${r?.reason || "empty_response"} code=${r?.code ?? ""}`);
        }
      } catch (err) {
        failCount += 1;
        logger.warn(`[GROUP_VOTE] recall process card threw vid=${vote.id}:`, err?.message || err);
      }
    }
    if (okCount > 0 || failCount > 0) {
      logger.log(`[GROUP_VOTE] process card cleanup vid=${vote.id} ok=${okCount} fail=${failCount}`);
    }
  }

  function renderVoteReport(vote, { markdown = false, nowMs = nowFn() } = {}) {
    const cfg = getGroupConfig(vote.groupOpenId);
    const anonymous = Boolean(cfg.anonymous);
    const yesCount = vote.yesVoters.size;
    const noCount = vote.noVoters.size;
    const netCount = yesCount - noCount;
    const actionLabel = vote.action === "recall" ? "撤回消息" : `禁言 ${formatDurationZh(vote.muteDurationSec)}`;
    const startClock = formatClockHms(vote.createdAt || nowMs, timeZone);
    const endClock = formatClockHms(nowMs, timeZone);
    const elapsedSec = Math.max(0, Math.round((nowMs - Number(vote.createdAt || nowMs)) / 1000));
    const ballots = Array.isArray(vote.ballots) ? [...vote.ballots].sort((a, b) => a.seq - b.seq) : [];
    const labelOf = (b) => (anonymous ? `投票人 #${b.seq}` : sanitizeNickname(b.voterName || "群成员", 24) || "群成员");
    const yesNames = ballots.filter((b) => b.choice === "yes").map(labelOf);
    const noNames = ballots.filter((b) => b.choice === "no").map(labelOf);
    const yesSummary = anonymous ? `匿名（${yesCount} 人）` : yesNames.length ? yesNames.join("、") : "无";
    const noSummary = anonymous ? `匿名（${noCount} 人）` : noNames.length ? noNames.join("、") : "无";
    const initiatorLabel = anonymous ? "匿名" : vote.initiatorName || "群成员";
    const targetLabel = `${vote.targetName || "群成员"}${vote.targetExcerpt ? ` — 「${vote.targetExcerpt}」` : ""}`;
    const outcomeLine = vote.statusLabel || vote.status;
    const timelineLines = ballots.map(
      (b, idx) => `  ${idx + 1}. ${formatClockHms(b.ts, timeZone)} ${labelOf(b)} · ${b.choice === "yes" ? "赞成" : "反对"}`
    );

    if (!markdown) {
      const out = [
        `【群风纪投票报告 #${vote.id}】${actionLabel}`,
        `目标：${targetLabel}`,
        `发起人：${initiatorLabel}`,
        `结果：${outcomeLine}（净赞成 ${netCount}/${vote.threshold} · 赞成 ${yesCount} · 反对 ${noCount}）`,
        `时间：${startClock} → ${endClock}（耗时 ${elapsedSec}s）`,
        `赞成：${yesSummary}`,
        `反对：${noSummary}`,
      ];
      if (timelineLines.length > 0) {
        out.push("投票顺序：");
        out.push(...timelineLines);
      }
      return out.join("\n");
    }

    const mdOut = [
      `### 【群风纪投票报告 #${vote.id}】${actionLabel}`,
      `- **目标**：${targetLabel}`,
      `- **发起人**：${initiatorLabel}`,
      `- **结果**：${outcomeLine}（净赞成 ${netCount}/${vote.threshold} · 赞成 ${yesCount} · 反对 ${noCount}）`,
      `- **时间**：${startClock} → ${endClock}（耗时 ${elapsedSec}s）`,
      `- **赞成**：${yesSummary}`,
      `- **反对**：${noSummary}`,
    ];
    if (timelineLines.length > 0) {
      mdOut.push("- **投票顺序**：");
      mdOut.push(...timelineLines);
    }
    return mdOut.join("\n");
  }

  const QQ_ALIAS_RE = /^\d{5,12}$/;
  const MAX_QQ_ALIASES_PER_GROUP = 500;

  function resolveMemberToken(groupId, chatKey, cfg, rawToken) {
    const tok = String(rawToken || "").trim().replace(/^<@!?|>$/g, "");
    if (!tok) return { status: "none" };
    // 1) Group-local manual QQ number alias map
    if (QQ_ALIAS_RE.test(tok) && cfg?.qqAliases && cfg.qqAliases[tok]) {
      const rec = cfg.qqAliases[tok];
      if (rec && isSafeOpenId(rec.openId)) {
        return {
          status: "ok",
          matchedAlias: tok,
          member: {
            openId: String(rec.openId).trim(),
            name: sanitizeNickname(rec.name || (typeof resolveDisplayName === "function" ? resolveDisplayName(chatKey, rec.openId) : "") || "群成员", 24),
            pid: String(rec.pid || ""),
          },
        };
      }
    }
    // 2) Host peopleStore lookup (p_XX, nickname, known openId, or 32-char hex openId)
    if (typeof resolveMember === "function") {
      const res = resolveMember(chatKey, tok);
      if (res && res.status === "ok" && res.member && isSafeOpenId(res.member.openId)) {
        return { status: "ok", member: res.member };
      }
      if (res && res.status === "ambiguous") return res;
    } else if (/^[0-9A-F]{32}$/i.test(tok) && isSafeOpenId(tok)) {
      return {
        status: "ok",
        member: {
          openId: tok,
          name: (typeof resolveDisplayName === "function" ? resolveDisplayName(chatKey, tok) : "") || "群成员",
          pid: "",
        },
      };
    }
    return { status: "none" };
  }

  function formatAmbiguousCandidates(candidates) {
    return (Array.isArray(candidates) ? candidates : [])
      .slice(0, 6)
      .map((c) => `${c.pid ? `${c.pid}:` : ""}${c.name || "群成员"}`)
      .join("、");
  }

  function resolveReportTarget(vote, replyTarget) {
    const base = replyTarget || vote?.lastReplyTarget || null;
    if (
      vote?.triggerRecalled &&
      (!base || (base.msgId && base.msgId === vote.triggerMessageId && !base.eventId))
    ) {
      // Avoid replying to the already-recalled anonymous trigger message; send as active group message.
      return { scope: "group", targetId: vote.groupOpenId };
    }
    if (!base) return { scope: "group", targetId: vote.groupOpenId };
    return base;
  }

  async function sendVoteReport(replyTarget, vote, nowMs = nowFn()) {
    const rl = checkAndRecordSend(vote.chatKey);
    if (!rl.allowed) return;
    const mdText = renderVoteReport(vote, { markdown: true, nowMs });
    const plainText = renderVoteReport(vote, { markdown: false, nowMs });
    const primaryTarget = resolveReportTarget(vote, replyTarget);
    const activeTarget = { scope: "group", targetId: vote.groupOpenId };
    const hasRef = Boolean(primaryTarget?.msgId || primaryTarget?.eventId);

    if (markdownSupport && typeof bot?.sendMarkdown === "function") {
      try {
        await bot.sendMarkdown(primaryTarget, mdText);
        return;
      } catch (err) {
        if (isNonFallbackSendError(err)) {
          logger.warn(`[GROUP_VOTE] report sendMarkdown non-fallback error vid=${vote.id}:`, err?.message || err);
          return;
        }
        if (hasRef) {
          try {
            await bot.sendMarkdown(activeTarget, mdText);
            return;
          } catch (activeErr) {
            if (isNonFallbackSendError(activeErr)) {
              logger.warn(`[GROUP_VOTE] report active sendMarkdown non-fallback error vid=${vote.id}:`, activeErr?.message || activeErr);
              return;
            }
            logger.warn(`[GROUP_VOTE] report active sendMarkdown fallback to text vid=${vote.id}:`, activeErr?.message || activeErr);
          }
        } else {
          logger.warn(`[GROUP_VOTE] report sendMarkdown fallback to text vid=${vote.id}:`, err?.message || err);
        }
      }
    }
    try {
      await bot.sendText(primaryTarget, plainText);
    } catch (err) {
      if (hasRef && !isNonFallbackSendError(err)) {
        await bot.sendText(activeTarget, plainText).catch((activeErr) => {
          logger.warn(`[GROUP_VOTE] report active sendText failed vid=${vote.id}:`, activeErr?.message || activeErr);
        });
        return;
      }
      logger.warn(`[GROUP_VOTE] report sendText failed vid=${vote.id}:`, err?.message || err);
    }
  }

  async function finalizeExpiredVote(voteId) {
    clearExpiryTimer(voteId);
    const vote = activeVotes.get(voteId);
    if (!vote || vote.status !== "open") return false;
    const nowMs = nowFn();
    vote.status = "expired";
    vote.statusLabel = "已超时未通过";
    activeVotes.delete(voteId);
    pushAudit({
      vid: vote.id,
      groupOpenId: vote.groupOpenId,
      action: vote.action,
      yes: vote.yesVoters.size,
      no: vote.noVoters.size,
      ok: false,
      reason: "expired",
    });
    logger.log(`[GROUP_VOTE] EXPIRED vid=${vote.id} group=${vote.groupOpenId} yes=${vote.yesVoters.size} no=${vote.noVoters.size}`);
    if (vote.lastReplyTarget) {
      await sendVoteReport(vote.lastReplyTarget, vote, nowMs);
    }
    return true;
  }

  function scheduleExpiryTimer(vote) {
    clearExpiryTimer(vote.id);
    const delayMs = Math.max(50, Number(vote.expiresAt || 0) - nowFn());
    const t = setTimeout(() => {
      void finalizeExpiredVote(vote.id);
    }, delayMs);
    t.unref?.();
    expiryTimers.set(vote.id, t);
  }

  function clearAllTimers() {
    for (const t of expiryTimers.values()) clearTimeout(t);
    expiryTimers.clear();
    for (const t of refreshTimers.values()) clearTimeout(t);
    refreshTimers.clear();
  }

  async function sendVoteCard(replyTarget, chatKey, vote, { includeButtons = true, updateState = true } = {}) {
    const rl = checkAndRecordSend(chatKey);
    if (!rl.allowed) return { sent: false, reason: rl.reason || "rate_limited" };
    const nowMs = nowFn();
    const tryKeyboard =
      includeButtons &&
      vote.status === "open" &&
      interactionEnabled &&
      nowMs >= keyboardDisabledUntil;
    const anonymous = Boolean(getGroupConfig(vote.groupOpenId).anonymous);
    const keyboard = tryKeyboard ? buildVoteInlineKeyboard(vote.id, { includeCancel: true, anonymous }) : null;
    const mdText = renderVoteCard(vote, { markdown: true, nowMs });
    const plainText = renderVoteCard(vote, { markdown: false, nowMs });

    let resp = null;
    let usedMarkdown = false;
    let usedKeyboard = false;

    try {
      if (markdownSupport && typeof bot?.sendMarkdown === "function") {
        try {
          resp = await bot.sendMarkdown(replyTarget, mdText, keyboard ? { keyboard } : undefined);
          usedMarkdown = true;
          usedKeyboard = Boolean(keyboard);
        } catch (mdErr) {
          if (isNonFallbackSendError(mdErr)) throw mdErr;
          if (keyboard && isKeyboardPermissionError(mdErr)) {
            keyboardDisabledUntil = nowMs + KEYBOARD_304037_BACKOFF_MS;
            logger.warn("[GROUP_VOTE] keyboard permission denied (304037), backing off to Markdown/text voting for 10m");
          } else {
            logger.warn("[GROUP_VOTE] sendMarkdown failed, retrying fallback:", mdErr?.message || mdErr);
          }
          try {
            if (keyboard) {
              resp = await bot.sendMarkdown(replyTarget, mdText);
              usedMarkdown = true;
            } else {
              throw mdErr;
            }
          } catch (mdOnlyErr) {
            if (isNonFallbackSendError(mdOnlyErr)) throw mdOnlyErr;
            resp = await bot.sendText(replyTarget, plainText);
          }
        }
      } else if (keyboard && typeof bot?.sendTextWithKeyboard === "function") {
        try {
          resp = await bot.sendTextWithKeyboard(replyTarget, plainText, keyboard);
          usedKeyboard = true;
        } catch (kbErr) {
          if (isNonFallbackSendError(kbErr)) throw kbErr;
          if (isKeyboardPermissionError(kbErr)) {
            keyboardDisabledUntil = nowMs + KEYBOARD_304037_BACKOFF_MS;
            logger.warn("[GROUP_VOTE] keyboard permission denied (304037), backing off to plain text voting for 10m");
          }
          resp = await bot.sendText(replyTarget, plainText);
        }
      } else {
        resp = await bot.sendText(replyTarget, plainText);
      }
    } catch (sendErr) {
      logger.warn(`[GROUP_VOTE] sendVoteCard failed vid=${vote.id}:`, sendErr?.message || sendErr);
      return { sent: false, reason: sendErr?.message || "send_failed" };
    }

    const mid = resp?.id || resp?.message?.id || "";
    if (mid) {
      recordCardHistory(vote, mid, nowMs);
      if (updateState && isSafeMessageId(mid)) {
        vote.cardMessageId = mid;
        vote.cardSentAt = nowMs;
      }
    }
    if (typeof onCardSent === "function" && mid) {
      try {
        onCardSent({ chatKey, messageId: mid, resp, text: plainText, ts: nowMs });
      } catch {}
    }
    return { sent: true, messageId: mid, markdown: usedMarkdown, keyboard: usedKeyboard };
  }

  function refreshVoteCard(vote, replyTarget, { force = false } = {}) {
    const prevChain = vote.refreshChain || Promise.resolve();
    const task = prevChain
      .catch(() => {})
      .then(async () => {
        if (vote.status !== "open") return;
        if (vote.cardRecallBroken) return;
        const nowMs = nowFn();
        if (!force && nowMs - Number(vote.lastRefreshAt || 0) < CARD_REFRESH_THROTTLE_MS) {
          return;
        }
        vote.lastRefreshAt = nowMs;
        const prevMid = vote.cardMessageId;
        const prevSentAt = Number(vote.cardSentAt || 0);
        // Send NEW card first so rate-limit/send failure never destroys the only visible vote card
        const sendRes = await sendVoteCard(replyTarget, vote.chatKey, vote, {
          includeButtons: true,
          updateState: false,
        });
        if (!sendRes.sent) return;
        const postSendMs = nowFn();
        if (vote.status !== "open") {
          if (sendRes.messageId) {
            recordCardHistory(vote, sendRes.messageId, postSendMs);
            await recallAllProcessCards(vote, postSendMs);
          }
          return;
        }
        if (sendRes.messageId && isSafeMessageId(sendRes.messageId)) {
          vote.cardMessageId = sendRes.messageId;
          vote.cardSentAt = postSendMs;
        }
        if (prevMid && prevMid !== sendRes.messageId && postSendMs - prevSentAt < 118 * 1000) {
          try {
            const r = await recallFn(bot, vote.groupOpenId, prevMid);
            if (r && r.ok !== false) {
              if (!vote.recalledCardIds) vote.recalledCardIds = new Set();
              vote.recalledCardIds.add(prevMid);
            } else if (!r || (r.reason !== "already_recalled_bot" && r.reason !== "already_recalled_other")) {
              logger.warn(`[GROUP_VOTE] refresh recall prev card failed vid=${vote.id} reason=${r?.reason || "empty_response"} code=${r?.code ?? ""}; pausing card replacement to avoid spam`);
              if (r?.reason !== "expired_2min") vote.cardRecallBroken = true;
            }
          } catch (err) {
            logger.warn(`[GROUP_VOTE] refresh recall prev card threw vid=${vote.id}; pausing card replacement to avoid spam:`, err?.message || err);
            vote.cardRecallBroken = true;
          }
        }
      });
    vote.refreshChain = task;
    return task;
  }

  function scheduleCardRefresh(vote, replyTarget) {
    vote.pendingReplyTarget = replyTarget;
    if (refreshDebounceMs <= 0) {
      return refreshVoteCard(vote, replyTarget, { force: true });
    }
    // Leading-delay coalesce: do not reset an active debounce timer so steady clicks still refresh smoothly
    if (refreshTimers.has(vote.id)) return null;
    const t = setTimeout(() => {
      refreshTimers.delete(vote.id);
      if (vote.status !== "open") return;
      const target = vote.pendingReplyTarget || vote.lastReplyTarget || replyTarget;
      vote.pendingReplyTarget = null;
      void refreshVoteCard(vote, target, { force: true });
    }, refreshDebounceMs);
    t.unref?.();
    refreshTimers.set(vote.id, t);
    return null;
  }

  async function sendPlainNotice(replyTarget, chatKey, text) {
    const rl = checkAndRecordSend(chatKey);
    if (!rl.allowed) return;
    await bot.sendText(replyTarget, text).catch((err) => {
      logger.warn(`[GROUP_VOTE] notice send failed chat=${chatKey}:`, err?.message || err);
    });
  }

  async function maybeRecallAnonTrigger(cfg, groupId, msg, vote) {
    if (!cfg?.anonymous) return;
    const triggerMid = String(msg?.messageId || "").trim();
    if (!triggerMid || !isSafeMessageId(triggerMid)) return;
    if (vote?.targetMessageId && triggerMid === vote.targetMessageId) return;
    try {
      const r = await recallFn(bot, groupId, triggerMid);
      if (r && r.ok !== false) {
        vote.triggerRecalled = true;
        vote.triggerMessageId = triggerMid;
        if (vote.lastReplyTarget?.msgId === triggerMid && !vote.lastReplyTarget?.eventId) {
          vote.lastReplyTarget = { scope: "group", targetId: groupId };
        }
        logger.log(`[GROUP_VOTE] anon trigger recalled vid=${vote.id} mid=${triggerMid.slice(-8)}`);
      } else if (r?.reason !== "already_recalled_bot" && r?.reason !== "already_recalled_other") {
        logger.warn(`[GROUP_VOTE] anon trigger recall failed vid=${vote.id} mid=${triggerMid.slice(-8)} reason=${r?.reason || "empty_response"} code=${r?.code ?? ""}`);
      } else {
        vote.triggerRecalled = true;
        vote.triggerMessageId = triggerMid;
        if (vote.lastReplyTarget?.msgId === triggerMid && !vote.lastReplyTarget?.eventId) {
          vote.lastReplyTarget = { scope: "group", targetId: groupId };
        }
      }
    } catch (err) {
      logger.warn(`[GROUP_VOTE] anon trigger recall threw vid=${vote.id}:`, err?.message || err);
    }
  }

  async function executePassedVote(vote, replyTarget) {
    const nowMs = nowFn();
    clearExpiryTimer(vote.id);
    try {
      if (vote.action === "recall") {
        const res = await recallFn(bot, vote.groupOpenId, vote.targetMessageId);
        vote.status = res.ok ? "passed" : "failed";
        vote.statusLabel = res.ok ? "已通过并撤回目标消息" : `票数已达标但撤回失败（${res.message}）`;
        pushAudit({
          vid: vote.id,
          groupOpenId: vote.groupOpenId,
          action: "recall",
          targetMessageId: vote.targetMessageId,
          yes: vote.yesVoters.size,
          no: vote.noVoters.size,
          ok: res.ok,
          reason: res.ok ? "ok" : res.reason,
        });
        logger.log(`[GROUP_VOTE] PASSED recall vid=${vote.id} group=${vote.groupOpenId} ok=${res.ok} reason=${res.reason || "ok"}`);
        await sendVoteReport(replyTarget, vote, nowMs);
        return res;
      }

      const res = await muteFn(bot, vote.groupOpenId, vote.targetOpenId, {
        op: "add",
        durationSec: vote.muteDurationSec,
        nowMs,
      });
      vote.status = res.ok ? "passed" : "failed";
      vote.statusLabel = res.ok
        ? `已通过并禁言 ${formatDurationZh(vote.muteDurationSec)}`
        : `票数已达标但禁言失败（${res.message}）`;
      pushAudit({
        vid: vote.id,
        groupOpenId: vote.groupOpenId,
        action: "mute",
        durationSec: vote.muteDurationSec,
        yes: vote.yesVoters.size,
        no: vote.noVoters.size,
        ok: res.ok,
        reason: res.ok ? "ok" : res.reason,
      });
      logger.log(`[GROUP_VOTE] PASSED mute vid=${vote.id} group=${vote.groupOpenId} dur=${vote.muteDurationSec}s ok=${res.ok} reason=${res.reason || "ok"}`);
      await sendVoteReport(replyTarget, vote, nowMs);
      return res;
    } catch (err) {
      vote.status = "failed";
      vote.statusLabel = `执行异常（${err?.message || err}）`;
      pushAudit({
        vid: vote.id,
        groupOpenId: vote.groupOpenId,
        action: vote.action,
        yes: vote.yesVoters.size,
        no: vote.noVoters.size,
        ok: false,
        reason: "exception",
      });
      logger.warn(`[GROUP_VOTE] executePassedVote exception vid=${vote.id}:`, err?.message || err);
      await sendVoteReport(replyTarget, vote, nowMs);
      return { ok: false, reason: "exception", message: String(err?.message || err) };
    } finally {
      activeVotes.delete(vote.id);
    }
  }

  async function castVote({ voteId, voterOpenId, voterName = "", choice, replyTarget, groupOpenId = "", onAck = null }) {
    const vote = activeVotes.get(String(voteId || "").trim());
    if (!vote) return { ok: false, ackCode: 1, message: `未找到进行中的投票 #${voteId}（可能已结束或已取消）。` };
    if (groupOpenId && vote.groupOpenId !== groupOpenId) {
      return { ok: false, ackCode: 4, message: "无权跨群投票。" };
    }
    if (!getGroupConfig(vote.groupOpenId).enabled) {
      clearExpiryTimer(vote.id);
      vote.status = "cancelled";
      vote.statusLabel = "因本群关闭投票功能而中止";
      activeVotes.delete(vote.id);
      return { ok: false, ackCode: 1, message: "本群风纪投票已关闭，当前投票已中止。" };
    }
    const nowMs = nowFn();
    if (vote.status !== "open") {
      return { ok: false, ackCode: 1, message: `投票 #${vote.id} 已结束。` };
    }
    if (nowMs >= vote.expiresAt) {
      await finalizeExpiredVote(vote.id);
      return { ok: false, ackCode: 1, message: `投票 #${vote.id} 已超时关闭。` };
    }
    if (choice !== "yes" && choice !== "no") {
      return { ok: false, ackCode: 1, message: "未知投票选项。" };
    }
    if (vote.yesVoters.has(voterOpenId) || vote.noVoters.has(voterOpenId)) {
      return { ok: false, ackCode: 3, message: `你已经给 #${vote.id} 投过票了，投票后不可更改。` };
    }
    if (choice === "yes") vote.yesVoters.add(voterOpenId);
    else vote.noVoters.add(voterOpenId);
    if (replyTarget) vote.lastReplyTarget = replyTarget;
    const resolvedName =
      sanitizeNickname(
        voterName ||
          (typeof resolveDisplayName === "function" ? resolveDisplayName(vote.chatKey, voterOpenId) : "") ||
          "群成员",
        24
      ) || "群成员";
    if (!Array.isArray(vote.ballots)) vote.ballots = [];
    vote.ballots.push({
      seq: vote.ballots.length + 1,
      voterOpenId,
      voterName: resolvedName,
      choice,
      ts: nowMs,
    });

    if (vote.yesVoters.size - vote.noVoters.size >= vote.threshold && vote.status === "open") {
      // Synchronous state transition prevents concurrent double execution
      vote.status = "executing";
      clearExpiryTimer(vote.id);
      if (typeof onAck === "function") await onAck(0);
      const execRes = await executePassedVote(vote, replyTarget);
      return { ok: true, ackCode: 0, acked: Boolean(onAck), executed: true, execOk: execRes.ok, vote };
    }

    // Rolling deadline: mute votes reset to 1m50s (or configured muteVoteDurationSec) on every new vote,
    // clamped to the 10m hard total ceiling; recall votes keep fixed target-message-ts + 1m52s deadline.
    if (vote.action === "mute") {
      const cfg = getGroupConfig(vote.groupOpenId);
      const maxExp = Number(vote.maxExpiresAt || (vote.createdAt + cfg.muteVoteMaxTotalSec * 1000));
      vote.expiresAt = Math.min(nowMs + cfg.muteVoteDurationSec * 1000, maxExp);
      scheduleExpiryTimer(vote);
    }

    if (typeof onAck === "function") await onAck(0);
    // Single start-card + final-report mode: do not send/recall replacement process cards on each ballot.
    return { ok: true, ackCode: 0, acked: Boolean(onAck), executed: false, vote };
  }

  async function cancelVote({ voteId, actorOpenId, actorName = "", isAdmin = false, replyTarget, groupOpenId = "", onAck = null }) {
    const vote = activeVotes.get(String(voteId || "").trim());
    if (!vote || vote.status !== "open") {
      return { ok: false, ackCode: 1, message: `未找到进行中的投票 #${voteId}。` };
    }
    if (groupOpenId && vote.groupOpenId !== groupOpenId) {
      return { ok: false, ackCode: 4, message: "无权跨群操作。" };
    }
    if (!isAdmin && actorOpenId !== vote.initiatorOpenId) {
      return { ok: false, ackCode: 5, message: "仅发起人或群管理员可以终止该投票。" };
    }
    const nowMs = nowFn();
    clearExpiryTimer(vote.id);
    vote.status = "cancelled";
    const resolvedActor =
      sanitizeNickname(
        actorName ||
          (typeof resolveDisplayName === "function" ? resolveDisplayName(vote.chatKey, actorOpenId) : "") ||
          "",
        24
      );
    const anon = Boolean(getGroupConfig(vote.groupOpenId).anonymous);
    vote.statusLabel = !anon && resolvedActor ? `已由 ${resolvedActor} 终止` : "已终止";
    activeVotes.delete(vote.id);
    if (typeof onAck === "function") await onAck(0);
    pushAudit({
      vid: vote.id,
      groupOpenId: vote.groupOpenId,
      action: "cancel",
      targetAction: vote.action,
      ok: true,
    });
    await sendVoteReport(replyTarget, vote, nowMs);
    return { ok: true, ackCode: 0, acked: Boolean(onAck), vote };
  }

  function sweepExpiredVotes(nowMs = nowFn()) {
    const expired = [];
    for (const [id, vote] of activeVotes.entries()) {
      if (vote.status === "open" && nowMs >= vote.expiresAt) {
        expired.push(vote);
        void finalizeExpiredVote(id);
      }
    }
    for (const [k, ts] of lastVoteCreatedAt.entries()) {
      if (nowMs - ts > 2 * 3600 * 1000) lastVoteCreatedAt.delete(k);
    }
    return expired;
  }

  function formatHelpText(cfg, isAdmin) {
    const lines = [
      `【群风纪投票】状态：${cfg.enabled ? "开启" : "关闭"} | 禁言门槛：净赞成 ${cfg.muteThreshold}（默认 ${formatDurationZh(cfg.defaultMuteSec)}）| 撤回门槛：净赞成 ${cfg.recallThreshold} | 匿名报告：${cfg.anonymous ? "开" : "关"} | 护主：${cfg.protectOwner ? "开" : "关"}`,
      "- 引用对方任意历史消息再发 /vote mute [时长]：不会 @ 吵到对方（若开启匿名模式，触发消息会在投票卡发出后被立即撤回）",
      "- 也支持 /vote mute <@成员|p_XX|昵称|已绑定QQ号|member_openid> [时长]（如 60s / 5m / 1h，纯数字按分钟）",
      "- 引用消息发 /vote recall：发起撤回该消息投票（受 QQ 2 分钟时限限制）",
      "- /vote members：查看本群已记录成员短 ID（p_XX）与昵称 | /vote binds：查看已绑定 QQ 号别名",
      "- /vote yes <ID> | /vote no <ID>：文本投票（不可更改）",
      "- /vote cancel <ID>：发起人或管理员终止整场投票 | /vote list | /vote status",
    ];
    if (isAdmin) {
      lines.push("【群管理配置（实时群管理员 / OWNER 可用）】");
      lines.push("- /vote on | off");
      lines.push("- /vote bind <QQ号> <@成员|引用|p_XX|昵称|member_openid> | /vote unbind <QQ号>");
      lines.push("- /vote config mute-votes <2-50> | recall-votes <2-50>");
      lines.push("- /vote config mute-sec <10-86400 或 5m/1h> | vote-sec <30-118> | cooldown <0-3600>");
      lines.push("- /vote config anon on | off（匿名模式：触发消息发卡后立即撤回，按钮回退静默回调，终局报告匿名）");
      lines.push("- /vote config protect-owner on | off（默认关闭，允许投票禁言/撤回机器人 OWNER）");
      lines.push("- /vote unmute <@成员|引用|p_XX|昵称|已绑定QQ号|member_openid>");
    }
    return lines.join("\n");
  }

  async function handleCommand({
    rawText,
    chatKey,
    groupId,
    msg,
    person,
    primarySenderId,
    isOwner,
    quotedModEntry = null,
  }) {
    const m = String(rawText || "").trim().match(VOTE_CMD_RE);
    if (!m) return false;
    if (msg?.kind !== "group" || !groupId) {
      await sendPlainNotice(msg.replyTarget, chatKey, "/vote 仅在群聊中可用。");
      return true;
    }
    if (!enabled) {
      await sendPlainNotice(msg.replyTarget, chatKey, "群投票风纪功能未启用（请管理员配置 GROUP_VOTE_ENABLED=1）。");
      return true;
    }

    const liveRole = normalizeMemberRole(msg?.raw?.author?.member_role);
    if (liveRole && roleTracker) {
      roleTracker.observeMemberRole(groupId, primarySenderId, liveRole, nowFn());
    }
    // Fail-closed: config & unmute strictly require live member_role (admin/owner) or OWNER_OPENIDS
    const isAdmin = roleTracker
      ? roleTracker.isGroupAdmin(groupId, primarySenderId, { liveRole, isOwner, allowCache: false })
      : Boolean(isOwner || liveRole === "admin" || liveRole === "owner");

    const cfg = getGroupConfig(groupId);
    const argStr = String(m[1] || "").trim();
    if (!argStr || argStr.toLowerCase() === "help") {
      await sendPlainNotice(msg.replyTarget, chatKey, formatHelpText(cfg, isAdmin));
      return true;
    }

    const tokens = argStr.split(/\s+/);
    const sub = tokens[0].toLowerCase();
    const rest = argStr.slice(tokens[0].length).trim();

    if (sub === "status") {
      const botStat = roleTracker ? roleTracker.getBotStatus(groupId) : { botRole: "", botPermissions: {} };
      const permStr = Object.keys(botStat.botPermissions).length
        ? Object.entries(botStat.botPermissions).map(([k, v]) => `${k}=${v ? "开" : "关"}`).join(", ")
        : "待角色事件更新";
      await sendPlainNotice(
        msg.replyTarget,
        chatKey,
        `【本群投票配置】\n` +
          `开关：${cfg.enabled ? "开启" : "关闭"} | 匿名报告：${cfg.anonymous ? "开启" : "关闭"} | 护主(禁投OWNER)：${cfg.protectOwner ? "开启" : "关闭"} | 禁言门槛：净赞成 ${cfg.muteThreshold}（默认 ${formatDurationZh(cfg.defaultMuteSec)}，上限 ${formatDurationZh(cfg.maxMuteSec)}）\n` +
          `撤回门槛：净赞成 ${cfg.recallThreshold} | 发起冷却：${cfg.cooldownSec}s | 禁言投票时长：${cfg.muteVoteDurationSec}s\n` +
          `按钮状态：${interactionEnabled && nowFn() >= keyboardDisabledUntil ? "启用（遇304037自动降级文本）" : "纯文本/降级模式"}\n` +
          `机器人群角色：${botStat.botRole || "未知"}（${permStr}）`
      );
      return true;
    }

    if (sub === "list") {
      sweepExpiredVotes();
      const opens = [...activeVotes.values()].filter((v) => v.groupOpenId === groupId && v.status === "open");
      if (opens.length === 0) {
        await sendPlainNotice(msg.replyTarget, chatKey, "当前本群没有进行中的投票。");
        return true;
      }
      await sendPlainNotice(
        msg.replyTarget,
        chatKey,
        opens.map((v) => formatVoteSummaryLines(v).slice(0, 5).join(" | ")).join("\n")
      );
      return true;
    }

    if (sub === "on" || sub === "off") {
      if (!isAdmin) {
        await sendPlainNotice(msg.replyTarget, chatKey, "仅群管理员/群主或 OWNER 可以开关群投票功能。");
        return true;
      }
      updateGroupConfig(groupId, { enabled: sub === "on" });
      if (sub === "off") {
        let closed = 0;
        for (const [id, vote] of activeVotes.entries()) {
          if (vote.groupOpenId === groupId && vote.status === "open") {
            clearExpiryTimer(id);
            vote.status = "cancelled";
            vote.statusLabel = "因关闭投票功能而终止";
            activeVotes.delete(id);
            pushAudit({ vid: id, groupOpenId: groupId, action: "cancel_off", targetAction: vote.action, ok: true });
            closed += 1;
          }
        }
        await sendPlainNotice(
          msg.replyTarget,
          chatKey,
          `已关闭本群风纪投票${closed > 0 ? `，并中止了 ${closed} 个进行中的投票` : ""}。`
        );
        return true;
      }
      await sendPlainNotice(msg.replyTarget, chatKey, "已开启本群风纪投票。");
      return true;
    }

    if (sub === "config") {
      if (!isAdmin) {
        await sendPlainNotice(msg.replyTarget, chatKey, "仅群管理员/群主或 OWNER 可以调整投票阈值。");
        return true;
      }
      const key = (tokens[1] || "").toLowerCase();
      const valRaw = tokens[2] || "";
      if (key === "mute-votes") {
        const n = Math.floor(Number(valRaw));
        if (!valRaw || !Number.isFinite(n) || n < 2 || n > 50) {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config mute-votes <2-50>");
          return true;
        }
        updateGroupConfig(groupId, { muteThreshold: n });
        await sendPlainNotice(msg.replyTarget, chatKey, `本群禁言投票门槛已设为 ${n} 票。`);
        return true;
      }
      if (key === "recall-votes") {
        const n = Math.floor(Number(valRaw));
        if (!valRaw || !Number.isFinite(n) || n < 2 || n > 50) {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config recall-votes <2-50>");
          return true;
        }
        updateGroupConfig(groupId, { recallThreshold: n });
        await sendPlainNotice(msg.replyTarget, chatKey, `本群撤回投票门槛已设为 ${n} 票。`);
        return true;
      }
      if (key === "mute-sec") {
        const sec = parseDurationToSec(valRaw, { bareUnit: "s", min: 10, max: cfg.maxMuteSec });
        if (sec === null) {
          await sendPlainNotice(msg.replyTarget, chatKey, `用法：/vote config mute-sec <10-${cfg.maxMuteSec} 或 5m/1h>`);
          return true;
        }
        updateGroupConfig(groupId, { defaultMuteSec: sec });
        await sendPlainNotice(msg.replyTarget, chatKey, `本群默认投票禁言时长已设为 ${formatDurationZh(sec)}。`);
        return true;
      }
      if (key === "cooldown") {
        const n = Math.floor(Number(valRaw));
        if (!valRaw || !Number.isFinite(n) || n < 0 || n > 3600) {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config cooldown <0-3600>");
          return true;
        }
        updateGroupConfig(groupId, { cooldownSec: n });
        await sendPlainNotice(msg.replyTarget, chatKey, `本群发起投票冷却已设为 ${n} 秒。`);
        return true;
      }
      if (key === "vote-sec") {
        const sec = parseDurationToSec(valRaw, { bareUnit: "s", min: 30, max: 118 });
        if (sec === null) {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config vote-sec <30-118>（禁言投票每票重置的空闲期限，默认 110 秒 / 1 分 50 秒）");
          return true;
        }
        updateGroupConfig(groupId, { muteVoteDurationSec: sec });
        await sendPlainNotice(
          msg.replyTarget,
          chatKey,
          `本群禁言投票每票重置期限已设为 ${formatDurationZh(sec)}（总上限 ${formatDurationZh(cfg.muteVoteMaxTotalSec)}；撤回投票固定在消息发出后 ${formatDurationZh(cfg.recallVoteEndOffsetSec)} 截止不重置）。`
        );
        return true;
      }
      if (key === "anon" || key === "anonymous") {
        const v = valRaw.toLowerCase();
        if (v !== "on" && v !== "off" && v !== "true" && v !== "false" && v !== "1" && v !== "0") {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config anon on | off");
          return true;
        }
        const nextAnon = v === "on" || v === "true" || v === "1";
        updateGroupConfig(groupId, { anonymous: nextAnon });
        await sendPlainNotice(
          msg.replyTarget,
          chatKey,
          `本群投票结算报告已设为：${nextAnon ? "匿名（隐藏投票人姓名）" : "实名（显示赞成/反对成员与顺序）"}。`
        );
        return true;
      }
      if (key === "protect-owner" || key === "protect_owner") {
        const v = valRaw.toLowerCase();
        if (v !== "on" && v !== "off" && v !== "true" && v !== "false" && v !== "1" && v !== "0") {
          await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote config protect-owner on | off");
          return true;
        }
        const nextProtect = v === "on" || v === "true" || v === "1";
        updateGroupConfig(groupId, { protectOwner: nextProtect });
        await sendPlainNotice(
          msg.replyTarget,
          chatKey,
          `本群护主模式（保护机器人 OWNER 不被投票禁言/撤回）已设为：${nextProtect ? "开启" : "关闭"}。`
        );
        return true;
      }
      await sendPlainNotice(
        msg.replyTarget,
        chatKey,
        "可用配置项：/vote config mute-votes <2-50> | recall-votes <2-50> | mute-sec <10-86400> | vote-sec <30-118> | cooldown <0-3600> | anon on|off | protect-owner on|off"
      );
      return true;
    }

    if (sub === "members") {
      if (typeof listMembers !== "function") {
        await sendPlainNotice(msg.replyTarget, chatKey, "当前实例未接入成员短 ID 索引。");
        return true;
      }
      const list = listMembers(chatKey, 30);
      if (!Array.isArray(list) || list.length === 0) {
        await sendPlainNotice(msg.replyTarget, chatKey, "本群暂无已记录发言的成员（成员发过消息后自动登记 p_XX）。");
        return true;
      }
      const lines = list.map((m) => `- ${m.pid} · ${m.name}`);
      await sendPlainNotice(msg.replyTarget, chatKey, `【本群已记录成员（前 ${list.length} 人）】\n${lines.join("\n")}\n用法：/vote mute p_XX [时长]（不会 @ 吵到对方）`);
      return true;
    }

    if (sub === "binds") {
      const aliases = cfg.qqAliases || {};
      const entries = Object.entries(aliases);
      if (entries.length === 0) {
        await sendPlainNotice(msg.replyTarget, chatKey, "本群尚未绑定 QQ 号别名（管理员可用 /vote bind <QQ号> <@成员|引用|p_XX|昵称> 绑定）。");
        return true;
      }
      const lines = entries.slice(0, 40).map(([qq, rec]) => `- ${qq} → ${sanitizeNickname(rec?.name || "群成员", 24)}${rec?.pid ? ` (${rec.pid})` : ""}`);
      await sendPlainNotice(msg.replyTarget, chatKey, `【本群 QQ 号别名（${entries.length} 条）】\n${lines.join("\n")}`);
      return true;
    }

    if (sub === "bind") {
      if (!isAdmin) {
        await sendPlainNotice(msg.replyTarget, chatKey, "仅群管理员/群主或 OWNER 可以绑定 QQ 号别名。");
        return true;
      }
      const qqNum = String(tokens[1] || "").trim();
      if (!QQ_ALIAS_RE.test(qqNum)) {
        await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote bind <5-12位QQ号> <@成员|引用对方消息|p_XX|昵称|member_openid>");
        return true;
      }
      const rawMentions = Array.isArray(msg.mentions) ? msg.mentions : Array.isArray(msg?.raw?.mentions) ? msg.raw.mentions : [];
      const mentionTarget = rawMentions.find((u) => u && !u.is_you && !u.bot && isSafeOpenId(u.member_openid || u.id));
      let targetUid = "";
      let targetName = "";
      let targetPid = "";
      if (mentionTarget) {
        targetUid = String(mentionTarget.member_openid || mentionTarget.id).trim();
        targetName = sanitizeNickname(mentionTarget.member_nickname || mentionTarget.nickname || mentionTarget.username || "群成员", 24);
        if (typeof resolveMember === "function") {
          const r = resolveMember(chatKey, targetUid);
          if (r?.status === "ok" && r.member) {
            if (r.member.pid) targetPid = r.member.pid;
            if (r.member.name) targetName = r.member.name;
          }
        }
      } else if (tokens[2]) {
        const looked = resolveMemberToken(groupId, chatKey, cfg, tokens.slice(2).join(" "));
        if (looked.status === "ambiguous") {
          await sendPlainNotice(msg.replyTarget, chatKey, `匹配到多个成员，请改用 p_XX 或 @：${formatAmbiguousCandidates(looked.candidates)}`);
          return true;
        }
        if (looked.status === "ok") {
          targetUid = looked.member.openId;
          targetName = looked.member.name;
          targetPid = looked.member.pid || "";
        }
      } else if (quotedModEntry && isSafeOpenId(quotedModEntry.senderOpenId) && !quotedModEntry.isBot) {
        targetUid = quotedModEntry.senderOpenId;
        targetName = sanitizeNickname(quotedModEntry.senderName || "群成员", 24);
        targetPid = String(quotedModEntry.personId || "");
      }
      if (!targetUid) {
        await sendPlainNotice(msg.replyTarget, chatKey, "未定位到目标成员：请配合 @成员、引用对方历史消息、或提供 p_XX / 昵称 / member_openid。");
        return true;
      }
      const nextAliases = { ...(cfg.qqAliases || {}) };
      if (!nextAliases[qqNum] && Object.keys(nextAliases).length >= MAX_QQ_ALIASES_PER_GROUP) {
        await sendPlainNotice(msg.replyTarget, chatKey, `本群别名已达上限（${MAX_QQ_ALIASES_PER_GROUP}），请先 /vote unbind 旧项。`);
        return true;
      }
      nextAliases[qqNum] = {
        openId: targetUid,
        name: targetName || "群成员",
        ...(targetPid ? { pid: targetPid } : {}),
        boundBy: primarySenderId,
        updatedAt: nowFn(),
      };
      updateGroupConfig(groupId, { qqAliases: nextAliases });
      await sendPlainNotice(msg.replyTarget, chatKey, `已在本群绑定：${qqNum} → ${targetName || "群成员"}${targetPid ? ` (${targetPid})` : ""}。之后可直接发 /vote mute ${qqNum} [时长]（不会 @ 到对方）。`);
      return true;
    }

    if (sub === "unbind") {
      if (!isAdmin) {
        await sendPlainNotice(msg.replyTarget, chatKey, "仅群管理员/群主或 OWNER 可以解除 QQ 号别名绑定。");
        return true;
      }
      const qqNum = String(tokens[1] || "").trim();
      if (!QQ_ALIAS_RE.test(qqNum) || !cfg.qqAliases?.[qqNum]) {
        await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote unbind <已绑定的QQ号>");
        return true;
      }
      const nextAliases = { ...(cfg.qqAliases || {}) };
      delete nextAliases[qqNum];
      updateGroupConfig(groupId, { qqAliases: nextAliases });
      await sendPlainNotice(msg.replyTarget, chatKey, `已解除本群 QQ 号别名：${qqNum}。`);
      return true;
    }

    if (sub === "unmute") {
      if (!isAdmin) {
        await sendPlainNotice(msg.replyTarget, chatKey, "仅群管理员/群主或 OWNER 可以解除禁言。");
        return true;
      }
      const mentionTarget = (Array.isArray(msg.mentions) ? msg.mentions : Array.isArray(msg?.raw?.mentions) ? msg.raw.mentions : []).find(
        (u) => u && !u.is_you && !u.bot && isSafeOpenId(u.member_openid || u.id)
      );
      const rawArgId = rest.replace(/^<@!?|>$/g, "").trim();
      let targetUid = "";
      if (mentionTarget) {
        targetUid = String(mentionTarget.member_openid || mentionTarget.id).trim();
      } else if (rawArgId) {
        const looked = resolveMemberToken(groupId, chatKey, cfg, rawArgId);
        if (looked.status === "ambiguous") {
          await sendPlainNotice(msg.replyTarget, chatKey, `匹配到多个成员，请改用 p_XX 或 QQ 别名：${formatAmbiguousCandidates(looked.candidates)}`);
          return true;
        }
        if (looked.status === "ok") targetUid = looked.member.openId;
        else if (isSafeOpenId(rawArgId)) targetUid = rawArgId;
      } else if (quotedModEntry?.senderOpenId) {
        targetUid = quotedModEntry.senderOpenId;
      }
      if (!targetUid) {
        await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote unmute <@成员|引用|p_XX|昵称|已绑定QQ号|member_openid>");
        return true;
      }
      const res = await muteFn(bot, groupId, targetUid, { op: "del" });
      pushAudit({ groupOpenId: groupId, action: "unmute", ok: res.ok, reason: res.ok ? "ok" : res.reason });
      await sendPlainNotice(
        msg.replyTarget,
        chatKey,
        res.ok ? "已解除目标成员禁言。" : `解除禁言失败：${res.message}`
      );
      return true;
    }

    if (sub === "yes" || sub === "no") {
      const vid = tokens[1] || "";
      if (!vid) {
        await sendPlainNotice(msg.replyTarget, chatKey, `用法：/vote ${sub} <投票ID>`);
        return true;
      }
      const res = await castVote({
        voteId: vid,
        voterOpenId: primarySenderId,
        voterName: person?.name || "",
        choice: sub,
        replyTarget: msg.replyTarget,
        groupOpenId: groupId,
      });
      if (!res.ok) await sendPlainNotice(msg.replyTarget, chatKey, res.message);
      return true;
    }

    if (sub === "cancel") {
      const vid = tokens[1] || "";
      if (!vid) {
        await sendPlainNotice(msg.replyTarget, chatKey, "用法：/vote cancel <投票ID>");
        return true;
      }
      const res = await cancelVote({
        voteId: vid,
        actorOpenId: primarySenderId,
        actorName: person?.name || "",
        isAdmin,
        replyTarget: msg.replyTarget,
        groupOpenId: groupId,
      });
      if (!res.ok) await sendPlainNotice(msg.replyTarget, chatKey, res.message);
      return true;
    }

    if (sub === "recall" || sub === "mute") {
      if (!cfg.enabled) {
        await sendPlainNotice(msg.replyTarget, chatKey, "本群尚未开启风纪投票，请群管理员先发送 /vote on。");
        return true;
      }
      const nowMs = nowFn();
      if (!isAdmin && cfg.cooldownSec > 0) {
        const cdKey = `${groupId}:${primarySenderId}`;
        const prevTs = lastVoteCreatedAt.get(cdKey) || 0;
        const waitSec = Math.ceil((prevTs + cfg.cooldownSec * 1000 - nowMs) / 1000);
        if (waitSec > 0) {
          await sendPlainNotice(msg.replyTarget, chatKey, `发起投票冷却中，请 ${waitSec} 秒后再试。`);
          return true;
        }
      }

      if (sub === "recall") {
        if (!quotedModEntry || !isSafeMessageId(quotedModEntry.messageId)) {
          const extArr = Array.isArray(msg?.raw?.message_scene?.ext) ? msg.raw.message_scene.ext : [];
          const extRefKv = extArr.find((x) => typeof x === "string" && x.startsWith("ref_msg_idx="));
          const extRefVal = extRefKv ? extRefKv.slice("ref_msg_idx=".length).trim() : "";
          const el0Idx = String(msg?.msgElements?.[0]?.msg_idx || "").trim();
          logger.log(
            `[GROUP_VOTE] recall missing quote ref chat=${chatKey} msgType=${msg?.msgType ?? "?"} refPrefix=${String(msg?.refMsgIdx || "").slice(0, 24)} refLen=${String(msg?.refMsgIdx || "").length} el0IdxPrefix=${el0Idx.slice(0, 24)} el0Len=${el0Idx.length} extRefDiff=${extRefVal && el0Idx ? (extRefVal !== el0Idx ? 1 : 0) : -1} el0ContentLen=${String(msg?.msgElements?.[0]?.content || "").length} extKeys=${extArr.map((x) => String(x).split("=")[0]).join(",")} rawRefHit=${quotedModEntry ? "no_mid" : "null"}`
          );
          await sendPlainNotice(msg.replyTarget, chatKey, "请引用需要撤回的消息再发 /vote recall。");
          return true;
        }
        if (quotedModEntry.isBot) {
          await sendPlainNotice(msg.replyTarget, chatKey, "暂不支持投票撤回机器人自己的消息。");
          return true;
        }
        const targetRole =
          normalizeMemberRole(quotedModEntry.memberRole) ||
          (roleTracker ? roleTracker.getCachedRole(groupId, quotedModEntry.senderOpenId) : "");
        if (targetRole === "admin" || targetRole === "owner") {
          await sendPlainNotice(msg.replyTarget, chatKey, "无法发起对群主或管理员消息的撤回投票。");
          return true;
        }
        if (cfg.protectOwner && quotedModEntry.senderOpenId && ownerOpenIds.has(quotedModEntry.senderOpenId)) {
          await sendPlainNotice(msg.replyTarget, chatKey, "无法发起对机器人 OWNER 消息的撤回投票（管理员可发 /vote config protect-owner off 关闭护主）。");
          return true;
        }
        const targetSentAtMs = Number(quotedModEntry.ts || 0) || nowMs;
        const expiresAtMs = targetSentAtMs + cfg.recallVoteEndOffsetSec * 1000;
        const remainingRecallSec = (expiresAtMs - nowMs) / 1000;
        if (remainingRecallSec < cfg.minRecallRemainingSec) {
          const ageSec = Math.max(0, Math.floor((nowMs - targetSentAtMs) / 1000));
          await sendPlainNotice(
            msg.replyTarget,
            chatKey,
            `该消息已发送约 ${ageSec} 秒，距撤回投票截止（消息发出后 ${formatDurationZh(cfg.recallVoteEndOffsetSec)}）不足 ${cfg.minRecallRemainingSec} 秒，无法开启撤回投票。`
          );
          return true;
        }
        const vid = nextVoteId();
        const vote = {
          id: vid,
          chatKey,
          groupOpenId: groupId,
          action: "recall",
          targetMessageId: quotedModEntry.messageId,
          targetOpenId: quotedModEntry.senderOpenId || "",
          targetName: sanitizeNickname(quotedModEntry.senderName || "群成员", 24),
          targetExcerpt: sanitizePromptText(quotedModEntry.text || "", 40),
          initiatorOpenId: primarySenderId,
          initiatorName: sanitizeNickname(person?.name || "群成员", 24),
          threshold: cfg.recallThreshold,
          yesVoters: new Set([primarySenderId]),
          noVoters: new Set(),
          ballots: [{ seq: 1, voterOpenId: primarySenderId, voterName: sanitizeNickname(person?.name || "群成员", 24), choice: "yes", ts: nowMs }],
          cardHistory: [],
          recalledCardIds: new Set(),
          lastReplyTarget: msg.replyTarget,
          createdAt: nowMs,
          expiresAt: expiresAtMs,
          status: "open",
          statusLabel: "",
          cardMessageId: "",
          cardSentAt: 0,
          lastRefreshAt: nowMs,
        };
        activeVotes.set(vid, vote);
        const cdKey = `${groupId}:${primarySenderId}`;
        const prevCooldownTs = lastVoteCreatedAt.get(cdKey);
        lastVoteCreatedAt.set(cdKey, nowMs);
        const cardRes = await sendVoteCard(msg.replyTarget, chatKey, vote, { includeButtons: true });
        if (!cardRes.sent) {
          activeVotes.delete(vid);
          if (prevCooldownTs === undefined) lastVoteCreatedAt.delete(cdKey);
          else lastVoteCreatedAt.set(cdKey, prevCooldownTs);
          return true;
        }
        await maybeRecallAnonTrigger(cfg, groupId, msg, vote);
        scheduleExpiryTimer(vote);
        if (vote.yesVoters.size - vote.noVoters.size >= vote.threshold && vote.status === "open") {
          vote.status = "executing";
          await executePassedVote(vote, msg.replyTarget);
        }
        return true;
      }

      // sub === "mute"
      const rawMentions = Array.isArray(msg.mentions) ? msg.mentions : Array.isArray(msg?.raw?.mentions) ? msg.raw.mentions : [];
      const explicitOtherBot = rawMentions.find((u) => u && !u.is_you && u.bot);
      const mentionTarget = rawMentions.find(
        (u) => u && !u.is_you && !u.bot && isSafeOpenId(u.member_openid || u.id)
      );
      if (!mentionTarget && explicitOtherBot) {
        await sendPlainNotice(msg.replyTarget, chatKey, "无法对机器人发起禁言投票。");
        return true;
      }
      let targetOpenId = "";
      let targetName = "";
      let targetRole = "";
      let targetIsBot = false;
      let targetTokenIdx = -1;
      if (mentionTarget) {
        targetOpenId = String(mentionTarget.member_openid || mentionTarget.id).trim();
        targetName = sanitizeNickname(mentionTarget.member_nickname || mentionTarget.nickname || mentionTarget.username || "群成员", 24);
        targetRole = normalizeMemberRole(mentionTarget.member_role);
        targetIsBot = Boolean(mentionTarget.bot);
      } else {
        // Support selector tokens (QQ alias / p_XX / nickname / 32-hex openId) before OR after duration token (e.g. "123456 30s" or "30s 123456")
        const nonMentionTokens = tokens.slice(1);
        for (let i = 0; i < nonMentionTokens.length; i++) {
          const tok = nonMentionTokens[i];
          if (/^\d+[smhd]$/i.test(tok)) continue; // explicit unit duration, not a member selector
          const looked = resolveMemberToken(groupId, chatKey, cfg, tok);
          if (looked.status === "ambiguous") {
            await sendPlainNotice(msg.replyTarget, chatKey, `匹配到多个成员，请改用 p_XX 或绑定 QQ 别名：${formatAmbiguousCandidates(looked.candidates)}`);
            return true;
          }
          if (looked.status === "ok") {
            targetOpenId = looked.member.openId;
            targetName = looked.member.name;
            targetTokenIdx = i + 1;
            break;
          }
        }
        if (!targetOpenId && quotedModEntry && isSafeOpenId(quotedModEntry.senderOpenId)) {
          targetOpenId = quotedModEntry.senderOpenId;
          targetName = sanitizeNickname(quotedModEntry.senderName || "群成员", 24);
          targetRole = normalizeMemberRole(quotedModEntry.memberRole);
          targetIsBot = Boolean(quotedModEntry.isBot);
        }
      }
      if (!targetOpenId) {
        await sendPlainNotice(
          msg.replyTarget,
          chatKey,
          "请引用对方任意历史消息（不会 @ 吵到对方；匿名模式下触发消息发卡后即撤回），或使用 @成员 / p_XX / 昵称 / 已绑定QQ号 / member_openid 再发 /vote mute [时长]。"
        );
        return true;
      }
      if (targetIsBot) {
        await sendPlainNotice(msg.replyTarget, chatKey, "无法对机器人发起禁言投票。");
        return true;
      }
      if (cfg.protectOwner && ownerOpenIds.has(targetOpenId)) {
        await sendPlainNotice(msg.replyTarget, chatKey, "无法对机器人 OWNER 发起禁言投票（管理员可发 /vote config protect-owner off 关闭护主）。");
        return true;
      }
      const effectiveRole = targetRole || (roleTracker ? roleTracker.getCachedRole(groupId, targetOpenId) : "");
      if (effectiveRole === "admin" || effectiveRole === "owner") {
        await sendPlainNotice(msg.replyTarget, chatKey, "无法对群主或管理员发起禁言投票。");
        return true;
      }

      let muteDurationSec = cfg.defaultMuteSec;
      const durToken = tokens
        .slice(1)
        .filter((_, idx) => idx + 1 !== targetTokenIdx)
        .find((t) => /^\d+[smhd]?$/i.test(t));
      if (durToken) {
        const parsed = parseDurationToSec(durToken, { bareUnit: "m", min: 10, max: cfg.maxMuteSec });
        if (parsed === null) {
          await sendPlainNotice(msg.replyTarget, chatKey, `禁言时长无效，允许 10 秒 ~ ${formatDurationZh(cfg.maxMuteSec)}（例：60s、5m、1h 或纯数字分钟）。`);
          return true;
        }
        muteDurationSec = parsed;
      }

      const vid = nextVoteId();
      const vote = {
        id: vid,
        chatKey,
        groupOpenId: groupId,
        action: "mute",
        targetMessageId: quotedModEntry?.messageId || "",
        targetOpenId,
        targetName: targetName || "群成员",
        targetExcerpt: quotedModEntry ? sanitizePromptText(quotedModEntry.text || "", 40) : "",
        muteDurationSec,
        initiatorOpenId: primarySenderId,
        initiatorName: sanitizeNickname(person?.name || "群成员", 24),
        threshold: cfg.muteThreshold,
        yesVoters: new Set([primarySenderId]),
        noVoters: new Set(),
        ballots: [{ seq: 1, voterOpenId: primarySenderId, voterName: sanitizeNickname(person?.name || "群成员", 24), choice: "yes", ts: nowMs }],
        cardHistory: [],
        recalledCardIds: new Set(),
        lastReplyTarget: msg.replyTarget,
        createdAt: nowMs,
        expiresAt: nowMs + Math.min(cfg.muteVoteDurationSec, cfg.muteVoteMaxTotalSec) * 1000,
        maxExpiresAt: nowMs + cfg.muteVoteMaxTotalSec * 1000,
        pendingReplyTarget: null,
        status: "open",
        statusLabel: "",
        cardMessageId: "",
        cardSentAt: 0,
        lastRefreshAt: nowMs,
      };
      activeVotes.set(vid, vote);
      const cdKey = `${groupId}:${primarySenderId}`;
      const prevCooldownTs = lastVoteCreatedAt.get(cdKey);
      lastVoteCreatedAt.set(cdKey, nowMs);
      const cardRes = await sendVoteCard(msg.replyTarget, chatKey, vote, { includeButtons: true });
      if (!cardRes.sent) {
        activeVotes.delete(vid);
        if (prevCooldownTs === undefined) lastVoteCreatedAt.delete(cdKey);
        else lastVoteCreatedAt.set(cdKey, prevCooldownTs);
        return true;
      }
      await maybeRecallAnonTrigger(cfg, groupId, msg, vote);
      scheduleExpiryTimer(vote);
      if (vote.yesVoters.size - vote.noVoters.size >= vote.threshold && vote.status === "open") {
        vote.status = "executing";
        await executePassedVote(vote, msg.replyTarget);
      }
      return true;
    }

    await sendPlainNotice(msg.replyTarget, chatKey, formatHelpText(cfg, isAdmin));
    return true;
  }

  async function handleVoteCallback({ rawData, groupId, senderId, isOwner, replyTarget, onAck = null }) {
    const m = String(rawData || "").trim().match(/^vote:([ynx]):([a-z0-9]{2,12})$/i);
    if (!m) return { handled: false };
    if (!enabled) return { handled: true, ackCode: 1, acked: false };
    const op = m[1].toLowerCase();
    const vid = m[2].toLowerCase();
    if (op === "y" || op === "n") {
      const res = await castVote({
        voteId: vid,
        voterOpenId: senderId,
        choice: op === "y" ? "yes" : "no",
        replyTarget,
        groupOpenId: groupId,
        onAck,
      });
      return { handled: true, ackCode: res.ackCode, acked: Boolean(res.acked) };
    }
    const isAdmin = roleTracker
      ? roleTracker.isGroupAdmin(groupId, senderId, { isOwner, allowCache: true, cacheMaxAgeMs: 10 * 60 * 1000, nowMs: nowFn() })
      : Boolean(isOwner);
    const res = await cancelVote({
      voteId: vid,
      actorOpenId: senderId,
      isAdmin,
      replyTarget,
      groupOpenId: groupId,
      onAck,
    });
    return { handled: true, ackCode: res.ackCode, acked: Boolean(res.acked) };
  }

  return {
    enabled,
    isCommand: isVoteCommandText,
    getGroupConfig,
    handleCommand,
    handleVoteCallback,
    sweepExpiredVotes,
    getActiveVoteCount: () => activeVotes.size,
    clearAllTimers,
    flushSync,
  };
}
