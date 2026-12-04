import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { atomicWriteJson } from "../../storage-guards.mjs";

const MAX_GROUPS = 2000;
const MAX_COOLDOWN_ENTRIES = 4000;
const MAX_CUSTOM_LIST_ITEMS = 200;
const MAX_TRACKED_USERS_PER_GROUP = 500;
const MAX_TRACKED_CARDS_PER_GROUP = 1200;
const MAX_WORD_LEN = 32;
const SAVE_DEBOUNCE_MS = 1200;

export const VALID_REPLY_MODES = new Set(["image", "text", "both"]);

function sanitizeWord(raw) {
  return String(raw || "")
    .normalize("NFKC")
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, MAX_WORD_LEN);
}

function clampInt(val, fallback, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function createEmptyGroupState(defaults) {
  return {
    enabled: Boolean(defaults.defaultGroupEnabled),
    cooldownSec: defaults.defaultCooldownSec,
    probability: defaults.defaultProbability,
    replyMode: defaults.defaultReplyMode,
    blacklist: [],
    whitelist: [],
    totalTriggers: 0,
    cardCounts: Object.create(null),
    userCounts: Object.create(null),
    userNames: Object.create(null),
    lastUpdatedAt: 0,
  };
}

function hydrateSafeDict(rawObj, maxEntries, valueValidator) {
  const out = Object.create(null);
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) return out;
  let count = 0;
  for (const [k, v] of Object.entries(rawObj)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (count >= maxEntries) break;
    const cleaned = valueValidator(v);
    if (cleaned !== undefined) {
      out[k] = cleaned;
      count++;
    }
  }
  return out;
}

function hydrateWordList(rawArr) {
  if (!Array.isArray(rawArr)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawArr) {
    const w = sanitizeWord(item);
    if (!w) continue;
    const lower = w.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    out.push(w);
    if (out.length >= MAX_CUSTOM_LIST_ITEMS) break;
  }
  return out;
}

/**
 * Persistent per-group configuration, cooldown tracker, and meme statistics store.
 * Stored inside BOT_DATA_DIR/sts-meme/state.json (outside model workspace).
 */
export function createStsMemeStore({
  stateFile,
  defaultGroupEnabled = true,
  defaultCooldownSec = 30,
  defaultProbability = 100,
  defaultReplyMode = "image",
  logger = console,
} = {}) {
  const defaults = {
    defaultGroupEnabled: Boolean(defaultGroupEnabled),
    defaultCooldownSec: clampInt(defaultCooldownSec, 30, 0, 3600),
    defaultProbability: clampInt(defaultProbability, 100, 0, 100),
    defaultReplyMode: VALID_REPLY_MODES.has(defaultReplyMode) ? defaultReplyMode : "image",
  };

  const groups = new Map();
  // Runtime-only cooldown timestamps (per chatKey) to avoid spamming even before disk flush
  const lastTriggerAtByChat = new Map();
  let mutationSeq = 0;
  let flushedSeq = 0;
  let saveTimer = null;

  function load() {
    if (!stateFile || !fs.existsSync(stateFile)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      const rawGroups = raw && typeof raw === "object" && raw.groups && typeof raw.groups === "object" ? raw.groups : {};
      for (const [chatKey, g] of Object.entries(rawGroups)) {
        if (groups.size >= MAX_GROUPS) break;
        if (!chatKey || chatKey === "__proto__" || chatKey === "constructor" || chatKey === "prototype") continue;
        if (!g || typeof g !== "object" || Array.isArray(g)) continue;
        const st = createEmptyGroupState(defaults);
        if (typeof g.enabled === "boolean") st.enabled = g.enabled;
        st.cooldownSec = clampInt(g.cooldownSec, defaults.defaultCooldownSec, 0, 3600);
        st.probability = clampInt(g.probability, defaults.defaultProbability, 0, 100);
        if (typeof g.replyMode === "string" && VALID_REPLY_MODES.has(g.replyMode)) {
          st.replyMode = g.replyMode;
        }
        st.blacklist = hydrateWordList(g.blacklist);
        st.whitelist = hydrateWordList(g.whitelist);
        st.totalTriggers = clampInt(g.totalTriggers, 0, 0, 100000000);
        st.cardCounts = hydrateSafeDict(g.cardCounts, MAX_TRACKED_CARDS_PER_GROUP, (v) =>
          Number.isFinite(Number(v)) && Number(v) > 0 ? Math.floor(Number(v)) : undefined
        );
        st.userCounts = hydrateSafeDict(g.userCounts, MAX_TRACKED_USERS_PER_GROUP, (v) =>
          Number.isFinite(Number(v)) && Number(v) > 0 ? Math.floor(Number(v)) : undefined
        );
        st.userNames = hydrateSafeDict(g.userNames, MAX_TRACKED_USERS_PER_GROUP, (v) =>
          typeof v === "string" && v.trim() ? v.trim().slice(0, 32) : undefined
        );
        st.lastUpdatedAt = clampInt(g.lastUpdatedAt, 0, 0, Number.MAX_SAFE_INTEGER);
        groups.set(chatKey, st);
      }
    } catch (err) {
      logger.warn(`[STS_MEME WARN] Failed to load state file ${stateFile}: ${err?.message || err}`);
    }
  }

  function serializeState() {
    const outGroups = {};
    for (const [chatKey, st] of groups.entries()) {
      outGroups[chatKey] = {
        enabled: st.enabled,
        cooldownSec: st.cooldownSec,
        probability: st.probability,
        replyMode: st.replyMode,
        blacklist: st.blacklist,
        whitelist: st.whitelist,
        totalTriggers: st.totalTriggers,
        cardCounts: { ...st.cardCounts },
        userCounts: { ...st.userCounts },
        userNames: { ...st.userNames },
        lastUpdatedAt: st.lastUpdatedAt,
      };
    }
    return {
      version: 1,
      updatedAt: new Date().toISOString(),
      groups: outGroups,
    };
  }

  async function saveNow() {
    if (!stateFile) return;
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    const targetSeq = mutationSeq;
    await fsp.mkdir(path.dirname(stateFile), { recursive: true, mode: 0o700 });
    await atomicWriteJson(stateFile, serializeState());
    flushedSeq = Math.max(flushedSeq, targetSeq);
  }

  function scheduleSave() {
    if (!stateFile) return;
    mutationSeq += 1;
    if (saveTimer) return;
    saveTimer = setTimeout(() => {
      saveTimer = null;
      if (mutationSeq <= flushedSeq) return;
      void saveNow().catch((err) => {
        logger.warn(`[STS_MEME WARN] Failed to persist state: ${err?.message || err}`);
      });
    }, SAVE_DEBOUNCE_MS);
    saveTimer.unref?.();
  }

  function flushSync() {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (mutationSeq <= flushedSeq || !stateFile) return;
    try {
      const targetSeq = mutationSeq;
      fs.mkdirSync(path.dirname(stateFile), { recursive: true, mode: 0o700 });
      const tmp = `${stateFile}.${process.pid}.shutdown.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(serializeState(), null, 2), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, stateFile);
      flushedSeq = Math.max(flushedSeq, targetSeq);
    } catch (err) {
      logger.warn(`[STS_MEME WARN] Sync state flush failed: ${err?.message || err}`);
    }
  }

  function peekGroupState(chatKey) {
    return groups.get(chatKey) || createEmptyGroupState(defaults);
  }

  function ensureGroupState(chatKey) {
    let st = groups.get(chatKey);
    if (st) {
      // Touch insertion order for LRU eviction
      groups.delete(chatKey);
      groups.set(chatKey, st);
      return st;
    }
    if (groups.size >= MAX_GROUPS) {
      const oldestKey = groups.keys().next().value;
      if (oldestKey !== undefined) groups.delete(oldestKey);
    }
    st = createEmptyGroupState(defaults);
    groups.set(chatKey, st);
    return st;
  }

  // Read-only accessor: never allocates into `groups` Map on queries/status checks
  function getGroupState(chatKey) {
    return peekGroupState(chatKey);
  }

  function getGroupFilterSets(chatKey) {
    const st = peekGroupState(chatKey);
    const groupBlacklist = new Set(st.blacklist.map((w) => w.toLowerCase()));
    const groupWhitelist = new Set(st.whitelist.map((w) => w.toLowerCase()));
    return { groupBlacklist, groupWhitelist };
  }

  function pruneCooldownMap(now) {
    if (lastTriggerAtByChat.size < MAX_COOLDOWN_ENTRIES) return;
    for (const [k, ts] of lastTriggerAtByChat) {
      if (now - ts > 3600 * 1000) lastTriggerAtByChat.delete(k);
    }
    while (lastTriggerAtByChat.size >= MAX_COOLDOWN_ENTRIES) {
      const oldestKey = lastTriggerAtByChat.keys().next().value;
      if (oldestKey === undefined) break;
      lastTriggerAtByChat.delete(oldestKey);
    }
  }

  /**
   * Synchronously check & reserve cooldown slot to prevent concurrent race bursts.
   */
  function tryReserveCooldown(chatKey, now = Date.now()) {
    const st = peekGroupState(chatKey);
    if (!st.enabled) return { ok: false, reason: "group_disabled" };
    const cdMs = st.cooldownSec * 1000;
    const prev = lastTriggerAtByChat.get(chatKey) || 0;
    if (cdMs > 0 && prev > 0 && now - prev < cdMs) {
      return {
        ok: false,
        reason: "cooldown",
        retryAfterSec: Math.ceil((cdMs - (now - prev)) / 1000),
      };
    }
    if (!lastTriggerAtByChat.has(chatKey)) pruneCooldownMap(now);
    lastTriggerAtByChat.delete(chatKey);
    lastTriggerAtByChat.set(chatKey, now);
    return { ok: true, reservedAt: now, prevTimestamp: prev };
  }

  /**
   * CAS-protected cooldown release: only restores previous timestamp if no newer
   * reservation has already superseded `reservedAt`.
   */
  function releaseCooldown(chatKey, reservedAt, prevTimestamp = 0) {
    if (lastTriggerAtByChat.get(chatKey) !== reservedAt) return false;
    if (prevTimestamp > 0) lastTriggerAtByChat.set(chatKey, prevTimestamp);
    else lastTriggerAtByChat.delete(chatKey);
    return true;
  }

  function recordTrigger(chatKey, { cardUid, personId, personName, now = Date.now() }) {
    const st = ensureGroupState(chatKey);
    st.totalTriggers += 1;
    st.lastUpdatedAt = now;

    if (cardUid) {
      const existingKeys = Object.keys(st.cardCounts);
      if (st.cardCounts[cardUid] !== undefined || existingKeys.length < MAX_TRACKED_CARDS_PER_GROUP) {
        st.cardCounts[cardUid] = (st.cardCounts[cardUid] || 0) + 1;
      }
    }

    if (personId) {
      const safePid = String(personId).slice(0, 64);
      const existingUsers = Object.keys(st.userCounts);
      if (st.userCounts[safePid] !== undefined || existingUsers.length < MAX_TRACKED_USERS_PER_GROUP) {
        st.userCounts[safePid] = (st.userCounts[safePid] || 0) + 1;
        if (personName) {
          st.userNames[safePid] = String(personName).trim().slice(0, 32);
        }
      }
    }

    scheduleSave();
  }

  function setGroupEnabled(chatKey, enabled) {
    const st = ensureGroupState(chatKey);
    st.enabled = Boolean(enabled);
    st.lastUpdatedAt = Date.now();
    scheduleSave();
    return st;
  }

  function setGroupCooldown(chatKey, sec) {
    const st = ensureGroupState(chatKey);
    st.cooldownSec = clampInt(sec, defaults.defaultCooldownSec, 0, 3600);
    st.lastUpdatedAt = Date.now();
    scheduleSave();
    return st;
  }

  function setGroupProbability(chatKey, prob) {
    const st = ensureGroupState(chatKey);
    st.probability = clampInt(prob, defaults.defaultProbability, 0, 100);
    st.lastUpdatedAt = Date.now();
    scheduleSave();
    return st;
  }

  function setGroupReplyMode(chatKey, mode) {
    const clean = String(mode || "").trim().toLowerCase();
    if (!VALID_REPLY_MODES.has(clean)) return null;
    const st = ensureGroupState(chatKey);
    st.replyMode = clean;
    st.lastUpdatedAt = Date.now();
    scheduleSave();
    return st;
  }

  function mutateWordList(chatKey, listName, action, rawWord) {
    const word = sanitizeWord(rawWord);
    if (!word) return { ok: false, reason: "词条不能为空。" };
    const st = ensureGroupState(chatKey);
    const list = listName === "blacklist" ? st.blacklist : st.whitelist;
    const otherList = listName === "blacklist" ? st.whitelist : st.blacklist;
    const lower = word.toLowerCase();

    if (action === "add") {
      if (list.some((w) => w.toLowerCase() === lower)) {
        return { ok: true, changed: false, word };
      }
      if (list.length >= MAX_CUSTOM_LIST_ITEMS) {
        return { ok: false, reason: `列表已达上限（最多 ${MAX_CUSTOM_LIST_ITEMS} 条）。` };
      }
      list.push(word);
      // Remove from opposite list so whitelist/blacklist never silently contradict
      const oppIdx = otherList.findIndex((w) => w.toLowerCase() === lower);
      if (oppIdx >= 0) otherList.splice(oppIdx, 1);
      st.lastUpdatedAt = Date.now();
      scheduleSave();
      return { ok: true, changed: true, word };
    }

    const idx = list.findIndex((w) => w.toLowerCase() === lower);
    if (idx < 0) return { ok: true, changed: false, word };
    list.splice(idx, 1);
    st.lastUpdatedAt = Date.now();
    scheduleSave();
    return { ok: true, changed: true, word };
  }

  function getRankings(chatKey, { topN = 10 } = {}) {
    const st = getGroupState(chatKey);
    const topCards = Object.entries(st.cardCounts)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, topN)
      .map(([uid, count]) => ({ uid, count }));

    const topUsers = Object.entries(st.userCounts)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, topN)
      .map(([personId, count]) => ({
        personId,
        name: st.userNames[personId] || personId,
        count,
      }));

    return {
      totalTriggers: st.totalTriggers,
      topCards,
      topUsers,
    };
  }

  function getTrackedGroupCount() {
    return groups.size;
  }

  load();

  return {
    getGroupState,
    getGroupFilterSets,
    getTrackedGroupCount,
    tryReserveCooldown,
    releaseCooldown,
    recordTrigger,
    setGroupEnabled,
    setGroupCooldown,
    setGroupProbability,
    setGroupReplyMode,
    mutateWordList,
    getRankings,
    saveNow,
    flushSync,
  };
}
