import { isSafeMessageId, isSafeOpenId } from "./security.mjs";

export const VALID_PANEL_SCOPES = Object.freeze(new Set(["group", "c2c", "channel", "dm"]));
export const VALID_MUTE_OPS = Object.freeze(new Set(["add", "update", "del"]));
export const MAX_MUTE_DURATION_SEC = 30 * 24 * 3600; // QQ Official API v2 max 30 days
export const MAX_PANEL_ITEMS = 20;
export const MAX_PANEL_NAME_CHARS = 14;
export const MAX_PANEL_DESC_CHARS = 30;
export const MAX_PANEL_REMARK_CHARS = 255;

function extractErrCode(err) {
  const biz = Number(err?.bizCode ?? err?.code ?? err?.err_code ?? 0);
  if (Number.isFinite(biz) && biz !== 0) return biz;
  const msg = String(err?.bizMessage || err?.message || err || "")
    .replace(/\[[^\]]*\]/g, " ")
    .replace(/(?:\/[A-Za-z0-9._~-]+)+/g, " ");
  const m = msg.match(/\b(30403[0-9]|400300\d{2}|4006\d{4}|5006\d{4}|11253)\b/);
  return m ? Number(m[1]) : 0;
}

function extractErrStatus(err) {
  const s = Number(err?.httpStatus ?? err?.status ?? 0);
  return Number.isFinite(s) ? s : 0;
}

export function isKeyboardPermissionError(err) {
  const code = extractErrCode(err);
  if (code === 304037) return true;
  const msg = String(err?.bizMessage || err?.message || err || "")
    .replace(/\[[^\]]*\]/g, " ")
    .replace(/(?:\/[A-Za-z0-9._~-]+)+/g, " ");
  return /\b304037\b|没有发消息按钮组件的权限|button.*permission|keyboard.*permission/i.test(msg);
}

export function classifyGroupRecallError(err) {
  const code = extractErrCode(err);
  const status = extractErrStatus(err);
  const raw = String(err?.bizMessage || err?.message || err || "");
  if (code === 40064004) return { reason: "expired_2min", code, status, message: "消息发送已超过 2 分钟，QQ 限制不可撤回" };
  if (code === 40062003 || status === 403) {
    return { reason: "forbidden", code, status, message: "机器人无权撤回该消息（可能非群管理员，或目标为群主/管理员）" };
  }
  if (code === 40064009) return { reason: "already_recalled_other", code, status, message: "消息已被其他成员撤回" };
  if (code === 40064010) return { reason: "already_recalled_bot", code, status, message: "消息已被本机器人撤回" };
  if (code === 40061001) return { reason: "invalid_param", code, status, message: "撤回参数无效" };
  if (code === 50065001) return { reason: "server_retry", code, status, message: "QQ 撤回服务暂时异常，请稍后重试" };
  return { reason: "unknown", code, status, message: raw || "撤回失败" };
}

export function isNonFallbackSendError(err) {
  if (!err) return false;
  const hasHttpStatus = err.httpStatus !== undefined || err.status !== undefined;
  const status = extractErrStatus(err);
  const biz = extractErrCode(err);
  if (status === 429 || (hasHttpStatus && status === 0) || status >= 500 || biz === 50002 || biz === 100001) {
    return true;
  }
  const msg = String(err?.bizMessage || err?.message || err || "")
    .replace(/\[[^\]]*\]/g, " ")
    .replace(/(?:\/[A-Za-z0-9._~-]+)+/g, " ");
  if (hasHttpStatus && status >= 400 && status < 500) {
    return /rate.?limit|too many requests|frequency|freq\s*limit|限流|频繁|timed?\s*out|abort|ECONNRESET|ETIMEDOUT/i.test(msg);
  }
  return /\b(?:429|50002|100001)\b|rate.?limit|too many requests|frequency|freq\s*limit|限流|频繁|timed?\s*out|abort|ECONNRESET|ETIMEDOUT/i.test(msg);
}

export function classifyGroupMuteError(err) {
  const code = extractErrCode(err);
  const status = extractErrStatus(err);
  const raw = String(err?.bizMessage || err?.message || err || "")
    .replace(/\[[^\]]*\]/g, " ")
    .replace(/(?:\/[A-Za-z0-9._~-]+)+/g, " ");
  if (code === 40062003 || code === 11253 || status === 403 || /无.*权限|admin|管理员|permission/i.test(raw)) {
    return { reason: "forbidden", code, status, message: "机器人无权禁言该成员（需为群管理员，且不可禁言群主/管理员/机器人）" };
  }
  if (status === 429 || /rate.?limit|freq|频繁|限流/i.test(raw)) {
    return { reason: "rate_limited", code, status, message: "禁言接口触发频控，请稍后再试" };
  }
  return { reason: "unknown", code, status, message: raw || "禁言操作失败" };
}

export async function recallGroupMessage(bot, groupOpenId, messageId) {
  const gid = String(groupOpenId || "").trim();
  const mid = String(messageId || "").trim();
  if (!isSafeOpenId(gid)) throw new Error("Invalid group_openid");
  if (!isSafeMessageId(mid)) throw new Error("Invalid message_id");
  try {
    if (typeof bot?.recallMessage === "function") {
      await bot.recallMessage({ scope: "group", targetId: gid }, mid);
    } else if (typeof bot?.api?.delete === "function") {
      await bot.api.delete(`/v2/groups/${gid}/messages/${mid}`);
    } else {
      throw new Error("Bot instance does not expose recallMessage or api.delete");
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, ...classifyGroupRecallError(err) };
  }
}

export function formatRfc3339Utc(tsMs) {
  return new Date(tsMs).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export async function setGroupMemberMute(
  bot,
  groupOpenId,
  memberOpenId,
  { op = "add", durationSec = 60, muteExpireAt = "", nowMs = Date.now() } = {}
) {
  const gid = String(groupOpenId || "").trim();
  const uid = String(memberOpenId || "").trim();
  if (!isSafeOpenId(gid)) throw new Error("Invalid group_openid");
  if (!isSafeOpenId(uid)) throw new Error("Invalid member_openid");
  if (!VALID_MUTE_OPS.has(op)) throw new Error(`Invalid mute op: ${op}`);
  if (typeof bot?.api?.post !== "function") {
    throw new Error("Bot instance does not expose api.post");
  }

  let expireStr = "";
  if (op === "add" || op === "update") {
    if (muteExpireAt) {
      const candidate = String(muteExpireAt).trim();
      const parsedMs = Date.parse(candidate);
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$/.test(candidate) || !Number.isFinite(parsedMs)) {
        throw new Error(`Invalid RFC3339 muteExpireAt: ${candidate}`);
      }
      if (parsedMs <= nowMs || parsedMs - nowMs > MAX_MUTE_DURATION_SEC * 1000) {
        throw new Error(`muteExpireAt out of range (must be 1s..30d from now)`);
      }
      expireStr = candidate;
    } else {
      const dur = Math.floor(Number(durationSec));
      if (!Number.isFinite(dur) || dur < 1 || dur > MAX_MUTE_DURATION_SEC) {
        throw new Error(`Invalid durationSec: ${durationSec} (must be 1..${MAX_MUTE_DURATION_SEC})`);
      }
      expireStr = formatRfc3339Utc(nowMs + dur * 1000);
    }
  }

  const body = {
    members: [
      {
        op,
        member_openid: uid,
        mute_expire_at: op === "del" ? "" : expireStr,
      },
    ],
  };

  try {
    await bot.api.post(`/v2/groups/${gid}/restrict_chat_setting`, body);
    return { ok: true, op, memberOpenId: uid, muteExpireAt: body.members[0].mute_expire_at };
  } catch (err) {
    return { ok: false, ...classifyGroupMuteError(err) };
  }
}

export async function getGroupMuteSetting(bot, groupOpenId) {
  const gid = String(groupOpenId || "").trim();
  if (!isSafeOpenId(gid)) throw new Error("Invalid group_openid");
  if (typeof bot?.api?.get !== "function") {
    throw new Error("Bot instance does not expose api.get");
  }
  return bot.api.get(`/v2/groups/${gid}/restrict_chat_setting`);
}

function charLen(str) {
  return [...String(str || "")].length;
}

export function validatePanelItems(items) {
  if (!Array.isArray(items) || items.length === 0) {
    throw new Error("panel items must be a non-empty array");
  }
  if (items.length > MAX_PANEL_ITEMS) {
    throw new Error(`panel items exceeds QQ limit of ${MAX_PANEL_ITEMS}`);
  }
  return items.map((item, idx) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`items[${idx}] must be an object`);
    }
    const type = String(item.type || "command").trim();
    if (type !== "command" && type !== "link") {
      throw new Error(`items[${idx}].type must be "command" or "link"`);
    }
    const name = String(item.name || "").trim();
    if (!name || charLen(name) > MAX_PANEL_NAME_CHARS) {
      throw new Error(`items[${idx}].name must be 1..${MAX_PANEL_NAME_CHARS} chars (got "${name}")`);
    }
    const desc = String(item.desc || "").trim();
    if (charLen(desc) > MAX_PANEL_DESC_CHARS) {
      throw new Error(`items[${idx}].desc exceeds ${MAX_PANEL_DESC_CHARS} chars`);
    }
    const out = {
      type,
      name,
      ...(desc ? { desc } : {}),
      only_admin: Boolean(item.only_admin),
    };
    if (type === "link") {
      const link = String(item.link || "").trim();
      let parsedUrl;
      try {
        parsedUrl = new URL(link);
      } catch {
        throw new Error(`items[${idx}].link must be a valid https:// URL`);
      }
      if (parsedUrl.protocol !== "https:" || parsedUrl.username || parsedUrl.password || /[\u0000-\u001f\u007f]/.test(link)) {
        throw new Error(`items[${idx}].link must be a clean https:// URL without credentials or control chars`);
      }
      out.link = link;
    }
    return out;
  });
}

export async function listPanels(api, scope, { cursor = "", limit = 50 } = {}) {
  if (!VALID_PANEL_SCOPES.has(scope)) throw new Error(`Invalid panel scope: ${scope}`);
  const query = { scope, limit: Math.max(1, Math.min(50, Math.floor(Number(limit) || 50))) };
  if (cursor) query.cursor = String(cursor);
  return api.get("/v2/panels", query);
}

export async function listAllPanels(api, scope, { maxPages = 10, logger = console } = {}) {
  const records = [];
  let cursor = "";
  for (let page = 0; page < maxPages; page++) {
    const resp = await listPanels(api, scope, { cursor, limit: 50 });
    const batch = Array.isArray(resp?.records) ? resp.records : [];
    records.push(...batch);
    if (resp?.is_end !== false || !resp?.next_cursor) return records;
    cursor = String(resp.next_cursor);
  }
  logger?.warn?.(`[PANELS] listAllPanels truncated at ${maxPages} pages (${records.length} records) for scope=${scope}`);
  return records;
}

export async function createPanel(
  api,
  { scope, targetType = "all", groupOpenIds = [], userOpenIds = [], items, remark = "", version = 1 }
) {
  if (!VALID_PANEL_SCOPES.has(scope)) throw new Error(`Invalid panel scope: ${scope}`);
  if (targetType !== "all" && targetType !== "specific") {
    throw new Error(`Invalid targetType: ${targetType}`);
  }
  if ((scope === "channel" || scope === "dm") && targetType !== "all") {
    throw new Error(`scope=${scope} only supports targetType="all"`);
  }
  const cleanItems = validatePanelItems(items);
  const cleanRemark = String(remark || "").trim().slice(0, MAX_PANEL_REMARK_CHARS);
  const body = {
    scope,
    target_type: targetType,
    panel: {
      items: cleanItems,
      ...(cleanRemark ? { remark: cleanRemark } : {}),
      version: Math.max(1, Math.floor(Number(version) || 1)),
    },
  };
  if (scope === "group" && targetType === "specific") {
    const valid = groupOpenIds.map((x) => String(x || "").trim()).filter(Boolean);
    for (const id of valid) if (!isSafeOpenId(id)) throw new Error(`Invalid group_openid: ${id}`);
    if (valid.length === 0 || valid.length > 20) throw new Error("group_openids must have 1..20 items");
    body.group_openids = valid;
  }
  if (scope === "c2c" && targetType === "specific") {
    const valid = userOpenIds.map((x) => String(x || "").trim()).filter(Boolean);
    for (const id of valid) if (!isSafeOpenId(id)) throw new Error(`Invalid user_openid: ${id}`);
    if (valid.length === 0 || valid.length > 20) throw new Error("user_openids must have 1..20 items");
    body.user_openids = valid;
  }
  return api.post("/v2/panels", body);
}

export async function updatePanel(api, panelId, { items, remark = "", version = 1 }) {
  const pid = String(panelId || "").trim();
  if (!isSafeMessageId(pid)) throw new Error(`Invalid panel_id: ${pid}`);
  const cleanItems = validatePanelItems(items);
  const cleanRemark = String(remark || "").trim().slice(0, MAX_PANEL_REMARK_CHARS);
  return api.put(`/v2/panels/${pid}`, {
    panel: {
      items: cleanItems,
      ...(cleanRemark ? { remark: cleanRemark } : {}),
      version: Math.max(1, Math.floor(Number(version) || 1)),
    },
  });
}

export async function updatePanelTargets(api, panelId, { scope, op, ids }) {
  const pid = String(panelId || "").trim();
  if (!isSafeMessageId(pid)) throw new Error(`Invalid panel_id: ${pid}`);
  if (scope !== "group" && scope !== "c2c") throw new Error("target update only supports group or c2c");
  if (op !== "add" && op !== "del") throw new Error(`Invalid op: ${op}`);
  const valid = (Array.isArray(ids) ? ids : []).map((x) => String(x || "").trim()).filter(Boolean);
  for (const id of valid) if (!isSafeOpenId(id)) throw new Error(`Invalid openid: ${id}`);
  if (valid.length === 0 || valid.length > 20) throw new Error("ids must have 1..20 items");
  const body = scope === "group" ? { op, group_openids: valid } : { op, user_openids: valid };
  return api.put(`/v2/panels/${pid}/target`, body);
}

export async function deletePanel(api, panelId) {
  const pid = String(panelId || "").trim();
  if (!isSafeMessageId(pid)) throw new Error(`Invalid panel_id: ${pid}`);
  return api.delete(`/v2/panels/${pid}`);
}

export async function syncPanelIdempotent(
  api,
  { scope, targetType = "all", groupOpenIds = [], userOpenIds = [], items, remark, dryRun = false }
) {
  const cleanRemark = String(remark || "").trim();
  if (!cleanRemark) throw new Error("remark is required for idempotent panel sync");
  const cleanItems = validatePanelItems(items);
  const existingList = await listAllPanels(api, scope);
  const existing = existingList.find((r) => String(r?.panel?.remark || "").trim() === cleanRemark);

  if (existing) {
    if (existing.target_type && existing.target_type !== targetType) {
      throw new Error(
        `Existing panel ${existing.panel_id} (${cleanRemark}) has target_type=${existing.target_type}, refusing to silently overwrite with ${targetType}`
      );
    }
    const nextVersion = Math.max(1, Number(existing.version ?? existing.panel?.version ?? 0) + 1);
    const wantedIds = (scope === "group" ? groupOpenIds : scope === "c2c" ? userOpenIds : [])
      .map((x) => String(x || "").trim())
      .filter(Boolean);
    if (targetType === "specific" && wantedIds.length > 20) {
      throw new Error(`Panel target list exceeds QQ API limit (got ${wantedIds.length}, max 20)`);
    }
    const addTargets = targetType === "specific" && wantedIds.length > 0 && (scope === "group" || scope === "c2c");
    const plan = {
      action: "update",
      panelId: existing.panel_id,
      scope,
      targetType: existing.target_type || targetType,
      ...(addTargets ? { addTargets: wantedIds } : {}),
      version: nextVersion,
      remark: cleanRemark,
      items: cleanItems,
    };
    if (dryRun) return plan;
    const res = await updatePanel(api, existing.panel_id, { items: cleanItems, remark: cleanRemark, version: nextVersion });
    if (addTargets) {
      await updatePanelTargets(api, existing.panel_id, { scope, op: "add", ids: wantedIds });
    }
    return { ...plan, response: res };
  }

  const plan = {
    action: "create",
    scope,
    targetType,
    groupOpenIds,
    userOpenIds,
    version: 1,
    remark: cleanRemark,
    items: cleanItems,
  };
  if (dryRun) return plan;
  const res = await createPanel(api, { scope, targetType, groupOpenIds, userOpenIds, items: cleanItems, remark: cleanRemark, version: 1 });
  return { ...plan, panelId: res?.panel_id || "", response: res };
}
