import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import { isSafeOpenId } from "./security.mjs";
import { atomicWriteJson, ensurePrivateDir } from "./storage-guards.mjs";

const WEEKDAY_MAP = Object.freeze({
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
});

export const SCHEDULE_TARGET_ALIASES = Object.freeze([
  "all_known_groups",
  "all_known_c2c",
  "all_known_chats",
]);

const TARGET_ALIAS_SET = new Set(SCHEDULE_TARGET_ALIASES);
const MAX_SCHEDULE_TEXT_CHARS = 4000;
const MAX_SCHEDULE_PROMPT_CHARS = 4000;
const MAX_SCHEDULE_LABEL_CHARS = 80;
const MAX_SCHEDULE_TARGETS = 30;
const MAX_INTERVAL_SEC = 30 * 24 * 3600;
const MAX_ONCE_LEAD_SEC = 365 * 24 * 3600;
const ONCE_MISSED_GRACE_MS = 5 * 60 * 1000;
const MAX_TIMER_TICK_MS = 30_000;

const dtfCache = new Map();

function getFormatter(timeZone) {
  const key = timeZone || "__local__";
  let fmt = dtfCache.get(key);
  if (!fmt) {
    const opts = {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      weekday: "short",
      hourCycle: "h23",
    };
    if (timeZone) opts.timeZone = timeZone;
    fmt = new Intl.DateTimeFormat("en-US", opts);
    dtfCache.set(key, fmt);
  }
  return fmt;
}

export function validateTimeZone(rawTz) {
  const tz = typeof rawTz === "string" ? rawTz.trim() : "";
  if (!tz) return "";
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz }).format(0);
    return tz;
  } catch {
    throw new Error(`Invalid SCHEDULE_TIMEZONE "${tz}" (must be a valid IANA timezone such as "Asia/Shanghai" or "UTC")`);
  }
}

export function getZonedParts(dateMs, timeZone = "") {
  const fmt = getFormatter(timeZone);
  const parts = fmt.formatToParts(new Date(dateMs));
  const out = { year: 0, month: 0, day: 0, hour: 0, minute: 0, second: 0, dow: 0 };
  for (const p of parts) {
    if (p.type === "year") out.year = Number(p.value);
    else if (p.type === "month") out.month = Number(p.value);
    else if (p.type === "day") out.day = Number(p.value);
    else if (p.type === "hour") out.hour = Number(p.value) % 24;
    else if (p.type === "minute") out.minute = Number(p.value);
    else if (p.type === "second") out.second = Number(p.value);
    else if (p.type === "weekday") out.dow = WEEKDAY_MAP[p.value] ?? 0;
  }
  return out;
}

export function formatLocalTime(dateMs, timeZone = "") {
  if (!Number.isFinite(dateMs)) return "-";
  const p = getZonedParts(dateMs, timeZone);
  const pad = (n) => String(n).padStart(2, "0");
  return `${p.year}-${pad(p.month)}-${pad(p.day)} ${pad(p.hour)}:${pad(p.minute)}:${pad(p.second)}`;
}

export function zonedWallClockToUtcMs({ year, month, day, hour = 0, minute = 0, second = 0 }, timeZone = "") {
  const targetAsUtc = Date.UTC(year, month - 1, day, hour, minute, second);
  let guess = targetAsUtc;
  for (let i = 0; i < 4; i++) {
    const p = getZonedParts(guess, timeZone);
    const pAsUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
    const diff = targetAsUtc - pAsUtc;
    if (diff === 0) break;
    guess += diff;
  }
  return guess;
}

function sameWallMinute(a, b) {
  return (
    a.year === b.year &&
    a.month === b.month &&
    a.day === b.day &&
    a.hour === b.hour &&
    a.minute === b.minute
  );
}

/**
 * Resolve a target wall-clock {year, month, day, hour, minute} into a UTC ms timestamp in `timeZone`.
 * - On DST fall-back (repeated hour), returns the EARLIEST UTC ms matching the wall-clock minute.
 * - On DST spring-forward (nonexistent gap), returns `{ exists: false, afterGapMs }` pointing to
 *   the exact first valid minute strictly after the gap.
 */
function resolveWallClockMinute(target, timeZone = "") {
  const baseMs = zonedWallClockToUtcMs({ ...target, second: 0 }, timeZone);
  const matches = [];
  for (const offset of [-3600_000, -1800_000, 0, 1800_000, 3600_000]) {
    const candidate = Math.floor((baseMs + offset) / 60_000) * 60_000;
    const check = getZonedParts(candidate, timeZone);
    if (sameWallMinute(check, target)) {
      matches.push(candidate);
    }
  }
  if (matches.length > 0) {
    matches.sort((a, b) => a - b);
    return { exists: true, ms: matches[0] };
  }
  // Target wall-clock minute does not exist (DST spring-forward gap):
  // start probing well BEFORE the gap so half-hour shifts (e.g. Australia/Lord_Howe +30m)
  // never overshoot valid minutes immediately after the gap (fixes Goldfish R2 M2).
  const tKey = Date.UTC(target.year, target.month - 1, target.day, target.hour, target.minute);
  let probe = Math.floor(baseMs / 60_000) * 60_000 - 2 * 3600_000;
  for (let i = 0; i < 360; i++) {
    const p = getZonedParts(probe, timeZone);
    const pKey = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
    if (pKey > tKey) {
      return { exists: false, afterGapMs: probe };
    }
    probe += 60_000;
  }
  return { exists: false, afterGapMs: baseMs + 3600_000 };
}

function parseCronField(raw, min, max, { allowSevenAsZero = false } = {}) {
  const field = String(raw || "").trim();
  if (!field) throw new Error("Empty cron field");
  const wildcard = field === "*";
  const values = new Set();

  for (const token of field.split(",")) {
    const part = token.trim();
    if (!part) throw new Error(`Invalid cron token in "${field}"`);
    const slashParts = part.split("/");
    if (slashParts.length > 2) throw new Error(`Invalid cron step "${part}"`);
    const rangePart = slashParts[0];
    let step = 1;
    if (slashParts.length === 2) {
      if (!/^\d+$/.test(slashParts[1])) throw new Error(`Invalid cron step "${part}"`);
      step = Number(slashParts[1]);
      if (!Number.isInteger(step) || step < 1 || step > max - min + 1) {
        throw new Error(`Cron step out of range in "${part}"`);
      }
    }

    let start = min;
    let end = max;
    if (rangePart === "*") {
      start = min;
      end = max;
    } else if (rangePart.includes("-")) {
      const bounds = rangePart.split("-");
      if (bounds.length !== 2 || !/^\d+$/.test(bounds[0]) || !/^\d+$/.test(bounds[1])) {
        throw new Error(`Invalid cron range "${part}"`);
      }
      start = Number(bounds[0]);
      end = Number(bounds[1]);
      if (allowSevenAsZero && start === 7 && end === 7) {
        start = 0;
        end = 0;
      }
      if (start < min || end > (allowSevenAsZero ? 7 : max) || start > end) {
        throw new Error(`Cron range out of bounds in "${part}"`);
      }
    } else {
      if (!/^\d+$/.test(rangePart)) throw new Error(`Invalid cron value "${part}"`);
      const v = Number(rangePart);
      if (v < min || v > (allowSevenAsZero ? 7 : max)) {
        throw new Error(`Cron value out of bounds in "${part}"`);
      }
      const normV = allowSevenAsZero && v === 7 ? 0 : v;
      start = normV;
      end = slashParts.length === 2 ? max : normV;
    }

    for (let v = start; v <= end; v += step) {
      values.add(allowSevenAsZero && v === 7 ? 0 : v);
    }
  }

  if (values.size === 0) throw new Error(`Cron field "${field}" matched no values`);
  return { wildcard, values };
}

export function parseCronExpression(expr) {
  const trimmed = typeof expr === "string" ? expr.trim() : "";
  const fields = trimmed.split(/\s+/).filter(Boolean);
  if (fields.length !== 5) {
    throw new Error(`Cron expression must have exactly 5 fields ("min hour dom mon dow"), got "${trimmed}"`);
  }
  const minute = parseCronField(fields[0], 0, 59);
  const hour = parseCronField(fields[1], 0, 23);
  const dom = parseCronField(fields[2], 1, 31);
  const month = parseCronField(fields[3], 1, 12);
  const dow = parseCronField(fields[4], 0, 6, { allowSevenAsZero: true });
  return { raw: fields.join(" "), minute, hour, dom, month, dow };
}

function cronDayMatches(parsed, day, dow) {
  if (parsed.dom.wildcard && parsed.dow.wildcard) return true;
  if (parsed.dom.wildcard) return parsed.dow.values.has(dow);
  if (parsed.dow.wildcard) return parsed.dom.values.has(day);
  // Standard Vixie cron: when both DOM and DOW are restricted, either match triggers.
  return parsed.dom.values.has(day) || parsed.dow.values.has(dow);
}

function nextGreaterOrEqual(sortedArr, val) {
  for (const x of sortedArr) {
    if (x >= val) return x;
  }
  return null;
}

function jumpToNextCalendarDay(p, sortedHours, sortedMinutes, timeZone, minExclusiveMs) {
  const nextDayUtc = new Date(Date.UTC(p.year, p.month - 1, p.day + 1));
  const target = {
    year: nextDayUtc.getUTCFullYear(),
    month: nextDayUtc.getUTCMonth() + 1,
    day: nextDayUtc.getUTCDate(),
    hour: sortedHours[0],
    minute: sortedMinutes[0],
  };
  const resolved = resolveWallClockMinute(target, timeZone);
  const next = resolved.exists ? resolved.ms : resolved.afterGapMs;
  return next > minExclusiveMs ? next : minExclusiveMs + 60_000;
}

export function computeNextCronRunAt(expr, { afterMs, timeZone = "", minWallClockAfterMs = null }) {
  const parsed = typeof expr === "string" ? parseCronExpression(expr) : expr;
  const sortedMinutes = [...parsed.minute.values].sort((a, b) => a - b);
  const sortedHours = [...parsed.hour.values].sort((a, b) => a - b);
  const sortedMonths = [...parsed.month.values].sort((a, b) => a - b);

  const afterParts = getZonedParts(afterMs, timeZone);
  let minWallKey = Date.UTC(afterParts.year, afterParts.month - 1, afterParts.day, afterParts.hour, afterParts.minute);
  if (Number.isFinite(minWallClockAfterMs)) {
    const lrParts = getZonedParts(minWallClockAfterMs, timeZone);
    const lrWallKey = Date.UTC(lrParts.year, lrParts.month - 1, lrParts.day, lrParts.hour, lrParts.minute);
    if (lrWallKey > minWallKey) minWallKey = lrWallKey;
  }

  // Start from the next whole minute strictly after afterMs
  let candidate = Math.floor(afterMs / 60_000) * 60_000 + 60_000;
  const maxMs = afterMs + 4 * 366 * 24 * 3600 * 1000;

  for (let iter = 0; iter < 10000 && candidate <= maxMs; iter++) {
    const p = getZonedParts(candidate, timeZone);

    // Prevent DST fall-back repeated-hour duplicate firing on fixed-hour jobs (and across reload using lastRunAt)
    const pWallKey = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
    if (pWallKey <= minWallKey) {
      candidate += 60_000;
      continue;
    }

    if (!parsed.month.values.has(p.month)) {
      const nextMon = nextGreaterOrEqual(sortedMonths, p.month + 1);
      const nextYear = nextMon === null ? p.year + 1 : p.year;
      const targetMon = nextMon === null ? sortedMonths[0] : nextMon;
      const resolved = resolveWallClockMinute(
        { year: nextYear, month: targetMon, day: 1, hour: sortedHours[0], minute: sortedMinutes[0] },
        timeZone
      );
      const next = resolved.exists ? resolved.ms : resolved.afterGapMs;
      candidate = next > candidate ? next : candidate + 60_000;
      continue;
    }

    if (!cronDayMatches(parsed, p.day, p.dow)) {
      candidate = jumpToNextCalendarDay(p, sortedHours, sortedMinutes, timeZone, candidate);
      continue;
    }

    if (!parsed.hour.values.has(p.hour)) {
      const nextH = nextGreaterOrEqual(sortedHours, p.hour + 1);
      if (nextH !== null) {
        const resolved = resolveWallClockMinute(
          { year: p.year, month: p.month, day: p.day, hour: nextH, minute: sortedMinutes[0] },
          timeZone
        );
        const next = resolved.exists ? resolved.ms : resolved.afterGapMs;
        candidate = next > candidate ? next : candidate + 60_000;
      } else {
        candidate = jumpToNextCalendarDay(p, sortedHours, sortedMinutes, timeZone, candidate);
      }
      continue;
    }

    if (!parsed.minute.values.has(p.minute)) {
      const nextM = nextGreaterOrEqual(sortedMinutes, p.minute + 1);
      if (nextM !== null) {
        const resolved = resolveWallClockMinute(
          { year: p.year, month: p.month, day: p.day, hour: p.hour, minute: nextM },
          timeZone
        );
        const next = resolved.exists ? resolved.ms : resolved.afterGapMs;
        candidate = next > candidate ? next : candidate + 60_000;
      } else {
        candidate += (60 - p.minute) * 60_000;
      }
      continue;
    }

    if (candidate > afterMs) {
      return candidate;
    }
    candidate += 60_000;
  }

  return null;
}

export function parseDailyTime(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  const m = s.match(/^(\d{1,2}):(\d{2})$/);
  if (!m) throw new Error(`Invalid daily time "${s}" (expected HH:MM, e.g. "04:44")`);
  const hour = Number(m[1]);
  const minute = Number(m[2]);
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
    throw new Error(`Daily time "${s}" out of range (00:00-23:59)`);
  }
  const hh = String(hour).padStart(2, "0");
  const mm = String(minute).padStart(2, "0");
  return { time: `${hh}:${mm}`, cron: `${minute} ${hour} * * *` };
}

export function parseOnceTimestamp(rawAt, { timeZone = "" } = {}) {
  const s = typeof rawAt === "string" ? rawAt.trim() : "";
  if (!s) throw new Error("Missing 'at' timestamp for one-shot schedule");
  // Local wall-clock format without timezone suffix: YYYY-MM-DD HH:MM(:SS) or YYYY-MM-DDTHH:MM(:SS)
  const localMatch = s.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?$/);
  if (localMatch) {
    const year = Number(localMatch[1]);
    const month = Number(localMatch[2]);
    const day = Number(localMatch[3]);
    const hour = Number(localMatch[4]);
    const minute = Number(localMatch[5]);
    const second = Number(localMatch[6] || "0");
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
      throw new Error(`Invalid date/time values in "${s}"`);
    }
    const utcMs = zonedWallClockToUtcMs({ year, month, day, hour, minute, second }, timeZone);
    const check = getZonedParts(utcMs, timeZone);
    if (
      check.year !== year ||
      check.month !== month ||
      check.day !== day ||
      check.hour !== hour ||
      check.minute !== minute
    ) {
      throw new Error(`Calendar date/time "${s}" is invalid in timezone "${timeZone || "local"}"`);
    }
    return utcMs;
  }
  // ISO 8601 with explicit offset / Z
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(s)) {
    const ms = Date.parse(s);
    if (!Number.isFinite(ms)) throw new Error(`Invalid ISO timestamp "${s}"`);
    return ms;
  }
  throw new Error(`Invalid 'at' timestamp "${s}" (use "YYYY-MM-DD HH:MM" or ISO-8601 with timezone)`);
}

export function normalizeTargetSpecs(chatsInput, defaultChatKey = "") {
  let rawList;
  if (Array.isArray(chatsInput)) {
    rawList = chatsInput;
  } else if (typeof chatsInput === "string" && chatsInput.trim()) {
    rawList = chatsInput.split(",").map((s) => s.trim()).filter(Boolean);
  } else if (defaultChatKey) {
    rawList = [defaultChatKey];
  } else {
    throw new Error("chats must specify at least one target channel or alias");
  }

  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    const s = typeof item === "string" ? item.trim() : "";
    if (!s) continue;
    let canonical = s;
    if (s === "here") {
      if (!defaultChatKey) throw new Error('Target alias "here" requires an active current channel');
      canonical = defaultChatKey;
    } else if (s === "groups") {
      canonical = "all_known_groups";
    } else if (s === "c2c") {
      canonical = "all_known_c2c";
    } else if (s === "all") {
      canonical = "all_known_chats";
    }

    if (TARGET_ALIAS_SET.has(canonical)) {
      if (!seen.has(canonical)) {
        seen.add(canonical);
        out.push(canonical);
      }
      continue;
    }
    const m = canonical.match(/^(group|c2c):(.+)$/);
    if (!m || !isSafeOpenId(m[2])) {
      throw new Error(
        `Invalid target "${s}" (expected "group:<openid>", "c2c:<openid>", or alias: all_known_groups / all_known_c2c / all_known_chats)`
      );
    }
    if (!seen.has(canonical)) {
      seen.add(canonical);
      out.push(canonical);
    }
  }

  if (out.length === 0) {
    throw new Error("chats must specify at least one valid target channel");
  }
  if (out.length > MAX_SCHEDULE_TARGETS) {
    throw new Error(`Too many targets in one schedule (max ${MAX_SCHEDULE_TARGETS})`);
  }
  return out;
}

export function parseScheduleSpec(
  input = {},
  { nowMs = Date.now(), timeZone = "", minIntervalSec = 60, minOnceLeadSec = 10 } = {}
) {
  const scheduleType = String(input.scheduleType || input.schedule_type || "").trim().toLowerCase();
  if (!["daily", "cron", "once", "interval"].includes(scheduleType)) {
    throw new Error(`Invalid schedule_type "${scheduleType}" (must be one of: daily, cron, once, interval)`);
  }

  if (scheduleType === "daily") {
    const { time, cron } = parseDailyTime(input.time || input.daily_time);
    return { scheduleType: "daily", time, cron, atMs: null, intervalSec: null };
  }

  if (scheduleType === "cron") {
    const parsed = parseCronExpression(input.cron);
    return { scheduleType: "cron", time: null, cron: parsed.raw, atMs: null, intervalSec: null };
  }

  if (scheduleType === "interval") {
    const sec = Number(input.intervalSec ?? input.interval_sec);
    if (!Number.isFinite(sec) || !Number.isInteger(sec) || sec < minIntervalSec || sec > MAX_INTERVAL_SEC) {
      throw new Error(`interval_sec must be an integer between ${minIntervalSec} and ${MAX_INTERVAL_SEC}`);
    }
    return { scheduleType: "interval", time: null, cron: null, atMs: null, intervalSec: sec };
  }

  // scheduleType === "once"
  const rawInSec = input.inSeconds ?? input.in_seconds;
  let atMs;
  if (rawInSec !== undefined && rawInSec !== null && String(rawInSec).trim() !== "") {
    const sec = Number(rawInSec);
    if (!Number.isFinite(sec) || sec < minOnceLeadSec || sec > MAX_ONCE_LEAD_SEC) {
      throw new Error(`in_seconds must be between ${minOnceLeadSec} and ${MAX_ONCE_LEAD_SEC}`);
    }
    atMs = Math.round(nowMs + sec * 1000);
  } else if (input.atMs !== undefined && Number.isFinite(Number(input.atMs))) {
    atMs = Math.round(Number(input.atMs));
  } else {
    atMs = parseOnceTimestamp(input.at, { timeZone });
  }
  if (atMs < nowMs + minOnceLeadSec * 1000 - 1000) {
    throw new Error(`One-shot schedule time must be at least ${minOnceLeadSec}s in the future`);
  }
  if (atMs > nowMs + MAX_ONCE_LEAD_SEC * 1000) {
    throw new Error(`One-shot schedule time cannot be more than ${MAX_ONCE_LEAD_SEC}s in the future`);
  }
  return { scheduleType: "once", time: null, cron: null, atMs, intervalSec: null };
}

export function computeNextRunAt(job, { afterMs = Date.now(), timeZone = "" } = {}) {
  if (!job || job.enabled === false) return null;
  if (job.scheduleType === "daily" || job.scheduleType === "cron") {
    const expr = job.cron || (job.time ? parseDailyTime(job.time).cron : "");
    if (!expr) return null;
    return computeNextCronRunAt(expr, {
      afterMs,
      timeZone,
      minWallClockAfterMs: Number.isFinite(job.lastRunAt) ? job.lastRunAt : null,
    });
  }
  if (job.scheduleType === "interval") {
    const sec = Number(job.intervalSec || 0);
    if (!Number.isFinite(sec) || sec < 1) return null;
    const base = Number.isFinite(job.lastRunAt) && job.lastRunAt > 0 ? Math.max(job.lastRunAt, afterMs) : afterMs;
    return base + sec * 1000;
  }
  if (job.scheduleType === "once") {
    if (job.completedAt) return null;
    const atMs = Number(job.atMs || 0);
    if (!Number.isFinite(atMs) || atMs <= 0) return null;
    return atMs;
  }
  return null;
}

function sanitizeJobText(raw, maxChars, fieldName) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s) throw new Error(`${fieldName} must be non-empty`);
  if (s.length > maxChars) {
    throw new Error(`${fieldName} exceeds max length (${maxChars} chars)`);
  }
  return s;
}

function statSignature(st) {
  return `${st.mtimeMs}:${st.size}:${st.ino || 0}`;
}

export function createScheduleStore({
  filePath,
  timeZone = "",
  maxJobs = 32,
  minIntervalSec = 60,
  minOnceLeadSec = 10,
  nowFn = () => Date.now(),
  onDueJob = null,
  log = (...a) => console.log(...a),
  logWarn = (...a) => console.warn(...a),
}) {
  const validatedTz = validateTimeZone(timeZone);
  let jobs = [];
  let lastDiskSig = "";
  let timer = null;
  let started = false;
  let mutationChain = Promise.resolve();

  function runSerialized(fn) {
    const next = mutationChain.then(fn, fn);
    mutationChain = next.catch(() => {});
    return next;
  }

  function normalizeLoadedJob(raw, nowMs) {
    if (!raw || typeof raw !== "object") return null;
    const id =
      typeof raw.id === "string" && /^[A-Za-z0-9_-]{3,40}$/.test(raw.id.trim())
        ? raw.id.trim()
        : `sch_${crypto.randomBytes(4).toString("hex")}`;
    const kind = String(raw.kind || "text").trim().toLowerCase();
    if (kind !== "text" && kind !== "agent") return null;
    const chats = normalizeTargetSpecs(raw.chats);
    const scheduleType = String(raw.scheduleType || "").trim().toLowerCase();
    let cron = null;
    let time = null;
    let atMs = null;
    let intervalSec = null;
    if (scheduleType === "daily") {
      const d = parseDailyTime(raw.time);
      time = d.time;
      cron = d.cron;
    } else if (scheduleType === "cron") {
      cron = parseCronExpression(raw.cron).raw;
    } else if (scheduleType === "interval") {
      const sec = Number(raw.intervalSec);
      if (!Number.isInteger(sec) || sec < minIntervalSec || sec > MAX_INTERVAL_SEC) return null;
      intervalSec = sec;
    } else if (scheduleType === "once") {
      atMs = Number(raw.atMs);
      if (!Number.isFinite(atMs) || atMs <= 0) {
        if (typeof raw.at === "string" && raw.at.trim()) {
          atMs = parseOnceTimestamp(raw.at, { timeZone: validatedTz });
        } else {
          return null;
        }
      }
    } else {
      return null;
    }

    const text = kind === "text" ? sanitizeJobText(raw.text, MAX_SCHEDULE_TEXT_CHARS, "text") : "";
    const prompt = kind === "agent" ? sanitizeJobText(raw.prompt, MAX_SCHEDULE_PROMPT_CHARS, "prompt") : "";
    const label = typeof raw.label === "string" ? raw.label.trim().slice(0, MAX_SCHEDULE_LABEL_CHARS) : "";
    let enabled = raw.enabled !== false;
    let completedAt = Number.isFinite(raw.completedAt) ? Number(raw.completedAt) : null;
    let lastStatus = typeof raw.lastStatus === "string" ? raw.lastStatus : "";
    let lastError = typeof raw.lastError === "string" ? raw.lastError : "";

    if (scheduleType === "once" && enabled) {
      if (completedAt && atMs <= nowMs) {
        enabled = false;
      } else if (!completedAt && atMs < nowMs - ONCE_MISSED_GRACE_MS) {
        enabled = false;
        completedAt = nowMs;
        lastStatus = "expired_offline";
        lastError = "missed while offline (>5m grace window)";
        logWarn(
          `[SCHED] one-shot job ${id} missed offline window (at=${formatLocalTime(atMs, validatedTz)}), marked expired`
        );
      }
    }

    const job = {
      id,
      kind,
      label,
      scheduleType,
      time,
      cron,
      atMs,
      intervalSec,
      chats,
      text,
      prompt,
      enabled,
      createdBy: typeof raw.createdBy === "string" ? raw.createdBy : "config",
      chainDepth: Math.max(0, Math.min(100, Number(raw.chainDepth) || 0)),
      createdAt: Number.isFinite(raw.createdAt) ? Number(raw.createdAt) : nowMs,
      updatedAt: Number.isFinite(raw.updatedAt) ? Number(raw.updatedAt) : nowMs,
      lastRunAt: Number.isFinite(raw.lastRunAt) ? Number(raw.lastRunAt) : null,
      completedAt,
      runCount: Math.max(0, Number(raw.runCount) || 0),
      lastStatus,
      lastError,
      nextRunAt: null,
    };

    if (job.enabled) {
      if (scheduleType === "once") {
        job.nextRunAt = job.completedAt ? null : atMs;
      } else if (scheduleType === "daily" || scheduleType === "cron") {
        // Always recompute nextRunAt so external edits to time/cron take effect immediately (fixes Goldfish M5)
        job.nextRunAt = computeNextRunAt(job, { afterMs: nowMs, timeZone: validatedTz });
      } else if (scheduleType === "interval") {
        const maxAllowed = nowMs + intervalSec * 1000;
        if (Number.isFinite(raw.nextRunAt) && Number(raw.nextRunAt) > nowMs && Number(raw.nextRunAt) <= maxAllowed) {
          job.nextRunAt = Number(raw.nextRunAt);
        } else {
          job.nextRunAt = computeNextRunAt(job, { afterMs: nowMs, timeZone: validatedTz });
        }
      }
      if (job.nextRunAt === null) {
        job.enabled = false;
        job.lastStatus = job.lastStatus || "invalid_schedule";
        job.lastError = job.lastError || "schedule has no future trigger time";
      }
    }
    return job;
  }

  async function saveLocked() {
    await ensurePrivateDir(path.dirname(filePath));
    const payload = {
      version: 1,
      timeZone: validatedTz || "local",
      updatedAt: new Date(nowFn()).toISOString(),
      jobs,
    };
    await atomicWriteJson(filePath, payload);
    try {
      const st = await fsp.lstat(filePath);
      if (!st.isSymbolicLink() && st.isFile()) {
        lastDiskSig = statSignature(st);
      }
    } catch {}
  }

  async function loadLocked() {
    const nowMs = nowFn();
    try {
      const st = await fsp.lstat(filePath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(`Refusing to load non-regular or symlink schedule file: ${filePath}`);
      }
      const sig = statSignature(st);
      const rawText = await fsp.readFile(filePath, "utf8");
      const parsed = JSON.parse(rawText);
      const rawJobs = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.jobs) ? parsed.jobs : [];
      const loaded = [];
      const seenIds = new Set();
      for (const item of rawJobs) {
        try {
          const norm = normalizeLoadedJob(item, nowMs);
          if (!norm || seenIds.has(norm.id)) continue;
          seenIds.add(norm.id);
          loaded.push(norm);
          if (loaded.length >= maxJobs) break;
        } catch (err) {
          logWarn(`[SCHED] skipped invalid schedule entry in ${path.basename(filePath)}:`, err?.message || err);
        }
      }
      jobs = loaded;
      // Update disk signature ONLY after JSON.parse succeeds (fixes Goldfish M5)
      lastDiskSig = sig;
    } catch (err) {
      if (err?.code === "ENOENT") {
        jobs = [];
        lastDiskSig = "";
        return;
      }
      logWarn(`[SCHED] failed to read ${filePath}:`, err?.message || err);
    }
  }

  async function syncFromDiskIfChangedLocked() {
    try {
      const st = await fsp.lstat(filePath);
      if (st.isSymbolicLink() || !st.isFile()) {
        logWarn(`[SCHED] refusing to reload symlink/non-regular file: ${filePath}`);
        return;
      }
      const sig = statSignature(st);
      if (sig !== lastDiskSig) {
        log(`[SCHED] detected external update to ${path.basename(filePath)}, reloading`);
        await loadLocked();
      }
    } catch (err) {
      if (err?.code === "ENOENT" && lastDiskSig !== "") {
        jobs = [];
        lastDiskSig = "";
      }
    }
  }

  function clearTimer() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function armTimer() {
    clearTimer();
    if (!started) return;
    const nowMs = nowFn();
    let soonest = Infinity;
    for (const j of jobs) {
      if (j.enabled && Number.isFinite(j.nextRunAt) && j.nextRunAt < soonest) {
        soonest = j.nextRunAt;
      }
    }
    const delay = Number.isFinite(soonest)
      ? Math.max(50, Math.min(MAX_TIMER_TICK_MS, soonest - nowMs))
      : MAX_TIMER_TICK_MS;
    timer = setTimeout(() => {
      timer = null;
      void tick().catch((err) => logWarn("[SCHED TICK ERR]", err?.stack || err));
    }, delay);
  }

  async function tick() {
    const dueJobs = await runSerialized(async () => {
      await syncFromDiskIfChangedLocked();
      const nowMs = nowFn();
      const due = [];
      let mutated = false;
      for (const j of jobs) {
        if (!j.enabled || !Number.isFinite(j.nextRunAt)) continue;
        if (j.nextRunAt <= nowMs) {
          // Enforce missed-grace expiry for one-shot jobs even during runtime sleep/stall (fixes Goldfish m1)
          if (j.scheduleType === "once" && j.nextRunAt < nowMs - ONCE_MISSED_GRACE_MS) {
            j.enabled = false;
            j.completedAt = nowMs;
            j.nextRunAt = null;
            j.lastStatus = "expired_offline";
            j.lastError = "missed grace window (>5m)";
            j.updatedAt = nowMs;
            mutated = true;
            logWarn(`[SCHED] one-shot job ${j.id} expired after >5m delay, skipping fire`);
            continue;
          }
          // Claim immediately before dispatch to prevent duplicate firing on slow runs
          j.lastRunAt = nowMs;
          j.runCount = (Number(j.runCount) || 0) + 1;
          j.lastStatus = "running";
          j.lastError = "";
          if (j.scheduleType === "once") {
            j.enabled = false;
            j.completedAt = nowMs;
            j.nextRunAt = null;
          } else {
            j.nextRunAt = computeNextRunAt(j, { afterMs: nowMs, timeZone: validatedTz });
          }
          j.updatedAt = nowMs;
          mutated = true;
          due.push({ ...j, chats: [...j.chats] });
        }
      }
      if (mutated) {
        await saveLocked();
      }
      return due;
    });

    for (const jobSnapshot of dueJobs) {
      if (typeof onDueJob === "function") {
        try {
          const outcome = await onDueJob(jobSnapshot, { manual: false });
          await markOutcome(jobSnapshot.id, outcome);
        } catch (err) {
          await markOutcome(jobSnapshot.id, { ok: false, error: err?.message || String(err) });
        }
      }
    }

    if (started) armTimer();
  }

  async function markOutcome(id, outcome) {
    await runSerialized(async () => {
      await syncFromDiskIfChangedLocked();
      const target = jobs.find((x) => x.id === id);
      if (!target) return;
      const nextStatus = outcome?.status || (outcome?.ok === false ? "error" : "ok");
      // Do not overwrite an already-finished terminal status with a late "queued" ack (fixes Goldfish m3)
      if (
        (nextStatus === "queued" || nextStatus === "already_queued") &&
        target.lastStatus &&
        target.lastStatus !== "running" &&
        target.lastStatus !== "queued"
      ) {
        return;
      }
      target.lastStatus = nextStatus;
      target.lastError = outcome?.error ? String(outcome.error).slice(0, 300) : "";
      target.updatedAt = nowFn();
      await saveLocked();
    });
  }

  function toPublicView(j) {
    return {
      id: j.id,
      kind: j.kind,
      label: j.label,
      schedule_type: j.scheduleType,
      time: j.time,
      cron: j.cron,
      at: j.atMs ? formatLocalTime(j.atMs, validatedTz) : null,
      interval_sec: j.intervalSec,
      chats: [...j.chats],
      text: j.kind === "text" ? j.text : undefined,
      prompt: j.kind === "agent" ? j.prompt : undefined,
      enabled: j.enabled,
      created_by: j.createdBy,
      chain_depth: j.chainDepth,
      run_count: j.runCount,
      last_run_at: j.lastRunAt ? formatLocalTime(j.lastRunAt, validatedTz) : null,
      next_run_at: j.nextRunAt ? formatLocalTime(j.nextRunAt, validatedTz) : null,
      next_run_ms: j.nextRunAt,
      last_status: j.lastStatus || null,
      last_error: j.lastError || null,
    };
  }

  return {
    timeZone: validatedTz,
    async load() {
      await runSerialized(async () => {
        await loadLocked();
      });
    },
    start() {
      started = true;
      armTimer();
    },
    stop() {
      started = false;
      clearTimer();
    },
    async tick() {
      return tick();
    },
    markOutcome,
    async list() {
      return runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        return [...jobs]
          .sort((a, b) => (a.nextRunAt ?? Infinity) - (b.nextRunAt ?? Infinity))
          .map(toPublicView);
      });
    },
    async get(id) {
      return runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        const found = jobs.find((x) => x.id === String(id || "").trim());
        return found ? toPublicView(found) : null;
      });
    },
    async create({
      kind = "text",
      label = "",
      scheduleType,
      schedule_type,
      time,
      cron,
      at,
      inSeconds,
      in_seconds,
      intervalSec,
      interval_sec,
      chats,
      defaultChatKey = "",
      text,
      prompt,
      enabled = true,
      createdBy = "owner",
      chainDepth = 0,
    }) {
      return runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        // Validate ALL inputs BEFORE checking/evicting capacity (fixes Goldfish M7)
        const normKind = String(kind || "text").trim().toLowerCase();
        if (normKind !== "text" && normKind !== "agent") {
          throw new Error(`Invalid kind "${kind}" (must be "text" or "agent")`);
        }
        const nowMs = nowFn();
        const spec = parseScheduleSpec(
          {
            scheduleType: scheduleType || schedule_type,
            time,
            cron,
            at,
            inSeconds: inSeconds ?? in_seconds,
            intervalSec: intervalSec ?? interval_sec,
          },
          { nowMs, timeZone: validatedTz, minIntervalSec, minOnceLeadSec }
        );
        const targetChats = normalizeTargetSpecs(chats, defaultChatKey);
        const cleanText = normKind === "text" ? sanitizeJobText(text, MAX_SCHEDULE_TEXT_CHARS, "text") : "";
        const cleanPrompt = normKind === "agent" ? sanitizeJobText(prompt, MAX_SCHEDULE_PROMPT_CHARS, "prompt") : "";
        const cleanLabel = typeof label === "string" ? label.trim().slice(0, MAX_SCHEDULE_LABEL_CHARS) : "";

        const staged = {
          id: "",
          kind: normKind,
          label: cleanLabel,
          scheduleType: spec.scheduleType,
          time: spec.time,
          cron: spec.cron,
          atMs: spec.atMs,
          intervalSec: spec.intervalSec,
          chats: targetChats,
          text: cleanText,
          prompt: cleanPrompt,
          enabled: enabled !== false,
          createdBy: String(createdBy || "owner"),
          chainDepth: Math.max(0, Number(chainDepth) || 0),
          createdAt: nowMs,
          updatedAt: nowMs,
          lastRunAt: null,
          completedAt: null,
          runCount: 0,
          lastStatus: "",
          lastError: "",
          nextRunAt: null,
        };
        if (staged.enabled) {
          staged.nextRunAt = computeNextRunAt(staged, { afterMs: nowMs, timeZone: validatedTz });
          if (staged.nextRunAt === null) {
            throw new Error("Schedule expression has no valid future trigger time (e.g. impossible calendar date)");
          }
        }

        // Capacity check & eviction only after full validation succeeds
        if (jobs.length >= maxJobs) {
          let evictIdx = -1;
          for (let i = 0; i < jobs.length; i++) {
            const j = jobs[i];
            if (j.scheduleType === "once" && !j.enabled && j.completedAt) {
              if (evictIdx < 0 || j.completedAt < jobs[evictIdx].completedAt) evictIdx = i;
            }
          }
          if (evictIdx >= 0) {
            jobs.splice(evictIdx, 1);
          }
        }
        if (jobs.length >= maxJobs) {
          throw new Error(`Maximum scheduled jobs limit (${maxJobs}) reached; delete unused jobs first`);
        }

        let id;
        do {
          id = `sch_${crypto.randomBytes(4).toString("hex")}`;
        } while (jobs.some((x) => x.id === id));
        staged.id = id;

        jobs.push(staged);
        await saveLocked();
        if (started) armTimer();
        log(
          `[SCHED] created id=${staged.id} kind=${staged.kind} type=${staged.scheduleType} chats=${staged.chats.join(",")} next=${formatLocalTime(staged.nextRunAt, validatedTz)}`
        );
        return toPublicView(staged);
      });
    },
    async update(id, patch = {}) {
      return runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        const key = String(id || "").trim();
        const idx = jobs.findIndex((x) => x.id === key);
        if (idx < 0) throw new Error(`Schedule "${key}" not found`);
        const existing = jobs[idx];
        const nowMs = nowFn();

        // Stage into a shallow copy first so validation failures never leave partial mutations (fixes Goldfish M7)
        const staged = { ...existing, chats: [...existing.chats] };

        if (patch.label !== undefined) {
          staged.label = String(patch.label || "").trim().slice(0, MAX_SCHEDULE_LABEL_CHARS);
        }
        if (patch.chats !== undefined) {
          staged.chats = normalizeTargetSpecs(patch.chats);
        }
        if (patch.text !== undefined) {
          if (staged.kind !== "text") throw new Error("Cannot set 'text' on an 'agent' schedule (use 'prompt')");
          staged.text = sanitizeJobText(patch.text, MAX_SCHEDULE_TEXT_CHARS, "text");
        }
        if (patch.prompt !== undefined) {
          if (staged.kind !== "agent") throw new Error("Cannot set 'prompt' on a 'text' schedule (use 'text')");
          staged.prompt = sanitizeJobText(patch.prompt, MAX_SCHEDULE_PROMPT_CHARS, "prompt");
        }
        if (patch.chainDepth !== undefined && Number.isFinite(Number(patch.chainDepth))) {
          staged.chainDepth = Math.max(0, Number(patch.chainDepth));
        }

        const hasScheduleChange =
          patch.scheduleType !== undefined ||
          patch.schedule_type !== undefined ||
          patch.time !== undefined ||
          patch.cron !== undefined ||
          patch.at !== undefined ||
          patch.inSeconds !== undefined ||
          patch.in_seconds !== undefined ||
          patch.intervalSec !== undefined ||
          patch.interval_sec !== undefined;
        if (hasScheduleChange) {
          const targetType = String(patch.scheduleType ?? patch.schedule_type ?? staged.scheduleType)
            .trim()
            .toLowerCase();
          // Fail-closed when caller supplies timing fields incompatible with resolved schedule_type (fixes Goldfish R2 M5)
          if (targetType !== "daily" && patch.time !== undefined) {
            throw new Error(`Parameter 'time' is only valid for schedule_type="daily" (resolved type: "${targetType}")`);
          }
          if (targetType !== "cron" && patch.cron !== undefined) {
            throw new Error(`Parameter 'cron' is only valid for schedule_type="cron" (resolved type: "${targetType}")`);
          }
          if (targetType !== "interval" && (patch.intervalSec !== undefined || patch.interval_sec !== undefined)) {
            throw new Error(`Parameter 'interval_sec' is only valid for schedule_type="interval" (resolved type: "${targetType}")`);
          }
          if (targetType !== "once" && (patch.at !== undefined || patch.inSeconds !== undefined || patch.in_seconds !== undefined)) {
            throw new Error(`Parameters 'at'/'in_seconds' are only valid for schedule_type="once" (resolved type: "${targetType}")`);
          }
          const hasExplicitOnceTime =
            patch.at !== undefined || patch.inSeconds !== undefined || patch.in_seconds !== undefined;
          const spec = parseScheduleSpec(
            {
              scheduleType: targetType,
              time: patch.time ?? staged.time,
              cron: patch.cron ?? staged.cron,
              at: patch.at,
              atMs: targetType === "once" && !hasExplicitOnceTime ? staged.atMs : undefined,
              inSeconds: patch.inSeconds ?? patch.in_seconds,
              intervalSec: patch.intervalSec ?? patch.interval_sec ?? staged.intervalSec,
            },
            { nowMs, timeZone: validatedTz, minIntervalSec, minOnceLeadSec }
          );
          staged.scheduleType = spec.scheduleType;
          staged.time = spec.time;
          staged.cron = spec.cron;
          staged.atMs = spec.atMs;
          staged.intervalSec = spec.intervalSec;
          staged.completedAt = null;
        }
        if (patch.enabled !== undefined) {
          staged.enabled = Boolean(patch.enabled);
          if (staged.enabled && staged.scheduleType === "once") {
            if (!Number.isFinite(staged.atMs) || staged.atMs <= nowMs) {
              throw new Error("Cannot enable one-shot schedule whose trigger time is in the past (update 'at' or 'in_seconds' first)");
            }
            staged.completedAt = null;
          }
        }
        staged.nextRunAt = staged.enabled ? computeNextRunAt(staged, { afterMs: nowMs, timeZone: validatedTz }) : null;
        if (staged.enabled && staged.nextRunAt === null) {
          throw new Error("Cannot enable schedule: no valid future trigger time (update time/at first)");
        }
        staged.updatedAt = nowMs;

        jobs[idx] = staged;
        await saveLocked();
        if (started) armTimer();
        log(`[SCHED] updated id=${staged.id} enabled=${staged.enabled} next=${formatLocalTime(staged.nextRunAt, validatedTz)}`);
        return toPublicView(staged);
      });
    },
    async remove(id) {
      return runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        const key = String(id || "").trim();
        const idx = jobs.findIndex((x) => x.id === key);
        if (idx < 0) throw new Error(`Schedule "${key}" not found`);
        const [removed] = jobs.splice(idx, 1);
        await saveLocked();
        if (started) armTimer();
        log(`[SCHED] deleted id=${removed.id}`);
        return { ok: true, deleted: toPublicView(removed) };
      });
    },
    async triggerNow(id) {
      const snapshot = await runSerialized(async () => {
        await syncFromDiskIfChangedLocked();
        const key = String(id || "").trim();
        const job = jobs.find((x) => x.id === key);
        if (!job) throw new Error(`Schedule "${key}" not found`);
        const nowMs = nowFn();
        job.lastRunAt = nowMs;
        job.runCount = (Number(job.runCount) || 0) + 1;
        job.lastStatus = "running";
        job.lastError = "";
        job.updatedAt = nowMs;
        await saveLocked();
        return { ...job, chats: [...job.chats] };
      });
      if (typeof onDueJob !== "function") {
        return { ok: false, error: "No onDueJob handler registered" };
      }
      try {
        const outcome = await onDueJob(snapshot, { manual: true });
        if (outcome?.status === "already_queued") {
          await runSerialized(async () => {
            await syncFromDiskIfChangedLocked();
            const target = jobs.find((x) => x.id === snapshot.id);
            if (target && target.runCount > 0) {
              target.runCount -= 1;
              await saveLocked();
            }
          });
        } else {
          await markOutcome(snapshot.id, outcome);
        }
        return outcome;
      } catch (err) {
        await markOutcome(snapshot.id, { ok: false, error: err?.message || String(err) });
        throw err;
      }
    },
  };
}
