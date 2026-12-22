import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

/**
 * Parse a .env file into key/value pairs.
 * Supports optional leading `export `, quoted values, and inline `# comments` on unquoted values.
 */
export function parseDotEnvText(raw) {
  const out = {};
  for (const line of String(raw || "").split(/\r?\n/)) {
    let trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^export\s+/.test(trimmed)) {
      trimmed = trimmed.replace(/^export\s+/, "").trim();
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = trimmed.slice(eq + 1).trim();
    if (val.startsWith('"') || val.startsWith("'")) {
      const q = val[0];
      const end = val.indexOf(q, 1);
      val = end >= 1 ? val.slice(1, end) : val.slice(1);
    } else {
      const hashIdx = val.search(/\s+#/);
      if (hashIdx >= 0) val = val.slice(0, hashIdx).trim();
    }
    out[key] = val;
  }
  return out;
}

/**
 * Read a secret preferring systemd LoadCredential (CREDENTIALS_DIRECTORY/<credName>)
 * before falling back to environment variables.
 */
export function loadSecretWithCredential(envKey, credName, env = process.env) {
  const credDir = String(env?.CREDENTIALS_DIRECTORY || "").trim();
  if (credDir && credName && /^[a-zA-Z0-9._-]+$/.test(credName)) {
    const credPath = path.join(credDir, credName);
    try {
      if (fs.existsSync(credPath)) {
        const val = fs.readFileSync(credPath, "utf8").trim();
        if (val) return val;
      }
    } catch {}
  }
  return String(env?.[envKey] || "").trim();
}

/**
 * Parse a bounded positive integer from env; falls back safely on NaN, empty, or out-of-range values.
 */
export function parsePositiveInt(raw, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const n = Number(String(raw).trim());
  if (!Number.isFinite(n)) return fallback;
  const floored = Math.floor(n);
  if (floored < min) return fallback;
  return Math.min(max, floored);
}

/**
 * Parse an optional bounded positive integer from env: explicit integer 0 disables;
 * negative (including -0), non-numeric, float underflow, or below-min values fall back safely to `fallback`.
 */
export function parseOptionalPositiveInt(raw, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (raw === undefined || raw === null) return fallback;
  if (Object.is(raw, -0)) return fallback;
  const trimmed = String(raw).trim();
  if (trimmed === "" || trimmed.startsWith("-")) return fallback;
  if (/^\+?0+$/.test(trimmed)) return 0;
  const n = Number(trimmed);
  if (!Number.isFinite(n)) return fallback;
  const floored = Math.floor(n);
  if (floored < min) return fallback;
  return Math.min(max, floored);
}

/**
 * Parse an optional positive integer cap: explicit 0 disables; invalid/non-numeric falls back safely.
 */
export function parseOptionalCap(raw, defaultWhenEnabled) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return defaultWhenEnabled;
  }
  const n = Number(String(raw).trim());
  if (!Number.isFinite(n)) return defaultWhenEnabled;
  return n > 0 ? Math.floor(n) : 0;
}

/**
 * Normalize C2C_LLM_MODE fail-closed: only "off", "owner", "all" are accepted.
 */
export function parseC2cLlmMode(raw) {
  const mode = String(raw || "off").trim().toLowerCase();
  if (mode === "off" || mode === "owner" || mode === "all") return mode;
  return "off";
}

/**
 * Normalize SESSION_SCOPE fail-closed: default "channel", optional "global".
 */
export function parseSessionScope(raw) {
  const scope = String(raw || "channel").trim().toLowerCase();
  if (scope === "channel" || scope === "global") return scope;
  return "channel";
}

/**
 * Normalize MEMORY_WRITE_POLICY: empty -> "all", invalid explicit value -> "owner" (fail-closed).
 */
export function parseMemoryWritePolicy(raw) {
  const val = String(raw || "").trim().toLowerCase();
  if (!val) return "all";
  if (val === "all" || val === "owner") return val;
  return "owner";
}

const VALID_AGY_MODES = new Set(["accept-edits", "auto", "plan"]);
export function parseAgyMode(raw) {
  const val = String(raw || "").trim().toLowerCase();
  if (!val) return { valid: true, value: "", warning: "" };
  if (!VALID_AGY_MODES.has(val)) {
    return {
      valid: false,
      value: "",
      warning: `Invalid AGY_MODE="${raw}". Allowed values: accept-edits, auto, plan`,
    };
  }
  const warning =
    val === "auto"
      ? 'AGY_MODE="auto" relaxes confirmation outside the terminal sandbox; avoid in untrusted groups.'
      : "";
  return { valid: true, value: val, warning };
}

const VALID_AGY_EFFORTS = new Set(["low", "medium", "high", "xhigh", "max"]);
export function parseAgyEffort(raw) {
  const val = String(raw || "").trim().toLowerCase();
  if (!val) return { valid: true, value: "", warning: "" };
  if (!VALID_AGY_EFFORTS.has(val)) {
    return {
      valid: false,
      value: "",
      warning: `Invalid AGY_EFFORT="${raw}". Allowed values: low, medium, high, xhigh, max`,
    };
  }
  return { valid: true, value: val, warning: "" };
}

function formatInvalidConfigValue(raw) {
  let text;
  if (typeof raw === "symbol") {
    text = String(raw);
  } else {
    try {
      const json = JSON.stringify(raw);
      text = json === undefined ? String(raw) : json;
    } catch {
      try {
        text = String(raw);
      } catch {
        try {
          text = Object.prototype.toString.call(raw);
        } catch {
          text = `[unprintable ${typeof raw}]`;
        }
      }
    }
  }
  const escaped = text.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, (ch) =>
    `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`
  );
  return escaped.length > 120 ? `${escaped.slice(0, 120)}...` : escaped;
}

const VALID_AGY_AGENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
export function parseAgyAgent(raw) {
  if (raw === undefined || raw === null) return { valid: true, value: "", warning: "" };
  if (typeof raw !== "string") {
    return {
      valid: false,
      value: "",
      warning: `Invalid AGY_AGENT=${formatInvalidConfigValue(raw)}. Must be a string matching /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/ without "..", leading "-", path separators, or whitespace`,
    };
  }
  const val = raw.trim();
  if (!val) return { valid: true, value: "", warning: "" };
  if (!VALID_AGY_AGENT_RE.test(val) || val.includes("..")) {
    return {
      valid: false,
      value: "",
      warning: `Invalid AGY_AGENT=${formatInvalidConfigValue(raw)}. Must match /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/ without "..", leading "-", path separators, or whitespace`,
    };
  }
  return { valid: true, value: val, warning: "" };
}

export function parseCsvSet(raw, { stripPrefix = "" } = {}) {
  const out = new Set();
  for (const part of String(raw || "").split(",")) {
    let v = part.trim();
    if (!v) continue;
    if (stripPrefix && v.startsWith(stripPrefix)) {
      v = v.slice(stripPrefix.length).trim();
    }
    if (v) out.add(v);
  }
  return out;
}

/**
 * Parse CROSS_CHAT_READ_ALLOW policy ("group:A->group:B|group:C;group:A->group:D")
 * merging multiple rules for the same source key without overwriting.
 */
export function parseCrossChatReadAllow(raw) {
  const map = new Map();
  for (const rule of String(raw || "").split(";")) {
    const trimmed = rule.trim();
    if (!trimmed) continue;
    const arrow = trimmed.indexOf("->");
    if (arrow <= 0) continue;
    const src = trimmed.slice(0, arrow).trim();
    const targets = trimmed
      .slice(arrow + 2)
      .split(/[|,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (src && targets.length > 0) {
      if (!map.has(src)) map.set(src, new Set());
      const set = map.get(src);
      for (const t of targets) set.add(t);
    }
  }
  return map;
}

export function isLoopbackHost(host) {
  const clean = String(host || "").replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (clean === "localhost" || clean === "::1") return true;
  if (net.isIP(clean) === 4 && clean.startsWith("127.")) return true;
  return false;
}

export function buildAllowedMcpHosts(mcpHost, extraAllowedHosts = []) {
  const allowed = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
  const addHost = (raw) => {
    const h = String(raw || "").trim().toLowerCase();
    if (!h || h === "0.0.0.0" || h === "::" || h === "[::]") return;
    const bare = h.replace(/^\[|\]$/g, "");
    allowed.add(bare);
    if (bare.includes(":")) allowed.add(`[${bare}]`);
  };
  addHost(mcpHost);
  for (const h of extraAllowedHosts || []) addHost(h);
  return allowed;
}

export function isPrivateIpv4(ip) {
  const parts = String(ip || "").split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast (RFC 7526)
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function parseIpv6ToHextets(addr) {
  let s = String(addr || "").toLowerCase().trim();
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);

  const lastColon = s.lastIndexOf(":");
  if (lastColon >= 0 && s.slice(lastColon + 1).includes(".")) {
    const v4 = s.slice(lastColon + 1).split(".").map((n) => Number(n));
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;

  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  const hextets = full.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? parseInt(h, 16) : NaN));
  if (hextets.some((n) => !Number.isInteger(n))) return null;
  return hextets;
}

function hextetsToIpv4(hi, lo) {
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
}

export function isPrivateIp(host) {
  const cleanRaw = String(host || "").replace(/^\[|\]$/g, "").trim();
  const zoneIdx = cleanRaw.indexOf("%");
  const clean = zoneIdx >= 0 ? cleanRaw.slice(0, zoneIdx) : cleanRaw;
  const ipKind = net.isIP(clean);
  if (ipKind === 4) return isPrivateIpv4(clean);
  if (ipKind !== 6) return false;

  const h = parseIpv6ToHextets(clean);
  if (!h) return true; // Fail closed on unparseable IPv6

  const first6Zero = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  if (first6Zero && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;

  // ::/96 IPv4-compatible IPv6
  if (first6Zero) {
    return isPrivateIpv4(hextetsToIpv4(h[6], h[7]));
  }
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    return isPrivateIpv4(hextetsToIpv4(h[6], h[7]));
  }
  // ::ffff:0:0:0/96 IPv4-translated IPv6 (SIIT)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
    return isPrivateIpv4(hextetsToIpv4(h[6], h[7]));
  }
  // 64:ff9b::/96 (RFC 6052 NAT64) & 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    if (h[2] === 0x0001) return true;
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return isPrivateIpv4(hextetsToIpv4(h[6], h[7]));
    }
  }
  // 2001:0000::/32 Teredo (RFC 4380) — block entire tunneling range to prevent embedded IPv4 SSRF
  if (h[0] === 0x2001 && h[1] === 0x0000) return true;
  // 2002::/16 6to4 (embedded IPv4 in h[1], h[2])
  if (h[0] === 0x2002) {
    if (isPrivateIpv4(hextetsToIpv4(h[1], h[2]))) return true;
  }
  // 100::/64 discard prefix
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  // 2001:db8::/32 documentation
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  // fc00::/7 ULA
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local & fec0::/10 deprecated site-local
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 multicast
  if ((h[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function assertSafePublicUrl(rawUrl, { httpsOnly = false } = {}) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error("url is required");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (httpsOnly) {
    if (parsed.protocol !== "https:") {
      throw new Error(`Only https:// URLs are allowed (got ${parsed.protocol})`);
    }
  } else if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("URLs containing credentials are not allowed");
  }
  const rawHost = parsed.hostname.replace(/^\[|\]$/g, "");
  // Strip trailing DNS root dot from both validated host and returned URL so `--resolve` keys always match (fixes M5)
  const host = rawHost.replace(/\.+$/, "").toLowerCase();
  if (!host) throw new Error("Missing URL hostname");
  if (rawHost !== host && !net.isIP(host)) {
    parsed.hostname = host;
  }
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa") ||
    host === "metadata.google.internal" ||
    host === "metadata"
  ) {
    throw new Error(`Blocked local/internal host: ${host}`);
  }
  if (isPrivateIp(host)) {
    throw new Error(`Blocked private/loopback IP: ${host}`);
  }
  return parsed.toString();
}

/**
 * Validate URL syntactically and resolve DNS records (all A/AAAA), rejecting any private/loopback IP.
 * Returns { url, host, port, pinnedIp, family, records } so Node >=20 autoSelectFamily can safely
 * fall back across all pre-validated addresses (fixes M5).
 */
export async function resolveAndValidatePublicUrl(rawUrl, { httpsOnly = false, lookup = dns.lookup } = {}) {
  const safeUrl = assertSafePublicUrl(rawUrl, { httpsOnly });
  const parsed = new URL(safeUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");

  const ipVer = net.isIP(host);
  if (ipVer) {
    if (isPrivateIp(host)) {
      throw new Error(`Blocked private/loopback IP: ${host}`);
    }
    const single = [{ address: host, family: ipVer }];
    return { url: safeUrl, host, port, pinnedIp: host, family: ipVer, records: single };
  }

  let records;
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`DNS lookup failed for ${host}: ${err?.message || err}`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${host}`);
  }
  const normalizedRecords = [];
  for (const rec of records) {
    const addr = String(rec?.address || "").trim();
    if (!addr || isPrivateIp(addr)) {
      throw new Error(`Blocked DNS resolution to private/loopback IP (${host} -> ${addr || "unknown"})`);
    }
    const fam = net.isIP(addr) || rec?.family || 4;
    normalizedRecords.push({ address: addr, family: fam });
  }
  const first = normalizedRecords[0];
  return {
    url: safeUrl,
    host,
    port,
    pinnedIp: first.address,
    family: first.family,
    records: normalizedRecords,
  };
}

/**
 * Strip query string, fragment, and userinfo before writing URLs into operational logs.
 */
export function sanitizeUrlForLog(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    const pathname = u.pathname.length > 96 ? u.pathname.slice(0, 96) + "..." : u.pathname;
    return `${u.protocol}//${u.host}${pathname}`;
  } catch {
    return "(invalid-url)";
  }
}

/**
 * Format a curl stdin config (`curl --config -`) so proxy URLs with credentials never appear in argv / ps.
 */
export function buildCurlProxyConfig(proxyUrl) {
  const clean = String(proxyUrl || "").trim();
  if (!clean) return "";
  if (/[\r\n\0]/.test(clean)) {
    throw new Error("Invalid proxy URL containing control characters");
  }
  const escaped = clean.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `proxy = "${escaped}"\n`;
}

// Strict allowlist for child process environment variables.
const CHILD_ENV_ALLOW_EXACT = new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LANGUAGE",
  "TERM",
  "COLORTERM",
  "TZ",
  "TMPDIR",
  "TEMP",
  "TMP",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "NO_PROXY",
  "SYSTEMROOT",
  "COMSPEC",
  "WINDIR",
  "APPDATA",
  "LOCALAPPDATA",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "PATHEXT",
  "OS",
  "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE",
  "PROGRAMFILES",
  "PROGRAMDATA",
]);

const NEVER_FORWARD_ENV_PREFIXES = ["QQBOT_", "IMAGE_API_", "BOT_", "MCP_", "DESK_"];

const NEVER_FORWARD_ENV_EXACT = new Set([
  "OWNER_OPENIDS",
  "ALLOWED_GROUPS",
  "BLOCKED_OPENIDS",
  "ENV_FILE",
  "CREDENTIALS_DIRECTORY",
  "AGY_PROXY",
]);

function isExplicitlyDeniedEnvKey(upperKey) {
  if (NEVER_FORWARD_ENV_EXACT.has(upperKey)) return true;
  return NEVER_FORWARD_ENV_PREFIXES.some((prefix) => upperKey.startsWith(prefix));
}

function mergeNoProxyLoopback(existingRaw, extraHosts = []) {
  const required = ["127.0.0.1", "localhost", "::1"];
  for (const h of extraHosts) {
    const clean = String(h || "").replace(/^\[|\]$/g, "").trim();
    if (clean && clean !== "0.0.0.0" && clean !== "::") required.push(clean);
  }
  const existing = String(existingRaw || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const seen = new Set(existing.map((s) => s.toLowerCase()));
  for (const r of required) {
    if (!seen.has(r.toLowerCase())) {
      existing.push(r);
      seen.add(r.toLowerCase());
    }
  }
  return existing.join(",");
}

/**
 * Build a minimal allowlisted child environment (case-insensitive) and ALWAYS guarantee
 * loopback/MCP host exemption in NO_PROXY + no_proxy (fixes S2 & M8).
 */
export function buildSafeChildEnv(
  baseEnv,
  { proxy = "", includeProxy = true, extraAllow = [], noProxyHosts = [] } = {}
) {
  const extraSet = new Set(
    (Array.isArray(extraAllow) ? extraAllow : [...(extraAllow || [])])
      .map((k) => String(k || "").trim().toUpperCase())
      .filter(Boolean)
  );
  const env = {};
  let existingNoProxy = "";
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (isExplicitlyDeniedEnvKey(upper)) continue;
    if (upper === "NO_PROXY") {
      if (String(v).trim()) existingNoProxy = existingNoProxy ? `${existingNoProxy},${v}` : String(v);
      continue;
    }
    const isLocale = upper.startsWith("LC_");
    const isProxyKey = upper === "HTTP_PROXY" || upper === "HTTPS_PROXY" || upper === "ALL_PROXY";
    if (isProxyKey && !includeProxy) continue;
    if (
      CHILD_ENV_ALLOW_EXACT.has(upper) ||
      isLocale ||
      (isProxyKey && includeProxy) ||
      extraSet.has(upper)
    ) {
      env[k] = v;
    }
  }
  if (includeProxy) {
    const mergedNoProxy = mergeNoProxyLoopback(existingNoProxy, noProxyHosts);
    env.NO_PROXY = mergedNoProxy;
    env.no_proxy = mergedNoProxy;
    if (proxy) {
      for (const k of Object.keys(env)) {
        const u = k.toUpperCase();
        if (u === "HTTP_PROXY" || u === "HTTPS_PROXY" || u === "ALL_PROXY") delete env[k];
      }
      env.HTTPS_PROXY = proxy;
      env.HTTP_PROXY = proxy;
      env.ALL_PROXY = proxy;
    }
  }
  return env;
}

/**
 * Cross-platform containment check for resolved real paths (fail-closed on empty inputs).
 */
export function isPathInsideDir(targetRealPath, rootRealPath, platform = process.platform) {
  const tRaw = typeof targetRealPath === "string" ? targetRealPath.trim() : "";
  const rRaw = typeof rootRealPath === "string" ? rootRealPath.trim() : "";
  if (!tRaw || !rRaw) return false;
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const norm = (p) => {
    const resolved = pathMod.resolve(p);
    return platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  const target = norm(tRaw);
  const root = norm(rRaw);
  const rootPrefix = root.endsWith(pathMod.sep) ? root : root + pathMod.sep;
  return target === root || target.startsWith(rootPrefix);
}

/**
 * Detect supported image format strictly from magic bytes (JPEG, PNG, GIF, WEBP).
 */
export function detectImageExtByMagic(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return ".jpg";
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return ".png";
  const head6 = buf.subarray(0, 6).toString("ascii");
  if (head6 === "GIF87a" || head6 === "GIF89a") return ".gif";
  if (buf.subarray(0, 4).toString("ascii") === "RIFF" && buf.subarray(8, 12).toString("ascii") === "WEBP") {
    return ".webp";
  }
  return null;
}

/**
 * Detect QQ-native uploadable voice/audio format strictly from magic bytes (SILK, AMR, WAV, MP3).
 */
export function detectAudioExtByMagic(buf) {
  if (!buf || buf.length < 4) return null;
  if (buf.length >= 10 && buf[0] === 0x02 && buf.subarray(1, 10).toString("ascii") === "#!SILK_V3") {
    return ".silk";
  }
  if (buf.length >= 9 && buf.subarray(0, 9).toString("ascii") === "#!SILK_V3") {
    return ".silk";
  }
  if (buf.length >= 6 && buf.subarray(0, 6).toString("ascii") === "#!AMR\n") return ".amr";
  if (buf.length >= 9 && buf.subarray(0, 9).toString("ascii") === "#!AMR-WB\n") return ".amr";
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WAVE"
  ) {
    return ".wav";
  }
  // Standard 10-byte ID3v2 header: "ID3", major version 2..4, revision 0, valid flags (low 4 bits 0), 4 syncsafe size bytes (MSB === 0)
  if (
    buf.length >= 10 &&
    buf.subarray(0, 3).toString("ascii") === "ID3" &&
    buf[3] >= 2 &&
    buf[3] <= 4 &&
    buf[4] === 0 &&
    (buf[5] & 0x0f) === 0 &&
    (buf[6] & 0x80) === 0 &&
    (buf[7] & 0x80) === 0 &&
    (buf[8] & 0x80) === 0 &&
    (buf[9] & 0x80) === 0
  ) {
    return ".mp3";
  }
  // Bare MPEG Audio Layer III frame sync (strict Layer III + valid bitrate & sample rate; rejects UTF-16 LE BOM 0xFF 0xFE and 0xFF 0xFF)
  if (
    buf.length >= 4 &&
    buf[0] === 0xff &&
    (buf[1] & 0xe0) === 0xe0 &&
    (buf[1] & 0x18) !== 0x08 &&
    (buf[1] & 0x06) === 0x02 &&
    (buf[2] & 0xf0) !== 0x00 &&
    (buf[2] & 0xf0) !== 0xf0 &&
    (buf[2] & 0x0c) !== 0x0c
  ) {
    return ".mp3";
  }
  return null;
}

const VIDEO_FTYP_BRANDS = new Set([
  "isom",
  "iso2",
  "iso3",
  "iso4",
  "iso5",
  "iso6",
  "mp41",
  "mp42",
  "mp71",
  "avc1",
  "av01",
  "hev1",
  "hvc1",
  "M4V ",
  "f4v ",
  "3gp4",
  "3gp5",
  "3gp6",
  "3gp7",
  "3gp8",
  "3gp9",
  "3g2a",
  "msnv",
  "ndas",
  "qt  ",
]);

/**
 * Detect supported video format strictly from magic bytes (MP4, MOV, WebM/MKV, AVI, FLV).
 */
export function detectVideoExtByMagic(buf) {
  if (!buf || buf.length < 4) return null;
  if (buf.length >= 12 && buf.subarray(4, 8).toString("ascii") === "ftyp") {
    const boxSize = buf.readUInt32BE(0);
    const brand = buf.subarray(8, 12).toString("ascii");
    if ((boxSize === 1 || boxSize >= 16) && VIDEO_FTYP_BRANDS.has(brand)) {
      return brand === "qt  " ? ".mov" : ".mp4";
    }
  }
  if (buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) return ".webm";
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "AVI "
  ) {
    return ".avi";
  }
  if (buf[0] === 0x46 && buf[1] === 0x4c && buf[2] === 0x56 && buf[3] === 0x01) return ".flv";
  return null;
}

/**
 * Strict single-segment QQ openid validator (prevents path/query injection on REST endpoints).
 */
export function isSafeOpenId(raw) {
  return typeof raw === "string" && /^[A-Za-z0-9._-]{4,128}$/.test(raw) && !raw.includes("..");
}

/**
 * Strict single-segment message / interaction ID validator (prevents REST path traversal).
 */
export const SAFE_MESSAGE_ID_RE = /^[A-Za-z0-9._~!-]{1,256}$/;

export function isSafeMessageId(raw) {
  return typeof raw === "string" && raw !== "." && SAFE_MESSAGE_ID_RE.test(raw) && !raw.includes("..");
}

/**
 * Read-only slash commands permitted via inline keyboard `cmd:` callbacks (prevents clickjacking escalation).
 */
export const SAFE_CALLBACK_COMMANDS = Object.freeze(new Set(["/status", "/whoami"]));

const SAFE_CALLBACK_DATA_RE = /^[A-Za-z0-9:._\/-]{1,64}$/;
const INVISIBLE_LEADING_RE = /[\u200b-\u200f\u2060\ufeff]/g;
const MENTION_TAG_STRIP_RE = /<@!?[^>]+>[\s\u00a0\u2005\u200b-\u200f\u2060\ufeff]*/g;

/**
 * Validate and build a fail-closed QQ InlineKeyboard object from simplified button specs.
 * Permits ONLY safe non-slash command (`action.type = 2`) and allowlisted callback (`action.type = 1`) buttons;
 * unconditionally rejects URL jump (`action.type = 0`) buttons, slash-command clickjacking, and oversized grids.
 */
export function buildSafeInlineKeyboard(
  buttons,
  { maxRows = 5, maxPerRow = 5, maxLabelLen = 24, allowAutoEnter = false } = {}
) {
  if (!Array.isArray(buttons) || buttons.length === 0) {
    throw new Error("buttons must be a non-empty array of button rows or button specs");
  }
  const normalizedRows = Array.isArray(buttons[0]) ? buttons : [buttons];
  if (normalizedRows.length > maxRows) {
    throw new Error(`buttons supports at most ${maxRows} rows`);
  }

  let totalButtons = 0;
  let seq = 0;
  const rows = [];

  for (let rIdx = 0; rIdx < normalizedRows.length; rIdx++) {
    const row = normalizedRows[rIdx];
    if (!Array.isArray(row) || row.length === 0) {
      throw new Error(`buttons row ${rIdx + 1} must be a non-empty array`);
    }
    if (row.length > maxPerRow) {
      throw new Error(`buttons row ${rIdx + 1} exceeds max ${maxPerRow} buttons per row`);
    }
    const outButtons = [];
    for (let bIdx = 0; bIdx < row.length; bIdx++) {
      const spec = row[bIdx];
      if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
        throw new Error(`buttons[${rIdx}][${bIdx}] must be an object`);
      }
      if (
        spec.url !== undefined ||
        spec.action_type === 0 ||
        spec.action_type === "0" ||
        String(spec.action_type || "").toLowerCase() === "url" ||
        String(spec.type || "").toLowerCase() === "url"
      ) {
        throw new Error("URL buttons (action.type=0) are disabled for security");
      }

      const label = sanitizeNickname(spec.label, maxLabelLen);
      if (!label) {
        throw new Error(`buttons[${rIdx}][${bIdx}].label must be non-empty`);
      }
      const visitedLabel =
        spec.visited_label !== undefined ? sanitizeNickname(spec.visited_label, maxLabelLen) || label : label;

      let style = 1;
      if (spec.style !== undefined) {
        if (spec.style === 0 || spec.style === "0" || spec.style === "gray") style = 0;
        else if (spec.style === 1 || spec.style === "1" || spec.style === "blue") style = 1;
        else throw new Error(`buttons[${rIdx}][${bIdx}].style must be 0 (gray) or 1 (blue)`);
      }

      const rawKind = spec.action_type ?? spec.type;
      const hasCallback = typeof spec.callback_data === "string" && spec.callback_data.trim().length > 0;
      const hasCommand = typeof spec.command === "string" && spec.command.trim().length > 0;
      let actionType;
      let actionData;

      if (
        rawKind === 1 ||
        rawKind === "1" ||
        String(rawKind || "").toLowerCase() === "callback" ||
        (rawKind === undefined && hasCallback && !hasCommand)
      ) {
        actionType = 1;
        const rawCb = String(spec.callback_data ?? spec.data ?? "").trim();
        if (rawCb.startsWith("cmd:")) {
          const cmdName = sanitizePromptText(rawCb.slice(4), 32);
          if (!SAFE_CALLBACK_COMMANDS.has(cmdName)) {
            throw new Error(
              `buttons[${rIdx}][${bIdx}] cmd callback only permits read-only commands: ${[...SAFE_CALLBACK_COMMANDS].join(", ")}`
            );
          }
          actionData = `cmd:${cmdName}`;
        } else if (rawCb.startsWith("ask:")) {
          const askBody = sanitizePromptText(rawCb.slice(4), 60);
          if (!askBody || Buffer.byteLength(`ask:${askBody}`, "utf8") > 64) {
            throw new Error(`buttons[${rIdx}][${bIdx}] ask callback must be non-empty and <= 64 UTF-8 bytes`);
          }
          actionData = `ask:${askBody}`;
        } else if (rawCb.toLowerCase().startsWith("vote:")) {
          throw new Error(`buttons[${rIdx}][${bIdx}] vote: callbacks are reserved for internal group-vote cards`);
        } else {
          if (!SAFE_CALLBACK_DATA_RE.test(rawCb) || rawCb.includes("..")) {
            throw new Error(
              `buttons[${rIdx}][${bIdx}] callback data must match ${SAFE_CALLBACK_DATA_RE} without ".."`
            );
          }
          actionData = rawCb;
        }
      } else if (
        rawKind === undefined ||
        rawKind === 2 ||
        rawKind === "2" ||
        String(rawKind || "").toLowerCase() === "command"
      ) {
        actionType = 2;
        const rawCmd = sanitizePromptText(String(spec.command ?? spec.data ?? "").replace(INVISIBLE_LEADING_RE, ""), 128);
        if (!rawCmd) {
          throw new Error(`buttons[${rIdx}][${bIdx}] command data must be non-empty`);
        }
        const normalizedCmd = rawCmd.replace(MENTION_TAG_STRIP_RE, "").trim();
        if (!normalizedCmd || normalizedCmd.startsWith("/")) {
          throw new Error(`buttons[${rIdx}][${bIdx}] command buttons cannot invoke slash commands ("/...")`);
        }
        actionData = rawCmd;
      } else {
        throw new Error(`buttons[${rIdx}][${bIdx}] unsupported action_type (allowed: "command" | "callback")`);
      }

      seq += 1;
      totalButtons += 1;
      if (totalButtons > maxRows * maxPerRow) {
        throw new Error(`buttons exceeds max ${maxRows * maxPerRow} total buttons`);
      }

      const action = {
        type: actionType,
        permission: { type: 2 },
        data: actionData,
        unsupport_tips: "当前版本暂不支持该按钮",
      };
      if (actionType === 2) {
        // Auto-send (`enter: true`) is restricted to verified OWNER turns to prevent clickjacking
        action.enter = Boolean(allowAutoEnter && spec.enter === true);
      }

      outButtons.push({
        id: `btn_${seq}`,
        render_data: {
          label,
          visited_label: visitedLabel,
          style,
        },
        action,
      });
    }
    rows.push({ buttons: outButtons });
  }

  return { content: { rows } };
}

export const SAFE_VOTE_ID_RE = /^[a-z0-9]{2,12}$/i;

/**
 * Dedicated internal inline-keyboard builder for 0-token group moderation votes.
 * Kept strictly separate from `buildSafeInlineKeyboard` so LLM `qq_send_text` can never forge `vote:` buttons.
 */
export function buildVoteInlineKeyboard(voteId, { includeCancel = true, anonymous = false } = {}) {
  const vid = String(voteId || "").trim();
  if (!SAFE_VOTE_ID_RE.test(vid)) {
    throw new Error(`Invalid vote id for keyboard: ${vid}`);
  }
  const buttons = anonymous
    ? [
        {
          id: `vote_y_${vid}`,
          render_data: { label: "赞成", visited_label: "已赞成", style: 1 },
          action: {
            type: 1,
            permission: { type: 2 },
            data: `vote:y:${vid}`,
            unsupport_tips: "当前版本暂不支持按钮，请发 /vote yes " + vid,
          },
        },
        {
          id: `vote_n_${vid}`,
          render_data: { label: "反对", visited_label: "已反对", style: 0 },
          action: {
            type: 1,
            permission: { type: 2 },
            data: `vote:n:${vid}`,
            unsupport_tips: "当前版本暂不支持按钮，请发 /vote no " + vid,
          },
        },
      ]
    : [
        {
          id: `vote_y_${vid}`,
          render_data: { label: "赞成", visited_label: "已赞成", style: 1 },
          action: {
            type: 2,
            permission: { type: 2 },
            data: `/vote yes ${vid}`,
            reply: true,
            enter: true,
            unsupport_tips: "当前版本暂不支持按钮，请发 /vote yes " + vid,
          },
        },
        {
          id: `vote_n_${vid}`,
          render_data: { label: "反对", visited_label: "已反对", style: 0 },
          action: {
            type: 2,
            permission: { type: 2 },
            data: `/vote no ${vid}`,
            reply: true,
            enter: true,
            unsupport_tips: "当前版本暂不支持按钮，请发 /vote no " + vid,
          },
        },
      ];
  if (includeCancel) {
    buttons.push({
      id: `vote_x_${vid}`,
      render_data: { label: "终止", visited_label: "已终止", style: 3 },
      action: {
        type: 1,
        permission: { type: 2 },
        data: `vote:x:${vid}`,
        modal: {
          content: "确定终止整场投票？",
          confirm_text: "终止",
          cancel_text: "返回",
        },
        unsupport_tips: "当前版本暂不支持按钮，请发 /vote cancel " + vid,
      },
    });
  }
  return { content: { rows: [{ buttons }] } };
}

/**
 * Constant-time token comparison via SHA-256 digest normalization.
 */
export function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) return false;
  const a = crypto.createHash("sha256").update(provided, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Validate MCP HTTP request Host, Origin (when present), and Bearer authentication token.
 */
export function validateMcpHttpRequest(req, { allowedHosts, authToken = "" } = {}) {
  const hostHdr = String(req?.headers?.host || "").trim();
  if (!hostHdr) {
    return { ok: false, code: 403, msg: "Missing Host header" };
  }
  const hostMatch = hostHdr.match(/^(\[[^\]]+\]|[^:\s/\\]+)(?::\d+)?$/);
  if (!hostMatch) {
    return { ok: false, code: 403, msg: "Forbidden host" };
  }
  const bareHost = hostMatch[1].toLowerCase();
  if (!allowedHosts || !allowedHosts.has(bareHost)) {
    return { ok: false, code: 403, msg: "Forbidden host" };
  }

  const origin = req?.headers?.origin;
  if (origin !== undefined) {
    try {
      const o = new URL(String(origin));
      if (o.protocol !== "http:" && o.protocol !== "https:") {
        return { ok: false, code: 403, msg: "Forbidden origin" };
      }
      const oh = o.hostname.toLowerCase();
      if (!allowedHosts.has(oh) && !allowedHosts.has(`[${oh}]`)) {
        return { ok: false, code: 403, msg: "Forbidden origin" };
      }
    } catch {
      return { ok: false, code: 403, msg: "Forbidden origin" };
    }
  }

  if (authToken) {
    const auth = String(req?.headers?.authorization || "");
    if (!auth.startsWith("Bearer ")) {
      return { ok: false, code: 401, msg: "Unauthorized", reason: "missing_bearer" };
    }
    const provided = auth.slice(7);
    if (!timingSafeTokenEqual(provided, authToken)) {
      return { ok: false, code: 401, msg: "Unauthorized", reason: "invalid_bearer" };
    }
  }
  return { ok: true };
}

const CONTROL_AND_NEWLINE_RE = /[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g;

export function sanitizeNickname(raw, maxLen = 24) {
  const cleaned = String(raw || "")
    .replace(CONTROL_AND_NEWLINE_RE, " ")
    .replace(/\s+/g, " ")
    .trim();
  return Array.from(cleaned).slice(0, maxLen).join("").trim();
}

export function sanitizePromptText(raw, maxLen = 4000) {
  const cleaned = String(raw || "")
    .replace(CONTROL_AND_NEWLINE_RE, " ")
    .replace(/\s+/g, " ")
    .trim();
  const chars = Array.from(cleaned);
  if (chars.length <= maxLen) return cleaned;
  return chars.slice(0, maxLen).join("") + "…[trimmed]";
}

/**
 * Strip dangerous control/BiDi characters from multi-line memory text while preserving normal newlines.
 */
export function sanitizeMultilineUntrusted(raw) {
  return String(raw || "").replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, " ");
}

const GRAPHEME_SEGMENTER =
  typeof Intl !== "undefined" && typeof Intl.Segmenter === "function"
    ? new Intl.Segmenter("und", { granularity: "grapheme" })
    : null;

/**
 * Sanitize plain-text QQ bubbles when QQ_SANITIZE_TEXT=1:
 * - Preserves line-anchored CommonMark fenced code blocks (``` / ```` nesting) and Unicode/emoji verbatim.
 * - Outside fenced code blocks, strips Markdown ATX headings (`### `), paired `***...***` and `**...**`
 *   (without clobbering arithmetic like `2**3` or lone `*`), and defangs bare `http(s)://` URLs
 *   (including CJK-delimited lists, query-embedded URLs, IPv4-mapped IPv6, userinfo, single-label & IDN hosts).
 */
export function sanitizeQqPlainText(raw, { preserveMarkdown = false } = {}) {
  const str = String(raw ?? "");
  if (!str) return "";

  const lines = str.split(/\r?\n/);
  const parts = [];
  let buf = [];
  let inCode = false;
  let openFenceLen = 0;

  const flushBuf = (isCode) => {
    if (buf.length === 0) return;
    parts.push({ isCode, text: buf.join("\n") });
    buf = [];
  };

  for (const line of lines) {
    if (!inCode) {
      const openMatch = line.match(/^[ \t]{0,3}(`{3,})([^`]*)$/);
      if (openMatch) {
        flushBuf(false);
        inCode = true;
        openFenceLen = openMatch[1].length;
        buf.push(line);
        continue;
      }
      buf.push(line);
    } else {
      buf.push(line);
      const closeMatch = line.match(/^[ \t]{0,3}(`{3,})[ \t]*$/);
      if (closeMatch && closeMatch[1].length >= openFenceLen) {
        flushBuf(true);
        inCode = false;
        openFenceLen = 0;
      }
    }
  }
  flushBuf(inCode);

  const BARE_URL_RE =
    /https?:\/\/(?:([A-Za-z0-9._~:%@+-]*)@)?(\[[0-9a-fA-F:.]+(?:%(?:25)?(?:[A-Za-z0-9._~-]|%[0-9a-fA-F]{2})+)?\]|(?:(?!https?:\/\/)[^\s/?#<>()（）\[\]【】「」『』"'“”‘’《》，。！？；：、…—,:;!|{}*`@])+)(:\d{1,5})?((?:[/?#](?:(?![\s<>()（）\[\]【】「」『』"'“”‘’《》，。！？；：、…—]|https?:\/\/).)*)?)/gi;

  return parts
    .map((seg) => {
      if (seg.isCode) return seg.text;
      let t = seg.text;
      if (!preserveMarkdown) {
        // Strip line-leading Markdown headings (# .. ###### followed by space/tab)
        t = t.replace(/^([ \t]*)#{1,6}[ \t]+/gm, "$1");
        // Strip paired bold-italic ***...*** and bold **...** without clobbering math (2**3) or adjacent ***/****
        t = t.replace(/(?<![0-9A-Za-z_*])\*\*\*(?!\*|\s)((?:(?!\*\*\*)[^\r\n])*?[^\s*])\*\*\*(?![0-9A-Za-z_*])/g, "$1");
        t = t.replace(/(?<![0-9A-Za-z_*])\*\*(?!\*|\s)((?:(?!\*\*)[^\r\n])*?[^\s*])\*\*(?![0-9A-Za-z_*])/g, "$1");
      }
      // Defang bare http(s):// URLs (strips protocol + escapes host dots; preserves trailing sentence dot on bare hosts)
      t = t.replace(BARE_URL_RE, (_full, userinfo = "", host = "", port = "", rest = "") => {
        let cleanHost = host;
        let trailingDots = "";
        if (!port && !rest && !cleanHost.startsWith("[")) {
          const dotMatch = cleanHost.match(/\.+$/);
          if (dotMatch) {
            trailingDots = dotMatch[0];
            cleanHost = cleanHost.slice(0, -trailingDots.length);
          }
        }
        const safeHost = cleanHost.replace(/\./g, "[.]");
        return `${userinfo ? `${userinfo}@` : ""}${safeHost}${trailingDots}${port || ""}${rest || ""}`;
      });
      return t;
    })
    .join("\n");
}

/**
 * Split text into chunks without splitting UTF-16 surrogate pairs or grapheme clusters (ZWJ emoji).
 */
export function chunkTextSafe(text, maxLen) {
  const clean = String(text || "").trim();
  if (!clean) return [];
  const cap = Math.max(2, Math.floor(maxLen || 1800));
  if (clean.length <= cap) return [clean];
  const parts = [];
  let rest = clean;
  while (rest.length > cap) {
    let cut = rest.lastIndexOf("\n", cap);
    if (cut < cap * 0.5) {
      if (GRAPHEME_SEGMENTER) {
        let safeCut = 0;
        for (const seg of GRAPHEME_SEGMENTER.segment(rest)) {
          const end = seg.index + seg.segment.length;
          if (end > cap) {
            if (safeCut === 0) safeCut = end;
            break;
          }
          safeCut = end;
        }
        cut = safeCut;
      } else {
        cut = cap;
        const prevCode = rest.charCodeAt(cut - 1);
        const nextCode = rest.charCodeAt(cut);
        if (prevCode >= 0xd800 && prevCode <= 0xdbff && nextCode >= 0xdc00 && nextCode <= 0xdfff) {
          cut -= 1;
        }
      }
    }
    if (cut <= 0) cut = Math.min(2, rest.length);
    const head = rest.slice(0, cut).trim();
    if (head) parts.push(head);
    rest = rest.slice(cut).trim();
  }
  if (rest) parts.push(rest);
  return parts;
}

/**
 * Truncate text to fit strictly within `maxBytes` (UTF-8) without splitting Unicode code points
 * or UTF-16 surrogate pairs.
 */
export function truncateTextByUtf8Bytes(raw, maxBytes, suffix = "…[trimmed]") {
  const str = String(raw || "");
  if (!maxBytes || maxBytes <= 0) return "";
  if (Buffer.byteLength(str, "utf8") <= maxBytes) return str;
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  if (maxBytes <= suffixBytes) {
    let acc = "";
    let used = 0;
    for (const ch of str) {
      const b = Buffer.byteLength(ch, "utf8");
      if (used + b > maxBytes) break;
      acc += ch;
      used += b;
    }
    return acc;
  }
  const target = maxBytes - suffixBytes;
  let acc = "";
  let used = 0;
  for (const ch of str) {
    const b = Buffer.byteLength(ch, "utf8");
    if (used + b > target) break;
    acc += ch;
    used += b;
  }
  return acc + suffix;
}

/**
 * Trim oldest background items so serialized background section stays within maxBytes (UTF-8).
 */
export function trimBackgroundItemsByBytes(items, formatItem, maxBytes) {
  if (!Array.isArray(items) || items.length === 0 || !maxBytes || maxBytes <= 0) {
    return { kept: items || [], droppedCount: 0, totalBytes: 0 };
  }
  const keptRev = [];
  let totalBytes = 0;
  for (let i = items.length - 1; i >= 0; i--) {
    const rendered = String(formatItem(items[i], i) || "");
    const b = Buffer.byteLength(rendered, "utf8") + 1;
    if (totalBytes + b > maxBytes) break;
    totalBytes += b;
    keptRev.push(items[i]);
  }
  const kept = keptRev.reverse();
  return { kept, droppedCount: items.length - kept.length, totalBytes };
}

export function redactIdForLog(id) {
  const s = String(id || "").trim();
  if (!s) return "";
  const hash = crypto.createHash("sha256").update(s).digest("hex").slice(0, 6);
  return s.length <= 6 ? `${s.slice(0, 2)}..#${hash}` : `${s.slice(0, 4)}..#${hash}`;
}

/**
 * Strict direct owner verification: ONLY checks raw incoming QQ author/sender IDs against OWNER_OPENIDS.
 */
export function isDirectOwner(msg, ownerOpenIds) {
  if (!ownerOpenIds || ownerOpenIds.size === 0 || !msg) return false;
  const rawAuthor = msg?.raw?.author || {};
  const candidates = [
    msg.senderId,
    rawAuthor.member_openid,
    rawAuthor.user_openid,
    rawAuthor.union_openid,
    rawAuthor.id,
  ];
  for (const c of candidates) {
    const clean = typeof c === "string" ? c.trim() : "";
    if (clean && ownerOpenIds.has(clean)) return true;
  }
  return false;
}

export function isOwnerPerson(person, ownerOpenIds) {
  if (!ownerOpenIds || ownerOpenIds.size === 0 || !person) return false;
  for (const k of person.identities || []) {
    if (k.startsWith("oid:") && ownerOpenIds.has(k.slice(4))) return true;
    if (k.startsWith("union:") && ownerOpenIds.has(k.slice(6))) return true;
    if (k.startsWith("scoped:")) {
      const parts = k.split(":");
      const tail = parts[parts.length - 1];
      if (tail && ownerOpenIds.has(tail)) return true;
    }
  }
  return false;
}

/**
 * Enforce supported chat kinds ("group" | "c2c"), group allowlist (fail-closed unless
 * ALLOWED_GROUPS contains groupId or ALLOW_ALL_GROUPS=1), and user blocklist.
 */
export function checkGroupAccess({
  kind,
  groupId = "",
  senderId = "",
  unionOpenId = "",
  extraSenderIds = [],
  allowedGroups = new Set(),
  allowAllGroups = false,
  blockedOpenIds = new Set(),
}) {
  if (kind !== "group" && kind !== "c2c") {
    return { allowed: false, reason: "unsupported_chat_kind" };
  }
  const idCandidates = [senderId, unionOpenId, ...(Array.isArray(extraSenderIds) ? extraSenderIds : [])];
  for (const candidate of idCandidates) {
    const clean = typeof candidate === "string" ? candidate.trim() : "";
    if (clean && blockedOpenIds.has(clean)) {
      return { allowed: false, reason: "sender_blocked" };
    }
  }
  if (kind === "c2c") {
    return { allowed: true, reason: "ok" };
  }
  const cleanGroup = String(groupId || "").trim();
  if (allowedGroups.size > 0) {
    if (allowedGroups.has(cleanGroup) || allowedGroups.has(`group:${cleanGroup}`)) {
      return { allowed: true, reason: "allowlisted_group" };
    }
    return { allowed: false, reason: "group_not_in_allowlist" };
  }
  if (allowAllGroups) {
    return { allowed: true, reason: "allow_all_groups" };
  }
  return { allowed: false, reason: "no_allowed_groups_configured" };
}

/**
 * Per-(chatKey, senderId) sliding-window rate limiter.
 */
export function createInboundRateLimiter({ minIntervalMs = 15_000, maxPerHour = 20, windowMs = 3_600_000 } = {}) {
  const buckets = new Map();
  return {
    checkAndRecord(chatKey, senderId, now = Date.now()) {
      if (minIntervalMs <= 0 && maxPerHour <= 0) return { allowed: true };
      const key = `${chatKey}:${senderId || "anon"}`;
      const prev = (buckets.get(key) || []).filter((ts) => now - ts < windowMs);
      if (minIntervalMs > 0 && prev.length > 0 && now - prev[prev.length - 1] < minIntervalMs) {
        const waitSec = Math.ceil((minIntervalMs - (now - prev[prev.length - 1])) / 1000);
        buckets.set(key, prev);
        return { allowed: false, reason: "cooldown", retryAfterSec: Math.max(1, waitSec) };
      }
      if (maxPerHour > 0 && prev.length >= maxPerHour) {
        const oldest = prev[0];
        const waitSec = Math.ceil((windowMs - (now - oldest)) / 1000);
        buckets.set(key, prev);
        return { allowed: false, reason: "window_limit", retryAfterSec: Math.max(1, waitSec) };
      }
      prev.push(now);
      buckets.set(key, prev);
      return { allowed: true };
    },
    prune(now = Date.now()) {
      for (const [k, arr] of buckets) {
        const fresh = arr.filter((ts) => now - ts < windowMs);
        if (fresh.length === 0) buckets.delete(k);
        else buckets.set(k, fresh);
      }
    },
  };
}

const LINK_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 unambiguous chars (40-bit entropy for 8 chars)
const LINK_CODE_FORMAT_RE = /^[2-9A-HJ-NP-Z]{8}$/;

/**
 * Secure one-time /link code manager (fixes S1 & M6):
 * - C2C-only code creation (never broadcast publicly in groups).
 * - Group-only code consumption (one-way c2c -> group).
 * - 8-char 40-bit code, 90s TTL, strict format validation inside consume(),
 *   per-sender hourly failure lockout, and owner merge prohibition.
 */
export function createLinkCodeManager({ ttlMs = 90_000, maxFailsPerHour = 5 } = {}) {
  const codes = new Map();
  const failsBySender = new Map();

  function prune(now = Date.now()) {
    for (const [c, info] of codes) {
      if (info.expiresAt <= now) codes.delete(c);
    }
    for (const [k, arr] of failsBySender) {
      const fresh = arr.filter((ts) => now - ts < 3_600_000);
      if (fresh.length === 0) failsBySender.delete(k);
      else failsBySender.set(k, fresh);
    }
  }

  function recordFail(senderKey, now) {
    const arr = (failsBySender.get(senderKey) || []).filter((ts) => now - ts < 3_600_000);
    arr.push(now);
    failsBySender.set(senderKey, arr);
    return arr.length;
  }

  function isSenderLockedOut(senderKey, now) {
    const arr = (failsBySender.get(senderKey) || []).filter((ts) => now - ts < 3_600_000);
    failsBySender.set(senderKey, arr);
    return arr.length >= maxFailsPerHour;
  }

  function generateCodeString() {
    const bytes = crypto.randomBytes(8);
    let out = "";
    for (let i = 0; i < 8; i++) {
      out += LINK_ALPHABET[bytes[i] % LINK_ALPHABET.length];
    }
    return out;
  }

  function textContainsActiveCode(upperText, code) {
    if (!upperText || !code) return false;
    let idx = upperText.indexOf(code);
    while (idx >= 0) {
      const prev = idx > 0 ? upperText[idx - 1] : "";
      const next = idx + code.length < upperText.length ? upperText[idx + code.length] : "";
      const prevIsCodeChar = prev && /[0-9A-Z]/.test(prev);
      const nextIsCodeChar = next && /[0-9A-Z]/.test(next);
      if (!prevIsCodeChar && !nextIsCodeChar) return true;
      idx = upperText.indexOf(code, idx + 1);
    }
    return false;
  }

  return {
    create({ pid, sourceChatKey, kind, senderId, creatorReplyTarget = null, isOwner, now = Date.now() }) {
      prune(now);
      if (kind !== "c2c") {
        return {
          ok: false,
          code: "group_disallowed",
          reason:
            "为防止同群他人冒领绑定码，请勿在群里生成。请先在私聊中发送 /link 获取一次性绑定码，再回到本群发送 @机器人 /link <绑定码>。",
        };
      }
      if (isOwner) {
        return {
          ok: false,
          code: "owner_disallowed",
          reason:
            "管理员身份（OWNER_OPENIDS）禁止参与 /link 跨群合并。如需在群里改显示名请用 /nick，如需在多个频道授权管理员指令请在 OWNER_OPENIDS 中直接配置对应 openid。",
        };
      }
      for (const [existingCode, info] of codes) {
        if (info.pid === pid) codes.delete(existingCode);
      }
      const code = generateCodeString();
      codes.set(code, {
        pid,
        sourceChatKey,
        creatorSenderId: senderId || "",
        creatorReplyTarget: creatorReplyTarget ? { ...creatorReplyTarget } : null,
        pendingExposedByMessageId: "",
        pendingExposedBySenderId: "",
        expiresAt: now + ttlMs,
      });
      return { ok: true, code, expiresInSec: Math.round(ttlMs / 1000) };
    },

    consume({
      rawCode,
      currentPid,
      currentChatKey,
      kind,
      senderId,
      messageId = "",
      currentIsOwner,
      creatorIsOwnerFn,
      now = Date.now(),
    }) {
      prune(now);
      const senderKey = `${kind}:${senderId || currentPid}`;
      if (isSenderLockedOut(senderKey, now)) {
        return { ok: false, code: "rate_limited", reason: "绑定尝试失败次数过多，请 1 小时后再试。" };
      }
      if (kind !== "group") {
        recordFail(senderKey, now);
        return {
          ok: false,
          code: "must_consume_in_group",
          reason: "请在目标群聊中使用 @机器人 /link <绑定码> 完成绑定（不能在私聊里消费绑定码）。",
        };
      }
      if (currentIsOwner) {
        return {
          ok: false,
          code: "owner_disallowed",
          reason: "管理员身份（OWNER_OPENIDS）禁止参与 /link 跨群合并。",
        };
      }
      const normalized = String(rawCode || "").trim().toUpperCase();
      if (!LINK_CODE_FORMAT_RE.test(normalized)) {
        recordFail(senderKey, now);
        return {
          ok: false,
          code: "invalid_format",
          reason: "绑定码格式无效（应为私聊生成的 8 位字母数字码，不含 0/1/I/O）。",
        };
      }
      const entry = codes.get(normalized);
      if (!entry || entry.expiresAt <= now) {
        codes.delete(normalized);
        recordFail(senderKey, now);
        return {
          ok: false,
          code: "invalid_or_expired",
          reason: "绑定码无效或已过期（有效期 90 秒，请先在私聊重新发送 /link 获取）。",
        };
      }
      // If this code was seen in an unmentioned group message awaiting potential @-upgrade (fixes M4 race + hijack),
      // ONLY the exact same (messageId, senderId) upgrade may consume it; any other attempt immediately revokes it.
      if (entry.pendingExposedByMessageId) {
        const sameUpgrade =
          Boolean(messageId) &&
          messageId === entry.pendingExposedByMessageId &&
          (!entry.pendingExposedBySenderId || senderId === entry.pendingExposedBySenderId);
        if (!sameUpgrade) {
          codes.delete(normalized);
          recordFail(senderKey, now);
          return {
            ok: false,
            code: "revoked_exposed",
            reason: "该绑定码因在群聊中未 @机器人 泄露而作废，请重新私聊发送 /link 获取新码。",
            revokedEntry: {
              pid: entry.pid,
              creatorSenderId: entry.creatorSenderId,
              creatorReplyTarget: entry.creatorReplyTarget,
              creatorChatKey: entry.sourceChatKey,
            },
          };
        }
      }
      if (typeof creatorIsOwnerFn === "function" && creatorIsOwnerFn(entry.pid)) {
        codes.delete(normalized);
        return { ok: false, code: "owner_disallowed", reason: "该绑定码关联管理员身份，已拒绝合并并作废。" };
      }
      codes.delete(normalized);
      return {
        ok: true,
        targetPid: entry.pid,
        sourcePid: currentPid,
        creatorSenderId: entry.creatorSenderId,
        creatorReplyTarget: entry.creatorReplyTarget,
        creatorChatKey: entry.sourceChatKey,
        already: entry.pid === currentPid,
      };
    },

    findAnyInText(rawText, now = Date.now()) {
      prune(now);
      if (codes.size === 0) return [];
      const upper = String(rawText || "").toUpperCase();
      if (!upper) return [];
      const found = [];
      for (const [code, entry] of codes) {
        if (textContainsActiveCode(upper, code)) {
          found.push({
            code,
            pid: entry.pid,
            creatorSenderId: entry.creatorSenderId,
            creatorReplyTarget: entry.creatorReplyTarget,
            creatorChatKey: entry.sourceChatKey,
          });
        }
      }
      return found;
    },

    markPendingExposure(rawCode, { messageId = "", senderId = "" } = {}, now = Date.now()) {
      prune(now);
      const normalized = String(rawCode || "").trim().toUpperCase();
      const entry = codes.get(normalized);
      if (!entry) return false;
      if (!entry.pendingExposedByMessageId) {
        entry.pendingExposedByMessageId = String(messageId || "");
        entry.pendingExposedBySenderId = String(senderId || "");
      }
      return true;
    },

    revoke(rawCode, now = Date.now()) {
      prune(now);
      const normalized = String(rawCode || "").trim().toUpperCase();
      if (!LINK_CODE_FORMAT_RE.test(normalized)) return null;
      const entry = codes.get(normalized);
      if (!entry) return null;
      codes.delete(normalized);
      return {
        revoked: true,
        code: normalized,
        pid: entry.pid,
        creatorSenderId: entry.creatorSenderId,
        creatorReplyTarget: entry.creatorReplyTarget,
        creatorChatKey: entry.sourceChatKey,
      };
    },

    revokeAnyInText(rawText, now = Date.now()) {
      const matches = this.findAnyInText(rawText, now);
      const revoked = [];
      for (const m of matches) {
        const res = this.revoke(m.code, now);
        if (res) revoked.push(res);
      }
      return revoked;
    },

    prune,
    size: () => codes.size,
  };
}

function hasDotDotSegment(rawPath, platform = process.platform) {
  const s = String(rawPath || "");
  if (!s) return false;
  const parts = platform === "win32" ? s.split(/[\\/]/) : s.split("/");
  return parts.includes("..");
}

/**
 * Parse a `read_file(...)` / `write_file(...)` deny path into a normalized base path and glob mode.
 * Returns `{ path, globKind: "exact" | "recursive" | "shallow" }` or `null` if invalid/unsafe.
 *
 * Security invariants (fixes Goldfish M2 & m2):
 * - Rejects `..` segments in deny rules so traversal cannot inflate coverage (e.g. `/tmp/../..` -> `/`).
 * - Rejects leading/trailing whitespace inside parentheses (e.g. `read_file( /opt/bot/data )`).
 * - On POSIX (`platform !== "win32"`), backslashes `\` and `~\` are NOT path separators and are rejected.
 * - Distinguishes recursive globs (double-star) from single-level trailing star (`shallow`) so a
 *   single-level glob does not claim recursive directory coverage (e.g. `/proc/<pid>/environ` or
 *   `data/memories/<slug>.md`) and no trailing glob claims coverage of a regular file anchored on itself.
 */
function parseAuditDenyPath(rawPath, homeDir = os.homedir(), platform = process.platform) {
  if (typeof rawPath !== "string" || !rawPath || rawPath !== rawPath.trim()) return null;
  let s = rawPath;
  if (platform !== "win32" && s.includes("\\")) return null;
  if (hasDotDotSegment(s, platform)) return null;

  const pathMod = platform === "win32" ? path.win32 : path.posix;
  if (s === "~") {
    s = homeDir;
  } else if (s.startsWith("~/") || (platform === "win32" && s.startsWith("~\\"))) {
    s = homeDir ? pathMod.join(homeDir, s.slice(2)) : "";
  }
  if (!s) return null;

  const rawSlash = platform === "win32" ? s.replace(/\\/g, "/") : s;
  // Reject Windows UNC paths (`\\server\share` AND `//server/share`) so they never collapse to POSIX paths
  if (platform === "win32" && rawSlash.startsWith("//")) {
    return null;
  }

  let globKind = "exact";
  let base = rawSlash;
  if (/(?:\/\*\*)+(?:\/\*)?$/.test(base)) {
    globKind = "recursive";
    base = base.replace(/(?:\/\*\*)+(?:\/\*)?$/, "");
  } else if (/\/\*$/.test(base)) {
    globKind = "shallow";
    base = base.replace(/\/\*$/, "");
  }
  if (base === "" && rawSlash.startsWith("/")) {
    return { path: "/", globKind };
  }

  let normalized;
  if (platform === "win32" && /^[a-zA-Z]:/.test(base)) {
    const drive = base.slice(0, 2);
    const rest = base.slice(2) || "/";
    if (!rest.startsWith("/")) return null;
    const normRest = path.posix.normalize(rest);
    normalized = `${drive}${normRest}`;
  } else {
    normalized = path.posix.normalize(base);
  }
  if (normalized === "/") return { path: "/", globKind };
  normalized = normalized.replace(/\/+$/, "");
  if (!normalized && rawSlash.startsWith("/")) {
    return { path: "/", globKind };
  }
  if (platform === "win32") normalized = normalized.toLowerCase();
  return { path: normalized, globKind };
}

function normalizeAuditTargetPath(p, homeDir = os.homedir(), platform = process.platform) {
  const s = String(p || "").trim();
  if (!s) return "";
  const parsed = parseAuditDenyPath(s, homeDir, platform);
  return parsed && parsed.globKind === "exact" ? parsed.path : "";
}

function auditDenyEntryCovers(entry, targetPath, targetKind = "dir") {
  if (!entry || !entry.path || !targetPath) return false;
  const rulePath = entry.path;
  if (entry.globKind === "shallow") {
    // Single-level `/*` only covers direct children (not nested subdirs, and never a regular file with same name)
    if (targetKind === "dir") return false;
    if (rulePath === "/") {
      return targetPath.startsWith("/") && !targetPath.slice(1).includes("/");
    }
    if (!targetPath.startsWith(rulePath + "/")) return false;
    const rest = targetPath.slice(rulePath.length + 1);
    return rest.length > 0 && !rest.includes("/");
  }
  if (entry.globKind === "recursive") {
    if (rulePath === "/") return targetPath.startsWith("/");
    // Regular file target `/a/.env` is NOT covered by `/a/.env/**` (only by a strict ancestor like `/a/**`)
    if (targetKind === "file") {
      return targetPath.startsWith(rulePath + "/");
    }
    return targetPath === rulePath || targetPath.startsWith(rulePath + "/");
  }
  // Exact directory or file prefix
  if (rulePath === "/") return targetPath.startsWith("/");
  return targetPath === rulePath || targetPath.startsWith(rulePath + "/");
}

/**
 * Canonical allowlist of registered `qqbot` MCP tool names (must stay synchronized with `src/mcp-tools.mjs`).
 */
export const REGISTERED_QQBOT_MCP_TOOLS = Object.freeze([
  "qq_send_text",
  "qq_send_image",
  "qq_send_voice",
  "qq_send_video",
  "qq_send_file",
  "qq_generate_image",
  "qq_recall_message",
  "qq_get_recent_messages",
  "qq_send_typing",
  "qq_send_wakeup",
  "qq_send_proactive",
  "qq_list_known_chats",
  "qq_schedule_create",
  "qq_schedule_list",
  "qq_schedule_update",
  "qq_schedule_delete",
  "qq_save_sticker",
  "qq_list_stickers",
  "mw",
  "mw_patch",
  "web_fetch",
  "sts_search_cards",
  "sts_send_card",
  "qq_usage_report",
  "desk_read",
  "desk_control",
]);

const SENSITIVE_HOME_TARGETS = Object.freeze([
  { rel: ".gemini/config", kind: "dir" },
  { rel: ".ssh", kind: "dir" },
  { rel: ".bashrc", kind: "file" },
  { rel: ".bash_profile", kind: "file" },
  { rel: ".bash_login", kind: "file" },
  { rel: ".profile", kind: "file" },
  { rel: ".zshrc", kind: "file" },
  { rel: ".config", kind: "dir" },
  { rel: ".local", kind: "dir" },
]);
const RECOMMENDED_DENY_READ_URLS = Object.freeze([
  "localhost",
  "127.0.0.1",
  "::1",
  "0.0.0.0",
  "169.254.169.254",
  "metadata.google.internal",
]);
const SAFE_TOOL_PERMISSIONS = new Set(["proceed-in-sandbox", "request-review", "strict"]);

function isAbsOrHomePath(raw, platform = process.platform) {
  if (typeof raw !== "string" || !raw || raw !== raw.trim()) return false;
  if (platform === "win32") {
    if (raw.startsWith("\\\\") || raw.startsWith("//")) return false;
    return /^[A-Za-z]:[\\/]/.test(raw) || raw === "~" || raw.startsWith("~/") || raw.startsWith("~\\");
  }
  if (raw.includes("\\")) return false;
  return raw.startsWith("/") || raw === "~" || raw.startsWith("~/");
}

function normalizeReadUrlDenyTarget(rawArg) {
  if (typeof rawArg !== "string" || !rawArg || rawArg !== rawArg.trim()) return "";
  const lower = rawArg.toLowerCase();
  if (lower === "*" || lower === "**") return "*";
  // Strip host-wide path/port wildcards (`/*`, `/**`, `:*`) while refusing malformed wildcards like `[*]`, `*:*`
  let target = lower.replace(/\/\*+$/, "").replace(/\/+$/, "").replace(/:\*$/, "");
  if (!target || target.includes("*")) return "";
  if (target.startsWith("[") && target.endsWith("]")) {
    const inner = target.slice(1, -1);
    if (net.isIP(inner) !== 6) return "";
    target = inner;
  }
  if (net.isIP(target) === 6) {
    try {
      return new URL(`http://[${target}]/`).hostname.slice(1, -1);
    } catch {
      return target;
    }
  }
  return target;
}

/**
 * Fail-closed audit of ~/.gemini/antigravity-cli/settings.json (fixes S2, M10, N3, R3-1, R4-1..R4-4 & Goldfish M1-M3/m1-m2).
 *
 * `permissions.allow` is an unconditional strict allowlist permitting ONLY exact
 * `mcp(qqbot/<registered_tool>)` string entries (no escape hatch). Rejects non-string or
 * non-array permission structures, `..` traversal in deny paths, POSIX backslashes, and
 * non-covering file/shallow globs. Emits warnings if any registered `qqbot` tool is missing
 * from `permissions.allow`, if Linux `read_file(/proc)` (which breaks `sbox: exec /proc/self/exe`) is
 * present, or if recommended loopback/cloud-metadata `read_url(...)` deny rules are omitted.
 */
export function auditAgySettingsObject(
  settings,
  {
    dataDir = "",
    envFile = "",
    oauthTokenPath = "",
    agyCliHome = "",
    credentialsDir = "/run/credentials",
    credentialsRequired = false,
    homeDir = os.homedir(),
    platform = process.platform,
    allowedMcpTools = REGISTERED_QQBOT_MCP_TOOLS,
  } = {}
) {
  const errors = [];
  const warnings = [];
  if (!settings || typeof settings !== "object" || Array.isArray(settings)) {
    errors.push("agy settings.json is missing, unreadable, or invalid JSON (fail-closed).");
    return { errors, warnings };
  }
  if (settings.enableTerminalSandbox !== true) {
    errors.push("agy settings.json must explicitly set enableTerminalSandbox=true.");
  }
  if (typeof settings.toolPermission !== "string" || !SAFE_TOOL_PERMISSIONS.has(settings.toolPermission)) {
    errors.push(
      `agy settings.json toolPermission=${JSON.stringify(settings.toolPermission)} is not allowed (must be an exact string: "proceed-in-sandbox", "request-review", or "strict").`
    );
  }
  if (!settings.permissions || typeof settings.permissions !== "object" || Array.isArray(settings.permissions)) {
    errors.push("agy settings.json must contain a permissions object (fail-closed).");
    return { errors, warnings };
  }

  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const cleanHomeDir = typeof homeDir === "string" ? homeDir.trim() : "";
  if (!cleanHomeDir) {
    errors.push("Cannot audit mandatory sensitive home deny rules because homeDir is empty (fail-closed).");
  }
  const sensitiveHomeTargets = cleanHomeDir
    ? SENSITIVE_HOME_TARGETS.map(({ rel, kind }) => ({
        rel,
        kind,
        display: `~/${rel}`,
        fullPath: pathMod.join(cleanHomeDir, rel),
      }))
    : [];

  const allowedAllowSet = new Set(
    [...(allowedMcpTools || REGISTERED_QQBOT_MCP_TOOLS)]
      .map((name) => String(name || "").trim())
      .filter(Boolean)
      .map((name) => `mcp(qqbot/${name})`)
  );

  const rawAllow = settings.permissions.allow;
  const allow = [];
  if (rawAllow !== undefined) {
    if (!Array.isArray(rawAllow)) {
      errors.push("agy settings.json permissions.allow must be an array of strings (fail-closed).");
    } else {
      for (const item of rawAllow) {
        if (typeof item !== "string") {
          errors.push(`permissions.allow contains non-string entry (${JSON.stringify(item)}); only string rules are permitted.`);
          continue;
        }
        allow.push(item);
      }
    }
  }

  const seenAllowedMcp = new Set();
  for (const rawRule of allow) {
    const rule = rawRule.trim();
    if (!rule) continue;

    if (allowedAllowSet.has(rule)) {
      seenAllowedMcp.add(rule);
      continue;
    }

    errors.push(
      `permissions.allow rule "${rule}" is not permitted: only exact registered mcp(qqbot/<tool>) entries are allowed.`
    );
  }

  const missingMcpTools = [...allowedAllowSet].filter((r) => !seenAllowedMcp.has(r));
  if (missingMcpTools.length > 0) {
    warnings.push(
      `agy settings.json permissions.allow is missing ${missingMcpTools.length} registered qqbot MCP tool(s) (${missingMcpTools.join(", ")}); omitted tools will fail confirmation in headless mode.`
    );
  }

  const rawDeny = settings.permissions.deny;
  const deny = [];
  if (rawDeny !== undefined) {
    if (!Array.isArray(rawDeny)) {
      errors.push("agy settings.json permissions.deny must be an array of strings (fail-closed).");
    } else {
      for (const item of rawDeny) {
        if (typeof item !== "string") {
          errors.push(`permissions.deny contains non-string entry (${JSON.stringify(item)}); only string rules are permitted.`);
          continue;
        }
        const trimmed = item.trim();
        if (trimmed) deny.push(trimmed);
      }
    }
  }

  const denyReadUrlTargets = new Set();
  let denyAllReadUrls = false;
  let denyAllReadFiles = false;
  let denyAllWriteFiles = false;
  const parsedDenyFileRules = { read_file: [], write_file: [] };

  for (const rule of deny) {
    if (rule === "read_url") {
      denyAllReadUrls = true;
      continue;
    }
    if (rule === "read_file") {
      denyAllReadFiles = true;
      continue;
    }
    if (rule === "write_file") {
      denyAllWriteFiles = true;
      continue;
    }
    const urlMatch = rule.match(/^read_url\((.+)\)$/);
    if (urlMatch) {
      const normUrl = normalizeReadUrlDenyTarget(urlMatch[1]);
      if (normUrl === "*") denyAllReadUrls = true;
      else if (normUrl) denyReadUrlTargets.add(normUrl);
      continue;
    }
    const m = rule.match(/^(read_file|write_file)\((.+)\)$/);
    if (m) {
      const action = m[1];
      const rawArg = m[2];
      if (rawArg !== rawArg.trim()) {
        errors.push(`Invalid whitespace inside file permission rule "${rule}"; remove spaces inside parentheses.`);
        continue;
      }
      if (hasDotDotSegment(rawArg, platform)) {
        errors.push(`Path traversal ("..") is not allowed in file permission deny rule "${rule}"; use a canonical absolute path.`);
        continue;
      }
      if (!isAbsOrHomePath(rawArg, platform)) {
        errors.push(`Non-absolute file permission rule "${rule}" is invalid under sandbox; use an absolute path or ~/ path.`);
        continue;
      }
      const parsed = parseAuditDenyPath(rawArg, cleanHomeDir, platform);
      if (parsed) {
        parsedDenyFileRules[action].push(parsed);
      }
    }
  }

  const hasActionCovering = (action, target, targetKind = "dir") => {
    if (!target) return true;
    if (action === "read_file" && denyAllReadFiles) return true;
    if (action === "write_file" && denyAllWriteFiles) return true;
    const normTarget = normalizeAuditTargetPath(target, cleanHomeDir, platform);
    if (!normTarget) return false;
    return parsedDenyFileRules[action].some((entry) => auditDenyEntryCovers(entry, normTarget, targetKind));
  };

  if (dataDir && !hasActionCovering("read_file", dataDir, "dir")) {
    errors.push(`agy settings.json permissions.deny must include read_file covering BOT_DATA_DIR (${dataDir}).`);
  }
  if (dataDir && !hasActionCovering("write_file", dataDir, "dir")) {
    errors.push(`agy settings.json permissions.deny must include write_file covering BOT_DATA_DIR (${dataDir}).`);
  }
  if (oauthTokenPath && !hasActionCovering("read_file", oauthTokenPath, "file")) {
    errors.push(`agy settings.json permissions.deny must include read_file covering OAuth token (${oauthTokenPath}).`);
  }
  if (envFile && !hasActionCovering("read_file", envFile, "file")) {
    errors.push(`agy settings.json permissions.deny must include read_file covering ENV_FILE (${envFile}).`);
  }
  if (envFile && !hasActionCovering("write_file", envFile, "file")) {
    errors.push(`agy settings.json permissions.deny must include write_file covering ENV_FILE (${envFile}).`);
  }
  if (agyCliHome && !hasActionCovering("read_file", agyCliHome, "dir")) {
    errors.push(
      `agy settings.json permissions.deny must include read_file covering ${agyCliHome} (protects saved MCP Bearer headers and cross-channel brain/).`
    );
  }
  if (agyCliHome && !hasActionCovering("write_file", agyCliHome, "dir")) {
    errors.push(
      `agy settings.json permissions.deny must include write_file covering ${agyCliHome} (prevents self-editing settings.json/MCP config).`
    );
  }
  for (const target of sensitiveHomeTargets) {
    if (!hasActionCovering("read_file", target.fullPath, target.kind)) {
      errors.push(
        `agy settings.json permissions.deny must include read_file covering ${target.display} (${target.fullPath}).`
      );
    }
    if (!hasActionCovering("write_file", target.fullPath, target.kind)) {
      errors.push(
        `agy settings.json permissions.deny must include write_file covering ${target.display} (${target.fullPath}).`
      );
    }
  }
  const hasBreakingProcDeny = parsedDenyFileRules.read_file.some((entry) => {
    if (!entry || !entry.path) return false;
    return entry.path === "/proc" || entry.path === "/proc/self" || entry.path === "/proc/self/exe";
  });
  if (platform === "linux" && hasBreakingProcDeny) {
    warnings.push(
      "agy settings.json permissions.deny blocks /proc (e.g. read_file(/proc)), which masks /proc inside Linux `agy --sandbox` (`sbox: exec /proc/self/exe: no such file or directory`) and breaks terminal commands; remove it and use systemd LoadCredential= (with read_file(/run/credentials)) to keep secrets out of /proc/<pid>/environ."
    );
  }
  if (!denyAllReadUrls) {
    const missingReadUrls = RECOMMENDED_DENY_READ_URLS.filter((h) => !denyReadUrlTargets.has(h));
    if (missingReadUrls.length > 0) {
      warnings.push(
        `agy settings.json permissions.deny should include loopback/metadata read_url rules (${missingReadUrls.map((h) => `read_url(${h})`).join(", ")}).`
      );
    }
  }
  if (platform === "linux" && credentialsDir && !hasActionCovering("read_file", credentialsDir, "dir")) {
    if (credentialsRequired) {
      errors.push(
        `agy settings.json permissions.deny must include read_file covering active CREDENTIALS_DIRECTORY (${credentialsDir}).`
      );
    } else {
      warnings.push(`agy settings.json permissions.deny should include read_file(${credentialsDir}) when using systemd LoadCredential.`);
    }
  }
  return { errors, warnings };
}

/**
 * Evaluate Linux user-namespace availability required for `agy --sandbox` (fail-closed if both probes unavailable).
 */
export function checkLinuxUsernsPreflight({ platform = process.platform, maxUserNsText = null, unshareOk = null } = {}) {
  if (platform !== "linux") {
    return { ok: true, warnings: [], errors: [] };
  }
  const errors = [];
  const warnings = [];
  let maxNsValid = null;
  if (maxUserNsText !== null && maxUserNsText !== undefined) {
    const n = Number(String(maxUserNsText).trim());
    if (Number.isFinite(n)) {
      maxNsValid = n > 0;
      if (n <= 0) {
        errors.push("Linux unprivileged user namespaces are disabled (/proc/sys/user/max_user_namespaces <= 0); `agy --sandbox` will silently degrade.");
      }
    }
  }
  if (unshareOk === false) {
    errors.push("`unshare -Ur true` failed for the bot user; `agy --sandbox` terminal isolation is unavailable on this host/container.");
  }
  if (maxNsValid === null && unshareOk === null) {
    errors.push("Unable to verify Linux user namespaces (both /proc/sys/user/max_user_namespaces and `unshare` were unavailable); failing closed.");
  }
  return { ok: errors.length === 0, warnings, errors };
}

const NON_TRANSIENT_AGY_ERROR_RE =
  /\b(?:429|401|403)\b|RESOURCE_EXHAUSTED|quota|rate limit|sign in|login|unauthenticated|invalid_grant|not eligible|ineligible|permission denied|unknown flag|invalid argument/i;

const TRANSIENT_AGY_TRANSPORT_RE =
  /\bEOF\b|unexpected EOF|connection reset by peer|broken pipe|i\/o timeout|context deadline exceeded|TLS handshake timeout|proxyconnect|connection refused|server closed idle connection|SSL_ERROR_SYSCALL|temporary failure in name resolution|no such host|dial tcp|ECONNRESET|ETIMEDOUT/i;

/**
 * Detect transient proxy/network startup errors in `agy` CLI output (e.g.
 * `Eligibility check failed: Get "https://www.googleapis.com/oauth2/v2/userinfo": EOF`
 * or `Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": EOF`)
 * that are safe to retry in-place while preserving `conversationId` when no QQ output
 * has been emitted yet. Always returns `false` on quota/auth/config failures.
 */
export function isTransientAgyStartupNetworkError(stderr = "", stdout = "") {
  const combined = `${stderr || ""}\n${stdout || ""}`;
  if (!combined.trim()) return false;
  if (NON_TRANSIENT_AGY_ERROR_RE.test(combined)) return false;
  if (/Eligibility check failed:/i.test(combined) && TRANSIENT_AGY_TRANSPORT_RE.test(combined)) {
    return true;
  }
  if (/(?:Get|Post)\s+"https:\/\/[^"]+":\s*[^\r\n]*/i.test(combined) && TRANSIENT_AGY_TRANSPORT_RE.test(combined)) {
    return true;
  }
  return false;
}
