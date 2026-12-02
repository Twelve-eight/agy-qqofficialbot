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

const NEVER_FORWARD_ENV_PREFIXES = ["QQBOT_", "IMAGE_API_", "BOT_", "MCP_"];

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

/**
 * Split text into chunks without splitting UTF-16 surrogate pairs.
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
    if (cut < cap * 0.5) cut = cap;
    const prevCode = rest.charCodeAt(cut - 1);
    const nextCode = rest.charCodeAt(cut);
    if (prevCode >= 0xd800 && prevCode <= 0xdbff && nextCode >= 0xdc00 && nextCode <= 0xdfff) {
      cut -= 1;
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

function normalizeAuditPath(p, homeDir = os.homedir(), platform = process.platform) {
  let s = String(p || "").trim();
  if (!s) return "";
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  if (s === "~") {
    s = homeDir;
  } else if (s.startsWith("~/") || s.startsWith("~\\")) {
    s = homeDir ? pathMod.join(homeDir, s.slice(2)) : "";
  }
  if (!s) return "";
  const rawSlash = s.replace(/\\/g, "/");
  // Reject Windows UNC paths (`\\server\share` AND `//server/share`) so they never collapse to POSIX paths (fixes R7 m3)
  if (platform === "win32" && rawSlash.startsWith("//")) {
    return "";
  }
  // Strip trailing glob wildcards (`/*`, `/**`) for prefix comparisons while preserving root `/`
  s = rawSlash.replace(/\/\*+$/, "");
  if (s === "" && rawSlash.startsWith("/")) {
    return "/";
  }
  // Resolve `.` / `..` / `//` segments so path traversal cannot bypass protectedTargets or root checks (fixes Goldfish R4 M3)
  if (/^[a-zA-Z]:/.test(s)) {
    const drive = s.slice(0, 2);
    const rest = s.slice(2) || "/";
    const normRest = path.posix.normalize(rest.startsWith("/") ? rest : `/${rest}`);
    s = `${drive}${normRest}`;
  } else {
    s = path.posix.normalize(s);
  }
  if (s === "/") return "/";
  s = s.replace(/\/+$/, "");
  if (!s && rawSlash.startsWith("/")) {
    return "/";
  }
  return platform === "win32" ? s.toLowerCase() : s;
}

function auditPathCovers(rulePath, targetPath) {
  if (!rulePath || !targetPath) return false;
  if (rulePath === "/") return targetPath.startsWith("/");
  return targetPath === rulePath || targetPath.startsWith(rulePath + "/");
}

function auditPathsOverlap(a, b) {
  return auditPathCovers(a, b) || auditPathCovers(b, a);
}

/**
 * Canonical allowlist of registered `qqbot` MCP tool names (must stay synchronized with `src/mcp-tools.mjs`).
 */
export const REGISTERED_QQBOT_MCP_TOOLS = Object.freeze([
  "qq_send_text",
  "qq_send_image",
  "qq_send_file",
  "qq_generate_image",
  "qq_recall_message",
  "qq_get_recent_messages",
  "qq_send_typing",
  "qq_save_sticker",
  "qq_list_stickers",
  "mw",
  "web_fetch",
]);

const SENSITIVE_HOME_REL_PATHS = Object.freeze([".ssh", ".bashrc", ".profile", ".config"]);
const SAFE_TOOL_PERMISSIONS = new Set(["proceed-in-sandbox", "request-review", "strict"]);
const EXEC_TOOLS = new Set(["run_command", "command", "terminal", "bash", "shell", "sh", "exec"]);
const FILE_TOOLS = new Set(["read_file", "write_file", "edit_file"]);
const RESTRICTED_BARE_TOOLS = new Set([...EXEC_TOOLS, ...FILE_TOOLS, "read_url", "mcp", "unsandboxed"]);
const DANGEROUS_SHELL_BINARIES = new Set([
  "bash",
  "sh",
  "zsh",
  "dash",
  "ksh",
  "csh",
  "fish",
  "cmd",
  "cmd.exe",
  "powershell",
  "pwsh",
  "python",
  "python3",
  "node",
  "perl",
  "ruby",
  "php",
  "awk",
  "env",
  "xargs",
  "find",
  "sudo",
  "su",
  // Wrappers, launchers, containers & GTFOBins capable of spawning arbitrary commands (fixes R7 M1)
  "timeout",
  "nohup",
  "nice",
  "stdbuf",
  "setsid",
  "script",
  "strace",
  "ltrace",
  "command",
  "exec",
  "eval",
  "builtin",
  "docker",
  "podman",
  "kubectl",
  "make",
  "gmake",
  "vim",
  "vi",
  "nvim",
  "tar",
  "git",
]);

const DANGEROUS_VERSIONED_CMD_RE =
  /^(?:python\d*(?:\.\d+)*|pypy\d*|perl\d*(?:\.\d+)*|ruby\d*(?:\.\d+)*|php\d*(?:\.\d+)*|node(?:js)?\d*|deno|bun|lua\d*(?:\.\d+)*|tclsh\d*|wish\d*|busybox|toybox|nc|ncat|netcat|socat|curl|wget|ssh|scp|sftp|rsync|chmod|chown|ln|mount|umount|nsenter|unshare|chroot|pkexec|doas)$/;
const SHELL_META_RE = /[;&|`$<>()\r\n]/;
const SHELL_OBFUSCATION_RE = /["'\\]/;
const GLOB_META_RE = /[*?[\]{}]/;

function isWildcardOrRootArg(arg) {
  const a = String(arg || "").trim().replace(/\\/g, "/");
  if (!a || GLOB_META_RE.test(a)) return true;
  if (a === ".*" || a === "/" || a === "~") return true;
  if (/^[a-zA-Z]:\/?$/.test(a)) return true;
  return false;
}

function isAbsOrHomePath(raw, platform = process.platform) {
  const p = String(raw || "").trim();
  if (!p) return false;
  if (platform === "win32" && (p.startsWith("\\\\") || p.startsWith("//"))) return false;
  return p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p) || p === "~" || p.startsWith("~/") || p.startsWith("~\\");
}

/**
 * Fail-closed audit of ~/.gemini/antigravity-cli/settings.json (fixes S2, M10, N3, Goldfish M3 & R3-1).
 *
 * By default (`allowExtraRules=false`), `permissions.allow` is a STRICT allowlist permitting ONLY
 * exact `mcp(qqbot/<registered_tool>)` entries. When `allowExtraRules=true` (`AGY_SETTINGS_ALLOW_EXTRA=1`),
 * extra non-dangerous rules emit explicit `[WARN]` warnings while `unsandboxed(...)`, wildcards,
 * dangerous shell/interpreter commands, protected-path file rules, and unsafe `read_url` targets
 * remain hard-blocked.
 */
export function auditAgySettingsObject(
  settings,
  {
    dataDir = "",
    envFile = "",
    oauthTokenPath = "",
    agyCliHome = "",
    credentialsDir = "/run/credentials",
    homeDir = os.homedir(),
    platform = process.platform,
    allowExtraRules = false,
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
  const tp = String(settings.toolPermission || "").trim().toLowerCase();
  if (!tp || !SAFE_TOOL_PERMISSIONS.has(tp)) {
    errors.push(
      `agy settings.json toolPermission="${settings.toolPermission ?? ""}" is not allowed (must be one of: proceed-in-sandbox, request-review, strict).`
    );
  }

  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const cleanHomeDir = String(homeDir || "").trim();
  const sensitiveHomeTargets = cleanHomeDir
    ? SENSITIVE_HOME_REL_PATHS.map((rel) => ({
        rel,
        display: `~/${rel}`,
        fullPath: pathMod.join(cleanHomeDir, rel),
      }))
    : [];

  const protectedTargets = [
    dataDir,
    envFile,
    oauthTokenPath,
    agyCliHome,
    platform === "linux" ? credentialsDir : "",
    ...sensitiveHomeTargets.map((t) => t.fullPath),
  ]
    .map((p) => normalizeAuditPath(p, cleanHomeDir, platform))
    .filter(Boolean);

  const allowedAllowSet = new Set(
    [...(allowedMcpTools || REGISTERED_QQBOT_MCP_TOOLS)]
      .map((name) => String(name || "").trim())
      .filter(Boolean)
      .map((name) => `mcp(qqbot/${name})`)
  );

  const allow = Array.isArray(settings.permissions?.allow) ? settings.permissions.allow.map(String) : [];
  for (const rawRule of allow) {
    const rule = rawRule.trim();
    if (!rule) continue;

    // Strict allowlist fast-path: exact `mcp(qqbot/<registered_tool>)`
    if (allowedAllowSet.has(rule)) {
      continue;
    }

    // Hard-block rules that must NEVER pass (even under AGY_SETTINGS_ALLOW_EXTRA=1)
    let hardBlockReason = "";
    const parenIdx = rule.indexOf("(");
    if (parenIdx === -1) {
      const lower = rule.toLowerCase();
      if (rule.includes("*") || GLOB_META_RE.test(rule) || RESTRICTED_BARE_TOOLS.has(lower)) {
        hardBlockReason = `Dangerous unrestricted rule "${rule}" in permissions.allow is not permitted.`;
      }
    } else if (!rule.endsWith(")")) {
      hardBlockReason = `Malformed rule "${rule}" in permissions.allow.`;
    } else {
      const tool = rule.slice(0, parenIdx).trim().toLowerCase();
      const arg = rule.slice(parenIdx + 1, -1).trim();
      if (tool === "unsandboxed") {
        hardBlockReason = `Unsandboxed execution rule "${rule}" in permissions.allow is strictly forbidden (never permitted even with AGY_SETTINGS_ALLOW_EXTRA=1).`;
      } else if (!arg || GLOB_META_RE.test(arg) || arg === ".*") {
        hardBlockReason = `Dangerous wildcard/unrestricted rule "${rule}" in permissions.allow is not permitted.`;
      } else if (EXEC_TOOLS.has(tool)) {
        if (SHELL_META_RE.test(arg) || SHELL_OBFUSCATION_RE.test(arg)) {
          hardBlockReason = `Dangerous shell metacharacter or quote/backslash obfuscation rule "${rule}" in permissions.allow is not permitted.`;
        } else {
          const normalizeCmdToken = (rawTok) =>
            rawTok
              .replace(/^.*[\\/]/, "")
              .replace(/\.(?:exe|cmd|bat)$/i, "")
              .toLowerCase();
          const tokens = arg.split(/\s+/).filter(Boolean);
          let foundExecutableToken = false;
          for (const tok of tokens) {
            if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
              const rhs = tok.slice(tok.indexOf("=") + 1);
              const rhsBin = normalizeCmdToken(rhs);
              if (rhsBin && (DANGEROUS_SHELL_BINARIES.has(rhsBin) || DANGEROUS_VERSIONED_CMD_RE.test(rhsBin))) {
                hardBlockReason = `Dangerous shell/interpreter/wrapper command rule "${rule}" in permissions.allow is not permitted.`;
                break;
              }
              continue;
            }
            foundExecutableToken = true;
            const candidates = [tok];
            const eqIdx = tok.indexOf("=");
            if (eqIdx > 0 && tok.startsWith("-")) {
              candidates.push(tok.slice(eqIdx + 1));
            }
            for (const cand of candidates) {
              const bin = normalizeCmdToken(cand);
              if (bin && (DANGEROUS_SHELL_BINARIES.has(bin) || DANGEROUS_VERSIONED_CMD_RE.test(bin))) {
                hardBlockReason = `Dangerous shell/interpreter/wrapper command rule "${rule}" in permissions.allow is not permitted.`;
                break;
              }
            }
            if (hardBlockReason) break;
          }
          if (!hardBlockReason && !foundExecutableToken) {
            hardBlockReason = `Dangerous shell/interpreter command rule "${rule}" in permissions.allow is not permitted.`;
          }
        }
      } else if (FILE_TOOLS.has(tool)) {
        const rawIsAbs = isAbsOrHomePath(arg, platform);
        const normArg = normalizeAuditPath(arg, cleanHomeDir, platform);
        if (isWildcardOrRootArg(arg) || isWildcardOrRootArg(normArg) || !normArg || normArg === "/") {
          hardBlockReason = `Dangerous wildcard/root file rule "${rule}" in permissions.allow is not permitted.`;
        } else if (!rawIsAbs) {
          hardBlockReason = `Non-absolute file rule "${rule}" in permissions.allow is not permitted.`;
        } else {
          for (const prot of protectedTargets) {
            if (auditPathsOverlap(normArg, prot)) {
              hardBlockReason = `permissions.allow rule "${rule}" overlaps protected sensitive path (${prot}).`;
              break;
            }
          }
        }
      } else if (tool === "read_url") {
        const isHttpUrl = /^https?:\/\//i.test(arg);
        if (!isHttpUrl && /^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:[/?#]|$))/.test(arg)) {
          hardBlockReason = `Dangerous non-http(s) read_url rule "${rule}" in permissions.allow is not permitted.`;
        } else {
          const candidateUrl = isHttpUrl ? arg : `https://${arg}`;
          try {
            assertSafePublicUrl(candidateUrl, { httpsOnly: false });
          } catch (err) {
            hardBlockReason = `Dangerous local/private/invalid read_url rule "${rule}" in permissions.allow is not permitted (${err?.message || "unsafe target"}).`;
          }
        }
      }
    }

    if (hardBlockReason) {
      errors.push(hardBlockReason);
      continue;
    }

    if (!allowExtraRules) {
      errors.push(
        `permissions.allow rule "${rule}" is not in the strict mcp(qqbot/<registered_tool>) allowlist (remove it, or set AGY_SETTINGS_ALLOW_EXTRA=1 only if you explicitly accept the risk).`
      );
      continue;
    }

    warnings.push(
      `[WARN] AGY_SETTINGS_ALLOW_EXTRA=1 allowed non-allowlisted permissions.allow rule "${rule}". Review carefully before running in untrusted groups.`
    );
  }

  const deny = Array.isArray(settings.permissions?.deny)
    ? settings.permissions.deny.map((r) => String(r).trim()).filter(Boolean)
    : [];
  for (const rule of deny) {
    const m = rule.match(/^(read_file|write_file)\((.+)\)$/);
    if (m) {
      const p = m[2].trim();
      if (!isAbsOrHomePath(p, platform)) {
        errors.push(`Non-absolute file permission rule "${rule}" is invalid under sandbox; use an absolute path or ~/ path.`);
      }
    }
  }

  const hasActionCovering = (action, target) => {
    if (!target) return true;
    const normTarget = normalizeAuditPath(target, cleanHomeDir, platform);
    return deny.some((r) => {
      const m = r.match(new RegExp(`^${action}\\((.+)\\)$`));
      if (!m) return false;
      const rulePath = normalizeAuditPath(m[1], cleanHomeDir, platform);
      return auditPathCovers(rulePath, normTarget);
    });
  };

  if (dataDir && !hasActionCovering("read_file", dataDir)) {
    errors.push(`agy settings.json permissions.deny must include read_file covering BOT_DATA_DIR (${dataDir}).`);
  }
  if (dataDir && !hasActionCovering("write_file", dataDir)) {
    errors.push(`agy settings.json permissions.deny must include write_file covering BOT_DATA_DIR (${dataDir}).`);
  }
  if (oauthTokenPath && !hasActionCovering("read_file", oauthTokenPath)) {
    errors.push(`agy settings.json permissions.deny must include read_file covering OAuth token (${oauthTokenPath}).`);
  }
  if (envFile && !hasActionCovering("read_file", envFile)) {
    errors.push(`agy settings.json permissions.deny must include read_file covering ENV_FILE (${envFile}).`);
  }
  if (envFile && !hasActionCovering("write_file", envFile)) {
    errors.push(`agy settings.json permissions.deny must include write_file covering ENV_FILE (${envFile}).`);
  }
  if (agyCliHome && !hasActionCovering("write_file", agyCliHome)) {
    errors.push(
      `agy settings.json permissions.deny must include write_file covering ${agyCliHome} (prevents self-editing settings.json/MCP config).`
    );
  }
  for (const target of sensitiveHomeTargets) {
    if (!hasActionCovering("read_file", target.fullPath)) {
      errors.push(
        `agy settings.json permissions.deny must include read_file covering ${target.display} (${target.fullPath}).`
      );
    }
    if (!hasActionCovering("write_file", target.fullPath)) {
      errors.push(
        `agy settings.json permissions.deny must include write_file covering ${target.display} (${target.fullPath}).`
      );
    }
  }
  if (platform === "linux" && credentialsDir && !hasActionCovering("read_file", credentialsDir)) {
    warnings.push(`agy settings.json permissions.deny should include read_file(${credentialsDir}) when using systemd LoadCredential.`);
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
