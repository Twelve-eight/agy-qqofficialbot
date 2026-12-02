import dns from "node:dns/promises";
import net from "node:net";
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

export function isPrivateIpv4(ip) {
  const parts = String(ip || "").split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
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
  const clean = String(host || "").replace(/^\[|\]$/g, "").trim();
  const ipKind = net.isIP(clean);
  if (ipKind === 4) return isPrivateIpv4(clean);
  if (ipKind !== 6) return false;

  const h = parseIpv6ToHextets(clean);
  if (!h) return true; // Fail closed on unparseable IPv6

  const first6Zero = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  if (first6Zero && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;

  // ::/96 IPv4-compatible IPv6 (e.g. ::127.0.0.1 -> ::7f00:1)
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
  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host) throw new Error("Missing URL hostname");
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
 * Returns { url, host, port, pinnedIp } so direct curl calls can pin `--resolve host:port:ip`
 * to prevent DNS rebinding.
 */
export async function resolveAndValidatePublicUrl(rawUrl, { httpsOnly = false, lookup = dns.lookup } = {}) {
  const safeUrl = assertSafePublicUrl(rawUrl, { httpsOnly });
  const parsed = new URL(safeUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");

  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw new Error(`Blocked private/loopback IP: ${host}`);
    }
    return { url: safeUrl, host, port, pinnedIp: host };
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
  for (const rec of records) {
    const addr = String(rec?.address || "").trim();
    if (!addr || isPrivateIp(addr)) {
      throw new Error(`Blocked DNS resolution to private/loopback IP (${host} -> ${addr || "unknown"})`);
    }
  }
  return { url: safeUrl, host, port, pinnedIp: records[0].address };
}

const SENSITIVE_ENV_EXACT = new Set([
  "QQBOT_APP_ID",
  "QQBOT_APP_SECRET",
  "IMAGE_API_KEY",
  "IMAGE_API_BASE",
  "IMAGE_API_MODEL",
  "OWNER_OPENIDS",
  "ENV_FILE",
  "BOT_DATA_DIR",
  "BOT_WORKSPACE_DIR",
  "BOT_SYSTEM_PROMPT_FILE",
  "MCP_AUTH_TOKEN",
]);

/**
 * Build a sanitized child environment with case-insensitive stripping of bot secrets
 * (preventing Windows process.env case-sensitivity bypasses).
 */
export function buildSafeChildEnv(baseEnv, { proxy = "", includeProxy = true } = {}) {
  const env = {};
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (SENSITIVE_ENV_EXACT.has(upper) || upper.startsWith("QQBOT_") || upper.startsWith("IMAGE_API_")) {
      continue;
    }
    if (!includeProxy && (upper === "HTTP_PROXY" || upper === "HTTPS_PROXY" || upper === "ALL_PROXY")) {
      continue;
    }
    env[k] = v;
  }
  if (includeProxy) {
    if (!Object.keys(env).some((k) => k.toUpperCase() === "NO_PROXY")) {
      env.NO_PROXY = "127.0.0.1,localhost";
    }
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
 * Case-aware containment check (case-insensitive on win32) for resolved real paths.
 */
export function isPathInsideDir(targetRealPath, rootRealPath, platform = process.platform) {
  const norm = (p) => {
    const resolved = path.resolve(p);
    return platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  const target = norm(targetRealPath);
  const root = norm(rootRealPath);
  const rootPrefix = root.endsWith(path.sep) ? root : root + path.sep;
  return target === root || target.startsWith(rootPrefix);
}
