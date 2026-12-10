import http from "node:http";
import https from "node:https";
import net from "node:net";
import { resolveAndValidatePublicUrl } from "./security.mjs";

/**
 * Create a Node.js >=20 compatible custom `dns.lookup` callback pinned to pre-validated IP record(s).
 * Accepts either a single IP string or an array of `{ address, family }` records so Node >=20
 * `autoSelectFamily` can safely fall back across dual-stack AAAA/A answers (fixes N1, M5 & m2).
 */
export function createPinnedLookup(pinnedOrRecords, family = 0) {
  let records;
  if (Array.isArray(pinnedOrRecords) && pinnedOrRecords.length > 0) {
    records = pinnedOrRecords
      .map((r) => {
        const ip = String(r?.address || "").trim();
        if (!ip) return null;
        return { address: ip, family: net.isIP(ip) || r?.family || 4 };
      })
      .filter(Boolean);
  } else {
    const ip = String(pinnedOrRecords || "").trim();
    records = [{ address: ip, family: net.isIP(ip) || family || 4 }];
  }
  const first = records[0];
  return (_host, opts, cb) => {
    if (typeof opts === "function") {
      opts(null, first.address, first.family);
      return;
    }
    if (opts && opts.all) {
      cb(null, records.map((r) => ({ address: r.address, family: r.family })));
      return;
    }
    cb(null, first.address, first.family);
  };
}

/**
 * Perform a single HTTP/HTTPS GET pinned to pre-validated IP(s) with bounded bytes,
 * immediate 3xx body abort, and both idle + total wall-clock deadlines (fixes N1 & M5).
 */
export function fetchPinnedOnce(
  validated,
  { maxBytes = 10 * 1024 * 1024, timeoutMs = 15000, userAgent = "agy-qqofficialbot/1.3.0" } = {}
) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(validated.url);
    const mod = parsed.protocol === "https:" ? https : http;
    const reqHostname = parsed.hostname.replace(/^\[|\]$/g, "");
    const sniHost = parsed.protocol === "https:" && !net.isIP(validated.host) ? validated.host : undefined;
    const lookupTargets =
      Array.isArray(validated.records) && validated.records.length > 0
        ? validated.records
        : [{ address: validated.pinnedIp, family: validated.family }];

    let settled = false;
    let wallTimer = null;

    const cleanupTimer = () => {
      if (wallTimer) {
        clearTimeout(wallTimer);
        wallTimer = null;
      }
    };
    const doneResolve = (val) => {
      if (settled) return;
      settled = true;
      cleanupTimer();
      resolve(val);
    };
    const doneReject = (err) => {
      if (settled) return;
      settled = true;
      cleanupTimer();
      reject(err);
    };

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: reqHostname,
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        servername: sniHost,
        headers: { Host: parsed.host, "User-Agent": userAgent },
        // Explicit autoSelectFamily: true ensures dual-stack IPv4 fallback works on Node 18.13+ as well as Node 20+
        autoSelectFamily: true,
        lookup: createPinnedLookup(lookupTargets),
      },
      (res) => {
        const status = Number(res.statusCode || 0);
        const location = typeof res.headers.location === "string" ? res.headers.location : "";
        const contentType = String(res.headers["content-type"] || "");
        if (status >= 300 && status < 400) {
          doneResolve({ status, location, contentType, buf: Buffer.alloc(0) });
          res.destroy();
          return;
        }
        const cl = Number(res.headers["content-length"] || 0);
        if (Number.isFinite(cl) && cl > maxBytes) {
          doneReject(new Error(`response exceeds max size (${cl} > ${maxBytes})`));
          res.destroy();
          return;
        }
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            doneReject(new Error(`response exceeds max size (>${maxBytes})`));
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", doneReject);
        res.on("aborted", () => doneReject(new Error("response stream aborted")));
        res.on("end", () => {
          if (res.complete === false) {
            doneReject(new Error("incomplete response stream"));
            return;
          }
          doneResolve({ status, location, contentType, buf: Buffer.concat(chunks, total) });
        });
      }
    );

    // Total wall-clock deadline defeats slow-loris trickle responses (fixes M5)
    wallTimer = setTimeout(() => {
      const err = new Error(`request exceeded total timeout of ${timeoutMs}ms`);
      doneReject(err);
      req.destroy(err);
    }, timeoutMs);
    wallTimer.unref?.();

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`request timed out after ${timeoutMs}ms`);
      doneReject(err);
      req.destroy(err);
    });
    req.on("error", doneReject);
    req.end();
  });
}

/**
 * Fetch a public URL following up to `maxRedirects` hops, re-validating DNS & private IPs on every hop
 * and pinning each request directly to the validated IP(s) under a shared total deadline.
 */
export async function fetchPublicBufferWithRedirects(
  rawUrl,
  {
    httpsOnly = true,
    maxBytes = 10 * 1024 * 1024,
    timeoutMs = 15000,
    maxRedirects = 3,
    userAgent = "agy-qqofficialbot/1.3.0",
    resolveUrl = resolveAndValidatePublicUrl,
    fetchOnce = fetchPinnedOnce,
  } = {}
) {
  let currentUrl = rawUrl;
  const deadline = Date.now() + timeoutMs;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`request exceeded total timeout of ${timeoutMs}ms`);
    }
    const validated = await resolveUrl(currentUrl, { httpsOnly });
    const afterDnsRemainingMs = deadline - Date.now();
    if (afterDnsRemainingMs <= 0) {
      throw new Error(`request exceeded total timeout of ${timeoutMs}ms`);
    }
    const res = await fetchOnce(validated, {
      maxBytes,
      timeoutMs: Math.max(100, afterDnsRemainingMs),
      userAgent,
    });
    if (res.status >= 300 && res.status < 400) {
      if (!res.location || hop === maxRedirects) {
        throw new Error(`Blocked or excessive redirect (HTTP ${res.status})`);
      }
      currentUrl = new URL(res.location, validated.url).toString();
      continue;
    }
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`HTTP ${res.status}`);
    }
    return { buf: res.buf, contentType: res.contentType, finalUrl: validated.url };
  }
  throw new Error("Redirect loop");
}
