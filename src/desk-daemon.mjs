import { spawn, execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildSafeChildEnv, isLoopbackHost, resolveAndValidatePublicUrl } from "./security.mjs";
import { createSsrfFilteringProxy, findChromiumBinary } from "./web-fetch-js.mjs";

const DESK_HOST = String(process.env.DESK_HOST || "127.0.0.1").trim();
const DESK_PORT = Number(process.env.DESK_PORT || 18795);
const CDP_PORT = Number(process.env.DESK_CDP_PORT || 19222);
const DISPLAY = String(process.env.DISPLAY || ":99").trim();
const DESK_PROXY = String(process.env.DESK_PROXY || "http://127.0.0.1:7900").trim();
const PROFILE_DIR = path.resolve(process.env.DESK_PROFILE_DIR || path.join(os.homedir(), "browser-profile"));
const DESK_MAX_BODY_BYTES = 128 * 1024;
const DESK_MAX_TEXT_CHARS = 120000;

const DEFAULT_READ_ALLOWED_HOSTS = [
  "x.com",
  "twitter.com",
  "mobile.x.com",
  "github.com",
  "raw.githubusercontent.com",
  "reddit.com",
  "www.reddit.com",
  "old.reddit.com",
  "bilibili.com",
  "www.bilibili.com",
  "zhihu.com",
  "www.zhihu.com",
  "zhuanlan.zhihu.com",
  "news.ycombinator.com",
  "blog.google",
  "antigravity.google",
  "developers.openai.com",
  "help.openai.com",
];

const PRIVATE_READ_PATH_RE =
  /^\/(messages?|direct|settings|account|bookmarks|notifications|logout|signout|login|signin|signup|register|compose|i\/(?:flow|chat|lists|bookmarks|grok|history)|billing|oauth|auth|tokens?|api\/(?:keys?|v\d+\/(?:me|messages|account|user|settings|tokens|payments)|logout|auth|oauth)|apikey|keys|wallet|payments?|pay|privacy|security|home|prefs|chat|dashboard|watching|stars|issues|pulls|codespaces|sessions|new|creator|collections\/mine|following|inbox|subreddits\/mine|user\/(?:emails|repos)|app\/(?:apikey|prompts|library|billing)|x\/(?:space\/myinfo|web-interface\/nav|msgfeed)|whisper|msg)(?:\/|$|\?)|^\/[^/]+\/(?:settings|likes|bookmarks|lists|saved|hidden|upvoted)(?:\/|$|\?)|^\/[^/]+\/[^/]+\/settings(?:\/|$|\?)/i;

function normalizePathForPrivacyCheck(rawPath) {
  let s = String(rawPath ?? "/");
  for (let i = 0; i < 4; i++) {
    if (!s.includes("%")) break;
    let decoded;
    try {
      decoded = decodeURIComponent(s);
    } catch {
      return null; // fail-closed on malformed percent-encoding
    }
    if (decoded === s) break;
    s = decoded;
  }
  if (s.includes("\0") || s.includes("\\") || s.includes("%")) return null;
  s = s.replace(/\/{2,}/g, "/");
  if (!s.startsWith("/")) s = `/${s}`;
  const normalized = path.posix.normalize(s).replace(/\/{2,}/g, "/");
  return normalized.startsWith("/") ? normalized : `/${normalized}`;
}

const ALLOWED_KEYS = new Set([
  "Return",
  "Escape",
  "Tab",
  "BackSpace",
  "Delete",
  "Space",
  "Up",
  "Down",
  "Left",
  "Right",
  "Page_Down",
  "Page_Up",
  "Home",
  "End",
  "ctrl+l",
  "ctrl+r",
  "ctrl+w",
  "ctrl+t",
  "ctrl+a",
  "ctrl+c",
  "ctrl+v",
  "ctrl+Shift+Tab",
  "ctrl+Tab",
  "alt+Left",
  "alt+Right",
]);

export function isHostAllowedForRead(hostname, allowPatterns) {
  const host = String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!host) return false;
  for (const rawPat of allowPatterns) {
    const pat = String(rawPat || "").trim().toLowerCase().replace(/\.$/, "");
    if (!pat) continue;
    if (pat.startsWith("*.")) {
      const suffix = pat.slice(1); // ".example.com"
      if (host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (host === pat) {
      return true;
    }
  }
  return false;
}

export function isPrivateReadPath(pathname, hash = "") {
  const normPath = normalizePathForPrivacyCheck(pathname);
  if (normPath === null) return true;
  if (PRIVATE_READ_PATH_RE.test(normPath)) return true;
  const rawHash = String(hash || "").trim();
  if (rawHash.startsWith("#/")) {
    const normHash = normalizePathForPrivacyCheck(rawHash.slice(1));
    if (normHash === null || PRIVATE_READ_PATH_RE.test(normHash)) return true;
  }
  return false;
}

function loadDeskToken() {
  const credDir = process.env.CREDENTIALS_DIRECTORY;
  if (credDir) {
    const credPath = path.join(credDir, "desk-token");
    if (fs.existsSync(credPath)) {
      const tok = fs.readFileSync(credPath, "utf8").trim();
      if (tok) return tok;
    }
  }
  const filePath = String(process.env.DESK_TOKEN_FILE || "").trim();
  if (filePath && fs.existsSync(filePath)) {
    const tok = fs.readFileSync(filePath, "utf8").trim();
    if (tok) return tok;
  }
  const envTok = String(process.env.DESK_TOKEN || "").trim();
  if (envTok) return envTok;
  return "";
}

function constantTimeTokenMatch(provided, expected) {
  const a = crypto.createHash("sha256").update(String(provided || "")).digest();
  const b = crypto.createHash("sha256").update(String(expected || "")).digest();
  return crypto.timingSafeEqual(a, b);
}

function parseAllowPatterns() {
  if (process.env.DESK_READ_ALLOWED_HOSTS === undefined) return DEFAULT_READ_ALLOWED_HOSTS;
  return String(process.env.DESK_READ_ALLOWED_HOSTS)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function httpError(status, message) {
  const err = new Error(message);
  err.httpStatus = status;
  return err;
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > DESK_MAX_BODY_BYTES) throw httpError(413, "request body too large");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw httpError(400, "invalid JSON body");
  }
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

function runXdotool(args, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    execFile(
      "xdotool",
      args,
      {
        env: { ...buildSafeChildEnv(process.env, { includeProxy: false }), DISPLAY },
        timeout: timeoutMs,
      },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`xdotool failed: ${String(stderr || err.message || err).trim().slice(0, 200)}`));
          return;
        }
        resolve(String(stdout || ""));
      }
    );
  });
}

function runScrotPng(timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const tmpFile = path.join(os.tmpdir(), `qqdesk-shot-${crypto.randomBytes(6).toString("hex")}.png`);
    execFile(
      "scrot",
      ["-o", "-z", tmpFile],
      {
        env: { ...buildSafeChildEnv(process.env, { includeProxy: false }), DISPLAY },
        timeout: timeoutMs,
      },
      async (err, _stdout, stderr) => {
        try {
          if (err) {
            reject(new Error(`scrot failed: ${String(stderr || err.message || err).trim().slice(0, 200)}`));
            return;
          }
          const buf = await fsp.readFile(tmpFile);
          resolve(buf);
        } catch (readErr) {
          reject(readErr);
        } finally {
          await fsp.unlink(tmpFile).catch(() => {});
        }
      }
    );
  });
}

async function cdpCall(wsUrl, method, params = {}, timeoutMs = 12000) {
  if (typeof globalThis.WebSocket !== "function") {
    throw new Error("Node WebSocket global is required (run desk-daemon with Node 22+)");
  }
  return new Promise((resolve, reject) => {
    const ws = new globalThis.WebSocket(wsUrl);
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        ws.close();
      } catch {}
      fn(val);
    };
    const timer = setTimeout(() => finish(reject, new Error(`CDP timeout on ${method}`)), timeoutMs);
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ id: 1, method, params }));
    });
    ws.addEventListener("message", (evt) => {
      try {
        const msg = JSON.parse(String(evt.data || ""));
        if (msg.id !== 1) return;
        if (msg.error) finish(reject, new Error(`CDP ${method}: ${msg.error.message || JSON.stringify(msg.error)}`));
        else finish(resolve, msg.result || {});
      } catch (err) {
        finish(reject, err);
      }
    });
    ws.addEventListener("error", () => finish(reject, new Error(`CDP WebSocket error on ${method}`)));
    ws.addEventListener("close", () => {
      if (!settled) finish(reject, new Error(`CDP WebSocket closed before response on ${method}`));
    });
  });
}

async function cdpJson(pathname, method = "GET") {
  const res = await fetch(`http://127.0.0.1:${CDP_PORT}${pathname}`, {
    method,
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`CDP HTTP ${res.status} on ${pathname}`);
  const txt = await res.text();
  try {
    return JSON.parse(txt);
  } catch {
    return txt;
  }
}

async function startDeskDaemon() {
  if (!isLoopbackHost(DESK_HOST)) {
    throw new Error(`DESK_HOST must be loopback (got ${DESK_HOST})`);
  }
  const token = loadDeskToken();
  if (!token || token.length < 16) {
    throw new Error("Missing or too-short desk Bearer token (CREDENTIALS_DIRECTORY/desk-token or DESK_TOKEN_FILE)");
  }
  const chromiumBin = findChromiumBinary();
  if (!chromiumBin) {
    throw new Error("Chromium binary not found");
  }
  const allowPatterns = parseAllowPatterns();

  await fsp.mkdir(PROFILE_DIR, { recursive: true, mode: 0o700 });
  const filterProxy = createSsrfFilteringProxy({ upstreamProxy: DESK_PROXY });
  const filterProxyUrl = await filterProxy.listen();
  console.log(`[qqdesk] SSRF proxy listening at ${filterProxyUrl} (upstream=${DESK_PROXY || "direct"})`);

  let browserChild = null;
  let activeTabId = "";
  let mutex = Promise.resolve();

  const withLock = (fn) => {
    const next = mutex.then(fn, fn);
    mutex = next.catch(() => {});
    return next;
  };

  async function isCdpUp() {
    try {
      await cdpJson("/json/version");
      return true;
    } catch {
      return false;
    }
  }

  async function ensureBrowserRunning() {
    if (await isCdpUp()) return;
    if (browserChild && browserChild.exitCode === null) {
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 250));
        if (await isCdpUp()) return;
      }
    }
    const env = {
      ...buildSafeChildEnv(process.env, { includeProxy: false }),
      DISPLAY,
      HOME: os.homedir(),
    };
    const args = [
      `--user-data-dir=${PROFILE_DIR}`,
      `--proxy-server=${filterProxyUrl}`,
      "--proxy-bypass-list=<-loopback>",
      "--remote-debugging-address=127.0.0.1",
      `--remote-debugging-port=${CDP_PORT}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-dev-shm-usage",
      "--disable-sync",
      "--disable-component-update",
      "--disable-domain-reliability",
      "--window-size=1280,800",
      "--start-maximized",
      "about:blank",
    ];
    browserChild = spawn(chromiumBin, args, {
      stdio: ["ignore", "ignore", "pipe"],
      env,
      detached: true,
    });
    browserChild.on("error", (err) => {
      console.error("[qqdesk] Chromium spawn error:", err?.message || err);
    });
    browserChild.stderr.on("data", () => {}); // prevent pipe backpressure / log spam
    browserChild.unref();
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 250));
      if (await isCdpUp()) {
        console.log("[qqdesk] Chromium CDP ready on 127.0.0.1:" + CDP_PORT);
        return;
      }
    }
    throw new Error("Chromium CDP failed to become ready within 10s");
  }

  async function listPageTabs() {
    const list = await cdpJson("/json/list");
    return (Array.isArray(list) ? list : []).filter((t) => t && t.type === "page" && t.webSocketDebuggerUrl);
  }

  async function getActiveTab() {
    await ensureBrowserRunning();
    const tabs = await listPageTabs();
    if (tabs.length === 0) {
      const created = await cdpJson("/json/new?about%3Ablank", "PUT");
      activeTabId = created.id;
      return created;
    }
    const found = tabs.find((t) => t.id === activeTabId);
    if (found) return found;
    activeTabId = tabs[0].id;
    return tabs[0];
  }

  async function extractTabContent(wsUrl, { includeLinks = false, preferMain = false } = {}) {
    const mainExpr = preferMain
      ? `(() => {
          const mainEl = document.querySelector("main, article, [role='main']");
          if (mainEl) {
            const mt = String(mainEl.innerText || "").trim();
            if (mt.length >= 40) return mt;
          }
          const clone = document.body ? document.body.cloneNode(true) : null;
          if (!clone) return "";
          for (const el of clone.querySelectorAll("header, nav, footer, aside, [role='navigation'], [role='banner']")) {
            el.remove();
          }
          return String(clone.innerText || "");
        })()`
      : `(document.body?.innerText || "")`;
    const expr = includeLinks
      ? `(() => {
          const text = (${mainExpr}).slice(0, ${DESK_MAX_TEXT_CHARS});
          const els = Array.from(document.querySelectorAll("a[href], button, [role='button'], input[type='submit']"));
          const links = [];
          for (const el of els) {
            if (links.length >= 25) break;
            const r = el.getBoundingClientRect();
            if (r.width === 0 || r.height === 0) continue;
            const label = (el.innerText || el.getAttribute("aria-label") || el.value || "").replace(/\\s+/g, " ").trim().slice(0, 80);
            const href = el.tagName === "A" ? String(el.href || "").slice(0, 200) : "";
            if (!label && !href) continue;
            links.push({ tag: el.tagName.toLowerCase(), text: label, ...(href ? { href } : {}) });
          }
          return JSON.stringify({ title: String(document.title || ""), url: String(location.href || ""), text, links });
        })()`
      : `JSON.stringify({ title: String(document.title || ""), url: String(location.href || ""), text: (${mainExpr}).slice(0, ${DESK_MAX_TEXT_CHARS}) })`;
    const evalRes = await cdpCall(wsUrl, "Runtime.evaluate", {
      expression: expr,
      returnByValue: true,
    });
    const raw = evalRes?.result?.value;
    if (typeof raw !== "string") throw new Error("Failed to extract page text");
    return JSON.parse(raw);
  }

  const server = http.createServer(async (req, res) => {
    const auth = String(req.headers.authorization || "");
    const provided = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!provided || !constantTimeTokenMatch(provided, token)) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return;
    }

    try {
      if (req.method === "GET" && req.url === "/health") {
        const up = await isCdpUp();
        sendJson(res, 200, { ok: true, cdp_up: up, display: DISPLAY, blocked_subrequests: filterProxy.getBlockedCount() });
        return;
      }

      if (req.method === "POST" && req.url === "/read") {
        const body = await readJsonBody(req);
        const isOwner = Boolean(body.owner);
        const waitMs = Math.max(1500, Math.min(10000, Number(body.wait_ms) || 5000));
        const scrollSteps = Math.max(0, Math.min(2, Number(body.scroll_steps) || 0));
        const rawUrl = String(body.url || "").trim();
        if (!rawUrl) {
          sendJson(res, 400, { ok: false, error: "url is required" });
          return;
        }
        let preParsed;
        try {
          preParsed = new URL(rawUrl);
        } catch {
          sendJson(res, 400, { ok: false, error: "invalid url" });
          return;
        }
        if (preParsed.protocol !== "http:" && preParsed.protocol !== "https:") {
          sendJson(res, 400, { ok: false, error: "only http/https urls are allowed" });
          return;
        }
        if (preParsed.username || preParsed.password) {
          sendJson(res, 400, { ok: false, error: "url credentials are not allowed" });
          return;
        }
        if (!isOwner) {
          // Check allowlist & privacy path BEFORE DNS lookup (avoids DNS oracle and returns clean 403)
          if (!isHostAllowedForRead(preParsed.hostname, allowPatterns)) {
            sendJson(res, 403, {
              ok: false,
              error: `host "${preParsed.hostname}" is not in DESK_READ_ALLOWED_HOSTS for non-OWNER read-only browsing`,
            });
            return;
          }
          if (isPrivateReadPath(preParsed.pathname, preParsed.hash)) {
            sendJson(res, 403, {
              ok: false,
              error: `path "${preParsed.pathname}" is restricted for non-OWNER read-only browsing`,
            });
            return;
          }
        }
        const validated = await resolveAndValidatePublicUrl(rawUrl);
        const parsed = new URL(validated.url);
        if (!isOwner) {
          if (!isHostAllowedForRead(parsed.hostname, allowPatterns) || isPrivateReadPath(parsed.pathname, parsed.hash)) {
            sendJson(res, 403, {
              ok: false,
              error: "restricted host or private path",
            });
            return;
          }
        }

        const out = await withLock(async () => {
          if (req.aborted || res.destroyed) return { ok: false, status: 499, error: "client aborted" };
          await ensureBrowserRunning();
          const tmpTab = await cdpJson("/json/new?about%3Ablank", "PUT");
          try {
            await cdpCall(tmpTab.webSocketDebuggerUrl, "Page.navigate", { url: validated.url });
            await new Promise((r) => setTimeout(r, waitMs));
            for (let i = 0; i < scrollSteps; i++) {
              if (req.aborted || res.destroyed) return { ok: false, status: 499, error: "client aborted" };
              await cdpCall(tmpTab.webSocketDebuggerUrl, "Runtime.evaluate", {
                expression: "window.scrollBy(0, 800)",
              });
              await new Promise((r) => setTimeout(r, 1000));
            }
            const data = await extractTabContent(tmpTab.webSocketDebuggerUrl, {
              includeLinks: false,
              preferMain: !isOwner,
            });
            // Post-redirect privacy check for non-OWNER (fail-closed)
            if (!isOwner) {
              let finalParsed;
              try {
                finalParsed = new URL(String(data.url || ""));
              } catch {
                return { ok: false, status: 403, error: "invalid final URL after redirect" };
              }
              if (
                (finalParsed.protocol !== "http:" && finalParsed.protocol !== "https:") ||
                !isHostAllowedForRead(finalParsed.hostname, allowPatterns) ||
                isPrivateReadPath(finalParsed.pathname, finalParsed.hash)
              ) {
                return {
                  ok: false,
                  status: 403,
                  error: "redirected to restricted host or private path",
                };
              }
            }
            return { ok: true, mode: "desk_read", ...data, untrusted_data: true };
          } finally {
            await cdpJson(`/json/close/${encodeURIComponent(tmpTab.id)}`).catch(() => {});
          }
        });
        if (!res.destroyed) sendJson(res, out.ok ? 200 : out.status || 500, out);
        return;
      }

      if (req.method === "POST" && req.url === "/action") {
        const body = await readJsonBody(req);
        if (body.owner !== true) {
          sendJson(res, 403, { ok: false, error: "desk_control requires verified OWNER" });
          return;
        }
        const action = String(body.action || "").trim().toLowerCase();
        const out = await withLock(async () => {
          if (action === "status") {
            const up = await isCdpUp();
            const tabs = up ? await listPageTabs() : [];
            return {
              ok: true,
              action,
              display: DISPLAY,
              cdp_up: up,
              blocked_subrequests: filterProxy.getBlockedCount(),
              active_tab_id: activeTabId,
              tabs: tabs.map((t) => ({ id: t.id, title: String(t.title || "").slice(0, 80), url: String(t.url || "").slice(0, 200) })),
            };
          }
          if (action === "tabs") {
            await ensureBrowserRunning();
            const tabs = await listPageTabs();
            return {
              ok: true,
              action,
              active_tab_id: activeTabId,
              tabs: tabs.map((t) => ({ id: t.id, title: String(t.title || "").slice(0, 80), url: String(t.url || "").slice(0, 200) })),
            };
          }
          if (action === "new_tab") {
            let validatedUrl = "";
            if (body.url) {
              const v = await resolveAndValidatePublicUrl(String(body.url));
              validatedUrl = v.url;
            }
            await ensureBrowserRunning();
            const created = await cdpJson("/json/new?about%3Ablank", "PUT");
            activeTabId = created.id;
            if (validatedUrl) {
              await cdpCall(created.webSocketDebuggerUrl, "Page.navigate", { url: validatedUrl });
              await new Promise((r) => setTimeout(r, Math.max(500, Math.min(8000, Number(body.wait_ms) || 2500))));
            }
            return { ok: true, action, tab_id: created.id };
          }
          if (action === "switch_tab") {
            await ensureBrowserRunning();
            const tid = String(body.tab_id || "").trim();
            const tabs = await listPageTabs();
            const match = tabs.find((t) => t.id === tid);
            if (!match) throw httpError(404, `tab not found: ${tid}`);
            activeTabId = match.id;
            await cdpJson(`/json/activate/${encodeURIComponent(match.id)}`).catch(() => {});
            return { ok: true, action, tab_id: match.id, url: String(match.url || "").slice(0, 200) };
          }
          if (action === "close_tab") {
            await ensureBrowserRunning();
            const tid = String(body.tab_id || activeTabId).trim();
            const tabs = await listPageTabs();
            const match = tabs.find((t) => t.id === tid);
            if (!match) throw httpError(404, `tab not found: ${tid}`);
            await cdpJson(`/json/close/${encodeURIComponent(match.id)}`);
            if (activeTabId === match.id) activeTabId = "";
            return { ok: true, action, closed_tab_id: match.id };
          }
          if (action === "wait") {
            const ms = Math.max(200, Math.min(8000, Number(body.ms) || 1500));
            await new Promise((r) => setTimeout(r, ms));
            return { ok: true, action, waited_ms: ms };
          }
          if (action === "screenshot") {
            const scope = String(body.scope || "browser").trim().toLowerCase();
            if (scope === "desktop") {
              const buf = await runScrotPng();
              return { ok: true, action, scope, png_base64: buf.toString("base64"), bytes: buf.length };
            }
            const tab = await getActiveTab();
            const shot = await cdpCall(tab.webSocketDebuggerUrl, "Page.captureScreenshot", { format: "png" });
            const b64 = String(shot?.data || "");
            if (!b64) throw new Error("empty screenshot from CDP");
            return { ok: true, action, scope: "browser", png_base64: b64, bytes: Buffer.byteLength(b64, "base64") };
          }
          if (action === "navigate") {
            const v = await resolveAndValidatePublicUrl(String(body.url || ""));
            const tab = await getActiveTab();
            await cdpCall(tab.webSocketDebuggerUrl, "Page.navigate", { url: v.url });
            await new Promise((r) => setTimeout(r, Math.max(500, Math.min(10000, Number(body.wait_ms) || 3000))));
            const info = await extractTabContent(tab.webSocketDebuggerUrl, { includeLinks: false });
            return { ok: true, action, tab_id: tab.id, title: info.title, url: info.url, chars: info.text.length };
          }
          if (action === "read") {
            const tab = await getActiveTab();
            const info = await extractTabContent(tab.webSocketDebuggerUrl, { includeLinks: true });
            return { ok: true, action, tab_id: tab.id, ...info, untrusted_data: true };
          }
          if (action === "click") {
            if (typeof body.selector === "string" && body.selector.trim()) {
              const rawSel = body.selector.trim();
              if (rawSel.length > 500) throw httpError(400, "selector must be <= 500 chars");
              const tab = await getActiveTab();
              const sel = JSON.stringify(rawSel);
              const r = await cdpCall(tab.webSocketDebuggerUrl, "Runtime.evaluate", {
                expression: `(() => { const el = document.querySelector(${sel}); if (!el) return "NOT_FOUND"; el.scrollIntoView({block:"center"}); el.click(); return "CLICKED:" + (el.tagName || ""); })()`,
                returnByValue: true,
              });
              const val = String(r?.result?.value || "");
              if (val === "NOT_FOUND") throw new Error(`selector not found: ${body.selector}`);
              return { ok: true, action, result: val };
            }
            const x = Math.round(Number(body.x));
            const y = Math.round(Number(body.y));
            if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || x > 2560 || y > 1600) {
              throw new Error("click requires selector or valid (x, y) coordinates");
            }
            await runXdotool(["mousemove", "--sync", String(x), String(y), "click", "1"]);
            return { ok: true, action, x, y };
          }
          if (action === "type") {
            const text = String(body.text ?? "");
            if (!text || text.length > 2000) throw new Error("type text must be 1..2000 chars");
            if (body.target === "desktop") {
              await runXdotool(["type", "--clearmodifiers", "--delay", "12", "--", text]);
              return { ok: true, action, target: "desktop", chars: text.length };
            }
            const tab = await getActiveTab();
            await cdpCall(tab.webSocketDebuggerUrl, "Input.insertText", { text });
            return { ok: true, action, target: "browser", chars: text.length };
          }
          if (action === "key") {
            const key = String(body.key || "").trim();
            if (!ALLOWED_KEYS.has(key)) {
              throw new Error(`disallowed key "${key}"; allowed: ${[...ALLOWED_KEYS].join(", ")}`);
            }
            await runXdotool(["key", "--clearmodifiers", key]);
            return { ok: true, action, key };
          }
          if (action === "scroll") {
            const dy = Math.max(-3000, Math.min(3000, Math.round(Number(body.dy) || 600)));
            const tab = await getActiveTab();
            await cdpCall(tab.webSocketDebuggerUrl, "Runtime.evaluate", {
              expression: `window.scrollBy(0, ${dy})`,
            });
            return { ok: true, action, dy };
          }
          throw new Error(`unsupported action "${action}"`);
        });
        sendJson(res, 200, out);
        return;
      }

      sendJson(res, 404, { ok: false, error: "not_found" });
    } catch (err) {
      const status = Number(err?.httpStatus) || 500;
      if (!res.destroyed) sendJson(res, status, { ok: false, error: String(err?.message || err).slice(0, 300) });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(DESK_PORT, DESK_HOST, () => {
      server.off("error", reject);
      resolve();
    });
  });
  console.log(`[qqdesk] desk-daemon listening on http://${DESK_HOST}:${DESK_PORT} (display=${DISPLAY})`);

  const shutdown = async () => {
    console.log("[qqdesk] shutting down...");
    server.close();
    await filterProxy.close().catch(() => {});
    if (browserChild && browserChild.exitCode === null && browserChild.pid) {
      const child = browserChild;
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {}
      await new Promise((resolve) => {
        const done = () => {
          clearTimeout(t);
          resolve();
        };
        const t = setTimeout(() => {
          try {
            process.kill(-child.pid, "SIGKILL");
          } catch {}
          resolve();
        }, 2000);
        child.once("exit", done);
        if (child.exitCode !== null) done();
      });
    }
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function isExecutedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isExecutedDirectly()) {
  await startDeskDaemon();
}
