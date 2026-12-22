import { spawn } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { buildSafeChildEnv, resolveAndValidatePublicUrl } from "./security.mjs";

const DEFAULT_WAIT_MS = 8000;
const MIN_WAIT_MS = 2000;
const MAX_WAIT_MS = 15000;
const DEFAULT_MAX_BYTES = 3 * 1024 * 1024;
const DEFAULT_TOTAL_TIMEOUT_MS = 28000;
const MAX_WAITING_RENDERS = 2;

const CHROMIUM_CANDIDATES = [
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
];

let activeRender = false;
let waitingRenders = 0;
let renderChain = Promise.resolve();

export function findChromiumBinary(explicitBin = "") {
  const candidate = String(explicitBin || process.env.WEB_FETCH_CHROMIUM_BIN || "").trim();
  if (candidate) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      return "";
    }
  }
  for (const bin of CHROMIUM_CANDIDATES) {
    try {
      fs.accessSync(bin, fs.constants.X_OK);
      return bin;
    } catch {}
  }
  return "";
}

function parseUpstreamProxy(rawProxy) {
  const s = String(rawProxy || "").trim();
  if (!s) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`Invalid AGY_PROXY URL for render_js: ${s}`);
  }
  if (u.protocol !== "http:") {
    throw new Error(`render_js only supports http:// upstream proxy (got ${u.protocol})`);
  }
  const authHeader =
    u.username || u.password
      ? `Basic ${Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")}`
      : "";
  return {
    host: u.hostname,
    port: Number(u.port) || 80,
    authHeader,
  };
}

function killGroup(child, sig = "SIGTERM") {
  if (!child || child.killed) return;
  try {
    if (process.platform !== "win32" && child.pid) {
      process.kill(-child.pid, sig);
    } else {
      child.kill(sig);
    }
  } catch {}
}

/**
 * Create a per-call loopback SSRF-filtering HTTP/CONNECT proxy.
 * Every outbound navigation, subresource, XHR/fetch, and redirect passes through
 * resolveAndValidatePublicUrl (blocking loopback, RFC1918, metadata, 2001::/Teredo, non-80/443).
 */
export function createSsrfFilteringProxy({ upstreamProxy = "", resolver = resolveAndValidatePublicUrl } = {}) {
  const upstream = parseUpstreamProxy(upstreamProxy);
  const blockedHosts = [];
  const openSockets = new Set();

  const trackSocket = (sock) => {
    openSockets.add(sock);
    sock.once("close", () => openSockets.delete(sock));
    return sock;
  };

  const server = http.createServer(async (req, res) => {
    let target;
    try {
      const parsed = new URL(String(req.url || ""));
      if (parsed.protocol !== "http:") {
        throw new Error(`blocked_scheme:${parsed.protocol}`);
      }
      const port = Number(parsed.port) || 80;
      if (port !== 80 && port !== 443) {
        throw new Error(`blocked_port:${port}`);
      }
      target = await resolver(parsed.toString());
    } catch (err) {
      blockedHosts.push(String(req.url || "").slice(0, 120));
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
      res.end(`SSRF blocked: ${err?.message || "forbidden"}`);
      return;
    }

    const headers = { ...req.headers };
    delete headers["proxy-connection"];
    delete headers["proxy-authorization"];
    if (upstream) {
      if (upstream.authHeader) headers["proxy-authorization"] = upstream.authHeader;
      const outReq = http.request(
        {
          host: upstream.host,
          port: upstream.port,
          method: req.method,
          path: target.url,
          headers,
          timeout: 15000,
        },
        (outRes) => {
          res.writeHead(outRes.statusCode || 502, outRes.headers);
          outRes.pipe(res);
        }
      );
      outReq.on("error", () => {
        if (!res.headersSent) res.writeHead(502);
        res.end("upstream proxy error");
      });
      req.pipe(outReq);
      return;
    }

    const parsedTarget = new URL(target.url);
    const outReq = http.request(
      {
        host: target.pinnedIp,
        port: Number(parsedTarget.port) || 80,
        method: req.method,
        path: `${parsedTarget.pathname}${parsedTarget.search}`,
        headers: { ...headers, host: parsedTarget.host },
        timeout: 15000,
      },
      (outRes) => {
        res.writeHead(outRes.statusCode || 502, outRes.headers);
        outRes.pipe(res);
      }
    );
    outReq.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end("upstream error");
    });
    req.pipe(outReq);
  });

  server.on("connect", async (req, clientSocket, head) => {
    trackSocket(clientSocket);
    clientSocket.on("error", () => {});
    const rawTarget = String(req.url || "").trim();
    const match = rawTarget.match(/^(\[[^\]]+\]|[^:\s]+):(\d+)$/);
    if (!match) {
      clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    const rawHost = match[1].replace(/^\[|\]$/g, "");
    const port = Number(match[2]);
    if (port !== 443 && port !== 80) {
      blockedHosts.push(rawTarget.slice(0, 120));
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    let validated;
    try {
      const checkHost = rawHost.includes(":") ? `[${rawHost}]` : rawHost;
      const scheme = port === 80 ? "http" : "https";
      validated = await resolver(`${scheme}://${checkHost}${port === 443 || port === 80 ? "" : `:${port}`}/`);
    } catch {
      blockedHosts.push(rawTarget.slice(0, 120));
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }

    if (upstream) {
      const upSock = trackSocket(net.connect(upstream.port, upstream.host));
      upSock.setTimeout(15000, () => upSock.destroy());
      upSock.on("error", () => {
        try {
          clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
        } catch {}
      });
      upSock.once("connect", () => {
        const authLine = upstream.authHeader ? `Proxy-Authorization: ${upstream.authHeader}\r\n` : "";
        upSock.write(`CONNECT ${validated.host}:${port} HTTP/1.1\r\nHost: ${validated.host}:${port}\r\n${authLine}\r\n`);
      });
      let headerBuf = Buffer.alloc(0);
      const onData = (chunk) => {
        headerBuf = Buffer.concat([headerBuf, chunk]);
        const endIdx = headerBuf.indexOf("\r\n\r\n");
        if (endIdx < 0) {
          if (headerBuf.length > 8192) upSock.destroy();
          return;
        }
        upSock.off("data", onData);
        const firstLine = headerBuf.subarray(0, endIdx).toString("latin1").split("\r\n")[0] || "";
        if (!/\s200\b/.test(firstLine)) {
          clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
          upSock.destroy();
          return;
        }
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        const rest = headerBuf.subarray(endIdx + 4);
        if (rest.length > 0) clientSocket.write(rest);
        if (head && head.length > 0) upSock.write(head);
        upSock.pipe(clientSocket);
        clientSocket.pipe(upSock);
      };
      upSock.on("data", onData);
      return;
    }

    const remoteSock = trackSocket(net.connect(port, validated.pinnedIp));
    remoteSock.setTimeout(15000, () => remoteSock.destroy());
    remoteSock.on("error", () => {
      try {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      } catch {}
    });
    remoteSock.once("connect", () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) remoteSock.write(head);
      remoteSock.pipe(clientSocket);
      clientSocket.pipe(remoteSock);
    });
  });

  server.on("connection", trackSocket);

  return {
    blockedHosts,
    async listen() {
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.off("error", reject);
          resolve();
        });
      });
      const addr = server.address();
      return `http://127.0.0.1:${addr.port}`;
    },
    async close() {
      for (const s of openSockets) {
        try {
          s.destroy();
        } catch {}
      }
      openSockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

export async function renderUrlWithChromium(
  safeUrl,
  {
    proxy = "",
    baseEnv = process.env,
    extraEnvAllow = [],
    chromiumBin = "",
    waitMs = DEFAULT_WAIT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    totalTimeoutMs = DEFAULT_TOTAL_TIMEOUT_MS,
  } = {}
) {
  const bin = findChromiumBinary(chromiumBin);
  if (!bin) {
    throw new Error("Headless Chromium is not installed on this host (render_js unavailable)");
  }
  // Fail fast before queueing or spawning Chromium
  await resolveAndValidatePublicUrl(safeUrl);

  if (activeRender && waitingRenders >= MAX_WAITING_RENDERS) {
    throw new Error("render_js busy (too many concurrent headless renders); retry shortly");
  }
  waitingRenders += 1;
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const waitPrev = renderChain;
  renderChain = waitPrev.then(() => gate, () => gate);
  await waitPrev.catch(() => {});
  waitingRenders -= 1;
  activeRender = true;

  const clampedWaitMs = Math.max(MIN_WAIT_MS, Math.min(MAX_WAIT_MS, Number(waitMs) || DEFAULT_WAIT_MS));
  const clampedTimeoutMs = Math.max(clampedWaitMs + 5000, Math.min(45000, Number(totalTimeoutMs) || DEFAULT_TOTAL_TIMEOUT_MS));

  let profileDir = "";
  let filterProxy = null;
  let child = null;
  let killTimer = null;
  let hardKillTimer = null;
  try {
    profileDir = await fsp.mkdtemp(path.join(os.tmpdir(), "qqbot-chr-"));
    if (process.platform !== "win32") {
      await fsp.chmod(profileDir, 0o700).catch(() => {});
    }
    filterProxy = createSsrfFilteringProxy({ upstreamProxy: proxy });
    const proxyUrl = await filterProxy.listen();

    const args = [
      "--headless=new",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--disable-extensions",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-domain-reliability",
      "--disable-sync",
      "--disable-default-apps",
      "--disable-translate",
      "--disable-popup-blocking",
      "--mute-audio",
      "--no-first-run",
      "--no-default-browser-check",
      "--blink-settings=imagesEnabled=false",
      `--user-data-dir=${profileDir}`,
      `--proxy-server=${proxyUrl}`,
      "--proxy-bypass-list=<-loopback>",
      `--virtual-time-budget=${clampedWaitMs}`,
      "--dump-dom",
      "--",
      safeUrl,
    ];

    const env = {
      ...buildSafeChildEnv(baseEnv, { includeProxy: false, extraAllow: extraEnvAllow }),
      HOME: profileDir,
    };

    const result = await new Promise((resolve, reject) => {
      const chunks = [];
      let totalBytes = 0;
      let truncatedBySize = false;
      let timedOut = false;
      let stderr = "";

      child = spawn(bin, args, {
        stdio: ["ignore", "pipe", "pipe"],
        env,
        detached: process.platform !== "win32",
        windowsHide: true,
      });

      killTimer = setTimeout(() => {
        timedOut = true;
        killGroup(child, "SIGTERM");
        hardKillTimer = setTimeout(() => killGroup(child, "SIGKILL"), 2000);
        hardKillTimer.unref?.();
      }, clampedTimeoutMs);
      killTimer.unref?.();

      child.stdout.on("data", (chunk) => {
        if (totalBytes < maxBytes) {
          const remain = maxBytes - totalBytes;
          if (chunk.length > remain) {
            chunks.push(chunk.subarray(0, remain));
            totalBytes += remain;
            truncatedBySize = true;
            killGroup(child, "SIGTERM");
          } else {
            chunks.push(chunk);
            totalBytes += chunk.length;
          }
        } else if (!truncatedBySize) {
          truncatedBySize = true;
          killGroup(child, "SIGTERM");
        }
      });
      child.stderr.on("data", (d) => {
        if (stderr.length < 1500) stderr += d.toString("utf8");
      });
      child.on("error", (err) => reject(err));
      child.on("close", (code) => {
        const html = Buffer.concat(chunks).toString("utf8");
        if (timedOut && !html.trim()) {
          reject(new Error(`render_js timed out after ${Math.round(clampedTimeoutMs / 1000)}s`));
          return;
        }
        resolve({
          html,
          code,
          truncatedBySize: truncatedBySize || timedOut,
          stderr,
        });
      });
    });

    if (!result.html.trim()) {
      throw new Error(`render_js produced empty DOM (exit=${result.code}): ${result.stderr.split("\n").slice(0, 3).join(" | ")}`);
    }
    return {
      html: result.html,
      truncatedBySize: result.truncatedBySize,
      blockedSubrequests: filterProxy.blockedHosts.length,
    };
  } finally {
    if (killTimer) clearTimeout(killTimer);
    if (hardKillTimer) clearTimeout(hardKillTimer);
    if (child && child.exitCode === null) killGroup(child, "SIGKILL");
    if (filterProxy) await filterProxy.close().catch(() => {});
    if (profileDir) await fsp.rm(profileDir, { recursive: true, force: true }).catch(() => {});
    activeRender = false;
    release();
  }
}
