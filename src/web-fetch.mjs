import { spawn } from "node:child_process";
import net from "node:net";
import {
  assertSafePublicUrl,
  buildCurlProxyConfig,
  buildSafeChildEnv,
  resolveAndValidatePublicUrl,
} from "./security.mjs";
import { findChromiumBinary, renderUrlWithChromium } from "./web-fetch-js.mjs";

const WEB_FETCH_MAX_BYTES = 3 * 1024 * 1024;
const WEB_FETCH_MAX_SPILL_CHARS = 200000;
const WEB_FETCH_MAX_REDIRECTS = 5;
const WEB_FETCH_TIMEOUT_SEC = 18;
const WEB_FETCH_TOTAL_TIMEOUT_SEC = 30;
const WEB_FETCH_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const GITHUB_RESERVED_OWNERS = new Set([
  "about",
  "account",
  "collections",
  "contact",
  "customer-stories",
  "enterprise",
  "events",
  "explore",
  "features",
  "issues",
  "login",
  "marketplace",
  "new",
  "notifications",
  "orgs",
  "pricing",
  "pulls",
  "search",
  "security",
  "settings",
  "signup",
  "sponsors",
  "team",
  "topics",
  "trending",
  "users",
]);

function looksBinaryBuffer(buf) {
  const sample = buf.subarray(0, Math.min(buf.length, 512));
  if (sample.length === 0) return false;
  let ctrl = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b === 0) return true;
    if (b < 7 || (b > 14 && b < 32)) ctrl++;
  }
  return ctrl / sample.length > 0.15;
}

function decodeHtmlEntities(str) {
  return str
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    });
}

export function extractReadableTextFromHtml(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1].replace(/\s+/g, " ").trim()) : "";
  const descMatch =
    html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i) ||
    html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i);
  const description = descMatch ? decodeHtmlEntities(descMatch[1].replace(/\s+/g, " ").trim()) : "";

  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|svg|template|iframe)[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(
      /<\/?(p|div|section|article|main|header|footer|aside|li|ul|ol|tr|table|h[1-6]|pre|blockquote|br|hr)[^>]*>/gi,
      "\n"
    )
    .replace(/<[^>]+>/g, " ");

  const text = decodeHtmlEntities(cleaned)
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { title, description, text };
}

export function createWebFetcher({ proxy = "", baseEnv = process.env, extraEnvAllow = [] } = {}) {
  const curlProxyConfig = proxy ? buildCurlProxyConfig(proxy) : "";

  function curlFetchRawOnce(url, { accept = "*/*", extraHeaders = [], resolveEntry = "", maxTimeSec = WEB_FETCH_TIMEOUT_SEC } = {}) {
    return new Promise((resolve, reject) => {
      const hopMaxSec = Math.max(1, Math.min(WEB_FETCH_TIMEOUT_SEC, Math.ceil(Number(maxTimeSec) || WEB_FETCH_TIMEOUT_SEC)));
      const connectTimeoutSec = Math.min(8, hopMaxSec);
      const metaMarker = "\n__WF_META_8f3a__";
      // `-q` must be first to disable ~/.curlrc (fixes minor #9)
      const args = [
        "-q",
        "-sS",
        "-g",
        "--compressed",
        "--connect-timeout",
        String(connectTimeoutSec),
        "--max-time",
        String(hopMaxSec),
        "--max-filesize",
        String(WEB_FETCH_MAX_BYTES),
        "--max-redirs",
        "0",
        "--proto",
        "=http,https",
        "-A",
        WEB_FETCH_UA,
        "-H",
        `Accept: ${accept}`,
        "-H",
        "Accept-Language: zh-CN,zh;q=0.9,en;q=0.8",
        "-w",
        `${metaMarker}%{http_code}\t%{content_type}\t%{redirect_url}`,
      ];
      for (const h of extraHeaders) {
        args.push("-H", h);
      }
      if (curlProxyConfig) {
        // Feed proxy via stdin (`--config -`) so proxy credentials never appear in argv / ps (fixes minor #9)
        args.push("--config", "-");
      } else if (resolveEntry) {
        args.push("--resolve", resolveEntry);
      }
      args.push("--", url);

      const env = buildSafeChildEnv(baseEnv, { includeProxy: false, extraAllow: extraEnvAllow });
      const child = spawn("curl", args, {
        stdio: [curlProxyConfig ? "pipe" : "ignore", "pipe", "pipe"],
        env,
        windowsHide: true,
      });

      if (curlProxyConfig && child.stdin) {
        child.stdin.on("error", () => {});
        child.stdin.end(curlProxyConfig, "utf8");
      }

      const chunks = [];
      let totalBytes = 0;
      let truncatedBySize = false;
      let stderr = "";

      child.stdout.on("data", (chunk) => {
        if (totalBytes < WEB_FETCH_MAX_BYTES + 4096) {
          chunks.push(chunk);
          totalBytes += chunk.length;
        } else if (!truncatedBySize) {
          truncatedBySize = true;
          child.kill("SIGTERM");
        }
      });
      child.stderr.on("data", (d) => {
        if (stderr.length < 2000) stderr += d.toString("utf8");
      });
      child.on("error", (err) => reject(err));
      child.on("close", (code) => {
        const buf = Buffer.concat(chunks);
        if (truncatedBySize || code === 63) {
          const sliced = buf.subarray(0, WEB_FETCH_MAX_BYTES);
          return resolve({
            status: 0,
            contentType: looksBinaryBuffer(sliced) ? "application/octet-stream" : "text/plain",
            redirectUrl: "",
            bodyBuf: sliced,
            truncatedBySize: true,
          });
        }
        const markerBuf = Buffer.from(metaMarker, "utf8");
        const idx = buf.lastIndexOf(markerBuf);
        if (code !== 0 || idx === -1) {
          return reject(new Error(`curl failed (exit ${code}): ${stderr.trim() || "network error"}`));
        }
        const bodyBuf = buf.subarray(0, idx);
        const metaStr = buf.subarray(idx + markerBuf.length).toString("utf8");
        const [statusStr = "0", contentType = "", redirectUrl = ""] = metaStr.split("\t");
        resolve({
          status: Number(statusStr) || 0,
          contentType: contentType.trim(),
          redirectUrl: redirectUrl.trim(),
          bodyBuf,
          truncatedBySize: false,
        });
      });
    });
  }

  async function fetchUrlSafe(rawUrl, opts = {}) {
    const totalTimeoutMs = Math.max(
      1000,
      Number(opts.totalTimeoutMs) || WEB_FETCH_TOTAL_TIMEOUT_SEC * 1000
    );
    const deadline = Date.now() + totalTimeoutMs;
    let current = await resolveAndValidatePublicUrl(rawUrl);
    for (let hop = 0; hop <= WEB_FETCH_MAX_REDIRECTS; hop++) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new Error(`web_fetch exceeded total timeout of ${Math.round(totalTimeoutMs / 1000)}s`);
      }
      const pinnedList = (
        Array.isArray(current.records) && current.records.length > 0
          ? current.records.map((r) => r.address)
          : [current.pinnedIp]
      ).map((ip) => (ip.includes(":") ? `[${ip}]` : ip));
      const resolveEntry =
        !curlProxyConfig && !net.isIP(current.host)
          ? `${current.host}:${current.port}:${pinnedList.join(",")}`
          : "";
      const res = await curlFetchRawOnce(current.url, {
        ...opts,
        resolveEntry,
        maxTimeSec: Math.min(WEB_FETCH_TIMEOUT_SEC, Math.max(1, Math.ceil(remainingMs / 1000))),
      });
      if (res.status >= 300 && res.status < 400 && res.redirectUrl) {
        if (hop === WEB_FETCH_MAX_REDIRECTS) {
          throw new Error(`Too many redirects (>${WEB_FETCH_MAX_REDIRECTS})`);
        }
        if (deadline - Date.now() <= 0) {
          throw new Error(`web_fetch exceeded total timeout of ${Math.round(totalTimeoutMs / 1000)}s`);
        }
        const nextUrl = new URL(res.redirectUrl, current.url).toString();
        current = await resolveAndValidatePublicUrl(nextUrl);
        continue;
      }
      return { ...res, finalUrl: current.url };
    }
    throw new Error("Redirect loop");
  }

  async function tryFetchGithubSmart(safeUrl, maxChars) {
    const parsed = new URL(safeUrl);
    if (parsed.hostname.toLowerCase() !== "github.com") return null;
    const segs = parsed.pathname.split("/").filter(Boolean);
    if (segs.length < 2) return null;
    const [owner, rawRepo] = segs;
    const repo = rawRepo.replace(/\.git$/i, "");
    if (GITHUB_RESERVED_OWNERS.has(owner.toLowerCase())) return null;

    if (segs.length >= 5 && segs[2] === "blob") {
      const ref = segs[3];
      const filePath = segs.slice(4).join("/");
      const rawFileUrl = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(ref)}/${filePath}`;
      try {
        const res = await fetchUrlSafe(rawFileUrl, { accept: "text/plain, */*" });
        if (res.status >= 200 && res.status < 300) {
          const fullText = res.bodyBuf.toString("utf8");
          const truncated = fullText.length > maxChars;
          return {
            ok: true,
            mode: "github_raw_file",
            final_url: res.finalUrl,
            status: res.status,
            content_type: res.contentType || "text/plain",
            total_chars: fullText.length,
            truncated,
            content: truncated ? fullText.slice(0, maxChars) + "\n...[truncated]" : fullText,
            ...(fullText.length > maxChars ? { spill_full_content: fullText.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
          };
        }
      } catch {}
      return null;
    }

    if (segs.length === 2 || (segs.length >= 4 && segs[2] === "tree")) {
      const ref = segs.length >= 4 ? segs[3] : "";
      const subpath = segs.length >= 5 ? segs.slice(4).join("/") : "";
      const ghHeaders = ["X-GitHub-Api-Version: 2022-11-28"];
      const apiBase = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
      const refQuery = ref ? `?ref=${encodeURIComponent(ref)}` : "";
      const contentsUrl = subpath ? `${apiBase}/contents/${subpath}${refQuery}` : `${apiBase}/contents${refQuery}`;
      const readmeUrl = `${apiBase}/readme${refQuery}`;

      try {
        const [repoRes, contentsRes, readmeRes] = await Promise.all([
          fetchUrlSafe(apiBase, { accept: "application/vnd.github+json", extraHeaders: ghHeaders }),
          fetchUrlSafe(contentsUrl, { accept: "application/vnd.github+json", extraHeaders: ghHeaders }).catch(() => null),
          fetchUrlSafe(readmeUrl, { accept: "application/vnd.github.raw+json", extraHeaders: ghHeaders }).catch(() => null),
        ]);
        if (repoRes.status < 200 || repoRes.status >= 300) return null;
        const meta = JSON.parse(repoRes.bodyBuf.toString("utf8"));
        const lines = [
          `# GitHub Repository: ${meta.full_name || `${owner}/${repo}`}`,
          meta.description ? `Description: ${meta.description}` : "",
          `Language: ${meta.language || "N/A"} | Stars: ${meta.stargazers_count ?? 0} | Forks: ${meta.forks_count ?? 0} | Default Branch: ${meta.default_branch || "main"}`,
          meta.license?.spdx_id ? `License: ${meta.license.spdx_id}` : "",
          Array.isArray(meta.topics) && meta.topics.length > 0 ? `Topics: ${meta.topics.join(", ")}` : "",
          meta.homepage ? `Homepage: ${meta.homepage}` : "",
          meta.pushed_at ? `Last Pushed: ${meta.pushed_at}` : "",
        ].filter(Boolean);

        if (contentsRes && contentsRes.status >= 200 && contentsRes.status < 300) {
          try {
            const items = JSON.parse(contentsRes.bodyBuf.toString("utf8"));
            if (Array.isArray(items) && items.length > 0) {
              lines.push("", `## Files (${subpath || "/"}):`);
              for (const it of items.slice(0, 40)) {
                lines.push(`- [${it.type === "dir" ? "dir" : "file"}] ${it.name}${it.size ? ` (${it.size} B)` : ""}`);
              }
              if (items.length > 40) lines.push(`... (${items.length - 40} more entries)`);
            }
          } catch {}
        }

        if (readmeRes && readmeRes.status >= 200 && readmeRes.status < 300) {
          const readmeText = readmeRes.bodyBuf.toString("utf8").trim();
          if (readmeText) {
            lines.push("", "## README:", readmeText);
          }
        }

        const fullText = lines.join("\n");
        const truncated = fullText.length > maxChars;
        return {
          ok: true,
          mode: "github_repo_api",
          final_url: safeUrl,
          status: repoRes.status,
          content_type: "text/markdown",
          total_chars: fullText.length,
          truncated,
          content: truncated ? fullText.slice(0, maxChars) + "\n...[truncated]" : fullText,
          ...(fullText.length > maxChars ? { spill_full_content: fullText.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
        };
      } catch {
        return null;
      }
    }

    return null;
  }

  return async function handleWebFetch({ url, max_chars, raw, render_js, wait_ms }) {
    const safeUrl = assertSafePublicUrl(url);
    const maxChars = Math.max(1000, Math.min(24000, Number(max_chars) || 12000));
    const useRaw = Boolean(raw);

    if (render_js) {
      if (!findChromiumBinary()) {
        return {
          ok: false,
          mode: "js_rendered_html",
          final_url: safeUrl,
          error: "Headless Chromium is not installed on this host.",
        };
      }
      const rendered = await renderUrlWithChromium(safeUrl, {
        proxy,
        baseEnv,
        extraEnvAllow,
        waitMs: wait_ms,
        maxBytes: WEB_FETCH_MAX_BYTES,
      });
      const exitCode = rendered.exitCode;
      const detectError = (html, title = "") => {
        const httpErrMatch =
          String(html || "").match(/class=["']error-code["'][^>]*>\s*(?:HTTP ERROR\s+(\d{3})|(ERR_[A-Z_]+))/i) ||
          String(html || "").match(/\bHTTP ERROR\s+(\d{3})\b/i);
        const httpCode = httpErrMatch?.[1] ? Number(httpErrMatch[1]) : null;
        const netErr = httpErrMatch?.[2] || "";
        const isChromiumErrPage =
          Boolean(httpCode && httpCode >= 400) ||
          Boolean(netErr) ||
          /id=["']main-frame-error["']/i.test(String(html || ""));
        if (isChromiumErrPage) {
          return {
            failed: true,
            status: httpCode || null,
            error: httpCode ? `Chromium HTTP error ${httpCode}` : `Chromium error page (${netErr || title || "unknown"})`,
          };
        }
        if (exitCode !== null && exitCode !== undefined && exitCode !== 0 && !rendered.truncatedBySize) {
          return {
            failed: true,
            status: null,
            error: `Chromium exited with code ${exitCode}${rendered.stderrSnippet ? `: ${rendered.stderrSnippet}` : ""}`,
          };
        }
        return { failed: false, status: null, error: "" };
      };
      if (useRaw) {
        const errInfo = detectError(rendered.html);
        const truncated = rendered.html.length > maxChars;
        return {
          ok: !errInfo.failed,
          mode: "js_rendered_raw",
          final_url: safeUrl,
          status: errInfo.status,
          ...(errInfo.status === null ? { status_note: "unavailable_in_dump_dom" } : {}),
          ...(errInfo.failed ? { error: errInfo.error } : {}),
          content_type: "text/html",
          total_chars: rendered.html.length,
          truncated,
          truncated_by_size: rendered.truncatedBySize,
          blocked_subrequests: rendered.blockedSubrequests,
          content: truncated ? rendered.html.slice(0, maxChars) + "\n...[truncated]" : rendered.html,
          ...(rendered.html.length > maxChars ? { spill_full_content: rendered.html.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
        };
      }
      const { title, description, text } = extractReadableTextFromHtml(rendered.html);
      const errInfo = detectError(rendered.html, title);
      const headerParts = [];
      if (title) headerParts.push(`Title: ${title}`);
      if (description) headerParts.push(`Description: ${description}`);
      const combined = headerParts.length > 0 ? `${headerParts.join("\n")}\n\n${text}` : text;
      const truncated = combined.length > maxChars;
      return {
        ok: !errInfo.failed,
        mode: "js_rendered_html",
        final_url: safeUrl,
        status: errInfo.status,
        ...(errInfo.status === null ? { status_note: "unavailable_in_dump_dom" } : {}),
        ...(errInfo.failed ? { error: errInfo.error } : {}),
        content_type: "text/html",
        title,
        total_chars: combined.length,
        truncated,
        truncated_by_size: rendered.truncatedBySize,
        blocked_subrequests: rendered.blockedSubrequests,
        content: truncated ? combined.slice(0, maxChars) + "\n...[truncated]" : combined,
        ...(combined.length > maxChars ? { spill_full_content: combined.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
      };
    }

    if (!useRaw) {
      const ghResult = await tryFetchGithubSmart(safeUrl, maxChars);
      if (ghResult) return ghResult;
    }

    const res = await fetchUrlSafe(safeUrl, {
      accept: "text/html,application/xhtml+xml,application/json,text/plain,text/markdown,*/*;q=0.8",
    });
    const ct = (res.contentType || "").toLowerCase();

    const hasNullByte = !ct && res.bodyBuf.subarray(0, 512).includes(0);
    const isTextLike =
      !hasNullByte &&
      (!ct ||
        ct.startsWith("text/") ||
        ct.includes("json") ||
        ct.includes("xml") ||
        ct.includes("javascript") ||
        ct.includes("ecmascript") ||
        ct.includes("yaml") ||
        ct.includes("markdown") ||
        ct.includes("x-www-form-urlencoded"));

    if (!isTextLike) {
      return {
        ok: !res.truncatedBySize && res.status >= 200 && res.status < 400,
        mode: "binary_metadata",
        final_url: res.finalUrl,
        status: res.status,
        content_type: res.contentType || "application/octet-stream",
        bytes: res.bodyBuf.length,
        truncated_by_size: res.truncatedBySize,
        note: "Binary/non-text response cannot be rendered as text by web_fetch.",
      };
    }

    const rawText = res.bodyBuf.toString("utf8");
    const looksHtml =
      ct.includes("text/html") ||
      ct.includes("application/xhtml+xml") ||
      /^\s*(<!doctype\s+html|<html[\s>])/i.test(rawText);

    if (looksHtml && !useRaw) {
      const { title, description, text } = extractReadableTextFromHtml(rawText);
      const headerParts = [];
      if (title) headerParts.push(`Title: ${title}`);
      if (description) headerParts.push(`Description: ${description}`);
      const combined = headerParts.length > 0 ? `${headerParts.join("\n")}\n\n${text}` : text;
      const truncated = combined.length > maxChars;
      return {
        ok: res.status >= 200 && res.status < 400,
        mode: "html_text",
        final_url: res.finalUrl,
        status: res.status,
        content_type: res.contentType,
        title,
        total_chars: combined.length,
        truncated,
        truncated_by_size: res.truncatedBySize,
        content: truncated ? combined.slice(0, maxChars) + "\n...[truncated]" : combined,
        ...(combined.length > maxChars ? { spill_full_content: combined.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
      };
    }

    const truncated = rawText.length > maxChars;
    return {
      ok: res.status >= 200 && res.status < 400,
      mode: "raw_text",
      final_url: res.finalUrl,
      status: res.status,
      content_type: res.contentType,
      total_chars: rawText.length,
      truncated,
      truncated_by_size: res.truncatedBySize,
      content: truncated ? rawText.slice(0, maxChars) + "\n...[truncated]" : rawText,
      ...(rawText.length > maxChars ? { spill_full_content: rawText.slice(0, WEB_FETCH_MAX_SPILL_CHARS) } : {}),
    };
  };
}
