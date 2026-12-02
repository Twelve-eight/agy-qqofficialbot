import crypto from "node:crypto";
import { validateMcpHttpRequest } from "./security.mjs";

/**
 * Create a crash-safe Streamable HTTP JSON-RPC 2.0 handler for local MCP requests (fixes M1 & M2).
 * - Validates Host (mandatory), Origin (when present), and constant-time Bearer token.
 * - Handles malformed JSON, JSON primitives (`null`, numbers, arrays), oversized payloads,
 *   and aborted streams (`ECONNRESET`) without throwing unhandled rejections.
 */
export function createMcpHttpHandler({
  allowedHosts,
  authToken = "",
  tools = [],
  handleToolCall,
  serverName = "qqbot",
  serverVersion = "1.2.0",
  maxBodyBytes = 1024 * 1024,
  authHint = "",
  authWarnIntervalMs = 60_000,
  logError = (...a) => console.error(...a),
  logWarn = (...a) => console.warn(...a),
} = {}) {
  let lastAuthWarnAt = 0;
  const safeEnd = (res, status, headers, body = "") => {
    try {
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(status, headers);
      res.end(body);
    } catch {}
  };

  const sendJson = (res, status, payload, extraHeaders = {}) => {
    safeEnd(res, status, { "Content-Type": "application/json", ...extraHeaders }, JSON.stringify(payload));
  };

  return (req, res) => {
    req.on("error", (err) => {
      logWarn(`[MCP REQ ERR] ${err?.code || err?.message || err}`);
      try {
        if (!res.writableEnded && !res.destroyed) res.destroy();
      } catch {}
    });
    res.on("error", (err) => {
      logWarn(`[MCP RES ERR] ${err?.code || err?.message || err}`);
    });

    void (async () => {
      try {
        const authCheck = validateMcpHttpRequest(req, { allowedHosts, authToken });
        if (!authCheck.ok) {
          if (authCheck.code === 401) {
            const now = Date.now();
            if (now - lastAuthWarnAt >= authWarnIntervalMs) {
              lastAuthWarnAt = now;
              const hint = authHint ? ` Hint: ${authHint}` : "";
              logWarn(
                `[MCP AUTH 401] Rejected ${req.method || "?"} ${String(req.url || "").split("?")[0]} (${authCheck.reason || authCheck.msg}).${hint}`
              );
            }
          }
          sendJson(res, authCheck.code, { error: authCheck.msg });
          return;
        }

        const urlPath = String(req.url || "").split("?")[0];
        if (urlPath !== "/mcp") {
          sendJson(res, 404, { error: "Not Found" });
          return;
        }

        if (req.method === "GET") {
          safeEnd(res, 405, { Allow: "POST, DELETE" });
          return;
        }

        if (req.method === "DELETE") {
          safeEnd(res, 200, {});
          return;
        }

        if (req.method !== "POST") {
          safeEnd(res, 405, { Allow: "POST, DELETE" });
          return;
        }

        const contentLength = Number(req.headers["content-length"] || 0);
        if (Number.isFinite(contentLength) && contentLength > maxBodyBytes) {
          sendJson(res, 413, { error: "Payload too large" }, { Connection: "close" });
          res.once("finish", () => {
            try {
              req.destroy();
            } catch {}
          });
          return;
        }

        const chunks = [];
        let totalBytes = 0;
        try {
          for await (const chunk of req) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            totalBytes += buf.length;
            if (totalBytes > maxBodyBytes) {
              sendJson(res, 413, { error: "Payload too large" }, { Connection: "close" });
              res.once("finish", () => {
                try {
                  req.destroy();
                } catch {}
              });
              return;
            }
            chunks.push(buf);
          }
        } catch (streamErr) {
          logWarn(`[MCP STREAM ERR] ${streamErr?.code || streamErr?.message || streamErr}`);
          if (!res.writableEnded && !res.destroyed) {
            sendJson(res, 400, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Request stream aborted" },
            });
          }
          return;
        }

        const body = Buffer.concat(chunks, totalBytes).toString("utf8");
        let msg;
        try {
          msg = JSON.parse(body);
        } catch {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
          return;
        }

        if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid Request: expected JSON-RPC object" },
          });
          return;
        }

        if (msg.jsonrpc !== undefined && msg.jsonrpc !== "2.0") {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: { code: -32600, message: "Invalid Request: jsonrpc must be 2.0" },
          });
          return;
        }

        if (typeof msg.method !== "string" || !msg.method.trim()) {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: { code: -32600, message: "Invalid Request: method must be a non-empty string" },
          });
          return;
        }

        if (msg.id === undefined || msg.id === null) {
          if (msg.method.startsWith("notifications/")) {
            safeEnd(res, 202, {});
            return;
          }
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid Request: missing id" },
          });
          return;
        }

        if (msg.method === "initialize") {
          const protocolVersion =
            typeof msg.params?.protocolVersion === "string" && msg.params.protocolVersion.trim()
              ? msg.params.protocolVersion.trim()
              : "2025-03-26";
          const sessionId = crypto.randomUUID();
          sendJson(
            res,
            200,
            {
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                protocolVersion,
                capabilities: { tools: { listChanged: false } },
                serverInfo: { name: serverName, version: serverVersion },
              },
            },
            { "Mcp-Session-Id": sessionId }
          );
          return;
        }

        if (msg.method === "ping") {
          sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, result: {} });
          return;
        }

        if (msg.method === "tools/list") {
          sendJson(res, 200, {
            jsonrpc: "2.0",
            id: msg.id,
            result: { tools },
          });
          return;
        }

        if (msg.method === "tools/call") {
          const toolName = typeof msg.params?.name === "string" ? msg.params.name : "";
          const toolArgs =
            msg.params?.arguments && typeof msg.params.arguments === "object" && !Array.isArray(msg.params.arguments)
              ? msg.params.arguments
              : {};
          if (!toolName) {
            sendJson(res, 400, {
              jsonrpc: "2.0",
              id: msg.id,
              error: { code: -32602, message: "Invalid params: missing tool name" },
            });
            return;
          }
          try {
            const resultObj = await handleToolCall(toolName, toolArgs);
            sendJson(res, 200, {
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                content: [{ type: "text", text: JSON.stringify(resultObj) }],
                isError: false,
              },
            });
          } catch (toolErr) {
            logWarn(`[MCP TOOL ERR] ${toolName}:`, toolErr?.message || toolErr);
            sendJson(res, 200, {
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({ ok: false, error: String(toolErr?.message || toolErr) }),
                  },
                ],
                isError: true,
              },
            });
          }
          return;
        }

        sendJson(res, 200, {
          jsonrpc: "2.0",
          id: msg.id,
          error: { code: -32601, message: `Method not found: ${msg.method}` },
        });
      } catch (err) {
        logError("[MCP SERVER ERR]", err?.stack || err);
        sendJson(res, 500, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32603, message: String(err?.message || err) },
        });
      }
    })();
  };
}
