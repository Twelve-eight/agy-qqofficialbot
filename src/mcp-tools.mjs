import fsp from "node:fs/promises";
import path from "node:path";
import { formatCardHistoryNote, formatCardText } from "./plugins/sts-meme/responder.mjs";
import {
  buildSafeInlineKeyboard,
  chunkTextSafe,
  detectAudioExtByMagic,
  detectImageExtByMagic,
  detectVideoExtByMagic,
  isSafeMessageId,
  isSafeOpenId,
  redactIdForLog,
  resolveAndValidatePublicUrl,
  sanitizeQqPlainText,
  sanitizeUrlForLog,
} from "./security.mjs";

export function buildMcpToolsSchema({
  inboxDir,
  stickersDir,
  generatedDir,
  memoryMaxChars,
  imageApiModel,
  allowedImageSizes,
  sessionScope,
  allowBrainImages = false,
}) {
  const memDesc =
    sessionScope === "channel"
      ? `Replace this channel's bridge-managed long-term memory stored outside the workspace (max ${memoryMaxChars} chars). Requires active non-digest turn_id. Automatically creates a .bak backup and guards against accidental >50% truncation unless confirm_shrink=true.`
      : `Replace the bridge-managed global long-term memory stored outside the workspace (max ${memoryMaxChars} chars). Requires active non-digest turn_id. Automatically creates a .bak backup and guards against accidental >50% truncation unless confirm_shrink=true.`;
  const brainHint = allowBrainImages ? " (or antigravity-cli/brain when enabled)" : "";

  return [
    {
      name: "qq_send_text",
      description:
        "Send a text (or native Markdown when enabled) reply to a QQ chat in the current turn, optionally with safe command/callback inline keyboard buttons. Call ONLY when you genuinely decide to speak; omit calling any send tool to stay silent.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id provided in the current turn file." },
          text: { type: "string", description: "Concise reply text to send to QQ (avoid wide Markdown tables)." },
          chat: {
            type: "string",
            description: "Target channel key (e.g. group:... or c2c:...) authorized in this turn.",
          },
          reply_index: {
            type: "integer",
            description: "Optional 1-based index within that channel's direct-@ list.",
            minimum: 1,
          },
          markdown: {
            type: "boolean",
            description: "Optional: request native QQ Markdown (msg_type=2) when QQ_MARKDOWN_SUPPORT=1; falls back to plain text if unsupported.",
          },
          buttons: {
            type: "array",
            description:
              "Optional safe inline keyboard buttons (array of button objects or rows of button objects; max 5x5). Each button supports { label, visited_label?, style?: 0|1, action_type?: 'command'|'callback', command?, callback_data?, enter? }. URL buttons are disabled.",
          },
        },
        required: ["turn_id", "text"],
      },
    },
    {
      name: "qq_send_image",
      description:
        `Upload and send a verified image (magic-byte checked jpg/png/gif/webp) from the active workspace${brainHint} or a public HTTPS URL.`,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          reply_index: { type: "integer", description: "Optional 1-based index within that channel's direct-@ list.", minimum: 1 },
          local_path: { type: "string", description: "Path to a local image file (mutually exclusive with url)." },
          url: { type: "string", description: "Public HTTPS image URL (mutually exclusive with local_path)." },
          caption: { type: "string", description: "Optional short caption text." },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_send_voice",
      description:
        "Upload and send a verified QQ-native voice/audio message (magic-byte checked silk/amr/wav/mp3; uploaded as-is without transcoding) from the active workspace or a public HTTPS URL.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          reply_index: { type: "integer", description: "Optional 1-based index within that channel's direct-@ list.", minimum: 1 },
          local_path: { type: "string", description: "Path to a local audio file (mutually exclusive with url)." },
          url: { type: "string", description: "Public HTTPS audio URL (mutually exclusive with local_path)." },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_send_video",
      description:
        "Upload and send a verified video message (magic-byte checked mp4/mov/webm/avi/flv) from the active workspace or a public HTTPS URL.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          reply_index: { type: "integer", description: "Optional 1-based index within that channel's direct-@ list.", minimum: 1 },
          local_path: { type: "string", description: "Path to a local video file (mutually exclusive with url)." },
          url: { type: "string", description: "Public HTTPS video URL (mutually exclusive with local_path)." },
          caption: { type: "string", description: "Optional short caption text." },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_generate_image",
      description:
        `Generate an image via an optional OpenAI-compatible /v1/images/generations endpoint (default model: ${imageApiModel}; allowed sizes: ${[...allowedImageSizes].join(", ")}) and save to ${generatedDir}. Subject to per-turn and daily generation caps.`,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          prompt: { type: "string", description: "Detailed image generation prompt." },
          model: { type: "string", description: `Optional allowlisted image model (default: ${imageApiModel}).` },
          size: { type: "string", description: `Optional allowlisted size (default: 1024x1024).` },
          send_to_qq: { type: "boolean", description: "If true, upload and send the generated image to QQ." },
          chat: { type: "string", description: "Optional target channel key when send_to_qq=true." },
          caption: { type: "string", description: "Optional short caption when send_to_qq=true." },
        },
        required: ["turn_id", "prompt"],
      },
    },
    {
      name: "qq_send_file",
      description:
        `Upload and send a file from the active workspace (or a public HTTPS URL) to a QQ chat authorized in the current turn.`,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          reply_index: { type: "integer", description: "Optional 1-based index within that channel's direct-@ list.", minimum: 1 },
          local_path: { type: "string", description: "Path to a local file (mutually exclusive with url)." },
          url: { type: "string", description: "Public HTTPS file URL (mutually exclusive with local_path)." },
          file_name: { type: "string", description: "Optional display file name." },
          caption: { type: "string", description: "Optional short caption text." },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_recall_message",
      description: "Recall (delete) a message previously sent by the bot in an authorized channel of this turn.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          message_id: { type: "string", description: "The message ID returned by a previous qq_send_* call." },
        },
        required: ["turn_id", "message_id"],
      },
    },
    {
      name: "qq_get_recent_messages",
      description:
        "Read recent messages recorded in an authorized QQ chat from the current turn (cross-chat reads are denied unless explicitly allowlisted).",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional channel key authorized in this turn (defaults to current chat)." },
          limit: {
            type: "integer",
            description: "Number of recent messages to return (1-30, default 12).",
            minimum: 1,
            maximum: 30,
          },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_send_typing",
      description: "Send a typing indicator in C2C private chat (no-op in group chats).",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          chat: { type: "string", description: "Optional target channel key." },
          duration_sec: { type: "integer", description: "Duration in seconds (1-60, default 15).", minimum: 1, maximum: 60 },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "qq_send_wakeup",
      description:
        "Send a C2C proactive wakeup/recall message (is_wakeup=true) to a user_openid within the 30-day window. Disabled by default (requires ALLOW_C2C_WAKEUP=1, verified OWNER turn, and daily cap).",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          user_openid: { type: "string", description: "Target C2C user_openid." },
          text: { type: "string", description: "Concise wakeup/recall message text." },
        },
        required: ["turn_id", "user_openid", "text"],
      },
    },
    {
      name: "qq_save_sticker",
      description:
        `Save a compliant meme/sticker image from ${inboxDir} into the persistent sticker vault (${stickersDir}) with a label and tags. Requires active turn_id.`,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          local_path: { type: "string", description: "Path to an image file inside the active workspace." },
          label: { type: "string", description: "Short description of what the sticker expresses." },
          tags: { type: "array", items: { type: "string" }, description: "Optional keywords/moods." },
        },
        required: ["turn_id", "local_path", "label"],
      },
    },
    {
      name: "qq_list_stickers",
      description: `Search or list collected stickers from ${stickersDir}. Requires active turn_id.`,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          query: { type: "string", description: "Optional keyword to filter by label/tags." },
          limit: { type: "integer", description: "Max stickers to return (1-50, default 20).", minimum: 1, maximum: 50 },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "mw",
      description: memDesc,
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          content: { type: "string", description: `Complete new memory.md markdown content (max ${memoryMaxChars} chars).` },
          confirm_shrink: {
            type: "boolean",
            description: "Set true only when intentionally shrinking existing memory.md by more than 50%.",
          },
        },
        required: ["turn_id", "content"],
      },
    },
    {
      name: "web_fetch",
      description:
        "Fetch and read a public HTTP/HTTPS URL with per-hop DNS SSRF validation, HTML cleaning, and GitHub repo/file extraction. Requires active turn_id.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          url: { type: "string", description: "Public http:// or https:// URL to fetch." },
          max_chars: { type: "integer", description: "Max extracted text chars (1000-24000, default 12000).", minimum: 1000, maximum: 24000 },
          raw: { type: "boolean", description: "If true, skip HTML cleaning and GitHub smart extraction." },
        },
        required: ["turn_id", "url"],
      },
    },
    {
      name: "sts_search_cards",
      description:
        "Search Slay the Spire (StS1 & StS2) cards by Chinese/English name, alias, character (e.g. 愚者/铁甲战士), or effect text. Use before sts_send_card when picking a fitting card meme by topic or checking historical patch versions.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          query: { type: "string", description: "Card name, alias, character, or effect keyword to search (empty lists stats & versions)." },
          game: { type: "string", enum: ["all", "sts1", "sts2"], description: "Optional game filter (default: all, prefers latest sts2)." },
          version: { type: "string", description: "Optional historical StS2 version tag such as v0.113.1 (default: latest)." },
          limit: { type: "integer", description: "Max results to return (1-20, default 10).", minimum: 1, maximum: 20 },
        },
        required: ["turn_id"],
      },
    },
    {
      name: "sts_send_card",
      description:
        "Send a Slay the Spire (StS1/StS2) card image directly to the QQ chat in one call — just like sending a sticker. Accepts Chinese name, English name, alias, or uid. Omit caption to send a pure card image.",
      inputSchema: {
        type: "object",
        properties: {
          turn_id: { type: "string", description: "The turn_id for the current turn." },
          card: { type: "string", description: "Card name (e.g. '偏差认知', '万事无忧', 'Biased Cognition'), alias, or uid." },
          game: { type: "string", enum: ["sts1", "sts2"], description: "Optional game override when a card exists in both StS1 and StS2 (default: sts2)." },
          version: { type: "string", description: "Optional historical StS2 version tag such as v0.113.1 (default: latest)." },
          chat: { type: "string", description: "Optional target channel key authorized in this turn." },
          reply_index: { type: "integer", description: "Optional 1-based index within that channel's direct-@ list.", minimum: 1 },
          caption: { type: "string", description: "Optional short text caption; omit to send only the card image." },
        },
        required: ["turn_id", "card"],
      },
    },
  ];
}

function isNonFallbackApiError(err) {
  if (!err) return false;
  const hasHttpStatus = err.httpStatus !== undefined || err.status !== undefined;
  const status = Number(err.httpStatus ?? err.status ?? -1);
  const biz = Number(err.bizCode ?? err.code ?? err.err_code ?? 0);
  // Short-circuit fallback on rate-limit (429 / 50002 / 100001), network/timeout (httpStatus === 0), or 5xx
  if (status === 429 || (hasHttpStatus && status === 0) || status >= 500 || biz === 50002 || biz === 100001) {
    return true;
  }
  // Strip bracketed API path `[...]` (which may embed arbitrary 32-char OpenIDs containing "429"/"50002")
  const rawMsg =
    typeof err.bizMessage === "string" && err.bizMessage.trim()
      ? err.bizMessage
      : String(err.message || err).replace(/\[[^\]]*\]/g, " ");
  if (hasHttpStatus && status >= 400 && status < 500) {
    return /rate.?limit|too many requests|frequency|freq\s*limit|限流|频繁|timed?\s*out|abort|ECONNRESET|ETIMEDOUT/i.test(
      rawMsg
    );
  }
  return /\b(?:429|50002|100001)\b|rate.?limit|too many requests|frequency|freq\s*limit|限流|频繁|timed?\s*out|abort|ECONNRESET|ETIMEDOUT/i.test(
    rawMsg
  );
}

/**
 * Create the authorized MCP tool call dispatcher (fixes B2, S3, M1, M2, M3, M5, M7, M9).
 * Every tool requires a valid active `turn_id` and must pass per-turn capability whitelist (`turn.allowedTools`).
 */
export function createMcpToolDispatcher({
  botName,
  activeTurns,
  bot,
  historyMap,
  crossChatReadAllow = new Map(),
  memoryWritePolicy = "all",
  allowBrainImages = false,
  maxReplyChars = 1800,
  maxTextChunks = 3,
  sanitizeText = false,
  markdownSupport = false,
  allowC2cWakeup = false,
  blockedOpenIds = new Set(),
  checkAndRecordDailyWakeup = () => ({ allowed: true }),
  maxSendsPerTurn = 5,
  maxImageGenPerTurn = 1,
  validateImageGenArgs = null,
  checkAndRecordDailyImageGen = () => ({ allowed: true }),
  checkAndRecordSend,
  isBotSentMessageInChannel = null,
  resolveWorkspaceFile,
  writeMemoryFile,
  saveStickerFromFile,
  listStickers,
  markStickerUsed,
  handleWebFetch,
  generateExternalImage,
  extractRefIdxFromSendResp,
  recordRefEntry,
  appendHistory,
  stsMemePlugin = null,
  validateRemoteUrl = (u) => resolveAndValidatePublicUrl(u, { httpsOnly: true }),
  log = (...a) => console.log(...a),
  logWarn = (...a) => console.warn(...a),
}) {
  function getActiveTurn(turnId) {
    if (typeof turnId !== "string" || !turnId.trim()) {
      throw new Error("Missing required parameter: turn_id");
    }
    const turn = activeTurns.get(turnId.trim());
    if (!turn) {
      throw new Error("Invalid or expired turn_id (only active incoming QQ turns can call MCP tools)");
    }
    return turn;
  }

  function resolveChannelFromTurn(turn, chatArg, { allowCrossRead = false } = {}) {
    const key = typeof chatArg === "string" && chatArg.trim() ? chatArg.trim() : turn.defaultChatKey;
    if (key === "all") {
      throw new Error('Channel "all" is disabled for cross-channel isolation');
    }
    const ch = turn.channels.get(key);
    if (ch) return { chatKey: key, ch, crossRead: false };
    if (allowCrossRead && crossChatReadAllow instanceof Map) {
      for (const activeKey of turn.channels.keys()) {
        const allowedTargets = crossChatReadAllow.get(activeKey);
        if (allowedTargets && allowedTargets.has(key)) {
          return { chatKey: key, ch: null, crossRead: true };
        }
      }
    }
    const avail = [...turn.channels.keys()].join(", ");
    throw new Error(`Channel "${key}" is not authorized in this turn. Active channels: ${avail}`);
  }

  function pickReplyTarget(ch, replyIndex) {
    if (
      Number.isInteger(replyIndex) &&
      replyIndex >= 1 &&
      Array.isArray(ch.batchTargets) &&
      replyIndex <= ch.batchTargets.length
    ) {
      return ch.batchTargets[replyIndex - 1];
    }
    return ch.replyTarget;
  }

  function formatOutboundText(raw, limit = 0, { preserveMarkdown = false } = {}) {
    const trimmed = typeof raw === "string" ? raw.trim() : "";
    if (!trimmed) return "";
    const cleaned = sanitizeText ? sanitizeQqPlainText(trimmed, { preserveMarkdown }).trim() : trimmed;
    if (!cleaned) return "";
    return limit > 0 ? chunkTextSafe(cleaned, limit)[0] || "" : cleaned;
  }

  return async function handleMcpToolCall(name, args = {}) {
    const turn = getActiveTurn(args.turn_id);

    // Enforce explicit per-turn tool capability whitelist (fixes M3: digest/memory-save turns cannot call web_fetch/stickers)
    if (turn.allowedTools instanceof Set && !turn.allowedTools.has(name)) {
      throw new Error(`Tool "${name}" is disabled in "${turn.mode || "restricted"}" turns`);
    }

    if (name === "mw") {
      if (!turn.allowMemoryWrite) {
        throw new Error("Updating memory.md is disabled during silent background digest turns");
      }
      if (memoryWritePolicy === "owner" && !turn.isSystemMemoryTurn && !turn.hasOwner) {
        throw new Error("MEMORY_WRITE_POLICY=owner: only owner-participated or system memory-save turns may update memory.md");
      }
      const result = await writeMemoryFile({
        chatKey: turn.defaultChatKey,
        memoryFile: turn.memoryFile,
        content: args.content,
        confirmShrink: Boolean(args.confirm_shrink),
        sourceLabel: turn.isSystemMemoryTurn ? `system:${turn.defaultChatKey}` : turn.defaultChatKey,
      });
      log(`[MCP] mw updated memory (${turn.defaultChatKey}) chars=${result.chars}`);
      return result;
    }

    if (name === "qq_save_sticker") {
      const result = await saveStickerFromFile({
        chatKey: turn.defaultChatKey,
        localPath: args.local_path,
        label: args.label,
        tags: args.tags,
        workspaceDir: turn.workspaceDir,
        stickersDir: turn.stickersDir,
      });
      log(
        `[MCP] qq_save_sticker id=${result.sticker.id} dedup=${result.deduplicated} label=${result.sticker.label}`
      );
      return result;
    }

    if (name === "qq_list_stickers") {
      return listStickers({ chatKey: turn.defaultChatKey, query: args.query, limit: args.limit });
    }

    if (name === "sts_search_cards") {
      if (!stsMemePlugin?.enabled) {
        return { ok: false, error: "STS meme plugin is disabled (set STS_MEME_ENABLED=1)." };
      }
      return stsMemePlugin.searchCardsForMcp({
        query: typeof args.query === "string" ? args.query : "",
        game: typeof args.game === "string" ? args.game : "",
        version: typeof args.version === "string" ? args.version : "",
        limit: args.limit,
      });
    }

    if (name === "web_fetch") {
      const result = await handleWebFetch(args);
      log(
        `[MCP] web_fetch mode=${result.mode} status=${result.status} chars=${result.total_chars ?? result.bytes ?? 0} url=${sanitizeUrlForLog(args.url)}`
      );
      return result;
    }

    if (name === "qq_get_recent_messages") {
      const { chatKey } = resolveChannelFromTurn(turn, args.chat, { allowCrossRead: true });
      const limit = Math.max(1, Math.min(30, Number(args.limit) || 12));
      const items = (historyMap[chatKey] || []).slice(-limit);
      return {
        ok: true,
        chat: chatKey,
        count: items.length,
        messages: items,
      };
    }

    if (!turn.allowSend) {
      throw new Error("Sending to QQ is disabled during internal background-digest or memory-save turns");
    }

    if (name === "qq_send_wakeup") {
      if (!allowC2cWakeup) {
        throw new Error("qq_send_wakeup is disabled (set ALLOW_C2C_WAKEUP=1 to enable)");
      }
      if (!turn.hasOwner) {
        throw new Error("qq_send_wakeup is restricted to verified OWNER turns");
      }
      const openid = typeof args.user_openid === "string" ? args.user_openid.trim() : "";
      if (!isSafeOpenId(openid)) {
        throw new Error("Invalid user_openid format");
      }
      if (blockedOpenIds instanceof Set && blockedOpenIds.has(openid)) {
        throw new Error("Target user_openid is blocked");
      }
      if (typeof bot.sendWakeup !== "function") {
        throw new Error("Current QQBot instance does not support sendWakeup");
      }
      const wakeupText = formatOutboundText(args.text, maxReplyChars);
      if (!wakeupText) throw new Error("text must be non-empty");
      if (turn.sentCount >= maxSendsPerTurn) {
        throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
      }
      const targetChatKey = `c2c:${openid}`;
      // Reserve daily wakeup BEFORE send rate-limit so denied daily cap doesn't burn 10s send slots; rollback on send error
      const daily = checkAndRecordDailyWakeup(openid);
      if (!daily.allowed) {
        throw new Error(daily.reason || "Daily C2C wakeup limit reached");
      }
      const rl = checkAndRecordSend(targetChatKey);
      if (!rl.allowed) {
        daily.rollback?.();
        throw new Error(rl.reason);
      }
      turn.sentCount += 1;
      let resp;
      try {
        resp = await bot.sendWakeup({ scope: "c2c", targetId: openid }, wakeupText);
      } catch (err) {
        turn.sentCount = Math.max(0, turn.sentCount - 1);
        daily.rollback?.();
        throw err;
      }
      const mid = resp?.id || "";
      const refIdx = extractRefIdxFromSendResp(resp);
      if (mid) turn.sentIds.push(`${targetChatKey}:${mid}`);
      recordRefEntry({
        msgIdx: refIdx,
        messageId: mid,
        chatKey: targetChatKey,
        senderName: botName,
        personId: "bot",
        isBot: true,
        text: wakeupText,
        files: [],
        ts: Date.now(),
      });
      await appendHistory(targetChatKey, {
        ts: new Date().toISOString(),
        tsMs: Date.now(),
        role: "bot",
        text: `[wakeup] ${wakeupText}`,
        messageId: mid || undefined,
      });
      log(`[MCP] qq_send_wakeup target=${redactIdForLog(openid)} mid=${mid} sentCount=${turn.sentCount}`);
      return { ok: true, chat: targetChatKey, message_id: mid, sent_count: turn.sentCount };
    }

    const { chatKey, ch } = resolveChannelFromTurn(turn, args.chat, { allowCrossRead: false });

    if (name === "qq_send_typing") {
      if (ch.kind === "group") {
        return { ok: false, skipped: true, reason: "sendTyping is only supported in C2C private chats" };
      }
      const sec = Math.max(1, Math.min(60, Number(args.duration_sec) || 15));
      const res = await bot.sendTyping(ch.replyTarget, sec);
      return { ok: true, result: res || {} };
    }

    if (name === "qq_recall_message") {
      const mid = String(args.message_id || "").trim();
      // Strict single-segment ID validation prevents authenticated REST DELETE path traversal (fixes B2)
      if (!isSafeMessageId(mid)) {
        throw new Error("Invalid message_id format (must be a single safe identifier segment)");
      }
      const ownedByTurn =
        Array.isArray(turn.sentIds) &&
        (turn.sentIds.includes(`${chatKey}:${mid}`) ||
          (turn.channels.size === 1 && turn.channels.has(chatKey) && turn.sentIds.includes(mid)));
      const ownedByChannel =
        typeof isBotSentMessageInChannel === "function" ? Boolean(isBotSentMessageInChannel(chatKey, mid)) : false;
      if (!ownedByTurn && !ownedByChannel) {
        throw new Error(`message_id "${mid}" does not belong to a known bot message in channel "${chatKey}"`);
      }
      await bot.recallMessage(ch.replyTarget, mid);
      log(`[MCP] qq_recall_message chat=${chatKey} mid=${mid}`);
      return { ok: true, recalled: mid };
    }

    if (name === "qq_generate_image") {
      // Validate config/prompt/model/size BEFORE deducting per-turn or daily quotas (fixes M9)
      if (typeof validateImageGenArgs === "function") {
        validateImageGenArgs({ prompt: args.prompt, model: args.model, size: args.size });
      } else if (typeof args.prompt !== "string" || !args.prompt.trim()) {
        throw new Error("prompt must be non-empty");
      }
      turn.imageGenCount = Number(turn.imageGenCount || 0);
      if (turn.imageGenCount >= maxImageGenPerTurn) {
        throw new Error(`Per-turn image generation limit (${maxImageGenPerTurn}) reached`);
      }
      if (args.send_to_qq && turn.sentCount >= maxSendsPerTurn) {
        throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
      }
      const daily = checkAndRecordDailyImageGen(chatKey);
      if (!daily.allowed) {
        throw new Error(daily.reason || "Daily image generation limit reached");
      }
      turn.imageGenCount += 1;

      const gen = await generateExternalImage({
        prompt: args.prompt,
        model: args.model,
        size: args.size,
        outputDir: turn.generatedDir,
      });
      log(`[MCP] qq_generate_image model=${gen.model} size=${gen.size} bytes=${gen.sizeBytes}`);
      if (args.send_to_qq) {
        // Reserve send slot synchronously before await (fixes M9 race)
        if (turn.sentCount >= maxSendsPerTurn) {
          throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
        }
        const rl = checkAndRecordSend(chatKey);
        if (!rl.allowed) throw new Error(rl.reason);
        turn.sentCount += 1;
        const caption = formatOutboundText(args.caption, maxReplyChars) || undefined;
        let resp;
        try {
          resp = await bot.sendImage(
            ch.replyTarget,
            { localPath: gen.localPath },
            caption ? { content: caption } : undefined
          );
        } catch (err) {
          turn.sentCount = Math.max(0, turn.sentCount - 1);
          throw err;
        }
        const mid = resp?.message?.id || "";
        const refIdx = extractRefIdxFromSendResp(resp);
        if (mid) turn.sentIds.push(`${chatKey}:${mid}`);
        recordRefEntry({
          msgIdx: refIdx,
          messageId: mid,
          chatKey,
          senderName: botName,
          personId: "bot",
          isBot: true,
          text: caption || `[图片] ${path.basename(gen.localPath)}`,
          files: [{ path: gen.localPath, contentType: "image/png", size: gen.sizeBytes }],
          ts: Date.now(),
        });
        await appendHistory(chatKey, {
          ts: new Date().toISOString(),
          tsMs: Date.now(),
          role: "bot",
          text: `[qq_generate_image] ${path.basename(gen.localPath)}${caption ? ` ${caption}` : ""}`,
          messageId: mid || undefined,
        });
        return {
          ok: true,
          sent: true,
          chat: chatKey,
          message_id: mid,
          local_path: gen.localPath,
          size_bytes: gen.sizeBytes,
          model: gen.model,
          size: gen.size,
        };
      }
      return {
        ok: true,
        sent: false,
        local_path: gen.localPath,
        size_bytes: gen.sizeBytes,
        model: gen.model,
        size: gen.size,
      };
    }

    if (turn.sentCount >= maxSendsPerTurn) {
      throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
    }

    if (name === "qq_send_text") {
      const wantMarkdown = Boolean(markdownSupport) && args.markdown !== false && typeof bot.sendMarkdown === "function";
      const inlineKeyboard =
        args.buttons !== undefined && args.buttons !== null
          ? buildSafeInlineKeyboard(args.buttons, { allowAutoEnter: Boolean(turn.hasOwner) })
          : null;
      const text = formatOutboundText(args.text, 0, { preserveMarkdown: wantMarkdown });
      if (!text) throw new Error("text must be non-empty");
      const target = pickReplyTarget(ch, args.reply_index);
      const allChunks = chunkTextSafe(text, maxReplyChars);
      const remainingTurnSlots = Math.max(0, maxSendsPerTurn - Number(turn.sentCount || 0));
      const allowedChunkLimit = Math.min(maxTextChunks, remainingTurnSlots);
      const truncated = allChunks.length > allowedChunkLimit;
      const droppedChunks = truncated ? allChunks.length - allowedChunkLimit : 0;
      const chunks = allChunks.slice(0, allowedChunkLimit);
      if (truncated && chunks.length > 0) {
        chunks[chunks.length - 1] = `${chunks[chunks.length - 1]}\n…（内容过长，已截断剩余 ${droppedChunks} 段）`;
      }
      const ids = [];
      let sentChunks = 0;
      let usedMarkdown = false;
      let usedKeyboard = false;
      for (let cIdx = 0; cIdx < chunks.length; cIdx++) {
        const chunk = chunks[cIdx];
        const attachKeyboard = inlineKeyboard && cIdx === chunks.length - 1 ? inlineKeyboard : null;
        // Reserve send slot synchronously BEFORE await (fixes M9 concurrent send race)
        if (turn.sentCount >= maxSendsPerTurn) break;
        const rl = checkAndRecordSend(chatKey);
        if (!rl.allowed) throw new Error(rl.reason);
        turn.sentCount += 1;
        let resp;
        let actualSentText = chunk;
        try {
          if (wantMarkdown) {
            try {
              resp = await bot.sendMarkdown(target, chunk, attachKeyboard ? { keyboard: attachKeyboard } : undefined);
              usedMarkdown = true;
              if (attachKeyboard) usedKeyboard = true;
            } catch (mdErr) {
              if (isNonFallbackApiError(mdErr)) throw mdErr;
              // If keyboard was attached, first try Markdown WITHOUT keyboard (preserves Markdown when only keyboard lacks permission)
              let recoveredMdOnly = false;
              if (attachKeyboard) {
                try {
                  logWarn(`[KEYBOARD FALLBACK] chat=${chatKey} (retrying Markdown without keyboard): ${mdErr?.message || mdErr}`);
                  resp = await bot.sendMarkdown(target, chunk);
                  usedMarkdown = true;
                  recoveredMdOnly = true;
                } catch (mdOnlyErr) {
                  if (isNonFallbackApiError(mdOnlyErr)) throw mdOnlyErr;
                  logWarn(`[MARKDOWN FALLBACK] chat=${chatKey}: ${mdOnlyErr?.message || mdOnlyErr}`);
                }
              } else {
                logWarn(`[MARKDOWN FALLBACK] chat=${chatKey}: ${mdErr?.message || mdErr}`);
              }
              if (!recoveredMdOnly) {
                const plainChunk = sanitizeText ? sanitizeQqPlainText(chunk).trim() || chunk : chunk;
                actualSentText = plainChunk;
                if (attachKeyboard && typeof bot.sendTextWithKeyboard === "function") {
                  try {
                    resp = await bot.sendTextWithKeyboard(target, plainChunk, attachKeyboard);
                    usedKeyboard = true;
                  } catch (kbErr) {
                    if (isNonFallbackApiError(kbErr)) throw kbErr;
                    logWarn(`[KEYBOARD FALLBACK] chat=${chatKey}: ${kbErr?.message || kbErr}`);
                    resp = await bot.sendText(target, plainChunk);
                  }
                } else {
                  resp = await bot.sendText(target, plainChunk);
                }
              }
            }
          } else if (attachKeyboard && typeof bot.sendTextWithKeyboard === "function") {
            try {
              resp = await bot.sendTextWithKeyboard(target, chunk, attachKeyboard);
              usedKeyboard = true;
            } catch (kbErr) {
              if (isNonFallbackApiError(kbErr)) throw kbErr;
              logWarn(`[KEYBOARD FALLBACK] chat=${chatKey}: ${kbErr?.message || kbErr}`);
              resp = await bot.sendText(target, chunk);
            }
          } else {
            resp = await bot.sendText(target, chunk);
          }
        } catch (err) {
          turn.sentCount = Math.max(0, turn.sentCount - 1);
          throw err;
        }
        sentChunks += 1;
        const mid = resp?.id || "";
        const refIdx = extractRefIdxFromSendResp(resp);
        if (mid) {
          ids.push(mid);
          turn.sentIds.push(`${chatKey}:${mid}`);
        }
        recordRefEntry({
          msgIdx: refIdx,
          messageId: mid,
          chatKey,
          senderName: botName,
          personId: "bot",
          isBot: true,
          text: actualSentText,
          files: [],
          ts: Date.now(),
        });
        await appendHistory(chatKey, {
          ts: new Date().toISOString(),
          tsMs: Date.now(),
          role: "bot",
          text: actualSentText,
          messageId: mid || undefined,
        });
      }
      const remainingNotSent = allChunks.length - sentChunks;
      log(
        `[MCP] qq_send_text chat=${chatKey} sentChunks=${sentChunks}/${allChunks.length} md=${usedMarkdown} kb=${usedKeyboard} sentCount=${turn.sentCount}`
      );
      return {
        ok: true,
        chat: chatKey,
        message_ids: ids,
        sent_count: turn.sentCount,
        sent_chunks: sentChunks,
        total_chunks: allChunks.length,
        markdown: usedMarkdown,
        keyboard: usedKeyboard,
        truncated: remainingNotSent > 0,
        dropped_chunks: remainingNotSent,
      };
    }

    if (name === "qq_send_image" || name === "qq_send_voice" || name === "qq_send_video" || name === "qq_send_file") {
      const hasLocal = typeof args.local_path === "string" && args.local_path.trim().length > 0;
      const hasUrl = typeof args.url === "string" && args.url.trim().length > 0;
      if (hasLocal === hasUrl) {
        throw new Error("Provide exactly one of local_path or url");
      }
      let source;
      if (hasLocal) {
        const resolvedPath = resolveWorkspaceFile(args.local_path, {
          workspaceDir: turn.workspaceDir,
          stickersDir: turn.stickersDir,
          allowBrainImage: name === "qq_send_image" && allowBrainImages,
          allowStickersDir: name === "qq_send_image",
          blockPrivateWorkspaceFiles: true,
        });
        if (name === "qq_send_image" || name === "qq_send_voice" || name === "qq_send_video") {
          const fh = await fsp.open(resolvedPath, "r");
          try {
            const head = Buffer.alloc(16);
            const { bytesRead } = await fh.read(head, 0, 16, 0);
            const slice = head.subarray(0, bytesRead);
            if (name === "qq_send_image" && !detectImageExtByMagic(slice)) {
              throw new Error("qq_send_image only permits valid image files (jpg, png, gif, webp magic bytes)");
            }
            if (name === "qq_send_voice" && !detectAudioExtByMagic(slice)) {
              throw new Error("qq_send_voice only permits QQ-native audio files (silk, amr, wav, mp3 magic bytes)");
            }
            if (name === "qq_send_video" && !detectVideoExtByMagic(slice)) {
              throw new Error("qq_send_video only permits valid video files (mp4, mov, webm, avi, flv magic bytes)");
            }
          } finally {
            await fh.close().catch(() => {});
          }
        }
        source = { localPath: resolvedPath };
      } else {
        const validated = await validateRemoteUrl(args.url.trim());
        source = { url: validated.url };
      }
      // Reserve send slot synchronously BEFORE await (fixes M9)
      if (turn.sentCount >= maxSendsPerTurn) {
        throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
      }
      const rl = checkAndRecordSend(chatKey);
      if (!rl.allowed) throw new Error(rl.reason);
      turn.sentCount += 1;
      const target = pickReplyTarget(ch, args.reply_index);
      const caption = name === "qq_send_voice" ? undefined : formatOutboundText(args.caption, maxReplyChars) || undefined;
      let resp;
      try {
        if (name === "qq_send_image") {
          resp = await bot.sendImage(target, source, caption ? { content: caption } : undefined);
        } else if (name === "qq_send_voice") {
          if (typeof bot.sendVoice !== "function") {
            throw new Error("Current QQBot instance does not support sendVoice");
          }
          resp = await bot.sendVoice(target, source);
        } else if (name === "qq_send_video") {
          if (typeof bot.sendVideo !== "function") {
            throw new Error("Current QQBot instance does not support sendVideo");
          }
          resp = await bot.sendVideo(target, source, caption ? { content: caption } : undefined);
        } else {
          const fileName =
            typeof args.file_name === "string" && args.file_name.trim()
              ? args.file_name.trim()
              : hasLocal
                ? path.basename(source.localPath)
                : undefined;
          resp = await bot.sendFile(target, source, {
            ...(fileName ? { fileName } : {}),
            ...(caption ? { content: caption } : {}),
          });
        }
      } catch (err) {
        turn.sentCount = Math.max(0, turn.sentCount - 1);
        throw err;
      }
      const mid = resp?.message?.id || "";
      const refIdx = extractRefIdxFromSendResp(resp);
      if (mid) turn.sentIds.push(`${chatKey}:${mid}`);
      const mediaKind =
        name === "qq_send_image"
          ? "image"
          : name === "qq_send_voice"
            ? "voice"
            : name === "qq_send_video"
              ? "video"
              : "file";
      recordRefEntry({
        msgIdx: refIdx,
        messageId: mid,
        chatKey,
        senderName: botName,
        personId: "bot",
        isBot: true,
        text: caption || `[${name}] ${hasLocal ? path.basename(source.localPath) : sanitizeUrlForLog(source.url)}`,
        files: hasLocal ? [{ path: source.localPath, contentType: mediaKind, size: 0 }] : [],
        ts: Date.now(),
      });
      await appendHistory(chatKey, {
        ts: new Date().toISOString(),
        tsMs: Date.now(),
        role: "bot",
        text: `[${name}] ${hasLocal ? path.basename(source.localPath) : sanitizeUrlForLog(source.url)}${caption ? ` ${caption}` : ""}`,
        messageId: mid || undefined,
      });
      if (name === "qq_send_image" && hasLocal && typeof markStickerUsed === "function") {
        void Promise.resolve(markStickerUsed(chatKey, source.localPath)).catch((err) => {
          logWarn("[STICKER] markStickerUsed failed:", err?.message || err);
        });
      }
      log(`[MCP] ${name} chat=${chatKey} mid=${mid} sentCount=${turn.sentCount}`);
      return { ok: true, chat: chatKey, message_id: mid, sent_count: turn.sentCount };
    }

    if (name === "sts_send_card") {
      if (!stsMemePlugin?.enabled) {
        return { ok: false, error: "STS meme plugin is disabled (set STS_MEME_ENABLED=1)." };
      }
      const cardQuery = typeof args.card === "string" ? args.card.trim() : "";
      if (!cardQuery) throw new Error("Missing required parameter: card");

      const target = pickReplyTarget(ch, args.reply_index);

      const resolved = await stsMemePlugin.resolveCardForMcp({
        cardQuery,
        game: typeof args.game === "string" ? args.game : "",
        version: typeof args.version === "string" ? args.version : "",
      });
      if (!resolved.ok) {
        return resolved;
      }

      // Reserve send slot synchronously BEFORE await (fixes M9)
      if (turn.sentCount >= maxSendsPerTurn) {
        throw new Error(`Per-turn send limit (${maxSendsPerTurn}) reached`);
      }
      const rl = checkAndRecordSend(chatKey);
      if (!rl.allowed) throw new Error(rl.reason);
      turn.sentCount += 1;

      const caption = formatOutboundText(args.caption, maxReplyChars);

      let resp;
      let sentImage = false;
      try {
        if (resolved.image && typeof bot.sendImage === "function") {
          try {
            resp = await bot.sendImage(
              target,
              { localPath: resolved.image.localPath },
              caption ? { content: caption } : undefined
            );
            sentImage = true;
          } catch (imgErr) {
            logWarn(`[MCP] sts_send_card image failed, falling back to text: ${imgErr?.message || imgErr}`);
            const fallbackText = formatOutboundText(formatCardText(resolved.card, { alternates: resolved.alternates }));
            resp = await bot.sendText(target, caption ? `${caption}\n${fallbackText}` : fallbackText);
          }
        } else {
          const fallbackText = formatOutboundText(formatCardText(resolved.card, { alternates: resolved.alternates }));
          resp = await bot.sendText(target, caption ? `${caption}\n${fallbackText}` : fallbackText);
        }
      } catch (err) {
        turn.sentCount = Math.max(0, turn.sentCount - 1);
        throw err;
      }

      const mid = resp?.message?.id || resp?.id || "";
      const refIdx = extractRefIdxFromSendResp(resp);
      if (mid) turn.sentIds.push(`${chatKey}:${mid}`);
      const historyNote = formatCardHistoryNote(resolved.card, {
        sentImage,
        source: "llm",
        caption,
      });

      // Keep history & ref-index strictly text-only (`files: []`, `suppressAttachments: true`)
      // so card images never enter LLM context even when later quoted by users.
      recordRefEntry({
        msgIdx: refIdx,
        messageId: mid,
        chatKey,
        senderName: botName,
        personId: "bot",
        isBot: true,
        text: historyNote,
        files: [],
        suppressAttachments: true,
        ts: Date.now(),
      });
      await appendHistory(chatKey, {
        ts: new Date().toISOString(),
        tsMs: Date.now(),
        role: "bot",
        text: historyNote,
        messageId: mid || undefined,
      });

      log(
        `[MCP] sts_send_card chat=${chatKey} card=${resolved.card.uid} ver=${resolved.version || "latest"} img=${sentImage} mid=${mid} sentCount=${turn.sentCount}`
      );
      return {
        ok: true,
        chat: chatKey,
        message_id: mid,
        card_uid: resolved.card.uid,
        card_name: resolved.card.name_zh || resolved.card.name_en,
        game: resolved.card.game,
        version: resolved.version || resolved.card.version || "latest",
        sent_image: sentImage,
        image_source: sentImage ? resolved.image?.source || null : null,
        sent_count: turn.sentCount,
      };
    }

    throw new Error(`Unknown tool: ${name}`);
  };
}
