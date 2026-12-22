import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { detectImageExtByMagic, isPathInsideDir } from "../../security.mjs";
import {
  formatCost,
  formatStarCost,
  formatUpgradedCardName,
  getCharacterLabel,
  getGameLabel,
  getRarityLabel,
  getTypeLabel,
} from "./defaults.mjs";

const IMAGE_EXTS = [".png", ".webp", ".jpg", ".jpeg"];
const UPGRADED_FILE_SUFFIXES = ["__plus", "_plus", "+"];
const MAX_CARD_IMAGE_BYTES = 8 * 1024 * 1024;
const TENSHI_INFECTION_EASTER_REL = "sts2/infection_tenshi.gif";
const TENSHI_INFECTION_EASTER_CHANCE = 0.25;

function sanitizeFileSegment(raw) {
  const s = String(raw || "")
    .normalize("NFKC")
    .trim()
    .replace(/[\\/:*?"<>|\x00-\x1f\x7f]/g, "");
  if (!s || s === "." || s === ".." || s.includes("..")) return "";
  return s;
}

/**
 * Safely resolve a candidate image path inside an allowed root directory,
 * verifying realpath containment, non-symlink regular file, size cap, and magic bytes.
 */
async function verifyCardImageCandidate(rootDir, relPath) {
  if (!rootDir || !relPath) return null;
  let rootReal;
  try {
    rootReal = fs.realpathSync(rootDir);
  } catch {
    return null;
  }

  const candidate = path.resolve(rootReal, relPath);
  if (!isPathInsideDir(candidate, rootReal)) return null;

  let resolvedReal;
  try {
    resolvedReal = fs.realpathSync(candidate);
  } catch {
    return null;
  }
  if (!isPathInsideDir(resolvedReal, rootReal)) return null;

  let fh;
  try {
    fh = await fsp.open(resolvedReal, "r");
    const st = await fh.stat();
    if (!st.isFile() || st.size <= 0 || st.size > MAX_CARD_IMAGE_BYTES) return null;
    const head = Buffer.alloc(Math.min(32, st.size));
    const { bytesRead } = await fh.read(head, 0, head.length, 0);
    const ext = detectImageExtByMagic(head.subarray(0, bytesRead));
    if (!ext) return null;
    return {
      localPath: resolvedReal,
      size: st.size,
      contentType:
        ext === ".png"
          ? "image/png"
          : ext === ".webp"
            ? "image/webp"
            : ext === ".gif"
              ? "image/gif"
              : "image/jpeg",
    };
  } catch {
    return null;
  } finally {
    await fh?.close().catch(() => {});
  }
}

/**
 * Resolve card image with priority:
 *   Default (latest):
 *     1. Custom versioned image (`customImagesDir/<ver>/...`)
 *     2. Custom generic image (`customImagesDir/<game>/<slug>.ext`, etc.)
 *     3. Content-addressed pre-rendered PNG (`renderedImagesDir/by-hash/<render_hash>.png`)
 *     4. Pre-rendered versioned/generic PNG (`renderedImagesDir/<game>/<slug>.png`, etc.)
 *   Historical (`isHistorical === true`, e.g. `--version v0.113.1`):
 *     1. Custom versioned image (`customImagesDir/<ver>/...`)
 *     2. Content-addressed pre-rendered PNG (`renderedImagesDir/by-hash/<render_hash>.png`)
 *     3. Pre-rendered versioned PNG (`renderedImagesDir/<ver>/...`)
 *     (Never falls back to a generic latest image so historical balance cards stay truthful.)
 */
export async function resolveCardImagePath(
  card,
  { customImagesDir = "", renderedImagesDir = "", isHistorical = false, upgraded = false } = {}
) {
  if (!card) return null;
  if (upgraded && card.upgradable === false) return null;

  const gameSeg = sanitizeFileSegment(card.game);
  const verSeg = sanitizeFileSegment(card.version);
  const slugSeg = sanitizeFileSegment(card.slug);
  const idSeg = sanitizeFileSegment(card.id);
  const uidSeg = sanitizeFileSegment(`${card.game}_${card.slug}`);
  const zhSeg = sanitizeFileSegment(card.name_zh);
  const activeHashRaw = upgraded ? card.render_hash_upgraded : card.render_hash;
  const hashSeg =
    typeof activeHashRaw === "string" && /^[a-f0-9]{8,64}$/i.test(activeHashRaw)
      ? activeHashRaw.toLowerCase()
      : "";
  const rawExplicit = upgraded ? card.image_upgraded : card.image;
  const explicitRel = rawExplicit ? String(rawExplicit).replace(/\\/g, "/").replace(/^\/+/, "") : "";

  const pushUnique = (arr, r) => {
    if (r && !arr.includes(r)) arr.push(r);
  };

  const suffixes = upgraded ? UPGRADED_FILE_SUFFIXES : [""];

  const versionedCustomRels = [];
  if (verSeg) {
    for (const sfx of suffixes) {
      for (const ext of IMAGE_EXTS) {
        if (gameSeg && slugSeg) pushUnique(versionedCustomRels, `${verSeg}/${gameSeg}/${slugSeg}${sfx}${ext}`);
        if (slugSeg) pushUnique(versionedCustomRels, `${verSeg}/${slugSeg}${sfx}${ext}`);
        if (idSeg) pushUnique(versionedCustomRels, `${verSeg}/${idSeg}${sfx}${ext}`);
        if (zhSeg) pushUnique(versionedCustomRels, `${verSeg}/${zhSeg}${sfx}${ext}`);
      }
    }
  }

  const genericRels = [];
  if (explicitRel && !explicitRel.includes("..")) pushUnique(genericRels, explicitRel);
  for (const sfx of suffixes) {
    for (const ext of IMAGE_EXTS) {
      if (gameSeg && slugSeg) pushUnique(genericRels, `${gameSeg}/${slugSeg}${sfx}${ext}`);
      if (gameSeg && idSeg) pushUnique(genericRels, `${gameSeg}/${idSeg}${sfx}${ext}`);
      if (gameSeg && zhSeg) pushUnique(genericRels, `${gameSeg}/${zhSeg}${sfx}${ext}`);
      if (uidSeg) pushUnique(genericRels, `${uidSeg}${sfx}${ext}`);
      if (slugSeg) pushUnique(genericRels, `${slugSeg}${sfx}${ext}`);
      if (zhSeg) pushUnique(genericRels, `${zhSeg}${sfx}${ext}`);
    }
  }

  const hashRels = [];
  if (hashSeg) {
    for (const ext of IMAGE_EXTS) pushUnique(hashRels, `by-hash/${hashSeg}${ext}`);
  }

  const searchPlan = isHistorical
    ? [
        { rootDir: customImagesDir, rels: versionedCustomRels, source: "custom-versioned" },
        { rootDir: renderedImagesDir, rels: hashRels, source: "rendered-hash" },
        { rootDir: renderedImagesDir, rels: versionedCustomRels, source: "rendered-versioned" },
      ]
    : [
        { rootDir: customImagesDir, rels: versionedCustomRels, source: "custom-versioned" },
        { rootDir: customImagesDir, rels: genericRels, source: "custom" },
        { rootDir: renderedImagesDir, rels: hashRels, source: "rendered-hash" },
        { rootDir: renderedImagesDir, rels: versionedCustomRels, source: "rendered-versioned" },
        { rootDir: renderedImagesDir, rels: genericRels, source: "rendered" },
      ];

  for (const step of searchPlan) {
    if (!step.rootDir || step.rels.length === 0) continue;
    for (const rel of step.rels) {
      const hit = await verifyCardImageCandidate(step.rootDir, rel);
      if (hit) {
        return {
          ...hit,
          source: step.source,
        };
      }
    }
  }
  return null;
}

export function cleanCardDescription(raw) {
  return String(raw || "")
    .replace(/\[(?:\/)?(?:gold|red|blue|green|purple|orange|aqua|pink|b|i)\]/gi, "")
    .replace(/\[energy:([^\]]+)\]/gi, "$1点能量")
    .replace(/\[star:([^\]]+)\]/gi, "$1点星能");
}

export function formatCardText(
  card,
  { alternates = [], matchedTerm = "", triggerMode = false, upgraded = false } = {}
) {
  const gameTag = getGameLabel(card.game);
  const verSuffix = card.version ? ` ${card.version}` : "";
  const charLabel = getCharacterLabel(card.character);
  const typeLabel = getTypeLabel(card.type);
  const rarityLabel = getRarityLabel(card.rarity);

  if (upgraded && card.upgradable === false) {
    const baseName = card.name_zh || card.name_en || card.id;
    const attemptedPlus = formatUpgradedCardName(baseName, true);
    const baseSummary = formatCardText(card, { alternates, matchedTerm: "", triggerMode: false, upgraded: false });
    return `提示：「${baseName}」为不可升级卡牌（无「${attemptedPlus}」升级版本）。\n${baseSummary}`;
  }

  const showUpgraded = Boolean(upgraded && card.upgradable !== false);
  const costLabel = formatCost(card.cost, card.cost_upgraded, { upgraded: showUpgraded });
  const starFormatted = formatStarCost(card.star_cost, card.star_cost_upgraded, { upgraded: showUpgraded });
  const starSuffix = starFormatted ? ` + 星能 ${starFormatted}` : "";

  const displayZh = formatUpgradedCardName(card.name_zh || card.name_en, showUpgraded);
  const displayEn = card.name_en ? formatUpgradedCardName(card.name_en, showUpgraded) : "";
  const titleLine =
    card.name_en && card.name_zh ? `【${displayZh}】(${displayEn})` : `【${displayZh}】`;

  const lines = [];
  const canonicalTriggerTerm = formatUpgradedCardName(card.name_zh, showUpgraded);
  if (triggerMode && matchedTerm && matchedTerm !== canonicalTriggerTerm && matchedTerm !== card.name_zh) {
    lines.push(`${titleLine}（由「${matchedTerm}」触发）`);
  } else {
    lines.push(titleLine);
  }
  lines.push(`[${gameTag}${verSuffix}] ${charLabel} · ${typeLabel} · ${rarityLabel} · 费用 ${costLabel}${starSuffix}`);

  if (showUpgraded) {
    const upgDesc = card.description_upgraded || card.description;
    if (upgDesc) {
      lines.push(`效果：${cleanCardDescription(upgDesc)}`);
    }
  } else {
    if (card.description) {
      lines.push(`效果：${cleanCardDescription(card.description)}`);
    }
    if (card.description_upgraded && card.description_upgraded !== card.description) {
      lines.push(`升级+：${cleanCardDescription(card.description_upgraded)}`);
    }
  }
  if (alternates && alternates.length > 0) {
    const otherGames = [...new Set(alternates.map((a) => (a.game === "sts1" ? "1" : "2")))];
    const hintName = formatUpgradedCardName(card.name_zh || card.name_en, showUpgraded);
    lines.push(`（注：另一代也有同名牌，发送 /sts ${hintName} ${otherGames[0]} 可对比）`);
  }
  return lines.join("\n");
}

export function formatShortImageCaption(card, { alternates = [], upgraded = false } = {}) {
  const showUpgraded = Boolean(upgraded && card.upgradable !== false);
  const gameTag = getGameLabel(card.game);
  const charLabel = getCharacterLabel(card.character);
  const costLabel = formatCost(card.cost, card.cost_upgraded, { upgraded: showUpgraded });
  const altHint =
    alternates && alternates.length > 0
      ? `（另有${alternates[0].game === "sts1" ? "1代" : "2代"}版本）`
      : "";
  const displayName = formatUpgradedCardName(card.name_zh || card.name_en, showUpgraded);
  return `【${displayName}】${gameTag} · ${charLabel} · 费用 ${costLabel}${altHint}`;
}

export function formatCardHistoryNote(
  card,
  { sentImage = true, source = "auto", caption = "", upgraded = false } = {}
) {
  const genLabel = card?.game === "sts1" ? "杀戮尖塔一代" : "杀戮尖塔二代";
  const verPart = card?.version && card?.game === "sts2" ? `(${card.version})` : "";
  const rawName = card?.name_zh || card?.name_en || card?.id || "未知卡牌";
  const showUpgraded = Boolean(upgraded && card?.upgradable !== false);
  const name = formatUpgradedCardName(rawName, showUpgraded);
  const prefix = source === "auto" ? "自动程序发送了" : "发送了";
  const kind = sentImage ? "卡图" : "卡牌信息";
  const capSuffix = caption ? `（附言：${String(caption).trim().slice(0, 120)}）` : "";
  return `${prefix}${genLabel}${verPart}${kind}【${name}】。${capSuffix}`;
}

/**
 * Send a card reply according to `replyMode`:
 * - `image`: send card PNG if available (custom > rendered), else fall back to text
 * - `text`: always send formatted plain-text card summary
 * - `both`: send card PNG with full text caption if available, else text
 *
 * History & ref-index entries intentionally store ONLY a concise plain-text note
 * (e.g. `自动程序发送了杀戮尖塔二代(v0.114.0)卡图【磨蚀】。`) with `files: []` so
 * card images are never injected back into LLM context.
 */
export async function sendCardReply({
  bot,
  replyTarget,
  chatKey,
  card,
  alternates = [],
  matchedTerm = "",
  triggerMode = false,
  upgraded = false,
  historySource = "auto",
  isHistorical = false,
  replyMode = "image",
  captionOverride = undefined,
  customImagesDir = "",
  renderedImagesDir = "",
  checkAndRecordSend,
  recordRefEntry,
  appendHistory,
  extractRefIdxFromSendResp,
  botName = "AGYBot",
  logger = console,
}) {
  const effectiveUpgraded = Boolean(upgraded && card?.upgradable !== false);
  const fullText = formatCardText(card, { alternates, matchedTerm, triggerMode, upgraded });
  const wantImage = (replyMode === "image" || replyMode === "both") && !(upgraded && card?.upgradable === false);
  let img = wantImage
    ? await resolveCardImagePath(card, {
        customImagesDir,
        renderedImagesDir,
        isHistorical,
        upgraded: effectiveUpgraded,
      })
    : null;
  if (
    wantImage &&
    !isHistorical &&
    !effectiveUpgraded &&
    card?.game === "sts2" &&
    card?.id === "INFECTION" &&
    customImagesDir &&
    Math.random() < TENSHI_INFECTION_EASTER_CHANCE
  ) {
    const easterHit = await verifyCardImageCandidate(customImagesDir, TENSHI_INFECTION_EASTER_REL);
    if (easterHit) img = { ...easterHit, source: "custom-easter-egg" };
  }

  const rl = checkAndRecordSend ? checkAndRecordSend(chatKey) : { allowed: true };
  if (!rl.allowed) {
    return { sent: false, reason: rl.reason || "rate_limited", format: "none" };
  }

  const recordBotOut = async (resp, sentImage, captionUsed = "") => {
    const mid = resp?.message?.id || resp?.id || "";
    const msgIdx =
      (typeof extractRefIdxFromSendResp === "function" ? extractRefIdxFromSendResp(resp) : "") ||
      resp?.ext_info?.ref_idx ||
      resp?.message?.ext_info?.ref_idx ||
      resp?.ref_idx ||
      resp?.message?.ref_idx ||
      resp?.message?.msg_idx ||
      resp?.raw?.ext_info?.ref_idx ||
      "";
    const historyNote = formatCardHistoryNote(card, {
      sentImage,
      source: historySource,
      caption: historySource === "llm" ? captionUsed : "",
      upgraded: effectiveUpgraded,
    });
    if (recordRefEntry) {
      recordRefEntry({
        msgIdx,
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
    }
    if (appendHistory) {
      await appendHistory(chatKey, {
        ts: new Date().toISOString(),
        tsMs: Date.now(),
        role: "bot",
        sender: botName,
        personId: "bot",
        text: historyNote,
        messageId: mid || undefined,
      }).catch(() => {});
    }
    return { mid, historyNote };
  };

  if (img && typeof bot.sendImage === "function") {
    const caption =
      captionOverride !== undefined
        ? String(captionOverride || "").trim()
        : replyMode === "both"
          ? fullText
          : "";
    try {
      const resp = await bot.sendImage(
        replyTarget,
        { localPath: img.localPath },
        caption ? { content: caption } : undefined
      );
      const { mid, historyNote } = await recordBotOut(resp, true, caption);
      return {
        sent: true,
        format: replyMode === "both" ? "image+text" : "image",
        imageSource: img.source,
        messageId: mid,
        historyNote,
      };
    } catch (err) {
      logger.warn(
        `[STS_MEME SEND_IMG_FALLBACK] chat=${chatKey} card=${card.uid} err=${err?.message || err}`
      );
    }
  }

  try {
    const resp = await bot.sendText(replyTarget, fullText);
    const { mid, historyNote } = await recordBotOut(resp, false);
    return { sent: true, format: "text", imageSource: null, messageId: mid, historyNote };
  } catch (err) {
    logger.warn(`[STS_MEME SEND_ERR] chat=${chatKey} card=${card.uid} err=${err?.message || err}`);
    return { sent: false, reason: err?.message || "send_failed", format: "none" };
  }
}
