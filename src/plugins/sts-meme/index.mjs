import fs from "node:fs";
import path from "node:path";
import { parseCsvSet, parsePositiveInt } from "../../security.mjs";
import {
  createCardCatalog,
  createVersionedCatalogManager,
  loadCardCatalogFromFile,
} from "./catalog.mjs";
import { handleStsCommand, isStsCommandText } from "./commands.mjs";
import {
  formatCost,
  formatUpgradedCardName,
  getCharacterLabel,
  getGameLabel,
  getRarityLabel,
  getTypeLabel,
} from "./defaults.mjs";
import { cleanCardDescription, formatCardHistoryNote, resolveCardImagePath, sendCardReply } from "./responder.mjs";
import { createStsMemeStore, VALID_REPLY_MODES } from "./store.mjs";

export {
  createCardCatalog,
  createVersionedCatalogManager,
  extractUpgradeOption,
  extractVersionOption,
  loadCardCatalogFromFile,
  normalizeVersionTag,
  parseCardQueryIntent,
} from "./catalog.mjs";
export { formatUpgradedCardName } from "./defaults.mjs";
export { isStsCommandText } from "./commands.mjs";
export { formatCardHistoryNote, formatCardText, resolveCardImagePath } from "./responder.mjs";
export { createStsMemeStore } from "./store.mjs";

function parseBoolEnv(raw, fallback = false) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const v = String(raw).trim().toLowerCase();
  if (v === "1" || v === "true" || v === "yes" || v === "on") return true;
  if (v === "0" || v === "false" || v === "no" || v === "off") return false;
  return fallback;
}

/**
 * Create the optional Slay the Spire (StS1 + StS2) "（卡牌名）了" meme plugin for agy-qqofficialbot.
 * Disabled by default (`STS_MEME_ENABLED=0`) so existing deployments see zero behavior change.
 */
export function createStsMemePlugin({
  env = process.env,
  dataDir = "",
  botName = "AGYBot",
  logger = console,
  catalog: preloadedCatalog = null,
  randomFn = Math.random,
} = {}) {
  const enabled = parseBoolEnv(env.STS_MEME_ENABLED, false);
  const pluginDir = path.resolve(env.STS_MEME_DATA_DIR || path.join(dataDir || process.cwd(), "sts-meme"));
  const catalogFile = path.resolve(env.STS_MEME_CARDS_FILE || path.join(pluginDir, "cards.json"));
  const versionsDir = path.resolve(env.STS_MEME_VERSIONS_DIR || path.join(pluginDir, "versions"));
  const customImagesDir = path.resolve(env.STS_MEME_CUSTOM_IMAGES_DIR || path.join(pluginDir, "custom-images"));
  const renderedImagesDir = path.resolve(env.STS_MEME_RENDERED_IMAGES_DIR || path.join(pluginDir, "rendered-images"));
  const stateFile = path.join(pluginDir, "state.json");

  const defaultGameRaw = String(env.STS_MEME_DEFAULT_GAME || "sts2").trim().toLowerCase();
  const defaultGame = defaultGameRaw === "sts1" || defaultGameRaw === "sts2" ? defaultGameRaw : "sts2";
  const defaultGroupEnabled = parseBoolEnv(env.STS_MEME_DEFAULT_GROUP_ENABLED, true);
  const defaultCooldownSec = parsePositiveInt(env.STS_MEME_COOLDOWN_SEC, 30, 0, 3600);
  const defaultProbability = parsePositiveInt(env.STS_MEME_PROBABILITY, 100, 0, 100);
  const defaultReplyModeRaw = String(env.STS_MEME_REPLY_MODE || "image").trim().toLowerCase();
  const defaultReplyMode = VALID_REPLY_MODES.has(defaultReplyModeRaw) ? defaultReplyModeRaw : "image";
  const allowUnmentionedCmd = parseBoolEnv(env.STS_MEME_ALLOW_UNMENTIONED_CMD, false);
  const globalBlacklist = new Set(
    [...parseCsvSet(env.STS_MEME_GLOBAL_BLACKLIST)].map((w) => w.normalize("NFKC").toLowerCase())
  );

  if (!enabled) {
    return {
      enabled: false,
      allowUnmentionedCmd: false,
      catalog: null,
      versionManager: null,
      store: null,
      paths: { pluginDir, catalogFile, versionsDir, customImagesDir, renderedImagesDir, stateFile },
      isCommand: () => false,
      handleCommand: async () => false,
      handlePassiveGroupMessage: async () => ({ triggered: false }),
      searchCardsForMcp: async () => ({ ok: false, error: "STS meme plugin is disabled (set STS_MEME_ENABLED=1)" }),
      resolveCardForMcp: async () => ({ ok: false, error: "STS meme plugin is disabled (set STS_MEME_ENABLED=1)" }),
      getStatusLine: () => "关闭",
      flushSync: () => {},
    };
  }

  let catalog = preloadedCatalog;
  if (!catalog) {
    if (fs.existsSync(catalogFile)) {
      try {
        catalog = loadCardCatalogFromFile(catalogFile, { defaultGame });
        const s = catalog.getStats();
        logger.log(
          `[STS_MEME] loaded ${s.total} cards (StS1=${s.sts1}, StS2=${s.sts2}, autoTerms=${s.autoTriggerTerms}, defaultGame=${s.preferredGame}${s.version ? `, ver=${s.version}` : ""}) from ${catalogFile}`
        );
      } catch (err) {
        logger.warn(`[STS_MEME WARN] Failed to load catalog ${catalogFile}: ${err?.message || err}`);
        catalog = createCardCatalog([], { defaultGame });
      }
    } else {
      logger.warn(
        `[STS_MEME WARN] Enabled but catalog file not found at ${catalogFile}. Run scripts/build-sts-cards.mjs or copy config/sts-cards.example.json.`
      );
      catalog = createCardCatalog([], { defaultGame });
    }
  }

  const versionManager = createVersionedCatalogManager({
    latestCatalog: catalog,
    versionsDir,
    defaultGame,
    logger,
  });

  const store = createStsMemeStore({
    stateFile,
    defaultGroupEnabled,
    defaultCooldownSec,
    defaultProbability,
    defaultReplyMode,
    logger,
  });

  function isCommand(text) {
    return isStsCommandText(text);
  }

  async function handleCommand({
    rawText,
    chatKey,
    msg,
    isOwner,
    bot,
    checkAndRecordSend,
    recordRefEntry,
    appendHistory,
    extractRefIdxFromSendResp,
  }) {
    if (!isStsCommandText(rawText)) return false;
    return handleStsCommand({
      rawText,
      chatKey,
      msg,
      isOwner,
      catalog,
      versionManager,
      store,
      bot,
      customImagesDir,
      renderedImagesDir,
      checkAndRecordSend,
      recordRefEntry,
      appendHistory,
      extractRefIdxFromSendResp,
      botName,
      logger,
    });
  }

  /**
   * Process an unmentioned group message for "（卡牌名）了" automatic trigger.
   * Zero LLM tokens; respects group switch, cooldown, probability, and bot send limits.
   * Returns `{ triggered, historyNote?, ... }` so bot.mjs can also mirror the plain-text
   * note into background context without ever injecting images into LLM context.
   */
  async function handlePassiveGroupMessage({
    rawText,
    chatKey,
    msg,
    person,
    bot,
    checkAndRecordSend,
    recordRefEntry,
    appendHistory,
    extractRefIdxFromSendResp,
    now = Date.now(),
  }) {
    if (!rawText || !catalog || catalog.cards.length === 0) {
      return { triggered: false, reason: "no_catalog_or_text" };
    }
    if (msg?.kind !== "group" || !msg?.replyTarget) {
      return { triggered: false, reason: "not_group" };
    }

    const groupState = store.getGroupState(chatKey);
    if (!groupState.enabled) {
      return { triggered: false, reason: "group_disabled" };
    }

    const { groupBlacklist, groupWhitelist } = store.getGroupFilterSets(chatKey);
    const match = catalog.matchMemeTrigger(rawText, {
      groupBlacklist,
      groupWhitelist,
      globalBlacklist,
    });
    if (!match) {
      return { triggered: false, reason: "no_match" };
    }

    if (groupState.probability <= 0) {
      return { triggered: false, reason: "probability_zero", match };
    }
    if (groupState.probability < 100 && randomFn() * 100 >= groupState.probability) {
      return { triggered: false, reason: "probability_skip", match };
    }

    const cd = store.tryReserveCooldown(chatKey, now);
    if (!cd.ok) {
      return { triggered: false, reason: cd.reason, retryAfterSec: cd.retryAfterSec, match };
    }

    let sentRes;
    try {
      sentRes = await sendCardReply({
        bot,
        replyTarget: msg.replyTarget,
        chatKey,
        card: match.card,
        alternates: match.alternates,
        matchedTerm: match.matchedTerm,
        triggerMode: true,
        upgraded: Boolean(match.upgraded),
        historySource: "auto",
        isHistorical: false,
        replyMode: groupState.replyMode,
        customImagesDir,
        renderedImagesDir,
        checkAndRecordSend,
        recordRefEntry,
        appendHistory,
        extractRefIdxFromSendResp,
        botName,
        logger,
      });
    } catch (err) {
      store.releaseCooldown(chatKey, cd.reservedAt, cd.prevTimestamp);
      logger.warn(`[STS_MEME SEND_UNEXPECTED_ERR] chat=${chatKey} err=${err?.message || err}`);
      return { triggered: false, reason: err?.message || "send_failed", match };
    }

    if (!sentRes.sent) {
      store.releaseCooldown(chatKey, cd.reservedAt, cd.prevTimestamp);
      return { triggered: false, reason: sentRes.reason || "send_failed", match };
    }

    store.recordTrigger(chatKey, {
      cardUid: match.card.uid,
      personId: person?.id || "",
      personName: person?.name || "",
      now,
    });

    logger.log(
      `[STS_MEME HIT] chat=${chatKey} who=${person?.id || "?"} term="${match.matchedTerm}" card=${match.card.uid} fmt=${sentRes.format}${sentRes.imageSource ? `(${sentRes.imageSource})` : ""}`
    );

    return {
      triggered: true,
      match,
      format: sentRes.format,
      imageSource: sentRes.imageSource || null,
      messageId: sentRes.messageId || "",
      historyNote:
        sentRes.historyNote ||
        formatCardHistoryNote(match.card, {
          sentImage: sentRes.format !== "text",
          source: "auto",
          upgraded: Boolean(match.upgraded),
        }),
    };
  }

  /**
   * Search cards for the LLM via MCP (`sts_search_cards`).
   * Matches title, English name, aliases, character, and card effect description.
   */
  async function searchCardsForMcp({ query = "", game = "", version = "", limit = 10, upgraded = undefined } = {}) {
    const resolved = versionManager.getCatalogForVersion(version);
    if (!resolved.ok) {
      return { ok: false, error: resolved.error };
    }
    const targetCatalog = resolved.catalog;
    if (!targetCatalog || targetCatalog.cards.length === 0) {
      return { ok: false, error: "Card catalog is empty." };
    }
    const safeLimit = Math.max(1, Math.min(20, Math.floor(Number(limit) || 10)));
    const q = String(query || "").trim();
    if (!q) {
      return {
        ok: true,
        latest_version: versionManager.latestVersion || null,
        available_versions: versionManager.availableVersions,
        stats: targetCatalog.getStats(),
        results: [],
      };
    }

    const found = targetCatalog.searchCards(q, {
      limit: safeLimit,
      game: String(game || "").toLowerCase() === "all" ? "" : game,
      includeDescription: true,
      upgraded: typeof upgraded === "boolean" ? upgraded : undefined,
    });
    const list = found.exact.length > 0 ? found.exact : found.fuzzy;
    const results = [];
    for (const c of list) {
      const [img, upgImg] = await Promise.all([
        resolveCardImagePath(c, {
          customImagesDir,
          renderedImagesDir,
          isHistorical: resolved.isHistorical,
          upgraded: false,
        }),
        c.upgradable
          ? resolveCardImagePath(c, {
              customImagesDir,
              renderedImagesDir,
              isHistorical: resolved.isHistorical,
              upgraded: true,
            })
          : Promise.resolve(null),
      ]);
      results.push({
        uid: c.uid,
        game: c.game,
        game_label: getGameLabel(c.game),
        version: c.version || resolved.version || "",
        name_zh: c.name_zh,
        name_en: c.name_en,
        display_name:
          found.upgraded && c.upgradable
            ? formatUpgradedCardName(c.name_zh || c.name_en, true)
            : c.name_zh || c.name_en,
        character: getCharacterLabel(c.character),
        type: getTypeLabel(c.type),
        rarity: getRarityLabel(c.rarity),
        upgradable: Boolean(c.upgradable),
        cost: formatCost(c.cost, c.cost_upgraded),
        cost_upgraded: c.upgradable ? (c.cost_upgraded ?? c.cost) : null,
        star_cost: c.star_cost,
        star_cost_upgraded: c.upgradable ? (c.star_cost_upgraded ?? c.star_cost) : null,
        description: cleanCardDescription(c.description),
        description_upgraded: c.upgradable
          ? cleanCardDescription(c.description_upgraded || c.description)
          : "",
        has_image: Boolean(img),
        has_upgraded_image: Boolean(upgImg),
      });
    }
    return {
      ok: true,
      query: q,
      upgraded: Boolean(found.upgraded),
      version: resolved.version || versionManager.latestVersion || "latest",
      total_matches: results.length,
      results,
    };
  }

  /**
   * Resolve a single card + its verified image path for MCP `sts_send_card`.
   * Accepts Chinese name, English name, alias, or exact `uid` (including `{CardName}+` or `upgraded: true`)
   * so the LLM can send a base or upgraded card image in a single convenient tool call.
   */
  async function resolveCardForMcp({ cardQuery = "", game = "", version = "", upgraded = undefined } = {}) {
    const q = String(cardQuery || "").trim();
    if (!q) return { ok: false, error: "Missing required parameter: card" };

    const resolved = versionManager.getCatalogForVersion(version);
    if (!resolved.ok) return { ok: false, error: resolved.error };

    const targetCatalog = resolved.catalog;
    if (!targetCatalog || targetCatalog.cards.length === 0) {
      return { ok: false, error: "Card catalog is empty." };
    }

    const found = targetCatalog.searchCards(q, {
      limit: 6,
      game: String(game || "").toLowerCase() === "all" ? "" : game,
      includeDescription: false,
      upgraded: typeof upgraded === "boolean" ? upgraded : undefined,
    });
    const wantUpgraded = Boolean(found.upgraded);

    let picked = null;
    let alternates = [];
    if (found.exact.length > 0) {
      picked = found.exact[0];
      alternates = found.exact.slice(1);
    } else if (found.fuzzy.length === 1) {
      picked = found.fuzzy[0];
    } else if (found.fuzzy.length > 1) {
      return {
        ok: false,
        error: `Ambiguous card query "${q}". Pick a specific card name or uid from candidates.`,
        candidates: found.fuzzy.map((c) => ({
          uid: c.uid,
          name_zh: c.name_zh,
          name_en: c.name_en,
          game: c.game,
          upgradable: Boolean(c.upgradable),
          character: getCharacterLabel(c.character),
        })),
      };
    } else {
      return {
        ok: false,
        error: `Card not found for "${q}"${resolved.isHistorical ? ` in version ${resolved.version}` : ""}. Try sts_search_cards first.`,
      };
    }

    if (wantUpgraded && picked.upgradable === false) {
      const baseLabel = picked.name_zh || picked.name_en || picked.id;
      return {
        ok: false,
        upgradable: false,
        card_uid: picked.uid,
        card_name: baseLabel,
        error: `Card "${baseLabel}" (${picked.uid}) is non-upgradeable and has no "${formatUpgradedCardName(baseLabel, true)}" version. Remove "+" or pass upgraded: false to send the base card.`,
      };
    }

    const img = await resolveCardImagePath(picked, {
      customImagesDir,
      renderedImagesDir,
      isHistorical: resolved.isHistorical,
      upgraded: wantUpgraded,
    });

    return {
      ok: true,
      card: picked,
      upgraded: wantUpgraded,
      displayName: formatUpgradedCardName(picked.name_zh || picked.name_en, wantUpgraded),
      alternates,
      version: resolved.version || picked.version || versionManager.latestVersion || "",
      isHistorical: resolved.isHistorical,
      image: img,
      customImagesDir,
      renderedImagesDir,
    };
  }

  function getStatusLine(chatKey) {
    const st = store.getGroupState(chatKey);
    const cs = catalog.getStats();
    const ver = versionManager.latestVersion ? `, ${versionManager.latestVersion}` : "";
    return `${st.enabled ? "开" : "关"}(${st.replyMode}, cd=${st.cooldownSec}s, ${st.probability}%, 卡池=${cs.total}${ver})`;
  }

  return {
    enabled: true,
    allowUnmentionedCmd,
    catalog,
    versionManager,
    store,
    paths: { pluginDir, catalogFile, versionsDir, customImagesDir, renderedImagesDir, stateFile },
    isCommand,
    handleCommand,
    handlePassiveGroupMessage,
    searchCardsForMcp,
    resolveCardForMcp,
    getStatusLine,
    flushSync: () => store.flushSync(),
  };
}
