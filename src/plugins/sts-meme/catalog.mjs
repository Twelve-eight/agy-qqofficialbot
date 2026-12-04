import fs from "node:fs";
import path from "node:path";
import { isPathInsideDir } from "../../security.mjs";
import {
  computeDefaultAutoTrigger,
  DEFAULT_CARD_ALIASES,
  getCharacterLabel,
  LE_ALLOWED_AFTER_RE,
  LE_COMPOUND_NEXT_CHARS,
} from "./defaults.mjs";

const MAX_TERM_LENGTH = 40;
const VALID_GAMES = new Set(["sts1", "sts2"]);
export const SAFE_VERSION_RE = /^v\d+\.\d+\.\d+(?:-[a-z0-9._-]+)?$/i;

export function normalizeVersionTag(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.toLowerCase() === "latest") return "latest";
  const withV = /^v/i.test(s) ? `v${s.slice(1)}` : `v${s}`;
  if (!SAFE_VERSION_RE.test(withV) || withV.includes("..")) return "";
  return withV.toLowerCase();
}

/**
 * Extract `--version <ver>` or `-v <ver>` anywhere in a command argument string.
 * Returns `{ query, versionRaw, version, invalidVersion }`.
 */
export function extractVersionOption(rawArgs) {
  const input = String(rawArgs || "").trim();
  if (!input) return { query: "", versionRaw: "", version: "", invalidVersion: false };

  let versionRaw = "";
  const stripped = input
    .replace(/(?:^|\s)(?:--version|-v)(?:=|\s+)([^\s]+)/gi, (_, val) => {
      versionRaw = String(val || "").trim();
      return " ";
    })
    .replace(/\s+/g, " ")
    .trim();

  // Catch bare trailing `--version` / `-v` with missing value
  if (!versionRaw && /(?:^|\s)(?:--version|-v)$/i.test(stripped)) {
    return { query: stripped, versionRaw: "", version: "", invalidVersion: true };
  }

  if (!versionRaw) {
    return { query: stripped, versionRaw: "", version: "", invalidVersion: false };
  }

  const normalized = normalizeVersionTag(versionRaw);
  if (!normalized) {
    return { query: stripped, versionRaw, version: "", invalidVersion: true };
  }

  return {
    query: stripped,
    versionRaw,
    version: normalized === "latest" ? "" : normalized,
    invalidVersion: false,
  };
}

function normalizeSearchKey(raw) {
  return String(raw || "")
    .normalize("NFKC")
    .trim()
    .toLowerCase()
    .replace(/[\s\-_'’`·・.,，。!?！？:：()（）【】\[\]]+/g, "");
}

function normalizeTriggerText(raw) {
  return String(raw || "")
    .normalize("NFKC")
    .trim();
}

function toSafeSlug(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function normalizeCardEntry(raw, index, fallbackVersion = "") {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const nameZh = normalizeTriggerText(raw.name_zh || raw.name || "");
  const nameEn = String(raw.name_en || "").trim();
  if (!nameZh && !nameEn) return null;

  const gameRaw = String(raw.game || "sts1").trim().toLowerCase();
  const game = VALID_GAMES.has(gameRaw) ? gameRaw : "sts1";
  const rawId = String(raw.id || raw.class || nameEn || nameZh || `card_${index}`).trim();
  const slug = toSafeSlug(raw.slug || rawId) || `card_${index}`;
  const uid = String(raw.uid || `${game}:${rawId}`).trim();
  const version = normalizeVersionTag(raw.version || fallbackVersion) || "";

  const character = String(raw.character || raw.color || "colorless").trim().toLowerCase();
  const rarity = String(raw.rarity || raw.rarity_key || "common").trim().toLowerCase();
  const type = String(raw.type || raw.type_key || "skill").trim().toLowerCase();
  const cost = raw.cost !== undefined && raw.cost !== null ? raw.cost : null;
  const costUpgraded =
    raw.cost_upgraded !== undefined && raw.cost_upgraded !== null ? raw.cost_upgraded : null;
  const starCost =
    raw.star_cost !== undefined && raw.star_cost !== null
      ? raw.star_cost
      : raw.is_x_star_cost
        ? "X"
        : null;
  const description = String(raw.description || raw.description_zh || "").trim();
  const descriptionUpgraded = String(raw.description_upgraded || raw.upgrade_description || "").trim();
  const descriptionEn = String(raw.description_en || "").trim();
  const keywords = Array.isArray(raw.keywords)
    ? raw.keywords.map((k) => String(k || "").trim()).filter(Boolean)
    : [];
  const renderHash =
    typeof raw.render_hash === "string" && /^[a-f0-9]{8,64}$/i.test(raw.render_hash.trim())
      ? raw.render_hash.trim().toLowerCase()
      : "";

  // Aliases: merge JSON aliases + built-in curated aliases
  const aliasMap = new Map();
  const addAlias = (text, autoTrigger) => {
    const clean = normalizeTriggerText(text);
    if (!clean || clean.length > MAX_TERM_LENGTH || clean === nameZh) return;
    const prev = aliasMap.get(clean);
    aliasMap.set(clean, prev === true || Boolean(autoTrigger));
  };
  if (Array.isArray(raw.aliases)) {
    for (const entry of raw.aliases) {
      if (typeof entry === "string") {
        addAlias(entry, false);
      } else if (entry && typeof entry === "object" && typeof entry.text === "string") {
        addAlias(entry.text, entry.auto_trigger === true || entry.autoTrigger === true);
      }
    }
  }
  const curated = nameZh ? DEFAULT_CARD_ALIASES[nameZh] : null;
  if (Array.isArray(curated)) {
    for (const a of curated) addAlias(a.text, a.autoTrigger);
  }

  const autoTrigger =
    typeof raw.auto_trigger === "boolean"
      ? raw.auto_trigger
      : computeDefaultAutoTrigger(nameZh);

  return {
    uid,
    id: rawId,
    slug,
    game,
    version,
    name_zh: nameZh,
    name_en: nameEn,
    aliases: [...aliasMap.keys()],
    triggerAliases: [...aliasMap.entries()].filter(([, ok]) => ok).map(([t]) => t),
    character,
    rarity,
    type,
    cost,
    cost_upgraded: costUpgraded,
    star_cost: starCost,
    description,
    description_upgraded: descriptionUpgraded,
    description_en: descriptionEn,
    keywords,
    auto_trigger: autoTrigger,
    render_hash: renderHash,
    image: typeof raw.image === "string" ? raw.image.trim() : "",
  };
}

/**
 * Reversed Trie anchored immediately before "了".
 * Lookup from each "了" position scans backwards at most `maxTermLen` code points,
 * naturally yielding longest-match-first in O(count("了") * maxTermLen) with zero ReDoS risk.
 */
function createReverseTrieNode() {
  return {
    children: new Map(),
    terms: null, // Array<{ term, canonicalAuto, cards: Card[] }>
  };
}

function insertReverseTrie(root, term, entry) {
  const chars = [...term.toLowerCase()];
  if (chars.length === 0 || chars.length > MAX_TERM_LENGTH) return;
  let node = root;
  for (let i = chars.length - 1; i >= 0; i--) {
    const ch = chars[i];
    let next = node.children.get(ch);
    if (!next) {
      next = createReverseTrieNode();
      node.children.set(ch, next);
    }
    node = next;
  }
  if (!node.terms) node.terms = [];
  node.terms.push(entry);
}

/**
 * Build an in-memory searchable and auto-trigger-matchable card catalog.
 */
export function createCardCatalog(rawCards = [], { defaultGame = "sts2", catalogVersion = "" } = {}) {
  const preferredGame = VALID_GAMES.has(String(defaultGame || "").toLowerCase())
    ? String(defaultGame).toLowerCase()
    : "sts2";

  const cards = [];
  const byUid = new Map();
  const byNameZh = new Map(); // normalized zh -> Card[]
  const byNameEn = new Map(); // normalized en -> Card[]
  const byAlias = new Map(); // normalized alias -> Card[]

  for (let i = 0; i < rawCards.length; i++) {
    const card = normalizeCardEntry(rawCards[i], i, catalogVersion);
    if (!card) continue;
    if (byUid.has(card.uid)) continue;
    byUid.set(card.uid, card);
    cards.push(card);
  }

  // Sort cards deterministically: preferred game first, then sts2 -> sts1, then uid
  const gameOrder = (g) => (g === preferredGame ? 0 : g === "sts2" ? 1 : 2);
  const sortCardsByPref = (arr) =>
    arr.sort((a, b) => gameOrder(a.game) - gameOrder(b.game) || a.uid.localeCompare(b.uid));

  const termToGroup = new Map(); // exact lowercase term -> { term, canonicalAuto, cards: Card[] }

  const registerTerm = (term, card, allowAuto, isCanonicalName = false) => {
    const clean = normalizeTriggerText(term);
    if (!clean || [...clean].length < 2 || [...clean].length > MAX_TERM_LENGTH) return;
    const key = clean.toLowerCase();
    let grp = termToGroup.get(key);
    if (!grp) {
      grp = { term: clean, canonicalAuto: false, isCanonicalName: false, cards: [] };
      termToGroup.set(key, grp);
    }
    if (!grp.cards.some((c) => c.uid === card.uid)) {
      grp.cards.push(card);
    }
    if (allowAuto) grp.canonicalAuto = true;
    if (isCanonicalName) grp.isCanonicalName = true;
  };

  for (const card of cards) {
    if (card.name_zh) {
      const k = normalizeSearchKey(card.name_zh);
      if (k) {
        if (!byNameZh.has(k)) byNameZh.set(k, []);
        byNameZh.get(k).push(card);
      }
      registerTerm(card.name_zh, card, card.auto_trigger, true);
    }
    if (card.name_en) {
      const k = normalizeSearchKey(card.name_en);
      if (k) {
        if (!byNameEn.has(k)) byNameEn.set(k, []);
        byNameEn.get(k).push(card);
      }
    }
    for (const alias of card.aliases) {
      const k = normalizeSearchKey(alias);
      if (k) {
        if (!byAlias.has(k)) byAlias.set(k, []);
        byAlias.get(k).push(card);
      }
      const allowAuto = card.triggerAliases.includes(alias);
      if (/[\u4e00-\u9fff]/.test(alias)) {
        registerTerm(alias, card, allowAuto);
      }
    }
  }

  for (const arr of byNameZh.values()) sortCardsByPref(arr);
  for (const arr of byNameEn.values()) sortCardsByPref(arr);
  for (const arr of byAlias.values()) sortCardsByPref(arr);

  const reverseTrie = createReverseTrieNode();
  let autoTriggerTermCount = 0;
  for (const grp of termToGroup.values()) {
    sortCardsByPref(grp.cards);
    if (grp.canonicalAuto) autoTriggerTermCount++;
    insertReverseTrie(reverseTrie, grp.term, grp);
  }

  // Pre-build search records for fuzzy lookup (including optional description & character search for MCP)
  const searchIndex = cards.map((card) => ({
    card,
    zhNorm: normalizeSearchKey(card.name_zh),
    enNorm: normalizeSearchKey(card.name_en),
    aliasNorms: card.aliases.map(normalizeSearchKey).filter(Boolean),
    uidNorm: normalizeSearchKey(card.uid),
    charNorm: normalizeSearchKey(`${card.character} ${getCharacterLabel(card.character)}`),
    descNorm: normalizeSearchKey(card.description),
  }));

  function pickPreferredCard(cardList, preferredOverride = null) {
    if (!Array.isArray(cardList) || cardList.length === 0) return null;
    if (preferredOverride && VALID_GAMES.has(preferredOverride)) {
      const exact = cardList.find((c) => c.game === preferredOverride);
      if (exact) return exact;
    }
    return cardList[0];
  }

  function isTermAllowedForAutoTrigger(grp, { groupBlacklist, groupWhitelist, globalBlacklist } = {}) {
    const termLower = grp.term.toLowerCase();
    const cardNamesLower = grp.cards.map((c) => c.name_zh.toLowerCase()).filter(Boolean);
    const matchesBlacklist = (set) => {
      if (!set || set.size === 0) return false;
      if (set.has(termLower) || set.has(grp.term)) return true;
      for (const n of cardNamesLower) {
        if (set.has(n)) return true;
      }
      return false;
    };
    const matchesWhitelist = (set) => {
      if (!set || set.size === 0) return false;
      if (set.has(termLower) || set.has(grp.term)) return true;
      // Only let card-name whitelist entries enable canonical card names (never non-auto short aliases)
      if (grp.isCanonicalName) {
        for (const n of cardNamesLower) {
          if (set.has(n)) return true;
        }
      }
      return false;
    };

    // Priority: Group Blacklist > Group Whitelist > Global Blacklist > Card/Term default auto_trigger
    if (matchesBlacklist(groupBlacklist)) return false;
    if (matchesWhitelist(groupWhitelist)) return true;
    if (matchesBlacklist(globalBlacklist)) return false;
    return grp.canonicalAuto;
  }

  /**
   * Detect "（卡牌名）了" meme utterances in a chat message.
   * Scans every "了" position and walks the reverse Trie backwards for longest-match-first.
   */
  function matchMemeTrigger(
    rawMessage,
    { groupBlacklist = null, groupWhitelist = null, globalBlacklist = null, preferredGameOverride = null } = {}
  ) {
    const text = normalizeTriggerText(rawMessage);
    if (!text || !text.includes("了")) return null;

    const cleanText = text.replace(/https?:\/\/\S+/gi, " ");
    const chars = [...cleanText];
    const lowerChars = chars.map((ch) => ch.toLowerCase());

    let bestMatch = null;

    for (let i = 1; i < chars.length; i++) {
      if (chars[i] !== "了") continue;

      const nextChar = i + 1 < chars.length ? chars[i + 1] : "";
      if (nextChar) {
        if (LE_COMPOUND_NEXT_CHARS.has(nextChar)) continue;
        if (!LE_ALLOWED_AFTER_RE.test(nextChar)) continue;
      }

      let node = reverseTrie;
      let longestAtThisLe = null;

      for (let j = i - 1; j >= 0 && i - j <= MAX_TERM_LENGTH; j--) {
        const nextNode = node.children.get(lowerChars[j]);
        if (!nextNode) break;
        node = nextNode;

        if (node.terms && node.terms.length > 0) {
          for (const grp of node.terms) {
            if (
              !isTermAllowedForAutoTrigger(grp, {
                groupBlacklist,
                groupWhitelist,
                globalBlacklist,
              })
            ) {
              continue;
            }
            const termLen = i - j;
            if (!longestAtThisLe || termLen > longestAtThisLe.termLen) {
              longestAtThisLe = {
                grp,
                termLen,
                startIdx: j,
                leIndex: i,
              };
            }
          }
        }
      }

      if (longestAtThisLe) {
        if (
          !bestMatch ||
          longestAtThisLe.termLen > bestMatch.termLen ||
          (longestAtThisLe.termLen === bestMatch.termLen && longestAtThisLe.leIndex > bestMatch.leIndex)
        ) {
          bestMatch = longestAtThisLe;
        }
      }
    }

    if (!bestMatch) return null;
    const card = pickPreferredCard(bestMatch.grp.cards, preferredGameOverride);
    if (!card) return null;
    const alternates = bestMatch.grp.cards.filter((c) => c.uid !== card.uid);
    const excerptStart = Math.max(0, bestMatch.startIdx - 4);
    const excerptEnd = Math.min(chars.length, bestMatch.leIndex + 6);

    return {
      matchedTerm: bestMatch.grp.term,
      card,
      alternates,
      leIndex: bestMatch.leIndex,
      excerpt: chars.slice(excerptStart, excerptEnd).join(""),
    };
  }

  /**
   * Search cards for `/sts <query>` and `sts_search_cards` / `sts_send_card`.
   */
  function searchCards(rawQuery, { limit = 8, game = "", includeDescription = false } = {}) {
    let q = String(rawQuery || "").trim();
    if (!q) return { gameFilter: null, exact: [], fuzzy: [] };

    let gameFilter = VALID_GAMES.has(String(game || "").toLowerCase()) ? String(game).toLowerCase() : null;
    if (!gameFilter) {
      const prefixMatch = q.match(/^(?:sts)?([12])\s+(.+)$/i);
      const suffixMatch = !prefixMatch ? q.match(/^(.+?)\s+(?:sts)?([12])$/i) : null;
      const colonMatch = !prefixMatch && !suffixMatch ? q.match(/^(sts[12]):(.+)$/i) : null;

      if (prefixMatch) {
        gameFilter = `sts${prefixMatch[1]}`;
        q = prefixMatch[2].trim();
      } else if (suffixMatch) {
        gameFilter = `sts${suffixMatch[2]}`;
        q = suffixMatch[1].trim();
      } else if (colonMatch) {
        gameFilter = colonMatch[1].toLowerCase();
        q = colonMatch[2].trim();
      }
    }

    const norm = normalizeSearchKey(q);
    if (!norm) return { gameFilter, exact: [], fuzzy: [] };

    const filterByGame = (list) => (gameFilter ? list.filter((c) => c.game === gameFilter) : list);

    const exactList = [];
    const seen = new Set();
    const pushUnique = (target, c) => {
      if (!seen.has(c.uid)) {
        seen.add(c.uid);
        target.push(c);
      }
    };

    const rawUidHit = byUid.get(q) || (gameFilter ? byUid.get(`${gameFilter}:${q}`) : null);
    if (rawUidHit && (!gameFilter || rawUidHit.game === gameFilter)) {
      pushUnique(exactList, rawUidHit);
    }

    for (const map of [byNameZh, byNameEn, byAlias]) {
      const hits = map.get(norm);
      if (hits) {
        for (const c of filterByGame(hits)) pushUnique(exactList, c);
      }
    }

    if (exactList.length > 0) {
      sortCardsByPref(exactList);
      return { gameFilter, exact: exactList.slice(0, limit), fuzzy: [] };
    }

    const scored = [];
    for (const rec of searchIndex) {
      if (gameFilter && rec.card.game !== gameFilter) continue;
      let score = 0;
      if (rec.zhNorm.startsWith(norm)) score = Math.max(score, 100 - (rec.zhNorm.length - norm.length));
      else if (rec.zhNorm.includes(norm)) score = Math.max(score, 70 - (rec.zhNorm.length - norm.length));

      if (rec.enNorm.startsWith(norm)) score = Math.max(score, 90 - Math.min(30, rec.enNorm.length - norm.length));
      else if (rec.enNorm.includes(norm)) score = Math.max(score, 60 - Math.min(30, rec.enNorm.length - norm.length));

      for (const a of rec.aliasNorms) {
        if (a.startsWith(norm)) score = Math.max(score, 85 - (a.length - norm.length));
        else if (a.includes(norm)) score = Math.max(score, 55 - (a.length - norm.length));
      }

      if (includeDescription) {
        if (rec.charNorm.includes(norm)) score = Math.max(score, 35);
        if (rec.descNorm.includes(norm)) score = Math.max(score, 25);
      }

      if (score > 0) {
        scored.push({ card: rec.card, score });
      }
    }

    scored.sort(
      (a, b) =>
        b.score - a.score ||
        gameOrder(a.card.game) - gameOrder(b.card.game) ||
        a.card.name_zh.length - b.card.name_zh.length ||
        a.card.uid.localeCompare(b.card.uid)
    );

    return {
      gameFilter,
      exact: [],
      fuzzy: scored.slice(0, limit).map((x) => x.card),
    };
  }

  function getStats() {
    let sts1Count = 0;
    let sts2Count = 0;
    let autoCount = 0;
    for (const c of cards) {
      if (c.game === "sts1") sts1Count++;
      else if (c.game === "sts2") sts2Count++;
      if (c.auto_trigger) autoCount++;
    }
    return {
      total: cards.length,
      sts1: sts1Count,
      sts2: sts2Count,
      autoTriggerCards: autoCount,
      autoTriggerTerms: autoTriggerTermCount,
      preferredGame,
      version: catalogVersion || "",
    };
  }

  return {
    cards,
    byUid,
    preferredGame,
    catalogVersion: catalogVersion || "",
    matchMemeTrigger,
    searchCards,
    getStats,
  };
}

/**
 * Load a card catalog JSON file from disk.
 * Accepts either `{ version?, cards: [...] }` or a plain top-level array `[...]`.
 */
export function loadCardCatalogFromFile(filePath, opts = {}) {
  const resolved = path.resolve(filePath);
  const rawText = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(rawText);
  const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.cards) ? parsed.cards : null;
  if (!list) {
    throw new Error(`Invalid card catalog JSON format in ${resolved}: expected array or { cards: [] }`);
  }
  const catalogVersion =
    opts.catalogVersion || (typeof parsed?.version === "string" ? parsed.version : "") ||
    (typeof parsed?.sts2_version === "string" ? parsed.sts2_version : "");
  return createCardCatalog(list, { ...opts, catalogVersion });
}

/**
 * Lazy-loaded, fail-closed versioned snapshot manager for `--version v0.xxx.x`.
 * Reads `<versionsDir>/index.json` and `<versionsDir>/<ver>/cards.json`.
 */
export function createVersionedCatalogManager({
  latestCatalog,
  versionsDir = "",
  defaultGame = "sts2",
  logger = console,
} = {}) {
  const cache = new Map();
  let availableVersions = [];
  let latestVersionLabel = latestCatalog?.catalogVersion || "";

  function scanVersions() {
    availableVersions = [];
    if (!versionsDir || !fs.existsSync(versionsDir)) return;
    const indexFile = path.join(versionsDir, "index.json");
    if (fs.existsSync(indexFile)) {
      try {
        const idx = JSON.parse(fs.readFileSync(indexFile, "utf8"));
        if (typeof idx?.latest === "string" && normalizeVersionTag(idx.latest)) {
          latestVersionLabel = normalizeVersionTag(idx.latest);
        }
        if (Array.isArray(idx?.versions)) {
          for (const v of idx.versions) {
            const norm = normalizeVersionTag(v);
            if (norm && norm !== "latest" && !availableVersions.includes(norm)) {
              availableVersions.push(norm);
            }
          }
        }
        return;
      } catch (err) {
        logger.warn(`[STS_MEME WARN] Failed to parse versions/index.json: ${err?.message || err}`);
      }
    }
    try {
      for (const ent of fs.readdirSync(versionsDir, { withFileTypes: true })) {
        if (!ent.isDirectory()) continue;
        const norm = normalizeVersionTag(ent.name);
        if (norm && norm !== "latest" && fs.existsSync(path.join(versionsDir, ent.name, "cards.json"))) {
          availableVersions.push(norm);
        }
      }
      availableVersions.sort().reverse();
    } catch {}
  }

  scanVersions();

  function getCatalogForVersion(rawVersion) {
    if (!rawVersion || String(rawVersion).trim().toLowerCase() === "latest") {
      return { ok: true, catalog: latestCatalog, version: latestVersionLabel || "latest", isHistorical: false };
    }
    const ver = normalizeVersionTag(rawVersion);
    if (!ver || ver === "latest") {
      return { ok: false, error: `无效的版本号格式：${rawVersion}（示例：--version v0.114.0）` };
    }
    if (latestVersionLabel && ver.toLowerCase() === latestVersionLabel.toLowerCase()) {
      return { ok: true, catalog: latestCatalog, version: latestVersionLabel, isHistorical: false };
    }

    const cacheKey = ver.toLowerCase();
    if (cache.has(cacheKey)) {
      return { ok: true, catalog: cache.get(cacheKey), version: ver, isHistorical: true };
    }

    if (!versionsDir || !fs.existsSync(versionsDir)) {
      return { ok: false, error: `当前未安装历史版本库（未找到 ${ver}）。` };
    }

    let rootReal;
    try {
      rootReal = fs.realpathSync(versionsDir);
    } catch {
      return { ok: false, error: `无法访问历史版本目录。` };
    }

    const targetDir = path.resolve(rootReal, ver);
    const targetFile = path.join(targetDir, "cards.json");
    if (!isPathInsideDir(targetFile, rootReal) || !fs.existsSync(targetFile)) {
      const hint =
        availableVersions.length > 0
          ? `可用版本：${availableVersions.slice(0, 12).join(", ")}${availableVersions.length > 12 ? " ..." : ""}（发 /sts versions 查看全部）`
          : "当前仅加载了最新版卡池。";
      return { ok: false, error: `未收录版本 ${ver}。${hint}` };
    }

    try {
      const targetReal = fs.realpathSync(targetFile);
      if (!isPathInsideDir(targetReal, rootReal)) {
        return { ok: false, error: `拒绝访问越界版本路径：${ver}` };
      }
      const cat = loadCardCatalogFromFile(targetReal, { defaultGame, catalogVersion: ver });
      cache.set(cacheKey, cat);
      return { ok: true, catalog: cat, version: ver, isHistorical: true };
    } catch (err) {
      return { ok: false, error: `加载版本 ${ver} 失败：${err?.message || err}` };
    }
  }

  return {
    get latestVersion() {
      return latestVersionLabel || latestCatalog?.catalogVersion || "";
    },
    get availableVersions() {
      return [...availableVersions];
    },
    getCatalogForVersion,
  };
}
