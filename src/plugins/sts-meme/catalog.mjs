import fs from "node:fs";
import path from "node:path";
import { isPathInsideDir } from "../../security.mjs";
import {
  computeDefaultAutoTrigger,
  DEFAULT_CARD_ALIASES,
  formatUpgradedCardName,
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

/**
 * Extract `--upgrade` / `-u` flags anywhere in a command or query string.
 * Returns `{ query, upgradeFlag }`.
 */
export function extractUpgradeOption(rawArgs) {
  const input = String(rawArgs || "").trim();
  if (!input) return { query: "", upgradeFlag: false };

  let upgradeFlag = false;
  let rest = input;
  const flagRe = /(?:^|\s)(?:--upgrade|-u)(?=\s|$)/i;
  while (flagRe.test(rest)) {
    upgradeFlag = true;
    rest = rest.replace(flagRe, " ").trim();
  }
  return {
    query: rest.replace(/\s+/g, " ").trim(),
    upgradeFlag,
  };
}

/**
 * Separate upgraded intent (`+` / fullwidth `＋` / `--upgrade` / `-u` / explicit `upgraded` override)
 * from the base lookup query without mutating `normalizeSearchKey`.
 * Handles generation selectors both before and after `+` (e.g. `耸肩无视+`, `耸肩无视＋`,
 * `Shrug It Off+`, `1 耸肩无视+`, `耸肩无视+ 1`, `耸肩无视 1+`, `sts2:SHRUG_IT_OFF+`).
 */
export function parseCardQueryIntent(rawInput, { upgradedOverride = undefined } = {}) {
  const raw = String(rawInput || "").trim();
  if (!raw) {
    return {
      rawQuery: "",
      baseQuery: "",
      upgraded: typeof upgradedOverride === "boolean" ? upgradedOverride : false,
      hasPlusSuffix: false,
      upgradeFlag: false,
    };
  }

  const { query: withoutFlag, upgradeFlag } = extractUpgradeOption(raw);
  const nfkc = withoutFlag.normalize("NFKC").trim();

  let baseQuery = withoutFlag;
  let hasPlusSuffix = false;

  // Case A: trailing `+` before a trailing generation selector, e.g. `耸肩无视+ 1` or `耸肩无视＋ sts2`
  const plusBeforeGen = nfkc.match(/^(.+?)\+\s+((?:sts)?[12])$/i);
  if (plusBeforeGen && plusBeforeGen[1].trim()) {
    baseQuery = `${plusBeforeGen[1].trim()} ${plusBeforeGen[2].trim()}`;
    hasPlusSuffix = true;
  } else if (nfkc.endsWith("+")) {
    // Case B: trailing `+` / `＋` at the end of the query, e.g. `耸肩无视+`, `Shrug It Off+`, `耸肩无视 1+`
    const stripped = nfkc.slice(0, -1).trim();
    baseQuery = stripped;
    hasPlusSuffix = true;
  }

  const detectedUpgraded = upgradeFlag || hasPlusSuffix;
  const upgraded = typeof upgradedOverride === "boolean" ? upgradedOverride : detectedUpgraded;

  return {
    rawQuery: withoutFlag,
    baseQuery,
    upgraded,
    hasPlusSuffix,
    upgradeFlag,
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
  const starCostUpgraded =
    raw.star_cost_upgraded !== undefined && raw.star_cost_upgraded !== null
      ? raw.star_cost_upgraded
      : null;
  const description = String(raw.description || raw.description_zh || "").trim();
  const descriptionUpgraded = String(raw.description_upgraded || raw.upgrade_description || "").trim();
  const descriptionEn = String(raw.description_en || "").trim();
  const keywords = Array.isArray(raw.keywords)
    ? raw.keywords.map((k) => String(k || "").trim()).filter(Boolean)
    : [];
  const hasUpgradeDiff =
    Boolean(descriptionUpgraded) ||
    (costUpgraded !== null && costUpgraded !== cost) ||
    (starCostUpgraded !== null && starCostUpgraded !== starCost);
  const nonUpgradableKind =
    type === "curse" ||
    type === "status" ||
    type === "quest" ||
    rarity === "curse" ||
    rarity === "status" ||
    rarity === "quest";
  const upgradable =
    typeof raw.upgradable === "boolean"
      ? raw.upgradable
      : nonUpgradableKind
        ? hasUpgradeDiff
        : true;
  const renderHash =
    typeof raw.render_hash === "string" && /^[a-f0-9]{8,64}$/i.test(raw.render_hash.trim())
      ? raw.render_hash.trim().toLowerCase()
      : "";
  const renderHashUpgraded =
    typeof raw.render_hash_upgraded === "string" && /^[a-f0-9]{8,64}$/i.test(raw.render_hash_upgraded.trim())
      ? raw.render_hash_upgraded.trim().toLowerCase()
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
    star_cost_upgraded: starCostUpgraded,
    upgradable,
    description,
    description_upgraded: descriptionUpgraded,
    description_en: descriptionEn,
    keywords,
    auto_trigger: autoTrigger,
    render_hash: renderHash,
    render_hash_upgraded: renderHashUpgraded,
    image: typeof raw.image === "string" ? raw.image.trim() : "",
    image_upgraded: typeof raw.image_upgraded === "string" ? raw.image_upgraded.trim() : "",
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
    descUpgNorm: normalizeSearchKey(card.description_upgraded),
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

      let longestAtThisLe = null;

      const scanTrieFrom = (endIdx, isPlus) => {
        let node = reverseTrie;
        for (let j = endIdx; j >= 0 && endIdx - j + 1 <= MAX_TERM_LENGTH; j--) {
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
              if (isPlus) {
                const candidate = pickPreferredCard(grp.cards, preferredGameOverride);
                if (!candidate?.upgradable && !grp.cards.some((c) => c.upgradable)) {
                  continue;
                }
              }
              const termLen = endIdx - j + 1;
              const spanLen = i - j;
              if (
                !longestAtThisLe ||
                spanLen > longestAtThisLe.spanLen ||
                (spanLen === longestAtThisLe.spanLen && !isPlus && longestAtThisLe.upgraded)
              ) {
                longestAtThisLe = {
                  grp,
                  termLen,
                  spanLen,
                  startIdx: j,
                  leIndex: i,
                  upgraded: isPlus,
                };
              }
            }
          }
        }
      };

      // 1. Scan literal card/alias terms right before "了"
      scanTrieFrom(i - 1, false);
      // 2. Scan upgraded "{卡牌名}+了" / "{别名}＋了" (NFKC already normalized fullwidth ＋ -> +)
      if (i >= 2 && chars[i - 1] === "+") {
        scanTrieFrom(i - 2, true);
      }

      if (longestAtThisLe) {
        if (
          !bestMatch ||
          longestAtThisLe.spanLen > bestMatch.spanLen ||
          (longestAtThisLe.spanLen === bestMatch.spanLen && longestAtThisLe.leIndex > bestMatch.leIndex)
        ) {
          bestMatch = longestAtThisLe;
        }
      }
    }

    if (!bestMatch) return null;
    const eligibleCards = bestMatch.upgraded
      ? bestMatch.grp.cards.filter((c) => c.upgradable)
      : bestMatch.grp.cards;
    const card = pickPreferredCard(
      eligibleCards.length > 0 ? eligibleCards : bestMatch.grp.cards,
      preferredGameOverride
    );
    if (!card) return null;
    const alternates = (eligibleCards.length > 0 ? eligibleCards : bestMatch.grp.cards).filter(
      (c) => c.uid !== card.uid
    );
    const excerptStart = Math.max(0, bestMatch.startIdx - 4);
    const excerptEnd = Math.min(chars.length, bestMatch.leIndex + 6);

    return {
      matchedTerm: bestMatch.upgraded
        ? formatUpgradedCardName(bestMatch.grp.term, true)
        : bestMatch.grp.term,
      baseTerm: bestMatch.grp.term,
      upgraded: Boolean(bestMatch.upgraded),
      card,
      alternates,
      leIndex: bestMatch.leIndex,
      excerpt: chars.slice(excerptStart, excerptEnd).join(""),
    };
  }

  /**
   * Search cards for `/sts <query>` and `sts_search_cards` / `sts_send_card`.
   */
  function searchCards(
    rawQuery,
    { limit = 8, game = "", includeDescription = false, upgraded: upgradedOverride = undefined } = {}
  ) {
    const intent = parseCardQueryIntent(rawQuery, { upgradedOverride });
    let q = intent.rawQuery;
    if (!q) {
      return { gameFilter: null, upgraded: intent.upgraded, baseQuery: "", exact: [], fuzzy: [] };
    }

    const splitGameFilter = (inputStr) => {
      let rest = String(inputStr || "").trim();
      let gf = VALID_GAMES.has(String(game || "").toLowerCase()) ? String(game).toLowerCase() : null;
      if (!gf && rest) {
        const prefixMatch = rest.match(/^(?:sts)?([12])\s+(.+)$/i);
        const suffixMatch = !prefixMatch ? rest.match(/^(.+?)\s+(?:sts)?([12])$/i) : null;
        const colonMatch = !prefixMatch && !suffixMatch ? rest.match(/^(sts[12]):(.+)$/i) : null;

        if (prefixMatch) {
          gf = `sts${prefixMatch[1]}`;
          rest = prefixMatch[2].trim();
        } else if (suffixMatch) {
          gf = `sts${suffixMatch[2]}`;
          rest = suffixMatch[1].trim();
        } else if (colonMatch) {
          gf = colonMatch[1].toLowerCase();
          rest = colonMatch[2].trim();
        }
      }
      return { gf, rest };
    };

    const findExactForTerm = (termStr, gf) => {
      const termNorm = normalizeSearchKey(termStr);
      if (!termNorm) return [];
      const filterByGame = (list) => (gf ? list.filter((c) => c.game === gf) : list);
      const list = [];
      const seen = new Set();
      const pushUnique = (c) => {
        if (!seen.has(c.uid)) {
          seen.add(c.uid);
          list.push(c);
        }
      };

      const rawUidHit = byUid.get(termStr) || (gf ? byUid.get(`${gf}:${termStr}`) : null);
      if (rawUidHit && (!gf || rawUidHit.game === gf)) {
        pushUnique(rawUidHit);
      }

      for (const map of [byNameZh, byNameEn, byAlias]) {
        const hits = map.get(termNorm);
        if (hits) {
          for (const c of filterByGame(hits)) pushUnique(c);
        }
      }
      if (list.length > 0) sortCardsByPref(list);
      return list;
    };

    // Guard: if a card's actual canonical name/alias/uid contains a trailing `+` (e.g. "C++"),
    // check the un-stripped literal string first!
    // - When neither `--upgrade`/`-u` nor `upgradedOverride` was supplied: `"C++"` resolves to base `"C++"` (`upgraded: false`), whereas `"C+++"` falls through to `baseQuery = "C++"` (`upgraded: true`).
    // - When `--upgrade`/`-u` or `upgradedOverride` WAS supplied (e.g. `searchCards("C++", { upgraded: true })` or `/sts C++ --upgrade`): `"C++"` resolves to `"C++"` with `upgraded: intent.upgraded`!
    if (intent.hasPlusSuffix) {
      const litSplit = splitGameFilter(intent.rawQuery);
      const literalExact = findExactForTerm(litSplit.rest, litSplit.gf);
      if (literalExact.length > 0) {
        const litUpgraded =
          typeof upgradedOverride === "boolean"
            ? upgradedOverride
            : Boolean(intent.upgradeFlag);
        return {
          gameFilter: litSplit.gf,
          upgraded: litUpgraded,
          baseQuery: litSplit.rest,
          exact: literalExact.slice(0, limit),
          fuzzy: [],
        };
      }
    }

    const baseSplit = splitGameFilter(intent.baseQuery);
    const gameFilter = baseSplit.gf;
    q = baseSplit.rest;
    const effectiveUpgraded = intent.upgraded;

    const norm = normalizeSearchKey(q);
    if (!norm) {
      return { gameFilter, upgraded: effectiveUpgraded, baseQuery: q, exact: [], fuzzy: [] };
    }

    const exactList = findExactForTerm(q, gameFilter);
    if (exactList.length > 0) {
      return {
        gameFilter,
        upgraded: effectiveUpgraded,
        baseQuery: q,
        exact: exactList.slice(0, limit),
        fuzzy: [],
      };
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
        if (rec.descNorm.includes(norm) || (rec.descUpgNorm && rec.descUpgNorm.includes(norm))) {
          score = Math.max(score, 25);
        }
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
      upgraded: effectiveUpgraded,
      baseQuery: q,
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
