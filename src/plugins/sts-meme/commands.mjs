import { extractUpgradeOption, extractVersionOption } from "./catalog.mjs";
import { formatUpgradedCardName, getCharacterLabel, getGameLabel } from "./defaults.mjs";
import { sendCardReply } from "./responder.mjs";
import { VALID_REPLY_MODES } from "./store.mjs";

const STS_CMD_RE = /^\/sts(?:\s+([\s\S]*))?$/i;

export function isStsCommandText(text) {
  return STS_CMD_RE.test(String(text || "").trim());
}

function formatHelpText({ isOwner = false, latestVersion = "" } = {}) {
  const verHint = latestVersion ? `（默认最新 ${latestVersion}）` : "";
  const lines = [
    "【杀戮尖塔 塔言塔语（0-Token 指令）】",
    `- /sts <卡牌名>[+] [--upgrade|-u] [--version v0.xxx.x]：查卡图/详情${verHint}，末尾加 +（或 --upgrade）查升级卡，支持中英文/别名，加 1 或 2 指定初代/二代`,
    "- /sts versions：查看已收录的杀戮尖塔2历史版本列表",
    "- /sts rank：查看本群最常触发的卡牌 Top 10 与塔批排行",
    "- /sts stats：查看本群当前开关、冷却与卡池概况",
    "- /sts list：查看本群自定义黑白名单",
  ];
  if (isOwner) {
    lines.push("【管理员指令】");
    lines.push("- /sts on | off：开关本群「（卡牌名）了」自动触发");
    lines.push("- /sts cd <秒>：设置本群冷却时间（0–3600）");
    lines.push("- /sts prob <0-100>：设置本群触发概率（%）");
    lines.push("- /sts mode <image|text|both>：切换纯卡图 / 纯文本 / 图文模式");
    lines.push("- /sts ban <词> / /sts unban <词>：增删本群黑名单");
    lines.push("- /sts allow <词> / /sts unallow <词>：增删本群白名单");
  }
  return lines.join("\n");
}

function formatRankText(rankings, catalog) {
  if (!rankings || rankings.totalTriggers === 0) {
    return "本群还没有触发过「（卡牌名）了」梗，快在群里说出你的第一句塔言塔语吧！";
  }
  const lines = [`【本群塔言塔语榜单】累计触发 ${rankings.totalTriggers} 次`];

  if (rankings.topCards.length > 0) {
    lines.push("\n最常触发卡牌 Top 10：");
    rankings.topCards.forEach((item, idx) => {
      const card = catalog?.byUid?.get(item.uid);
      const label = card
        ? `${card.name_zh || card.name_en} (${getGameLabel(card.game)})`
        : item.uid;
      lines.push(`${idx + 1}. ${label} — ${item.count} 次`);
    });
  }

  if (rankings.topUsers.length > 0) {
    lines.push("\n本群塔批排行 Top 10：");
    rankings.topUsers.forEach((item, idx) => {
      lines.push(`${idx + 1}. ${item.name} — ${item.count} 次`);
    });
  }

  return lines.join("\n");
}

export async function handleStsCommand({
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
  logger = console,
}) {
  const m = String(rawText || "").trim().match(STS_CMD_RE);
  if (!m) return false;

  const argStr = String(m[1] || "").trim();

  const sendTextReply = async (text) => {
    const rl = checkAndRecordSend ? checkAndRecordSend(chatKey) : { allowed: true };
    if (!rl.allowed) return;
    await bot.sendText(msg.replyTarget, text);
  };

  if (!argStr || argStr.toLowerCase() === "help") {
    await sendTextReply(formatHelpText({ isOwner, latestVersion: versionManager?.latestVersion || "" }));
    return true;
  }

  const tokens = argStr.split(/\s+/);
  const sub = tokens[0].toLowerCase();
  const rest = argStr.slice(tokens[0].length).trim();

  if (sub === "versions" || sub === "vers" || sub === "版本") {
    const latest = versionManager?.latestVersion || "（未知）";
    const list = versionManager?.availableVersions || [];
    const lines = [`【已收录的杀戮尖塔2卡牌版本】`, `默认最新版本：${latest}`];
    if (list.length > 0) {
      lines.push(`历史版本（共 ${list.length} 个）：${list.join("、")}`);
      lines.push(`查历史版本用法：/sts <卡牌名> --version ${list[Math.min(1, list.length - 1)]}`);
    } else {
      lines.push("当前仅加载了默认最新版卡池。");
    }
    await sendTextReply(lines.join("\n"));
    return true;
  }

  if (sub === "rank" || sub === "top" || sub === "榜单") {
    const rankings = store.getRankings(chatKey, { topN: 10 });
    await sendTextReply(formatRankText(rankings, catalog));
    return true;
  }

  if (sub === "stats" || sub === "status" || sub === "info") {
    const st = store.getGroupState(chatKey);
    const catStats = catalog ? catalog.getStats() : { total: 0, sts1: 0, sts2: 0, autoTriggerTerms: 0 };
    const verInfo = versionManager?.latestVersion
      ? `最新 ${versionManager.latestVersion} / 历史快照 ${versionManager.availableVersions.length} 个`
      : "未标注";
    await sendTextReply(
      [
        `【本群塔言塔语状态】`,
        `自动触发：${st.enabled ? "开启" : "关闭"} | 回复模式：${st.replyMode} | 冷却：${st.cooldownSec}s | 概率：${st.probability}%`,
        `自定义名单：白名单 ${st.whitelist.length} 条 / 黑名单 ${st.blacklist.length} 条 | 累计触发：${st.totalTriggers} 次`,
        `已加载卡池：共 ${catStats.total} 张（StS1: ${catStats.sts1} / StS2: ${catStats.sts2}，可自动触发词条: ${catStats.autoTriggerTerms} | ${verInfo}）`,
      ].join("\n")
    );
    return true;
  }

  if (sub === "list") {
    const st = store.getGroupState(chatKey);
    await sendTextReply(
      [
        `【本群黑白名单】`,
        `白名单（强制允许自动触发）：${st.whitelist.length ? st.whitelist.join("、") : "（无）"}`,
        `黑名单（禁止自动触发）：${st.blacklist.length ? st.blacklist.join("、") : "（无）"}`,
      ].join("\n")
    );
    return true;
  }

  // Owner-only management commands
  const ownerSubs = new Set(["on", "off", "cd", "prob", "mode", "ban", "unban", "allow", "unallow"]);
  if (ownerSubs.has(sub)) {
    if (!isOwner) {
      await sendTextReply("仅管理员（OWNER_OPENIDS）可以修改本群的塔言塔语配置。");
      return true;
    }

    if (sub === "on" || sub === "off") {
      const next = sub === "on";
      store.setGroupEnabled(chatKey, next);
      await sendTextReply(`已${next ? "开启" : "关闭"}本群的「（卡牌名）了」自动接梗功能。`);
      return true;
    }

    if (sub === "cd") {
      const val = Number(rest);
      if (!rest || !Number.isFinite(val) || val < 0 || val > 3600) {
        await sendTextReply("用法：/sts cd <秒>（整数 0–3600）");
        return true;
      }
      const st = store.setGroupCooldown(chatKey, Math.floor(val));
      await sendTextReply(`本群自动触发冷却时间已设为 ${st.cooldownSec} 秒。`);
      return true;
    }

    if (sub === "prob") {
      const cleaned = rest.replace(/%$/, "").trim();
      const val = Number(cleaned);
      if (!cleaned || !Number.isFinite(val) || val < 0 || val > 100) {
        await sendTextReply("用法：/sts prob <0-100>（触发概率百分比）");
        return true;
      }
      const st = store.setGroupProbability(chatKey, Math.floor(val));
      await sendTextReply(`本群自动触发概率已设为 ${st.probability}%。`);
      return true;
    }

    if (sub === "mode") {
      const mLower = rest.toLowerCase();
      if (mLower === "llm") {
        await sendTextReply(
          "自动程序触发保持 0-Token 卡图/文本模式（image / text / both）；若要让 AI 选卡接梗，请直接 @机器人。"
        );
        return true;
      }
      if (!VALID_REPLY_MODES.has(mLower)) {
        await sendTextReply("用法：/sts mode <image|text|both>");
        return true;
      }
      const st = store.setGroupReplyMode(chatKey, mLower);
      await sendTextReply(`本群回复模式已切换为：${st.replyMode}。`);
      return true;
    }

    if (sub === "ban" || sub === "unban" || sub === "allow" || sub === "unallow") {
      if (!rest) {
        await sendTextReply(`用法：/sts ${sub} <卡牌名或词条>`);
        return true;
      }
      const listName = sub === "ban" || sub === "unban" ? "blacklist" : "whitelist";
      const action = sub === "ban" || sub === "allow" ? "add" : "remove";
      const res = store.mutateWordList(chatKey, listName, action, rest);
      if (!res.ok) {
        await sendTextReply(res.reason);
      } else if (!res.changed) {
        await sendTextReply(
          action === "add"
            ? `「${res.word}」本来就在本群${listName === "blacklist" ? "黑" : "白"}名单中。`
            : `本群${listName === "blacklist" ? "黑" : "白"}名单中没有「${res.word}」。`
        );
      } else {
        await sendTextReply(
          `已将「${res.word}」${action === "add" ? "加入" : "移出"}本群${listName === "blacklist" ? "黑名单（禁止自动触发）" : "白名单（允许自动触发）"}。`
        );
      }
      return true;
    }
  }

  // Card lookup with optional `--version v0.xxx.x`
  const verOpt = extractVersionOption(argStr);
  if (verOpt.invalidVersion) {
    await sendTextReply(
      `版本号格式不正确${verOpt.versionRaw ? `（${verOpt.versionRaw}）` : ""}。示例：/sts 万事无忧 --version v0.113.1`
    );
    return true;
  }

  let activeCatalog = catalog;
  let isHistorical = false;
  let requestedVerLabel = "";
  if (verOpt.version && versionManager) {
    const resolved = versionManager.getCatalogForVersion(verOpt.version);
    if (!resolved.ok) {
      await sendTextReply(resolved.error);
      return true;
    }
    activeCatalog = resolved.catalog;
    isHistorical = resolved.isHistorical;
    requestedVerLabel = resolved.version;
  }

  const upgOpt = extractUpgradeOption(verOpt.query);
  const queryText = upgOpt.query;
  if (!queryText) {
    await sendTextReply("请输入要查询的卡牌名，例如：/sts 耸肩无视+ 或 /sts 万事无忧 --version v0.113.1");
    return true;
  }

  if (!activeCatalog || activeCatalog.cards.length === 0) {
    await sendTextReply("卡池尚未加载（请先运行构建脚本生成 data/sts-meme/cards.json）。");
    return true;
  }

  const found = activeCatalog.searchCards(queryText, {
    limit: 8,
    upgraded: upgOpt.upgradeFlag ? true : undefined,
  });
  const wantUpgraded = Boolean(found.upgraded);
  const st = store.getGroupState(chatKey);

  if (found.exact.length > 0) {
    const primary = found.exact[0];
    const alternates = found.exact.slice(1);
    await sendCardReply({
      bot,
      replyTarget: msg.replyTarget,
      chatKey,
      card: primary,
      alternates,
      triggerMode: false,
      upgraded: wantUpgraded,
      historySource: "auto",
      isHistorical,
      replyMode: st.replyMode,
      customImagesDir,
      renderedImagesDir,
      checkAndRecordSend,
      recordRefEntry,
      appendHistory,
      extractRefIdxFromSendResp,
      botName,
      logger,
    });
    return true;
  }

  if (found.fuzzy.length === 1) {
    await sendCardReply({
      bot,
      replyTarget: msg.replyTarget,
      chatKey,
      card: found.fuzzy[0],
      alternates: [],
      triggerMode: false,
      upgraded: wantUpgraded,
      historySource: "auto",
      isHistorical,
      replyMode: st.replyMode,
      customImagesDir,
      renderedImagesDir,
      checkAndRecordSend,
      recordRefEntry,
      appendHistory,
      extractRefIdxFromSendResp,
      botName,
      logger,
    });
    return true;
  }

  if (found.fuzzy.length > 1) {
    const verSuffix = requestedVerLabel ? ` --version ${requestedVerLabel}` : "";
    const shownQuery = wantUpgraded ? formatUpgradedCardName(found.baseQuery || queryText, true) : queryText;
    const lines = [`未精确命中「${shownQuery}」${requestedVerLabel ? ` (${requestedVerLabel})` : ""}，你可能想查：`];
    found.fuzzy.forEach((c, idx) => {
      const g = c.game === "sts1" ? "1" : "2";
      const cmdCardName = formatUpgradedCardName(c.name_zh || c.name_en, wantUpgraded && c.upgradable !== false);
      lines.push(
        `${idx + 1}. ${c.name_zh || c.name_en}${c.name_en && c.name_zh ? ` (${c.name_en})` : ""} [${getGameLabel(c.game)} · ${getCharacterLabel(c.character)}] → /sts ${cmdCardName} ${g}${verSuffix}`
      );
    });
    await sendTextReply(lines.join("\n"));
    return true;
  }

  const missLabel = wantUpgraded ? formatUpgradedCardName(found.baseQuery || queryText, true) : queryText;
  await sendTextReply(
    `在${requestedVerLabel ? `版本 ${requestedVerLabel} 中` : "当前卡池中"}没有找到与「${missLabel}」相关的《杀戮尖塔》卡牌。`
  );
  return true;
}
