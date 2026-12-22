#!/usr/bin/env node
/**
 * Idempotent QQ Official Bot Slash Command Panel sync CLI (`/v2/panels`).
 *
 * Examples:
 *   node scripts/sync-qq-panels.mjs --env /etc/agy-qqbot/env --scope group --target <GROUP_OPENID> --dry-run
 *   node scripts/sync-qq-panels.mjs --env /etc/agy-qqbot/env --scope group --target all --prefix slash
 *   node scripts/sync-qq-panels.mjs --env /etc/agy-qqbot/env --scope group --list
 *   node scripts/sync-qq-panels.mjs --env /etc/agy-qqbot/env --delete <PANEL_ID>
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { QQBot } from "@tencent-connect/qqbot-nodejs";
import { deletePanel, listAllPanels, syncPanelIdempotent, VALID_PANEL_SCOPES } from "../src/qq-admin-api.mjs";
import { parseDotEnvText, loadSecretWithCredential } from "../src/security.mjs";

function parseArgs(argv) {
  const opts = {
    envFile: "",
    secretFile: "",
    scope: "group",
    target: "all",
    remark: "",
    prefix: "slash", // slash ("/sts") | bare ("sts")
    includeReset: false,
    includeVote: true,
    includeSts: true,
    itemsFile: "",
    dryRun: false,
    list: false,
    deleteId: "",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--env" && i + 1 < argv.length) opts.envFile = argv[++i];
    else if (a === "--secret-file" && i + 1 < argv.length) opts.secretFile = argv[++i];
    else if (a === "--scope" && i + 1 < argv.length) opts.scope = argv[++i].trim().toLowerCase();
    else if (a === "--target" && i + 1 < argv.length) opts.target = argv[++i].trim();
    else if (a === "--remark" && i + 1 < argv.length) opts.remark = argv[++i].trim();
    else if (a === "--prefix" && i + 1 < argv.length) opts.prefix = argv[++i].trim().toLowerCase();
    else if (a === "--items" && i + 1 < argv.length) opts.itemsFile = argv[++i];
    else if (a === "--include-reset") opts.includeReset = true;
    else if (a === "--no-vote") opts.includeVote = false;
    else if (a === "--no-sts") opts.includeSts = false;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--list") opts.list = true;
    else if (a === "--delete" && i + 1 < argv.length) opts.deleteId = argv[++i].trim();
    else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/sync-qq-panels.mjs [--env FILE] [--scope group|c2c] [--target all|id1,id2] " +
          "[--remark TAG] [--prefix slash|bare] [--include-reset] [--no-vote] [--no-sts] [--items JSON] " +
          "[--dry-run] [--list] [--delete PANEL_ID]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function loadEnv(envFile) {
  const merged = { ...process.env };
  const candidate = envFile || process.env.ENV_FILE || path.resolve(process.cwd(), ".env");
  if (candidate && fs.existsSync(candidate)) {
    const parsed = parseDotEnvText(fs.readFileSync(candidate, "utf8"));
    for (const [k, v] of Object.entries(parsed)) {
      if (merged[k] === undefined || merged[k] === "") merged[k] = v;
    }
  }
  return merged;
}

function buildDefaultItems(opts) {
  const p = opts.prefix === "bare" ? "" : "/";
  const items = [];
  if (opts.includeSts) {
    items.push({ type: "command", name: `${p}sts`, desc: "查尖塔卡牌图鉴与排行", only_admin: false });
  }
  if (opts.includeVote && opts.scope === "group") {
    items.push({ type: "command", name: `${p}vote`, desc: "发起或查看群投票", only_admin: false });
  }
  items.push({ type: "command", name: `${p}status`, desc: "查看机器人在线状态", only_admin: false });
  items.push({ type: "command", name: `${p}whoami`, desc: "查看当前身份编号", only_admin: false });
  if (opts.includeReset) {
    items.push({ type: "command", name: `${p}reset`, desc: "重置当前对话上下文", only_admin: true });
  }
  return items;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!VALID_PANEL_SCOPES.has(opts.scope)) {
    throw new Error(`Invalid --scope "${opts.scope}" (expected group|c2c|channel|dm)`);
  }
  if (opts.prefix !== "slash" && opts.prefix !== "bare") {
    throw new Error(`Invalid --prefix "${opts.prefix}" (expected slash|bare)`);
  }
  const env = loadEnv(opts.envFile);
  const appId = String(env.QQBOT_APP_ID || "").trim();
  const appSecret = opts.secretFile
    ? fs.readFileSync(opts.secretFile, "utf8").trim()
    : loadSecretWithCredential("QQBOT_APP_SECRET", "qqbot_app_secret", env);
  if (!appId || !appSecret) {
    throw new Error("Missing QQBOT_APP_ID or QQBOT_APP_SECRET (check --env, --secret-file, or CREDENTIALS_DIRECTORY)");
  }

  const bot = new QQBot({
    appId,
    appSecret,
    tokenPrefetch: "async",
    logger: { debug() {}, info() {}, warn: console.warn, error: console.error },
  });

  if (opts.list) {
    const records = await listAllPanels(bot.api, opts.scope);
    console.log(JSON.stringify({ scope: opts.scope, count: records.length, records }, null, 2));
    return;
  }

  if (opts.deleteId) {
    await deletePanel(bot.api, opts.deleteId);
    console.log(JSON.stringify({ deleted: opts.deleteId }));
    return;
  }

  const items = opts.itemsFile
    ? JSON.parse(fs.readFileSync(path.resolve(opts.itemsFile), "utf8"))
    : buildDefaultItems(opts);
  const isAll = opts.target.toLowerCase() === "all";
  const ids = isAll
    ? []
    : opts.target
        .split(",")
        .map((s) => s.trim().replace(/^(?:group|c2c):/i, ""))
        .filter(Boolean);
  const targetTag = isAll
    ? "all"
    : `spec-${crypto.createHash("sha256").update([...ids].sort().join(",")).digest("hex").slice(0, 8)}`;
  const remark = opts.remark || `agy-qqbot-${appId}-${opts.scope}-${targetTag}-v1`;

  const result = await syncPanelIdempotent(bot.api, {
    scope: opts.scope,
    targetType: isAll ? "all" : "specific",
    groupOpenIds: opts.scope === "group" ? ids : [],
    userOpenIds: opts.scope === "c2c" ? ids : [],
    items,
    remark,
    dryRun: opts.dryRun,
  });
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error("[SYNC_PANELS ERROR]", err?.message || err);
  process.exitCode = 1;
});
