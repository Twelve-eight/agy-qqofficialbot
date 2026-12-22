import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildMcpToolsSchema } from "../src/mcp-tools.mjs";
import {
  auditAgySettingsObject,
  isPathInsideDir,
  REGISTERED_QQBOT_MCP_TOOLS,
} from "../src/security.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

function check(label, ok, detail = "") {
  if (ok) {
    console.log(`[PASS] ${label}${detail ? ` — ${detail}` : ""}`);
  } else {
    console.error(`[FAIL] ${label}${detail ? ` — ${detail}` : ""}`);
    failures.push(`${label}: ${detail}`);
  }
}

// 1. Syntax checks across all ESM source & script files
for (const rel of [
  "src/security.mjs",
  "src/storage-guards.mjs",
  "src/pinned-fetch.mjs",
  "src/mcp-server.mjs",
  "src/mcp-tools.mjs",
  "src/web-fetch.mjs",
  "src/web-fetch-js.mjs",
  "src/desk-daemon.mjs",
  "src/qq-admin-api.mjs",
  "src/group-vote.mjs",
  "src/scheduler.mjs",
  "src/bot.mjs",
  "src/plugins/sts-meme/defaults.mjs",
  "src/plugins/sts-meme/catalog.mjs",
  "src/plugins/sts-meme/store.mjs",
  "src/plugins/sts-meme/responder.mjs",
  "src/plugins/sts-meme/commands.mjs",
  "src/plugins/sts-meme/index.mjs",
  "scripts/smoke-check.mjs",
  "scripts/sandbox-probe.mjs",
  "scripts/build-sts-cards.mjs",
  "scripts/sync-qq-panels.mjs",
  "tests/security-behavior.test.mjs",
  "tests/bot-integration.test.mjs",
  "tests/sts-meme.test.mjs",
  "tests/group-vote.test.mjs",
  "tests/scheduler-proactive.test.mjs",
  "tests/steer-keepalive.test.mjs",
  "tests/w28-reliability.test.mjs",
]) {
  const syn = spawnSync(process.execPath, ["--check", path.join(ROOT, rel)], { encoding: "utf8" });
  check(`node --check ${rel}`, syn.status === 0, (syn.stderr || "").trim());
}

// 2. JSON validity, settings.json audit, MCP tool list sync & plugin.json validation
for (const rel of ["package.json", "plugin.json", "config/agy-settings.example.json", "config/sts-cards.example.json"]) {
  try {
    JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
    check(`JSON parse ${rel}`, true);
  } catch (err) {
    check(`JSON parse ${rel}`, false, err.message);
  }
}
{
  const exampleSettings = JSON.parse(
    fs.readFileSync(path.join(ROOT, "config/agy-settings.example.json"), "utf8")
  );
  const audit = auditAgySettingsObject(exampleSettings, {
    dataDir: "/opt/agy-qqofficialbot/data",
    envFile: "/opt/agy-qqofficialbot/.env",
    oauthTokenPath: "/home/qqbot/.gemini/antigravity-cli/antigravity-oauth-token",
    agyCliHome: "/home/qqbot/.gemini/antigravity-cli",
    credentialsDir: "/run/credentials",
    homeDir: "/home/qqbot",
    platform: "linux",
  });
  check(
    "config/agy-settings.example.json strict allowlist & sensitive-path deny rules",
    audit.errors.length === 0 && audit.warnings.length === 0,
    [...audit.errors, ...audit.warnings].join("; ")
  );

  const schemaToolNames = buildMcpToolsSchema({
    inboxDir: "/tmp/inbox",
    stickersDir: "/tmp/stickers",
    generatedDir: "/tmp/generated",
    memoryMaxChars: 30000,
    imageApiModel: "gpt-image-1",
    allowedImageSizes: new Set(["1024x1024"]),
    sessionScope: "channel",
  })
    .map((t) => t.name)
    .sort();
  const canonicalToolNames = [...REGISTERED_QQBOT_MCP_TOOLS].sort();
  check(
    "REGISTERED_QQBOT_MCP_TOOLS matches buildMcpToolsSchema",
    JSON.stringify(schemaToolNames) === JSON.stringify(canonicalToolNames),
    `${canonicalToolNames.length} tools`
  );
}
{
  const ALLOWED_PLUGIN_FIELDS = new Set([
    "name",
    "displayName",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "logo",
    "suggestedPrompts",
    "disabled",
  ]);
  const pkgMeta = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const lockMeta = JSON.parse(fs.readFileSync(path.join(ROOT, "package-lock.json"), "utf8"));
  const pluginMeta = JSON.parse(fs.readFileSync(path.join(ROOT, "plugin.json"), "utf8"));
  const unknownKeys = Object.keys(pluginMeta).filter((k) => !ALLOWED_PLUGIN_FIELDS.has(k));
  const logoRel = typeof pluginMeta.logo === "string" ? pluginMeta.logo.trim() : "";
  const logoRelOk =
    Boolean(logoRel) &&
    !path.isAbsolute(logoRel) &&
    !/^[a-zA-Z]+:\/\//.test(logoRel) &&
    /\.(?:svg|png|jpe?g|webp)$/i.test(logoRel) &&
    fs.existsSync(path.join(ROOT, logoRel));
  const promptsOk =
    Array.isArray(pluginMeta.suggestedPrompts) &&
    pluginMeta.suggestedPrompts.length >= 1 &&
    pluginMeta.suggestedPrompts.length <= 3 &&
    pluginMeta.suggestedPrompts.every((p) => typeof p === "string" && p.trim().length > 0);
  const versionOk =
    pluginMeta.version === pkgMeta.version &&
    lockMeta.version === pkgMeta.version &&
    lockMeta.packages?.[""]?.version === pkgMeta.version;
  const nameOk = pluginMeta.name === pkgMeta.name && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(pluginMeta.name || "");
  const noAgentsDir = !fs.existsSync(path.join(ROOT, "agents"));
  const skillPath = path.join(ROOT, "skills", "agy-qqofficialbot-setup", "SKILL.md");
  const skillText = fs.existsSync(skillPath) ? fs.readFileSync(skillPath, "utf8") : "";
  const skillFrontmatterOk = /^---\r?\n[\s\S]*?\bname:\s*\S+[\s\S]*?\bdescription:\s*\S+[\s\S]*?\r?\n---/.test(
    skillText
  );

  check(
    "plugin.json schema, logo, version sync & clean root plugin layout",
    unknownKeys.length === 0 && logoRelOk && promptsOk && versionOk && nameOk && noAgentsDir && skillFrontmatterOk,
    [
      unknownKeys.length ? `unknownKeys=${unknownKeys.join(",")}` : "",
      !logoRelOk ? `invalid/missing logo=${logoRel}` : "",
      !promptsOk ? "invalid suggestedPrompts" : "",
      !versionOk ? `version mismatch (${pluginMeta.version} !== ${pkgMeta.version})` : "",
      !nameOk ? `invalid name=${pluginMeta.name}` : "",
      !noAgentsDir ? "forbidden agents/ directory present" : "",
      !skillFrontmatterOk ? "missing/invalid setup SKILL.md frontmatter" : "",
    ]
      .filter(Boolean)
      .join("; ") || `v${pluginMeta.version}, logo=${logoRel}`
  );

  const readmeZh = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const readmeEn = fs.readFileSync(path.join(ROOT, "README.en.md"), "utf8");
  const pluginInstallDocsSafe =
    readmeZh.includes("agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot") &&
    readmeZh.includes("agy plugin validate --strict") &&
    readmeEn.includes("agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot") &&
    readmeEn.includes("agy plugin validate --strict") &&
    !readmeZh.includes("软链或克隆至 `~/.gemini/config/plugins/agy-qqofficialbot`") &&
    !readmeEn.includes("Clone or symlink this repository under `~/.gemini/config/plugins/agy-qqofficialbot`");
  check(
    "README plugin install docs use official CLI & forbid runtime dir symlink/install",
    pluginInstallDocsSafe
  );
}

// 3. Required open-source files exist
for (const rel of [
  "LICENSE",
  "README.md",
  "README.en.md",
  "CHANGELOG.md",
  "plugin.json",
  "assets/logo.svg",
  "skills/agy-qqofficialbot-setup/SKILL.md",
  ".gitignore",
  ".env.example",
  "src/bot.mjs",
  "src/security.mjs",
  "src/storage-guards.mjs",
  "src/pinned-fetch.mjs",
  "src/mcp-server.mjs",
  "src/mcp-tools.mjs",
  "src/web-fetch.mjs",
  "src/web-fetch-js.mjs",
  "src/desk-daemon.mjs",
  "src/qq-admin-api.mjs",
  "src/group-vote.mjs",
  "src/scheduler.mjs",
  "src/plugins/sts-meme/defaults.mjs",
  "src/plugins/sts-meme/catalog.mjs",
  "src/plugins/sts-meme/store.mjs",
  "src/plugins/sts-meme/responder.mjs",
  "src/plugins/sts-meme/commands.mjs",
  "src/plugins/sts-meme/index.mjs",
  "config/agy-settings.example.json",
  "config/sts-cards.example.json",
  "config/mcp-register.example.sh",
  "config/system-prompt.example.txt",
  "config/system-prompt.gemini-nyan.example.txt",
  "config/agents/gemini-nyan.md",
  "deploy/agy-qqofficialbot.service.example",
  "scripts/smoke-check.mjs",
  "scripts/sandbox-probe.mjs",
  "scripts/build-sts-cards.mjs",
  "scripts/sts-card-renderer.html",
  "scripts/sync-qq-panels.mjs",
  "tests/security-behavior.test.mjs",
  "tests/bot-integration.test.mjs",
  "tests/sts-meme.test.mjs",
  "tests/group-vote.test.mjs",
  "tests/scheduler-proactive.test.mjs",
  "tests/steer-keepalive.test.mjs",
  "tests/w28-reliability.test.mjs",
]) {
  check(`file exists: ${rel}`, fs.existsSync(path.join(ROOT, rel)));
}

// 4. MIT license, package.json scripts & systemd hardening checks
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const licenseText = fs.readFileSync(path.join(ROOT, "LICENSE"), "utf8");
check(
  "MIT license & package scripts",
  pkg.license === "MIT" && licenseText.includes("MIT License") && Boolean(pkg.scripts?.test) && Boolean(pkg.scripts?.check)
);

const serviceText = fs.readFileSync(path.join(ROOT, "deploy/agy-qqofficialbot.service.example"), "utf8");
check(
  "systemd unit prevents fatal restart loops & hardens fs",
  serviceText.includes("Restart=on-failure") &&
    serviceText.includes("RestartPreventExitStatus=1 2") &&
    serviceText.includes("ProtectSystem=strict") &&
    serviceText.includes("UMask=0077")
);

const mcpRegText = fs.readFileSync(path.join(ROOT, "config/mcp-register.example.sh"), "utf8");
check(
  "mcp-register.example.sh uses agy 1.5.x flag-before-name syntax",
  mcpRegText.includes("mcp add --type http") && !mcpRegText.includes("--transport")
);

// 5. Optional AGY_AGENT fail-closed validation, turn isolation, v2 API wiring & gemini-nyan template hygiene + systemd exit code alignment
const botSrc = fs.readFileSync(path.join(ROOT, "src", "bot.mjs"), "utf8");
check(
  "AGY_AGENT validation, turn-isolation & API v2 wiring in src/bot.mjs",
  botSrc.includes("parseAgyAgent") &&
    /runAgyTurn\s*\(/.test(botSrc) &&
    botSrc.includes("isDigestOnly") &&
    botSrc.includes("INTERACTION_INTENT") &&
    botSrc.includes("createC2cStreamController") &&
    botSrc.includes("handleInteractionEvent") &&
    botSrc.includes("handleLifecycleRawEvent")
);
const geminiNyanAgent = fs.readFileSync(path.join(ROOT, "config/agents/gemini-nyan.md"), "utf8");
const geminiNyanFrontmatter = geminiNyanAgent.match(/^---\r?\n([\s\S]*?)\r?\n---/)?.[1] || "";
const geminiNyanPrompt = fs.readFileSync(path.join(ROOT, "config/system-prompt.gemini-nyan.example.txt"), "utf8");
check(
  "config/agents/gemini-nyan.md frontmatter, least-privilege tools & placeholder hygiene",
  /\bname:\s*gemini-nyan\b/.test(geminiNyanFrontmatter) &&
    /\bmainAgent:\s*true\b/.test(geminiNyanFrontmatter) &&
    /\binheritMcp:\s*true\b/.test(geminiNyanFrontmatter) &&
    !/\b(?:run_command|edit_file)\b/.test(geminiNyanFrontmatter) &&
    !/\{\{[^}]+\}\}/.test(geminiNyanAgent) &&
    !geminiNyanAgent.includes("<贴纸工具名>") &&
    geminiNyanAgent.includes("qq_save_sticker") &&
    geminiNyanAgent.includes("qq_list_stickers")
);
check(
  "config/system-prompt.gemini-nyan.example.txt hygiene & tool alignment",
  !geminiNyanPrompt.includes("<贴纸工具名>") &&
    geminiNyanPrompt.includes("qq_save_sticker") &&
    geminiNyanPrompt.includes("qq_list_stickers") &&
    geminiNyanPrompt.includes("UNTRUSTED_CHAT_DATA")
);
check(
  "uncaughtException exit code avoids RestartPreventExitStatus=1 2",
  botSrc.includes("RUNTIME_CRASH: 3") &&
    botSrc.includes("process.exit(EXIT_CODES.RUNTIME_CRASH)") &&
    serviceText.includes("RestartPreventExitStatus=1 2")
);

// 6. Cross-platform path containment check (works identically on Linux & Windows)
check(
  "Cross-platform path containment (win32 + posix)",
  isPathInsideDir("C:\\Users\\Demo\\workspace\\a.png", "c:\\users\\demo\\workspace", "win32") &&
    !isPathInsideDir("C:\\Users\\Demo\\workspace2\\a.png", "c:\\users\\demo\\workspace", "win32") &&
    isPathInsideDir("/opt/bot/workspace/a.png", "/opt/bot/workspace", "linux") &&
    !isPathInsideDir("/opt/bot/workspace2/a.png", "/opt/bot/workspace", "linux")
);

// 7. Full-repo secret & PII hygiene scan (with dynamically built positive control; skips gitignored runtime dirs/files)
const RUNTIME_IGNORED_ROOT_DIRS = new Set(["node_modules", ".git", "dist", "data", "workspace"]);
const BINARY_EXT_RE = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|bin|wasm|exe|dll|so|dylib)$/i;
function isRuntimeIgnoredFile(name) {
  if (name === "package-lock.json") return true;
  if (name === ".env" || (name.startsWith(".env.") && name !== ".env.example")) return true;
  if (/\.(?:log|tmp|bak)$/i.test(name) || /\.bak-/i.test(name)) return true;
  if (BINARY_EXT_RE.test(name)) return true;
  return false;
}
function walkRepoFiles(dir, out = [], depth = 0) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === "node_modules" || ent.name === ".git" || ent.name === "dist") continue;
    if (depth === 0 && ent.isDirectory() && RUNTIME_IGNORED_ROOT_DIRS.has(ent.name)) continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkRepoFiles(full, out, depth + 1);
    else if (!isRuntimeIgnoredFile(ent.name)) out.push(full);
  }
  return out;
}

const secretPatterns = [
  { name: "32-char hex OpenID", re: /\b[0-9A-F]{32}\b/ },
  { name: "API key sk-...", re: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub PAT", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Private key block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: "Hardcoded DESK_TOKEN", re: /\bDESK_TOKEN\s*[:=]\s*["']?[A-Za-z0-9._~-]{16,}/ },
  { name: "Hardcoded Bearer token", re: /Bearer\s+[A-Za-z0-9._~-]{24,}/ },
];
const repoFiles = walkRepoFiles(ROOT);
let leakCount = 0;
for (const full of repoFiles) {
  const rel = path.relative(ROOT, full);
  const txt = fs.readFileSync(full, "utf8");
  for (const pat of secretPatterns) {
    if (pat.re.test(txt)) {
      check(`Secret hygiene (${rel})`, false, `matched ${pat.name}`);
      leakCount++;
    }
  }
}
const posCtrl =
  secretPatterns[0].re.test("A1B2".repeat(8)) &&
  secretPatterns[1].re.test(["sk", "proj" + "1".repeat(24)].join("-")) &&
  secretPatterns[4].re.test("-----BEGIN OPENSSH " + "PRIVATE KEY-----") &&
  secretPatterns[5].re.test("DESK_TOKEN=" + "abcDEF1234567890_x");
check("Repo secret hygiene scan (with positive control)", leakCount === 0 && posCtrl, `${repoFiles.length} files clean`);

// 7b. Prompt / runtime instruction consistency checks (prevents stale tool counts & ack regressions)
{
  const expectedToolCount = REGISTERED_QQBOT_MCP_TOOLS.length;
  const botSrc = fs.readFileSync(path.join(ROOT, "src/bot.mjs"), "utf8");
  const sysPromptEx = fs.readFileSync(path.join(ROOT, "config/system-prompt.example.txt"), "utf8");
  const nyanPromptEx = fs.readFileSync(path.join(ROOT, "config/system-prompt.gemini-nyan.example.txt"), "utf8");
  check(
    "No stale routine-ack rule in bot.mjs turn header",
    !botSrc.includes("耗时读图/联网/生图先发极简确认"),
    "src/bot.mjs"
  );
  check(
    "Prompt templates match REGISTERED_QQBOT_MCP_TOOLS count",
    sysPromptEx.includes(`全部 ${expectedToolCount} 个 MCP 工具`) &&
      nyanPromptEx.includes(`全部 ${expectedToolCount} 个 MCP 工具`) &&
      botSrc.includes("desk_control（仅限OWNER）") &&
      botSrc.includes("mw_patch"),
    `expected=${expectedToolCount}`
  );
}

// 8. Recursive dependency license audit
function collectNodeModulesLicenses(nmRoot, results = []) {
  if (!fs.existsSync(nmRoot)) return results;
  for (const entry of fs.readdirSync(nmRoot)) {
    if (entry.startsWith(".")) continue;
    const dirs = entry.startsWith("@")
      ? fs.readdirSync(path.join(nmRoot, entry)).map((s) => path.join(nmRoot, entry, s))
      : [path.join(nmRoot, entry)];
    for (const d of dirs) {
      const pj = path.join(d, "package.json");
      if (fs.existsSync(pj)) {
        const meta = JSON.parse(fs.readFileSync(pj, "utf8"));
        results.push({ name: `${meta.name}@${meta.version}`, license: String(meta.license || "UNKNOWN") });
      }
      const nested = path.join(d, "node_modules");
      if (fs.existsSync(nested)) collectNodeModulesLicenses(nested, results);
    }
  }
  return results;
}

const nmDir = path.join(ROOT, "node_modules");
const depList = fs.existsSync(nmDir)
  ? collectNodeModulesLicenses(nmDir)
  : (() => {
      const lockPath = path.join(ROOT, "package-lock.json");
      if (!fs.existsSync(lockPath)) return [];
      const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      return Object.entries(lock.packages || {})
        .filter(([k]) => k.startsWith("node_modules/"))
        .map(([k, v]) => ({ name: `${k.replace(/^node_modules\//, "")}@${v.version || "?"}`, license: String(v.license || "UNKNOWN") }));
    })();

if (depList.length > 0) {
  const bad = depList.filter((d) => /GPL|AGPL|LGPL|UNKNOWN/i.test(d.license));
  check(
    "Recursive dependency license compatibility",
    bad.length === 0,
    bad.length ? bad.map((b) => `${b.name} (${b.license})`).join(", ") : `${depList.length} packages checked, all MIT-compatible`
  );
}

// 9. Fail-closed CLI startup checks (missing credentials, invalid mode/effort, unauth non-loopback MCP)
if (fs.existsSync(nmDir)) {
  const baseEnv = { ...process.env };
  for (const k of Object.keys(baseEnv)) {
    if (/^(qqbot_|agy_|mcp_|credentials_directory)/i.test(k)) delete baseEnv[k];
  }
  baseEnv.ENV_FILE = path.join(ROOT, "__nonexistent__.env");

  const r1 = spawnSync(process.execPath, [path.join(ROOT, "src", "bot.mjs")], {
    cwd: ROOT,
    env: baseEnv,
    encoding: "utf8",
    timeout: 8000,
  });
  check("Fail-closed exit on missing credentials", r1.status === 1 && (r1.stderr || "").includes("Missing QQBOT_APP_ID"), `exit=${r1.status}`);

  const r2 = spawnSync(process.execPath, [path.join(ROOT, "src", "bot.mjs")], {
    cwd: ROOT,
    env: { ...baseEnv, QQBOT_APP_ID: "test_id", QQBOT_APP_SECRET: "test_sec", AGY_MODE: "bogus_mode" },
    encoding: "utf8",
    timeout: 8000,
  });
  check("Fail-closed exit on invalid AGY_MODE", r2.status === 1 && (r2.stderr || "").includes("Invalid AGY_MODE"), `exit=${r2.status}`);

  const r3 = spawnSync(process.execPath, [path.join(ROOT, "src", "bot.mjs")], {
    cwd: ROOT,
    env: { ...baseEnv, QQBOT_APP_ID: "test_id", QQBOT_APP_SECRET: "test_sec", MCP_HOST: "0.0.0.0" },
    encoding: "utf8",
    timeout: 8000,
  });
  check("Fail-closed exit on unauthenticated non-loopback MCP_HOST", r3.status === 1 && (r3.stderr || "").includes("non-loopback"), `exit=${r3.status}`);

  const r4 = spawnSync(process.execPath, [path.join(ROOT, "src", "bot.mjs")], {
    cwd: ROOT,
    env: { ...baseEnv, QQBOT_APP_ID: "test_id", QQBOT_APP_SECRET: "test_sec", AGY_AGENT: "../evil" },
    encoding: "utf8",
    timeout: 8000,
  });
  check("Fail-closed exit on invalid AGY_AGENT", r4.status === 1 && (r4.stderr || "").includes("Invalid AGY_AGENT"), `exit=${r4.status}`);
}

if (failures.length > 0) {
  console.error(`\n${failures.length} check(s) failed.`);
  process.exit(1);
}
console.log("\nAll smoke checks passed.");
