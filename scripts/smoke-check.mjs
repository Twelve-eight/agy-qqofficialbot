import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertSafePublicUrl,
  buildSafeChildEnv,
  isPathInsideDir,
  isPrivateIp,
  parseC2cLlmMode,
  parseDotEnvText,
  parseOptionalCap,
  parsePositiveInt,
  resolveAndValidatePublicUrl,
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

// 1. Syntax checks
for (const rel of ["src/security.mjs", "src/bot.mjs", "scripts/smoke-check.mjs"]) {
  const syn = spawnSync(process.execPath, ["--check", path.join(ROOT, rel)], { encoding: "utf8" });
  check(`node --check ${rel}`, syn.status === 0, (syn.stderr || "").trim());
}

// 2. JSON validity checks
for (const rel of ["package.json", "config/agy-settings.example.json"]) {
  try {
    JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
    check(`JSON parse ${rel}`, true);
  } catch (err) {
    check(`JSON parse ${rel}`, false, err.message);
  }
}

// 3. Required open-source files exist
for (const rel of [
  "LICENSE",
  "README.md",
  "README.en.md",
  "CHANGELOG.md",
  ".gitignore",
  ".env.example",
  "src/bot.mjs",
  "src/security.mjs",
  "config/agy-settings.example.json",
  "config/mcp-register.example.sh",
  "config/system-prompt.example.txt",
  "deploy/agy-qqofficialbot.service.example",
  "scripts/smoke-check.mjs",
]) {
  check(`file exists: ${rel}`, fs.existsSync(path.join(ROOT, rel)));
}

// 4. MIT license & package.json consistency
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const licenseText = fs.readFileSync(path.join(ROOT, "LICENSE"), "utf8");
check("MIT license metadata", pkg.license === "MIT" && licenseText.includes("MIT License"));

// 5. Issue #1890 guard: never pass --agent to agy
const botSrc = fs.readFileSync(path.join(ROOT, "src", "bot.mjs"), "utf8");
check("No --agent flag in src/bot.mjs", !/["'`]--agent["'`]/.test(botSrc));

// 6. Full-repo secret & PII hygiene scan (including scripts/smoke-check.mjs itself, excluding node_modules/.git)
function walkRepoFiles(dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === "node_modules" || ent.name === ".git" || ent.name === "dist" || ent.name === "package-lock.json") {
      continue;
    }
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkRepoFiles(full, out);
    else out.push(full);
  }
  return out;
}

const secretPatterns = [
  { name: "32-char hex OpenID", re: /\b[0-9A-F]{32}\b/ },
  { name: "API key sk-...", re: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub PAT", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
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
// Positive control for the regex scanner itself (constructed dynamically so the script stays secret-free)
const posCtrl =
  secretPatterns[0].re.test("A1B2".repeat(8)) &&
  secretPatterns[1].re.test(["sk", "proj" + "1".repeat(24)].join("-"));
check(
  "Repo secret hygiene scan (with positive control)",
  leakCount === 0 && posCtrl,
  `${repoFiles.length} files clean`
);

// 7. Security unit tests (SSRF IPv4/IPv6/DNS, .env parsing, fail-closed access control, child env stripping)
{
  // IPv6 & IPv4 SSRF evasion vectors
  const blockedHosts = [
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "100.64.0.1",
    "::1",
    "::127.0.0.1",
    "::7f00:1",
    "::ffff:127.0.0.1",
    "::ffff:0:127.0.0.1",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::1",
    "2002:7f00:1::",
    "fec0::1",
    "fc00::1",
    "fe80::1",
  ];
  const allBlocked = blockedHosts.every((h) => isPrivateIp(h));
  const publicAllowed = !isPrivateIp("1.1.1.1") && !isPrivateIp("2606:4700:4700::1111");
  check("SSRF IPv4/IPv6 private-range blocking", allBlocked && publicAllowed, `${blockedHosts.length} private blocked`);

  // DNS resolution SSRF blocking (mocked resolver simulating nip.io -> 127.0.0.1 & metadata)
  let dnsBlockedLocal = false;
  try {
    await resolveAndValidatePublicUrl("http://rebind.example.test:18791/mcp", {
      lookup: async () => [{ address: "127.0.0.1", family: 4 }],
    });
  } catch {
    dnsBlockedLocal = true;
  }
  let dnsBlockedMeta = false;
  try {
    await resolveAndValidatePublicUrl("http://meta.example.test/latest/meta-data/", {
      lookup: async () => [{ address: "169.254.169.254", family: 4 }],
    });
  } catch {
    dnsBlockedMeta = true;
  }
  const dnsPublic = await resolveAndValidatePublicUrl("https://public.example.test/page", {
    lookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  check(
    "SSRF DNS resolution & IP pinning",
    dnsBlockedLocal && dnsBlockedMeta && dnsPublic.pinnedIp === "93.184.216.34"
  );

  // httpsOnly enforcement
  let httpRejected = false;
  try {
    assertSafePublicUrl("http://93.184.216.34/a.png", { httpsOnly: true });
  } catch {
    httpRejected = true;
  }
  check("httpsOnly URL enforcement", httpRejected);

  // .env parser (export + inline comments + quotes) & fail-closed C2C_LLM_MODE
  const parsedEnv = parseDotEnvText('export SEND_PER_10S=3 # inline comment\nC2C_LLM_MODE="owner"\nBAD_NUM=abc\n');
  check(
    ".env parser & bounded numeric/fail-closed parsers",
    parsedEnv.SEND_PER_10S === "3" &&
      parsedEnv.C2C_LLM_MODE === "owner" &&
      parsePositiveInt(parsedEnv.BAD_NUM, 200, 1) === 200 &&
      parsePositiveInt("0", 200, 1) === 200 &&
      parseOptionalCap("", 0) === 0 &&
      parseOptionalCap("20", 0) === 20 &&
      parseC2cLlmMode("owner # typo") === "off" &&
      parseC2cLlmMode("all") === "all"
  );

  // Case-insensitive secret stripping (Windows process.env bypass prevention)
  const stripped = buildSafeChildEnv(
    {
      PATH: "/usr/bin",
      qqbot_app_secret: "secret_lower",
      QQBOT_APP_ID: "id_upper",
      image_api_key: "key_lower",
      OWNER_OPENIDS: "owner1",
      ENV_FILE: "/etc/secret.env",
      MCP_AUTH_TOKEN: "tok",
    },
    { proxy: "", includeProxy: true }
  );
  const leakedKeys = Object.keys(stripped).filter((k) =>
    /qqbot|image_api|owner_openids|env_file|mcp_auth/i.test(k)
  );
  check("Case-insensitive child env secret stripping", leakedKeys.length === 0 && stripped.PATH === "/usr/bin");

  // Windows case-insensitive path containment
  check(
    "Cross-platform path containment check",
    isPathInsideDir("C:\\Users\\Demo\\workspace\\a.png", "c:\\users\\demo\\workspace", "win32") &&
      !isPathInsideDir("C:\\Users\\Demo\\workspace2\\a.png", "c:\\users\\demo\\workspace", "win32")
  );
}

// 8. Recursive dependency license audit (node_modules + package-lock.json fallback)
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
} else {
  console.log("[SKIP] Dependency license audit — neither node_modules nor package-lock.json present");
}

// 9. Fail-closed startup test when QQBOT_APP_ID / QQBOT_APP_SECRET are absent
if (fs.existsSync(nmDir)) {
  const cleanEnv = { ...process.env };
  for (const k of Object.keys(cleanEnv)) {
    if (/^qqbot_/i.test(k)) delete cleanEnv[k];
  }
  cleanEnv.ENV_FILE = path.join(ROOT, "__nonexistent__.env");
  const run = spawnSync(process.execPath, [path.join(ROOT, "src", "bot.mjs")], {
    cwd: ROOT,
    env: cleanEnv,
    encoding: "utf8",
    timeout: 8000,
  });
  check(
    "Fail-closed exit on missing credentials",
    run.status === 1 && (run.stderr || "").includes("Missing QQBOT_APP_ID"),
    `exit=${run.status}`
  );
}

if (failures.length > 0) {
  console.error(`\n${failures.length} check(s) failed.`);
  process.exit(1);
}
console.log("\nAll smoke checks passed.");
