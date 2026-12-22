import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { createBotApp } from "../src/bot.mjs";
import { buildMcpToolsSchema } from "../src/mcp-tools.mjs";
import { REGISTERED_QQBOT_MCP_TOOLS } from "../src/security.mjs";
import {
  createCardCatalog,
  createStsMemePlugin,
  createStsMemeStore,
  extractUpgradeOption,
  extractVersionOption,
  formatCardHistoryNote,
  formatCardText,
  formatUpgradedCardName,
  normalizeVersionTag,
  parseCardQueryIntent,
  resolveCardImagePath,
} from "../src/plugins/sts-meme/index.mjs";
import { getCharacterLabel } from "../src/plugins/sts-meme/defaults.mjs";
import { cleanCardDescription } from "../src/plugins/sts-meme/responder.mjs";
import {
  buildCardRenderJob,
  cleanSts1Description,
  computeRenderHash,
  normalizeSts2CardFromCodex,
  parseArgs as parseBuildStsArgs,
  resolveSts2UpgradedDescription,
} from "../scripts/build-sts-cards.mjs";

const TINY_PNG = Buffer.from(
  "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082",
  "hex"
);

function makeSampleCards() {
  return [
    {
      uid: "sts1:Strike_R",
      id: "Strike_R",
      slug: "strike_r",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "打击",
      name_en: "Strike",
      character: "ironclad",
      rarity: "basic",
      type: "attack",
      cost: 1,
      cost_upgraded: 1,
      description: "造成6点伤害。",
      auto_trigger: false,
      render_hash: "aaaaaaaa1111",
    },
    {
      uid: "sts1:Perfected Strike",
      id: "Perfected Strike",
      slug: "perfected_strike",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "完美打击",
      name_en: "Perfected Strike",
      character: "ironclad",
      rarity: "common",
      type: "attack",
      cost: 2,
      cost_upgraded: 2,
      description: "造成6点伤害。你每有一张名字中带有「打击」的牌，伤害+2。",
      auto_trigger: true,
      render_hash: "aaaaaaaa2222",
    },
    {
      uid: "sts1:Biased Cognition",
      id: "Biased Cognition",
      slug: "biased_cognition",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "偏差认知",
      name_en: "Biased Cognition",
      character: "defect",
      rarity: "rare",
      type: "power",
      cost: 1,
      cost_upgraded: 1,
      description: "获得4点集中。在你的回合开始时，失去1点集中。",
      auto_trigger: true,
      render_hash: "aaaaaaaa3333",
    },
    {
      uid: "sts2:ALL_IS_WELL",
      id: "ALL_IS_WELL",
      slug: "all_is_well",
      game: "sts2",
      version: "v0.114.0",
      name_zh: "万事无忧",
      name_en: "All Is Well",
      character: "fool",
      rarity: "uncommon",
      type: "power",
      cost: 1,
      cost_upgraded: 1,
      description: "每当你生成一张[gold]悲伤[/gold]时，获得4点[gold]格挡[/gold]。",
      description_upgraded: "每当你生成一张[gold]悲伤[/gold]时，获得6点[gold]格挡[/gold]。",
      auto_trigger: true,
      render_hash: "bbbbbbbb1140",
    },
    {
      uid: "sts1:Pain",
      id: "Pain",
      slug: "pain",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "疼痛",
      name_en: "Pain",
      character: "curse",
      rarity: "curse",
      type: "curse",
      cost: -2,
      description: "每当你打出一张其他牌时，失去1点生命。",
      auto_trigger: false,
      render_hash: "aaaaaaaa4444",
    },
    {
      uid: "sts1:Feel No Pain",
      id: "Feel No Pain",
      slug: "feel_no_pain",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "无惧疼痛",
      name_en: "Feel No Pain",
      character: "ironclad",
      rarity: "uncommon",
      type: "power",
      cost: 1,
      cost_upgraded: 1,
      description: "每当有一张牌被消耗时，获得3点格挡。",
      auto_trigger: true,
      render_hash: "aaaaaaaa5555",
    },
    {
      uid: "sts2:CORRUPTION",
      id: "CORRUPTION",
      slug: "corruption",
      game: "sts2",
      version: "v0.114.0",
      name_zh: "腐化",
      name_en: "Corruption",
      character: "ironclad",
      rarity: "rare",
      type: "power",
      cost: 3,
      cost_upgraded: 2,
      description: "所有技能牌耗能变为0，打出时消耗。",
      auto_trigger: true,
      render_hash: "bbbbbbbb2222",
    },
    {
      uid: "sts1:Corruption",
      id: "Corruption",
      slug: "corruption",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "腐化",
      name_en: "Corruption",
      character: "ironclad",
      rarity: "rare",
      type: "power",
      cost: 3,
      cost_upgraded: 2,
      description: "初代腐化效果。",
      auto_trigger: true,
      render_hash: "aaaaaaaa6666",
    },
  ];
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("STS1: reverse-Trie longest-match-first, everyday blacklist, compound 了 exclusion, and group overrides", () => {
  const cat = createCardCatalog(makeSampleCards(), { defaultGame: "sts2" });

  // Everyday blacklisted words must NOT auto-trigger
  assert.equal(cat.matchMemeTrigger("今天被打击了"), null);
  assert.equal(cat.matchMemeTrigger("我太疼痛了！"), null);

  // Longer card names containing blacklisted suffixes MUST trigger with longest-match-first
  const m1 = cat.matchMemeTrigger("这把直接完美打击了哈哈");
  assert.equal(m1?.card.uid, "sts1:Perfected Strike");
  assert.equal(m1?.matchedTerm, "完美打击");

  const m2 = cat.matchMemeTrigger("已经无惧疼痛了！");
  assert.equal(m2?.card.uid, "sts1:Feel No Pain");

  // Curated distinct meme alias + Fool new card
  assert.equal(cat.matchMemeTrigger("兄弟我偏认了").card.uid, "sts1:Biased Cognition");
  assert.equal(cat.matchMemeTrigger("这下万事无忧了捏").card.uid, "sts2:ALL_IS_WELL");

  // Same-name card across StS1 & StS2 prefers defaultGame=sts2 and reports StS1 alternate
  const corr = cat.matchMemeTrigger("彻底腐化了...");
  assert.equal(corr?.card.uid, "sts2:CORRUPTION");
  assert.equal(corr?.alternates.length, 1);
  assert.equal(corr?.alternates[0].uid, "sts1:Corruption");

  // Compound "了" words like 了解 / 了不起 / 了结 must NOT falsely trigger
  assert.equal(cat.matchMemeTrigger("偏差认知了解一下"), null);
  assert.equal(cat.matchMemeTrigger("万事无忧了不起"), null);
  assert.equal(cat.matchMemeTrigger("完美打击了结此局"), null);

  // Group whitelist overrides default blacklist; group blacklist overrides card auto_trigger
  const wlHit = cat.matchMemeTrigger("打击了！", { groupWhitelist: new Set(["打击"]) });
  assert.equal(wlHit?.card.uid, "sts1:Strike_R");
  const blHit = cat.matchMemeTrigger("偏差认知了", { groupBlacklist: new Set(["偏差认知"]) });
  assert.equal(blHit, null);

  // Whitelisting a canonical card name must NOT enable non-auto short aliases (Goldfish m1)
  const aliasCat = createCardCatalog(
    [
      {
        uid: "sts1:Biased Cognition",
        id: "Biased Cognition",
        game: "sts1",
        name_zh: "偏差认知",
        aliases: ["偏差"],
        auto_trigger: false,
      },
      {
        uid: "sts1:ExplicitOverride",
        id: "ExplicitOverride",
        game: "sts1",
        name_zh: "打击",
        auto_trigger: true,
      },
    ],
    { defaultGame: "sts1" }
  );
  assert.equal(
    aliasCat.matchMemeTrigger("有点偏差了", { groupWhitelist: new Set(["偏差认知"]) }),
    null,
    "Whitelisting canonical card name must not auto-enable non-auto short alias"
  );
  assert.equal(
    aliasCat.matchMemeTrigger("偏差认知了", { groupWhitelist: new Set(["偏差认知"]) })?.card.uid,
    "sts1:Biased Cognition"
  );
  assert.equal(
    aliasCat.matchMemeTrigger("打击了")?.card.uid,
    "sts1:ExplicitOverride",
    "Explicit JSON auto_trigger: true must be honored"
  );
});

test("STS2: version option parsing, path-traversal rejection, and historical image priority", async () => {
  assert.equal(normalizeVersionTag("0.113.1"), "v0.113.1");
  assert.equal(normalizeVersionTag("v0.114.0"), "v0.114.0");
  assert.equal(normalizeVersionTag("v0.99.0-BETA"), "v0.99.0-beta");
  assert.equal(normalizeVersionTag("latest"), "latest");
  assert.equal(normalizeVersionTag("../../etc/passwd"), "");
  assert.equal(normalizeVersionTag("v0.114.0/../secret"), "");

  const opt1 = extractVersionOption("万事无忧 --version 0.113.1");
  assert.equal(opt1.invalidVersion, false);
  assert.equal(opt1.query, "万事无忧");
  assert.equal(opt1.version, "v0.113.1");

  const opt2 = extractVersionOption("-v v0.103.2 痛击");
  assert.equal(opt2.invalidVersion, false);
  assert.equal(opt2.query, "痛击");
  assert.equal(opt2.version, "v0.103.2");

  const optBad = extractVersionOption("万事无忧 --version ../bad");
  assert.equal(optBad.invalidVersion, true);

  // Image resolution priority: custom > rendered-hash; historical NEVER falls back to generic custom latest
  const tmp = makeTempDir("sts-img-prio-");
  try {
    const customDir = path.join(tmp, "custom");
    const renderedDir = path.join(tmp, "rendered");
    fs.mkdirSync(path.join(customDir, "sts2"), { recursive: true });
    fs.mkdirSync(path.join(customDir, "v0.113.1", "sts2"), { recursive: true });
    fs.mkdirSync(path.join(renderedDir, "by-hash"), { recursive: true });

    const genericCustom = path.join(customDir, "sts2", "all_is_well.png");
    const renderedLatest = path.join(renderedDir, "by-hash", "bbbbbbbb1140.png");
    const renderedOld = path.join(renderedDir, "by-hash", "bbbbbbbb1131.png");
    fs.writeFileSync(genericCustom, TINY_PNG);
    fs.writeFileSync(renderedLatest, TINY_PNG);
    fs.writeFileSync(renderedOld, TINY_PNG);

    const cardLatest = { game: "sts2", version: "v0.114.0", id: "ALL_IS_WELL", slug: "all_is_well", name_zh: "万事无忧", render_hash: "bbbbbbbb1140" };
    const cardOld = { game: "sts2", version: "v0.113.1", id: "ALL_IS_WELL", slug: "all_is_well", name_zh: "万事无忧", render_hash: "bbbbbbbb1131" };

    // Latest prefers generic custom image over rendered-hash
    const rLatest = await resolveCardImagePath(cardLatest, { customImagesDir: customDir, renderedImagesDir: renderedDir, isHistorical: false });
    assert.equal(rLatest?.source, "custom");
    assert.equal(path.resolve(rLatest.localPath), path.resolve(genericCustom));

    // Historical ignores generic latest custom image and picks exact historical render_hash
    const rOld = await resolveCardImagePath(cardOld, { customImagesDir: customDir, renderedImagesDir: renderedDir, isHistorical: true });
    assert.equal(rOld?.source, "rendered-hash");
    assert.equal(path.resolve(rOld.localPath), path.resolve(renderedOld));

    // Versioned custom image overrides historical render_hash
    const verCustom = path.join(customDir, "v0.113.1", "sts2", "all_is_well.png");
    fs.writeFileSync(verCustom, TINY_PNG);
    const rOldCustom = await resolveCardImagePath(cardOld, { customImagesDir: customDir, renderedImagesDir: renderedDir, isHistorical: true });
    assert.equal(rOldCustom?.source, "custom-versioned");
    assert.equal(path.resolve(rOldCustom.localPath), path.resolve(verCustom));

    // Reject non-image spoof file (invalid magic bytes)
    fs.writeFileSync(verCustom, "not-a-real-png");
    const rSpoof = await resolveCardImagePath(cardOld, { customImagesDir: customDir, renderedImagesDir: renderedDir, isHistorical: true });
    assert.equal(rSpoof?.source, "rendered-hash");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("STS3: full bot integration — 0-token auto-trigger, text-only history/context replacement, /sts --version, and MCP sts_search_cards/sts_send_card", async () => {
  const tmp = makeTempDir("sts-bot-int-");
  try {
    const dataDir = path.join(tmp, "data");
    const workspaceDir = path.join(tmp, "workspace");
    const pluginDir = path.join(dataDir, "sts-meme");
    const versionsDir = path.join(pluginDir, "versions");
    const renderedHashDir = path.join(pluginDir, "rendered-images", "by-hash");
    fs.mkdirSync(path.join(versionsDir, "v0.113.1"), { recursive: true });
    fs.mkdirSync(renderedHashDir, { recursive: true });

    const sampleCards = makeSampleCards();
    fs.writeFileSync(
      path.join(pluginDir, "cards.json"),
      JSON.stringify({ version: "v0.114.0", cards: sampleCards }, null, 2),
      "utf8"
    );
    fs.writeFileSync(
      path.join(versionsDir, "index.json"),
      JSON.stringify({ latest: "v0.114.0", versions: ["v0.114.0", "v0.113.1"] }, null, 2),
      "utf8"
    );
    fs.writeFileSync(
      path.join(versionsDir, "v0.113.1", "cards.json"),
      JSON.stringify(
        {
          version: "v0.113.1",
          cards: [
            {
              uid: "sts2:ALL_IS_WELL",
              id: "ALL_IS_WELL",
              slug: "all_is_well",
              game: "sts2",
              version: "v0.113.1",
              name_zh: "万事无忧",
              name_en: "All Is Well",
              character: "fool",
              rarity: "uncommon",
              type: "power",
              cost: 1,
              description: "每当你生成一张[gold]悲伤[/gold]时，获得4点[gold]格挡[/gold]。",
              description_upgraded: "每当你生成一张[gold]悲伤[/gold]时，获得5点[gold]格挡[/gold]。",
              auto_trigger: true,
              render_hash: "bbbbbbbb1131",
            },
          ],
        },
        null,
        2
      ),
      "utf8"
    );

    // Pre-seed PNGs for v0.114.0 and v0.113.1
    fs.writeFileSync(path.join(renderedHashDir, "bbbbbbbb1140.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "bbbbbbbb1131.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "aaaaaaaa3333.png"), TINY_PNG);

    const sentTexts = [];
    const sentImages = [];
    const fakeBot = {
      sendText: async (target, text) => {
        sentTexts.push({ target, text });
        const n = sentTexts.length;
        // Real QQBot SDK sendText returns top-level { id, timestamp, ext_info: { ref_idx } }
        return { id: `txt_${n}`, timestamp: new Date().toISOString(), ext_info: { ref_idx: `ref_txt_${n}` } };
      },
      sendImage: async (target, source, opts) => {
        sentImages.push({ target, source, opts });
        const n = sentImages.length;
        // Real QQBot SDK sendImage returns { upload, message: { id, ext_info: { ref_idx } } }
        return { upload: {}, message: { id: `img_${n}`, ext_info: { ref_idx: `ref_img_${n}` } } };
      },
      on: () => {},
    };

    const app = await createBotApp({
      loadDotEnv: false,
      startMcpServer: false,
      autoScheduleFlush: false,
      bot: fakeBot,
      logger: { log: () => {}, warn: () => {}, error: () => {} },
      env: {
        QQBOT_APP_ID: "app_test",
        QQBOT_APP_SECRET: "secret_test",
        BOT_NAME: "蛇~",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        ALLOWED_GROUPS: "grp_sts",
        OWNER_OPENIDS: "owner_1",
        SANDBOX_PREFLIGHT: "0",
        SEND_PER_10S: "20",
        STS_MEME_ENABLED: "1",
        STS_MEME_COOLDOWN_SEC: "60",
      },
    });

    try {
      // 1. Passive unmentioned group message triggers 0-token card image (no LLM wake!)
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player1",
          messageId: "m_passive_1",
          content: "这把彻底万事无忧了！",
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_passive_1" },
          raw: { author: { member_openid: "u_player1" } },
        }
      );

      assert.equal(sentImages.length, 1);
      assert.ok(sentImages[0].source.localPath.endsWith("bbbbbbbb1140.png"));
      // Pure card image by default (no noisy caption)
      assert.equal(sentImages[0].opts, undefined);

      // Verify history & pendingQueue have ONLY plain-text replacement and ZERO image files!
      const expectedNote = formatCardHistoryNote(
        { game: "sts2", version: "v0.114.0", name_zh: "万事无忧" },
        { sentImage: true, source: "auto" }
      );
      assert.equal(expectedNote, "自动程序发送了杀戮尖塔二代(v0.114.0)卡图【万事无忧】。");

      const histEntries = app.historyMap["group:grp_sts"] || [];
      const cardHist = histEntries.find((h) => h.text === expectedNote);
      assert.ok(cardHist);
      assert.equal(cardHist.role, "bot", "History entry must use role=bot");
      assert.equal(cardHist.messageId, "img_1");
      const botPending = app.pendingQueue.filter((x) => x.personId === "bot");
      assert.equal(botPending.length, 1);
      assert.equal(botPending[0].rawText, expectedNote);
      assert.equal(botPending[0].messageId, "img_1", "pendingQueue mirror must carry messageId for quote dedup");
      assert.deepEqual(botPending[0].files, []);
      assert.equal(botPending[0].directWake, false);

      // 1b. Quoting the auto-sent card image via ref_idx MUST resolve plain-text note and suppress attachment download (Goldfish M2)
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player1",
          messageId: "m_quote_card_1",
          content: "这张卡好强",
          refMsgIdx: "ref_img_1",
          msgElements: [
            {
              msg_idx: "ref_img_1",
              content: "",
              attachments: [{ url: "https://invalid.example.test/should-not-download.png", content_type: "image/png" }],
            },
          ],
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_quote_card_1" },
          raw: { author: { member_openid: "u_player1" } },
        }
      );
      const quoteQueued = app.pendingQueue.find((x) => x.messageId === "m_quote_card_1");
      assert.ok(quoteQueued?.quoted?.found, "Quoting bot-sent card image must hit refByMsgIdx");
      assert.equal(quoteQueued.quoted.text, expectedNote);
      assert.deepEqual(quoteQueued.quoted.files, [], "Quoted card image must NEVER download or inject image files");

      // 2. Cooldown blocks immediate second passive trigger
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player2",
          messageId: "m_passive_2",
          content: "我也偏差认知了！",
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_passive_2" },
          raw: { author: { member_openid: "u_player2" } },
        }
      );
      assert.equal(sentImages.length, 1, "Cooldown should block immediate back-to-back auto trigger");

      // 3. `/sts 万事无忧 --version v0.113.1` fetches exact historical v0.113.1 PNG!
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player1",
          messageId: "m_cmd_ver",
          content: "/sts 万事无忧 --version v0.113.1",
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_cmd_ver" },
          raw: { author: { member_openid: "u_player1" } },
        }
      );
      assert.equal(sentImages.length, 2);
      assert.ok(sentImages[1].source.localPath.endsWith("bbbbbbbb1131.png"));

      // 4. `/sts rank` and `/sts versions` work at 0-token; non-owner `/sts off` denied fail-closed
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player2",
          messageId: "m_cmd_rank",
          content: "/sts rank",
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_cmd_rank" },
          raw: { author: { member_openid: "u_player2" } },
        }
      );
      assert.ok(sentTexts.some((t) => t.text.includes("万事无忧") && t.text.includes("1 次")));

      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_sts",
          senderId: "u_player3",
          messageId: "m_cmd_off_denied",
          content: "/sts off",
          replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_cmd_off_denied" },
          raw: { author: { member_openid: "u_player3" } },
        }
      );
      assert.ok(sentTexts.some((t) => t.text.includes("仅管理员")));
      assert.equal(app.stsMemePlugin.store.getGroupState("group:grp_sts").enabled, true);

      // 5. MCP tools: `sts_search_cards` & `sts_send_card` let LLM search by theme/character and send pure card image in 1 call
      const turnId = "turn_sts_mcp_1";
      app.activeTurns.set(turnId, {
        turnId,
        turnKind: "answer",
        allowSend: true,
        allowedTools: new Set(["sts_search_cards", "sts_send_card"]),
        defaultChatKey: "group:grp_sts",
        channels: new Map([
          [
            "group:grp_sts",
            {
              replyTarget: { scope: "group", targetId: "grp_sts", msgId: "m_at_1" },
              batchTargets: [],
            },
          ],
        ]),
        sentCount: 0,
        sentIds: [],
      });

      const callMcpRaw = async (payloadObj) => {
        let statusCode = 0;
        let body = "";
        const req = Readable.from([Buffer.from(JSON.stringify(payloadObj))]);
        req.method = "POST";
        req.url = "/mcp";
        req.headers = {
          host: "127.0.0.1:18791",
          authorization: `Bearer ${app.mcpAuthToken}`,
        };
        await new Promise((resolve) => {
          const res = {
            headersSent: false,
            writableEnded: false,
            on: () => {},
            writeHead: (code) => {
              statusCode = code;
              res.headersSent = true;
            },
            end: (chunk) => {
              body += chunk || "";
              res.writableEnded = true;
              resolve();
            },
          };
          app.mcpHandler(req, res);
        });
        return { statusCode, parsed: JSON.parse(body) };
      };

      const callMcp = async (name, args) => {
        const { statusCode, parsed } = await callMcpRaw({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        });
        assert.equal(statusCode, 200);
        return JSON.parse(parsed.result.content[0].text);
      };

      const searchRes = await callMcp("sts_search_cards", { turn_id: turnId, query: "愚者" });
      assert.equal(searchRes.ok, true);
      assert.equal(searchRes.results[0].uid, "sts2:ALL_IS_WELL");
      assert.equal(searchRes.results[0].has_image, true);

      const sendRes = await callMcp("sts_send_card", { turn_id: turnId, card: "偏差认知" });
      assert.equal(sendRes.ok, true);
      assert.equal(sendRes.card_uid, "sts1:Biased Cognition");
      assert.equal(sendRes.sent_image, true);
      assert.equal(sendRes.message_id, "img_3");
      assert.equal(sentImages.length, 3);
      assert.ok(sentImages[2].source.localPath.endsWith("aaaaaaaa3333.png"));
      assert.equal(sentImages[2].opts, undefined, "Omitting caption sends pure card image like a sticker");

      // 5b. Text fallback in sts_send_card must record top-level resp.id into turn.sentIds (Goldfish M2)
      const fallbackRes = await callMcp("sts_send_card", { turn_id: turnId, card: "完美打击" });
      assert.equal(fallbackRes.ok, true);
      assert.equal(fallbackRes.sent_image, false);
      assert.ok(fallbackRes.message_id.startsWith("txt_"), "Text fallback must capture top-level sendText().id");
      assert.ok(
        app.activeTurns.get(turnId).sentIds.includes(`group:grp_sts:${fallbackRes.message_id}`),
        "Text fallback messageId must be recorded in turn.sentIds for recall ownership"
      );

      // 5c. Read-only sts_search_cards must STILL work after per-turn send limit is exhausted AND in read-only turns (Goldfish M1)
      app.activeTurns.get(turnId).sentCount = 999;
      const postLimitSearch = await callMcp("sts_search_cards", { turn_id: turnId, query: "愚者" });
      assert.equal(postLimitSearch.ok, true, "sts_search_cards must not be blocked by maxSendsPerTurn");

      const roTurnId = "turn_sts_readonly";
      app.activeTurns.set(roTurnId, {
        turnId: roTurnId,
        turnKind: "readonly",
        allowSend: false,
        allowedTools: new Set(["sts_search_cards"]),
        defaultChatKey: "group:grp_sts",
        channels: new Map(),
        sentCount: 0,
        sentIds: [],
      });
      const roSearch = await callMcp("sts_search_cards", { turn_id: roTurnId, query: "偏差认知" });
      assert.equal(roSearch.ok, true, "sts_search_cards must work when allowSend=false");

      // Digest turn MUST block sts_send_card
      const digestTurnId = "turn_sts_digest";
      app.activeTurns.set(digestTurnId, {
        turnId: digestTurnId,
        turnKind: "digest",
        allowSend: false,
        allowedTools: new Set(),
        defaultChatKey: "group:grp_sts",
        channels: new Map([["group:grp_sts", { replyTarget: { scope: "group", targetId: "grp_sts" } }]]),
        sentCount: 0,
        sentIds: [],
      });
      const digestRes = await callMcpRaw({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "sts_send_card", arguments: { turn_id: digestTurnId, card: "偏差认知" } },
      });
      assert.equal(digestRes.parsed.result.isError, true);
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("STS4: disabled by default (STS_MEME_ENABLED=0) has zero side effects", async () => {
  const plugin = createStsMemePlugin({ env: {} });
  assert.equal(plugin.enabled, false);
  assert.equal(plugin.isCommand("/sts 偏差认知"), false);
  const res = await plugin.handlePassiveGroupMessage({ rawText: "偏差认知了" });
  assert.equal(res.triggered, false);
  const mcpRes = await plugin.searchCardsForMcp({ query: "偏差认知" });
  assert.equal(mcpRes.ok, false);
});

test("STS5: store read-only queries do not allocate, saveNow creates parent dirs, and releaseCooldown uses CAS (Goldfish M3-M5)", async () => {
  const tmp = makeTempDir("sts-store-guard-");
  try {
    const nestedStateFile = path.join(tmp, "not-yet-created", "deep", "state.json");
    const store = createStsMemeStore({
      stateFile: nestedStateFile,
      defaultCooldownSec: 10,
      logger: { log: () => {}, warn: () => {}, error: () => {} },
    });

    // Pure reads must NOT allocate into tracked groups map (M4)
    assert.equal(store.getTrackedGroupCount(), 0);
    assert.equal(store.getGroupState("c2c:stranger_1").enabled, true);
    assert.equal(store.getRankings("c2c:stranger_2").totalTriggers, 0);
    assert.equal(store.getGroupFilterSets("c2c:stranger_3").groupBlacklist.size, 0);
    assert.equal(store.getTrackedGroupCount(), 0);

    // saveNow must create missing parent directories cleanly (M3)
    store.setGroupCooldown("group:g1", 10);
    assert.equal(store.getTrackedGroupCount(), 1);
    await store.saveNow();
    assert.equal(fs.existsSync(nestedStateFile), true);

    // CAS-protected releaseCooldown: slow failed M1 must NOT erase newer M2's cooldown window (M5)
    const r1 = store.tryReserveCooldown("group:g1", 1000);
    assert.equal(r1.ok, true);
    const r2 = store.tryReserveCooldown("group:g1", 12000);
    assert.equal(r2.ok, true);
    assert.equal(store.releaseCooldown("group:g1", r1.reservedAt, r1.prevTimestamp), false);
    const r3 = store.tryReserveCooldown("group:g1", 15000);
    assert.equal(r3.ok, false);
    assert.equal(r3.reason, "cooldown");

    // Prototype-safe label lookup & BBCode cleaner (m4, m7)
    assert.equal(getCharacterLabel("toString"), "toString");
    assert.equal(getCharacterLabel("constructor"), "constructor");
    assert.equal(
      cleanCardDescription("[pink][b]测试[/b][/pink] 获得[energy:2]和[star:1]"),
      "测试 获得2点能量和1点星能"
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("STS6: unmentioned /sts command dedupes dual GROUP_MESSAGE_CREATE + GROUP_AT_MESSAGE_CREATE events (Goldfish M6)", async () => {
  const tmp = makeTempDir("sts-dual-cmd-");
  try {
    const dataDir = path.join(tmp, "data");
    const workspaceDir = path.join(tmp, "workspace");
    const stsDir = path.join(dataDir, "sts-meme");
    fs.mkdirSync(stsDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.writeFileSync(
      path.join(stsDir, "cards.json"),
      JSON.stringify({ version: "v0.114.0", cards: makeSampleCards() }, null, 2),
      "utf8"
    );

    const sentTexts = [];
    const fakeBot = {
      sendText: async (target, text) => {
        sentTexts.push({ target, text });
        return { id: `txt_${sentTexts.length}` };
      },
      sendImage: async () => ({ upload: {}, message: { id: "img_1" } }),
      on: () => {},
    };

    const app = await createBotApp({
      loadDotEnv: false,
      startMcpServer: false,
      autoScheduleFlush: false,
      bot: fakeBot,
      logger: { log: () => {}, warn: () => {}, error: () => {} },
      env: {
        QQBOT_APP_ID: "app_test",
        QQBOT_APP_SECRET: "secret_test",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        ALLOWED_GROUPS: "grp_dual",
        OWNER_OPENIDS: "owner_1",
        SANDBOX_PREFLIGHT: "0",
        STS_MEME_ENABLED: "1",
        STS_MEME_ALLOW_UNMENTIONED_CMD: "1",
      },
    });

    try {
      // First: GROUP_MESSAGE_CREATE arrives and executes `/sts versions`
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_MESSAGE_CREATE",
          groupOpenid: "grp_dual",
          senderId: "u_dual",
          messageId: "m_dual_cmd_1",
          content: "/sts versions",
          replyTarget: { scope: "group", targetId: "grp_dual", msgId: "m_dual_cmd_1" },
          raw: { author: { member_openid: "u_dual" } },
        }
      );
      assert.equal(sentTexts.length, 1);

      // Second: same messageId arrives via GROUP_AT_MESSAGE_CREATE — MUST NOT execute `/sts` twice
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_dual",
          senderId: "u_dual",
          messageId: "m_dual_cmd_1",
          content: "<@!app_test> /sts versions",
          replyTarget: { scope: "group", targetId: "grp_dual", msgId: "m_dual_cmd_1" },
          raw: { author: { member_openid: "u_dual" } },
        }
      );
      assert.equal(sentTexts.length, 1, "Dual GROUP_MESSAGE_CREATE + GROUP_AT_MESSAGE_CREATE must not run /sts twice");
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

function makeUpgradedTestCards() {
  return [
    ...makeSampleCards(),
    {
      uid: "sts2:SHRUG_IT_OFF",
      id: "SHRUG_IT_OFF",
      slug: "shrug_it_off",
      game: "sts2",
      version: "v0.114.0",
      name_zh: "耸肩无视",
      name_en: "Shrug It Off",
      character: "ironclad",
      rarity: "common",
      type: "skill",
      upgradable: true,
      cost: 1,
      cost_upgraded: 1,
      description: "获得8点[gold]格挡[/gold]。\n抽1张牌。",
      description_upgraded: "获得11点[gold]格挡[/gold]。\n抽1张牌。",
      auto_trigger: true,
      render_hash: "c0de1140ba5e",
      render_hash_upgraded: "c0de114091a5",
    },
    {
      uid: "sts1:Shrug It Off",
      id: "Shrug It Off",
      slug: "shrug_it_off",
      game: "sts1",
      version: "v2.3.4",
      name_zh: "耸肩无视",
      name_en: "Shrug It Off",
      character: "ironclad",
      rarity: "common",
      type: "skill",
      upgradable: true,
      cost: 1,
      cost_upgraded: 1,
      description: "获得8点[gold]格挡[/gold]。\n抽1张牌。",
      description_upgraded: "获得11点[gold]格挡[/gold]。\n抽1张牌。",
      auto_trigger: true,
      render_hash: "c0de0001ba5e",
      render_hash_upgraded: "c0de000191a5",
    },
    {
      uid: "sts2:ALIGNMENT",
      id: "ALIGNMENT",
      slug: "alignment",
      game: "sts2",
      version: "v0.114.0",
      name_zh: "星象对齐",
      name_en: "Alignment",
      character: "regent",
      rarity: "uncommon",
      type: "skill",
      upgradable: true,
      cost: 1,
      cost_upgraded: 0,
      star_cost: 2,
      star_cost_upgraded: 1,
      description: "获得2点能量。",
      description_upgraded: "获得3点能量。",
      auto_trigger: true,
      render_hash: "57a21140ba5e",
      render_hash_upgraded: "57a2114091a5",
    },
    {
      uid: "sts2:LITERAL_PLUS_MOD",
      id: "LITERAL_PLUS_MOD",
      slug: "literal_plus_mod",
      game: "sts2",
      version: "v0.114.0",
      name_zh: "C++",
      name_en: "C++",
      character: "defect",
      rarity: "special",
      type: "skill",
      upgradable: true,
      cost: 1,
      cost_upgraded: 0,
      description: "原名自带加号的测试卡。",
      description_upgraded: "原名自带加号的测试卡（升级）。",
      auto_trigger: false,
      render_hash: "c99ba5e00001",
      render_hash_upgraded: "c9991a500002",
    },
  ];
}

test("STS7: upgraded intent parsing (+, fullwidth ＋, --upgrade, -u, generation selectors, literal-+ safety) & passive '+了' trigger", () => {
  assert.equal(formatUpgradedCardName("耸肩无视", false), "耸肩无视");
  assert.equal(formatUpgradedCardName("耸肩无视", true), "耸肩无视+");
  assert.equal(formatUpgradedCardName("耸肩无视+", true), "耸肩无视+", "Must never produce double ++");
  assert.equal(formatUpgradedCardName("灼热攻击+3", true), "灼热攻击+3");

  assert.deepEqual(extractUpgradeOption("耸肩无视 --upgrade"), { query: "耸肩无视", upgradeFlag: true });
  assert.deepEqual(extractUpgradeOption("-u Shrug It Off"), { query: "Shrug It Off", upgradeFlag: true });
  assert.deepEqual(extractUpgradeOption("strike-unit"), { query: "strike-unit", upgradeFlag: false });

  const p1 = parseCardQueryIntent("耸肩无视+");
  assert.equal(p1.baseQuery, "耸肩无视");
  assert.equal(p1.upgraded, true);

  const p2 = parseCardQueryIntent("耸肩无视＋");
  assert.equal(p2.baseQuery, "耸肩无视");
  assert.equal(p2.upgraded, true);

  const p3 = parseCardQueryIntent("Shrug It Off+");
  assert.equal(p3.baseQuery, "Shrug It Off");
  assert.equal(p3.upgraded, true);

  const p4 = parseCardQueryIntent("耸肩无视+ 1");
  assert.equal(p4.baseQuery, "耸肩无视 1");
  assert.equal(p4.upgraded, true);

  const verAndUpg = extractVersionOption("耸肩无视+ --version v0.114.0");
  assert.equal(verAndUpg.version, "v0.114.0");
  const pVer = parseCardQueryIntent(verAndUpg.query);
  assert.equal(pVer.baseQuery, "耸肩无视");
  assert.equal(pVer.upgraded, true);

  const cat = createCardCatalog(makeUpgradedTestCards(), { defaultGame: "sts2" });

  // Catalog search separates base vs upgraded without conflating them
  const sBase = cat.searchCards("耸肩无视");
  assert.equal(sBase.upgraded, false);
  assert.equal(sBase.exact[0]?.uid, "sts2:SHRUG_IT_OFF");

  const sAsciiPlus = cat.searchCards("耸肩无视+");
  assert.equal(sAsciiPlus.upgraded, true);
  assert.equal(sAsciiPlus.exact[0]?.uid, "sts2:SHRUG_IT_OFF");

  const sFullwidthPlus = cat.searchCards("耸肩无视＋");
  assert.equal(sFullwidthPlus.upgraded, true);
  assert.equal(sFullwidthPlus.exact[0]?.uid, "sts2:SHRUG_IT_OFF");

  const sEnPlus = cat.searchCards("Shrug It Off+");
  assert.equal(sEnPlus.upgraded, true);
  assert.equal(sEnPlus.exact[0]?.uid, "sts2:SHRUG_IT_OFF");

  const sSts1Plus = cat.searchCards("耸肩无视+ 1");
  assert.equal(sSts1Plus.upgraded, true);
  assert.equal(sSts1Plus.gameFilter, "sts1");
  assert.equal(sSts1Plus.exact[0]?.uid, "sts1:Shrug It Off");

  const sOverrideFalse = cat.searchCards("耸肩无视+", { upgraded: false });
  assert.equal(sOverrideFalse.upgraded, false);
  assert.equal(sOverrideFalse.exact[0]?.uid, "sts2:SHRUG_IT_OFF");

  // Cards whose actual canonical name ends with `+` (e.g. "C++") are NEVER broken!
  const litBase = cat.searchCards("C++");
  assert.equal(litBase.upgraded, false);
  assert.equal(litBase.exact[0]?.uid, "sts2:LITERAL_PLUS_MOD");

  const litUpgSuffix = cat.searchCards("C+++");
  assert.equal(litUpgSuffix.upgraded, true);
  assert.equal(litUpgSuffix.exact[0]?.uid, "sts2:LITERAL_PLUS_MOD");

  const litUpgFlag = cat.searchCards("C++", { upgraded: true });
  assert.equal(litUpgFlag.upgraded, true);
  assert.equal(litUpgFlag.exact[0]?.uid, "sts2:LITERAL_PLUS_MOD");

  // Passive reverse-Trie "+了" & "＋了" detection
  const trigBase = cat.matchMemeTrigger("这把直接耸肩无视了！");
  assert.equal(trigBase?.card.uid, "sts2:SHRUG_IT_OFF");
  assert.equal(trigBase?.upgraded, false);
  assert.equal(trigBase?.matchedTerm, "耸肩无视");

  const trigPlus = cat.matchMemeTrigger("这把直接耸肩无视+了！");
  assert.equal(trigPlus?.card.uid, "sts2:SHRUG_IT_OFF");
  assert.equal(trigPlus?.upgraded, true);
  assert.equal(trigPlus?.matchedTerm, "耸肩无视+");

  const trigFullPlus = cat.matchMemeTrigger("这把直接耸肩无视＋了捏");
  assert.equal(trigFullPlus?.card.uid, "sts2:SHRUG_IT_OFF");
  assert.equal(trigFullPlus?.upgraded, true);
  assert.equal(trigFullPlus?.matchedTerm, "耸肩无视+");

  const trigAliasPlus = cat.matchMemeTrigger("兄弟我偏认+了");
  assert.equal(trigAliasPlus?.card.uid, "sts1:Biased Cognition");
  assert.equal(trigAliasPlus?.upgraded, true);
  assert.equal(trigAliasPlus?.matchedTerm, "偏认+");

  // Compound-了 exclusion, everyday blacklist, and non-upgradeable curse protection still hold for "+了"
  assert.equal(cat.matchMemeTrigger("耸肩无视+了解一下"), null);
  assert.equal(cat.matchMemeTrigger("今天被打击+了"), null);
  assert.equal(
    cat.matchMemeTrigger("我太疼痛+了", { groupWhitelist: new Set(["疼痛"]) }),
    null,
    "Non-upgradeable curse must not passive-trigger upgraded '+了'"
  );
});

test("STS8: end-to-end upgraded cards — passive '+了', /sts 耸肩无视+ (--upgrade/-u/--version), no silent base-PNG fallback, non-upgradeable '+', and MCP sts_search_cards/sts_send_card", async () => {
  const tmp = makeTempDir("sts-upgraded-e2e-");
  try {
    const dataDir = path.join(tmp, "data");
    const workspaceDir = path.join(tmp, "workspace");
    const pluginDir = path.join(dataDir, "sts-meme");
    const versionsDir = path.join(pluginDir, "versions");
    const customDir = path.join(pluginDir, "custom-images");
    const renderedHashDir = path.join(pluginDir, "rendered-images", "by-hash");
    fs.mkdirSync(path.join(versionsDir, "v0.113.1"), { recursive: true });
    fs.mkdirSync(path.join(customDir, "sts2"), { recursive: true });
    fs.mkdirSync(renderedHashDir, { recursive: true });

    const cards = makeUpgradedTestCards();
    fs.writeFileSync(
      path.join(pluginDir, "cards.json"),
      JSON.stringify({ version: "v0.114.0", cards }, null, 2),
      "utf8"
    );
    fs.writeFileSync(
      path.join(versionsDir, "index.json"),
      JSON.stringify({ latest: "v0.114.0", versions: ["v0.114.0", "v0.113.1"] }, null, 2),
      "utf8"
    );
    fs.writeFileSync(
      path.join(versionsDir, "v0.113.1", "cards.json"),
      JSON.stringify(
        {
          version: "v0.113.1",
          cards: [
            {
              uid: "sts2:SHRUG_IT_OFF",
              id: "SHRUG_IT_OFF",
              slug: "shrug_it_off",
              game: "sts2",
              version: "v0.113.1",
              name_zh: "耸肩无视",
              name_en: "Shrug It Off",
              character: "ironclad",
              rarity: "common",
              type: "skill",
              upgradable: true,
              cost: 1,
              cost_upgraded: 1,
              description: "获得7点[gold]格挡[/gold]。\n抽1张牌。",
              description_upgraded: "获得10点[gold]格挡[/gold]。\n抽1张牌。",
              auto_trigger: true,
              render_hash: "c0de1131ba5e",
              render_hash_upgraded: "c0de113191a5",
            },
            {
              uid: "sts2:ALL_IS_WELL",
              id: "ALL_IS_WELL",
              slug: "all_is_well",
              game: "sts2",
              version: "v0.113.1",
              name_zh: "万事无忧",
              name_en: "All Is Well",
              character: "fool",
              rarity: "uncommon",
              type: "power",
              upgradable: true,
              cost: 1,
              cost_upgraded: 1,
              description: "每当你生成一张[gold]悲伤[/gold]时，获得4点[gold]格挡[/gold]。",
              description_upgraded: "每当你生成一张[gold]悲伤[/gold]时，获得5点[gold]格挡[/gold]。",
              auto_trigger: true,
              render_hash: "bbbbbbbb1131",
              render_hash_upgraded: "bbbb113191a5",
            },
          ],
        },
        null,
        2
      ),
      "utf8"
    );

    // Seed PNGs:
    // - SHRUG_IT_OFF v0.114.0 has BOTH base (c0de1140ba5e.png) and upgraded (c0de114091a5.png)
    // - SHRUG_IT_OFF v0.113.1 has BOTH base (c0de1131ba5e.png) and upgraded (c0de113191a5.png)
    // - ALL_IS_WELL v0.114.0 & v0.113.1 have ONLY base PNG (upgraded PNG intentionally missing to test graceful upgraded text fallback!)
    // - Pain (non-upgradeable curse) has base PNG aaaaaaaa4444.png
    fs.writeFileSync(path.join(renderedHashDir, "c0de1140ba5e.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "c0de114091a5.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "c0de1131ba5e.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "c0de113191a5.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "bbbbbbbb1140.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "bbbbbbbb1131.png"), TINY_PNG);
    fs.writeFileSync(path.join(renderedHashDir, "aaaaaaaa4444.png"), TINY_PNG);

    const sentTexts = [];
    const sentImages = [];
    const fakeBot = {
      sendText: async (target, text) => {
        sentTexts.push({ target, text });
        const n = sentTexts.length;
        return { id: `txt_${n}`, timestamp: new Date().toISOString(), ext_info: { ref_idx: `ref_txt_${n}` } };
      },
      sendImage: async (target, source, opts) => {
        sentImages.push({ target, source, opts });
        const n = sentImages.length;
        return { upload: {}, message: { id: `img_${n}`, ext_info: { ref_idx: `ref_img_${n}` } } };
      },
      on: () => {},
    };

    const app = await createBotApp({
      loadDotEnv: false,
      startMcpServer: false,
      autoScheduleFlush: false,
      bot: fakeBot,
      logger: { log: () => {}, warn: () => {}, error: () => {} },
      env: {
        QQBOT_APP_ID: "app_test",
        QQBOT_APP_SECRET: "secret_test",
        BOT_NAME: "蛇~",
        BOT_DATA_DIR: dataDir,
        BOT_WORKSPACE_DIR: workspaceDir,
        ALLOWED_GROUPS: "grp_upg",
        OWNER_OPENIDS: "owner_1",
        SANDBOX_PREFLIGHT: "0",
        SEND_PER_10S: "50",
        STS_MEME_ENABLED: "1",
        STS_MEME_COOLDOWN_SEC: "0",
      },
    });

    try {
      // 1. Passive group trigger `"耸肩无视+了"` sends UPGRADED image & writes `【耸肩无视+】` history note!
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "u_1",
          messageId: "m_upg_passive_1",
          content: "笑死，直接耸肩无视+了！",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_upg_passive_1" },
          raw: { author: { member_openid: "u_1" } },
        }
      );
      assert.equal(sentImages.length, 1);
      assert.ok(
        sentImages[0].source.localPath.endsWith("c0de114091a5.png"),
        "Passive '耸肩无视+了' must send upgraded PNG c0de114091a5.png"
      );
      const expectedUpgNote = "自动程序发送了杀戮尖塔二代(v0.114.0)卡图【耸肩无视+】。";
      const hist1 = app.historyMap["group:grp_upg"] || [];
      assert.ok(hist1.some((h) => h.text === expectedUpgNote && h.role === "bot"));
      assert.ok(
        app.pendingQueue.some(
          (p) => p.personId === "bot" && p.rawText === expectedUpgNote && Array.isArray(p.files) && p.files.length === 0
        )
      );

      // 2. Un-upgraded passive `"耸肩无视了"` still sends BASE image & writes `【耸肩无视】`
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "u_1",
          messageId: "m_base_passive_2",
          content: "这次只是普通耸肩无视了",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_base_passive_2" },
          raw: { author: { member_openid: "u_1" } },
        }
      );
      assert.equal(sentImages.length, 2);
      assert.ok(sentImages[1].source.localPath.endsWith("c0de1140ba5e.png"));
      assert.ok(
        app.historyMap["group:grp_upg"].some(
          (h) => h.text === "自动程序发送了杀戮尖塔二代(v0.114.0)卡图【耸肩无视】。"
        )
      );

      // 3. `/sts 耸肩无视+`, `/sts 耸肩无视 --upgrade`, and `/sts -u Shrug It Off` all send upgraded PNG
      for (const [idx, cmdText] of [
        "/sts 耸肩无视+",
        "/sts 耸肩无视 --upgrade",
        "/sts -u Shrug It Off",
      ].entries()) {
        await app.handleIncomingMessage(
          {},
          {
            kind: "group",
            rawEventType: "GROUP_AT_MESSAGE_CREATE",
            groupOpenid: "grp_upg",
            senderId: `u_cmd_${idx}`,
            messageId: `m_cmd_upg_${idx}`,
            content: cmdText,
            replyTarget: { scope: "group", targetId: "grp_upg", msgId: `m_cmd_upg_${idx}` },
            raw: { author: { member_openid: `u_cmd_${idx}` } },
          }
        );
      }
      assert.equal(sentImages.length, 5);
      assert.ok(sentImages[2].source.localPath.endsWith("c0de114091a5.png"));
      assert.ok(sentImages[3].source.localPath.endsWith("c0de114091a5.png"));
      assert.ok(sentImages[4].source.localPath.endsWith("c0de114091a5.png"));

      // 4. Historical version isolation: `/sts 耸肩无视+ --version v0.113.1` resolves ONLY v0.113.1's render_hash_upgraded
      // Even if a generic latest custom upgraded image `custom-images/sts2/shrug_it_off_plus.png` exists!
      const genericCustomUpg = path.join(customDir, "sts2", "shrug_it_off_plus.png");
      fs.writeFileSync(genericCustomUpg, TINY_PNG);

      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "owner_1",
          messageId: "m_cmd_hist_upg",
          content: "/sts 耸肩无视+ --version v0.113.1",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_cmd_hist_upg" },
          raw: { author: { member_openid: "owner_1" } },
        }
      );
      assert.equal(sentImages.length, 6);
      assert.ok(
        sentImages[5].source.localPath.endsWith("c0de113191a5.png"),
        "Historical --version upgraded lookup must ignore generic custom latest image and resolve exact v0.113.1 render_hash_upgraded"
      );

      // 5. Graceful Degradation (NO silent mislabeling!):
      // `万事无忧` has base PNG `bbbbbbbb1140.png` & `bbbbbbbb1131.png`, but NO upgraded PNG rendered yet!
      // `/sts 万事无忧+` and `/sts 万事无忧+ --version v0.113.1` MUST fall back to upgraded text card (NOT send base PNG!)
      const imgCountBeforeFallback = sentImages.length;
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "owner_1",
          messageId: "m_cmd_unrendered_upg",
          content: "/sts 万事无忧+",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_cmd_unrendered_upg" },
          raw: { author: { member_openid: "owner_1" } },
        }
      );
      assert.equal(
        sentImages.length,
        imgCountBeforeFallback,
        "Must NEVER silently send un-upgraded base PNG when upgraded PNG is missing"
      );
      const lastTxt = sentTexts[sentTexts.length - 1]?.text || "";
      assert.ok(lastTxt.includes("【万事无忧+】(All Is Well+)"));
      assert.ok(lastTxt.includes("获得6点格挡"));

      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "owner_1",
          messageId: "m_cmd_unrendered_hist_upg",
          content: "/sts 万事无忧+ --version v0.113.1",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_cmd_unrendered_hist_upg" },
          raw: { author: { member_openid: "owner_1" } },
        }
      );
      assert.equal(sentImages.length, imgCountBeforeFallback);
      const histFallbackTxt = sentTexts[sentTexts.length - 1]?.text || "";
      assert.ok(histFallbackTxt.includes("【万事无忧+】(All Is Well+)"));
      assert.ok(histFallbackTxt.includes("v0.113.1"));
      assert.ok(histFallbackTxt.includes("获得5点格挡"));

      // 6. Non-upgradeable card queried with `+` (`/sts 疼痛+`) returns helpful message without sending base PNG or crashing
      await app.handleIncomingMessage(
        {},
        {
          kind: "group",
          rawEventType: "GROUP_AT_MESSAGE_CREATE",
          groupOpenid: "grp_upg",
          senderId: "owner_1",
          messageId: "m_cmd_non_upg",
          content: "/sts 疼痛+",
          replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_cmd_non_upg" },
          raw: { author: { member_openid: "owner_1" } },
        }
      );
      assert.equal(sentImages.length, imgCountBeforeFallback, "Non-upgradeable /sts 疼痛+ must not send base image as upgraded");
      const nonUpgTxt = sentTexts[sentTexts.length - 1]?.text || "";
      assert.ok(nonUpgTxt.includes("不可升级") && nonUpgTxt.includes("疼痛+"));

      // 7. MCP `sts_search_cards` & `sts_send_card` with `耸肩无视+`, `query: "耸肩无视+"`, `upgraded: true`, and non-upgradeable card
      const turnId = "turn_upg_mcp";
      app.activeTurns.set(turnId, {
        turnId,
        turnKind: "answer",
        allowSend: true,
        allowedTools: new Set(["sts_search_cards", "sts_send_card"]),
        defaultChatKey: "group:grp_upg",
        channels: new Map([
          [
            "group:grp_upg",
            {
              replyTarget: { scope: "group", targetId: "grp_upg", msgId: "m_at_upg" },
              batchTargets: [],
            },
          ],
        ]),
        sentCount: 0,
        sentIds: [],
      });

      const callMcp = async (name, args) => {
        let statusCode = 0;
        let body = "";
        const req = Readable.from([
          Buffer.from(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              params: { name, arguments: args },
            })
          ),
        ]);
        req.method = "POST";
        req.url = "/mcp";
        req.headers = {
          host: "127.0.0.1:18791",
          authorization: `Bearer ${app.mcpAuthToken}`,
        };
        await new Promise((resolve) => {
          const res = {
            headersSent: false,
            writableEnded: false,
            on: () => {},
            writeHead: (code) => {
              statusCode = code;
              res.headersSent = true;
            },
            end: (chunk) => {
              body += chunk || "";
              res.writableEnded = true;
              resolve();
            },
          };
          app.mcpHandler(req, res);
        });
        assert.equal(statusCode, 200);
        return JSON.parse(JSON.parse(body).result.content[0].text);
      };

      const mcpSearchPlus = await callMcp("sts_search_cards", { turn_id: turnId, query: "耸肩无视+" });
      assert.equal(mcpSearchPlus.ok, true);
      assert.equal(mcpSearchPlus.upgraded, true);
      assert.equal(mcpSearchPlus.results[0].uid, "sts2:SHRUG_IT_OFF");
      assert.equal(mcpSearchPlus.results[0].upgradable, true);
      assert.equal(mcpSearchPlus.results[0].cost_upgraded, 1);
      assert.equal(mcpSearchPlus.results[0].description_upgraded, "获得11点格挡。\n抽1张牌。");
      assert.equal(mcpSearchPlus.results[0].has_upgraded_image, true);

      const mcpSearchStar = await callMcp("sts_search_cards", {
        turn_id: turnId,
        query: "星象对齐",
        upgraded: true,
      });
      assert.equal(mcpSearchStar.ok, true);
      assert.equal(mcpSearchStar.upgraded, true);
      assert.equal(mcpSearchStar.results[0].cost_upgraded, 0);
      assert.equal(mcpSearchStar.results[0].star_cost_upgraded, 1);
      assert.equal(mcpSearchStar.results[0].has_upgraded_image, false);

      // Remove custom override so we verify rendered-hash lookup via MCP sts_send_card
      fs.unlinkSync(genericCustomUpg);

      // 7a. sts_send_card with `query: "耸肩无视+"` (alias parameter) sends upgraded PNG + logs `【耸肩无视+】`
      const mcpSendBySuffix = await callMcp("sts_send_card", {
        turn_id: turnId,
        query: "耸肩无视+",
      });
      assert.equal(mcpSendBySuffix.ok, true);
      assert.equal(mcpSendBySuffix.upgraded, true);
      assert.equal(mcpSendBySuffix.card_name, "耸肩无视+");
      assert.equal(mcpSendBySuffix.sent_image, true);
      assert.ok(sentImages[sentImages.length - 1].source.localPath.endsWith("c0de114091a5.png"));
      assert.ok(
        app.historyMap["group:grp_upg"].some(
          (h) => h.text === "发送了杀戮尖塔二代(v0.114.0)卡图【耸肩无视+】。"
        )
      );

      // 7b. sts_send_card with `card: "万事无忧", upgraded: true` (missing upgraded PNG) falls back to upgraded text card!
      const imgsBeforeMcpFallback = sentImages.length;
      const mcpSendUpgFallback = await callMcp("sts_send_card", {
        turn_id: turnId,
        card: "万事无忧",
        upgraded: true,
      });
      assert.equal(mcpSendUpgFallback.ok, true);
      assert.equal(mcpSendUpgFallback.upgraded, true);
      assert.equal(mcpSendUpgFallback.card_name, "万事无忧+");
      assert.equal(mcpSendUpgFallback.sent_image, false);
      assert.equal(sentImages.length, imgsBeforeMcpFallback);
      assert.ok(sentTexts[sentTexts.length - 1].text.includes("【万事无忧+】"));
      assert.ok(sentTexts[sentTexts.length - 1].text.includes("获得6点格挡"));
      assert.ok(
        app.historyMap["group:grp_upg"].some(
          (h) => h.text === "发送了杀戮尖塔二代(v0.114.0)卡牌信息【万事无忧+】。"
        )
      );

      // 7c. sts_send_card on non-upgradeable card `疼痛+` returns helpful error without consuming send quota
      const countBeforeNonUpg = app.activeTurns.get(turnId).sentCount;
      const mcpNonUpg = await callMcp("sts_send_card", { turn_id: turnId, card: "疼痛+" });
      assert.equal(mcpNonUpg.ok, false);
      assert.equal(mcpNonUpg.upgradable, false);
      assert.equal(app.activeTurns.get(turnId).sentCount, countBeforeNonUpg);
    } finally {
      await app.shutdown();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("STS9: builder unit checks — computeRenderHash distinctness, StS2 upgrade extraction, cost/star_cost green flags, and CLI flags", () => {
  const cliDefault = parseBuildStsArgs([]);
  assert.equal(cliDefault.renderBase, true);
  assert.equal(cliDefault.renderUpgraded, true);

  const cliUpgOnly = parseBuildStsArgs(["--upgraded-only"]);
  assert.equal(cliUpgOnly.renderBase, false);
  assert.equal(cliUpgOnly.renderUpgraded, true);

  const cliNoUpg = parseBuildStsArgs(["--no-upgraded-render"]);
  assert.equal(cliNoUpg.renderBase, true);
  assert.equal(cliNoUpg.renderUpgraded, false);

  // 1. StS2 standard card with numeric upgrade_description
  const shrug = normalizeSts2CardFromCodex(
    {
      id: "SHRUG_IT_OFF",
      name: "耸肩无视",
      color: "ironclad",
      type_key: "Skill",
      rarity_key: "Common",
      cost: 1,
      description: "获得8点[gold]格挡[/gold]。\n抽1张牌。",
      upgrade_description: "获得11点[gold]格挡[/gold]。\n抽1张牌。",
      upgrade: { block: "+3" },
    },
    { name: "Shrug It Off", description: "Gain 8 Block. Draw 1 card." },
    "v0.114.0"
  );
  assert.equal(shrug.upgradable, true);
  assert.equal(shrug.cost, 1);
  assert.equal(shrug.cost_upgraded, 1);
  assert.equal(shrug.description_upgraded, "获得11点[gold]格挡[/gold]。\n抽1张牌。");
  assert.ok(shrug.render_hash && shrug.render_hash_upgraded);
  assert.notEqual(shrug.render_hash, shrug.render_hash_upgraded);

  const baseJob = buildCardRenderJob(shrug, { upgraded: false, portraitUrl: "/p.png" });
  const upgJob = buildCardRenderJob(shrug, { upgraded: true, portraitUrl: "/p.png" });
  assert.equal(baseJob.upgraded, false);
  assert.equal(baseJob.name_zh, "耸肩无视");
  assert.equal(baseJob.cost_changed, false);
  assert.equal(upgJob.upgraded, true);
  assert.equal(upgJob.name_zh, "耸肩无视+");
  assert.equal(upgJob.cost_changed, false);
  assert.equal(upgJob.render_hash, shrug.render_hash_upgraded);

  // 2. StS2 cost-reduction & star-cost-reduction card + missing upgrade_description fallback via vars + keywords
  const regentCard = normalizeSts2CardFromCodex(
    {
      id: "STAR_FORGE_TEST",
      name: "星铸测试",
      color: "regent",
      type_key: "Skill",
      rarity_key: "Rare",
      cost: 2,
      star_cost: 3,
      description: "[gold]虚无[/gold]。\n获得5点[gold]格挡[/gold]。",
      vars: { Block: 5 },
      upgrade: {
        cost: "-1",
        star_cost: "-1",
        block: "+4",
        remove_keywords: ["Ethereal"],
        add_keywords: ["Innate"],
      },
    },
    { name: "Star Forge Test" },
    "v0.114.0"
  );
  assert.equal(regentCard.upgradable, true);
  assert.equal(regentCard.cost_upgraded, 1);
  assert.equal(regentCard.star_cost_upgraded, 2);
  assert.ok(!regentCard.description_upgraded.includes("虚无"), "Removed Ethereal keyword must be stripped");
  assert.ok(regentCard.description_upgraded.includes("[gold]固有[/gold]"), "Added Innate keyword must be localized");
  assert.ok(regentCard.description_upgraded.includes("[green]9[/green]"), "Block delta 5 -> 9 must be substituted");

  const regentUpgJob = buildCardRenderJob(regentCard, { upgraded: true });
  assert.equal(regentUpgJob.cost, 1);
  assert.equal(regentUpgJob.cost_changed, true);
  assert.equal(regentUpgJob.star_cost, 2);
  assert.equal(regentUpgJob.star_cost_changed, true);

  // Changing base cost while keeping cost_upgraded=1 changes cost_changed (green -> normal) and MUST change render_hash_upgraded!
  const sameUpgCostUnchanged = { ...regentCard, cost: 1, cost_upgraded: 1 };
  assert.notEqual(
    computeRenderHash(regentCard, { upgraded: true }),
    computeRenderHash(sameUpgCostUnchanged, { upgraded: true }),
    "render_hash_upgraded must encode whether cost turned green vs remained unchanged"
  );

  // 3. Cost-only upgrade (e.g. Corruption 3 -> 2) preserves base description as description_upgraded
  const corruption = normalizeSts2CardFromCodex(
    {
      id: "CORRUPTION",
      name: "腐化",
      color: "ironclad",
      type_key: "Power",
      rarity_key: "Rare",
      cost: 3,
      description: "所有技能牌耗能变为0，打出时[gold]消耗[/gold]。",
      upgrade: { cost: "-1" },
    },
    { name: "Corruption" },
    "v0.114.0"
  );
  assert.equal(corruption.upgradable, true);
  assert.equal(corruption.cost_upgraded, 2);
  assert.equal(corruption.description_upgraded, corruption.description);

  // 4. Non-upgradeable Curse / Status / Quest cards produce upgradable=false and empty render_hash_upgraded
  const curse = normalizeSts2CardFromCodex(
    {
      id: "PAIN",
      name: "疼痛",
      color: "curse",
      type_key: "Curse",
      rarity_key: "Curse",
      cost: -1,
      description: "[gold]不可打出[/gold]。",
      upgrade: null,
    },
    { name: "Pain" },
    "v0.114.0"
  );
  assert.equal(curse.upgradable, false);
  assert.equal(curse.cost_upgraded, null);
  assert.equal(curse.description_upgraded, "");
  assert.equal(curse.render_hash_upgraded, "");
  assert.equal(buildCardRenderJob(curse, { upgraded: true }), null);

  // 5. StS1 description cleaner & formatCardText upgraded formatting
  assert.equal(
    cleanSts1Description("获得 !B! 点 格挡 。 NL 抽 !M! 张牌。", { blk: 11, mag: 1 }),
    "获得11点[gold]格挡[/gold]。\n抽1张牌。"
  );
  const formattedStarUpg = formatCardText(
    {
      game: "sts2",
      version: "v0.114.0",
      name_zh: "星象对齐",
      name_en: "Alignment",
      character: "regent",
      type: "skill",
      rarity: "uncommon",
      upgradable: true,
      cost: 1,
      cost_upgraded: 0,
      star_cost: 2,
      star_cost_upgraded: 1,
      description: "获得2点能量。",
      description_upgraded: "获得3点能量。",
    },
    { upgraded: true }
  );
  assert.ok(formattedStarUpg.includes("【星象对齐+】(Alignment+)"));
  assert.ok(formattedStarUpg.includes("费用 0 (原 1) + 星能 1 (原 2)"));
  assert.ok(formattedStarUpg.includes("效果：获得3点能量。"));
  assert.equal(
    resolveSts2UpgradedDescription({ description: "-升级一张手牌-+升级所有手牌+" }, null, "", { upgradable: true }),
    "升级所有手牌"
  );
});

test("STS10: sts-card-renderer.html JS syntax compile, MCP schema sync, and README smoke invariants", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

  // 1. Compile inline <script> of scripts/sts-card-renderer.html via node:vm to guarantee zero JS syntax errors
  const htmlText = fs.readFileSync(path.join(repoRoot, "scripts", "sts-card-renderer.html"), "utf8");
  const scriptMatch = htmlText.match(/<script>([\s\S]*?)<\/script>/i);
  assert.ok(scriptMatch && scriptMatch[1], "sts-card-renderer.html must contain inline <script>");
  assert.doesNotThrow(() => new vm.Script(scriptMatch[1], { filename: "sts-card-renderer.html" }));
  assert.ok(htmlText.includes("UPGRADED_GREEN_FILL"));
  assert.ok(htmlText.includes("formatDisplayTitle"));
  assert.ok(htmlText.includes("job.cost_changed"));
  assert.ok(htmlText.includes("job.star_cost_changed"));

  // 2. Verify MCP tool schema stays in sync with REGISTERED_QQBOT_MCP_TOOLS and exposes `upgraded`
  const tools = buildMcpToolsSchema({
    inboxDir: "/tmp/inbox",
    stickersDir: "/tmp/stickers",
    generatedDir: "/tmp/generated",
    memoryMaxChars: 30000,
    imageApiModel: "gpt-image-1",
    allowedImageSizes: new Set(["1024x1024"]),
    sessionScope: "channel",
  });
  assert.deepEqual(
    tools.map((t) => t.name).sort(),
    [...REGISTERED_QQBOT_MCP_TOOLS].sort()
  );
  const searchTool = tools.find((t) => t.name === "sts_search_cards");
  const sendTool = tools.find((t) => t.name === "sts_send_card");
  assert.equal(searchTool?.inputSchema?.properties?.upgraded?.type, "boolean");
  assert.equal(sendTool?.inputSchema?.properties?.upgraded?.type, "boolean");

  // 3. Verify smoke-check README invariants
  const readmeZh = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");
  const readmeEn = fs.readFileSync(path.join(repoRoot, "README.en.md"), "utf8");
  assert.ok(readmeZh.includes("agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot"));
  assert.ok(readmeZh.includes("agy plugin validate --strict"));
  assert.ok(readmeEn.includes("agy plugin install https://github.com/Twelve-eight/agy-qqofficialbot"));
  assert.ok(readmeEn.includes("agy plugin validate --strict"));
  assert.ok(readmeZh.includes("--upgraded-only"));
  assert.ok(readmeEn.includes("--upgraded-only"));
});
