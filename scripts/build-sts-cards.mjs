#!/usr/bin/env node
/**
 * Offline Multi-Version Slay the Spire (StS1 + StS2) Catalog Builder & 1:1 Native Card Renderer.
 *
 * Reads ONLY your own local game files (StS1 desktop-1.0.jar & StS2 SlayTheSpire2.pck, read-only)
 * plus open, non-CF community versioned JSON snapshots (`ptrlrd/spire-codex` on GitHub), and writes
 * all outputs strictly under `--out-dir` (default: `data/sts-meme/`, gitignored and outside the model workspace).
 *
 * Usage:
 *   node scripts/build-sts-cards.mjs \
 *     --sts1-jar "/path/to/SlayTheSpire/desktop-1.0.jar" \
 *     --sts2-pck "/path/to/Slay the Spire 2/SlayTheSpire2.pck" \
 *     --versions all \
 *     --out-dir data/sts-meme
 */

import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { normalizeVersionTag } from "../src/plugins/sts-meme/catalog.mjs";
import { computeDefaultAutoTrigger, formatUpgradedCardName } from "../src/plugins/sts-meme/defaults.mjs";

const { inflateRawSync, inflateSync, zstdDecompressSync } = zlib;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export function parseArgs(argv) {
  const args = {
    sts1Jar: process.env.STS1_JAR || "",
    sts2Pck: process.env.STS2_PCK || "",
    outDir: path.join(REPO_ROOT, "data", "sts-meme"),
    cacheDir: path.join(os.tmpdir(), "sts-codex-cache"),
    spireCodexRef: "beta/v0.114.0",
    versions: "all",
    render: true,
    renderBase: true,
    renderUpgraded: true,
    forceRender: false,
    renderLimit: 0,
    onlyIds: null,
    edgePath: "",
    offline: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--sts1-jar" && argv[i + 1]) args.sts1Jar = argv[++i];
    else if (a === "--sts2-pck" && argv[i + 1]) args.sts2Pck = argv[++i];
    else if (a === "--out-dir" && argv[i + 1]) args.outDir = path.resolve(argv[++i]);
    else if (a === "--cache-dir" && argv[i + 1]) args.cacheDir = path.resolve(argv[++i]);
    else if (a === "--spire-codex-ref" && argv[i + 1]) args.spireCodexRef = argv[++i];
    else if (a === "--versions" && argv[i + 1]) args.versions = argv[++i];
    else if (a === "--no-render") args.render = false;
    else if (a === "--render") args.render = true;
    else if (a === "--no-upgraded-render") args.renderUpgraded = false;
    else if (a === "--upgraded-only") {
      args.renderBase = false;
      args.renderUpgraded = true;
    }
    else if (a === "--force-render") args.forceRender = true;
    else if (a === "--render-limit" && argv[i + 1]) args.renderLimit = Math.max(0, parseInt(argv[++i], 10) || 0);
    else if (a === "--only-ids" && argv[i + 1]) {
      args.onlyIds = new Set(
        argv[++i]
          .split(",")
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean)
      );
    }
    else if (a === "--edge" && argv[i + 1]) args.edgePath = argv[++i];
    else if (a === "--offline") args.offline = true;
  }
  return args;
}

// StS2 event-pool throwback cards whose VisualCardPool overrides frame & energy orb color
const STS2_VISUAL_CARD_POOL_OVERRIDES = Object.freeze({
  CLASH: "ironclad",
  DUAL_WIELD: "ironclad",
  ENTRENCH: "ironclad",
  CALTROPS: "silent",
  DISTRACTION: "silent",
  OUTMANEUVER: "silent",
  HELLO_WORLD: "defect",
  REBOUND: "defect",
  RIP_AND_TEAR: "defect",
  STACK: "defect",
});

function toSafeSlug(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

export function computeRenderHash(card, { upgraded = false } = {}) {
  if (upgraded && card?.upgradable === false) return "";
  const visualChar = card.visual_character || card.character;
  if (!upgraded) {
    const keyObj = {
      v: 2, // bump when renderer layout changes
      game: card.game,
      id: card.id,
      name_zh: card.name_zh,
      character: card.character,
      ...(visualChar && visualChar !== card.character ? { visual_character: visualChar } : {}),
      type: card.type,
      rarity: card.rarity,
      cost: card.cost,
      star_cost: card.star_cost ?? null,
      description: card.description,
      ...(card.game === "sts2" && card.id === "INFECTION" ? { overlay: "infection_v1" } : {}),
    };
    const key = JSON.stringify(keyObj);
    return crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
  }

  const effCost =
    card.cost_upgraded !== undefined && card.cost_upgraded !== null ? card.cost_upgraded : card.cost;
  const baseStar = card.star_cost ?? null;
  const effStar =
    card.star_cost_upgraded !== undefined && card.star_cost_upgraded !== null
      ? card.star_cost_upgraded
      : baseStar;
  const effDesc = card.description_upgraded || card.description || "";
  const upgTitle = formatUpgradedCardName(card.name_zh || card.name_en || card.id, true);
  const keyObj = {
    v: 2,
    upgraded: true,
    game: card.game,
    id: card.id,
    name_zh: upgTitle,
    character: card.character,
    ...(visualChar && visualChar !== card.character ? { visual_character: visualChar } : {}),
    type: card.type,
    rarity: card.rarity,
    cost: effCost,
    cost_changed: effCost !== card.cost,
    star_cost: effStar,
    star_cost_changed: effStar !== baseStar,
    description: effDesc,
  };
  const key = JSON.stringify(keyObj);
  return crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
}

function compareSemverDesc(a, b) {
  const parse = (v) => {
    const m = String(v).match(/^v?(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/i);
    if (!m) return [0, 0, 0, ""];
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), m[4] || ""];
  };
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pb[i] - pa[i];
  }
  // Stable (empty prerelease) sorts newer than `-beta` of same patch
  if (!pa[3] && pb[3]) return -1;
  if (pa[3] && !pb[3]) return 1;
  return pb[3].localeCompare(pa[3]);
}

// ============================================================================
// Minimal ZIP + JVM Class Reader for StS1 (desktop-1.0.jar)
// ============================================================================
class ZipArchive {
  constructor(filePath) {
    this.buf = fs.readFileSync(filePath);
    let i = this.buf.length - 22;
    while (i >= 0 && this.buf.readUInt32LE(i) !== 0x06054b50) i--;
    if (i < 0) throw new Error(`ZIP EOCD not found in ${filePath}`);
    const cnt = this.buf.readUInt16LE(i + 10);
    let off = this.buf.readUInt32LE(i + 16);
    this.entries = new Map();
    for (let k = 0; k < cnt; k++) {
      const nlen = this.buf.readUInt16LE(off + 28);
      const elen = this.buf.readUInt16LE(off + 30);
      const clen = this.buf.readUInt16LE(off + 32);
      const csize = this.buf.readUInt32LE(off + 20);
      const lho = this.buf.readUInt32LE(off + 42);
      const name = this.buf.toString("latin1", off + 46, off + 46 + nlen);
      this.entries.set(name, { lho, csize });
      off += 46 + nlen + elen + clen;
    }
  }
  read(name) {
    const e = this.entries.get(name);
    if (!e) return null;
    const nl = this.buf.readUInt16LE(e.lho + 26);
    const el = this.buf.readUInt16LE(e.lho + 28);
    const comp = this.buf.subarray(e.lho + 30 + nl + el, e.lho + 30 + nl + el + e.csize);
    return this.buf.readUInt16LE(e.lho + 8) === 0 ? Buffer.from(comp) : inflateRawSync(comp);
  }
}

function parseJvmClass(b) {
  const U16 = (o) => b.readUInt16BE(o);
  const U32 = (o) => b.readUInt32BE(o);
  let o = 8;
  const ncp = U16(o);
  o += 2;
  const cp = [null];
  for (let i = 1; i < ncp; i++) {
    const t = b[o++];
    if (t === 7 || t === 8 || t === 16 || t === 19 || t === 20) {
      cp.push({ tag: t, i1: U16(o) });
      o += 2;
    } else if (t === 15) {
      cp.push({ tag: t, b: b[o], i2: U16(o + 1) });
      o += 3;
    } else if (t === 9 || t === 10 || t === 11 || t === 12 || t === 17 || t === 18) {
      cp.push({ tag: t, i1: U16(o), i2: U16(o + 2) });
      o += 4;
    } else if (t === 3) {
      cp.push({ tag: t, num: b.readInt32BE(o) });
      o += 4;
    } else if (t === 4) {
      cp.push({ tag: t, f: b.readFloatBE(o) });
      o += 4;
    } else if (t === 5) {
      cp.push({ tag: t });
      o += 8;
      i++;
      cp.push(null);
    } else if (t === 6) {
      cp.push({ tag: t });
      o += 8;
      i++;
      cp.push(null);
    } else if (t === 1) {
      const l = U16(o);
      cp.push({ tag: t, s: b.subarray(o + 2, o + 2 + l).toString("utf8") });
      o += 2 + l;
    } else {
      throw new Error(`Unsupported constant pool tag ${t}`);
    }
  }
  const S = (i) => (cp[i]?.tag === 1 ? cp[i].s : null);
  const CN = (i) => (cp[i] ? S(cp[i].i1) : null);
  o += 2; // acc
  const thisCls = CN(U16(o));
  o += 2;
  const supCls = CN(U16(o));
  o += 2;
  const ifc = U16(o);
  o += 2 + ifc * 2;
  const readMembers = () => {
    const c = U16(o);
    o += 2;
    const arr = [];
    for (let k = 0; k < c; k++) {
      const nm = S(U16(o + 2));
      const dsc = S(U16(o + 4));
      o += 6;
      const ac = U16(o);
      o += 2;
      let co = -1;
      let cl = 0;
      for (let a = 0; a < ac; a++) {
        const an = S(U16(o));
        const al = U32(o + 2);
        if (an === "Code") {
          cl = U32(o + 10);
          co = o + 14;
        }
        o += 6 + al;
      }
      arr.push({ nm, dsc, co, cl });
    }
    return arr;
  };
  return { cp, S, CN, thisCls, supCls, fields: readMembers(), methods: readMembers() };
}

function decodeJvmCode(code) {
  const out = [];
  let pc = 0;
  const n = code.length;
  while (pc < n) {
    const op = code[pc];
    let len = 1;
    if (op === 0xaa || op === 0xab) {
      const pad = (4 - ((pc + 1) % 4)) % 4;
      const p = pc + 1 + pad;
      if (op === 0xaa) {
        const lo = code.readInt32BE(p + 4);
        const hi = code.readInt32BE(p + 8);
        if (hi < lo || hi - lo > 65535) return null;
        len = 1 + pad + 12 + 4 * (hi - lo + 1);
      } else {
        const np = code.readInt32BE(p + 4);
        if (np < 0 || np > 65535) return null;
        len = 1 + pad + 8 + 8 * np;
      }
    } else if (op === 0xc4) {
      len = code[pc + 1] === 0x84 || code[pc + 1] === 0xa9 ? 6 : 4;
    } else if ([0xb9, 0xba, 0xc8, 0xc9].includes(op)) len = 5;
    else if (op === 0x84 || [0x11, 0x13, 0x14].includes(op)) len = 3;
    else if ((op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3a) || op === 0xa9 || op === 0x10 || op === 0x12 || op === 0xbc) len = 2;
    else if ((op >= 0x99 && op <= 0xa8) || op === 0xc6 || op === 0xc7) len = 3;
    else if ([0xbb, 0xbd, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xc0, 0xc1].includes(op)) len = 3;
    else if (op === 0xc5) len = 4;
    if (pc + len > n) return null;
    out.push({ op, pc });
    pc += len;
  }
  return out;
}

function argSlots(d) {
  let i = 1;
  let s = 0;
  while (d[i] !== ")") {
    const ch = d[i];
    if (ch === "J" || ch === "D") {
      s += 2;
      i++;
    } else if (ch === "[") {
      while (d[i] === "[") i++;
      if (d[i] === "L") {
        while (d[i] !== ";") i++;
        i++;
      } else i++;
      s++;
    } else if (ch === "L") {
      while (d[i] !== ";") i++;
      i++;
      s++;
    } else {
      i++;
      s++;
    }
  }
  return s;
}

function simulateMethod(clsBuf, cls, m, onOp, initialFields = null) {
  if (!m || m.co < 0) return Object.create(null);
  const code = clsBuf.subarray(m.co, m.co + m.cl);
  const ins = decodeJvmCode(code);
  if (!ins) return Object.create(null);
  const st = [];
  const fields = Object.assign(Object.create(null), { timesUpgraded: { t: "int", v: 0 } }, initialFields || {});
  const locals = Object.assign(Object.create(null), { 0: { t: "this" } });
  const push = (v) => st.push(v);
  const popN = (n) => (n <= 0 ? [] : st.splice(Math.max(0, st.length - n), n));
  const ldcTok = (idx) => {
    const e = cls.cp[idx];
    if (!e) return { t: "?" };
    if (e.tag === 8) return { t: "str", v: cls.S(e.i1) };
    if (e.tag === 3) return { t: "int", v: e.num };
    return { t: "other" };
  };
  const refOf = (idx) => {
    const e = cls.cp[idx];
    const nt = cls.cp[e.i2];
    return { c: cls.CN(e.i1), n: cls.S(nt.i1), d: cls.S(nt.i2) };
  };

  for (const I of ins) {
    const op = I.op;
    if (op === 0x2a) push({ t: "this" });
    else if (op >= 0x02 && op <= 0x08) push({ t: "int", v: op - 0x03 });
    else if (op === 0x01) push({ t: "null" });
    else if (op === 0x10) push({ t: "int", v: code.readInt8(I.pc + 1) });
    else if (op === 0x11) push({ t: "int", v: code.readInt16BE(I.pc + 1) });
    else if (op === 0x12) push(ldcTok(code[I.pc + 1]));
    else if (op === 0x13 || op === 0x14) push(ldcTok(code.readUInt16BE(I.pc + 1)));
    else if (op === 0x15 || op === 0x19) push(locals[code[I.pc + 1]] ? { ...locals[code[I.pc + 1]] } : { t: "loc" });
    else if (op >= 0x1a && op <= 0x1d) push(locals[op - 0x1a] ? { ...locals[op - 0x1a] } : { t: "loc" });
    else if (op >= 0x2b && op <= 0x2d) push(locals[op - 0x2a] ? { ...locals[op - 0x2a] } : { t: "loc" });
    else if (op >= 0x16 && op <= 0x35) push({ t: "loc" });
    else if (op === 0x36 || op === 0x3a) {
      const [val] = popN(1);
      if (val) locals[code[I.pc + 1]] = val;
    } else if (op >= 0x3b && op <= 0x3e) {
      const [val] = popN(1);
      if (val) locals[op - 0x3b] = val;
    } else if (op >= 0x3f && op <= 0x4e) popN(1);
    else if (op === 0x84) {
      const idx = code[I.pc + 1];
      const delta = code.readInt8(I.pc + 2);
      if (locals[idx]?.t === "int") locals[idx] = { t: "int", v: locals[idx].v + delta };
    } else if (op === 0x57) popN(1);
    else if (op === 0x59 && st.length) push({ ...st[st.length - 1] });
    else if (op === 0x5a && st.length >= 2) {
      const top = { ...st[st.length - 1] };
      st.splice(st.length - 2, 0, top);
    } else if (op === 0x5c && st.length > 1) push({ ...st[st.length - 2] });
    else if (op === 0x74) {
      const [a] = popN(1);
      push(a?.t === "int" ? { t: "int", v: -a.v } : { t: "calc" });
    } else if (op === 0x60 || op === 0x64 || op === 0x68) {
      const [a, b] = popN(2);
      if (a?.t === "int" && b?.t === "int") {
        const v = op === 0x60 ? a.v + b.v : op === 0x64 ? a.v - b.v : a.v * b.v;
        push({ t: "int", v });
      } else {
        push({ t: "calc" });
      }
    } else if (op >= 0x60 && op <= 0x83) {
      popN(2);
      push({ t: "calc" });
    } else if ((op >= 0x99 && op <= 0xa4) || op === 0xc6 || op === 0xc7) popN(1);
    else if (op >= 0x9f && op <= 0xa6) popN(2);
    else if (op === 0xb2) {
      const r = refOf(code.readUInt16BE(I.pc + 1));
      push({ t: "fld", c: r.c, n: r.n });
    } else if (op === 0xb3) {
      const r = refOf(code.readUInt16BE(I.pc + 1));
      const [val] = popN(1);
      onOp({ kind: "putstatic", r, val });
    } else if (op === 0xb4) {
      const [obj] = popN(1);
      const r = refOf(code.readUInt16BE(I.pc + 1));
      if (obj?.t === "this" && fields[r.n] !== undefined) {
        push({ ...fields[r.n] });
      } else {
        push({ t: "gfld", c: r.c, n: r.n });
      }
    } else if (op === 0xb5) {
      const r = refOf(code.readUInt16BE(I.pc + 1));
      const [obj, val] = popN(2);
      if (obj?.t === "this" && val) {
        fields[r.n] = val;
      }
      onOp({ kind: "putfield", r, obj, val });
    } else if (op === 0xb6 || op === 0xb7 || op === 0xb8 || op === 0xb9) {
      const r = refOf(code.readUInt16BE(I.pc + 1));
      const na = argSlots(r.d);
      const args = popN(na);
      if (op !== 0xb8) popN(1);
      onOp({ kind: "invoke", op, r, args });
      if (r.d[r.d.indexOf(")") + 1] !== "V") push({ t: "ret", r });
    } else if (op === 0xbb) push({ t: "new" });
    else if (op === 0xbd || op === 0xbc) {
      popN(1);
      push({ t: "arr" });
    }
  }
  return fields;
}

const STS1_HIGHLIGHT_KEYWORDS = [
  "格挡",
  "易伤",
  "虚弱",
  "脆弱",
  "力量",
  "敏捷",
  "集中",
  "中毒",
  "消耗",
  "保留",
  "虚无",
  "固有",
  "升级",
  "神格",
  "平静",
  "愤怒",
  "预见",
  "真言",
  "充能球",
  "闪电",
  "冰霜",
  "黑暗",
  "等离子",
  "人工制品",
  "荆棘",
  "金属化",
  "无实体",
  "多层护甲",
  "激发",
  "生成",
];
const STS1_KEYWORD_RE = new RegExp(`(?<!\\])(${STS1_HIGHLIGHT_KEYWORDS.join("|")})(?!\\[\\/gold\\])`, "g");

export function cleanSts1Description(raw, { dmg = null, blk = null, mag = null } = {}) {
  if (!raw) return "";
  let s = String(raw);
  if (dmg !== null) s = s.replace(/!D!/g, String(dmg));
  if (blk !== null) s = s.replace(/!B!/g, String(blk));
  if (mag !== null) s = s.replace(/!M!/g, String(mag));
  s = s.replace(/\s*NL\s*/g, "\n");
  // Convert StS1 color tags (`#y词`, `#g词`, `#r词`, `#b词`) into unified [gold]..[/gold] syntax
  s = s.replace(/#y([^\s，。！？、；：.!?,]+)/g, "[gold]$1[/gold]");
  s = s.replace(/#g([^\s，。！？、；：.!?,]+)/g, "[green]$1[/green]");
  s = s.replace(/#r([^\s，。！？、；：.!?,]+)/g, "[red]$1[/red]");
  s = s.replace(/#b([^\s，。！？、；：.!?,]+)/g, "[blue]$1[/blue]");
  // Replace StS1 energy icon tokens [R]/[G]/[B]/[W]/[E] with [energy:1]
  s = s.replace(/\[(?:R|G|B|W|E)\]/g, "[energy:1]");
  // Remove horizontal spaces (preserving `\n` from `NL`) around CJK text, numbers, and CJK punctuation
  s = s.replace(/([\u4e00-\u9fff])[ \t]+([\u4e00-\u9fff0-9\[])/g, "$1$2");
  s = s.replace(/([0-9\]])[ \t]+([\u4e00-\u9fff])/g, "$1$2");
  s = s.replace(/[ \t]+([，。！？；：、])/g, "$1");
  s = s.replace(/([，。！？；：、])[ \t]+/g, "$1");
  // Highlight standard StS1 keywords in gold (skipping already tagged spans)
  s = s
    .split(/(\[(?:gold|green|red|blue)\][\s\S]*?\[\/(?:gold|green|red|blue)\])/g)
    .map((part, idx) => (idx % 2 === 1 ? part : part.replace(STS1_KEYWORD_RE, "[gold]$1[/gold]")))
    .join("");
  return s.trim();
}

function parseLibGdxAtlas(atlasText) {
  const lines = atlasText.split(/\r?\n/);
  const pages = [];
  const regions = {};
  let currentPage = "";
  let i = 0;
  while (i < lines.length) {
    const ln = lines[i].trim();
    if (!ln) {
      i++;
      continue;
    }
    if (ln.endsWith(".png")) {
      currentPage = ln;
      if (!pages.includes(currentPage)) pages.push(currentPage);
      i++;
      // skip page header lines (size, format, filter, repeat)
      while (i < lines.length && lines[i].includes(":")) i++;
      continue;
    }
    if (!lines[i].startsWith(" ") && currentPage) {
      const name = ln;
      i++;
      const props = {};
      while (i < lines.length && lines[i].startsWith(" ")) {
        const kv = lines[i].trim();
        const colon = kv.indexOf(":");
        if (colon > 0) props[kv.slice(0, colon).trim()] = kv.slice(colon + 1).trim();
        i++;
      }
      if (props.xy && props.size) {
        const [x, y] = props.xy.split(",").map((n) => parseInt(n.trim(), 10));
        const [w, h] = props.size.split(",").map((n) => parseInt(n.trim(), 10));
        const [origW, origH] = (props.orig || `${w},${h}`).split(",").map((n) => parseInt(n.trim(), 10));
        const [offsetX, offsetY] = (props.offset || "0,0").split(",").map((n) => parseInt(n.trim(), 10));
        regions[name] = { page: currentPage, x, y, w, h, origW, origH, offsetX, offsetY };
      }
      continue;
    }
    i++;
  }
  return { pages, regions };
}

function extractSts1FromJar(jarPath) {
  const zip = new ZipArchive(jarPath);
  const locZhs = JSON.parse(zip.read("localization/zhs/cards.json").toString("utf8"));
  const locEng = JSON.parse(zip.read("localization/eng/cards.json").toString("utf8"));
  const atlas = parseLibGdxAtlas(zip.read("cardui/cardui.atlas").toString("utf8"));

  const COLOR_MAP = {
    RED: "ironclad",
    GREEN: "silent",
    BLUE: "defect",
    PURPLE: "watcher",
    COLORLESS: "colorless",
    CURSE: "curse",
  };
  const PKG_ALLOW = new Set(["red", "green", "blue", "purple", "colorless", "curses", "status", "tempCards"]);

  const cards = [];
  const portraitMap = new Map(); // uid -> jar entry path

  for (const name of [...zip.entries.keys()].sort()) {
    const m = name.match(/^com\/megacrit\/cardcrawl\/cards\/([^/]+)\/([^/$]+)\.class$/);
    if (!m || !PKG_ALLOW.has(m[1])) continue;
    const pkg = m[1];
    const clsName = m[2];
    const clsBuf = zip.read(name);
    let cls;
    try {
      cls = parseJvmClass(clsBuf);
    } catch {
      continue;
    }

    let superCall = null;
    let baseDamage = null;
    let baseBlock = null;
    let baseMagic = null;
    let upgDamage = 0;
    let upgBlock = 0;
    let upgMagic = 0;
    let upgCost = null;
    let upgCostDelta = 0;
    let callsUpgrade = false;
    let initFields = Object.create(null);

    // Inspect <clinit> for ID string constants if needed
    const initM = cls.methods.find((mm) => mm.nm === "<init>" && mm.dsc === "()V") ||
      cls.methods.find((mm) => mm.nm === "<init>");
    if (initM) {
      initFields = simulateMethod(clsBuf, cls, initM, (ev) => {
        if (ev.kind === "invoke" && ev.op === 0xb7 && ev.r.n === "<init>" && /Card$/.test(ev.r.c || "")) {
          if (!superCall && ev.args.length >= 9) superCall = ev.args;
        }
        if (ev.kind === "putfield" && ev.val?.t === "int") {
          if (ev.r.n === "baseDamage" && baseDamage === null) baseDamage = ev.val.v;
          if (ev.r.n === "baseBlock" && baseBlock === null) baseBlock = ev.val.v;
          if (ev.r.n === "baseMagicNumber" && baseMagic === null) baseMagic = ev.val.v;
        }
      });
    }

    const upgM = cls.methods.find((mm) => mm.nm === "upgrade" && mm.dsc === "()V");
    if (upgM) {
      simulateMethod(
        clsBuf,
        cls,
        upgM,
        (ev) => {
          if (ev.kind === "invoke" && ev.r.n === "upgradeName") {
            callsUpgrade = true;
          }
          if (ev.kind === "putfield" && ev.r.n === "upgraded" && ev.val?.t === "int" && ev.val.v === 1) {
            callsUpgrade = true;
          }
          if (ev.kind === "invoke" && ev.args.length === 1 && ev.args[0]?.t === "int") {
            if (ev.r.n === "upgradeDamage") {
              upgDamage = ev.args[0].v;
              callsUpgrade = true;
            } else if (ev.r.n === "upgradeBlock") {
              upgBlock = ev.args[0].v;
              callsUpgrade = true;
            } else if (ev.r.n === "upgradeMagicNumber") {
              upgMagic = ev.args[0].v;
              callsUpgrade = true;
            } else if (ev.r.n === "upgradeBaseCost") {
              upgCost = ev.args[0].v;
              callsUpgrade = true;
            } else if (ev.r.n === "upgradeCost") {
              upgCostDelta = ev.args[0].v;
              callsUpgrade = true;
            }
          }
        },
        initFields
      );
    }

    if (!superCall) continue;
    // Extract id (from super arg 0 or static ID field in <clinit>)
    let id = superCall[0]?.t === "str" ? superCall[0].v : null;
    let imgUrl = superCall[2]?.t === "str" ? superCall[2].v : null;
    if (!id) {
      // Fallback: check <clinit> string constant assigned to ID
      const clinit = cls.methods.find((mm) => mm.nm === "<clinit>");
      if (clinit) {
        simulateMethod(clsBuf, cls, clinit, (ev) => {
          if (ev.kind === "putstatic" && ev.r.n === "ID" && ev.val?.t === "str") id = ev.val.v;
          if (ev.kind === "putstatic" && ev.r.n === "IMG_PATH" && ev.val?.t === "str") imgUrl = ev.val.v;
        });
      }
    }
    if (!id) {
      // Final fallback: match className in locEng
      const cand = Object.keys(locEng).find((k) => k.replace(/[^a-zA-Z0-9]/g, "").toLowerCase() === clsName.toLowerCase());
      if (cand) id = cand;
    }
    if (!id) continue;

    const e = locEng[id];
    const z = locZhs[id];
    if (!e && !z) continue;

    const cost = superCall[3]?.t === "int" ? superCall[3].v : -2;
    const typeTok = superCall.find((a) => a?.t === "fld" && /CardType$/.test(a.c || ""));
    const colorTok = superCall.find((a) => a?.t === "fld" && /CardColor$/.test(a.c || ""));
    const rarTok = superCall.find((a) => a?.t === "fld" && /CardRarity$/.test(a.c || ""));

    const type = (typeTok?.n || (pkg === "status" ? "STATUS" : pkg === "curses" ? "CURSE" : "SKILL")).toLowerCase();
    const colorKey = colorTok?.n || "COLORLESS";
    const character = pkg === "status" ? "status" : COLOR_MAP[colorKey] || "colorless";
    const rarity = (rarTok?.n || "COMMON").toLowerCase();
    const upgradable = callsUpgrade;
    const costUpgraded = !upgradable
      ? null
      : upgCost !== null
        ? upgCost
        : upgCostDelta !== 0 && cost >= 0
          ? Math.max(0, cost + upgCostDelta)
          : cost;

    const descBase = cleanSts1Description(z?.DESCRIPTION || "", {
      dmg: baseDamage,
      blk: baseBlock,
      mag: baseMagic,
    });
    const descUpgRaw = z?.UPGRADE_DESCRIPTION || z?.DESCRIPTION || "";
    const descUpg = upgradable
      ? cleanSts1Description(descUpgRaw, {
          dmg: baseDamage !== null ? baseDamage + upgDamage : null,
          blk: baseBlock !== null ? baseBlock + upgBlock : null,
          mag: baseMagic !== null ? baseMagic + upgMagic : null,
        })
      : "";

    const nameZh = String(z?.NAME || "").trim();
    const nameEn = String(e?.NAME || "").trim();
    const slug = toSafeSlug(id) || toSafeSlug(clsName);
    const uid = `sts1:${id}`;

    const card = {
      uid,
      id,
      slug,
      game: "sts1",
      version: "v2.3.4",
      name_zh: nameZh,
      name_en: nameEn,
      aliases: [],
      character,
      rarity,
      type,
      upgradable,
      cost,
      cost_upgraded: costUpgraded,
      star_cost: null,
      star_cost_upgraded: null,
      description: descBase,
      description_upgraded: upgradable ? descUpg : "",
      description_en: String(e?.DESCRIPTION || "").trim(),
      auto_trigger: computeDefaultAutoTrigger(nameZh),
    };
    card.render_hash = computeRenderHash(card, { upgraded: false });
    card.render_hash_upgraded = upgradable ? computeRenderHash(card, { upgraded: true }) : "";
    cards.push(card);

    if (imgUrl) {
      const p1024 = `images/1024Portraits/${imgUrl}.png`;
      if (zip.entries.has(p1024)) portraitMap.set(uid, p1024);
    }
  }

  return { zip, atlas, cards, portraitMap };
}

// ============================================================================
// Godot 4 PCK v2/v3 Reader for StS2 (SlayTheSpire2.pck)
// ============================================================================
class GodotPck {
  constructor(pckPath) {
    this.pckPath = pckPath;
    this.fd = fs.openSync(pckPath, "r");
    try {
      const hdr = Buffer.alloc(128);
      fs.readSync(this.fd, hdr, 0, 128, 0);
      if (hdr.toString("ascii", 0, 4) !== "GDPC") {
        throw new Error(`Not a Godot PCK file: ${pckPath}`);
      }
      this.format = hdr.readUInt32LE(4);
      if (this.format !== 2 && this.format !== 3) {
        throw new Error(`Unsupported Godot PCK format version: ${this.format}`);
      }
      this.flags = hdr.readUInt32LE(20);
      this.fileBase = Number(hdr.readBigUInt64LE(24));
      this.entries = new Map();

      if (this.format >= 3) {
        const dirStart = Number(hdr.readBigUInt64LE(32));
        const stat = fs.fstatSync(this.fd);
        const dirSize = stat.size - dirStart;
        if (dirStart <= 0 || dirSize <= 4 || dirSize > 128 * 1024 * 1024) {
          throw new Error(`Invalid Godot PCK v3 directory range (start=${dirStart}, size=${dirSize})`);
        }
        const dirBuf = Buffer.alloc(dirSize);
        fs.readSync(this.fd, dirBuf, 0, dirBuf.length, dirStart);
        const count = dirBuf.readUInt32LE(0);
        let off = 4;
        for (let i = 0; i < count && off + 4 <= dirBuf.length; i++) {
          const plen = dirBuf.readUInt32LE(off);
          off += 4;
          if (off + plen + 36 > dirBuf.length) break;
          const p = dirBuf.toString("utf8", off, off + plen).replace(/\0+$/, "");
          off += plen;
          const foff = Number(dirBuf.readBigUInt64LE(off));
          off += 8;
          const fsize = Number(dirBuf.readBigUInt64LE(off));
          off += 8;
          off += 20; // md5 + flags
          this.entries.set(p, { foff, fsize });
        }
      } else {
        // Godot 4 PCK v2: header is 96 bytes (magic + ver + engine ver + flags + file_base + 16*uint32 reserved),
        // followed immediately by file count and directory entries before file payloads.
        let pos = 96;
        const countBuf = Buffer.alloc(4);
        fs.readSync(this.fd, countBuf, 0, 4, pos);
        pos += 4;
        const count = countBuf.readUInt32LE(0);
        const metaBuf = Buffer.alloc(36);
        for (let i = 0; i < count; i++) {
          fs.readSync(this.fd, countBuf, 0, 4, pos);
          pos += 4;
          const plen = countBuf.readUInt32LE(0);
          if (plen === 0 || plen > 4096) {
            throw new Error(`Invalid Godot PCK v2 entry path length: ${plen}`);
          }
          const pathBuf = Buffer.alloc(plen);
          fs.readSync(this.fd, pathBuf, 0, plen, pos);
          pos += plen;
          fs.readSync(this.fd, metaBuf, 0, 36, pos);
          pos += 36;
          const p = pathBuf.toString("utf8").replace(/\0+$/, "");
          const foff = Number(metaBuf.readBigUInt64LE(0));
          const fsize = Number(metaBuf.readBigUInt64LE(8));
          this.entries.set(p, { foff, fsize });
        }
      }
    } catch (err) {
      this.close();
      throw err;
    }
  }

  readBin(p) {
    const e = this.entries.get(p);
    if (!e) return null;
    const buf = Buffer.alloc(e.fsize);
    const absOff = this.flags & 2 ? this.fileBase + e.foff : e.foff;
    fs.readSync(this.fd, buf, 0, e.fsize, absOff);
    return buf;
  }

  readText(p) {
    const b = this.readBin(p);
    return b ? b.toString("utf8") : null;
  }

  resolveImportPath(importPath) {
    const txt = this.readText(importPath);
    if (!txt) return null;
    const m = txt.match(/path(?:\.bptc)?="res:\/\/([^"]+)"/);
    return m ? m[1] : null;
  }

  /**
   * Read a non-VRAM .ctex and strip GST2 header to raw WebP/PNG bytes.
   */
  readCtexImage(ctexPath) {
    const b = this.readBin(ctexPath);
    if (!b || b.toString("ascii", 0, 4) !== "GST2") return null;
    const riff = b.indexOf(Buffer.from("RIFF"));
    if (riff >= 0 && riff < 128) return { bytes: b.subarray(riff), contentType: "image/webp" };
    const png = b.indexOf(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    if (png >= 0 && png < 128) return { bytes: b.subarray(png), contentType: "image/png" };
    return null;
  }

  /**
   * Read a BPTC (BC7) VRAM .ctex: returns { width, height, bytes }.
   */
  readCtexBc7(ctexPath) {
    const b = this.readBin(ctexPath);
    if (!b || b.toString("ascii", 0, 4) !== "GST2") return null;
    const width = b.readUInt32LE(8);
    const height = b.readUInt32LE(12);
    const imgFormat = b.readUInt32LE(48);
    if (imgFormat !== 22) return null; // 22 = FORMAT_BPTC_RGBA
    const expected = Math.ceil(width / 4) * Math.ceil(height / 4) * 16; // BC7 = 16 bytes per 4x4 block
    if (b.length < 52 + expected) return null;
    return { width, height, bytes: b.subarray(52, 52 + expected) };
  }

  /**
   * Extract raw TTF/OTF bytes embedded inside a Godot 4 `.fontdata` (RSCC/RSRC FontFile).
   */
  extractGodotFontBytes(importPath) {
    try {
      const fontdataPath = this.resolveImportPath(importPath);
      if (!fontdataPath) return null;
      const raw = this.readBin(fontdataPath);
      if (!raw || raw.length < 32) return null;

      let dec = raw;
      if (raw.toString("ascii", 0, 4) === "RSCC") {
        const mode = raw.readUInt32LE(4);
        const blockSize = raw.readUInt32LE(8);
        const totalSize = raw.readUInt32LE(12);
        if (!blockSize || !totalSize || totalSize > 256 * 1024 * 1024) return null;
        const numBlocks = Math.ceil(totalSize / blockSize);
        let pos = 16;
        if (pos + numBlocks * 4 > raw.length) return null;
        const lens = [];
        for (let i = 0; i < numBlocks; i++) {
          lens.push(raw.readUInt32LE(pos));
          pos += 4;
        }
        const out = [];
        for (let i = 0; i < numBlocks; i++) {
          const clen = lens[i];
          if (pos + clen > raw.length) return null;
          const chunk = raw.subarray(pos, pos + clen);
          pos += clen;
          if (mode === 2 && typeof zstdDecompressSync === "function") {
            out.push(zstdDecompressSync(chunk));
          } else if (mode === 1) {
            out.push(inflateSync(chunk));
          } else {
            return null;
          }
        }
        dec = Buffer.concat(out).subarray(0, totalSize);
      }

      // Parse Godot 4 RSRC string table and locate FontFile internal resource
      let pos = dec.toString("ascii", 0, 4) === "RSRC" ? 24 : 20;
      const tlen = dec.readUInt32LE(pos);
      pos += 4 + tlen + 8 + 4 + 8 + 44;
      const strCount = dec.readUInt32LE(pos);
      pos += 4;
      const strs = [];
      for (let i = 0; i < strCount && pos + 4 <= dec.length; i++) {
        const sl = dec.readUInt32LE(pos);
        pos += 4;
        strs.push(dec.toString("utf8", pos, pos + sl).replace(/\0+$/, ""));
        pos += sl;
      }
      const extCount = dec.readUInt32LE(pos);
      pos += 4;
      for (let i = 0; i < extCount && pos + 8 <= dec.length; i++) {
        const tl = dec.readUInt32LE(pos);
        pos += 4 + tl;
        const pl = dec.readUInt32LE(pos);
        pos += 4 + pl + 8;
      }
      const intCount = dec.readUInt32LE(pos);
      pos += 4;
      let mainOfs = 0;
      for (let i = 0; i < intCount && pos + 12 <= dec.length; i++) {
        const pl = dec.readUInt32LE(pos);
        pos += 4 + pl;
        mainOfs = Number(dec.readBigUInt64LE(pos));
        pos += 8;
      }

      const idx = dec.indexOf(Buffer.from("FontFile\0"), Math.max(0, mainOfs - 32));
      if (idx < 4) return null;
      let mpos = idx - 4;
      const rtypeLen = dec.readUInt32LE(mpos);
      mpos += 4 + rtypeLen;
      const propCount = dec.readUInt32LE(mpos);
      mpos += 4;
      for (let i = 0; i < propCount && mpos + 8 <= dec.length; i++) {
        const nameIdx = dec.readUInt32LE(mpos);
        mpos += 4;
        const vtype = dec.readUInt32LE(mpos);
        mpos += 4;
        const name = strs[nameIdx];
        if (name === "data" && vtype === 31) {
          const blen = dec.readUInt32LE(mpos);
          mpos += 4;
          if (blen < 1000 || mpos + blen > dec.length) return null;
          const bytes = Buffer.from(dec.subarray(mpos, mpos + blen));
          const isOtf = bytes.toString("ascii", 0, 4) === "OTTO";
          const isTtf = bytes[0] === 0x00 && bytes[1] === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00;
          if (!isOtf && !isTtf) return null;
          return { bytes, contentType: isOtf ? "font/otf" : "font/ttf" };
        }
        if (vtype === 1 || vtype === 2 || vtype === 3) mpos += 4;
        else if (vtype === 4) {
          const sl = dec.readUInt32LE(mpos);
          mpos += 4 + sl;
        } else if (vtype === 31) {
          const bl = dec.readUInt32LE(mpos);
          mpos += 4 + bl + ((4 - (bl % 4)) % 4);
        } else {
          break;
        }
      }
      return null;
    } catch {
      return null;
    }
  }

  close() {
    if (this.fd !== null && this.fd !== undefined) {
      try {
        fs.closeSync(this.fd);
      } catch {}
      this.fd = null;
    }
  }
}

function parseHsvMaterial(txt) {
  if (!txt) return null;
  const h = Number(txt.match(/shader_parameter\/h\s*=\s*([0-9.eE+-]+)/)?.[1] ?? 1.0);
  const s = Number(txt.match(/shader_parameter\/s\s*=\s*([0-9.eE+-]+)/)?.[1] ?? 1.0);
  const v = Number(txt.match(/shader_parameter\/v\s*=\s*([0-9.eE+-]+)/)?.[1] ?? 1.0);
  return { h, s, v };
}

function inspectSts2PckAssets(pck) {
  const frameMaterials = {};
  for (const p of pck.entries.keys()) {
    const m = p.match(/^materials\/cards\/frames\/card_frame_([a-z0-9_]+)_mat\.tres$/i);
    if (m) frameMaterials[m[1].toLowerCase()] = parseHsvMaterial(pck.readText(p));
  }
  const bannerMaterials = {};
  for (const p of pck.entries.keys()) {
    const m = p.match(/^materials\/cards\/banners\/card_banner_([a-z0-9_]+)_mat\.tres$/i);
    if (m) bannerMaterials[m[1].toLowerCase()] = parseHsvMaterial(pck.readText(p));
  }

  const sprites = {};
  const atlasSet = new Set();
  for (const p of pck.entries.keys()) {
    const m = p.match(/^images\/atlases\/ui_atlas\.sprites\/card\/([a-z0-9_]+)\.tres$/i);
    if (!m) continue;
    const txt = pck.readText(p);
    const atlasMatch = txt.match(/path="res:\/\/images\/atlases\/([^"]+\.png)"/);
    const regMatch = txt.match(/region\s*=\s*Rect2\(\s*([0-9.]+),\s*([0-9.]+),\s*([0-9.]+),\s*([0-9.]+)\s*\)/);
    if (!atlasMatch || !regMatch) continue;
    const marMatch = txt.match(/margin\s*=\s*Rect2\(\s*([0-9.]+),\s*([0-9.]+),\s*([0-9.]+),\s*([0-9.]+)\s*\)/);
    const atlasName = atlasMatch[1];
    atlasSet.add(atlasName);
    sprites[m[1].toLowerCase()] = {
      atlas: atlasName,
      x: Number(regMatch[1]),
      y: Number(regMatch[2]),
      w: Number(regMatch[3]),
      h: Number(regMatch[4]),
      mx: marMatch ? Number(marMatch[1]) : 0,
      my: marMatch ? Number(marMatch[2]) : 0,
      mw: marMatch ? Number(marMatch[3]) : 0,
      mh: marMatch ? Number(marMatch[4]) : 0,
    };
  }

  const atlases = [];
  const atlasDataMap = new Map();
  for (const atlasName of atlasSet) {
    const ctexPath = pck.resolveImportPath(`images/atlases/${atlasName}.import`);
    if (!ctexPath) continue;
    const bc7 = pck.readCtexBc7(ctexPath);
    if (bc7) {
      atlases.push({ name: atlasName, width: bc7.width, height: bc7.height });
      atlasDataMap.set(atlasName, bc7.bytes);
    }
  }

  const standaloneMap = new Map();
  const loadStandalone = (key, importPath) => {
    const ctex = pck.resolveImportPath(importPath);
    if (!ctex) return;
    const img = pck.readCtexImage(ctex);
    if (img) standaloneMap.set(key, img);
  };
  loadStandalone("plaque", "images/ui/cards/card_portrait_border_plaque2.png.import");
  loadStandalone("energy_fool", "images/packed/energy_icons/energy_fool.png.import");
  loadStandalone("energy_star", "images/ui/combat/energy_star.png.import");
  loadStandalone("ancient_card_border", "images/compressed_ui/ancient_card_border.png.import");
  loadStandalone("ancient_text_bg_attack", "images/compressed_ui/ancient_text_bg_attack.png.import");
  loadStandalone("ancient_text_bg_skill", "images/compressed_ui/ancient_text_bg_skill.png.import");
  loadStandalone("ancient_text_bg_power", "images/compressed_ui/ancient_text_bg_power.png.import");
  loadStandalone("inline_star", "images/packed/sprite_fonts/star_icon.png.import");
  loadStandalone("overlay_infection", "images/card_overlays/infection/infection_00.png.import");
  for (const ch of ["ironclad", "silent", "defect", "necrobinder", "regent", "fool", "colorless", "watcher"]) {
    loadStandalone(`inline_energy_${ch}`, `images/packed/sprite_fonts/${ch}_energy_icon.png.import`);
  }

  // Index all card portrait imports: prefer final art over `beta/` art, with full fallback
  const portraitIndex = new Map();
  const betaFallbackBySlug = new Map();
  for (const p of pck.entries.keys()) {
    const m = p.match(/^images\/packed\/card_portraits\/(.+)\.png\.import$/i);
    if (!m) continue;
    const rel = m[1].toLowerCase(); // e.g. "ironclad/strike_ironclad" or "fool/beta/all_is_well"
    portraitIndex.set(rel, p);
    const parts = rel.split("/");
    const base = parts[parts.length - 1];
    const isBeta = parts.includes("beta");
    if (!isBeta) {
      if (!portraitIndex.has(base)) portraitIndex.set(base, p);
    } else if (!betaFallbackBySlug.has(base)) {
      betaFallbackBySlug.set(base, p);
    }
  }
  for (const [base, p] of betaFallbackBySlug.entries()) {
    if (!portraitIndex.has(base)) portraitIndex.set(base, p);
  }

  const zhsLoc = JSON.parse(pck.readText("localization/zhs/cards.json") || "{}");

  // Extract native bundled fonts (kept in-memory only for local rendering)
  const fonts = new Map();
  const loadFont = (key, importPath) => {
    const f = pck.extractGodotFontBytes(importPath);
    if (f) fonts.set(key, f);
  };
  loadFont("zhs_regular", "fonts/zhs/NotoSansMonoCJKsc-Regular.otf.import");
  loadFont("kreon_bold", "fonts/kreon_bold.ttf.import");
  loadFont("kreon_regular", "fonts/kreon_regular.ttf.import");

  return {
    frameMaterials,
    bannerMaterials,
    sprites,
    atlases,
    atlasDataMap,
    standaloneMap,
    portraitIndex,
    zhsLoc,
    fonts,
  };
}

// ============================================================================
// Open Community Multi-Version StS2 JSON Fetcher (ptrlrd/spire-codex, no CF)
// ============================================================================
async function fetchCachedJson(url, cachePath, { offline = false } = {}) {
  if (fs.existsSync(cachePath)) {
    try {
      return JSON.parse(fs.readFileSync(cachePath, "utf8"));
    } catch {
      if (offline) return null;
    }
  }
  if (offline) return null;
  const res = await fetch(url, {
    headers: { "User-Agent": "agy-qqofficialbot-builder/1.0" },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) return null;
  const text = await res.text();
  const parsed = JSON.parse(text);
  fs.mkdirSync(path.dirname(cachePath), { recursive: true });
  const tmpPath = `${cachePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, text, "utf8");
  fs.renameSync(tmpPath, cachePath);
  return parsed;
}

const KNOWN_STS2_BETA_VERSIONS = [
  "v0.114.0",
  "v0.113.1",
  "v0.113.0",
  "v0.111.0",
  "v0.110.0",
  "v0.109.1",
  "v0.109.0",
  "v0.108.0",
  "v0.107.1",
  "v0.107.0",
  "v0.106.1",
  "v0.106.0",
  "v0.105.1",
  "v0.105.0",
  "v0.104.0",
  "v0.103.2",
  "v0.103.1",
  "v0.103.0",
  "v0.102.0",
  "v0.101.0",
  "v0.100.0",
  "v0.99.0-beta",
  "v0.98.0-beta",
  "v0.96.1",
];

const STS2_KEYWORD_ZHS = Object.freeze({
  exhaust: "消耗",
  ethereal: "虚无",
  innate: "固有",
  retain: "保留",
  sly: "奇巧",
  unplayable: "不可打出",
  eternal: "永恒",
});

function resolveUpgradeNumericCost(baseVal, rawUpgradeVal) {
  if (rawUpgradeVal === undefined || rawUpgradeVal === null || rawUpgradeVal === "") return baseVal;
  if (baseVal === "X" || baseVal === "x") return baseVal;
  if (typeof rawUpgradeVal === "number" && Number.isFinite(rawUpgradeVal)) {
    if (rawUpgradeVal < 0) {
      return typeof baseVal === "number" && baseVal >= 0 ? Math.max(0, baseVal + rawUpgradeVal) : baseVal;
    }
    return rawUpgradeVal;
  }
  const s = String(rawUpgradeVal).trim();
  if (/^[+-]\d+$/.test(s)) {
    return typeof baseVal === "number" && baseVal >= 0 ? Math.max(0, baseVal + parseInt(s, 10)) : baseVal;
  }
  if (/^\d+$/.test(s)) {
    return parseInt(s, 10);
  }
  return baseVal;
}

function stripInlineUpgradeDiffSyntax(rawText, { upgraded = false } = {}) {
  if (!rawText) return "";
  return String(rawText).replace(/-([^-]+)-\+([^+]+)\+/g, (_, basePart, upgPart) =>
    upgraded ? upgPart : basePart
  );
}

function toLocalizedSts2Keyword(kw) {
  const s = String(kw || "").trim();
  if (!s) return "";
  const lower = s.toLowerCase();
  return Object.hasOwn(STS2_KEYWORD_ZHS, lower) ? STS2_KEYWORD_ZHS[lower] : s;
}

export function resolveSts2UpgradedDescription(zCard, eCard, baseDesc, { upgradable = true } = {}) {
  if (!upgradable) return "";
  const explicitRaw = String(zCard?.upgrade_description || zCard?.description_upgraded || "").trim();
  if (explicitRaw) {
    return stripInlineUpgradeDiffSyntax(explicitRaw, { upgraded: true }).trim();
  }

  let out = stripInlineUpgradeDiffSyntax(
    String(zCard?.description_raw || zCard?.description || baseDesc || "").trim(),
    { upgraded: true }
  );
  const upgObj =
    zCard?.upgrade && typeof zCard.upgrade === "object"
      ? zCard.upgrade
      : eCard?.upgrade && typeof eCard.upgrade === "object"
        ? eCard.upgrade
        : null;
  const rawVars =
    (zCard?.vars && typeof zCard.vars === "object" ? zCard.vars : null) ||
    (eCard?.vars && typeof eCard.vars === "object" ? eCard.vars : null);

  if (out.includes("{IfUpgraded:")) {
    out = out.replace(/\{IfUpgraded:show:([^|}]*)\|([^}]*)\}/g, "$1");
  }

  // Collect upgraded variable pairs (baseValue -> upgradedValue) when vars + upgrade deltas exist
  const varEntries = new Map(); // normKey -> { key, baseVal, upgVal }
  const normVarKey = (k) => String(k || "").trim().toLowerCase().replace(/_/g, "");
  if (rawVars) {
    for (const [k, v] of Object.entries(rawVars)) {
      const nk = normVarKey(k);
      if (v && typeof v === "object") {
        const b = Number(v.base ?? v.value);
        const u = v.upgrade !== undefined && v.upgrade !== null ? Number(v.upgrade) : b;
        if (Number.isFinite(b)) varEntries.set(nk, { key: k, baseVal: b, upgVal: Number.isFinite(u) ? u : b });
      } else {
        const b = Number(v);
        if (Number.isFinite(b)) varEntries.set(nk, { key: k, baseVal: b, upgVal: b });
      }
    }
  }

  const SKIP_UPG_KEYS = new Set([
    "cost",
    "star_cost",
    "starcost",
    "description",
    "upgrade_description",
    "add_keywords",
    "added_keywords",
    "keywords_added",
    "remove_keywords",
    "removed_keywords",
    "keywords_removed",
    "keywords",
    "vars",
  ]);
  const applyVarPatch = (k, rawDelta) => {
    const nk = normVarKey(k);
    const hit =
      varEntries.get(nk) ||
      varEntries.get(`${nk}power`) ||
      (nk.endsWith("power") ? varEntries.get(nk.slice(0, -5)) : null);
    if (!hit) return;
    if (typeof rawDelta === "number" && Number.isFinite(rawDelta)) {
      hit.upgVal = rawDelta;
    } else if (typeof rawDelta === "string") {
      const s = rawDelta.trim();
      if (/^[+-]\d+(?:\.\d+)?$/.test(s)) {
        hit.upgVal = hit.baseVal + Number(s);
      } else if (/^\d+(?:\.\d+)?$/.test(s)) {
        hit.upgVal = Number(s);
      }
    }
  };

  if (upgObj) {
    for (const [k, v] of Object.entries(upgObj)) {
      if (SKIP_UPG_KEYS.has(k) || SKIP_UPG_KEYS.has(k.toLowerCase())) continue;
      applyVarPatch(k, v);
    }
    if (upgObj.vars && typeof upgObj.vars === "object") {
      for (const [k, v] of Object.entries(upgObj.vars)) applyVarPatch(k, v);
    }
  }

  // Substitute `{VarName...}` or `!VarName!` templates if present
  if (/\{[A-Za-z0-9_]+(?::[^}]*)?\}/.test(out)) {
    out = out.replace(/\{([A-Za-z0-9_]+)(?::([^}]*))?\}/g, (full, name, fmt) => {
      const hit = varEntries.get(normVarKey(name));
      if (!hit) return full;
      if (fmt && /energyIcons/i.test(fmt)) return `[energy:${hit.upgVal}]`;
      if (fmt && /starIcons/i.test(fmt)) return `[star:${hit.upgVal}]`;
      return hit.upgVal !== hit.baseVal ? `[green]${hit.upgVal}[/green]` : String(hit.upgVal);
    });
  } else {
    // When only formatted `baseDesc` + numeric var deltas exist, replace unambiguous base numbers
    const changed = [...varEntries.values()].filter((e) => e.upgVal !== e.baseVal);
    const baseCounts = new Map();
    for (const e of varEntries.values()) {
      baseCounts.set(e.baseVal, (baseCounts.get(e.baseVal) || 0) + 1);
    }
    for (const e of changed) {
      if (baseCounts.get(e.baseVal) !== 1) continue;
      const numRe = new RegExp(`(?<![0-9a-zA-Z:])${e.baseVal}(?![0-9])`, "g");
      const matches = out.match(numRe);
      if (matches && matches.length === 1) {
        out = out.replace(numRe, `[green]${e.upgVal}[/green]`);
      }
    }
  }

  // Apply keyword additions / removals from `upgrade` object when not already reflected
  const removedKws =
    upgObj?.remove_keywords || upgObj?.removed_keywords || upgObj?.keywords_removed || [];
  if (Array.isArray(removedKws)) {
    for (const kw of removedKws) {
      const zhKw = toLocalizedSts2Keyword(kw);
      if (!zhKw) continue;
      const escaped = zhKw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      out = out
        .replace(new RegExp(`(?:^|\\n)\\s*(?:\\[gold\\])?${escaped}(?:\\[/gold\\])?[。.]?\\s*(?=\\n|$)`, "g"), "\n")
        .replace(new RegExp(`(?:\\[gold\\])?${escaped}(?:\\[/gold\\])?[。.]\\s*`, "g"), "");
    }
  }

  const addedKws =
    upgObj?.add_keywords || upgObj?.added_keywords || upgObj?.keywords_added || [];
  if (Array.isArray(addedKws)) {
    const beforeSet = new Set(["固有", "保留", "奇巧", "虚无", "不可打出"]);
    for (const kw of addedKws) {
      const zhKw = toLocalizedSts2Keyword(kw);
      if (!zhKw || out.includes(zhKw)) continue;
      const line = `[gold]${zhKw}[/gold]。`;
      out = beforeSet.has(zhKw) ? `${line}\n${out}` : `${out}\n${line}`;
    }
  }

  return out.replace(/\n{3,}/g, "\n\n").trim() || baseDesc;
}

export function normalizeSts2CardFromCodex(zCard, eCard, versionTag) {
  const id = String(zCard.id || "").trim();
  const slug = toSafeSlug(id);
  const nameZh = String(zCard.name || "").trim();
  const nameEn = String(eCard?.name || "").trim();
  const character = String(zCard.color || "colorless").trim().toLowerCase();
  const visualCharacter = STS2_VISUAL_CARD_POOL_OVERRIDES[id] || character;
  const type = String(zCard.type_key || "Skill").trim().toLowerCase();
  const rarity = String(zCard.rarity_key || "Common").trim().toLowerCase();

  const upgObj = zCard.upgrade ?? eCard?.upgrade;
  const hasExplicitUpgObj = Boolean(upgObj && typeof upgObj === "object" && Object.keys(upgObj).length > 0);
  const hasExplicitUpgDesc = Boolean(
    String(zCard.upgrade_description || zCard.description_upgraded || "").trim()
  );
  const nonUpgTypeOrRarity =
    ["curse", "status", "quest"].includes(type) || ["curse", "status", "quest"].includes(rarity);

  let upgradable;
  if (typeof zCard.upgradable === "boolean") {
    upgradable = zCard.upgradable;
  } else if (typeof zCard.max_upgrade_level === "number") {
    upgradable = zCard.max_upgrade_level > 0;
  } else if (typeof eCard?.max_upgrade_level === "number") {
    upgradable = eCard.max_upgrade_level > 0;
  } else if (nonUpgTypeOrRarity) {
    upgradable = hasExplicitUpgObj || hasExplicitUpgDesc;
  } else if (zCard.upgrade === null && !hasExplicitUpgDesc) {
    upgradable = false;
  } else {
    upgradable = true;
  }

  // In spire-codex StS2 JSON, unplayable/no-cost cards use cost=-1 with is_x_cost=null/false,
  // while true X-cost cards set is_x_cost=true (with cost=0 or -1). Normalize unplayable/no-cost
  // to -2 so only true X-cost cards map to -1 (matching defaults.mjs and sts-card-renderer.html).
  const rawCostStr = String(zCard.cost ?? "").trim();
  const cost =
    zCard.is_x_cost || rawCostStr.toUpperCase() === "X"
      ? -1
      : typeof zCard.cost === "number" && zCard.cost >= 0
        ? zCard.cost
        : /^\d+$/.test(rawCostStr)
          ? Number(rawCostStr)
          : -2;
  const rawCostUpg =
    zCard.cost_upgraded ?? zCard.upgrade?.cost ?? eCard?.cost_upgraded ?? eCard?.upgrade?.cost;
  const costUpgraded = upgradable ? resolveUpgradeNumericCost(cost, rawCostUpg) : null;

  const starCost = zCard.is_x_star_cost
    ? "X"
    : zCard.star_cost !== undefined && zCard.star_cost !== null
      ? zCard.star_cost
      : null;
  const rawStarUpg =
    zCard.star_cost_upgraded ??
    zCard.upgrade?.star_cost ??
    zCard.upgrade?.starCost ??
    eCard?.star_cost_upgraded ??
    eCard?.upgrade?.star_cost ??
    eCard?.upgrade?.starCost;
  const starCostUpgraded = !upgradable
    ? null
    : starCost === null && (rawStarUpg === undefined || rawStarUpg === null)
      ? null
      : resolveUpgradeNumericCost(starCost, rawStarUpg);

  const description = stripInlineUpgradeDiffSyntax(String(zCard.description || "").trim(), {
    upgraded: false,
  });
  const descriptionUpgraded = resolveSts2UpgradedDescription(zCard, eCard, description, { upgradable });

  const card = {
    uid: `sts2:${id}`,
    id,
    slug,
    game: "sts2",
    version: versionTag,
    name_zh: nameZh,
    name_en: nameEn,
    aliases: [],
    character,
    ...(visualCharacter !== character ? { visual_character: visualCharacter } : {}),
    rarity,
    type,
    upgradable,
    cost,
    cost_upgraded: costUpgraded,
    star_cost: starCost,
    star_cost_upgraded: starCostUpgraded,
    description,
    description_upgraded: upgradable ? descriptionUpgraded : "",
    description_en: String(eCard?.description || "").trim(),
    auto_trigger: computeDefaultAutoTrigger(nameZh),
  };
  card.render_hash = computeRenderHash(card, { upgraded: false });
  card.render_hash_upgraded = upgradable ? computeRenderHash(card, { upgraded: true }) : "";
  return card;
}

async function fetchSts2VersionCatalog(versionTag, { ref, cacheDir, offline }) {
  const isMainStable = versionTag === "v0.111.1";
  const zhsUrl = isMainStable
    ? "https://raw.githubusercontent.com/ptrlrd/spire-codex/main/data/zhs/cards.json"
    : `https://raw.githubusercontent.com/ptrlrd/spire-codex/${ref}/data-beta/${versionTag}/zhs/cards.json`;
  const engUrl = isMainStable
    ? "https://raw.githubusercontent.com/ptrlrd/spire-codex/main/data/eng/cards.json"
    : `https://raw.githubusercontent.com/ptrlrd/spire-codex/${ref}/data-beta/${versionTag}/eng/cards.json`;

  const zhsArr = await fetchCachedJson(zhsUrl, path.join(cacheDir, versionTag, "zhs-cards.json"), { offline });
  if (!Array.isArray(zhsArr)) return null;
  const engArr = (await fetchCachedJson(engUrl, path.join(cacheDir, versionTag, "eng-cards.json"), { offline })) || [];
  const engById = new Map(engArr.map((c) => [c.id, c]));

  return zhsArr.map((zc) => normalizeSts2CardFromCodex(zc, engById.get(zc.id), versionTag));
}

function findHeadlessBrowser(explicitPath) {
  if (explicitPath && fs.existsSync(explicitPath)) return explicitPath;
  const candidates =
    process.platform === "win32"
      ? [
          "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
          "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
          "C:/Program Files/Google/Chrome/Application/chrome.exe",
          "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
        ]
      : ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome", "/usr/bin/microsoft-edge"];
  return candidates.find((p) => fs.existsSync(p)) || "";
}

function resolveSts2PortraitImport(card, portraitIndex) {
  if (!portraitIndex) return null;
  const candidates = [
    `${card.character}/${card.slug}`,
    `${card.character}/${card.slug}_${card.character}`,
    `${card.character}/beta/${card.slug}`,
    `${card.character}/beta/${card.slug}_${card.character}`,
    card.slug,
    "beta",
  ];
  for (const key of candidates) {
    if (portraitIndex.has(key)) return portraitIndex.get(key);
  }
  return null;
}

// ============================================================================
// Local Loopback Batch Renderer (Edge/Chrome Headless + WebGL2 + Canvas 2D)
// ============================================================================
async function runBatchRenderer({ jobs, sts1Data, sts2Pck, sts2Assets, renderedHashDir, edgePath }) {
  const browserBin = findHeadlessBrowser(edgePath);
  if (!browserBin) {
    throw new Error("No Edge/Chrome headless browser found; pass --edge <path> or use --no-render.");
  }

  fs.mkdirSync(renderedHashDir, { recursive: true });
  const nonce = crypto.randomBytes(12).toString("hex");
  const basePath = `/${nonce}`;
  const rendererHtml = fs.readFileSync(path.join(__dirname, "sts-card-renderer.html"), "utf8");

  const configPayload = {
    hasSts2: Boolean(sts2Assets),
    sts2: sts2Assets
      ? {
          atlases: sts2Assets.atlases,
          sprites: sts2Assets.sprites,
          frameMaterials: sts2Assets.frameMaterials,
          bannerMaterials: sts2Assets.bannerMaterials,
          standaloneAssets: [...sts2Assets.standaloneMap.keys()],
          fonts: [...(sts2Assets.fonts?.keys() || [])],
        }
      : null,
    hasSts1: Boolean(sts1Data),
    sts1: sts1Data
      ? {
          pages: sts1Data.atlas.pages,
          regions: sts1Data.atlas.regions,
        }
      : null,
  };

  const MAX_POST_BYTES = 16 * 1024 * 1024;
  let finishSettled = false;
  let finishResolve;
  let finishReject;
  const finished = new Promise((resolve, reject) => {
    finishResolve = (val) => {
      if (finishSettled) return;
      finishSettled = true;
      resolve(val);
    };
    finishReject = (err) => {
      if (finishSettled) return;
      finishSettled = true;
      reject(err);
    };
  });

  function readRequestBody(req, res, maxBytes, onBody) {
    const chunks = [];
    let total = 0;
    let aborted = false;
    req.on("data", (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        if (!res.headersSent) {
          res.writeHead(413);
          res.end("payload too large");
        }
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("error", () => {
      aborted = true;
    });
    req.on("end", () => {
      if (aborted) return;
      try {
        onBody(Buffer.concat(chunks));
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(500);
          res.end(String(err?.message || "internal error"));
        }
      }
    });
  }

  const server = http.createServer((req, res) => {
    try {
      const urlPath = (req.url || "").split("?")[0];
      if (!urlPath.startsWith(basePath)) {
        res.writeHead(403);
        res.end();
        return;
      }
      const sub = urlPath.slice(basePath.length);

      if (sub === "/render.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(rendererHtml);
        return;
      }
      if (sub === "/config.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(configPayload));
        return;
      }
      if (sub === "/jobs.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(jobs));
        return;
      }
      if (sub === "/log" && req.method === "POST") {
        readRequestBody(req, res, 64 * 1024, (buf) => {
          console.log(`[RENDER] ${buf.toString("utf8")}`);
          res.writeHead(200);
          res.end("ok");
        });
        return;
      }
      if (sub === "/done" && req.method === "POST") {
        readRequestBody(req, res, 256 * 1024, (buf) => {
          const body = buf.toString("utf8");
          res.writeHead(200);
          res.end("ok");
          try {
            finishResolve(JSON.parse(body));
          } catch {
            finishResolve({ ok: false, error: body });
          }
        });
        return;
      }
      if (sub.startsWith("/upload/") && req.method === "POST") {
        const hash = decodeURIComponent(sub.slice("/upload/".length));
        if (!/^[a-f0-9]{8,64}$/i.test(hash)) {
          res.writeHead(400);
          res.end("bad hash");
          return;
        }
        readRequestBody(req, res, MAX_POST_BYTES, (buf) => {
          // Verify PNG magic signature
          if (buf.length < 24 || buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47) {
            res.writeHead(400);
            res.end("not png");
            return;
          }
          const outPath = path.join(renderedHashDir, `${hash}.png`);
          const tmpPath = `${outPath}.${process.pid}.tmp`;
          fs.writeFileSync(tmpPath, buf);
          fs.renameSync(tmpPath, outPath);
          res.writeHead(200);
          res.end("ok");
        });
        return;
      }
      if (sub.startsWith("/sts2/atlas/") && sts2Assets) {
        const name = decodeURIComponent(sub.slice("/sts2/atlas/".length));
        const data = sts2Assets.atlasDataMap.get(name);
        if (!data) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(data);
        return;
      }
      if (sub.startsWith("/sts2/ui/") && sts2Assets) {
        const key = decodeURIComponent(sub.slice("/sts2/ui/".length));
        const item = sts2Assets.standaloneMap.get(key);
        if (!item) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": item.contentType });
        res.end(item.bytes);
        return;
      }
      if (sub.startsWith("/sts2/font/") && sts2Assets?.fonts) {
        const key = decodeURIComponent(sub.slice("/sts2/font/".length));
        const item = sts2Assets.fonts.get(key);
        if (!item) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": item.contentType });
        res.end(item.bytes);
        return;
      }
      if (sub.startsWith("/sts2/portrait/") && sts2Pck && sts2Assets) {
        const impPath = decodeURIComponent(sub.slice("/sts2/portrait/".length));
        const ctex = sts2Pck.resolveImportPath(impPath);
        const item = ctex ? sts2Pck.readCtexImage(ctex) : null;
        if (item) {
          res.writeHead(200, { "Content-Type": item.contentType });
          res.end(item.bytes);
          return;
        }
        const bc7 = ctex ? sts2Pck.readCtexBc7(ctex) : null;
        if (bc7) {
          res.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "X-Bc7-Width": String(bc7.width),
            "X-Bc7-Height": String(bc7.height),
          });
          res.end(bc7.bytes);
          return;
        }
        res.writeHead(404);
        res.end();
        return;
      }
      if (sub.startsWith("/sts1/atlas/") && sts1Data) {
        const page = decodeURIComponent(sub.slice("/sts1/atlas/".length));
        const buf = sts1Data.zip.read(`cardui/${page}`);
        if (!buf) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "image/png" });
        res.end(buf);
        return;
      }
      if (sub.startsWith("/sts1/portrait/") && sts1Data) {
        const entryPath = decodeURIComponent(sub.slice("/sts1/portrait/".length));
        const buf = sts1Data.zip.read(entryPath);
        if (!buf) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "image/png" });
        res.end(buf);
        return;
      }

      res.writeHead(404);
      res.end();
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(err instanceof URIError ? 400 : 500);
        res.end(err instanceof URIError ? "bad encoding" : "internal error");
      }
    }
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const profileDir = path.join(os.tmpdir(), `sts-card-render-edge-${process.pid}-${Date.now()}`);
  fs.mkdirSync(profileDir, { recursive: true });

  const child = spawn(
    browserBin,
    [
      "--headless=new",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-sync",
      "--enable-unsafe-swiftshader",
      `--user-data-dir=${profileDir}`,
      `http://127.0.0.1:${port}${basePath}/render.html`,
    ],
    { stdio: "ignore", detached: process.platform !== "win32" }
  );

  child.on("error", (err) => {
    finishReject(new Error(`Failed to launch headless browser (${browserBin}): ${err?.message || err}`));
  });
  child.on("exit", (code, signal) => {
    if (!finishSettled) {
      finishReject(
        new Error(`Headless browser exited prematurely before reporting done (code=${code}, signal=${signal})`)
      );
    }
  });

  let renderTimer = null;
  try {
    const result = await Promise.race([
      finished,
      new Promise((_, reject) => {
        renderTimer = setTimeout(() => reject(new Error("Headless card render timed out after 10 minutes")), 600_000);
        renderTimer.unref?.();
      }),
    ]);
    if (!result?.ok) {
      throw new Error(`Renderer reported failure: ${result?.error || JSON.stringify(result)}`);
    }
    return result;
  } finally {
    if (renderTimer) clearTimeout(renderTimer);
    try {
      if (process.platform === "win32" && child.pid) {
        spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
      } else if (child.pid) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          child.kill("SIGKILL");
        }
      }
    } catch {}
    server.closeAllConnections?.();
    server.close();
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {}
  }
}

export function buildCardRenderJob(card, { upgraded = false, portraitUrl = "" } = {}) {
  if (!upgraded) {
    return {
      uid: card.uid,
      id: card.id,
      game: card.game,
      version: card.version,
      upgraded: false,
      name_zh: card.name_zh,
      name_en: card.name_en,
      character: card.character,
      visual_character: card.visual_character || card.character,
      type: card.type,
      rarity: card.rarity,
      cost: card.cost,
      cost_changed: false,
      star_cost: card.star_cost,
      star_cost_changed: false,
      description: card.description,
      render_hash: card.render_hash,
      portraitUrl,
    };
  }

  if (card.upgradable === false || !card.render_hash_upgraded) return null;
  const effCost =
    card.cost_upgraded !== undefined && card.cost_upgraded !== null ? card.cost_upgraded : card.cost;
  const baseStar = card.star_cost ?? null;
  const effStar =
    card.star_cost_upgraded !== undefined && card.star_cost_upgraded !== null
      ? card.star_cost_upgraded
      : baseStar;
  return {
    uid: card.uid,
    id: card.id,
    game: card.game,
    version: card.version,
    upgraded: true,
    name_zh: formatUpgradedCardName(card.name_zh || card.name_en || card.id, true),
    name_en: formatUpgradedCardName(card.name_en, true),
    character: card.character,
    visual_character: card.visual_character || card.character,
    type: card.type,
    rarity: card.rarity,
    cost: effCost,
    cost_changed: effCost !== card.cost,
    star_cost: effStar,
    star_cost_changed: effStar !== baseStar,
    description: card.description_upgraded || card.description,
    render_hash: card.render_hash_upgraded,
    portraitUrl,
  };
}

// ============================================================================
// Main Build Pipeline
// ============================================================================
let activeSts2Pck = null;

async function main() {
  const args = parseArgs(process.argv.slice(2));
  fs.mkdirSync(args.outDir, { recursive: true });
  const versionsDir = path.join(args.outDir, "versions");
  const customImagesDir = path.join(args.outDir, "custom-images");
  const renderedHashDir = path.join(args.outDir, "rendered-images", "by-hash");
  fs.mkdirSync(versionsDir, { recursive: true });
  fs.mkdirSync(customImagesDir, { recursive: true });
  fs.mkdirSync(renderedHashDir, { recursive: true });

  // 1. Extract StS1 from local desktop-1.0.jar
  let sts1Data = null;
  if (args.sts1Jar && fs.existsSync(args.sts1Jar)) {
    console.log(`[BUILD] Extracting StS1 catalog & 1024px UI from ${args.sts1Jar} ...`);
    sts1Data = extractSts1FromJar(args.sts1Jar);
    console.log(
      `[BUILD] StS1 extracted: ${sts1Data.cards.length} cards, ${sts1Data.portraitMap.size} portraits, ${Object.keys(sts1Data.atlas.regions).length} atlas regions`
    );
  } else {
    console.log("[BUILD] Skipping StS1 JAR (pass --sts1-jar <desktop-1.0.jar> to include StS1).");
  }

  // 2. Open local StS2 PCK (native UI textures, shaders, portraits)
  let sts2Pck = null;
  let sts2Assets = null;
  let localSts2Version = "";
  if (args.sts2Pck && fs.existsSync(args.sts2Pck)) {
    const relInfoPath = path.join(path.dirname(args.sts2Pck), "release_info.json");
    if (fs.existsSync(relInfoPath)) {
      try {
        localSts2Version = JSON.parse(fs.readFileSync(relInfoPath, "utf8")).version || "";
      } catch {}
    }
    console.log(`[BUILD] Inspecting local StS2 PCK (${localSts2Version || "unknown"}) at ${args.sts2Pck} ...`);
    sts2Pck = new GodotPck(args.sts2Pck);
    activeSts2Pck = sts2Pck;
    sts2Assets = inspectSts2PckAssets(sts2Pck);
    console.log(
      `[BUILD] StS2 PCK ready: ${sts2Assets.atlases.length} BC7 atlas(es), ${Object.keys(sts2Assets.sprites).length} UI sprites, ${sts2Assets.portraitIndex.size} portrait keys, ${Object.keys(sts2Assets.frameMaterials).length} frame shaders`
    );
  } else {
    console.log("[BUILD] Skipping local StS2 PCK (pass --sts2-pck <SlayTheSpire2.pck> for 1:1 native StS2 renders).");
  }

  // 3. Fetch/load StS2 multi-version JSON catalogs
  const rawTargetVersions =
    args.versions === "all"
      ? ["v0.114.0", "v0.113.1", "v0.113.0", "v0.111.1", ...KNOWN_STS2_BETA_VERSIONS.slice(3)]
      : args.versions
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
  const targetVersions = rawTargetVersions.map((rawVer) => {
    const norm = normalizeVersionTag(rawVer);
    if (!norm || norm === "latest") {
      throw new Error(`Invalid version tag in --versions: "${rawVer}" (expected e.g. v0.114.0)`);
    }
    return norm;
  });
  const uniqueTargetVersions = [...new Set(targetVersions)].sort(compareSemverDesc);

  const versionedSts2 = new Map();
  for (const ver of uniqueTargetVersions) {
    const cards = await fetchSts2VersionCatalog(ver, {
      ref: args.spireCodexRef,
      cacheDir: args.cacheDir,
      offline: args.offline,
    });
    if (cards && cards.length > 0) {
      versionedSts2.set(ver, cards);
      const vDir = path.join(versionsDir, ver);
      fs.mkdirSync(vDir, { recursive: true });
      fs.writeFileSync(
        path.join(vDir, "cards.json"),
        JSON.stringify({ version: ver, game: "sts2", count: cards.length, cards }, null, 2) + "\n",
        "utf8"
      );
      console.log(`[BUILD] Saved StS2 ${ver}: ${cards.length} cards`);
    } else {
      console.warn(`[BUILD WARN] Version ${ver} unavailable or empty.`);
    }
  }

  const installedVersions = [...versionedSts2.keys()].sort(compareSemverDesc);
  const latestSts2Version = installedVersions[0] || localSts2Version || "";
  const latestSts2Cards = latestSts2Version ? versionedSts2.get(latestSts2Version) || [] : [];

  // Cross-verify latest StS2 version against local PCK localization if present
  if (sts2Assets && latestSts2Cards.length > 0) {
    let matchedInPck = 0;
    for (const c of latestSts2Cards) {
      if (sts2Assets.zhsLoc[`${c.id}.title`]) matchedInPck++;
    }
    console.log(
      `[BUILD] Cross-checked StS2 ${latestSts2Version} against local PCK (${localSts2Version}): ${matchedInPck}/${latestSts2Cards.length} card titles present in local PCK`
    );
  }

  // Write versions/index.json and merged latest cards.json
  fs.writeFileSync(
    path.join(versionsDir, "index.json"),
    JSON.stringify(
      {
        latest: latestSts2Version,
        sts1_version: sts1Data ? "v2.3.4" : null,
        generated_at: new Date().toISOString(),
        versions: installedVersions,
      },
      null,
      2
    ) + "\n",
    "utf8"
  );

  const mergedLatest = [...latestSts2Cards, ...(sts1Data ? sts1Data.cards : [])];
  fs.writeFileSync(
    path.join(args.outDir, "cards.json"),
    JSON.stringify(
      {
        version: latestSts2Version,
        sts2_version: latestSts2Version,
        sts1_version: sts1Data ? "v2.3.4" : null,
        generated_at: new Date().toISOString(),
        count: mergedLatest.length,
        cards: mergedLatest,
      },
      null,
      2
    ) + "\n",
    "utf8"
  );
  console.log(
    `[BUILD] Wrote merged latest cards.json (${mergedLatest.length} total = StS2 ${latestSts2Version}: ${latestSts2Cards.length} + StS1: ${sts1Data?.cards.length || 0})`
  );

  // 4. Deduplicate render jobs (both base and upgraded) across ALL installed versions + StS1 by render_hash
  const uniqueJobsByHash = new Map();
  const resolvePortraitUrl = (card) => {
    if (card.game === "sts2" && sts2Assets) {
      const imp = resolveSts2PortraitImport(card, sts2Assets.portraitIndex);
      if (imp) return `/sts2/portrait/${encodeURIComponent(imp)}`;
    } else if (card.game === "sts1" && sts1Data) {
      const pEntry = sts1Data.portraitMap.get(card.uid);
      if (pEntry) return `/sts1/portrait/${encodeURIComponent(pEntry)}`;
    }
    return "";
  };
  const enqueueJob = (job) => {
    if (!job || !job.render_hash) return;
    if (uniqueJobsByHash.has(job.render_hash)) return;
    if (!args.forceRender && fs.existsSync(path.join(renderedHashDir, `${job.render_hash}.png`))) {
      return;
    }
    uniqueJobsByHash.set(job.render_hash, job);
  };
  const addCardJob = (card) => {
    if (args.onlyIds && !args.onlyIds.has(String(card.id || "").toUpperCase())) return;
    const portraitUrl = resolvePortraitUrl(card);
    if (args.renderBase) {
      enqueueJob(buildCardRenderJob(card, { upgraded: false, portraitUrl }));
    }
    if (args.renderUpgraded && card.upgradable !== false && card.render_hash_upgraded) {
      enqueueJob(buildCardRenderJob(card, { upgraded: true, portraitUrl }));
    }
  };

  // Prioritize latest cards first so `--render-limit` previews cover latest cards immediately
  for (const c of latestSts2Cards) addCardJob(c);
  if (sts1Data) {
    for (const c of sts1Data.cards) addCardJob(c);
  }
  for (const ver of installedVersions) {
    if (ver === latestSts2Version) continue;
    for (const c of versionedSts2.get(ver) || []) addCardJob(c);
  }

  let jobs = [...uniqueJobsByHash.values()];
  if (args.renderLimit > 0 && jobs.length > args.renderLimit) {
    jobs = jobs.slice(0, args.renderLimit);
  }

  if (args.render && jobs.length > 0) {
    console.log(`[BUILD] Rendering ${jobs.length} unique card PNGs into ${renderedHashDir} ...`);
    const res = await runBatchRenderer({
      jobs,
      sts1Data,
      sts2Pck,
      sts2Assets,
      renderedHashDir,
      edgePath: args.edgePath,
    });
    console.log(`[BUILD] Render finished: done=${res.done}, errors=${res.errors}`);
  } else {
    console.log(`[BUILD] Render skipped (render=${args.render}, pendingJobs=${jobs.length}).`);
  }

  sts2Pck?.close();
  activeSts2Pck = null;
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  main()
    .catch((err) => {
      console.error("[BUILD FATAL]", err?.stack || err);
      process.exitCode = 1;
    })
    .finally(() => {
      activeSts2Pck?.close();
      activeSts2Pck = null;
    });
}
