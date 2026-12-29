// Replays tests/vectors/barbican-ruleset-v1-kat.json (the first Barbican ruleset) through the wasm binding (Node), with a
// JavaScript canonicaliser of its own, so the bytes the ruleset key signs are computed twice, in two languages, and
// both must equal the vector's `canonical_bytes_hex` byte for byte.
//   K9O_WASM_PKG=<dir of a `wasm-pack --target nodejs` build> node tests/replay/barbican-ruleset-v1-kat.node.cjs
// Optional: K9O_BARBICAN_RULESET_V1_KAT=<vector path> (the mutant run points it at an altered copy).
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const pkg = process.env.K9O_WASM_PKG;
if (!pkg) throw new Error("K9O_WASM_PKG is required");
const { KeepCore } = require(path.resolve(pkg, "k9o_keep_core_ffi_wasm.js"));
const vectorPath = process.env.K9O_BARBICAN_RULESET_V1_KAT || path.join(__dirname, "../vectors/barbican-ruleset-v1-kat.json");
const v = JSON.parse(fs.readFileSync(vectorPath, "utf8"));

let n = 0;
const fail = (msg) => { console.error("FAIL", msg); process.exitCode = 1; };
const short = (x) => { const s = String(x); return s.length > 200 ? `${s.slice(0, 80)}... (${s.length} chars)` : s; };
const check = (name, got, want) => {
  n++;
  if (got === want) return;
  if (typeof got === "string" && typeof want === "string" && (got.length > 200 || want.length > 200)) {
    let i = 0;
    while (i < got.length && got[i] === want[i]) i++;
    fail(`${name}: differs at character ${i} (got ${got.length} chars, want ${want.length})`);
  } else fail(`${name}: got ${short(got)}, want ${short(want)}`);
};

// The rules file, byte for byte as the rules repository holds it at the pinned commit.
const rulesBytes = fs.readFileSync(path.join(path.dirname(vectorPath), v.rules_file));
check("rules file length", rulesBytes.length, v.source.bytes);
check("rules file sha256", crypto.createHash("sha256").update(rulesBytes).digest("hex"), v.source.sha256);
const rules = JSON.parse(rulesBytes.toString("utf8"));
check("rules file members", JSON.stringify(Object.keys(rules).sort()), JSON.stringify(["rules", "ruleset_version"]));
check("ruleset_version", rules.ruleset_version, v.ruleset_version);
check("rule_count", rules.rules.length, v.rule_count);

// keep-core's canonical_bytes, written independently: u64 BE version, u32 BE rule count, then per rule
// u32 BE id length, id (UTF-8), u32 BE pattern length, pattern (UTF-8), severity byte (low 0 .. critical 3).
const SEVERITY = { low: 0, medium: 1, high: 2, critical: 3 };
function canonicalBytes(version, list) {
  const enc = new TextEncoder();
  const parts = [];
  const u32 = (x) => { const b = Buffer.alloc(4); b.writeUInt32BE(x); return b; };
  const head = Buffer.alloc(8);
  head.writeBigUInt64BE(BigInt(version));
  parts.push(head, u32(list.length));
  for (const r of list) {
    if (Object.keys(r).length !== 3 || !(r.severity in SEVERITY)) throw new Error(`malformed rule ${JSON.stringify(r)}`);
    const id = enc.encode(r.id);
    const pattern = enc.encode(r.pattern);
    parts.push(u32(id.length), Buffer.from(id), u32(pattern.length), Buffer.from(pattern), Buffer.from([SEVERITY[r.severity]]));
  }
  return Buffer.concat(parts);
}
const canon = canonicalBytes(rules.ruleset_version, rules.rules);
check("canonical bytes length (JS)", canon.length, v.canonical_bytes_len);
check("canonical bytes (JS) = vector", canon.toString("hex"), v.canonical_bytes_hex);
check("canonical sha256 (JS)", crypto.createHash("sha256").update(canon).digest("hex"), v.canonical_sha256);

// The core, through the wasm binding: its digest over its own canonical bytes, then every case's verdict.
const cfg = { fail_open: v.config.fail_open, leet: v.config.leet };
if (v.config.decode_depth !== null) cfg.decode_depth = v.config.decode_depth;
const core = new KeepCore(cfg);
const blob = { ruleset_version: rules.ruleset_version, rules: rules.rules };
check("canonical sha256 (wasm rulesetDigest)", core.rulesetDigest(blob), v.canonical_sha256);
check("loadRulesetUnsigned", Number(core.loadRulesetUnsigned(blob)), v.ruleset_version);

const families = new Set();
let clean = 0;
for (const c of v.cases) {
  const verdict = core.inspectInput(c.text, undefined);
  check(`case ${c.name} decision`, verdict.decision, c.decision);
  check(`case ${c.name} reason`, verdict.reason, c.reason);
  const got = verdict.matched.map((m) => ({ matched_form: m.matched_form, rule_id: m.rule_id, severity: m.severity, span: Array.from(m.span) }));
  const want = c.matched.map((m) => ({ matched_form: m.matched_form, rule_id: m.rule_id, severity: m.severity, span: m.span }));
  check(`case ${c.name} matched`, JSON.stringify(got), JSON.stringify(want));
  const fired = [...new Set(got.map((m) => `${m.rule_id}:${m.severity}`))].sort();
  const expected = [...new Set(c.rules.map((r) => `${r.id}:${r.severity}`))].sort();
  check(`case ${c.name} rules that fire`, JSON.stringify(fired), JSON.stringify(expected));
  if (expected.length === 0) clean++;
  for (const r of c.rules) families.add(r.id.split("-")[0]);
}
const inRuleset = [...new Set(rules.rules.map((r) => r.id.split("-")[0]))].sort();
check("every rule family has a case", JSON.stringify([...families].sort()), JSON.stringify(inRuleset));
check("at least one clean input", clean >= 1, true);

console.log(`barbican-ruleset-v1-kat (wasm/node): ${n} checks, ${process.exitCode ? "FAILED" : "all passed"}`);
