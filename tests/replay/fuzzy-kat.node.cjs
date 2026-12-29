// Replays tests/vectors/fuzzy-kat.json through the wasm binding (Node). Needs no trust root: run it against a
// test-root build and a release build alike.
//   K9O_WASM_PKG=<dir of a `wasm-pack --target nodejs` build> node tests/replay/fuzzy-kat.node.cjs
const fs = require("node:fs");
const path = require("node:path");
const pkg = process.env.K9O_WASM_PKG;
if (!pkg) throw new Error("K9O_WASM_PKG is required");
const { KeepCore } = require(path.resolve(pkg, "k9o_keep_core_ffi_wasm.js"));
const v = JSON.parse(fs.readFileSync(path.join(__dirname, "../vectors/fuzzy-kat.json"), "utf8"));

let n = 0;
const fail = (msg) => { console.error("FAIL", msg); process.exitCode = 1; };
const check = (name, got, want) => { n++; if (got !== want) fail(`${name}:\n  got  ${got}\n  want ${want}`); };
// `null` in the vector = no block at all (the key is left out, as a host with no fuzzy configuration would)
const build = (block) => new KeepCore(block === null ? {} : { fuzzy: block });
// JSON with keys sorted at every level, so two objects compare exactly whatever order their keys were built in
const canon = (x) => JSON.stringify(x, (_k, val) => (val && typeof val === "object" && !Array.isArray(val)
  ? Object.fromEntries(Object.keys(val).sort().map((k) => [k, val[k]])) : val));

// the verdict, reduced to the vector's shape (`edits` appears only on a fuzzy hit)
const shape = (r) => canon({
  decision: r.decision,
  matched: r.matched.map((m) => ({ rule_id: m.rule_id, span: Array.from(m.span), severity: m.severity, matched_form: m.matched_form, ...(m.edits !== undefined ? { edits: m.edits } : {}) })),
  fuzzy: r.fuzzy === undefined ? null : r.fuzzy,
});
const want = (e) => canon({ decision: e.decision, matched: e.matched, fuzzy: e.fuzzy });

// a refused state names the parameter and never echoes a value or a key: exactly state, reason and (except for
// unknown_key) parameter, which is one of the three names; the reason is one of the closed set
const PARAMETERS = ["min_word_length", "min_phrase_words", "max_edits"];
const REASONS = ["below_floor", "unknown_key", "invalid_value"];
const checkRefusedShape = (name, st) => {
  if (st.state !== "refused") return;
  const keys = Object.keys(st).sort().join(",");
  check(`${name}: refused keys`, keys, st.reason === "unknown_key" ? "reason,state" : "parameter,reason,state");
  check(`${name}: reason in the closed set`, REASONS.includes(st.reason), true);
  if (st.reason !== "unknown_key") check(`${name}: parameter is a name`, PARAMETERS.includes(st.parameter), true);
};

const ran = { cases: new Set(), config_cases: new Set() };
for (const c of v.cases) {
  ran.cases.add(c.name);
  const core = build(c.fuzzy);
  core.loadRulesetUnsigned({ ruleset_version: v.ruleset_version, rules: v.rules });
  // the constructor never throws over the block; what it made of it is reported with the core
  if (c.fuzzy !== null) check(`case ${c.name}: fuzzyState`, canon(core.fuzzyState), canon(c.expect.fuzzy));
  if (c.fuzzy !== null) checkRefusedShape(`case ${c.name}`, core.fuzzyState);
  const r = core.inspectInput(c.text, undefined);
  check(`case ${c.name}`, shape(r), want(c.expect));
  // off: the verdict object carries no `fuzzy` key at all, so it is the object it was before fuzzy matching existed
  if (c.fuzzy === null) check(`case ${c.name}: no fuzzy key when off`, Object.prototype.hasOwnProperty.call(r, "fuzzy"), false);
}
for (const c of v.config_cases) {
  ran.config_cases.add(c.name);
  let core;
  try { core = build(c.fuzzy); } catch (e) { fail(`config ${c.name}: the constructor threw ${e instanceof Error ? e.message : e}`); continue; }
  check(`config ${c.name}`, canon(core.fuzzyState), canon(c.expect));
  checkRefusedShape(`config ${c.name}`, core.fuzzyState);
}
check("no block: fuzzyState is off", canon(build(null).fuzzyState), canon({ state: "off" }));
// census: every case the uniffi binding skips (its explicit lists, read from its test file) ran here
{
  const src = fs.readFileSync(path.join(__dirname, "../../ffi-uniffi/tests/fuzzy_kat.rs"), "utf8");
  for (const [konst, section] of [["SKIPPED_CASES", "cases"], ["SKIPPED_CONFIG_CASES", "config_cases"]]) {
    const head = `pub const ${konst}: &[&str] = &[`;
    const at = src.indexOf(head);
    if (at < 0) { fail(`census: ${konst} not found in ffi-uniffi/tests/fuzzy_kat.rs`); continue; }
    const body = src.slice(at + head.length, src.indexOf("];", at));
    const ids = [...body.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    check(`census: ${konst} is not empty`, ids.length > 0, true);
    for (const id of ids) check(`census: uniffi-skipped ${section} ${id} ran here`, ran[section].has(id), true);
  }
}
console.log(`fuzzy-kat (wasm/node): ${n} checks, ${process.exitCode ? "FAILED" : "all passed"}`);
