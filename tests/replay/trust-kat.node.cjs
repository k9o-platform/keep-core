// Replays tests/vectors/trust-kat.json through the wasm binding (Node).
//   K9O_WASM_PKG=<dir of a `RUSTFLAGS="--cfg k9o_test_trust_root" wasm-pack --target nodejs` build> node tests/replay/trust-kat.node.cjs
const fs = require("node:fs");
const path = require("node:path");
const pkg = process.env.K9O_WASM_PKG;
if (!pkg) throw new Error("K9O_WASM_PKG is required");
const { KeepCore } = require(path.resolve(pkg, "k9o_keep_core_ffi_wasm.js"));
const v = JSON.parse(fs.readFileSync(path.join(__dirname, "../vectors/trust-kat.json"), "utf8"));

const production = process.env.K9O_EXPECT_PRODUCTION === "1";
if (KeepCore.usesTestTrustRoot() === production) {
  throw new Error(production ? "K9O_EXPECT_PRODUCTION=1 but this build trusts the TEST root" : "this build does not trust the test root; the KAT cannot run (set K9O_EXPECT_PRODUCTION=1 to replay the refusals)");
}

let n = 0;
const fail = (msg) => { console.error("FAIL", msg); process.exitCode = 1; };
const outcome = (fn) => { try { fn(); return "ok"; } catch (e) { return e instanceof Error ? e.message : String(e); } };
const check = (name, got, want) => { n++; if (got !== want) fail(`${name}: got ${got}, want ${want}`); };
const fresh = () => new KeepCore();
const withKeys = () => { const c = fresh(); c.loadKeyManifest(v.keyManifest.jws, v.now); return c; };
const blobOf = (b) => ({
  ruleset_version: b.ruleset_version, rules: b.rules, signing_key_kid: b.signing_key_kid,
  signature: Array.from(Buffer.from(b.signature_b64, "base64")), created_at: b.created_at,
});

if (production) {
  // A shipped build trusts EXACTLY the committed production roots, never a test root, so every key manifest signed
  // by a test root gets the case's `releaseExpect` (`unknown_kid` once the verifier reaches the kid lookup).
  const committed = JSON.parse(fs.readFileSync(path.join(__dirname, "../../roots/production.json"), "utf8")).roots.map((r) => `${r.kid}=${r.spki_sha256}`);
  const embedded = KeepCore.trustRootPins();
  check("prod roots are the committed production set", JSON.stringify(embedded), JSON.stringify(committed));
  for (const r of v.testRoots) check(`prod roots exclude test root ${r.kid}`, embedded.some((p) => p.endsWith(`=${r.spki_sha256}`) || p.startsWith(`${r.kid}=`)), false);
  for (const c of v.keyManifestCases) {
    const got = outcome(() => fresh().loadKeyManifest(c.jws, v.now));
    check(`prod keys ${c.name}`, got, c.releaseExpect);
  }
  for (const c of v.rulesetCases) {
    const core = fresh();
    check(`prod ruleset ${c.name}`, outcome(() => core.loadRulesetSigned(blobOf(c.blob))), c.expect === "malformed" ? "malformed" : "unknown_kid");
    check(`prod ruleset ${c.name} loaded nothing`, core.rulesetVersion === 0n || core.rulesetVersion === 0, true);
  }
  console.log(`trust-kat (wasm/node, production): ${n} refusals checked, ${process.exitCode ? "FAILED" : "all passed"}`);
  process.exit(process.exitCode ? 1 : 0);
}

for (const c of v.keyManifestCases) {
  const core = fresh();
  if (c.preloadJws) core.loadKeyManifest(c.preloadJws, v.now);
  check(`keys ${c.name}`, outcome(() => core.loadKeyManifest(c.jws, v.now)), c.expect);
}
{
  const c = withKeys();
  check("keys sequence", c.keyManifestSequence, v.keyManifest.sequence);
  check("keys kids", JSON.stringify(c.trustedKids()), JSON.stringify(v.keyManifest.trustedKids));
}
for (const c of v.manifestCases) {
  let info;
  check(`manifest ${c.name}`, outcome(() => { info = withKeys().verifyManifest(c.jws, v.now); }), c.expect);
  if (c.expect === "ok") for (const k of Object.keys(c.info)) check(`manifest ${c.name}.${k}`, JSON.stringify(info[k]), JSON.stringify(c.info[k]));
}
for (const c of v.rulesetCases) {
  const core = c.loadKeys ? withKeys() : fresh();
  if (c.preloadUnsigned) core.loadRulesetUnsigned({ ruleset_version: c.preloadUnsigned.ruleset_version, rules: [] });
  if (c.preloadBlob) core.loadRulesetSigned(blobOf(c.preloadBlob));
  check(`ruleset ${c.name} digest`, core.rulesetDigest(blobOf(c.blob)), c.digest);
  let ver;
  check(`ruleset ${c.name}`, outcome(() => { ver = core.loadRulesetSigned(blobOf(c.blob)); }), c.expect);
  if (c.expect === "ok") check(`ruleset ${c.name} version`, Number(ver), c.version);
  check(`ruleset ${c.name} signed floor`, Number(core.signedFloor), c.signedFloor);
  check(`ruleset ${c.name} active is signed`, core.activeRulesetIsSigned, c.activeIsSigned);
  for (const p of c.probes) check(`ruleset ${c.name} probe ${p.text}`, core.inspectInput(p.text, undefined).decision === "deny", p.denied);
  if (c.thenUnsigned) {
    core.loadRulesetUnsigned({ ruleset_version: c.thenUnsigned.ruleset_version, rules: [] });
    check(`ruleset ${c.name} floor after unsigned replace`, Number(core.signedFloor), c.afterUnsigned.signedFloor);
    check(`ruleset ${c.name} provenance after unsigned replace`, core.activeRulesetIsSigned, c.afterUnsigned.activeIsSigned);
    for (const p of c.afterUnsigned.probes) check(`ruleset ${c.name} after unsigned replace, probe ${p.text}`, core.inspectInput(p.text, undefined).decision === "deny", p.denied);
  }
}
console.log(`trust-kat (wasm/node): ${n} checks, ${process.exitCode ? "FAILED" : "all passed"}`);
