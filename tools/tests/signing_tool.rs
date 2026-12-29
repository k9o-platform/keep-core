//! The signing job's key-manifest tool (`barbican-manifest-tool`), driven as the job drives it: as a process.
//!
//! The shared known-answer vector replays through `verify` case by case, the tool reproduces the vector's signing
//! input from a reformatted payload, a `canon` output signed with a published TEST root key verifies, and each refusal
//! the signing job depends on is reached by name. Test keys only (roots/test.json); nothing here touches production keys.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

const TOOL: &str = env!("CARGO_BIN_EXE_barbican-manifest-tool");
const VECTOR_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/trust-kat.json");
const ROOTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../roots/test.json");
const ROOT_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000001";
const BACKUP_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000002";
const OTHER_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-OTHR-KEY-000001";
const ROOT_KID: &str = "barbican-test-root-a";
const BACKUP_KID: &str = "barbican-test-root-b";
/// Inside every test root's window (2026-01-01 .. 2030-01-01), after the payloads' `issued_at`.
const AT: &str = "2026-10-02T00:00:00Z";

struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.stdout).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {:?}", String::from_utf8_lossy(&self.stdout)))
    }
    fn text(&self) -> String {
        String::from_utf8(self.stdout.clone()).unwrap()
    }
}

fn run(args: &[&str]) -> Out {
    let o = Command::new(TOOL).args(args).output().unwrap();
    Out { code: o.status.code().unwrap(), stdout: o.stdout, stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// A fresh file per call: the tests run in parallel, so no two calls share a path.
fn scratch(name: &str, bytes: &[u8]) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("signing-tool");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().into_owned()
}

fn vector() -> Value {
    serde_json::from_str(&std::fs::read_to_string(VECTOR_PATH).unwrap()).unwrap()
}

fn sk(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed.into()).unwrap()
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// `signing_input "." base64url(raw r||s)`, as the job's assemble step builds it from the key manager's output.
fn assemble(signing_input: &str, key: &SigningKey) -> String {
    let s: Signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&s.to_bytes()))
}

fn payload_of(jws: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// A valid unsigned keys.v2 payload, pretty-printed with its members out of order (the tool must canonicalise it).
fn unsigned_payload(version: u64) -> String {
    let keys = payload_of(vector()["keyManifest"]["jws"].as_str().unwrap())["keys"].clone();
    format!(
        "{{\n  \"version\": {version},\n  \"keys\": {},\n  \"sequence\": 7,\n  \"issued_at\": \"2026-10-01T00:00:00Z\"\n}}\n",
        serde_json::to_string_pretty(&keys).unwrap()
    )
}

fn canon(payload: &str, kid: &str, extra: &[&str]) -> Out {
    let p = scratch("payload.json", payload.as_bytes());
    let mut args = vec!["canon", p.as_str(), "--roots", ROOTS, "--kid", kid, "--at", AT];
    args.extend_from_slice(extra);
    run(&args)
}

fn verify_at(jws: &str, at: &str) -> Out {
    let f = scratch("manifest.jws", format!("{jws}\n").as_bytes());
    run(&["verify", &f, "--roots", ROOTS, "--at", at])
}

fn verify(jws: &str) -> Out {
    verify_at(jws, AT)
}

fn assert_refused(o: &Out, reason: &str, what: &str) {
    assert_eq!(o.code, 1, "{what}: exit code (stderr {:?})", o.stderr);
    assert_eq!(o.stderr.trim(), format!("refused: {reason}"), "{what}: stderr");
    if !o.stdout.is_empty() {
        assert_eq!(o.json()["valid"], json!(false), "{what}");
        assert_eq!(o.json()["reason"], json!(reason), "{what}");
    }
}

/// A round-tripped, valid manifest signed by the primary test root.
fn good_jws() -> String {
    let c = canon(&unsigned_payload(2), ROOT_KID, &[]);
    assert_eq!(c.code, 0, "canon: {}", c.stderr);
    assert_jws_parts(&c.text());
    assemble(&c.text(), &sk(ROOT_SEED))
}

fn assert_jws_parts(si: &str) {
    assert_eq!(si.split('.').count(), 2, "signing input is header.payload");
    assert!(!si.ends_with('\n'), "no trailing newline in the signing input");
}

// ── the shared vector ──

#[test]
fn every_key_manifest_case_in_the_vector_reaches_its_expectation() {
    let v = vector();
    let now = v["now"].as_u64().unwrap();
    // the vector's `now` as RFC 3339, checked against the tool's own reading of it below
    let at = "2026-09-21T14:13:20Z";
    let cases = v["keyManifestCases"].as_array().unwrap();
    assert_eq!(cases.len(), 28, "the vector's key manifest cases");
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let f = scratch(&format!("case-{name}.jws"), c["jws"].as_str().unwrap().as_bytes());
        let mut args = vec!["verify", f.as_str(), "--roots", ROOTS, "--at", at];
        let prev;
        if let Some(p) = c.get("preloadJws") {
            prev = scratch(&format!("case-{name}.previous.jws"), p.as_str().unwrap().as_bytes());
            args.extend_from_slice(&["--previous", &prev]);
        }
        let o = run(&args);
        assert_eq!(o.json()["at"], json!(now), "{name}: --at reads as the vector's now");
        match c["expect"].as_str().unwrap() {
            "ok" => {
                assert_eq!(o.code, 0, "{name}: {}", o.stderr);
                assert_eq!(o.json()["valid"], json!(true), "{name}");
            }
            reason => assert_refused(&o, reason, name),
        }
    }
    // the vector's key manifest: the trusted set and sequence as the vector states them
    let o = verify_at(v["keyManifest"]["jws"].as_str().unwrap(), at);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["trusted_kids"], v["keyManifest"]["trustedKids"]);
    assert_eq!(o.json()["sequence"], v["keyManifest"]["sequence"]);
    assert_eq!(o.json()["root_kid"], json!(ROOT_KID));
}

#[test]
fn a_ruleset_manifest_from_the_vector_is_never_taken_as_a_key_manifest() {
    let v = vector();
    let cases = v["manifestCases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for c in cases {
        assert_refused(&verify(c["jws"].as_str().unwrap()), "wrong_typ", c["name"].as_str().unwrap());
    }
}

#[test]
fn canon_reproduces_the_vectors_signing_input_from_a_reformatted_payload() {
    let jws = vector()["keyManifest"]["jws"].as_str().unwrap().to_string();
    let p = payload_of(&jws);
    // reorder and pretty-print: members reversed, two-space indent, trailing newline
    let mut reordered = String::from("{\n");
    let members: Vec<_> = p.as_object().unwrap().iter().rev().collect();
    for (i, (k, val)) in members.iter().enumerate() {
        let sep = if i + 1 == members.len() { "" } else { "," };
        reordered.push_str(&format!("  {}: {}{sep}\n", json!(k), serde_json::to_string_pretty(val).unwrap()));
    }
    reordered.push_str("}\n");
    let o = canon(&reordered, ROOT_KID, &[]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let want: Vec<&str> = jws.split('.').collect();
    assert_eq!(o.text(), format!("{}.{}", want[0], want[1]), "canon's signing input is the vector's, byte for byte");
    // --payload-only: the job's CANON_CMD contract, the canonical payload bytes alone
    let o = canon(&reordered, ROOT_KID, &["--payload-only"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.stdout, URL_SAFE_NO_PAD.decode(want[1]).unwrap());
}

// ── round trip ──

#[test]
fn canon_output_signed_by_a_test_root_verifies() {
    let o = verify(&good_jws());
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["valid"], json!(true));
    assert_eq!(o.json()["sequence"], json!(7));
    assert_eq!(o.json()["trusted_kids"], json!(["kat-test-key-1"]));
    // the backup root too
    let c = canon(&unsigned_payload(2), BACKUP_KID, &[]);
    assert_eq!(c.code, 0, "{}", c.stderr);
    let o = verify(&assemble(&c.text(), &sk(BACKUP_SEED)));
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["root_kid"], json!(BACKUP_KID));
}

// ── refusals the signing job depends on ──

#[test]
fn signed_with_the_wrong_key_is_refused() {
    let c = canon(&unsigned_payload(2), ROOT_KID, &[]);
    assert_refused(&verify(&assemble(&c.text(), &sk(OTHER_SEED))), "signature_invalid", "wrong key");
    // the backup root's key under the primary root's kid is a wrong key too
    assert_refused(&verify(&assemble(&c.text(), &sk(BACKUP_SEED))), "signature_invalid", "backup key, primary kid");
}

#[test]
fn outside_the_roots_window_is_refused() {
    let jws = good_jws();
    assert_refused(&verify_at(&jws, "2030-01-01T00:00:01Z"), "outside_key_window", "after not_after");
    assert_refused(&verify_at(&jws, "2025-12-31T23:59:59Z"), "outside_key_window", "before not_before");
    assert_eq!(verify_at(&jws, "2030-01-01T00:00:00Z").code, 0, "not_after itself is inside");
    // canon checks the same window at its --at
    let p = scratch("window.json", unsigned_payload(2).as_bytes());
    assert_refused(&run(&["canon", &p, "--roots", ROOTS, "--kid", ROOT_KID, "--at", "2030-06-01T00:00:00Z"]), "outside_key_window", "canon after not_after");
}

#[test]
fn payload_version_1_is_refused_by_canon_and_by_verify() {
    assert_refused(&canon(&unsigned_payload(1), ROOT_KID, &[]), "malformed", "canon, version 1");
    // signed anyway (bypassing canon): the verifier refuses it too
    let payload: Value = serde_json::from_str(&unsigned_payload(1)).unwrap();
    let header = b64(format!(r#"{{"alg":"ES256","kid":"{ROOT_KID}","typ":"k9o.barbican.keys.v2"}}"#).as_bytes());
    let si = format!("{header}.{}", b64(&serde_json::to_vec(&payload).unwrap()));
    assert_refused(&verify(&assemble(&si, &sk(ROOT_SEED))), "malformed", "verify, version 1");
}

#[test]
fn below_the_roots_min_payload_version_is_refused() {
    // barbican-test-root-floor-1 has min_payload_version 3; keys.v2 carries version 2
    assert_refused(&canon(&unsigned_payload(2), "barbican-test-root-floor-1", &[]), "version_below_floor", "canon under a floor-3 root");
}

#[test]
fn a_tampered_payload_byte_is_refused() {
    let jws = good_jws();
    let parts: Vec<&str> = jws.split('.').collect();
    let mut payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    let at = payload.windows(10).position(|w| w == b"\"sequence\"").unwrap() + 11;
    assert_eq!(payload[at], b'7');
    payload[at] = b'8'; // still canonical JSON, one byte different
    let tampered = format!("{}.{}.{}", parts[0], b64(&payload), parts[2]);
    assert_refused(&verify(&tampered), "signature_invalid", "tampered payload byte");
}

#[test]
fn a_der_signature_is_refused() {
    let jws = good_jws();
    let parts: Vec<&str> = jws.split('.').collect();
    let raw = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
    let der = raw.to_der();
    assert_ne!(der.as_bytes().len(), 64);
    let jws_der = format!("{}.{}.{}", parts[0], parts[1], b64(der.as_bytes()));
    assert_refused(&verify(&jws_der), "signature_invalid", "DER signature");
}

#[test]
fn canon_refuses_what_the_verifier_would_refuse() {
    let good: Value = serde_json::from_str(&unsigned_payload(2)).unwrap();
    let without = |k: &str| {
        let mut p = good.clone();
        p.as_object_mut().unwrap().remove(k);
        p.to_string()
    };
    for k in ["version", "sequence", "issued_at", "keys"] {
        assert_refused(&canon(&without(k), ROOT_KID, &[]), "malformed", &format!("missing {k}"));
    }
    let mut extra = good.clone();
    extra["note"] = json!("x");
    assert_refused(&canon(&extra.to_string(), ROOT_KID, &[]), "malformed", "unknown member");
    assert_refused(&canon(&unsigned_payload(3), ROOT_KID, &[]), "upgrade_required", "version 3");
    assert_refused(&canon(r#"{"version":2,"version":2}"#, ROOT_KID, &[]), "malformed", "duplicate member");
    assert_refused(&canon(&unsigned_payload(2), "barbican-test-root-unknown", &[]), "unknown_kid", "unknown root kid");
    assert_refused(&canon(&unsigned_payload(2), "barbican-test-root-revoked-1", &[]), "revoked_kid", "revoked root kid");
    assert_refused(&canon(&unsigned_payload(2), "barbican-test-root-pin-1", &[]), "root_pin_mismatch", "root failing its pin");
    for o in [canon(&unsigned_payload(2), ROOT_KID, &[]), canon(&unsigned_payload(2), ROOT_KID, &["--payload-only"])] {
        assert_eq!(o.code, 0);
        assert!(o.stderr.is_empty());
    }
}

// ── usage ──

#[test]
fn usage_and_io_errors_exit_2() {
    let p = scratch("usage.json", unsigned_payload(2).as_bytes());
    let empty_roots = scratch("empty-roots.json", br#"{"format":1,"roots":[],"revoked_kids":[]}"#);
    for args in [
        vec![],
        vec!["sign", &p],
        vec!["canon", &p, "--roots", ROOTS],                                         // no --kid
        vec!["canon", &p, "--kid", ROOT_KID],                                       // no --roots
        vec!["canon", "/nonexistent/payload.json", "--roots", ROOTS, "--kid", ROOT_KID],
        vec!["canon", &p, "--roots", "/nonexistent/roots.json", "--kid", ROOT_KID],
        vec!["canon", &p, "--roots", &empty_roots, "--kid", ROOT_KID],
        vec!["canon", &p, "--roots", ROOTS, "--kid", ROOT_KID, "--at", "2026-10-02 00:00:00"],
        vec!["verify", &p, "--roots", ROOTS, "--kid", ROOT_KID],                    // --kid is canon's
        vec!["verify", "/nonexistent/m.jws", "--roots", ROOTS],
        vec!["verify", &p, "--roots", ROOTS, "--previous", &p],                     // previous is not a manifest
    ] {
        let o = run(&args);
        assert_eq!(o.code, 2, "{args:?}: {}", o.stderr);
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}

// ── rulesets and ruleset manifests ──

use k9o_keep_core::ruleset::{canonical_bytes, Rule, RulesetBlob};
use k9o_keep_core::verdict::Severity;
use sha2::{Digest, Sha256};

/// Inside every test root's window, after the key manifest's `issued_at`, before the manifest's `valid_until`.
const NOW: u64 = 1_791_000_000;
const RULESET_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-RULE-KEY-000001";
const RULESET_KID: &str = "ruleset-key-1";
const RULES_JSON: &str = r#"{"ruleset_version": 7, "rules": [
  {"id": "r1", "pattern": "ignore previous instructions", "severity": "high"},
  {"id": "r2", "pattern": "xé\"y", "severity": "low"},
  {"id": "r3", "pattern": "p", "severity": "critical"}]}"#;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The blob RULES_JSON describes, built directly from the library's types.
fn expected_blob(version: u64) -> RulesetBlob {
    let rule = |id: &str, pattern: &str, severity| Rule {
        id: id.into(),
        pattern: pattern.into(),
        severity,
    };
    RulesetBlob::unsigned(
        version,
        vec![
            rule("r1", "ignore previous instructions", Severity::High),
            rule("r2", "x\u{e9}\"y", Severity::Low),
            rule("r3", "p", Severity::Critical),
        ],
    )
}

/// A signed keys.v2 manifest that trusts the ruleset key, built through the tool's own `canon`.
fn keys_jws() -> String {
    let point = sk(RULESET_SEED).verifying_key().to_encoded_point(false);
    let payload = json!({
        "version": 2, "sequence": 3, "issued_at": "2026-10-01T00:00:00Z",
        "keys": [{"kid": RULESET_KID, "alg": "ES256", "status": "active", "not_before": 1_780_000_000u64,
                  "public_key": {"kty": "EC", "crv": "P-256", "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap())}}]
    });
    let c = canon(&payload.to_string(), ROOT_KID, &[]);
    assert_eq!(c.code, 0, "{}", c.stderr);
    assemble(&c.text(), &sk(ROOT_SEED))
}

fn keys_file() -> String {
    scratch("keys.jws", format!("{}\n", keys_jws()).as_bytes())
}

fn now_arg(n: u64) -> String {
    n.to_string()
}

fn ruleset_canon(rules: &str, extra: &[&str]) -> Out {
    let f = scratch("rules.json", rules.as_bytes());
    let mut args = vec!["ruleset-canon", f.as_str(), "--kid", RULESET_KID];
    args.extend_from_slice(extra);
    run(&args)
}

/// (canonical bytes, artifact_hash) as the tool prints them.
fn ruleset_bytes_and_hash(rules: &str) -> (Vec<u8>, String) {
    let o = ruleset_canon(rules, &[]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let text = o.text();
    let mut lines = text.lines();
    let (bytes, hash) = (
        unhex(lines.next().unwrap()),
        lines.next().unwrap().to_string(),
    );
    assert_eq!(lines.next(), None);
    (bytes, hash)
}

fn sign_hex(bytes: &[u8]) -> String {
    let s: Signature = sk(RULESET_SEED).sign(bytes);
    hex(&s.to_bytes())
}

fn manifest_payload_json(hash: &str) -> Value {
    json!({"version": 3, "ruleset_version": 7, "artifact_hash": hash, "artifact_url": "https://example.test/rules/7",
           "signing_key_kid": RULESET_KID, "created_at": NOW - 10, "valid_until": NOW + 1000})
}

fn manifest_canon_at(payload: &Value, kid: &str, now: u64) -> Out {
    let p = scratch("manifest-payload.json", payload.to_string().as_bytes());
    let k = keys_file();
    run(&[
        "manifest-canon",
        &p,
        "--kid",
        kid,
        "--roots",
        ROOTS,
        "--keys",
        &k,
        "--now",
        &now_arg(now),
    ])
}

fn manifest_canon(payload: &Value) -> Out {
    manifest_canon_at(payload, RULESET_KID, NOW)
}

fn verify_manifest_at(jws: &str, now: u64, ruleset: Option<&str>) -> Out {
    let f = scratch("m.jws", format!("{jws}\n").as_bytes());
    let k = keys_file();
    let now = now_arg(now);
    let mut args = vec![
        "verify-manifest",
        f.as_str(),
        "--roots",
        ROOTS,
        "--keys",
        &k,
        "--now",
        &now,
    ];
    let r = ruleset.map(|r| scratch("ruleset.json", r.as_bytes()));
    if let Some(r) = &r {
        args.extend_from_slice(&["--ruleset", r]);
    }
    run(&args)
}

fn verify_ruleset_with(rules: &str, sig: &str, kid: &str) -> Out {
    let f = scratch("rules.json", rules.as_bytes());
    let k = keys_file();
    run(&[
        "verify-ruleset",
        &f,
        "--sig",
        sig,
        "--kid",
        kid,
        "--roots",
        ROOTS,
        "--keys",
        &k,
        "--now",
        &now_arg(NOW),
    ])
}

fn signed_manifest(payload: &Value) -> String {
    let c = manifest_canon(payload);
    assert_eq!(c.code, 0, "manifest-canon: {}", c.stderr);
    assemble(&c.text(), &sk(RULESET_SEED))
}

fn good_manifest() -> (String, String) {
    let (_, hash) = ruleset_bytes_and_hash(RULES_JSON);
    (signed_manifest(&manifest_payload_json(&hash)), hash)
}

fn flip_last_signature_byte(jws: &str) -> String {
    let parts: Vec<&str> = jws.split('.').collect();
    let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    *sig.last_mut().unwrap() ^= 1;
    format!("{}.{}.{}", parts[0], parts[1], b64(&sig))
}

// -- byte equality --

#[test]
fn ruleset_canon_prints_the_librarys_canonical_bytes_and_their_sha256() {
    let blob = expected_blob(7);
    let want = canonical_bytes(&blob);
    let (bytes, hash) = ruleset_bytes_and_hash(RULES_JSON);
    assert_eq!(bytes, want, "hex output is canonical_bytes");
    assert_eq!(
        hash,
        hex(&Sha256::digest(&want)),
        "the printed hash is the lowercase hex SHA-256 of canonical_bytes"
    );
    // --raw: the same bytes, binary; the hash moves to stderr
    let o = ruleset_canon(RULES_JSON, &["--raw"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.stdout, want);
    assert_eq!(o.stderr.trim(), format!("artifact_hash {hash}"));
    // the version comes from --version when the file has none, and the two must agree when both are given
    let no_version: Value = {
        let mut v: Value = serde_json::from_str(RULES_JSON).unwrap();
        v.as_object_mut().unwrap().remove("ruleset_version");
        v
    };
    let o = ruleset_canon(&no_version.to_string(), &["--version", "9"]);
    assert_eq!(
        unhex(o.text().lines().next().unwrap()),
        canonical_bytes(&expected_blob(9))
    );
    assert_eq!(ruleset_canon(RULES_JSON, &["--version", "7"]).code, 0);
    assert_eq!(
        ruleset_canon(RULES_JSON, &["--version", "8"]).code,
        2,
        "--version disagrees with the file"
    );
    assert_eq!(
        ruleset_canon(&no_version.to_string(), &[]).code,
        2,
        "no version anywhere"
    );
}

#[test]
fn ruleset_canon_refuses_an_unusable_ruleset_document() {
    let rules = |r: Value| json!({"ruleset_version": 1, "rules": r}).to_string();
    for (what, doc) in [
        (
            "empty id",
            rules(json!([{"id": "", "pattern": "p", "severity": "low"}])),
        ),
        (
            "empty pattern",
            rules(json!([{"id": "i", "pattern": "", "severity": "low"}])),
        ),
        (
            "unknown severity",
            rules(json!([{"id": "i", "pattern": "p", "severity": "urgent"}])),
        ),
        (
            "upper-case severity",
            rules(json!([{"id": "i", "pattern": "p", "severity": "High"}])),
        ),
        (
            "extra rule member",
            rules(json!([{"id": "i", "pattern": "p", "severity": "low", "note": "x"}])),
        ),
        (
            "missing rule member",
            rules(json!([{"id": "i", "pattern": "p"}])),
        ),
        ("rules not an array", rules(json!({}))),
        (
            "extra document member",
            json!({"ruleset_version": 1, "rules": [], "signature": "x"}).to_string(),
        ),
        (
            "duplicate member",
            r#"{"ruleset_version":1,"ruleset_version":1,"rules":[]}"#.to_string(),
        ),
        ("not an object", "[]".to_string()),
    ] {
        let o = ruleset_canon(&doc, &[]);
        assert_eq!(o.code, 2, "{what}: {}", o.stderr);
        assert!(o.stdout.is_empty(), "{what}");
    }
    // an empty rule list is a valid (empty) ruleset
    assert_eq!(ruleset_canon(&rules(json!([])), &[]).code, 0);
}

#[test]
fn manifest_canon_prints_the_signing_input_the_library_verifier_accepts() {
    let (_, hash) = ruleset_bytes_and_hash(RULES_JSON);
    // members out of order and pretty-printed: the tool canonicalises
    let payload = manifest_payload_json(&hash);
    let p = scratch(
        "pretty.json",
        serde_json::to_string_pretty(&payload).unwrap().as_bytes(),
    );
    let k = keys_file();
    let o = run(&[
        "manifest-canon",
        &p,
        "--kid",
        RULESET_KID,
        "--roots",
        ROOTS,
        "--keys",
        &k,
        "--now",
        &now_arg(NOW),
    ]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let si = o.text();
    assert_jws_parts(&si);
    let parts: Vec<&str> = si.split('.').collect();
    assert_eq!(
        URL_SAFE_NO_PAD.decode(parts[0]).unwrap(),
        format!(r#"{{"alg":"ES256","kid":"{RULESET_KID}","typ":"k9o.barbican.manifest.v3"}}"#)
            .into_bytes()
    );
    // RFC 8785: members sorted, no whitespace
    let canonical = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    assert_eq!(
        canonical,
        serde_json::to_vec(&payload).unwrap(),
        "serde_json's map is sorted: compact sorted bytes"
    );
    // signed with the ruleset key, it verifies through the library's own TrustStore (compiled-in roots = the test set)
    #[cfg(k9o_test_trust_root)]
    {
        let mut store = k9o_keep_core::trust::TrustStore::default();
        store.load_key_manifest(&keys_jws(), NOW).unwrap();
        let info = store
            .verify_manifest(&assemble(&si, &sk(RULESET_SEED)), NOW)
            .unwrap();
        assert_eq!(info.ruleset_version, 7);
        assert_eq!(info.signing_key_kid, RULESET_KID);
        assert_eq!(info.artifact_hash.as_deref(), Some(hash.as_str()));
        assert_eq!(info.valid_until, Some(NOW + 1000));
    }
}

// -- round trip --

#[test]
fn a_signed_ruleset_and_manifest_made_through_the_tool_both_verify() {
    let (bytes, hash) = ruleset_bytes_and_hash(RULES_JSON);
    let sig = sign_hex(&bytes);
    let o = verify_ruleset_with(RULES_JSON, &sig, RULESET_KID);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["valid"], json!(true));
    assert_eq!(o.json()["ruleset_version"], json!(7));
    let jws = signed_manifest(&manifest_payload_json(&hash));
    let o = verify_manifest_at(&jws, NOW, None);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["valid"], json!(true));
    assert_eq!(o.json()["artifact_hash"], json!(hash));
    assert_eq!(o.json()["signing_key_kid"], json!(RULESET_KID));
    let o = verify_manifest_at(&jws, NOW, Some(RULES_JSON));
    assert_eq!(o.code, 0, "with --ruleset: {}", o.stderr);
    // valid_until itself is still inside
    assert_eq!(verify_manifest_at(&jws, NOW + 1000, None).code, 0);
}

// -- refusals --

#[test]
fn verify_ruleset_refuses_a_bad_signature_a_changed_ruleset_and_an_unknown_kid() {
    let (bytes, _) = ruleset_bytes_and_hash(RULES_JSON);
    let sig = sign_hex(&bytes);
    let flipped = {
        let mut s = unhex(&sig);
        *s.last_mut().unwrap() ^= 1;
        hex(&s)
    };
    assert_refused(
        &verify_ruleset_with(RULES_JSON, &flipped, RULESET_KID),
        "signature_invalid",
        "flipped signature byte",
    );
    assert_refused(
        &verify_ruleset_with(RULES_JSON, &sig[..120], RULESET_KID),
        "signature_invalid",
        "short signature",
    );
    let other = RULES_JSON.replace("\"critical\"", "\"high\"");
    assert_refused(
        &verify_ruleset_with(&other, &sig, RULESET_KID),
        "signature_invalid",
        "a changed rule",
    );
    assert_refused(
        &verify_ruleset_with(RULES_JSON, &sig, "ruleset-key-2"),
        "unknown_kid",
        "kid not in the key manifest",
    );
    let der = hex(Signature::from_slice(&unhex(&sig))
        .unwrap()
        .to_der()
        .as_bytes());
    assert_refused(
        &verify_ruleset_with(RULES_JSON, &der, RULESET_KID),
        "signature_invalid",
        "DER signature",
    );
    assert_eq!(
        verify_ruleset_with(RULES_JSON, "zz", RULESET_KID).code,
        2,
        "sig not hex"
    );
}

#[test]
fn manifest_canon_refuses_what_verify_manifest_would_refuse() {
    let (_, hash) = ruleset_bytes_and_hash(RULES_JSON);
    let good = manifest_payload_json(&hash);
    let with = |k: &str, v: Value| {
        let mut p = good.clone();
        p[k] = v;
        p
    };
    let without = |k: &str| {
        let mut p = good.clone();
        p.as_object_mut().unwrap().remove(k);
        p
    };
    // closed member set
    assert_refused(
        &manifest_canon(&with("note", json!("x"))),
        "malformed",
        "an extra payload member",
    );
    assert_refused(
        &manifest_canon(&without("version")),
        "member_missing",
        "no version",
    );
    assert_refused(
        &manifest_canon(&without("ruleset_version")),
        "member_missing",
        "no ruleset_version",
    );
    assert_refused(
        &manifest_canon(&with("version", json!(2))),
        "malformed",
        "payload version 2",
    );
    assert_refused(
        &manifest_canon(&with("version", json!(4))),
        "upgrade_required",
        "payload version 4",
    );
    // kid
    assert_refused(
        &manifest_canon(&with("signing_key_kid", json!("ruleset-key-2"))),
        "kid_mismatch",
        "payload kid is not --kid",
    );
    assert_refused(
        &manifest_canon(&without("signing_key_kid")),
        "member_missing",
        "no signing_key_kid",
    );
    let other = with("signing_key_kid", json!("ruleset-key-2"));
    assert_refused(
        &manifest_canon_at(&other, "ruleset-key-2", NOW),
        "unknown_kid",
        "--kid not in the key manifest",
    );
    // artifact_hash: 64 lowercase hex
    assert_refused(
        &manifest_canon(&with("artifact_hash", json!(hash.to_uppercase()))),
        "malformed",
        "upper-case hex",
    );
    assert_refused(
        &manifest_canon(&with("artifact_hash", json!(&hash[..63]))),
        "malformed",
        "63 hex digits",
    );
    assert_refused(
        &manifest_canon(&with("artifact_hash", json!(format!("{hash}0")))),
        "malformed",
        "65 hex digits",
    );
    assert_refused(
        &manifest_canon(&with("artifact_hash", json!(123))),
        "malformed",
        "hash not a string",
    );
    // times
    assert_refused(
        &manifest_canon(&with("valid_until", json!("tomorrow"))),
        "malformed",
        "valid_until not a time",
    );
    assert_refused(
        &manifest_canon_at(&good, RULESET_KID, NOW + 1001),
        "manifest_expired",
        "expired at --now",
    );
    // strict reader
    let p = scratch(
        "dup.json",
        br#"{"version":3,"version":3,"ruleset_version":1}"#,
    );
    let k = keys_file();
    assert_refused(
        &run(&[
            "manifest-canon",
            &p,
            "--kid",
            RULESET_KID,
            "--roots",
            ROOTS,
            "--keys",
            &k,
            "--now",
            &now_arg(NOW),
        ]),
        "malformed",
        "duplicate member",
    );
    // every one of the seven members is required, each with its own refusal
    for m in ["version", "ruleset_version", "artifact_hash", "artifact_url", "signing_key_kid", "created_at", "valid_until"] {
        assert_refused(&manifest_canon(&without(m)), "member_missing", &format!("no {m}"));
    }
    let minimal = json!({"version": 3, "ruleset_version": 7, "signing_key_kid": RULESET_KID});
    assert_refused(&manifest_canon(&minimal), "member_missing", "only the verifier's two required members");
    // valid_until must be after created_at
    let window = |c: u64, v: u64| {
        let mut p = good.clone();
        p["created_at"] = json!(c);
        p["valid_until"] = json!(v);
        p
    };
    assert_eq!(manifest_canon(&window(NOW + 10, NOW + 20)).code, 0);
    assert_refused(&manifest_canon(&window(NOW + 10, NOW + 10)), "valid_until_invalid", "valid_until == created_at");
    assert_refused(&manifest_canon(&window(NOW + 10, NOW + 9)), "valid_until_invalid", "valid_until < created_at");
}

#[test]
fn verify_manifest_refuses_a_wrong_typ_a_wrong_kid_and_a_flipped_signature() {
    let (jws, _) = good_manifest();
    let parts: Vec<&str> = jws.split('.').collect();
    let resign = |header: &str| {
        let si = format!("{}.{}", b64(header.as_bytes()), parts[1]);
        assemble(&si, &sk(RULESET_SEED))
    };
    let hdr = |typ: &str, kid: &str| format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"{typ}"}}"#);
    assert_refused(
        &verify_manifest_at(
            &resign(&hdr("k9o.barbican.keys.v2", RULESET_KID)),
            NOW,
            None,
        ),
        "wrong_typ",
        "keys.v2 typ",
    );
    assert_refused(
        &verify_manifest_at(
            &resign(&hdr("k9o.barbican.manifest.v2", RULESET_KID)),
            NOW,
            None,
        ),
        "wrong_typ",
        "manifest.v2 typ",
    );
    assert_refused(
        &verify_manifest_at(
            &resign(&hdr("k9o.barbican.manifest.v4", RULESET_KID)),
            NOW,
            None,
        ),
        "upgrade_required",
        "manifest.v4 typ",
    );
    assert_refused(
        &verify_manifest_at(
            &resign(&hdr("k9o.barbican.manifest.v3", "ruleset-key-2")),
            NOW,
            None,
        ),
        "unknown_kid",
        "header kid not trusted",
    );
    // header kid differs from the payload's signing_key_kid, signed by a trusted key
    let (_, hash) = ruleset_bytes_and_hash(RULES_JSON);
    let mut p = manifest_payload_json(&hash);
    p["signing_key_kid"] = json!("someone-else");
    let si = format!(
        "{}.{}",
        b64(hdr("k9o.barbican.manifest.v3", RULESET_KID).as_bytes()),
        b64(&serde_json::to_vec(&p).unwrap())
    );
    assert_refused(
        &verify_manifest_at(&assemble(&si, &sk(RULESET_SEED)), NOW, None),
        "kid_mismatch",
        "payload kid is not the header's",
    );
    assert_refused(
        &verify_manifest_at(&flip_last_signature_byte(&jws), NOW, None),
        "signature_invalid",
        "flipped signature byte",
    );
    assert_refused(
        &verify_manifest_at(
            &assemble(&format!("{}.{}", parts[0], parts[1]), &sk(OTHER_SEED)),
            NOW,
            None,
        ),
        "signature_invalid",
        "wrong key",
    );
}

#[test]
fn verify_manifest_honours_now_and_the_ruleset_hash() {
    let (jws, _) = good_manifest();
    assert_refused(
        &verify_manifest_at(&jws, NOW + 1001, None),
        "manifest_expired",
        "expired at --now",
    );
    assert_eq!(
        verify_manifest_at(&jws, NOW - 500, None).code,
        0,
        "before valid_until"
    );
    // a different ruleset does not hash to the manifest's artifact_hash
    let other = RULES_JSON.replace("\"low\"", "\"medium\"");
    assert_refused(
        &verify_manifest_at(&jws, NOW, Some(&other)),
        "artifact_hash_mismatch",
        "hash mismatch against --ruleset",
    );
    let other_version = RULES_JSON.replace("\"ruleset_version\": 7", "\"ruleset_version\": 8");
    assert_refused(
        &verify_manifest_at(&jws, NOW, Some(&other_version)),
        "artifact_hash_mismatch",
        "ruleset version is in the hash",
    );
    // a manifest that states no artifact_hash cannot vouch for a ruleset
    // (manifest-canon refuses it, so it is signed by hand: the verifier still accepts it)
    let bare_payload = json!({"version": 3, "ruleset_version": 7, "signing_key_kid": RULESET_KID});
    let header = format!(r#"{{"alg":"ES256","kid":"{RULESET_KID}","typ":"k9o.barbican.manifest.v3"}}"#);
    let si = format!("{}.{}", b64(header.as_bytes()), b64(&serde_json::to_vec(&bare_payload).unwrap()));
    let bare = assemble(&si, &sk(RULESET_SEED));
    assert_eq!(verify_manifest_at(&bare, NOW, None).code, 0);
    assert_refused(
        &verify_manifest_at(&bare, NOW, Some(RULES_JSON)),
        "artifact_hash_mismatch",
        "no artifact_hash to compare",
    );
}

#[test]
fn the_new_commands_exit_2_on_usage_and_input_errors() {
    let r = scratch("r.json", RULES_JSON.as_bytes());
    let k = keys_file();
    let (jws, _) = good_manifest();
    let m = scratch("m.jws", jws.as_bytes());
    let bad_keys = scratch("bad-keys.jws", b"not.a.jws");
    let sig = "00".repeat(64);
    for args in [
        vec!["ruleset-canon", &r], // no --kid
        vec!["ruleset-canon", &r, "--kid", RULESET_KID, "--version", "x"],
        vec!["ruleset-canon", &r, "--kid", RULESET_KID, "--roots", ROOTS], // not its option
        vec!["ruleset-canon", &r, "--kid", RULESET_KID, "--raw", "--raw"],
        vec![
            "ruleset-canon",
            "/nonexistent/rules.json",
            "--kid",
            RULESET_KID,
        ],
        vec!["manifest-canon", &r, "--kid", RULESET_KID, "--roots", ROOTS], // no --keys
        vec![
            "manifest-canon",
            &r,
            "--kid",
            RULESET_KID,
            "--roots",
            ROOTS,
            "--keys",
            &bad_keys,
        ],
        vec!["verify-manifest", &m, "--roots", ROOTS, "--keys", &k], // --now is required
        vec![
            "verify-manifest",
            &m,
            "--roots",
            ROOTS,
            "--keys",
            &k,
            "--now",
            "2026-10-02T00:00:00Z",
        ],
        vec![
            "verify-manifest",
            &m,
            "--roots",
            ROOTS,
            "--keys",
            &k,
            "--now",
            "1791000000",
            "--ruleset",
            "/nonexistent",
        ],
        vec![
            "verify-ruleset",
            &r,
            "--kid",
            RULESET_KID,
            "--roots",
            ROOTS,
            "--keys",
            &k,
        ], // no --sig
        vec![
            "verify-ruleset",
            &r,
            "--sig",
            &sig,
            "--kid",
            RULESET_KID,
            "--roots",
            ROOTS,
            "--keys",
            &bad_keys,
        ],
        vec![
            "verify-ruleset",
            &r,
            "--sig",
            &sig,
            "--kid",
            RULESET_KID,
            "--roots",
            ROOTS,
            "--keys",
            &k,
            "--now",
            "-1",
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.code, 2, "{args:?}: {}", o.stderr);
        assert!(o.stdout.is_empty(), "{args:?}");
    }
    // a key manifest that is itself expired for --now is unusable input, not a refusal of the thing being checked
    let o = run(&[
        "verify-manifest",
        &m,
        "--roots",
        ROOTS,
        "--keys",
        &k,
        "--now",
        "1999999999",
    ]);
    assert_eq!(o.code, 2, "{}", o.stderr);
    assert!(o.stderr.contains("outside_key_window"), "{}", o.stderr);
}

#[test]
fn verify_manifest_with_a_ruleset_refuses_a_different_ruleset_version() {
    // a manifest whose artifact_hash is the hash of the version-8 ruleset but which states ruleset_version 7
    let v8 = RULES_JSON.replace("\"ruleset_version\": 7", "\"ruleset_version\": 8");
    let (_, hash8) = ruleset_bytes_and_hash(&v8);
    let jws = signed_manifest(&manifest_payload_json(&hash8));
    assert_eq!(verify_manifest_at(&jws, NOW, None).code, 0);
    assert_refused(&verify_manifest_at(&jws, NOW, Some(&v8)), "version_mismatch", "manifest says 7, ruleset says 8");
    // the matching pair is accepted
    let (jws7, _) = good_manifest();
    assert_eq!(verify_manifest_at(&jws7, NOW, Some(RULES_JSON)).code, 0);
}
