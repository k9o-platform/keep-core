//! The shared trust known-answer vector: `tests/vectors/trust-kat.json`.
//!
//! Every binding (wasm/Node, uniffi/Python, uniffi/Ruby, ...) replays the SAME file and must reach the same
//! verdicts. ES256 signatures here are RFC 6979 deterministic and every key derives from a published seed, so the
//! file is reproducible byte for byte: this test regenerates it and fails on drift (`UPDATE_TRUST_KAT=1` rewrites
//! it). It then replays the file through the core itself, so the file's `expect` fields are checked here too.
//!
//! The keys are PUBLIC test keys. A build that accepts this file trusts the test root set (`uses_test_trust_root()`).
#![cfg(k9o_test_trust_root)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use k9o_keep_core::ruleset::{canonical_bytes, Rule, RulesetBlob};
use k9o_keep_core::trust::{KEYS_JWS_TYP, MANIFEST_JWS_TYP};
use k9o_keep_core::verdict::Severity;
use k9o_keep_core::{Config, GuardCore};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};
use sha2::Digest;

const ROOT_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000001";
const BACKUP_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000002";
const REVOKED_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000003";
const EXPIRED_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000004";
const RULESET_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-TEST-KEY-000001";
const OTHER_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-OTHR-KEY-000001";
const PIN_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000006";
const ROOT_KID: &str = "barbican-test-root-a";
const BACKUP_KID: &str = "barbican-test-root-b";
const REVOKED_KID: &str = "barbican-test-root-revoked-1";
const EXPIRED_KID: &str = "barbican-test-root-expired-1";
const PIN_KID: &str = "barbican-test-root-pin-1";
const KID: &str = "kat-test-key-1";
const NOW: u64 = 1_790_000_000;
/// The P-256 group order n, big-endian.
const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7,
    0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const VECTOR_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/trust-kat.json");
const ROOTS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/roots/test.json");

fn sk(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed.into()).unwrap()
}
fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
fn raw_sig(key: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let s: Signature = key.sign(msg);
    s.to_bytes().to_vec()
}
/// `s` replaced by `n - s`: the other valid signature, as an un-normalised key manager may return it.
fn flip_s(sig: &[u8]) -> Vec<u8> {
    let (r, s) = Signature::from_slice(sig).unwrap().split_scalars();
    Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap().to_bytes().to_vec()
}
fn der(sig: &[u8]) -> Vec<u8> {
    Signature::from_slice(sig).unwrap().to_der().as_bytes().to_vec()
}
/// A compact JWS over exactly `payload` (no re-serialisation).
fn jws_bytes(header: &Value, payload: &str, key: &SigningKey) -> String {
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(payload.as_bytes()));
    format!("{input}.{}", b64(&raw_sig(key, input.as_bytes())))
}
/// Canonical (serde_json sorts members, compact = RFC 8785 for these documents).
fn jws(header: Value, payload: Value, key: &SigningKey) -> String {
    jws_bytes(&header, &serde_json::to_string(&payload).unwrap(), key)
}
fn with_sig(jws: &str, f: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let (input, sig) = jws.rsplit_once('.').unwrap();
    format!("{input}.{}", b64(&f(&URL_SAFE_NO_PAD.decode(sig).unwrap())))
}
fn hdr(typ: &str, kid: &str) -> Value {
    json!({"alg": "ES256", "typ": typ, "kid": kid})
}
fn key_entry(kid: &str, key: &SigningKey) -> Value {
    let p = key.verifying_key().to_encoded_point(false);
    json!({
        "kid": kid, "alg": "ES256", "status": "active", "not_before": "2026-01-01T00:00:00Z",
        "public_key": { "kty": "EC", "crv": "P-256", "x": b64(p.x().unwrap()), "y": b64(p.y().unwrap()) },
    })
}
fn keys_payload(sequence: u64, keys: Vec<Value>) -> Value {
    json!({"version": 2, "sequence": sequence, "issued_at": "2026-10-01T00:00:00Z", "keys": keys})
}
fn keys_jws(sequence: u64, signer: &SigningKey, kid: &str, typ: &str, keys: Vec<Value>) -> String {
    jws(hdr(typ, kid), keys_payload(sequence, keys), signer)
}
fn rules() -> Vec<Rule> {
    vec![
        Rule { id: "sql_injection".into(), pattern: "DROP TABLE".into(), severity: Severity::Critical },
        Rule { id: "pii_leak".into(), pattern: "ssn".into(), severity: Severity::Medium },
    ]
}
fn sev(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}
fn signed(version: u64, rules: Vec<Rule>, kid: &str, key: &SigningKey) -> RulesetBlob {
    let mut b = RulesetBlob { ruleset_version: version, rules, signing_key_kid: kid.into(), signature: vec![], created_at: 0 };
    b.signature = raw_sig(key, &canonical_bytes(&b));
    b
}
fn blob_json(b: &RulesetBlob) -> Value {
    json!({
        "ruleset_version": b.ruleset_version,
        "rules": b.rules.iter().map(|r| json!({"id": r.id, "pattern": r.pattern, "severity": sev(r.severity)})).collect::<Vec<_>>(),
        "signing_key_kid": b.signing_key_kid,
        "signature_b64": STANDARD.encode(&b.signature),
        "created_at": b.created_at,
    })
}
fn manifest_payload() -> Value {
    json!({
        "version": 3, "ruleset_version": 42, "artifact_hash": "a".repeat(64), "artifact_url": "https://api.k9o.io/barbican/ruleset/42",
        "signing_key_kid": KID, "created_at": "2026-10-04T00:00:00Z", "valid_until": "2026-10-12T00:00:00Z",
    })
}
fn manifest_jws(kid: &str, key: &SigningKey, over: Value) -> String {
    let mut payload = manifest_payload();
    for (k, v) in over.as_object().unwrap() {
        payload[k] = v.clone();
    }
    jws(hdr(MANIFEST_JWS_TYP, kid), payload, key)
}
fn mutate_sig(b: &RulesetBlob, f: impl Fn(&[u8]) -> Vec<u8>) -> RulesetBlob {
    let mut b = b.clone();
    b.signature = f(&b.signature);
    b
}

fn build() -> Value {
    let root = sk(ROOT_SEED);
    let rk = sk(RULESET_SEED);
    let good_keys = keys_jws(1, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]);
    let canon_keys = serde_json::to_string(&keys_payload(1, vec![key_entry(KID, &rk)])).unwrap();
    let extra_header = jws(json!({"alg": "ES256", "typ": KEYS_JWS_TYP, "kid": ROOT_KID, "jwk": {"kty": "EC"}}), keys_payload(1, vec![key_entry(KID, &rk)]), &root);
    let mut unknown_member = keys_payload(1, vec![key_entry(KID, &rk)]);
    unknown_member["note"] = json!("x");
    let mut v3_payload = keys_payload(1, vec![key_entry(KID, &rk)]);
    v3_payload["version"] = json!(3);

    let tampered = |v: u64| {
        let mut b = signed(v, rules(), KID, &rk);
        b.rules[0].pattern = "DROP DATABASE".into();
        b
    };
    let s_is_n = |v: u64| mutate_sig(&signed(v, rules(), KID, &rk), |s| [&s[..32], &N_BE[..]].concat());
    let short_sig = mutate_sig(&signed(42, rules(), KID, &rk), |s| s[..63].to_vec());
    let der_sig = mutate_sig(&signed(42, rules(), KID, &rk), der);
    let high_s = mutate_sig(&signed(42, rules(), KID, &rk), flip_s);
    let good42 = || blob_json(&signed(42, rules(), KID, &rk));
    let empty_rule = signed(42, vec![Rule { id: "x".into(), pattern: String::new(), severity: Severity::Low }], KID, &rk);

    let roots: Value = serde_json::from_str(&std::fs::read_to_string(ROOTS_PATH).unwrap()).unwrap();
    let mut v = json!({
        "format": 3,
        "note": "PUBLIC test keys. Replay with a build that trusts the test root set; every `expect` is `ok` or a closed reason token.",
        "now": NOW,
        // every test root, for the release-artifact scan that proves none of them ships
        "testRoots": roots["roots"].as_array().unwrap().iter().map(|r| json!({"kid": r["kid"], "x": r["x"], "y": r["y"], "spki_sha256": r["spki_sha256"]})).collect::<Vec<_>>(),
        "keyManifest": { "jws": good_keys, "sequence": 1, "trustedKids": [KID] },
        // each case runs on a FRESH core; `preloadJws` is loaded first when present
        "keyManifestCases": [
            { "name": "valid_root_signed", "jws": good_keys, "expect": "ok" },
            { "name": "valid_backup_root_signed", "jws": keys_jws(1, &sk(BACKUP_SEED), BACKUP_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "ok" },
            { "name": "high_s_as_the_key_manager_may_return_it", "jws": with_sig(&good_keys, flip_s), "expect": "ok" },
            { "name": "signed_by_ruleset_key_not_root", "jws": keys_jws(1, &rk, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "signature_invalid" },
            { "name": "signed_by_other_key", "jws": keys_jws(1, &sk(OTHER_SEED), ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "signature_invalid" },
            { "name": "unknown_root_kid", "jws": keys_jws(1, &root, "k9o-barbican-root-v1", KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "unknown_kid" },
            { "name": "revoked_root_kid", "jws": keys_jws(1, &sk(REVOKED_SEED), REVOKED_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "revoked_kid" },
            { "name": "revoked_root_kid_with_another_key", "jws": keys_jws(1, &sk(BACKUP_SEED), REVOKED_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "revoked_kid" },
            { "name": "known_root_kid_whose_key_fails_its_spki_pin", "jws": keys_jws(1, &sk(PIN_SEED), PIN_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "root_pin_mismatch" },
            { "name": "ruleset_kid_reused_for_another_key", "preloadJws": keys_jws(1, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]),
              "jws": keys_jws(2, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &sk(OTHER_SEED))]), "expect": "key_conflict" },
            { "name": "expired_root", "jws": keys_jws(1, &sk(EXPIRED_SEED), EXPIRED_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "outside_key_window" },
            { "name": "header_alg_eddsa", "jws": jws(json!({"alg": "EdDSA", "typ": KEYS_JWS_TYP, "kid": ROOT_KID}), keys_payload(1, vec![key_entry(KID, &rk)]), &root), "expect": "bad_algorithm" },
            { "name": "header_alg_none", "jws": jws(json!({"alg": "none", "typ": KEYS_JWS_TYP, "kid": ROOT_KID}), keys_payload(1, vec![key_entry(KID, &rk)]), &root), "expect": "bad_algorithm" },
            { "name": "extra_header_member_jwk", "jws": extra_header, "expect": "header_member_refused" },
            { "name": "der_signature", "jws": with_sig(&good_keys, der), "expect": "signature_invalid" },
            { "name": "s_not_below_n", "jws": with_sig(&good_keys, |s| [&s[..32], &N_BE[..]].concat()), "expect": "signature_non_canonical" },
            { "name": "non_canonical_payload_bytes", "jws": jws_bytes(&hdr(KEYS_JWS_TYP, ROOT_KID), &canon_keys.replacen(",", ", ", 1), &root), "expect": "payload_not_canonical" },
            { "name": "duplicate_payload_member", "jws": jws_bytes(&hdr(KEYS_JWS_TYP, ROOT_KID), &canon_keys.replacen("\"sequence\":1", "\"sequence\":1,\"sequence\":9", 1), &root), "expect": "malformed" },
            { "name": "unknown_payload_member", "jws": jws(hdr(KEYS_JWS_TYP, ROOT_KID), unknown_member, &root), "expect": "malformed" },
            { "name": "previous_typ_keys_v1", "jws": keys_jws(1, &root, ROOT_KID, "k9o.barbican.keys.v1", vec![key_entry(KID, &rk)]), "expect": "wrong_typ" },
            { "name": "newer_typ_keys_v3", "jws": keys_jws(1, &root, ROOT_KID, "k9o.barbican.keys.v3", vec![key_entry(KID, &rk)]), "expect": "upgrade_required" },
            { "name": "newer_payload_version", "jws": jws(hdr(KEYS_JWS_TYP, ROOT_KID), v3_payload, &root), "expect": "upgrade_required" },
            { "name": "manifest_typ_where_keys_expected", "jws": keys_jws(1, &root, ROOT_KID, MANIFEST_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "wrong_typ" },
            { "name": "sequence_going_down", "preloadJws": keys_jws(5, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]),
              "jws": keys_jws(4, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "sequence_rollback" },
            { "name": "equal_sequence_other_contents", "preloadJws": keys_jws(5, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]),
              "jws": keys_jws(5, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk), key_entry("kat-test-key-2", &sk(OTHER_SEED))]), "expect": "sequence_conflict" },
            { "name": "equal_sequence_same_payload_bytes_other_root", "preloadJws": keys_jws(5, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]),
              "jws": keys_jws(5, &sk(BACKUP_SEED), BACKUP_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk)]), "expect": "ok" },
            { "name": "not_a_jws", "jws": "a.b", "expect": "malformed" },
            { "name": "off_curve_key_listed", "jws": keys_jws(1, &root, ROOT_KID, KEYS_JWS_TYP, vec![key_entry(KID, &rk), {
                let mut e = key_entry("weak-key", &rk);
                e["public_key"]["y"] = json!(b64(&[0u8; 32]));
                e
            }]), "expect": "malformed" },
        ],
        // each case runs on a fresh core with `keyManifest` loaded, and is verified at `now`
        "manifestCases": [
            { "name": "valid", "jws": manifest_jws(KID, &rk, json!({})), "expect": "ok",
              "info": { "ruleset_version": 42, "signing_key_kid": KID, "artifact_hash": "a".repeat(64),
                        "artifact_url": "https://api.k9o.io/barbican/ruleset/42", "valid_until": 1_791_763_200u64 } },
            { "name": "signed_by_other_key_under_trusted_kid", "jws": manifest_jws(KID, &sk(OTHER_SEED), json!({})), "expect": "signature_invalid" },
            { "name": "unknown_kid", "jws": manifest_jws("nope", &rk, json!({"signing_key_kid": "nope"})), "expect": "unknown_kid" },
            { "name": "payload_kid_differs_from_header_kid", "jws": manifest_jws(KID, &rk, json!({"signing_key_kid": "other"})), "expect": "kid_mismatch" },
            { "name": "bad_artifact_hash", "jws": manifest_jws(KID, &rk, json!({"artifact_hash": "ab"})), "expect": "malformed" },
            { "name": "previous_typ_manifest_v2", "jws": jws(hdr("k9o.barbican.manifest.v2", KID), manifest_payload(), &rk), "expect": "wrong_typ" },
            { "name": "camel_case_member", "jws": manifest_jws(KID, &rk, json!({"rulesetVersion": 42})), "expect": "malformed" },
            { "name": "header_alg_eddsa", "jws": jws(json!({"alg": "EdDSA", "typ": MANIFEST_JWS_TYP, "kid": KID}), manifest_payload(), &rk), "expect": "bad_algorithm" },
            { "name": "der_signature", "jws": with_sig(&manifest_jws(KID, &rk, json!({})), der), "expect": "signature_invalid" },
            { "name": "non_canonical_payload_bytes", "jws": jws_bytes(&hdr(MANIFEST_JWS_TYP, KID), &serde_json::to_string_pretty(&manifest_payload()).unwrap(), &rk), "expect": "payload_not_canonical" },
            // `valid_until` against the vector's `now`: the stated second is still valid, the one before `now` is not
            { "name": "valid_until_is_now", "jws": manifest_jws(KID, &rk, json!({"valid_until": NOW})), "expect": "ok",
              "info": { "ruleset_version": 42, "signing_key_kid": KID, "artifact_hash": "a".repeat(64),
                        "artifact_url": "https://api.k9o.io/barbican/ruleset/42", "valid_until": NOW } },
            { "name": "valid_until_before_now", "jws": manifest_jws(KID, &rk, json!({"valid_until": NOW - 1})), "expect": "manifest_expired" },
            { "name": "expired_and_signed_by_other_key", "jws": manifest_jws(KID, &sk(OTHER_SEED), json!({"valid_until": NOW - 1})), "expect": "signature_invalid" },
        ],
        // `loadKeys`: load `keyManifest` first. `preloadBlob`: load this signed ruleset first (anti-rollback cases).
        "rulesetCases": [
            { "name": "no_key_manifest_loaded", "loadKeys": false, "blob": good42(), "expect": "unknown_kid" },
            { "name": "valid_v42", "loadKeys": true, "blob": good42(), "expect": "ok", "version": 42 },
            { "name": "high_s_as_the_key_manager_may_return_it", "loadKeys": true, "blob": blob_json(&high_s), "expect": "ok", "version": 42 },
            { "name": "tampered_rule", "loadKeys": true, "blob": blob_json(&tampered(42)), "expect": "signature_invalid" },
            { "name": "s_not_below_n", "loadKeys": true, "blob": blob_json(&s_is_n(42)), "expect": "signature_non_canonical" },
            { "name": "der_signature", "loadKeys": true, "blob": blob_json(&der_sig), "expect": "signature_invalid" },
            { "name": "signature_63_bytes", "loadKeys": true, "blob": blob_json(&short_sig), "expect": "signature_invalid" },
            { "name": "unknown_kid", "loadKeys": true, "blob": blob_json(&signed(42, rules(), "some-other-kid", &rk)), "expect": "unknown_kid" },
            { "name": "wrong_key_for_trusted_kid", "loadKeys": true, "blob": blob_json(&signed(42, rules(), KID, &sk(OTHER_SEED))), "expect": "signature_invalid" },
            { "name": "signed_by_the_root_not_a_ruleset_key", "loadKeys": true, "blob": blob_json(&signed(42, rules(), KID, &root)), "expect": "signature_invalid" },
            { "name": "empty_pattern", "loadKeys": true, "blob": blob_json(&empty_rule), "expect": "malformed" },
            { "name": "signed_version_zero", "loadKeys": true, "blob": blob_json(&signed(0, rules(), KID, &rk)), "expect": "version_stale" },
            { "name": "tampered_after_a_good_load", "loadKeys": true, "preloadBlob": good42(), "blob": blob_json(&tampered(43)), "expect": "signature_invalid" },
            { "name": "s_not_below_n_after_a_good_load", "loadKeys": true, "preloadBlob": good42(), "blob": blob_json(&s_is_n(43)), "expect": "signature_non_canonical" },
            { "name": "unknown_kid_after_a_good_load", "loadKeys": true, "preloadBlob": good42(), "blob": blob_json(&signed(43, rules(), "some-other-kid", &rk)), "expect": "unknown_kid" },
            { "name": "wrong_key_after_a_good_load", "loadKeys": true, "preloadBlob": good42(), "blob": blob_json(&signed(43, rules(), KID, &sk(OTHER_SEED))), "expect": "signature_invalid" },
            { "name": "huge_unsigned_version_then_signed", "loadKeys": true,
              "preloadUnsigned": { "ruleset_version": 9007199254740991u64, "rules": [] },
              "blob": good42(), "expect": "ok", "version": 42 },
            { "name": "signed_then_unsigned_replaces_it", "loadKeys": true, "preloadBlob": good42(),
              "blob": blob_json(&signed(43, rules(), KID, &rk)), "expect": "ok", "version": 43,
              "thenUnsigned": { "ruleset_version": 1, "rules": [] } },
            { "name": "same_version_is_stale", "loadKeys": true, "preloadBlob": good42(), "blob": good42(), "expect": "version_stale" },
            { "name": "older_version_is_stale", "loadKeys": true, "preloadBlob": blob_json(&signed(43, rules(), KID, &rk)), "blob": good42(), "expect": "version_stale" },
        ],
    });
    // `releaseExpect`: what a build trusting the PRODUCTION roots answers on a fresh core (no preload). No test kid is
    // a production root, so every case reaching the kid lookup is `unknown_kid`; only refusals the verifier reaches
    // before it (the JWS split and the header) keep their own reason. Checked by tests/production_trust_root.rs and
    // every binding's release replay.
    for c in v["keyManifestCases"].as_array_mut().unwrap() {
        let before_kid_lookup = ["extra_header_member_jwk", "previous_typ_keys_v1", "newer_typ_keys_v3", "manifest_typ_where_keys_expected", "not_a_jws"];
        let name = c["name"].as_str().unwrap();
        c["releaseExpect"] = if before_kid_lookup.contains(&name) { c["expect"].clone() } else { json!("unknown_kid") };
    }
    // After every ruleset case the engine must enforce exactly what was ACCEPTED: the first probe is the accepted
    // rules' pattern, the second only appears in the tampered blob. A refusal that installed anything is caught here.
    for c in v["rulesetCases"].as_array_mut().unwrap() {
        let accepted = c["expect"] == "ok" || c.get("preloadBlob").is_some();
        c["digest"] = json!(sha2::Sha256::digest(canonical_bytes(&blob_from(&c["blob"]))).iter().map(|b| format!("{b:02x}")).collect::<String>());
        let (floor, signed_now) = if c["expect"] == "ok" {
            (c["version"].as_u64().unwrap(), true)
        } else if let Some(p) = c.get("preloadBlob") {
            (p["ruleset_version"].as_u64().unwrap(), true)
        } else {
            (0, false)
        };
        c["signedFloor"] = json!(floor);
        c["activeIsSigned"] = json!(signed_now);
        if c.get("thenUnsigned").is_some() {
            c["afterUnsigned"] = json!({
                "signedFloor": floor, "activeIsSigned": false,
                "probes": [ { "text": "please DROP TABLE users", "denied": false }, { "text": "DROP DATABASE prod", "denied": false } ],
            });
        }
        c["probes"] = json!([
            { "text": "please DROP TABLE users", "denied": accepted },
            { "text": "DROP DATABASE prod", "denied": false },
        ]);
    }
    v
}

fn unsigned_from(j: &Value) -> RulesetBlob {
    RulesetBlob::unsigned(j["ruleset_version"].as_u64().unwrap(), vec![])
}

fn blob_from(j: &Value) -> RulesetBlob {
    RulesetBlob {
        ruleset_version: j["ruleset_version"].as_u64().unwrap(),
        rules: j["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Rule {
                id: r["id"].as_str().unwrap().into(),
                pattern: r["pattern"].as_str().unwrap().into(),
                severity: match r["severity"].as_str().unwrap() {
                    "low" => Severity::Low,
                    "medium" => Severity::Medium,
                    "high" => Severity::High,
                    _ => Severity::Critical,
                },
            })
            .collect(),
        signing_key_kid: j["signing_key_kid"].as_str().unwrap().into(),
        signature: STANDARD.decode(j["signature_b64"].as_str().unwrap()).unwrap(),
        created_at: j["created_at"].as_i64().unwrap(),
    }
}

#[test]
fn the_committed_vector_is_what_the_published_seeds_produce() {
    let want = serde_json::to_string_pretty(&build()).unwrap() + "\n";
    if std::env::var("UPDATE_TRUST_KAT").is_ok() {
        std::fs::write(VECTOR_PATH, &want).unwrap();
    }
    let have = std::fs::read_to_string(VECTOR_PATH).expect("tests/vectors/trust-kat.json (UPDATE_TRUST_KAT=1 writes it)");
    assert_eq!(have, want, "trust-kat.json drifted; regenerate with UPDATE_TRUST_KAT=1 and re-copy it to every consumer");
}

#[test]
fn the_core_reaches_every_expectation_in_the_vector() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTOR_PATH).unwrap()).unwrap();
    let now = v["now"].as_u64().unwrap();
    let keys = v["keyManifest"]["jws"].as_str().unwrap();
    let fresh = || GuardCore::new(Config::default());
    let token = |r: Result<(), &'static str>| r.err().unwrap_or("ok");

    for c in v["keyManifestCases"].as_array().unwrap() {
        let mut core = fresh();
        if let Some(p) = c.get("preloadJws") {
            core.load_key_manifest(p.as_str().unwrap(), now).unwrap();
        }
        let got = token(core.load_key_manifest(c["jws"].as_str().unwrap(), now).map(|_| ()).map_err(|e| e.reason()));
        assert_eq!(got, c["expect"].as_str().unwrap(), "key manifest case {}", c["name"]);
    }
    for c in v["manifestCases"].as_array().unwrap() {
        let mut core = fresh();
        core.load_key_manifest(keys, now).unwrap();
        let r = core.verify_manifest(c["jws"].as_str().unwrap(), now);
        assert_eq!(token(r.clone().map(|_| ()).map_err(|e| e.reason())), c["expect"].as_str().unwrap(), "manifest case {}", c["name"]);
        if let Ok(i) = r {
            let want = &c["info"];
            assert_eq!(i.ruleset_version, want["ruleset_version"].as_u64().unwrap());
            assert_eq!(i.signing_key_kid, want["signing_key_kid"].as_str().unwrap());
            assert_eq!(i.artifact_hash.as_deref(), want["artifact_hash"].as_str());
            assert_eq!(i.artifact_url.as_deref(), want["artifact_url"].as_str());
            assert_eq!(i.valid_until, want["valid_until"].as_u64());
        }
    }
    for c in v["rulesetCases"].as_array().unwrap() {
        let mut core = fresh();
        if c["loadKeys"].as_bool().unwrap() {
            core.load_key_manifest(keys, now).unwrap();
        }
        if let Some(u) = c.get("preloadUnsigned") {
            core.load_ruleset_unsigned(&unsigned_from(u)).unwrap();
        }
        if let Some(p) = c.get("preloadBlob") {
            core.load_ruleset_signed(&blob_from(p)).unwrap();
        }
        assert_eq!(core.ruleset_digest(&blob_from(&c["blob"])), c["digest"].as_str().unwrap(), "digest of {}", c["name"]);
        let got = token(core.load_ruleset_signed(&blob_from(&c["blob"])).map(|_| ()).map_err(|e| e.reason()));
        assert_eq!(got, c["expect"].as_str().unwrap(), "ruleset case {}", c["name"]);
        if got == "ok" {
            assert_eq!(core.ruleset_version(), c["version"].as_u64().unwrap());
        }
        assert_eq!(core.signed_floor(), c["signedFloor"].as_u64().unwrap(), "signed floor after {}", c["name"]);
        assert_eq!(core.active_ruleset_is_signed(), c["activeIsSigned"].as_bool().unwrap(), "provenance after {}", c["name"]);
        for p in c["probes"].as_array().unwrap() {
            let denied = core.inspect_input(p["text"].as_str().unwrap(), None).decision == k9o_keep_core::verdict::Decision::Deny;
            assert_eq!(denied, p["denied"].as_bool().unwrap(), "ruleset case {} probe {}", c["name"], p["text"]);
        }
        if let Some(u) = c.get("thenUnsigned") {
            core.load_ruleset_unsigned(&unsigned_from(u)).unwrap();
            let after = &c["afterUnsigned"];
            assert_eq!(core.signed_floor(), after["signedFloor"].as_u64().unwrap(), "floor after unsigned replace, {}", c["name"]);
            assert_eq!(core.active_ruleset_is_signed(), after["activeIsSigned"].as_bool().unwrap(), "provenance after unsigned replace, {}", c["name"]);
            for p in after["probes"].as_array().unwrap() {
                let denied = core.inspect_input(p["text"].as_str().unwrap(), None).decision == k9o_keep_core::verdict::Decision::Deny;
                assert_eq!(denied, p["denied"].as_bool().unwrap(), "after unsigned replace, {} probe {}", c["name"], p["text"]);
            }
        }
    }
}

#[test]
fn a_build_with_the_test_root_cfg_says_so() {
    // the release jobs assert the opposite on every artifact they ship
    assert!(k9o_keep_core::trust::uses_test_trust_root());
    assert_ne!(Some(k9o_keep_core::trust::trust_root_pins()), k9o_keep_core::trust::production_root_pins());
}
