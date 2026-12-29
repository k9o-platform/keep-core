//! Unit tests for `trust.rs`. Every key derives from a published seed and every ES256 signature is RFC 6979
//! deterministic, so every value here is reproducible. Each pattern rule has a test that names it.

use super::*;
use crate::ruleset::Rule;
use crate::verdict::Severity;
use crate::{Config, GuardCore};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use serde_json::json;

// ── fixtures ──
const ROOT_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000001";
const BACKUP_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000002";
const REVOKED_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000003";
const EXPIRED_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000004";
const FLOOR_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000005";
const PIN_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-ROOT-KEY-000006";
const RULESET_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-TEST-KEY-000001";
const OTHER_SEED: &[u8; 32] = b"K9O-BARBICAN-KAT-OTHR-KEY-000001";
// the production kid form (`barbican-root-a`, `barbican-root-b`, rotations `-2`, `-hsm-1`), with `test` in it
const ROOT_KID: &str = "barbican-test-root-a";
const BACKUP_KID: &str = "barbican-test-root-b";
const REVOKED_KID: &str = "barbican-test-root-revoked-1";
const EXPIRED_KID: &str = "barbican-test-root-expired-1";
const FLOOR_KID: &str = "barbican-test-root-floor-1";
/// Its embedded key is PIN_SEED's, but its committed pin is ROOT_SEED's: a known kid with the wrong SPKI.
const PIN_KID: &str = "barbican-test-root-pin-1";
const KID: &str = "kat-test-key-1";
const NOW: u64 = 1_790_000_000; // 2026-09-21T14:13Z
const ROOTS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/roots/test.json");
/// The P-256 group order n, big-endian.
const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7,
    0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

pub(crate) fn sk(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed.into()).unwrap()
}
fn b64(b: &[u8]) -> String {
    B64URL.encode(b)
}
fn xy(k: &SigningKey) -> (String, String) {
    let p = k.verifying_key().to_encoded_point(false);
    (b64(p.x().unwrap()), b64(p.y().unwrap()))
}
fn raw_sig(key: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let s: Signature = key.sign(msg);
    s.to_bytes().to_vec()
}
/// A compact JWS over EXACTLY `payload` (no re-serialisation), signed by `key`.
fn jws_bytes(header: &Value, payload: &str, key: &SigningKey) -> String {
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(payload.as_bytes()));
    let sig = raw_sig(key, input.as_bytes());
    format!("{input}.{}", b64(&sig))
}
/// The same, with the payload written canonically (serde_json sorts members; compact).
fn jws(header: Value, payload: Value, key: &SigningKey) -> String {
    jws_bytes(&header, &serde_json::to_string(&payload).unwrap(), key)
}
fn hdr(alg: &str, typ: &str, kid: &str) -> Value {
    json!({"alg": alg, "typ": typ, "kid": kid})
}
fn key_entry(kid: &str, key: &SigningKey, status: &str, not_before: &str) -> Value {
    let (x, y) = xy(key);
    json!({ "kid": kid, "alg": "ES256", "status": status, "not_before": not_before,
            "public_key": { "kty": "EC", "crv": "P-256", "x": x, "y": y } })
}
fn keys_payload(sequence: u64, keys: Vec<Value>) -> Value {
    json!({"version": 2, "sequence": sequence, "issued_at": "2026-10-01T00:00:00Z", "keys": keys})
}
fn keys_jws(sequence: u64, keys: Vec<Value>) -> String {
    jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), keys_payload(sequence, keys), &sk(ROOT_SEED))
}
fn good_key() -> Value {
    key_entry(KID, &sk(RULESET_SEED), "active", "2026-01-01T00:00:00Z")
}
fn good_keys_jws() -> String {
    keys_jws(1, vec![good_key()])
}
fn rules() -> Vec<Rule> {
    vec![
        Rule { id: "sql_injection".into(), pattern: "DROP TABLE".into(), severity: Severity::Critical },
        Rule { id: "pii_leak".into(), pattern: "ssn".into(), severity: Severity::Medium },
    ]
}
fn signed(version: u64, rules: Vec<Rule>, kid: &str, key: &SigningKey) -> RulesetBlob {
    let mut b = RulesetBlob { ruleset_version: version, rules, signing_key_kid: kid.into(), signature: vec![], created_at: 0 };
    b.signature = raw_sig(key, &canonical_bytes(&b));
    b
}
fn good_blob(version: u64) -> RulesetBlob {
    signed(version, rules(), KID, &sk(RULESET_SEED))
}
fn core_with_keys() -> GuardCore {
    let mut c = GuardCore::new(Config::default());
    c.load_key_manifest(&good_keys_jws(), NOW).unwrap();
    c
}
fn denies(c: &GuardCore, text: &str) -> bool {
    c.inspect_input(text, None).decision == crate::verdict::Decision::Deny
}
/// `sig` with `s` replaced by `n - s`: the other valid signature for the same message, as an un-normalised key
/// manager may return it.
fn flip_s(sig: &[u8]) -> Vec<u8> {
    let s = Signature::from_slice(sig).unwrap();
    let (r, s) = s.split_scalars();
    let flipped = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    flipped.to_bytes().to_vec()
}

// ── the pinned root set (T2, T3, P3) ──

fn test_root_entry(kid: &str, seed: &[u8; 32], not_before: &str, not_after: &str, min: u64) -> Value {
    let k = sk(seed);
    let (x, y) = xy(&k);
    json!({ "kid": kid, "alg": "ES256", "x": x, "y": y, "not_before": not_before, "not_after": not_after,
            "min_payload_version": min, "spki_sha256": spki_sha256(k.verifying_key()) })
}

/// What `roots/test.json` must hold: the primary and the backup (T3), plus three roots that exist to prove a rule:
/// one revoked (T2 `revoked_kids`), one whose window has closed (T4), one with a payload floor above v2 (T2), and one
/// whose key does not match its committed SPKI pin.
pub(crate) fn test_root_set() -> Value {
    let mut pin = test_root_entry(PIN_KID, PIN_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2);
    pin["spki_sha256"] = json!(spki_sha256(sk(ROOT_SEED).verifying_key()));
    json!({
        "format": 1,
        "roots": [
            test_root_entry(ROOT_KID, ROOT_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2),
            test_root_entry(BACKUP_KID, BACKUP_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2),
            test_root_entry(REVOKED_KID, REVOKED_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2),
            test_root_entry(EXPIRED_KID, EXPIRED_SEED, "2025-01-01T00:00:00Z", "2026-06-01T00:00:00Z", 2),
            test_root_entry(FLOOR_KID, FLOOR_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 3),
            pin,
        ],
        "revoked_kids": [REVOKED_KID],
    })
}

#[test]
fn the_committed_test_root_set_is_what_the_published_seeds_produce() {
    let want = serde_json::to_string_pretty(&test_root_set()).unwrap() + "\n";
    if std::env::var("UPDATE_TRUST_ROOTS").is_ok() {
        std::fs::write(ROOTS_PATH, &want).unwrap();
    }
    assert_eq!(std::fs::read_to_string(ROOTS_PATH).unwrap(), want, "roots/test.json drifted; UPDATE_TRUST_ROOTS=1 rewrites it");
    assert!(uses_test_trust_root());
    let pins: Vec<String> = test_root_set()["roots"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kid"] != PIN_KID)
        .map(|r| format!("{}={}", r["kid"].as_str().unwrap(), r["spki_sha256"].as_str().unwrap()))
        .collect();
    assert_eq!(trust_root_pins(), pins, "a test build trusts exactly the test set, minus the root that fails its pin");
}

#[test]
fn the_committed_production_root_set_parses_and_its_fingerprints_hold() {
    // A broken edit to roots/production.json would leave a release build trusting nothing; this catches it here.
    let prod = production_root_pins().expect("roots/production.json must parse, with every spki_sha256 matching its key");
    let test = trust_root_pins();
    for p in &prod {
        let (kid, pin) = p.split_once('=').unwrap();
        assert!(!test.iter().any(|t| t.starts_with(&format!("{kid}=")) || t.ends_with(&format!("={pin}"))), "{p} is a test root");
    }
}

#[test]
fn a_root_set_is_refused_whole_on_any_defect() {
    let good = test_root_set();
    assert!(parse_root_set(&good.to_string()).is_some(), "control");
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        parse_root_set(&v.to_string())
    };
    // a pin that is not lower-case hex SHA-256 is a structural defect
    assert!(mutate(&|v| v["roots"][0]["spki_sha256"] = json!("ABCD")).is_none(), "malformed pin");
    assert!(mutate(&|v| v["roots"][0]["spki_sha256"] = json!("A".repeat(64))).is_none(), "upper-case pin");
    assert!(mutate(&|v| { v["roots"][0].as_object_mut().unwrap().remove("spki_sha256"); }).is_none(), "missing pin");
    // P3 / provenance term 2: a key that does not match its pin parses, but that root is marked unusable
    let wrong = mutate(&|v| v["roots"][0]["spki_sha256"] = json!("0".repeat(64))).unwrap();
    assert!(!wrong.roots[0].pin_ok && wrong.roots[1].pin_ok, "pin mismatch marks that root only");
    let swapped = mutate(&|v| { v["roots"][0]["x"] = v["roots"][1]["x"].clone(); v["roots"][0]["y"] = v["roots"][1]["y"].clone(); }).unwrap();
    assert!(!swapped.roots[0].pin_ok, "a key swapped under its pin");
    assert!(mutate(&|v| v["roots"][0]["alg"] = json!("EdDSA")).is_none(), "alg other than ES256");
    assert!(mutate(&|v| v["roots"][0]["extra"] = json!(1)).is_none(), "unknown root member");
    assert!(mutate(&|v| v["extra"] = json!(1)).is_none(), "unknown set member");
    assert!(mutate(&|v| v["format"] = json!(2)).is_none(), "unknown format");
    assert!(mutate(&|v| v["roots"][1]["kid"] = json!(ROOT_KID)).is_none(), "duplicate kid");
    assert!(mutate(&|v| v["roots"][0]["not_after"] = json!("2025-01-01T00:00:00Z")).is_none(), "inverted window");
    assert!(mutate(&|v| v["roots"][0]["y"] = json!(b64(&[0u8; 32]))).is_none(), "off-curve point");
    assert!(mutate(&|v| v["roots"][0].as_object_mut().unwrap().remove("min_payload_version").map(|_| ()).unwrap()).is_none(), "missing floor");
    assert!(mutate(&|v| v["revoked_kids"] = json!([""])).is_none(), "empty revoked kid");
    let dup = good.to_string().replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
    assert!(parse_root_set(&dup).is_none(), "duplicate JSON member");
    // an EMPTY set parses but is not usable (an_empty_root_set_refuses_every_key_manifest_by_name_and_never_falls_back)
    let empty = parse_root_set(r#"{"format":1,"roots":[],"revoked_kids":[]}"#).unwrap();
    assert!(empty.roots.is_empty());
}

/// A build whose root set is empty refuses every key manifest with a NAMED reason, before any parse. It
/// never passes and never falls back to another root: the manifest the test set accepts gets the same refusal. Proven
/// through an explicitly empty set, so it holds whatever the compiled-in set is.
#[test]
fn an_empty_root_set_refuses_every_key_manifest_by_name_and_never_falls_back() {
    const EMPTY: &str = r#"{"format":1,"roots":[],"revoked_kids":[]}"#;
    let valid = good_keys_jws();
    // control: the same manifest loads under the test set through the same entry point
    let mut c = TrustStore::default();
    assert_eq!(c.load_key_manifest_from(ROOT_SET_JSON, &valid, NOW), Ok(1));
    assert_eq!(c.trusted_kids(), vec![KID.to_string()]);

    // the empty set parses, but is not usable
    assert!(parse_root_set(EMPTY).is_some_and(|s| s.roots.is_empty()));
    assert!(usable_root_set(EMPTY).is_none());
    let mut empty = TrustStore::default();
    assert_eq!(empty.load_key_manifest_from(EMPTY, &valid, NOW), Err(TrustError::RootUnavailable), "the valid test-root manifest");
    // refused before any parse: junk gets the same reason, not `malformed`
    for jws in ["", "a.b.c", "x".repeat(600 * 1024).as_str()] {
        assert_eq!(empty.load_key_manifest_from(EMPTY, jws, NOW), Err(TrustError::RootUnavailable), "{:.20}", jws);
    }
    for t in [0u64, NOW, u64::MAX] {
        assert_eq!(empty.load_key_manifest_from(EMPTY, &valid, t), Err(TrustError::RootUnavailable), "now {t}");
    }
    assert!(empty.trusted_kids().is_empty() && empty.sequence() == 0);
    // an unreadable set is the same refusal
    for bad in ["", "{}", "not json", r#"{"format":2,"roots":[],"revoked_kids":[]}"#] {
        assert_eq!(empty.load_key_manifest_from(bad, &valid, NOW), Err(TrustError::RootUnavailable), "{bad:?}");
    }
    // fail closed: a store already holding a set keeps it when the empty set refuses
    assert_eq!(c.load_key_manifest_from(EMPTY, &valid, NOW), Err(TrustError::RootUnavailable));
    assert_eq!((c.sequence(), c.trusted_kids()), (1, vec![KID.to_string()]));
    assert_eq!(TrustError::RootUnavailable.reason(), "trust_root_unavailable");
}

#[test]
fn the_pin_is_the_sha256_of_the_der_subject_public_key_info() {
    use p256::pkcs8::EncodePublicKey;
    let k = sk(ROOT_SEED);
    let der = k.verifying_key().to_public_key_der().unwrap();
    assert_eq!(&der.as_bytes()[..26], &P256_SPKI_PREFIX[..]);
    assert_eq!(spki_sha256(k.verifying_key()), hex(&Sha256::digest(der.as_bytes())));
}

#[test]
fn pins_kid_and_spki_together_a_known_kid_with_another_key_is_refused_by_name() {
    let mut c = GuardCore::new(Config::default());
    // signed by the key embedded under PIN_KID: the signature is good, but the key is not the pinned one
    let j = jws(hdr("ES256", KEYS_JWS_TYP, PIN_KID), keys_payload(1, vec![good_key()]), &sk(PIN_SEED));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::RootPinMismatch));
    // and the key the pin names cannot speak for that kid either (the embedded key is what verifies)
    let j = jws(hdr("ES256", KEYS_JWS_TYP, PIN_KID), keys_payload(1, vec![good_key()]), &sk(ROOT_SEED));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::RootPinMismatch));
    assert!(c.trusted_kids().is_empty());
    assert_eq!(TrustError::RootPinMismatch.reason(), "root_pin_mismatch");
}

#[test]
fn production_form_kids_are_accepted() {
    // Production kids: roots `barbican-root-a` / `-b`, ruleset keys `barbican-ruleset-1`, rotations `-2` / `-hsm-1`
    let mut set = test_root_set();
    set["roots"][0]["kid"] = json!("barbican-root-a");
    set["roots"][1]["kid"] = json!("barbican-root-hsm-1");
    set["revoked_kids"] = json!(["barbican-root-b"]);
    let parsed = parse_root_set(&set.to_string()).unwrap();
    assert_eq!((parsed.roots[0].kid.as_str(), parsed.roots[1].kid.as_str()), ("barbican-root-a", "barbican-root-hsm-1"));
    let mut c = GuardCore::new(Config::default());
    let keys = vec![
        key_entry("barbican-ruleset-1", &sk(RULESET_SEED), "active", "2026-01-01T00:00:00Z"),
        key_entry("barbican-ruleset-2", &sk(OTHER_SEED), "active", "2026-01-01T00:00:00Z"),
    ];
    assert_eq!(c.load_key_manifest(&keys_jws(1, keys), NOW), Ok(1));
    assert_eq!(c.trusted_kids(), vec!["barbican-ruleset-1".to_string(), "barbican-ruleset-2".to_string()]);
    assert_eq!(c.load_ruleset_signed(&signed(42, rules(), "barbican-ruleset-1", &sk(RULESET_SEED))), Ok(42));
}

// ── the shared known-answer vector ──

#[test]
fn the_shared_kat_signature_verifies_through_the_trust_store() {
    let c = core_with_keys();
    let mut blob = RulesetBlob { ruleset_version: 42, rules: rules(), signing_key_kid: KID.into(), signature: vec![], created_at: 0 };
    assert_eq!(
        hex(&canonical_bytes(&blob)),
        "000000000000002a000000020000000d73716c5f696e6a656374696f6e0000000a44524f50205441424c4503000000087069695f6c65616b0000000373736e01",
        "the core's canonical bytes are the pinned encoding"
    );
    blob.signature = raw_sig(&sk(RULESET_SEED), &canonical_bytes(&blob));
    assert_eq!(c.trust.verify_ruleset(&blob), Ok(()));
}

// ── ruleset load: the happy path and every refusal ──

#[test]
fn a_good_signature_installs_the_ruleset_and_the_engine_enforces_it() {
    let mut c = core_with_keys();
    assert!(!denies(&c, "please DROP TABLE users"), "control: nothing is enforced before the load");
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42));
    assert!(denies(&c, "please DROP TABLE users"));
    assert_eq!(c.ruleset_version(), 42);
}

#[test]
fn without_a_verified_key_manifest_nothing_loads() {
    let mut c = GuardCore::new(Config::default());
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Err(RulesetRefusal::UnknownKid));
    assert!(!denies(&c, "DROP TABLE users"));
}

#[test]
fn a_tampered_byte_is_refused_and_the_previous_ruleset_stays() {
    let mut c = core_with_keys();
    c.load_ruleset_signed(&good_blob(42)).unwrap();
    let mut bad = good_blob(43);
    bad.rules[0].pattern = "DROP DATABASE".into();
    assert_eq!(c.load_ruleset_signed(&bad), Err(RulesetRefusal::SignatureInvalid));
    assert_eq!(c.ruleset_version(), 42);
    assert!(denies(&c, "DROP TABLE users"), "the previous ruleset is still enforced");
    assert!(!denies(&c, "DROP DATABASE prod"), "the tampered rules never applied");
}

#[test]
fn an_unknown_kid_is_refused() {
    let mut c = core_with_keys();
    assert_eq!(c.load_ruleset_signed(&signed(42, rules(), "some-other-kid", &sk(RULESET_SEED))), Err(RulesetRefusal::UnknownKid));
}

#[test]
fn a_ruleset_signed_by_a_key_that_is_not_the_manifests_key_for_that_kid_is_refused() {
    let mut c = core_with_keys();
    assert_eq!(c.load_ruleset_signed(&signed(42, rules(), KID, &sk(OTHER_SEED))), Err(RulesetRefusal::SignatureInvalid));
}

#[test]
fn f3_a_high_s_signature_as_the_key_manager_may_return_it_is_accepted() {
    let mut c = core_with_keys();
    let mut blob = good_blob(42);
    let flipped = flip_s(&blob.signature);
    assert_ne!(flipped, blob.signature);
    blob.signature = flipped;
    assert_eq!(c.load_ruleset_signed(&blob), Ok(42));
}

#[test]
fn f3_r_or_s_out_of_range_is_refused_as_non_canonical() {
    let mut c = core_with_keys();
    let good = good_blob(42);
    for (name, f) in [
        ("s = n", Box::new(|s: &mut Vec<u8>| s[32..].copy_from_slice(&N_BE)) as Box<dyn Fn(&mut Vec<u8>)>),
        ("r = n", Box::new(|s: &mut Vec<u8>| s[..32].copy_from_slice(&N_BE))),
        ("s = 0", Box::new(|s: &mut Vec<u8>| s[32..].fill(0))),
        ("r = 0", Box::new(|s: &mut Vec<u8>| s[..32].fill(0))),
        ("s = 2^256 - 1", Box::new(|s: &mut Vec<u8>| s[32..].fill(0xff))),
    ] {
        let mut blob = good.clone();
        f(&mut blob.signature);
        assert_eq!(c.load_ruleset_signed(&blob), Err(RulesetRefusal::SignatureNonCanonical), "{name}");
    }
    assert!(!denies(&c, "DROP TABLE users"));
    assert_eq!(c.load_ruleset_signed(&good), Ok(42), "control");
}

#[test]
fn f3_a_der_signature_or_a_wrong_length_is_refused() {
    let mut c = core_with_keys();
    let good = good_blob(42);
    let der = Signature::from_slice(&good.signature).unwrap().to_der().as_bytes().to_vec();
    assert!(der.len() > 64);
    let mut blob = good.clone();
    blob.signature = der;
    assert_eq!(c.load_ruleset_signed(&blob), Err(RulesetRefusal::SignatureInvalid), "DER");
    for len in [0usize, 63, 65] {
        let mut blob = good.clone();
        blob.signature.resize(len, 0);
        assert_eq!(c.load_ruleset_signed(&blob), Err(RulesetRefusal::SignatureInvalid), "len {len}");
    }
}

#[test]
fn anti_rollback_applies_to_a_verified_ruleset() {
    let mut c = core_with_keys();
    c.load_ruleset_signed(&good_blob(42)).unwrap();
    for v in [42, 41] {
        assert_eq!(c.load_ruleset_signed(&good_blob(v)), Err(RulesetRefusal::VersionStale), "v{v}");
    }
    assert_eq!(c.load_ruleset_signed(&good_blob(43)), Ok(43));
}

#[test]
fn an_unsigned_load_can_never_starve_signed_updates() {
    let mut c = core_with_keys();
    let huge = (1u64 << 53) - 1;
    c.load_ruleset_unsigned(&RulesetBlob::unsigned(huge, vec![])).unwrap();
    assert!(!denies(&c, "DROP TABLE users"));
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42));
    assert!(denies(&c, "DROP TABLE users"));
    assert_eq!(c.ruleset_version(), 42);
    assert_eq!(c.load_ruleset_unsigned(&RulesetBlob::unsigned(huge + 1, vec![])), Ok(huge + 1));
    assert!(c.load_ruleset_unsigned(&RulesetBlob::unsigned(huge, vec![])).is_err());
}

#[test]
fn the_signed_floor_and_provenance_are_observable_and_not_hidden_by_an_unsigned_load() {
    let mut c = core_with_keys();
    assert_eq!((c.signed_floor(), c.active_ruleset_is_signed()), (0, false));
    let huge = (1u64 << 53) - 1;
    c.load_ruleset_unsigned(&RulesetBlob::unsigned(huge, vec![])).unwrap();
    assert_eq!((c.ruleset_version(), c.signed_floor(), c.active_ruleset_is_signed()), (huge, 0, false));
    c.load_ruleset_signed(&good_blob(42)).unwrap();
    assert_eq!((c.ruleset_version(), c.signed_floor(), c.active_ruleset_is_signed()), (42, 42, true));
    c.load_ruleset_unsigned(&RulesetBlob::unsigned(huge + 1, vec![])).unwrap();
    assert!(!denies(&c, "DROP TABLE users"));
    assert_eq!((c.ruleset_version(), c.signed_floor(), c.active_ruleset_is_signed()), (huge + 1, 42, false));
    assert!(c.load_ruleset_signed(&good_blob(42)).is_err());
    assert_eq!((c.signed_floor(), c.active_ruleset_is_signed()), (42, false));
    c.load_ruleset_signed(&good_blob(43)).unwrap();
    assert_eq!((c.signed_floor(), c.active_ruleset_is_signed()), (43, true));
}

#[test]
fn a_signed_version_zero_is_never_accepted() {
    let mut c = core_with_keys();
    assert_eq!(c.load_ruleset_signed(&good_blob(0)), Err(RulesetRefusal::VersionStale));
    assert_eq!(c.ruleset_version(), 0);
}

#[test]
fn an_empty_rule_is_malformed_before_any_key_lookup() {
    let mut c = core_with_keys();
    let blob = signed(42, vec![Rule { id: "x".into(), pattern: String::new(), severity: Severity::Low }], KID, &sk(RULESET_SEED));
    assert_eq!(c.load_ruleset_signed(&blob), Err(RulesetRefusal::Malformed));
}

// ── the key manifest: roots (T2, T3, T4) ──

#[test]
fn a_key_manifest_signed_by_anything_but_the_named_root_is_refused() {
    let mut c = GuardCore::new(Config::default());
    for signer in [RULESET_SEED, OTHER_SEED, BACKUP_SEED] {
        let forged = jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), keys_payload(1, vec![good_key()]), &sk(signer));
        assert_eq!(c.load_key_manifest(&forged, NOW), Err(TrustError::SignatureInvalid));
    }
    assert!(c.trusted_kids().is_empty());
}

#[test]
fn t3_the_backup_root_is_trusted_on_its_own() {
    let mut c = GuardCore::new(Config::default());
    let by_backup = jws(hdr("ES256", KEYS_JWS_TYP, BACKUP_KID), keys_payload(1, vec![good_key()]), &sk(BACKUP_SEED));
    assert_eq!(c.load_key_manifest(&by_backup, NOW), Ok(1));
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42));
}

#[test]
fn t2_a_root_in_revoked_kids_is_refused_whatever_key_it_is_presented_with() {
    let mut c = GuardCore::new(Config::default());
    for (name, signer) in [("its own key", REVOKED_SEED), ("another key", BACKUP_SEED), ("the primary's key", ROOT_SEED)] {
        let j = jws(hdr("ES256", KEYS_JWS_TYP, REVOKED_KID), keys_payload(1, vec![good_key()]), &sk(signer));
        assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::RevokedKid), "{name}");
    }
    // a revoked kid stays revoked even if a root-set edit re-lists it with a fresh key and pin
    let mut set = test_root_set();
    let fresh = test_root_entry(REVOKED_KID, OTHER_SEED, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2);
    set["roots"][2] = fresh;
    assert!(parse_root_set(&set.to_string()).is_some());
    assert!(c.trusted_kids().is_empty());
}

#[test]
fn t2_an_unknown_root_kid_is_refused() {
    let mut c = GuardCore::new(Config::default());
    let j = jws(hdr("ES256", KEYS_JWS_TYP, "k9o-barbican-root-v1"), keys_payload(1, vec![good_key()]), &sk(ROOT_SEED));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::UnknownKid));
}

#[test]
fn t2_a_payload_below_the_roots_floor_is_refused() {
    let mut c = GuardCore::new(Config::default());
    let j = jws(hdr("ES256", KEYS_JWS_TYP, FLOOR_KID), keys_payload(1, vec![good_key()]), &sk(FLOOR_SEED));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::VersionBelowFloor));
}

#[test]
fn t4_issued_at_and_now_must_fall_inside_the_roots_window() {
    let mut c = GuardCore::new(Config::default());
    // a root whose window has closed
    let j = jws(hdr("ES256", KEYS_JWS_TYP, EXPIRED_KID), keys_payload(1, vec![good_key()]), &sk(EXPIRED_SEED));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::OutsideKeyWindow), "expired root");
    // issued_at before / after the primary's window
    for at in ["2025-12-31T23:59:59Z", "2030-01-01T00:00:01Z"] {
        let mut p = keys_payload(1, vec![good_key()]);
        p["issued_at"] = json!(at);
        let j = jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), p, &sk(ROOT_SEED));
        assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::OutsideKeyWindow), "issued_at {at}");
    }
    // the host clock past the window's end: refused, no override
    assert_eq!(c.load_key_manifest(&good_keys_jws(), 1_900_000_000), Err(TrustError::OutsideKeyWindow), "now past not_after");
    assert_eq!(c.load_key_manifest(&good_keys_jws(), 1_700_000_000), Err(TrustError::OutsideKeyWindow), "now before not_before");
    // a missing issued_at is not a pass
    let mut p = keys_payload(1, vec![good_key()]);
    p.as_object_mut().unwrap().remove("issued_at");
    assert_eq!(c.load_key_manifest(&jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), p, &sk(ROOT_SEED)), NOW), Err(TrustError::Malformed));
    assert_eq!(c.load_key_manifest(&good_keys_jws(), NOW), Ok(1), "control");
}

// ── the key manifest: header (F2, F3, F5) ──

#[test]
fn f2_the_header_is_exactly_alg_typ_kid() {
    let mut c = GuardCore::new(Config::default());
    let root = sk(ROOT_SEED);
    let p = keys_payload(1, vec![good_key()]);
    for extra in ["jwk", "jku", "x5u", "x5c", "crit", "b64", "cty", "zip", "anything"] {
        let mut h = hdr("ES256", KEYS_JWS_TYP, ROOT_KID);
        h[extra] = json!("x");
        assert_eq!(c.load_key_manifest(&jws(h, p.clone(), &root), NOW), Err(TrustError::HeaderMemberRefused), "{extra}");
    }
    let mut no_kid = hdr("ES256", KEYS_JWS_TYP, ROOT_KID);
    no_kid.as_object_mut().unwrap().remove("kid");
    assert_eq!(c.load_key_manifest(&jws(no_kid, p.clone(), &root), NOW), Err(TrustError::HeaderMemberRefused), "missing kid");
    let non_string = json!({"alg": "ES256", "typ": KEYS_JWS_TYP, "kid": 7});
    assert_eq!(c.load_key_manifest(&jws(non_string, p.clone(), &root), NOW), Err(TrustError::HeaderMemberRefused), "non-string kid");
    assert_eq!(c.load_key_manifest(&jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), p, &root), NOW), Ok(1), "control");
}

#[test]
fn f3_alg_comes_from_the_pinned_root_not_the_header() {
    let mut c = GuardCore::new(Config::default());
    let root = sk(ROOT_SEED);
    let p = keys_payload(1, vec![good_key()]);
    for alg in ["none", "EdDSA", "HS256", "ES384", "RS256", "es256", ""] {
        assert_eq!(c.load_key_manifest(&jws(hdr(alg, KEYS_JWS_TYP, ROOT_KID), p.clone(), &root), NOW), Err(TrustError::BadAlgorithm), "{alg:?}");
    }
}

#[test]
fn f5_typ_is_versioned_and_a_newer_one_asks_for_an_upgrade() {
    let mut c = GuardCore::new(Config::default());
    let root = sk(ROOT_SEED);
    let p = keys_payload(1, vec![good_key()]);
    for (typ, want) in [
        ("k9o.barbican.keys.v1", TrustError::WrongTyp),
        ("k9o.barbican.keys.v3", TrustError::UpgradeRequired),
        ("k9o.barbican.keys.v10", TrustError::UpgradeRequired),
        ("k9o.barbican.keys.v02", TrustError::WrongTyp),
        ("k9o.barbican.keys.v+3", TrustError::WrongTyp),
        ("k9o.barbican.keys", TrustError::WrongTyp),
        (MANIFEST_JWS_TYP, TrustError::WrongTyp),
        ("JWT", TrustError::WrongTyp),
    ] {
        assert_eq!(c.load_key_manifest(&jws(hdr("ES256", typ, ROOT_KID), p.clone(), &root), NOW), Err(want), "{typ}");
    }
}

#[test]
fn f5_the_payload_version_is_checked() {
    let mut c = GuardCore::new(Config::default());
    for (v, want) in [(json!(3), TrustError::UpgradeRequired), (json!(1), TrustError::Malformed), (json!("2"), TrustError::Malformed)] {
        let mut p = keys_payload(1, vec![good_key()]);
        p["version"] = v.clone();
        assert_eq!(c.load_key_manifest(&jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), p, &sk(ROOT_SEED)), NOW), Err(want), "{v}");
    }
    let mut p = keys_payload(1, vec![good_key()]);
    p.as_object_mut().unwrap().remove("version");
    assert_eq!(c.load_key_manifest(&jws(hdr("ES256", KEYS_JWS_TYP, ROOT_KID), p, &sk(ROOT_SEED)), NOW), Err(TrustError::Malformed));
}

// ── the key manifest: bytes and parsing (F1, F4) ──

#[test]
fn f1_a_payload_that_is_not_rfc8785_canonical_is_refused_even_when_signed() {
    let mut c = GuardCore::new(Config::default());
    let canon = serde_json::to_string(&keys_payload(1, vec![good_key()])).unwrap();
    let spaced = canon.replacen(",", ", ", 1);
    let pretty = serde_json::to_string_pretty(&keys_payload(1, vec![good_key()])).unwrap();
    let unsorted = {
        // move `version` to the front: same members, wrong order
        let v = "\"version\":2";
        let without = canon.replacen(&format!(",{v}"), "", 1);
        without.replacen("{", &format!("{{{v},"), 1)
    };
    let escaped = canon.replacen("ES256", "\\u0045S256", 1);
    for (name, payload) in [("spaced", spaced), ("pretty", pretty), ("unsorted", unsorted), ("needless escape", escaped)] {
        assert_ne!(payload, canon, "{name} differs");
        let j = jws_bytes(&hdr("ES256", KEYS_JWS_TYP, ROOT_KID), &payload, &sk(ROOT_SEED));
        assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::PayloadNotCanonical), "{name}");
    }
    assert_eq!(c.load_key_manifest(&jws_bytes(&hdr("ES256", KEYS_JWS_TYP, ROOT_KID), &canon, &sk(ROOT_SEED)), NOW), Ok(1), "control");
}

#[test]
fn f1_the_payload_is_not_parsed_before_the_signature_verifies() {
    // garbage payload bytes under a bad signature: the refusal is the signature, not the parse
    let mut c = GuardCore::new(Config::default());
    let h = b64(hdr("ES256", KEYS_JWS_TYP, ROOT_KID).to_string().as_bytes());
    let j = format!("{h}.{}.{}", b64(b"\xff\xfe not json"), b64(&[1u8; 64]));
    assert_eq!(c.load_key_manifest(&j, NOW), Err(TrustError::SignatureInvalid));
}

#[test]
fn f4_duplicate_unknown_and_non_utf8_members_are_refused() {
    let mut c = GuardCore::new(Config::default());
    let root = sk(ROOT_SEED);
    let h = hdr("ES256", KEYS_JWS_TYP, ROOT_KID);
    let canon = serde_json::to_string(&keys_payload(1, vec![good_key()])).unwrap();
    // a duplicate member, sorted and compact (so only the duplicate rule can catch it)
    let dup = canon.replacen("\"sequence\":1", "\"sequence\":1,\"sequence\":9", 1);
    assert_eq!(c.load_key_manifest(&jws_bytes(&h, &dup, &root), NOW), Err(TrustError::Malformed), "duplicate member");
    // a duplicate in the HEADER
    let hdup = format!("{}.{}", b64(br#"{"alg":"ES256","alg":"ES256","kid":"k9o-barbican-test-root-1","typ":"k9o.barbican.keys.v2"}"#), b64(canon.as_bytes()));
    let hdup = format!("{hdup}.{}", b64(&raw_sig(&root, hdup.as_bytes())));
    assert_eq!(c.load_key_manifest(&hdup, NOW), Err(TrustError::Malformed), "duplicate header member");
    // non-UTF-8 payload bytes, correctly signed
    let input = format!("{}.{}", b64(h.to_string().as_bytes()), b64(b"{\"a\":\"\xff\"}"));
    let bad = format!("{input}.{}", b64(&raw_sig(&root, input.as_bytes())));
    assert_eq!(c.load_key_manifest(&bad, NOW), Err(TrustError::Malformed), "non-UTF-8");
    // unknown members at every level
    let mut p = keys_payload(1, vec![good_key()]);
    p["note"] = json!("x");
    assert_eq!(c.load_key_manifest(&jws(h.clone(), p, &root), NOW), Err(TrustError::Malformed), "unknown payload member");
    let mut k = good_key();
    k["comment"] = json!("x");
    assert_eq!(c.load_key_manifest(&jws(h.clone(), keys_payload(1, vec![k]), &root), NOW), Err(TrustError::Malformed), "unknown key member");
    let mut k = good_key();
    k["public_key"]["d"] = json!("x");
    assert_eq!(c.load_key_manifest(&jws(h.clone(), keys_payload(1, vec![k]), &root), NOW), Err(TrustError::Malformed), "a private part in the JWK");
    // the previous (camelCase) member names are unknown, not aliases
    let mut k = good_key();
    let nb = k.as_object_mut().unwrap().remove("not_before").unwrap();
    k["notBefore"] = nb;
    assert_eq!(c.load_key_manifest(&jws(h.clone(), keys_payload(1, vec![k]), &root), NOW), Err(TrustError::Malformed), "camelCase");
    // numbers RFC 8785 cannot carry exactly
    for n in ["1.5", "9007199254740992", "-1"] {
        let p = canon.replacen("\"sequence\":1", &format!("\"sequence\":{n}"), 1);
        assert_eq!(c.load_key_manifest(&jws_bytes(&h, &p, &root), NOW), Err(TrustError::Malformed), "sequence {n}");
    }
    assert!(c.trusted_kids().is_empty());
}

#[test]
fn malformed_jws_shapes_are_refused() {
    let mut c = GuardCore::new(Config::default());
    let good = good_keys_jws();
    let parts: Vec<&str> = good.split('.').collect();
    for bad in [
        String::new(),
        "a.b".to_string(),
        format!("{good}.extra"),
        format!("{}.{}.", parts[0], parts[1]),
        format!("{}={}.{}.{}", parts[0], "", parts[1], parts[2]),
        format!("{}.{}.{}", parts[0], "!!!!", parts[2]),
        "x".repeat(MAX_JWS_BYTES + 1),
    ] {
        assert_eq!(c.load_key_manifest(&bad, NOW), Err(TrustError::Malformed), "{:.40}", bad);
    }
}

#[test]
fn a_tampered_key_manifest_payload_is_refused() {
    let mut c = GuardCore::new(Config::default());
    let good = good_keys_jws();
    let parts: Vec<&str> = good.split('.').collect();
    let other = b64(br#"{"issued_at":"2026-10-01T00:00:00Z","keys":[],"sequence":1,"version":2}"#);
    assert_eq!(c.load_key_manifest(&format!("{}.{}.{}", parts[0], other, parts[2]), NOW), Err(TrustError::SignatureInvalid));
}

#[test]
fn a_high_s_key_manifest_signature_is_accepted_and_an_out_of_range_one_is_not() {
    let mut c = GuardCore::new(Config::default());
    let good = good_keys_jws();
    let (input, sig) = good.rsplit_once('.').unwrap();
    let sig = B64URL.decode(sig).unwrap();
    assert_eq!(c.load_key_manifest(&format!("{input}.{}", b64(&flip_s(&sig))), NOW), Ok(1));
    let mut over = sig.clone();
    over[32..].copy_from_slice(&N_BE);
    assert_eq!(c.load_key_manifest(&format!("{input}.{}", b64(&over)), NOW), Err(TrustError::SignatureNonCanonical));
    let der = Signature::from_slice(&sig).unwrap().to_der().as_bytes().to_vec();
    assert_eq!(c.load_key_manifest(&format!("{input}.{}", b64(&der)), NOW), Err(TrustError::SignatureInvalid));
}

// ── the key manifest: the trusted set ──

#[test]
fn key_manifest_sequence_never_goes_down_and_a_repeat_is_fine() {
    let mut c = GuardCore::new(Config::default());
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![good_key()]), NOW), Ok(5));
    assert_eq!(c.load_key_manifest(&keys_jws(4, vec![good_key()]), NOW), Err(TrustError::SequenceRollback));
    assert_eq!(c.key_manifest_sequence(), 5);
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![good_key()]), NOW), Ok(5));
    assert_eq!(c.load_key_manifest(&keys_jws(6, vec![good_key()]), NOW), Ok(6));
}

#[test]
fn an_equal_sequence_is_accepted_only_for_the_byte_identical_payload() {
    let other = key_entry("barbican-ruleset-2", &sk(OTHER_SEED), "active", "2026-01-01T00:00:00Z");
    let mut c = GuardCore::new(Config::default());
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![good_key()]), NOW), Ok(5));
    // a second set under the same number: refused by name, and the set in force stays
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![good_key(), other.clone()]), NOW), Err(TrustError::SequenceConflict));
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![]), NOW), Err(TrustError::SequenceConflict));
    assert_eq!((c.key_manifest_sequence(), c.trusted_kids()), (5, vec![KID.to_string()]));
    // the same payload bytes under another signature (the backup root, or the other valid `s`) are a re-fetch
    let same = jws(hdr("ES256", KEYS_JWS_TYP, BACKUP_KID), keys_payload(5, vec![good_key()]), &sk(BACKUP_SEED));
    assert_eq!(c.load_key_manifest(&same, NOW), Ok(5));
    // the refused set is accepted once it carries a higher number
    assert_eq!(c.load_key_manifest(&keys_jws(6, vec![good_key(), other]), NOW), Ok(6));
    assert_eq!(c.trusted_kids().len(), 2);

    // sequence 0 is no exception: the first load at 0 fixes the bytes for 0
    let mut z = GuardCore::new(Config::default());
    assert_eq!(z.load_key_manifest(&keys_jws(0, vec![good_key()]), NOW), Ok(0));
    assert_eq!(z.load_key_manifest(&keys_jws(0, vec![]), NOW), Err(TrustError::SequenceConflict));
    assert_eq!(z.trusted_kids(), vec![KID.to_string()]);
}

#[test]
fn a_kid_may_not_change_its_public_key() {
    let mut c = core_with_keys();
    let swapped = keys_jws(2, vec![key_entry(KID, &sk(OTHER_SEED), "active", "2026-01-01T00:00:00Z")]);
    assert_eq!(c.load_key_manifest(&swapped, NOW), Err(TrustError::KeyConflict));
    assert_eq!(c.key_manifest_sequence(), 1);
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42), "the old key is still the one trusted");
}

#[test]
fn a_kid_is_never_reused_even_after_it_was_omitted_staged_or_revoked() {
    // omitted, then listed again with another key
    let mut c = core_with_keys();
    c.load_key_manifest(&keys_jws(2, vec![]), NOW).unwrap();
    let reused = keys_jws(3, vec![key_entry(KID, &sk(OTHER_SEED), "active", "2026-01-01T00:00:00Z")]);
    assert_eq!(c.load_key_manifest(&reused, NOW), Err(TrustError::KeyConflict), "omitted, then reused");
    // the same key may come back
    assert_eq!(c.load_key_manifest(&keys_jws(3, vec![good_key()]), NOW), Ok(3));
    // first listed only as staged (not_before ahead): its key is still the kid's for good
    let mut c = GuardCore::new(Config::default());
    c.load_key_manifest(&keys_jws(1, vec![key_entry(KID, &sk(RULESET_SEED), "active", "2026-12-01T00:00:00Z")]), NOW).unwrap();
    assert!(c.trusted_kids().is_empty());
    assert_eq!(c.load_key_manifest(&reused, NOW), Err(TrustError::KeyConflict), "staged, then reused");
}

#[test]
fn a_revoked_ruleset_kid_stays_revoked_whatever_key_it_comes_back_with() {
    let mut c = core_with_keys();
    c.load_key_manifest(&keys_jws(2, vec![key_entry(KID, &sk(RULESET_SEED), "revoked", "2026-01-01T00:00:00Z")]), NOW).unwrap();
    assert_eq!(c.load_ruleset_signed(&good_blob(43)), Err(RulesetRefusal::UnknownKid));
    for (name, entry) in [
        ("same key, active", good_key()),
        ("same key, deprecated", key_entry(KID, &sk(RULESET_SEED), "deprecated", "2026-01-01T00:00:00Z")),
        ("another key, active", key_entry(KID, &sk(OTHER_SEED), "active", "2026-01-01T00:00:00Z")),
    ] {
        assert_eq!(c.load_key_manifest(&keys_jws(3, vec![entry]), NOW), Err(TrustError::RevokedKid), "{name}");
    }
    // still listed as revoked, or omitted: fine
    assert_eq!(c.load_key_manifest(&keys_jws(3, vec![key_entry(KID, &sk(RULESET_SEED), "revoked", "2026-01-01T00:00:00Z")]), NOW), Ok(3));
    assert_eq!(c.load_key_manifest(&keys_jws(4, vec![]), NOW), Ok(4));
    assert_eq!(c.load_key_manifest(&keys_jws(5, vec![good_key()]), NOW), Err(TrustError::RevokedKid), "omitted, then back");
    // a refused manifest changed nothing
    assert_eq!(c.key_manifest_sequence(), 4);
}

#[test]
fn the_key_manifest_is_the_complete_set_a_revoked_or_omitted_key_stops_being_trusted() {
    let mut c = core_with_keys();
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42));
    c.load_key_manifest(&keys_jws(2, vec![]), NOW).unwrap();
    assert!(c.trusted_kids().is_empty());
    assert_eq!(c.load_ruleset_signed(&good_blob(43)), Err(RulesetRefusal::UnknownKid), "omitted");
    c.load_key_manifest(&keys_jws(3, vec![good_key()]), NOW).unwrap();
    assert_eq!(c.load_ruleset_signed(&good_blob(43)), Ok(43));
    c.load_key_manifest(&keys_jws(4, vec![key_entry(KID, &sk(RULESET_SEED), "revoked", "2026-01-01T00:00:00Z")]), NOW).unwrap();
    assert_eq!(c.load_ruleset_signed(&good_blob(44)), Err(RulesetRefusal::UnknownKid), "revoked");
}

#[test]
fn a_key_whose_not_before_is_ahead_is_staged_not_trusted() {
    let mut c = GuardCore::new(Config::default());
    let later = keys_jws(1, vec![key_entry(KID, &sk(RULESET_SEED), "active", "2026-12-01T00:00:00Z")]);
    c.load_key_manifest(&later, NOW).unwrap();
    assert!(c.trusted_kids().is_empty());
    c.load_key_manifest(&later, 1_800_000_000).unwrap();
    assert_eq!(c.trusted_kids(), vec![KID.to_string()]);
}

#[test]
fn the_ruleset_digest_is_the_sha256_of_the_pinned_canonical_bytes() {
    let c = GuardCore::new(Config::default());
    let blob = RulesetBlob { ruleset_version: 42, rules: rules(), signing_key_kid: KID.into(), signature: vec![], created_at: 0 };
    assert_eq!(c.ruleset_digest(&blob), "da680ea9cafcc83ae2735f60cf2b3698148f8178416941b9b7c28428e022b840");
}

#[test]
fn a_deprecated_key_still_verifies_and_is_flagged() {
    let mut c = GuardCore::new(Config::default());
    c.load_key_manifest(&keys_jws(1, vec![key_entry(KID, &sk(RULESET_SEED), "deprecated", "2026-01-01T00:00:00Z")]), NOW).unwrap();
    assert_eq!(c.trust.is_deprecated(KID), Some(true));
    assert_eq!(c.load_ruleset_signed(&good_blob(42)), Ok(42));
}

#[test]
fn malformed_key_entries_are_refused_and_change_nothing() {
    let mut c = core_with_keys();
    let ok = good_key();
    let mut variants: Vec<(&str, Value)> = Vec::new();
    for (field, value) in [
        ("status", json!("retired")),
        ("alg", json!("EdDSA")),
        ("not_before", json!("yesterday")),
        ("kid", json!("")),
    ] {
        let mut v = ok.clone();
        v[field] = value;
        variants.push((field, v));
    }
    let mut short = ok.clone();
    short["public_key"]["x"] = json!(b64(&[1u8; 31]));
    variants.push(("short x", short));
    let mut off = ok.clone();
    off["public_key"]["y"] = json!(b64(&[0u8; 32]));
    variants.push(("off-curve", off));
    let mut zero = ok.clone();
    zero["public_key"]["x"] = json!(b64(&[0u8; 32]));
    zero["public_key"]["y"] = json!(b64(&[0u8; 32]));
    variants.push(("the zero point", zero));
    let mut okp = ok.clone();
    okp["public_key"] = json!({"kty": "OKP", "crv": "Ed25519", "x": b64(&[1u8; 32]), "y": b64(&[1u8; 32])});
    variants.push(("Ed25519 JWK", okp));
    let mut p384 = ok.clone();
    p384["public_key"]["crv"] = json!("P-384");
    variants.push(("P-384", p384));
    for (name, v) in variants {
        assert_eq!(c.load_key_manifest(&keys_jws(2, vec![v]), NOW), Err(TrustError::Malformed), "{name}");
    }
    assert_eq!(c.load_key_manifest(&keys_jws(2, vec![ok.clone(), ok.clone()]), NOW), Err(TrustError::Malformed), "duplicate kid");
    assert_eq!(c.key_manifest_sequence(), 1);
    assert_eq!(c.trusted_kids(), vec![KID.to_string()]);
}

// ── the ruleset manifest ──

fn manifest_payload(over: Value) -> Value {
    let mut p = json!({
        "version": 3, "ruleset_version": 42, "artifact_hash": "a".repeat(64), "artifact_url": "https://api.k9o.io/barbican/ruleset/42",
        "signing_key_kid": KID, "created_at": "2026-10-04T00:00:00Z", "valid_until": "2026-10-12T00:00:00Z",
    });
    for (k, v) in over.as_object().unwrap() {
        if v.is_null() {
            p.as_object_mut().unwrap().remove(k);
        } else {
            p[k] = v.clone();
        }
    }
    p
}
fn manifest_jws(kid: &str, key: &SigningKey, over: Value) -> String {
    jws(hdr("ES256", MANIFEST_JWS_TYP, kid), manifest_payload(over), key)
}

#[test]
fn a_manifest_under_a_trusted_key_verifies_and_returns_its_authenticated_fields() {
    let c = core_with_keys();
    let info = c.verify_manifest(&manifest_jws(KID, &sk(RULESET_SEED), json!({})), NOW).unwrap();
    assert_eq!(info.ruleset_version, 42);
    assert_eq!(info.artifact_hash.as_deref(), Some("a".repeat(64).as_str()));
    assert_eq!(info.artifact_url.as_deref(), Some("https://api.k9o.io/barbican/ruleset/42"));
    assert_eq!(info.valid_until, Some(1_791_763_200));
    assert_eq!(info.signing_key_kid, KID);
    // the optional members may be absent
    let bare = c.verify_manifest(&manifest_jws(KID, &sk(RULESET_SEED), json!({"artifact_hash": null, "artifact_url": null, "created_at": null, "valid_until": null})), NOW).unwrap();
    assert_eq!((bare.artifact_hash, bare.artifact_url, bare.valid_until), (None, None, None));
}

#[test]
fn manifest_refusals() {
    let c = core_with_keys();
    let k = sk(RULESET_SEED);
    // typ: the keys typ, the previous manifest formats, a newer one
    assert_eq!(c.verify_manifest(&jws(hdr("ES256", KEYS_JWS_TYP, KID), manifest_payload(json!({})), &k), NOW), Err(TrustError::WrongTyp));
    for old in ["k9o.barbican.manifest.v1", "k9o.barbican.manifest.v2"] {
        assert_eq!(c.verify_manifest(&jws(hdr("ES256", old, KID), manifest_payload(json!({})), &k), NOW), Err(TrustError::WrongTyp), "{old}");
    }
    assert_eq!(c.verify_manifest(&jws(hdr("ES256", "k9o.barbican.manifest.v4", KID), manifest_payload(json!({})), &k), NOW), Err(TrustError::UpgradeRequired));
    // header
    let mut h = hdr("ES256", MANIFEST_JWS_TYP, KID);
    h["jwk"] = json!({});
    assert_eq!(c.verify_manifest(&jws(h, manifest_payload(json!({})), &k), NOW), Err(TrustError::HeaderMemberRefused));
    assert_eq!(c.verify_manifest(&jws(hdr("EdDSA", MANIFEST_JWS_TYP, KID), manifest_payload(json!({})), &k), NOW), Err(TrustError::BadAlgorithm));
    // payload version
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"version": 4})), NOW), Err(TrustError::UpgradeRequired));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"version": 2})), NOW), Err(TrustError::Malformed));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"version": null})), NOW), Err(TrustError::Malformed));
    // camelCase members are unknown, so refused, never read or ignored
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"rulesetVersion": 42})), NOW), Err(TrustError::Malformed));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"validUntil": "2026-10-13T00:00:00Z"})), NOW), Err(TrustError::Malformed));
    // not canonical
    let spaced = serde_json::to_string_pretty(&manifest_payload(json!({}))).unwrap();
    assert_eq!(c.verify_manifest(&jws_bytes(&hdr("ES256", MANIFEST_JWS_TYP, KID), &spaced, &k), NOW), Err(TrustError::PayloadNotCanonical));
    // kids and keys
    assert_eq!(c.verify_manifest(&manifest_jws("nope", &k, json!({"signing_key_kid": "nope"})), NOW), Err(TrustError::UnknownKid));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &sk(OTHER_SEED), json!({})), NOW), Err(TrustError::SignatureInvalid));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"signing_key_kid": "other"})), NOW), Err(TrustError::KidMismatch));
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, json!({"signing_key_kid": null})), NOW), Err(TrustError::KidMismatch));
    // the ROOT is not a ruleset-signing key
    assert_eq!(c.verify_manifest(&manifest_jws(ROOT_KID, &sk(ROOT_SEED), json!({"signing_key_kid": ROOT_KID})), NOW), Err(TrustError::UnknownKid));
    // field shapes
    for over in [
        json!({"ruleset_version": "42"}),
        json!({"ruleset_version": -1}),
        json!({"ruleset_version": null}),
        json!({"artifact_hash": "A".repeat(64)}),
        json!({"artifact_hash": "ab"}),
        json!({"artifact_url": ""}),
        json!({"valid_until": "soon"}),
        json!({"created_at": "soon"}),
    ] {
        assert_eq!(c.verify_manifest(&manifest_jws(KID, &k, over.clone()), NOW), Err(TrustError::Malformed), "{over}");
    }
    assert!(c.verify_manifest(&manifest_jws(KID, &k, json!({})), NOW).is_ok(), "control");
}

// ── time parsing ──

#[test]
fn rfc3339_utc_parsing() {
    assert_eq!(rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(rfc3339_utc("2026-01-01T00:00:00Z"), Some(1_767_225_600));
    assert_eq!(rfc3339_utc("2026-10-12T00:00:00Z"), Some(1_791_763_200));
    assert_eq!(rfc3339_utc("2028-02-29T12:34:56Z"), Some(1_835_440_496));
    assert_eq!(rfc3339_utc("2026-10-12T00:00:00.123456Z"), Some(1_791_763_200));
    for bad in [
        "2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-10-32T00:00:00Z",
        "2026-10-12T24:00:00Z", "2026-10-12T00:60:00Z", "2026-10-12T00:00:60Z", "2026-10-12T00:00:00",
        "2026-10-12T00:00:00+00:00", "2026-10-12t00:00:00Z", "2026-10-12T00:00:00z", "2026-10-12 00:00:00Z",
        "1969-12-31T23:59:59Z", "2026-10-12T00:00:00.Z", "2026-10-12", "", "2026-10-12T00:00:00ZZ",
    ] {
        assert_eq!(rfc3339_utc(bad), None, "{bad}");
    }
    assert_eq!(epoch_seconds(&json!(1_791_763_200u64)), Some(1_791_763_200));
    assert_eq!(epoch_seconds(&json!(-1)), None);
    assert_eq!(epoch_seconds(&json!(1.5)), None);
}

// ── structural guards ──

#[test]
fn t6_the_verifier_reads_no_environment_and_has_no_der_or_ed25519_path() {
    // whitespace removed first, so spacing cannot dodge the patterns; needles assembled so this file cannot match
    let src: String = include_str!("trust.rs").split_whitespace().collect();
    for banned in [
        ["std::", "env"].concat(),
        ["option_", "env!"].concat(),
        ["from_", "der("].concat(),
        ["ed25519", "_dalek"].concat(),
        ["Some(\"Ed", "DSA\")"].concat(),
        ["debug_", "assertions"].concat(),
    ] {
        assert!(!src.contains(&banned), "{banned} is not allowed in the verifier");
    }
    // the only cfg switch is the test root set
    let cfgs = src.matches("#[cfg(").count();
    let allowed = src.matches("#[cfg(any(test,k9o_test_trust_root))]").count()
        + src.matches("#[cfg(not(any(test,k9o_test_trust_root)))]").count()
        + src.matches("#[cfg(test)]").count();
    assert_eq!(cfgs, allowed, "a cfg switch other than the test root set");
}

#[test]
fn a_manifest_past_its_valid_until_is_refused_against_the_host_clock() {
    let c = core_with_keys();
    let k = sk(RULESET_SEED);
    // valid through the stated second, refused from the next (2026-10-12T00:00:00Z = 1_791_763_200)
    let m = manifest_jws(KID, &k, json!({}));
    assert!(c.verify_manifest(&m, 1_791_763_200).is_ok());
    assert_eq!(c.verify_manifest(&m, 1_791_763_201), Err(TrustError::ManifestExpired));
    assert_eq!(c.verify_manifest(&m, u64::MAX), Err(TrustError::ManifestExpired));
    // the same rule for the epoch-seconds form
    let e = manifest_jws(KID, &k, json!({"valid_until": NOW}));
    assert!(c.verify_manifest(&e, NOW).is_ok());
    assert_eq!(c.verify_manifest(&e, NOW + 1), Err(TrustError::ManifestExpired));
    // the clock is the host's: the same bytes verify at an earlier `now`, so nothing inside the core reads one
    assert_eq!(c.verify_manifest(&e, NOW - 1).map(|i| i.valid_until), Ok(Some(NOW)));
    // expiry is checked only after the signature: a forged expired manifest is still `signature_invalid`
    assert_eq!(c.verify_manifest(&manifest_jws(KID, &sk(OTHER_SEED), json!({"valid_until": 0})), NOW), Err(TrustError::SignatureInvalid));
    // a manifest that states no `valid_until` does not expire
    assert!(c.verify_manifest(&manifest_jws(KID, &k, json!({"valid_until": null})), u64::MAX).is_ok());
}
