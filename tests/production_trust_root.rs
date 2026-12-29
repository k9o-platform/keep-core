//! A build WITHOUT the `k9o_test_trust_root` cfg: the release posture.
//!
//! * It trusts EXACTLY the committed production root set (`roots/production.json`), never a test root (P3).
//! * That file holds the 2026-12-21 ceremony roots, so the set is never empty here; material signed by the published
//!   TEST roots is refused with each case's `releaseExpect` (`unknown_kid` once the verifier reaches the kid lookup).
//! * The empty-set refusal (`trust_root_unavailable`, never a fallback) is proven in src/trust_tests.rs through an
//!   explicitly empty set, independent of what is compiled in.
//!
//! Compiled out when the cfg is set (the bindings' test build), where the opposite is true.
#![cfg(not(k9o_test_trust_root))]

use k9o_keep_core::ruleset::{Rule, RulesetBlob};
use k9o_keep_core::trust::{production_root_pins, trust_root_pins, uses_test_trust_root, RulesetRefusal, TrustError};
use k9o_keep_core::verdict::Severity;
use k9o_keep_core::{Config, GuardCore};
use serde_json::Value;

fn vector() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/trust-kat.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn a_production_build_does_not_trust_the_test_root() {
    assert!(!uses_test_trust_root());
    let embedded = trust_root_pins();
    for r in vector()["testRoots"].as_array().unwrap() {
        let (kid, pin) = (r["kid"].as_str().unwrap(), r["spki_sha256"].as_str().unwrap());
        assert!(!embedded.iter().any(|p| p.starts_with(&format!("{kid}=")) || p.ends_with(&format!("={pin}"))), "test root {kid} is embedded");
    }
}

#[test]
fn the_embedded_root_set_is_exactly_the_committed_production_file() {
    let committed = production_root_pins().expect("roots/production.json must parse, every root matching its pin");
    assert_eq!(trust_root_pins(), committed);
}

#[test]
fn the_production_set_is_the_ceremony_roots() {
    let pins = trust_root_pins();
    assert_eq!(pins.len(), 2, "barbican-root-a and barbican-root-b: {pins:?}");
    assert!(pins[0].starts_with("barbican-root-a=") && pins[1].starts_with("barbican-root-b="), "{pins:?}");
}

#[test]
fn every_test_root_signed_key_manifest_is_refused_and_nothing_can_load() {
    let v = vector();
    let now = v["now"].as_u64().unwrap();
    let mut c = GuardCore::new(Config::default());
    for case in v["keyManifestCases"].as_array().unwrap() {
        let got = c.load_key_manifest(case["jws"].as_str().unwrap(), now).map(|_| ()).map_err(|e| e.reason()).err().unwrap_or("ok");
        assert_eq!(got, case["releaseExpect"].as_str().unwrap(), "case {}", case["name"]);
        // the same answer at any time: no window can make a test kid a production root
        for t in [0u64, u64::MAX] {
            let at = c.load_key_manifest(case["jws"].as_str().unwrap(), t).map(|_| ()).map_err(|e| e.reason()).err().unwrap_or("ok");
            assert_eq!(at, got, "case {} at {t}", case["name"]);
        }
    }
    assert!(c.trusted_kids().is_empty() && c.key_manifest_sequence() == 0);
    assert_eq!(c.load_key_manifest("a.b.c", now), Err(TrustError::Malformed));
    let blob = RulesetBlob {
        ruleset_version: 1,
        rules: vec![Rule { id: "x".into(), pattern: "y".into(), severity: Severity::Low }],
        signing_key_kid: "kat-test-key-1".into(),
        signature: vec![1u8; 64],
        created_at: 0,
    };
    assert_eq!(c.load_ruleset_signed(&blob), Err(RulesetRefusal::UnknownKid));
    assert_eq!(c.ruleset_version(), 0);
}
