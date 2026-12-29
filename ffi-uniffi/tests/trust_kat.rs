//! Replays the shared trust vector (`../tests/vectors/trust-kat.json`) through THIS crate's public API, so the
//! uniffi surface itself is covered, not only the core underneath it. Runs only with the published test root.
#![cfg(k9o_test_trust_root)]

use base64::Engine;
use k9o_keep_core_ffi_uniffi::{uses_test_trust_root, KeepConfig, KeepCore, KeepError, KeepRule, KeepRulesetBlob, KeepSignedRulesetBlob};
use serde_json::Value;

fn vector() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/trust-kat.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn fresh() -> KeepCore {
    KeepCore::new(KeepConfig { fail_open: false, leet: true, decode_depth: 0, fuzzy: None }).unwrap()
}
fn with_keys(v: &Value) -> KeepCore {
    let c = fresh();
    c.load_key_manifest(v["keyManifest"]["jws"].as_str().unwrap().into(), v["now"].as_u64().unwrap()).unwrap();
    c
}
fn blob(b: &Value) -> KeepSignedRulesetBlob {
    KeepSignedRulesetBlob {
        ruleset_version: b["ruleset_version"].as_u64().unwrap(),
        rules: b["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| KeepRule {
                id: r["id"].as_str().unwrap().into(),
                pattern: r["pattern"].as_str().unwrap().into(),
                severity: r["severity"].as_str().unwrap().into(),
            })
            .collect(),
        signing_key_kid: b["signing_key_kid"].as_str().unwrap().into(),
        signature: base64::engine::general_purpose::STANDARD.decode(b["signature_b64"].as_str().unwrap()).unwrap(),
        created_at: b["created_at"].as_i64().unwrap(),
    }
}
fn token<T>(r: Result<T, KeepError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(KeepError::RulesetInvalid { reason } | KeepError::ConfigInvalid { reason } | KeepError::InputInvalid { reason }) => reason,
    }
}

#[test]
fn the_shared_vector_holds_through_the_uniffi_surface() {
    assert!(uses_test_trust_root());
    let v = vector();
    let now = v["now"].as_u64().unwrap();
    for c in v["keyManifestCases"].as_array().unwrap() {
        let core = fresh();
        if let Some(p) = c.get("preloadJws") {
            core.load_key_manifest(p.as_str().unwrap().into(), now).unwrap();
        }
        let got = token(core.load_key_manifest(c["jws"].as_str().unwrap().into(), now));
        assert_eq!(got, c["expect"].as_str().unwrap(), "key manifest case {}", c["name"]);
    }
    let core = with_keys(&v);
    assert_eq!(core.key_manifest_sequence(), v["keyManifest"]["sequence"].as_u64().unwrap());
    for c in v["manifestCases"].as_array().unwrap() {
        let r = with_keys(&v).verify_manifest(c["jws"].as_str().unwrap().into(), now);
        if let Ok(info) = &r {
            assert_eq!(info.ruleset_version, c["info"]["ruleset_version"].as_u64().unwrap());
            assert_eq!(info.artifact_hash.as_deref(), c["info"]["artifact_hash"].as_str());
            assert_eq!(info.valid_until, c["info"]["valid_until"].as_u64());
        }
        assert_eq!(token(r), c["expect"].as_str().unwrap(), "manifest case {}", c["name"]);
    }
    for c in v["rulesetCases"].as_array().unwrap() {
        let core = if c["loadKeys"].as_bool().unwrap() { with_keys(&v) } else { fresh() };
        if let Some(u) = c.get("preloadUnsigned") {
            core.load_ruleset_unsigned(KeepRulesetBlob { ruleset_version: u["ruleset_version"].as_u64().unwrap(), rules: vec![] }).unwrap();
        }
        if let Some(p) = c.get("preloadBlob") {
            core.load_ruleset_signed(blob(p)).unwrap();
        }
        assert_eq!(core.ruleset_digest(blob(&c["blob"])).unwrap(), c["digest"].as_str().unwrap(), "digest {}", c["name"]);
        let r = core.load_ruleset_signed(blob(&c["blob"]));
        if let Ok(ver) = &r {
            assert_eq!(*ver, c["version"].as_u64().unwrap());
        }
        assert_eq!(token(r), c["expect"].as_str().unwrap(), "ruleset case {}", c["name"]);
        assert_eq!(core.signed_floor(), c["signedFloor"].as_u64().unwrap(), "signed floor after {}", c["name"]);
        assert_eq!(core.active_ruleset_is_signed(), c["activeIsSigned"].as_bool().unwrap(), "provenance after {}", c["name"]);
        for p in c["probes"].as_array().unwrap() {
            let denied = core.inspect_input(p["text"].as_str().unwrap().into(), None).unwrap().decision == "deny";
            assert_eq!(denied, p["denied"].as_bool().unwrap(), "{} probe {}", c["name"], p["text"]);
        }
        if let Some(u) = c.get("thenUnsigned") {
            core.load_ruleset_unsigned(KeepRulesetBlob { ruleset_version: u["ruleset_version"].as_u64().unwrap(), rules: vec![] }).unwrap();
            let after = &c["afterUnsigned"];
            assert_eq!(core.signed_floor(), after["signedFloor"].as_u64().unwrap(), "floor after unsigned replace, {}", c["name"]);
            assert_eq!(core.active_ruleset_is_signed(), after["activeIsSigned"].as_bool().unwrap(), "provenance after unsigned replace, {}", c["name"]);
            for p in after["probes"].as_array().unwrap() {
                let denied = core.inspect_input(p["text"].as_str().unwrap().into(), None).unwrap().decision == "deny";
                assert_eq!(denied, p["denied"].as_bool().unwrap(), "after unsigned replace, {} probe {}", c["name"], p["text"]);
            }
        }
    }
}
