//! Replays the shared fuzzy vector (`../tests/vectors/fuzzy-kat.json`) through THIS crate's public API, so the
//! uniffi surface (the config record, the constructor's refusals, the verdict record) is covered, not only the core.

use k9o_keep_core_ffi_uniffi::{KeepConfig, KeepCore, KeepError, KeepFuzzyConfig, KeepFuzzyState, KeepRule, KeepRulesetBlob, KeepVerdict};
use serde_json::{json, Value};

fn vector() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/fuzzy-kat.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// The block as a host passes it, with absent parameters at the record defaults (6, 3, 1).
fn block(v: &Value) -> Option<KeepFuzzyConfig> {
    if v.is_null() {
        return None;
    }
    let u = |k: &str, d: u32| v.get(k).map_or(d, |x| x.as_u64().unwrap() as u32);
    Some(KeepFuzzyConfig {
        min_word_length: u("min_word_length", 6),
        min_phrase_words: u("min_phrase_words", 3),
        max_edits: u("max_edits", 1),
    })
}

fn build(fuzzy: Option<KeepFuzzyConfig>) -> Result<KeepCore, KeepError> {
    KeepCore::new(KeepConfig { fail_open: false, leet: true, decode_depth: 0, fuzzy })
}

fn state_json(s: &KeepFuzzyState) -> Value {
    let mut j = json!({ "state": s.state });
    if let Some(f) = &s.settings {
        j["min_word_length"] = json!(f.min_word_length);
        j["min_phrase_words"] = json!(f.min_phrase_words);
        j["max_edits"] = json!(f.max_edits);
    }
    if let Some(r) = &s.reason {
        j["reason"] = json!(r);
    }
    if let Some(p) = &s.parameter {
        j["parameter"] = json!(p);
    }
    j
}

fn settings(f: &Option<KeepFuzzyState>) -> Value {
    f.as_ref().map_or(Value::Null, state_json)
}

/// The vector cases this binding skips, by id: its record carries only the three typed parameters, so a block with
/// any other key or a non-integer value cannot be expressed. The wasm replay (tests/replay/fuzzy-kat.node.cjs) runs
/// every one of them and reads these two lists back to prove it; the test below proves the lists are exactly the
/// cases that cannot be expressed, so neither can drift.
pub const SKIPPED_CASES: &[&str] = &["refused_unknown_key_screens_exactly", "refused_invalid_value_screens_exactly"];
pub const SKIPPED_CONFIG_CASES: &[&str] = &["unknown_key", "string_value", "fractional_value", "negative_value"];

/// The record can only carry the three typed parameters: a case with any other key or a non-integer value is
/// free-form only (the wasm binding covers it).
fn expressible(v: &Value) -> bool {
    v.is_null()
        || v.as_object().unwrap().iter().all(|(k, x)| ["min_word_length", "min_phrase_words", "max_edits"].contains(&k.as_str()) && x.is_u64())
}

fn verdict_json(v: &KeepVerdict) -> Value {
    json!({
        "decision": v.decision,
        "matched": v.matched.iter().map(|m| {
            let mut j = json!({
                "rule_id": m.rule_id,
                "span": [m.span_start, m.span_end],
                "severity": m.severity,
                "matched_form": m.matched_form,
            });
            if m.edits != 0 {
                j["edits"] = json!(m.edits);
            }
            j
        }).collect::<Vec<_>>(),
        "fuzzy": settings(&v.fuzzy),
    })
}

#[test]
fn the_shared_fuzzy_vector_holds_through_the_uniffi_surface() {
    let v = vector();
    let rules = || {
        v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| KeepRule {
                id: r["id"].as_str().unwrap().into(),
                pattern: r["pattern"].as_str().unwrap().into(),
                severity: r["severity"].as_str().unwrap().into(),
            })
            .collect()
    };
    // census: the skip lists are exactly the cases the record cannot express
    for (section, skipped) in [("cases", SKIPPED_CASES), ("config_cases", SKIPPED_CONFIG_CASES)] {
        let ids: Vec<&str> = v[section].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        for id in skipped {
            assert!(ids.contains(id), "{section}: skipped id {id} is not in the vector");
        }
        for c in v[section].as_array().unwrap() {
            let id = c["name"].as_str().unwrap();
            assert_eq!(skipped.contains(&id), !expressible(&c["fuzzy"]), "{section} {id}: skip list and expressibility disagree");
        }
    }
    for c in v["cases"].as_array().unwrap() {
        if SKIPPED_CASES.contains(&c["name"].as_str().unwrap()) {
            continue;
        }
        let core = build(block(&c["fuzzy"])).expect("the constructor never refuses over the fuzzy block");
        if !c["fuzzy"].is_null() {
            assert_eq!(state_json(&core.fuzzy_state()), c["expect"]["fuzzy"], "case {} fuzzy_state", c["name"]);
        }
        core.load_ruleset_unsigned(KeepRulesetBlob { ruleset_version: v["ruleset_version"].as_u64().unwrap(), rules: rules() })
            .unwrap();
        let got = verdict_json(&core.inspect_input(c["text"].as_str().unwrap().into(), None).unwrap());
        assert_eq!(got, c["expect"], "case {}", c["name"]);
    }
    for c in v["config_cases"].as_array().unwrap() {
        if SKIPPED_CONFIG_CASES.contains(&c["name"].as_str().unwrap()) {
            assert_eq!(c["free_form_only"].as_bool(), Some(true), "config case {}", c["name"]);
            continue;
        }
        let core = match build(block(&c["fuzzy"])) {
            Ok(core) => core,
            Err(KeepError::ConfigInvalid { reason } | KeepError::RulesetInvalid { reason } | KeepError::InputInvalid { reason }) => panic!("config case {}: refused construction ({reason})", c["name"]),
        };
        assert_eq!(state_json(&core.fuzzy_state()), c["expect"], "config case {}", c["name"]);
    }
    let off = build(None).unwrap();
    assert_eq!(state_json(&off.fuzzy_state()), json!({ "state": "off" }));
}
