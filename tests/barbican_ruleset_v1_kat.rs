//! The first Barbican ruleset's known-answer vector: `tests/vectors/barbican-ruleset-v1-kat.json`.
//!
//! `tests/vectors/barbican-ruleset-v1-rules.json` is the ruleset file byte for byte as the rules repository holds it at the
//! pinned commit (the vector's `source`), and its SHA-256 is recorded. The vector records, for that exact file:
//!
//! - `canonical_bytes_hex`: the bytes the ruleset key signs (`ruleset::canonical_bytes`, version and rules only, so
//!   the file's own layout is never signed), and `canonical_sha256`, their SHA-256 (a ruleset manifest's
//!   `artifact_hash`);
//! - `cases`: sample inputs, at least one per rule family plus clean inputs. Per case, `decision` and `rules` (the rule
//!   ids that fire, with their severity) are written by hand and never rewritten by this test; `matched` (every hit,
//!   with its form and span) is the core's full answer.
//!
//! This test checks the file against the core, and the wasm binding replays the SAME file
//! (`tests/replay/barbican-ruleset-v1-kat.node.cjs`), with its own JavaScript canonicaliser, so the two agree byte for byte.
//! `UPDATE_BARBICAN_RULESET_V1_KAT=1` rewrites the computed fields (`canonical_*`, `matched`), never `decision` or `rules`.

use k9o_keep_core::ruleset::{canonical_bytes, Rule, RulesetBlob};
use k9o_keep_core::verdict::{Decision, MatchedForm, Severity};
use k9o_keep_core::{Config, GuardCore};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::BTreeSet;

const VECTOR_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/barbican-ruleset-v1-kat.json");
const VECTOR_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sev_wire(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn sev_parse(s: &str) -> Severity {
    match s {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => panic!("unknown severity {other:?}"),
    }
}

fn decision_wire(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::Suspect => "suspect",
    }
}

fn form_wire(f: MatchedForm) -> &'static str {
    match f {
        MatchedForm::Raw => "raw",
        MatchedForm::Normalized => "normalized",
        MatchedForm::Fuzzy => "fuzzy",
    }
}

fn read_vector() -> Value {
    serde_json::from_str(&std::fs::read_to_string(VECTOR_PATH).expect("tests/vectors/barbican-ruleset-v1-kat.json")).expect("vector is JSON")
}

/// The rules file, exactly as committed. Its SHA-256 must be the one the vector records for the pinned commit.
fn rules_file(v: &Value) -> Vec<u8> {
    let name = v["rules_file"].as_str().expect("rules_file");
    let bytes = std::fs::read(format!("{VECTOR_DIR}/{name}")).expect("the rules file the vector names");
    assert_eq!(bytes.len() as u64, v["source"]["bytes"].as_u64().unwrap(), "rules file length differs from the pinned commit's");
    assert_eq!(hex(&sha2::Sha256::digest(&bytes)), v["source"]["sha256"].as_str().unwrap(), "rules file is not byte-identical to the pinned commit's");
    bytes
}

/// The ruleset as the signing tool reads it: `{ruleset_version, rules: [{id, pattern, severity}]}`, nothing else.
fn blob(bytes: &[u8]) -> RulesetBlob {
    let j: Value = serde_json::from_slice(bytes).expect("rules file is JSON");
    let top = j.as_object().expect("rules file is an object");
    assert!(top.len() == 2 && top.contains_key("rules") && top.contains_key("ruleset_version"), "rules file has exactly ruleset_version and rules");
    let rules = j["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| {
            let o = r.as_object().expect("rule is an object");
            assert_eq!(o.len(), 3, "a rule has exactly id, pattern, severity: {r}");
            Rule {
                id: r["id"].as_str().expect("id").to_string(),
                pattern: r["pattern"].as_str().expect("pattern").to_string(),
                severity: sev_parse(r["severity"].as_str().expect("severity")),
            }
        })
        .collect();
    RulesetBlob::unsigned(j["ruleset_version"].as_u64().expect("ruleset_version"), rules)
}

fn core_with(b: &RulesetBlob, v: &Value) -> GuardCore {
    let c = &v["config"];
    let d = Config::default();
    let mut g = GuardCore::new(Config {
        fail_open: c["fail_open"].as_bool().unwrap(),
        leet: c["leet"].as_bool().unwrap(),
        decode_depth: c["decode_depth"].as_u64().map(|n| n as u8).unwrap_or(d.decode_depth),
        // the vector screens exactly, as a host with no fuzzy block does
        fuzzy: None,
    });
    assert_eq!(g.load_ruleset_unsigned(b), Ok(b.ruleset_version));
    g
}

/// The core's full answer for one input, in the vector's shape.
fn matched_json(g: &GuardCore, text: &str) -> (Value, &'static str, &'static str) {
    let verdict = g.inspect_input(text, None);
    let m: Vec<Value> = verdict
        .matched
        .iter()
        .map(|m| json!({ "rule_id": m.rule_id, "severity": sev_wire(m.severity), "matched_form": form_wire(m.matched_form), "span": [m.span.0, m.span.1] }))
        .collect();
    (Value::Array(m), decision_wire(verdict.decision), verdict.reason.as_str())
}

/// Recompute every computed field from the committed rules file and the hand-written cases.
fn regenerate(v: &Value) -> Value {
    let b = blob(&rules_file(v));
    let canon = canonical_bytes(&b);
    let g = core_with(&b, v);
    let mut out = v.clone();
    out["ruleset_version"] = json!(b.ruleset_version);
    out["rule_count"] = json!(b.rules.len());
    out["canonical_bytes_len"] = json!(canon.len());
    out["canonical_bytes_hex"] = json!(hex(&canon));
    out["canonical_sha256"] = json!(hex(&sha2::Sha256::digest(&canon)));
    for c in out["cases"].as_array_mut().unwrap() {
        let (m, _, reason) = matched_json(&g, c["text"].as_str().unwrap());
        c["matched"] = m;
        c["reason"] = json!(reason);
    }
    out
}

#[test]
fn the_committed_vector_is_what_the_core_computes_from_the_committed_rules_file() {
    let v = read_vector();
    let want = serde_json::to_string_pretty(&regenerate(&v)).unwrap() + "\n";
    if std::env::var("UPDATE_BARBICAN_RULESET_V1_KAT").is_ok() {
        std::fs::write(VECTOR_PATH, &want).unwrap();
    }
    let have = std::fs::read_to_string(VECTOR_PATH).unwrap();
    assert_eq!(have, want, "barbican-ruleset-v1-kat.json drifted from what the core computes; a canonical-bytes change is a signing-format change, not a stale fixture");
}

#[test]
fn canonical_bytes_and_digest_are_the_recorded_ones() {
    let v = read_vector();
    let b = blob(&rules_file(&v));
    assert_eq!(b.ruleset_version, v["ruleset_version"].as_u64().unwrap());
    assert_eq!(b.rules.len() as u64, v["rule_count"].as_u64().unwrap());
    let canon = canonical_bytes(&b);
    assert_eq!(canon.len() as u64, v["canonical_bytes_len"].as_u64().unwrap());
    assert_eq!(hex(&canon), v["canonical_bytes_hex"].as_str().unwrap(), "canonical bytes moved");
    assert_eq!(hex(&sha2::Sha256::digest(&canon)), v["canonical_sha256"].as_str().unwrap());
    // the core's own digest (what a manifest's artifact_hash is checked against) is the same value
    assert_eq!(GuardCore::new(Config::default()).ruleset_digest(&b), v["canonical_sha256"].as_str().unwrap());
}

#[test]
fn every_case_reaches_its_hand_written_verdict() {
    let v = read_vector();
    let b = blob(&rules_file(&v));
    let g = core_with(&b, &v);
    let cases = v["cases"].as_array().unwrap();
    let mut families = BTreeSet::new();
    let mut clean = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (m, decision, reason) = matched_json(&g, c["text"].as_str().unwrap());
        assert_eq!(decision, c["decision"].as_str().unwrap(), "case {name}: decision");
        assert_eq!(reason, c["reason"].as_str().unwrap(), "case {name}: reason");
        assert_eq!(&m, &c["matched"], "case {name}: matched");
        let fired: BTreeSet<(String, String)> = m
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["rule_id"].as_str().unwrap().to_string(), x["severity"].as_str().unwrap().to_string()))
            .collect();
        let want: BTreeSet<(String, String)> = c["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["id"].as_str().unwrap().to_string(), x["severity"].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(fired, want, "case {name}: the rules that fire");
        if want.is_empty() {
            clean += 1;
        }
        for (id, _) in &want {
            families.insert(id.split('-').next().unwrap().to_string());
        }
    }
    // at least one case per rule family in the ruleset, and a clean input
    let in_ruleset: BTreeSet<String> = b.rules.iter().map(|r| r.id.split('-').next().unwrap().to_string()).collect();
    assert_eq!(families, in_ruleset, "every rule family has a case");
    assert!(clean >= 1, "at least one clean input");
}
