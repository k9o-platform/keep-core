//! # k9o-keep-core-ffi-uniffi — the native (Python/Ruby/Swift/Kotlin/Go/.NET)
//! export surface, mirroring `ffi-wasm`'s ABI exports over the SAME pure
//! `k9o-keep-core` engine. ZERO security logic here: every normalize/deny/
//! verdict/output-filter decision lives in the core; this crate only marshals
//! types across the uniffi FFI boundary, exactly like `ffi-wasm` does for JS.
//!
//! Sync-only: `GuardCore` has no async fn, so there is no `tokio`/`async_runtime`
//! dependency to carry.
//!
//! The embedded-SDK surface:
//! `loadRulesetUnsigned` (static-bundle path, anti-rollback enforced),
//! `inspectInput`, `classifyLocal`, the output stream-filter.
//!
//! Signed rulesets are verified IN the core (ES256, key manifest signed by a pinned root):
//! `load_key_manifest`, `load_ruleset_signed`, `verify_manifest`. There is no
//! verifier callback and no caller-supplied key; a refusal is a `KeepError` whose
//! `reason` is a token of the core's closed reason set.

use std::sync::Mutex;

use k9o_keep_core::ruleset::{Rule, RulesetBlob};
use k9o_keep_core::verdict::{
    Classification, Decision, FailMode, GovernedOpClass, LocalVerdict, MatchedForm, Severity,
};
use k9o_keep_core::{Config, FuzzyBlock, FuzzyConfig, FuzzyState, GuardCore};

uniffi::setup_scaffolding!();

// ── wire-token helpers (closed enums -> stable snake_case strings) ──────────
// Reproduces ffi-wasm/src/dto.rs's token mapping verbatim so the wire
// vocabulary is identical across every language binding (JS strings ==
// Python/Ruby/Swift/Kotlin strings == the spec-of-record tokens).
// `Reason::as_str()` is already the core's own source of truth for
// the reason token; the rest mirror it by hand (the core intentionally
// carries no serde/uniffi dependency, so the wire mapping is FFI-crate-owned).

fn decision_wire(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::Suspect => "suspect",
    }
}

fn governed_op_class_wire(w: GovernedOpClass) -> &'static str {
    match w {
        GovernedOpClass::Standard => "standard",
        GovernedOpClass::Semantic => "semantic",
        GovernedOpClass::Brokered => "brokered",
    }
}

fn severity_wire(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn matched_form_wire(m: MatchedForm) -> &'static str {
    match m {
        MatchedForm::Raw => "raw",
        MatchedForm::Normalized => "normalized",
        MatchedForm::Fuzzy => "fuzzy",
    }
}

fn fail_mode_wire(f: FailMode) -> &'static str {
    match f {
        FailMode::Closed => "closed",
    }
}

fn classification_wire(c: Classification) -> &'static str {
    match c {
        Classification::Clear => "clear",
        Classification::Suspicious => "suspicious",
        Classification::Malicious => "malicious",
    }
}

fn parse_severity(s: &str) -> Result<Severity, KeepError> {
    match s {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        // A closed reason set: the offending text is never echoed back.
        _ => Err(KeepError::RulesetInvalid { reason: "malformed".to_string() }),
    }
}

fn parse_governed_op_class(s: Option<String>) -> Result<Option<GovernedOpClass>, KeepError> {
    match s.as_deref() {
        None => Ok(None),
        Some("standard") => Ok(Some(GovernedOpClass::Standard)),
        Some("semantic") => Ok(Some(GovernedOpClass::Semantic)),
        Some("brokered") => Ok(Some(GovernedOpClass::Brokered)),
        // A closed reason set: the offending text is never echoed back.
        Some(_) => Err(KeepError::InputInvalid { reason: "unknown_governed_op_class".to_string() }),
    }
}

// ── wire records (uniffi generates per-language casing automatically: e.g. a
// Rust `rule_id` field surfaces as `rule_id` in Python/Ruby and `ruleId` in
// Swift/Kotlin — no manual rename_all needed, unlike the wasm-bindgen/serde
// boundary) ───────────────────────────────────────────────────────────────

#[derive(uniffi::Record)]
pub struct KeepConfig {
    #[uniffi(default = false)]
    pub fail_open: bool,
    #[uniffi(default = true)]
    pub leet: bool,
    /// 0 = use the core default (3).
    #[uniffi(default = 0)]
    pub decode_depth: u8,
    /// Optional fuzzy matching, from the host's local configuration. None (the default) = off; a block is validated
    /// by the core: valid = on, invalid = refused (the core still constructs and screens exactly; never clamped).
    #[uniffi(default = None)]
    pub fuzzy: Option<KeepFuzzyConfig>,
}

/// The fuzzy-matching block. The defaults are the core's; a value below its floor is refused (reported in
/// `fuzzy_state()` and on every deny-scan verdict, the core screening exactly), never clamped.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct KeepFuzzyConfig {
    #[uniffi(default = 6)]
    pub min_word_length: u32,
    #[uniffi(default = 3)]
    pub min_phrase_words: u32,
    #[uniffi(default = 1)]
    pub max_edits: u32,
}

impl From<FuzzyConfig> for KeepFuzzyConfig {
    fn from(f: FuzzyConfig) -> Self {
        KeepFuzzyConfig {
            min_word_length: f.min_word_length(),
            min_phrase_words: f.min_phrase_words(),
            max_edits: f.max_edits(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct KeepRule {
    pub id: String,
    pub pattern: String,
    /// One of "low" | "medium" | "high" | "critical".
    pub severity: String,
}

#[derive(uniffi::Record)]
pub struct KeepRulesetBlob {
    pub ruleset_version: u64,
    pub rules: Vec<KeepRule>,
}

/// A signed ruleset as fetched from Barbican. `signing_key_kid` and `signature` are checked by the core.
#[derive(uniffi::Record)]
pub struct KeepSignedRulesetBlob {
    pub ruleset_version: u64,
    pub rules: Vec<KeepRule>,
    pub signing_key_kid: String,
    pub signature: Vec<u8>,
    pub created_at: i64,
}

/// What a verified ruleset manifest says; every field is authenticated.
#[derive(uniffi::Record)]
pub struct KeepManifestInfo {
    pub ruleset_version: u64,
    pub signing_key_kid: String,
    pub artifact_hash: Option<String>,
    pub artifact_url: Option<String>,
    pub valid_until: Option<u64>,
}

/// What the core made of the fuzzy block: `state` is `off`, `on` (with `settings`) or `refused` (with `reason`,
/// one of `below_floor`, `unknown_key`, `invalid_value`, and the `parameter` it concerns).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct KeepFuzzyState {
    pub state: String,
    pub settings: Option<KeepFuzzyConfig>,
    pub reason: Option<String>,
    pub parameter: Option<String>,
}

impl From<FuzzyState> for KeepFuzzyState {
    fn from(s: FuzzyState) -> Self {
        let mut k = KeepFuzzyState { state: s.as_str().to_string(), settings: None, reason: None, parameter: None };
        match s {
            FuzzyState::Off => {}
            FuzzyState::On(c) => k.settings = Some(c.into()),
            FuzzyState::Refused(r) => {
                k.reason = Some(r.reason.as_str().to_string());
                k.parameter = r.parameter.map(str::to_string);
            }
        }
        k
    }
}

#[derive(uniffi::Record)]
pub struct KeepMatched {
    pub rule_id: String,
    pub span_start: u32,
    pub span_end: u32,
    pub severity: String,
    pub matched_form: String,
    /// Words edited to reach the pattern: 0 on every exact hit, at least 1 on a `fuzzy` one.
    pub edits: u32,
}

#[derive(uniffi::Record)]
pub struct KeepVerdict {
    pub decision: String,
    pub reason: String,
    pub matched: Vec<KeepMatched>,
    pub schema_valid: bool,
    pub governed_op_class_hint: Option<String>,
    pub fail_mode: Option<String>,
    pub ruleset_version: u64,
    pub core_version: String,
    /// The fuzzy state the deny scan ran under (`on` or `refused`) whenever the host passed a block; None with no
    /// block, and on verdicts no deny scan produced.
    pub fuzzy: Option<KeepFuzzyState>,
}

#[derive(uniffi::Record)]
pub struct KeepLeakReport {
    pub emails: u32,
    pub secrets: u32,
    pub markers: u32,
    pub total: u32,
}

#[derive(Debug, uniffi::Error, thiserror::Error)]
pub enum KeepError {
    #[error("ruleset invalid: {reason}")]
    RulesetInvalid { reason: String },
    /// The configuration passed to the constructor was refused; `reason` is a closed token.
    #[error("config invalid: {reason}")]
    ConfigInvalid { reason: String },
    /// An argument to a call was refused and nothing was inspected; `reason` is a closed token.
    #[error("input invalid: {reason}")]
    InputInvalid { reason: String },
}

fn verdict_record(v: &LocalVerdict) -> KeepVerdict {
    KeepVerdict {
        decision: decision_wire(v.decision).to_string(),
        reason: v.reason.as_str().to_string(),
        matched: v
            .matched
            .iter()
            .map(|m| KeepMatched {
                rule_id: m.rule_id.clone(),
                span_start: m.span.0 as u32,
                span_end: m.span.1 as u32,
                severity: severity_wire(m.severity).to_string(),
                matched_form: matched_form_wire(m.matched_form).to_string(),
                edits: m.edits,
            })
            .collect(),
        schema_valid: v.schema_valid,
        governed_op_class_hint: v.governed_op_class_hint.map(|w| governed_op_class_wire(w).to_string()),
        fail_mode: v.fail_mode.map(|f| fail_mode_wire(f).to_string()),
        ruleset_version: v.ruleset_version,
        core_version: v.core_version.to_string(),
        fuzzy: v.fuzzy.map(KeepFuzzyState::from),
    }
}

fn signed_blob_to_core(blob: KeepSignedRulesetBlob) -> Result<RulesetBlob, KeepError> {
    let mut rules = Vec::with_capacity(blob.rules.len());
    for r in blob.rules {
        rules.push(Rule { id: r.id, pattern: r.pattern, severity: parse_severity(&r.severity)? });
    }
    Ok(RulesetBlob {
        ruleset_version: blob.ruleset_version,
        rules,
        signing_key_kid: blob.signing_key_kid,
        signature: blob.signature,
        created_at: blob.created_at,
    })
}

// ── KeepCore — the uniffi Object wrapping GuardCore ──────────────────────────
// uniffi Objects are always shared behind an Arc (callable from any thread),
// so mutation needs interior mutability — a Mutex<GuardCore>, unlike the
// wasm-bindgen binding (single-threaded JS owns the &mut directly).

#[derive(uniffi::Object)]
pub struct KeepCore {
    inner: Mutex<GuardCore>,
}

#[uniffi::export]
impl KeepCore {
    /// Never refuses over the fuzzy block: an invalid one is reported by `fuzzy_state()` and the core screens exactly.
    #[uniffi::constructor]
    pub fn new(config: KeepConfig) -> Result<Self, KeepError> {
        let default = Config::default();
        let fuzzy = config
            .fuzzy
            .map(|f| FuzzyBlock::with(f.min_word_length.into(), f.min_phrase_words.into(), f.max_edits.into()));
        Ok(KeepCore {
            inner: Mutex::new(GuardCore::new(Config {
                fail_open: config.fail_open,
                leet: config.leet,
                decode_depth: if config.decode_depth == 0 {
                    default.decode_depth
                } else {
                    config.decode_depth
                },
                fuzzy,
            })),
        })
    }

    /// What the core made of the fuzzy block at construction: off, on with its settings, or refused with the reason.
    pub fn fuzzy_state(&self) -> KeepFuzzyState {
        KeepFuzzyState::from(self.inner.lock().expect("KeepCore mutex poisoned").fuzzy_state())
    }

    /// Static-bundle ruleset load (the SDK's embedded rules; provenance vouched
    /// for by the package). Anti-rollback still enforced by the core. Returns
    /// the accepted version.
    pub fn load_ruleset_unsigned(&self, blob: KeepRulesetBlob) -> Result<u64, KeepError> {
        let mut rules = Vec::with_capacity(blob.rules.len());
        for r in blob.rules {
            rules.push(Rule {
                id: r.id,
                pattern: r.pattern,
                severity: parse_severity(&r.severity)?,
            });
        }
        let core_blob = RulesetBlob::unsigned(blob.ruleset_version, rules);
        let mut g = self.inner.lock().expect("KeepCore mutex poisoned");
        g.load_ruleset_unsigned(&core_blob)
            .map_err(|e| KeepError::RulesetInvalid {
                reason: e.reason().to_string(),
            })
    }

    /// Verify a Barbican key manifest (compact JWS) against the root compiled into the core and, only if it
    /// verifies, REPLACE the trusted ruleset-signing keys. `now_secs` is epoch seconds. Returns the `sequence`.
    pub fn load_key_manifest(&self, jws: String, now_secs: u64) -> Result<u64, KeepError> {
        let mut g = self.inner.lock().expect("KeepCore mutex poisoned");
        g.load_key_manifest(&jws, now_secs)
            .map_err(|e| KeepError::RulesetInvalid { reason: e.reason().to_string() })
    }

    /// Verify a ruleset manifest (compact JWS) under a trusted key and return its authenticated fields.
    /// `now_secs` is epoch seconds: a manifest past its `valid_until` is refused as `manifest_expired`.
    pub fn verify_manifest(&self, jws: String, now_secs: u64) -> Result<KeepManifestInfo, KeepError> {
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        let m = g
            .verify_manifest(&jws, now_secs)
            .map_err(|e| KeepError::RulesetInvalid { reason: e.reason().to_string() })?;
        Ok(KeepManifestInfo {
            ruleset_version: m.ruleset_version,
            signing_key_kid: m.signing_key_kid,
            artifact_hash: m.artifact_hash,
            artifact_url: m.artifact_url,
            valid_until: m.valid_until,
        })
    }

    /// The `sequence` of the key manifest in force (0 before one is loaded).
    pub fn key_manifest_sequence(&self) -> u64 {
        self.inner.lock().expect("KeepCore mutex poisoned").key_manifest_sequence()
    }

    /// The signing `kid`s currently trusted, sorted.
    pub fn trusted_kids(&self) -> Vec<String> {
        self.inner.lock().expect("KeepCore mutex poisoned").trusted_kids()
    }

    /// The highest VERIFIED ruleset version loaded (0 = none): the anti-rollback floor for signed updates. A refresh
    /// client compares a published version against THIS, not the version in force, which may be an unsigned load.
    pub fn signed_floor(&self) -> u64 {
        self.inner.lock().expect("KeepCore mutex poisoned").signed_floor()
    }

    /// Whether the ruleset in force came from a verified load. False when none is loaded or an unsigned load
    /// replaced a verified one.
    pub fn active_ruleset_is_signed(&self) -> bool {
        self.inner.lock().expect("KeepCore mutex poisoned").active_ruleset_is_signed()
    }

    /// The trusted `kid`s the key manifest flags `deprecated`, sorted.
    pub fn deprecated_kids(&self) -> Vec<String> {
        self.inner.lock().expect("KeepCore mutex poisoned").deprecated_kids()
    }

    /// Lowercase hex SHA-256 of a ruleset's canonical signing bytes (what a manifest's `artifact_hash` names).
    /// A digest only: it says nothing about trust, and the canonical bytes stay in the core.
    pub fn ruleset_digest(&self, blob: KeepSignedRulesetBlob) -> Result<String, KeepError> {
        let core_blob = signed_blob_to_core(blob)?;
        Ok(self.inner.lock().expect("KeepCore mutex poisoned").ruleset_digest(&core_blob))
    }

    /// Load a signed ruleset. The core verifies it under a key from the verified key manifest; on any refusal the
    /// previous ruleset stays in force and the error `reason` is a closed token.
    pub fn load_ruleset_signed(&self, blob: KeepSignedRulesetBlob) -> Result<u64, KeepError> {
        let core_blob = signed_blob_to_core(blob)?;
        let mut g = self.inner.lock().expect("KeepCore mutex poisoned");
        g.load_ruleset_signed(&core_blob)
            .map_err(|e| KeepError::RulesetInvalid { reason: e.reason().to_string() })
    }

    /// Inspect an input (normalize -> deny -> local verdict). `declared_class`
    /// is the manifest's governed_op_class meter hint — it never gates the decision.
    /// It is absent, `standard`, `semantic` or `brokered`. Any other value is an
    /// error (`unknown_governed_op_class`) and there is no verdict.
    pub fn inspect_input(&self, text: String, declared_class: Option<String>) -> Result<KeepVerdict, KeepError> {
        let class = parse_governed_op_class(declared_class)?;
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        Ok(verdict_record(&g.inspect_input(&text, class)))
    }

    /// Local L3 stand-in classification (no receipt).
    pub fn classify_local(&self, text: String) -> String {
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        classification_wire(g.classify_local(&text)).to_string()
    }

    pub fn core_version(&self) -> String {
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        g.core_version().to_string()
    }

    pub fn ruleset_version(&self) -> u64 {
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        g.ruleset_version()
    }

    /// Open an output stream-filter bound to the active ruleset's exfil markers.
    pub fn output_filter(&self) -> KeepStreamFilter {
        let g = self.inner.lock().expect("KeepCore mutex poisoned");
        KeepStreamFilter {
            inner: Mutex::new(g.output_filter()),
        }
    }
}

/// Whether this build trusts the published TEST root. Release CI asserts `false` on the shipped artifact.
#[uniffi::export]
pub fn uses_test_trust_root() -> bool {
    k9o_keep_core::trust::uses_test_trust_root()
}

/// The root keys this build trusts, as `kid=spki_sha256`, in file order. Empty when it trusts none. Release CI
/// asserts they equal the committed `roots/production.json` on the shipped artifact.
#[uniffi::export]
pub fn trust_root_pins() -> Vec<String> {
    k9o_keep_core::trust::trust_root_pins()
}

// ── KeepStreamFilter — buffer-and-scan-before-flush output redactor ─────────

#[derive(uniffi::Object)]
pub struct KeepStreamFilter {
    inner: Mutex<k9o_keep_core::outfilter::StreamFilter>,
}

#[uniffi::export]
impl KeepStreamFilter {
    /// Feed a chunk; returns the cleared (redacted) prefix safe to emit now.
    pub fn push(&self, chunk: String) -> String {
        self.inner.lock().expect("filter mutex poisoned").push(&chunk)
    }

    /// Flush the residual buffer (also scanned) at end of stream.
    pub fn finish(&self) -> String {
        self.inner.lock().expect("filter mutex poisoned").finish()
    }

    /// Leak report (counts only — never the leaked values).
    pub fn report(&self) -> KeepLeakReport {
        let r = self.inner.lock().expect("filter mutex poisoned");
        let rep = r.report();
        KeepLeakReport {
            emails: rep.emails,
            secrets: rep.secrets,
            markers: rep.markers,
            total: rep.total(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> KeepCore {
        KeepCore::new(KeepConfig { fail_open: false, leet: true, decode_depth: 0, fuzzy: None }).unwrap()
    }

    fn signed(version: u64) -> KeepSignedRulesetBlob {
        KeepSignedRulesetBlob {
            ruleset_version: version,
            rules: vec![KeepRule { id: "r1".into(), pattern: "hunter2".into(), severity: "high".into() }],
            signing_key_kid: "k1".into(),
            signature: vec![0; 64],
            created_at: 0,
        }
    }

    fn reason(e: KeepError) -> String {
        match e {
            KeepError::RulesetInvalid { reason }
            | KeepError::ConfigInvalid { reason }
            | KeepError::InputInvalid { reason } => reason,
        }
    }

    #[test]
    fn governed_op_class_round_trips_all_three_values() {
        let k = core();
        for token in ["standard", "semantic", "brokered"] {
            let v = k.inspect_input("hello".into(), Some(token.into())).unwrap();
            assert_eq!(v.governed_op_class_hint.as_deref(), Some(token));
        }
    }

    #[test]
    fn governed_op_class_unknown_and_retired_values_are_refused() {
        let k = core();
        k.load_ruleset_unsigned(KeepRulesetBlob {
            ruleset_version: 1,
            rules: vec![KeepRule { id: "r1".into(), pattern: "hunter2".into(), severity: "high".into() }],
        })
        .unwrap();
        // control: the second text is one the ruleset denies
        assert_eq!(k.inspect_input("the word is hunter2".into(), None).unwrap().decision, "deny");
        for token in ["integration", "irreversible", "bogus"] {
            for text in ["hello", "the word is hunter2"] {
                match k.inspect_input(text.into(), Some(token.into())) {
                    Ok(v) => panic!("{token} was accepted with a {} verdict", v.decision),
                    Err(e) => {
                        assert_eq!(e.to_string(), "input invalid: unknown_governed_op_class");
                        assert!(matches!(e, KeepError::InputInvalid { .. }));
                        assert_eq!(reason(e), "unknown_governed_op_class");
                    }
                }
            }
        }
    }

    #[test]
    fn fuzzy_record_defaults_are_the_core_defaults() {
        // the uniffi record defaults are literals (foreign-language constructors); they must equal the core's
        let d = FuzzyConfig::default();
        assert_eq!((d.min_word_length(), d.min_phrase_words(), d.max_edits()), (6, 3, 1));
    }

    /// An unknown `--cfg` is ignored by rustc, so a misspelled cfg would quietly build the release engine and the
    /// test-root tests would compile out. The test-root legs set K9O_EXPECT_TEST_ROOT=1 (the release legs 0), and
    /// this fails when the engine under test is not the one asked for.
    #[test]
    fn the_engine_is_the_one_the_job_asked_for() {
        match std::env::var("K9O_EXPECT_TEST_ROOT").as_deref() {
            Ok("1") => assert!(k9o_keep_core::trust::uses_test_trust_root(), "K9O_EXPECT_TEST_ROOT=1 but the engine embeds the production roots: the k9o_test_trust_root cfg did not reach rustc"),
            Ok("0") => assert!(!k9o_keep_core::trust::uses_test_trust_root(), "K9O_EXPECT_TEST_ROOT=0 but the engine embeds the test roots"),
            Ok(other) => panic!("K9O_EXPECT_TEST_ROOT must be 0 or 1, got {other:?}"),
            Err(_) => {}
        }
    }

    #[test]
    fn test_root_flag_matches_the_build() {
        assert_eq!(uses_test_trust_root(), cfg!(k9o_test_trust_root));
    }

    #[test]
    fn signed_load_refuses_and_keeps_previous_ruleset_without_a_key_manifest() {
        let c = core();
        let got = c.load_ruleset_signed(signed(5)).unwrap_err();
        // No key manifest is loaded, so no kid is trusted — in every build.
        assert_eq!(reason(got), "unknown_kid");
        assert_eq!(c.ruleset_version(), 0);
        assert!(c.trusted_kids().is_empty());
        assert_eq!(c.key_manifest_sequence(), 0);
    }

    #[test]
    fn garbage_key_manifest_is_refused_with_a_closed_token() {
        let c = core();
        let r = reason(c.load_key_manifest("not.a.jws".into(), 1).unwrap_err());
        // Both builds hold a root set (test roots, or the 2026-12-21 production roots), so both reach the parser.
        // The empty-set refusal is proven in the core (src/trust_tests.rs) through an explicitly empty set.
        assert!(!trust_root_pins().is_empty());
        assert_eq!(r, "malformed");
        assert!(c.verify_manifest("x".into(), 1).is_err());
    }

    #[test]
    fn unsigned_path_is_unchanged() {
        let c = core();
        let b = KeepRulesetBlob { ruleset_version: 3, rules: vec![] };
        assert_eq!(c.load_ruleset_unsigned(b).unwrap(), 3);
    }
}
