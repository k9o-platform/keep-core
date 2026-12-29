//! Wire DTOs + conversions between JS-facing JSON and the pure core types.
//!
//! The core (`k9o-keep-core`) carries zero serde / wasm dependency. All marshaling
//! lives here: JS objects → core inputs (Config, RulesetBlob) and core outputs
//! (LocalVerdict, LeakReport) → JS objects. Closed enums cross the boundary as
//! their stable snake_case wire tokens (the same tokens `verdict::Reason::as_str`
//! emits), never as integers — so the JS SDK reads stable strings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use k9o_keep_core::ruleset::{Rule, RulesetBlob};
use k9o_keep_core::verdict::{
    Classification, Decision, FailMode, GovernedOpClass, LocalVerdict, Matched, MatchedForm, Severity,
};
use k9o_keep_core::{outfilter::LeakReport, Config, FuzzyBlock, FuzzyState, FuzzyValue};

/// Error returned to JS when an input DTO is structurally invalid.
#[derive(Debug)]
pub struct DtoError(pub String);

impl std::fmt::Display for DtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ── wire-token helpers (closed enums → stable snake_case) ───────────────────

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

pub fn classification_wire(c: Classification) -> &'static str {
    match c {
        Classification::Clear => "clear",
        Classification::Suspicious => "suspicious",
        Classification::Malicious => "malicious",
    }
}

fn parse_severity(s: &str) -> Result<Severity, DtoError> {
    match s {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(DtoError(format!("unknown severity '{other}'"))),
    }
}

/// Parse an optional declared governed-operation class (the manifest meter hint).
pub fn parse_governed_op_class(s: Option<String>) -> Result<Option<GovernedOpClass>, DtoError> {
    match s.as_deref() {
        None => Ok(None),
        Some("standard") => Ok(Some(GovernedOpClass::Standard)),
        Some("semantic") => Ok(Some(GovernedOpClass::Semantic)),
        Some("brokered") => Ok(Some(GovernedOpClass::Brokered)),
        // A closed reason set: the offending text is never echoed back.
        Some(_) => Err(DtoError("unknown_governed_op_class".to_string())),
    }
}

// ── inputs (JS → core) ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ConfigDto {
    #[serde(default)]
    pub fail_open: bool,
    #[serde(default = "default_true")]
    pub leet: bool,
    #[serde(default)]
    pub decode_depth: Option<u8>,
    /// Optional fuzzy matching. Absent or `null` = off; an object = a block for the core to validate. Read as a map
    /// of untyped values, not a struct, so neither an unknown key nor a value of the wrong type can fail
    /// construction or be silently ignored: the core refuses the block and screens exactly ([`FuzzyState`]).
    #[serde(default)]
    pub fuzzy: Option<FuzzyBlockDto>,
}

/// The block as JS gave it: an object of parameters, or (refused as `invalid_value`) anything else.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum FuzzyBlockDto {
    Map(BTreeMap<String, FuzzyValueDto>),
    NotAnObject(serde::de::IgnoredAny),
}

/// One parameter's value as JS gave it.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum FuzzyValueDto {
    Number(f64),
    Other(serde::de::IgnoredAny),
}

impl FuzzyValueDto {
    fn into_core(&self) -> FuzzyValue {
        match self {
            // a JS number that is an exact non-negative integer (2^53 bounds every safe integer)
            FuzzyValueDto::Number(x) if x.is_finite() && *x >= 0.0 && x.fract() == 0.0 && *x <= 9_007_199_254_740_991.0 => {
                FuzzyValue::Int(*x as u64)
            }
            _ => FuzzyValue::Invalid,
        }
    }
}

impl FuzzyBlockDto {
    fn into_core(&self) -> FuzzyBlock {
        match self {
            FuzzyBlockDto::Map(m) => FuzzyBlock::from_entries(m.iter().map(|(k, v)| (k.as_str(), v.into_core()))),
            // not an object: the whole block is an invalid value for every parameter
            FuzzyBlockDto::NotAnObject(_) => FuzzyBlock { min_word_length: Some(FuzzyValue::Invalid), ..FuzzyBlock::default() },
        }
    }
}

/// What the core made of the fuzzy block, as the constructor's `fuzzyState` and every deny-scan verdict report it:
/// `{state: "off"}`, `{state: "on", min_word_length, min_phrase_words, max_edits}` or
/// `{state: "refused", reason: "below_floor" | "unknown_key" | "invalid_value", parameter?}`.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FuzzyStateDto {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_word_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_phrase_words: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_edits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<&'static str>,
}

impl From<FuzzyState> for FuzzyStateDto {
    fn from(s: FuzzyState) -> Self {
        let mut d = FuzzyStateDto { state: s.as_str(), min_word_length: None, min_phrase_words: None, max_edits: None, reason: None, parameter: None };
        match s {
            FuzzyState::Off => {}
            FuzzyState::On(c) => {
                d.min_word_length = Some(c.min_word_length());
                d.min_phrase_words = Some(c.min_phrase_words());
                d.max_edits = Some(c.max_edits());
            }
            FuzzyState::Refused(r) => {
                d.reason = Some(r.reason.as_str());
                d.parameter = r.parameter;
            }
        }
        d
    }
}

fn default_true() -> bool {
    true
}

impl ConfigDto {
    /// The fuzzy block goes to the core as given; the core validates it and never fails construction over it.
    pub fn into_core(self) -> Config {
        let d = Config::default();
        Config {
            fail_open: self.fail_open,
            leet: self.leet,
            decode_depth: self.decode_depth.unwrap_or(d.decode_depth),
            fuzzy: self.fuzzy.as_ref().map(FuzzyBlockDto::into_core),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RuleDto {
    pub id: String,
    pub pattern: String,
    pub severity: String,
}

#[derive(Debug, Deserialize)]
pub struct RulesetBlobDto {
    pub ruleset_version: u64,
    pub rules: Vec<RuleDto>,
    #[serde(default)]
    pub signing_key_kid: String,
    #[serde(default)]
    pub signature: Vec<u8>,
    #[serde(default)]
    pub created_at: i64,
}

impl RulesetBlobDto {
    pub fn into_core(self) -> Result<RulesetBlob, DtoError> {
        let rules = self
            .rules
            .into_iter()
            .map(|r| {
                Ok(Rule {
                    id: r.id,
                    pattern: r.pattern,
                    severity: parse_severity(&r.severity)?,
                })
            })
            .collect::<Result<Vec<_>, DtoError>>()?;
        Ok(RulesetBlob {
            ruleset_version: self.ruleset_version,
            rules,
            signing_key_kid: self.signing_key_kid,
            signature: self.signature,
            created_at: self.created_at,
        })
    }
}

// ── outputs (core → JS) ─────────────────────────────────────────────────────

/// What a verified ruleset manifest says; every field is authenticated.
#[derive(Debug, Serialize)]
pub struct ManifestInfoDto {
    pub ruleset_version: u64,
    pub signing_key_kid: String,
    pub artifact_hash: Option<String>,
    pub artifact_url: Option<String>,
    pub valid_until: Option<u64>,
}

impl From<&k9o_keep_core::trust::ManifestInfo> for ManifestInfoDto {
    fn from(m: &k9o_keep_core::trust::ManifestInfo) -> Self {
        ManifestInfoDto {
            ruleset_version: m.ruleset_version,
            signing_key_kid: m.signing_key_kid.clone(),
            artifact_hash: m.artifact_hash.clone(),
            artifact_url: m.artifact_url.clone(),
            valid_until: m.valid_until,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MatchedDto {
    pub rule_id: String,
    pub span: [u32; 2],
    pub severity: &'static str,
    pub matched_form: &'static str,
    /// Words edited to reach the pattern; present only on a `fuzzy` hit (an exact hit has 0, and leaves it out).
    #[serde(skip_serializing_if = "is_zero")]
    pub edits: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl From<&Matched> for MatchedDto {
    fn from(m: &Matched) -> Self {
        MatchedDto {
            rule_id: m.rule_id.clone(),
            span: [m.span.0 as u32, m.span.1 as u32],
            severity: severity_wire(m.severity),
            matched_form: matched_form_wire(m.matched_form),
            edits: m.edits,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct VerdictDto {
    pub decision: &'static str,
    pub reason: &'static str,
    pub matched: Vec<MatchedDto>,
    pub schema_valid: bool,
    pub governed_op_class_hint: Option<&'static str>,
    pub fail_mode: Option<&'static str>,
    pub ruleset_version: u64,
    pub core_version: String,
    /// The fuzzy state the deny scan ran under (`on` or `refused`) whenever the host passed a block; omitted
    /// entirely with no block, so an off verdict is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuzzy: Option<FuzzyStateDto>,
}

impl From<&LocalVerdict> for VerdictDto {
    fn from(v: &LocalVerdict) -> Self {
        VerdictDto {
            decision: decision_wire(v.decision),
            reason: v.reason.as_str(),
            matched: v.matched.iter().map(MatchedDto::from).collect(),
            schema_valid: v.schema_valid,
            governed_op_class_hint: v.governed_op_class_hint.map(governed_op_class_wire),
            fail_mode: v.fail_mode.map(fail_mode_wire),
            ruleset_version: v.ruleset_version,
            core_version: v.core_version.to_string(),
            fuzzy: v.fuzzy.map(FuzzyStateDto::from),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct LeakReportDto {
    pub emails: u32,
    pub secrets: u32,
    pub markers: u32,
    pub total: u32,
}

impl From<&LeakReport> for LeakReportDto {
    fn from(r: &LeakReport) -> Self {
        LeakReportDto {
            emails: r.emails,
            secrets: r.secrets,
            markers: r.markers,
            total: r.total(),
        }
    }
}
