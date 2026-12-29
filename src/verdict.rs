//! Verdict + classification types — the data the engine produces.
//!
//! Field names + closed enums are a stable contract:
//! `reason` is a closed enum (never a free string); `classify`
//! returns a classification with no receipt; `governed_op_class` is a METER
//! attribute that NEVER gates.

/// The local engine's decision. `Suspect` is the seam to the host: in the
/// embedded SDK it maps to allow-with-warning or deny per the SDK's posture; in a
/// Semantic Classification deployment the host may escalate it to the hosted
/// classifier. The Warden gate does not call the classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Suspect,
}

/// Closed reason enum. Determinism + auditability:
/// a verdict's reason is always one of these, never prose.
///
/// This is the READ vocabulary. It keeps every token that has ever reached a receipt,
/// because a receipt is archival and cannot be re-minted. Tokens that must no longer be
/// PRODUCED carry `#[deprecated]`, which makes constructing one a compiler warning at the
/// call site rather than a note somebody has to have read. A host that mirrors this enum should
/// enforce the same split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Allowed,
    GrantDenied,
    RlsDenied,
    ScopeOutOfBounds,
    AttestationRequired,
    ClassifierUnavailable,
    /// ⛔ RETIRED — READ-ONLY, superseded by
    /// [`Reason::ClassificationDenied`].
    ///
    /// It named a VENDOR verdict (`malicious`) that no longer exists: in the current
    /// classification payload the oracle emits a risk score plus evidence, and the
    /// TENANT's policy graph maps score ranges to deny / attest_required / allow. A deny
    /// is therefore the tenant's decision acting on vendor-observed evidence, and a
    /// token asserting the vendor's own label mis-attributes it.
    ///
    /// Retired rather than deleted: this token has been emitted, so archived receipts carry it
    /// and must stay readable. Deleting it would make a historical record unreadable by its own type.
    #[deprecated(
        since = "1.1.0",
        note = "retired: emit Reason::ClassificationDenied. \
                Readable for archived receipts — do not construct."
    )]
    ClassifiedMalicious,
    RulesetMatch,
    SchemaInvalid,
    /// Tenant policy requires a classification result for this call and NONE was supplied.
    /// CONFIGURATION / caller-omission signal.
    ClassificationRequiredAbsent,
    /// A classification result WAS supplied and failed verification — bad signature, wrong
    /// `typ`, expired, `input_digest` mismatch, tenant mismatch, or a `calibration_version`
    /// the policy does not pin. ATTACK signal.
    ///
    /// Must never collapse into [`Reason::ClassificationRequiredAbsent`]: an attacker
    /// attaching a forged result must not read the same in the ledger as a caller who
    /// attached nothing. And neither reuses [`Reason::ClassifierUnavailable`] — the oracle
    /// being unreachable is a third, OPERATIONAL thing.
    ClassificationInvalid,
    /// Tenant policy mapped a classification result's score to `deny`. Supersedes
    /// [`Reason::ClassifiedMalicious`] — tenant policy acting on vendor-observed
    /// evidence, not the vendor's own label.
    ClassificationDenied,
    /// Tenant policy mapped a classification result's score to `attest_required`.
    /// Structurally distinct from [`Reason::AttestationRequired`], which is a
    /// MANIFEST-declared, always-mandatory `requires_attestation`;
    /// this one is SCORE-CONDITIONED. An auditor reading the receipt must always be able
    /// to tell which kind of review route fired.
    ClassificationEscalated,
    /// A review was REQUIRED, could not be serviced because the tenant's
    /// reviewer pool was exhausted, and the tenant's declared overload policy
    /// resolved it to a refusal. Carries `policy_version` + the overload-policy value that
    /// resolved it, host-side.
    ///
    /// Scoped to BOTH review-route causes, not just the score-conditioned one: a
    /// manifest-declared [`Reason::AttestationRequired`] route exhausts the pool exactly as a
    /// [`Reason::ClassificationEscalated`] route does, and a record able to express only one
    /// would misattribute the other.
    ///
    /// NO OVERLOAD POLICY MAY RESOLVE TO ALLOW. An escalation that cannot be serviced must
    /// never silently become an approval — that inverts the purpose of the escalation, and it
    /// was the UNSPECIFIED DEFAULT before this token existed. A tenant wanting the call to
    /// proceed when review is unavailable is not expressing an overload policy; they are
    /// declaring the action does not require review, authored VISIBLY as the absence of the
    /// escalation rule. And `queue` is not an exhaustion outcome at all: a queued call keeps its
    /// ORIGINAL reason with `review_required` true, so the ledger distinguishes "went to a
    /// human" from "could not".
    AdjudicationCapacityExhausted,
}

impl Reason {
    /// Stable wire token (snake_case) — what the host serializes.
    ///
    /// `#[allow(deprecated)]` is scoped to this function DELIBERATELY, and it is the whole
    /// point of the split: rendering a retired token is READING, which stays legal forever,
    /// while constructing one anywhere else still warns. A crate-level allow would have
    /// silenced the warning at the call sites that matter.
    #[allow(deprecated)]
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Allowed => "allowed",
            Reason::GrantDenied => "grant_denied",
            Reason::RlsDenied => "rls_denied",
            Reason::ScopeOutOfBounds => "scope_out_of_bounds",
            Reason::AttestationRequired => "attestation_required",
            Reason::ClassifierUnavailable => "classifier_unavailable",
            Reason::ClassifiedMalicious => "classified_malicious",
            Reason::RulesetMatch => "ruleset_match",
            Reason::SchemaInvalid => "schema_invalid",
            Reason::ClassificationRequiredAbsent => "classification_required_absent",
            Reason::ClassificationInvalid => "classification_invalid",
            Reason::ClassificationDenied => "classification_denied",
            Reason::ClassificationEscalated => "classification_escalated",
            Reason::AdjudicationCapacityExhausted => "adjudication_capacity_exhausted",
        }
    }
}

/// Billing-meter classification. LOAD-BEARING: this is a meter
/// attribute, NEVER an enforcement input. The engine carries it as a hint for
/// telemetry; it does not allow/deny anything. What forces a human on an
/// irreversible action is the manifest's `requires_attestation` -> the
/// approval gate, not this class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernedOpClass {
    Standard,
    Semantic,
    Brokered,
}

/// Which form a deny pattern matched — retained for auditability (an attacker's
/// obfuscation is visible: did we catch it raw or only after normalization?).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchedForm {
    Raw,
    Normalized,
    /// A one-typo hit from the optional fuzzy matcher (crate::fuzzy), over the
    /// normalized form. Only produced when the host configured fuzzy matching.
    Fuzzy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A single deny-rule hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matched {
    pub rule_id: String,
    pub span: (usize, usize),
    pub severity: Severity,
    pub matched_form: MatchedForm,
    /// Words edited to reach the pattern: 0 for every exact hit, at least 1 for a `Fuzzy` one.
    pub edits: u32,
}

/// When a stage errored/timed out and the engine defaulted to deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    Closed,
}

/// The local decision the engine produces from `inspect_input`. In the embedded
/// SDK this IS the answer; in Semantic Classification / Enforced Boundary
/// deployments it is the local pre-filter result, not the Warden gate's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVerdict {
    pub decision: Decision,
    pub reason: Reason,
    pub matched: Vec<Matched>,
    pub schema_valid: bool,
    /// Meter hint only — see [`GovernedOpClass`]. `None` until a manifest declares it.
    pub governed_op_class_hint: Option<GovernedOpClass>,
    pub fail_mode: Option<FailMode>,
    pub ruleset_version: u64,
    pub core_version: &'static str,
    /// What the core made of the host's fuzzy block, whenever the host passed one: `On` with the settings the
    /// deny scan ran with, or `Refused` with the reason (that scan was exact-only). `None` when there was no block
    /// (off), and on verdicts no deny scan produced.
    pub fuzzy: Option<crate::fuzzy::FuzzyState>,
}

/// L3 (Rampart) classification — the `classify` shape. NO
/// receipt: a classification is not an enforcement decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Clear,
    Suspicious,
    Malicious,
}
