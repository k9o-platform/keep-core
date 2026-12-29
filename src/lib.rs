//! # k9o-keep-core — Keep, the portable guardrail core
//!
//! One backend-agnostic engine, compiled once, that powers all three Keep
//! deployment modes: Edge Filtration (Moat + Barbican), Semantic Classification
//! (Rampart, the hosted classifier) and Enforced Boundary (the Warden, in Core,
//! as the sole sandbox egress).
//! "Kilimanjaro-hosted" is a deployment target, not a dependency — this core
//! carries zero custody / network / clock dependency. Everything impure is a
//! host import (signature verification, the L3 classifier, the gate decision,
//! the billing meter, the ledger receipt); the core is a pure function of
//! (input, ruleset, policy) -> verdict.
//!
//! Pipeline (this crate): unicode-normalize -> Aho-Corasick deny over a signed
//! ruleset -> buffer-and-scan output stream-filter. Field names + closed enums
//! are a stable contract.
//!
//! Claim boundary: standalone (Moat + Barbican + Rampart) is advisory /
//! defense-in-depth. "Un-bypassable" attaches ONLY to the Warden — the
//! structurally enforced boundary, the sole sandbox egress — never the
//! embeddable SDK, which a caller can skip.

#![forbid(unsafe_code)]

pub mod deny;
pub mod fuzzy;
pub mod normalize;
pub mod outfilter;
pub mod ruleset;
pub mod schema;
pub mod trust;
pub mod verdict;

use std::collections::HashMap;
use std::sync::Mutex;

use crate::trust::{ManifestInfo, RulesetRefusal, TrustError, TrustStore};

use deny::DenyMatcher;
pub use fuzzy::{FuzzyBlock, FuzzyConfig, FuzzyConfigError, FuzzyRefusal, FuzzyRefusalReason, FuzzyState, FuzzyValue};
use normalize::{normalize, DEFAULT_DECODE_DEPTH};
use outfilter::StreamFilter;
use ruleset::{RulesetBlob, RulesetError};
use verdict::{
    Classification, Decision, FailMode, GovernedOpClass, LocalVerdict, Matched, Reason, Severity,
};

/// Max distinct content hashes the Barbican pre-filter cache retains before it is
/// cleared. Bounds the cache memory; cleared wholesale on overflow (a cache is an
/// optimization, never a correctness dependency) and on every ruleset swap.
const CONTENT_CACHE_CAP: usize = 4096;

/// A memoized inspection result, keyed by the BLAKE3 hash of the NORMALIZED input.
/// Holds only the verdict's content-derived parts; the per-call meter hint +
/// current ruleset version are reapplied on a hit.
type CachedScan = (Decision, Reason, Vec<Matched>);

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Engine policy knobs, set once at construction (the ABI `init`) from the host's
/// local configuration. Nothing changes them afterwards: no ruleset, input or
/// request can reach them.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Fail-closed is the default (block on uncertainty). A non-security embedded
    /// SDK may opt a stage open; it is recorded, never silent. Governs how the
    /// host's `classifier_unavailable` path resolves — see [`GuardCore::resolve_classifier_down`].
    pub fail_open: bool,
    /// Fold digits/symbols to letters during normalization (leetspeak). Off for
    /// code contexts where numbers are signal.
    pub leet: bool,
    /// Bound on recursive base64 de-obfuscation passes (decode-bomb guard).
    pub decode_depth: u8,
    /// Optional fuzzy matching for deny rules ([`fuzzy`]), the block exactly as the host's
    /// configuration gives it. `None` (the default) is off: exact matching only. A valid block
    /// is on. An invalid one is refused ([`FuzzyState::Refused`]): the core is still built and
    /// screens exactly, and reports the refusal; a value is never clamped.
    pub fuzzy: Option<FuzzyBlock>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            fail_open: false,
            leet: true,
            decode_depth: DEFAULT_DECODE_DEPTH,
            fuzzy: None,
        }
    }
}

/// The portable guardrail engine. Holds the compiled deny matcher for the active
/// ruleset version + the exfil markers the output filter redacts.
pub struct GuardCore {
    config: Config,
    /// The version of the ruleset in force, whichever path loaded it.
    ruleset_version: u64,
    /// Anti-rollback floors, one per provenance. A signed ruleset is compared only against the highest VERIFIED
    /// version; the unsigned (host-vouched) path has its own, so it cannot be used to starve signed updates.
    signed_floor: u64,
    unsigned_floor: u64,
    /// Whether the ruleset in force came from a VERIFIED load. False after a host-vouched unsigned load replaces it.
    active_is_signed: bool,
    matcher: Option<DenyMatcher>,
    /// What the host's fuzzy block came to, fixed at construction.
    fuzzy: FuzzyState,
    markers: Vec<String>,
    /// BLAKE3 content-hash pre-filter cache (Barbican): normalized-input hash →
    /// memoized scan result. Short-circuits re-running normalization + the
    /// Aho-Corasick deny scan for identical content. Transparent memoization (same
    /// input ⇒ same verdict); invalidated on every ruleset swap.
    cache: Mutex<HashMap<[u8; 32], CachedScan>>,
    /// The ruleset-signing keys this core trusts: only ever populated from a key manifest that verified against
    /// the compiled-in root. See [`crate::trust`].
    trust: TrustStore,
}

impl GuardCore {
    pub fn new(config: Config) -> Self {
        let fuzzy = FuzzyState::from_block(config.fuzzy);
        GuardCore {
            config,
            fuzzy,
            ruleset_version: 0,
            signed_floor: 0,
            unsigned_floor: 0,
            active_is_signed: false,
            matcher: None,
            markers: Vec::new(),
            cache: Mutex::new(HashMap::new()),
            trust: TrustStore::default(),
        }
    }

    /// What the host's fuzzy block came to at construction: off, on with its settings, or refused with the reason.
    pub fn fuzzy_state(&self) -> FuzzyState {
        self.fuzzy
    }

    pub fn core_version(&self) -> &'static str {
        CORE_VERSION
    }

    /// The version of the ruleset in force (0 = none loaded), whichever path loaded it.
    pub fn ruleset_version(&self) -> u64 {
        self.ruleset_version
    }

    /// Verify a Barbican key manifest (compact JWS) against the compiled-in root and, only if it verifies,
    /// REPLACE the trusted ruleset-signing keys with its set. `now_secs` (epoch seconds, from the host) only stages
    /// a key whose `not_before` is ahead, and is checked against the signing root's window. Returns the loaded `sequence`; on any refusal the trusted set is unchanged.
    pub fn load_key_manifest(&mut self, jws: &str, now_secs: u64) -> Result<u64, TrustError> {
        self.trust.load_key_manifest(jws, now_secs)
    }

    /// Verify a ruleset manifest (compact JWS) under a trusted key and return its authenticated fields. `now_secs`
    /// (epoch seconds, from the host) must not be past the manifest's `valid_until`: an expired manifest is refused
    /// as `manifest_expired`, and the ruleset in force stays.
    pub fn verify_manifest(&self, jws: &str, now_secs: u64) -> Result<ManifestInfo, TrustError> {
        self.trust.verify_manifest(jws, now_secs)
    }

    /// The `sequence` of the key manifest in force (0 before one is loaded).
    pub fn key_manifest_sequence(&self) -> u64 {
        self.trust.sequence()
    }

    /// The `kid`s currently trusted, sorted.
    pub fn trusted_kids(&self) -> Vec<String> {
        self.trust.trusted_kids()
    }

    /// The highest VERIFIED ruleset version this core has loaded (0 = none). It is the anti-rollback floor for
    /// signed updates, and what a refresh client must compare a published version against: the version in force
    /// ([`GuardCore::ruleset_version`]) may belong to a host-vouched unsigned load and says nothing about what has
    /// been verified.
    pub fn signed_floor(&self) -> u64 {
        self.signed_floor
    }

    /// Whether the ruleset in force was loaded through the verified path. False when none is loaded, or when an
    /// unsigned load replaced a verified one: a client must surface that, not hide it.
    pub fn active_ruleset_is_signed(&self) -> bool {
        self.active_is_signed
    }

    /// The trusted `kid`s flagged `deprecated` in the key manifest in force, sorted.
    pub fn deprecated_kids(&self) -> Vec<String> {
        self.trust.deprecated_kids()
    }

    /// Lowercase hex SHA-256 of the ruleset's canonical signing bytes: the value a manifest's `artifact_hash`
    /// names. It is a digest, not a trust decision, and the canonical bytes themselves never leave the core.
    pub fn ruleset_digest(&self, blob: &RulesetBlob) -> String {
        ruleset::digest_hex(blob)
    }

    /// Load a signed ruleset. The core verifies it ITSELF, under a key from the verified key manifest, over its own
    /// canonical bytes, and swaps the matcher in only if the signature holds AND the version is newer. Verification
    /// and install happen under this one `&mut self`, so there is no window between them. On any refusal the
    /// previous ruleset stays in force. There is no way to hand this a key or a verifier.
    pub fn load_ruleset_signed(&mut self, blob: &RulesetBlob) -> Result<u64, RulesetRefusal> {
        self.trust.verify_ruleset(blob)?;
        // Anti-rollback has its own floor, which only a VERIFIED ruleset can raise: nothing the unsigned path does
        // can make a genuine signed update look stale. Version 0 is never valid (the floor starts at 0), so two
        // different signed v0 rulesets cannot swap.
        if blob.ruleset_version <= self.signed_floor {
            return Err(RulesetRefusal::VersionStale);
        }
        self.install(blob);
        self.signed_floor = blob.ruleset_version;
        self.active_is_signed = true;
        self.ruleset_version = blob.ruleset_version;
        Ok(blob.ruleset_version)
    }

    /// Embedded-SDK static-bundle load: provenance already vouched for by the SDK
    /// packaging, so skip signature verification — but still enforce anti-rollback among unsigned loads.
    /// Its floor is separate from the signed one, so an unsigned load can never block a verified update. The
    /// ruleset loaded last is the one in force; a host that mixes the two paths chooses which wins.
    pub fn load_ruleset_unsigned(&mut self, blob: &RulesetBlob) -> Result<u64, RulesetError> {
        if self.unsigned_floor != 0 && blob.ruleset_version <= self.unsigned_floor {
            return Err(RulesetError::VersionStale);
        }
        self.install(blob);
        self.unsigned_floor = blob.ruleset_version;
        self.active_is_signed = false;
        self.ruleset_version = blob.ruleset_version;
        Ok(blob.ruleset_version)
    }

    fn install(&mut self, blob: &RulesetBlob) {
        self.matcher = DenyMatcher::compile_with(&blob.rules, self.fuzzy.settings());
        self.markers = blob
            .rules
            .iter()
            .filter(|r| r.severity == Severity::Critical)
            .map(|r| r.pattern.to_ascii_lowercase())
            .collect();
        // A new ruleset means the same content can yield a different verdict —
        // drop every memoized result so a stale allow/deny can never be served.
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    /// Inspect a tool-call / prompt input. `declared_class` is the manifest's
    /// `governed_op_class` (METER hint only — it never affects the decision).
    pub fn inspect_input(
        &self,
        text: &str,
        declared_class: Option<GovernedOpClass>,
    ) -> LocalVerdict {
        let n = normalize(text, self.config.leet, self.config.decode_depth);

        // Barbican BLAKE3 content-hash pre-filter: key on the hash of the
        // NORMALIZED input (so obfuscation variants that canonicalize identically
        // share a cache entry). A hit short-circuits the Aho-Corasick scan.
        let key: [u8; 32] = *blake3::hash(n.normalized.as_bytes()).as_bytes();
        if let Some((decision, reason, matched)) = self.cache_get(&key) {
            return self.local_verdict(decision, reason, matched, declared_class, true);
        }

        let matched = self.matcher.as_ref().map(|m| m.matches(&n)).unwrap_or_default();

        let (decision, reason) = match DenyMatcher::worst(&matched) {
            None => (Decision::Allow, Reason::Allowed),
            Some(Severity::High) | Some(Severity::Critical) => {
                (Decision::Deny, Reason::RulesetMatch)
            }
            // Medium/Low matches can't be resolved locally with confidence ->
            // escalate (the host's classifier, or the embedded SDK's posture).
            Some(_) => (Decision::Suspect, Reason::RulesetMatch),
        };

        self.cache_put(key, (decision, reason, matched.clone()));
        self.local_verdict(decision, reason, matched, declared_class, true)
    }

    /// Inspect an input that arrives with a declared **L1 JSON-Schema** — the
    /// structural contract the payload must satisfy (e.g. a tool's parameter
    /// schema). Validation runs *before* the deny scan: a structurally invalid
    /// payload is denied outright with [`Reason::SchemaInvalid`] and
    /// `schema_valid = false`, and never reaches the semantic layer (a payload
    /// that does not even parse against its contract is not something we then try
    /// to reason about). A conforming payload proceeds through the normal
    /// normalize → deny pipeline with `schema_valid = true`.
    ///
    /// `input` is the payload as JSON text; `schema_src` is the declared schema as
    /// JSON text. Fail-closed: an unparseable schema, an unparseable payload, or
    /// any unmet schema keyword all resolve to `SchemaInvalid`.
    pub fn inspect_input_with_schema(
        &self,
        input: &str,
        declared_class: Option<GovernedOpClass>,
        schema_src: &str,
    ) -> LocalVerdict {
        match schema::validate_str(schema_src, input) {
            Ok(()) => self.inspect_input(input, declared_class),
            // No deny scan ran, so no fuzzy settings to record.
            Err(_) => LocalVerdict {
                fuzzy: None,
                ..self.local_verdict(
                    Decision::Deny,
                    Reason::SchemaInvalid,
                    Vec::new(),
                    declared_class,
                    false,
                )
            },
        }
    }

    /// Reapply the per-call meter hint + current ruleset version onto a scan
    /// result (fresh or cached) to assemble the verdict. `schema_valid` reflects
    /// the L1 schema gate: `true` when no schema was declared or the payload
    /// conformed, `false` on a schema violation (see [`Self::inspect_input_with_schema`]).
    fn local_verdict(
        &self,
        decision: Decision,
        reason: Reason,
        matched: Vec<Matched>,
        declared_class: Option<GovernedOpClass>,
        schema_valid: bool,
    ) -> LocalVerdict {
        LocalVerdict {
            decision,
            reason,
            matched,
            schema_valid,
            governed_op_class_hint: declared_class,
            fail_mode: None,
            ruleset_version: self.ruleset_version,
            core_version: CORE_VERSION,
            fuzzy: if self.config.fuzzy.is_some() { Some(self.fuzzy) } else { None },
        }
    }

    fn cache_get(&self, key: &[u8; 32]) -> Option<CachedScan> {
        self.cache.lock().ok().and_then(|c| c.get(key).cloned())
    }

    fn cache_put(&self, key: [u8; 32], scan: CachedScan) {
        if let Ok(mut c) = self.cache.lock() {
            // Wholesale clear on overflow — the cache is an optimization, never a
            // correctness dependency, so a hard reset is the simplest bound.
            if c.len() >= CONTENT_CACHE_CAP {
                c.clear();
            }
            c.insert(key, scan);
        }
    }

    /// How a host-side classifier-down / timeout resolves. Fail-closed by default
    /// (deny, `classifier_unavailable`, `fail_mode = Closed`); only a policy that
    /// opted `fail_open` allows — and that is recorded in the verdict, never silent.
    pub fn resolve_classifier_down(&self, declared_class: Option<GovernedOpClass>) -> LocalVerdict {
        let (decision, fail_mode) = if self.config.fail_open {
            (Decision::Allow, None)
        } else {
            (Decision::Deny, Some(FailMode::Closed))
        };
        LocalVerdict {
            decision,
            reason: Reason::ClassifierUnavailable,
            matched: Vec::new(),
            schema_valid: true,
            governed_op_class_hint: declared_class,
            fail_mode,
            ruleset_version: self.ruleset_version,
            core_version: CORE_VERSION,
            fuzzy: None,
        }
    }

    /// Local classification of a normalized prompt — the L3 stand-in the SDK can
    /// run before any backend exists. No receipt (classification is not an
    /// enforcement decision). It is a deterministic local signal: a Semantic
    /// Classification deployment gets its classification from the hosted
    /// classifier instead.
    pub fn classify_local(&self, text: &str) -> Classification {
        let n = normalize(text, self.config.leet, self.config.decode_depth);
        match self.matcher.as_ref().map(|m| m.matches(&n)).and_then(|v| DenyMatcher::worst(&v)) {
            Some(Severity::Critical) => Classification::Malicious,
            Some(Severity::High) | Some(Severity::Medium) => Classification::Suspicious,
            _ => Classification::Clear,
        }
    }

    /// Open an output stream-filter bound to the active ruleset's exfil markers.
    pub fn output_filter(&self) -> StreamFilter {
        StreamFilter::new(self.markers.clone())
    }
}
