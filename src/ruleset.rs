//! Barbican ruleset — the signed, versioned, hot-reloadable deny artifact.
//!
//! Shape: `{ ruleset_version, rules, signing_key_kid,
//! signature, created_at }`. Signature verification is in [`crate::trust`]; this
//! module is the shape and the canonical signing bytes. The core enforces
//! normalization-first matching (deny.rs) + anti-rollback (never load a version
//! <= the current one).

use crate::verdict::Severity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub pattern: String,
    pub severity: Severity,
}

/// A signed ruleset blob as received from the host (`ruleset_load`).
#[derive(Debug, Clone)]
pub struct RulesetBlob {
    pub ruleset_version: u64,
    pub rules: Vec<Rule>,
    pub signing_key_kid: String,
    pub signature: Vec<u8>,
    pub created_at: i64,
}

impl RulesetBlob {
    /// Construct an unsigned blob for tests / embedded-SDK static bundling where the
    /// caller has already vouched for provenance. A signed load goes through
    /// `GuardCore::load_ruleset_signed`, which verifies the signature itself.
    pub fn unsigned(version: u64, rules: Vec<Rule>) -> Self {
        RulesetBlob {
            ruleset_version: version,
            rules,
            signing_key_kid: String::new(),
            signature: Vec::new(),
            created_at: 0,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RulesetError {
    /// Signature did not verify (`signature_invalid`).
    SignatureInvalid,
    /// `ruleset_version <= current` — anti-rollback refusal (`version_stale`).
    VersionStale,
    /// Structurally unusable (`malformed`).
    Malformed,
}

impl RulesetError {
    pub fn reason(&self) -> &'static str {
        match self {
            RulesetError::SignatureInvalid => "signature_invalid",
            RulesetError::VersionStale => "version_stale",
            RulesetError::Malformed => "malformed",
        }
    }
}

/// Canonical bytes a signature is computed over: version, rule count, then each
/// rule as `id_len(4B BE) ‖ id ‖ pattern_len(4B BE) ‖ pattern ‖ severity(1B)`.
///
/// Every variable-length field is length-prefixed rather than delimiter-framed —
/// `id`/`pattern` are unconstrained deny-dictionary text and may legitimately
/// contain any byte, so a delimiter-based framing is non-injective (a pattern
/// containing the delimiter byte can shift a field boundary, letting two
/// distinct rule sets collide on the same canonical bytes and share a
/// signature). Length-prefixing makes the encoding injective regardless of
/// field content — the framing never depends on what's inside a field.
pub fn canonical_bytes(blob: &RulesetBlob) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&blob.ruleset_version.to_be_bytes());
    buf.extend_from_slice(&(blob.rules.len() as u32).to_be_bytes());
    for r in &blob.rules {
        let id_bytes = r.id.as_bytes();
        buf.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(id_bytes);
        let pattern_bytes = r.pattern.as_bytes();
        buf.extend_from_slice(&(pattern_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(pattern_bytes);
        buf.push(r.severity as u8);
    }
    buf
}

/// Lowercase hex SHA-256 of [`canonical_bytes`]: a manifest's `artifact_hash`.
pub(crate) fn digest_hex(blob: &RulesetBlob) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(canonical_bytes(blob));
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
