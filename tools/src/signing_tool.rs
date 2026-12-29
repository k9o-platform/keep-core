//! The key-manifest check tool's library half.
//!
//! The signing job canonicalises an unsigned `keys.v2` payload, has the root sign the signing input, and checks the
//! result before it ships. Both halves run THIS crate's verifier code, against a root-set file:
//!
//! * [`canon`] parses the payload with the verifier's strict reader, serialises it with the same RFC 8785 function
//!   the verifier compares received bytes against ([`crate::trust`]'s `rfc8785_canonical`), builds the protected
//!   header the verifier takes (`alg` ES256, `typ` `k9o.barbican.keys.v2`, `kid` the root), and then runs every
//!   payload rule the verifier applies after a signature verifies (version, the root's `min_payload_version`,
//!   closed members, the root's window, the key list). It refuses whatever the verifier would refuse.
//! * [`verify`] runs the verifier itself, `TrustStore::load_key_manifest_under`, on a fresh store under the given
//!   root set.
//!
//! The root set comes from a file here, and only here: the library's own verifier only ever uses the compiled-in
//! set. Nothing in this module produces a [`TrustStore`] for a caller; it answers with a verdict.

use serde_json::{Map, Value};

use base64::Engine as _;

use crate::ruleset::{canonical_bytes, digest_hex, Rule, RulesetBlob};
use crate::trust::{
    check_header, epoch_seconds, rfc3339_utc, rfc8785_canonical, ruleset_well_formed, split_jws, strict_object,
    usable_root_set, Jws, ManifestInfo, RootSet, RulesetRefusal, TrustError, TrustStore, ALG_ES256,
    B64URL, KEYS_JWS_TYP, KEYS_PAYLOAD_VERSION, KEYS_TYP_FAMILY, MANIFEST_JWS_TYP,
};
use crate::verdict::Severity;


/// Why the tool could not reach a verdict: the inputs themselves are unusable (exit 2), as opposed to a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

/// The canonical forms [`canon`] produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canonical {
    /// The RFC 8785 canonical payload bytes.
    pub payload: Vec<u8>,
    /// `base64url(protected header) "." base64url(canonical payload)`: the exact bytes the root signs.
    pub signing_input: String,
}

/// What a verified key manifest says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub root_kid: String,
    pub sequence: u64,
    pub trusted_kids: Vec<String>,
}

/// A root-set document (`roots/*.json` shape), strictly parsed. Unreadable or empty is an input error.
fn root_set_from(json: &str) -> Result<RootSet, InputError> {
    usable_root_set(json).ok_or_else(|| InputError("root set does not parse, or holds no roots (trust_root_unavailable)".into()))
}

/// Strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`, optional fraction) to epoch seconds, as the verifier reads times.
pub fn epoch_from_rfc3339(s: &str) -> Option<u64> {
    rfc3339_utc(s)
}

/// Canonicalise an unsigned `keys.v2` payload for the root `kid` of `roots_json`, refusing anything the verifier
/// would refuse once signed. `now_secs` is checked against the root's window, as the verifier checks its `now`.
pub fn canon(roots_json: &str, kid: &str, payload_json: &[u8], now_secs: u64) -> Result<Result<Canonical, TrustError>, InputError> {
    let roots = root_set_from(roots_json)?;
    Ok(canon_under(&roots, kid, payload_json, now_secs))
}

fn canon_under(roots: &RootSet, kid: &str, payload_json: &[u8], now_secs: u64) -> Result<Canonical, TrustError> {
    let parsed = strict_object(payload_json)?;
    let payload = rfc8785_canonical(&parsed).ok_or(TrustError::PayloadNotCanonical)?;
    let mut header = Map::new();
    header.insert("alg".into(), Value::from(ALG_ES256));
    header.insert("kid".into(), Value::from(kid));
    header.insert("typ".into(), Value::from(KEYS_JWS_TYP));
    let header_bytes = rfc8785_canonical(&header).ok_or(TrustError::Malformed)?;
    let signing_input = format!("{}.{}", B64URL.encode(&header_bytes), B64URL.encode(&payload));
    // The verifier's own checks, in the verifier's order, on exactly the bytes that will be signed. Only the
    // signature is absent (there is none yet).
    let j = Jws { header, payload, signing_input: &signing_input, signature: Vec::new() };
    check_header(&j, KEYS_TYP_FAMILY, KEYS_PAYLOAD_VERSION)?;
    let root = TrustStore::signing_root(roots, &j)?;
    TrustStore::default().apply_key_manifest_payload(root, &j, now_secs)?;
    let payload = j.payload;
    Ok(Canonical { payload, signing_input })
}

/// Verify a compact `keys.v2` JWS (raw `r||s` ES256) under the root set in `roots_json` at `at_secs`, as the
/// verifier would at that moment. `previous`, when given, is the manifest already in force: it is loaded first, so
/// `sequence` may not go down and a kid may not change its key, exactly as in a client holding it.
pub fn verify(roots_json: &str, jws: &str, at_secs: u64, previous: Option<&str>) -> Result<Result<Verified, TrustError>, InputError> {
    let roots = root_set_from(roots_json)?;
    let mut store = TrustStore::default();
    if let Some(prev) = previous {
        let pj = split_jws(prev).map_err(|e| InputError(format!("previous manifest: {}", e.reason())))?;
        store
            .load_key_manifest_under(&roots, &pj, at_secs)
            .map_err(|e| InputError(format!("previous manifest: {}", e.reason())))?;
    }
    let j = match split_jws(jws) {
        Ok(j) => j,
        Err(e) => return Ok(Err(e)),
    };
    let root_kid = j.header.get("kid").and_then(Value::as_str).unwrap_or_default().to_string();
    Ok(store.load_key_manifest_under(&roots, &j, at_secs).map(|sequence| Verified { root_kid, sequence, trusted_kids: store.trusted_kids() }))
}

// ── rulesets and ruleset manifests ──

/// A ruleset and the three things the signing job needs of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRuleset {
    /// [`canonical_bytes`]: the exact bytes the ruleset key signs.
    pub bytes: Vec<u8>,
    /// Lowercase hex SHA-256 of `bytes`, from `GuardCore::ruleset_digest`'s function: the manifest's `artifact_hash`.
    pub sha256_hex: String,
}

fn severity_from(s: &str) -> Option<Severity> {
    match s {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// Read a ruleset input document: `{"ruleset_version": <u64>, "rules": [{"id": <string>, "pattern": <string>,
/// "severity": "low"|"medium"|"high"|"critical"}, ...]}`, strictly (duplicate or unknown members refused). The
/// version may instead come from `version` (the tool's `--version`); when both are given they must agree.
/// `signing_key_kid` is `kid`; it is not part of the signed bytes. The signature is empty.
pub fn ruleset_from_json(
    json: &[u8],
    version: Option<u64>,
    kid: &str,
) -> Result<RulesetBlob, InputError> {
    let bad = |m: &str| InputError(format!("rules file: {m}"));
    let doc = strict_object(json)
        .map_err(|_| bad("not a JSON object (or a duplicate member, or a number past 2^53 - 1)"))?;
    if let Some(k) = doc
        .keys()
        .find(|k| !matches!(k.as_str(), "ruleset_version" | "rules"))
    {
        return Err(bad(&format!("unknown member {k:?}")));
    }
    let in_file = match doc.get("ruleset_version") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| bad("ruleset_version is not a non-negative integer"))?,
        ),
    };
    let ruleset_version = match (in_file, version) {
        (Some(a), Some(b)) if a != b => {
            return Err(bad(&format!(
                "ruleset_version {a} disagrees with --version {b}"
            )))
        }
        (Some(v), _) | (None, Some(v)) => v,
        (None, None) => {
            return Err(bad(
                "no ruleset_version (give it in the file or with --version)",
            ))
        }
    };
    let listed = doc
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("rules is missing or not an array"))?;
    let mut rules = Vec::with_capacity(listed.len());
    for (i, raw) in listed.iter().enumerate() {
        let r = raw
            .as_object()
            .ok_or_else(|| bad(&format!("rules[{i}] is not an object")))?;
        if r.len() != 3
            || ["id", "pattern", "severity"]
                .iter()
                .any(|k| !r.get(*k).is_some_and(Value::is_string))
        {
            return Err(bad(&format!(
                "rules[{i}] must be exactly {{id, pattern, severity}}, each a string"
            )));
        }
        let text = |k: &str| r[k].as_str().unwrap_or_default().to_string();
        let severity = severity_from(&text("severity")).ok_or_else(|| {
            bad(&format!(
                "rules[{i}].severity is not low|medium|high|critical"
            ))
        })?;
        rules.push(Rule {
            id: text("id"),
            pattern: text("pattern"),
            severity,
        });
    }
    let blob = RulesetBlob {
        ruleset_version,
        rules,
        signing_key_kid: kid.to_string(),
        signature: Vec::new(),
        created_at: 0,
    };
    if !ruleset_well_formed(&blob) {
        return Err(bad("a rule has an empty id or pattern (malformed)"));
    }
    Ok(blob)
}

/// The signed bytes of `blob` and the manifest `artifact_hash` that names them.
pub fn canon_ruleset(blob: &RulesetBlob) -> CanonicalRuleset {
    CanonicalRuleset {
        bytes: canonical_bytes(blob),
        sha256_hex: digest_hex(blob),
    }
}

/// The trusted keys a key manifest establishes, loaded as a client would at `at_secs` under `roots_json`.
pub fn load_keys(roots_json: &str, keys_jws: &str, at_secs: u64) -> Result<TrustStore, InputError> {
    let roots = root_set_from(roots_json)?;
    let j = split_jws(keys_jws).map_err(|e| InputError(format!("key manifest: {}", e.reason())))?;
    let mut store = TrustStore::default();
    store
        .load_key_manifest_under(&roots, &j, at_secs)
        .map_err(|e| InputError(format!("key manifest: {}", e.reason())))?;
    Ok(store)
}

/// Canonicalise an unsigned `manifest.v3` payload for the ruleset key `kid` of `store`: the JWS signing input,
/// `base64url(header) "." base64url(RFC 8785 payload)`, header exactly `{alg: ES256, kid, typ: manifest.v3}`. Every
/// check [`TrustStore::verify_manifest`] makes after the signature runs here on those bytes (the closed member set,
/// `signing_key_kid == kid`, `artifact_hash`, times, expiry at `now_secs`), and `kid` must be trusted in `store`.
pub fn canon_manifest(store: &TrustStore, kid: &str, payload_json: &[u8], now_secs: u64) -> Result<String, &'static str> {
    let parsed = strict_object(payload_json).map_err(|e| e.reason())?;
    // The tool's own rule, stricter than the verifier: the publisher needs every member. The library's closed set
    // still decides what is allowed; this only decides what must be there.
    if MANIFEST_MEMBERS.iter().any(|m| !parsed.contains_key(*m)) {
        return Err("member_missing");
    }
    let payload = rfc8785_canonical(&parsed).ok_or(TrustError::PayloadNotCanonical).map_err(|e| e.reason())?;
    let mut header = Map::new();
    header.insert("alg".into(), Value::from(ALG_ES256));
    header.insert("kid".into(), Value::from(kid));
    header.insert("typ".into(), Value::from(MANIFEST_JWS_TYP));
    let header_bytes = rfc8785_canonical(&header).ok_or(TrustError::Malformed).map_err(|e| e.reason())?;
    let signing_input = format!("{}.{}", B64URL.encode(&header_bytes), B64URL.encode(&payload));
    let j = Jws { header, payload, signing_input: &signing_input, signature: Vec::new() };
    store.check_manifest_unsigned(&j, now_secs).map_err(|e| e.reason())?;
    // Both parsed as times by the check above.
    let at = |m: &str| parsed.get(m).and_then(epoch_seconds);
    if at("valid_until") <= at("created_at") {
        return Err("valid_until_invalid");
    }
    Ok(signing_input)
}

/// The members a manifest this tool signs must carry.
const MANIFEST_MEMBERS: [&str; 7] =
    ["version", "ruleset_version", "artifact_hash", "artifact_url", "signing_key_kid", "created_at", "valid_until"];

/// Verify a ruleset signature (`sig`, raw `r||s`) over `blob` under the key `blob.signing_key_kid` of `store`.
pub fn verify_ruleset_sig(
    store: &TrustStore,
    blob: &RulesetBlob,
    sig: Vec<u8>,
) -> Result<(), RulesetRefusal> {
    let mut signed = blob.clone();
    signed.signature = sig;
    store.verify_ruleset(&signed)
}

/// What a verified manifest says, with the reason when it was refused. `ruleset`, when given, must hash to the
/// manifest's `artifact_hash` (else `artifact_hash_mismatch`) and carry its `ruleset_version` (else `version_mismatch`).
pub fn verify_manifest_for(
    store: &TrustStore,
    jws: &str,
    now_secs: u64,
    ruleset: Option<&RulesetBlob>,
) -> Result<ManifestInfo, &'static str> {
    let info = store
        .verify_manifest(jws, now_secs)
        .map_err(|e| e.reason())?;
    if let Some(blob) = ruleset {
        if info.artifact_hash.as_deref() != Some(canon_ruleset(blob).sha256_hex.as_str()) {
            return Err("artifact_hash_mismatch");
        }
        if info.ruleset_version != blob.ruleset_version {
            return Err("version_mismatch");
        }
    }
    Ok(info)
}
