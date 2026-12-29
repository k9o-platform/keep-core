//! The Barbican trust store: signed-ruleset verification INSIDE the core, for every binding.
//!
//! One verifier, compiled into wasm (browser and Node), uniffi (Python, Swift, Kotlin, Ruby, Go, .NET) and
//! native. No language supplies its own crypto.
//!
//! # Chain of trust
//!
//! ```text
//!   pinned ROOT SET (compiled in from roots/production.json; never a caller-supplied key, never fetched)
//!        │  a root signs
//!        ▼
//!   key manifest  (compact JWS, typ `k9o.barbican.keys.v2`)  ──►  trusted ruleset-signing keys, by `kid`
//!        │  a trusted key signs
//!        ▼
//!   ruleset (raw ES256 r||s over the core's own canonical bytes)   and   the ruleset manifest
//!                                                                       (compact JWS, typ `k9o.barbican.manifest.v3`)
//! ```
//!
//! Every signature is ES256 (ECDSA P-256 with SHA-256), as the raw 64-byte `r||s` Azure Key Vault returns. DER is
//! refused. No Ed25519 form is read (nothing in that form ever shipped).
//!
//! # Rules this module holds (each rule carries its id)
//!
//! * **F1 the bytes that ship.** The signature is checked over the received `header.payload` bytes; the payload is
//!   parsed only after it verifies, and it must already be RFC 8785 canonical (the verifier never re-serialises).
//! * **F2 closed header.** The protected header is exactly `alg`, `typ`, `kid`. Anything else is refused.
//! * **F3 `alg` from the pinned entry.** The header `alg` must equal the alg of the key the `kid` names (ES256).
//! * **F4 strict JSON.** Duplicate keys, unknown keys and non-UTF-8 are refused.
//! * **F5 versioned.** `typ` and payload carry a version; a higher one is refused as `upgrade_required`.
//! * **T2/T3 a root set.** Each root is `{kid, alg, x, y, not_before, not_after, min_payload_version, spki_sha256}`;
//!   the set carries `revoked_kids`. 1.6.0 pins a primary and a backup.
//! * **Pinned by kid AND SPKI.** A root is trusted only when its key's SPKI SHA-256 equals the committed
//!   `spki_sha256`; a known kid whose key does not match is refused by name (`root_pin_mismatch`), never on kid alone.
//! * **A kid is never reused, and a revoked kid stays revoked.** A root kid in `revoked_kids` is refused whatever key
//!   it is presented with. Within a store, a ruleset-signing kid keeps the first key it was listed with (any status),
//!   and a kid once listed `revoked` is refused if a later manifest lists it again as anything but `revoked`.
//! * **An empty root set refuses by name.** A build whose compiled-in set is empty or unreadable refuses every key
//!   manifest with `trust_root_unavailable`; it never passes and never falls back to a test root.
//! * **T4 time.** A key manifest's `issued_at`, and the host's `now`, must fall inside the signing root's window.
//! * **T6 no bypass.** The test root set exists only under `cfg(test)` or the rustc cfg `k9o_test_trust_root`, which
//!   only the top-level build's RUSTFLAGS can set (no cargo feature, no build script). Its file is read from the
//!   repository and is not in the published package, so a cfg build compiles only from a repository checkout.
//! * **Fail closed.** Any refusal leaves the previous trust set and ruleset in force. An empty or unreadable root
//!   set refuses every key manifest.
//! * **The key manifest is the complete trusted set.** Loading one REPLACES the set, `sequence` may not go down,
//!   an equal `sequence` is accepted only for the byte-identical payload (a re-fetch, never a second set under the
//!   same number), and a kid may not change its public key.
//! * **A ruleset manifest expires.** A manifest whose `valid_until` is before the host's `now` is refused
//!   (`manifest_expired`); one second past it is too late, the second itself is still valid.
//!
//! The core has no clock: the host passes `now` (epoch seconds) to [`TrustStore::load_key_manifest`] and
//! [`TrustStore::verify_manifest`].

use std::collections::BTreeMap;

use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::{alphabet, Engine as _};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::EncodedPoint;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::ruleset::{canonical_bytes, RulesetBlob};

/// `typ` of the key manifest. `v2`: ES256, snake_case payload with a `version` member.
pub const KEYS_JWS_TYP: &str = "k9o.barbican.keys.v2";
/// The payload `version` a `keys.v2` manifest carries.
pub const KEYS_PAYLOAD_VERSION: u64 = 2;
/// `typ` of the ruleset manifest. `v3`: ES256, closed snake_case payload with a `version` member.
pub const MANIFEST_JWS_TYP: &str = "k9o.barbican.manifest.v3";
/// The payload `version` a `manifest.v3` carries.
pub const MANIFEST_PAYLOAD_VERSION: u64 = 3;
/// The only signature algorithm this core verifies.
pub const ALG_ES256: &str = "ES256";

pub(crate) const KEYS_TYP_FAMILY: &str = "k9o.barbican.keys.v";
const MANIFEST_TYP_FAMILY: &str = "k9o.barbican.manifest.v";
const MAX_JWS_BYTES: usize = 512 * 1024;
const MAX_KEYS: usize = 64;
const MAX_ROOTS: usize = 16;
/// RFC 8785 serialises numbers as ECMAScript does; integers are exact only up to 2^53 - 1.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub(crate) const B64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

// ── the pinned root set ─────────────────────────────────────────────────────────────────────────────────────

/// The production root set. Changing it is a change to this ONE file: each root's public key
/// and its committed `spki_sha256` sit side by side, and a root whose key does not match its pin is refused by name.
#[cfg(not(any(test, k9o_test_trust_root)))]
const ROOT_SET_JSON: &str = include_str!("../roots/production.json");

/// The published known-answer TEST root set (every key derives from a published seed). Compiled in ONLY under
/// `cfg(test)` or the rustc cfg `k9o_test_trust_root`, so the shared KAT can run through every binding. The file is in
/// the repository only (the package excludes it), so this does not compile from a published package.
#[cfg(any(test, k9o_test_trust_root))]
const ROOT_SET_JSON: &str = include_str!("../roots/test.json");

/// The committed production root set, exposed so a test can check that the file itself parses and its pins
/// hold, whatever the build. It is never used to verify anything in a test-root build.
pub const PRODUCTION_ROOT_SET_JSON: &str = include_str!("../roots/production.json");

/// Whether this build trusts the published TEST root set. Exported through every binding so a release job can
/// assert it is `false` on the artifact it ships.
pub const fn uses_test_trust_root() -> bool {
    cfg!(any(test, k9o_test_trust_root))
}

#[derive(Debug, Clone)]
pub(crate) struct Root {
    pub(crate) kid: String,
    alg: String,
    key: VerifyingKey,
    /// The committed pin, as the file states it.
    spki_sha256: String,
    /// Whether the embedded key's SPKI SHA-256 equals the committed pin. A root that fails it is never used.
    pin_ok: bool,
    not_before: u64,
    not_after: u64,
    min_payload_version: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RootSet {
    pub(crate) roots: Vec<Root>,
    revoked_kids: Vec<String>,
}

/// The DER prefix of a P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, BIT STRING of 66 bytes); the
/// uncompressed point follows it.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00,
];

/// SHA-256 of the key's DER SubjectPublicKeyInfo, lower-case hex: the pin the ceremony record states (what
/// `openssl pkey -pubin -outform DER | sha256sum` prints for the exported public key).
fn spki_sha256(key: &VerifyingKey) -> String {
    let mut h = Sha256::new();
    h.update(P256_SPKI_PREFIX);
    h.update(key.to_encoded_point(false).as_bytes());
    hex(&h.finalize())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A P-256 public key from base64url `x` and `y` (32 bytes each). The identity and off-curve points are refused.
fn p256_key(x: &str, y: &str) -> Option<VerifyingKey> {
    let x: [u8; 32] = B64URL.decode(x).ok()?.try_into().ok()?;
    let y: [u8; 32] = B64URL.decode(y).ok()?.try_into().ok()?;
    VerifyingKey::from_encoded_point(&EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false)).ok()
}

/// Parse a root-set document. Strict: any unknown member, malformed key, inverted window or duplicate kid makes the
/// whole set unusable (`None`), which the store reports as `trust_root_unavailable`. A root whose key does not match
/// its committed `spki_sha256` is kept with `pin_ok: false`, so a manifest naming it is refused by name.
pub(crate) fn parse_root_set(json: &str) -> Option<RootSet> {
    let doc = strict_object(json.as_bytes()).ok()?;
    only_members(&doc, &["format", "roots", "revoked_kids"], &["format", "roots", "revoked_kids"]).ok()?;
    if doc.get("format")?.as_u64()? != 1 {
        return None;
    }
    let listed = doc.get("roots")?.as_array()?;
    if listed.len() > MAX_ROOTS {
        return None;
    }
    let mut roots: Vec<Root> = Vec::new();
    for raw in listed {
        let r = raw.as_object()?;
        let all = ["kid", "alg", "x", "y", "not_before", "not_after", "min_payload_version", "spki_sha256"];
        only_members(r, &all, &all).ok()?;
        let kid = str_field(r, "kid").filter(|s| !s.is_empty())?;
        let alg = str_field(r, "alg")?;
        if alg != ALG_ES256 || roots.iter().any(|o| o.kid == kid) {
            return None;
        }
        let key = p256_key(str_field(r, "x")?, str_field(r, "y")?)?;
        let pin = str_field(r, "spki_sha256").filter(|p| p.len() == 64 && p.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))?;
        let pin_ok = spki_sha256(&key) == pin;
        let not_before = epoch_seconds(r.get("not_before")?)?;
        let not_after = epoch_seconds(r.get("not_after")?)?;
        if not_after <= not_before {
            return None;
        }
        let min_payload_version = r.get("min_payload_version")?.as_u64()?;
        roots.push(Root { kid: kid.to_string(), alg: alg.to_string(), key, spki_sha256: pin.to_string(), pin_ok, not_before, not_after, min_payload_version });
    }
    let mut revoked_kids = Vec::new();
    for k in doc.get("revoked_kids")?.as_array()? {
        revoked_kids.push(k.as_str().filter(|s| !s.is_empty())?.to_string());
    }
    Some(RootSet { roots, revoked_kids })
}

/// A root-set document as the store uses it, or `None` when it is unreadable or holds no roots: an empty set is
/// never usable, so it refuses every key manifest by name (`trust_root_unavailable`) and never falls back.
pub(crate) fn usable_root_set(json: &str) -> Option<RootSet> {
    parse_root_set(json).filter(|s| !s.roots.is_empty())
}

/// The compiled-in root set, or `None` when it is empty or unreadable.
fn root_set() -> Option<RootSet> {
    usable_root_set(ROOT_SET_JSON)
}

fn pins(s: &RootSet) -> Vec<String> {
    s.roots.iter().filter(|r| r.pin_ok).map(|r| format!("{}={}", r.kid, r.spki_sha256)).collect()
}

/// The roots THIS build trusts, as `kid=spki_sha256`, in file order: kid and pin together, the form the ceremony
/// record is compared in. Empty when it trusts none. A root whose key fails its pin is not listed (it is not
/// trusted). A release job compares this with the committed `roots/production.json` on the artifact it ships.
pub fn trust_root_pins() -> Vec<String> {
    root_set().map(|s| pins(&s)).unwrap_or_default()
}

/// The committed production file's roots as `kid=spki_sha256`, or `None` if the file does not parse or any of its
/// roots fails its pin (a production file must hold only roots whose embedded key matches the committed pin).
pub fn production_root_pins() -> Option<Vec<String>> {
    let s = parse_root_set(PRODUCTION_ROOT_SET_JSON)?;
    if s.roots.iter().any(|r| !r.pin_ok) {
        return None;
    }
    Some(pins(&s))
}

// ── errors (closed reason sets) ─────────────────────────────────────────────────────────────────────────────

/// Why a key manifest or a ruleset manifest was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    /// No usable root set is compiled into this build, so nothing can be trusted.
    RootUnavailable,
    /// Not a well-formed compact JWS / payload (including duplicate or unknown JSON members).
    Malformed,
    /// The protected header holds a member other than `alg`, `typ`, `kid`.
    HeaderMemberRefused,
    /// `typ` is not the one this operation takes.
    WrongTyp,
    /// `typ` or payload `version` is newer than this core knows: upgrade the SDK.
    UpgradeRequired,
    /// `alg` is not the algorithm of the pinned key the `kid` names.
    BadAlgorithm,
    /// The header `kid` is not a root (key manifest) or not a trusted key (manifest).
    UnknownKid,
    /// The `kid` is revoked: a root in `revoked_kids`, or a ruleset-signing kid a loaded manifest listed as revoked.
    RevokedKid,
    /// The header `kid` names a root whose embedded key does not match its committed SPKI SHA-256.
    RootPinMismatch,
    /// The signature does not verify (including a DER or wrong-length signature).
    SignatureInvalid,
    /// `r` or `s` is zero or not below the group order.
    SignatureNonCanonical,
    /// The payload bytes are not RFC 8785 canonical JSON.
    PayloadNotCanonical,
    /// `issued_at`, or the host's `now`, is outside the signing root's `not_before`..`not_after` window.
    OutsideKeyWindow,
    /// The payload `version` is below the signing root's `min_payload_version`.
    VersionBelowFloor,
    /// `sequence` is lower than one already loaded.
    SequenceRollback,
    /// `sequence` equals the one already loaded but the payload bytes differ: two sets under one number.
    SequenceConflict,
    /// The ruleset manifest's `valid_until` is before the host's `now`.
    ManifestExpired,
    /// A kid the manifest lists has a different public key from the one it was first listed with (a kid is never reused).
    KeyConflict,
    /// The payload `signing_key_kid` does not match the header `kid`.
    KidMismatch,
}

impl TrustError {
    pub fn reason(&self) -> &'static str {
        match self {
            TrustError::RootUnavailable => "trust_root_unavailable",
            TrustError::Malformed => "malformed",
            TrustError::HeaderMemberRefused => "header_member_refused",
            TrustError::WrongTyp => "wrong_typ",
            TrustError::UpgradeRequired => "upgrade_required",
            TrustError::BadAlgorithm => "bad_algorithm",
            TrustError::UnknownKid => "unknown_kid",
            TrustError::RevokedKid => "revoked_kid",
            TrustError::RootPinMismatch => "root_pin_mismatch",
            TrustError::SignatureInvalid => "signature_invalid",
            TrustError::SignatureNonCanonical => "signature_non_canonical",
            TrustError::PayloadNotCanonical => "payload_not_canonical",
            TrustError::OutsideKeyWindow => "outside_key_window",
            TrustError::VersionBelowFloor => "version_below_floor",
            TrustError::SequenceRollback => "sequence_rollback",
            TrustError::SequenceConflict => "sequence_conflict",
            TrustError::ManifestExpired => "manifest_expired",
            TrustError::KeyConflict => "key_conflict",
            TrustError::KidMismatch => "kid_mismatch",
        }
    }
}

/// Why a signed ruleset was refused. On any refusal the previous ruleset stays in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesetRefusal {
    /// Structurally unusable (an empty rule id or pattern).
    Malformed,
    /// `signing_key_kid` is not in the verified key manifest (or no key manifest is loaded).
    UnknownKid,
    /// The signature does not verify under that key (including a DER or wrong-length signature).
    SignatureInvalid,
    /// `r` or `s` is zero or not below the group order.
    SignatureNonCanonical,
    /// `ruleset_version` is not newer than the one in force (anti-rollback).
    VersionStale,
}

impl RulesetRefusal {
    pub fn reason(&self) -> &'static str {
        match self {
            RulesetRefusal::Malformed => "malformed",
            RulesetRefusal::UnknownKid => "unknown_kid",
            RulesetRefusal::SignatureInvalid => "signature_invalid",
            RulesetRefusal::SignatureNonCanonical => "signature_non_canonical",
            RulesetRefusal::VersionStale => "version_stale",
        }
    }
}

enum SigFailure {
    Invalid,
    NonCanonical,
}

/// Verify a raw ES256 `r||s` signature over `msg` (SHA-256 inside). Exactly 64 bytes: a DER signature (70-72
/// bytes) is refused as invalid, never parsed. `r` and `s` must each be in `1..n`. A high `s` is accepted, because
/// the key manager's raw output is not low-S normalised (pattern F3: the known answer is AKV's raw output).
fn verify_signature(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), SigFailure> {
    let raw: [u8; 64] = sig.try_into().map_err(|_| SigFailure::Invalid)?;
    let sig = Signature::from_slice(&raw).map_err(|_| SigFailure::NonCanonical)?;
    key.verify(msg, &sig).map_err(|_| SigFailure::Invalid)
}

fn trust_sig_err(f: SigFailure) -> TrustError {
    match f {
        SigFailure::Invalid => TrustError::SignatureInvalid,
        SigFailure::NonCanonical => TrustError::SignatureNonCanonical,
    }
}

// ── strict JSON ─────────────────────────────────────────────────────────────────────────────────────────────

/// A JSON value read strictly: a duplicate object key, a fractional or negative-overflow number, or an integer
/// beyond 2^53 - 1 is an error (serde_json alone keeps the LAST duplicate, which two readers could disagree on).
struct Strict(Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("strict JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_SAFE_INTEGER {
            return Err(E::custom("integer beyond 2^53 - 1"));
        }
        Ok(Value::from(v))
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(E::custom("integer beyond 2^53 - 1"));
        }
        Ok(Value::from(v))
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom("fractional numbers are not used"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let Strict(v) = map.next_value()?;
            if out.insert(k, v).is_some() {
                return Err(serde::de::Error::custom("duplicate key"));
            }
        }
        Ok(Value::Object(out))
    }
}

/// Strictly parse a JSON object (UTF-8 enforced by serde_json, duplicates and non-safe numbers refused).
pub(crate) fn strict_object(bytes: &[u8]) -> Result<Map<String, Value>, TrustError> {
    match serde_json::from_slice::<Strict>(bytes) {
        Ok(Strict(Value::Object(m))) => Ok(m),
        _ => Err(TrustError::Malformed),
    }
}

/// Every member of `m` is in `allowed`, and every member of `required` is present.
fn only_members(m: &Map<String, Value>, allowed: &[&str], required: &[&str]) -> Result<(), TrustError> {
    if m.keys().any(|k| !allowed.contains(&k.as_str())) || required.iter().any(|k| !m.contains_key(*k)) {
        return Err(TrustError::Malformed);
    }
    Ok(())
}

/// Whether `bytes` are exactly the RFC 8785 serialisation of the value they parse to. For the documents this core
/// reads (objects with ASCII member names, strings, safe integers, booleans, arrays) serde_json's compact output
/// with sorted keys IS the RFC 8785 form: members sorted by code point, no whitespace, minimal string escapes with
/// lower-case `\u00xx`, integers in plain decimal.
fn is_canonical(bytes: &[u8], parsed: &Map<String, Value>) -> bool {
    rfc8785_canonical(parsed).is_some_and(|c| c == bytes)
}

/// The RFC 8785 canonical serialisation of a strictly parsed object (see [`is_canonical`] for why serde_json's
/// compact sorted output is that form here), or `None` for a document outside the profile this core reads (a
/// non-ASCII member name). The verifier compares received bytes with this; the signing tool prints it. One function,
/// so what the signer canonicalises is by construction what the verifier accepts.
pub(crate) fn rfc8785_canonical(parsed: &Map<String, Value>) -> Option<Vec<u8>> {
    if parsed.keys().any(|k| !k.is_ascii()) {
        return None;
    }
    serde_json::to_vec(parsed).ok()
}

// ── compact JWS ─────────────────────────────────────────────────────────────────────────────────────────────

pub(crate) struct Jws<'a> {
    pub(crate) header: Map<String, Value>,
    /// The decoded payload bytes: parsed only after the signature verifies (F1).
    pub(crate) payload: Vec<u8>,
    /// The ASCII `b64url(header) "." b64url(payload)` the signature covers, exactly as received.
    pub(crate) signing_input: &'a str,
    pub(crate) signature: Vec<u8>,
}

fn b64url(s: &str) -> Result<Vec<u8>, TrustError> {
    B64URL.decode(s).map_err(|_| TrustError::Malformed)
}

pub(crate) fn split_jws(jws: &str) -> Result<Jws<'_>, TrustError> {
    if jws.is_empty() || jws.len() > MAX_JWS_BYTES {
        return Err(TrustError::Malformed);
    }
    let mut parts = jws.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => (h, p, s),
        _ => return Err(TrustError::Malformed),
    };
    let header = strict_object(&b64url(h)?)?;
    let payload = b64url(p)?;
    let signature = b64url(s)?;
    // The signing input is the received `h.p`, byte for byte (not a re-encoding).
    let signing_input = &jws[..h.len() + 1 + p.len()];
    Ok(Jws { header, payload, signing_input, signature })
}

fn str_field<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str)
}

/// F2 then F5: the header is exactly `alg`, `typ`, `kid` (each a string), and `typ` is `family` + `known`. A higher
/// version of the same family is `upgrade_required`; anything else is `wrong_typ`.
pub(crate) fn check_header(j: &Jws<'_>, family: &str, known: u64) -> Result<(), TrustError> {
    if j.header.len() != 3 || ["alg", "typ", "kid"].iter().any(|k| !matches!(j.header.get(*k), Some(Value::String(_)))) {
        return Err(TrustError::HeaderMemberRefused);
    }
    let typ = str_field(&j.header, "typ").unwrap_or_default();
    match typ.strip_prefix(family).map(|v| (v, v.parse::<u64>())) {
        Some((v, Ok(n))) if n == known && v == n.to_string() => Ok(()),
        Some((v, Ok(n))) if n > known && v == n.to_string() => Err(TrustError::UpgradeRequired),
        _ => Err(TrustError::WrongTyp),
    }
}

/// F5: the payload `version`. Higher than this core knows: `upgrade_required`; any other mismatch: malformed.
fn check_payload_version(p: &Map<String, Value>, known: u64) -> Result<u64, TrustError> {
    let v = p.get("version").and_then(Value::as_u64).ok_or(TrustError::Malformed)?;
    if v > known {
        return Err(TrustError::UpgradeRequired);
    }
    if v != known {
        return Err(TrustError::Malformed);
    }
    Ok(v)
}

// ── time ────────────────────────────────────────────────────────────────────────────────────────────────────

/// Strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS[.fff…]Z`) or a non-negative integer of epoch seconds, as epoch seconds.
/// Offsets, lower-case `t`/`z`, leap seconds, impossible dates and pre-1970 years are refused.
pub(crate) fn epoch_seconds(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => rfc3339_utc(s),
        _ => None,
    }
}

pub(crate) fn rfc3339_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<u64> {
        let part = b.get(from..to)?;
        if part.iter().all(u8::is_ascii_digit) {
            part.iter().try_fold(0u64, |acc, d| acc.checked_mul(10)?.checked_add(u64::from(d - b'0')))
        } else {
            None
        }
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, minute, second) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    // Optional fraction: `.` then 1+ digits, then the `Z` (already checked).
    match b.get(19) {
        Some(b'Z') if b.len() == 20 => {}
        Some(b'.') if b.len() >= 22 && b[20..b.len() - 1].iter().all(u8::is_ascii_digit) => {}
        _ => return None,
    }
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if day < 1 || day > dim {
        return None;
    }
    // Days from 1970-01-01 (Hinnant's days_from_civil, restricted to year >= 1970).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

// ── the store ───────────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct TrustedKey {
    key: VerifyingKey,
    deprecated: bool,
}

/// The ruleset-signing keys the core trusts, and the key-manifest `sequence` that produced them.
#[derive(Default, Clone)]
pub struct TrustStore {
    sequence: u64,
    /// The payload bytes of the key manifest in force (`None` before one is loaded): an equal `sequence` must carry
    /// exactly these bytes.
    payload: Option<Vec<u8>>,
    keys: BTreeMap<String, TrustedKey>,
    /// Every ruleset-signing kid any loaded manifest has listed, with the key it was first listed with, whatever its
    /// status: a kid is never reused for another key.
    seen: BTreeMap<String, VerifyingKey>,
    /// Every ruleset-signing kid a loaded manifest has listed as `revoked`: it stays revoked.
    revoked: Vec<String>,
}

/// What a verified ruleset manifest says. Every field is authenticated (the manifest verified under a trusted key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestInfo {
    pub ruleset_version: u64,
    pub signing_key_kid: String,
    pub artifact_hash: Option<String>,
    pub artifact_url: Option<String>,
    /// Epoch seconds, when the manifest states one.
    pub valid_until: Option<u64>,
}

impl TrustStore {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The trusted kids, sorted.
    pub fn trusted_kids(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    /// The trusted kids flagged `deprecated`, sorted.
    pub fn deprecated_kids(&self) -> Vec<String> {
        self.keys.iter().filter(|(_, k)| k.deprecated).map(|(kid, _)| kid.clone()).collect()
    }

    /// Whether `kid` is trusted and flagged deprecated.
    pub fn is_deprecated(&self, kid: &str) -> Option<bool> {
        self.keys.get(kid).map(|k| k.deprecated)
    }

    /// Verify a key manifest against the compiled-in root set and, only if everything holds, REPLACE the trusted
    /// set. Returns the loaded `sequence`. On any refusal nothing changes.
    pub fn load_key_manifest(&mut self, jws: &str, now_secs: u64) -> Result<u64, TrustError> {
        self.load_key_manifest_from(ROOT_SET_JSON, jws, now_secs)
    }

    /// [`Self::load_key_manifest`] under the root-set document `root_set_json`. The library passes only the
    /// compiled-in set; crate-private so the empty-set refusal stays proven by a test that passes an explicitly empty
    /// set, whatever the compiled-in set holds.
    pub(crate) fn load_key_manifest_from(&mut self, root_set_json: &str, jws: &str, now_secs: u64) -> Result<u64, TrustError> {
        let roots = usable_root_set(root_set_json).ok_or(TrustError::RootUnavailable)?;

        let j = split_jws(jws)?;
        self.load_key_manifest_under(&roots, &j, now_secs)
    }

    /// [`Self::load_key_manifest`] under a given root set. Crate-private: the library only ever passes the
    /// compiled-in set; the unpublished tools/ crate, which compiles this file itself, passes a root-set file to check a
    /// manifest before it ships.
    pub(crate) fn load_key_manifest_under(&mut self, roots: &RootSet, j: &Jws<'_>, now_secs: u64) -> Result<u64, TrustError> {
        check_header(j, KEYS_TYP_FAMILY, KEYS_PAYLOAD_VERSION)?;
        let root = Self::signing_root(roots, j)?;
        verify_signature(&root.key, j.signing_input.as_bytes(), &j.signature).map_err(trust_sig_err)?;
        self.apply_key_manifest_payload(root, j, now_secs)
    }

    /// The root a key-manifest header names: not revoked, listed, its key matching its pin, its alg the header's.
    pub(crate) fn signing_root<'r>(roots: &'r RootSet, j: &Jws<'_>) -> Result<&'r Root, TrustError> {
        let kid = str_field(&j.header, "kid").unwrap_or_default();
        if roots.revoked_kids.iter().any(|r| r == kid) {
            return Err(TrustError::RevokedKid);
        }
        let root = roots.roots.iter().find(|r| r.kid == kid).ok_or(TrustError::UnknownKid)?;
        if !root.pin_ok {
            return Err(TrustError::RootPinMismatch);
        }
        if str_field(&j.header, "alg") != Some(root.alg.as_str()) {
            return Err(TrustError::BadAlgorithm);
        }
        Ok(root)
    }

    /// Everything a key manifest must satisfy after its signature verified (or, in the signing tool, before it is
    /// signed): canonical bytes, version and floor, closed members, the root's window, the key list. Applies the set
    /// only if all of it holds.
    pub(crate) fn apply_key_manifest_payload(&mut self, root: &Root, j: &Jws<'_>, now_secs: u64) -> Result<u64, TrustError> {
        // Only now is the payload parsed. It is still validated: a signer bug must not become a half-applied set.
        let payload = strict_object(&j.payload)?;
        if !is_canonical(&j.payload, &payload) {
            return Err(TrustError::PayloadNotCanonical);
        }
        let version = check_payload_version(&payload, KEYS_PAYLOAD_VERSION)?;
        if version < root.min_payload_version {
            return Err(TrustError::VersionBelowFloor);
        }
        let all = ["version", "sequence", "issued_at", "keys"];
        only_members(&payload, &all, &all)?;
        let issued_at = payload.get("issued_at").and_then(epoch_seconds).ok_or(TrustError::Malformed)?;
        for t in [issued_at, now_secs] {
            if t < root.not_before || t > root.not_after {
                return Err(TrustError::OutsideKeyWindow);
            }
        }
        let sequence = payload.get("sequence").and_then(Value::as_u64).ok_or(TrustError::Malformed)?;
        if sequence < self.sequence {
            return Err(TrustError::SequenceRollback);
        }
        if sequence == self.sequence && self.payload.as_deref().is_some_and(|p| p != j.payload.as_slice()) {
            return Err(TrustError::SequenceConflict);
        }
        let listed = payload.get("keys").and_then(Value::as_array).ok_or(TrustError::Malformed)?;
        if listed.len() > MAX_KEYS {
            return Err(TrustError::Malformed);
        }
        let mut next: BTreeMap<String, TrustedKey> = BTreeMap::new();
        let mut listed_now: Vec<(&str, VerifyingKey, bool)> = Vec::new();
        for raw in listed {
            let k = raw.as_object().ok_or(TrustError::Malformed)?;
            let all = ["kid", "alg", "status", "not_before", "public_key"];
            only_members(k, &all, &all)?;
            let kid = str_field(k, "kid").filter(|s| !s.is_empty()).ok_or(TrustError::Malformed)?;
            let status = str_field(k, "status").ok_or(TrustError::Malformed)?;
            if !matches!(status, "active" | "deprecated" | "revoked") {
                return Err(TrustError::Malformed);
            }
            if str_field(k, "alg") != Some(ALG_ES256) {
                return Err(TrustError::Malformed);
            }
            let jwk = k.get("public_key").and_then(Value::as_object).ok_or(TrustError::Malformed)?;
            let jall = ["kty", "crv", "x", "y"];
            only_members(jwk, &jall, &jall)?;
            if str_field(jwk, "kty") != Some("EC") || str_field(jwk, "crv") != Some("P-256") {
                return Err(TrustError::Malformed);
            }
            let key = p256_key(str_field(jwk, "x").unwrap_or_default(), str_field(jwk, "y").unwrap_or_default())
                .ok_or(TrustError::Malformed)?;
            let not_before = k.get("not_before").and_then(epoch_seconds).ok_or(TrustError::Malformed)?;
            if listed_now.iter().any(|(k, _, _)| *k == kid) {
                return Err(TrustError::Malformed); // a kid listed twice is ambiguous
            }
            if status != "revoked" && self.revoked.iter().any(|r| r == kid) {
                return Err(TrustError::RevokedKid);
            }
            if self.seen.get(kid).is_some_and(|first| *first != key) {
                return Err(TrustError::KeyConflict);
            }
            listed_now.push((kid, key, status == "revoked"));
            // A revoked key is simply not trusted; a key whose `not_before` is still ahead is staged, not an error.
            if status == "revoked" || not_before > now_secs {
                continue;
            }
            next.insert(kid.to_string(), TrustedKey { key, deprecated: status == "deprecated" });
        }
        // Everything held: apply. The memory of kids only grows.
        for (kid, key, revoked) in listed_now {
            self.seen.entry(kid.to_string()).or_insert(key);
            if revoked && !self.revoked.iter().any(|r| r == kid) {
                self.revoked.push(kid.to_string());
            }
        }
        self.keys = next;
        self.sequence = sequence;
        self.payload = Some(j.payload.clone());
        Ok(sequence)
    }

    /// Verify a ruleset manifest (`typ` manifest.v3) under a trusted key and return its authenticated fields.
    /// `now_secs` (epoch seconds, from the host) must not be past the manifest's `valid_until` when it states one.
    pub fn verify_manifest(&self, jws: &str, now_secs: u64) -> Result<ManifestInfo, TrustError> {
        let j = split_jws(jws)?;
        let (_, trusted) = self.manifest_signer(&j)?;
        verify_signature(&trusted.key, j.signing_input.as_bytes(), &j.signature).map_err(trust_sig_err)?;
        // Header and signer again, then the payload: the signature check sits between them, as before.
        self.check_manifest_unsigned(&j, now_secs)
    }

    /// Everything [`Self::verify_manifest`] checks except the signature: header, signer, payload. The signing tool
    /// runs it on the exact bytes it is about to have signed, so it refuses what the verifier would refuse.
    pub(crate) fn check_manifest_unsigned(&self, j: &Jws<'_>, now_secs: u64) -> Result<ManifestInfo, TrustError> {
        let (kid, _) = self.manifest_signer(j)?;
        manifest_payload(&j.payload, kid, now_secs)
    }

    /// The manifest's header and the trusted key its `kid` names: `typ`, a non-empty trusted `kid`, `alg`.
    fn manifest_signer<'j>(&self, j: &'j Jws<'_>) -> Result<(&'j str, &TrustedKey), TrustError> {
        check_header(j, MANIFEST_TYP_FAMILY, MANIFEST_PAYLOAD_VERSION)?;
        let kid = str_field(&j.header, "kid").filter(|s| !s.is_empty()).ok_or(TrustError::UnknownKid)?;
        let trusted = self.keys.get(kid).ok_or(TrustError::UnknownKid)?;
        if str_field(&j.header, "alg") != Some(ALG_ES256) {
            return Err(TrustError::BadAlgorithm);
        }
        Ok((kid, trusted))
    }

    /// Verify a ruleset's signature under a trusted key, over the core's own canonical bytes.
    /// (Anti-rollback is the caller's next step: [`crate::GuardCore::load_ruleset_signed`].)
    pub fn verify_ruleset(&self, blob: &RulesetBlob) -> Result<(), RulesetRefusal> {
        if !ruleset_well_formed(blob) {
            return Err(RulesetRefusal::Malformed);
        }
        let trusted = self.keys.get(&blob.signing_key_kid).ok_or(RulesetRefusal::UnknownKid)?;
        verify_signature(&trusted.key, &canonical_bytes(blob), &blob.signature).map_err(|f| match f {
            SigFailure::Invalid => RulesetRefusal::SignatureInvalid,
            SigFailure::NonCanonical => RulesetRefusal::SignatureNonCanonical,
        })
    }
}

/// A manifest payload's rules, after its signature verified (or, in the signing tool, before it is signed): canonical
/// bytes, `version`, closed members, `signing_key_kid` equal to the header `kid`, `artifact_hash` as 64 lowercase
/// hex, times, and `valid_until` not before `now_secs`.
fn manifest_payload(payload_bytes: &[u8], kid: &str, now_secs: u64) -> Result<ManifestInfo, TrustError> {
    let payload = strict_object(payload_bytes)?;
    if !is_canonical(payload_bytes, &payload) {
        return Err(TrustError::PayloadNotCanonical);
    }
    check_payload_version(&payload, MANIFEST_PAYLOAD_VERSION)?;
    only_members(
        &payload,
        &["version", "ruleset_version", "artifact_hash", "artifact_url", "signing_key_kid", "created_at", "valid_until"],
        &["version", "ruleset_version"],
    )?;
    if str_field(&payload, "signing_key_kid") != Some(kid) {
        return Err(TrustError::KidMismatch);
    }
    let ruleset_version = payload.get("ruleset_version").and_then(Value::as_u64).ok_or(TrustError::Malformed)?;
    let artifact_hash = match payload.get("artifact_hash") {
        None => None,
        Some(Value::String(h)) if h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) => Some(h.clone()),
        Some(_) => return Err(TrustError::Malformed),
    };
    let artifact_url = match payload.get("artifact_url") {
        None => None,
        Some(Value::String(u)) if !u.is_empty() => Some(u.clone()),
        Some(_) => return Err(TrustError::Malformed),
    };
    if let Some(c) = payload.get("created_at") {
        epoch_seconds(c).ok_or(TrustError::Malformed)?;
    }
    let valid_until = match payload.get("valid_until") {
        None => None,
        Some(v) => Some(epoch_seconds(v).ok_or(TrustError::Malformed)?),
    };
    if valid_until.is_some_and(|t| now_secs > t) {
        return Err(TrustError::ManifestExpired);
    }
    Ok(ManifestInfo { ruleset_version, signing_key_kid: kid.to_string(), artifact_hash, artifact_url, valid_until })
}

/// A ruleset is usable only if no rule has an empty id or pattern. The verifier and the signing tool share this one
/// check.
pub(crate) fn ruleset_well_formed(blob: &RulesetBlob) -> bool {
    blob.rules.iter().all(|r| !r.pattern.is_empty() && !r.id.is_empty())
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
