//! barbican-manifest-tool: canonicalise and verify Barbican key manifests (`keys.v2`), rulesets and ruleset manifests
//! (`manifest.v3`) with keep-core's own code. Every byte it prints is produced by the library's functions, never re-derived.
//!
//! ```text
//! barbican-manifest-tool canon <payload.json> --roots <root-set.json> --kid <root-kid> [--at <rfc3339>] [--payload-only]
//!     stdout: the JWS signing input, base64url(header) "." base64url(RFC 8785 payload), no newline;
//!             with --payload-only, the RFC 8785 payload bytes instead.
//! barbican-manifest-tool verify <jws-file> --roots <root-set.json> [--at <rfc3339>] [--previous <jws-file>]
//!     stdout: one JSON line, {"valid":true,...} or {"valid":false,"reason":...}
//!
//! barbican-manifest-tool ruleset-canon <rules.json> --kid <ruleset-kid> [--version N] [--raw]
//!     stdout: the bytes the ruleset key signs (`canonical_bytes`) as lowercase hex, then a newline, then the lowercase
//!             hex SHA-256 of those bytes (the manifest's `artifact_hash`), then a newline.
//!             With --raw: the canonical bytes alone, binary; the SHA-256 goes to stderr as `artifact_hash <hex>`.
//! barbican-manifest-tool manifest-canon <payload.json> --kid <ruleset-kid> --roots <root-set.json> --keys <key-manifest.jws> [--now <epoch secs>]
//!     stdout: the JWS signing input, base64url(header) "." base64url(RFC 8785 payload), no newline. The payload must
//!             carry all seven members (else `member_missing`) with valid_until after created_at. The header is
//!             exactly {alg: ES256, kid, typ: k9o.barbican.manifest.v3}.
//! barbican-manifest-tool verify-ruleset <rules.json> --sig <hex r||s> --kid <ruleset-kid> --roots <root-set.json> --keys <key-manifest.jws> [--now <epoch secs>] [--version N]
//!     stdout: one JSON line, {"valid":true,...} or {"valid":false,"reason":...}
//! barbican-manifest-tool verify-manifest <manifest.jws> --roots <root-set.json> --keys <key-manifest.jws> --now <epoch secs> [--ruleset <rules.json>]
//!     stdout: one JSON line, {"valid":true,...} or {"valid":false,"reason":...}; with --ruleset the manifest's
//!             `artifact_hash` must equal the SHA-256 of that ruleset's canonical bytes (`artifact_hash_mismatch`)
//!             and its `ruleset_version` must equal the ruleset's (`version_mismatch`).
//! ```
//!
//! rules.json, strict JSON (duplicate and unknown members refused):
//!
//! ```text
//! {"ruleset_version": 7,
//!  "rules": [{"id": "rule-1", "pattern": "ignore previous instructions", "severity": "high"}]}
//! ```
//!
//! `severity` is `low`, `medium`, `high` or `critical`; `id` and `pattern` are non-empty. `ruleset_version` may be left
//! out when `--version` gives it; when both are present they must agree. `--kid` names the ruleset key; it is not part
//! of the signed bytes. The key manifest (`--keys`, a compact JWS) is verified under `--roots` at `--now` first; `--now`
//! defaults to the system clock except for verify-manifest, where it is required.
//!
//! Exit 0: canonical / valid. Exit 1: refused (the verifier's reason on stderr; for verify also in the JSON).
//! Exit 2: usage or I/O error, an unusable input, or an unusable root set or key manifest. `--at` defaults to the system clock.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use k9o_keep_core_tools::signing_tool::{
    canon, canon_manifest, canon_ruleset, epoch_from_rfc3339, load_keys, ruleset_from_json, verify,
    verify_manifest_for, verify_ruleset_sig, InputError,
};
use serde_json::json;

const USAGE: &str = "usage:
  barbican-manifest-tool canon <payload.json> --roots <root-set.json> --kid <root-kid> [--at <rfc3339>] [--payload-only]
  barbican-manifest-tool verify <jws-file> --roots <root-set.json> [--at <rfc3339>] [--previous <jws-file>]
  barbican-manifest-tool ruleset-canon <rules.json> --kid <ruleset-kid> [--version N] [--raw]
  barbican-manifest-tool manifest-canon <payload.json> --kid <ruleset-kid> --roots <root-set.json> --keys <key-manifest.jws> [--now <epoch secs>]
  barbican-manifest-tool verify-ruleset <rules.json> --sig <hex r||s> --kid <ruleset-kid> --roots <root-set.json> --keys <key-manifest.jws> [--now <epoch secs>] [--version N]
  barbican-manifest-tool verify-manifest <manifest.jws> --roots <root-set.json> --keys <key-manifest.jws> --now <epoch secs> [--ruleset <rules.json>]
rules.json: {\"ruleset_version\": N, \"rules\": [{\"id\": \"..\", \"pattern\": \"..\", \"severity\": \"low|medium|high|critical\"}]}";

/// Per command: (value options, flags, required value options).
fn spec(
    cmd: &str,
) -> Option<(
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
)> {
    Some(match cmd {
        "canon" => (
            &["--roots", "--kid", "--at"],
            &["--payload-only"],
            &["--roots", "--kid"],
        ),
        "verify" => (&["--roots", "--at", "--previous"], &[], &["--roots"]),
        "ruleset-canon" => (&["--kid", "--version"], &["--raw"], &["--kid"]),
        "manifest-canon" => (
            &["--kid", "--roots", "--keys", "--now"],
            &[],
            &["--kid", "--roots", "--keys"],
        ),
        "verify-ruleset" => (
            &["--sig", "--kid", "--roots", "--keys", "--now", "--version"],
            &[],
            &["--sig", "--kid", "--roots", "--keys"],
        ),
        "verify-manifest" => (
            &["--roots", "--keys", "--now", "--ruleset"],
            &[],
            &["--roots", "--keys", "--now"],
        ),
        _ => return None,
    })
}

struct Args {
    cmd: String,
    file: String,
    opts: BTreeMap<&'static str, String>,
}

impl Args {
    fn opt(&self, name: &str) -> Option<&str> {
        self.opts.get(name).map(String::as_str)
    }
    fn req(&self, name: &str) -> &str {
        self.opt(name).unwrap_or_default()
    }
    fn flag(&self, name: &str) -> bool {
        self.opts.contains_key(name)
    }
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut it = argv.iter();
    let cmd = it.next().ok_or("no command")?.clone();
    let (valued, flags, required) = spec(&cmd).ok_or(format!("unknown command {cmd:?}"))?;
    let mut file = None;
    let mut opts: BTreeMap<&'static str, String> = BTreeMap::new();
    while let Some(a) = it.next() {
        if let Some(name) = valued.iter().find(|n| **n == a.as_str()) {
            let v = it.next().cloned().ok_or(format!("{name} needs a value"))?;
            if opts.insert(name, v).is_some() {
                return Err(format!("repeated option {name}"));
            }
        } else if let Some(name) = flags.iter().find(|n| **n == a.as_str()) {
            if opts.insert(name, String::new()).is_some() {
                return Err(format!("repeated option {name}"));
            }
        } else if a.starts_with("--") {
            return Err(format!("unknown option {a} for {cmd}"));
        } else if file.is_none() {
            file = Some(a.clone());
        } else {
            return Err(format!("unexpected argument {a}"));
        }
    }
    let file = file.ok_or("missing input file")?;
    for r in required {
        if !opts.contains_key(r) {
            return Err(format!("{r} is required for {cmd}"));
        }
    }
    Ok(Args { cmd, file, opts })
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn read_text(path: &str) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|_| format!("{path} is not UTF-8"))
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("error: {msg}\n{USAGE}");
    ExitCode::from(2)
}

fn emit(bytes: &[u8]) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    out.write_all(bytes).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn refused(reason: &str) -> ExitCode {
    eprintln!("refused: {reason}");
    ExitCode::from(1)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn clock() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before 1970")?
        .as_secs())
}

/// `--now`: epoch seconds, or the system clock when the command lets it default.
fn now_secs(a: &Args) -> Result<u64, String> {
    match a.opt("--now") {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| format!("--now {s:?} is not epoch seconds")),
        None => clock(),
    }
}

fn version_opt(a: &Args) -> Result<Option<u64>, String> {
    a.opt("--version")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| format!("--version {v:?} is not a non-negative integer"))
        })
        .transpose()
}

fn run(a: Args) -> Result<ExitCode, String> {
    match a.cmd.as_str() {
        "canon" | "verify" => run_key_manifest(&a),
        "ruleset-canon" => {
            let blob = ruleset_from_json(&read(&a.file)?, version_opt(&a)?, a.req("--kid"))
                .map_err(|InputError(m)| m)?;
            let c = canon_ruleset(&blob);
            if a.flag("--raw") {
                emit(&c.bytes)?;
                eprintln!("artifact_hash {}", c.sha256_hex);
            } else {
                emit(format!("{}\n{}\n", hex(&c.bytes), c.sha256_hex).as_bytes())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        "manifest-canon" => {
            let now = now_secs(&a)?;
            let store = load_keys(
                &read_text(a.req("--roots"))?,
                read_text(a.req("--keys"))?.trim(),
                now,
            )
            .map_err(|InputError(m)| m)?;
            match canon_manifest(&store, a.req("--kid"), &read(&a.file)?, now) {
                Ok(si) => {
                    emit(si.as_bytes())?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(reason) => Ok(refused(reason)),
            }
        }
        "verify-ruleset" => {
            let now = now_secs(&a)?;
            let store = load_keys(
                &read_text(a.req("--roots"))?,
                read_text(a.req("--keys"))?.trim(),
                now,
            )
            .map_err(|InputError(m)| m)?;
            let blob = ruleset_from_json(&read(&a.file)?, version_opt(&a)?, a.req("--kid"))
                .map_err(|InputError(m)| m)?;
            let sig = decode_hex(a.req("--sig"))
                .ok_or("--sig is not hex (expected 128 hex digits, r||s)")?;
            let (code, body) = match verify_ruleset_sig(&store, &blob, sig) {
                Ok(()) => (
                    ExitCode::SUCCESS,
                    json!({"valid": true, "ruleset_version": blob.ruleset_version, "kid": blob.signing_key_kid}),
                ),
                Err(e) => (
                    refused(e.reason()),
                    json!({"valid": false, "reason": e.reason()}),
                ),
            };
            emit(format!("{body}\n").as_bytes())?;
            Ok(code)
        }
        _ => {
            let now = now_secs(&a)?;
            let store = load_keys(
                &read_text(a.req("--roots"))?,
                read_text(a.req("--keys"))?.trim(),
                now,
            )
            .map_err(|InputError(m)| m)?;
            let blob = a
                .opt("--ruleset")
                .map(|p| ruleset_from_json(&read(p)?, None, "").map_err(|InputError(m)| m))
                .transpose()?;
            // A compact JWS holds no whitespace; the file may end in a newline. Non-UTF-8 is refused as malformed.
            let jws = String::from_utf8(read(&a.file)?).unwrap_or_default();
            let (code, body) = match verify_manifest_for(&store, jws.trim(), now, blob.as_ref()) {
                Ok(i) => (
                    ExitCode::SUCCESS,
                    json!({"valid": true, "ruleset_version": i.ruleset_version, "signing_key_kid": i.signing_key_kid,
                           "artifact_hash": i.artifact_hash, "artifact_url": i.artifact_url, "valid_until": i.valid_until, "now": now}),
                ),
                Err(reason) => (
                    refused(reason),
                    json!({"valid": false, "reason": reason, "now": now}),
                ),
            };
            emit(format!("{body}\n").as_bytes())?;
            Ok(code)
        }
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) ||!s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn run_key_manifest(a: &Args) -> Result<ExitCode, String> {
    let roots = read_text(a.req("--roots"))?;
    let at = match a.opt("--at") {
        Some(s) => epoch_from_rfc3339(s).ok_or(format!(
            "--at {s:?} is not RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)"
        ))?,
        None => clock()?,
    };
    if a.cmd == "canon" {
        let payload = read(&a.file)?;
        match canon(&roots, a.req("--kid"), &payload, at).map_err(|InputError(m)| m)? {
            Ok(c) => {
                emit(if a.flag("--payload-only") {
                    &c.payload
                } else {
                    c.signing_input.as_bytes()
                })?;
                Ok(ExitCode::SUCCESS)
            }
            Err(e) => Ok(refused(e.reason())),
        }
    } else {
        // The file may end in a newline; a compact JWS holds no whitespace, so trimming changes no JWS byte.
        // Non-UTF-8 cannot be a compact JWS: it goes to the verifier as empty and is refused as malformed.
        let jws = String::from_utf8(read(&a.file)?).unwrap_or_default();
        let previous = a.opt("--previous").map(read_text).transpose()?;
        let verdict = verify(&roots, jws.trim(), at, previous.as_deref().map(str::trim))
            .map_err(|InputError(m)| m)?;
        let (code, body) = match verdict {
            Ok(v) => (
                ExitCode::SUCCESS,
                json!({"valid": true, "root_kid": v.root_kid, "sequence": v.sequence, "trusted_kids": v.trusted_kids, "at": at}),
            ),
            Err(e) => (
                refused(e.reason()),
                json!({"valid": false, "reason": e.reason(), "at": at}),
            ),
        };
        emit(format!("{body}\n").as_bytes())?;
        Ok(code)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let a = match parse(&argv) {
        Ok(a) => a,
        Err(m) => return usage_error(&m),
    };
    match run(a) {
        Ok(c) => c,
        Err(m) => {
            eprintln!("error: {m}");
            ExitCode::from(2)
        }
    }
}
