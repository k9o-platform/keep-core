# k9o-keep-core

The portable guardrail core behind **Keep** — Kilimanjaro's Trust Layer for AI agents.

One backend-agnostic Rust engine, compiled once, that powers all three Keep deployment modes:

- **Edge Filtration** (`@k9o/moat`, `@k9o/barbican`) — runs locally, wraps any LLM call (OpenAI / Anthropic / Ollama / BYOM), zero backend. Advisory.
- **Semantic Classification** — Rampart, the hosted classifier (`/rampart/classify`). Advisory.
- **Enforced Boundary** — the Warden, in Core, as the sole sandbox egress. (The hosted `/warden/gate` route returns the same verdict as advice a caller can skip.)

> "Kilimanjaro-hosted" is a deployment target, not a dependency. This crate carries **zero custody, network, or clock dependency** — everything impure (signature verification, the L3 classifier, the gate decision, the billing meter, the ledger receipt) is a host import. The core is a pure function of `(input, ruleset, policy) → verdict`.

## Pipeline

```
unicode-normalize  →  Aho-Corasick deny  →  output stream-filter
(NFKC, homoglyph     (over a signed,         (buffer-and-scan
 fold, zero-width     versioned,              BEFORE flush — never
 strip, bounded       anti-rollback           emit an uncleared byte)
 base64/leet decode)  ruleset)
```

## Claim boundary

Standalone (Moat + Barbican + Rampart) is **advisory / defense-in-depth** — it works with any backend and any model. **"Un-bypassable" attaches only to the enforced deployment** (the Warden as the sole sandbox egress), where it is a structural fact defended by a measured adversarial bypass-rate — never an asserted absolute, and never claimed for the embeddable SDK (a caller can skip it).

## Build and test

`1.1.0` is the engine and its conformance corpus. The wasm bindings are in `ffi-wasm/` and the native bindings (Python, Ruby, Swift, Kotlin, Go, .NET) in `ffi-uniffi/`.

```
cargo test                                     # the conformance corpus
cargo build --target wasm32-unknown-unknown    # the canonical artifact
```

## The first ruleset's known-answer vector

`tests/vectors/barbican-ruleset-v1-kat.json` pins the first Barbican ruleset: `tests/vectors/barbican-ruleset-v1-rules.json` is byte-identical to the rules repository's `rules/rules.json` at the commit and SHA-256 the vector names, and the vector records the canonical bytes the ruleset key signs, their SHA-256 (a manifest's `artifact_hash`), and the verdict for a fixed set of inputs (at least one per rule family, and clean inputs). `cargo test --test barbican_ruleset_v1_kat` checks it against the core; `K9O_WASM_PKG=<wasm-pack nodejs build> node tests/replay/barbican-ruleset-v1-kat.node.cjs` checks the same file through the wasm binding, with a JavaScript canonicaliser of its own. Both go red for a one-byte canonicaliser change in either language or a flipped verdict.

## Signing tool

`barbican-manifest-tool` (crate `tools/`, `publish = false`; never part of the published package, a binding or a release artifact) is the signing job's view of this crate's own verifier, compiled from the same source files. It prints and checks exactly the bytes the library signs and verifies; it re-derives none of them.

```
cargo run -p k9o-keep-core-tools --bin barbican-manifest-tool -- <command> ...
```

| Command | Prints |
| --- | --- |
| `canon <payload.json> --roots R --kid <root-kid> [--at <rfc3339>] [--payload-only]` | the `keys.v2` JWS signing input (or the RFC 8785 payload) |
| `verify <jws> --roots R [--at <rfc3339>] [--previous <jws>]` | one JSON line, `valid` true or false with `reason` |
| `ruleset-canon <rules.json> --kid <ruleset-kid> [--version N] [--raw]` | line 1: the bytes the ruleset key signs (`canonical_bytes`) as hex; line 2: their lowercase hex SHA-256, the manifest's `artifact_hash`. `--raw`: the bytes in binary; the hash on stderr as `artifact_hash <hex>` |
| `manifest-canon <payload.json> --kid <ruleset-kid> --roots R --keys K.jws [--now <epoch secs>]` | the `manifest.v3` JWS signing input, `b64url(header) "." b64url(RFC 8785 payload)`, header exactly `{alg: ES256, kid, typ: k9o.barbican.manifest.v3}` |
| `verify-ruleset <rules.json> --sig <hex r\|\|s> --kid <ruleset-kid> --roots R --keys K.jws [--now <epoch secs>] [--version N]` | one JSON line |
| `verify-manifest <manifest.jws> --roots R --keys K.jws --now <epoch secs> [--ruleset <rules.json>]` | one JSON line; with `--ruleset`, `artifact_hash` must equal the SHA-256 of that ruleset's canonical bytes (`artifact_hash_mismatch`) and its `ruleset_version` that ruleset's (`version_mismatch`) |

`rules.json` is strict JSON: `{"ruleset_version": 7, "rules": [{"id": "r1", "pattern": "...", "severity": "high"}]}`, with `severity` one of `low`, `medium`, `high`, `critical`, non-empty `id` and `pattern`, and no other members. `ruleset_version` may come from `--version` instead; if both are given they must agree. The key manifest (`--keys`) is verified under the root set (`--roots`) first. `manifest-canon` requires all seven payload members (`member_missing` otherwise) and `valid_until` after `created_at` (`valid_until_invalid`), as the publisher does, and refuses whatever `verify_manifest` would: members outside the closed set, `signing_key_kid` other than `--kid`, a `--kid` the key manifest does not trust, an `artifact_hash` that is not 64 lowercase hex, an expired `valid_until`.

Exit 0: canonical or valid. Exit 1: refused (the reason token on stderr, and in the JSON for the verify commands). Exit 2: usage or input error, or an unusable root set or key manifest.

## License

Apache-2.0. Copyright 2026 Formelo Inc. See `LICENSE` and `NOTICE`.
