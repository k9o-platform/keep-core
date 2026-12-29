# Barbican root sets

The core verifies a Barbican key manifest only against a root compiled in from one of these files.

- `production.json` is the root set every release build embeds. It holds the two roots from the platform root key ceremony of 2026-12-21: `barbican-root-a` (primary) and `barbican-root-b` (backup), each valid 2026-12-21 to 2036-12-21 with `min_payload_version` 2.
- `test.json` is the published test root set. It's compiled in only under `cfg(test)` or the rustc cfg `k9o_test_trust_root` (set only by the top-level build: `RUSTFLAGS="--cfg k9o_test_trust_root"`; it is not a cargo feature), so the shared known-answer vector can run through every binding. Every key in it derives from a published seed. It is not in the published crate, so a build with the cfg compiles only from a repository checkout. `cargo test` regenerates it and fails on drift (`UPDATE_TRUST_ROOTS=1` rewrites it).

## Format

```json
{
  "format": 1,
  "roots": [
    {
      "kid": "…",
      "alg": "ES256",
      "x": "<base64url, 32 bytes>",
      "y": "<base64url, 32 bytes>",
      "not_before": "<RFC 3339 UTC>",
      "not_after": "<RFC 3339 UTC>",
      "min_payload_version": 2,
      "spki_sha256": "<lower-case hex SHA-256 of the DER SubjectPublicKeyInfo>"
    }
  ],
  "revoked_kids": []
}
```

The reader is strict: an unknown member, a key that isn't a valid P-256 point, a malformed pin, an inverted window or a duplicate `kid` makes the whole set unusable, and the core then refuses every key manifest. A root is pinned by `kid` and `spki_sha256` together: one whose key doesn't match its pin is never used, and a key manifest naming it is refused as `root_pin_mismatch`. A test checks that `production.json` parses and that every root in it matches its pin, so a broken edit fails CI instead of shipping.

`spki_sha256` is what `openssl pkey -pubin -in root.pem -outform DER | sha256sum` prints for the exported public key: the value the key ceremony record must match.

A kid is never reused. A revoked root kid stays in `revoked_kids` for good and is refused whatever key it comes with.

## Changing the production set

It's a change to `production.json` alone. Each root (`barbican-root-a`, `barbican-root-b`) carries its `x`, `y`, window, `min_payload_version` and `spki_sha256`. Then:

- the release builds embed exactly those keys;
- `trustRootPins()` / `trust_root_pins()` returns them as `kid=spki_sha256` on every binding;
- the release check asserts on the release artifacts that the pins equal this file and that each key is embedded.

To revoke a root, list its `kid` in `revoked_kids` and ship a release.
