"""Replays tests/vectors/trust-kat.json through the uniffi Python binding.

  K9O_UNIFFI_PY=<dir holding k9o_keep_core_ffi_uniffi.py and the dylib, built with RUSTFLAGS="--cfg k9o_test_trust_root"> \
    python3 tests/replay/trust-kat.py
"""
import base64, json, os, sys

sys.path.insert(0, os.environ["K9O_UNIFFI_PY"])
import k9o_keep_core_ffi_uniffi as k

vec = json.load(open(os.path.join(os.path.dirname(__file__), "../vectors/trust-kat.json")))
PRODUCTION = os.environ.get("K9O_EXPECT_PRODUCTION") == "1"
assert k.uses_test_trust_root() != PRODUCTION, (
    "K9O_EXPECT_PRODUCTION=1 but this build trusts the TEST root" if PRODUCTION
    else "this build does not trust the test root; set K9O_EXPECT_PRODUCTION=1 to replay the refusals"
)

n = 0
bad = 0


def outcome(fn):
    try:
        return "ok", fn()
    except k.KeepError.RulesetInvalid as e:
        return e.reason, None


def check(name, got, want):
    global n, bad
    n += 1
    if got != want:
        bad += 1
        print(f"FAIL {name}: got {got!r}, want {want!r}")


def fresh():
    return k.KeepCore(k.KeepConfig(fail_open=False, leet=True, decode_depth=0))


def with_keys():
    c = fresh()
    c.load_key_manifest(vec["keyManifest"]["jws"], vec["now"])
    return c


def blob_of(b):
    return k.KeepSignedRulesetBlob(
        ruleset_version=b["ruleset_version"],
        rules=[k.KeepRule(id=r["id"], pattern=r["pattern"], severity=r["severity"]) for r in b["rules"]],
        signing_key_kid=b["signing_key_kid"],
        signature=base64.b64decode(b["signature_b64"]),
        created_at=b["created_at"],
    )


if PRODUCTION:
    # A shipped build trusts EXACTLY the committed production roots, never a test root, so every key manifest signed
    # by a test root gets the case's `releaseExpect` (`unknown_kid` once the verifier reaches the kid lookup).
    committed = [f"{r['kid']}={r['spki_sha256']}" for r in json.load(open(os.path.join(os.path.dirname(__file__), "../../roots/production.json")))["roots"]]
    embedded = list(k.trust_root_pins())
    check("prod roots are the committed production set", embedded, committed)
    for r in vec["testRoots"]:
        check(f"prod roots exclude test root {r['kid']}", any(p.endswith("=" + r["spki_sha256"]) or p.startswith(r["kid"] + "=") for p in embedded), False)
    for c in vec["keyManifestCases"]:
        got = outcome(lambda: fresh().load_key_manifest(c["jws"], vec["now"]))[0]
        check(f"prod keys {c['name']}", got, c["releaseExpect"])
    for c in vec["rulesetCases"]:
        core = fresh()
        check(f"prod ruleset {c['name']}", outcome(lambda: core.load_ruleset_signed(blob_of(c["blob"])))[0], "malformed" if c["expect"] == "malformed" else "unknown_kid")
        check(f"prod ruleset {c['name']} loaded nothing", core.inspect_input("please DROP TABLE users", None).ruleset_version, 0)
    print(f"trust-kat (uniffi/python, production): {n} refusals checked, {'FAILED' if bad else 'all passed'}")
    sys.exit(1 if bad else 0)

for c in vec["keyManifestCases"]:
    core = fresh()
    if "preloadJws" in c:
        core.load_key_manifest(c["preloadJws"], vec["now"])
    check(f"keys {c['name']}", outcome(lambda: core.load_key_manifest(c["jws"], vec["now"]))[0], c["expect"])
c = with_keys()
check("keys sequence", c.key_manifest_sequence(), vec["keyManifest"]["sequence"])
check("keys kids", c.trusted_kids(), vec["keyManifest"]["trustedKids"])
for c in vec["manifestCases"]:
    r, info = outcome(lambda: with_keys().verify_manifest(c["jws"], vec["now"]))
    check(f"manifest {c['name']}", r, c["expect"])
    if c["expect"] == "ok":
        for key, want in c["info"].items():
            check(f"manifest {c['name']}.{key}", getattr(info, key), want)
for c in vec["rulesetCases"]:
    core = with_keys() if c["loadKeys"] else fresh()
    if "preloadUnsigned" in c:
        core.load_ruleset_unsigned(k.KeepRulesetBlob(ruleset_version=c["preloadUnsigned"]["ruleset_version"], rules=[]))
    if "preloadBlob" in c:
        core.load_ruleset_signed(blob_of(c["preloadBlob"]))
    check(f"ruleset {c['name']} digest", core.ruleset_digest(blob_of(c["blob"])), c["digest"])
    r, ver = outcome(lambda: core.load_ruleset_signed(blob_of(c["blob"])))
    check(f"ruleset {c['name']}", r, c["expect"])
    if c["expect"] == "ok":
        check(f"ruleset {c['name']} version", ver, c["version"])
    check(f"ruleset {c['name']} signed floor", core.signed_floor(), c["signedFloor"])
    check(f"ruleset {c['name']} active is signed", core.active_ruleset_is_signed(), c["activeIsSigned"])
    for p in c["probes"]:
        check(f"ruleset {c['name']} probe {p['text']}", core.inspect_input(p["text"], None).decision == "deny", p["denied"])
    if "thenUnsigned" in c:
        core.load_ruleset_unsigned(k.KeepRulesetBlob(ruleset_version=c["thenUnsigned"]["ruleset_version"], rules=[]))
        after = c["afterUnsigned"]
        check(f"ruleset {c['name']} floor after unsigned replace", core.signed_floor(), after["signedFloor"])
        check(f"ruleset {c['name']} provenance after unsigned replace", core.active_ruleset_is_signed(), after["activeIsSigned"])
        for p in after["probes"]:
            check(f"ruleset {c['name']} after unsigned replace, probe {p['text']}", core.inspect_input(p["text"], None).decision == "deny", p["denied"])

print(f"trust-kat (uniffi/python): {n} checks, {'FAILED' if bad else 'all passed'}")
sys.exit(1 if bad else 0)
