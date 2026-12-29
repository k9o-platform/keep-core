# Replays tests/vectors/trust-kat.json through the uniffi Ruby binding.
#
#   K9O_UNIFFI_RB=<dir holding the generated k9o_keep_core_ffi_uniffi.rb> ruby tests/replay/trust-kat.rb
#
# The generated file loads the dylib by bare name; point ffi at an absolute path first, e.g. by running
# the generator output through `sed` so `ffi_lib '<abs path>/libk9o_keep_core_ffi_uniffi.dylib'`.
# The dylib must be built with `RUSTFLAGS="--cfg k9o_test_trust_root"`.
require 'json'
require 'base64'
require File.join(ENV.fetch('K9O_UNIFFI_RB'), 'k9o_keep_core_ffi_uniffi')

M = K9oKeepCoreFfiUniffi
vec = JSON.parse(File.read(File.join(__dir__, '../vectors/trust-kat.json')))
PRODUCTION = ENV['K9O_EXPECT_PRODUCTION'] == '1'
if M.uses_test_trust_root == PRODUCTION
  abort(PRODUCTION ? 'K9O_EXPECT_PRODUCTION=1 but this build trusts the TEST root' : 'this build does not trust the test root; set K9O_EXPECT_PRODUCTION=1 to replay the refusals')
end

$n = 0
$bad = 0

def outcome
  ['ok', yield]
rescue M::KeepError::RulesetInvalid => e
  [e.reason, nil]
end

def check(name, got, want)
  $n += 1
  return if got == want
  $bad += 1
  puts "FAIL #{name}: got #{got.inspect}, want #{want.inspect}"
end

def fresh
  M::KeepCore.new(M::KeepConfig.new(fail_open: false, leet: true, decode_depth: 0))
end

def with_keys(vec)
  c = fresh
  c.load_key_manifest(vec['keyManifest']['jws'], vec['now'])
  c
end

def blob_of(b)
  M::KeepSignedRulesetBlob.new(
    ruleset_version: b['ruleset_version'],
    rules: b['rules'].map { |r| M::KeepRule.new(id: r['id'], pattern: r['pattern'], severity: r['severity']) },
    signing_key_kid: b['signing_key_kid'],
    signature: Base64.decode64(b['signature_b64']),
    created_at: b['created_at']
  )
end

if PRODUCTION
  # A shipped build trusts EXACTLY the committed production roots, never a test root, so every key manifest signed
  # by a test root gets the case's `releaseExpect` (`unknown_kid` once the verifier reaches the kid lookup).
  committed = JSON.parse(File.read(File.join(__dir__, '../../roots/production.json')))['roots'].map { |r| "#{r['kid']}=#{r['spki_sha256']}" }
  embedded = M.trust_root_pins.to_a
  check('prod roots are the committed production set', embedded, committed)
  vec['testRoots'].each { |r| check("prod roots exclude test root #{r['kid']}", embedded.any? { |p| p.end_with?("=#{r['spki_sha256']}") || p.start_with?("#{r['kid']}=") }, false) }
  vec['keyManifestCases'].each do |c|
    got = outcome { fresh.load_key_manifest(c['jws'], vec['now']) }[0]
    check("prod keys #{c['name']}", got, c['releaseExpect'])
  end
  vec['rulesetCases'].each do |c|
    core = fresh
    check("prod ruleset #{c['name']}", outcome { core.load_ruleset_signed(blob_of(c['blob'])) }[0], c['expect'] == 'malformed' ? 'malformed' : 'unknown_kid')
    check("prod ruleset #{c['name']} loaded nothing", core.inspect_input('please DROP TABLE users', nil).ruleset_version, 0)
  end
  puts "trust-kat (uniffi/ruby, production): #{$n} refusals checked, #{$bad.zero? ? 'all passed' : 'FAILED'}"
  exit($bad.zero? ? 0 : 1)
end

vec['keyManifestCases'].each do |c|
  core = fresh
  core.load_key_manifest(c['preloadJws'], vec['now']) if c['preloadJws']
  check("keys #{c['name']}", outcome { core.load_key_manifest(c['jws'], vec['now']) }[0], c['expect'])
end
core = with_keys(vec)
check('keys sequence', core.key_manifest_sequence, vec['keyManifest']['sequence'])
check('keys kids', core.trusted_kids, vec['keyManifest']['trustedKids'])
vec['manifestCases'].each do |c|
  r, info = outcome { with_keys(vec).verify_manifest(c['jws'], vec['now']) }
  check("manifest #{c['name']}", r, c['expect'])
  next unless c['expect'] == 'ok'
  c['info'].each { |k, want| check("manifest #{c['name']}.#{k}", info.public_send(k), want) }
end
vec['rulesetCases'].each do |c|
  core = c['loadKeys'] ? with_keys(vec) : fresh
  core.load_ruleset_unsigned(M::KeepRulesetBlob.new(ruleset_version: c['preloadUnsigned']['ruleset_version'], rules: [])) if c['preloadUnsigned']
  core.load_ruleset_signed(blob_of(c['preloadBlob'])) if c['preloadBlob']
  check("ruleset #{c['name']} digest", core.ruleset_digest(blob_of(c['blob'])), c['digest'])
  r, ver = outcome { core.load_ruleset_signed(blob_of(c['blob'])) }
  check("ruleset #{c['name']}", r, c['expect'])
  check("ruleset #{c['name']} version", ver, c['version']) if c['expect'] == 'ok'
  check("ruleset #{c['name']} signed floor", core.signed_floor, c['signedFloor'])
  check("ruleset #{c['name']} active is signed", core.active_ruleset_is_signed, c['activeIsSigned'])
  c['probes'].each do |p|
    check("ruleset #{c['name']} probe #{p['text']}", core.inspect_input(p['text'], nil).decision == 'deny', p['denied'])
  end
  next unless c['thenUnsigned']

  core.load_ruleset_unsigned(M::KeepRulesetBlob.new(ruleset_version: c['thenUnsigned']['ruleset_version'], rules: []))
  after = c['afterUnsigned']
  check("ruleset #{c['name']} floor after unsigned replace", core.signed_floor, after['signedFloor'])
  check("ruleset #{c['name']} provenance after unsigned replace", core.active_ruleset_is_signed, after['activeIsSigned'])
  after['probes'].each do |p|
    check("ruleset #{c['name']} after unsigned replace, probe #{p['text']}", core.inspect_input(p['text'], nil).decision == 'deny', p['denied'])
  end
end

puts "trust-kat (uniffi/ruby): #{$n} checks, #{$bad.zero? ? 'all passed' : 'FAILED'}"
exit($bad.zero? ? 0 : 1)
