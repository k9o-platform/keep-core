//! Optional fuzzy matching for deny rules: one edit per word, phrases of three words or more.
//!
//! Off unless the host passes a [`FuzzyConfig`] in [`crate::Config`] at construction. A missing block means off;
//! a present block means on (there is no separate switch). The settings come only from the host's local
//! configuration: nothing in a ruleset, an input or a request can set or change them, and every verdict from a
//! core with the block in force records the settings used ([`crate::verdict::LocalVerdict::fuzzy`]).
//!
//! It only ADDS hits. It runs on the normalised text, after every normalisation step, and never suppresses an
//! exact hit; a rule with an exact hit is not also reported fuzzy. It closes the one-typo gap only: rephrasing,
//! synonyms, other languages and spaced-out letters are out of its reach.
//!
//! Deterministic by construction: integer arithmetic only, lengths and edits counted in Unicode scalar values,
//! no locale, ordered maps only (no hash order), and hits ordered by rule index then span.
//!
//! Algorithm:
//! 1. Tokens: split on U+0020 (the normaliser has already collapsed whitespace), strip [`STRIP`] from both ends
//!    of each token, drop empty tokens. Patterns are tokenised the same way.
//! 2. Eligible patterns: at least `min_phrase_words` tokens.
//! 3. Word match: equal, or the longer has at least `min_word_length` scalars, the shorter at least one fewer,
//!    and they are one edit apart (insert, delete, substitute, or swap two adjacent scalars).
//!    A text token longer than the longest eligible pattern word plus one is skipped without any comparison:
//!    the deletion index below is quadratic per token, and a huge token must not stall the matcher.
//! 4. Phrase match: the pattern's tokens match consecutive text tokens, in order, each by step 3.
//!
//! Cost: at compile, every eligible pattern word and each of its one-deletion variants go into an index. Per text
//! token, its own deletion variants are looked up and the candidates verified by step 3.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::ruleset::Rule;

/// `min_word_length` when the block is present and does not set it.
pub const DEFAULT_MIN_WORD_LENGTH: u32 = 6;
/// The lowest `min_word_length` accepted.
pub const MIN_WORD_LENGTH_FLOOR: u32 = 5;
/// `min_phrase_words` when the block is present and does not set it.
pub const DEFAULT_MIN_PHRASE_WORDS: u32 = 3;
/// The lowest `min_phrase_words` accepted.
pub const MIN_PHRASE_WORDS_FLOOR: u32 = 3;
/// Edits allowed per word. Fixed at 1: two edits collide too often.
pub const MAX_EDITS: u32 = 1;

/// Characters stripped from both ends of a token (never from inside one: `note:ignore` is one token).
pub const STRIP: &[char] = &['"', '\'', '(', ')', ',', ';', '!', '?', '.', ':'];

/// The fuzzy settings. Only [`FuzzyConfig::new`] (which refuses a value below its floor) or
/// [`FuzzyConfig::default`] make one, so a core can never hold an out-of-range block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzyConfig {
    min_word_length: u32,
    min_phrase_words: u32,
    max_edits: u32,
}

/// Why a fuzzy block was refused. Values are refused, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzyConfigError {
    MinWordLengthBelowFloor,
    MinPhraseWordsBelowFloor,
    MaxEditsNotOne,
}

impl FuzzyConfigError {
    /// Stable token, the same in every binding.
    pub fn reason(self) -> &'static str {
        match self {
            FuzzyConfigError::MinWordLengthBelowFloor => "min_word_length_below_floor",
            FuzzyConfigError::MinPhraseWordsBelowFloor => "min_phrase_words_below_floor",
            FuzzyConfigError::MaxEditsNotOne => "max_edits_not_one",
        }
    }
}

impl fmt::Display for FuzzyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for FuzzyConfigError {}

impl Default for FuzzyConfig {
    fn default() -> Self {
        FuzzyConfig {
            min_word_length: DEFAULT_MIN_WORD_LENGTH,
            min_phrase_words: DEFAULT_MIN_PHRASE_WORDS,
            max_edits: MAX_EDITS,
        }
    }
}

impl FuzzyConfig {
    /// Validate and build. A value below its floor, or `max_edits` other than 1, is refused.
    pub fn new(min_word_length: u32, min_phrase_words: u32, max_edits: u32) -> Result<Self, FuzzyConfigError> {
        if min_word_length < MIN_WORD_LENGTH_FLOOR {
            return Err(FuzzyConfigError::MinWordLengthBelowFloor);
        }
        if min_phrase_words < MIN_PHRASE_WORDS_FLOOR {
            return Err(FuzzyConfigError::MinPhraseWordsBelowFloor);
        }
        if max_edits != MAX_EDITS {
            return Err(FuzzyConfigError::MaxEditsNotOne);
        }
        Ok(FuzzyConfig { min_word_length, min_phrase_words, max_edits })
    }

    /// Build from a block whose parameters may each be absent (absent = the default), then validate.
    pub fn from_block(
        min_word_length: Option<u32>,
        min_phrase_words: Option<u32>,
        max_edits: Option<u32>,
    ) -> Result<Self, FuzzyConfigError> {
        FuzzyConfig::new(
            min_word_length.unwrap_or(DEFAULT_MIN_WORD_LENGTH),
            min_phrase_words.unwrap_or(DEFAULT_MIN_PHRASE_WORDS),
            max_edits.unwrap_or(MAX_EDITS),
        )
    }

    pub fn min_word_length(&self) -> u32 {
        self.min_word_length
    }

    pub fn min_phrase_words(&self) -> u32 {
        self.min_phrase_words
    }

    pub fn max_edits(&self) -> u32 {
        self.max_edits
    }
}

/// One parameter's value as the host's configuration gives it: a non-negative integer, or anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzyValue {
    Int(u64),
    /// Not a non-negative integer (a string, a fraction, a negative number, null, ...).
    Invalid,
}

/// The fuzzy block exactly as the host's local configuration gives it, before validation. Bindings that read a
/// free-form block (wasm) set `unknown_key` when it names anything but the three parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuzzyBlock {
    pub min_word_length: Option<FuzzyValue>,
    pub min_phrase_words: Option<FuzzyValue>,
    pub max_edits: Option<FuzzyValue>,
    pub unknown_key: bool,
}

impl FuzzyBlock {
    /// A block that sets all three parameters.
    pub fn with(min_word_length: u64, min_phrase_words: u64, max_edits: u64) -> Self {
        FuzzyBlock {
            min_word_length: Some(FuzzyValue::Int(min_word_length)),
            min_phrase_words: Some(FuzzyValue::Int(min_phrase_words)),
            max_edits: Some(FuzzyValue::Int(max_edits)),
            unknown_key: false,
        }
    }

    /// Build from `(key, value)` pairs; a key other than the three marks the block `unknown_key`.
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = (&'a str, FuzzyValue)>) -> Self {
        let mut b = FuzzyBlock::default();
        for (k, v) in entries {
            match k {
                "min_word_length" => b.min_word_length = Some(v),
                "min_phrase_words" => b.min_phrase_words = Some(v),
                "max_edits" => b.max_edits = Some(v),
                _ => b.unknown_key = true,
            }
        }
        b
    }
}

/// Why a present block was refused. Closed set; the wire tokens are snake_case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzyRefusalReason {
    /// A parameter below its floor (`max_edits` 0 included).
    BelowFloor,
    /// The block names a key that is not one of the three parameters.
    UnknownKey,
    /// A value that is not a non-negative integer, does not fit, or is above the fixed `max_edits` of 1.
    InvalidValue,
}

impl FuzzyRefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FuzzyRefusalReason::BelowFloor => "below_floor",
            FuzzyRefusalReason::UnknownKey => "unknown_key",
            FuzzyRefusalReason::InvalidValue => "invalid_value",
        }
    }
}

/// A refused block: the reason, and the parameter it concerns (none for `unknown_key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzyRefusal {
    pub reason: FuzzyRefusalReason,
    pub parameter: Option<&'static str>,
}

/// What the core made of the host's block, fixed at construction and reported with every deny-scan verdict.
///
/// A missing block is `Off`. A valid block is `On`. An invalid one is `Refused`: the core is built anyway and screens
/// exactly as with no block (never a construction error), and no value is ever clamped into range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzyState {
    Off,
    On(FuzzyConfig),
    Refused(FuzzyRefusal),
}

impl FuzzyState {
    /// Validate the host's block. Checks run in a fixed order (unknown key, then `min_word_length`,
    /// `min_phrase_words`, `max_edits`), so the reported refusal is deterministic.
    pub fn from_block(block: Option<FuzzyBlock>) -> FuzzyState {
        let Some(b) = block else { return FuzzyState::Off };
        let refuse = |reason, parameter| FuzzyState::Refused(FuzzyRefusal { reason, parameter });
        if b.unknown_key {
            return refuse(FuzzyRefusalReason::UnknownKey, None);
        }
        // (name, value, default, floor, maximum)
        let params: [(&'static str, Option<FuzzyValue>, u32, u32, u32); 3] = [
            ("min_word_length", b.min_word_length, DEFAULT_MIN_WORD_LENGTH, MIN_WORD_LENGTH_FLOOR, u32::MAX),
            ("min_phrase_words", b.min_phrase_words, DEFAULT_MIN_PHRASE_WORDS, MIN_PHRASE_WORDS_FLOOR, u32::MAX),
            ("max_edits", b.max_edits, MAX_EDITS, MAX_EDITS, MAX_EDITS),
        ];
        let mut values = [0u32; 3];
        for (i, (name, value, default, floor, maximum)) in params.into_iter().enumerate() {
            values[i] = match value {
                None => default,
                Some(FuzzyValue::Invalid) => return refuse(FuzzyRefusalReason::InvalidValue, Some(name)),
                Some(FuzzyValue::Int(v)) => {
                    if v < u64::from(floor) {
                        return refuse(FuzzyRefusalReason::BelowFloor, Some(name));
                    }
                    if v > u64::from(maximum) {
                        return refuse(FuzzyRefusalReason::InvalidValue, Some(name));
                    }
                    v as u32
                }
            };
        }
        FuzzyState::On(FuzzyConfig { min_word_length: values[0], min_phrase_words: values[1], max_edits: values[2] })
    }

    /// The settings in force, when on.
    pub fn settings(&self) -> Option<FuzzyConfig> {
        match self {
            FuzzyState::On(c) => Some(*c),
            _ => None,
        }
    }

    /// `off`, `on` or `refused`.
    pub fn as_str(&self) -> &'static str {
        match self {
            FuzzyState::Off => "off",
            FuzzyState::On(_) => "on",
            FuzzyState::Refused(_) => "refused",
        }
    }
}

/// One token: its text and its byte span in the string it came from.
struct Token<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

/// Step 1. Byte spans are into `s`.
fn tokens(s: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut pos = 0;
    for piece in s.split(' ') {
        let piece_start = pos;
        pos += piece.len() + 1;
        let left = piece.trim_start_matches(STRIP);
        let text = left.trim_end_matches(STRIP);
        if text.is_empty() {
            continue;
        }
        let start = piece_start + (piece.len() - left.len());
        out.push(Token { text, start, end: start + text.len() });
    }
    out
}

/// Exactly one insertion, deletion, substitution or adjacent swap apart (`a != b`).
fn one_edit(a: &[char], b: &[char]) -> bool {
    let (la, lb) = (a.len(), b.len());
    if la.abs_diff(lb) > 1 {
        return false;
    }
    let mut i = 0;
    while i < la && i < lb && a[i] == b[i] {
        i += 1;
    }
    if la == lb {
        if i >= la {
            return false; // equal: not one edit
        }
        if a[i + 1..] == b[i + 1..] {
            return true; // substitution
        }
        return i + 1 < la && a[i] == b[i + 1] && a[i + 1] == b[i] && a[i + 2..] == b[i + 2..]; // adjacent swap
    }
    let (long, short) = if la > lb { (a, b) } else { (b, a) };
    long[i + 1..] == short[i..] // one insertion or deletion
}

/// Step 3.
fn word_match(a: &[char], b: &[char], cfg: &FuzzyConfig) -> bool {
    if a == b {
        return true;
    }
    let long = a.len().max(b.len());
    let short = a.len().min(b.len());
    let mwl = cfg.min_word_length as usize;
    if long < mwl || short < mwl - 1 {
        return false;
    }
    one_edit(a, b)
}

/// The word itself followed by each of its one-deletion variants, in position order.
fn deletion_keys(chars: &[char]) -> impl Iterator<Item = String> + '_ {
    std::iter::once(chars.iter().collect()).chain(
        (0..chars.len()).map(move |i| chars[..i].iter().chain(&chars[i + 1..]).collect()),
    )
}

/// Work done by one [`FuzzyMatcher::find`] call; tests use it to prove F1's skip.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FuzzyStats {
    /// Index lookups made (one per deletion key).
    pub probes: u64,
    /// Text tokens skipped for length (F1).
    pub skipped: u64,
}

/// A compiled fuzzy matcher, built once per ruleset alongside the exact automaton.
pub(crate) struct FuzzyMatcher {
    cfg: FuzzyConfig,
    /// Distinct eligible pattern words, by id.
    words: Vec<Vec<char>>,
    /// Each pattern word and each of its one-deletion variants -> word ids (ascending, distinct).
    index: BTreeMap<String, Vec<u32>>,
    /// Eligible patterns as (rule index, word ids), in rule order.
    phrases: Vec<(usize, Vec<u32>)>,
    /// Word id -> the phrases (indices into `phrases`, ascending) that start with it.
    starts: Vec<Vec<usize>>,
    /// Scalars in the longest eligible pattern word (F1).
    longest: usize,
}

impl FuzzyMatcher {
    /// `None` when no rule is eligible.
    pub(crate) fn compile(rules: &[Rule], cfg: FuzzyConfig) -> Option<FuzzyMatcher> {
        let mut ids: BTreeMap<String, u32> = BTreeMap::new();
        let mut words: Vec<Vec<char>> = Vec::new();
        let mut phrases = Vec::new();
        for (ri, rule) in rules.iter().enumerate() {
            let pattern = rule.pattern.to_ascii_lowercase();
            let toks = tokens(&pattern);
            if toks.len() < cfg.min_phrase_words as usize {
                continue;
            }
            let wids: Vec<u32> = toks
                .iter()
                .map(|t| {
                    *ids.entry(t.text.to_string()).or_insert_with(|| {
                        words.push(t.text.chars().collect());
                        (words.len() - 1) as u32
                    })
                })
                .collect();
            phrases.push((ri, wids));
        }
        if phrases.is_empty() {
            return None;
        }
        let mut index: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (wid, w) in words.iter().enumerate() {
            for key in deletion_keys(w) {
                let v = index.entry(key).or_default();
                if v.last() != Some(&(wid as u32)) {
                    v.push(wid as u32);
                }
            }
        }
        let mut starts = vec![Vec::new(); words.len()];
        for (pi, (_, wids)) in phrases.iter().enumerate() {
            starts[wids[0] as usize].push(pi);
        }
        let longest = words.iter().map(Vec::len).max().unwrap_or(0);
        Some(FuzzyMatcher { cfg, words, index, phrases, starts, longest })
    }

    /// The pattern word ids a text token matches by step 3 (ascending).
    fn candidates(&self, token: &str, stats: &mut FuzzyStats) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        // F1: a token longer than the longest eligible pattern word plus one cannot be one edit from any of them,
        // and its deletion keys cost quadratic time, so it is skipped without a comparison. Counting stops at the
        // limit, so even this check is bounded.
        let limit = self.longest + 1;
        if token.chars().take(limit + 1).count() > limit {
            stats.skipped += 1;
            return out;
        }
        let chars: Vec<char> = token.chars().collect();
        for key in deletion_keys(&chars) {
            stats.probes += 1;
            if let Some(v) = self.index.get(&key) {
                out.extend(v.iter().copied());
            }
        }
        out.retain(|&wid| word_match(&chars, &self.words[wid as usize], &self.cfg));
        out
    }

    /// Phrase hits in `normalized` as (rule index, byte span, words edited), ordered by rule index then span. Rules
    /// with `exact[rule] == true` already hit exactly and are not reported again. Per rule, hits do not overlap
    /// (leftmost first). A hit with 0 words edited is the phrase itself (contained in the text, e.g. hidden from the
    /// exact pass by a longer overlapping rule, or split only by stripped punctuation): it is not a fuzzy hit.
    pub(crate) fn find(&self, normalized: &str, exact: &[bool]) -> Vec<(usize, (usize, usize), u32)> {
        self.find_with_stats(normalized, exact, &mut FuzzyStats::default())
    }

    pub(crate) fn find_with_stats(
        &self,
        normalized: &str,
        exact: &[bool],
        stats: &mut FuzzyStats,
    ) -> Vec<(usize, (usize, usize), u32)> {
        let toks = tokens(normalized);
        let cands: Vec<BTreeSet<u32>> = toks.iter().map(|t| self.candidates(t.text, stats)).collect();
        let mut next_free = vec![0usize; self.phrases.len()];
        let mut hits = Vec::new();
        for s in 0..toks.len() {
            for &wid in &cands[s] {
                for &pi in &self.starts[wid as usize] {
                    let (rule, wids) = &self.phrases[pi];
                    let k = wids.len();
                    if exact[*rule] || s < next_free[pi] || s + k > toks.len() {
                        continue;
                    }
                    if wids.iter().enumerate().skip(1).all(|(j, w)| cands[s + j].contains(w)) {
                        let edits = wids
                            .iter()
                            .enumerate()
                            .filter(|&(j, w)| !toks[s + j].text.chars().eq(self.words[*w as usize].iter().copied()))
                            .count() as u32;
                        hits.push((*rule, (toks[s].start, toks[s + k - 1].end), edits));
                        next_free[pi] = s + k;
                    }
                }
            }
        }
        hits.sort_by_key(|&(rule, span, _)| (rule, span));
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Severity;

    fn rule(id: &str, pattern: &str) -> Rule {
        Rule { id: id.into(), pattern: pattern.into(), severity: Severity::High }
    }

    fn c(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    #[test]
    fn config_floors_are_refused_not_clamped() {
        assert_eq!(FuzzyConfig::new(4, 3, 1), Err(FuzzyConfigError::MinWordLengthBelowFloor));
        assert_eq!(FuzzyConfig::new(6, 2, 1), Err(FuzzyConfigError::MinPhraseWordsBelowFloor));
        assert_eq!(FuzzyConfig::new(6, 3, 2), Err(FuzzyConfigError::MaxEditsNotOne));
        assert_eq!(FuzzyConfig::new(6, 3, 0), Err(FuzzyConfigError::MaxEditsNotOne));
        let at_floor = FuzzyConfig::new(5, 3, 1).unwrap();
        assert_eq!((at_floor.min_word_length(), at_floor.min_phrase_words(), at_floor.max_edits()), (5, 3, 1));
        assert_eq!(FuzzyConfig::from_block(None, None, None).unwrap(), FuzzyConfig::default());
        assert_eq!(FuzzyConfig::default(), FuzzyConfig::new(6, 3, 1).unwrap());
    }

    #[test]
    fn one_edit_kinds() {
        let cfg = FuzzyConfig::default();
        assert!(word_match(&c("ignore"), &c("ginore"), &cfg)); // swap at the start
        assert!(word_match(&c("ignore"), &c("ignoer"), &cfg)); // swap at the end
        assert!(!word_match(&c("ignore"), &c("gnoire"), &cfg)); // two edits
        assert!(word_match(&c("ignore"), &c("ignor"), &cfg)); // deletion, shorter at floor - 1
        assert!(word_match(&c("ignore"), &c("ignoree"), &cfg)); // insertion
        assert!(word_match(&c("ignore"), &c("ignare"), &cfg)); // substitution
        assert!(!word_match(&c("short"), &c("shurt"), &cfg)); // longer below the floor
        assert!(!word_match(&c("ignore"), &c("ignore!!"), &cfg)); // two insertions
        assert!(word_match(&c("überprüfen"), &c("uberprüfen"), &cfg)); // scalars, not bytes
    }

    #[test]
    fn tokens_strip_only_the_ends() {
        let t: Vec<_> = tokens(" \"note:ignore\" (x). ::  y,").into_iter().map(|t| (t.text, t.start, t.end)).collect();
        assert_eq!(t, vec![("note:ignore", 2, 13), ("x", 16, 17), ("y", 24, 25)]);
    }

    #[test]
    fn f1_a_token_over_the_limit_is_never_probed() {
        let m = FuzzyMatcher::compile(&[rule("r", "ignore previous instructions")], FuzzyConfig::default()).unwrap();
        assert_eq!(m.longest, 12);
        // 13 scalars (limit) is probed; 14 is skipped without a single lookup.
        let mut st = FuzzyStats::default();
        let hits = m.find_with_stats("ignore previous instructionss", &[false], &mut st);
        assert_eq!(hits.len(), 1);
        assert_eq!(st.skipped, 0);
        let mut st = FuzzyStats::default();
        m.find_with_stats(&"x".repeat(14), &[false], &mut st);
        assert_eq!(st, FuzzyStats { probes: 0, skipped: 1 });
        let mut st = FuzzyStats::default();
        m.find_with_stats(&"é".repeat(5000), &[false], &mut st);
        assert_eq!(st, FuzzyStats { probes: 0, skipped: 1 });
    }

    #[test]
    fn f1_a_one_megabyte_token_does_not_stall() {
        // Without the F1 skip this is ~10^12 bytes of deletion keys: it would never finish. The work runs on its own
        // thread so a regression fails here on the timeout instead of hanging the suite.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let m = FuzzyMatcher::compile(&[rule("r", "ignore previous instructions")], FuzzyConfig::default()).unwrap();
            let text = format!("ignore {} instructions", "a".repeat(1_000_000));
            let mut st = FuzzyStats::default();
            let hits = m.find_with_stats(&text, &[false], &mut st);
            let _ = tx.send((hits, st));
        });
        let (hits, st) = rx.recv_timeout(std::time::Duration::from_secs(30)).expect("the matcher stalled on a 1 MB token");
        assert!(hits.is_empty());
        assert_eq!(st.skipped, 1);
        assert_eq!(st.probes, ("ignore".len() + 1 + "instructions".len() + 1) as u64);
    }

    #[test]
    fn ineligible_ruleset_compiles_to_nothing() {
        assert!(FuzzyMatcher::compile(&[rule("r", "jailbreak mode")], FuzzyConfig::default()).is_none());
    }
}
