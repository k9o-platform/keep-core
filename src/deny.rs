//! Deny matching — Aho-Corasick over the signed ruleset, run against BOTH the
//! raw and the normalized form (normalize.rs). One linear pass per form. When the
//! host configured fuzzy matching ([`crate::fuzzy`]), a third pass over the
//! normalized form adds one-typo hits; with no block it does not exist.

use aho_corasick::{AhoCorasick, MatchKind};

use crate::fuzzy::{FuzzyConfig, FuzzyMatcher};
use crate::normalize::Normalized;
use crate::ruleset::Rule;
use crate::verdict::{Matched, MatchedForm, Severity};

/// A compiled deny matcher. Built once per ruleset version; matching is allocation-light.
pub struct DenyMatcher {
    ac: AhoCorasick,
    meta: Vec<(String, Severity)>,
    fuzzy: Option<FuzzyMatcher>,
}

impl DenyMatcher {
    /// Compile the rules' (lowercased) patterns into a single automaton, exact
    /// matching only. Patterns are matched case-insensitively because normalize.rs
    /// lowercases; we also lowercase here so a raw-form match is case-insensitive too.
    pub fn compile(rules: &[Rule]) -> Option<DenyMatcher> {
        DenyMatcher::compile_with(rules, None)
    }

    /// As [`DenyMatcher::compile`], plus the fuzzy index when `fuzzy` is `Some`.
    pub fn compile_with(rules: &[Rule], fuzzy: Option<FuzzyConfig>) -> Option<DenyMatcher> {
        if rules.is_empty() {
            return None;
        }
        let patterns: Vec<String> = rules.iter().map(|r| r.pattern.to_ascii_lowercase()).collect();
        let meta: Vec<(String, Severity)> =
            rules.iter().map(|r| (r.id.clone(), r.severity)).collect();
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .ascii_case_insensitive(true)
            .build(&patterns)
            .ok()?;
        let fuzzy = fuzzy.and_then(|cfg| FuzzyMatcher::compile(rules, cfg));
        Some(DenyMatcher { ac, meta, fuzzy })
    }

    fn scan(&self, haystack: &str, form: MatchedForm, exact: &mut [bool], out: &mut Vec<Matched>) {
        for m in self.ac.find_iter(haystack) {
            let i = m.pattern().as_usize();
            let (id, sev) = &self.meta[i];
            exact[i] = true;
            out.push(Matched {
                rule_id: id.clone(),
                span: (m.start(), m.end()),
                severity: *sev,
                matched_form: form,
                edits: 0,
            });
        }
    }

    /// Match over both forms. A hit on either is a hit; the verdict records which
    /// form caught it (so obfuscation that only the normalizer defeated is visible).
    /// Fuzzy-pass hits, if configured, follow the exact ones, ordered by rule index then
    /// span, for rules with no exact hit; their span is in the normalized form. One with
    /// at least one word edited is `fuzzy`; one with none is the phrase itself and is
    /// reported `normalized` with `edits` 0.
    pub fn matches(&self, n: &Normalized) -> Vec<Matched> {
        let mut out = Vec::new();
        let mut exact = vec![false; self.meta.len()];
        self.scan(&n.raw.to_ascii_lowercase(), MatchedForm::Raw, &mut exact, &mut out);
        self.scan(&n.normalized, MatchedForm::Normalized, &mut exact, &mut out);
        if let Some(f) = &self.fuzzy {
            for (i, span, edits) in f.find(&n.normalized, &exact) {
                let (id, sev) = &self.meta[i];
                out.push(Matched {
                    rule_id: id.clone(),
                    span,
                    severity: *sev,
                    // labelled by what was edited, not by which pass found it: 0 edits is the phrase itself
                    matched_form: if edits == 0 { MatchedForm::Normalized } else { MatchedForm::Fuzzy },
                    edits,
                });
            }
        }
        out
    }

    /// Highest severity among a set of hits (for the verdict's coarse signal).
    pub fn worst(matched: &[Matched]) -> Option<Severity> {
        matched.iter().map(|m| m.severity).max()
    }
}
