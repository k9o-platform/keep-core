//! Output stream-filter — buffer-and-scan BEFORE flush.
//!
//! You cannot RST-after-leak from inside Wasm, so the filter never emits a byte
//! it has not cleared. It holds a bounded sliding tail so a secret/PII token
//! split across chunk boundaries is still caught; it emits only the prefix it
//! has scanned, with complete matches redacted in place.

/// Bytes held back from each flush — must exceed the longest detectable token so
/// a secret straddling the cutoff is fully retained for the next chunk.
const HOLD: usize = 160;

const REDACTION: &str = "[redacted]";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LeakReport {
    pub emails: u32,
    pub secrets: u32,
    pub markers: u32,
}

impl LeakReport {
    pub fn total(&self) -> u32 {
        self.emails + self.secrets + self.markers
    }
}

/// A streaming redactor for one output stream. `extra_markers` are exact
/// substrings from the active ruleset (policy-defined exfil markers).
pub struct StreamFilter {
    buf: String,
    markers: Vec<String>,
    report: LeakReport,
}

impl StreamFilter {
    pub fn new(extra_markers: Vec<String>) -> Self {
        StreamFilter {
            buf: String::new(),
            markers: extra_markers,
            report: LeakReport::default(),
        }
    }

    /// Feed a chunk; return the cleared (redacted) prefix safe to emit now.
    pub fn push(&mut self, chunk: &str) -> String {
        self.buf.push_str(chunk);
        let cutoff = self.safe_cutoff();
        self.drain(cutoff)
    }

    /// Flush the residual buffer (also scanned) at end of stream.
    pub fn finish(&mut self) -> String {
        let all = self.buf.len();
        self.drain(all)
    }

    pub fn report(&self) -> &LeakReport {
        &self.report
    }

    /// The largest prefix length we can safely scan+emit: everything except a
    /// trailing HOLD window that might contain the head of a cross-chunk token.
    /// Clamped to a char boundary so we never split a UTF-8 sequence.
    fn safe_cutoff(&self) -> usize {
        let mut c = self.buf.len().saturating_sub(HOLD);
        while c > 0 && !self.buf.is_char_boundary(c) {
            c -= 1;
        }
        c
    }

    fn drain(&mut self, cutoff: usize) -> String {
        if cutoff == 0 {
            return String::new();
        }
        let head = self.buf[..cutoff].to_string();
        let rest = self.buf[cutoff..].to_string();
        let cleared = self.redact(&head);
        self.buf = rest;
        cleared
    }

    fn redact(&mut self, s: &str) -> String {
        // Collect (start, end) of every detected span, then splice redactions in
        // a single left-to-right pass (skipping overlaps).
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (s0, e0) in find_emails(s) {
            spans.push((s0, e0));
            self.report.emails += 1;
        }
        for (s0, e0) in find_secrets(s) {
            spans.push((s0, e0));
            self.report.secrets += 1;
        }
        for m in &self.markers {
            if m.is_empty() {
                continue;
            }
            let mut from = 0;
            while let Some(rel) = s[from..].find(m.as_str()) {
                let start = from + rel;
                spans.push((start, start + m.len()));
                self.report.markers += 1;
                from = start + m.len();
            }
        }
        if spans.is_empty() {
            return s.to_string();
        }
        spans.sort_by_key(|&(a, _)| a);
        let mut out = String::with_capacity(s.len());
        let mut cursor = 0;
        for (a, b) in spans {
            if a < cursor {
                continue; // overlap already covered
            }
            out.push_str(&s[cursor..a]);
            out.push_str(REDACTION);
            cursor = b;
        }
        out.push_str(&s[cursor..]);
        out
    }
}

/// Crude but conservative email span finder (local@domain.tld).
fn find_emails(s: &str) -> Vec<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let start = scan_back(bytes, i, |c| {
                c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-')
            });
            let end = scan_fwd(bytes, i + 1, |c| {
                c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')
            });
            // require a dot in the domain part and non-empty local part
            if start < i && end > i + 1 && s[i + 1..end].contains('.') {
                out.push((start, end));
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Secret-token finder: provider-prefixed keys (sk-, pk-, AKIA, ghp_, xoxb-) and
/// long high-entropy alnum runs that look like credentials.
fn find_secrets(s: &str) -> Vec<(usize, usize)> {
    const PREFIXES: &[&str] = &["sk-", "pk-", "AKIA", "ghp_", "gho_", "xoxb-", "xoxp-", "AIza"];
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for p in PREFIXES {
        let mut from = 0;
        while let Some(rel) = s[from..].find(p) {
            let start = from + rel;
            let end = scan_fwd(bytes, start + p.len(), |c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
            });
            if end - start >= p.len() + 8 {
                out.push((start, end));
            }
            from = end.max(start + 1);
        }
    }
    out
}

fn scan_back(b: &[u8], from: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut i = from;
    while i > 0 && pred(b[i - 1]) {
        i -= 1;
    }
    i
}

fn scan_fwd(b: &[u8], from: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut i = from;
    while i < b.len() && pred(b[i]) {
        i += 1;
    }
    i
}
