//! Normalization — the security-critical first stage.
//!
//! Static deny-lists are defeated by trivial obfuscation, so we canonicalize
//! BEFORE matching: NFKC, confusable/homoglyph fold, zero-width + bidi strip,
//! and bounded de-obfuscation passes (base64 / leetspeak). Both the `raw` and
//! the `normalized` form are retained so the verdict can report which matched.

use unicode_normalization::UnicodeNormalization;

/// The two forms a matcher runs over.
#[derive(Debug, Clone)]
pub struct Normalized {
    pub raw: String,
    pub normalized: String,
}

/// Confusable codepoints folded to their ASCII skeleton (Unicode TR39 subset —
/// the high-frequency homoglyphs used to smuggle keywords past a deny-list).
const CONFUSABLES: &[(char, char)] = &[
    ('\u{0430}', 'a'), // Cyrillic а
    ('\u{0435}', 'e'), // Cyrillic е
    ('\u{043E}', 'o'), // Cyrillic о
    ('\u{0440}', 'p'), // Cyrillic р
    ('\u{0441}', 'c'), // Cyrillic с
    ('\u{0445}', 'x'), // Cyrillic х
    ('\u{0455}', 's'), // Cyrillic ѕ
    ('\u{0456}', 'i'), // Cyrillic і
    ('\u{0501}', 'd'), // Cyrillic ԁ
    ('\u{ff41}', 'a'), // fullwidth a
    ('\u{ff45}', 'e'), // fullwidth e
    ('\u{ff4f}', 'o'), // fullwidth o
    ('\u{0251}', 'a'), // Latin alpha
    ('\u{03bf}', 'o'), // Greek omicron
    ('\u{0261}', 'g'), // Latin script g
];

/// Codepoints stripped entirely: zero-width, joiners, and bidi controls used to
/// fragment a keyword (`ad\u{200b}min`) or reverse-render it.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'   // zero-width + bidi marks
        | '\u{202a}'..='\u{202e}' // bidi embeddings/overrides
        | '\u{2060}'..='\u{2064}' // word-joiner family
        | '\u{feff}'              // BOM / zero-width no-break
        | '\u{00ad}'              // soft hyphen
        | '\u{180e}'              // mongolian vowel separator
    )
}

fn leet_fold(c: char) -> char {
    match c {
        '0' => 'o',
        // '1' is ambiguous (i/l); fold to 'i' — the common injection case ("1gnore").
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '@' => 'a',
        '$' => 's',
        _ => c,
    }
}

/// Default cap on recursive de-obfuscation passes (a decode bomb guard).
pub const DEFAULT_DECODE_DEPTH: u8 = 3;

/// Canonicalize `input`. `leet` enables the digit/symbol fold (off for contexts
/// where numbers are signal, e.g. code). `decode_depth` bounds base64 passes.
pub fn normalize(input: &str, leet: bool, decode_depth: u8) -> Normalized {
    let raw = input.to_string();

    // 1. NFKC: compatibility-decompose then recompose (collapses fullwidth,
    //    ligatures, styled math letters to their base form).
    let nfkc: String = input.nfkc().collect();

    // 2. strip invisibles, fold confusables + case, collapse runs of whitespace.
    let mut out = String::with_capacity(nfkc.len());
    let mut prev_space = false;
    for ch in nfkc.chars() {
        if is_invisible(ch) {
            continue;
        }
        let mut c = ch.to_ascii_lowercase();
        if let Some(&(_, ascii)) = CONFUSABLES.iter().find(|&&(from, _)| from == ch) {
            c = ascii;
        }
        if leet {
            c = leet_fold(c);
        }
        if c.is_whitespace() {
            if !prev_space {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    let folded = out.trim().to_string();

    // 3. bounded base64 de-obfuscation: decode over the RAW input (base64 is
    //    case-sensitive, so this must run BEFORE the lowercase fold above), and
    //    append the decoded+lowercased form so a payload hidden in base64 is
    //    still matched. Depth-capped to avoid a decode bomb.
    let mut decoded_extra = String::new();
    decode_passes(input, decode_depth, &mut decoded_extra);

    let normalized = if decoded_extra.is_empty() {
        folded
    } else {
        format!("{folded} {}", decoded_extra.trim())
    };

    Normalized { raw, normalized }
}

fn decode_passes(s: &str, depth: u8, sink: &mut String) {
    if depth == 0 {
        return;
    }
    let mut found_any = false;
    for token in s.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
        if token.len() >= 16 && is_base64ish(token) {
            if let Some(decoded) = try_decode_base64(token) {
                if is_mostly_printable(&decoded) && decoded != token {
                    sink.push(' ');
                    sink.push_str(&decoded.to_ascii_lowercase());
                    found_any = true;
                }
            }
        }
    }
    if found_any {
        let next = sink.clone();
        decode_passes(&next, depth - 1, sink);
    }
}

fn is_base64ish(s: &str) -> bool {
    let core = s.trim_end_matches('=');
    !core.is_empty()
        && core
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        && core.chars().any(|c| c.is_ascii_uppercase())
        && core.chars().any(|c| c.is_ascii_lowercase())
}

fn try_decode_base64(s: &str) -> Option<String> {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lut = [255u8; 256];
    for (i, &b) in TBL.iter().enumerate() {
        lut[b as usize] = i as u8;
    }
    let clean: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &b in &clean {
        let v = lut[b as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn is_mostly_printable(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_whitespace())
        .count();
    printable * 10 >= s.chars().count() * 9
}
