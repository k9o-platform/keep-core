//! The signing job's key-manifest tool (`publish = false`).
//!
//! It checks a manifest against a root-set FILE, which the published `k9o-keep-core` offers no way to do. So that it
//! still runs the engine's own verifier code, and not a second copy of the rules, the engine's source files are
//! compiled into this crate as modules: same files, same `RUSTFLAGS`, no extra public surface on the engine.

#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/fuzzy.rs"]
mod fuzzy;
#[allow(dead_code)]
#[path = "../../src/ruleset.rs"]
mod ruleset;
#[allow(dead_code)]
#[path = "../../src/trust.rs"]
mod trust;
#[allow(dead_code)]
#[path = "../../src/verdict.rs"]
mod verdict;

pub mod signing_tool;
