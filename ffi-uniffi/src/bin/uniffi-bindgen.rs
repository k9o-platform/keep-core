//! Project-local uniffi-bindgen CLI (version-matched to the crate's `uniffi`
//! dependency). Generates the native-language bindings for the Keep engine
//! from the compiled cdylib. Bin-only `cli` feature keeps uniffi's `cli`
//! (clap etc.) out of the library/FFI build:
//!   cargo build --release --features cli
//!   cargo run --bin uniffi-bindgen --features cli -- generate \
//!     --library target/release/libk9o_keep_core_ffi_uniffi.dylib \
//!     --language python --out-dir bindings/python
fn main() {
    uniffi::uniffi_bindgen_main()
}
