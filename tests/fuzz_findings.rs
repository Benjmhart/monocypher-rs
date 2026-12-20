//! Regression tests for the divergences found by the q37 fixed-seed
//! differential run (`tests/differential_random.rs`).
//!
//! Each test documents a still-unfixed finding (see `FINDINGS.md` at the crate
//! root) and is `#[ignore]`d so the default `cargo test` stays green.  Running
//! `cargo test --ignored` reproduces each finding: today the test FAILS
//! (panics), and once the fix lands it will PASS.

#![forbid(unsafe_code)]

use monocypher_rs::crypto_chacha20_djb;

/// Finding 1: `crypto_chacha20_djb` panics (debug-mode overflow) when the
/// advanced counter crosses 2^64, instead of wrapping modulo 2^64 like the C
/// unsigned addition.
#[test]
#[ignore = "q37 finding 1"]
fn chacha20_djb_counter_wraps_mod_2_64() {
    let key = [0u8; 32];
    let nonce = [0u8; 8];
    let plain = [0u8; 1];
    let mut out = [0u8; 1];

    // C oracle, `crypto_chacha20_djb(keystream, key=0, nonce=0, ctr=u64::MAX,
    // text_size=1)`, returns counter `0000000000000000` (wrapped to 0) and
    // keystream `d7`.  The Rust port panics here with `attempt to add with
    // overflow` in debug builds; after the fix these assertions must hold.
    let ctr = crypto_chacha20_djb(&mut out, Some(&plain), plain.len(), &key, &nonce, u64::MAX);
    assert_eq!(ctr, 0, "advanced counter must wrap modulo 2^64");
    assert_eq!(out, [0xd7], "keystream must match C at counter u64::MAX");
}
