# Findings

Divergences and panics found by the q37 fixed-seed differential run
(`tests/differential_random.rs`) against C Monocypher 4.0.3.

Still-unfixed findings have a matching `#[ignore]`d regression test in
`tests/fuzz_findings.rs` (run with `cargo test --ignored` to reproduce); a
fixed finding's test runs by default.

---

## Finding 1: `crypto_chacha20_djb` panics when the advanced counter wraps past 2^64

- **Status**: **FIXED** in commit `39db10e` (chacha20: wrap the trailing +1
  like C's u64 counter addition).  The regression test now runs by default.

- **Function**: `crypto_chacha20_djb` (and, through it, `crypto_chacha20_ietf`
  and `crypto_chacha20_x` when their internal DJB counter reaches
  `u64::MAX` with a partial trailing block).
- **Input hex** (protocol: `key nonce ctr plain`, little-endian):
  ```
  key    = 0000000000000000000000000000000000000000000000000000000000000000
  nonce  = 0000000000000000
  ctr    = ffffffffffffffff            (u64::MAX)
  plain  = 00                          (1 byte; any non-multiple of 64 triggers)
  ```
  Minimised from the first failure (63-byte plaintext; same root cause).
- **Rust output**: panics in debug builds:
  `attempt to add with overflow` at `src/chacha20.rs:139`
  (`ctr = (input[12] as u64) + ((input[13] as u64) << 32) + (remaining > 0);`).
  Release builds wrap, but the crate must not panic in debug.
- **C output** (`crypto_chacha20_djb` keystream at counter `u64::MAX`):
  ```
  cipher_text = d7
  new_ctr     = 0000000000000000        (wrapped to 0, modulo 2^64)
  ```
- **C source line defining the expected behaviour**:
  `upstream/src/monocypher.c:272`:
  ```c
  ctr = input[12] + ((u64)input[13] << 32) + (text_size > 0);
  ```
  In C the `u64` addition is unsigned and wraps modulo 2^64; the Rust port uses
  plain `+`, which overflows (and panics in debug) when the advanced counter
  crosses 2^64.

**Root cause**: `src/chacha20.rs` line 139 used non-wrapping `+`; the C
original relies on defined unsigned wraparound.  Fixed by wrapping the
advance in `wrapping_add` (commit `39db10e`).

**Regression test**: `tests/fuzz_findings.rs`
`chacha20_djb_counter_wraps_mod_2_64` (runs by default since the fix).
