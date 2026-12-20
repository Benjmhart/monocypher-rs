# Differential testing

`tests/differential_random.rs` is the **stable fixed-seed substitute for a
libFuzzer coverage run**.  libFuzzer does not build in this sandbox (see q27),
so the crate is instead differentially tested against the C Monocypher 4.0.3
oracle (`tests/c_oracle.c`, driven through the shared glue in `tests/common`).
A real libFuzzer run may follow later on another bench.

The differential tests assert **byte-identical outputs** and **identical
accept/reject results** with C for every exported function.  A Rust panic is a
finding (see `FINDINGS.md`).

## Public function -> C counterpart map

Rust functions are re-exported from `src/lib.rs`; the C counterpart is the
same-named function in `upstream/src/monocypher.c` (declared in
`upstream/src/monocypher.h`).  Line numbers are the C definitions.

| Family | Rust function(s) | C definition |
| --- | --- | --- |
| verify | `crypto_verify16` / `crypto_verify32` / `crypto_verify64` | `monocypher.c:160-162` |
| wipe | `crypto_wipe` | `monocypher.c:164` |
| chacha20 | `crypto_chacha20_h` | `monocypher.c:205` |
| | `crypto_chacha20_djb` | `monocypher.c:220` |
| | `crypto_chacha20_ietf` | `monocypher.c:279` |
| | `crypto_chacha20_x` | `monocypher.c:288` |
| poly1305 | `crypto_poly1305_init` | `monocypher.c:367` |
| | `crypto_poly1305_update` | `monocypher.c:378` |
| | `crypto_poly1305_final` | `monocypher.c:414` |
| | `crypto_poly1305` | `monocypher.c:443` |
| blake2b | `crypto_blake2b_keyed_init` | `monocypher.c:531` |
| | `crypto_blake2b_init` | `monocypher.c:555` |
| | `crypto_blake2b_update` | `monocypher.c:560` |
| | `crypto_blake2b_final` | `monocypher.c:628` |
| | `crypto_blake2b_keyed` | `monocypher.c:640` |
| | `crypto_blake2b` | `monocypher.c:650` |
| argon2 | `crypto_argon2` | `monocypher.c:749` |
| x25519 | `crypto_eddsa_trim_scalar` | `monocypher.c:1501` |
| | `crypto_x25519` | `monocypher.c:1578` |
| | `crypto_x25519_public_key` | `monocypher.c:1589` |
| | `crypto_eddsa_reduce` | `monocypher.c:1690` |
| | `crypto_eddsa_mul_add` | `monocypher.c:1699` |
| | `crypto_x25519_dirty_small` | `monocypher.c:2477` |
| | `crypto_x25519_dirty_fast` | `monocypher.c:2558` |
| | `crypto_x25519_inverse` | `monocypher.c:2822` |
| eddsa | `crypto_eddsa_check_equation` | `monocypher.c:2000` |
| | `crypto_eddsa_scalarbase` | `monocypher.c:2240` |
| | `crypto_eddsa_key_pair` | `monocypher.c:2248` |
| | `crypto_eddsa_sign` | `monocypher.c:2335` |
| | `crypto_eddsa_check` | `monocypher.c:2363` |
| conversion | `crypto_eddsa_to_x25519` | `monocypher.c:2374` |
| | `crypto_x25519_to_eddsa` | `monocypher.c:2389` |
| elligator | `crypto_elligator_map` | `monocypher.c:2655` |
| | `crypto_elligator_rev` | `monocypher.c:2715` |
| | `crypto_elligator_key_pair` | `monocypher.c:2746` |
| aead | `crypto_aead_init_x` | `monocypher.c:2907` |
| | `crypto_aead_init_djb` | `monocypher.c:2915` |
| | `crypto_aead_init_ietf` | `monocypher.c:2923` |
| | `crypto_aead_write` | `monocypher.c:2931` |
| | `crypto_aead_read` | `monocypher.c:2944` |
| | `crypto_aead_lock` | `monocypher.c:2963` |
| | `crypto_aead_unlock` | `monocypher.c:2974` |

Type/constant counterparts: `AeadCtx` = `crypto_aead_ctx`, `Blake2bCtx` =
`crypto_blake2b_ctx`, `Poly1305Ctx` = `crypto_poly1305_ctx`,
`CryptoArgon2Config` = `crypto_argon2_config`, `CRYPTO_ARGON2_D/I/ID` =
`CRYPTO_ARGON2_D/I/ID` (all in `monocypher.h`).

### Functions without a differential case

- `crypto_wipe`: no oracle op — it wipes memory in place and has no observable
  output over the hex protocol.  It is covered by the unit test
  `crypto_wipe_zeroes_memory` in `src/tests.rs`.
- The incremental builders `crypto_blake2b_init/update/final`,
  `crypto_poly1305_init/update/final` and the AEAD stream primitives
  (`crypto_aead_init_x/djb/ietf`, `crypto_aead_write/read`) have no standalone
  oracle op; they are exercised through the one-shot/incremental protocol ops
  (`crypto_blake2b_inc`, `crypto_poly1305_inc`, `crypto_aead_inc_read/write`
  and the `_djb`/`_ietf` variants added to `tests/c_oracle.c` for this run).

The optional SHA-512 Ed25519 module (`crypto_ed25519_*`) is **not** ported by
this crate and has no Rust counterpart; it is not part of this map.

## Coverage (fixed seeds)

Each family prints its seed on failure (`compare_seed` includes it in the
panic).  Case counts from `cargo test --test differential_random -- --nocapture`
(debug profile, oracle built and run):

| Family | Seed | Cases |
| --- | --- | --- |
| verify | `0x0123456789abcdef` | 20,602 |
| blake2b | `0x243f6a8885a308d3` | 20,800 |
| chacha20 | `0x9e3779b97f4a7c15` | 20,108 |
| poly1305 | `0x3c6ef372fe94f82b` | 20,016 |
| aead | `0x9ae16a3b2f90404f` | 25,549 |
| x25519 | `0x6a09e667f3bcc909` | 20,340 |
| eddsa | `0x94d049bb133111eb` | 22,235 |
| elligator | `0xa54ff53a5f1d36f1` | 24,000 |
| argon2 | `0xcbbb9d5dc1059ed8` | 612 |
| **total** | | **174,262** |

Total differential run time (debug): **21.31 s**.

Coverage notes:

- Random lengths include `0`, `1`, block boundaries and `+-1` around them
  (16/64/128/256) via `pick_len`.
- `verify16/32/64`: equal pairs and every one-bit-different pair (multiple
  bases), plus random pairs.
- `blake2b`: keyed and unkeyed one-shot, and incremental with random chunk
  splits vs the one-shot C oracle.
- `chacha20`: djb/ietf/x with counters near 2^32 and the 2^64 overflow
  boundary, plus `h`.  The two u64-max counters (2^64-1 and 2^64-2) now
  include partial trailing blocks (lengths 1, 63, 65), which is exactly the
  finding-1 shape.  Random fuzzing missed it because the random IETF counter
  stays in the u32 range and the original 2^64 cases were all multiples of 64,
  so the advanced counter never wrapped.  It is covered here and by the fixed
  regression test in `tests/fuzz_findings.rs`.
- `x25519`: public key, DH, inverse, dirty variants and conversions with random
  scalars and edge scalars (all-zero, all-0xff, high bit, L, L-1, p).
- `eddsa`: sign/verify/key pair, verify with flipped bits, non-canonical S
  (`S >= L`), and small-order / non-canonical points.
- `elligator`: map/rev/key_pair with random and edge tweaks.
- `poly1305`: one-shot and incremental with random splits.
- `aead`: lock/unlock and the incremental reader/writer (X, DJB and IETF init
  variants) with tampered tag/ciphertext/AD.
- `argon2`: small bounded costs (nb_blocks 8/16/32, all three algorithms),
  with absent and present key/AD.

## Gate status

- `CI=1 cargo test --all-targets -j 2` — **pass** (debug; all 45 tests run by
  default, no `#[ignore]`d tests remain).
- `CI=1 cargo test --release --all-targets -j 2` — **pass**.
- `cargo clippy --all-targets -- -D warnings` — **pass**.
- `cargo fmt --check` — **pass** (the pre-existing `src/`/`tests/` hunks were
  fixed by the `style: cargo fmt` commit in this round).
- `MONOCYPHER_NO_ORACLE=1` is an explicit opt-out: every differential test
  prints `SKIPPED: no oracle` and skips.  CI must never set it — a missing or
  broken oracle must make the tests FAIL, never skip silently.
