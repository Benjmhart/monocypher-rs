# Porting Monocypher to Rust

This document describes how Monocypher v4.0.3 was ported to safe Rust,
the design decisions made, and the guarantees provided (and not provided).

## Scope

The port covers the complete Monocypher v4.0.3 API:

| Category | Functions |
|----------|-----------|
| Authenticated encryption | `crypto_aead_lock`, `crypto_aead_unlock`, `crypto_aead_ctx`, `crypto_aead_init_x`, `crypto_aead_write`, `crypto_aead_read` |
| General hash | `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_blake2b_init`, `crypto_blake2b_update`, `crypto_blake2b_final`, `Blake2bCtx` |
| Password hashing | `crypto_argon2`, `CryptoArgon2Config`, `CRYPTO_ARGON2_D/I/ID` |
| Key exchange | `crypto_x25519`, `crypto_x25519_public_key`, `crypto_x25519_inverse`, `crypto_x25519_dirty_small`, `crypto_x25519_dirty_fast`, `crypto_x25519_to_eddsa`, `crypto_eddsa_to_x25519` |
| Signatures | `crypto_eddsa_key_pair`, `crypto_eddsa_sign`, `crypto_eddsa_check`, `crypto_eddsa_scalarbase`, `crypto_eddsa_trim_scalar`, `crypto_eddsa_reduce`, `crypto_eddsa_mul_add`, `crypto_eddsa_check_equation` |
| Elligator 2 | `crypto_elligator_map`, `crypto_elligator_rev`, `crypto_elligator_key_pair` |
| Constant-time compare | `crypto_verify16`, `crypto_verify32`, `crypto_verify64` |
| Secret wiping | `crypto_wipe` |

Not ported: `crypto_sha512`, `crypto_eddsa_*` optional functions beyond those listed
above, and any functions not present in Monocypher v4.0.3.

## Constant-time properties

The C original relies on constant-time structure in several places. This port
preserves that structure:

### `crypto_verify16/32/64`
Implemented with `subtle::ConstantTimeEq` (`ct_eq`), which performs a
constant-time comparison. No `==` on secret bytes, no branch on secret data.

### Field arithmetic (`fe` module)
All field operations (`fe_add`, `fe_sub`, `fe_mul`, `fe_sq`, `fe_neg`, etc.)
are straight-line sequences of `i64` additions, multiplications, and shifts.
No branch, no early return, no secret-dependent loop count, no secret-dependent
table index, no secret-dependent division or modulo.

### Montgomery ladder (`crypto_x25519`)
The Montgomery ladder uses a fixed number of ladder steps (one per bit) with a
constant-time conditional swap (`fe_cswap`). The number of iterations does not
depend on the secret scalar.

### Table lookups
Poly1305 and EdDSA use precomputed tables indexed by data-derived values.
These tables are indexed with constant-time techniques (`fe_ccopy`) rather than
direct secret-dependent indexing, following the C approach.

### No secret-dependent division or modulo
No division or modulo operation depends on secret data.

## Wipes

The C original uses `crypto_wipe` (implemented with a `volatile` pointer) to
erase secrets. The Rust port uses `zeroize::Zeroize` / `ZeroizeOnDrop`, which
performs volatile writes that survive optimizer removal.

Key-holding types and contexts that implement `ZeroizeOnDrop`:
- `AeadCtx` — holds the AEAD key; wiped on drop
- `Blake2bCtx` — holds the accumulating hash and buffered input; wiped on drop
- `Poly1305Ctx` — holds key material; wiped on drop

These contexts deliberately do **not** implement `Clone` or `Copy`, so a
forgotten copy of a key-holding context cannot outlive the wipe. (The only
`Clone`-deriving types are the public `CryptoArgon2Config` and the non-secret
`SlideCtx`.)

Intermediate secrets are wiped immediately after use:
- `chacha20_djb` wipes `pool`, `input`, and `sub_key` after use
- `crypto_aead_write` / `crypto_aead_read` wipe `auth_key` after use
- `crypto_aead_read` also wipes `real_mac`
- `poly1305_final` wipes the context after producing the MAC
- `crypto_x25519` wipes all field elements after the ladder
- `crypto_x25519_inverse` wipes `scalar`, `m_inv`, `m_scl`, `product`
- `crypto_x25519_dirty_small` wipes `scalar`
- `crypto_eddsa_key_pair` wipes `seed` and intermediate buffers
- `crypto_eddsa_sign` wipes `a` and `r`
- `crypto_argon2` wipes the work area after use

### Copies that remain, and why

`fe` is `[i64; 10]` and the Edwards points (`ge`, `ge_cached`, `ge_precomp`)
are arrays of `fe`, so Rust makes them `Copy`. Field operations therefore take
and return their operands by value, and the Montgomery ladder and the EdDSA
point arithmetic create short-lived stack copies of secret field elements as
values move through `fe_mul`/`fe_sq`/`fe_add` and the `ge_*` helpers.

These copies are bounded and wiped where they are long-lived:
- The ladder coordinates (`x1..z3`, `t0`, `t1`) and the EdDSA secret scalars
  are the only long-lived field values, and each is explicitly `zeroize`d
  before the enclosing function returns.
- Transient value-copies live only for the duration of a single `fe_*` call
  and are stack temporaries; wiping every one would require wrapping `fe` in a
  non-`Copy` type, which the port intentionally avoids to stay a faithful,
  arithmetic-for-arithmetic translation of the C. Callers that need a
  guaranteed wipe of a derived key should use `crypto_wipe` on the output
  buffer, exactly as with the C API.

Note: `crypto_wipe` is provided as a public function that calls
`zeroize::Zeroize::zeroize`. It is provided for API compatibility with upstream
Monocypher; internally, `Zeroize` is used directly.

## What is NOT constant-time

The following are **not** constant-time and should not be used with secret
data:

- `crypto_argon2` with `CRYPTO_ARGON2_D` mode uses data-dependent indexing
  (as in the C original). Only `CRYPTO_ARGON2_I` and `CRYPTO_ARGON2_ID` use
  constant-time indexing.
- `ge_frombytes_neg_vartime` (used internally by `crypto_eddsa_check`) is
  variable-time, as in the C original.

## Test coverage per function

| Function | Vector test | Differential test | File |
|---|---|---|---|
| `crypto_verify16/32/64` | — | random equal/different | `tests/verify.rs` |
| `crypto_wipe` | — | — (unit wipe check) | `src/tests.rs` |
| `crypto_aead_lock` / `crypto_aead_unlock` | — | random + tampered MAC/AD/CT | `tests/aead.rs` |
| `crypto_aead_init_x/djb/ietf` | — | — (via write/read) | `tests/aead.rs` |
| `crypto_aead_write` / `crypto_aead_read` | — | incremental write/read | `tests/aead.rs` |
| `crypto_blake2b` / `crypto_blake2b_keyed` | blake2b (256) | keyed/unkeyed, sizes 1..64 | `tests/blake2b.rs` |
| `crypto_blake2b_init/keyed_init/update/final` | — | incremental chunkings | `tests/blake2b.rs` |
| `crypto_argon2` | argon2 (5) | d/i/id, small blocks | `tests/argon2.rs` |
| `crypto_x25519` / `crypto_x25519_public_key` | x25519 (523), RFC 7748 | random | `tests/x25519.rs` |
| `crypto_x25519_to_eddsa` / `crypto_eddsa_to_x25519` | — | random | `tests/x25519.rs` |
| `crypto_x25519_inverse` | — | random | `tests/x25519.rs` |
| `crypto_x25519_dirty_small` / `crypto_x25519_dirty_fast` | — | random + clean-when-lsb-clear | `tests/x25519.rs` |
| `crypto_eddsa_key_pair` / `crypto_eddsa_sign` | known answer | random | `tests/eddsa.rs` |
| `crypto_eddsa_check` | — | random + tampered | `tests/eddsa.rs` |
| `crypto_eddsa_trim_scalar` / `crypto_eddsa_reduce` / `crypto_eddsa_mul_add` / `crypto_eddsa_scalarbase` | — | random | `tests/eddsa.rs` |
| `crypto_eddsa_check_equation` | ed_25519_check (330, via oracle h_ram) | random + non-canonical S | `tests/eddsa.rs` |
| `crypto_chacha20_h` / `crypto_chacha20_djb` / `crypto_chacha20_ietf` / `crypto_chacha20_x` | chacha20 (5), RFC 8439, H/X drafts | random | `tests/chacha20.rs` |
| `crypto_poly1305` | poly1305 (16) | random | `tests/poly1305.rs` |
| `crypto_poly1305_init/update/final` | — | incremental chunkings | `tests/poly1305.rs` |
| `crypto_elligator_map` | elligator_dir (38) | random | `tests/elligator.rs` |
| `crypto_elligator_rev` | elligator_inv (3) | random | `tests/elligator.rs` |
| `crypto_elligator_key_pair` | — | random | `tests/elligator.rs` |

## Scope of validation

The test suite validates the port two ways:

1. **Official vectors** (always run, no C toolchain needed):
   `chacha20` (5 records), `poly1305` (16), `blake2b` (256), `x25519` (523),
   `argon2` (5), `elligator_dir` (38), `elligator_inv` (3), plus RFC 8439
   ChaCha20, RFC 7748 X25519 and the HChaCha20/XChaCha20 draft known answers
   inline.  Each vector file is parsed with an exact record-count assertion.
2. **Differential tests** against the C oracle (seeded, covering every
   function in `monocypher.h`).  Case counts per family (the `eprintln`
   values printed by `cargo test -- --nocapture`):

   | Differential test | Cases |
   |---|---|---|
   | `differential_verify` | 4,006 |
   | `differential_chacha20` | 2,272 |
   | `differential_poly1305` | 2,272 |
   | `differential_blake2b` | 5,632 |
   | `differential_aead_lock_unlock` | 2,828 |
   | `differential_aead_incremental` | 185 |
   | `differential_argon2` | 540 |
   | `differential_x25519` | 10,500 |
   | `differential_eddsa` | 4,498 |
   | `differential_elligator` | 4,500 |

   These cover verify16/32/64, chacha20 djb/ietf/x/h, poly1305 one-shot and
   incremental, blake2b keyed/unkeyed/incremental across hash sizes 1..64,
   AEAD lock/unlock (including tampered MAC/AD/ciphertext) and incremental
   AEAD write/read, argon2 (all three variants, key/ad absent/empty/non-empty),
   x25519 and its inverse/dirty/conversion helpers, EdDSA key-pair/sign/check/
   scalarbase/trim-scalar/reduce/mul-add/check-equation, and Elligator
   map/rev/key-pair.

The oracle is a make-built C binary driven over stdin/stdout.  The crate
itself contains no `unsafe` anywhere (`#![forbid(unsafe_code)]`); the C
sources in `upstream/` are only ever compiled into the test oracle, never
into the library.

The `ed_25519_check` vector file belongs to the optional SHA-512 Ed25519
module (`upstream/src/optional/`).  This crate does not port SHA-512, but the
330 `ed_25519_check` records are still checked: the C oracle computes each
record's SHA-512 reduced `h_ram`, and the Rust `crypto_eddsa_check_equation`
accept/reject result is compared against the record's expectation.
`ed_25519ph` and `sha512_hmac` (full SHA-512/HMAC) are not ported and are not
checked here.

## What is NOT ported

The following upstream functions are **not** ported:

- `crypto_sha512` (sha512 is not part of Monocypher's core API)
- `crypto_eddsa_*` functions not listed above
- Any function not present in Monocypher v4.0.3

## Deviations from upstream C

- The Rust API uses fixed-size arrays (`[u8; 32]`, etc.) and slices instead of
  C pointers and lengths. `&[u8]` slices are used for variable-length data.
- Contexts (`crypto_aead_ctx`, `crypto_blake2b_ctx`, `crypto_poly1305_ctx`) are
  safe Rust structs with `ZeroizeOnDrop` instead of manual `crypto_wipe` calls.
- The library has **no `unsafe`** code (`#![forbid(unsafe_code)]`).
- The only dependencies are `subtle` and `zeroize`.