# monocypher-rs

A safe, dependency-minimal Rust port of [Loup Vaillant's Monocypher](https://github.com/LoupVaillant/Monocypher)
v4.0.3 (`ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`).

## UNAUDITED — NOT FOR PRODUCTION USE

This is a port written for study and review. It has **not** been audited by
a cryptographer or a security firm. Do not use it in production. For real
use, use upstream Monocypher or an audited crate.

## About

monocypher-rs is a safe Rust port of Monocypher, a small, simple, easy-to-use
cryptographic library by Loup Vaillant. It provides authenticated encryption
(XChaCha20-Poly1305), hashing (BLAKE2b), password hashing (Argon2), key
exchange (X25519), signatures (EdDSA), and Elligator 2 mappings.

The library contains **no `unsafe`** (`#![forbid(unsafe_code)]`). The only
dependencies are [`subtle`] (constant-time comparison) and [`zeroize`]
(explicit secret wiping).

## Features

- **Authenticated encryption**: XChaCha20-Poly1305 (`crypto_aead_lock` /
  `crypto_aead_unlock`) and incremental authenticated stream
  (`crypto_aead_ctx`, `crypto_aead_write` / `crypto_aead_read`)
- **Hashing**: BLAKE2b (`crypto_blake2b`, `crypto_blake2b_keyed`, incremental
  via `Blake2bCtx`)
- **Password hashing**: Argon2d/i/id (`crypto_argon2`)
- **Key exchange**: X25519 (`crypto_x25519`, `crypto_x25519_public_key`,
  `crypto_x25519_inverse`, `crypto_x25519_dirty_small`,
  `crypto_x25519_dirty_fast`, `crypto_x25519_to_eddsa`,
  `crypto_eddsa_to_x25519`)
- **Signatures**: EdDSA (`crypto_eddsa_key_pair`, `crypto_eddsa_sign`,
  `crypto_eddsa_check`, `crypto_eddsa_scalarbase`, `crypto_eddsa_trim_scalar`,
  `crypto_eddsa_reduce`, `crypto_eddsa_mul_add`,
  `crypto_eddsa_check_equation`)
- **Elligator 2**: `crypto_elligator_map`, `crypto_elligator_rev`,
  `crypto_elligator_key_pair`
- **Constant-time comparison**: `crypto_verify16`, `crypto_verify32`,
  `crypto_verify64`
- **Secret wiping**: `crypto_wipe`

## Build and test

```sh
cargo test -j 2
cargo clippy -j 2 --all-targets -- -D warnings
```

The library has no `unsafe` code. The only dependencies are [`subtle`] and
[`zeroize`].

## Licence

Monocypher-rs is dual-licensed under the **BSD-2-Clause** and **CC0-1.0**
licences, matching upstream Monocypher. See `LICENCE` for details.

The original C sources (tagged release v4.0.3, commit
`ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`) are kept in `upstream/`
unmodified.

[`subtle`]: https://crates.io/crates/subtle
[`zeroize`]: https://crates.io/crates/zeroize
## How this port was made

An AI coding agent running a free hosted model wrote this port, and a separate AI review checked it: no `unsafe` in the library,
differential tests and test vectors against the unmodified C original (vendored in `upstream/`), clippy clean. See `PORTING.md` for the
behaviour differences. Issues and corrections are welcome.
