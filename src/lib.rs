//! # monocypher-rs
//!
//! A safe, dependency-minimal Rust port of [Loup Vaillant's Monocypher](https://github.com/LoupVaillant/Monocypher)
//! v4.0.3 (`ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`).
//!
//! ## UNAUDITED — NOT FOR PRODUCTION USE
//!
//! This is a port written for study and review. It has **not** been audited by
//! a cryptographer or a security firm. Do not use it in production. For real
//! use, use upstream Monocypher or an audited crate.
//!
//! The original C sources (tagged release, unmodified) are kept in `upstream/`,
//! together with the licence texts. See [UPSTREAM.md](UPSTREAM.md) for the
//! upstream URL, tag and commit, and [PORTING.md](PORTING.md) for the porting
//! notes, constant-time and wiping guarantees.
//!
//! The library contains **no `unsafe`** (`#![forbid(unsafe_code)]`). The only
//! dependencies are [`subtle`] (constant-time comparison) and [`zeroize`]
//! (explicit secret wiping), both justified in [PORTING.md](PORTING.md).
//!
//! [`subtle`]: https://crates.io/crates/subtle
//! [`zeroize`]: https://crates.io/crates/zeroize

#![forbid(unsafe_code)]

// Public API, mirroring the Monocypher C header `monocypher.h`.
mod aead;
mod argon2;
mod blake2b;
mod chacha20;
mod eddsa;
mod elligator;
mod fe;
mod int;
mod poly1305;
mod verify;
mod wipe;
mod x25519;

pub use aead::{
    AeadCtx, crypto_aead_init_djb, crypto_aead_init_ietf, crypto_aead_init_x, crypto_aead_lock,
    crypto_aead_read, crypto_aead_unlock, crypto_aead_write,
};
pub use argon2::{
    CRYPTO_ARGON2_D, CRYPTO_ARGON2_I, CRYPTO_ARGON2_ID, CryptoArgon2Config, crypto_argon2,
};
pub use blake2b::{
    Blake2bCtx, crypto_blake2b, crypto_blake2b_final, crypto_blake2b_init, crypto_blake2b_keyed,
    crypto_blake2b_keyed_init, crypto_blake2b_update,
};
pub use chacha20::{
    crypto_chacha20_djb, crypto_chacha20_h, crypto_chacha20_ietf, crypto_chacha20_x,
};
pub use eddsa::{
    crypto_eddsa_check, crypto_eddsa_check_equation, crypto_eddsa_key_pair,
    crypto_eddsa_scalarbase, crypto_eddsa_sign,
};
pub use elligator::{crypto_elligator_key_pair, crypto_elligator_map, crypto_elligator_rev};
pub use poly1305::{
    Poly1305Ctx, crypto_poly1305, crypto_poly1305_final, crypto_poly1305_init,
    crypto_poly1305_update,
};
pub use verify::{crypto_verify16, crypto_verify32, crypto_verify64};
pub use wipe::crypto_wipe;
pub use x25519::{
    crypto_eddsa_mul_add, crypto_eddsa_reduce, crypto_eddsa_to_x25519, crypto_eddsa_trim_scalar,
    crypto_x25519, crypto_x25519_dirty_fast, crypto_x25519_dirty_small, crypto_x25519_inverse,
    crypto_x25519_public_key, crypto_x25519_to_eddsa,
};

#[cfg(test)]
mod tests;
