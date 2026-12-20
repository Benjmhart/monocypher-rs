//! Authenticated encryption: XChaCha20-Poly1305 (`crypto_aead_lock`/`unlock`)
//! and the incremental authenticated stream (`crypto_aead_ctx`, `write`/`read`).
//!
//! Direct port of the C implementation (`src/monocypher.c`,
//! "Authenticated encryption" section).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * `lock_auth` is a straight-line sequence of Poly1305 updates over
//!     associated data, ciphertext, length fields and zero padding: no branch
//!     on secret data, no secret-dependent table index. The padding lengths
//!     (`gap(ad_size, 16)`, `gap(text_size, 16)`) depend on message lengths,
//!     not on secrets.
//!   * `crypto_aead_read` branches on the MAC comparison result (`mismatch`):
//!     this is the intended AEAD reject/accept behaviour and matches the C
//!     exactly (decrypt only on a valid tag). It is not a branch on the secret
//!     key. `crypto_verify16` itself is constant time.
//!   * No secret-dependent division or modulo.
//!   * The context holds the secret `key` and is wiped on drop
//!     (`ZeroizeOnDrop`); `auth_key` and `real_mac` buffers are wiped after
//!     use (see [PORTING.md] "Wipes").

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::chacha20::crypto_chacha20_djb;
use crate::int::gap;
use crate::poly1305::{
    Poly1305Ctx, crypto_poly1305_final, crypto_poly1305_init, crypto_poly1305_update,
};
use crate::verify::crypto_verify16;

/// Incremental XChaCha20-Poly1305 context. Holds the secret `key`, wiped on
/// drop and explicitly rekeyed on every `write`/`read`.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct AeadCtx {
    pub counter: u64,
    pub key: [u8; 32],
    pub nonce: [u8; 8],
}

fn lock_auth(mac: &mut [u8; 16], auth_key: &[u8; 32], ad: &[u8], cipher_text: &[u8]) {
    let ad_size = ad.len();
    let text_size = cipher_text.len();

    let mut sizes = [0u8; 16];
    sizes[0..8].copy_from_slice(&(ad_size as u64).to_le_bytes());
    sizes[8..16].copy_from_slice(&(text_size as u64).to_le_bytes());

    let mut poly_ctx = Poly1305Ctx {
        c: [0; 16],
        c_idx: 0,
        r: [0; 4],
        pad: [0; 4],
        h: [0; 5],
    };
    crypto_poly1305_init(&mut poly_ctx, auth_key);

    let pad_len = gap(ad_size, 16);
    let zeros = [0u8; 16];
    crypto_poly1305_update(&mut poly_ctx, ad);
    crypto_poly1305_update(&mut poly_ctx, &zeros[..pad_len]);
    crypto_poly1305_update(&mut poly_ctx, cipher_text);
    crypto_poly1305_update(&mut poly_ctx, &zeros[..gap(text_size, 16)]);
    crypto_poly1305_update(&mut poly_ctx, &sizes);
    crypto_poly1305_final(&mut poly_ctx, mac);
}

pub fn crypto_aead_init_x(ctx: &mut AeadCtx, key: &[u8; 32], nonce: &[u8; 24]) {
    crate::chacha20::crypto_chacha20_h(&mut ctx.key, key, &nonce[0..16].try_into().unwrap());
    ctx.nonce.copy_from_slice(&nonce[16..24]);
    ctx.counter = 0;
}

pub fn crypto_aead_init_djb(ctx: &mut AeadCtx, key: &[u8; 32], nonce: &[u8; 8]) {
    ctx.key.copy_from_slice(key);
    ctx.nonce.copy_from_slice(nonce);
    ctx.counter = 0;
}

pub fn crypto_aead_init_ietf(ctx: &mut AeadCtx, key: &[u8; 32], nonce: &[u8; 12]) {
    ctx.key.copy_from_slice(key);
    ctx.nonce.copy_from_slice(&nonce[4..12]);
    ctx.counter = (u32::from_le_bytes(nonce[0..4].try_into().unwrap()) as u64) << 32;
}

pub fn crypto_aead_write(
    ctx: &mut AeadCtx,
    cipher_text: &mut [u8],
    mac: &mut [u8; 16],
    ad: &[u8],
    plain_text: &[u8],
) {
    let text_size = plain_text.len();

    let mut auth_key = [0u8; 64];
    crypto_chacha20_djb(&mut auth_key, None, 64, &ctx.key, &ctx.nonce, ctx.counter);
    crypto_chacha20_djb(
        cipher_text,
        Some(plain_text),
        text_size,
        &ctx.key,
        &ctx.nonce,
        ctx.counter.wrapping_add(1),
    );
    lock_auth(mac, &auth_key[0..32].try_into().unwrap(), ad, cipher_text);
    ctx.key.copy_from_slice(&auth_key[32..64]);
    auth_key.zeroize();
}

pub fn crypto_aead_read(
    ctx: &mut AeadCtx,
    plain_text: &mut [u8],
    mac: &[u8; 16],
    ad: &[u8],
    cipher_text: &[u8],
) -> i32 {
    let text_size = cipher_text.len();

    let mut auth_key = [0u8; 64];
    let mut real_mac = [0u8; 16];
    crypto_chacha20_djb(&mut auth_key, None, 64, &ctx.key, &ctx.nonce, ctx.counter);
    lock_auth(
        &mut real_mac,
        &auth_key[0..32].try_into().unwrap(),
        ad,
        cipher_text,
    );
    let mismatch = crypto_verify16(mac, &real_mac);
    if mismatch == 0 {
        crypto_chacha20_djb(
            plain_text,
            Some(cipher_text),
            text_size,
            &ctx.key,
            &ctx.nonce,
            ctx.counter.wrapping_add(1),
        );
        ctx.key.copy_from_slice(&auth_key[32..64]);
    }
    auth_key.zeroize();
    real_mac.zeroize();
    mismatch
}

pub fn crypto_aead_lock(
    cipher_text: &mut [u8],
    mac: &mut [u8; 16],
    key: &[u8; 32],
    nonce: &[u8; 24],
    ad: &[u8],
    plain_text: &[u8],
) {
    let mut ctx = AeadCtx {
        counter: 0,
        key: [0; 32],
        nonce: [0; 8],
    };
    crypto_aead_init_x(&mut ctx, key, nonce);
    crypto_aead_write(&mut ctx, cipher_text, mac, ad, plain_text);
    // `ctx` is wiped on drop via `ZeroizeOnDrop`, mirroring the C
    // `crypto_wipe(&ctx, sizeof(ctx))`.
}

pub fn crypto_aead_unlock(
    plain_text: &mut [u8],
    mac: &[u8; 16],
    key: &[u8; 32],
    nonce: &[u8; 24],
    ad: &[u8],
    cipher_text: &[u8],
) -> i32 {
    let mut ctx = AeadCtx {
        counter: 0,
        key: [0; 32],
        nonce: [0; 8],
    };
    crypto_aead_init_x(&mut ctx, key, nonce);
    let mismatch = crypto_aead_read(&mut ctx, plain_text, mac, ad, cipher_text);
    // `ctx` is wiped on drop via `ZeroizeOnDrop`, mirroring the C
    // `crypto_wipe(&ctx, sizeof(ctx))`.
    mismatch
}
