//! The ChaCha20 family: `crypto_chacha20_h`, `crypto_chacha20_djb`,
//! `crypto_chacha20_ietf`, `crypto_chacha20_x`.
//!
//! Direct ports of the C implementation (`src/monocypher.c`, "Chacha 20"
//! section).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * The quarter-round is pure `u32` addition, XOR and fixed rotations: no
//!     branch, no early return, no secret-dependent loop count (always 20
//!     rounds).
//!   * No table index, no shift, no division or modulo that depends on a
//!     secret. `text_size` and `ctr` are caller-controlled lengths/counters,
//!     not secret key material.
//!   * `plain_text == None` (keystream mode) is a caller choice, not a secret
//!     branch; both paths produce the same keystream, so an observer cannot
//!     learn secrets from which path was taken.
//!   * All temporary blocks are wiped after use (see [PORTING.md] "Wipes").

use zeroize::Zeroize;

use crate::int::{load32_le, load32_le_buf, rotl32, store32_le_buf};

const CHACHA20_CONSTANT: &[u8; 16] = b"expand 32-byte k";

macro_rules! quarterround {
    ($a:expr, $b:expr, $c:expr, $d:expr) => {
        $a = $a.wrapping_add($b);
        $d = rotl32($d ^ $a, 16);
        $c = $c.wrapping_add($d);
        $b = rotl32($b ^ $c, 12);
        $a = $a.wrapping_add($b);
        $d = rotl32($d ^ $a, 8);
        $c = $c.wrapping_add($d);
        $b = rotl32($b ^ $c, 7);
    };
}

fn chacha20_rounds(out: &mut [u32; 16], inn: &[u32; 16]) {
    let mut t = *inn;
    for _ in 0..10 {
        // column rounds
        quarterround!(t[0], t[4], t[8], t[12]);
        quarterround!(t[1], t[5], t[9], t[13]);
        quarterround!(t[2], t[6], t[10], t[14]);
        quarterround!(t[3], t[7], t[11], t[15]);
        // diagonal rounds
        quarterround!(t[0], t[5], t[10], t[15]);
        quarterround!(t[1], t[6], t[11], t[12]);
        quarterround!(t[2], t[7], t[8], t[13]);
        quarterround!(t[3], t[4], t[9], t[14]);
    }
    *out = t;
}

/// Specialised hash used to hash X25519 shared secrets.
/// `out[32] = H(key, in[16])`; only half of the block is revealed to prevent
/// reversal of the rounds.
pub fn crypto_chacha20_h(out: &mut [u8; 32], key: &[u8; 32], input: &[u8; 16]) {
    let mut block = [0u32; 16];
    load32_le_buf(&mut block[0..4], CHACHA20_CONSTANT, 4);
    load32_le_buf(&mut block[4..12], key, 8);
    load32_le_buf(&mut block[12..16], input, 4);

    let inn = block; // copy: `block` is both input and output (`[u32; 16]` is `Copy`)
    chacha20_rounds(&mut block, &inn);

    // Reveal only half of the buffer (constant + counter/nonce).
    store32_le_buf(&mut out[0..16], &block[0..4], 4);
    store32_le_buf(&mut out[16..32], &block[12..16], 4);

    // Wipe the local block, mirroring the C `WIPE_BUFFER(block)`.
    block.zeroize();
}

/// Unauthenticated stream cipher (DJB nonce, 8 bytes).
/// `plain_text == None` means keystream mode (encrypt a stream of zeros).
/// Returns the advanced counter.
pub fn crypto_chacha20_djb(
    cipher_text: &mut [u8],
    plain_text: Option<&[u8]>,
    text_size: usize,
    key: &[u8; 32],
    nonce: &[u8; 8],
    mut ctr: u64,
) -> u64 {
    let mut input = [0u32; 16];
    load32_le_buf(&mut input[0..4], CHACHA20_CONSTANT, 4);
    load32_le_buf(&mut input[4..12], key, 8);
    load32_le_buf(&mut input[14..16], nonce, 2);
    input[12] = ctr as u32;
    input[13] = (ctr >> 32) as u32;

    // Whole blocks.
    let mut pool = [0u32; 16];
    let nb_blocks = text_size >> 6;
    let mut ct_ptr = 0usize;
    for _ in 0..nb_blocks {
        chacha20_rounds(&mut pool, &input);
        match plain_text {
            Some(pt) => {
                for j in 0..16 {
                    let p = pool[j].wrapping_add(input[j]);
                    let c =
                        p ^ load32_le(&pt[ct_ptr + j * 4..ct_ptr + j * 4 + 4].try_into().unwrap());
                    cipher_text[ct_ptr + j * 4..ct_ptr + j * 4 + 4]
                        .copy_from_slice(&c.to_le_bytes());
                }
            }
            None => {
                for j in 0..16 {
                    let p = pool[j].wrapping_add(input[j]);
                    cipher_text[ct_ptr + j * 4..ct_ptr + j * 4 + 4]
                        .copy_from_slice(&p.to_le_bytes());
                }
            }
        }
        ct_ptr += 64;
        input[12] = input[12].wrapping_add(1);
        if input[12] == 0 {
            input[13] = input[13].wrapping_add(1);
        }
    }

    let remaining = text_size & 63;

    // Last (incomplete) block.
    if remaining > 0 {
        chacha20_rounds(&mut pool, &input);
        let mut tmp = [0u8; 64];
        for i in 0..16 {
            tmp[i * 4..i * 4 + 4].copy_from_slice(&pool[i].wrapping_add(input[i]).to_le_bytes());
        }
        for i in 0..remaining {
            // The C advances plain_text alongside cipher_text, so the partial
            // block reads from the current offset, not the start of the input.
            let p = plain_text.map_or(0, |pt| pt[ct_ptr + i]);
            cipher_text[ct_ptr + i] = tmp[i] ^ p;
        }
        tmp.zeroize();
    }

    ctr = ((input[12] as u64) + ((input[13] as u64) << 32)).wrapping_add((remaining > 0) as u64);

    pool.zeroize();
    input.zeroize();

    ctr
}

/// Unauthenticated stream cipher (IETF nonce, 12 bytes).
pub fn crypto_chacha20_ietf(
    cipher_text: &mut [u8],
    plain_text: Option<&[u8]>,
    text_size: usize,
    key: &[u8; 32],
    nonce: &[u8; 12],
    ctr: u32,
) -> u32 {
    let big_ctr =
        (ctr as u64) + ((u32::from_le_bytes(nonce[0..4].try_into().unwrap()) as u64) << 32);
    crypto_chacha20_djb(
        cipher_text,
        plain_text,
        text_size,
        key,
        &nonce[4..12].try_into().unwrap(),
        big_ctr,
    ) as u32
}

/// XChaCha20: `sub_key = chacha20_h(key, nonce[0..16])`, then DJB with
/// `sub_key` and `nonce[16..24]`. Returns the advanced counter.
pub fn crypto_chacha20_x(
    cipher_text: &mut [u8],
    plain_text: Option<&[u8]>,
    text_size: usize,
    key: &[u8; 32],
    nonce: &[u8; 24],
    ctr: u64,
) -> u64 {
    let mut sub_key = [0u8; 32];
    crypto_chacha20_h(&mut sub_key, key, &nonce[0..16].try_into().unwrap());
    let ctr = crypto_chacha20_djb(
        cipher_text,
        plain_text,
        text_size,
        &sub_key[..].try_into().unwrap(),
        &nonce[16..24].try_into().unwrap(),
        ctr,
    );
    sub_key.zeroize();
    ctr
}
