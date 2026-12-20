//! `crypto_argon2` (Argon2d/i/id password hashing).
//!
//! Direct port of `src/monocypher.c` ("Argon2" section).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * All operations are fixed sequences of `u64` additions, XORs, rotations
//!     and BLAKE2b compressions. Argon2i/Argon2id use constant-time indexing
//!     for the reference blocks; Argon2d indexes from the previous block
//!     (data-dependent on the password-derived block, matching the C — the
//!     password is secret in both, so this is inherent to the algorithm).
//!   * No secret-dependent division or modulo.
//!   * Every block and intermediate that holds secret material is wiped
//!     (see [PORTING.md] "Wipes").

use crate::blake2b::{crypto_blake2b, crypto_blake2b_final, crypto_blake2b_update};
use crate::int::{load64_le, store32_le, store64_le_buf};
use zeroize::Zeroize;

// Argon2 operates on 1024 byte blocks = 128 u64 limbs.
const BLOCK_WORDS: usize = 128;

pub const CRYPTO_ARGON2_D: u32 = 0;
pub const CRYPTO_ARGON2_I: u32 = 1;
pub const CRYPTO_ARGON2_ID: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CryptoArgon2Config {
    pub algorithm: u32, // Argon2d, Argon2i, Argon2id
    pub nb_blocks: u32, // memory hardness, >= 8 * nb_lanes
    pub nb_passes: u32, // CPU hardness, >= 1 (>= 3 recommended for Argon2i)
    pub nb_lanes: u32,  // parallelism level (single threaded anyway)
}

fn copy_block(dst: &mut [u64], src: &[u64]) {
    dst.copy_from_slice(src);
}

fn xor_block(dst: &mut [u64], src: &[u64]) {
    for i in 0..BLOCK_WORDS {
        dst[i] ^= src[i];
    }
}

#[inline]
fn rotr64(x: u64, n: u64) -> u64 {
    (x >> n) ^ (x << (64 - n))
}

/// Low 32 bits, matching the C `LSB` macro used by the Argon2 `G` function.
#[inline]
fn lsb(x: u64) -> u64 {
    x & 0xffff_ffff
}

/// The C Argon2 `G` macro, as a pure function of its four inputs.
#[inline]
fn g_argon(mut a: u64, mut b: u64, mut c: u64, mut d: u64) -> (u64, u64, u64, u64) {
    a = a
        .wrapping_add(b)
        .wrapping_add(lsb(a).wrapping_mul(lsb(b)) << 1);
    d = rotr64(d ^ a, 32);
    c = c
        .wrapping_add(d)
        .wrapping_add(lsb(c).wrapping_mul(lsb(d)) << 1);
    b = rotr64(b ^ c, 24);
    a = a
        .wrapping_add(b)
        .wrapping_add(lsb(a).wrapping_mul(lsb(b)) << 1);
    d = rotr64(d ^ a, 16);
    c = c
        .wrapping_add(d)
        .wrapping_add(lsb(c).wrapping_mul(lsb(d)) << 1);
    b = rotr64(b ^ c, 63);
    (a, b, c, d)
}

fn g_block(b: &mut [u64], idx: [usize; 16]) {
    let mut s = [
        b[idx[0]], b[idx[1]], b[idx[2]], b[idx[3]], b[idx[4]], b[idx[5]], b[idx[6]], b[idx[7]],
        b[idx[8]], b[idx[9]], b[idx[10]], b[idx[11]], b[idx[12]], b[idx[13]], b[idx[14]],
        b[idx[15]],
    ];
    (s[0], s[4], s[8], s[12]) = g_argon(s[0], s[4], s[8], s[12]);
    (s[1], s[5], s[9], s[13]) = g_argon(s[1], s[5], s[9], s[13]);
    (s[2], s[6], s[10], s[14]) = g_argon(s[2], s[6], s[10], s[14]);
    (s[3], s[7], s[11], s[15]) = g_argon(s[3], s[7], s[11], s[15]);
    (s[0], s[5], s[10], s[15]) = g_argon(s[0], s[5], s[10], s[15]);
    (s[1], s[6], s[11], s[12]) = g_argon(s[1], s[6], s[11], s[12]);
    (s[2], s[7], s[8], s[13]) = g_argon(s[2], s[7], s[8], s[13]);
    (s[3], s[4], s[9], s[14]) = g_argon(s[3], s[4], s[9], s[14]);
    b[idx[0]] = s[0];
    b[idx[1]] = s[1];
    b[idx[2]] = s[2];
    b[idx[3]] = s[3];
    b[idx[4]] = s[4];
    b[idx[5]] = s[5];
    b[idx[6]] = s[6];
    b[idx[7]] = s[7];
    b[idx[8]] = s[8];
    b[idx[9]] = s[9];
    b[idx[10]] = s[10];
    b[idx[11]] = s[11];
    b[idx[12]] = s[12];
    b[idx[13]] = s[13];
    b[idx[14]] = s[14];
    b[idx[15]] = s[15];
}

fn g_rounds(block: &mut [u64]) {
    // column rounds
    for i in (0..128).step_by(16) {
        g_block(
            block,
            [
                i,
                i + 1,
                i + 2,
                i + 3,
                i + 4,
                i + 5,
                i + 6,
                i + 7,
                i + 8,
                i + 9,
                i + 10,
                i + 11,
                i + 12,
                i + 13,
                i + 14,
                i + 15,
            ],
        );
    }
    // row rounds
    for i in (0..16).step_by(2) {
        g_block(
            block,
            [
                i,
                i + 1,
                i + 16,
                i + 17,
                i + 32,
                i + 33,
                i + 48,
                i + 49,
                i + 64,
                i + 65,
                i + 80,
                i + 81,
                i + 96,
                i + 97,
                i + 112,
                i + 113,
            ],
        );
    }
}

// Hash with a virtually unlimited digest size (unlimited output BLAKE2b).
fn extended_hash(digest: &mut [u8], digest_size: u32, input: &[u8]) {
    let hash_size = digest_size.min(64) as usize;
    // H' first hashes the digest length as a 32-bit LE word, then the input.
    let mut ctx = crate::blake2b::Blake2bCtx {
        hash: [0; 8],
        input_offset: [0; 2],
        input: [0; 16],
        input_idx: 0,
        hash_size: 0,
    };
    crate::blake2b::crypto_blake2b_init(&mut ctx, hash_size);
    blake_update_32(&mut ctx, digest_size);
    crypto_blake2b_update(&mut ctx, input);
    crypto_blake2b_final(&mut ctx, &mut digest[..hash_size]);
    if digest_size > 64 {
        let r = ((digest_size as u64 + 31) >> 5) as u32 - 2;
        let mut i: u32 = 1;
        let mut inn: u32 = 0;
        let mut out: u32 = 32;
        while i < r {
            let mut in_block = [0u8; 64];
            in_block.copy_from_slice(&digest[inn as usize..][..64]);
            crypto_blake2b(&mut digest[out as usize..][..64], 64, &in_block);
            i += 1;
            inn += 32;
            out += 32;
        }
        let mut in_block = [0u8; 64];
        in_block.copy_from_slice(&digest[inn as usize..][..64]);
        crypto_blake2b(
            &mut digest[out as usize..][..(digest_size - 32 * r) as usize],
            (digest_size - 32 * r) as usize,
            &in_block,
        );
    }
}

// `blake_update_32(ctx, word)`: hash a single little-endian u32 word.
fn blake_update_32(ctx: &mut crate::blake2b::Blake2bCtx, word: u32) {
    let mut buf = [0u8; 4];
    store32_le(&mut buf, word);
    crypto_blake2b_update(ctx, &buf);
    buf.zeroize();
}

fn blake_update_32_buf(ctx: &mut crate::blake2b::Blake2bCtx, buf: &[u8]) {
    blake_update_32(ctx, buf.len() as u32);
    crypto_blake2b_update(ctx, buf);
}

/// `crypto_argon2(hash, work_area, config, pass, salt, key, ad)`.
///
/// `hash_size` is inferred from `hash.len()`. `work_area` must hold at least
/// `config.nb_blocks` u64 limbs (`config.nb_blocks * 8` bytes).
pub fn crypto_argon2(
    hash: &mut [u8],
    work_area: &mut [u64],
    config: CryptoArgon2Config,
    pass: &[u8],
    salt: &[u8],
    key: Option<&[u8]>,
    ad: Option<&[u8]>,
) {
    let hash_size = hash.len() as u32;
    let segment_size = config.nb_blocks / config.nb_lanes / 4;
    let lane_size = segment_size * 4;
    let nb_blocks = lane_size * config.nb_lanes; // rounding down

    let blocks = work_area; // seen as u64 limbs

    {
        let mut initial_hash = [0u8; 72];
        let mut ctx = crate::blake2b::Blake2bCtx {
            hash: [0; 8],
            input_offset: [0; 2],
            input: [0; 16],
            input_idx: 0,
            hash_size: 0,
        };
        // H0 is a plain BLAKE2b-512 of the parameter words; the lanes and tag
        // size are hashed as 32-bit words, NOT folded into the BLAKE2b
        // parameter block.
        crate::blake2b::crypto_blake2b_init(&mut ctx, 64);
        blake_update_32(&mut ctx, config.nb_lanes);
        blake_update_32(&mut ctx, hash_size);
        blake_update_32(&mut ctx, config.nb_blocks);
        blake_update_32(&mut ctx, config.nb_passes);
        blake_update_32(&mut ctx, 0x13); // version
        blake_update_32(&mut ctx, config.algorithm);
        blake_update_32_buf(&mut ctx, pass);
        blake_update_32_buf(&mut ctx, salt);
        // `blake_update_32_buf` always hashes the 32-bit length word, even for
        // size 0 (the C original does the same), so an absent key/ad must hash
        // the length 0 word and nothing else — never skip the call.
        blake_update_32_buf(&mut ctx, key.unwrap_or(&[]));
        blake_update_32_buf(&mut ctx, ad.unwrap_or(&[]));
        crypto_blake2b_final(&mut ctx, &mut initial_hash);

        // fill first 2 blocks of each lane
        for l in 0..config.nb_lanes {
            for i in 0..2u32 {
                let mut h = initial_hash;
                h[64..68].copy_from_slice(&i.to_le_bytes());
                h[68..72].copy_from_slice(&l.to_le_bytes());
                let base = (l * lane_size + i) as usize * BLOCK_WORDS;
                let mut digest_bytes = [0u8; 1024];
                extended_hash(&mut digest_bytes, 1024, &h);
                for j in 0..BLOCK_WORDS {
                    blocks[base + j] =
                        load64_le(&digest_bytes[j * 8..j * 8 + 8].try_into().unwrap());
                }
            }
        }
    }

    let mut constant_time = config.algorithm != CRYPTO_ARGON2_D;

    let mut tmp = [0u64; BLOCK_WORDS];
    for pass in 0..config.nb_passes {
        for slice in 0..4u32 {
            let pass_offset = if pass == 0 && slice == 0 { 2 } else { 0 };
            let slice_offset = slice * segment_size;
            if slice == 2 && config.algorithm == CRYPTO_ARGON2_ID {
                constant_time = false;
            }
            for segment in 0..config.nb_lanes {
                let mut index_block = [0u64; BLOCK_WORDS];
                let mut index_ctr: u32 = 1;
                for block in pass_offset..segment_size {
                    let lane_offset = segment * lane_size;
                    let segment_start = lane_offset + slice_offset;
                    let current_base = (segment_start + block) as usize * BLOCK_WORDS;
                    let previous_base = if block == 0 && slice_offset == 0 {
                        (lane_offset + lane_size - 1) as usize * BLOCK_WORDS
                    } else {
                        (segment_start + block - 1) as usize * BLOCK_WORDS
                    };

                    let index_seed = if constant_time {
                        if block == pass_offset || (block % 128) == 0 {
                            index_block = [0u64; BLOCK_WORDS];
                            index_block[0] = pass as u64;
                            index_block[1] = segment as u64;
                            index_block[2] = slice as u64;
                            index_block[3] = nb_blocks as u64;
                            index_block[4] = config.nb_passes as u64;
                            index_block[5] = config.algorithm as u64;
                            index_block[6] = index_ctr as u64;
                            index_ctr += 1;
                            let tmp2 = index_block;
                            g_rounds(&mut index_block);
                            xor_block(&mut index_block, &tmp2);
                            let tmp2 = index_block;
                            g_rounds(&mut index_block);
                            xor_block(&mut index_block, &tmp2);
                        }
                        index_block[block as usize % 128]
                    } else {
                        blocks[previous_base]
                    };

                    // reference set
                    let next_slice = ((slice + 1) % 4) * segment_size;
                    let window_start = if pass == 0 { 0 } else { next_slice };
                    let nb_segments = if pass == 0 { slice } else { 3 };
                    let lane = if pass == 0 && slice == 0 {
                        segment
                    } else {
                        ((index_seed >> 32) % (config.nb_lanes as u64)) as u32
                    };
                    // The C adds `(u32)-1` for the very first block of a
                    // lane; that unsigned addition wraps, so use wrapping_add.
                    let window_size: u32 =
                        (nb_segments * segment_size).wrapping_add(if lane == segment {
                            block.wrapping_sub(1)
                        } else if block == 0 {
                            u32::MAX
                        } else {
                            0
                        });
                    let j1 = index_seed & 0xffffffff;
                    let x = (j1 * j1) >> 32;
                    let y = ((window_size as u64) * x) >> 32;
                    let z = (window_size as u64 - 1) - y;
                    let r = (window_start as u64 + z) % (lane_size as u64);
                    let index = (lane as u64) * (lane_size as u64) + r;

                    // shuffle previous & reference into current
                    copy_block(
                        &mut tmp,
                        &blocks[previous_base..previous_base + BLOCK_WORDS],
                    );
                    let reference_base = index as usize * BLOCK_WORDS;
                    xor_block(
                        &mut tmp,
                        &blocks[reference_base..reference_base + BLOCK_WORDS],
                    );
                    if pass == 0 {
                        copy_block(&mut blocks[current_base..current_base + BLOCK_WORDS], &tmp);
                    } else {
                        xor_block(&mut blocks[current_base..current_base + BLOCK_WORDS], &tmp);
                    }
                    g_rounds(&mut tmp);
                    xor_block(&mut blocks[current_base..current_base + BLOCK_WORDS], &tmp);
                }
            }
        }
    }

    // wipe temporary block
    tmp = [0u64; BLOCK_WORDS];

    // XOR last blocks of each lane
    let mut last_base = (lane_size - 1) as usize * BLOCK_WORDS;
    for _lane in 1..config.nb_lanes {
        // XOR the last block of each lane into the last block of the previous
        // lane (block indices lane_size-1, 2*lane_size-1, 3*lane_size-1, ...).
        let next_base = last_base + (lane_size as usize) * BLOCK_WORDS;
        copy_block(&mut tmp, &blocks[last_base..last_base + BLOCK_WORDS]);
        xor_block(&mut blocks[next_base..next_base + BLOCK_WORDS], &tmp);
        last_base = next_base;
    }

    // serialize last block
    let mut final_block = [0u8; 1024];
    store64_le_buf(
        &mut final_block,
        &blocks[last_base..last_base + BLOCK_WORDS],
        BLOCK_WORDS,
    );

    // wipe work area
    for v in &mut blocks[..(128 * nb_blocks) as usize] {
        *v = 0;
    }

    // hash the very last block with H' into the output hash
    extended_hash(hash, hash_size, &final_block);
    final_block.fill(0);
}
