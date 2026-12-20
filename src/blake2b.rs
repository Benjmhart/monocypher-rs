//! General purpose hash: BLAKE2b (direct and incremental interfaces).
//!
//! Direct port of the C implementation (`src/monocypher.c`, "BLAKE2 b"
//! section), including the optional keyed variant.
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * `blake2b_compress` is a fixed sequence of 12 rounds of the `BLAKE2_G`
//!     mix function: `u64` additions, XORs and fixed rotations only. No branch,
//!     no early return, no secret-dependent loop count (always 12 rounds), no
//!     secret-dependent table index (the `sigma` permutation indices are
//!     constants).
//!   * `input_offset` carry propagation (`x[0] += y; if x[0] < y { x[1]++ }`)
//!     is data-dependent in value but not in control flow; `input_idx`,
//!     `is_last_block`, `hash_size` and message lengths are caller-controlled,
//!     not secret.
//!   * No secret-dependent division or modulo.
//!   * The context holds the accumulating hash and input buffer (which can
//!     contain secret message/key bytes) and is wiped on `final` and on drop
//!     (`Zeroize`/`ZeroizeOnDrop`) (see [PORTING.md] "Wipes").

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::int::{gap, load64_le_buf, rotr64, store64_le_buf};

pub(crate) const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Incremental BLAKE2b context. Holds the accumulating hash and buffered input
/// (which may contain secret key/message bytes), wiped on `final` and on drop.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct Blake2bCtx {
    pub hash: [u64; 8],
    pub input_offset: [u64; 2],
    pub input: [u64; 16],
    pub input_idx: usize,
    pub hash_size: usize,
}

#[inline]
fn blake2_g(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64, x: u64, y: u64) {
    *a = a.wrapping_add(*b).wrapping_add(x);
    *d = rotr64(*d ^ *a, 32);
    *c = c.wrapping_add(*d);
    *b = rotr64(*b ^ *c, 24);
    *a = a.wrapping_add(*b).wrapping_add(y);
    *d = rotr64(*d ^ *a, 16);
    *c = c.wrapping_add(*d);
    *b = rotr64(*b ^ *c, 63);
}

fn blake2b_compress(ctx: &mut Blake2bCtx, is_last_block: i32) {
    // increment input offset
    let x = &mut ctx.input_offset;
    let y = ctx.input_idx as u64;
    x[0] = x[0].wrapping_add(y);
    if x[0] < y {
        x[1] = x[1].wrapping_add(1);
    }

    // init work vector
    let mut v0 = ctx.hash[0];
    let mut v8 = IV[0];
    let mut v1 = ctx.hash[1];
    let mut v9 = IV[1];
    let mut v2 = ctx.hash[2];
    let mut v10 = IV[2];
    let mut v3 = ctx.hash[3];
    let mut v11 = IV[3];
    let mut v4 = ctx.hash[4];
    let mut v12 = IV[4] ^ ctx.input_offset[0];
    let mut v5 = ctx.hash[5];
    let mut v13 = IV[5] ^ ctx.input_offset[1];
    let mut v6 = ctx.hash[6];
    let mut v14 = IV[6] ^ (is_last_block as u64).wrapping_neg();
    let mut v7 = ctx.hash[7];
    let mut v15 = IV[7];

    let input = &ctx.input;

    // mangle work vector
    macro_rules! g {
        ($a:ident, $b:ident, $c:ident, $d:ident, $xi:expr, $yi:expr) => {
            blake2_g(
                &mut $a,
                &mut $b,
                &mut $c,
                &mut $d,
                input[$xi as usize],
                input[$yi as usize],
            );
        };
    }
    let s = SIGMA;
    g!(v0, v4, v8, v12, s[0][0], s[0][1]);
    g!(v1, v5, v9, v13, s[0][2], s[0][3]);
    g!(v2, v6, v10, v14, s[0][4], s[0][5]);
    g!(v3, v7, v11, v15, s[0][6], s[0][7]);
    g!(v0, v5, v10, v15, s[0][8], s[0][9]);
    g!(v1, v6, v11, v12, s[0][10], s[0][11]);
    g!(v2, v7, v8, v13, s[0][12], s[0][13]);
    g!(v3, v4, v9, v14, s[0][14], s[0][15]);

    g!(v0, v4, v8, v12, s[1][0], s[1][1]);
    g!(v1, v5, v9, v13, s[1][2], s[1][3]);
    g!(v2, v6, v10, v14, s[1][4], s[1][5]);
    g!(v3, v7, v11, v15, s[1][6], s[1][7]);
    g!(v0, v5, v10, v15, s[1][8], s[1][9]);
    g!(v1, v6, v11, v12, s[1][10], s[1][11]);
    g!(v2, v7, v8, v13, s[1][12], s[1][13]);
    g!(v3, v4, v9, v14, s[1][14], s[1][15]);

    g!(v0, v4, v8, v12, s[2][0], s[2][1]);
    g!(v1, v5, v9, v13, s[2][2], s[2][3]);
    g!(v2, v6, v10, v14, s[2][4], s[2][5]);
    g!(v3, v7, v11, v15, s[2][6], s[2][7]);
    g!(v0, v5, v10, v15, s[2][8], s[2][9]);
    g!(v1, v6, v11, v12, s[2][10], s[2][11]);
    g!(v2, v7, v8, v13, s[2][12], s[2][13]);
    g!(v3, v4, v9, v14, s[2][14], s[2][15]);

    g!(v0, v4, v8, v12, s[3][0], s[3][1]);
    g!(v1, v5, v9, v13, s[3][2], s[3][3]);
    g!(v2, v6, v10, v14, s[3][4], s[3][5]);
    g!(v3, v7, v11, v15, s[3][6], s[3][7]);
    g!(v0, v5, v10, v15, s[3][8], s[3][9]);
    g!(v1, v6, v11, v12, s[3][10], s[3][11]);
    g!(v2, v7, v8, v13, s[3][12], s[3][13]);
    g!(v3, v4, v9, v14, s[3][14], s[3][15]);

    g!(v0, v4, v8, v12, s[4][0], s[4][1]);
    g!(v1, v5, v9, v13, s[4][2], s[4][3]);
    g!(v2, v6, v10, v14, s[4][4], s[4][5]);
    g!(v3, v7, v11, v15, s[4][6], s[4][7]);
    g!(v0, v5, v10, v15, s[4][8], s[4][9]);
    g!(v1, v6, v11, v12, s[4][10], s[4][11]);
    g!(v2, v7, v8, v13, s[4][12], s[4][13]);
    g!(v3, v4, v9, v14, s[4][14], s[4][15]);

    g!(v0, v4, v8, v12, s[5][0], s[5][1]);
    g!(v1, v5, v9, v13, s[5][2], s[5][3]);
    g!(v2, v6, v10, v14, s[5][4], s[5][5]);
    g!(v3, v7, v11, v15, s[5][6], s[5][7]);
    g!(v0, v5, v10, v15, s[5][8], s[5][9]);
    g!(v1, v6, v11, v12, s[5][10], s[5][11]);
    g!(v2, v7, v8, v13, s[5][12], s[5][13]);
    g!(v3, v4, v9, v14, s[5][14], s[5][15]);

    g!(v0, v4, v8, v12, s[6][0], s[6][1]);
    g!(v1, v5, v9, v13, s[6][2], s[6][3]);
    g!(v2, v6, v10, v14, s[6][4], s[6][5]);
    g!(v3, v7, v11, v15, s[6][6], s[6][7]);
    g!(v0, v5, v10, v15, s[6][8], s[6][9]);
    g!(v1, v6, v11, v12, s[6][10], s[6][11]);
    g!(v2, v7, v8, v13, s[6][12], s[6][13]);
    g!(v3, v4, v9, v14, s[6][14], s[6][15]);

    g!(v0, v4, v8, v12, s[7][0], s[7][1]);
    g!(v1, v5, v9, v13, s[7][2], s[7][3]);
    g!(v2, v6, v10, v14, s[7][4], s[7][5]);
    g!(v3, v7, v11, v15, s[7][6], s[7][7]);
    g!(v0, v5, v10, v15, s[7][8], s[7][9]);
    g!(v1, v6, v11, v12, s[7][10], s[7][11]);
    g!(v2, v7, v8, v13, s[7][12], s[7][13]);
    g!(v3, v4, v9, v14, s[7][14], s[7][15]);

    g!(v0, v4, v8, v12, s[8][0], s[8][1]);
    g!(v1, v5, v9, v13, s[8][2], s[8][3]);
    g!(v2, v6, v10, v14, s[8][4], s[8][5]);
    g!(v3, v7, v11, v15, s[8][6], s[8][7]);
    g!(v0, v5, v10, v15, s[8][8], s[8][9]);
    g!(v1, v6, v11, v12, s[8][10], s[8][11]);
    g!(v2, v7, v8, v13, s[8][12], s[8][13]);
    g!(v3, v4, v9, v14, s[8][14], s[8][15]);

    g!(v0, v4, v8, v12, s[9][0], s[9][1]);
    g!(v1, v5, v9, v13, s[9][2], s[9][3]);
    g!(v2, v6, v10, v14, s[9][4], s[9][5]);
    g!(v3, v7, v11, v15, s[9][6], s[9][7]);
    g!(v0, v5, v10, v15, s[9][8], s[9][9]);
    g!(v1, v6, v11, v12, s[9][10], s[9][11]);
    g!(v2, v7, v8, v13, s[9][12], s[9][13]);
    g!(v3, v4, v9, v14, s[9][14], s[9][15]);

    g!(v0, v4, v8, v12, s[10][0], s[10][1]);
    g!(v1, v5, v9, v13, s[10][2], s[10][3]);
    g!(v2, v6, v10, v14, s[10][4], s[10][5]);
    g!(v3, v7, v11, v15, s[10][6], s[10][7]);
    g!(v0, v5, v10, v15, s[10][8], s[10][9]);
    g!(v1, v6, v11, v12, s[10][10], s[10][11]);
    g!(v2, v7, v8, v13, s[10][12], s[10][13]);
    g!(v3, v4, v9, v14, s[10][14], s[10][15]);

    g!(v0, v4, v8, v12, s[11][0], s[11][1]);
    g!(v1, v5, v9, v13, s[11][2], s[11][3]);
    g!(v2, v6, v10, v14, s[11][4], s[11][5]);
    g!(v3, v7, v11, v15, s[11][6], s[11][7]);
    g!(v0, v5, v10, v15, s[11][8], s[11][9]);
    g!(v1, v6, v11, v12, s[11][10], s[11][11]);
    g!(v2, v7, v8, v13, s[11][12], s[11][13]);
    g!(v3, v4, v9, v14, s[11][14], s[11][15]);

    // update hash
    ctx.hash[0] ^= v0 ^ v8;
    ctx.hash[1] ^= v1 ^ v9;
    ctx.hash[2] ^= v2 ^ v10;
    ctx.hash[3] ^= v3 ^ v11;
    ctx.hash[4] ^= v4 ^ v12;
    ctx.hash[5] ^= v5 ^ v13;
    ctx.hash[6] ^= v6 ^ v14;
    ctx.hash[7] ^= v7 ^ v15;
}

pub fn crypto_blake2b_keyed_init(
    ctx: &mut Blake2bCtx,
    hash_size: usize,
    key: &[u8],
    key_size: usize,
) {
    // initial hash
    ctx.hash = IV;
    ctx.hash[0] ^= 0x01010000u64 ^ ((key_size as u64) << 8) ^ (hash_size as u64);

    ctx.input_offset[0] = 0;
    ctx.input_offset[1] = 0;
    ctx.hash_size = hash_size;
    ctx.input_idx = 0;
    ctx.input = [0; 16];

    // if there is a key, the first block is that key (padded with zeroes)
    if key_size > 0 {
        let mut key_block = [0u8; 128];
        key_block[..key_size].copy_from_slice(key);
        load64_le_buf(&mut ctx.input, &key_block, 16);
        ctx.input_idx = 128;
        key_block.zeroize();
    }
}

pub fn crypto_blake2b_init(ctx: &mut Blake2bCtx, hash_size: usize) {
    crypto_blake2b_keyed_init(ctx, hash_size, &[], 0);
}

pub fn crypto_blake2b_update(ctx: &mut Blake2bCtx, message: &[u8]) {
    let mut message_size = message.len();
    let mut msg = message;

    // Avoid undefined NULL pointer increments with empty messages
    if message_size == 0 {
        return;
    }

    // Align with word boundaries
    if (ctx.input_idx & 7) != 0 {
        let nb_bytes = gap(ctx.input_idx, 8).min(message_size);
        let word = ctx.input_idx >> 3;
        let byte = ctx.input_idx & 7;
        for (i, &b) in msg.iter().take(nb_bytes).enumerate() {
            ctx.input[word] |= (b as u64) << ((byte + i) << 3);
        }
        ctx.input_idx += nb_bytes;
        msg = &msg[nb_bytes..];
        message_size -= nb_bytes;
    }

    // Align with block boundaries (faster than byte by byte)
    if (ctx.input_idx & 127) != 0 {
        let nb_words = gap(ctx.input_idx, 128).min(message_size) >> 3;
        load64_le_buf(&mut ctx.input[ctx.input_idx >> 3..], msg, nb_words);
        ctx.input_idx += nb_words << 3;
        msg = &msg[nb_words << 3..];
        message_size -= nb_words << 3;
    }

    // Process block by block
    let nb_blocks = message_size >> 7;
    for _ in 0..nb_blocks {
        if ctx.input_idx == 128 {
            blake2b_compress(ctx, 0);
        }
        load64_le_buf(&mut ctx.input, msg, 16);
        msg = &msg[128..];
        ctx.input_idx = 128;
    }
    message_size &= 127;

    if message_size != 0 {
        // Compress block & flush input buffer as needed
        if ctx.input_idx == 128 {
            blake2b_compress(ctx, 0);
            ctx.input_idx = 0;
        }
        if ctx.input_idx == 0 {
            ctx.input = [0; 16];
        }
        // Fill remaining words (faster than byte by byte)
        let nb_words = message_size >> 3;
        load64_le_buf(&mut ctx.input, msg, nb_words);
        ctx.input_idx += nb_words << 3;
        msg = &msg[nb_words << 3..];
        message_size -= nb_words << 3;

        // Fill remaining bytes
        for &b in msg.iter().take(message_size) {
            let word = ctx.input_idx >> 3;
            let byte = ctx.input_idx & 7;
            ctx.input[word] |= (b as u64) << (byte << 3);
            ctx.input_idx += 1;
        }
    }
}

pub fn crypto_blake2b_final(ctx: &mut Blake2bCtx, hash: &mut [u8]) {
    blake2b_compress(ctx, 1); // compress the last block
    let hash_size = ctx.hash_size.min(64);
    let nb_words = hash_size >> 3;
    store64_le_buf(&mut hash[..nb_words * 8], &ctx.hash[..nb_words], nb_words);
    for (offset, out) in hash[(nb_words << 3)..hash_size].iter_mut().enumerate() {
        let i = (nb_words << 3) + offset;
        *out = ((ctx.hash[i >> 3] >> (8 * (i & 7))) & 0xff) as u8;
    }
    ctx.zeroize();
}

pub fn crypto_blake2b_keyed(
    hash: &mut [u8],
    hash_size: usize,
    key: &[u8],
    key_size: usize,
    message: &[u8],
) {
    let mut ctx = Blake2bCtx {
        hash: [0; 8],
        input_offset: [0; 2],
        input: [0; 16],
        input_idx: 0,
        hash_size: 0,
    };
    crypto_blake2b_keyed_init(&mut ctx, hash_size, key, key_size);
    crypto_blake2b_update(&mut ctx, message);
    crypto_blake2b_final(&mut ctx, hash);
}

pub fn crypto_blake2b(hash: &mut [u8], hash_size: usize, message: &[u8]) {
    crypto_blake2b_keyed(hash, hash_size, &[], 0, message);
}
