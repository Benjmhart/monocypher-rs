//! Poly1305 one-time authenticator: direct and incremental interfaces.
//!
//! Direct port of the C implementation (`src/monocypher.c`, "Poly 1305"
//! section).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * `poly_blocks` is a fixed sequence of `u32`/`u64` additions, multiplications
//!     and fixed shifts per 16-byte block: no branch, no early return, no
//!     secret-dependent loop iteration (the block count is message length, not
//!     secret data), and no secret-dependent table index.
//!   * The `end` flag (0 or 1) and the `c_idx == 16` block-completion test are
//!     not secret-dependent.
//!   * No secret-dependent division or modulo.
//!   * The context (which holds the secret key material `r`/`pad` and the
//!     accumulating hash `h`) is wiped on `final` and implements `Zeroize`/`ZeroizeOnDrop`
//!     (see [PORTING.md] "Wipes").

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::int::{load32_le, load32_le_buf};
use crate::wipe::crypto_wipe;

/// Incremental Poly1305 context. Holds secret key material (`r`, `pad`) and
/// the accumulating hash (`h`), so it is wiped on `final` and on drop.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct Poly1305Ctx {
    /// Chunk of the message being assembled (up to 16 bytes).
    pub c: [u8; 16],
    /// How many bytes are currently in `c`.
    pub c_idx: usize,
    /// Constant multiplier derived from the secret key (some bits cleared).
    pub r: [u32; 4],
    /// Random value added at the end (derived from the secret key).
    pub pad: [u32; 4],
    /// Accumulated hash (5 limbs).
    pub h: [u32; 5],
}

// h = (h + c) * r
// Preconditions:
//   ctx.h <= 4_ffffffff_ffffffff_ffffffff_ffffffff
//   ctx.r <=   0ffffffc_0ffffffc_0ffffffc_0fffffff
//   end    <= 1
// Postcondition:
//   ctx.h <= 4_ffffffff_ffffffff_ffffffff_ffffffff
fn poly_blocks(ctx: &mut Poly1305Ctx, input: &[u8], nb_blocks: usize, end: u32) {
    // Local all the things!
    let r0 = ctx.r[0];
    let r1 = ctx.r[1];
    let r2 = ctx.r[2];
    let r3 = ctx.r[3];
    let rr0 = (r0 >> 2) * 5; // lose 2 bits...
    let rr1 = (r1 >> 2) + r1; // rr1 == (r1 >> 2) * 5
    let rr2 = (r2 >> 2) + r2;
    let rr3 = (r3 >> 2) + r3;
    let rr4 = r0 & 3; // ...recover 2 bits

    let mut h0 = ctx.h[0];
    let mut h1 = ctx.h[1];
    let mut h2 = ctx.h[2];
    let mut h3 = ctx.h[3];
    let mut h4 = ctx.h[4];

    let mut inp = input;
    for _ in 0..nb_blocks {
        // h + c, without carry propagation
        let s0 = (h0 as u64) + (load32_le(&inp[0..4].try_into().unwrap()) as u64);
        let s1 = (h1 as u64) + (load32_le(&inp[4..8].try_into().unwrap()) as u64);
        let s2 = (h2 as u64) + (load32_le(&inp[8..12].try_into().unwrap()) as u64);
        let s3 = (h3 as u64) + (load32_le(&inp[12..16].try_into().unwrap()) as u64);
        inp = &inp[16..];
        let s4 = (h4 as u64) + (end as u64);

        // (h + c) * r, without carry propagation
        let x0 = s0 * (r0 as u64)
            + s1 * (rr3 as u64)
            + s2 * (rr2 as u64)
            + s3 * (rr1 as u64)
            + s4 * (rr0 as u64);
        let x1 = s0 * (r1 as u64)
            + s1 * (r0 as u64)
            + s2 * (rr3 as u64)
            + s3 * (rr2 as u64)
            + s4 * (rr1 as u64);
        let x2 = s0 * (r2 as u64)
            + s1 * (r1 as u64)
            + s2 * (r0 as u64)
            + s3 * (rr3 as u64)
            + s4 * (rr2 as u64);
        let x3 = s0 * (r3 as u64)
            + s1 * (r2 as u64)
            + s2 * (r1 as u64)
            + s3 * (r0 as u64)
            + s4 * (rr3 as u64);
        let x4 = s4 * (rr4 as u64);

        // partial reduction modulo 2^130 - 5
        let u5 = (x3 >> 32) as u32 + (x4 as u32); // u5 <= 7ffffff5
        let u0 = ((u5 >> 2) as u64) * 5 + (x0 & 0xffffffff);
        let u1 = (u0 >> 32) + (x1 & 0xffffffff) + (x0 >> 32);
        let u2 = (u1 >> 32) + (x2 & 0xffffffff) + (x1 >> 32);
        let u3 = (u2 >> 32) + (x3 & 0xffffffff) + (x2 >> 32);
        let u4 = ((u3 >> 32) as u32) + (u5 & 3); // u4 <= 4

        h0 = (u0 & 0xffffffff) as u32;
        h1 = (u1 & 0xffffffff) as u32;
        h2 = (u2 & 0xffffffff) as u32;
        h3 = (u3 & 0xffffffff) as u32;
        h4 = u4;
    }

    ctx.h[0] = h0;
    ctx.h[1] = h1;
    ctx.h[2] = h2;
    ctx.h[3] = h3;
    ctx.h[4] = h4;
}

pub fn crypto_poly1305_init(ctx: &mut Poly1305Ctx, key: &[u8; 32]) {
    // Initial hash is zero.
    ctx.h = [0; 5];
    ctx.c_idx = 0;
    // load r and pad (r has some of its bits cleared)
    load32_le_buf(&mut ctx.r, key, 4);
    load32_le_buf(&mut ctx.pad, &key[16..32], 4);
    ctx.r[0] &= 0x0fffffff;
    for r in &mut ctx.r[1..4] {
        *r &= 0x0ffffffc;
    }
}

pub fn crypto_poly1305_update(ctx: &mut Poly1305Ctx, message: &[u8]) {
    let mut message_size = message.len();
    let mut msg = message;

    // Avoid undefined NULL pointer increments with empty messages
    if message_size == 0 {
        return;
    }

    // Align ourselves with block boundaries
    let aligned = crate::int::gap(ctx.c_idx, 16).min(message_size);
    for &b in msg.iter().take(aligned) {
        ctx.c[ctx.c_idx] = b;
        ctx.c_idx += 1;
    }
    msg = &msg[aligned..];
    message_size -= aligned;

    // If block is complete, process it
    if ctx.c_idx == 16 {
        let c = ctx.c;
        poly_blocks(ctx, &c, 1, 1);
        ctx.c_idx = 0;
    }

    // Process the message block by block
    let nb_blocks = message_size >> 4;
    if nb_blocks > 0 {
        poly_blocks(ctx, msg, nb_blocks, 1);
        msg = &msg[nb_blocks * 16..];
        message_size &= 15;
    }

    // Remaining bytes (we never complete a block here)
    for &b in msg.iter().take(message_size) {
        ctx.c[ctx.c_idx] = b;
        ctx.c_idx += 1;
    }
}

pub fn crypto_poly1305_final(ctx: &mut Poly1305Ctx, mac: &mut [u8; 16]) {
    // Process the last block (if any)
    if ctx.c_idx != 0 {
        for b in &mut ctx.c[ctx.c_idx..16] {
            *b = 0;
        }
        ctx.c[ctx.c_idx] = 1;
        let c = ctx.c;
        poly_blocks(ctx, &c, 1, 0);
    }

    // Check if we should subtract 2^130-5 by performing the corresponding
    // carry propagation.
    let mut c: u64 = 5;
    for &h in ctx.h.iter().take(4) {
        c = c.wrapping_add(h as u64);
        c >>= 32;
    }
    c = c.wrapping_add(ctx.h[4] as u64);
    c = (c >> 2) * 5; // shift the carry back to the beginning
    // `c` now indicates how many times we should subtract 2^130-5 (0 or 1)

    for (i, (&h, &p)) in ctx.h.iter().zip(ctx.pad.iter()).enumerate().take(4) {
        c = c.wrapping_add(h as u64).wrapping_add(p as u64);
        mac[i * 4..i * 4 + 4].copy_from_slice(&(c as u32).to_le_bytes());
        c >>= 32;
    }

    crypto_wipe(&mut ctx.c);
    ctx.c_idx = 0;
    ctx.r = [0; 4];
    ctx.pad = [0; 4];
    ctx.h = [0; 5];
}

/// Direct (one-shot) Poly1305: `mac = Poly1305(key, message)`.
pub fn crypto_poly1305(mac: &mut [u8; 16], message: &[u8], key: &[u8; 32]) {
    let mut ctx = Poly1305Ctx {
        c: [0; 16],
        c_idx: 0,
        r: [0; 4],
        pad: [0; 4],
        h: [0; 5],
    };
    crypto_poly1305_init(&mut ctx, key);
    crypto_poly1305_update(&mut ctx, message);
    crypto_poly1305_final(&mut ctx, mac);
}
