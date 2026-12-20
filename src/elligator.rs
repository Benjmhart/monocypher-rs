//! Elligator 2: `crypto_elligator_map`, `crypto_elligator_rev`,
//! `crypto_elligator_key_pair`.
//!
//! Direct port of `src/monocypher.c` ("Elligator 2" section).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * `crypto_elligator_map` is a straight-line sequence of field operations:
//!     no branch, no early return, no secret-dependent loop or table index.
//!   * `crypto_elligator_rev` branches only on `is_square` (whether the input
//!     point is representable), which is public information about the input
//!     point, not about any secret. The tweak handling is constant time.
//!   * No secret-dependent division or modulo.
//!   * Intermediate field elements are wiped after use
//!     (see [PORTING.md] "Wipes").

use crate::chacha20::crypto_chacha20_djb;
use crate::fe::{fe_add, fe_ccopy, fe_frombytes, fe_frombytes_mask, fe_isodd,
    fe_mul, fe_mul_small, fe_neg, fe_sq, fe_sub, fe_tobytes, A, A2, FE_ONE,
    UFACTOR};
use crate::x25519::crypto_x25519_dirty_fast;
use zeroize::Zeroize;

/// `crypto_elligator_map(curve[32], hidden[32])`.
pub fn crypto_elligator_map(curve: &mut [u8; 32], hidden: &[u8; 32]) {
    let mut r = fe_frombytes_mask(hidden, 2); // r is encoded in 254 bits
    r = fe_sq(r);
    let mut t1 = fe_add(r, r);
    let mut u = fe_add(t1, FE_ONE); // u = 2r + 1
    let mut t2 = fe_sq(u);
    let mut t3 = fe_mul(A2, t1);
    t3 = fe_sub(t3, t2);
    t3 = fe_mul(t3, A);
    t1 = fe_mul(t2, u);
    t1 = fe_mul(t3, t1);
    let (isr, is_square) = crate::fe::invsqrt(&t1);
    u = fe_mul(r, UFACTOR);
    fe_ccopy(&mut u, FE_ONE, is_square);
    t1 = fe_sq(isr);
    u = fe_mul(u, A);
    u = fe_mul(u, t3);
    u = fe_mul(u, t2);
    u = fe_mul(u, t1);
    u = fe_neg(u);
    curve.copy_from_slice(&fe_tobytes(&u));
    r.zeroize();
    u.zeroize();
    t1.zeroize();
    t2.zeroize();
    t3.zeroize();
}

/// `crypto_elligator_rev(hidden[32], public_key[32], tweak) -> i32`
/// Returns 0 on success, -1 if the point is not representable.
pub fn crypto_elligator_rev(hidden: &mut [u8; 32],
                            public_key: &[u8; 32],
                            tweak: u8) -> i32 {
    let mut t1 = fe_frombytes(public_key); // t1 = u
    let mut t2 = fe_add(t1, A);            // t2 = u + A
    let mut t3 = fe_mul(t1, t2);
    t3 = fe_mul_small(t3, -2);
    let (isr, is_square) = crate::fe::invsqrt(&t3);
    if is_square != 0 {
        fe_ccopy(&mut t1, t2, (tweak & 1) as i32);
        t3 = fe_mul(t1, isr);
        t1 = fe_mul_small(t3, 2);
        t2 = fe_neg(t3);
        fe_ccopy(&mut t3, t2, fe_isodd(&t1) as i32);
        hidden.copy_from_slice(&fe_tobytes(&t3));
        hidden[31] |= tweak & 0xc0;
    }
    t1.zeroize();
    t2.zeroize();
    t3.zeroize();
    is_square - 1
}

/// `crypto_elligator_key_pair(hidden[32], secret_key[32], seed[32])`.
pub fn crypto_elligator_key_pair(hidden: &mut [u8; 32],
                                 secret_key: &mut [u8; 32],
                                 seed: &mut [u8; 32]) {
    let mut pk = [0u8; 32];
    let mut buf = [0u8; 64];
    buf[32..64].copy_from_slice(seed);
    seed.zeroize();
    loop {
        // Copy the key out before overwriting `buf` with the keystream.
        let key: [u8; 32] = buf[32..64].try_into().unwrap();
        crypto_chacha20_djb(&mut buf, None, 64, &key, &[0u8; 8], 0);
        let sk: [u8; 32] = buf[..32].try_into().unwrap();
        crypto_x25519_dirty_fast(&mut pk, &sk);
        let tweak = buf[32];
        if crypto_elligator_rev((&mut buf[32..64]).try_into().unwrap(), &pk, tweak) == 0 {
            break;
        }
    }
    hidden.copy_from_slice(&buf[32..64]);
    secret_key.copy_from_slice(&buf[..32]);
    buf.zeroize();
    pk.zeroize();
}
