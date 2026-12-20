//! Field arithmetic modulo 2^255 - 19.
//!
//! Direct port of the SUPERCOP ref10 field arithmetic used by Monocypher
//! (`src/monocypher.c`, "Arithmetic modulo 2^255 - 19" section).
//!
//! Representation: a field element is an array of 10 `i64` limbs, in 26.25-bit
//! radix (limbs 0,2,4,6,8 < 1.1 * 2^25, limbs 1,3,5,7,9 < 1.1 * 2^24 after
//! carry propagation).
//!
//! The C code relies on `i32` wraparound and on GCC's arithmetic right shift
//! for negative values. Here we use `i64` throughout, which cannot overflow
//! for any value the algorithms produce, and Rust's arithmetic right shift
//! (rounding toward negative infinity) matches the C shifts exactly. Every
//! operation is a fixed sequence of additions, multiplications, shifts and
//! masks on the limbs — no branch, no early return, no secret-dependent loop,
//! no secret-dependent table index, and no secret-dependent division or
//! modulo. The only data-dependent flow is the carry chain in `fe_carry`, but
//! that chain is value-dependent, not control-dependent: every step executes
//! unconditionally.
//!
//! Operations return owned field elements (`[i64; 10]` is `Copy`), so there is
//! never an aliasing problem between inputs and outputs.

use crate::int::{load24_le, load32_le};
use crate::verify::crypto_verify32;
use zeroize::Zeroize;

/// A field element: 10 `i64` limbs.
pub(crate) type Fe = [i64; 10];

// Field constants (all values fit in i32; stored as i64 limbs).
pub(crate) const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
pub(crate) const SQRTM1: Fe = [
    -32595792, -7943725, 9377950, 3500415, 12389472, -272473, -25146209, -2005654, 326686, 11406482,
];
pub(crate) const D: Fe = [
    -10913610, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719, -18696448,
    -12055116,
];
pub(crate) const D2: Fe = [
    -21827239, -5839606, -30745221, 13898782, 229458, 15978800, -12551817, -6495438, 29715968,
    9444199,
];
pub(crate) const LOP_X: Fe = [
    21352778, 5345713, 4660180, -8347857, 24143090, 14568123, 30185756, -12247770, -33528939,
    8345319,
];
pub(crate) const LOP_Y: Fe = [
    -6952922, -1265500, 6862341, -7057498, -4037696, -5447722, 31680899, -15325402, -19365852,
    1569102,
];
pub(crate) const UFACTOR: Fe = [
    -1917299, 15887451, -18755900, -7000830, -24778944, 544946, -16816446, 4011309, -653372,
    10741468,
];
pub(crate) const A2: Fe = [12721188, 3529, 0, 0, 0, 0, 0, 0, 0, 0];
pub(crate) const A: Fe = [486662, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const C26: i64 = 1 << 26;
const C25: i64 = 1 << 25;
const C24: i64 = 1 << 24;

/// Signed carry propagation (the C `FE_CARRY` macro).
///
/// Normalises `t`, establishing the field-element preconditions. Every step
/// runs unconditionally; the carry value is data-dependent but the control
/// flow is not.
#[inline]
fn fe_carry(mut t: Fe) -> Fe {
    let mut c: i64;
    c = (t[0] + C25) >> 26;
    t[0] -= c * C26;
    t[1] += c;
    c = (t[4] + C25) >> 26;
    t[4] -= c * C26;
    t[5] += c;
    c = (t[1] + C24) >> 25;
    t[1] -= c * C25;
    t[2] += c;
    c = (t[5] + C24) >> 25;
    t[5] -= c * C25;
    t[6] += c;
    c = (t[2] + C25) >> 26;
    t[2] -= c * C26;
    t[3] += c;
    c = (t[6] + C25) >> 26;
    t[6] -= c * C26;
    t[7] += c;
    c = (t[3] + C24) >> 25;
    t[3] -= c * C25;
    t[4] += c;
    c = (t[7] + C24) >> 25;
    t[7] -= c * C25;
    t[8] += c;
    c = (t[4] + C25) >> 26;
    t[4] -= c * C26;
    t[5] += c;
    c = (t[8] + C25) >> 26;
    t[8] -= c * C26;
    t[9] += c;
    c = (t[9] + C24) >> 25;
    t[9] -= c * C25;
    t[0] += c * 19;
    c = (t[0] + C25) >> 26;
    t[0] -= c * C26;
    t[1] += c;
    t
}

#[inline]
pub(crate) fn fe_0() -> Fe {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[inline]
pub(crate) fn fe_1() -> Fe {
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[inline]
pub(crate) fn fe_neg(f: Fe) -> Fe {
    [
        -f[0], -f[1], -f[2], -f[3], -f[4], -f[5], -f[6], -f[7], -f[8], -f[9],
    ]
}

#[inline]
pub(crate) fn fe_add(f: Fe, g: Fe) -> Fe {
    [
        f[0] + g[0],
        f[1] + g[1],
        f[2] + g[2],
        f[3] + g[3],
        f[4] + g[4],
        f[5] + g[5],
        f[6] + g[6],
        f[7] + g[7],
        f[8] + g[8],
        f[9] + g[9],
    ]
}

#[inline]
pub(crate) fn fe_sub(f: Fe, g: Fe) -> Fe {
    [
        f[0] - g[0],
        f[1] - g[1],
        f[2] - g[2],
        f[3] - g[3],
        f[4] - g[4],
        f[5] - g[5],
        f[6] - g[6],
        f[7] - g[7],
        f[8] - g[8],
        f[9] - g[9],
    ]
}

/// Constant-time conditional swap: if `b` is 1, swap `f` and `g`; otherwise
/// leave them untouched. `f` and `g` must be distinct variables. No branch on
/// `b`.
#[inline]
pub(crate) fn fe_cswap(f: &mut Fe, g: &mut Fe, b: i32) {
    let mask = -(b as i64); // -1 if b == 1, 0 if b == 0
    macro_rules! swap {
        ($i:expr) => {
            let x = (f[$i] ^ g[$i]) & mask;
            f[$i] ^= x;
            g[$i] ^= x;
        };
    }
    swap!(0);
    swap!(1);
    swap!(2);
    swap!(3);
    swap!(4);
    swap!(5);
    swap!(6);
    swap!(7);
    swap!(8);
    swap!(9);
}

/// Constant-time conditional copy: if `b` is 1, copy `g` into `f`; otherwise
/// leave `f` untouched. No branch on `b`.
#[inline]
pub(crate) fn fe_ccopy(f: &mut Fe, g: Fe, b: i32) {
    let mask = -(b as i64);
    macro_rules! ccopy {
        ($i:expr) => {
            let x = (f[$i] ^ g[$i]) & mask;
            f[$i] ^= x;
        };
    }
    ccopy!(0);
    ccopy!(1);
    ccopy!(2);
    ccopy!(3);
    ccopy!(4);
    ccopy!(5);
    ccopy!(6);
    ccopy!(7);
    ccopy!(8);
    ccopy!(9);
}

/// Decode a field element from a 32-byte little-endian buffer, ignoring the
/// top `nb_mask` bits of the last byte (1 for regular decoding, 2 for
/// Elligator's positive representatives).
pub(crate) fn fe_frombytes_mask(s: &[u8; 32], nb_mask: u32) -> Fe {
    let mask = (0xffffffu64 >> nb_mask) as i64;
    let mut t = [0i64; 10];
    t[0] = load32_le(&s[0..4].try_into().unwrap()) as i64;
    t[1] = (load24_le(&s[4..7].try_into().unwrap()) as i64) << 6;
    t[2] = (load24_le(&s[7..10].try_into().unwrap()) as i64) << 5;
    t[3] = (load24_le(&s[10..13].try_into().unwrap()) as i64) << 3;
    t[4] = (load24_le(&s[13..16].try_into().unwrap()) as i64) << 2;
    t[5] = load32_le(&s[16..20].try_into().unwrap()) as i64;
    t[6] = (load24_le(&s[20..23].try_into().unwrap()) as i64) << 7;
    t[7] = (load24_le(&s[23..26].try_into().unwrap()) as i64) << 5;
    t[8] = (load24_le(&s[26..29].try_into().unwrap()) as i64) << 4;
    t[9] = ((load24_le(&s[29..32].try_into().unwrap()) as i64) & mask) << 2;
    fe_carry(t)
}

/// Decode a field element from a 32-byte little-endian buffer (ignores the
/// top bit, as is traditional).
pub(crate) fn fe_frombytes(s: &[u8; 32]) -> Fe {
    fe_frombytes_mask(s, 1)
}

/// Encode a field element to 32 little-endian bytes, fully reduced.
pub(crate) fn fe_tobytes(f: &Fe) -> [u8; 32] {
    let mut t = *f;
    let mut q: i64 = (19 * t[9] + C24) >> 25;
    for i in 0..5 {
        q += t[2 * i];
        q >>= 26; // q = 0 or -1
        q += t[2 * i + 1];
        q >>= 25; // q = 0 or -1
    }
    q *= 19; // shift carry back to the beginning
    for i in 0..5 {
        t[2 * i] += q;
        q = t[2 * i] >> 26;
        t[2 * i] -= q * C26;
        t[2 * i + 1] += q;
        q = t[2 * i + 1] >> 25;
        t[2 * i + 1] -= q * C25;
    }
    // `f` is now fully reduced; `q` is the excess bit (sign).
    // Write each 32-bit word directly into `s` (little endian), avoiding any
    // slice-to-array conversion that could copy instead of write through.
    let mut s = [0u8; 32];
    let w0 = (t[0] | (t[1] << 26)) as u32;
    let w1 = ((t[1] >> 6) | (t[2] << 19)) as u32;
    let w2 = ((t[2] >> 13) | (t[3] << 13)) as u32;
    let w3 = ((t[3] >> 19) | (t[4] << 6)) as u32;
    let w4 = (t[5] | (t[6] << 25)) as u32;
    let w5 = ((t[6] >> 7) | (t[7] << 19)) as u32;
    let w6 = ((t[7] >> 13) | (t[8] << 12)) as u32;
    let w7 = ((t[8] >> 20) | (t[9] << 6)) as u32;
    s[0] = w0 as u8;
    s[1] = (w0 >> 8) as u8;
    s[2] = (w0 >> 16) as u8;
    s[3] = (w0 >> 24) as u8;
    s[4] = w1 as u8;
    s[5] = (w1 >> 8) as u8;
    s[6] = (w1 >> 16) as u8;
    s[7] = (w1 >> 24) as u8;
    s[8] = w2 as u8;
    s[9] = (w2 >> 8) as u8;
    s[10] = (w2 >> 16) as u8;
    s[11] = (w2 >> 24) as u8;
    s[12] = w3 as u8;
    s[13] = (w3 >> 8) as u8;
    s[14] = (w3 >> 16) as u8;
    s[15] = (w3 >> 24) as u8;
    s[16] = w4 as u8;
    s[17] = (w4 >> 8) as u8;
    s[18] = (w4 >> 16) as u8;
    s[19] = (w4 >> 24) as u8;
    s[20] = w5 as u8;
    s[21] = (w5 >> 8) as u8;
    s[22] = (w5 >> 16) as u8;
    s[23] = (w5 >> 24) as u8;
    s[24] = w6 as u8;
    s[25] = (w6 >> 8) as u8;
    s[26] = (w6 >> 16) as u8;
    s[27] = (w6 >> 24) as u8;
    s[28] = w7 as u8;
    s[29] = (w7 >> 8) as u8;
    s[30] = (w7 >> 16) as u8;
    s[31] = (w7 >> 24) as u8;
    s
}

/// `h = f * g` (small multiplier `g`, may be negative).
pub(crate) fn fe_mul_small(f: Fe, g: i32) -> Fe {
    let mut t = [0i64; 10];
    let g = g as i64;
    t[0] = f[0] * g;
    t[1] = f[1] * g;
    t[2] = f[2] * g;
    t[3] = f[3] * g;
    t[4] = f[4] * g;
    t[5] = f[5] * g;
    t[6] = f[6] * g;
    t[7] = f[7] * g;
    t[8] = f[8] * g;
    t[9] = f[9] * g;
    fe_carry(t)
}

/// `h = f * g`.
pub(crate) fn fe_mul(f: Fe, g: Fe) -> Fe {
    let f0 = f[0];
    let f1 = f[1];
    let f2 = f[2];
    let f3 = f[3];
    let f4 = f[4];
    let f5 = f[5];
    let f6 = f[6];
    let f7 = f[7];
    let f8 = f[8];
    let f9 = f[9];
    let g0 = g[0];
    let g1 = g[1];
    let g2 = g[2];
    let g3 = g[3];
    let g4 = g[4];
    let g5 = g[5];
    let g6 = g[6];
    let g7 = g[7];
    let g8 = g[8];
    let g9 = g[9];
    let f1_2 = f1 * 2;
    let f3_2 = f3 * 2;
    let f5_2 = f5 * 2;
    let f7_2 = f7 * 2;
    let f9_2 = f9 * 2;
    let g1_19 = g1 * 19;
    let g2_19 = g2 * 19;
    let g3_19 = g3 * 19;
    let g4_19 = g4 * 19;
    let g5_19 = g5 * 19;
    let g6_19 = g6 * 19;
    let g7_19 = g7 * 19;
    let g8_19 = g8 * 19;
    let g9_19 = g9 * 19;
    let mut t = [0i64; 10];
    t[0] = f0 * g0
        + f1_2 * g9_19
        + f2 * g8_19
        + f3_2 * g7_19
        + f4 * g6_19
        + f5_2 * g5_19
        + f6 * g4_19
        + f7_2 * g3_19
        + f8 * g2_19
        + f9_2 * g1_19;
    t[1] = f0 * g1
        + f1 * g0
        + f2 * g9_19
        + f3 * g8_19
        + f4 * g7_19
        + f5 * g6_19
        + f6 * g5_19
        + f7 * g4_19
        + f8 * g3_19
        + f9 * g2_19;
    t[2] = f0 * g2
        + f1_2 * g1
        + f2 * g0
        + f3_2 * g9_19
        + f4 * g8_19
        + f5_2 * g7_19
        + f6 * g6_19
        + f7_2 * g5_19
        + f8 * g4_19
        + f9_2 * g3_19;
    t[3] = f0 * g3
        + f1 * g2
        + f2 * g1
        + f3 * g0
        + f4 * g9_19
        + f5 * g8_19
        + f6 * g7_19
        + f7 * g6_19
        + f8 * g5_19
        + f9 * g4_19;
    t[4] = f0 * g4
        + f1_2 * g3
        + f2 * g2
        + f3_2 * g1
        + f4 * g0
        + f5_2 * g9_19
        + f6 * g8_19
        + f7_2 * g7_19
        + f8 * g6_19
        + f9_2 * g5_19;
    t[5] = f0 * g5
        + f1 * g4
        + f2 * g3
        + f3 * g2
        + f4 * g1
        + f5 * g0
        + f6 * g9_19
        + f7 * g8_19
        + f8 * g7_19
        + f9 * g6_19;
    t[6] = f0 * g6
        + f1_2 * g5
        + f2 * g4
        + f3_2 * g3
        + f4 * g2
        + f5_2 * g1
        + f6 * g0
        + f7_2 * g9_19
        + f8 * g8_19
        + f9_2 * g7_19;
    t[7] = f0 * g7
        + f1 * g6
        + f2 * g5
        + f3 * g4
        + f4 * g3
        + f5 * g2
        + f6 * g1
        + f7 * g0
        + f8 * g9_19
        + f9 * g8_19;
    t[8] = f0 * g8
        + f1_2 * g7
        + f2 * g6
        + f3_2 * g5
        + f4 * g4
        + f5_2 * g3
        + f6 * g2
        + f7_2 * g1
        + f8 * g0
        + f9_2 * g9_19;
    t[9] = f0 * g9
        + f1 * g8
        + f2 * g7
        + f3 * g6
        + f4 * g5
        + f5 * g4
        + f6 * g3
        + f7 * g2
        + f8 * g1
        + f9 * g0;
    fe_carry(t)
}

/// `h = f * f`.
pub(crate) fn fe_sq(f: Fe) -> Fe {
    let f0 = f[0];
    let f1 = f[1];
    let f2 = f[2];
    let f3 = f[3];
    let f4 = f[4];
    let f5 = f[5];
    let f6 = f[6];
    let f7 = f[7];
    let f8 = f[8];
    let f9 = f[9];
    let f0_2 = f0 * 2;
    let f1_2 = f1 * 2;
    let f2_2 = f2 * 2;
    let f3_2 = f3 * 2;
    let f4_2 = f4 * 2;
    let f5_2 = f5 * 2;
    let f6_2 = f6 * 2;
    let f7_2 = f7 * 2;
    let f5_38 = f5 * 38;
    let f6_19 = f6 * 19;
    let f7_38 = f7 * 38;
    let f8_19 = f8 * 19;
    let f9_38 = f9 * 38;
    let mut t = [0i64; 10];
    t[0] = f0 * f0 + f1_2 * f9_38 + f2_2 * f8_19 + f3_2 * f7_38 + f4_2 * f6_19 + f5 * f5_38;
    t[1] = f0_2 * f1 + f2 * f9_38 + f3_2 * f8_19 + f4 * f7_38 + f5_2 * f6_19;
    t[2] = f0_2 * f2 + f1_2 * f1 + f3_2 * f9_38 + f4_2 * f8_19 + f5_2 * f7_38 + f6 * f6_19;
    t[3] = f0_2 * f3 + f1_2 * f2 + f4 * f9_38 + f5_2 * f8_19 + f6 * f7_38;
    t[4] = f0_2 * f4 + f1_2 * f3_2 + f2 * f2 + f5_2 * f9_38 + f6_2 * f8_19 + f7 * f7_38;
    t[5] = f0_2 * f5 + f1_2 * f4 + f2_2 * f3 + f6 * f9_38 + f7_2 * f8_19;
    t[6] = f0_2 * f6 + f1_2 * f5_2 + f2_2 * f4 + f3_2 * f3 + f7_2 * f9_38 + f8 * f8_19;
    t[7] = f0_2 * f7 + f1_2 * f6 + f2_2 * f5 + f3_2 * f4 + f8 * f9_38;
    t[8] = f0_2 * f8 + f1_2 * f7_2 + f2_2 * f6 + f3_2 * f5_2 + f4 * f4 + f9 * f9_38;
    t[9] = f0_2 * f9 + f1_2 * f8 + f2_2 * f7 + f3_2 * f6 + f4 * f5_2;
    fe_carry(t)
}

/// Returns 1 if `f` is odd, 0 if even.
pub(crate) fn fe_isodd(f: &Fe) -> u8 {
    let mut s = fe_tobytes(f);
    let isodd = s[0] & 1;
    s.zeroize();
    isodd
}

/// Returns 1 if `f == g`, 0 otherwise. Constant time.
pub(crate) fn fe_isequal(f: &Fe, g: &Fe) -> i32 {
    let fs = fe_tobytes(f);
    let gs = fe_tobytes(g);
    let isdifferent = crypto_verify32(&fs, &gs);
    1 + isdifferent // equal ? 1 : 0
}

/// `isr = sqrt(1 / x)` if `x` is a non-zero square, `sqrt(sqrt(-1) / x)`
/// otherwise, `0` if `x` is zero. Returns `(isr, is_square)`.
pub(crate) fn invsqrt(x: &Fe) -> (Fe, i32) {
    let mut t0 = fe_sq(*x);
    let mut t1 = fe_sq(t0);
    t1 = fe_sq(t1);
    t1 = fe_mul(*x, t1);
    t0 = fe_mul(t0, t1);
    t0 = fe_sq(t0);
    t0 = fe_mul(t1, t0);
    t1 = fe_sq(t0);
    for _ in 1..5 {
        t1 = fe_sq(t1);
    }
    t0 = fe_mul(t1, t0);
    t1 = fe_sq(t0);
    for _ in 1..10 {
        t1 = fe_sq(t1);
    }
    t1 = fe_mul(t1, t0);
    let mut t2 = fe_sq(t1);
    for _ in 1..20 {
        t2 = fe_sq(t2);
    }
    t1 = fe_mul(t2, t1);
    t1 = fe_sq(t1);
    for _ in 1..10 {
        t1 = fe_sq(t1);
    }
    t0 = fe_mul(t1, t0);
    t1 = fe_sq(t0);
    for _ in 1..50 {
        t1 = fe_sq(t1);
    }
    t1 = fe_mul(t1, t0);
    t2 = fe_sq(t1);
    for _ in 1..100 {
        t2 = fe_sq(t2);
    }
    t1 = fe_mul(t2, t1);
    t1 = fe_sq(t1);
    for _ in 1..50 {
        t1 = fe_sq(t1);
    }
    t0 = fe_mul(t1, t0);
    t0 = fe_sq(t0);
    for _ in 1..2 {
        t0 = fe_sq(t0);
    }
    t0 = fe_mul(t0, *x);

    // quartic = x^((p-1)/4)
    let mut quartic = fe_sq(t0);
    quartic = fe_mul(quartic, *x);

    let mut check = fe_0();
    let z0 = fe_isequal(x, &check);
    check = fe_1();
    let p1 = fe_isequal(&quartic, &check);
    check = fe_neg(check);
    let m1 = fe_isequal(&quartic, &check);
    check = fe_neg(SQRTM1);
    let ms = fe_isequal(&quartic, &check);

    // if quartic == -1 or sqrt(-1): isr = t0 * sqrt(-1), else isr = t0
    let mut isr = fe_mul(t0, SQRTM1);
    fe_ccopy(&mut isr, t0, 1 - (m1 | ms));

    (isr, p1 | m1 | z0)
}

/// `out = 1 / x` (two extra squarings to remove the sign ambiguity of
/// `invsqrt`).
pub(crate) fn fe_invert(x: &Fe) -> Fe {
    let mut tmp = fe_sq(*x);
    let (inv, _is_square) = invsqrt(&tmp);
    tmp = fe_sq(inv);
    fe_mul(tmp, *x)
}
