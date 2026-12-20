//! X25519 key exchange and the Arithmetic modulo L helpers.
//!
//! The field arithmetic is a direct port of SUPERCOP's ref10 implementation
//! (see `fe.rs`); the Montgomery ladder and the mod-L reduction are ported
//! from `src/monocypher.c` ("X-25519" and "Arithmetic modulo L" sections).
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * `scalarmult` is the Montgomery ladder: a fixed number of ladder steps
//!     (one per bit), each with a constant-time conditional swap
//!     (`fe_cswap`). No branch, no early return, no secret-dependent loop count
//!     and no secret-dependent table index.
//!   * `crypto_x25519` clamps the secret scalar (`crypto_eddsa_trim_scalar`)
//!     before the ladder, matching the C.
//!   * `remove_l` / `is_above_l` / `mod_l` perform the mod-L reduction with
//!     constant-time conditional subtraction (`mask = ~carry + 1`), no secret
//!     branches.
//!   * No secret-dependent division or modulo.
//!   * All field elements, ladder coordinates and Montgomery temporaries are
//!     wiped after use (see [PORTING.md] "Wipes").

use crate::eddsa::{ge_madd, ge_scalarmult_base_point};
use crate::fe::{
    Fe, fe_add, fe_ccopy, fe_cswap, fe_0, fe_frombytes, fe_invert, fe_mul,
    fe_mul_small, fe_neg, fe_sq, fe_sub, fe_tobytes, fe_1, FE_ONE, LOP_X,
    LOP_Y, SQRTM1, D2,
};
use crate::int::{load32_le, load32_le_buf, store32_le_buf};
use zeroize::Zeroize;

// Curve25519 order L, as 8 little-endian u32 limbs.
const L: [u32; 8] = [
    0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de,
    0x00000000, 0x00000000, 0x00000000, 0x10000000,
];

// L - 2, as 32 bytes (little endian).
const LM2: [u8; 32] = [
    0xeb, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

// 1 in Montgomery form (mod L).
const M_INV_START: [u32; 8] = [
    0x8d98951d, 0xd6ec3174, 0x737dcf70, 0xc6ef5bf4,
    0xfffffffe, 0xffffffff, 0xffffffff, 0x0fffffff,
];

// Montgomery reduction constant k = (r*(1/r) - 1) / L, mod L.
const REDC_K: [u32; 8] = [
    0x12547e1b, 0xd2b51da3, 0xfdba84ff, 0xb1a206f2,
    0xffa36bea, 0x14e75438, 0x6fe91836, 0x9db6c6f2,
];

// Barrett reduction constant r[9] for mod L.
const MOD_L_R: [u32; 9] = [
    0x0a2c131b, 0xed9ce5a3, 0x086329a7, 0x2106215d,
    0xffffffeb, 0xffffffff, 0xffffffff, 0xffffffff, 0x0000000f,
];

/// `p = a * b + p` (schoolbook multiplication, 8 x 8 -> 16 limbs).
fn multiply(p: &mut [u32; 16], a: &[u32; 8], b: &[u32; 8]) {
    for i in 0..8 {
        let mut carry: u64 = 0;
        for j in 0..8 {
            carry = carry
                .wrapping_add(p[i + j] as u64)
                .wrapping_add(a[i] as u64 * b[j] as u64);
            p[i + j] = carry as u32;
            carry >>= 32;
        }
        p[i + 8] = carry as u32;
    }
}

/// `carry` is 0 or 1: whether `x >= L` (using L's two's-complement encoding).
pub(crate) fn is_above_l(x: &[u32; 8]) -> i32 {
    let mut carry: u64 = 1;
    for i in 0..8 {
        carry = carry
            .wrapping_add(x[i] as u64)
            .wrapping_add(!L[i] as u64);
        carry >>= 32;
    }
    carry as i32 // 0 or 1
}

/// Conditionally subtract L: `r = x` if `x < L`, `r = x - L` if
/// `L <= x < 2L`. Constant time.
fn remove_l(r: &mut [u32; 8], x: &[u32; 8]) {
    let mut carry: u64 = is_above_l(x) as u64;
    let mask: u32 = (!(carry as u32)).wrapping_add(1); // 0 or 0xffff_ffff
    for i in 0..8 {
        carry = carry
            .wrapping_add(x[i] as u64)
            .wrapping_add((!L[i] & mask) as u64);
        r[i] = carry as u32;
        carry >>= 32;
    }
}

/// `crypto_eddsa_reduce(reduced[32], expanded[64])`: reduce modulo L.
pub fn crypto_eddsa_reduce(reduced: &mut [u8], expanded: &[u8]) {
    let reduced: &mut [u8; 32] = reduced.try_into().unwrap();
    let expanded: &[u8; 64] = expanded.try_into().unwrap();
    let mut x = [0u32; 16];
    load32_le_buf(&mut x, expanded, 16);
    mod_l(reduced, &x);
    x.zeroize();
}

/// `crypto_eddsa_mul_add(r[32], a[32], b[32], c[32])`: `r = a*b + c mod L`.
pub fn crypto_eddsa_mul_add(r: &mut [u8], a: &[u8], b: &[u8], c: &[u8]) {
    let r: &mut [u8; 32] = r.try_into().unwrap();
    let a: &[u8; 32] = a.try_into().unwrap();
    let b: &[u8; 32] = b.try_into().unwrap();
    let c: &[u8; 32] = c.try_into().unwrap();
    let mut a_limbs = [0u32; 8];
    let mut b_limbs = [0u32; 8];
    let mut p = [0u32; 16];
    load32_le_buf(&mut a_limbs, a, 8);
    load32_le_buf(&mut b_limbs, b, 8);
    load32_le_buf(&mut p, c, 8);
    for v in &mut p[8..16] {
        *v = 0;
    }
    multiply(&mut p, &a_limbs, &b_limbs);
    mod_l(r, &p);
    a_limbs.zeroize();
    b_limbs.zeroize();
    p.zeroize();
}

/// Full reduction modulo L (Barrett reduction). `x` must be < L * 2^256.
fn mod_l(reduced: &mut [u8; 32], x: &[u32; 16]) {
    // xr = x * r
    let mut xr = [0u32; 25];
    for i in 0..9 {
        let mut carry: u64 = 0;
        for j in 0..16 {
            carry = carry
                .wrapping_add(xr[i + j] as u64)
                .wrapping_add(MOD_L_R[i] as u64 * x[j] as u64);
            xr[i + j] = carry as u32;
            carry >>= 32;
        }
        xr[i + 16] = carry as u32;
    }
    // xr = floor(xr / 2^512) * L (only the first 256 bits matter)
    for v in &mut xr[..8] {
        *v = 0;
    }
    for i in 0..8 {
        let mut carry: u64 = 0;
        for j in 0..(8 - i) {
            carry = carry
                .wrapping_add(xr[i + j] as u64)
                .wrapping_add(xr[i + 16] as u64 * L[j] as u64);
            xr[i + j] = carry as u32;
            carry >>= 32;
        }
    }
    // xr = x - xr
    let mut carry: u64 = 1;
    for i in 0..8 {
        carry = carry
            .wrapping_add(x[i] as u64)
            .wrapping_add(!xr[i] as u64);
        xr[i] = carry as u32;
        carry >>= 32;
    }
    // Final reduction modulo L (conditional subtraction).
    let x_val = &xr[0..8];
    let mut out = [0u32; 8];
    remove_l(&mut out, &x_val.try_into().unwrap());
    store32_le_buf(reduced, &out, 8);
    xr.zeroize();
}

/// Constant-time selection of a low-order point: `out = k` if bit 0 of
/// `cofactor`, `out = x` if bit 1, `out = -out` if bit 2 (applied in that
/// order, so later bits override earlier ones).
pub(crate) fn select_lop(out: &mut Fe, x: &Fe, k: &Fe, cofactor: u8) {
    *out = fe_0();
    fe_ccopy(out, *k, ((cofactor >> 1) & 1) as i32);
    fe_ccopy(out, *x, (cofactor & 1) as i32);
    let tmp = fe_neg(*out);
    fe_ccopy(out, tmp, ((cofactor >> 2) & 1) as i32);
}

/// Montgomery reduction: `u = (t / 2^256) mod L`.
fn redc(u: &mut [u32; 8], x: &[u32; 16]) {
    let mut s = [0u32; 8];
    for i in 0..8 {
        let mut carry: u64 = 0;
        for j in 0..(8 - i) {
            carry = carry
                .wrapping_add(s[i + j] as u64)
                .wrapping_add(x[i] as u64 * REDC_K[j] as u64);
            s[i + j] = carry as u32;
            carry >>= 32;
        }
    }
    let mut t = [0u32; 16];
    multiply(&mut t, &s, &L); // t = s * L
    let mut carry: u64 = 0;
    for i in 0..16 {
        carry = carry.wrapping_add(t[i] as u64).wrapping_add(x[i] as u64);
        t[i] = carry as u32;
        carry >>= 32;
    }
    // u = (t / 2^256) mod L; t / 2^256 is always below 2*L
    remove_l(u, &t[8..16].try_into().unwrap());
    s.zeroize();
    t.zeroize();
}

/// Clamp a scalar for scalar multiplication: clear bits 0,1,2 of byte 0,
/// clear bit 7 of byte 31, set bit 6 of byte 31.
pub fn crypto_eddsa_trim_scalar(out: &mut [u8], input: &[u8]) {
    let out: &mut [u8; 32] = out.try_into().unwrap();
    let input: &[u8; 32] = input.try_into().unwrap();
    out.copy_from_slice(input);
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
}

/// Get bit `i` of scalar `s` (0 if `i < 0`).
pub(crate) fn scalar_bit(s: &[u8], i: i32) -> i32 {
    if i < 0 {
        return 0;
    }
    ((s[(i >> 3) as usize] >> (i & 7)) & 1) as i32
}

/// Montgomery ladder scalar multiplication: `q = scalar * p` over `nb_bits`
/// bits. Constant time.
pub(crate) fn scalarmult(q: &mut [u8; 32], scalar: &[u8; 32], p: &[u8; 32],
                         nb_bits: i32) {
    let mut x1 = fe_frombytes(p);

    let mut x2 = fe_1();
    let mut z2 = fe_0();
    let mut x3 = x1;
    let mut z3 = fe_1();
    let mut t0 = fe_0();
    let mut t1 = fe_0();

    let mut swap: i32 = 0;
    let mut pos = nb_bits - 1;
    while pos >= 0 {
        let b = scalar_bit(scalar, pos);
        swap ^= b;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = b; // anticipates one last swap after the loop

        // Montgomery ladder step: (P2, P3) -> (2*P2, P2+P3).
        // Values are reassigned in the exact order of the C code so that
        // each read uses the most recently written value.
        let nt0 = fe_sub(x3, z3);
        let nt1 = fe_sub(x2, z2);
        x2 = fe_add(x2, z2);
        z2 = fe_add(x3, z3);
        z3 = fe_mul(nt0, x2);
        z2 = fe_mul(z2, nt1);
        t0 = fe_sq(nt1);
        t1 = fe_sq(x2);
        x3 = fe_add(z3, z2);
        z2 = fe_sub(z3, z2);
        x2 = fe_mul(t1, t0);
        t1 = fe_sub(t1, t0);
        z2 = fe_sq(z2);
        z3 = fe_mul_small(t1, 121666);
        x3 = fe_sq(x3);
        t0 = fe_add(t0, z3);
        z3 = fe_mul(x1, z2);
        z2 = fe_mul(t1, t0);

        pos -= 1;
    }
    // last swap to compensate for the xor trick
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

    // normalise: x = X / Z
    z2 = fe_invert(&z2);
    x2 = fe_mul(x2, z2);
    q.copy_from_slice(&fe_tobytes(&x2));

    // Wipe the live ladder coordinates (all hold secret material).
    x1.zeroize();
    x2.zeroize();
    z2.zeroize();
    x3.zeroize();
    z3.zeroize();
    t0.zeroize();
    t1.zeroize();
}

/// `crypto_x25519(raw_shared_secret[32], your_secret_key[32],
/// their_public_key[32])`.
pub fn crypto_x25519(shared_secret: &mut [u8; 32],
                     your_secret_key: &[u8; 32],
                     their_public_key: &[u8; 32]) {
    let mut e = [0u8; 32];
    crypto_eddsa_trim_scalar(&mut e, your_secret_key);
    scalarmult(shared_secret, &e, their_public_key, 255);
    e.zeroize();
}

/// `crypto_x25519_public_key(public_key[32], secret_key[32])`.
pub fn crypto_x25519_public_key(public_key: &mut [u8; 32],
                                secret_key: &[u8; 32]) {
    static BASE_POINT: [u8; 32] = [9u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    crypto_x25519(public_key, secret_key, &BASE_POINT);
}

/// `crypto_x25519_to_eddsa(eddsa[32], x25519[32])`: `(u-1)/(u+1)` (y only,
/// x assumed positive).
pub fn crypto_x25519_to_eddsa(eddsa: &mut [u8; 32], x25519: &[u8; 32]) {
    let mut t2 = fe_frombytes(x25519);
    let mut t1 = fe_sub(t2, FE_ONE);
    t2 = fe_add(t2, FE_ONE);
    t2 = fe_invert(&t2);
    t1 = fe_mul(t1, t2);
    eddsa.copy_from_slice(&fe_tobytes(&t1));
    t1.zeroize();
    t2.zeroize();
}

/// `crypto_eddsa_to_x25519(x25519[32], eddsa[32])`: `(1+y)/(1-y)` (u only,
/// sign of x ignored).
pub fn crypto_eddsa_to_x25519(x25519: &mut [u8; 32], eddsa: &[u8; 32]) {
    let mut t2 = fe_frombytes(eddsa);
    let mut t1 = fe_add(FE_ONE, t2);
    t2 = fe_sub(FE_ONE, t2);
    t2 = fe_invert(&t2);
    t1 = fe_mul(t1, t2);
    x25519.copy_from_slice(&fe_tobytes(&t1));
    t1.zeroize();
    t2.zeroize();
}

/// `s + (x * L) % (8 * L)`: adds the cofactor. Guaranteed to fit in 256 bits
/// if `s` fits in 255 bits.
pub(crate) fn add_xl(s: &mut [u8; 32], x: u8) {
    let mod8: u64 = (x & 7) as u64;
    let mut carry: u64 = 0;
    for i in 0..8 {
        carry = carry
            .wrapping_add(load32_le(&s[4 * i..4 * i + 4].try_into().unwrap()) as u64)
            .wrapping_add(L[i] as u64 * mod8);
        s[4 * i..4 * i + 4].copy_from_slice(&(carry as u32).to_le_bytes());
        carry >>= 32;
    }
}

/// `crypto_x25519_dirty_small(pk[32], sk[32])`: "dirty" public key using the
/// small (base point of order 8*L) variant — leaks 3 bits of the secret key.
pub fn crypto_x25519_dirty_small(public_key: &mut [u8; 32],
                                 secret_key: &[u8; 32]) {
    static DIRTY_BASE_POINT: [u8; 32] = [
        0xd8, 0x86, 0x1a, 0xa2, 0x78, 0x7a, 0xd9, 0x26,
        0x8b, 0x74, 0x74, 0xb6, 0x82, 0xe3, 0xbe, 0xc3,
        0xce, 0x36, 0x9a, 0x1e, 0x5e, 0x31, 0x47, 0xa2,
        0x6d, 0x37, 0x7c, 0xfd, 0x20, 0xb5, 0xdf, 0x75,
    ];
    let mut scalar = [0u8; 32];
    crypto_eddsa_trim_scalar(&mut scalar, secret_key);
    add_xl(&mut scalar, secret_key[0]);
    scalarmult(public_key, &scalar, &DIRTY_BASE_POINT, 256);
    scalar.zeroize();
}

/// `crypto_x25519_dirty_fast(pk[32], sk[32])`: "dirty" public key using the
/// fast Edwards-space scalar multiplication plus a low-order point.
pub fn crypto_x25519_dirty_fast(public_key: &mut [u8; 32],
                                secret_key: &[u8; 32]) {
    let mut scalar = [0u8; 32];
    crypto_eddsa_trim_scalar(&mut scalar, secret_key);
    let mut pk = ge_scalarmult_base_point(&scalar);

    // Add the low-order point determined by the secret key's cofactor bits.
    let mut t1 = [0i64; 10];
    let mut t2 = [0i64; 10];
    select_lop(&mut t1, &LOP_X, &SQRTM1, secret_key[0]);
    // C computes `secret_key[0] + 2` in `int` arithmetic and then truncates
    // the result to `u8` when it is passed to `select_lop`, so the top two
    // values wrap: 254 -> 0 and 255 -> 1.
    select_lop(&mut t2, &LOP_Y, &FE_ONE, secret_key[0].wrapping_add(2));
    let low_order_point = [
        fe_add(t2, t1),
        fe_sub(t2, t1),
        fe_mul(fe_mul(t2, t1), D2),
    ];
    pk = ge_madd(pk, &low_order_point);

    // Convert to Montgomery u coordinate (we ignore the sign of x):
    // u = (Z + Y) / (Z - Y).
    let mut t1 = fe_add(pk[2], pk[1]);
    let mut t2 = fe_sub(pk[2], pk[1]);
    t2 = fe_invert(&t2);
    t1 = fe_mul(t1, t2);
    public_key.copy_from_slice(&fe_tobytes(&t1));

    scalar.zeroize();
    t1.zeroize();
    t2.zeroize();
}

/// `crypto_x25519_inverse(blind_salt[32], private_key[32], curve_point[32])`:
// OPRF-style inverse: `blind_salt = (private_key^-1 mod L, cofactor cleared)
// * curve_point` over 256 bits.
pub fn crypto_x25519_inverse(blind_salt: &mut [u8; 32],
                             private_key: &[u8; 32],
                             curve_point: &[u8; 32]) {
    // m_inv = 1 in Montgomery form
    let mut m_inv = [0u32; 8];
    m_inv.copy_from_slice(&M_INV_START);

    // scalar = trim_scalar(private_key), reduced mod L
    let mut scalar = [0u8; 32];
    crypto_eddsa_trim_scalar(&mut scalar, private_key);
    {
        let mut tmp = [0u32; 16];
        for v in &mut tmp[..8] {
            *v = 0;
        }
        load32_le_buf(&mut tmp[8..16], &scalar, 8);
        mod_l(&mut scalar, &tmp);
        tmp.zeroize();
    }
    // m_scl = scalar * 2^256 mod L (in Montgomery form)
    let mut m_scl = [0u32; 8];
    load32_le_buf(&mut m_scl, &scalar, 8);

    // compute the inverse by square-and-multiply over Lm2 = L - 2
    let mut product = [0u32; 16];
    let mut i = 252i32;
    while i >= 0 {
        product.fill(0);
        multiply(&mut product, &m_inv, &m_inv);
        redc(&mut m_inv, &product);
        if scalar_bit(&LM2, i) != 0 {
            product.fill(0);
            multiply(&mut product, &m_inv, &m_scl);
            redc(&mut m_inv, &product);
        }
        i -= 1;
    }
    // scalar = m_inv / 2^256 mod L  (the inverse of the scalar)
    {
        let mut product2 = [0u32; 16];
        product2[..8].copy_from_slice(&m_inv);
        for v in &mut product2[8..16] {
            *v = 0;
        }
        let mut inv = [0u32; 8];
        redc(&mut inv, &product2);
        product2.zeroize();
        store32_le_buf(&mut scalar, &inv, 8); // scalar = inverse
        inv.zeroize();
    }

    // clear the cofactor: scalar += scalar[0] * 3 * L  (mod 8*L).
    let cofactor = (scalar[0] as u32 * 3) as u8;
    add_xl(&mut scalar, cofactor);

    // 256-bit ladder (off-by-one errors are caught by random tests)
    scalarmult(blind_salt, &scalar, curve_point, 256);

    scalar.zeroize();
    m_scl.zeroize();
    m_inv.zeroize();
}
