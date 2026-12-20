//! Integer load/store and rotation helpers.
//!
//! Direct ports of the C helpers in `src/monocypher.c`. All operations are on
//! `u32`/`u64` with fixed shift amounts — no secret-dependent shifts, divisions
//! or modulo.

/// The smallest positive integer `y` such that `(x + y) % pow_2 == 0`, i.e. the
/// gap missing to align `x` to `pow_2`. `pow_2` must be a power of two.
/// Mirrors the C `gap`. Not secret-dependent.
///
/// The C computes `(-x) & (pow_2 - 1)` on an unsigned type, so `x == 0` must
/// wrap `!x + 1` back to 0 rather than overflow; use explicit wrapping ops.
#[inline]
pub fn gap(x: usize, pow_2: usize) -> usize {
    (!x).wrapping_add(1) & (pow_2 - 1)
}

#[inline]
pub fn load24_le(s: &[u8; 3]) -> u32 {
    u32::from(s[0]) | (u32::from(s[1]) << 8) | (u32::from(s[2]) << 16)
}

#[inline]
pub fn load32_le(s: &[u8; 4]) -> u32 {
    u32::from(s[0])
        | (u32::from(s[1]) << 8)
        | (u32::from(s[2]) << 16)
        | (u32::from(s[3]) << 24)
}

#[inline]
pub fn load64_le(s: &[u8; 8]) -> u64 {
    (load32_le(&s[0..4].try_into().unwrap()) as u64)
        | ((load32_le(&s[4..8].try_into().unwrap()) as u64) << 32)
}

#[inline]
pub fn store32_le(out: &mut [u8; 4], n: u32) {
    out[0] = n as u8;
    out[1] = (n >> 8) as u8;
    out[2] = (n >> 16) as u8;
    out[3] = (n >> 24) as u8;
}

pub fn load32_le_buf(dst: &mut [u32], src: &[u8], n: usize) {
    assert!(src.len() >= n * 4);
    assert!(dst.len() >= n);
    for i in 0..n {
        dst[i] = load32_le(src[i * 4..i * 4 + 4].try_into().unwrap());
    }
}

pub fn load64_le_buf(dst: &mut [u64], src: &[u8], n: usize) {
    assert!(src.len() >= n * 8);
    assert!(dst.len() >= n);
    for i in 0..n {
        dst[i] = load64_le(src[i * 8..i * 8 + 8].try_into().unwrap());
    }
}

pub fn store32_le_buf(dst: &mut [u8], src: &[u32], n: usize) {
    assert!(dst.len() >= n * 4);
    assert!(src.len() >= n);
    for i in 0..n {
        dst[i * 4..i * 4 + 4].copy_from_slice(&src[i].to_le_bytes());
    }
}

pub fn store64_le_buf(dst: &mut [u8], src: &[u64], n: usize) {
    assert!(dst.len() >= n * 8);
    assert!(src.len() >= n);
    for i in 0..n {
        dst[i * 8..i * 8 + 8].copy_from_slice(&src[i].to_le_bytes());
    }
}

#[inline]
pub fn rotr64(x: u64, n: u64) -> u64 {
    (x >> n) ^ (x << (64 - n))
}

#[inline]
pub fn rotl32(x: u32, n: u32) -> u32 {
    (x << n) ^ (x >> (32 - n))
}
