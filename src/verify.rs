// Constant-time comparisons: `crypto_verify16/32/64`.
//
// Porting note (see [PORTING.md]): the C implementation XORs the inputs word
// by word, ORs the differences, then tests for zero with pure arithmetic
// (`neq0`). Here we use `subtle::ConstantTimeEq` instead, which performs the
// same comparison in constant time and justifies the `subtle` dependency.
//
// Constant-time properties:
//   * No branch, no early return, no loop that depends on the data.
//   * No table index that depends on a secret.
//   * No `==` on secret bytes: comparison is `subtle::ConstantTimeEq`, which
//     is implemented with constant-time arithmetic, never a byte-by-byte `==`.
//   * No secret-dependent division or modulo.

use subtle::ConstantTimeEq;

/// Return 0 if `a` and `b` are equal, -1 otherwise. Constant time.
pub fn crypto_verify16(a: &[u8; 16], b: &[u8; 16]) -> i32 {
    ct_verify(a, b)
}

/// Return 0 if `a` and `b` are equal, -1 otherwise. Constant time.
pub fn crypto_verify32(a: &[u8; 32], b: &[u8; 32]) -> i32 {
    ct_verify(a, b)
}

/// Return 0 if `a` and `b` are equal, -1 otherwise. Constant time.
pub fn crypto_verify64(a: &[u8; 64], b: &[u8; 64]) -> i32 {
    ct_verify(a, b)
}

/// Constant-time equality mapped to the C convention: `0` if equal, `-1`
/// otherwise. No branch on the result: `ct_eq` returns a `Choice` (constant
/// time), and `unwrap_u8()` / arithmetic are data-independent.
fn ct_verify<const N: usize>(a: &[u8; N], b: &[u8; N]) -> i32 {
    let is_equal: i32 = i32::from(a.ct_eq(b).unwrap_u8()); // 1 if equal, 0 otherwise
    is_equal - 1 // equal ? 0 : -1
}
