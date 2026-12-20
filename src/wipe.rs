//! `crypto_wipe`: explicit secret wiping.
//!
//! Mirrors the C `crypto_wipe` (which writes through a `volatile` pointer so
//! the compiler cannot erase the wipe). Here `zeroize::Zeroize::zeroize` is
//! used, which performs volatile writes that survive optimizer removal.
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * The wipe itself touches every byte unconditionally; it never branches on
//!     secret data.
//!   * `size` is a caller-controlled length, not a secret.

use zeroize::Zeroize;

/// Erase `size` bytes of `secret`, unconditionally and in a way the optimizer
/// cannot remove. Constant time with respect to the contents of `secret`.
pub fn crypto_wipe(secret: &mut [u8]) {
    secret.zeroize();
}
