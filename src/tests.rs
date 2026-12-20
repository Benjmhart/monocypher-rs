//! Unit tests for the library (the differential and official-vector tests live
//! under `tests/`).

use crate::wipe::crypto_wipe;
use crate::{crypto_chacha20_djb, crypto_verify16, crypto_verify32, crypto_verify64};

#[test]
fn crypto_wipe_zeroes_memory() {
    let mut buf = [0xabu8; 64];
    crypto_wipe(&mut buf);
    assert_eq!(buf, [0u8; 64], "crypto_wipe did not erase every byte");
    // Partial wipe.
    let mut buf2 = [0xcd; 64];
    crypto_wipe(&mut buf2[16..32]);
    assert_eq!(&buf2[..16], &[0xcd; 16][..], "wiped before the range");
    assert_eq!(&buf2[16..32], &[0u8; 16][..], "partial wipe failed");
    assert_eq!(&buf2[32..], &[0xcd; 32][..], "wiped after the range");
}

#[test]
fn verify_known_answers() {
    let a = [0u8; 16];
    let b = [0u8; 16];
    assert_eq!(crypto_verify16(&a, &b), 0);
    let mut c = [0u8; 16];
    c[15] = 1;
    assert_eq!(crypto_verify16(&a, &c), -1);

    let a32 = [0u8; 32];
    let mut b32 = [0u8; 32];
    b32[0] = 1;
    assert_eq!(crypto_verify32(&a32, &a32), 0);
    assert_eq!(crypto_verify32(&a32, &b32), -1);

    let a64 = [0u8; 64];
    let mut b64 = [0u8; 64];
    b64[63] = 1;
    assert_eq!(crypto_verify64(&a64, &a64), 0);
    assert_eq!(crypto_verify64(&a64, &b64), -1);
}

#[test]
fn chacha20_djb_known_answer() {
    // RFC 8439 section 2.3.1 block-function test vector (counter 0).
    let key = [0u8; 32];
    let nonce = [0u8; 8];
    let mut out = [0u8; 64];
    crypto_chacha20_djb(&mut out, None, 64, &key, &nonce, 0);
    let expected = hex_bytes(
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
         da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
    );
    assert_eq!(out, expected, "chacha20_djb block mismatch");
}

fn hex_bytes(s: &str) -> [u8; 64] {
    let v: Vec<u8> = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}
