#![forbid(unsafe_code)]

mod common;
use common::{Rng, compare, hex, parse_vectors, require_oracle, run_c, unhex, vector_path};
use monocypher_rs::{
    crypto_eddsa_to_x25519, crypto_x25519, crypto_x25519_dirty_fast, crypto_x25519_dirty_small,
    crypto_x25519_inverse, crypto_x25519_public_key, crypto_x25519_to_eddsa,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_x25519_public_key" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut pk = [0u8; 32];
            crypto_x25519_public_key(&mut pk, &sk);
            hex(&pk)
        }
        "crypto_x25519" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let pk: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let mut ss = [0u8; 32];
            crypto_x25519(&mut ss, &sk, &pk);
            hex(&ss)
        }
        "crypto_x25519_to_eddsa" => {
            let x: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut ed = [0u8; 32];
            crypto_x25519_to_eddsa(&mut ed, &x);
            hex(&ed)
        }
        "crypto_eddsa_to_x25519" => {
            let ed: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut x = [0u8; 32];
            crypto_eddsa_to_x25519(&mut x, &ed);
            hex(&x)
        }
        "crypto_x25519_inverse" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let cp: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let mut bs = [0u8; 32];
            crypto_x25519_inverse(&mut bs, &sk, &cp);
            hex(&bs)
        }
        "crypto_x25519_dirty_small" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut pk = [0u8; 32];
            crypto_x25519_dirty_small(&mut pk, &sk);
            hex(&pk)
        }
        "crypto_x25519_dirty_fast" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut pk = [0u8; 32];
            crypto_x25519_dirty_fast(&mut pk, &sk);
            hex(&pk)
        }
        _ => panic!("bad op"),
    }
}

#[test]
fn upstream_x25519_vectors() {
    let vectors = parse_vectors(&vector_path("x25519"), 3);
    assert_eq!(vectors.len(), 523, "x25519 vector count");
    for v in vectors {
        let sk: [u8; 32] = v[0].as_slice().try_into().unwrap();
        let pk: [u8; 32] = v[1].as_slice().try_into().unwrap();
        let expected = &v[2];
        let mut ss = [0u8; 32];
        // The vector public key is the peer's key, not the key derived from `sk`.
        crypto_x25519(&mut ss, &sk, &pk);
        assert_eq!(&ss, expected.as_slice(), "x25519 mismatch");
    }
}

#[test]
fn rfc7748_iterated_known_answer() {
    // RFC 7748 section 5.2: X25519(k, u) with k = u = 9, iterated 1000 times.
    let mut k = [
        9u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let mut u = k;
    let mut out = [0u8; 32];
    for _ in 0..1000 {
        crypto_x25519(&mut out, &k, &u);
        u = k;
        k = out;
    }
    assert_eq!(
        k,
        unhex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51").as_slice(),
        "RFC 7748 iterated X25519 mismatch"
    );
}

#[test]
fn dirty_matches_clean_when_lsb_clear() {
    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    for _ in 0..64 {
        let mut sk: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        sk[0] &= 0xf8;
        let mut pk = [0u8; 32];
        let mut dirty_small = [0u8; 32];
        let mut dirty_fast = [0u8; 32];
        crypto_x25519_public_key(&mut pk, &sk);
        crypto_x25519_dirty_small(&mut dirty_small, &sk);
        crypto_x25519_dirty_fast(&mut dirty_fast, &sk);
        assert_eq!(dirty_small, pk, "dirty_small != clean");
        assert_eq!(dirty_fast, pk, "dirty_fast != clean");
        assert_eq!(dirty_small, dirty_fast, "dirty_small != dirty_fast");
    }
}

#[test]
fn differential_x25519() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    for _ in 0..1500 {
        let sk: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let pk: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let cp: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        inputs.push(format!("crypto_x25519 {} {}", hex(&sk), hex(&pk)));
        inputs.push(format!("crypto_x25519_public_key {}", hex(&sk)));
        inputs.push(format!("crypto_x25519_inverse {} {}", hex(&sk), hex(&cp)));
        inputs.push(format!("crypto_x25519_dirty_small {}", hex(&sk)));
        inputs.push(format!("crypto_x25519_dirty_fast {}", hex(&sk)));
        inputs.push(format!("crypto_x25519_to_eddsa {}", hex(&pk)));
        inputs.push(format!("crypto_eddsa_to_x25519 {}", hex(&pk)));
    }
    eprintln!("differential_x25519: {} cases", inputs.len());
    compare(&inputs, run_rust);
}

#[test]
fn dirty_fast_cofactor_wraps_byte_add() {
    // C computes `secret_key[0] + 2` in `int` arithmetic and truncates the
    // result to `u8` on entry to `select_lop`, so 254 -> 0 and 255 -> 1.  The
    // Rust port must match that wrapping instead of overflowing in debug.
    let Some(_) = require_oracle() else {
        return;
    };
    for first in [0u8, 253, 254, 255] {
        let mut sk = [0u8; 32];
        sk[0] = first;
        for (i, b) in sk.iter_mut().enumerate().skip(1) {
            *b = i as u8;
        }
        let mut pk = [0u8; 32];
        crypto_x25519_dirty_fast(&mut pk, &sk);
        let c = run_c(&[format!("crypto_x25519_dirty_fast {}", hex(&sk))]);
        assert_eq!(
            hex(&pk),
            c[0],
            "dirty_fast mismatch for secret_key[0]={first}"
        );
    }
}
