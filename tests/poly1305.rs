#![forbid(unsafe_code)]

mod common;
use common::{compare, hex, parse_vectors, u32_hex, unhex, vector_path, LENGTHS, Rng};
use monocypher_rs::{
    crypto_poly1305, crypto_poly1305_final, crypto_poly1305_init, crypto_poly1305_update,
    Poly1305Ctx,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_poly1305" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let message = unhex(parts[2]);
            let mut mac = [0u8; 16];
            crypto_poly1305(&mut mac, &message, &key);
            hex(&mac)
        }
        "crypto_poly1305_inc" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let message = unhex(parts[2]);
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let mut ctx = Poly1305Ctx {
                c: [0; 16],
                c_idx: 0,
                r: [0; 4],
                pad: [0; 4],
                h: [0; 5],
            };
            crypto_poly1305_init(&mut ctx, &key);
            for piece in message.chunks(chunk.max(1)) {
                crypto_poly1305_update(&mut ctx, piece);
            }
            let mut mac = [0u8; 16];
            crypto_poly1305_final(&mut ctx, &mut mac);
            hex(&mac)
        }
        _ => panic!("bad op"),
    }
}

#[test]
fn upstream_poly1305_vectors() {
    let vectors = parse_vectors(&vector_path("poly1305"), 3);
    assert_eq!(vectors.len(), 16, "poly1305 vector count");
    for v in vectors {
        let key: [u8; 32] = v[0].as_slice().try_into().unwrap();
        let message = &v[1];
        let expected = &v[2];
        let mut mac = [0u8; 16];
        crypto_poly1305(&mut mac, message, &key);
        assert_eq!(&mac, expected.as_slice(), "poly1305 mismatch");
    }
}

#[test]
fn incremental_matches_direct() {
    let key: [u8; 32] = [0u8; 32];
    let msgs: &[&[u8]] = &[
        b"",
        b"a",
        b"abc",
        b"message digest",
        &[0u8; 64][..],
        &[1u8; 1000][..],
    ];
    for msg in msgs {
        let mut mac1 = [0u8; 16];
        crypto_poly1305(&mut mac1, msg, &key);
        for chunk in [1usize, 7, 16, 100] {
            let mut ctx = Poly1305Ctx {
                c: [0; 16],
                c_idx: 0,
                r: [0; 4],
                pad: [0; 4],
                h: [0; 5],
            };
            crypto_poly1305_init(&mut ctx, &key);
            for piece in msg.chunks(chunk) {
                crypto_poly1305_update(&mut ctx, piece);
            }
            let mut mac2 = [0u8; 16];
            crypto_poly1305_final(&mut ctx, &mut mac2);
            assert_eq!(mac1, mac2, "poly1305 incremental vs direct mismatch");
        }
    }
}

#[test]
fn differential_poly1305() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    let mut lengths: Vec<usize> = LENGTHS.to_vec();
    for _ in 0..128 {
        lengths.push((rng.next() as usize) % 1025);
    }
    for len in &lengths {
        for _ in 0..8 {
            let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
            let msg = rng.bytes(*len);
            let m = hex(&msg);
            inputs.push(format!("crypto_poly1305 {} {}", hex(&key), m));
            let chunk = 1 + (rng.next() as usize) % 32;
            inputs.push(format!(
                "crypto_poly1305_inc {} {} {}",
                hex(&key),
                m,
                u32_hex(chunk as u32)
            ));
        }
    }
    eprintln!("differential_poly1305: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
