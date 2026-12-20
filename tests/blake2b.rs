#![forbid(unsafe_code)]

mod common;
use common::{LENGTHS, Rng, compare, hex, parse_vectors, u32_hex, unhex, vector_path};
use monocypher_rs::{
    Blake2bCtx, crypto_blake2b, crypto_blake2b_final, crypto_blake2b_init, crypto_blake2b_keyed,
    crypto_blake2b_keyed_init, crypto_blake2b_update,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_blake2b" => {
            let hash_size =
                u32::from_le_bytes(unhex(parts[1]).as_slice().try_into().unwrap()) as usize;
            let message = unhex(parts[2]);
            let mut out = vec![0u8; hash_size];
            crypto_blake2b(&mut out, hash_size, &message);
            hex(&out)
        }
        "crypto_blake2b_keyed" => {
            let hash_size =
                u32::from_le_bytes(unhex(parts[1]).as_slice().try_into().unwrap()) as usize;
            let key = unhex(parts[2]);
            let message = unhex(parts[3]);
            let mut out = vec![0u8; hash_size];
            crypto_blake2b_keyed(&mut out, hash_size, &key, key.len(), &message);
            hex(&out)
        }
        "crypto_blake2b_inc" => {
            let hash_size =
                u32::from_le_bytes(unhex(parts[1]).as_slice().try_into().unwrap()) as usize;
            let key = unhex(parts[2]);
            let message = unhex(parts[3]);
            let chunk = u32::from_le_bytes(unhex(parts[4]).as_slice().try_into().unwrap()) as usize;
            let mut ctx = Blake2bCtx {
                hash: [0; 8],
                input_offset: [0; 2],
                input: [0; 16],
                input_idx: 0,
                hash_size,
            };
            if key.is_empty() {
                crypto_blake2b_init(&mut ctx, hash_size);
            } else {
                crypto_blake2b_keyed_init(&mut ctx, hash_size, &key, key.len());
            }
            for piece in message.chunks(chunk.max(1)) {
                crypto_blake2b_update(&mut ctx, piece);
            }
            let mut out = vec![0u8; hash_size];
            crypto_blake2b_final(&mut ctx, &mut out);
            hex(&out)
        }
        _ => panic!("bad op"),
    }
}

#[test]
fn upstream_blake2b_vectors() {
    // Field order is message, key, digest (see upstream/tests/test.c and the
    // BLAKE2b KAT generator); hash size is the digest length, 64 here.
    let vectors = parse_vectors(&vector_path("blake2b"), 3);
    assert_eq!(vectors.len(), 256, "blake2b vector count");
    for v in vectors {
        let message = &v[0];
        let key = &v[1];
        let expected = &v[2];
        let hash_size = expected.len();
        let mut out = vec![0u8; hash_size];
        crypto_blake2b_keyed(&mut out, hash_size, key, key.len(), message);
        assert_eq!(
            out.as_slice(),
            expected.as_slice(),
            "blake2b_keyed mismatch"
        );
    }
}

#[test]
fn incremental_matches_direct() {
    let key: [u8; 32] = [0x42; 32];
    let msgs: &[&[u8]] = &[
        b"",
        b"a",
        b"abc",
        b"message digest",
        &[0u8; 64][..],
        &[1u8; 1000][..],
    ];
    for msg in msgs {
        for hash_size in [1usize, 32, 64] {
            let mut out1 = vec![0u8; hash_size];
            crypto_blake2b_keyed(&mut out1, hash_size, &key, key.len(), msg);
            for chunk in [1usize, 7, 16, 128] {
                let mut ctx = Blake2bCtx {
                    hash: [0; 8],
                    input_offset: [0; 2],
                    input: [0; 16],
                    input_idx: 0,
                    hash_size,
                };
                crypto_blake2b_keyed_init(&mut ctx, hash_size, &key, key.len());
                for piece in msg.chunks(chunk) {
                    crypto_blake2b_update(&mut ctx, piece);
                }
                let mut out2 = vec![0u8; hash_size];
                crypto_blake2b_final(&mut ctx, &mut out2);
                assert_eq!(out1, out2, "blake2b incremental vs direct mismatch");
            }
        }
    }
}

#[test]
fn differential_blake2b() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    // Hash sizes 1..64 (every size), keyed and unkeyed, fixed and random lengths.
    for hash_size in 1..=64usize {
        let mut lengths: Vec<usize> = LENGTHS.to_vec();
        for _ in 0..8 {
            lengths.push((rng.next() as usize) % 1025);
        }
        for len in &lengths {
            let msg = rng.bytes(*len);
            let m = hex(&msg);
            inputs.push(format!(
                "crypto_blake2b {} {}",
                u32_hex(hash_size as u32),
                m
            ));
            let key = rng.bytes_range(1, 64);
            inputs.push(format!(
                "crypto_blake2b_keyed {} {} {}",
                u32_hex(hash_size as u32),
                hex(&key),
                m
            ));
            let chunk = 1 + (rng.next() as usize) % 130;
            inputs.push(format!(
                "crypto_blake2b_inc {} {} {} {}",
                u32_hex(hash_size as u32),
                hex(&key),
                m,
                u32_hex(chunk as u32)
            ));
            // Unkeyed incremental path too.
            inputs.push(format!(
                "crypto_blake2b_inc {} - {} {}",
                u32_hex(hash_size as u32),
                m,
                u32_hex(chunk as u32)
            ));
        }
    }
    eprintln!("differential_blake2b: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
