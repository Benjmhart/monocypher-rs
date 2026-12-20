#![forbid(unsafe_code)]

mod common;
use common::{Rng, compare, hex, parse_vectors, unhex, vector_path};
use monocypher_rs::{CRYPTO_ARGON2_ID, CryptoArgon2Config, crypto_argon2};

fn config_from_bytes(c: &[u8; 16]) -> monocypher_rs::CryptoArgon2Config {
    monocypher_rs::CryptoArgon2Config {
        algorithm: u32::from_le_bytes(c[0..4].try_into().unwrap()),
        nb_blocks: u32::from_le_bytes(c[4..8].try_into().unwrap()),
        nb_passes: u32::from_le_bytes(c[8..12].try_into().unwrap()),
        nb_lanes: u32::from_le_bytes(c[12..16].try_into().unwrap()),
    }
}

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    assert_eq!(parts[0], "crypto_argon2");
    let hash_size = u32::from_le_bytes(unhex(parts[1]).as_slice().try_into().unwrap()) as usize;
    let config_bytes: [u8; 16] = unhex(parts[2]).as_slice().try_into().unwrap();
    let config = config_from_bytes(&config_bytes);
    let pass = unhex(parts[3]);
    let salt = unhex(parts[4]);
    let key = unhex(parts[5]);
    let ad = unhex(parts[6]);
    let mut hash = vec![0u8; hash_size];
    let mut work_area = vec![0u64; config.nb_blocks as usize * 128];
    crypto_argon2(
        &mut hash,
        &mut work_area,
        config,
        &pass,
        &salt,
        if key.is_empty() { None } else { Some(&key) },
        if ad.is_empty() { None } else { Some(&ad) },
    );
    hex(&hash)
}

#[test]
fn upstream_argon2_vectors() {
    // Layout: algorithm, nb_blocks, nb_passes, nb_lanes (each an 8-byte LE field,
    // of which the C test reads the low 32 bits), then pass, salt, key, ad, digest.
    let vectors = parse_vectors(&vector_path("argon2"), 9);
    assert_eq!(vectors.len(), 5, "argon2 vector count");
    for v in vectors {
        let config = monocypher_rs::CryptoArgon2Config {
            algorithm: u32::from_le_bytes(v[0][0..4].try_into().unwrap()),
            nb_blocks: u32::from_le_bytes(v[1][0..4].try_into().unwrap()),
            nb_passes: u32::from_le_bytes(v[2][0..4].try_into().unwrap()),
            nb_lanes: u32::from_le_bytes(v[3][0..4].try_into().unwrap()),
        };
        let pass = &v[4];
        let salt = &v[5];
        let key = &v[6];
        let ad = &v[7];
        let expected = &v[8];
        let hash_size = expected.len();
        let mut hash = vec![0u8; hash_size];
        let mut work_area = vec![0u64; config.nb_blocks as usize * 128];
        crypto_argon2(
            &mut hash,
            &mut work_area,
            config,
            pass,
            salt,
            if key.is_empty() { None } else { Some(key) },
            if ad.is_empty() { None } else { Some(ad) },
        );
        assert_eq!(&hash, expected, "argon2 mismatch");
    }
}

#[test]
fn differential_argon2() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    // Small nb_blocks (8, 16, 32), all three variants, single lane.  key/ad are
    // sometimes absent/empty (the `-` token) and sometimes non-empty, so the
    // C rule "always hash the 32-bit length word, even for size 0" is covered.
    for &(algorithm, nb_blocks) in [
        (monocypher_rs::CRYPTO_ARGON2_D, 8u32),
        (monocypher_rs::CRYPTO_ARGON2_I, 8u32),
        (monocypher_rs::CRYPTO_ARGON2_ID, 8u32),
        (monocypher_rs::CRYPTO_ARGON2_D, 16u32),
        (monocypher_rs::CRYPTO_ARGON2_I, 16u32),
        (monocypher_rs::CRYPTO_ARGON2_ID, 16u32),
        (monocypher_rs::CRYPTO_ARGON2_D, 32u32),
        (monocypher_rs::CRYPTO_ARGON2_I, 32u32),
        (monocypher_rs::CRYPTO_ARGON2_ID, 32u32),
    ]
    .iter()
    {
        for _ in 0..60 {
            let pass = rng.bytes_mod(40);
            let salt = rng.bytes_range(1, 15);
            let key = if rng.next().is_multiple_of(3) {
                Vec::new()
            } else {
                rng.bytes_range(1, 16)
            };
            let ad = if rng.next().is_multiple_of(3) {
                Vec::new()
            } else {
                rng.bytes_range(1, 16)
            };
            let mut cfg = [0u8; 16];
            cfg[0..4].copy_from_slice(&algorithm.to_le_bytes());
            cfg[4..8].copy_from_slice(&nb_blocks.to_le_bytes());
            cfg[8..12].copy_from_slice(&1u32.to_le_bytes());
            cfg[12..16].copy_from_slice(&1u32.to_le_bytes());
            inputs.push(format!(
                "crypto_argon2 {} {} {} {} {} {}",
                common::u32_hex(32),
                hex(&cfg),
                hex(&pass),
                hex(&salt),
                hex(&key),
                hex(&ad)
            ));
        }
    }
    eprintln!("differential_argon2: {} cases", inputs.len());
    compare(&inputs, run_rust);
}

#[test]
fn argon2_absent_equals_empty_key_ad() {
    // An absent key/ad (`None`) must hash the same as an empty slice: the C
    // original always hashes the 32-bit length word, even for size 0, and
    // never skips the key/ad words entirely.
    let config = CryptoArgon2Config {
        algorithm: CRYPTO_ARGON2_ID,
        nb_blocks: 8,
        nb_passes: 1,
        nb_lanes: 1,
    };
    let pass = b"password";
    let salt = b"salt";
    let mut h1 = vec![0u8; 32];
    let mut wa1 = vec![0u64; config.nb_blocks as usize * 128];
    crypto_argon2(&mut h1, &mut wa1, config, pass, salt, None, None);
    let mut h2 = vec![0u8; 32];
    let mut wa2 = vec![0u64; config.nb_blocks as usize * 128];
    crypto_argon2(&mut h2, &mut wa2, config, pass, salt, Some(&[]), Some(&[]));
    assert_eq!(h1, h2, "argon2(None) != argon2(Some(&[]))");
}
