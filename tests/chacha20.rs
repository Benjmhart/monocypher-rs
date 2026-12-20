#![forbid(unsafe_code)]

mod common;
use common::{compare, hex, parse_vectors, u32_hex, u64_hex, unhex, vector_path, LENGTHS, Rng};
use monocypher_rs::{
    crypto_chacha20_djb, crypto_chacha20_h, crypto_chacha20_ietf, crypto_chacha20_x,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_chacha20_djb" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 8] = unhex(parts[2]).as_slice().try_into().unwrap();
            let ctr = u64::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap());
            let plain = unhex(parts[4]);
            let mut out = vec![0u8; plain.len()];
            let new_ctr = crypto_chacha20_djb(
                &mut out,
                if plain.is_empty() { None } else { Some(&plain) },
                plain.len(),
                &key,
                &nonce,
                ctr,
            );
            format!("{} {}", hex(&out), u64_hex(new_ctr))
        }
        "crypto_chacha20_ietf" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 12] = unhex(parts[2]).as_slice().try_into().unwrap();
            let ctr = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap());
            let plain = unhex(parts[4]);
            let mut out = vec![0u8; plain.len()];
            let new_ctr = crypto_chacha20_ietf(
                &mut out,
                if plain.is_empty() { None } else { Some(&plain) },
                plain.len(),
                &key,
                &nonce,
                ctr,
            );
            format!("{} {}", hex(&out), u32_hex(new_ctr))
        }
        "crypto_chacha20_x" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let ctr = u64::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap());
            let plain = unhex(parts[4]);
            let mut out = vec![0u8; plain.len()];
            let new_ctr = crypto_chacha20_x(
                &mut out,
                if plain.is_empty() { None } else { Some(&plain) },
                plain.len(),
                &key,
                &nonce,
                ctr,
            );
            format!("{} {}", hex(&out), u64_hex(new_ctr))
        }
        "crypto_chacha20_h" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let input: [u8; 16] = unhex(parts[2]).as_slice().try_into().unwrap();
            let mut out = [0u8; 32];
            crypto_chacha20_h(&mut out, &key, &input);
            hex(&out)
        }
        _ => panic!("bad op"),
    }
}

#[test]
fn upstream_chacha20_vectors() {
    let vectors = parse_vectors(&vector_path("chacha20"), 5);
    assert_eq!(vectors.len(), 5, "chacha20 vector count");
    for v in vectors {
        let key: [u8; 32] = v[0].as_slice().try_into().unwrap();
        let nonce: [u8; 8] = v[1].as_slice().try_into().unwrap();
        let plain = &v[2];
        let ctr = u64::from_le_bytes(v[3].as_slice().try_into().unwrap());
        let expected = &v[4];
        let mut out = vec![0u8; plain.len()];
        crypto_chacha20_djb(
            &mut out,
            if plain.is_empty() { None } else { Some(plain) },
            plain.len(),
            &key,
            &nonce,
            ctr,
        );
        assert_eq!(&out, expected, "chacha20_djb mismatch");
    }
}

#[test]
fn rfc8439_ietf_known_answer() {
    // RFC 8439 Appendix A.1: ChaCha20-Poly1305 example (raw ChaCha20 ciphertext
    // portion, before the Poly1305 tag).
    let key: [u8; 32] = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .as_slice()
        .try_into()
        .unwrap();
    let nonce: [u8; 12] = unhex("000000000000004a00000000")
        .as_slice()
        .try_into()
        .unwrap();
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = unhex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );
    let mut ct = vec![0u8; plain.len()];
    crypto_chacha20_ietf(&mut ct, Some(plain), plain.len(), &key, &nonce, 1);
    assert_eq!(ct, expected, "RFC 8439 ietf chacha20 mismatch");
}

#[test]
fn hchacha20_known_answer() {
    // draft-irtf-cfrg-xchacha-03 Appendix A.1.
    let key: [u8; 32] = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .as_slice()
        .try_into()
        .unwrap();
    let input: [u8; 16] = unhex("000000090000004a0000000031415927")
        .as_slice()
        .try_into()
        .unwrap();
    let mut out = [0u8; 32];
    crypto_chacha20_h(&mut out, &key, &input);
    assert_eq!(
        out,
        unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
            .as_slice(),
        "HChaCha20 known answer mismatch"
    );
}

#[test]
fn xchacha20_known_answer() {
    // draft-irtf-cfrg-xchacha-03 Appendix A.2 (verified against libsodium's
    // XChaCha20-Poly1305 AEAD ciphertext).
    let key: [u8; 32] = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .as_slice()
        .try_into()
        .unwrap();
    let nonce: [u8; 24] = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
        .as_slice()
        .try_into()
        .unwrap();
    let plain = b"The dhole (pronounced \"dole\") is also known as the Asiatic wild dog, Red Dog, and Whistling Dog. It is about the size of a German shepherd but looks more like a long-legged fox. This highly elusive and skilled jumper is classified with wolves, coyotes, jackals, and foxes in the taxonomic family Canidae.";
    let expected = unhex(
        "a56416d43f989b369e325fa384c1f33a4729110b6164be88a5d6902e6b7564bb\
         205d7c0e444df4135ea48f690fe07e2ea9748a55df52c504c787b720140af01d2\
         58f85a84289d901e53676fec88ea8d02f779e63cc6f48966db9733552c9f6a46\
         2c2770990302aa7618b03a257d7c31fe173a349d32f1d20bafa9ff44e2b58f62\
         86a5b45100fb9b6e95df060203ba2c232f5a2947545ad6f9dfcc3af1cb3f1b8c\
         509a605205c998b2fcb1f8808d8f44060197e537581e429b70cbff7e79b10c67\
         1cac3b8dcb164d5669fc29269c38fd6c3e57cd2c29deba0abf9c3ed2dad9e28d\
         e01a2b596b88cd0033fd142eca425842ef0bc32580d4d14f193fe220e7e622ce\
         b622b6a5cf8f5b5c90103e118436ed2940b543e0ea9ffd5bf4cca63aace9dac5\
         d587628b7f97d16ac290d6ff580ca0b",
    );
    let mut ct = vec![0u8; plain.len()];
    crypto_chacha20_x(&mut ct, Some(plain), plain.len(), &key, &nonce, 1);
    assert_eq!(ct, expected, "XChaCha20 known answer mismatch");
}

#[test]
fn differential_chacha20() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    // Fixed boundary lengths plus random lengths up to 1024.
    let mut lengths: Vec<usize> = LENGTHS.to_vec();
    for _ in 0..128 {
        lengths.push((rng.next() as usize) % 1025);
    }
    for len in &lengths {
        for _ in 0..4 {
            let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
            let plain = rng.bytes(*len);
            let p = if plain.is_empty() { "-".into() } else { hex(&plain) };

            let nonce8: [u8; 8] = rng.bytes(8).as_slice().try_into().unwrap();
            let ctr8 = rng.next();
            inputs.push(format!(
                "crypto_chacha20_djb {} {} {} {}",
                hex(&key),
                hex(&nonce8),
                u64_hex(ctr8),
                p
            ));

            let nonce12: [u8; 12] = rng.bytes(12).as_slice().try_into().unwrap();
            let ctr4 = rng.next() as u32;
            inputs.push(format!(
                "crypto_chacha20_ietf {} {} {} {}",
                hex(&key),
                hex(&nonce12),
                u32_hex(ctr4),
                p
            ));

            let nonce24: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
            inputs.push(format!(
                "crypto_chacha20_x {} {} {} {}",
                hex(&key),
                hex(&nonce24),
                u64_hex(ctr8),
                p
            ));

            let input16: [u8; 16] = rng.bytes(16).as_slice().try_into().unwrap();
            inputs.push(format!(
                "crypto_chacha20_h {} {}",
                hex(&key),
                hex(&input16)
            ));
        }
    }
    eprintln!("differential_chacha20: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
