#![forbid(unsafe_code)]

mod common;
use common::{LENGTHS, Rng, compare, hex, u32_hex, unhex};
use monocypher_rs::{
    AeadCtx, crypto_aead_init_x, crypto_aead_lock, crypto_aead_read, crypto_aead_unlock,
    crypto_aead_write,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_aead_lock" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let ad = unhex(parts[3]);
            let plain = unhex(parts[4]);
            let mut cipher = vec![0u8; plain.len()];
            let mut mac = [0u8; 16];
            crypto_aead_lock(&mut cipher, &mut mac, &key, &nonce, &ad, &plain);
            format!("{} {}", hex(&cipher), hex(&mac))
        }
        "crypto_aead_unlock" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let ad = unhex(parts[3]);
            let mac: [u8; 16] = unhex(parts[4]).as_slice().try_into().unwrap();
            let cipher = unhex(parts[5]);
            let mut plain = vec![0u8; cipher.len()];
            let rc = crypto_aead_unlock(&mut plain, &mac, &key, &nonce, &ad, &cipher);
            format!("{} {}", hex(&plain), rc)
        }
        "crypto_aead_inc_write" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let plain = unhex(parts[5]);
            let chunk = chunk.max(1);
            let mut ctx = AeadCtx {
                counter: 0,
                key: [0; 32],
                nonce: [0; 8],
            };
            crypto_aead_init_x(&mut ctx, &key, &nonce);
            let mut cipher = vec![0u8; plain.len()];
            let mut macs = vec![0u8; plain.len().div_ceil(chunk) * 16];
            let mut off = 0;
            while off < plain.len() {
                let n = (plain.len() - off).min(chunk);
                let mut mac = [0u8; 16];
                crypto_aead_write(
                    &mut ctx,
                    &mut cipher[off..off + n],
                    &mut mac,
                    &ad,
                    &plain[off..off + n],
                );
                macs[off / chunk * 16..off / chunk * 16 + 16].copy_from_slice(&mac);
                off += n;
            }
            format!("{} {}", hex(&cipher), hex(&macs))
        }
        "crypto_aead_inc_read" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let macs = unhex(parts[5]);
            let cipher = unhex(parts[6]);
            let chunk = chunk.max(1);
            let mut ctx = AeadCtx {
                counter: 0,
                key: [0; 32],
                nonce: [0; 8],
            };
            crypto_aead_init_x(&mut ctx, &key, &nonce);
            let mut plain = vec![0u8; cipher.len()];
            let mut rc = 0;
            let mut off = 0;
            while off < cipher.len() {
                let n = (cipher.len() - off).min(chunk);
                let mut mac = [0u8; 16];
                mac.copy_from_slice(&macs[off / chunk * 16..off / chunk * 16 + 16]);
                if crypto_aead_read(
                    &mut ctx,
                    &mut plain[off..off + n],
                    &mac,
                    &ad,
                    &cipher[off..off + n],
                ) != 0
                {
                    rc = -1;
                }
                off += n;
            }
            format!("{} {}", hex(&plain), rc)
        }
        _ => panic!("bad op"),
    }
}

#[test]
fn aead_lock_unlock_roundtrip() {
    let key = [7u8; 32];
    let nonce = [9u8; 24];
    let ad = b"associated data";
    let plain = b"hello aead";
    let mut cipher = vec![0u8; plain.len()];
    let mut mac = [0u8; 16];
    crypto_aead_lock(&mut cipher, &mut mac, &key, &nonce, ad, plain);
    let mut out = vec![0u8; cipher.len()];
    let rc = crypto_aead_unlock(&mut out, &mac, &key, &nonce, ad, &cipher);
    assert_eq!(rc, 0, "valid unlock failed");
    assert_eq!(out, plain, "roundtrip mismatch");
}

#[test]
fn aead_tamper_rejects() {
    let key = [0u8; 32];
    let nonce = [1u8; 24];
    let ad = b"associated data";
    let plain = b"hello aead";
    let mut cipher = vec![0u8; plain.len()];
    let mut mac = [0u8; 16];
    crypto_aead_lock(&mut cipher, &mut mac, &key, &nonce, ad, plain);

    // Tampered MAC.
    let mut bad_mac = mac;
    bad_mac[0] ^= 0xff;
    let mut out = vec![0u8; cipher.len()];
    assert_eq!(
        crypto_aead_unlock(&mut out, &bad_mac, &key, &nonce, ad, &cipher),
        -1,
        "tampered MAC accepted"
    );

    // Tampered ciphertext.
    let mut bad_ct = cipher.clone();
    bad_ct[0] ^= 0xff;
    let mut out = vec![0u8; cipher.len()];
    assert_eq!(
        crypto_aead_unlock(&mut out, &mac, &key, &nonce, ad, &bad_ct),
        -1,
        "tampered ciphertext accepted"
    );

    // Tampered AD.
    let bad_ad = b"associated data!";
    let mut out = vec![0u8; cipher.len()];
    assert_eq!(
        crypto_aead_unlock(&mut out, &mac, &key, &nonce, bad_ad, &cipher),
        -1,
        "tampered AD accepted"
    );
}

#[test]
fn differential_aead_lock_unlock() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    let mut lengths: Vec<usize> = LENGTHS.to_vec();
    for _ in 0..128 {
        lengths.push((rng.next() as usize) % 1025);
    }
    for len in &lengths {
        for _ in 0..4 {
            let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
            let ad = rng.bytes_mod(40);
            let plain = rng.bytes(*len);

            // Lock differential.
            inputs.push(format!(
                "crypto_aead_lock {} {} {} {}",
                hex(&key),
                hex(&nonce),
                hex(&ad),
                hex(&plain)
            ));

            // Unlock differentials: valid, then tampered MAC/AD/ciphertext.
            let mut cipher = vec![0u8; plain.len()];
            let mut mac = [0u8; 16];
            crypto_aead_lock(&mut cipher, &mut mac, &key, &nonce, &ad, &plain);

            inputs.push(format!(
                "crypto_aead_unlock {} {} {} {} {}",
                hex(&key),
                hex(&nonce),
                hex(&ad),
                hex(&mac),
                hex(&cipher)
            ));
            let mut bad_mac = mac;
            bad_mac[0] ^= 0xff;
            inputs.push(format!(
                "crypto_aead_unlock {} {} {} {} {}",
                hex(&key),
                hex(&nonce),
                hex(&ad),
                hex(&bad_mac),
                hex(&cipher)
            ));
            if !ad.is_empty() {
                let mut bad_ad = ad.clone();
                bad_ad[0] ^= 0xff;
                inputs.push(format!(
                    "crypto_aead_unlock {} {} {} {} {}",
                    hex(&key),
                    hex(&nonce),
                    hex(&bad_ad),
                    hex(&mac),
                    hex(&cipher)
                ));
            }
            if !cipher.is_empty() {
                let mut bad_ct = cipher.clone();
                bad_ct[0] ^= 0xff;
                inputs.push(format!(
                    "crypto_aead_unlock {} {} {} {} {}",
                    hex(&key),
                    hex(&nonce),
                    hex(&ad),
                    hex(&mac),
                    hex(&bad_ct)
                ));
            }
        }
    }
    eprintln!("differential_aead_lock_unlock: {} cases", inputs.len());
    compare(&inputs, run_rust);
}

#[test]
fn differential_aead_incremental() {
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    let mut inputs = Vec::new();
    let mut lengths: Vec<usize> = LENGTHS.to_vec();
    for _ in 0..48 {
        lengths.push((rng.next() as usize) % 1025);
    }
    for len in &lengths {
        let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let nonce: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
        let ad = rng.bytes_mod(40);
        let plain = rng.bytes(*len);
        let chunk = 1 + (rng.next() as usize) % 64;

        inputs.push(format!(
            "crypto_aead_inc_write {} {} {} {} {}",
            hex(&key),
            hex(&nonce),
            u32_hex(chunk as u32),
            hex(&ad),
            hex(&plain)
        ));

        // Build the write output with the Rust side, then drive inc_read.
        let mut ctx = AeadCtx {
            counter: 0,
            key: [0; 32],
            nonce: [0; 8],
        };
        crypto_aead_init_x(&mut ctx, &key, &nonce);
        let mut cipher = vec![0u8; plain.len()];
        let mut macs = vec![0u8; plain.len().div_ceil(chunk) * 16];
        let mut off = 0;
        while off < plain.len() {
            let n = (plain.len() - off).min(chunk);
            let mut mac = [0u8; 16];
            crypto_aead_write(
                &mut ctx,
                &mut cipher[off..off + n],
                &mut mac,
                &ad,
                &plain[off..off + n],
            );
            macs[off / chunk * 16..off / chunk * 16 + 16].copy_from_slice(&mac);
            off += n;
        }
        inputs.push(format!(
            "crypto_aead_inc_read {} {} {} {} {} {}",
            hex(&key),
            hex(&nonce),
            u32_hex(chunk as u32),
            hex(&ad),
            hex(&macs),
            hex(&cipher)
        ));
        // Tampered macs blob.
        if !macs.is_empty() {
            let mut bad_macs = macs.clone();
            bad_macs[0] ^= 0xff;
            inputs.push(format!(
                "crypto_aead_inc_read {} {} {} {} {} {}",
                hex(&key),
                hex(&nonce),
                u32_hex(chunk as u32),
                hex(&ad),
                hex(&bad_macs),
                hex(&cipher)
            ));
        }
    }
    eprintln!("differential_aead_incremental: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
