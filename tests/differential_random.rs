//! Fixed-seed randomised differential tests against the C Monocypher 4.0.3
//! oracle.
//!
//! This is the stable substitute for a libFuzzer run (libFuzzer does not build
//! in this sandbox).  Every exported function is exercised through the shared
//! C-oracle glue in `tests/common`, with at least 20,000 random cases per
//! function family (argon2: at least 500, with small bounded costs).
//!
//! Each family uses a fixed seed, printed both before the run and on failure,
//! so any divergence is reproducible.

#![forbid(unsafe_code)]

mod common;

use common::{Rng, hex, require_oracle, run_c, u32_hex, u64_hex, unhex};
use monocypher_rs::{
    AeadCtx, Blake2bCtx, CRYPTO_ARGON2_D, CRYPTO_ARGON2_I, CRYPTO_ARGON2_ID, CryptoArgon2Config,
    Poly1305Ctx, crypto_aead_init_djb, crypto_aead_init_ietf, crypto_aead_init_x, crypto_aead_lock,
    crypto_aead_read, crypto_aead_unlock, crypto_aead_write, crypto_argon2, crypto_blake2b,
    crypto_blake2b_final, crypto_blake2b_init, crypto_blake2b_keyed, crypto_blake2b_keyed_init,
    crypto_blake2b_update, crypto_chacha20_djb, crypto_chacha20_h, crypto_chacha20_ietf,
    crypto_chacha20_x, crypto_eddsa_check, crypto_eddsa_check_equation, crypto_eddsa_key_pair,
    crypto_eddsa_mul_add, crypto_eddsa_reduce, crypto_eddsa_scalarbase, crypto_eddsa_sign,
    crypto_eddsa_to_x25519, crypto_eddsa_trim_scalar, crypto_elligator_key_pair,
    crypto_elligator_map, crypto_elligator_rev, crypto_poly1305, crypto_poly1305_final,
    crypto_poly1305_init, crypto_poly1305_update, crypto_verify16, crypto_verify32,
    crypto_verify64, crypto_x25519, crypto_x25519_dirty_fast, crypto_x25519_dirty_small,
    crypto_x25519_inverse, crypto_x25519_public_key, crypto_x25519_to_eddsa,
};

/// Compare a batch of inputs against the C oracle, panicking (with the seed)
/// on the first divergence.  A missing or broken oracle fails, never skips.
fn compare_seed<F: Fn(&str) -> String>(seed: u64, inputs: &[String], run_rust: F) {
    if require_oracle().is_none() {
        return; // skipped only when MONOCYPHER_NO_ORACLE=1
    }
    let expected = run_c(inputs);
    for (i, (input, c)) in inputs.iter().zip(expected.iter()).enumerate() {
        let r = run_rust(input);
        if &r != c {
            panic!(
                "differential mismatch (seed {seed:#018x}, case {i} of {}):\ninput={input}\nC={c}\nRust={r}",
                inputs.len()
            );
        }
    }
}

/// Random length in `[0, 2048]`, biased toward block boundaries and +/- 1
/// around them (ChaCha20's 64-byte block, BLAKE2b's 128-byte block, Poly1305's
/// 16-byte block, and powers of two).
fn pick_len(rng: &mut Rng) -> usize {
    const EDGES: &[usize] = &[0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257];
    if (rng.next() & 3) == 0 {
        EDGES[(rng.next() as usize) % EDGES.len()]
    } else {
        (rng.next() as usize) % 2049
    }
}

/// Random chunk size for the incremental interfaces, biased toward block
/// boundaries and +/- 1.
fn pick_chunk(rng: &mut Rng) -> usize {
    const EDGES: &[usize] = &[1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129];
    if (rng.next() & 3) == 0 {
        EDGES[(rng.next() as usize) % EDGES.len()]
    } else {
        1 + (rng.next() as usize) % 200
    }
}

/// The Ed25519 group order L, little-endian.
fn order_l() -> [u8; 32] {
    unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        .try_into()
        .unwrap()
}

/// The curve25519 field prime p = 2^255 - 19, little-endian.
fn field_p() -> [u8; 32] {
    unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        .try_into()
        .unwrap()
}

/// The eight well-known curve25519 small-order points (the Ed25519 blacklist,
/// including non-canonical encodings p and p+1).
fn small_order_points() -> Vec<[u8; 32]> {
    vec![
        [0u8; 32], // 0 (order 4)
        {
            let mut one = [0u8; 32];
            one[0] = 1; // 1 (order 1)
            one
        },
        unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
            .try_into()
            .unwrap(), // order 8
        unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
            .try_into()
            .unwrap(), // order 8
        unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
            .try_into()
            .unwrap(), // p-1 (order 2)
        field_p(), // p (order 4, non-canonical)
        unhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
            .try_into()
            .unwrap(), // p+1 (order 1, non-canonical)
        unhex("13e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")
            .try_into()
            .unwrap(), // p + a (order 8, non-canonical)
    ]
}

/// EdDSA challenge: `h = BLAKE2b(R || A || M) mod L`, matching the C
/// `hash_reduce` used by `crypto_eddsa_check`.
fn eddsa_h(r: &[u8; 32], pk: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 64];
    let mut ctx = Blake2bCtx {
        hash: [0; 8],
        input_offset: [0; 2],
        input: [0; 16],
        input_idx: 0,
        hash_size: 64,
    };
    crypto_blake2b_init(&mut ctx, 64);
    crypto_blake2b_update(&mut ctx, r);
    crypto_blake2b_update(&mut ctx, pk);
    crypto_blake2b_update(&mut ctx, msg);
    crypto_blake2b_final(&mut ctx, &mut hash);
    let mut h = [0u8; 32];
    crypto_eddsa_reduce(&mut h, &hash);
    h
}

/// Run the Rust side of the incremental AEAD writer (shared by the X/DJB/IETF
/// variants through the already-initialised context).
fn aead_inc_write_rust(
    ctx: &mut AeadCtx,
    chunk: usize,
    ad: &[u8],
    plain: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut cipher = vec![0u8; plain.len()];
    let mut macs = vec![0u8; plain.len().div_ceil(chunk) * 16];
    let mut off = 0;
    while off < plain.len() {
        let n = (plain.len() - off).min(chunk);
        let mut mac = [0u8; 16];
        crypto_aead_write(
            ctx,
            &mut cipher[off..off + n],
            &mut mac,
            ad,
            &plain[off..off + n],
        );
        macs[off / chunk * 16..off / chunk * 16 + 16].copy_from_slice(&mac);
        off += n;
    }
    (cipher, macs)
}

/// Run the Rust side of the incremental AEAD reader.
fn aead_inc_read_rust(
    ctx: &mut AeadCtx,
    chunk: usize,
    ad: &[u8],
    macs: &[u8],
    cipher: &[u8],
) -> (Vec<u8>, i32) {
    let mut plain = vec![0u8; cipher.len()];
    let mut rc = 0;
    let mut off = 0;
    while off < cipher.len() {
        let n = (cipher.len() - off).min(chunk);
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&macs[off / chunk * 16..off / chunk * 16 + 16]);
        if crypto_aead_read(
            ctx,
            &mut plain[off..off + n],
            &mac,
            ad,
            &cipher[off..off + n],
        ) != 0
        {
            rc = -1;
        }
        off += n;
    }
    (plain, rc)
}

fn new_aead_ctx() -> AeadCtx {
    AeadCtx {
        counter: 0,
        key: [0; 32],
        nonce: [0; 8],
    }
}

/// Dispatch one oracle protocol line to the Rust port.  Every op used by the
/// generators below is handled; an unknown op is a test bug and panics.
fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
        "crypto_verify16" => {
            let a: [u8; 16] = unhex(parts[1]).as_slice().try_into().unwrap();
            let b: [u8; 16] = unhex(parts[2]).as_slice().try_into().unwrap();
            crypto_verify16(&a, &b).to_string()
        }
        "crypto_verify32" => {
            let a: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let b: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            crypto_verify32(&a, &b).to_string()
        }
        "crypto_verify64" => {
            let a: [u8; 64] = unhex(parts[1]).as_slice().try_into().unwrap();
            let b: [u8; 64] = unhex(parts[2]).as_slice().try_into().unwrap();
            crypto_verify64(&a, &b).to_string()
        }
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
        "crypto_argon2" => {
            let hash_size =
                u32::from_le_bytes(unhex(parts[1]).as_slice().try_into().unwrap()) as usize;
            let config_bytes: [u8; 16] = unhex(parts[2]).as_slice().try_into().unwrap();
            let config = CryptoArgon2Config {
                algorithm: u32::from_le_bytes(config_bytes[0..4].try_into().unwrap()),
                nb_blocks: u32::from_le_bytes(config_bytes[4..8].try_into().unwrap()),
                nb_passes: u32::from_le_bytes(config_bytes[8..12].try_into().unwrap()),
                nb_lanes: u32::from_le_bytes(config_bytes[12..16].try_into().unwrap()),
            };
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
        "crypto_x25519" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let pk: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let mut ss = [0u8; 32];
            crypto_x25519(&mut ss, &sk, &pk);
            hex(&ss)
        }
        "crypto_x25519_public_key" => {
            let sk: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut pk = [0u8; 32];
            crypto_x25519_public_key(&mut pk, &sk);
            hex(&pk)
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
        "crypto_eddsa_key_pair" => {
            let mut seed: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut sk = [0u8; 64];
            let mut pk = [0u8; 32];
            crypto_eddsa_key_pair(&mut sk, &mut pk, &mut seed);
            format!("{} {}", hex(&sk), hex(&pk))
        }
        "crypto_eddsa_sign" => {
            let sk: [u8; 64] = unhex(parts[1]).as_slice().try_into().unwrap();
            let msg = unhex(parts[2]);
            let mut sig = [0u8; 64];
            crypto_eddsa_sign(&mut sig, &sk, &msg);
            hex(&sig)
        }
        "crypto_eddsa_check" => {
            let sig: [u8; 64] = unhex(parts[1]).as_slice().try_into().unwrap();
            let pk: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let msg = unhex(parts[3]);
            crypto_eddsa_check(&sig, &pk, &msg).to_string()
        }
        "crypto_eddsa_sign_check" => {
            let mut seed: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let msg = unhex(parts[2]);
            let mut sk = [0u8; 64];
            let mut pk = [0u8; 32];
            crypto_eddsa_key_pair(&mut sk, &mut pk, &mut seed);
            let mut sig = [0u8; 64];
            crypto_eddsa_sign(&mut sig, &sk, &msg);
            let rc = crypto_eddsa_check(&sig, &pk, &msg);
            format!("{} {}", hex(&sig), rc)
        }
        "crypto_eddsa_trim_scalar" => {
            let input: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut out = [0u8; 32];
            crypto_eddsa_trim_scalar(&mut out, &input);
            hex(&out)
        }
        "crypto_eddsa_reduce" => {
            let expanded: [u8; 64] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut reduced = [0u8; 32];
            crypto_eddsa_reduce(&mut reduced, &expanded);
            hex(&reduced)
        }
        "crypto_eddsa_mul_add" => {
            let a: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let b: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let c: [u8; 32] = unhex(parts[3]).as_slice().try_into().unwrap();
            let mut r = [0u8; 32];
            crypto_eddsa_mul_add(&mut r, &a, &b, &c);
            hex(&r)
        }
        "crypto_eddsa_scalarbase" => {
            let scalar: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut point = [0u8; 32];
            crypto_eddsa_scalarbase(&mut point, &scalar);
            hex(&point)
        }
        "crypto_eddsa_check_equation" => {
            let sig: [u8; 64] = unhex(parts[1]).as_slice().try_into().unwrap();
            let pk: [u8; 32] = unhex(parts[2]).as_slice().try_into().unwrap();
            let h: [u8; 32] = unhex(parts[3]).as_slice().try_into().unwrap();
            crypto_eddsa_check_equation(&sig, &pk, &h).to_string()
        }
        "crypto_elligator_map" => {
            let hidden: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut curve = [0u8; 32];
            crypto_elligator_map(&mut curve, &hidden);
            hex(&curve)
        }
        "crypto_elligator_rev" => {
            let curve: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let tweak = unhex(parts[2])[0];
            let mut hidden = [0u8; 32];
            let rc = crypto_elligator_rev(&mut hidden, &curve, tweak);
            format!("{} {}", hex(&hidden), rc)
        }
        "crypto_elligator_key_pair" => {
            let mut seed: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let mut hidden = [0u8; 32];
            let mut sk = [0u8; 32];
            crypto_elligator_key_pair(&mut hidden, &mut sk, &mut seed);
            format!("{} {}", hex(&hidden), hex(&sk))
        }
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
            let mut ctx = new_aead_ctx();
            crypto_aead_init_x(&mut ctx, &key, &nonce);
            let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk.max(1), &ad, &plain);
            format!("{} {}", hex(&cipher), hex(&macs))
        }
        "crypto_aead_inc_read" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 24] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let macs = unhex(parts[5]);
            let cipher = unhex(parts[6]);
            let mut ctx = new_aead_ctx();
            crypto_aead_init_x(&mut ctx, &key, &nonce);
            let (plain, rc) = aead_inc_read_rust(&mut ctx, chunk.max(1), &ad, &macs, &cipher);
            format!("{} {}", hex(&plain), rc)
        }
        "crypto_aead_inc_write_djb" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 8] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let plain = unhex(parts[5]);
            let mut ctx = new_aead_ctx();
            crypto_aead_init_djb(&mut ctx, &key, &nonce);
            let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk.max(1), &ad, &plain);
            format!("{} {}", hex(&cipher), hex(&macs))
        }
        "crypto_aead_inc_read_djb" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 8] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let macs = unhex(parts[5]);
            let cipher = unhex(parts[6]);
            let mut ctx = new_aead_ctx();
            crypto_aead_init_djb(&mut ctx, &key, &nonce);
            let (plain, rc) = aead_inc_read_rust(&mut ctx, chunk.max(1), &ad, &macs, &cipher);
            format!("{} {}", hex(&plain), rc)
        }
        "crypto_aead_inc_write_ietf" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 12] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let plain = unhex(parts[5]);
            let mut ctx = new_aead_ctx();
            crypto_aead_init_ietf(&mut ctx, &key, &nonce);
            let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk.max(1), &ad, &plain);
            format!("{} {}", hex(&cipher), hex(&macs))
        }
        "crypto_aead_inc_read_ietf" => {
            let key: [u8; 32] = unhex(parts[1]).as_slice().try_into().unwrap();
            let nonce: [u8; 12] = unhex(parts[2]).as_slice().try_into().unwrap();
            let chunk = u32::from_le_bytes(unhex(parts[3]).as_slice().try_into().unwrap()) as usize;
            let ad = unhex(parts[4]);
            let macs = unhex(parts[5]);
            let cipher = unhex(parts[6]);
            let mut ctx = new_aead_ctx();
            crypto_aead_init_ietf(&mut ctx, &key, &nonce);
            let (plain, rc) = aead_inc_read_rust(&mut ctx, chunk.max(1), &ad, &macs, &cipher);
            format!("{} {}", hex(&plain), rc)
        }
        _ => panic!("unknown op in differential_random: {}", parts[0]),
    }
}

// ---------------------------------------------------------------------------
// verify16/32/64
// ---------------------------------------------------------------------------

#[test]
fn differential_verify() {
    const SEED: u64 = 0x0123_4567_89ab_cdef;
    eprintln!("differential_verify: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    // Equal and one-bit-different pairs for every size (multiple bases).
    for size in [16usize, 32, 64] {
        let zeros = vec![0u8; size];
        let ones = vec![0xffu8; size];
        inputs.push(format!(
            "crypto_verify{size} {} {}",
            hex(&zeros),
            hex(&zeros)
        ));
        inputs.push(format!(
            "crypto_verify{size} {} {}",
            hex(&zeros),
            hex(&ones)
        ));
        for _ in 0..4 {
            let base = rng.bytes(size);
            inputs.push(format!("crypto_verify{size} {} {}", hex(&base), hex(&base)));
            for bit in 0..(size * 8) {
                let mut one_bit = base.clone();
                one_bit[bit / 8] ^= 1 << (bit % 8);
                inputs.push(format!(
                    "crypto_verify{size} {} {}",
                    hex(&base),
                    hex(&one_bit)
                ));
            }
        }
    }
    // Random pairs, half equal, to reach the per-family floor.
    for _ in 0..17000 {
        let size = [16usize, 32, 64][(rng.next() as usize) % 3];
        let a = rng.bytes(size);
        let b = if (rng.next() & 1) == 0 {
            a.clone()
        } else {
            rng.bytes(size)
        };
        inputs.push(format!("crypto_verify{size} {} {}", hex(&a), hex(&b)));
    }

    assert!(inputs.len() >= 20_000, "verify cases: {}", inputs.len());
    eprintln!("differential_verify: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// blake2b (keyed + incremental random splits)
// ---------------------------------------------------------------------------

#[test]
fn differential_blake2b() {
    const SEED: u64 = 0x243f_6a88_85a3_08d3;
    eprintln!("differential_blake2b: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    for _ in 0..5200 {
        let hash_size = 1 + (rng.next() as usize) % 64;
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        let m = hex(&msg);
        let key = if (rng.next() & 1) == 0 {
            Vec::new()
        } else {
            rng.bytes_range(1, 64)
        };
        let chunk = pick_chunk(&mut rng);
        inputs.push(format!(
            "crypto_blake2b {} {}",
            u32_hex(hash_size as u32),
            m
        ));
        inputs.push(format!(
            "crypto_blake2b_keyed {} {} {}",
            u32_hex(hash_size as u32),
            hex(&key),
            m
        ));
        inputs.push(format!(
            "crypto_blake2b_inc {} {} {} {}",
            u32_hex(hash_size as u32),
            hex(&key),
            m,
            u32_hex(chunk as u32)
        ));
        inputs.push(format!(
            "crypto_blake2b_inc {} - {} {}",
            u32_hex(hash_size as u32),
            m,
            u32_hex(chunk as u32)
        ));
    }

    assert!(inputs.len() >= 20_000, "blake2b cases: {}", inputs.len());
    eprintln!("differential_blake2b: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// chacha20 (djb/ietf/x with counters near 2^32 and 2^64 overflow)
// ---------------------------------------------------------------------------

#[test]
fn differential_chacha20() {
    const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
    eprintln!("differential_chacha20: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    for _ in 0..5000 {
        let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let len = pick_len(&mut rng);
        let plain = rng.bytes(len);
        let p = if plain.is_empty() {
            "-".to_string()
        } else {
            hex(&plain)
        };

        let nonce8: [u8; 8] = rng.bytes(8).as_slice().try_into().unwrap();
        inputs.push(format!(
            "crypto_chacha20_djb {} {} {} {}",
            hex(&key),
            hex(&nonce8),
            u64_hex(rng.next()),
            p
        ));

        let nonce12: [u8; 12] = rng.bytes(12).as_slice().try_into().unwrap();
        inputs.push(format!(
            "crypto_chacha20_ietf {} {} {} {}",
            hex(&key),
            hex(&nonce12),
            u32_hex(rng.next() as u32),
            p
        ));

        let nonce24: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
        inputs.push(format!(
            "crypto_chacha20_x {} {} {} {}",
            hex(&key),
            hex(&nonce24),
            u64_hex(rng.next()),
            p
        ));

        let input16: [u8; 16] = rng.bytes(16).as_slice().try_into().unwrap();
        inputs.push(format!("crypto_chacha20_h {} {}", hex(&key), hex(&input16)));
    }

    // Counters near 2^32 (u32 counter space) and the 2^64 overflow boundary.
    // The two u64-max counters include partial trailing blocks (lengths 1, 63
    // and 65) so the advanced counter wraps past 2^64 exactly as the C u64
    // addition does; lengths 0, 64 and 128 cover the full-block and empty
    // paths.  The q37 finding-1 regression test in tests/fuzz_findings.rs now
    // runs by default as well.
    let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
    let nonce8: [u8; 8] = rng.bytes(8).as_slice().try_into().unwrap();
    let nonce24: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
    // IETF nonce with the 32-bit counter prefix forced to zero so the internal
    // DJB counter stays inside the u32 range at the top of the counter space.
    let mut nonce12 = [0u8; 12];
    nonce12[4..12].copy_from_slice(&nonce8);

    for ctr64 in [0u64, 1, 0xffff_fffe, 0xffff_ffff, 0x1_0000_0000] {
        for len in [0usize, 63, 64, 65, 128, 129] {
            let plain = rng.bytes(len);
            let p = if plain.is_empty() {
                "-".to_string()
            } else {
                hex(&plain)
            };
            inputs.push(format!(
                "crypto_chacha20_djb {} {} {} {}",
                hex(&key),
                hex(&nonce8),
                u64_hex(ctr64),
                p
            ));
            inputs.push(format!(
                "crypto_chacha20_x {} {} {} {}",
                hex(&key),
                hex(&nonce24),
                u64_hex(ctr64),
                p
            ));
        }
    }
    for ctr64 in [0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff] {
        for len in [0usize, 1, 63, 64, 65, 128] {
            let plain = rng.bytes(len);
            let p = if plain.is_empty() {
                "-".to_string()
            } else {
                hex(&plain)
            };
            inputs.push(format!(
                "crypto_chacha20_djb {} {} {} {}",
                hex(&key),
                hex(&nonce8),
                u64_hex(ctr64),
                p
            ));
            inputs.push(format!(
                "crypto_chacha20_x {} {} {} {}",
                hex(&key),
                hex(&nonce24),
                u64_hex(ctr64),
                p
            ));
        }
    }
    for ctr32 in [0u32, 1, 0xffff_fffe, 0xffff_ffff] {
        for len in [0usize, 63, 64, 65, 128, 129] {
            let plain = rng.bytes(len);
            let p = if plain.is_empty() {
                "-".to_string()
            } else {
                hex(&plain)
            };
            inputs.push(format!(
                "crypto_chacha20_ietf {} {} {} {}",
                hex(&key),
                hex(&nonce12),
                u32_hex(ctr32),
                p
            ));
        }
    }

    assert!(inputs.len() >= 20_000, "chacha20 cases: {}", inputs.len());
    eprintln!("differential_chacha20: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// poly1305 (incremental random splits)
// ---------------------------------------------------------------------------

#[test]
fn differential_poly1305() {
    const SEED: u64 = 0x3c6e_f372_fe94_f82b;
    eprintln!("differential_poly1305: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    for _ in 0..10000 {
        let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        let m = hex(&msg);
        let chunk = pick_chunk(&mut rng);
        inputs.push(format!("crypto_poly1305 {} {}", hex(&key), m));
        inputs.push(format!(
            "crypto_poly1305_inc {} {} {}",
            hex(&key),
            m,
            u32_hex(chunk as u32)
        ));
    }

    // Extreme r/s limbs: an all-0xff key and all-0xff message blocks drive
    // the Poly1305 limb arithmetic to its upper bounds (the key's r is masked
    // to 0x0fffffff/0x0ffffffc, so the u64 products stay below 2^64).  Run in
    // debug to confirm no limb-overflow panic.
    let ff_key = [0xffu8; 32];
    for len in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 256, 257,
    ] {
        let msg = vec![0xffu8; len];
        inputs.push(format!("crypto_poly1305 {} {}", hex(&ff_key), hex(&msg)));
    }

    assert!(inputs.len() >= 20_000, "poly1305 cases: {}", inputs.len());
    eprintln!("differential_poly1305: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// AEAD (lock/unlock + incremental reader/writer, tampered tag/ct/ad)
// ---------------------------------------------------------------------------

#[test]
fn differential_aead() {
    const SEED: u64 = 0x9ae1_6a3b_2f90_404f;
    eprintln!("differential_aead: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    // lock/unlock with valid and tampered mac/ad/ciphertext.
    for _ in 0..2600 {
        let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let nonce: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
        let ad = rng.bytes_mod(48);
        let len = pick_len(&mut rng);
        let plain = rng.bytes(len);

        inputs.push(format!(
            "crypto_aead_lock {} {} {} {}",
            hex(&key),
            hex(&nonce),
            hex(&ad),
            hex(&plain)
        ));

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

    // Incremental reader/writer for the X, DJB and IETF init variants.
    for _ in 0..1400 {
        let key: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let nonce24: [u8; 24] = rng.bytes(24).as_slice().try_into().unwrap();
        let nonce8: [u8; 8] = rng.bytes(8).as_slice().try_into().unwrap();
        let nonce12: [u8; 12] = rng.bytes(12).as_slice().try_into().unwrap();
        let ad = rng.bytes_mod(48);
        let len = pick_len(&mut rng);
        let plain = rng.bytes(len);
        let chunk = pick_chunk(&mut rng);
        let chunk_hex = u32_hex(chunk as u32);

        // XChaCha20 variant.
        let mut ctx = new_aead_ctx();
        crypto_aead_init_x(&mut ctx, &key, &nonce24);
        let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk, &ad, &plain);
        inputs.push(format!(
            "crypto_aead_inc_write {} {} {} {} {}",
            hex(&key),
            hex(&nonce24),
            chunk_hex,
            hex(&ad),
            hex(&plain)
        ));
        inputs.push(format!(
            "crypto_aead_inc_read {} {} {} {} {} {}",
            hex(&key),
            hex(&nonce24),
            chunk_hex,
            hex(&ad),
            hex(&macs),
            hex(&cipher)
        ));
        if !macs.is_empty() {
            let mut bad_macs = macs.clone();
            bad_macs[0] ^= 0xff;
            inputs.push(format!(
                "crypto_aead_inc_read {} {} {} {} {} {}",
                hex(&key),
                hex(&nonce24),
                chunk_hex,
                hex(&ad),
                hex(&bad_macs),
                hex(&cipher)
            ));
        }

        // DJB variant (8-byte nonce).
        let mut ctx = new_aead_ctx();
        crypto_aead_init_djb(&mut ctx, &key, &nonce8);
        let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk, &ad, &plain);
        inputs.push(format!(
            "crypto_aead_inc_write_djb {} {} {} {} {}",
            hex(&key),
            hex(&nonce8),
            chunk_hex,
            hex(&ad),
            hex(&plain)
        ));
        inputs.push(format!(
            "crypto_aead_inc_read_djb {} {} {} {} {} {}",
            hex(&key),
            hex(&nonce8),
            chunk_hex,
            hex(&ad),
            hex(&macs),
            hex(&cipher)
        ));
        if !macs.is_empty() {
            let mut bad_macs = macs.clone();
            bad_macs[0] ^= 0xff;
            inputs.push(format!(
                "crypto_aead_inc_read_djb {} {} {} {} {} {}",
                hex(&key),
                hex(&nonce8),
                chunk_hex,
                hex(&ad),
                hex(&bad_macs),
                hex(&cipher)
            ));
        }

        // IETF variant (12-byte nonce).
        let mut ctx = new_aead_ctx();
        crypto_aead_init_ietf(&mut ctx, &key, &nonce12);
        let (cipher, macs) = aead_inc_write_rust(&mut ctx, chunk, &ad, &plain);
        inputs.push(format!(
            "crypto_aead_inc_write_ietf {} {} {} {} {}",
            hex(&key),
            hex(&nonce12),
            chunk_hex,
            hex(&ad),
            hex(&plain)
        ));
        inputs.push(format!(
            "crypto_aead_inc_read_ietf {} {} {} {} {} {}",
            hex(&key),
            hex(&nonce12),
            chunk_hex,
            hex(&ad),
            hex(&macs),
            hex(&cipher)
        ));
        if !macs.is_empty() {
            let mut bad_macs = macs.clone();
            bad_macs[0] ^= 0xff;
            inputs.push(format!(
                "crypto_aead_inc_read_ietf {} {} {} {} {} {}",
                hex(&key),
                hex(&nonce12),
                chunk_hex,
                hex(&ad),
                hex(&bad_macs),
                hex(&cipher)
            ));
        }
    }

    assert!(inputs.len() >= 20_000, "aead cases: {}", inputs.len());
    eprintln!("differential_aead: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// x25519 (public key, DH, inverse, dirty variants, edge scalars)
// ---------------------------------------------------------------------------

#[test]
fn differential_x25519() {
    const SEED: u64 = 0x6a09_e667_f3bc_c909;
    eprintln!("differential_x25519: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    for _ in 0..2900 {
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

    // Edge scalars: all-zero, all-0xff, high bit, small values, L and L-1,
    // and the field prime encodings.
    let mut l_minus_1 = order_l();
    l_minus_1[0] -= 1;
    let edge_scalars: Vec<[u8; 32]> = vec![
        [0u8; 32],
        [0xffu8; 32],
        {
            let mut high = [0u8; 32];
            high[31] = 0x80;
            high
        },
        {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        },
        {
            let mut nine = [0u8; 32];
            nine[0] = 9;
            nine
        },
        order_l(),
        l_minus_1,
        field_p(),
    ];
    let base = {
        let mut b = [0u8; 32];
        b[0] = 9;
        b
    };
    for sk in &edge_scalars {
        inputs.push(format!("crypto_x25519_public_key {}", hex(sk)));
        inputs.push(format!("crypto_x25519 {} {}", hex(sk), hex(&base)));
        inputs.push(format!("crypto_x25519_inverse {} {}", hex(sk), hex(&base)));
        inputs.push(format!("crypto_x25519_dirty_small {}", hex(sk)));
        inputs.push(format!("crypto_x25519_dirty_fast {}", hex(sk)));
    }

    assert!(inputs.len() >= 20_000, "x25519 cases: {}", inputs.len());
    eprintln!("differential_x25519: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// eddsa (sign/verify/key pair, flipped bits, non-canonical S, small-order and
// non-canonical points)
// ---------------------------------------------------------------------------

#[test]
fn differential_eddsa() {
    const SEED: u64 = 0x94d0_49bb_1331_11eb;
    eprintln!("differential_eddsa: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    // key_pair, sign, sign_check, scalarbase, trim_scalar, reduce, mul_add.
    for _ in 0..1800 {
        let seed = rng.bytes(32);
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        inputs.push(format!("crypto_eddsa_key_pair {}", hex(&seed)));
        inputs.push(format!(
            "crypto_eddsa_sign_check {} {}",
            hex(&seed),
            hex(&msg)
        ));

        let sk = rng.bytes(64);
        inputs.push(format!("crypto_eddsa_sign {} {}", hex(&sk), hex(&msg)));

        let scalar = rng.bytes(32);
        inputs.push(format!("crypto_eddsa_scalarbase {}", hex(&scalar)));
        inputs.push(format!("crypto_eddsa_trim_scalar {}", hex(&scalar)));

        let expanded = rng.bytes(64);
        inputs.push(format!("crypto_eddsa_reduce {}", hex(&expanded)));

        let (a, b, c) = (rng.bytes(32), rng.bytes(32), rng.bytes(32));
        inputs.push(format!(
            "crypto_eddsa_mul_add {} {} {}",
            hex(&a),
            hex(&b),
            hex(&c)
        ));
    }

    // check and check_equation on arbitrary (possibly invalid) inputs.
    for _ in 0..1600 {
        let sig = rng.bytes(64);
        let pk = rng.bytes(32);
        let h = rng.bytes(32);
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&sig),
            hex(&pk),
            hex(&msg)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&sig),
            hex(&pk),
            hex(&h)
        ));
    }

    // Valid signatures with a flipped bit in sig / pk / msg.
    for _ in 0..900 {
        let mut seed: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        let mut sk = [0u8; 64];
        let mut pk = [0u8; 32];
        crypto_eddsa_key_pair(&mut sk, &mut pk, &mut seed);
        let mut sig = [0u8; 64];
        crypto_eddsa_sign(&mut sig, &sk, &msg);

        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&sig),
            hex(&pk),
            hex(&msg)
        ));
        let mut bad_sig = sig;
        let bit = (rng.next() as usize) % 512;
        bad_sig[bit / 8] ^= 1 << (bit % 8);
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&bad_sig),
            hex(&pk),
            hex(&msg)
        ));
        let mut bad_pk = pk;
        let bit = (rng.next() as usize) % 256;
        bad_pk[bit / 8] ^= 1 << (bit % 8);
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&sig),
            hex(&bad_pk),
            hex(&msg)
        ));
        if !msg.is_empty() {
            let mut bad_msg = msg.clone();
            let bit = (rng.next() as usize) % (msg.len() * 8);
            bad_msg[bit / 8] ^= 1 << (bit % 8);
            inputs.push(format!(
                "crypto_eddsa_check {} {} {}",
                hex(&sig),
                hex(&pk),
                hex(&bad_msg)
            ));
        }
    }

    // Non-canonical S (S >= L): S + L, S = L and S = all-0xff must be rejected
    // by both check and check_equation, while the original signature passes.
    let l = order_l();
    for _ in 0..400 {
        let mut seed: [u8; 32] = rng.bytes(32).as_slice().try_into().unwrap();
        let len = pick_len(&mut rng);
        let msg = rng.bytes(len);
        let mut sk = [0u8; 64];
        let mut pk = [0u8; 32];
        crypto_eddsa_key_pair(&mut sk, &mut pk, &mut seed);
        let mut sig = [0u8; 64];
        crypto_eddsa_sign(&mut sig, &sk, &msg);
        let h = eddsa_h((&sig[..32]).try_into().unwrap(), &pk, &msg);

        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&sig),
            hex(&pk),
            hex(&h)
        ));

        let mut s_plus_l = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = sig[32 + i] as u16 + l[i] as u16 + carry;
            s_plus_l[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&s_plus_l),
            hex(&pk),
            hex(&msg)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&s_plus_l),
            hex(&pk),
            hex(&h)
        ));

        let mut s_eq_l = sig;
        s_eq_l[32..].copy_from_slice(&l);
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&s_eq_l),
            hex(&pk),
            hex(&msg)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&s_eq_l),
            hex(&pk),
            hex(&h)
        ));

        let mut s_ff = sig;
        s_ff[32..].fill(0xff);
        inputs.push(format!(
            "crypto_eddsa_check {} {} {}",
            hex(&s_ff),
            hex(&pk),
            hex(&msg)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&s_ff),
            hex(&pk),
            hex(&h)
        ));
    }

    // Small-order and non-canonical public keys (and as R), plus a few extra
    // non-canonical encodings.
    let zeros64 = [0u8; 64];
    let zeros32 = [0u8; 32];
    let mut bad_points = small_order_points();
    bad_points.push([0xffu8; 32]);
    for pt in &bad_points {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(pt);
        inputs.push(format!(
            "crypto_eddsa_check {} {} -",
            hex(&zeros64),
            hex(pt)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&zeros64),
            hex(pt),
            hex(&zeros32)
        ));
        inputs.push(format!(
            "crypto_eddsa_check {} {} -",
            hex(&sig),
            hex(&zeros32)
        ));
        inputs.push(format!(
            "crypto_eddsa_check_equation {} {} {}",
            hex(&sig),
            hex(&zeros32),
            hex(&zeros32)
        ));
    }

    assert!(inputs.len() >= 20_000, "eddsa cases: {}", inputs.len());
    eprintln!("differential_eddsa: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// elligator (map/rev/key_pair, random tweaks)
// ---------------------------------------------------------------------------

#[test]
fn differential_elligator() {
    const SEED: u64 = 0xa54f_f53a_5f1d_36f1;
    eprintln!("differential_elligator: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    for _ in 0..7000 {
        let hidden = rng.bytes(32);
        let curve = rng.bytes(32);
        let tweak = rng.bytes(1);
        let seed = rng.bytes(32);
        inputs.push(format!("crypto_elligator_map {}", hex(&hidden)));
        inputs.push(format!(
            "crypto_elligator_rev {} {}",
            hex(&curve),
            hex(&tweak)
        ));
        inputs.push(format!("crypto_elligator_key_pair {}", hex(&seed)));
    }
    // Edge tweaks 0 and 1 exercise both representable branches of `rev`.
    for tweak in [0u8, 1] {
        for _ in 0..1500 {
            let curve = rng.bytes(32);
            inputs.push(format!(
                "crypto_elligator_rev {} {}",
                hex(&curve),
                hex(&[tweak])
            ));
        }
    }

    assert!(inputs.len() >= 20_000, "elligator cases: {}", inputs.len());
    eprintln!("differential_elligator: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}

// ---------------------------------------------------------------------------
// argon2 (small bounded costs)
// ---------------------------------------------------------------------------

#[test]
fn differential_argon2() {
    const SEED: u64 = 0xcbbb_9d5d_c105_9ed8;
    eprintln!("differential_argon2: seed {SEED:#018x}");
    let mut rng = Rng::new(SEED);
    let mut inputs = Vec::new();

    // Small nb_blocks (8/16/32), all three variants, single lane, and both
    // absent (empty) and non-empty key/ad.
    for &(algorithm, nb_blocks) in [
        (CRYPTO_ARGON2_D, 8u32),
        (CRYPTO_ARGON2_I, 8u32),
        (CRYPTO_ARGON2_ID, 8u32),
        (CRYPTO_ARGON2_D, 16u32),
        (CRYPTO_ARGON2_I, 16u32),
        (CRYPTO_ARGON2_ID, 16u32),
        (CRYPTO_ARGON2_D, 32u32),
        (CRYPTO_ARGON2_I, 32u32),
        (CRYPTO_ARGON2_ID, 32u32),
    ]
    .iter()
    {
        for _ in 0..68 {
            let pass = rng.bytes_mod(40);
            let salt = rng.bytes_mod(17);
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
                u32_hex(32),
                hex(&cfg),
                hex(&pass),
                hex(&salt),
                hex(&key),
                hex(&ad)
            ));
        }
    }

    assert!(inputs.len() >= 500, "argon2 cases: {}", inputs.len());
    eprintln!("differential_argon2: {} cases", inputs.len());
    compare_seed(SEED, &inputs, run_rust);
}
