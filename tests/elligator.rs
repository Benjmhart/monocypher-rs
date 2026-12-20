#![forbid(unsafe_code)]

mod common;
use common::{compare, hex, parse_vectors, unhex, vector_path, Rng};
use monocypher_rs::{
    crypto_elligator_key_pair, crypto_elligator_map, crypto_elligator_rev,
};

fn run_rust(input: &str) -> String {
    let parts: Vec<&str> = input.split(' ').collect();
    match parts[0] {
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
        _ => panic!("bad op"),
    }
}

#[test]
fn upstream_elligator_dir_vectors() {
    let vectors = parse_vectors(&vector_path("elligator_dir"), 2);
    assert_eq!(vectors.len(), 38, "elligator_dir vector count");
    for v in vectors {
        let hidden: [u8; 32] = v[0].as_slice().try_into().unwrap();
        let expected = &v[1];
        let mut curve = [0u8; 32];
        crypto_elligator_map(&mut curve, &hidden);
        assert_eq!(&curve, expected.as_slice(), "elligator_map mismatch");
    }
}

#[test]
fn upstream_elligator_inv_vectors() {
    let vectors = parse_vectors(&vector_path("elligator_inv"), 4);
    assert_eq!(vectors.len(), 3, "elligator_inv vector count");
    for v in vectors {
        let curve: [u8; 32] = v[0].as_slice().try_into().unwrap();
        let tweak = v[1][0];
        let status = &v[2];
        let mut hidden = [0u8; 32];
        let rc = crypto_elligator_rev(&mut hidden, &curve, tweak);
        let expect_ok = status.as_slice() == [0u8];
        if expect_ok {
            assert_eq!(rc, 0, "elligator_rev unexpectedly failed");
            assert_eq!(&hidden, v[3].as_slice(), "elligator_rev hidden mismatch");
        } else {
            assert_eq!(rc, -1, "elligator_rev unexpectedly succeeded");
        }
    }
}

#[test]
fn differential_elligator() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut inputs = Vec::new();
    for _ in 0..1500 {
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
    eprintln!("differential_elligator: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
