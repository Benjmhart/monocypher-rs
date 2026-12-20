#![forbid(unsafe_code)]

mod common;
use common::{Rng, compare, hex, unhex};
use monocypher_rs::{crypto_verify16, crypto_verify32, crypto_verify64};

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
        _ => panic!("bad op"),
    }
}

#[test]
fn differential_verify() {
    let mut rng = Rng::new(0x0123_4567_89ab_cdef);
    let mut inputs = Vec::new();
    // Equal and all-different pairs for each size.
    for size in [16usize, 32, 64] {
        let zeros = vec![0u8; size];
        let ones = vec![1u8; size];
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
    }
    // Random pairs.
    for _ in 0..4000 {
        let size = [16, 32, 64][(rng.next() as usize) % 3];
        let a = rng.bytes(size);
        let mut b = rng.bytes(size);
        // Half the time make them equal to exercise the accept path more.
        if (rng.next() & 1) == 0 {
            b = a.clone();
        }
        inputs.push(format!("crypto_verify{size} {} {}", hex(&a), hex(&b)));
    }
    eprintln!("differential_verify: {} cases", inputs.len());
    compare(&inputs, run_rust);
}
