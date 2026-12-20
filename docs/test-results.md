# Test results

Command (debug profile, C oracle built and differential tests actually run):

```
CI=1 cargo test
```

The C oracle is built with the system C compiler (`CC`, `CPPFLAGS` and `CFLAGS` are honoured).

```
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.32s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.23s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.17s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.16s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.42s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.39s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Differential case counts (from `cargo test -- --nocapture`):

```
differential_aead_incremental: 185 cases
differential_aead_lock_unlock: 2828 cases
differential_argon2: 540 cases
differential_blake2b: 5632 cases
differential_chacha20: 2272 cases
differential_eddsa: 4498 cases
differential_elligator: 4500 cases
differential_poly1305: 2272 cases
differential_verify: 4006 cases
differential_x25519: 10500 cases
```

With `MONOCYPHER_NO_ORACLE=1` every differential test prints
`SKIPPED: no oracle` and skips; otherwise a missing or failed oracle makes the
differential test FAIL with the build/run reason.

Command: `cargo clippy --all-targets -- -D warnings` -> clean.
