#![forbid(unsafe_code)]
#![allow(dead_code)] // shared helper module; each test binary uses a different subset

//! Test helper: builds the upstream C oracle and drives it over a line-based
//! hex protocol.  This is how the Rust port is differentially tested against
//! the tagged C implementation.
//!
//! Protocol (one line per call, exactly one output line per input line):
//!   `<op> <hex-arg1> <hex-arg2> ... <hex-argN>`
//! All arguments are hex-encoded byte strings; the empty byte string is
//! written as the token `-`.  Unknown or malformed operations reply `ERR` on
//! their line.  The oracle is a make-built C binary driven over stdin/stdout,
//! so the crate itself contains no `unsafe` anywhere.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Hex-encode bytes; the empty byte string is `-`.
pub fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex"),
    }
}

/// Decode a hex token; `-` and the empty string both decode to the empty
/// byte string.
pub fn unhex(text: &str) -> Vec<u8> {
    if text.is_empty() || text == "-" {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    assert!(
        bytes.len().is_multiple_of(2),
        "odd-length hex field: {text}"
    );
    (0..bytes.len() / 2)
        .map(|i| (hex_val(bytes[2 * i]) << 4) | hex_val(bytes[2 * i + 1]))
        .collect()
}

/// Resolve an upstream vector file relative to the package root, computed at
/// RUNTIME so a cached test binary keeps working after the source dir moves.
pub fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("upstream/tests/gen/vectors")
        .join(name)
}

enum Oracle {
    Built(PathBuf),
    /// `MONOCYPHER_NO_ORACLE=1`: the differential tests are allowed to skip.
    Disabled,
    /// The oracle could not be built; differential tests must fail with this
    /// reason rather than skip silently.
    Failed(String),
}

fn oracle() -> &'static Oracle {
    static ORACLE: OnceLock<Oracle> = OnceLock::new();
    ORACLE.get_or_init(|| {
        if std::env::var("MONOCYPHER_NO_ORACLE").as_deref() == Ok("1") {
            return Oracle::Disabled;
        }
        let manifest_dir =
            PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        // Build the oracle under CARGO_TARGET_DIR when it is set, otherwise in a
        // per-user directory under the system temp dir.  Never a relative `target/`.
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("monocypher-rs-c-oracle"));
        let bin = target_dir.join("c-oracle");
        match Command::new("make")
            .current_dir(&manifest_dir)
            .env("CARGO_TARGET_DIR", &target_dir)
            .output()
        {
            Ok(output) if output.status.success() && bin.is_file() => Oracle::Built(bin),
            Ok(output) => Oracle::Failed(format!(
                "make exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(e) => Oracle::Failed(format!("could not run make to build the C oracle: {e}")),
        }
    })
}

/// Returns the oracle binary, or `None` when `MONOCYPHER_NO_ORACLE=1` asks the
/// caller to skip.  Panics with the reason when the oracle cannot be built, so
/// a differential test never fails silently.
pub fn require_oracle() -> Option<&'static Path> {
    match oracle() {
        Oracle::Built(bin) => Some(bin.as_path()),
        Oracle::Disabled => {
            eprintln!("SKIPPED: no oracle");
            None
        }
        Oracle::Failed(reason) => panic!("C oracle unavailable: {reason}"),
    }
}

/// Send a batch of command lines to the C oracle, returning one output line per
/// input line.  Panics with the reason if the oracle cannot be built or run.
pub fn run_c(inputs: &[String]) -> Vec<String> {
    let bin = match oracle() {
        Oracle::Built(bin) => bin,
        Oracle::Disabled => panic!("C oracle disabled by MONOCYPHER_NO_ORACLE=1"),
        Oracle::Failed(reason) => panic!("C oracle unavailable: {reason}"),
    };
    let mut payload = inputs.join("\n");
    payload.push('\n');
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
    let output = child.wait_with_output().unwrap();
    let write_result = writer.join().unwrap();
    assert!(
        output.status.success(),
        "oracle failed: status={:?} stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    write_result.unwrap_or_else(|e| panic!("failed to write to the C oracle: {e}"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
    assert_eq!(
        lines.len(),
        inputs.len(),
        "oracle returned {} lines for {} inputs",
        lines.len(),
        inputs.len()
    );
    lines
}

/// Compare Rust vs the C oracle for a batch of inputs.
///
/// With `MONOCYPHER_NO_ORACLE=1` the test skips (printing `SKIPPED: no oracle`);
/// otherwise a missing or failed oracle makes the test FAIL with the reason.
///
/// `run_rust(input)` is invoked once per input line and must return the Rust
/// output line in the same format as the oracle.
pub fn compare<F: Fn(&str) -> String>(inputs: &[String], run_rust: F) {
    if require_oracle().is_none() {
        return; // skipped: MONOCYPHER_NO_ORACLE=1
    }
    let expected = run_c(inputs);
    let mut failures = Vec::new();
    for (input, expected) in inputs.iter().zip(expected) {
        let actual = run_rust(input);
        if actual != expected {
            failures.push(format!("input={input}\nC={expected}\nRust={actual}"));
            if failures.len() >= 5 {
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// Fixed message-length set used by the differential tests (boundaries around
/// the 64-byte ChaCha block, the 128-byte BLAKE2b block and powers of two).
pub const LENGTHS: &[usize] = &[0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257];

/// Small deterministic PRNG (no `rand` dependency).
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        let mut i = 0;
        while i < n {
            let v = self.next();
            for j in 0..8 {
                if i >= n {
                    break;
                }
                out[i] = (v >> (8 * j)) as u8;
                i += 1;
            }
        }
        out
    }

    /// `bytes` with a random length in `[0, max)`.
    pub fn bytes_mod(&mut self, max: usize) -> Vec<u8> {
        let n = (self.next() as usize) % max;
        self.bytes(n)
    }

    /// `bytes` with a random length in `[lo, hi]` (inclusive).
    pub fn bytes_range(&mut self, lo: usize, hi: usize) -> Vec<u8> {
        let n = lo + (self.next() as usize) % (hi - lo + 1);
        self.bytes(n)
    }
}

/// Hex-encode a `u32` as a 4-byte little-endian protocol field.
pub fn u32_hex(v: u32) -> String {
    hex(&v.to_le_bytes())
}

/// Hex-encode a `u64` as an 8-byte little-endian protocol field.
pub fn u64_hex(v: u64) -> String {
    hex(&v.to_le_bytes())
}

/// Parse an upstream vector file into a list of records.
///
/// Each record is a list of byte-vector fields.  Records are separated by blank
/// lines, one field per line, and each hex field ends in `:`.  Lines starting
/// with `#` are comments and ignored.  Only records with exactly `record_size`
/// fields are returned.
pub fn parse_vectors(path: &Path, record_size: usize) -> Vec<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(path).unwrap();
    let mut records = Vec::new();
    let mut record: Vec<Vec<u8>> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            if !record.is_empty() {
                records.push(std::mem::take(&mut record));
            }
            continue;
        }
        let field = line.strip_suffix(':').unwrap_or(line);
        record.push(unhex(field));
    }
    if !record.is_empty() {
        records.push(record);
    }
    records
        .into_iter()
        .filter(|r| r.len() == record_size)
        .collect()
}
