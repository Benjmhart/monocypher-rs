# Upstream source

- Project: [LoupVaillant/Monocypher](https://github.com/LoupVaillant/Monocypher)
- Release tag: [`v4.0.3`](https://github.com/LoupVaillant/Monocypher/releases/tag/4.0.3)
- Tagged commit: `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`
- Retrieved: 2026-12-20 from `https://github.com/LoupVaillant/Monocypher/archive/refs/tags/4.0.3.tar.gz`
- License: BSD-2-Clause OR CC0-1.0 (dual-licensed; see `upstream/LICENCE.md`)

The `upstream/` directory is the unmodified tagged archive with its top-level
directory removed. The C sources are used only as a reference implementation
and for the differential oracle; they are **not** linked into the Rust library.

## Directory layout within `upstream/`

- `src/monocypher.c`, `src/monocypher.h` — the core library (the port target)
- `src/optional/monocypher-ed25519.c`, `src/optional/monocypher-ed25519.h` —
  optional Ed25519 support (not ported)
- `tests/` — upstream test suite, generators, and pre-computed test vectors
  (`tests/gen/vectors/`)
- `LICENCE.md`, `AUTHORS.md` — licence and contributor information

## Changes relative to upstream

None — the `upstream/` directory is the unmodified tagged archive with its
top-level directory removed. All porting work is in the Rust crate
(`src/`, `src/fe.rs`, `tests/`, etc.).