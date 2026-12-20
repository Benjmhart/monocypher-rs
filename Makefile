CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra
# The test harness always passes CARGO_TARGET_DIR explicitly (CARGO_TARGET_DIR
# when set, otherwise a directory under the system temp dir), so the oracle is
# never built into a relative `target/`.  This default only serves `make test`
# run by hand.
CARGO_TARGET_DIR ?= /tmp/monocypher-rs-c-oracle
export CARGO_TARGET_DIR

ORACLE := $(CARGO_TARGET_DIR)/c-oracle

.PHONY: all test clean
all: $(ORACLE)

$(ORACLE): tests/c_oracle.c upstream/src/monocypher.c upstream/src/monocypher.h upstream/src/optional/monocypher-ed25519.c upstream/src/optional/monocypher-ed25519.h
	@mkdir -p $(CARGO_TARGET_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Iupstream/src -Iupstream/src/optional tests/c_oracle.c upstream/src/monocypher.c upstream/src/optional/monocypher-ed25519.c -o $@

test: all
	cargo test -j 2

clean:
	cargo clean
	rm -f $(ORACLE)
