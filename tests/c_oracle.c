#define _POSIX_C_SOURCE 200809L
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define MAX_LEN (1u << 20)

static u8 argon2_work_area[64 * 1024]; // 64 blocks max

static void put_hex(const u8 *data, size_t len) {
    static const char *digits = "0123456789abcdef";
    if (!data || !len) { putchar('-'); return; }
    for (size_t i = 0; i < len; i++) {
        putchar(digits[data[i] >> 4]);
        putchar(digits[data[i] & 15]);
    }
}

static int hex_digit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode a hex token.  "-" is the empty byte string (so an empty argument can
 * be represented), matching the Rust side's hex()/unhex() helpers. */
static int get_hex(const char *s, u8 *out, size_t maxlen) {
    if (s[0] == '-' && s[1] == 0) return 0;
    size_t len = strlen(s);
    if (len % 2) return -1;
    size_t n = len / 2;
    if (n > maxlen) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_digit((unsigned char)s[i * 2]);
        int lo = hex_digit((unsigned char)s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (u8)((hi << 4) | lo);
    }
    return (int)n;
}

static u32 read_u32_le(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 read_u64_le(const u8 *p) {
    u64 v = 0;
    for (int i = 0; i < 8; i++) v |= ((u64)p[i]) << (8 * i);
    return v;
}

/* Split line into op + args.  Returns the number of tokens, or -1 if there are
 * too many.  Empty arguments are represented by the token "-". */
static int split_args(char *line, char **args, int maxargs) {
    int nargs = 0;
    char *p = line;
    args[nargs++] = p; // operation
    while (*p && *p != ' ') p++;
    if (*p) { *p = 0; p++; }
    while (*p) {
        if (nargs >= maxargs) return -1;
        args[nargs++] = p;
        while (*p && *p != ' ') p++;
        if (*p) { *p = 0; p++; }
    }
    return nargs;
}

/* SHA-512 reduced h_ram from the optional Ed25519 module:
 *   h_ram = SHA-512(sig[0..32] || pk || msg) mod L
 * This is what upstream crypto_ed25519_check computes internally; the oracle
 * exposes it so the Rust core crypto_eddsa_check_equation can be checked
 * against the official ed_25519_check vectors without porting SHA-512. */
static void ed25519_hram(u8 out[32], const u8 *sig, const u8 *pk,
                         const u8 *msg, size_t msg_size) {
    u8 hash[64];
    crypto_sha512_ctx ctx;
    crypto_sha512_init(&ctx);
    crypto_sha512_update(&ctx, sig, 32);
    crypto_sha512_update(&ctx, pk, 32);
    crypto_sha512_update(&ctx, msg, msg_size);
    crypto_sha512_final(&ctx, hash);
    crypto_eddsa_reduce(out, hash);
}

/* Incremental helpers, used to mirror the Rust incremental tests. */
static void poly1305_inc(u8 *mac, const u8 *key, const u8 *msg, size_t msg_size,
                         size_t chunk) {
    crypto_poly1305_ctx ctx;
    crypto_poly1305_init(&ctx, key);
    size_t off = 0;
    while (off < msg_size) {
        size_t n = msg_size - off < chunk ? msg_size - off : chunk;
        crypto_poly1305_update(&ctx, msg + off, n);
        off += n;
    }
    crypto_poly1305_final(&ctx, mac);
}

static void blake2b_inc(u8 *hash, size_t hash_size, const u8 *key, size_t key_size,
                        const u8 *msg, size_t msg_size, size_t chunk) {
    crypto_blake2b_ctx ctx;
    if (key_size) {
        crypto_blake2b_keyed_init(&ctx, hash_size, key, key_size);
    } else {
        crypto_blake2b_init(&ctx, hash_size);
    }
    size_t off = 0;
    while (off < msg_size) {
        size_t n = msg_size - off < chunk ? msg_size - off : chunk;
        crypto_blake2b_update(&ctx, msg + off, n);
        off += n;
    }
    crypto_blake2b_final(&ctx, hash);
}

/* Writes plain_size bytes of ciphertext and (nchunks*16) bytes of macs. */
static void aead_inc_write_ctx(u8 *ct, u8 *macs, crypto_aead_ctx *ctx,
                               size_t chunk, const u8 *ad, size_t ad_size,
                               const u8 *plain, size_t plain_size) {
    size_t off = 0;
    while (off < plain_size) {
        size_t n = plain_size - off < chunk ? plain_size - off : chunk;
        crypto_aead_write(ctx, ct + off, macs + (off / chunk) * 16,
                          ad, ad_size, plain + off, n);
        off += n;
    }
}

static void aead_inc_write(u8 *ct, u8 *macs, const u8 *key, const u8 *nonce,
                           size_t chunk, const u8 *ad, size_t ad_size,
                           const u8 *plain, size_t plain_size) {
    crypto_aead_ctx ctx;
    crypto_aead_init_x(&ctx, key, nonce);
    aead_inc_write_ctx(ct, macs, &ctx, chunk, ad, ad_size, plain, plain_size);
}

/* Returns 0 if every chunk authenticated, -1 otherwise. */
static int aead_inc_read_ctx(u8 *pt, crypto_aead_ctx *ctx, size_t chunk,
                             const u8 *ad, size_t ad_size, const u8 *macs,
                             const u8 *ct, size_t ct_size) {
    int rc = 0;
    size_t off = 0;
    while (off < ct_size) {
        size_t n = ct_size - off < chunk ? ct_size - off : chunk;
        if (crypto_aead_read(ctx, pt + off, macs + (off / chunk) * 16,
                             ad, ad_size, ct + off, n) != 0) {
            rc = -1;
        }
        off += n;
    }
    return rc;
}

static int aead_inc_read(u8 *pt, const u8 *key, const u8 *nonce, size_t chunk,
                         const u8 *ad, size_t ad_size, const u8 *macs,
                         const u8 *ct, size_t ct_size) {
    crypto_aead_ctx ctx;
    crypto_aead_init_x(&ctx, key, nonce);
    return aead_inc_read_ctx(pt, &ctx, chunk, ad, ad_size, macs, ct, ct_size);
}

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    while ((got = getline(&line, &cap, stdin)) >= 0) {
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) line[--got] = 0;
        if (!got) { puts("ERR"); continue; }

        char *args[8];
        int nargs = split_args(line, args, 8);
        if (nargs < 1) { puts("ERR"); continue; }
        const char *op = args[0];

        static u8 a1[MAX_LEN], a2[MAX_LEN], a3[MAX_LEN], a4[MAX_LEN], a5[MAX_LEN], a6[MAX_LEN];
        int n1 = 0, n2 = 0, n3 = 0, n4 = 0, n5 = 0, n6 = 0;
        u8 *arrs[6] = {a1, a2, a3, a4, a5, a6};
        int *ns[6] = {&n1, &n2, &n3, &n4, &n5, &n6};
        int bad = 0;
        for (int i = 1; i < nargs && i <= 6; i++) {
            *ns[i - 1] = get_hex(args[i], arrs[i - 1], MAX_LEN);
            if (*ns[i - 1] < 0) bad = 1;
        }
        if (bad) { puts("ERR"); continue; }

        if (!strcmp(op, "crypto_verify16")) {
            if (n1 != 16 || n2 != 16) { puts("ERR"); continue; }
            printf("%d\n", crypto_verify16(a1, a2));
        } else if (!strcmp(op, "crypto_verify32")) {
            if (n1 != 32 || n2 != 32) { puts("ERR"); continue; }
            printf("%d\n", crypto_verify32(a1, a2));
        } else if (!strcmp(op, "crypto_verify64")) {
            if (n1 != 64 || n2 != 64) { puts("ERR"); continue; }
            printf("%d\n", crypto_verify64(a1, a2));
        } else if (!strcmp(op, "crypto_chacha20_djb")) {
            // key(32) nonce(8) ctr(8) plain(var)
            if (n1 != 32 || n2 != 8 || n3 != 8) { puts("ERR"); continue; }
            static u8 out[MAX_LEN];
            size_t olen = (size_t)n4;
            u64 new_ctr = crypto_chacha20_djb(out, n4 ? a4 : NULL, olen, a1, a2, read_u64_le(a3));
            put_hex(out, olen);
            putchar(' ');
            u8 ctrb[8];
            for (int i = 0; i < 8; i++) ctrb[i] = (u8)(new_ctr >> (8 * i));
            put_hex(ctrb, 8);
            putchar('\n');
        } else if (!strcmp(op, "crypto_chacha20_ietf")) {
            // key(32) nonce(12) ctr(4) plain(var)
            if (n1 != 32 || n2 != 12 || n3 != 4) { puts("ERR"); continue; }
            static u8 out[MAX_LEN];
            size_t olen = (size_t)n4;
            u32 new_ctr = crypto_chacha20_ietf(out, n4 ? a4 : NULL, olen, a1, a2, read_u32_le(a3));
            put_hex(out, olen);
            putchar(' ');
            u8 ctrb[4];
            for (int i = 0; i < 4; i++) ctrb[i] = (u8)(new_ctr >> (8 * i));
            put_hex(ctrb, 4);
            putchar('\n');
        } else if (!strcmp(op, "crypto_chacha20_x")) {
            // key(32) nonce(24) ctr(8) plain(var)
            if (n1 != 32 || n2 != 24 || n3 != 8) { puts("ERR"); continue; }
            static u8 out[MAX_LEN];
            size_t olen = (size_t)n4;
            u64 new_ctr = crypto_chacha20_x(out, n4 ? a4 : NULL, olen, a1, a2, read_u64_le(a3));
            put_hex(out, olen);
            putchar(' ');
            u8 ctrb[8];
            for (int i = 0; i < 8; i++) ctrb[i] = (u8)(new_ctr >> (8 * i));
            put_hex(ctrb, 8);
            putchar('\n');
        } else if (!strcmp(op, "crypto_chacha20_h")) {
            if (n1 != 32 || n2 != 16) { puts("ERR"); continue; }
            u8 out[32];
            crypto_chacha20_h(out, a1, a2);
            put_hex(out, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_poly1305")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 mac[16];
            crypto_poly1305(mac, a2, (size_t)n2, a1);
            put_hex(mac, 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_poly1305_inc")) {
            // key(32) msg(var) chunk(4)
            if (n1 != 32 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            u8 mac[16];
            poly1305_inc(mac, a1, a2, (size_t)n2, chunk);
            put_hex(mac, 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_blake2b")) {
            // hash_size(4) msg(var)
            if (n1 != 4) { puts("ERR"); continue; }
            u32 hash_size = read_u32_le(a1);
            if (hash_size > MAX_LEN) { puts("ERR"); continue; }
            static u8 out[MAX_LEN];
            crypto_blake2b(out, hash_size, a2, (size_t)n2);
            put_hex(out, hash_size);
            putchar('\n');
        } else if (!strcmp(op, "crypto_blake2b_keyed")) {
            // hash_size(4) key(var) msg(var)
            if (n1 != 4) { puts("ERR"); continue; }
            u32 hash_size = read_u32_le(a1);
            if (hash_size > MAX_LEN) { puts("ERR"); continue; }
            static u8 out[MAX_LEN];
            crypto_blake2b_keyed(out, hash_size, a2, (size_t)n2, a3, (size_t)n3);
            put_hex(out, hash_size);
            putchar('\n');
        } else if (!strcmp(op, "crypto_blake2b_inc")) {
            // hash_size(4) key(var) msg(var) chunk(4)
            if (n1 != 4 || n4 != 4) { puts("ERR"); continue; }
            u32 hash_size = read_u32_le(a1);
            u32 chunk = read_u32_le(a4);
            if (hash_size > MAX_LEN) { puts("ERR"); continue; }
            if (chunk == 0) chunk = 1;
            static u8 out[MAX_LEN];
            blake2b_inc(out, hash_size, a2, (size_t)n2, a3, (size_t)n3, chunk);
            put_hex(out, hash_size);
            putchar('\n');
        } else if (!strcmp(op, "crypto_argon2")) {
            // hash_size(4) config(16) pass(var) salt(var) key(var) ad(var)
            if (n1 != 4 || n2 != 16) { puts("ERR"); continue; }
            u32 hash_size = read_u32_le(a1);
            if (hash_size > MAX_LEN) { puts("ERR"); continue; }
            crypto_argon2_config config;
            config.algorithm = read_u32_le(a2);
            config.nb_blocks = read_u32_le(a2 + 4);
            config.nb_passes = read_u32_le(a2 + 8);
            config.nb_lanes  = read_u32_le(a2 + 12);
            if (config.nb_blocks > 64) { puts("ERR"); continue; }
            crypto_argon2_inputs inputs = { a3, a4, (u32)n3, (u32)n4 };
            crypto_argon2_extras extras = { n5 ? a5 : NULL, n6 ? a6 : NULL, (u32)n5, (u32)n6 };
            static u8 out[MAX_LEN];
            crypto_argon2(out, hash_size, argon2_work_area, config, inputs, extras);
            put_hex(out, hash_size);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519_public_key")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 pk[32];
            crypto_x25519_public_key(pk, a1);
            put_hex(pk, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519")) {
            if (n1 != 32 || n2 != 32) { puts("ERR"); continue; }
            u8 ss[32];
            crypto_x25519(ss, a1, a2);
            put_hex(ss, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519_to_eddsa")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 ed[32];
            crypto_x25519_to_eddsa(ed, a1);
            put_hex(ed, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_to_x25519")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 x2[32];
            crypto_eddsa_to_x25519(x2, a1);
            put_hex(x2, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519_inverse")) {
            if (n1 != 32 || n2 != 32) { puts("ERR"); continue; }
            u8 bs[32];
            crypto_x25519_inverse(bs, a1, a2);
            put_hex(bs, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519_dirty_small")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 pk[32];
            crypto_x25519_dirty_small(pk, a1);
            put_hex(pk, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_x25519_dirty_fast")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 pk[32];
            crypto_x25519_dirty_fast(pk, a1);
            put_hex(pk, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_key_pair")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 sk[64], pk[32];
            crypto_eddsa_key_pair(sk, pk, a1);
            put_hex(sk, 64);
            putchar(' ');
            put_hex(pk, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_sign")) {
            if (n1 != 64) { puts("ERR"); continue; }
            u8 sig[64];
            crypto_eddsa_sign(sig, a1, a2, (size_t)n2);
            put_hex(sig, 64);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_check")) {
            if (n1 != 64 || n2 != 32) { puts("ERR"); continue; }
            printf("%d\n", crypto_eddsa_check(a1, a2, a3, (size_t)n3));
        } else if (!strcmp(op, "crypto_eddsa_sign_check")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 sk[64], pk[32], sig[64];
            crypto_eddsa_key_pair(sk, pk, a1);
            crypto_eddsa_sign(sig, sk, a2, (size_t)n2);
            int rc = crypto_eddsa_check(sig, pk, a2, (size_t)n2);
            put_hex(sig, 64);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_trim_scalar")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 out[32];
            crypto_eddsa_trim_scalar(out, a1);
            put_hex(out, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_reduce")) {
            if (n1 != 64) { puts("ERR"); continue; }
            u8 out[32];
            crypto_eddsa_reduce(out, a1);
            put_hex(out, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_mul_add")) {
            if (n1 != 32 || n2 != 32 || n3 != 32) { puts("ERR"); continue; }
            u8 out[32];
            crypto_eddsa_mul_add(out, a1, a2, a3);
            put_hex(out, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_scalarbase")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 out[32];
            crypto_eddsa_scalarbase(out, a1);
            put_hex(out, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_eddsa_check_equation")) {
            if (n1 != 64 || n2 != 32 || n3 != 32) { puts("ERR"); continue; }
            printf("%d\n", crypto_eddsa_check_equation(a1, a2, a3));
        } else if (!strcmp(op, "crypto_ed25519_hram")) {
            // sig(64) pk(32) msg(var) -> reduced h_ram (32)
            if (n1 != 64 || n2 != 32) { puts("ERR"); continue; }
            u8 h[32];
            ed25519_hram(h, a1, a2, a3, (size_t)n3);
            put_hex(h, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_ed25519_check")) {
            // sig(64) pk(32) msg(var) -> 0 (accept) or -1 (reject)
            if (n1 != 64 || n2 != 32) { puts("ERR"); continue; }
            printf("%d\n", crypto_ed25519_check(a1, a2, a3, (size_t)n3));
        } else if (!strcmp(op, "crypto_elligator_map")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 curve[32];
            crypto_elligator_map(curve, a1);
            put_hex(curve, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_elligator_rev")) {
            if (n1 != 32 || n2 != 1) { puts("ERR"); continue; }
            u8 hidden[32] = {0};
            int rc = crypto_elligator_rev(hidden, a1, a2[0]);
            put_hex(hidden, 32);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else if (!strcmp(op, "crypto_elligator_key_pair")) {
            if (n1 != 32) { puts("ERR"); continue; }
            u8 hidden[32], sk[32];
            crypto_elligator_key_pair(hidden, sk, a1);
            put_hex(hidden, 32);
            putchar(' ');
            put_hex(sk, 32);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_lock")) {
            // key(32) nonce(24) ad(var) plain(var)
            if (n1 != 32 || n2 != 24) { puts("ERR"); continue; }
            u8 mac[16];
            static u8 ct[MAX_LEN];
            size_t olen = (size_t)n4;
            crypto_aead_lock(ct, mac, a1, a2, a3, (size_t)n3, a4, olen);
            put_hex(ct, olen);
            putchar(' ');
            put_hex(mac, 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_unlock")) {
            // key(32) nonce(24) ad(var) mac(16) ciphertext(var)
            if (n1 != 32 || n2 != 24 || n4 != 16) { puts("ERR"); continue; }
            static u8 pt[MAX_LEN];
            size_t olen = (size_t)n5;
            memset(pt, 0, olen);
            int rc = crypto_aead_unlock(pt, a4, a1, a2, a3, (size_t)n3, a5, olen);
            put_hex(pt, olen);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_write")) {
            // key(32) nonce(24) chunk(4) ad(var) plain(var)
            if (n1 != 32 || n2 != 24 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n5;
            static u8 ct[MAX_LEN];
            static u8 macs[MAX_LEN];
            aead_inc_write(ct, macs, a1, a2, chunk, a4, (size_t)n4, a5, olen);
            size_t nmacs = (olen + chunk - 1) / chunk;
            put_hex(ct, olen);
            putchar(' ');
            put_hex(macs, nmacs * 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_read")) {
            // key(32) nonce(24) chunk(4) ad(var) macs(var) ciphertext(var)
            if (n1 != 32 || n2 != 24 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n6;
            static u8 pt[MAX_LEN];
            memset(pt, 0, olen);
            int rc = aead_inc_read(pt, a1, a2, chunk, a4, (size_t)n4, a5, a6, olen);
            put_hex(pt, olen);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_write_djb")) {
            // key(32) nonce(8) chunk(4) ad(var) plain(var)
            if (n1 != 32 || n2 != 8 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n5;
            static u8 ct[MAX_LEN];
            static u8 macs[MAX_LEN];
            crypto_aead_ctx ctx;
            crypto_aead_init_djb(&ctx, a1, a2);
            aead_inc_write_ctx(ct, macs, &ctx, chunk, a4, (size_t)n4, a5, olen);
            size_t nmacs = (olen + chunk - 1) / chunk;
            put_hex(ct, olen);
            putchar(' ');
            put_hex(macs, nmacs * 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_read_djb")) {
            // key(32) nonce(8) chunk(4) ad(var) macs(var) ciphertext(var)
            if (n1 != 32 || n2 != 8 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n6;
            static u8 pt[MAX_LEN];
            memset(pt, 0, olen);
            crypto_aead_ctx ctx;
            crypto_aead_init_djb(&ctx, a1, a2);
            int rc = aead_inc_read_ctx(pt, &ctx, chunk, a4, (size_t)n4, a5, a6, olen);
            put_hex(pt, olen);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_write_ietf")) {
            // key(32) nonce(12) chunk(4) ad(var) plain(var)
            if (n1 != 32 || n2 != 12 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n5;
            static u8 ct[MAX_LEN];
            static u8 macs[MAX_LEN];
            crypto_aead_ctx ctx;
            crypto_aead_init_ietf(&ctx, a1, a2);
            aead_inc_write_ctx(ct, macs, &ctx, chunk, a4, (size_t)n4, a5, olen);
            size_t nmacs = (olen + chunk - 1) / chunk;
            put_hex(ct, olen);
            putchar(' ');
            put_hex(macs, nmacs * 16);
            putchar('\n');
        } else if (!strcmp(op, "crypto_aead_inc_read_ietf")) {
            // key(32) nonce(12) chunk(4) ad(var) macs(var) ciphertext(var)
            if (n1 != 32 || n2 != 12 || n3 != 4) { puts("ERR"); continue; }
            u32 chunk = read_u32_le(a3);
            if (chunk == 0) chunk = 1;
            size_t olen = (size_t)n6;
            static u8 pt[MAX_LEN];
            memset(pt, 0, olen);
            crypto_aead_ctx ctx;
            crypto_aead_init_ietf(&ctx, a1, a2);
            int rc = aead_inc_read_ctx(pt, &ctx, chunk, a4, (size_t)n4, a5, a6, olen);
            put_hex(pt, olen);
            putchar(' ');
            printf("%d", rc);
            putchar('\n');
        } else {
            puts("ERR");
        }
    }
    free(line);
    return 0;
}
