/*
 * engram_ed25519.h — Zero-Dependency Pure-C11 RFC 8032 Ed25519 Signing & Verification
 *
 * Implements:
 *   - FIPS 180-4 SHA-512 (streaming Init/Update/Final, zero heap allocations)
 *   - RFC 8032 Ed25519 (GF(2^255 - 19) 16-limb signed int64_t arithmetic, UB-free under UBSan)
 *   - OS CSPRNG key generation (`/dev/urandom` on POSIX, `BCryptGenRandom` on Windows)
 *   - Hex key & signature file I/O + built-in RFC 8032 §7.1 official 3-vector self-test
 *
 * Zero OpenSSL, zero libsodium, zero heap allocations, strict `-std=c11 -O3 -Wpedantic -Wall -Wextra -Werror -fanalyzer`.
 */

#ifndef ENGRAM_ED25519_H
#define ENGRAM_ED25519_H

#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "engram_os.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define ENGRAM_ED25519_SEED_BYTES 32u
#define ENGRAM_ED25519_PK_BYTES   32u
#define ENGRAM_ED25519_SIG_BYTES  64u

/* =========================================================================
 * 1. FIPS 180-4 SHA-512 (Streaming, Pure C11, Zero Heap Allocations)
 * ========================================================================= */

typedef struct {
    uint64_t h[8];
    uint64_t lo_bytes;
    uint64_t hi_bytes;
    uint8_t  buf[128];
    size_t   buf_len;
} EngramSha512Ctx;

static inline uint64_t ed_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t ed_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static inline void ed_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)(v);
}

static inline void engram_sha512_compress(EngramSha512Ctx *ctx, const uint8_t block[128]) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = ed_load_be64(block + (size_t)i * 8u);
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = ed_rotr64(w[i - 15], 1) ^ ed_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ed_rotr64(w[i - 2], 19) ^ ed_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint64_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t S1 = ed_rotr64(e, 14) ^ ed_rotr64(e, 18) ^ ed_rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K[i] + w[i];
        uint64_t S0 = ed_rotr64(a, 28) ^ ed_rotr64(a, 34) ^ ed_rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void engram_sha512_init(EngramSha512Ctx *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL; ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL; ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL; ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL; ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->lo_bytes = 0;
    ctx->hi_bytes = 0;
    ctx->buf_len = 0;
}

static inline void engram_sha512_update(EngramSha512Ctx *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    uint64_t old_lo = ctx->lo_bytes;
    ctx->lo_bytes += (uint64_t)len;
    if (ctx->lo_bytes < old_lo) ctx->hi_bytes++;

    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t take = 128u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 128u) {
            engram_sha512_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (off + 128u <= len) {
        engram_sha512_compress(ctx, data + off);
        off += 128u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static inline void engram_sha512_final(EngramSha512Ctx *ctx, uint8_t out[64]) {
    uint64_t bits_hi = (ctx->hi_bytes << 3) | (ctx->lo_bytes >> 61);
    uint64_t bits_lo = ctx->lo_bytes << 3;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112u) {
        memset(ctx->buf + ctx->buf_len, 0, 128u - ctx->buf_len);
        engram_sha512_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112u - ctx->buf_len);
    ed_store_be64(ctx->buf + 112, bits_hi);
    ed_store_be64(ctx->buf + 120, bits_lo);
    engram_sha512_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; ++i) ed_store_be64(out + (size_t)i * 8u, ctx->h[i]);
    engram_secure_zero(ctx, sizeof(*ctx));
}

/* =========================================================================
 * 2. GF(2^255 - 19) Arithmetic & Extended Twisted Edwards Curve (UB-Free C11)
 * ========================================================================= */

typedef int64_t EdGf[16];

static inline void ed_gf_set(EdGf o, int64_t v) {
    o[0] = v;
    for (int i = 1; i < 16; ++i) o[i] = 0;
}

static inline void ed_gf_copy(EdGf o, const EdGf a) {
    for (int i = 0; i < 16; ++i) o[i] = a[i];
}

static inline void ed_gf_add(EdGf o, const EdGf a, const EdGf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static inline void ed_gf_sub(EdGf o, const EdGf a, const EdGf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static inline void ed_gf_car(EdGf o) {
    for (int i = 0; i < 16; ++i) {
        int64_t v = o[i] + 65536LL;
        int64_t c = (v >= 0) ? (v / 65536LL) : -(((-v) + 65535LL) / 65536LL);
        int64_t d = c - 1LL;
        if (i < 15) o[i + 1] += d;
        else o[0] += d * 38LL;
        o[i] = v - c * 65536LL;
    }
}

static inline void ed_gf_sel(EdGf p, EdGf q, int b) {
    int64_t c = -(int64_t)(b & 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = (p[i] ^ q[i]) & c;
        p[i] ^= t;
        q[i] ^= t;
    }
}

static inline void ed_gf_mul(EdGf o, const EdGf a, const EdGf b) {
    int64_t t[31];
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; ++i) t[i] += 38LL * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    ed_gf_car(o);
    ed_gf_car(o);
}

static inline void ed_gf_sq(EdGf o, const EdGf a) {
    ed_gf_mul(o, a, a);
}

static inline void ed_gf_inv(EdGf o, const EdGf i_in) {
    EdGf c;
    ed_gf_copy(c, i_in);
    for (int a = 253; a >= 0; --a) {
        ed_gf_sq(c, c);
        if (a != 2 && a != 4) ed_gf_mul(c, c, i_in);
    }
    ed_gf_copy(o, c);
}

static inline void ed_gf_pow2523(EdGf o, const EdGf i_in) {
    EdGf c;
    ed_gf_copy(c, i_in);
    for (int a = 250; a >= 0; --a) {
        ed_gf_sq(c, c);
        if (a != 1) ed_gf_mul(c, c, i_in);
    }
    ed_gf_copy(o, c);
}

static inline void ed_gf_pack(uint8_t o[32], const EdGf n) {
    EdGf m, t;
    ed_gf_copy(t, n);
    ed_gf_car(t);
    ed_gf_car(t);
    ed_gf_car(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffedLL;
        for (int i = 1; i < 15; ++i) {
            int64_t borrow = (m[i - 1] < 0) ? 1LL : 0LL;
            m[i] = t[i] - 0xffffLL - borrow;
            m[i - 1] &= 0xffffLL;
        }
        int64_t borrow14 = (m[14] < 0) ? 1LL : 0LL;
        m[15] = t[15] - 0x7fffLL - borrow14;
        m[14] &= 0xffffLL;
        int b = (m[15] < 0) ? 1 : 0;
        ed_gf_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i]     = (uint8_t)(t[i] & 0xffLL);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xffLL);
    }
}

static inline int ed_gf_neq(const EdGf a, const EdGf b) {
    uint8_t c[32], d[32];
    ed_gf_pack(c, a);
    ed_gf_pack(d, b);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint8_t)(c[i] ^ d[i]);
    return diff != 0;
}

static inline uint8_t ed_gf_parity(const EdGf a) {
    uint8_t d[32];
    ed_gf_pack(d, a);
    return (uint8_t)(d[0] & 1u);
}

static inline void ed_gf_unpack(EdGf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] * 256LL);
    }
    o[15] &= 0x7fffLL;
}

/* Extended homogeneous coordinates (X : Y : Z : T) where x = X/Z, y = Y/Z, xy = T/Z */
static inline void ed_pt_add(EdGf p[4], EdGf q[4]) {
    static const EdGf D2 = {
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
    };
    EdGf a, b, c, d, t, e, f, g, h;
    ed_gf_sub(a, p[1], p[0]);
    ed_gf_sub(t, q[1], q[0]);
    ed_gf_mul(a, a, t);
    ed_gf_add(b, p[0], p[1]);
    ed_gf_add(t, q[0], q[1]);
    ed_gf_mul(b, b, t);
    ed_gf_mul(c, p[3], q[3]);
    ed_gf_mul(c, c, D2);
    ed_gf_mul(d, p[2], q[2]);
    ed_gf_add(d, d, d);
    ed_gf_sub(e, b, a);
    ed_gf_sub(f, d, c);
    ed_gf_add(g, d, c);
    ed_gf_add(h, b, a);
    ed_gf_mul(p[0], e, f);
    ed_gf_mul(p[1], h, g);
    ed_gf_mul(p[2], g, f);
    ed_gf_mul(p[3], e, h);
}

static inline void ed_pt_cswap(EdGf p[4], EdGf q[4], int b) {
    for (int i = 0; i < 4; ++i) ed_gf_sel(p[i], q[i], b);
}

static inline void ed_pt_pack(uint8_t r[32], EdGf p[4]) {
    EdGf tx, ty, zi;
    ed_gf_inv(zi, p[2]);
    ed_gf_mul(tx, p[0], zi);
    ed_gf_mul(ty, p[1], zi);
    ed_gf_pack(r, ty);
    r[31] ^= (uint8_t)(ed_gf_parity(tx) << 7);
}

static inline void ed_scalarmult(EdGf p[4], EdGf q[4], const uint8_t s[32]) {
    ed_gf_set(p[0], 0);
    ed_gf_set(p[1], 1);
    ed_gf_set(p[2], 1);
    ed_gf_set(p[3], 0);
    for (int i = 255; i >= 0; --i) {
        int b = (s[i / 8] >> (i & 7)) & 1;
        ed_pt_cswap(p, q, b);
        ed_pt_add(q, p);
        ed_pt_add(p, p);
        ed_pt_cswap(p, q, b);
    }
}

static inline void ed_scalarbase(EdGf p[4], const uint8_t s[32]) {
    static const EdGf BX = {
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
    };
    static const EdGf BY = {
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
    };
    EdGf q[4];
    ed_gf_copy(q[0], BX);
    ed_gf_copy(q[1], BY);
    ed_gf_set(q[2], 1);
    ed_gf_mul(q[3], BX, BY);
    ed_scalarmult(p, q, s);
}

static inline int ed_unpack_neg(EdGf r[4], const uint8_t p[32]) {
    static const EdGf D = {
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
    };
    static const EdGf SQRT_M1 = {
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
    };
    EdGf t, chk, num, den, den2, den4, den6, gf0, gf1;
    ed_gf_set(gf0, 0);
    ed_gf_set(gf1, 1);
    ed_gf_set(r[2], 1);
    ed_gf_unpack(r[1], p);
    ed_gf_sq(num, r[1]);
    ed_gf_mul(den, num, D);
    ed_gf_sub(num, num, gf1);
    ed_gf_add(den, gf1, den);

    ed_gf_sq(den2, den);
    ed_gf_sq(den4, den2);
    ed_gf_mul(den6, den4, den2);
    ed_gf_mul(t, den6, num);
    ed_gf_mul(t, t, den);

    ed_gf_pow2523(t, t);
    ed_gf_mul(t, t, num);
    ed_gf_mul(t, t, den);
    ed_gf_mul(t, t, den);
    ed_gf_mul(r[0], t, den);

    ed_gf_sq(chk, r[0]);
    ed_gf_mul(chk, chk, den);
    if (ed_gf_neq(chk, num)) ed_gf_mul(r[0], r[0], SQRT_M1);

    ed_gf_sq(chk, r[0]);
    ed_gf_mul(chk, chk, den);
    if (ed_gf_neq(chk, num)) return -1;

    if (ed_gf_parity(r[0]) == ((p[31] >> 7) & 1u)) ed_gf_sub(r[0], gf0, r[0]);
    ed_gf_mul(r[3], r[0], r[1]);
    return 0;
}

static inline void ed_mod_L(uint8_t r[32], int64_t x[64]) {
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16LL * x[i] * (int64_t)L[j - (i - 32)];
            int64_t t = x[j] + 128LL;
            carry = (t >= 0) ? (t / 256LL) : -(((-t) + 255LL) / 256LL);
            x[j] -= carry * 256LL;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] / 16LL) * (int64_t)L[j];
        carry = (x[j] >= 0) ? (x[j] / 256LL) : -(((-x[j]) + 255LL) / 256LL);
        x[j] &= 255LL;
    }
    for (int j = 0; j < 32; ++j) x[j] -= carry * (int64_t)L[j];
    for (int i = 0; i < 32; ++i) {
        if (i < 31) x[i + 1] += (x[i] >= 0) ? (x[i] / 256LL) : -(((-x[i]) + 255LL) / 256LL);
        r[i] = (uint8_t)(x[i] & 255LL);
    }
}

static inline void ed_reduce(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t)r[i];
    for (int i = 0; i < 64; ++i) r[i] = 0;
    ed_mod_L(r, x);
}

/* Strict canonical check: S < L (rejects malleable signatures per RFC 8032 §5.1.7) */
static inline int ed_scalar_lt_L(const uint8_t s[32]) {
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    for (int i = 31; i >= 0; --i) {
        if (s[i] < L[i]) return 1;
        if (s[i] > L[i]) return 0;
    }
    return 0; /* s == L is invalid */
}

/* =========================================================================
 * 3. Public RFC 8032 Ed25519 API: Keygen, Derive, Sign, Verify, Hex I/O
 * ========================================================================= */

static inline int engram_ed25519_random_seed(uint8_t seed[32]) {
#if defined(_WIN32)
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return -1;
    BOOL ok = CryptGenRandom(hProv, 32, seed);
    CryptReleaseContext(hProv, 0);
    return ok ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < 32u) {
        ssize_t n = read(fd, seed + got, 32u - got);
        if (n <= 0) { close(fd); return -1; }
        got += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

static inline void engram_ed25519_derive_pk(const uint8_t seed[32], uint8_t pk[32]) {
    EngramSha512Ctx ctx;
    uint8_t h[64];
    engram_sha512_init(&ctx);
    engram_sha512_update(&ctx, seed, 32u);
    engram_sha512_final(&ctx, h);
    h[0]  &= 248u;
    h[31] &= 127u;
    h[31] |= 64u;
    EdGf p[4];
    ed_scalarbase(p, h);
    ed_pt_pack(pk, p);
    engram_secure_zero(h, sizeof(h));
    engram_secure_zero(p, sizeof(p));
}

static inline void engram_ed25519_sign(
    const uint8_t seed[32], const uint8_t pk[32],
    const uint8_t *msg, size_t msg_len,
    uint8_t sig[64]
) {
    EngramSha512Ctx ctx;
    uint8_t az[64], r[64], hram[64];
    engram_sha512_init(&ctx);
    engram_sha512_update(&ctx, seed, 32u);
    engram_sha512_final(&ctx, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    /* r = SHA-512(prefix || msg) mod L */
    engram_sha512_init(&ctx);
    engram_sha512_update(&ctx, az + 32, 32u);
    engram_sha512_update(&ctx, msg, msg_len);
    engram_sha512_final(&ctx, r);
    ed_reduce(r);

    /* R = r * B */
    EdGf R[4];
    ed_scalarbase(R, r);
    ed_pt_pack(sig, R);

    /* k = SHA-512(R || A || msg) mod L */
    engram_sha512_init(&ctx);
    engram_sha512_update(&ctx, sig, 32u);
    engram_sha512_update(&ctx, pk, 32u);
    engram_sha512_update(&ctx, msg, msg_len);
    engram_sha512_final(&ctx, hram);
    ed_reduce(hram);

    /* S = (r + k * a) mod L */
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = 0;
    for (int i = 0; i < 32; ++i) x[i] = (int64_t)r[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) x[i + j] += (int64_t)hram[i] * (int64_t)az[j];
    }
    ed_mod_L(sig + 32, x);
    engram_secure_zero(az, sizeof(az));
    engram_secure_zero(r, sizeof(r));
    engram_secure_zero(hram, sizeof(hram));
    engram_secure_zero(x, sizeof(x));
    engram_secure_zero(R, sizeof(R));
}

/* Strict canonical field element check: y < p = 2^255 - 19 (rejects non-canonical encodings!) */
static inline int ed_fe_is_canonical(const uint8_t enc[32]) {
    /* p = 0x7fffffff...ffffffed (little-endian: [0]=0xed, [1..30]=0xff, [31]=0x7f) */
    uint8_t top = (uint8_t)(enc[31] & 0x7Fu);
    if (top < 0x7Fu) return 1;
    for (int i = 30; i >= 1; --i) {
        if (enc[i] < 0xFFu) return 1;
    }
    return (enc[0] < 0xEDu) ? 1 : 0;
}

/* Reject all 8 Ed25519 low-order torsion points (order 1, 2, 4, 8) + all-zero point (sign-bit invariant!) */
static inline int ed_is_low_order_point(const uint8_t enc[32]) {
    static const uint8_t LOW_ORDER[8][32] = {
        /* 0: all-zero */
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        /* 1: identity (0, 1) */
        {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        /* 2: order-2 (0, -1) */
        {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        /* 3: order-8 point A */
        {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
         0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a},
        /* 4: order-8 point B */
        {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
         0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05},
        /* 5: non-canonical 0 (p) */
        {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        /* 6: non-canonical 1 (p+1) */
        {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        /* 7: all-0xff */
        {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f}
    };
    uint8_t norm[32];
    memcpy(norm, enc, 32u);
    norm[31] &= 0x7Fu;
    for (int k = 0; k < 8; ++k) {
        uint8_t d = 0;
        for (int i = 0; i < 32; ++i) d |= (uint8_t)(norm[i] ^ LOW_ORDER[k][i]);
        if (d == 0u) return 1;
    }
    return 0;
}

/* Returns 1 if valid Ed25519 signature, 0 if invalid/tampered/malleable/low-order! */
static inline int engram_ed25519_verify(
    const uint8_t pk[32],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[64]
) {
    if (!pk || !sig) return 0;
    if (!ed_scalar_lt_L(sig + 32)) return 0;
    if (!ed_fe_is_canonical(pk) || ed_is_low_order_point(pk)) return 0;
    if (!ed_fe_is_canonical(sig) || ed_is_low_order_point(sig)) return 0;

    EdGf A[4];
    if (ed_unpack_neg(A, pk) != 0) return 0;

    EngramSha512Ctx ctx;
    uint8_t h[64];
    engram_sha512_init(&ctx);
    engram_sha512_update(&ctx, sig, 32u);
    engram_sha512_update(&ctx, pk, 32u);
    engram_sha512_update(&ctx, msg, msg_len);
    engram_sha512_final(&ctx, h);
    ed_reduce(h);

    /* Verify R' = S*B + h*(-A) == R */
    EdGf p[4], q[4];
    ed_scalarmult(p, A, h);
    ed_scalarbase(q, sig + 32);
    ed_pt_add(p, q);
    uint8_t check[32];
    ed_pt_pack(check, p);

    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint8_t)(check[i] ^ sig[i]);
    return diff == 0;
}

static inline void engram_ed25519_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char HEX[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    for (size_t i = 0; i < n; ++i) {
        out[2 * i]     = HEX[(in[i] >> 4) & 0xFu];
        out[2 * i + 1] = HEX[in[i] & 0xFu];
    }
    out[2 * n] = '\0';
}

static inline int engram_ed25519_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int engram_ed25519_from_hex(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || !out) return 0;
    while (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n') hex++;
    for (size_t i = 0; i < expected_bytes; ++i) {
        int hi = engram_ed25519_hex_nibble(hex[2 * i]);
        int lo = (hi >= 0) ? engram_ed25519_hex_nibble(hex[2 * i + 1]) : -1;
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    /* Strict fail-closed: reject trailing non-whitespace garbage after hex payload! */
    const char *tail = hex + 2u * expected_bytes;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n') tail++;
    if (*tail != '\0') return 0;
    return 1;
}

static inline int engram_ed25519_read_hex_file(const char *path, uint8_t *out, size_t expected_bytes) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[256];
    size_t rd = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[rd] = '\0';
    return engram_ed25519_from_hex(buf, out, expected_bytes);
}

/* Built-in RFC 8032 §7.1 Official 3-Vector Verification (TEST 1, TEST 2, TEST 3) */
static inline int engram_ed25519_rfc8032_selftest(void) {
    static const struct {
        const char *seed_hex;
        const char *pk_hex;
        const char *msg_hex;
        size_t      msg_len;
        const char *sig_hex;
    } VECTORS[3] = {
        /* RFC 8032 §7.1 TEST 1 (empty message) */
        {
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "", 0,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        /* RFC 8032 §7.1 TEST 2 (1-byte 0x72) */
        {
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72", 1,
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        /* RFC 8032 §7.1 TEST 3 (2-byte 0xaf82) */
        {
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82", 2,
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        }
    };
    for (int i = 0; i < 3; ++i) {
        uint8_t seed[32], exp_pk[32], got_pk[32], msg[4] = {0}, exp_sig[64], got_sig[64];
        if (!engram_ed25519_from_hex(VECTORS[i].seed_hex, seed, 32)) return 0;
        if (!engram_ed25519_from_hex(VECTORS[i].pk_hex, exp_pk, 32)) return 0;
        if (!engram_ed25519_from_hex(VECTORS[i].sig_hex, exp_sig, 64)) return 0;
        if (VECTORS[i].msg_len > 0 && !engram_ed25519_from_hex(VECTORS[i].msg_hex, msg, VECTORS[i].msg_len)) return 0;

        engram_ed25519_derive_pk(seed, got_pk);
        if (memcmp(got_pk, exp_pk, 32) != 0) return 0;

        engram_ed25519_sign(seed, got_pk, msg, VECTORS[i].msg_len, got_sig);
        if (memcmp(got_sig, exp_sig, 64) != 0) return 0;
        if (!engram_ed25519_verify(got_pk, msg, VECTORS[i].msg_len, got_sig)) return 0;

        /* Verify 1-bit tamper rejection */
        got_sig[0] ^= 1u;
        if (engram_ed25519_verify(got_pk, msg, VECTORS[i].msg_len, got_sig)) return 0;
    }
    return 1;
}

#endif /* ENGRAM_ED25519_H */
