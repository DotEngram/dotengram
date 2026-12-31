/*
 * engram_bert_q4.h — Pure-C11 Zero-Dependency `q4_sym_g32` Bidirectional BERT / MiniLM / LEAF Engine (`EGB1`)
 *
 * Self-contained single-file `EGB1` binary format supporting:
 *   - Built-in Pure-C11 WordPiece Tokenizer (embedded open-addressed hash table, zero external files!)
 *   - `q4_sym_g32` or `q8_sym_g32` Word Embeddings + Position Embeddings + Token-Type-0 Embeddings + LayerNorm
 *   - Bidirectional Multi-Head Self-Attention (`Q/K/V/O` `q4_sym_g32`, AVX2+FMA + portable `-DNO_AVX2`)
 *   - Exact `erf` GELU FFN (`intermediate` + `output` `q4_sym_g32`) + Residual LayerNorm (`eps` from header)
 *   - MEAN or CLS Pooling + Optional `2_Dense` Linear Projection (`q4_sym_g32` + bias, e.g., `mdbr-leaf-ir` 384->768)
 *   - Optional L2 Normalization -> `< 1e-5` parity vs PyTorch fake-quantized reference!
 *
 * Pure ISO C11, zero external dependencies, zero VLAs, strict bounds checks on corrupt binaries,
 * Win32/MSVC/macOS/Linux portable.
 */

#ifndef ENGRAM_BERT_Q4_H
#define ENGRAM_BERT_Q4_H

#include "engram_os.h"

#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__AVX2__) && !defined(NO_AVX2)
#include <immintrin.h>
#define ENGRAM_BERT_AVX2 1
#else
#define ENGRAM_BERT_AVX2 0
#endif

#if !defined(_WIN32)
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#define ENGRAM_BERT_PTHREAD 1
#else
#define ENGRAM_BERT_PTHREAD 0
#endif

#if defined(_OPENMP)
#include <omp.h>
#define ENGRAM_BERT_OMP 1
#else
#define ENGRAM_BERT_OMP 0
#endif

#define MAGIC_BERT_EGB1       0x31424745u /* "EGB1" — WordPiece BERT / MiniLM / LEAF */
#define MAGIC_BERT_EGB2       0x32424745u /* "EGB2" — SentencePiece Unigram XLM-R Multilingual */
#define ENGRAM_BERT_MAX_SEQ   512u
#define ENGRAM_BERT_POOL_MEAN 0u
#define ENGRAM_BERT_POOL_CLS  1u
#define ENGRAM_BERT_FLAG_L2       1u
#define ENGRAM_BERT_FLAG_DB       2u
#define ENGRAM_BERT_FLAG_POS_OFF2 4u /* XLM-R position_ids start at offset=2 (pad_token_id=1) */

typedef struct EngramBertHeader {
    uint32_t magic;             /* MAGIC_BERT_EGB1 */
    uint32_t version;           /* 1 */
    uint32_t vocab_size;        /* e.g., 30522 */
    uint32_t hidden_size;       /* e.g., 384 (multiple of 32) */
    uint32_t intermediate_size; /* e.g., 1536 (multiple of 32) */
    uint32_t n_layers;          /* e.g., 6 */
    uint32_t n_heads;           /* e.g., 12 */
    uint32_t max_pos;           /* e.g., 512 */
    uint32_t embed_bits;        /* 4 or 8 */
    uint32_t linear_bits;       /* 4 */
    uint32_t pooling_mode;      /* 0 = MEAN, 1 = CLS */
    uint32_t dense_out_dim;     /* 0 = none, else e.g. 768 (multiple of 32) */
    uint32_t cls_id;            /* 101 */
    uint32_t sep_id;            /* 102 */
    uint32_t unk_id;            /* 100 */
    uint32_t do_lower_case;     /* 1 */
    float    layer_norm_eps;    /* 1e-12f */
    uint32_t wp_ht_mask;        /* power-of-2 - 1 */
    uint32_t wp_str_bytes;      /* 4-byte aligned string pool length */
    uint32_t flags;             /* bit0 = l2_normalize, bit1 = dense_has_bias */
} EngramBertHeader;

typedef struct BertWpEntry {
    uint64_t hash;
    uint32_t str_off;
    uint32_t tok_id;            /* 0xFFFFFFFFu = empty slot */
} BertWpEntry;

/* Compact 12-byte SentencePiece Unigram hash entry for EGB2 (250K vocab -> 6.00 MiB table!) */
typedef struct BertSpEntry {
    uint32_t hash32;
    uint32_t str_off;
    uint32_t tok_id;            /* 0xFFFFFFFFu = empty slot */
} BertSpEntry;

_Static_assert(sizeof(EngramBertHeader) == 80, "EngramBertHeader must be 80 bytes");
_Static_assert(sizeof(BertWpEntry) == 16, "BertWpEntry must be 16 bytes");
_Static_assert(sizeof(BertSpEntry) == 12, "BertSpEntry must be 12 bytes");

typedef struct BertQMat {
    const uint8_t  *q;
    const uint16_t *scales;
    uint32_t        out_dim;
    uint32_t        in_dim;
    uint32_t        bits;
} BertQMat;

typedef struct BertLayer {
    BertQMat     q_w, k_w, v_w, o_w;
    const float *q_b, *k_b, *v_b, *o_b;
    const float *attn_ln_w, *attn_ln_b;
    BertQMat     inter_w, out_w;
    const float *inter_b, *out_b;
    const float *ffn_ln_w, *ffn_ln_b;
} BertLayer;

typedef struct EngramBertModel {
    EngramOsMap        map;
    EngramBertHeader   hdr;
    const BertWpEntry *wp_ht;
    const BertSpEntry *sp_ht;
    const char        *wp_strs;
    const float       *sp_scores;
    float              sp_unk_score;
    BertQMat           word_emb;
    const float       *pos_emb;
    const float       *tok_type_emb0;
    const float       *emb_ln_w;
    const float       *emb_ln_b;
    BertLayer         *layers;
    BertQMat           dense_w;
    const float       *dense_b;
    int                owns_map;
} EngramBertModel;

static inline uint32_t bert_fnv1a32(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint32_t)(uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static inline uint64_t bert_fnv1a64(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline float bert_fp16_to_fp32(uint16_t h) {
#if ENGRAM_BERT_AVX2 && defined(__F16C__)
    return _cvtsh_ss(h);
#else
    uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x03FFu;
    uint32_t bits;
    if (exp == 0u) {
        if (mant == 0u) bits = sign;
        else {
            exp = 1u;
            while ((mant & 0x0400u) == 0u) { mant <<= 1; exp--; }
            mant &= 0x03FFu;
            bits = sign | ((exp + 112u) << 23) | (mant << 13);
        }
    } else if (exp == 31u) {
        bits = sign | 0x7F800000u | (mant << 13);
    } else {
        bits = sign | ((exp + 112u) << 23) | (mant << 13);
    }
    float f;
    memcpy(&f, &bits, sizeof(f));
    return f;
#endif
}

static inline uint64_t bert_qmat_bytes(uint32_t out_d, uint32_t in_d, uint32_t bits) {
    uint64_t elems = (uint64_t)out_d * (uint64_t)in_d;
    uint64_t q_bytes = (bits == 8u) ? elems : (elems >> 1);
    uint64_t s_bytes = (elems >> 5) * 2ULL;
    return q_bytes + s_bytes;
}

static inline const uint8_t *bert_bind_qmat(const uint8_t *p, uint32_t out_d, uint32_t in_d, uint32_t bits, BertQMat *m) {
    uint64_t elems = (uint64_t)out_d * (uint64_t)in_d;
    uint64_t q_bytes = (bits == 8u) ? elems : (elems >> 1);
    uint64_t s_bytes = (elems >> 5) * 2ULL;
    m->q = p;
    m->scales = (const uint16_t *)(p + q_bytes);
    m->out_dim = out_d;
    m->in_dim = in_d;
    m->bits = bits;
    return p + q_bytes + s_bytes;
}

static inline void engram_bert_free(EngramBertModel *m) {
    if (!m) return;
    free(m->layers);
    if (m->owns_map) engram_os_munmap(&m->map);
    memset(m, 0, sizeof(*m));
}

/* Overflow-safe, fuzz-proof loader over raw memory buffer (used by both mmap loader and 100K fuzzer!) */
static inline int engram_bert_load_mem(const uint8_t *base, size_t size, EngramBertModel *out) {
    memset(out, 0, sizeof(*out));
    if (!base || size < sizeof(EngramBertHeader)) return -1;
    memcpy(&out->hdr, base, sizeof(EngramBertHeader));
    const EngramBertHeader *h = &out->hdr;
    if ((h->magic != MAGIC_BERT_EGB1 && h->magic != MAGIC_BERT_EGB2) || h->version != 1u) return -2;
    int is_sp = (h->magic == MAGIC_BERT_EGB2);
    if (h->vocab_size < 4u || h->vocab_size > 300000u) return -3;
    if (h->hidden_size < 32u || h->hidden_size > 1024u || (h->hidden_size & 31u) != 0u) return -4;
    if (h->intermediate_size < 32u || h->intermediate_size > 8192u || (h->intermediate_size & 31u) != 0u) return -5;
    if (h->n_layers < 1u || h->n_layers > 24u) return -6;
    if (h->n_heads < 1u || h->n_heads > 32u || (h->hidden_size % h->n_heads) != 0u) return -7;
    if (h->max_pos < 8u || h->max_pos > 2048u) return -8;
    if ((h->flags & ENGRAM_BERT_FLAG_POS_OFF2) && h->max_pos < 10u) return -8;
    if (h->embed_bits != 4u && h->embed_bits != 8u) return -9;
    if (h->linear_bits != 4u && h->linear_bits != 8u) return -10;
    if (h->pooling_mode > 1u) return -11;
    if (h->dense_out_dim > 2048u || (h->dense_out_dim & 31u) != 0u) return -12;
    if (h->cls_id >= h->vocab_size || h->sep_id >= h->vocab_size || h->unk_id >= h->vocab_size) return -13;
    if (!isfinite(h->layer_norm_eps) || h->layer_norm_eps <= 0.0f || h->layer_norm_eps > 1e-2f) return -14;
    if (h->wp_ht_mask == 0u || h->wp_ht_mask > 1048575u || (h->wp_ht_mask & (h->wp_ht_mask + 1u)) != 0u) return -15;
    if (h->wp_str_bytes < 4u || h->wp_str_bytes > 16777216u || (h->wp_str_bytes & 3u) != 0u) return -16;

    uint64_t ht_slots = (uint64_t)h->wp_ht_mask + 1ULL;
    uint64_t need = sizeof(EngramBertHeader);
    need += ht_slots * (uint64_t)(is_sp ? sizeof(BertSpEntry) : sizeof(BertWpEntry));
    need += (uint64_t)h->wp_str_bytes;
    if (is_sp) need += (uint64_t)h->vocab_size * 4ULL; /* float sp_scores[vocab_size] */
    need += bert_qmat_bytes(h->vocab_size, h->hidden_size, h->embed_bits);
    need += (uint64_t)h->max_pos * (uint64_t)h->hidden_size * 4ULL;
    need += (uint64_t)h->hidden_size * 4ULL;       /* tok_type_emb0 */
    need += (uint64_t)h->hidden_size * 4ULL * 2ULL; /* emb_ln_w, emb_ln_b */

    uint64_t per_layer = 0;
    per_layer += 4ULL * (bert_qmat_bytes(h->hidden_size, h->hidden_size, h->linear_bits) + (uint64_t)h->hidden_size * 4ULL);
    per_layer += (uint64_t)h->hidden_size * 4ULL * 2ULL; /* attn_ln */
    per_layer += bert_qmat_bytes(h->intermediate_size, h->hidden_size, h->linear_bits) + (uint64_t)h->intermediate_size * 4ULL;
    per_layer += bert_qmat_bytes(h->hidden_size, h->intermediate_size, h->linear_bits) + (uint64_t)h->hidden_size * 4ULL;
    per_layer += (uint64_t)h->hidden_size * 4ULL * 2ULL; /* ffn_ln */
    need += (uint64_t)h->n_layers * per_layer;

    if (h->dense_out_dim > 0u) {
        need += bert_qmat_bytes(h->dense_out_dim, h->hidden_size, h->linear_bits);
        if (h->flags & ENGRAM_BERT_FLAG_DB) need += (uint64_t)h->dense_out_dim * 4ULL;
    }
    if (need > (uint64_t)size) return -17;

    /* Validate string pool ends with NUL so str lookups can never overrun */
    const uint8_t *p = base + sizeof(EngramBertHeader);
    if (is_sp) {
        out->sp_ht = (const BertSpEntry *)p;
        p += ht_slots * sizeof(BertSpEntry);
    } else {
        out->wp_ht = (const BertWpEntry *)p;
        p += ht_slots * sizeof(BertWpEntry);
    }
    out->wp_strs = (const char *)p;
    if (out->wp_strs[h->wp_str_bytes - 1u] != '\0') return -18;
    p += h->wp_str_bytes;
    if (is_sp) {
        out->sp_scores = (const float *)p;
        p += (size_t)h->vocab_size * sizeof(float);
        float min_sc = 0.0f;
        for (uint32_t vi = 0; vi < h->vocab_size; ++vi) {
            float sv = out->sp_scores[vi];
            if (isfinite(sv) && sv < min_sc) min_sc = sv;
        }
        out->sp_unk_score = min_sc - 10.0f;
    }

    p = bert_bind_qmat(p, h->vocab_size, h->hidden_size, h->embed_bits, &out->word_emb);
    out->pos_emb = (const float *)p;       p += (size_t)h->max_pos * (size_t)h->hidden_size * sizeof(float);
    out->tok_type_emb0 = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
    out->emb_ln_w = (const float *)p;      p += (size_t)h->hidden_size * sizeof(float);
    out->emb_ln_b = (const float *)p;      p += (size_t)h->hidden_size * sizeof(float);

    out->layers = (BertLayer *)calloc(h->n_layers, sizeof(BertLayer));
    if (!out->layers) return -19;
    for (uint32_t l = 0; l < h->n_layers; ++l) {
        BertLayer *ly = &out->layers[l];
        p = bert_bind_qmat(p, h->hidden_size, h->hidden_size, h->linear_bits, &ly->q_w);
        ly->q_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        p = bert_bind_qmat(p, h->hidden_size, h->hidden_size, h->linear_bits, &ly->k_w);
        ly->k_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        p = bert_bind_qmat(p, h->hidden_size, h->hidden_size, h->linear_bits, &ly->v_w);
        ly->v_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        p = bert_bind_qmat(p, h->hidden_size, h->hidden_size, h->linear_bits, &ly->o_w);
        ly->o_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        ly->attn_ln_w = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        ly->attn_ln_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        p = bert_bind_qmat(p, h->intermediate_size, h->hidden_size, h->linear_bits, &ly->inter_w);
        ly->inter_b = (const float *)p; p += (size_t)h->intermediate_size * sizeof(float);
        p = bert_bind_qmat(p, h->hidden_size, h->intermediate_size, h->linear_bits, &ly->out_w);
        ly->out_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        ly->ffn_ln_w = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
        ly->ffn_ln_b = (const float *)p; p += (size_t)h->hidden_size * sizeof(float);
    }
    if (h->dense_out_dim > 0u) {
        p = bert_bind_qmat(p, h->dense_out_dim, h->hidden_size, h->linear_bits, &out->dense_w);
        if (h->flags & ENGRAM_BERT_FLAG_DB) {
            out->dense_b = (const float *)p;
        }
    }
    return 0;
}

static inline int engram_bert_load(const char *path, EngramBertModel *out) {
    memset(out, 0, sizeof(*out));
    EngramOsMap mp;
    if (engram_os_mmap_ro(path, &mp) != ENGRAM_OK) return -1;
    int rc = engram_bert_load_mem((const uint8_t *)mp.data, mp.size, out);
    if (rc != 0) {
        engram_os_munmap(&mp);
        return rc;
    }
    out->map = mp;
    out->owns_map = 1;
    return 0;
}

/* =========================================================================
 * Built-in Pure-C11 BERT WordPiece Tokenizer (Zero External Dependencies!)
 * ========================================================================= */

static inline int32_t bert_wp_lookup(const EngramBertModel *m, const char *s, size_t n) {
    if (n == 0u) return -1;
    uint64_t h = bert_fnv1a64(s, n);
    uint32_t mask = m->hdr.wp_ht_mask;
    uint32_t idx = (uint32_t)h & mask;
    uint32_t probes = 0u;
    while (probes <= mask) {
        const BertWpEntry *e = &m->wp_ht[idx];
        if (e->tok_id == 0xFFFFFFFFu) return -1;
        if (e->hash == h && e->str_off < m->hdr.wp_str_bytes) {
            const char *cand = m->wp_strs + e->str_off;
            size_t avail = (size_t)(m->hdr.wp_str_bytes - e->str_off);
            if (n < avail && memcmp(cand, s, n) == 0 && cand[n] == '\0') {
                return (e->tok_id < m->hdr.vocab_size) ? (int32_t)e->tok_id : -1;
            }
        }
        idx = (idx + 1u) & mask;
        probes++;
    }
    return -1;
}

static inline int bert_is_ascii_punct(unsigned char c) {
    return (c >= 33u && c <= 47u) || (c >= 58u && c <= 64u) ||
           (c >= 91u && c <= 96u) || (c >= 123u && c <= 126u);
}

static inline int bert_is_cjk_cp(uint32_t cp) {
    return (cp >= 0x4E00u && cp <= 0x9FFFu) || (cp >= 0x3400u && cp <= 0x4DBFu) ||
           (cp >= 0xF900u && cp <= 0xFAFFu);
}

static inline int bert_decode_utf8(const uint8_t *s, size_t len, size_t i, uint32_t *cp_out) {
    uint8_t b0 = s[i];
    if (b0 < 0x80u) { *cp_out = b0; return 1; }
    if ((b0 & 0xE0u) == 0xC0u && i + 1u < len && (s[i + 1u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(s[i + 1u] & 0x3Fu);
        return 2;
    }
    if ((b0 & 0xF0u) == 0xE0u && i + 2u < len && (s[i + 1u] & 0xC0u) == 0x80u && (s[i + 2u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(s[i + 1u] & 0x3Fu) << 6) | (uint32_t)(s[i + 2u] & 0x3Fu);
        return 3;
    }
    if ((b0 & 0xF8u) == 0xF0u && i + 3u < len && (s[i + 1u] & 0xC0u) == 0x80u &&
        (s[i + 2u] & 0xC0u) == 0x80u && (s[i + 3u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(s[i + 1u] & 0x3Fu) << 12) |
                  ((uint32_t)(s[i + 2u] & 0x3Fu) << 6) | (uint32_t)(s[i + 3u] & 0x3Fu);
        return 4;
    }
    *cp_out = 0xFFFDu;
    return 1;
}

static inline size_t bert_encode_utf8(uint32_t cp, char *out) {
    if (cp < 0x80u) { out[0] = (char)cp; return 1u; }
    if (cp < 0x800u) {
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2u;
    }
    if (cp < 0x10000u) {
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3u;
    }
    out[0] = (char)(0xF0u | (cp >> 18));
    out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4u;
}

/* Fold common Latin-1 & Latin Extended-A/B accented letters to base lowercase ASCII (matches HF BertTokenizer uncased) */
static inline uint32_t bert_fold_latin_cp(uint32_t cp, int do_lower) {
    if (!do_lower) return cp;
    if (cp >= 'A' && cp <= 'Z') return cp + ('a' - 'A');
    if ((cp >= 0x00C0u && cp <= 0x00C5u) || (cp >= 0x00E0u && cp <= 0x00E5u) ||
        cp == 0x0100u || cp == 0x0101u || cp == 0x0102u || cp == 0x0103u || cp == 0x0104u || cp == 0x0105u) return 'a';
    if (cp == 0x00C7u || cp == 0x00E7u || cp == 0x0106u || cp == 0x0107u || cp == 0x010Cu || cp == 0x010Du) return 'c';
    if (cp == 0x010Eu || cp == 0x010Fu || cp == 0x0110u || cp == 0x0111u) return 'd';
    if ((cp >= 0x00C8u && cp <= 0x00CBu) || (cp >= 0x00E8u && cp <= 0x00EBu) ||
        cp == 0x0112u || cp == 0x0113u || cp == 0x0118u || cp == 0x0119u || cp == 0x011Au || cp == 0x011Bu) return 'e';
    if ((cp >= 0x00CCu && cp <= 0x00CFu) || (cp >= 0x00ECu && cp <= 0x00EFu) ||
        cp == 0x012Au || cp == 0x012Bu || cp == 0x0130u || cp == 0x0131u) return 'i';
    if (cp == 0x0141u || cp == 0x0142u) return 'l';
    if (cp == 0x00D1u || cp == 0x00F1u || cp == 0x0143u || cp == 0x0144u || cp == 0x0147u || cp == 0x0148u) return 'n';
    if ((cp >= 0x00D2u && cp <= 0x00D6u) || (cp >= 0x00F2u && cp <= 0x00F6u) ||
        cp == 0x00D8u || cp == 0x00F8u || cp == 0x014Cu || cp == 0x014Du || cp == 0x0150u || cp == 0x0151u) return 'o';
    if (cp == 0x0158u || cp == 0x0159u) return 'r';
    if (cp == 0x015Au || cp == 0x015Bu || cp == 0x015Eu || cp == 0x015Fu ||
        cp == 0x0160u || cp == 0x0161u || cp == 0x0218u || cp == 0x0219u) return 's';
    if (cp == 0x0162u || cp == 0x0163u || cp == 0x0164u || cp == 0x0165u || cp == 0x021Au || cp == 0x021Bu) return 't';
    if ((cp >= 0x00D9u && cp <= 0x00DCu) || (cp >= 0x00F9u && cp <= 0x00FCu) ||
        cp == 0x016Au || cp == 0x016Bu || cp == 0x016Eu || cp == 0x016Fu || cp == 0x0170u || cp == 0x0171u) return 'u';
    if (cp == 0x00DDu || cp == 0x00FDu || cp == 0x00FFu || cp == 0x0178u) return 'y';
    if (cp == 0x0179u || cp == 0x017Au || cp == 0x017Bu || cp == 0x017Cu || cp == 0x017Du || cp == 0x017Eu) return 'z';
    return cp;
}

static inline int bert_wp_encode_word(
    const EngramBertModel *m,
    const char *word,
    size_t wlen,
    int32_t *out_ids,
    int max_out
) {
    if (wlen == 0u || max_out <= 0) return 0;
    if (wlen > 100u) { out_ids[0] = (int32_t)m->hdr.unk_id; return 1; }
    int32_t sub_ids[64];
    int n_sub = 0;
    size_t start = 0;
    int is_bad = 0;
    char probe[128];
    while (start < wlen) {
        size_t end = wlen;
        int32_t cur_id = -1;
        while (start < end) {
            size_t slen = end - start;
            size_t plen = 0;
            if (start > 0u) { probe[0] = '#'; probe[1] = '#'; plen = 2u; }
            if (plen + slen < sizeof(probe)) {
                memcpy(probe + plen, word + start, slen);
                plen += slen;
                probe[plen] = '\0';
                cur_id = bert_wp_lookup(m, probe, plen);
                if (cur_id >= 0) break;
            }
            /* Step back one UTF-8 character */
            end--;
            while (end > start && (((uint8_t)word[end] & 0xC0u) == 0x80u)) end--;
        }
        if (cur_id < 0) { is_bad = 1; break; }
        if (n_sub < 64) sub_ids[n_sub++] = cur_id;
        start = end;
    }
    if (is_bad || n_sub == 0) {
        out_ids[0] = (int32_t)m->hdr.unk_id;
        return 1;
    }
    int cp = (n_sub < max_out) ? n_sub : max_out;
    for (int i = 0; i < cp; ++i) out_ids[i] = sub_ids[i];
    return cp;
}

/* =========================================================================
 * Built-in Pure-C11 SentencePiece Unigram Viterbi Tokenizer (EGB2, Zero Deps!)
 * ========================================================================= */

static inline int32_t bert_sp_lookup(const EngramBertModel *m, const char *s, size_t n, float *score_out) {
    if (!m->sp_ht || n == 0u) return -1;
    uint32_t h = bert_fnv1a32(s, n);
    uint32_t mask = m->hdr.wp_ht_mask;
    uint32_t idx = h & mask;
    uint32_t probes = 0u;
    while (probes <= mask) {
        const BertSpEntry *e = &m->sp_ht[idx];
        if (e->tok_id == 0xFFFFFFFFu) return -1;
        if (e->hash32 == h && e->str_off < m->hdr.wp_str_bytes) {
            const char *cand = m->wp_strs + e->str_off;
            size_t avail = (size_t)(m->hdr.wp_str_bytes - e->str_off);
            if (n < avail && memcmp(cand, s, n) == 0 && cand[n] == '\0') {
                if (e->tok_id < m->hdr.vocab_size) {
                    float sc = m->sp_scores ? m->sp_scores[e->tok_id] : m->sp_unk_score;
                    if (!isfinite(sc)) sc = m->sp_unk_score;
                    if (score_out) *score_out = sc;
                    return (int32_t)e->tok_id;
                }
                return -1;
            }
        }
        idx = (idx + 1u) & mask;
        probes++;
    }
    return -1;
}

static inline size_t sp_utf8_char_len(const uint8_t *s, size_t n, size_t i) {
    if (i >= n) return 0u;
    uint8_t b0 = s[i];
    size_t cl = 1u;
    if (b0 < 0x80u) cl = 1u;
    else if ((b0 & 0xE0u) == 0xC0u) cl = 2u;
    else if ((b0 & 0xF0u) == 0xE0u) cl = 3u;
    else if ((b0 & 0xF8u) == 0xF0u) cl = 4u;
    if (i + cl > n) cl = n - i;
    return cl;
}

/* Stack-allocated Viterbi DP on one UTF-8 metaspace chunk (<= 512 bytes, zero heap allocs!) */
static inline int bert_sp_viterbi_segment(
    const EngramBertModel *m,
    const char *chunk,
    size_t clen,
    int32_t *out_ids,
    int max_out
) {
    if (clen == 0u || max_out <= 0) return 0;
    if (clen > 512u) clen = 512u;
    const uint8_t *u = (const uint8_t *)chunk;
    float    best_sc[513];
    uint16_t best_len[513];
    int32_t  best_id[513];
    for (size_t i = 0u; i <= clen; ++i) { best_sc[i] = -1e30f; best_len[i] = 0u; best_id[i] = (int32_t)m->hdr.unk_id; }
    best_sc[0] = 0.0f;

    size_t i = 0u;
    while (i < clen) {
        size_t cl = sp_utf8_char_len(u, clen, i);
        if (cl == 0u) break;
        if (best_sc[i] <= -1e29f) { i += cl; continue; }
        int found_any = 0;
        size_t j = i;
        while (j < clen && (j - i) < 48u) {
            size_t step = sp_utf8_char_len(u, clen, j);
            if (step == 0u) break;
            j += step;
            float sc = 0.0f;
            int32_t tid = bert_sp_lookup(m, chunk + i, j - i, &sc);
            if (tid >= 0) {
                float cand = best_sc[i] + sc;
                if (cand > best_sc[j]) {
                    best_sc[j] = cand;
                    best_len[j] = (uint16_t)(j - i);
                    best_id[j] = tid;
                }
                found_any = 1;
            }
        }
        if (!found_any) {
            float cand = best_sc[i] + m->sp_unk_score;
            if (cand > best_sc[i + cl]) {
                best_sc[i + cl] = cand;
                best_len[i + cl] = (uint16_t)cl;
                best_id[i + cl] = (int32_t)m->hdr.unk_id;
            }
        }
        i += cl;
    }

    int32_t rev[513];
    int nr = 0;
    size_t p = clen;
    while (p > 0u && nr < 513) {
        uint16_t bl = best_len[p];
        if (bl == 0u || (size_t)bl > p) {
            rev[nr++] = (int32_t)m->hdr.unk_id;
            p--;
        } else {
            rev[nr++] = best_id[p];
            p -= (size_t)bl;
        }
    }
    int n_out = 0;
    int32_t unk = (int32_t)m->hdr.unk_id;
    for (int k = nr - 1; k >= 0 && n_out < max_out; --k) {
        if (rev[k] == unk && n_out > 0 && out_ids[n_out - 1] == unk) continue;
        out_ids[n_out++] = rev[k];
    }
    return n_out;
}

static inline int engram_sp_tokenize(
    const EngramBertModel *m,
    const char *text,
    int32_t *out_ids,
    int max_len
) {
    if (!m || !text || !out_ids || max_len < 2) return 0;
    uint32_t pos_off = (m->hdr.flags & ENGRAM_BERT_FLAG_POS_OFF2) ? 2u : 0u;
    int max_eff = (int)(m->hdr.max_pos - pos_off);
    int cap = (max_len > max_eff) ? max_eff : max_len;
    if (cap > (int)ENGRAM_BERT_MAX_SEQ) cap = (int)ENGRAM_BERT_MAX_SEQ;
    if (cap < 2) return 0;

    int n = 0;
    out_ids[n++] = (int32_t)m->hdr.cls_id;
    int lim = cap - 1;

    const uint8_t *s = (const uint8_t *)text;
    size_t slen = strlen(text);
    char chunk[512];
    size_t cw = 0u;
    int prev_was_space = 0;
    int started = 0;

    /* Helper: emit current chunk (splitting safely if > 448 B) */
    size_t i = 0u;
    while (i < slen && n < lim) {
        uint32_t cp = 0u;
        int step = bert_decode_utf8(s, slen, i, &cp);
        i += (size_t)step;
        if (cp == 0u || cp == 0xFFFDu) continue;
        /* Full-width NFKC fold (matches SentencePiece precompiled charsmap for CJK punctuation/digits/Latin!) */
        if (cp >= 0xFF01u && cp <= 0xFF5Eu) cp -= 0xFEE0u;
        else if (cp == 0x3000u) cp = ' ';

        int is_sp = (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r');
        if (is_sp) {
            if (prev_was_space) continue; /* collapse ` {2,}` -> single space */
            prev_was_space = 1;
            if (cw > 0u) {
                n += bert_sp_viterbi_segment(m, chunk, cw, out_ids + n, lim - n);
                cw = 0u;
            }
            /* Next non-space word starts with metaspace `▁` (\xE2\x96\x81) */
            chunk[0] = (char)0xE2; chunk[1] = (char)0x96; chunk[2] = (char)0x81;
            cw = 3u;
            started = 1;
        } else {
            prev_was_space = 0;
            if (!started) {
                /* Metaspace add_prefix_space=True -> prepend `▁` */
                chunk[0] = (char)0xE2; chunk[1] = (char)0x96; chunk[2] = (char)0x81;
                cw = 3u;
                started = 1;
            }
            char cbuf[8];
            size_t cl = bert_encode_utf8(cp, cbuf);
            if (cw + cl > 448u) {
                n += bert_sp_viterbi_segment(m, chunk, cw, out_ids + n, lim - n);
                cw = 0u;
            }
            if (cw + cl < sizeof(chunk)) {
                memcpy(chunk + cw, cbuf, cl);
                cw += cl;
            }
        }
    }
    if (cw > 0u && n < lim) {
        n += bert_sp_viterbi_segment(m, chunk, cw, out_ids + n, lim - n);
    }
    out_ids[n++] = (int32_t)m->hdr.sep_id;
    return n;
}

static inline int engram_bert_tokenize(
    const EngramBertModel *m,
    const char *text,
    int32_t *out_ids,
    int max_len
) {
    if (!m || !text || !out_ids || max_len < 2) return 0;
    if (m->hdr.magic == MAGIC_BERT_EGB2) {
        return engram_sp_tokenize(m, text, out_ids, max_len);
    }
    int cap = (max_len > (int)m->hdr.max_pos) ? (int)m->hdr.max_pos : max_len;
    if (cap > (int)ENGRAM_BERT_MAX_SEQ) cap = (int)ENGRAM_BERT_MAX_SEQ;

    int n = 0;
    out_ids[n++] = (int32_t)m->hdr.cls_id;
    int lim = cap - 1; /* reserve space for [SEP] */

    const uint8_t *s = (const uint8_t *)text;
    size_t slen = strlen(text);
    char cur_w[256];
    size_t cw = 0;

    size_t i = 0;
    while (i < slen && n < lim) {
        uint32_t cp = 0;
        int step = bert_decode_utf8(s, slen, i, &cp);
        i += (size_t)step;
        if (cp == 0u || cp == 0xFFFDu) continue;
        /* Full-width NFKC ASCII fold (U+FF01..U+FF5E -> ASCII 0x21..0x7E) & ideographic space */
        if (cp >= 0xFF01u && cp <= 0xFF5Eu) cp -= 0xFEE0u;
        else if (cp == 0x3000u) cp = ' ';
        /* Skip Unicode combining diacritical marks (U+0300..U+036F) when lowercasing */
        if (m->hdr.do_lower_case && cp >= 0x0300u && cp <= 0x036Fu) continue;
        cp = bert_fold_latin_cp(cp, (int)m->hdr.do_lower_case);

        int is_ws = (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == 0x00A0u);
        int is_punct = (cp < 128u && bert_is_ascii_punct((unsigned char)cp)) ||
                       (cp == 0x00A7u || cp == 0x00B0u || cp == 0x00B5u || cp == 0x2013u || cp == 0x2014u || cp == 0x20ACu);
        int is_cjk = bert_is_cjk_cp(cp);

        if (is_ws || is_punct || is_cjk) {
            if (cw > 0u) {
                cur_w[cw] = '\0';
                n += bert_wp_encode_word(m, cur_w, cw, out_ids + n, lim - n);
                cw = 0u;
            }
            if ((is_punct || is_cjk) && n < lim) {
                char pbuf[8];
                size_t pl = bert_encode_utf8(cp, pbuf);
                pbuf[pl] = '\0';
                n += bert_wp_encode_word(m, pbuf, pl, out_ids + n, lim - n);
            }
        } else {
            char cbuf[8];
            size_t cl = bert_encode_utf8(cp, cbuf);
            if (cw + cl < sizeof(cur_w) - 1u) {
                memcpy(cur_w + cw, cbuf, cl);
                cw += cl;
            }
        }
    }
    if (cw > 0u && n < lim) {
        cur_w[cw] = '\0';
        n += bert_wp_encode_word(m, cur_w, cw, out_ids + n, lim - n);
    }
    out_ids[n++] = (int32_t)m->hdr.sep_id;
    return n;
}

/* =========================================================================
 * Core Math Kernels: LayerNorm, q4_sym_g32 MatMat+Bias, Bidirectional Attention, Exact GELU
 * ========================================================================= */

static inline void bert_layernorm(const float *x, const float *w, const float *b, float eps, uint32_t H, float *y) {
    float mean = 0.0f;
    for (uint32_t d = 0; d < H; ++d) mean += x[d];
    mean /= (float)H;
    float var = 0.0f;
    for (uint32_t d = 0; d < H; ++d) {
        float df = x[d] - mean;
        var += df * df;
    }
    var /= (float)H;
    float inv = 1.0f / sqrtf(var + eps);
    for (uint32_t d = 0; d < H; ++d) {
        y[d] = (x[d] - mean) * inv * w[d] + b[d];
    }
}

static inline float bert_dot_f32(const float *a, const float *b, uint32_t n) {
#if ENGRAM_BERT_AVX2
    __m256 acc = _mm256_setzero_ps();
    uint32_t i = 0;
    for (; i + 8u <= n; i += 8u) {
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc);
    }
    __m128 lo = _mm256_castps256_ps128(acc);
    __m128 hi = _mm256_extractf128_ps(acc, 1);
    __m128 s4 = _mm_add_ps(lo, hi);
    __m128 sh = _mm_movehdup_ps(s4);
    __m128 s2 = _mm_add_ps(s4, sh);
    sh = _mm_movehl_ps(sh, s2);
    float s = _mm_cvtss_f32(_mm_add_ss(s2, sh));
    for (; i < n; ++i) s += a[i] * b[i];
    return s;
#else
    float s = 0.0f;
    for (uint32_t i = 0; i < n; ++i) s += a[i] * b[i];
    return s;
#endif
}

#if ENGRAM_BERT_AVX2
static inline float bert_hsum256_ps(__m256 v) {
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 s4 = _mm_add_ps(lo, hi);
    __m128 sh = _mm_movehdup_ps(s4);
    __m128 s2 = _mm_add_ps(s4, sh);
    sh = _mm_movehl_ps(sh, s2);
    return _mm_cvtss_f32(_mm_add_ss(s2, sh));
}
#endif

static inline float bert_dot_q4_g32(const uint8_t *qrow, const uint16_t *srow, const float *x, uint32_t in_dim) {
    uint32_t ng = in_dim >> 5;
#if ENGRAM_BERT_AVX2
    __m256 total = _mm256_setzero_ps();
    const __m128i mask_lo = _mm_set1_epi8(0x0F);
    const __m128i bias8   = _mm_set1_epi8(8);
    for (uint32_t g = 0; g < ng; ++g) {
        const uint8_t *qp = qrow + (g << 4);
        const float *xp = x + (g << 5);
        float sc = bert_fp16_to_fp32(srow[g]);
        __m128i packed = _mm_loadu_si128((const __m128i *)qp);
        __m128i lo = _mm_sub_epi8(_mm_and_si128(packed, mask_lo), bias8);
        __m128i hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask_lo), bias8);
        __m128i v0_15  = _mm_unpacklo_epi8(lo, hi);
        __m128i v16_31 = _mm_unpackhi_epi8(lo, hi);
        __m256 gs = _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), _mm256_loadu_ps(xp + 0));
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), _mm256_loadu_ps(xp + 8), gs);
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), _mm256_loadu_ps(xp + 16), gs);
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), _mm256_loadu_ps(xp + 24), gs);
        total = _mm256_fmadd_ps(gs, _mm256_set1_ps(sc), total);
    }
    return bert_hsum256_ps(total);
#else
    float acc = 0.0f;
    for (uint32_t g = 0; g < ng; ++g) {
        const uint8_t *qp = qrow + (g << 4);
        const float *xp = x + (g << 5);
        float sc = bert_fp16_to_fp32(srow[g]);
        float gacc = 0.0f;
        for (uint32_t b = 0; b < 16u; ++b) {
            uint8_t byte = qp[b];
            gacc += (float)((int)(byte & 0x0Fu) - 8) * xp[2u * b] +
                    (float)((int)((byte >> 4) & 0x0Fu) - 8) * xp[2u * b + 1u];
        }
        acc += gacc * sc;
    }
    return acc;
#endif
}

static inline float bert_dot_q8_g32(const int8_t *qrow, const uint16_t *srow, const float *x, uint32_t in_dim) {
    uint32_t ng = in_dim >> 5;
#if ENGRAM_BERT_AVX2
    __m256 total = _mm256_setzero_ps();
    for (uint32_t g = 0; g < ng; ++g) {
        const int8_t *qp = qrow + (g << 5);
        const float *xp = x + (g << 5);
        float sc = bert_fp16_to_fp32(srow[g]);
        __m128i v0_15  = _mm_loadu_si128((const __m128i *)(qp + 0));
        __m128i v16_31 = _mm_loadu_si128((const __m128i *)(qp + 16));
        __m256 gs = _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), _mm256_loadu_ps(xp + 0));
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), _mm256_loadu_ps(xp + 8), gs);
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), _mm256_loadu_ps(xp + 16), gs);
        gs = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), _mm256_loadu_ps(xp + 24), gs);
        total = _mm256_fmadd_ps(gs, _mm256_set1_ps(sc), total);
    }
    return bert_hsum256_ps(total);
#else
    float acc = 0.0f;
    for (uint32_t g = 0; g < ng; ++g) {
        const int8_t *qp = qrow + (g << 5);
        const float *xp = x + (g << 5);
        float sc = bert_fp16_to_fp32(srow[g]);
        float gacc = 0.0f;
        for (uint32_t i = 0; i < 32u; ++i) gacc += (float)qp[i] * xp[i];
        acc += gacc * sc;
    }
    return acc;
#endif
}

#if ENGRAM_BERT_AVX2
static inline void bert_unpack_row_avx2(
    const BertQMat *M, int r, float *w_row
) {
    uint32_t in_d = M->in_dim, ng = in_d >> 5;
    uint32_t rb = (M->bits == 8u) ? in_d : (in_d >> 1);
    const uint8_t  *qrow = M->q + (size_t)r * (size_t)rb;
    const uint16_t *srow = M->scales + (size_t)r * (size_t)ng;
    if (M->bits == 8u) {
        const int8_t *q8 = (const int8_t *)qrow;
        for (uint32_t g = 0; g < ng; ++g) {
            const int8_t *qp = q8 + (g << 5);
            float *wp = w_row + (g << 5);
            __m256 vsc = _mm256_set1_ps(bert_fp16_to_fp32(srow[g]));
            __m128i v0_15  = _mm_loadu_si128((const __m128i *)(qp + 0));
            __m128i v16_31 = _mm_loadu_si128((const __m128i *)(qp + 16));
            _mm256_storeu_ps(wp +  0, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), vsc));
            _mm256_storeu_ps(wp +  8, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), vsc));
            _mm256_storeu_ps(wp + 16, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), vsc));
            _mm256_storeu_ps(wp + 24, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), vsc));
        }
    } else {
        const __m128i mask_lo = _mm_set1_epi8(0x0F);
        const __m128i bias8   = _mm_set1_epi8(8);
        for (uint32_t g = 0; g < ng; ++g) {
            const uint8_t *qp = qrow + (g << 4);
            float *wp = w_row + (g << 5);
            __m256 vsc = _mm256_set1_ps(bert_fp16_to_fp32(srow[g]));
            __m128i packed = _mm_loadu_si128((const __m128i *)qp);
            __m128i lo = _mm_sub_epi8(_mm_and_si128(packed, mask_lo), bias8);
            __m128i hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask_lo), bias8);
            __m128i v0_15  = _mm_unpacklo_epi8(lo, hi);
            __m128i v16_31 = _mm_unpackhi_epi8(lo, hi);
            _mm256_storeu_ps(wp +  0, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), vsc));
            _mm256_storeu_ps(wp +  8, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), vsc));
            _mm256_storeu_ps(wp + 16, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), vsc));
            _mm256_storeu_ps(wp + 24, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), vsc));
        }
    }
}
#endif

/*
 * High-speed AVX2+FMA 4-row × 2-token register-tiled matmul (`Y[T, out_d] = X[T, in_d] @ M^T + bias`).
 * Unpacks 4 weight rows into L1 stack cache (`4 * 1536 * 4 = 24 KiB <= 32 KiB L1d!`) and streams
 * 2 tokens simultaneously against all 4 rows (`8` YMM accumulators, 4x less X cache traffic!).
 */
static inline void bert_matmat_q4_bias_range(
    const BertQMat *M, const float *bias, const float *X, int T, float *Y, int r0, int r1
) {
    int out_d = (int)M->out_dim;
    uint32_t in_d = M->in_dim, ng = in_d >> 5;
#if ENGRAM_BERT_AVX2
    uint32_t rb = (M->bits == 8u) ? in_d : (in_d >> 1);
    if (T == 1) {
        for (int r = r0; r < r1; ++r) {
            const uint8_t  *qrow = M->q + (size_t)r * (size_t)rb;
            const uint16_t *srow = M->scales + (size_t)r * (size_t)ng;
            float bv = bias ? bias[r] : 0.0f;
            Y[(size_t)r] = bv + ((M->bits == 8u)
                ? bert_dot_q8_g32((const int8_t *)qrow, srow, X, in_d)
                : bert_dot_q4_g32(qrow, srow, X, in_d));
        }
        return;
    }

    int r = r0;
    if (in_d <= 2048u) {
        float w4[4][2048];
        for (; r + 3 < r1; r += 4) {
            bert_unpack_row_avx2(M, r + 0, w4[0]);
            bert_unpack_row_avx2(M, r + 1, w4[1]);
            bert_unpack_row_avx2(M, r + 2, w4[2]);
            bert_unpack_row_avx2(M, r + 3, w4[3]);
            float b0 = bias ? bias[r + 0] : 0.0f;
            float b1 = bias ? bias[r + 1] : 0.0f;
            float b2 = bias ? bias[r + 2] : 0.0f;
            float b3 = bias ? bias[r + 3] : 0.0f;
            int t = 0;
            for (; t + 1 < T; t += 2) {
                const float *x0 = X + (size_t)(t + 0) * (size_t)in_d;
                const float *x1 = X + (size_t)(t + 1) * (size_t)in_d;
                __m256 c00 = _mm256_setzero_ps(), c01 = _mm256_setzero_ps();
                __m256 c02 = _mm256_setzero_ps(), c03 = _mm256_setzero_ps();
                __m256 c10 = _mm256_setzero_ps(), c11 = _mm256_setzero_ps();
                __m256 c12 = _mm256_setzero_ps(), c13 = _mm256_setzero_ps();
                for (uint32_t k = 0; k < in_d; k += 8u) {
                    __m256 vx0 = _mm256_loadu_ps(x0 + k);
                    __m256 vx1 = _mm256_loadu_ps(x1 + k);
                    __m256 vw0 = _mm256_loadu_ps(w4[0] + k);
                    __m256 vw1 = _mm256_loadu_ps(w4[1] + k);
                    __m256 vw2 = _mm256_loadu_ps(w4[2] + k);
                    __m256 vw3 = _mm256_loadu_ps(w4[3] + k);
                    c00 = _mm256_fmadd_ps(vw0, vx0, c00);
                    c01 = _mm256_fmadd_ps(vw1, vx0, c01);
                    c02 = _mm256_fmadd_ps(vw2, vx0, c02);
                    c03 = _mm256_fmadd_ps(vw3, vx0, c03);
                    c10 = _mm256_fmadd_ps(vw0, vx1, c10);
                    c11 = _mm256_fmadd_ps(vw1, vx1, c11);
                    c12 = _mm256_fmadd_ps(vw2, vx1, c12);
                    c13 = _mm256_fmadd_ps(vw3, vx1, c13);
                }
                float *y0 = Y + (size_t)(t + 0) * (size_t)out_d + (size_t)r;
                float *y1 = Y + (size_t)(t + 1) * (size_t)out_d + (size_t)r;
                y0[0] = b0 + bert_hsum256_ps(c00);
                y0[1] = b1 + bert_hsum256_ps(c01);
                y0[2] = b2 + bert_hsum256_ps(c02);
                y0[3] = b3 + bert_hsum256_ps(c03);
                y1[0] = b0 + bert_hsum256_ps(c10);
                y1[1] = b1 + bert_hsum256_ps(c11);
                y1[2] = b2 + bert_hsum256_ps(c12);
                y1[3] = b3 + bert_hsum256_ps(c13);
            }
            for (; t < T; ++t) {
                const float *xt = X + (size_t)t * (size_t)in_d;
                __m256 c0 = _mm256_setzero_ps(), c1 = _mm256_setzero_ps();
                __m256 c2 = _mm256_setzero_ps(), c3 = _mm256_setzero_ps();
                for (uint32_t k = 0; k < in_d; k += 8u) {
                    __m256 vx = _mm256_loadu_ps(xt + k);
                    c0 = _mm256_fmadd_ps(_mm256_loadu_ps(w4[0] + k), vx, c0);
                    c1 = _mm256_fmadd_ps(_mm256_loadu_ps(w4[1] + k), vx, c1);
                    c2 = _mm256_fmadd_ps(_mm256_loadu_ps(w4[2] + k), vx, c2);
                    c3 = _mm256_fmadd_ps(_mm256_loadu_ps(w4[3] + k), vx, c3);
                }
                float *yt = Y + (size_t)t * (size_t)out_d + (size_t)r;
                yt[0] = b0 + bert_hsum256_ps(c0);
                yt[1] = b1 + bert_hsum256_ps(c1);
                yt[2] = b2 + bert_hsum256_ps(c2);
                yt[3] = b3 + bert_hsum256_ps(c3);
            }
        }
    }
    if (r < r1) {
        float w_row[8192];
        for (; r < r1; ++r) {
            bert_unpack_row_avx2(M, r, w_row);
            float bv = bias ? bias[r] : 0.0f;
            for (int t = 0; t < T; ++t) {
                const float *xt = X + (size_t)t * (size_t)in_d;
                __m256 a0 = _mm256_setzero_ps(), a1 = _mm256_setzero_ps();
                for (uint32_t k = 0; k < in_d; k += 16u) {
                    a0 = _mm256_fmadd_ps(_mm256_loadu_ps(w_row + k),      _mm256_loadu_ps(xt + k),      a0);
                    a1 = _mm256_fmadd_ps(_mm256_loadu_ps(w_row + k + 8u), _mm256_loadu_ps(xt + k + 8u), a1);
                }
                Y[(size_t)t * (size_t)out_d + (size_t)r] = bv + bert_hsum256_ps(_mm256_add_ps(a0, a1));
            }
        }
    }
#else
    uint32_t rb = (M->bits == 8u) ? in_d : (in_d >> 1);
    for (int r = r0; r < r1; ++r) {
        const uint8_t  *qrow = M->q + (size_t)r * (size_t)rb;
        const uint16_t *srow = M->scales + (size_t)r * (size_t)ng;
        float bv = bias ? bias[r] : 0.0f;
        for (int t = 0; t < T; ++t) {
            const float *xt = X + (size_t)t * (size_t)in_d;
            Y[(size_t)t * (size_t)out_d + (size_t)r] = bv + ((M->bits == 8u)
                ? bert_dot_q8_g32((const int8_t *)qrow, srow, xt, in_d)
                : bert_dot_q4_g32(qrow, srow, xt, in_d));
        }
    }
#endif
}

static inline void bert_axpy_f32(float *dst, const float *src, float w, uint32_t n) {
#if ENGRAM_BERT_AVX2
    __m256 vw = _mm256_set1_ps(w);
    uint32_t i = 0;
    for (; i + 8u <= n; i += 8u) {
        _mm256_storeu_ps(dst + i, _mm256_fmadd_ps(vw, _mm256_loadu_ps(src + i), _mm256_loadu_ps(dst + i)));
    }
    for (; i < n; ++i) dst[i] += w * src[i];
#else
    for (uint32_t i = 0; i < n; ++i) dst[i] += w * src[i];
#endif
}

static inline void bert_attn_heads_range(
    const float *Q, const float *K, const float *V, float *AO,
    int T, uint32_t H, uint32_t hd, float inv_sqrt_hd, uint32_t h0, uint32_t h1
) {
    float sc[ENGRAM_BERT_MAX_SEQ];
    for (uint32_t h = h0; h < h1; ++h) {
        size_t hoff = (size_t)h * (size_t)hd;
        for (int t = 0; t < T; ++t) {
            const float *qh = Q + (size_t)t * (size_t)H + hoff;
            float mx = -1e30f;
            for (int j = 0; j < T; ++j) {
                float s = bert_dot_f32(qh, K + (size_t)j * (size_t)H + hoff, hd) * inv_sqrt_hd;
                sc[j] = s;
                if (s > mx) mx = s;
            }
            float sum = 0.0f;
            for (int j = 0; j < T; ++j) { sc[j] = expf(sc[j] - mx); sum += sc[j]; }
            float inv_s = 1.0f / sum;
            float *aoh = AO + (size_t)t * (size_t)H + hoff;
            for (int j = 0; j < T; ++j) {
                bert_axpy_f32(aoh, V + (size_t)j * (size_t)H + hoff, sc[j] * inv_s, hd);
            }
        }
    }
}

static inline void bert_gelu_erf_range(float *buf, size_t k0, size_t k1) {
    const float inv_sqrt2 = 0.70710678118654752440f;
    for (size_t k = k0; k < k1; ++k) {
        float v = buf[k];
        buf[k] = 0.5f * v * (1.0f + erff(v * inv_sqrt2));
    }
}

#if ENGRAM_BERT_PTHREAD
/* Zero-global-state stack-scoped lock-free 2-thread worker pool (matmul + attention + GELU, <= 2 CPU threads!) */
typedef struct BertPool2 {
    pthread_t       tid;
    _Atomic int     state; /* 0 = idle, 1 = work ready, 2 = stop */
    int             started;
    int             job_kind; /* 0 = matmul, 1 = attn_heads, 2 = gelu_erf */
    const BertQMat *M;
    const float    *bias;
    const float    *X;
    int             T;
    float          *Y;
    int             r0;
    int             r1;
    const float    *Q;
    const float    *K;
    const float    *V;
    float          *AO;
    uint32_t        H;
    uint32_t        hd;
    float           inv_sqrt_hd;
    uint32_t        h0;
    uint32_t        h1;
    float          *gelu_buf;
    size_t          g0;
    size_t          g1;
} BertPool2;

static void *bert_pool2_worker(void *arg) {
    BertPool2 *p = (BertPool2 *)arg;
    for (;;) {
        int st = atomic_load_explicit(&p->state, memory_order_acquire);
        if (st == 0) {
            int spins = 0;
            while ((st = atomic_load_explicit(&p->state, memory_order_acquire)) == 0) {
                if (++spins > 2000) sched_yield();
            }
        }
        if (st == 2) break;
        if (p->job_kind == 0) {
            bert_matmat_q4_bias_range(p->M, p->bias, p->X, p->T, p->Y, p->r0, p->r1);
        } else if (p->job_kind == 1) {
            bert_attn_heads_range(p->Q, p->K, p->V, p->AO, p->T, p->H, p->hd, p->inv_sqrt_hd, p->h0, p->h1);
        } else {
            bert_gelu_erf_range(p->gelu_buf, p->g0, p->g1);
        }
        atomic_store_explicit(&p->state, 0, memory_order_release);
    }
    return NULL;
}

static inline void bert_pool2_init(BertPool2 *p) {
    memset(p, 0, sizeof(*p));
    atomic_init(&p->state, 0);
    if (pthread_create(&p->tid, NULL, bert_pool2_worker, p) == 0) {
        p->started = 1;
    }
}

static inline void bert_pool2_destroy(BertPool2 *p) {
    if (!p || !p->started) return;
    atomic_store_explicit(&p->state, 2, memory_order_release);
    (void)pthread_join(p->tid, NULL);
    p->started = 0;
}

static inline void bert_pool2_wait(BertPool2 *p) {
    int spins = 0;
    while (atomic_load_explicit(&p->state, memory_order_acquire) != 0) {
        if (++spins > 4000) sched_yield();
    }
}

static inline void bert_matmat_q4_bias_mt(
    BertPool2 *p, const BertQMat *M, const float *bias, const float *X, int T, float *Y
) {
    int out_d = (int)M->out_dim;
    if (!p || !p->started || out_d < 128) {
        bert_matmat_q4_bias_range(M, bias, X, T, Y, 0, out_d);
        return;
    }
    int mid = (out_d >> 1) & ~3; /* keep 4-row tile aligned! */
    p->job_kind = 0;
    p->M = M; p->bias = bias; p->X = X; p->T = T; p->Y = Y; p->r0 = 0; p->r1 = mid;
    atomic_store_explicit(&p->state, 1, memory_order_release);

    bert_matmat_q4_bias_range(M, bias, X, T, Y, mid, out_d);
    bert_pool2_wait(p);
}

static inline void bert_attn_heads_mt(
    BertPool2 *p, const float *Q, const float *K, const float *V, float *AO,
    int T, uint32_t H, uint32_t n_h, uint32_t hd, float inv_sqrt_hd
) {
    if (!p || !p->started || n_h < 2u || T < 16) {
        bert_attn_heads_range(Q, K, V, AO, T, H, hd, inv_sqrt_hd, 0u, n_h);
        return;
    }
    uint32_t mid = n_h >> 1;
    p->job_kind = 1;
    p->Q = Q; p->K = K; p->V = V; p->AO = AO;
    p->T = T; p->H = H; p->hd = hd; p->inv_sqrt_hd = inv_sqrt_hd;
    p->h0 = 0u; p->h1 = mid;
    atomic_store_explicit(&p->state, 1, memory_order_release);

    bert_attn_heads_range(Q, K, V, AO, T, H, hd, inv_sqrt_hd, mid, n_h);
    bert_pool2_wait(p);
}

static inline void bert_gelu_erf_mt(BertPool2 *p, float *buf, size_t total) {
    if (!p || !p->started || total < 4096u) {
        bert_gelu_erf_range(buf, 0u, total);
        return;
    }
    size_t mid = total >> 1;
    p->job_kind = 2;
    p->gelu_buf = buf; p->g0 = 0u; p->g1 = mid;
    atomic_store_explicit(&p->state, 1, memory_order_release);

    bert_gelu_erf_range(buf, mid, total);
    bert_pool2_wait(p);
}
#endif

static inline void bert_matmat_q4_bias(
    const BertQMat *M, const float *bias, const float *X, int T, float *Y
) {
    bert_matmat_q4_bias_range(M, bias, X, T, Y, 0, (int)M->out_dim);
}

static inline void bert_embed_lookup(const BertQMat *E, uint32_t tid, float *dst) {
    uint32_t d = E->in_dim, ng = d >> 5;
    const uint16_t *srow = E->scales + (size_t)tid * (size_t)ng;
    if (E->bits == 8u) {
        const int8_t *qrow = (const int8_t *)(E->q + (size_t)tid * (size_t)d);
        for (uint32_t g = 0; g < ng; ++g) {
            float sc = bert_fp16_to_fp32(srow[g]);
            for (uint32_t i = 0; i < 32u; ++i) dst[(g << 5) + i] = (float)qrow[(g << 5) + i] * sc;
        }
    } else {
        const uint8_t *qrow = E->q + (size_t)tid * (size_t)(d >> 1);
        for (uint32_t g = 0; g < ng; ++g) {
            float sc = bert_fp16_to_fp32(srow[g]);
            const uint8_t *qp = qrow + (g << 4);
            for (uint32_t b = 0; b < 16u; ++b) {
                uint8_t byte = qp[b];
                dst[(g << 5) + 2u * b]      = (float)((int)(byte & 0x0Fu) - 8) * sc;
                dst[(g << 5) + 2u * b + 1u] = (float)((int)((byte >> 4) & 0x0Fu) - 8) * sc;
            }
        }
    }
}

/* Forward pass from token IDs -> final normalized embedding (`out_dim = dense_out_dim ? dense_out_dim : hidden_size`) */
static inline int engram_bert_forward_ids(
    const EngramBertModel *m,
    const int32_t *token_ids,
    int T,
    float *out_vec,
    uint32_t out_cap
) {
    if (!m || !token_ids || T <= 0 || !out_vec) return -1;
    uint32_t H = m->hdr.hidden_size;
    uint32_t I = m->hdr.intermediate_size;
    uint32_t L = m->hdr.n_layers;
    uint32_t n_h = m->hdr.n_heads;
    uint32_t hd = H / n_h;
    uint32_t out_dim = (m->hdr.dense_out_dim > 0u) ? m->hdr.dense_out_dim : H;
    if (out_cap < out_dim) return -2;
    uint32_t pos_off = (m->hdr.flags & ENGRAM_BERT_FLAG_POS_OFF2) ? 2u : 0u;
    uint32_t max_seq = (m->hdr.max_pos > pos_off) ? (m->hdr.max_pos - pos_off) : 0u;
    if (max_seq == 0u) return -2;
    if ((uint32_t)T > max_seq) T = (int)max_seq;
    if ((uint32_t)T > ENGRAM_BERT_MAX_SEQ) T = (int)ENGRAM_BERT_MAX_SEQ;

    float *X    = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *Q    = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *K    = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *V    = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *AO   = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *TMP  = (float *)malloc((size_t)T * (size_t)H * sizeof(float));
    float *FFN  = (float *)malloc((size_t)T * (size_t)I * sizeof(float));
    if (!X || !Q || !K || !V || !AO || !TMP || !FFN) {
        free(X); free(Q); free(K); free(V); free(AO); free(TMP); free(FFN);
        return -3;
    }

    /* 1. Word + Position (offset=2 for XLM-R!) + TokenType0 Embeddings + LayerNorm */
    for (int t = 0; t < T; ++t) {
        uint32_t tid = (token_ids[t] >= 0 && (uint32_t)token_ids[t] < m->hdr.vocab_size)
                           ? (uint32_t)token_ids[t] : m->hdr.unk_id;
        float *xt = TMP + (size_t)t * (size_t)H;
        bert_embed_lookup(&m->word_emb, tid, xt);
        const float *pe = m->pos_emb + ((size_t)t + (size_t)pos_off) * (size_t)H;
        for (uint32_t d = 0; d < H; ++d) xt[d] += pe[d] + m->tok_type_emb0[d];
        bert_layernorm(xt, m->emb_ln_w, m->emb_ln_b, m->hdr.layer_norm_eps, H, X + (size_t)t * (size_t)H);
    }

    /* 2. L Bidirectional BERT Encoder Layers (2-thread row-striped AVX2+FMA!) */
#if ENGRAM_BERT_PTHREAD
    BertPool2 pool2;
    int use_mt = (H >= 128u && L >= 2u);
    if (use_mt) bert_pool2_init(&pool2);
    else memset(&pool2, 0, sizeof(pool2));
#define BERT_MM(M_p, b_p, X_p, T_v, Y_p) bert_matmat_q4_bias_mt(&pool2, (M_p), (b_p), (X_p), (T_v), (Y_p))
#else
#define BERT_MM(M_p, b_p, X_p, T_v, Y_p) bert_matmat_q4_bias((M_p), (b_p), (X_p), (T_v), (Y_p))
#endif
    float inv_sqrt_hd = 1.0f / sqrtf((float)hd);
    for (uint32_t l = 0; l < L; ++l) {
        const BertLayer *ly = &m->layers[l];
        BERT_MM(&ly->q_w, ly->q_b, X, T, Q);
        BERT_MM(&ly->k_w, ly->k_b, X, T, K);
        BERT_MM(&ly->v_w, ly->v_b, X, T, V);

        memset(AO, 0, (size_t)T * (size_t)H * sizeof(float));
#if ENGRAM_BERT_PTHREAD
        bert_attn_heads_mt(&pool2, Q, K, V, AO, T, H, n_h, hd, inv_sqrt_hd);
#else
        bert_attn_heads_range(Q, K, V, AO, T, H, hd, inv_sqrt_hd, 0u, n_h);
#endif

        BERT_MM(&ly->o_w, ly->o_b, AO, T, TMP);
        for (int t = 0; t < T; ++t) {
            float *xt = X + (size_t)t * (size_t)H;
            float *pt = TMP + (size_t)t * (size_t)H;
            for (uint32_t d = 0; d < H; ++d) pt[d] += xt[d];
            bert_layernorm(pt, ly->attn_ln_w, ly->attn_ln_b, m->hdr.layer_norm_eps, H, xt);
        }

        /* FFN: Intermediate -> Exact erf GELU (2-thread!) -> Output -> Residual + LayerNorm */
        BERT_MM(&ly->inter_w, ly->inter_b, X, T, FFN);
        size_t ti_tot = (size_t)T * (size_t)I;
#if ENGRAM_BERT_PTHREAD
        bert_gelu_erf_mt(&pool2, FFN, ti_tot);
#else
        bert_gelu_erf_range(FFN, 0u, ti_tot);
#endif
        BERT_MM(&ly->out_w, ly->out_b, FFN, T, TMP);
        for (int t = 0; t < T; ++t) {
            float *xt = X + (size_t)t * (size_t)H;
            float *pt = TMP + (size_t)t * (size_t)H;
            for (uint32_t d = 0; d < H; ++d) pt[d] += xt[d];
            bert_layernorm(pt, ly->ffn_ln_w, ly->ffn_ln_b, m->hdr.layer_norm_eps, H, xt);
        }
    }

    /* 3. Pooling (MEAN or CLS) */
    float pooled[1024];
    if (m->hdr.pooling_mode == ENGRAM_BERT_POOL_CLS) {
        memcpy(pooled, X, (size_t)H * sizeof(float));
    } else {
        memset(pooled, 0, (size_t)H * sizeof(float));
        float inv_t = 1.0f / (float)T;
        for (int t = 0; t < T; ++t) {
            const float *xt = X + (size_t)t * (size_t)H;
            for (uint32_t d = 0; d < H; ++d) pooled[d] += xt[d];
        }
        for (uint32_t d = 0; d < H; ++d) pooled[d] *= inv_t;
    }

    /* 4. Optional `2_Dense` projection (e.g., 384 -> 768 on mdbr-leaf-ir) */
    if (m->hdr.dense_out_dim > 0u) {
        BERT_MM(&m->dense_w, m->dense_b, pooled, 1, out_vec);
    } else {
        memcpy(out_vec, pooled, (size_t)H * sizeof(float));
    }
#undef BERT_MM
#if ENGRAM_BERT_PTHREAD
    if (use_mt) bert_pool2_destroy(&pool2);
#endif

    /* 5. Optional L2 Normalization (matches PyTorch F.normalize(..., eps=1e-6)!) */
    if (m->hdr.flags & ENGRAM_BERT_FLAG_L2) {
        float n2 = 0.0f;
        for (uint32_t d = 0; d < out_dim; ++d) n2 += out_vec[d] * out_vec[d];
        float norm = sqrtf(n2);
        float inv = 1.0f / (norm > 1e-6f ? norm : 1e-6f);
        for (uint32_t d = 0; d < out_dim; ++d) out_vec[d] *= inv;
    }

    free(X); free(Q); free(K); free(V); free(AO); free(TMP); free(FFN);
    return (int)out_dim;
}

static inline int engram_bert_encode(
    const EngramBertModel *m,
    const char *text,
    float *out_vec,
    uint32_t out_cap,
    int *out_tokens
) {
    int32_t ids[ENGRAM_BERT_MAX_SEQ];
    int T = engram_bert_tokenize(m, text, ids, (int)ENGRAM_BERT_MAX_SEQ);
    if (out_tokens) *out_tokens = T;
    if (T <= 0) return -1;
    return engram_bert_forward_ids(m, ids, T, out_vec, out_cap);
}

#endif /* ENGRAM_BERT_Q4_H */
