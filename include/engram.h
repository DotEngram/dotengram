/*
 * include/engram.h — Public 5-Function Embeddable Pure-C11 ABI (`libengram.so`)
 *
 * Zero global mutable state — safe for concurrent reader threads across C, Python (`ctypes`),
 * Node.js (N-API / FFI), Go (`cgo`), and Rust (`extern "C"`).
 *
 * Public Functions:
 *   1. engram_open         — Zero-copy mmap open of a compiled CRT2/CRT3 cartridge
 *   2. engram_enrich_ex    — Sub-5us retrieval with temporal (`as_of`), `scope_tags`, and 2-tier `--org` RBAC
 *   3. engram_verify_file  — Pure-C11 RFC 8032 Ed25519 signature verification of a cartridge file
 *   4. engram_free_result  — Release any dynamic resources attached to an EngramResult
 *   5. engram_close        — Unmap and close an EngramHandle
 */

#ifndef ENGRAM_PUBLIC_ABI_H
#define ENGRAM_PUBLIC_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  if defined(ENGRAM_STATIC)
#    define ENGRAM_API
#  elif defined(ENGRAM_BUILDING_DLL)
#    define ENGRAM_API __declspec(dllexport)
#  else
#    define ENGRAM_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define ENGRAM_API __attribute__((visibility("default")))
#else
#  define ENGRAM_API
#endif

#define ENGRAM_ABI_VERSION          8u
#define ENGRAM_MAX_RESULTS          3u
#define ENGRAM_MAX_FEDERATED_CARTS  8u
#define ENGRAM_MAX_ADAPTIVE_RESULTS 10u
#define ENGRAM_WI_HEAD_DIM          256u

typedef struct EngramHandle EngramHandle;
typedef struct EngramModelHandle EngramModelHandle;

typedef struct EngramResult {
    int32_t     count;                          /* 0..3 returned memory blocks */
    int32_t     blocked_sec;                    /* 1 if prompt or bundle blocked by engram_sec.h */
    int32_t     blocked_rbac_sig;               /* 1 if org Ed25519 signature failed */
    int32_t     rbac_blocked_overrides;         /* count of repo overrides evicted by immutable org tier */
    double      wall_us;                        /* in-process execution time in microseconds */
    int32_t     slot_ids[ENGRAM_MAX_RESULTS];   /* cartridge slot indices (-1 if unused) */
    float       scores[ENGRAM_MAX_RESULTS];     /* BM25 + canonical norm scores */
    uint8_t     tiers[ENGRAM_MAX_RESULTS];      /* 0 = repo/single, 1 = immutable org */
    const char *blocks[ENGRAM_MAX_RESULTS];     /* NUL-terminated UTF-8 pointers (valid until handle closed / free_result) */
    uint32_t    block_lens[ENGRAM_MAX_RESULTS]; /* exact byte lengths of blocks[i] */
    void       *_internal_alloc;                /* opaque internal buffer freed by engram_free_result() */
    float       write_intent_score;             /* [0.0, 1.0] write-intent score (always 0.0 if blocked_sec) */
    int32_t     write_intent_nudge;             /* 1 if persistent update detected (18-token nudge), 0 otherwise */
    const char *write_intent_nudge_text;        /* static 18-token nudge string when write_intent_nudge==1, else NULL */
} EngramResult;

/* Optional typedef alias for ergonomics in C/C++/FFI bindings */
typedef EngramResult engram_result_t;

/* 1. Open a CRT2/CRT3 cartridge via read-only zero-copy mmap. Returns NULL on error. */
ENGRAM_API EngramHandle *engram_open(const char *cart_path);

/* 2. Retrieve up to 3 valid blocks matching prompt, temporal `as_of`, `scope_tags`, `dir_scope`, `branch`,
 *    and optional immutable `org_handle` (+ optional `org_pubkey_path` fail-closed Ed25519 check).
 *    Pass NULL or "" for unused optional parameters. Returns 0 on success, <0 on error. */
ENGRAM_API int engram_enrich_ex(
    const EngramHandle *repo_handle,
    const EngramHandle *org_handle,
    const char *org_pubkey_path,
    const char *prompt,
    const char *as_of,
    const char *scope_tags,
    const char *dir_scope,
    const char *branch,
    EngramResult *out_result
);

/* 2b. Multi-cartridge federated retrieval across up to ENGRAM_MAX_FEDERATED_CARTS (8)
 *     simultaneously mounted CRT3 cartridges + optional immutable signed `org_handle`.
 *     Tokenizes & sanitizes prompt ONCE; zero hot-path heap allocations; thread-safe.
 *     If `out_cart_indices` is non-NULL (array of ENGRAM_MAX_RESULTS), receives -1 for
 *     immutable org-tier results or 0..(n_carts-1) for the winning cartridge index. */
ENGRAM_API int engram_enrich_federated(
    const EngramHandle *const *cart_handles,
    size_t n_carts,
    const EngramHandle *org_handle,
    const char *org_pubkey_path,
    const char *prompt,
    const char *as_of,
    const char *scope_tags,
    const char *dir_scope,
    const char *branch,
    EngramResult *out_result,
    int32_t *out_cart_indices
);

/* 3. Verify an Ed25519-signed cartridge file (sig_path_opt may be NULL -> `<cart_path>.sig`).
 *    Returns 1 = VALID, 0 = INVALID/TAMPERED, <0 = IO/parse error. */
ENGRAM_API int engram_verify_file(
    const char *cart_path,
    const char *pubkey_path,
    const char *sig_path_opt
);

/* 4. Free any resources attached to `result` (NULL-safe, idempotent). */
ENGRAM_API void engram_free_result(EngramResult *result);

/* 5. Close and unmap `handle` (NULL-safe). */
ENGRAM_API void engram_close(EngramHandle *handle);

/* 6. Pluggable 1 KB linear write-intent head (`float w[256] + float bias` -> sigmoid in < 0.5 us). */
ENGRAM_API float engram_write_intent_score_head(
    const float *q_vec_256,
    const float *head_w_256,
    float        head_bias
);

/* 7. Adaptive Surprise-Gated Multi-Hop (1..10) + Dynamic Score-Elbow Top-K (0..8) + 3-Zone Conflict Badge */
typedef struct EngramAdaptiveResult {
    int32_t     count;                                      /* 0..10 returned memory blocks */
    int32_t     hops_executed;                              /* 1..10 hops executed */
    int32_t     total_tokens;                               /* estimated total tokens (<= max_tokens) */
    int32_t     cycle_hits_avoided;                         /* cycles detected & stopped via bitset */
    int32_t     conflict_pairs_found;                       /* Zone-1 [CONFLICT_CHECK] pairs detected */
    int32_t     blocked_sec;                                /* 1 if prompt or bundle blocked by engram_sec.h */
    float       noise_floor;                                /* self-calibrated cartridge noise floor */
    float       margin_ratio;                               /* (top1 - top2) / max(top1, eps) on Hop 1 */
    int32_t     cascade_bypass;                             /* 1 = wide margin bypass, 0 = escalate */
    double      wall_us;                                    /* in-process execution time in microseconds */
    const char *stop_reason;                                /* static diagnostic string */
    int32_t     slot_ids[ENGRAM_MAX_ADAPTIVE_RESULTS];      /* cartridge slot indices */
    int32_t     hop_of_slot[ENGRAM_MAX_ADAPTIVE_RESULTS];   /* hop number (1..10) that discovered slot */
    float       scores[ENGRAM_MAX_ADAPTIVE_RESULTS];        /* BM25 + canonical norm scores */
    uint8_t     conflict_badges[ENGRAM_MAX_ADAPTIVE_RESULTS]; /* 1 if block participates in a [CONFLICT_CHECK] pair */
    const char *blocks[ENGRAM_MAX_ADAPTIVE_RESULTS];        /* NUL-terminated UTF-8 pointers */
    uint32_t    block_lens[ENGRAM_MAX_ADAPTIVE_RESULTS];    /* byte lengths */
    float       write_intent_score;
    int32_t     write_intent_nudge;
    const char *write_intent_nudge_text;
} EngramAdaptiveResult;

/* hops_mode: 0 = adaptive surprise-gated (up to max_hops<=10), 1..10 = fixed max hops.
 * top_k_mode: 0 = dynamic score-elbow K=0..8, 1..8 = fixed Hop-1 K.
 * max_tokens: 0 -> default 600 (clamped <= 600). elbow_ratio: <=0 -> default 0.42f. */
ENGRAM_API int engram_enrich_adaptive(
    const EngramHandle   *handle,
    const char           *prompt,
    int32_t               hops_mode,
    int32_t               max_hops,
    int32_t               max_tokens,
    int32_t               top_k_mode,
    float                 elbow_ratio,
    const char           *as_of,
    const char           *scope_tags,
    const char           *dir_scope,
    const char           *branch,
    EngramAdaptiveResult *out_result
);

/* 8. Verify a pure-C11 `EGB1` (BERT/MiniLM/LEAF) or `EGB2` (SentencePiece XLM-R) model binary header & bounds.
 *    Returns 1 = VALID EGB1, 2 = VALID EGB2, 0 = INVALID/CORRUPT, <0 = IO/arg error. */
ENGRAM_API int engram_egb1_verify_file(
    const char *egb1_path,
    uint32_t   *out_dim,
    uint32_t   *out_layers,
    uint32_t   *out_embed_bits,
    uint32_t   *out_linear_bits
);

/* 9. Open an EGB1 (BERT/LEAF) or EGB2 (XLM-R Multilingual) neural embedding model via zero-copy mmap.
 *    Returns NULL on error. Zero global mutable state — safe for concurrent reader threads! */
ENGRAM_API EngramModelHandle *engram_model_open(const char *model_path);

/* 10. Compute an L2-normalized embedding vector in-process for `text` using an opened EGB1/EGB2 model.
 *     Writes up to `max_dim` floats into `out_vec` and returns the output dimension (>0), or <0 on error. */
ENGRAM_API int engram_model_embed(
    const EngramModelHandle *model,
    const char              *text,
    float                   *out_vec,
    uint32_t                 max_dim
);

/* 11. Close and unmap an EngramModelHandle (NULL-safe). */
ENGRAM_API void engram_model_close(EngramModelHandle *model);

/* 12. Full in-process hybrid retrieval options for `engram_enrich_with_model()` (ABI v8). */
typedef struct EngramHybridOpts {
    const EngramHandle *org_handle;      /* optional immutable org cartridge (NULL if unused) */
    const char         *org_pubkey_path; /* optional Ed25519 pubkey for fail-closed org check */
    const char         *as_of;           /* optional UTC date filter ("YYYY-MM-DD") */
    const char         *scope_tags;      /* optional comma-separated scope tags */
    const char         *dir_scope;       /* optional directory scope */
    const char         *branch;          /* optional git branch scope */
    int32_t             neural_always;   /* 1 = force neural cascade even on strong lexical hit */
    float               bypass_score;    /* <= 0.0f -> default 0.90f */
    float               bypass_margin;   /* <= 0.0f -> default 0.15f */
} EngramHybridOpts;

/* Full in-process hybrid retrieval: ~5 us lexical fast-path + margin-gated EGB1/EGB2 neural cascade
 * (~3.6-4.0 ms) with zero global mutable state and 0 KiB RSS leak.
 * `model` may be NULL (lexical-only fallback); `opts` may be NULL (defaults).
 * If `out_used_neural` is non-NULL, receives 1 if the neural cascade executed, 0 if lexical fast-path bypassed. */
ENGRAM_API int engram_enrich_with_model(
    const EngramHandle      *cart_handle,
    const EngramModelHandle *model_handle,
    const char              *query,
    const EngramHybridOpts  *opts,
    EngramResult            *out_result,
    int32_t                 *out_used_neural
);

#ifdef __cplusplus
}
#endif

#endif /* ENGRAM_PUBLIC_ABI_H */
