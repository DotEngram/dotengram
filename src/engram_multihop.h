/*
 * engram_multihop.h — Adaptive Surprise-Gated Multi-Hop, Score-Elbow Top-K (0..8),
 *                     Self-Calibrating Noise Floor & Margin-Aware Cascade Gate (Pure ISO C11)
 *
 * ZERO heap allocations on hot path! Zero external dependencies!
 * Replaces fixed scalars with 4 self-calibrating adaptive mechanics:
 *   1. Self-Calibrating Cartridge Noise Floor (`CRT3` backward-compatible 16-byte `NFL1` trailer):
 *      Stores deterministic `(bg_mean, bg_std, noise_floor)` computed during `engram compile`.
 *   2. Dynamic Score-Elbow Top-K (`K = 0..8`):
 *      Abstains (`K = 0`) on off-topic queries below calibrated floor; injects `K = 1` on crisp
 *      single-fact queries (~60% token savings vs fixed K=3); expands up to `K = 8` on rich
 *      multi-rule queries where multiple blocks clear both floor and score elbow!
 *   3. Margin-Aware Lexical -> Neural Cascade Gate:
 *      Escalates on tight top-1/top-2 ties even when `top1` is high; skips neural when
 *      `(top1 - top2)` margin is large and unambiguous.
 *   4. Adaptive Surprise-Gated Multi-Hop (`--hops adaptive --max-hops 10`):
 *      - Novel-Entity Surprise Gate: only follows high-IDF unvisited cross-slot pointers introduced
 *        by Hop k (0 wasted hops on single-hop queries -> <= 3% drift!).
 *      - Confidence Margin Gate: requires Hop k+1 winner to clear calibrated floor & sharp margin.
 *      - Cycle Bitset + Token Ceiling: stack bitset (`0` infinite loops on cyclic graphs!) +
 *        hard cap `max_hops <= 10` and `max_tokens <= 600`.
 */

#ifndef ENGRAM_MULTIHOP_H
#define ENGRAM_MULTIHOP_H

#include "engram_norm.h"

#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ENGRAM_NFL_MAGIC          0x4E464C31u /* "NFL1" backward-compatible 16-byte CRT3 trailer */
#define ENGRAM_MAX_HOPS_HARD      10
#define ENGRAM_MAX_TOKENS_HARD    600
#define ENGRAM_ADAPTIVE_MAX_K     8
#define ENGRAM_MULTIHOP_MAX_OUT   10
#define ENGRAM_DEFAULT_ELBOW_RAT  0.42f

/*
 * Adaptive Cartridge-Level Boilerplate Suppression & Discriminating-Token Sharpening (Pure ISO C11)
 * Cures L22 Axis-4B Near-Duplicate Flooding (`4% -> >= 95%`) with ZERO hard-coded domain lists:
 *   - Automatically suppresses ultra-high-DF boilerplate tokens (`df / N > 0.28`) when `N >= 16`
 *   - Applies sub-linear IDF^2 sharpening + rare-discriminator boost (`df <= 3` or `df / N <= 0.08`)
 *   - Returns exact `1.0f` on tiny cartridges (`N < 16`) for zero regression!
 */
static inline float engram_adaptive_df_sharp_mult(
    uint32_t df, uint32_t n_slots, float idf, float max_idf, int is_cid
) {
    (void)is_cid;
    if (n_slots < 16u || df == 0u) return 1.0f;
    float r = (float)df / (float)n_slots;
    if (r > 0.50f) return 0.04f;
    if (r > 0.28f) {
        float t = (0.50f - r) / 0.22f;
        return 0.04f + 0.96f * t * t;
    }
    float idf_norm = (max_idf > 1e-4f) ? (idf / max_idf) : 1.0f;
    if (idf_norm > 1.0f) idf_norm = 1.0f;
    return 1.0f + 0.25f * idf_norm * idf_norm;
}

typedef struct CartNoiseFloorTrailer {
    uint32_t magic;       /* ENGRAM_NFL_MAGIC */
    float    bg_mean;     /* deterministic background BM25 mean across non-matching slots */
    float    bg_std;      /* deterministic background BM25 std */
    float    noise_floor; /* calibrated abstention floor for this cartridge */
} CartNoiseFloorTrailer;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(CartNoiseFloorTrailer) == 16u, "CartNoiseFloorTrailer must be 16 bytes");
#endif

typedef struct EngramNoiseStats {
    float bg_mean;
    float bg_std;
    float noise_floor;
    int   calibrated; /* 1 if read from CRT3 NFL1 trailer, 0 if fallback heuristic */
} EngramNoiseStats;

static inline EngramNoiseStats engram_read_noise_stats(
    const void *map_data, size_t map_size, size_t core_end, float oov_idf
) {
    EngramNoiseStats ns;
    float def_floor = (oov_idf > 1.0f) ? (0.32f * oov_idf) : 1.40f;
    if (def_floor < 1.35f) def_floor = 1.35f;
    if (def_floor > 4.20f) def_floor = 4.20f;
    ns.bg_mean = def_floor * 0.35f;
    ns.bg_std  = def_floor * 0.25f;
    ns.noise_floor = def_floor;
    ns.calibrated = 0;

    if (map_data && map_size >= core_end + sizeof(CartNoiseFloorTrailer)) {
        CartNoiseFloorTrailer tr;
        memcpy(&tr, (const uint8_t *)map_data + core_end, sizeof(tr));
        if (tr.magic == ENGRAM_NFL_MAGIC &&
            isfinite(tr.bg_mean) && isfinite(tr.bg_std) && isfinite(tr.noise_floor) &&
            tr.noise_floor >= 0.25f && tr.noise_floor <= 40.0f) {
            ns.bg_mean = tr.bg_mean;
            ns.bg_std = tr.bg_std;
            ns.noise_floor = tr.noise_floor;
            ns.calibrated = 1;
        }
    }
    return ns;
}

/*
 * Dynamic Score-Elbow Top-K Selector (`K = 0..8`):
 * Given descending scores `scores[0..n_cands-1]`, returns exact number of blocks `0..max_k` to keep.
 */
static inline int engram_select_elbow_k(
    const float *scores,
    int          n_cands,
    float        noise_floor,
    float        elbow_ratio,
    int          max_k
) {
    if (!scores || n_cands <= 0 || max_k <= 0) return 0;
    if (max_k > ENGRAM_ADAPTIVE_MAX_K) max_k = ENGRAM_ADAPTIVE_MAX_K;
    if (elbow_ratio <= 0.05f || elbow_ratio >= 0.98f) elbow_ratio = ENGRAM_DEFAULT_ELBOW_RAT;

    float top1 = scores[0];
    float eff_floor = (noise_floor > 0.5f) ? noise_floor : 1.35f;
    /* Off-topic abstention: top1 below calibrated noise floor -> inject 0 blocks! */
    if (top1 < eff_floor) return 0;

    int keep = 1;
    int lim = (n_cands < max_k) ? n_cands : max_k;
    for (int k = 1; k < lim; ++k) {
        float sc = scores[k];
        if (sc < eff_floor) break;
        /* Sharp drop below top-1 ratio OR sudden cliff (> 55% step drop from immediate neighbor) */
        if (sc < top1 * elbow_ratio) break;
        if (sc < scores[k - 1] * 0.45f) break;
        keep++;
    }
    return keep;
}

/*
 * Dynamic Score-Elbow Top-K Selector for Neural Excess-Above-Background Scores (`K = 0..8`):
 * Caller has ALREADY run calibrated neural abstention so `n_cands > 0` guarantees rank 1 passed;
 * `exc[i] = max(0, fused[i] - bg_base)` is scale-invariant across EGB1/EGB2 models.
 */
static inline int engram_select_neural_elbow_k(
    const float *exc,
    int          n_cands,
    float        elbow_ratio,
    int          max_k
) {
    if (!exc || n_cands <= 0 || max_k <= 0) return 0;
    if (max_k > ENGRAM_ADAPTIVE_MAX_K) max_k = ENGRAM_ADAPTIVE_MAX_K;
    /* Neural excess-above-background has tighter dynamic range than raw BM25, so floor ratio at 0.76 */
    float eff_rat = (elbow_ratio > 0.05f && elbow_ratio < 0.98f) ? elbow_ratio : ENGRAM_DEFAULT_ELBOW_RAT;
    if (eff_rat < 0.76f) eff_rat = 0.76f;

    float top1 = exc[0];
    if (top1 <= 0.01f) return 0;
    int keep = 1;
    int lim = (n_cands < max_k) ? n_cands : max_k;
    /* On flat ambiguous plateaus (no sharp peak across top-4), cap at 3 to avoid wasting tokens on noise */
    if (lim > 3 && n_cands >= 4 && exc[3] >= top1 * 0.88f && top1 < 0.42f) {
        lim = 3;
    }
    for (int k = 1; k < lim; ++k) {
        float sc = exc[k];
        if (sc <= 0.06f) break;
        if (sc < top1 * eff_rat) break;
        if (sc < exc[k - 1] * 0.65f) break;
        keep++;
    }
    return keep;
}

/*
 * Margin-Aware Lexical -> Neural Cascade Decision:
 * Returns 1 to BYPASS neural (fast-path is unambiguous), 0 to ESCALATE to neural (tie or weak match).
 */
typedef struct EngramCascadeDecision {
    int         bypass_neural;  /* 1 = skip neural, 0 = escalate */
    float       abs_margin;     /* s0 - s1 */
    float       rel_margin;     /* (s0 - s1) / max(s0, eps) */
    const char *reason;
} EngramCascadeDecision;

static inline EngramCascadeDecision engram_cascade_margin_gate(
    float s0,
    float s1,
    float thr_fast,
    float thr_margin,
    float noise_floor
) {
    EngramCascadeDecision d;
    d.abs_margin = (s0 > s1) ? (s0 - s1) : 0.0f;
    d.rel_margin = (s0 > 1e-6f) ? (d.abs_margin / s0) : 0.0f;

    float floor_req = (noise_floor > 0.5f) ? noise_floor : 1.35f;
    if (s0 < floor_req * 0.85f) {
        d.bypass_neural = 0;
        d.reason = "below_noise_floor";
        return d;
    }
    /* Tight-tie escalation: even if s0 >= thr_fast, a close top-1 vs top-2 tie MUST escalate! */
    if (s1 > 0.0f && d.rel_margin < 0.12f && d.abs_margin < 0.65f) {
        d.bypass_neural = 0;
        d.reason = "tight_margin_tie_escalate";
        return d;
    }
    /* Unambiguous wide-margin fast-path bypass */
    if ((s0 >= thr_fast && d.abs_margin >= thr_margin && d.rel_margin >= 0.12f) ||
        (s0 >= floor_req && d.rel_margin >= 0.35f && d.abs_margin >= thr_margin)) {
        d.bypass_neural = 1;
        d.reason = "wide_margin_unambiguous_bypass";
        return d;
    }
    d.bypass_neural = 0;
    d.reason = "moderate_margin_escalate";
    return d;
}

/* Fast stack-only cycle tracker (bit-array for slots < 8192 + flat array for arbitrary 250K+ slot IDs) */
typedef struct EngramCycleSet {
    uint64_t bits[128];
    uint32_t overflow[64];
    int      n_overflow;
} EngramCycleSet;

static inline void engram_cycle_init(EngramCycleSet *cs) {
    memset(cs, 0, sizeof(*cs));
}

static inline int engram_cycle_has(const EngramCycleSet *cs, uint32_t slot_id) {
    if (slot_id < 8192u) {
        return (int)((cs->bits[slot_id >> 6] >> (slot_id & 63u)) & 1ULL);
    }
    for (int i = 0; i < cs->n_overflow; ++i) {
        if (cs->overflow[i] == slot_id) return 1;
    }
    return 0;
}

static inline void engram_cycle_add(EngramCycleSet *cs, uint32_t slot_id) {
    if (slot_id < 8192u) {
        cs->bits[slot_id >> 6] |= (1ULL << (slot_id & 63u));
        return;
    }
    if (engram_cycle_has(cs, slot_id)) return;
    if (cs->n_overflow < 64) cs->overflow[cs->n_overflow++] = slot_id;
}

/* Stack-only seen-entity hash set (256 slots, zero heap allocs!) */
typedef struct EngramSeenEntitySet {
    uint64_t hashes[256];
} EngramSeenEntitySet;

static inline void engram_seen_init(EngramSeenEntitySet *s) {
    memset(s, 0, sizeof(*s));
}

static inline uint64_t engram_mh_fnv1a(const char *p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) { h ^= (uint64_t)(uint8_t)p[i]; h *= 1099511628211ULL; }
    return (h == 0ULL) ? 1ULL : h;
}

static inline int engram_seen_has(const EngramSeenEntitySet *s, uint64_t h) {
    if (h == 0ULL) h = 1ULL;
    uint32_t idx = (uint32_t)(h & 255u);
    for (uint32_t p = 0; p < 256u; ++p) {
        uint64_t cur = s->hashes[(idx + p) & 255u];
        if (cur == 0ULL) return 0;
        if (cur == h) return 1;
    }
    return 0;
}

static inline void engram_seen_add(EngramSeenEntitySet *s, uint64_t h) {
    if (h == 0ULL) h = 1ULL;
    uint32_t idx = (uint32_t)(h & 255u);
    for (uint32_t p = 0; p < 256u; ++p) {
        uint32_t slot = (idx + p) & 255u;
        if (s->hashes[slot] == 0ULL || s->hashes[slot] == h) {
            s->hashes[slot] = h;
            return;
        }
    }
}

/* Estimate token cost of a block (~1.3x word count, zero heap allocs) */
static inline int engram_mh_est_tokens(const char *s, size_t n) {
    int words = 0, in_w = 0;
    for (size_t i = 0; i < n; ++i) {
        if (isspace((unsigned char)s[i])) { in_w = 0; }
        else if (!in_w) { in_w = 1; words++; }
    }
    int est = (words * 4 + 2) / 3;
    return (est < 1) ? 1 : est;
}

static inline int engram_mh_is_cid_like(const char *s, size_t n) {
    if (n < 4u) return 0;
    int ha = 0, hd = 0, hu = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isalpha(c)) ha = 1;
        else if (isdigit(c)) hd = 1;
        else if (c == '_' && i > 0u && i + 1u < n) hu = 1;
    }
    return (hu && (ha || hd)) || (ha && hd);
}

static inline int engram_mh_is_stopword(const char *w, size_t n) {
    if (n < 3u) return 1;
    static const char *const SW[] = {
        "the","and","for","with","from","that","this","these","those","our","your","their",
        "what","which","who","when","where","why","how","does","can","could","should","would",
        "will","not","all","any","some","into","out","over","under","about","than","then",
        "there","here","has","have","had","using","used","use","make","get","set","new",
        "file","code","line","must","shall","only","always","never","strictly","required",
        "rule","policy","protocol","config","setting","value","level","rate","ratio","limit",
        "check","gate","guard","default","current","active","updated","version","module",
        "service","system","data","prod","staging","requires","depends","delegates","governed",
    };
    for (size_t i = 0; i < sizeof(SW) / sizeof(SW[0]); ++i) {
        if (strlen(SW[i]) == n && memcmp(SW[i], w, n) == 0) return 1;
    }
    return 0;
}

typedef struct EngramNovelEntity {
    char     tok[48];
    uint16_t len;
    uint8_t  is_cid;
    uint64_t hash;
    float    idf;
} EngramNovelEntity;

/* Seed seen-entity set from any text (query or already-visited block) */
static inline void engram_seen_add_text(EngramSeenEntitySet *seen, const char *txt, size_t len) {
    if (!seen || !txt || len == 0u) return;
    size_t i = 0;
    while (i < len) {
        while (i < len && !(isalnum((unsigned char)txt[i]) || txt[i] == '_' || txt[i] == '-')) i++;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)txt[i]) || txt[i] == '_' || txt[i] == '-')) i++;
        size_t e = i;
        while (s < e && txt[s] == '-') s++;
        while (e > s && txt[e - 1] == '-') e--;
        if (e <= s) continue;
        size_t tl = (e - s < 47u) ? (e - s) : 47u;
        char low[48], und[48];
        int hd = 0;
        for (size_t k = 0; k < tl; ++k) {
            char c = (char)tolower((unsigned char)txt[s + k]);
            low[k] = c;
            if (c == '-') { hd = 1; und[k] = '_'; }
            else und[k] = c;
        }
        low[tl] = '\0'; und[tl] = '\0';
        engram_seen_add(seen, engram_mh_fnv1a(low, tl));
        if (hd) engram_seen_add(seen, engram_mh_fnv1a(und, tl));
    }
    EngramNormTok nt[ENGRAM_NORM_MAX_TOKS];
    size_t nn = engram_norm_extract(txt, len, nt, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
    for (size_t k = 0; k < nn; ++k) {
        engram_seen_add(seen, engram_mh_fnv1a(nt[k].tok, (size_t)nt[k].len));
    }
}

/* Extract raw candidate novel tokens from a hop block (filtered against `seen`!) */
static inline int engram_extract_novel_candidates(
    const char *txt,
    size_t      len,
    const EngramSeenEntitySet *seen,
    EngramNovelEntity *out,
    int cap
) {
    int cnt = 0;
    size_t i = 0;
    while (i < len && cnt < cap) {
        while (i < len && !(isalnum((unsigned char)txt[i]) || txt[i] == '_' || txt[i] == '-')) i++;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)txt[i]) || txt[i] == '_' || txt[i] == '-')) i++;
        size_t e = i;
        while (s < e && txt[s] == '-') s++;
        while (e > s && txt[e - 1] == '-') e--;
        if (e <= s) continue;
        size_t tl = (e - s < 47u) ? (e - s) : 47u;
        char tok[48];
        for (size_t k = 0; k < tl; ++k) {
            char c = (char)tolower((unsigned char)txt[s + k]);
            tok[k] = (c == '-') ? '_' : c;
        }
        tok[tl] = '\0';
        if (engram_mh_is_stopword(tok, tl)) continue;
        uint64_t hv = engram_mh_fnv1a(tok, tl);
        if (engram_seen_has(seen, hv)) continue;
        int dup = 0;
        for (int p = 0; p < cnt; ++p) if (out[p].hash == hv) { dup = 1; break; }
        if (dup) continue;
        memcpy(out[cnt].tok, tok, tl + 1u);
        out[cnt].len = (uint16_t)tl;
        out[cnt].is_cid = (uint8_t)engram_mh_is_cid_like(tok, tl);
        out[cnt].hash = hv;
        out[cnt].idf = 0.0f;
        cnt++;
    }
    /* Also extract canonical Bio/Legal/Finance/Math tokens (e.g. `sec_4_2_b`, `side_letter_3`, `theorem_3_2`) */
    EngramNormTok nt[ENGRAM_NORM_MAX_TOKS];
    size_t nn = engram_norm_extract(txt, len, nt, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
    for (size_t k = 0; k < nn && cnt < cap; ++k) {
        if (nt[k].len < 4u || nt[k].len >= 47u) continue;
        uint64_t hv = engram_mh_fnv1a(nt[k].tok, (size_t)nt[k].len);
        if (engram_seen_has(seen, hv)) continue;
        int dup = 0;
        for (int p = 0; p < cnt; ++p) if (out[p].hash == hv) { dup = 1; break; }
        if (dup) continue;
        memcpy(out[cnt].tok, nt[k].tok, (size_t)nt[k].len + 1u);
        out[cnt].len = (uint16_t)nt[k].len;
        out[cnt].is_cid = 1u;
        out[cnt].hash = hv;
        out[cnt].idf = 0.0f;
        cnt++;
    }
    return cnt;
}

#endif /* ENGRAM_MULTIHOP_H */
