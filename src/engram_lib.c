/*
 * engram_lib.c — Embeddable Pure-C11 Shared Library Implementation (`libengram.so`)
 *
 * Implements the 5-function public C ABI declared in `include/engram.h`:
 *   - engram_open
 *   - engram_enrich_ex  (stack-allocated O(k) accumulator, ZERO heap allocs on hot path,
 *                        ZERO global mutable state -> concurrent-reader safe, < 5 us @ 50K blocks!)
 *   - engram_verify_file
 *   - engram_free_result
 *   - engram_close
 *
 * Strict Builds:
 *   gcc -std=c11 -O3 -fPIC -shared -Wall -Wextra -Werror -fanalyzer src_u3/engram_lib.c -lm -o libengram.so
 *   gcc -std=c11 -O3 -fPIC -shared -DNO_AVX2 -Wpedantic -Wall -Wextra -Werror src_u3/engram_lib.c -lm -o libengram_portable.so
 */

#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#if !defined(_WIN32)
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#define ENGRAM_BUILDING_DLL 1
#include "engram.h"
#include "engram_os.h"
#include "engram_sec.h"
#include "engram_temporal.h"
#include "engram_norm.h"
#include "engram_ed25519.h"
#include "engram_supersede.h"
#include "engram_write_intent.h"
#include "engram_multihop.h"
#include "engram_kvec_q8.h"
#include "engram_bert_q4.h"

#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <time.h>
#endif

#define ABI_MAGIC_CRT2 0x43525432u
#define ABI_MAGIC_CRT3 0x43525433u

typedef struct {
    uint32_t magic;
    uint32_t n_slots;
    uint32_t proj_dim;
    uint32_t n_vocab;
    uint32_t n_postings;
    uint32_t strings_bytes;
    float    avg_dl;
    float    oov_idf;
    float    thr_fast;
    float    thr_margin;
    float    csls_beta;
    float    csls_mean_hub;
    uint64_t bloom_bits[4];
} LibCartHeader;

typedef struct {
    uint32_t slot_id;
    uint32_t alive;
    uint64_t dir_scope_hash;
    uint64_t branch_hash;
    float    dl;
    float    single_lex_norm;
    float    csls_hub;
    uint32_t text_off;
    uint32_t text_len;
    uint32_t sym_off;
    uint32_t sym_len;
    uint32_t reserved;
} LibSlotV2;

typedef struct {
    uint32_t slot_id;
    uint32_t alive;
    uint64_t dir_scope_hash;
    uint64_t branch_hash;
    int64_t  valid_from_epoch;
    int64_t  valid_until_epoch;
    uint64_t scope_bloom;
    float    dl;
    float    single_lex_norm;
    float    csls_hub;
    uint32_t text_off;
    uint32_t text_len;
    uint32_t sym_off;
    uint32_t sym_len;
    uint32_t scope_off;
    uint32_t scope_len;
    uint32_t reserved;
} LibSlotV3;

typedef struct {
    uint64_t hash;
    uint32_t str_off;
    uint16_t str_len;
    uint8_t  is_concept;
    uint8_t  is_single;
    float    idf;
    uint32_t post_off;
    uint32_t post_cnt;
    uint32_t pad;
} LibCartTerm;

typedef struct {
    uint32_t slot_idx;
    float    tf;
} LibCartPosting;

_Static_assert(sizeof(LibCartHeader) == 80, "LibCartHeader size mismatch");
_Static_assert(sizeof(LibSlotV2) == 56, "LibSlotV2 size mismatch");
_Static_assert(sizeof(LibSlotV3) == 88, "LibSlotV3 size mismatch");
_Static_assert(sizeof(LibCartTerm) == 32, "LibCartTerm size mismatch");
_Static_assert(sizeof(LibCartPosting) == 8, "LibCartPosting size mismatch");

struct EngramHandle {
    EngramOsMap         map;
    char                path[512];
    int                 is_v3;
    const LibCartHeader  *hdr;
    const LibSlotV2      *slots_v2;
    const LibSlotV3      *slots_v3;
    int                  k_is_int8;
    uint32_t             k_dim;
    size_t               k_stride;
    const uint8_t       *k_vecs_raw;
    const float         *k_vecs_f32;
    const LibCartTerm    *terms;
    const LibCartPosting *posts;
    const char           *strings;
    uint32_t             strings_bytes;
    EngramNoiseStats     noise;
};

static inline double lib_now_us(void) {
#if defined(_WIN32)
    return engram_os_now_ms() * 1000.0;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
#endif
}

static inline uint64_t lib_fnv1a(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline int lib_slot_eligible(
    const EngramHandle *h, uint32_t si,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf
) {
    if (si >= h->hdr->n_slots) return 0;
    if (h->is_v3) {
        const LibSlotV3 *sm = &h->slots_v3[si];
        if (!sm->alive) return 0;
        if (dir_h && sm->dir_scope_hash && sm->dir_scope_hash != dir_h) return 0;
        if (br_h && sm->branch_hash && sm->branch_hash != br_h) return 0;
        if (qf) {
            const char *sc = (sm->scope_len > 0 && sm->scope_off + sm->scope_len <= h->strings_bytes)
                                 ? (h->strings + sm->scope_off) : NULL;
            if (!engram_slot_matches_filter(qf, sm->valid_from_epoch, sm->valid_until_epoch,
                                            sm->scope_bloom, sc, sm->scope_len)) return 0;
        }
        return 1;
    }
    const LibSlotV2 *sm = &h->slots_v2[si];
    if (!sm->alive) return 0;
    if (dir_h && sm->dir_scope_hash && sm->dir_scope_hash != dir_h) return 0;
    if (br_h && sm->branch_hash && sm->branch_hash != br_h) return 0;
    return 1;
}

static inline const char *lib_slot_text(const EngramHandle *h, uint32_t si, uint32_t *len_out) {
    uint32_t off = h->is_v3 ? h->slots_v3[si].text_off : h->slots_v2[si].text_off;
    uint32_t len = h->is_v3 ? h->slots_v3[si].text_len : h->slots_v2[si].text_len;
    if (off + len > h->strings_bytes) { *len_out = 0; return ""; }
    *len_out = len;
    return h->strings + off;
}

static inline const char *lib_slot_sym(const EngramHandle *h, uint32_t si, uint32_t *len_out) {
    uint32_t off = h->is_v3 ? h->slots_v3[si].sym_off : h->slots_v2[si].sym_off;
    uint32_t len = h->is_v3 ? h->slots_v3[si].sym_len : h->slots_v2[si].sym_len;
    if (len == 0 || off + len > h->strings_bytes) { *len_out = 0; return ""; }
    *len_out = len;
    return h->strings + off;
}

static inline float lib_slot_dl(const EngramHandle *h, uint32_t si) {
    return h->is_v3 ? h->slots_v3[si].dl : h->slots_v2[si].dl;
}

static inline int lib_is_stopword(const char *w, size_t n) {
    if (n <= 1u || n > 6u) return (n <= 1u);
    static const struct { const char *s; uint8_t l; } SW[] = {
        {"an",2},{"or",2},{"of",2},{"to",2},{"in",2},{"on",2},{"at",2},{"by",2},{"as",2},{"is",2},{"be",2},{"it",2},{"we",2},{"do",2},{"if",2},{"no",2},
        {"the",3},{"and",3},{"for",3},{"are",3},{"was",3},{"its",3},{"our",3},{"you",3},{"who",3},{"why",3},{"how",3},{"did",3},{"can",3},{"not",3},{"all",3},{"any",3},{"has",3},{"use",3},
        {"with",4},{"from",4},{"were",4},{"this",4},{"that",4},{"your",4},{"what",4},{"when",4},{"does",4},{"will",4},{"into",4},{"have",4},
        {"which",5},{"where",5},{"would",5},{"about",5},
        {"should",6}
    };
    for (size_t i = 0; i < sizeof(SW) / sizeof(SW[0]); ++i) {
        if ((size_t)SW[i].l == n && memcmp(SW[i].s, w, n) == 0) return 1;
    }
    return 0;
}

typedef struct {
    char     tok[48];
    uint16_t len;
    uint8_t  is_cid; /* 1 if compound identifier (underscore or mixed letters+digits, len>=4) */
    float    w;
} LibQTok;

static inline int lib_is_cid_token(const char *s, size_t n) {
    if (n < 4u) return 0;
    int has_alpha = 0, has_digit = 0, has_u = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isalpha(c)) has_alpha = 1;
        else if (isdigit(c)) has_digit = 1;
        else if (c == '_' && i > 0u && i + 1u < n) has_u = 1;
    }
    return (has_u && (has_alpha || has_digit)) || (has_alpha && has_digit);
}

static inline void lib_push_qtok(LibQTok *arr, int *cnt, int cap, const char *s, size_t n, float w) {
    if (n < 2u || n >= 47u || lib_is_stopword(s, n)) return;
    uint8_t cid = (uint8_t)lib_is_cid_token(s, n);
    float eff_w = cid ? (w < 2.5f ? 2.5f : w) : w;
    for (int i = 0; i < *cnt; ++i) {
        if ((size_t)arr[i].len == n && memcmp(arr[i].tok, s, n) == 0) {
            if (eff_w > arr[i].w) arr[i].w = eff_w;
            if (cid) arr[i].is_cid = 1u;
            return;
        }
    }
    if (*cnt < cap) {
        memcpy(arr[*cnt].tok, s, n);
        arr[*cnt].tok[n] = '\0';
        arr[*cnt].len = (uint16_t)n;
        arr[*cnt].is_cid = cid;
        arr[*cnt].w = eff_w;
        (*cnt)++;
    }
}

static inline int lib_extract_qtoks(const char *q_raw, size_t raw_len, LibQTok *out, int cap) {
    char q_fold[4096];
    size_t len = engram_norm_utf8_fold(q_raw, raw_len < 4095u ? raw_len : 4095u, q_fold, sizeof(q_fold));
    const char *q = q_fold;
    int cnt = 0;
    size_t i = 0;
    while (i < len && cnt < cap) {
        while (i < len && !(isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '-')) i++;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '-')) i++;
        size_t e = i;
        while (s < e && q[s] == '-') s++;
        while (e > s && q[e - 1] == '-') e--;
        if (e <= s) continue;
        size_t tl = (e - s < 47u) ? (e - s) : 47u;
        int has_dash = 0;
        char low[48], norm_u[48];
        for (size_t k = 0; k < tl; ++k) {
            char c = (char)tolower((unsigned char)q[s + k]);
            low[k] = c;
            if (c == '-') { has_dash = 1; norm_u[k] = '_'; }
            else norm_u[k] = c;
        }
        low[tl] = '\0';
        norm_u[tl] = '\0';
        if (!has_dash) {
            lib_push_qtok(out, &cnt, cap, low, tl, 1.0f);
        } else {
            /* Emit underscore-canonical CID + individual hyphen-split subtokens */
            lib_push_qtok(out, &cnt, cap, norm_u, tl, 1.0f);
            size_t sub_s = 0;
            for (size_t p = 0; p <= tl; ++p) {
                if (p == tl || low[p] == '-') {
                    if (p > sub_s) lib_push_qtok(out, &cnt, cap, low + sub_s, p - sub_s, 1.0f);
                    sub_s = p + 1u;
                }
            }
        }
    }
    EngramNormTok ntoks[ENGRAM_NORM_MAX_TOKS];
    size_t nn = engram_norm_extract(q_raw, raw_len, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
    for (size_t k = 0; k < nn; ++k) {
        lib_push_qtok(out, &cnt, cap, ntoks[k].tok, (size_t)ntoks[k].len, ntoks[k].weight);
    }
    if (len != raw_len || memcmp(q, q_raw, len) != 0) {
        size_t nn2 = engram_norm_extract(q, len, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
        for (size_t k = 0; k < nn2; ++k) {
            lib_push_qtok(out, &cnt, cap, ntoks[k].tok, (size_t)ntoks[k].len, ntoks[k].weight);
        }
    }
    return cnt;
}

typedef struct {
    const LibCartTerm *tm;
    float   qw;
    uint8_t is_cid;
} LibMatchedTerm;

typedef struct {
    uint32_t slot_idx;
    uint8_t  state; /* 0=empty, 1=eligible, 2=ineligible */
    uint8_t  hit_cnt;
    uint8_t  has_cid;
    uint8_t  max_elen;
    float    score;
} FastAccSlot;

typedef struct {
    int      hit_cnt;
    int      has_cid;
    uint16_t max_elen;
} LibTopMeta;

static inline int lib_str_eq_ci(const char *a, size_t alen, const char *b, size_t blen) {
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

/*
 * Stack-allocated ZERO-MALLOC, ZERO-GLOBAL-STATE fast BM25+Norm+Exact-CID scorer.
 * Accepts pre-extracted query tokens & optional prompt-TF boilerplate attenuation.
 */
static int lib_score_pretok_stack_ex(
    const EngramHandle *h,
    const LibQTok *qtoks, int nf,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf,
    const EngramPromptTfMap *prompt_tf,
    int32_t *out_slots, float *out_scores, LibTopMeta *out_meta, int top_k
) {
    if (!h || !h->hdr || h->hdr->n_slots == 0 || h->hdr->n_vocab == 0 || nf <= 0 || top_k <= 0) return 0;

    LibMatchedTerm matched[64];
    int nm = 0;
    const uint64_t *bloom = h->hdr->bloom_bits;
    for (int i = 0; i < nf && nm < 64; ++i) {
        uint64_t hv = lib_fnv1a(qtoks[i].tok, qtoks[i].len);
        /* 256-bit Bloom pre-check skips OOV terms in 1 CPU cycle! */
        uint32_t bbit = (uint32_t)(hv & 255ULL);
        if ((bloom[bbit >> 6] & (1ULL << (bbit & 63u))) == 0ULL) continue;

        uint32_t lo = 0, hi = h->hdr->n_vocab;
        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) >> 1);
            if (h->terms[mid].hash < hv) lo = mid + 1u;
            else hi = mid;
        }
        for (uint32_t idx = lo; idx < h->hdr->n_vocab && h->terms[idx].hash == hv; ++idx) {
            const LibCartTerm *tm = &h->terms[idx];
            if (tm->str_len == qtoks[i].len && tm->str_off + tm->str_len <= h->strings_bytes &&
                memcmp(h->strings + tm->str_off, qtoks[i].tok, qtoks[i].len) == 0) {
                matched[nm].tm = tm;
                float ptf_w = (prompt_tf && prompt_tf->active)
                            ? engram_prompt_tf_feat_weight(prompt_tf, qtoks[i].tok, (size_t)qtoks[i].len)
                            : 1.0f;
                uint8_t is_cid_eff = qtoks[i].is_cid;
                if (prompt_tf && prompt_tf->active && ptf_w < 0.60f) is_cid_eff = 0u;
                matched[nm].is_cid = is_cid_eff;
                float qw_base = is_cid_eff ? qtoks[i].w : ((qtoks[i].w < 2.0f) ? qtoks[i].w : 2.0f);
                matched[nm].qw = qw_base * ptf_w;
                nm++;
                break;
            }
        }
    }
    if (nm == 0) return 0;

    /* Insertion-sort matched terms: exact CIDs first, then descending IDF! */
    for (int a = 1; a < nm; ++a) {
        LibMatchedTerm tmp = matched[a];
        int b = a;
        while (b > 0 && ((matched[b - 1].is_cid < tmp.is_cid) ||
                         (matched[b - 1].is_cid == tmp.is_cid && matched[b - 1].tm->idf < tmp.tm->idf))) {
            matched[b] = matched[b - 1];
            b--;
        }
        matched[b] = tmp;
    }

    /* Stack-allocated 64-entry L1-resident accumulator hash table (ZERO malloc!) */
    FastAccSlot acc[64];
    memset(acc, 0, sizeof(acc));
    uint16_t used[48];
    int n_used = 0;

    float inv_avgdl = 1.0f / (h->hdr->avg_dl > 1.0f ? h->hdr->avg_dl : 1.0f);
    int have_selective_hits = 0;

    for (int m = 0; m < nm; ++m) {
        const LibCartTerm *tm = matched[m].tm;
        if (tm->post_off + tm->post_cnt > h->hdr->n_postings) continue;
        int update_only = (have_selective_hits && tm->post_cnt > 48u);
        uint32_t scan_lim = tm->post_cnt;
        if (!update_only && scan_lim > 64u && have_selective_hits) scan_lim = 64u;
        int count_hit = (!tm->is_concept && (matched[m].is_cid || matched[m].qw >= 0.60f));
        uint8_t tl8 = (tm->str_len > 255u) ? 255u : (uint8_t)tm->str_len;

        if (update_only) {
            const LibCartPosting *pl = h->posts + tm->post_off;
            for (int u = 0; u < n_used; ++u) {
                FastAccSlot *e = &acc[used[u]];
                if (e->state != 1u) continue;
                uint32_t target = e->slot_idx;
                uint32_t lo = 0, hi = tm->post_cnt;
                while (lo < hi) {
                    uint32_t mid = lo + ((hi - lo) >> 1);
                    if (pl[mid].slot_idx < target) lo = mid + 1u;
                    else hi = mid;
                }
                if (lo < tm->post_cnt && pl[lo].slot_idx == target) {
                    float denom = 1.2f * (0.25f + 0.75f * lib_slot_dl(h, target) * inv_avgdl);
                    float df_mult = engram_adaptive_df_sharp_mult(tm->post_cnt, h->hdr->n_slots, tm->idf, h->hdr->oov_idf, (int)matched[m].is_cid);
                    float contrib = tm->idf * df_mult * (pl[lo].tf * 2.2f) / (pl[lo].tf + denom) * matched[m].qw;
                    e->score += tm->is_concept ? (0.85f * contrib) : contrib;
                    if (matched[m].is_cid) e->has_cid = 1u;
                    if (count_hit) {
                        if (e->hit_cnt < 255u) e->hit_cnt++;
                        if (tl8 > e->max_elen) e->max_elen = tl8;
                    }
                }
            }
            continue;
        }

        for (uint32_t pi = 0; pi < scan_lim; ++pi) {
            const LibCartPosting *po = &h->posts[tm->post_off + pi];
            uint32_t si = po->slot_idx;
            uint32_t hidx = ((si * 2654435761u) >> 26) & 63u;
            FastAccSlot *slot_e = NULL;
            for (int pr = 0; pr < 16; ++pr) {
                FastAccSlot *e = &acc[hidx];
                if (e->state == 0u) {
                    if (n_used >= 48) break;
                    e->slot_idx = si;
                    e->state = lib_slot_eligible(h, si, dir_h, br_h, qf) ? 1u : 2u;
                    e->hit_cnt = 0u; e->has_cid = 0u; e->max_elen = 0u;
                    e->score = 0.0f;
                    used[n_used++] = (uint16_t)hidx;
                    slot_e = e;
                    break;
                }
                if (e->slot_idx == si) { slot_e = e; break; }
                hidx = (hidx + 1u) & 63u;
            }
            if (!slot_e || slot_e->state != 1u) continue;
            float denom = 1.2f * (0.25f + 0.75f * lib_slot_dl(h, si) * inv_avgdl);
            float df_mult = engram_adaptive_df_sharp_mult(tm->post_cnt, h->hdr->n_slots, tm->idf, h->hdr->oov_idf, (int)matched[m].is_cid);
            float contrib = tm->idf * df_mult * (po->tf * 2.2f) / (po->tf + denom) * matched[m].qw;
            slot_e->score += tm->is_concept ? (0.85f * contrib) : contrib;
            if (matched[m].is_cid) slot_e->has_cid = 1u;
            if (count_hit) {
                if (slot_e->hit_cnt < 255u) slot_e->hit_cnt++;
                if (tl8 > slot_e->max_elen) slot_e->max_elen = tl8;
            }
        }
        if (tm->post_cnt <= 48u && n_used > 0) have_selective_hits = 1;
    }

    /* Deterministic exact-CID symbol tie-break bonus (+4.0f) so exact CIDs strictly beat 1-char neighbors */
    for (int u = 0; u < n_used; ++u) {
        FastAccSlot *e = &acc[used[u]];
        if (e->state != 1u || e->score <= 0.0f) continue;
        uint32_t syl = 0;
        const char *sym = lib_slot_sym(h, e->slot_idx, &syl);
        if (syl >= 4u) {
            for (int i = 0; i < nf; ++i) {
                if (qtoks[i].is_cid && lib_str_eq_ci(sym, (size_t)syl, qtoks[i].tok, (size_t)qtoks[i].len) &&
                    (!prompt_tf || !prompt_tf->active ||
                     engram_prompt_tf_feat_weight(prompt_tf, qtoks[i].tok, (size_t)qtoks[i].len) >= 0.60f)) {
                    e->score += 4.0f;
                    e->has_cid = 1u;
                    if (e->hit_cnt == 0u) e->hit_cnt = 1u;
                    break;
                }
            }
        }
    }

    /* Extract top-k directly in O(n_used * top_k) without heap allocation */
    int n_ret = 0;
    for (int k = 0; k < top_k; ++k) {
        int best_u = -1;
        float best_s = 0.0f;
        uint32_t best_si = 0xFFFFFFFFu;
        for (int u = 0; u < n_used; ++u) {
            const FastAccSlot *e = &acc[used[u]];
            if (e->state != 1u || e->score <= 0.0f) continue;
            int dup = 0;
            for (int p = 0; p < n_ret; ++p) if (out_slots[p] == (int32_t)e->slot_idx) { dup = 1; break; }
            if (dup) continue;
            if (e->score > best_s || (e->score == best_s && e->slot_idx < best_si)) {
                best_s = e->score;
                best_si = e->slot_idx;
                best_u = u;
            }
        }
        if (best_u < 0) break;
        const FastAccSlot *be = &acc[used[best_u]];
        out_slots[n_ret] = (int32_t)be->slot_idx;
        out_scores[n_ret] = be->score;
        if (out_meta) {
            out_meta[n_ret].hit_cnt = (int)be->hit_cnt;
            out_meta[n_ret].has_cid = (int)be->has_cid;
            out_meta[n_ret].max_elen = (uint16_t)be->max_elen;
        }
        n_ret++;
    }
    return n_ret;
}

static int lib_score_pretok_stack(
    const EngramHandle *h,
    const LibQTok *qtoks, int nf,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf,
    int32_t *out_slots, float *out_scores, int top_k
) {
    return lib_score_pretok_stack_ex(h, qtoks, nf, dir_h, br_h, qf, NULL, out_slots, out_scores, NULL, top_k);
}

static int lib_score_fast_stack(
    const EngramHandle *h,
    const char *q, size_t qlen,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf,
    int32_t *out_slots, float *out_scores, int top_k
) {
    LibQTok qtoks[64];
    int nf = lib_extract_qtoks(q, qlen, qtoks, 64);
    if (nf == 0) return 0;
    return lib_score_pretok_stack_ex(h, qtoks, nf, dir_h, br_h, qf, NULL, out_slots, out_scores, NULL, top_k);
}

static int lib_score_fast_stack_ex(
    const EngramHandle *h,
    const char *q, size_t qlen,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf,
    const EngramPromptTfMap *prompt_tf,
    int32_t *out_slots, float *out_scores, LibTopMeta *out_meta, int top_k
) {
    LibQTok qtoks[64];
    int nf = lib_extract_qtoks(q, qlen, qtoks, 64);
    if (nf == 0) return 0;
    return lib_score_pretok_stack_ex(h, qtoks, nf, dir_h, br_h, qf, prompt_tf, out_slots, out_scores, out_meta, top_k);
}

/* =========================================================================
 * Public 5-Function C ABI Exports
 * ========================================================================= */

ENGRAM_API EngramHandle *engram_open(const char *cart_path) {
    if (!cart_path || !cart_path[0]) return NULL;
    EngramHandle *h = (EngramHandle *)calloc(1, sizeof(EngramHandle));
    if (!h) return NULL;
    if (engram_os_mmap_ro(cart_path, &h->map) != ENGRAM_OK) { free(h); return NULL; }
    if (h->map.size < sizeof(LibCartHeader)) { engram_os_munmap(&h->map); free(h); return NULL; }

    const uint8_t *p = (const uint8_t *)h->map.data;
    h->hdr = (const LibCartHeader *)p;
    if (h->hdr->magic == ABI_MAGIC_CRT2) h->is_v3 = 0;
    else if (h->hdr->magic == ABI_MAGIC_CRT3) h->is_v3 = 1;
    else { engram_os_munmap(&h->map); free(h); return NULL; }

    if (h->hdr->n_slots > 2000000u || h->hdr->n_vocab > 10000000u ||
        h->hdr->n_postings > 50000000u || h->hdr->strings_bytes > (512u * 1024u * 1024u)) {
        engram_os_munmap(&h->map); free(h); return NULL;
    }
    if (!isfinite(h->hdr->avg_dl) || h->hdr->avg_dl <= 0.0f ||
        !isfinite(h->hdr->oov_idf) || h->hdr->oov_idf < 0.0f) {
        engram_os_munmap(&h->map); free(h); return NULL;
    }
    h->k_is_int8 = engram_cart_is_kvec_int8(h->hdr->proj_dim);
    h->k_dim     = engram_cart_proj_dim(h->hdr->proj_dim);
    if (h->k_dim > ENGRAM_KVEC_Q8_DIM_MAX || (h->k_is_int8 && h->k_dim == 0u)) {
        engram_os_munmap(&h->map); free(h); return NULL;
    }
    h->k_stride  = engram_cart_kvec_slot_bytes(h->hdr->proj_dim);

    uint64_t meta_sz64 = (uint64_t)h->hdr->n_slots * (uint64_t)(h->is_v3 ? sizeof(LibSlotV3) : sizeof(LibSlotV2));
    uint64_t k_sz64    = (uint64_t)h->hdr->n_slots * (uint64_t)h->k_stride;
    uint64_t term_sz64 = (uint64_t)h->hdr->n_vocab * (uint64_t)sizeof(LibCartTerm);
    uint64_t post_sz64 = (uint64_t)h->hdr->n_postings * (uint64_t)sizeof(LibCartPosting);
    uint64_t need64    = (uint64_t)sizeof(LibCartHeader) + meta_sz64 + k_sz64 + term_sz64 + post_sz64 + (uint64_t)h->hdr->strings_bytes;
    if (need64 > (uint64_t)h->map.size) { engram_os_munmap(&h->map); free(h); return NULL; }
    size_t meta_sz = (size_t)meta_sz64, k_sz = (size_t)k_sz64, term_sz = (size_t)term_sz64, post_sz = (size_t)post_sz64;
    size_t need = (size_t)need64;

    p += sizeof(LibCartHeader);
    if (h->is_v3) h->slots_v3 = (const LibSlotV3 *)p;
    else h->slots_v2 = (const LibSlotV2 *)p;
    p += meta_sz;
    h->k_vecs_raw = p;
    h->k_vecs_f32 = h->k_is_int8 ? NULL : (const float *)p;
    p += k_sz;
    h->terms = (const LibCartTerm *)p;       p += term_sz;
    h->posts = (const LibCartPosting *)p;    p += post_sz;
    h->strings = (const char *)p;
    h->strings_bytes = h->hdr->strings_bytes;
    if (h->hdr->n_vocab > 0u) {
        uint32_t lim_v = (h->hdr->n_vocab <= 64u) ? h->hdr->n_vocab : 4u;
        for (uint32_t ti = 0; ti < lim_v; ++ti) {
            if ((uint64_t)h->terms[ti].str_off + (uint64_t)h->terms[ti].str_len > (uint64_t)h->strings_bytes ||
                (uint64_t)h->terms[ti].post_off + (uint64_t)h->terms[ti].post_cnt > (uint64_t)h->hdr->n_postings) {
                engram_os_munmap(&h->map); free(h); return NULL;
            }
        }
        uint32_t last_ti = h->hdr->n_vocab - 1u;
        if ((uint64_t)h->terms[last_ti].str_off + (uint64_t)h->terms[last_ti].str_len > (uint64_t)h->strings_bytes ||
            (uint64_t)h->terms[last_ti].post_off + (uint64_t)h->terms[last_ti].post_cnt > (uint64_t)h->hdr->n_postings) {
            engram_os_munmap(&h->map); free(h); return NULL;
        }
    }
    h->noise = engram_read_noise_stats(h->map.data, h->map.size, need, h->hdr->oov_idf);
    snprintf(h->path, sizeof(h->path), "%.508s", cart_path);
    return h;
}

ENGRAM_API int engram_verify_file(const char *cart_path, const char *pubkey_path, const char *sig_path_opt) {
    if (!cart_path || !pubkey_path) return -1;
    char def_sig[1088];
    const char *sig_p = sig_path_opt;
    if (!sig_p || !sig_p[0]) {
        snprintf(def_sig, sizeof(def_sig), "%.1020s.sig", cart_path);
        sig_p = def_sig;
    }
    uint8_t pk[32], sig[64];
    if (!engram_ed25519_read_hex_file(pubkey_path, pk, 32u)) return -2;
    if (!engram_ed25519_read_hex_file(sig_p, sig, 64u)) return -3;
    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) return -4;
    int ok = engram_ed25519_verify(pk, (const uint8_t *)mp.data, mp.size, sig);
    engram_os_munmap(&mp);
    return ok ? 1 : 0;
}

static const LibCartTerm *lib_find_term(const EngramHandle *h, const char *s, size_t len);

static float lib_term_idf_cb(const void *ctx, const char *tok, size_t len, int *is_cid_out) {
    const EngramHandle *h = (const EngramHandle *)ctx;
    if (!h || !h->hdr || !tok || len < 2u) return 0.0f;
    int cid = lib_is_cid_token(tok, len);
    if (is_cid_out) *is_cid_out = cid;
    const LibCartTerm *tm = lib_find_term(h, tok, len);
    if (!tm || tm->is_concept) return 0.0f;
    if (h->hdr->n_slots >= 16u && tm->post_cnt * 100u > h->hdr->n_slots * 35u) return 0.0f;
    float mult = engram_adaptive_df_sharp_mult(tm->post_cnt, h->hdr->n_slots, tm->idf, h->hdr->oov_idf, cid);
    return tm->idf * mult;
}

/* Sanitize + unwrap + extract <= 8 focused windows for arbitrary prompts up to 32 KiB.
 * Zero heap allocations on short prompts (< 4095 bytes)! Returns: 1=ok, 0=blocked_sec, -3=too_large, -1=oom. */
static int lib_prepare_focus_plan(
    const EngramHandle *h,
    const char *prompt, size_t plen,
    EngramPromptTfMap *ptf_out,
    EngramFocusPlan *plan_out
) {
    memset(ptf_out, 0, sizeof(*ptf_out));
    memset(plan_out, 0, sizeof(*plan_out));
    if (plen >= ENGRAM_MAX_PROMPT_BYTES) return -3;

    char san_st[4096], foc_st[4096];
    char *san_heap = NULL, *foc_heap = NULL;
    char *san = san_st, *foc = foc_st;
    size_t cap = sizeof(san_st);
    if (plen >= sizeof(san_st)) {
        cap = plen + 1u;
        san_heap = (char *)malloc(cap);
        foc_heap = (char *)malloc(cap);
        if (!san_heap || !foc_heap) { free(san_heap); free(foc_heap); return -1; }
        san = san_heap; foc = foc_heap;
    }
    size_t slen = 0u;
    EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, san, cap, &slen);
    if (sr.blocked) {
        free(san_heap); free(foc_heap);
        return 0;
    }
    int had_w = 0, had_u = 0, sempty = 0;
    size_t flen = engram_prompt_strip_wrappers(san, slen, foc, cap, &had_w, &had_u, &sempty);
    if (!sempty && flen > ENGRAM_FOCUS_LONG_THRESHOLD) {
        engram_prompt_tf_build(foc, flen, ptf_out);
    }
    engram_prompt_extract_windows(foc, flen, had_w, had_u, sempty, ptf_out,
                                  h ? lib_term_idf_cb : NULL, h, plan_out);
    free(san_heap); free(foc_heap);
    return 1;
}

/* Score all windows in `plan` lexically on `h`, returning the winning window index (`-1` if none). */
static int lib_pick_best_lex_window(
    const EngramHandle *h,
    const EngramFocusPlan *plan,
    const EngramPromptTfMap *ptf,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf,
    int32_t *out_ids, float *out_sc, int top_k, int *out_n
) {
    *out_n = 0;
    if (!plan || plan->n_wins == 0u) return -1;
    if (!plan->is_long_unstructured) {
        const EngramFocusWin *fw = &plan->wins[0];
        *out_n = lib_score_fast_stack_ex(h, fw->text, fw->len, dh, bh, qf, NULL, out_ids, out_sc, NULL, top_k);
        return 0;
    }
    int best_wi = -1;
    float best_ev = -1e30f;
    int32_t tmp_ids[8];
    float   tmp_sc[8];
    LibTopMeta tmp_m[8];
    int lim = (top_k > 8) ? 8 : top_k;
    for (uint32_t wi = 0u; wi < plan->n_wins; ++wi) {
        const EngramFocusWin *fw = &plan->wins[wi];
        int nr = lib_score_fast_stack_ex(h, fw->text, fw->len, dh, bh, qf, ptf, tmp_ids, tmp_sc, tmp_m, lim);
        if (nr <= 0) continue;
        int is_q = (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0;
        int ok = (tmp_sc[0] >= h->noise.noise_floor &&
                  (tmp_m[0].has_cid || tmp_m[0].hit_cnt >= 2 || (is_q && tmp_m[0].hit_cnt >= 1)));
        if (!ok) continue;
        float ev = tmp_sc[0] + (is_q ? 1.5f : 0.0f) + (tmp_m[0].has_cid ? 4.0f : 0.0f);
        if (ev > best_ev) {
            best_ev = ev;
            best_wi = (int)wi;
            *out_n = nr;
            for (int k = 0; k < nr; ++k) { out_ids[k] = tmp_ids[k]; out_sc[k] = tmp_sc[k]; }
        }
    }
    return best_wi;
}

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
) {
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));
    out_result->slot_ids[0] = out_result->slot_ids[1] = out_result->slot_ids[2] = -1;
    double t0 = lib_now_us();

    if (!repo_handle || !prompt || !prompt[0]) {
        out_result->wall_us = lib_now_us() - t0;
        return -2;
    }
    size_t plen = strlen(prompt);
    EngramPromptTfMap ptf;
    EngramFocusPlan plan;
    int prc = lib_prepare_focus_plan(repo_handle, prompt, plen, &ptf, &plan);
    if (prc == -3) { out_result->wall_us = lib_now_us() - t0; return -3; }
    if (prc < 0) { out_result->wall_us = lib_now_us() - t0; return -1; }
    if (prc == 0) {
        out_result->blocked_sec = 1;
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    if (org_handle && org_pubkey_path && org_pubkey_path[0]) {
        if (engram_verify_file(org_handle->path, org_pubkey_path, NULL) != 1) {
            out_result->blocked_rbac_sig = 1;
            out_result->wall_us = lib_now_us() - t0;
            return -4;
        }
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, (as_of && as_of[0]) ? as_of : NULL, (scope_tags && scope_tags[0]) ? scope_tags : NULL, 1)) {
        out_result->wall_us = lib_now_us() - t0;
        return -5;
    }
    uint64_t dh = (dir_scope && dir_scope[0] && strcmp(dir_scope, "-") != 0) ? lib_fnv1a(dir_scope, strlen(dir_scope)) : 0ULL;
    uint64_t bh = (branch && branch[0] && strcmp(branch, "-") != 0) ? lib_fnv1a(branch, strlen(branch)) : 0ULL;

    int32_t cnt = 0;
    int best_wi = 0;
    if (plan.n_wins > 0u) {
        if (org_handle) {
            int32_t org_ids[4], repo_ids[6];
            float org_sc[4], repo_sc[6];
            int nr = 0;
            int wi = lib_pick_best_lex_window(repo_handle, &plan, &ptf, dh, bh, &qf, repo_ids, repo_sc, 6, &nr);
            best_wi = (wi >= 0) ? wi : 0;
            const EngramFocusWin *fw = &plan.wins[best_wi];
            int no = lib_score_fast_stack_ex(org_handle, fw->text, fw->len, dh, bh, &qf, plan.is_long_unstructured ? &ptf : NULL, org_ids, org_sc, NULL, 2);

            for (int i = 0; i < no && cnt < 3; ++i) {
                uint32_t tl = 0;
                out_result->slot_ids[cnt] = org_ids[i];
                out_result->scores[cnt] = org_sc[i];
                out_result->tiers[cnt] = 1u;
                out_result->blocks[cnt] = lib_slot_text(org_handle, (uint32_t)org_ids[i], &tl);
                out_result->block_lens[cnt] = tl;
                cnt++;
            }
            for (int r = 0; r < nr && cnt < 3; ++r) {
                uint32_t rtl = 0, rsl = 0;
                const char *rtxt = lib_slot_text(repo_handle, (uint32_t)repo_ids[r], &rtl);
                const char *rsym = lib_slot_sym(repo_handle, (uint32_t)repo_ids[r], &rsl);
                int conflict = 0;
                for (uint32_t oi = 0; oi < org_handle->hdr->n_slots; ++oi) {
                    if (!lib_slot_eligible(org_handle, oi, dh, bh, &qf)) continue;
                    uint32_t otl = 0, osl = 0;
                    const char *otxt = lib_slot_text(org_handle, oi, &otl);
                    const char *osym = lib_slot_sym(org_handle, oi, &osl);
                    if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, rsym, rtxt, (size_t)rtl)) {
                        conflict = 1;
                        break;
                    }
                }
                if (conflict) { out_result->rbac_blocked_overrides++; continue; }
                out_result->slot_ids[cnt] = repo_ids[r];
                out_result->scores[cnt] = repo_sc[r];
                out_result->tiers[cnt] = 0u;
                out_result->blocks[cnt] = rtxt;
                out_result->block_lens[cnt] = rtl;
                cnt++;
            }
        } else {
            int32_t ids[3];
            float scs[3];
            int nr = 0;
            int wi = lib_pick_best_lex_window(repo_handle, &plan, &ptf, dh, bh, &qf, ids, scs, 3, &nr);
            best_wi = (wi >= 0) ? wi : 0;
            for (int i = 0; i < nr && cnt < 3; ++i) {
                uint32_t tl = 0;
                out_result->slot_ids[cnt] = ids[i];
                out_result->scores[cnt] = scs[i];
                out_result->tiers[cnt] = 0u;
                out_result->blocks[cnt] = lib_slot_text(repo_handle, (uint32_t)ids[i], &tl);
                out_result->block_lens[cnt] = tl;
                cnt++;
            }
        }
    }

    if (cnt > 0) {
        const char *ptrs[3];
        size_t lens[3];
        for (int i = 0; i < cnt; ++i) { ptrs[i] = out_result->blocks[i]; lens[i] = (size_t)out_result->block_lens[i]; }
        EngramSecResult br = engram_sec_sanitize_bundle(ptrs, lens, (size_t)cnt);
        if (br.blocked) {
            out_result->blocked_sec = 1;
            cnt = 0;
            for (int i = 0; i < 3; ++i) { out_result->blocks[i] = NULL; out_result->block_lens[i] = 0; out_result->slot_ids[i] = -1; }
        }
    }
    if (!out_result->blocked_sec && plan.n_wins > 0u) {
        EngramWriteIntentResult wir = engram_write_intent_eval(plan.wins[best_wi].text, 1, NULL, 0u, NULL);
        out_result->write_intent_score = wir.score;
        out_result->write_intent_nudge = wir.nudge;
        out_result->write_intent_nudge_text = wir.nudge_text;
    }
    out_result->count = cnt;
    out_result->wall_us = lib_now_us() - t0;
    return 0;
}

ENGRAM_API int engram_enrich_federated(
    const EngramHandle *const *cart_handles,
    size_t                     n_carts,
    const EngramHandle        *org_handle,
    const char                *org_pubkey_path,
    const char                *prompt,
    const char                *as_of,
    const char                *scope_tags,
    const char                *dir_scope,
    const char                *branch,
    EngramResult              *out_result,
    int32_t                   *out_cart_indices
) {
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));
    out_result->slot_ids[0] = out_result->slot_ids[1] = out_result->slot_ids[2] = -1;
    if (out_cart_indices) {
        out_cart_indices[0] = out_cart_indices[1] = out_cart_indices[2] = -1;
    }
    double t0 = lib_now_us();

    if ((!cart_handles && !org_handle) || n_carts > ENGRAM_MAX_FEDERATED_CARTS || !prompt || !prompt[0]) {
        out_result->wall_us = lib_now_us() - t0;
        return -2;
    }
    size_t plen = strlen(prompt);
    EngramPromptTfMap ptf;
    EngramFocusPlan plan;
    const EngramHandle *ref_h = (n_carts > 0u && cart_handles && cart_handles[0]) ? cart_handles[0] : org_handle;
    int prc = lib_prepare_focus_plan(ref_h, prompt, plen, &ptf, &plan);
    if (prc == -3) { out_result->wall_us = lib_now_us() - t0; return -3; }
    if (prc < 0) { out_result->wall_us = lib_now_us() - t0; return -1; }
    if (prc == 0) {
        out_result->blocked_sec = 1;
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    if (org_handle && org_pubkey_path && org_pubkey_path[0]) {
        if (engram_verify_file(org_handle->path, org_pubkey_path, NULL) != 1) {
            out_result->blocked_rbac_sig = 1;
            out_result->wall_us = lib_now_us() - t0;
            return -4;
        }
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, (as_of && as_of[0]) ? as_of : NULL, (scope_tags && scope_tags[0]) ? scope_tags : NULL, 1)) {
        out_result->wall_us = lib_now_us() - t0;
        return -5;
    }
    uint64_t dh = (dir_scope && dir_scope[0] && strcmp(dir_scope, "-") != 0) ? lib_fnv1a(dir_scope, strlen(dir_scope)) : 0ULL;
    uint64_t bh = (branch && branch[0] && strcmp(branch, "-") != 0) ? lib_fnv1a(branch, strlen(branch)) : 0ULL;

    if (plan.n_wins == 0u) {
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }
    /* Pick highest-salience focused window across long prompts (zero overhead on short prompts!) */
    uint32_t fed_wi = 0u;
    for (uint32_t wi = 1u; wi < plan.n_wins; ++wi) {
        if (plan.wins[wi].salience > plan.wins[fed_wi].salience) fed_wi = wi;
    }
    const EngramFocusWin *fw_fed = &plan.wins[fed_wi];

    /* Pre-extract lexical + Bio/Legal/Finance/Math canonical tokens ONCE for all <= 8 cartridges! */
    LibQTok qtoks[64];
    int nf = lib_extract_qtoks(fw_fed->text, fw_fed->len, qtoks, 64);
    if (nf == 0) {
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    /* Score optional immutable Org tier + all <= 8 mounted federated cartridges on stack (ZERO heap allocs!) */
    typedef struct {
        int32_t     cart_idx; /* -1 = immutable org tier, 0..7 = federated cartridge */
        int32_t     slot_id;
        uint8_t     tier;     /* 1 = immutable org, 0 = federated */
        float       score;
        const char *text;
        uint32_t    tlen;
        const char *sym;
        uint32_t    slen;
    } FedCand;

    FedCand cands[ENGRAM_MAX_FEDERATED_CARTS * 3u + 4u];
    int n_cands = 0;

    if (org_handle) {
        int32_t org_ids[4];
        float org_sc[4];
        int no = lib_score_pretok_stack(org_handle, qtoks, nf, dh, bh, &qf, org_ids, org_sc, 2);
        for (int i = 0; i < no; ++i) {
            uint32_t tl = 0, syl = 0;
            cands[n_cands].cart_idx = -1;
            cands[n_cands].slot_id = org_ids[i];
            cands[n_cands].tier = 1u;
            /* Immutable Org tier gets +1.5f tie-break priority when relevant, without hijacking unrelated exact-CID queries */
            cands[n_cands].score = org_sc[i] + ((org_sc[i] >= 1.5f) ? 1.5f : 0.0f);
            cands[n_cands].text = lib_slot_text(org_handle, (uint32_t)org_ids[i], &tl);
            cands[n_cands].tlen = tl;
            cands[n_cands].sym = lib_slot_sym(org_handle, (uint32_t)org_ids[i], &syl);
            cands[n_cands].slen = syl;
            n_cands++;
        }
    }

    for (size_t ci = 0; ci < n_carts; ++ci) {
        const EngramHandle *ch = cart_handles ? cart_handles[ci] : NULL;
        if (!ch) continue;
        int32_t ids[3];
        float scs[3];
        int nr = lib_score_pretok_stack(ch, qtoks, nf, dh, bh, &qf, ids, scs, 3);
        for (int r = 0; r < nr && n_cands < (int)(ENGRAM_MAX_FEDERATED_CARTS * 3u + 4u); ++r) {
            uint32_t tl = 0, syl = 0;
            cands[n_cands].cart_idx = (int32_t)ci;
            cands[n_cands].slot_id = ids[r];
            cands[n_cands].tier = 0u;
            cands[n_cands].score = scs[r];
            cands[n_cands].text = lib_slot_text(ch, (uint32_t)ids[r], &tl);
            cands[n_cands].tlen = tl;
            cands[n_cands].sym = lib_slot_sym(ch, (uint32_t)ids[r], &syl);
            cands[n_cands].slen = syl;
            n_cands++;
        }
    }

    /* Deterministic insertion sort: descending score, tie-break Org (-1) first, then lower cart_idx, then lower slot_id */
    for (int a = 1; a < n_cands; ++a) {
        FedCand tmp = cands[a];
        int b = a;
        while (b > 0 && (cands[b - 1].score < tmp.score ||
                         (cands[b - 1].score == tmp.score &&
                          (cands[b - 1].cart_idx > tmp.cart_idx ||
                           (cands[b - 1].cart_idx == tmp.cart_idx && cands[b - 1].slot_id > tmp.slot_id))))) {
            cands[b] = cands[b - 1];
            b--;
        }
        cands[b] = tmp;
    }

    int32_t cnt = 0;
    for (int i = 0; i < n_cands && cnt < 3; ++i) {
        /* Deduplicate identical text across mounted cartridges */
        int dup = 0;
        for (int p = 0; p < cnt; ++p) {
            if (out_result->block_lens[p] == cands[i].tlen &&
                memcmp(out_result->blocks[p], cands[i].text, cands[i].tlen) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;

        /* Evict any non-Org candidate attempting to override an active immutable Org mandate! */
        if (org_handle && cands[i].tier == 0u) {
            int conflict = 0;
            for (uint32_t oi = 0; oi < org_handle->hdr->n_slots; ++oi) {
                if (!lib_slot_eligible(org_handle, oi, dh, bh, &qf)) continue;
                uint32_t otl = 0, osl = 0;
                const char *otxt = lib_slot_text(org_handle, oi, &otl);
                const char *osym = lib_slot_sym(org_handle, oi, &osl);
                if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, cands[i].sym, cands[i].text, (size_t)cands[i].tlen)) {
                    conflict = 1;
                    break;
                }
            }
            if (conflict) {
                out_result->rbac_blocked_overrides++;
                continue;
            }
        }

        out_result->slot_ids[cnt] = cands[i].slot_id;
        out_result->scores[cnt] = cands[i].score;
        out_result->tiers[cnt] = cands[i].tier;
        out_result->blocks[cnt] = cands[i].text;
        out_result->block_lens[cnt] = cands[i].tlen;
        if (out_cart_indices) out_cart_indices[cnt] = cands[i].cart_idx;
        cnt++;
    }

    if (cnt > 0) {
        const char *ptrs[3];
        size_t lens[3];
        for (int i = 0; i < cnt; ++i) { ptrs[i] = out_result->blocks[i]; lens[i] = (size_t)out_result->block_lens[i]; }
        EngramSecResult br = engram_sec_sanitize_bundle(ptrs, lens, (size_t)cnt);
        if (br.blocked) {
            out_result->blocked_sec = 1;
            cnt = 0;
            for (int i = 0; i < 3; ++i) {
                out_result->blocks[i] = NULL;
                out_result->block_lens[i] = 0;
                out_result->slot_ids[i] = -1;
                if (out_cart_indices) out_cart_indices[i] = -1;
            }
        }
    }
    if (!out_result->blocked_sec) {
        EngramWriteIntentResult wir = engram_write_intent_eval(fw_fed->text, 1, NULL, 0u, NULL);
        out_result->write_intent_score = wir.score;
        out_result->write_intent_nudge = wir.nudge;
        out_result->write_intent_nudge_text = wir.nudge_text;
    }
    out_result->count = cnt;
    out_result->wall_us = lib_now_us() - t0;
    return 0;
}

ENGRAM_API float engram_write_intent_score_head(
    const float *q_vec_256,
    const float *head_w_256,
    float        head_bias
) {
    return engram_wi_head_score_raw(q_vec_256, head_w_256, head_bias, ENGRAM_WI_HEAD_DIM);
}

static const LibCartTerm *lib_find_term(const EngramHandle *h, const char *s, size_t len) {
    if (!h || !h->hdr || h->hdr->n_vocab == 0u || !s || len == 0u) return NULL;
    uint64_t hv = lib_fnv1a(s, len);
    uint32_t bbit = (uint32_t)(hv & 255ULL);
    if ((h->hdr->bloom_bits[bbit >> 6] & (1ULL << (bbit & 63u))) == 0ULL) return NULL;
    uint32_t lo = 0u, hi = h->hdr->n_vocab;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (h->terms[mid].hash < hv) lo = mid + 1u;
        else hi = mid;
    }
    while (lo < h->hdr->n_vocab && h->terms[lo].hash == hv) {
        const LibCartTerm *tm = &h->terms[lo];
        if ((size_t)tm->str_len == len && (uint64_t)tm->str_off + (uint64_t)tm->str_len <= (uint64_t)h->strings_bytes &&
            memcmp(h->strings + tm->str_off, s, len) == 0) {
            return tm;
        }
        lo++;
    }
    return NULL;
}

static int lib_query_has_unknown_explicit_id(
    const EngramHandle *h,
    const char *raw_query, size_t raw_len,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf
) {
    if (!h || !h->hdr || !raw_query || raw_len == 0u) return 0;
    EngramExplicitId eids[ENGRAM_MAX_EXPLICIT_IDS];
    size_t neid = engram_extract_explicit_ids(raw_query, raw_len, eids, ENGRAM_MAX_EXPLICIT_IDS);
    if (neid == 0u) return 0;
    for (size_t e = 0u; e < neid; ++e) {
        int matched = 0;
        const LibCartTerm *tj = lib_find_term(h, eids[e].joined, (size_t)eids[e].joined_len);
        if (tj && tj->post_off + tj->post_cnt <= h->hdr->n_postings) {
            for (uint32_t pi = 0u; pi < tj->post_cnt; ++pi) {
                uint32_t si = h->posts[tj->post_off + pi].slot_idx;
                if (si < h->hdr->n_slots && lib_slot_eligible(h, si, dh, bh, qf)) { matched = 1; break; }
            }
        }
        if (!matched) {
            const LibCartTerm *td = lib_find_term(h, eids[e].digits, (size_t)eids[e].digits_len);
            if (td && td->post_off + td->post_cnt <= h->hdr->n_postings) {
                for (uint32_t pi = 0u; pi < td->post_cnt; ++pi) {
                    uint32_t si = h->posts[td->post_off + pi].slot_idx;
                    if (si >= h->hdr->n_slots || !lib_slot_eligible(h, si, dh, bh, qf)) continue;
                    uint32_t tl = 0u, sl = 0u;
                    const char *tp = lib_slot_text(h, si, &tl);
                    const char *sp = lib_slot_sym(h, si, &sl);
                    if (engram_text_matches_explicit_id(tp, tl, &eids[e]) ||
                        engram_text_matches_explicit_id(sp, sl, &eids[e])) {
                        matched = 1; break;
                    }
                }
            }
        }
        if (!matched) {
            for (uint32_t si = 0u; si < h->hdr->n_slots; ++si) {
                if (!lib_slot_eligible(h, si, dh, bh, qf)) continue;
                uint32_t sl = 0u;
                const char *sp = lib_slot_sym(h, si, &sl);
                if (sl >= (uint32_t)(eids[e].prefix_len + eids[e].digits_len) &&
                    engram_text_matches_explicit_id(sp, sl, &eids[e])) {
                    matched = 1; break;
                }
            }
        }
        if (!matched) return 1;
    }
    return 0;
}

static int lib_score_unvisited_stack(
    const EngramHandle *h,
    const LibQTok *qtoks, int nf,
    uint64_t dir_h, uint64_t br_h,
    const EngramQueryFilter *qf,
    const EngramCycleSet *visited,
    int32_t *out_slots, float *out_scores, int top_k
) {
    int32_t raw_ids[16];
    float   raw_sc[16];
    int want = top_k + 8;
    if (want > 16) want = 16;
    int nr = lib_score_pretok_stack(h, qtoks, nf, dir_h, br_h, qf, raw_ids, raw_sc, want);
    int out_n = 0;
    for (int i = 0; i < nr && out_n < top_k; ++i) {
        if (visited && engram_cycle_has(visited, (uint32_t)raw_ids[i])) continue;
        out_slots[out_n] = raw_ids[i];
        out_scores[out_n] = raw_sc[i];
        out_n++;
    }
    return out_n;
}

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
) {
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));
    for (size_t i = 0; i < ENGRAM_MAX_ADAPTIVE_RESULTS; ++i) out_result->slot_ids[i] = -1;
    out_result->stop_reason = "empty";
    double t0 = lib_now_us();

    if (!handle || !prompt || !prompt[0]) {
        out_result->wall_us = lib_now_us() - t0;
        return -2;
    }
    size_t plen = strlen(prompt);
    EngramPromptTfMap ptf;
    EngramFocusPlan plan;
    int prc = lib_prepare_focus_plan(handle, prompt, plen, &ptf, &plan);
    if (prc == -3) { out_result->wall_us = lib_now_us() - t0; return -3; }
    if (prc < 0) { out_result->wall_us = lib_now_us() - t0; return -1; }
    if (prc == 0) {
        out_result->blocked_sec = 1;
        out_result->stop_reason = "blocked_sec";
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, (as_of && as_of[0]) ? as_of : NULL, (scope_tags && scope_tags[0]) ? scope_tags : NULL, 1)) {
        out_result->wall_us = lib_now_us() - t0;
        return -5;
    }
    uint64_t dh = (dir_scope && dir_scope[0] && strcmp(dir_scope, "-") != 0) ? lib_fnv1a(dir_scope, strlen(dir_scope)) : 0ULL;
    uint64_t bh = (branch && branch[0] && strcmp(branch, "-") != 0) ? lib_fnv1a(branch, strlen(branch)) : 0ULL;

    int eff_max_hops = (hops_mode > 0) ? hops_mode : ((max_hops > 0) ? max_hops : ENGRAM_MAX_HOPS_HARD);
    if (eff_max_hops < 1) eff_max_hops = 1;
    if (eff_max_hops > ENGRAM_MAX_HOPS_HARD) eff_max_hops = ENGRAM_MAX_HOPS_HARD;
    int eff_max_toks = (max_tokens > 0 && max_tokens <= ENGRAM_MAX_TOKENS_HARD) ? max_tokens : ENGRAM_MAX_TOKENS_HARD;
    float nfloor = handle->noise.noise_floor;
    out_result->noise_floor = nfloor;

    EngramCycleSet visited;
    EngramSeenEntitySet seen;
    engram_cycle_init(&visited);
    engram_seen_init(&seen);

    /* Hop 1: Score focused window(s) (up to 8 candidates for elbow K=0..8) */
    int32_t h1_ids[8];
    float   h1_sc[8];
    int n1 = 0;
    int best_wi = 0;
    if (plan.n_wins > 0u) {
        if (!plan.is_long_unstructured) {
            const EngramFocusWin *fw = &plan.wins[0];
            if (!lib_query_has_unknown_explicit_id(handle, fw->text, fw->len, dh, bh, &qf)) {
                n1 = lib_score_fast_stack(handle, fw->text, fw->len, dh, bh, &qf, h1_ids, h1_sc, 8);
            }
        } else {
            int wi = lib_pick_best_lex_window(handle, &plan, &ptf, dh, bh, &qf, h1_ids, h1_sc, 8, &n1);
            best_wi = (wi >= 0) ? wi : 0;
            if (wi >= 0 && lib_query_has_unknown_explicit_id(handle, plan.wins[wi].text, plan.wins[wi].len, dh, bh, &qf)) {
                n1 = 0;
            }
        }
        engram_seen_add_text(&seen, plan.wins[best_wi].text, plan.wins[best_wi].len);
    }
    out_result->hops_executed = 1;

    float s0 = (n1 > 0) ? h1_sc[0] : 0.0f;
    float s1 = (n1 > 1) ? h1_sc[1] : 0.0f;
    EngramCascadeDecision cd = engram_cascade_margin_gate(s0, s1, handle->hdr->thr_fast, handle->hdr->thr_margin, nfloor);
    out_result->margin_ratio = cd.rel_margin;
    out_result->cascade_bypass = cd.bypass_neural;

    int keep1 = 0;
    if (top_k_mode == 0) {
        keep1 = engram_select_elbow_k(h1_sc, n1, nfloor, elbow_ratio, ENGRAM_ADAPTIVE_MAX_K);
    } else {
        int lim = (top_k_mode > ENGRAM_ADAPTIVE_MAX_K) ? ENGRAM_ADAPTIVE_MAX_K : top_k_mode;
        keep1 = (n1 < lim) ? n1 : lim;
        if (eff_max_hops > 1 && keep1 > 1) {
            int pruned = 1;
            for (int i = 1; i < keep1; ++i) {
                if (h1_sc[i] >= h1_sc[0] * 0.45f && (h1_sc[0] < nfloor || h1_sc[i] >= nfloor)) pruned++;
                else break;
            }
            keep1 = pruned;
        }
    }

    int32_t cnt = 0;
    int32_t tot_toks = 0;
    for (int i = 0; i < keep1 && cnt < (int32_t)ENGRAM_MAX_ADAPTIVE_RESULTS; ++i) {
        uint32_t tl = 0;
        const char *tp = lib_slot_text(handle, (uint32_t)h1_ids[i], &tl);
        int bt = engram_mh_est_tokens(tp, (size_t)tl);
        if (cnt > 0 && tot_toks + bt > eff_max_toks) break;
        out_result->slot_ids[cnt] = h1_ids[i];
        out_result->hop_of_slot[cnt] = 1;
        out_result->scores[cnt] = h1_sc[i];
        out_result->blocks[cnt] = tp;
        out_result->block_lens[cnt] = tl;
        engram_cycle_add(&visited, (uint32_t)h1_ids[i]);
        tot_toks += bt;
        cnt++;
    }

    const char *stop_rsn = (cnt == 0) ? "abstained_below_noise_floor" : ((eff_max_hops == 1) ? "single_hop_mode" : "no_novel_entities");

    /* Hop 2..eff_max_hops: Adaptive Surprise-Gated Multi-Hop! */
    int frontier_start = 0;
    int frontier_end = cnt;
    float surprise_idf_min = handle->hdr->oov_idf * 0.45f;
    if (surprise_idf_min < 1.2f) surprise_idf_min = 1.2f;
    uint32_t max_bridge_df = handle->hdr->n_slots / 15u;
    if (max_bridge_df < 6u) max_bridge_df = 6u;
    if (max_bridge_df > 12u) max_bridge_df = 12u;

    for (int hop = 2; hop <= eff_max_hops && cnt < (int32_t)ENGRAM_MAX_ADAPTIVE_RESULTS && frontier_start < frontier_end; ++hop) {
        if (tot_toks >= eff_max_toks) { stop_rsn = "token_ceiling"; break; }

        /* Gate 1: Extract novel high-surprise cross-slot pointers introduced ONLY by frontier blocks */
        EngramNovelEntity cands[48];
        int nc = 0;
        int saw_cycle_ptr = 0;
        for (int fi = frontier_start; fi < frontier_end; ++fi) {
            EngramNovelEntity tmp[32];
            int nt = engram_extract_novel_candidates(out_result->blocks[fi], (size_t)out_result->block_lens[fi], &seen, tmp, 32);
            for (int k = 0; k < nt && nc < 48; ++k) {
                const LibCartTerm *tm = lib_find_term(handle, tmp[k].tok, (size_t)tmp[k].len);
                if (!tm || tm->post_cnt < 2u || tm->post_cnt > max_bridge_df) continue;
                if (!tmp[k].is_cid && (tm->post_cnt > 4u || tm->idf < surprise_idf_min)) continue;
                /* Check whether this pointer actually links to an unvisited eligible slot vs a cycle! */
                int has_unvisited = 0, has_visited_other = 0;
                if (tm->post_off + tm->post_cnt <= handle->hdr->n_postings) {
                    for (uint32_t pi = 0; pi < tm->post_cnt; ++pi) {
                        uint32_t si = handle->posts[tm->post_off + pi].slot_idx;
                        if (si == (uint32_t)out_result->slot_ids[fi]) continue;
                        if (!lib_slot_eligible(handle, si, dh, bh, &qf)) continue;
                        if (engram_cycle_has(&visited, si)) has_visited_other = 1;
                        else has_unvisited = 1;
                    }
                }
                if (has_visited_other && !has_unvisited) {
                    saw_cycle_ptr = 1;
                    out_result->cycle_hits_avoided++;
                    continue;
                }
                if (!has_unvisited) continue;
                tmp[k].idf = tm->idf;
                int dup = 0;
                for (int p = 0; p < nc; ++p) if (cands[p].hash == tmp[k].hash) { dup = 1; break; }
                if (!dup) cands[nc++] = tmp[k];
            }
            /* Also detect explicit back-edge cycle pointers (seen CIDs in frontier pointing back to an earlier visited slot!) */
            if (nc == 0) {
                EngramSeenEntitySet empty_seen;
                engram_seen_init(&empty_seen);
                EngramNovelEntity all_toks[32];
                int na = engram_extract_novel_candidates(out_result->blocks[fi], (size_t)out_result->block_lens[fi], &empty_seen, all_toks, 32);
                uint32_t fsym_l = 0;
                const char *fsym = lib_slot_sym(handle, (uint32_t)out_result->slot_ids[fi], &fsym_l);
                for (int k = 0; k < na; ++k) {
                    if (!all_toks[k].is_cid) continue;
                    if (fsym_l == (uint32_t)all_toks[k].len && lib_str_eq_ci(fsym, fsym_l, all_toks[k].tok, (size_t)all_toks[k].len)) continue;
                    if (!engram_seen_has(&seen, all_toks[k].hash)) continue;
                    const LibCartTerm *tm = lib_find_term(handle, all_toks[k].tok, (size_t)all_toks[k].len);
                    if (!tm || tm->post_cnt < 2u || tm->post_cnt > max_bridge_df || tm->post_off + tm->post_cnt > handle->hdr->n_postings) continue;
                    for (uint32_t pi = 0; pi < tm->post_cnt; ++pi) {
                        uint32_t si = handle->posts[tm->post_off + pi].slot_idx;
                        if (si != (uint32_t)out_result->slot_ids[fi] && engram_cycle_has(&visited, si)) {
                            saw_cycle_ptr = 1;
                            out_result->cycle_hits_avoided++;
                            break;
                        }
                    }
                }
            }
            /* Mark frontier tokens seen so future hops never re-trigger on them */
            engram_seen_add_text(&seen, out_result->blocks[fi], (size_t)out_result->block_lens[fi]);
        }

        if (nc == 0) {
            stop_rsn = saw_cycle_ptr ? "cycle_detected" : "no_novel_entities";
            break;
        }

        /* Sort novel bridge pointers by (is_cid DESC, idf DESC) and take top 6 */
        for (int a = 1; a < nc; ++a) {
            EngramNovelEntity t = cands[a];
            int b = a;
            while (b > 0 && (cands[b - 1].is_cid < t.is_cid ||
                             (cands[b - 1].is_cid == t.is_cid && cands[b - 1].idf < t.idf))) {
                cands[b] = cands[b - 1];
                b--;
            }
            cands[b] = t;
        }
        LibQTok htoks[8];
        int nh = (nc < 6) ? nc : 6;
        for (int i = 0; i < nh; ++i) {
            memcpy(htoks[i].tok, cands[i].tok, (size_t)cands[i].len + 1u);
            htoks[i].len = cands[i].len;
            htoks[i].is_cid = cands[i].is_cid;
            htoks[i].w = cands[i].is_cid ? 2.8f : 1.4f;
        }

        /* Gate 2: Confidence Margin Gate on unvisited eligible slots */
        int32_t next_ids[4];
        float   next_sc[4];
        int nn = lib_score_unvisited_stack(handle, htoks, nh, dh, bh, &qf, &visited, next_ids, next_sc, 4);
        if (nn == 0) {
            stop_rsn = saw_cycle_ptr ? "cycle_detected" : "no_unvisited_target";
            break;
        }
        float hs0 = next_sc[0];
        float hs1 = (nn > 1) ? next_sc[1] : 0.0f;
        float hop_floor = (nfloor > 1.5f) ? nfloor : 1.5f;
        float hop_rel = (hs0 > 1e-6f) ? ((hs0 - hs1) / hs0) : 0.0f;
        int pass_margin = (hs0 >= hop_floor) && (hs0 >= 2.2f || hop_rel >= 0.15f || hs0 >= 2.2f * hop_floor);
        if (!pass_margin) {
            stop_rsn = "low_confidence_margin";
            break;
        }

        uint32_t tl = 0;
        const char *tp = lib_slot_text(handle, (uint32_t)next_ids[0], &tl);
        /* Per-hop security firewall BEFORE admitting intermediate Hop 2..10 node! */
        {
            char hop_san[2048];
            size_t hsl = 0;
            EngramSecResult hsr = engram_sec_sanitize_text(tp, (size_t)tl, hop_san, sizeof(hop_san), &hsl);
            if (hsr.blocked) {
                engram_cycle_add(&visited, (uint32_t)next_ids[0]);
                out_result->blocked_sec = 1;
                stop_rsn = "blocked_sec_midchain";
                break;
            }
        }
        int bt = engram_mh_est_tokens(tp, (size_t)tl);
        if (tot_toks + bt > eff_max_toks) {
            stop_rsn = "token_ceiling";
            break;
        }

        frontier_start = cnt;
        out_result->slot_ids[cnt] = next_ids[0];
        out_result->hop_of_slot[cnt] = hop;
        out_result->scores[cnt] = hs0;
        out_result->blocks[cnt] = tp;
        out_result->block_lens[cnt] = tl;
        engram_cycle_add(&visited, (uint32_t)next_ids[0]);
        tot_toks += bt;
        cnt++;
        frontier_end = cnt;
        out_result->hops_executed = hop;
        stop_rsn = (hop == eff_max_hops) ? "max_hops_reached" : "chain_complete";
    }

    /* Fast O(K) 3-Zone Conflict Badge scan across returned blocks */
    const char *csyms[ENGRAM_MAX_ADAPTIVE_RESULTS];
    size_t clens[ENGRAM_MAX_ADAPTIVE_RESULTS];
    for (int32_t a = 0; a < cnt; ++a) {
        uint32_t sal = 0;
        csyms[a] = lib_slot_sym(handle, (uint32_t)out_result->slot_ids[a], &sal);
        clens[a] = (size_t)out_result->block_lens[a];
    }
    out_result->conflict_pairs_found = engram_scan_conflict_badges_fast(
        cnt, csyms, out_result->blocks, clens, out_result->conflict_badges
    );

    /* Final bundle security gate */
    if (cnt > 0) {
        const char *ptrs[ENGRAM_MAX_ADAPTIVE_RESULTS];
        size_t lens[ENGRAM_MAX_ADAPTIVE_RESULTS];
        for (int32_t i = 0; i < cnt; ++i) { ptrs[i] = out_result->blocks[i]; lens[i] = (size_t)out_result->block_lens[i]; }
        EngramSecResult br = engram_sec_sanitize_bundle(ptrs, lens, (size_t)cnt);
        if (br.blocked) {
            out_result->blocked_sec = 1;
            stop_rsn = "blocked_sec_bundle";
            cnt = 0;
            tot_toks = 0;
            for (size_t i = 0; i < ENGRAM_MAX_ADAPTIVE_RESULTS; ++i) {
                out_result->blocks[i] = NULL; out_result->block_lens[i] = 0; out_result->slot_ids[i] = -1;
            }
        }
    }

    if (!out_result->blocked_sec && plan.n_wins > 0u) {
        EngramWriteIntentResult wir = engram_write_intent_eval(plan.wins[best_wi].text, 1, NULL, 0u, NULL);
        out_result->write_intent_score = wir.score;
        out_result->write_intent_nudge = wir.nudge;
        out_result->write_intent_nudge_text = wir.nudge_text;
    }

    out_result->count = cnt;
    out_result->total_tokens = tot_toks;
    out_result->stop_reason = stop_rsn;
    out_result->wall_us = lib_now_us() - t0;
    return 0;
}

ENGRAM_API void engram_free_result(EngramResult *result) {
    if (!result) return;
    if (result->_internal_alloc) {
        free(result->_internal_alloc);
        result->_internal_alloc = NULL;
    }
}

ENGRAM_API void engram_close(EngramHandle *handle) {
    if (!handle) return;
    engram_os_munmap(&handle->map);
    free(handle);
}

ENGRAM_API int engram_egb1_verify_file(
    const char *egb1_path,
    uint32_t   *out_dim,
    uint32_t   *out_layers,
    uint32_t   *out_embed_bits,
    uint32_t   *out_linear_bits
) {
    if (out_dim) *out_dim = 0u;
    if (out_layers) *out_layers = 0u;
    if (out_embed_bits) *out_embed_bits = 0u;
    if (out_linear_bits) *out_linear_bits = 0u;
    if (!egb1_path || !egb1_path[0]) return -1;
    EngramBertModel bm;
    int rc = engram_bert_load(egb1_path, &bm);
    if (rc != 0) return (rc == -1) ? -2 : 0;
    if (out_dim) *out_dim = (bm.hdr.dense_out_dim > 0u) ? bm.hdr.dense_out_dim : bm.hdr.hidden_size;
    if (out_layers) *out_layers = bm.hdr.n_layers;
    if (out_embed_bits) *out_embed_bits = bm.hdr.embed_bits;
    if (out_linear_bits) *out_linear_bits = bm.hdr.linear_bits;
    int fmt = (bm.hdr.magic == MAGIC_BERT_EGB2) ? 2 : 1;
    engram_bert_free(&bm);
    return fmt;
}

struct EngramModelHandle {
    EngramBertModel bm;
};

ENGRAM_API EngramModelHandle *engram_model_open(const char *model_path) {
    if (!model_path || !model_path[0]) return NULL;
    EngramModelHandle *mh = (EngramModelHandle *)calloc(1u, sizeof(EngramModelHandle));
    if (!mh) return NULL;
    if (engram_bert_load(model_path, &mh->bm) != 0) {
        free(mh);
        return NULL;
    }
    return mh;
}

ENGRAM_API int engram_model_embed(
    const EngramModelHandle *model,
    const char              *text,
    float                   *out_vec,
    uint32_t                 max_dim
) {
    if (!model || !text || !out_vec || max_dim == 0u) return -1;
    int n_toks = 0;
    return engram_bert_encode(&model->bm, text, out_vec, (size_t)max_dim, &n_toks);
}

ENGRAM_API void engram_model_close(EngramModelHandle *model) {
    if (!model) return;
    engram_bert_free(&model->bm);
    free(model);
}

static inline float lib_dot_f32_plain(const float *a, const float *b, uint32_t n) {
    float s = 0.0f;
    for (uint32_t i = 0; i < n; ++i) s += a[i] * b[i];
    return s;
}

ENGRAM_API int engram_enrich_with_model(
    const EngramHandle      *cart_handle,
    const EngramModelHandle *model_handle,
    const char              *query,
    const EngramHybridOpts  *opts,
    EngramResult            *out_result,
    int32_t                 *out_used_neural
) {
    if (out_used_neural) *out_used_neural = 0;
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));
    out_result->slot_ids[0] = out_result->slot_ids[1] = out_result->slot_ids[2] = -1;
    double t0 = lib_now_us();

    if (!cart_handle || !query || !query[0]) {
        out_result->wall_us = lib_now_us() - t0;
        return -2;
    }
    size_t qlen = strlen(query);
    EngramPromptTfMap ptf;
    EngramFocusPlan plan;
    int prc = lib_prepare_focus_plan(cart_handle, query, qlen, &ptf, &plan);
    if (prc == -3) { out_result->wall_us = lib_now_us() - t0; return -3; }
    if (prc < 0) { out_result->wall_us = lib_now_us() - t0; return -1; }
    if (prc == 0) {
        out_result->blocked_sec = 1;
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    const EngramHandle *org_h = opts ? opts->org_handle : NULL;
    const char *org_pk = opts ? opts->org_pubkey_path : NULL;
    if (org_h && org_pk && org_pk[0]) {
        if (engram_verify_file(org_h->path, org_pk, NULL) != 1) {
            out_result->blocked_rbac_sig = 1;
            out_result->wall_us = lib_now_us() - t0;
            return -4;
        }
    }

    const char *as_of = (opts && opts->as_of && opts->as_of[0]) ? opts->as_of : NULL;
    const char *scope_tags = (opts && opts->scope_tags && opts->scope_tags[0]) ? opts->scope_tags : NULL;
    const char *dir_scope = (opts && opts->dir_scope && opts->dir_scope[0]) ? opts->dir_scope : NULL;
    const char *branch = (opts && opts->branch && opts->branch[0]) ? opts->branch : NULL;

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of, scope_tags, 1)) {
        out_result->wall_us = lib_now_us() - t0;
        return -5;
    }
    uint64_t dh = (dir_scope && strcmp(dir_scope, "-") != 0) ? lib_fnv1a(dir_scope, strlen(dir_scope)) : 0ULL;
    uint64_t bh = (branch && strcmp(branch, "-") != 0) ? lib_fnv1a(branch, strlen(branch)) : 0ULL;

    if (plan.n_wins == 0u) {
        out_result->wall_us = lib_now_us() - t0;
        return 0;
    }

    /* Run the 20M local model on every turn by default whenever a model handle is provided
     * (unless caller explicitly requested a lexical bypass threshold via opts->bypass_score > 0). */
    int neural_always = (opts && opts->bypass_score > 0.0f && !opts->neural_always) ? 0 : 1;
    float def_b_score = cart_handle->noise.noise_floor * 2.2f;
    if (def_b_score < 2.80f) def_b_score = 2.80f;
    float b_score = (opts && opts->bypass_score > 0.0f) ? opts->bypass_score : def_b_score;
    float b_margin = (opts && opts->bypass_margin > 0.0f) ? opts->bypass_margin : 0.75f;
    int can_neural = (model_handle != NULL && cart_handle->k_dim > 0u && cart_handle->hdr->n_slots > 0u);
    const EngramPromptTfMap *use_ptf = plan.is_long_unstructured ? &ptf : NULL;

    /* Rank windows by priority when unstructured long prompt (> 280 chars) */
    uint32_t order[ENGRAM_FOCUS_MAX_WINS];
    float    w_prio[ENGRAM_FOCUS_MAX_WINS];
    int      w_unk[ENGRAM_FOCUS_MAX_WINS];
    for (uint32_t wi = 0u; wi < plan.n_wins; ++wi) {
        const EngramFocusWin *fw = &plan.wins[wi];
        order[wi] = wi;
        w_unk[wi] = lib_query_has_unknown_explicit_id(cart_handle, fw->text, fw->len, dh, bh, &qf);
        float lsc = 0.0f;
        int lhc = 0, lcid = 0;
        if (!w_unk[wi]) {
            int32_t tid[2]; float tsc[2]; LibTopMeta tm[2];
            int nl = lib_score_fast_stack_ex(cart_handle, fw->text, fw->len, dh, bh, &qf, use_ptf, tid, tsc, tm, 2);
            if (nl > 0) { lsc = tsc[0]; lhc = tm[0].hit_cnt; lcid = tm[0].has_cid; }
        }
        int is_q_win = (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0;
        int is_boiler_win = (plan.is_long_unstructured && !is_q_win && fw->novel_words < 2u && lhc == 0 && !lcid) ? 1 : 0;
        float kb = is_q_win ? 10.0f
                 : ((fw->kind == ENGRAM_WIN_KIND_TAIL) ? 2.5f
                 : ((fw->kind == ENGRAM_WIN_KIND_HEAD) ? 1.0f : 0.0f));
        float nb = (fw->novel_words >= 2u) ? (0.40f * (float)(fw->novel_words < 10u ? fw->novel_words : 10u)) : 0.0f;
        if (w_unk[wi]) {
            w_prio[wi] = -100.0f;
        } else if (is_boiler_win) {
            w_prio[wi] = -50.0f;
        } else {
            w_prio[wi] = kb + nb + (lcid ? 12.0f : 0.0f) +
                         ((lhc >= 2) ? (4.5f + lsc * 0.45f) : (lsc * 0.20f)) + fw->salience * 0.30f;
        }
    }
    for (uint32_t a = 1u; a < plan.n_wins; ++a) {
        uint32_t kv = order[a];
        uint32_t b = a;
        while (b > 0u && w_prio[order[b - 1u]] < w_prio[kv]) { order[b] = order[b - 1u]; b--; }
        order[b] = kv;
    }

    int32_t cand_ids[6];
    float   cand_sc[6];
    int     n_cand = 0;
    float   best_ev = -1e30f;
    uint32_t best_wi = order[0];
    int     total_toks = 0;
    uint32_t eval_ran = 0u;
    uint32_t max_eval = (plan.is_long_unstructured && can_neural) ? 3u : plan.n_wins;

    for (uint32_t oi = 0u; oi < plan.n_wins && eval_ran < max_eval; ++oi) {
        uint32_t wi = order[oi];
        if (w_unk[wi] || w_prio[wi] <= -40.0f) continue;
        if (plan.is_long_unstructured && can_neural && eval_ran >= 2u && (n_cand > 0 || total_toks >= 56)) break;
        if (plan.is_long_unstructured && can_neural && eval_ran >= 1u && total_toks >= 72) break;
        eval_ran++;

        const EngramFocusWin *fw = &plan.wins[wi];
        int is_q = (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0;
        int has_qm = (strchr(fw->text, '?') != NULL) ? 1 : 0;

        int32_t lex_ids[16];
        float   lex_sc[16];
        LibTopMeta lex_m[16];
        int n_lex = lib_score_fast_stack_ex(cart_handle, fw->text, fw->len, dh, bh, &qf, use_ptf, lex_ids, lex_sc, lex_m, 16);

        int small_single_block = (cart_handle->hdr->n_slots < 1000u && n_lex > 0 &&
                                  !lex_m[0].has_cid && !has_qm && lex_m[0].hit_cnt <= 1 && lex_m[0].max_elen <= 5u);
        int can_bypass = 0;
        if (!neural_always && n_lex > 0 && !small_single_block &&
            lex_sc[0] >= b_score && (n_lex < 2 || (lex_sc[0] - lex_sc[1]) >= b_margin)) {
            if (!plan.is_long_unstructured || lex_m[0].has_cid || lex_m[0].hit_cnt >= 2) {
                can_bypass = 1;
            }
        }

        int32_t w_ids[6];
        float   w_sc[6];
        float   w_cos[6];
        int     wn = 0;
        int     w_abstained = 0;
        float   w_ev = -1e30f;

        if (!can_bypass && can_neural) {
            int is_egb2_enc = (model_handle->bm.hdr.magic == MAGIC_BERT_EGB2) ? 1 : 0;
            const char *lib_enc_in = fw->text;
            char lib_egb1_pfx[2144];
            if (!is_egb2_enc) {
                snprintf(lib_egb1_pfx, sizeof(lib_egb1_pfx),
                         "Represent this sentence for searching relevant passages: %.2000s", fw->text);
                lib_enc_in = lib_egb1_pfx;
            }
            float q_emb[1024];
            int nt = 0;
            int odim = engram_bert_encode(&model_handle->bm, lib_enc_in, q_emb, 1024u, &nt);
            total_toks += nt;
            if (odim > 0 && cart_handle->k_dim <= (uint32_t)odim) {
                if (out_used_neural) *out_used_neural = 1;
                if (cart_handle->k_dim < (uint32_t)odim) {
                    float n2 = 0.0f;
                    for (uint32_t d = 0; d < cart_handle->k_dim; ++d) n2 += q_emb[d] * q_emb[d];
                    float inv = 1.0f / sqrtf(n2 + 1e-12f);
                    for (uint32_t d = 0; d < cart_handle->k_dim; ++d) q_emb[d] *= inv;
                }
                double cos_sum = 0.0, cos_sum2 = 0.0;
                uint32_t n_elig = 0u;
                for (uint32_t j = 0; j < cart_handle->hdr->n_slots; ++j) {
                    if (!lib_slot_eligible(cart_handle, j, dh, bh, &qf)) continue;
                    float cos_s = cart_handle->k_is_int8
                        ? engram_kvec_dot_f32_i8(q_emb, cart_handle->k_vecs_raw + (size_t)j * cart_handle->k_stride, cart_handle->k_dim)
                        : lib_dot_f32_plain(q_emb, cart_handle->k_vecs_f32 + (size_t)j * (size_t)cart_handle->k_dim, cart_handle->k_dim);
                    if (!isfinite(cos_s)) continue;
                    cos_sum += (double)cos_s;
                    cos_sum2 += (double)cos_s * (double)cos_s;
                    n_elig++;
                    float lb = 0.0f;
                    for (int k = 0; k < n_lex; ++k) {
                        if (lex_ids[k] == (int32_t)j) { lb = lex_sc[k]; break; }
                    }
                    float lb_norm = (lb > 0.0f) ? (lb / (lb + 6.0f)) : 0.0f;
                    float fused = 0.78f * cos_s + 0.22f * lb_norm;
                    if (wn < 6) {
                        int pos = wn++;
                        while (pos > 0 && w_sc[pos - 1] < fused) {
                            w_sc[pos] = w_sc[pos - 1]; w_ids[pos] = w_ids[pos - 1]; w_cos[pos] = w_cos[pos - 1];
                            pos--;
                        }
                        w_sc[pos] = fused; w_ids[pos] = (int32_t)j; w_cos[pos] = cos_s;
                    } else if (fused > w_sc[5]) {
                        int pos = 5;
                        while (pos > 0 && w_sc[pos - 1] < fused) {
                            w_sc[pos] = w_sc[pos - 1]; w_ids[pos] = w_ids[pos - 1]; w_cos[pos] = w_cos[pos - 1];
                            pos--;
                        }
                        w_sc[pos] = fused; w_ids[pos] = (int32_t)j; w_cos[pos] = cos_s;
                    }
                }
                if (wn > 0 && n_elig >= 32u) {
                    float mu = (float)(cos_sum / (double)n_elig);
                    double var = ((cos_sum2 / (double)n_elig) - (double)mu * (double)mu);
                    float sd = (var > 0.0009) ? (float)sqrt(var) : 0.030f;
                    float ev_z = sqrtf(2.0f * logf((float)n_elig));
                    float c0 = w_cos[0];
                    float exc0 = c0 - mu;
                    float z0 = exc0 / sd;
                    float top_lb = 0.0f;
                    int top_ehc = 0, top_cid = 0;
                    uint16_t top_mel = 0u;
                    for (int k = 0; k < n_lex; ++k) {
                        if (lex_ids[k] == w_ids[0]) {
                            top_lb = lex_sc[k]; top_ehc = lex_m[k].hit_cnt;
                            top_cid = lex_m[k].has_cid; top_mel = lex_m[k].max_elen;
                            break;
                        }
                    }
                    int is_egb2 = (model_handle->bm.hdr.magic == MAGIC_BERT_EGB2) ? 1 : 0;
                    int small_single_short = (n_elig < 1000u && !top_cid && !has_qm && top_ehc == 1 && top_mel <= 5u);
                    int lex_grounded = 0;
                    if (plan.is_long_unstructured && !is_q) {
                        lex_grounded = (top_cid != 0) || (top_ehc >= 2 && top_lb >= cart_handle->noise.noise_floor * 1.25f);
                    } else if (n_elig < 1000u) {
                        lex_grounded = (top_cid != 0) || (top_ehc >= 2 && top_lb >= cart_handle->noise.noise_floor * 1.25f);
                    } else if (!small_single_short) {
                        lex_grounded = (top_cid != 0) || (top_ehc >= 1 && top_lb >= cart_handle->noise.noise_floor * 1.5f);
                    }
                    float small_c_floor = is_egb2 ? 0.680f : 0.580f;
                    float mid_c_floor   = is_egb2 ? 0.640f : 0.550f;
                    float cos_gap = (wn >= 3) ? (w_cos[0] - w_cos[2])
                                  : ((wn >= 2) ? (w_cos[0] - w_cos[1]) : 0.0f);
                    int sharp_peak = (!plan.is_long_unstructured && n_elig < 1000u && top_ehc >= 2 &&
                                      c0 >= 0.23f && z0 >= 2.40f && exc0 >= 0.105f && (cos_gap / sd) >= 0.75f);
                    if (!lex_grounded && !sharp_peak &&
                        ((z0 < ev_z + 0.10f && exc0 < 0.225f) ||
                         (exc0 < 0.200f && c0 < mid_c_floor) ||
                         (n_elig < 1000u && (top_ehc == 0 || small_single_short) && exc0 < 0.170f && c0 < small_c_floor) ||
                         (plan.is_long_unstructured && !is_q && (z0 < ev_z + 0.40f || exc0 < 0.195f)))) {
                        wn = 0;
                        w_abstained = 1;
                    } else {
                        w_ev = (w_sc[0] - 0.78f * mu) + (top_ehc >= 2 ? 0.12f : 0.0f) + (is_q ? 0.06f : 0.0f);
                    }
                } else if (wn > 0) {
                    int is_egb2_t = (model_handle->bm.hdr.magic == MAGIC_BERT_EGB2) ? 1 : 0;
                    float tiny_c_floor = is_egb2_t ? (has_qm ? 0.610f : 0.660f)
                                                   : (has_qm ? 0.480f : 0.540f);
                    int top_ehc_t = 0, top_cid_t = 0;
                    uint16_t top_mel_t = 0u;
                    float top_lb_t = 0.0f;
                    for (int k = 0; k < n_lex; ++k) {
                        if (lex_ids[k] == w_ids[0]) {
                            top_lb_t = lex_sc[k]; top_ehc_t = lex_m[k].hit_cnt;
                            top_cid_t = lex_m[k].has_cid; top_mel_t = lex_m[k].max_elen;
                            break;
                        }
                    }
                    int sss_t = (!top_cid_t && !has_qm && top_ehc_t == 1 && top_mel_t <= 5u);
                    if (((top_ehc_t == 0 && top_lb_t <= 0.0f) || sss_t) && w_cos[0] < tiny_c_floor) {
                        wn = 0;
                        w_abstained = 1;
                    } else {
                        w_ev = w_sc[0];
                    }
                }
            }
        }
        if (!w_abstained && wn == 0 && n_lex > 0) {
            int lex_ok = !plan.is_long_unstructured ||
                         (lex_sc[0] >= cart_handle->noise.noise_floor &&
                          (lex_m[0].has_cid || lex_m[0].hit_cnt >= 2 || (is_q && lex_m[0].hit_cnt >= 1)));
            if (lex_ok) {
                wn = (n_lex < 6) ? n_lex : 6;
                for (int i = 0; i < wn; ++i) { w_ids[i] = lex_ids[i]; w_sc[i] = lex_sc[i]; }
                w_ev = w_sc[0] + (is_q ? 1.5f : 0.0f);
            }
        }
        if (wn > 0 && w_ev > best_ev) {
            best_ev = w_ev;
            best_wi = wi;
            n_cand = wn;
            for (int i = 0; i < wn; ++i) { cand_ids[i] = w_ids[i]; cand_sc[i] = w_sc[i]; }
        }
        if (!plan.is_long_unstructured) break;
        if (wn > 0 && (can_bypass || (is_q && w_ev >= 0.18f) || w_ev >= 0.24f)) break;
    }

    int32_t cnt = 0;
    const EngramFocusWin *bw = &plan.wins[best_wi];
    if (org_h) {
        int32_t org_ids[4];
        float   org_sc[4];
        int no = lib_score_fast_stack_ex(org_h, bw->text, bw->len, dh, bh, &qf, use_ptf, org_ids, org_sc, NULL, 2);
        for (int i = 0; i < no && cnt < 3; ++i) {
            uint32_t tl = 0;
            out_result->slot_ids[cnt] = org_ids[i];
            out_result->scores[cnt] = org_sc[i];
            out_result->tiers[cnt] = 1u;
            out_result->blocks[cnt] = lib_slot_text(org_h, (uint32_t)org_ids[i], &tl);
            out_result->block_lens[cnt] = tl;
            cnt++;
        }
        for (int r = 0; r < n_cand && cnt < 3; ++r) {
            uint32_t rtl = 0, rsl = 0;
            const char *rtxt = lib_slot_text(cart_handle, (uint32_t)cand_ids[r], &rtl);
            const char *rsym = lib_slot_sym(cart_handle, (uint32_t)cand_ids[r], &rsl);
            int conflict = 0;
            for (uint32_t oi = 0; oi < org_h->hdr->n_slots; ++oi) {
                if (!lib_slot_eligible(org_h, oi, dh, bh, &qf)) continue;
                uint32_t otl = 0, osl = 0;
                const char *otxt = lib_slot_text(org_h, oi, &otl);
                const char *osym = lib_slot_sym(org_h, oi, &osl);
                if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, rsym, rtxt, (size_t)rtl)) {
                    conflict = 1;
                    break;
                }
            }
            if (conflict) { out_result->rbac_blocked_overrides++; continue; }
            out_result->slot_ids[cnt] = cand_ids[r];
            out_result->scores[cnt] = cand_sc[r];
            out_result->tiers[cnt] = 0u;
            out_result->blocks[cnt] = rtxt;
            out_result->block_lens[cnt] = rtl;
            cnt++;
        }
    } else {
        for (int i = 0; i < n_cand && cnt < 3; ++i) {
            uint32_t tl = 0;
            out_result->slot_ids[cnt] = cand_ids[i];
            out_result->scores[cnt] = cand_sc[i];
            out_result->tiers[cnt] = 0u;
            out_result->blocks[cnt] = lib_slot_text(cart_handle, (uint32_t)cand_ids[i], &tl);
            out_result->block_lens[cnt] = tl;
            cnt++;
        }
    }

    if (cnt > 0) {
        const char *ptrs[3];
        size_t lens[3];
        for (int i = 0; i < cnt; ++i) { ptrs[i] = out_result->blocks[i]; lens[i] = (size_t)out_result->block_lens[i]; }
        EngramSecResult br = engram_sec_sanitize_bundle(ptrs, lens, (size_t)cnt);
        if (br.blocked) {
            out_result->blocked_sec = 1;
            cnt = 0;
            for (int i = 0; i < 3; ++i) { out_result->blocks[i] = NULL; out_result->block_lens[i] = 0; out_result->slot_ids[i] = -1; }
        }
    }
    if (!out_result->blocked_sec) {
        EngramWriteIntentResult wir = engram_write_intent_eval(bw->text, 1, NULL, 0u, NULL);
        out_result->write_intent_score = wir.score;
        out_result->write_intent_nudge = wir.nudge;
        out_result->write_intent_nudge_text = wir.nudge_text;
    }
    out_result->count = cnt;
    out_result->wall_us = lib_now_us() - t0;
    return 0;
}
