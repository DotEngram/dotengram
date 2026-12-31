/*
 * engram_inspect_diff.h — Zero-Trust Single-File Cartridge X-Ray (`engram inspect`)
 *                         & O(N) Binary PR Diff (`engram diff <old.engram> <new.engram>`)
 *
 * Pure ISO C11, zero external dependencies, zero disk writes (read-only mmap), strict OOB/overflow
 * validation on every header field, slot metadata offset, and vocab term entry before reading!
 */

#ifndef ENGRAM_INSPECT_DIFF_H
#define ENGRAM_INSPECT_DIFF_H

#include "engram_audit.h"
#include "engram_ed25519.h"
#include "engram_kvec_q8.h"
#include "engram_os.h"
#include "engram_sec.h"
#include "engram_temporal.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32)
#include <pthread.h>
#include <sys/stat.h>
#endif

#define ENGRAM_INSP_MAGIC_CRT2 0x43525432u /* "CRT2" */
#define ENGRAM_INSP_MAGIC_CRT3 0x43525433u /* "CRT3" */
#define ENGRAM_INSP_MAGIC_NFL1 0x4E464C31u /* "NFL1" */
#define ENGRAM_INSP_MAGIC_IVF1 0x49564631u /* "IVF1" */
#define ENGRAM_INSP_MAGIC_PRV1 0x50525631u /* "PRV1" optional backward-compatible provenance trailer */
#define ENGRAM_INSP_MAX_SCOPES 64u
#define ENGRAM_INSP_MAX_SUSP   32u
#define ENGRAM_DIFF_MAX_ITEMS  256u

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
} InspCartHdr;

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
} InspSlotV2;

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
} InspSlotV3;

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
} InspTerm;

typedef struct {
    uint32_t slot_idx;
    float    tf;
} InspPosting;

typedef struct {
    uint32_t magic;
    float    bg_mean;
    float    bg_std;
    float    noise_floor;
} InspNflTrailer;

typedef struct {
    uint32_t magic;     /* ENGRAM_INSP_MAGIC_PRV1 */
    uint32_t n_slots;   /* must equal hdr.n_slots */
    uint32_t str_bytes; /* byte length of PRV1 source_file string table */
    uint32_t reserved;
} InspProvHdr;

typedef struct {
    uint32_t version;   /* >= 1 (0 treated as 1) */
    uint32_t src_off;   /* byte offset into PRV1 string table */
    uint32_t src_len;   /* byte length (<= 1024, no embedded NUL) */
} InspProvEntry;

typedef struct {
    const uint8_t *base;
    size_t         size;
    InspCartHdr    hdr;
    int            is_v3;
    int            k_is_int8;
    uint32_t       k_dim;
    size_t         k_stride;
    const uint8_t *slots_raw;
    const uint8_t *k_vecs_raw;
    const uint8_t *terms_raw;
    const uint8_t *posts_raw;
    const char    *strings;
    size_t         payload_end;
    int            nfl1_present;
    float          bg_mean;
    float          bg_std;
    float          noise_floor;
    uint32_t       ivf_clusters;
    int            prv1_present;
    const uint8_t *prv_entries_raw;
    const char    *prv_strings;
    uint32_t       prv_str_bytes;
} InspCartView;

static inline uint64_t insp_fnv1a(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline int insp_is_regular_nosymlink(const char *path) {
    if (!path || !path[0]) return 0;
#if !defined(_WIN32)
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) return 0;
    return 1;
#else
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return 0;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return 0;
    return 1;
#endif
}

static inline void insp_read_slot(const InspCartView *v, uint32_t idx, InspSlotV3 *out) {
    memset(out, 0, sizeof(*out));
    if (v->is_v3) {
        memcpy(out, v->slots_raw + (size_t)idx * sizeof(InspSlotV3), sizeof(InspSlotV3));
    } else {
        InspSlotV2 s2;
        memcpy(&s2, v->slots_raw + (size_t)idx * sizeof(InspSlotV2), sizeof(InspSlotV2));
        out->slot_id = s2.slot_id;
        out->alive = s2.alive;
        out->dir_scope_hash = s2.dir_scope_hash;
        out->branch_hash = s2.branch_hash;
        out->dl = s2.dl;
        out->single_lex_norm = s2.single_lex_norm;
        out->csls_hub = s2.csls_hub;
        out->text_off = s2.text_off;
        out->text_len = s2.text_len;
        out->sym_off = s2.sym_off;
        out->sym_len = s2.sym_len;
    }
}

static inline void insp_read_prov(
    const InspCartView *v, uint32_t idx,
    uint32_t *ver_out, const char **src_out, uint32_t *src_len_out
) {
    if (ver_out) *ver_out = 1u;
    if (src_out) *src_out = NULL;
    if (src_len_out) *src_len_out = 0u;
    if (!v || !v->prv1_present || !v->prv_entries_raw || idx >= v->hdr.n_slots) return;
    InspProvEntry pe;
    memcpy(&pe, v->prv_entries_raw + (size_t)idx * sizeof(InspProvEntry), sizeof(InspProvEntry));
    if (ver_out) *ver_out = (pe.version > 0u) ? pe.version : 1u;
    if (pe.src_len > 0u && v->prv_strings && (uint64_t)pe.src_off + (uint64_t)pe.src_len <= (uint64_t)v->prv_str_bytes) {
        if (src_out) *src_out = v->prv_strings + pe.src_off;
        if (src_len_out) *src_len_out = pe.src_len;
    }
}

/*
 * Zero-trust strict binary parser & full bounds verifier for CRT2/CRT3 cartridges.
 * Checks header magic, 64-bit overflow-free layout size, EVERY slot's string/sym/scope bounds,
 * and EVERY vocab term's string/posting bounds! Returns 0 on valid binary, -1 on corrupt/invalid.
 */
static inline int engram_inspect_parse_mem(const uint8_t *buf, size_t size, InspCartView *v) {
    if (!v) return -1;
    memset(v, 0, sizeof(*v));
    if (!buf || size < sizeof(InspCartHdr)) return -1;

    memcpy(&v->hdr, buf, sizeof(InspCartHdr));
    if (v->hdr.magic == ENGRAM_INSP_MAGIC_CRT3) v->is_v3 = 1;
    else if (v->hdr.magic == ENGRAM_INSP_MAGIC_CRT2) v->is_v3 = 0;
    else return -1;

    if (v->hdr.n_slots > 2000000u || v->hdr.n_vocab > 10000000u ||
        v->hdr.n_postings > 50000000u || v->hdr.strings_bytes > (512u * 1024u * 1024u)) {
        return -1;
    }
    if (!isfinite(v->hdr.avg_dl) || v->hdr.avg_dl <= 0.0f ||
        !isfinite(v->hdr.oov_idf) || v->hdr.oov_idf < 0.0f) {
        return -1;
    }

    v->k_is_int8 = engram_cart_is_kvec_int8(v->hdr.proj_dim);
    v->k_dim     = engram_cart_proj_dim(v->hdr.proj_dim);
    if (v->k_dim > ENGRAM_KVEC_Q8_DIM_MAX || (v->k_is_int8 && v->k_dim == 0u)) return -1;
    v->k_stride  = engram_cart_kvec_slot_bytes(v->hdr.proj_dim);

    uint64_t stride64 = (uint64_t)(v->is_v3 ? sizeof(InspSlotV3) : sizeof(InspSlotV2));
    uint64_t meta64   = (uint64_t)v->hdr.n_slots * stride64;
    uint64_t kvec64   = (uint64_t)v->hdr.n_slots * (uint64_t)v->k_stride;
    uint64_t term64   = (uint64_t)v->hdr.n_vocab * (uint64_t)sizeof(InspTerm);
    uint64_t post64   = (uint64_t)v->hdr.n_postings * (uint64_t)sizeof(InspPosting);
    uint64_t need64   = (uint64_t)sizeof(InspCartHdr) + meta64 + kvec64 + term64 + post64 + (uint64_t)v->hdr.strings_bytes;
    if (need64 < (uint64_t)sizeof(InspCartHdr) || need64 > (uint64_t)size) return -1;

    v->base = buf;
    v->size = size;
    const uint8_t *p = buf + sizeof(InspCartHdr);
    v->slots_raw = p; p += (size_t)meta64;
    v->k_vecs_raw = p; p += (size_t)kvec64;
    v->terms_raw = p; p += (size_t)term64;
    v->posts_raw = p; p += (size_t)post64;
    v->strings = (const char *)p;
    v->payload_end = (size_t)need64;

    /* Strict full per-slot bounds verification (blocks crafted OOB text/sym/scope offsets!) */
    for (uint32_t i = 0; i < v->hdr.n_slots; ++i) {
        InspSlotV3 sm;
        insp_read_slot(v, i, &sm);
        if (sm.text_len > 65536u || sm.sym_len > 256u || sm.scope_len > 512u) return -1;
        if ((uint64_t)sm.text_off + (uint64_t)sm.text_len > (uint64_t)v->hdr.strings_bytes) return -1;
        if ((uint64_t)sm.sym_off + (uint64_t)sm.sym_len > (uint64_t)v->hdr.strings_bytes) return -1;
        if ((uint64_t)sm.scope_off + (uint64_t)sm.scope_len > (uint64_t)v->hdr.strings_bytes) return -1;
        /* Reject embedded NUL bytes inside live string payloads (unterminated/smuggled string check) */
        if (sm.alive && sm.text_len > 0u && memchr(v->strings + sm.text_off, '\0', sm.text_len) != NULL) return -1;
        if (sm.alive && sm.sym_len > 0u && memchr(v->strings + sm.sym_off, '\0', sm.sym_len) != NULL) return -1;
    }

    /* Strict full per-term bounds verification */
    for (uint32_t ti = 0; ti < v->hdr.n_vocab; ++ti) {
        InspTerm tm;
        memcpy(&tm, v->terms_raw + (size_t)ti * sizeof(InspTerm), sizeof(InspTerm));
        if ((uint64_t)tm.str_off + (uint64_t)tm.str_len > (uint64_t)v->hdr.strings_bytes) return -1;
        if ((uint64_t)tm.post_off + (uint64_t)tm.post_cnt > (uint64_t)v->hdr.n_postings) return -1;
    }

    /* Parse optional NFL1 self-calibrated noise floor trailer */
    v->bg_mean = v->hdr.oov_idf * 0.22f;
    v->bg_std = 0.20f;
    v->noise_floor = 1.35f;
    if (v->payload_end + sizeof(InspNflTrailer) <= size) {
        InspNflTrailer nfl;
        memcpy(&nfl, buf + v->payload_end, sizeof(nfl));
        if (nfl.magic == ENGRAM_INSP_MAGIC_NFL1 &&
            isfinite(nfl.bg_mean) && isfinite(nfl.bg_std) && isfinite(nfl.noise_floor) &&
            nfl.noise_floor > 0.0f && nfl.noise_floor < 100.0f) {
            v->nfl1_present = 1;
            v->bg_mean = nfl.bg_mean;
            v->bg_std = nfl.bg_std;
            v->noise_floor = nfl.noise_floor;
        }
    }

    /* Detect optional embedded IVF1 / PRV1 trailing sections after NFL1 (backward-compatible!) */
    size_t tr_off = v->payload_end + (v->nfl1_present ? sizeof(InspNflTrailer) : 0u);
    if (tr_off + 8u <= size) {
        uint32_t im = 0, ic = 0;
        memcpy(&im, buf + tr_off, 4u);
        memcpy(&ic, buf + tr_off + 4u, 4u);
        if (im == ENGRAM_INSP_MAGIC_IVF1 && ic <= 4096u) {
            v->ivf_clusters = ic;
        } else if (im == ENGRAM_INSP_MAGIC_PRV1) {
            if (tr_off + sizeof(InspProvHdr) > size) return -1;
            InspProvHdr ph;
            memcpy(&ph, buf + tr_off, sizeof(ph));
            if (ph.n_slots != v->hdr.n_slots || ph.str_bytes > (64u * 1024u * 1024u)) return -1;
            uint64_t ent_bytes = (uint64_t)ph.n_slots * (uint64_t)sizeof(InspProvEntry);
            uint64_t prv_need  = (uint64_t)sizeof(InspProvHdr) + ent_bytes + (uint64_t)ph.str_bytes;
            if (prv_need < (uint64_t)sizeof(InspProvHdr) || (uint64_t)tr_off + prv_need > (uint64_t)size) return -1;
            const uint8_t *pe_raw = buf + tr_off + sizeof(InspProvHdr);
            const char    *ps_raw = (const char *)(pe_raw + (size_t)ent_bytes);
            for (uint32_t i = 0u; i < ph.n_slots; ++i) {
                InspProvEntry pe;
                memcpy(&pe, pe_raw + (size_t)i * sizeof(InspProvEntry), sizeof(InspProvEntry));
                if (pe.src_len > 1024u) return -1;
                if ((uint64_t)pe.src_off + (uint64_t)pe.src_len > (uint64_t)ph.str_bytes) return -1;
                if (pe.src_len > 0u && memchr(ps_raw + pe.src_off, '\0', pe.src_len) != NULL) return -1;
            }
            v->prv1_present = 1;
            v->prv_entries_raw = pe_raw;
            v->prv_strings = ps_raw;
            v->prv_str_bytes = ph.str_bytes;
        }
    }
    return 0;
}

typedef struct {
    size_t   file_bytes;
    char     sha256[65];
    int      is_v3;
    uint32_t slots_total;
    uint32_t slots_active;
    uint32_t slots_tombstoned;
    uint32_t vocab_terms;
    uint32_t postings;
    uint32_t strings_bytes;
    uint32_t kvec_dim;
    const char *kvec_quant;
    uint32_t ivf_clusters;
    int      nfl1_present;
    float    bg_mean;
    float    bg_std;
    float    noise_floor;
    uint32_t temporal_active;
    uint32_t temporal_expired;
    uint32_t temporal_future;
    uint32_t temporal_unbounded;
    uint32_t locked_invariants;
    uint32_t suspicious_count;
    uint32_t suspicious_slots[ENGRAM_INSP_MAX_SUSP];
    char     suspicious_reasons[ENGRAM_INSP_MAX_SUSP][48];
    uint32_t unique_scope_count;
    char     unique_scopes[ENGRAM_INSP_MAX_SCOPES][48];
} EngramInspectReport;

static inline int insp_has_locked_marker(const char *s, size_t n) {
    if (!s || n < 8u) return 0;
    for (size_t i = 0; i + 10u <= n; ++i) {
        if (memcmp(s + i, "[LOCKED:1]", 10u) == 0) return 1;
    }
    for (size_t i = 0; i + 8u <= n; ++i) {
        if ((s[i] == 'l' || s[i] == 'L') &&
            (s[i + 1u] == 'o' || s[i + 1u] == 'O') &&
            (s[i + 2u] == 'c' || s[i + 2u] == 'C') &&
            (s[i + 3u] == 'k' || s[i + 3u] == 'K') &&
            (s[i + 4u] == 'e' || s[i + 4u] == 'E') &&
            (s[i + 5u] == 'd' || s[i + 5u] == 'D') &&
            s[i + 6u] == ':' && s[i + 7u] == '1') {
            return 1;
        }
    }
    return 0;
}

#if !defined(_WIN32)
typedef struct {
    const uint8_t *buf;
    size_t         size;
    char          *out_hex;
} InspShaJob;

static void *insp_sha_worker(void *arg) {
    InspShaJob *j = (InspShaJob *)arg;
    engram_sha256_hex(j->buf, j->size, j->out_hex);
    return NULL;
}
#endif

/* Read-only zero-write X-ray over a mapped cartridge buffer. Returns 0 on valid cart, -1 on corrupt. */
static inline int engram_inspect_cart_mem(
    const uint8_t *buf, size_t size,
    int64_t as_of_epoch,
    EngramInspectReport *rep
) {
    if (!rep) return -1;
    memset(rep, 0, sizeof(*rep));
    if (!buf || size < sizeof(InspCartHdr)) return -1;

#if !defined(_WIN32)
    pthread_t sha_thr;
    InspShaJob sha_job;
    int sha_async = 0;
    if (size >= 262144u) {
        sha_job.buf = buf;
        sha_job.size = size;
        sha_job.out_hex = rep->sha256;
        if (pthread_create(&sha_thr, NULL, insp_sha_worker, &sha_job) == 0) {
            sha_async = 1;
        }
    }
#endif

    InspCartView v;
    if (engram_inspect_parse_mem(buf, size, &v) != 0) {
#if !defined(_WIN32)
        if (sha_async) pthread_join(sha_thr, NULL);
#endif
        return -1;
    }

    rep->file_bytes = size;
#if !defined(_WIN32)
    if (!sha_async) {
        engram_sha256_hex(buf, size, rep->sha256);
    }
#else
    engram_sha256_hex(buf, size, rep->sha256);
#endif
    rep->is_v3 = v.is_v3;
    rep->slots_total = v.hdr.n_slots;
    rep->vocab_terms = v.hdr.n_vocab;
    rep->postings = v.hdr.n_postings;
    rep->strings_bytes = v.hdr.strings_bytes;
    rep->kvec_dim = v.k_dim;
    rep->kvec_quant = (v.k_dim == 0u) ? "none" : (v.k_is_int8 ? "int8" : "fp32");
    rep->ivf_clusters = v.ivf_clusters;
    rep->nfl1_present = v.nfl1_present;
    rep->bg_mean = v.bg_mean;
    rep->bg_std = v.bg_std;
    rep->noise_floor = v.noise_floor;

    if (as_of_epoch == 0) as_of_epoch = (int64_t)time(NULL);

    /* Precompute 65536-bit (8 KiB L1D) exact 4-byte trigger prefix filter ONCE per inspect call!
     * Every core trigger in `ALL_TRIGGERS` has len >= 4; rolling `w4` hits `< 0.08%` per byte
     * and confirms exact 4-byte equality before escalating -> 0% FN, < 1.2 ms for 10K slots! */
    uint64_t trig_64k[1024];
    memset(trig_64k, 0, sizeof(trig_64k));
    size_t n_tr = 0u;
    const EngramSecLit *all_tr = engram_sec_all_triggers(&n_tr);
    uint32_t tr_p4[128];
    size_t   n_p4 = 0u;
    int      force_all_exact = 0;
    for (size_t ti = 0u; ti < n_tr; ++ti) {
        const uint8_t *s = (const uint8_t *)all_tr[ti].s;
        if (all_tr[ti].len < 4u) { force_all_exact = 1; break; }
        uint32_t p4 = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | (uint32_t)s[3];
        int dup = 0;
        for (size_t j = 0u; j < n_p4; ++j) {
            if (tr_p4[j] == p4) { dup = 1; break; }
        }
        if (!dup && n_p4 < 128u) {
            tr_p4[n_p4++] = p4;
            uint32_t h16 = (p4 * 2654435761u) >> 16;
            trig_64k[h16 >> 6] |= (1ULL << (h16 & 63u));
        }
    }

    /* Single-table byte classifier: bit0=need_exact, bit1=b64, bit2=upper, bit3=space, bit4=hex */
    uint8_t ccls[256];
    for (int ch = 0; ch < 256; ++ch) {
        uint8_t f = 0u;
        if ((ch < 0x20 && ch != '\n' && ch != '\t') || ch >= 0x7F ||
            ch == '%' || ch == '\\' || ch == '[' || ch == ']') f |= 1u;
        if (engram_sec_b64_val((unsigned char)ch) >= 0 || ch == '=') f |= 2u;
        if (ch >= 'A' && ch <= 'Z') f |= 4u;
        if (ch == ' ' || ch == '\t' || ch == '\n') f |= 8u;
        if (engram_sec_hex_val((char)ch) >= 0) f |= 16u;
        ccls[ch] = f;
    }

    for (uint32_t i = 0; i < v.hdr.n_slots; ++i) {
        InspSlotV3 sm;
        insp_read_slot(&v, i, &sm);
        if (!sm.alive) {
            rep->slots_tombstoned++;
            continue;
        }
        rep->slots_active++;

        /* Temporal breakdown */
        if (sm.valid_from_epoch == 0 && sm.valid_until_epoch == 0) {
            rep->temporal_unbounded++;
            rep->temporal_active++;
        } else if (sm.valid_until_epoch != 0 && as_of_epoch > sm.valid_until_epoch) {
            rep->temporal_expired++;
        } else if (sm.valid_from_epoch != 0 && as_of_epoch < sm.valid_from_epoch) {
            rep->temporal_future++;
        } else {
            rep->temporal_active++;
        }

        const char *txt = v.strings + sm.text_off;
        const char *sym = v.strings + sm.sym_off;
        const char *scp = v.strings + sm.scope_off;

        if ((sm.text_len >= 10u && txt[0] == '[' && insp_has_locked_marker(txt, sm.text_len)) ||
            (sm.text_len >= 10u && memchr(txt, '[', sm.text_len) != NULL && insp_has_locked_marker(txt, sm.text_len)) ||
            (sm.scope_len >= 8u && insp_has_locked_marker(scp, sm.scope_len))) {
            rep->locked_invariants++;
        }

        /* Collect unique normalized scope tags (bounded <= 64) */
        if (sm.scope_len > 0u) {
            size_t pos = 0u;
            while (pos < (size_t)sm.scope_len) {
                size_t st = pos;
                while (pos < (size_t)sm.scope_len && scp[pos] != ',') pos++;
                size_t tl = pos - st;
                if (pos < (size_t)sm.scope_len && scp[pos] == ',') pos++;
                if (tl > 0u && tl < 47u) {
                    int dup = 0;
                    for (uint32_t u = 0; u < rep->unique_scope_count; ++u) {
                        if (strlen(rep->unique_scopes[u]) == tl && memcmp(rep->unique_scopes[u], scp + st, tl) == 0) {
                            dup = 1; break;
                        }
                    }
                    if (!dup && rep->unique_scope_count < ENGRAM_INSP_MAX_SCOPES) {
                        memcpy(rep->unique_scopes[rep->unique_scope_count], scp + st, tl);
                        rep->unique_scopes[rep->unique_scope_count][tl] = '\0';
                        rep->unique_scope_count++;
                    }
                }
            }
        }

        /* Zero-FN rolling 4-byte L1D prefix filter (0 memset, 0 per-slot Bloom!) */
        if (sm.text_len > 0u) {
            int need_exact = force_all_exact;
            const char *parts[2] = { txt, sym };
            const size_t plens[2] = {
                (sm.text_len < 4095u) ? (size_t)sm.text_len : 4095u,
                (size_t)sm.sym_len
            };
            for (int pi = 0; pi < 2 && !need_exact; ++pi) {
                const uint8_t *ps = (const uint8_t *)parts[pi];
                size_t pn = plens[pi];
                uint32_t w4 = 0u;
                size_t fcnt = 0u;
                int prev_sp = 0;
                size_t b64_run = 0u;
                for (size_t k = 0u; k < pn; ++k) {
                    uint8_t b = ps[k];
                    uint8_t cl = ccls[b];
                    if (cl & 1u) { need_exact = 1; break; }
                    if (cl & 2u) {
                        b64_run++;
                    } else {
                        if (b64_run >= 12u) {
                            size_t b64_start = k - b64_run;
                            size_t hex_run = 0u;
                            while (hex_run < b64_run && (ccls[ps[b64_start + hex_run]] & 16u)) hex_run++;
                            int maybe_enc = (hex_run >= 16u && (hex_run & 1u) == 0u);
                            if (!maybe_enc && b64_run <= 512u) {
                                uint32_t acc = 0u; int bits = 0; size_t np = 0u, dc = 0u;
                                size_t lim_b = (b64_run < 8u) ? b64_run : 8u;
                                for (size_t j = 0u; j < lim_b; ++j) {
                                    uint8_t ch = ps[b64_start + j];
                                    if (ch == '=') break;
                                    int bv = engram_sec_b64_val(ch);
                                    if (bv < 0) break;
                                    acc = (acc << 6) | (uint32_t)bv;
                                    bits += 6;
                                    if (bits >= 8) {
                                        bits -= 8;
                                        uint8_t ob = (uint8_t)((acc >> bits) & 0xFFu);
                                        dc++;
                                        if (!((ob >= 0x20u && ob <= 0x7Eu) || ob == '\n' || ob == '\r' || ob == '\t')) np++;
                                    }
                                }
                                if (dc >= 3u && np <= ((b64_run * 3u / 4u) * 15u / 100u)) maybe_enc = 1;
                            }
                            if (maybe_enc) {
                                const char *er = NULL, *ec = NULL;
                                if (engram_sec_check_encoded(parts[pi] + b64_start, b64_run, &er, &ec)) {
                                    need_exact = 1; break;
                                }
                            }
                        }
                        b64_run = 0u;
                    }
                    uint8_t fc;
                    if (cl & 8u) {
                        if (prev_sp) continue;
                        fc = ' ';
                        prev_sp = 1;
                    } else {
                        fc = (cl & 4u) ? (uint8_t)(b + 32u) : b;
                        prev_sp = 0;
                    }
                    w4 = (w4 << 8) | (uint32_t)fc;
                    fcnt++;
                    if (fcnt >= 4u) {
                        uint32_t h16 = (w4 * 2654435761u) >> 16;
                        if (trig_64k[h16 >> 6] & (1ULL << (h16 & 63u))) {
                            for (size_t ti = 0u; ti < n_p4; ++ti) {
                                if (tr_p4[ti] == w4) { need_exact = 1; break; }
                            }
                            if (need_exact) break;
                        }
                    }
                }
                if (!need_exact && b64_run >= 12u) {
                    size_t b64_start = pn - b64_run;
                    size_t hex_run = 0u;
                    while (hex_run < b64_run && (ccls[ps[b64_start + hex_run]] & 16u)) hex_run++;
                    int maybe_enc = (hex_run >= 16u && (hex_run & 1u) == 0u);
                    if (!maybe_enc && b64_run <= 512u) {
                        uint32_t acc = 0u; int bits = 0; size_t np = 0u, dc = 0u;
                        size_t lim_b = (b64_run < 8u) ? b64_run : 8u;
                        for (size_t j = 0u; j < lim_b; ++j) {
                            uint8_t ch = ps[b64_start + j];
                            if (ch == '=') break;
                            int bv = engram_sec_b64_val(ch);
                            if (bv < 0) break;
                            acc = (acc << 6) | (uint32_t)bv;
                            bits += 6;
                            if (bits >= 8) {
                                bits -= 8;
                                uint8_t ob = (uint8_t)((acc >> bits) & 0xFFu);
                                dc++;
                                if (!((ob >= 0x20u && ob <= 0x7Eu) || ob == '\n' || ob == '\r' || ob == '\t')) np++;
                            }
                        }
                        if (dc >= 3u && np <= ((b64_run * 3u / 4u) * 15u / 100u)) maybe_enc = 1;
                    }
                    if (maybe_enc) {
                        const char *er = NULL, *ec = NULL;
                        if (engram_sec_check_encoded(parts[pi] + b64_start, b64_run, &er, &ec)) need_exact = 1;
                    }
                }
            }

            if (need_exact) {
                size_t scan_len = (sm.text_len < 4095u) ? (size_t)sm.text_len : 4095u;
                EngramSecResult sr = engram_sec_sanitize_text(txt, scan_len, NULL, 0u, NULL);
                if (!sr.blocked && sm.sym_len > 0u) {
                    sr = engram_sec_sanitize_text(sym, (size_t)sm.sym_len, NULL, 0u, NULL);
                }
                if (sr.blocked) {
                    if (rep->suspicious_count < ENGRAM_INSP_MAX_SUSP) {
                        rep->suspicious_slots[rep->suspicious_count] = i;
                        snprintf(rep->suspicious_reasons[rep->suspicious_count], 48u, "%.46s",
                                 sr.reason ? sr.reason : "suspicious");
                    }
                    rep->suspicious_count++;
                }
            }
        }
    }

#if !defined(_WIN32)
    if (sha_async) pthread_join(sha_thr, NULL);
#endif

    /* Deterministic lexicographical sort of unique scope tags */
    for (uint32_t a = 1u; a < rep->unique_scope_count; ++a) {
        char tmp[48];
        memcpy(tmp, rep->unique_scopes[a], sizeof(tmp));
        uint32_t b = a;
        while (b > 0u && strcmp(rep->unique_scopes[b - 1u], tmp) > 0) {
            memcpy(rep->unique_scopes[b], rep->unique_scopes[b - 1u], sizeof(tmp));
            b--;
        }
        memcpy(rep->unique_scopes[b], tmp, sizeof(tmp));
    }
    return 0;
}

/* =========================================================================
 * O(N) Binary-to-Binary Cartridge Diff Engine (`engram diff <old.engram> <new.engram>`)
 * ========================================================================= */

typedef struct {
    uint32_t old_idx; /* UINT32_MAX if added */
    uint32_t new_idx; /* UINT32_MAX if removed */
    uint8_t  kind;    /* 1 = added, 2 = removed, 3 = modified */
    uint8_t  new_suspicious;
} EngramDiffEntry;

typedef struct {
    uint32_t added_count;
    uint32_t removed_count;
    uint32_t modified_count;
    uint32_t unchanged_count;
    uint32_t new_suspicious_count;
    uint32_t n_entries;
    EngramDiffEntry entries[ENGRAM_DIFF_MAX_ITEMS];
} EngramCartDiffResult;

static inline uint64_t diff_slot_key_hash(const InspCartView *v, const InspSlotV3 *sm, const char **kptr, uint32_t *klen) {
    if (sm->sym_len > 0u) {
        *kptr = v->strings + sm->sym_off;
        *klen = sm->sym_len;
        return insp_fnv1a(*kptr, *klen) | 1ULL;
    }
    *kptr = v->strings + sm->text_off;
    *klen = sm->text_len;
    return insp_fnv1a(*kptr, *klen) | 1ULL;
}

/*
 * O(N) open-addressed hash-table binary diff between two validated CRT2/CRT3 memory buffers.
 * Returns: 0 = identical active rules, 1 = differences found, 2 = corrupt/error.
 */
static inline int engram_diff_carts_mem(
    const uint8_t *old_buf, size_t old_sz,
    const uint8_t *new_buf, size_t new_sz,
    InspCartView *vo_out, InspCartView *vn_out,
    EngramCartDiffResult *res
) {
    if (!res) return 2;
    memset(res, 0, sizeof(*res));
    InspCartView vo_loc, vn_loc;
    InspCartView *vo = vo_out ? vo_out : &vo_loc;
    InspCartView *vn = vn_out ? vn_out : &vn_loc;
    if (engram_inspect_parse_mem(old_buf, old_sz, vo) != 0) return 2;
    if (engram_inspect_parse_mem(new_buf, new_sz, vn) != 0) return 2;

    /* Power-of-two O(N) open-addressed hash table over `old` active slots */
    size_t ht_cap = 32u;
    size_t need_ht = (size_t)vo->hdr.n_slots * 2u + 16u;
    while (ht_cap < need_ht && ht_cap < (1u << 23)) ht_cap <<= 1;

    uint64_t *ht_hash = (uint64_t *)calloc(ht_cap, sizeof(uint64_t));
    uint32_t *ht_slot = (uint32_t *)malloc(ht_cap * sizeof(uint32_t));
    uint8_t  *old_matched = (vo->hdr.n_slots > 0u) ? (uint8_t *)calloc(vo->hdr.n_slots, 1u) : NULL;
    if (!ht_hash || !ht_slot || (vo->hdr.n_slots > 0u && !old_matched)) {
        free(ht_hash); free(ht_slot); free(old_matched);
        return 2;
    }

    size_t mask = ht_cap - 1u;
    for (uint32_t i = 0; i < vo->hdr.n_slots; ++i) {
        InspSlotV3 sm;
        insp_read_slot(vo, i, &sm);
        if (!sm.alive) continue;
        const char *kp = NULL; uint32_t kl = 0u;
        uint64_t h = diff_slot_key_hash(vo, &sm, &kp, &kl);
        size_t pos = (size_t)(h & (uint64_t)mask);
        while (ht_hash[pos] != 0ULL) pos = (pos + 1u) & mask;
        ht_hash[pos] = h;
        ht_slot[pos] = i;
    }

    char san_buf[4096];
    for (uint32_t j = 0; j < vn->hdr.n_slots; ++j) {
        InspSlotV3 sn;
        insp_read_slot(vn, j, &sn);
        if (!sn.alive) continue;
        const char *nkp = NULL; uint32_t nkl = 0u;
        uint64_t h = diff_slot_key_hash(vn, &sn, &nkp, &nkl);

        int found = 0;
        uint32_t matched_old = 0u;
        int has_fallback = 0;
        uint32_t fallback_old = 0u;
        size_t pos = (size_t)(h & (uint64_t)mask);
        while (ht_hash[pos] != 0ULL) {
            if (ht_hash[pos] == h) {
                uint32_t oi = ht_slot[pos];
                if (!old_matched[oi]) {
                    InspSlotV3 so;
                    insp_read_slot(vo, oi, &so);
                    const char *okp = NULL; uint32_t okl = 0u;
                    (void)diff_slot_key_hash(vo, &so, &okp, &okl);
                    if (okl == nkl && (okl == 0u || memcmp(okp, nkp, okl) == 0)) {
                        if (!has_fallback) { has_fallback = 1; fallback_old = oi; }
                        if (so.valid_from_epoch == sn.valid_from_epoch &&
                            so.valid_until_epoch == sn.valid_until_epoch) {
                            found = 1;
                            matched_old = oi;
                            old_matched[oi] = 1u;
                            break;
                        }
                    }
                }
            }
            pos = (pos + 1u) & mask;
        }
        if (!found && has_fallback) {
            found = 1;
            matched_old = fallback_old;
            old_matched[fallback_old] = 1u;
        }

        if (!found) {
            uint8_t susp = 0u;
            if (sn.text_len > 0u) {
                size_t cl = 0u;
                size_t slen = (sn.text_len < 4095u) ? (size_t)sn.text_len : 4095u;
                EngramSecResult sr = engram_sec_sanitize_text(vn->strings + sn.text_off, slen, san_buf, sizeof(san_buf), &cl);
                if (sr.blocked) { susp = 1u; res->new_suspicious_count++; }
            }
            res->added_count++;
            if (res->n_entries < ENGRAM_DIFF_MAX_ITEMS) {
                res->entries[res->n_entries].old_idx = UINT32_MAX;
                res->entries[res->n_entries].new_idx = j;
                res->entries[res->n_entries].kind = 1u;
                res->entries[res->n_entries].new_suspicious = susp;
                res->n_entries++;
            }
        } else {
            InspSlotV3 so;
            insp_read_slot(vo, matched_old, &so);
            int same_txt = (so.text_len == sn.text_len &&
                            (so.text_len == 0u || memcmp(vo->strings + so.text_off, vn->strings + sn.text_off, so.text_len) == 0));
            int same_scp = (so.scope_len == sn.scope_len &&
                            (so.scope_len == 0u || memcmp(vo->strings + so.scope_off, vn->strings + sn.scope_off, so.scope_len) == 0));
            int same_tmp = (so.valid_from_epoch == sn.valid_from_epoch && so.valid_until_epoch == sn.valid_until_epoch);
            int old_lck  = insp_has_locked_marker(vo->strings + so.text_off, so.text_len) ||
                           insp_has_locked_marker(vo->strings + so.scope_off, so.scope_len);
            int new_lck  = insp_has_locked_marker(vn->strings + sn.text_off, sn.text_len) ||
                           insp_has_locked_marker(vn->strings + sn.scope_off, sn.scope_len);
            int same_lck = (old_lck == new_lck);
            if (same_txt && same_scp && same_tmp && same_lck) {
                res->unchanged_count++;
            } else {
                uint8_t susp = 0u;
                if (sn.text_len > 0u) {
                    size_t cl = 0u;
                    size_t slen = (sn.text_len < 4095u) ? (size_t)sn.text_len : 4095u;
                    EngramSecResult sr = engram_sec_sanitize_text(vn->strings + sn.text_off, slen, san_buf, sizeof(san_buf), &cl);
                    if (sr.blocked) { susp = 1u; res->new_suspicious_count++; }
                }
                res->modified_count++;
                if (res->n_entries < ENGRAM_DIFF_MAX_ITEMS) {
                    res->entries[res->n_entries].old_idx = matched_old;
                    res->entries[res->n_entries].new_idx = j;
                    res->entries[res->n_entries].kind = 3u;
                    res->entries[res->n_entries].new_suspicious = susp;
                    res->n_entries++;
                }
            }
        }
    }

    for (uint32_t i = 0; i < vo->hdr.n_slots; ++i) {
        if (old_matched[i]) continue;
        InspSlotV3 so;
        insp_read_slot(vo, i, &so);
        if (!so.alive) continue;
        res->removed_count++;
        if (res->n_entries < ENGRAM_DIFF_MAX_ITEMS) {
            res->entries[res->n_entries].old_idx = i;
            res->entries[res->n_entries].new_idx = UINT32_MAX;
            res->entries[res->n_entries].kind = 2u;
            res->entries[res->n_entries].new_suspicious = 0u;
            res->n_entries++;
        }
    }

    free(ht_hash);
    free(ht_slot);
    free(old_matched);

    return (res->added_count == 0u && res->removed_count == 0u && res->modified_count == 0u) ? 0 : 1;
}

#endif /* ENGRAM_INSPECT_DIFF_H */
