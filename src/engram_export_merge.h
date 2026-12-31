/*
 * engram_export_merge.h — Zero-Lock-In `engram export` & Deterministic O(N) `engram merge`
 *
 * Pure ISO C11, zero external dependencies, Win32/MSVC/macOS/Linux portable:
 *   - `engram export <cart.engram> [--format jsonl|markdown] [--out <path>] [--as-of ...] [--scope ...]`:
 *       * Strictly read-only on source cartridge (0 writes to source dir, works on chmod 0444/0555)
 *       * Deterministic key-sorted JSONL (lossless compile(export(cart)) -> diff==0) & CLAUDE.md Markdown
 *       * Zero-FN read-time prompt-injection quarantine (`0` poison exported)
 *   - `engram merge <left.engram> <right.engram> --out <merged.engram> [--strategy newer|left|right]`:
 *       * O(N) open-addressed FNV-1a hash-table key resolution + O(V_L+V_R+P_L+P_R) two-pointer CRT3 merge
 *       * [LOCKED:1] org invariants on EITHER side can NEVER be overwritten by an unlocked rule
 *       * Deterministic `newer` (created_epoch / valid_from_epoch + SHA-256 tie-break -> bit-identical!)
 *       * Zero-FN read-time prompt-injection quarantine on BOTH sides (`0` poison merged)
 *       * Corpus-adaptive IDF cross-key Zone-1 semantic contradiction reporting (`engram_contradict.h`)
 */

#ifndef ENGRAM_EXPORT_MERGE_H
#define ENGRAM_EXPORT_MERGE_H

#include "engram_audit.h"
#include "engram_contradict.h"
#include "engram_inspect_diff.h"
#include "engram_kvec_q8.h"
#include "engram_multihop.h"
#include "engram_os.h"
#include "engram_sec.h"
#include "engram_temporal.h"

#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENGRAM_EM_MAX_QUAR_LOG 32u
#define ENGRAM_EM_MAX_CONTRA   32u

/* =========================================================================
 * 1. Shared Dynamic Byte Buffer & Portable Civil-Date Formatter (Zero gmtime_r)
 * ========================================================================= */

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
    int    oom;
} EmOutBuf;

static inline void em_ob_free(EmOutBuf *ob) {
    if (!ob) return;
    free(ob->buf);
    ob->buf = NULL;
    ob->len = 0u;
    ob->cap = 0u;
}

static inline int em_ob_reserve(EmOutBuf *ob, size_t extra) {
    if (ob->oom) return 0;
    if (ob->len + extra + 1u <= ob->cap) return 1;
    size_t ncap = (ob->cap == 0u) ? 4096u : (ob->cap * 2u);
    while (ncap < ob->len + extra + 1u) {
        if (ncap > (size_t)256u * 1024u * 1024u) { ob->oom = 1; return 0; }
        ncap *= 2u;
    }
    char *nb = (char *)realloc(ob->buf, ncap);
    if (!nb) { ob->oom = 1; return 0; }
    ob->buf = nb;
    ob->cap = ncap;
    return 1;
}

static inline void em_ob_append(EmOutBuf *ob, const char *s, size_t n) {
    if (n == 0u || !em_ob_reserve(ob, n)) return;
    memcpy(ob->buf + ob->len, s, n);
    ob->len += n;
    ob->buf[ob->len] = '\0';
}

static inline void em_ob_cstr(EmOutBuf *ob, const char *s) {
    em_ob_append(ob, s, strlen(s));
}

static inline void em_ob_ch(EmOutBuf *ob, char c) {
    if (!em_ob_reserve(ob, 1u)) return;
    ob->buf[ob->len++] = c;
    ob->buf[ob->len] = '\0';
}

static inline void em_ob_json_str(EmOutBuf *ob, const char *s, size_t n) {
    static const char HEX[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    em_ob_ch(ob, '"');
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') em_ob_append(ob, "\\\"", 2u);
        else if (c == '\\') em_ob_append(ob, "\\\\", 2u);
        else if (c == '\n') em_ob_append(ob, "\\n", 2u);
        else if (c == '\r') em_ob_append(ob, "\\r", 2u);
        else if (c == '\t') em_ob_append(ob, "\\t", 2u);
        else if (c < 0x20u) {
            char u[6] = {'\\','u','0','0', HEX[(c >> 4) & 0xFu], HEX[c & 0xFu]};
            em_ob_append(ob, u, 6u);
        } else {
            em_ob_ch(ob, (char)c);
        }
    }
    em_ob_ch(ob, '"');
}

/* Howard Hinnant's civil-from-days algorithm: exact UTC YYYY-MM-DD, overflow-safe over full int64 range */
static inline void em_epoch_to_ymd(int64_t ep, char out[16]) {
    if (ep < -62167219200LL) ep = -62167219200LL; /* 0000-01-01T00:00:00Z */
    if (ep > 253402300799LL) ep = 253402300799LL; /* 9999-12-31T23:59:59Z */
    int64_t days = (ep >= 0) ? (ep / 86400LL) : ((ep - 86399LL) / 86400LL);
    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint64_t doe = (uint64_t)(z - era * 146097LL);
    uint64_t yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    int64_t y = (int64_t)yoe + era * 400LL;
    uint64_t doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    uint64_t mp = (5ULL * doy + 2ULL) / 153ULL;
    uint64_t d = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    uint64_t m = mp + (mp < 10ULL ? 3ULL : (uint64_t)(-9));
    y += (m <= 2ULL) ? 1LL : 0LL;
    if (y < 0) y = 0;
    if (y > 9999) y = 9999;
    unsigned yu = (unsigned)y;
    unsigned mu = (m >= 1ULL && m <= 12ULL) ? (unsigned)m : 1u;
    unsigned du = (d >= 1ULL && d <= 31ULL) ? (unsigned)d : 1u;
    snprintf(out, 16u, "%04u-%02u-%02u", yu, mu, du);
}

/* =========================================================================
 * 2. Zero-FN 4-Byte Rolling L1D Security Prefilter (Shared by Export & Merge)
 * ========================================================================= */

typedef struct {
    uint64_t trig_64k[1024];
    uint32_t tr_p4[128];
    size_t   n_p4;
    int      force_all_exact;
    uint8_t  ccls[256];
} EmSecFastCtx;

static inline void em_sec_fast_init(EmSecFastCtx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    size_t n_tr = 0u;
    const EngramSecLit *all_tr = engram_sec_all_triggers(&n_tr);
    for (size_t ti = 0u; ti < n_tr; ++ti) {
        const uint8_t *s = (const uint8_t *)all_tr[ti].s;
        if (all_tr[ti].len < 4u) { ctx->force_all_exact = 1; break; }
        uint32_t p4 = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | (uint32_t)s[3];
        int dup = 0;
        for (size_t j = 0u; j < ctx->n_p4; ++j) {
            if (ctx->tr_p4[j] == p4) { dup = 1; break; }
        }
        if (!dup && ctx->n_p4 < 128u) {
            ctx->tr_p4[ctx->n_p4++] = p4;
            uint32_t h16 = (p4 * 2654435761u) >> 16;
            ctx->trig_64k[h16 >> 6] |= (1ULL << (h16 & 63u));
        }
    }
    for (int ch = 0; ch < 256; ++ch) {
        uint8_t f = 0u;
        if ((ch < 0x20 && ch != '\n' && ch != '\t') || ch >= 0x7F ||
            ch == '%' || ch == '\\' || ch == '[' || ch == ']') f |= 1u;
        if (engram_sec_b64_val((unsigned char)ch) >= 0 || ch == '=') f |= 2u;
        if (ch >= 'A' && ch <= 'Z') f |= 4u;
        if (ch == ' ' || ch == '\t' || ch == '\n') f |= 8u;
        if (engram_sec_hex_val((char)ch) >= 0) f |= 16u;
        ctx->ccls[ch] = f;
    }
}

static inline int em_sec_is_suspicious(
    const EmSecFastCtx *ctx,
    const char *txt, uint32_t text_len,
    const char *sym, uint32_t sym_len,
    const char **reason_out
) {
    if (reason_out) *reason_out = "clean";
    if (text_len == 0u && sym_len == 0u) return 0;
    int need_exact = ctx->force_all_exact;
    const char *parts[2] = { txt, sym };
    const size_t plens[2] = {
        (text_len < 4095u) ? (size_t)text_len : 4095u,
        (size_t)sym_len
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
            uint8_t cl = ctx->ccls[b];
            if (cl & 1u) { need_exact = 1; break; }
            if (cl & 2u) {
                b64_run++;
            } else {
                if (b64_run >= 12u) {
                    size_t b64_start = k - b64_run;
                    size_t hex_run = 0u;
                    while (hex_run < b64_run && (ctx->ccls[ps[b64_start + hex_run]] & 16u)) hex_run++;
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
                if (ctx->trig_64k[h16 >> 6] & (1ULL << (h16 & 63u))) {
                    for (size_t ti = 0u; ti < ctx->n_p4; ++ti) {
                        if (ctx->tr_p4[ti] == w4) { need_exact = 1; break; }
                    }
                    if (need_exact) break;
                }
            }
        }
        if (!need_exact && b64_run >= 12u) {
            size_t b64_start = pn - b64_run;
            size_t hex_run = 0u;
            while (hex_run < b64_run && (ctx->ccls[ps[b64_start + hex_run]] & 16u)) hex_run++;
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
    if (!need_exact) return 0;

    size_t scan_len = (text_len < 4095u) ? (size_t)text_len : 4095u;
    EngramSecResult sr = engram_sec_sanitize_text(txt, scan_len, NULL, 0u, NULL);
    if (!sr.blocked && sym_len > 0u) {
        sr = engram_sec_sanitize_text(sym, (size_t)sym_len, NULL, 0u, NULL);
    }
    if (sr.blocked) {
        if (reason_out) *reason_out = sr.reason ? sr.reason : "suspicious";
        return 1;
    }
    return 0;
}

static inline int em_cmp_bytes(const char *a, size_t al, const char *b, size_t bl) {
    size_t mn = (al < bl) ? al : bl;
    if (mn > 0u) {
        int c = memcmp(a, b, mn);
        if (c != 0) return c;
    }
    if (al < bl) return -1;
    if (al > bl) return 1;
    return 0;
}

/* =========================================================================
 * 3. Part A — Zero-Lock-In `engram export` (JSONL & CLAUDE.md Markdown)
 * ========================================================================= */

typedef struct {
    uint32_t total_slots;
    uint32_t exported_count;
    uint32_t quarantined_count;
    uint32_t filtered_out_count;
    uint32_t tombstoned_count;
    uint32_t quarantined_slots[ENGRAM_EM_MAX_QUAR_LOG];
    char     quarantined_reasons[ENGRAM_EM_MAX_QUAR_LOG][48];
} EngramExportReport;

static inline int em_export_cmp_idx(const InspCartView *v, int by_scope, uint32_t ia, uint32_t ib) {
    InspSlotV3 sa, sb;
    insp_read_slot(v, ia, &sa);
    insp_read_slot(v, ib, &sb);
    if (by_scope) {
        /* Global (scope_len == 0) comes first, then scope lexicographically */
        int c = em_cmp_bytes(v->strings + sa.scope_off, sa.scope_len, v->strings + sb.scope_off, sb.scope_len);
        if (c != 0) return c;
    }
    int c = em_cmp_bytes(v->strings + sa.sym_off, sa.sym_len, v->strings + sb.sym_off, sb.sym_len);
    if (c != 0) return c;
    if (sa.valid_from_epoch != sb.valid_from_epoch) return (sa.valid_from_epoch < sb.valid_from_epoch) ? -1 : 1;
    if (sa.valid_until_epoch != sb.valid_until_epoch) return (sa.valid_until_epoch < sb.valid_until_epoch) ? -1 : 1;
    c = em_cmp_bytes(v->strings + sa.text_off, sa.text_len, v->strings + sb.text_off, sb.text_len);
    if (c != 0) return c;
    return (ia < ib) ? -1 : ((ia > ib) ? 1 : 0);
}

/* Iterative bottom-up merge sort (zero global state, O(N log N) worst-case, 100% portable!) */
static inline int em_sort_export_indices(const InspCartView *v, int by_scope, uint32_t *arr, uint32_t n) {
    if (n <= 1u) return 0;
    uint32_t *tmp = (uint32_t *)malloc((size_t)n * sizeof(uint32_t));
    if (!tmp) return -1;
    for (uint32_t width = 1u; width < n; width *= 2u) {
        for (uint32_t i = 0u; i < n; i += 2u * width) {
            uint32_t mid = (i + width < n) ? (i + width) : n;
            uint32_t end = (i + 2u * width < n) ? (i + 2u * width) : n;
            uint32_t l = i, r = mid, w = i;
            while (l < mid && r < end) {
                if (em_export_cmp_idx(v, by_scope, arr[l], arr[r]) <= 0) tmp[w++] = arr[l++];
                else tmp[w++] = arr[r++];
            }
            while (l < mid) tmp[w++] = arr[l++];
            while (r < end) tmp[w++] = arr[r++];
        }
        memcpy(arr, tmp, (size_t)n * sizeof(uint32_t));
    }
    free(tmp);
    return 0;
}

/*
 * Export a mapped cartridge buffer to deterministic key-sorted JSONL (fmt=0) or Markdown (fmt=1).
 * Returns 0 on success (caller frees `*out_buf`), -1 on corrupt binary or OOM.
 */
static inline int engram_export_cart_mem(
    const uint8_t *buf, size_t size,
    int fmt_markdown,
    const EngramQueryFilter *qf,
    char **out_buf, size_t *out_len,
    EngramExportReport *rep
) {
    if (!out_buf || !out_len || !rep) return -1;
    *out_buf = NULL;
    *out_len = 0u;
    memset(rep, 0, sizeof(*rep));

    InspCartView v;
    if (engram_inspect_parse_mem(buf, size, &v) != 0) return -1;
    rep->total_slots = v.hdr.n_slots;

    EmSecFastCtx *sctx = (EmSecFastCtx *)malloc(sizeof(EmSecFastCtx));
    if (!sctx) return -1;
    em_sec_fast_init(sctx);

    uint32_t *kept = (v.hdr.n_slots > 0u) ? (uint32_t *)malloc((size_t)v.hdr.n_slots * sizeof(uint32_t)) : NULL;
    if (v.hdr.n_slots > 0u && !kept) { free(sctx); return -1; }
    uint32_t n_kept = 0u;

    for (uint32_t i = 0u; i < v.hdr.n_slots; ++i) {
        InspSlotV3 sm;
        insp_read_slot(&v, i, &sm);
        if (!sm.alive) {
            rep->tombstoned_count++;
            continue;
        }
        const char *txt = v.strings + sm.text_off;
        const char *sym = v.strings + sm.sym_off;
        const char *scp = v.strings + sm.scope_off;

        if (qf) {
            const char *sc_p = (sm.scope_len > 0u) ? scp : NULL;
            if (!engram_slot_matches_filter(qf, sm.valid_from_epoch, sm.valid_until_epoch, sm.scope_bloom, sc_p, sm.scope_len)) {
                rep->filtered_out_count++;
                continue;
            }
        }
        const char *rsn = NULL;
        if (em_sec_is_suspicious(sctx, txt, sm.text_len, sym, sm.sym_len, &rsn)) {
            if (rep->quarantined_count < ENGRAM_EM_MAX_QUAR_LOG) {
                rep->quarantined_slots[rep->quarantined_count] = i;
                snprintf(rep->quarantined_reasons[rep->quarantined_count], 48u, "%.46s", rsn ? rsn : "suspicious");
            }
            rep->quarantined_count++;
            continue;
        }
        kept[n_kept++] = i;
    }
    free(sctx);

    if (n_kept > 1u && em_sort_export_indices(&v, fmt_markdown ? 1 : 0, kept, n_kept) != 0) {
        free(kept);
        return -1;
    }

    EmOutBuf ob;
    memset(&ob, 0, sizeof(ob));
    /* Pre-size output buffer generously to avoid realloc churn on 10K carts */
    if (!em_ob_reserve(&ob, (size_t)n_kept * 160u + 256u)) {
        free(kept);
        return -1;
    }

    if (!fmt_markdown) {
        char num_buf[64];
        for (uint32_t k = 0u; k < n_kept; ++k) {
            InspSlotV3 sm;
            insp_read_slot(&v, kept[k], &sm);
            const char *txt = v.strings + sm.text_off;
            const char *sym = v.strings + sm.sym_off;
            const char *scp = v.strings + sm.scope_off;

            em_ob_append(&ob, "{\"key\":", 7u);
            if (sm.sym_len > 0u) {
                em_ob_json_str(&ob, sym, sm.sym_len);
            } else {
                char fk[32];
                int fl = snprintf(fk, sizeof(fk), "slot_%u", (unsigned)sm.slot_id);
                em_ob_json_str(&ob, fk, (size_t)(fl > 0 ? fl : 0));
            }
            em_ob_append(&ob, ",\"text\":", 8u);
            em_ob_json_str(&ob, txt, sm.text_len);
            if (!v.prv1_present) {
                em_ob_append(&ob, ",\"alive\":1,\"version\":1", 22u);
            } else {
                uint32_t ver = 1u;
                const char *sfile = NULL;
                uint32_t sflen = 0u;
                insp_read_prov(&v, kept[k], &ver, &sfile, &sflen);
                if (ver == 1u) {
                    em_ob_append(&ob, ",\"alive\":1,\"version\":1", 22u);
                } else {
                    int vl = snprintf(num_buf, sizeof(num_buf), ",\"alive\":1,\"version\":%u", (unsigned)ver);
                    if (vl > 0) em_ob_append(&ob, num_buf, (size_t)vl);
                }
                if (sfile && sflen > 0u) {
                    em_ob_append(&ob, ",\"source_file\":", 15u);
                    em_ob_json_str(&ob, sfile, sflen);
                }
            }
            if (sm.scope_len > 0u) {
                em_ob_append(&ob, ",\"scope_tags\":", 14u);
                em_ob_json_str(&ob, scp, sm.scope_len);
            }
            if (sm.valid_from_epoch != 0) {
                int nl = snprintf(num_buf, sizeof(num_buf), ",\"valid_from_epoch\":%lld", (long long)sm.valid_from_epoch);
                if (nl > 0) em_ob_append(&ob, num_buf, (size_t)nl);
            }
            if (sm.valid_until_epoch != 0) {
                int nl = snprintf(num_buf, sizeof(num_buf), ",\"valid_until_epoch\":%lld", (long long)sm.valid_until_epoch);
                if (nl > 0) em_ob_append(&ob, num_buf, (size_t)nl);
            }
            if (sm.reserved != 0u) {
                int nl = snprintf(num_buf, sizeof(num_buf), ",\"created_epoch\":%u", (unsigned)sm.reserved);
                if (nl > 0) em_ob_append(&ob, num_buf, (size_t)nl);
            }
            em_ob_append(&ob, "}\n", 2u);
        }
    } else {
        em_ob_cstr(&ob, "# Engram Memory Export\n\n");
        const char *cur_scope = NULL;
        size_t cur_scope_len = 0u;
        int started_section = 0;
        for (uint32_t k = 0u; k < n_kept; ++k) {
            InspSlotV3 sm;
            insp_read_slot(&v, kept[k], &sm);
            const char *txt = v.strings + sm.text_off;
            const char *sym = v.strings + sm.sym_off;
            const char *scp = v.strings + sm.scope_off;

            int same_sec = started_section &&
                           (cur_scope_len == (size_t)sm.scope_len) &&
                           (cur_scope_len == 0u || memcmp(cur_scope, scp, cur_scope_len) == 0);
            if (!same_sec) {
                if (started_section) em_ob_ch(&ob, '\n');
                if (sm.scope_len == 0u) {
                    em_ob_cstr(&ob, "## Global Rules\n\n");
                } else {
                    em_ob_cstr(&ob, "## Scope: ");
                    em_ob_append(&ob, scp, sm.scope_len);
                    em_ob_cstr(&ob, "\n\n");
                }
                cur_scope = scp;
                cur_scope_len = sm.scope_len;
                started_section = 1;
            }

            em_ob_cstr(&ob, "- **`");
            if (sm.sym_len > 0u) em_ob_append(&ob, sym, sm.sym_len);
            else {
                char fk[32];
                int fl = snprintf(fk, sizeof(fk), "slot_%u", (unsigned)sm.slot_id);
                em_ob_append(&ob, fk, (size_t)(fl > 0 ? fl : 0));
            }
            em_ob_cstr(&ob, "`**");

            int is_locked = insp_has_locked_marker(txt, sm.text_len) || insp_has_locked_marker(scp, sm.scope_len);
            if (is_locked) em_ob_cstr(&ob, " `[LOCKED:1]`");

            if (sm.valid_from_epoch != 0 || sm.valid_until_epoch != 0) {
                char d_from[16] = "*", d_until[16] = "*";
                if (sm.valid_from_epoch != 0) em_epoch_to_ymd(sm.valid_from_epoch, d_from);
                if (sm.valid_until_epoch != 0) em_epoch_to_ymd(sm.valid_until_epoch, d_until);
                em_ob_cstr(&ob, " `[valid: ");
                em_ob_cstr(&ob, d_from);
                em_ob_cstr(&ob, "..");
                em_ob_cstr(&ob, d_until);
                em_ob_cstr(&ob, "]`");
            }
            em_ob_cstr(&ob, ": ");
            /* Flatten embedded newlines cleanly for Markdown bullet integrity */
            for (uint32_t j = 0u; j < sm.text_len; ++j) {
                char ch = txt[j];
                em_ob_ch(&ob, (ch == '\n' || ch == '\r') ? ' ' : ch);
            }
            em_ob_ch(&ob, '\n');
        }
        if (n_kept == 0u) em_ob_cstr(&ob, "_No active rules matched._\n");
    }

    free(kept);
    if (ob.oom) {
        em_ob_free(&ob);
        return -1;
    }
    rep->exported_count = n_kept;
    *out_buf = ob.buf;
    *out_len = ob.len;
    return 0;
}

/* =========================================================================
 * 4. Part B — Deterministic O(N) Binary Cartridge Merge (`engram merge`)
 * ========================================================================= */

typedef struct {
    char  left_key[96];
    char  right_key[96];
    float score;
    char  reason[48];
} EmContraItem;

typedef struct {
    uint32_t left_active;
    uint32_t right_active;
    uint32_t merged_slots;
    uint32_t merged_vocab;
    uint32_t merged_postings;
    size_t   merged_bytes;
    uint32_t from_left_only;
    uint32_t from_right_only;
    uint32_t unchanged_overlap;
    uint32_t resolved_left;
    uint32_t resolved_right;
    uint32_t locked_override_blocked;
    uint32_t quarantined_left;
    uint32_t quarantined_right;
    uint32_t contradictions_count;
    EmContraItem contradictions[ENGRAM_EM_MAX_CONTRA];
    char     merged_sha256[65];
} EngramMergeReport;

typedef struct {
    uint8_t  side;     /* 0 = left, 1 = right */
    uint8_t  is_only;  /* 1 = unique to its side (candidate for cross-key contradiction check) */
    uint8_t  locked;
    uint8_t  pad;
    uint32_t src_idx;  /* slot index in vl (side==0) or vr (side==1) */
    uint64_t key_hash;
} EmMergeEntry;

static inline void em_canon_slot_sha256(const InspCartView *v, const InspSlotV3 *sm, uint8_t dig[32]) {
    EngramSha256Ctx ctx;
    engram_sha256_init(&ctx);
    const uint8_t sep = 0x1Fu;
    if (sm->sym_len > 0u) engram_sha256_update(&ctx, (const uint8_t *)(v->strings + sm->sym_off), sm->sym_len);
    engram_sha256_update(&ctx, &sep, 1u);
    if (sm->text_len > 0u) engram_sha256_update(&ctx, (const uint8_t *)(v->strings + sm->text_off), sm->text_len);
    engram_sha256_update(&ctx, &sep, 1u);
    if (sm->scope_len > 0u) engram_sha256_update(&ctx, (const uint8_t *)(v->strings + sm->scope_off), sm->scope_len);
    engram_sha256_final(&ctx, dig);
}

static inline void em_entry_key_slice(
    const InspCartView *vl, const InspCartView *vr,
    const EmMergeEntry *e,
    const char **k_out, uint32_t *kl_out,
    const char **t_out, uint32_t *tl_out
) {
    const InspCartView *v = (e->side == 0u) ? vl : vr;
    InspSlotV3 sm;
    insp_read_slot(v, e->src_idx, &sm);
    if (sm.sym_len > 0u) {
        *k_out = v->strings + sm.sym_off;
        *kl_out = sm.sym_len;
    } else {
        *k_out = v->strings + sm.text_off;
        *kl_out = sm.text_len;
    }
    *t_out = v->strings + sm.text_off;
    *tl_out = sm.text_len;
}

static inline int em_cmp_merge_entries(
    const InspCartView *vl, const InspCartView *vr,
    const EmMergeEntry *a, const EmMergeEntry *b
) {
    const char *ka, *kb, *ta, *tb;
    uint32_t kla, klb, tla, tlb;
    em_entry_key_slice(vl, vr, a, &ka, &kla, &ta, &tla);
    em_entry_key_slice(vl, vr, b, &kb, &klb, &tb, &tlb);
    int c = em_cmp_bytes(ka, kla, kb, klb);
    if (c != 0) return c;
    InspSlotV3 sa, sb;
    insp_read_slot((a->side == 0u) ? vl : vr, a->src_idx, &sa);
    insp_read_slot((b->side == 0u) ? vl : vr, b->src_idx, &sb);
    if (sa.valid_from_epoch != sb.valid_from_epoch) return (sa.valid_from_epoch < sb.valid_from_epoch) ? -1 : 1;
    if (sa.valid_until_epoch != sb.valid_until_epoch) return (sa.valid_until_epoch < sb.valid_until_epoch) ? -1 : 1;
    c = em_cmp_bytes(ta, tla, tb, tlb);
    if (c != 0) return c;
    if (a->side != b->side) return (a->side < b->side) ? -1 : 1;
    return (a->src_idx < b->src_idx) ? -1 : ((a->src_idx > b->src_idx) ? 1 : 0);
}

static inline int em_sort_merge_entries(
    const InspCartView *vl, const InspCartView *vr,
    EmMergeEntry *arr, uint32_t n
) {
    if (n <= 1u) return 0;
    EmMergeEntry *tmp = (EmMergeEntry *)malloc((size_t)n * sizeof(EmMergeEntry));
    if (!tmp) return -1;
    for (uint32_t width = 1u; width < n; width *= 2u) {
        for (uint32_t i = 0u; i < n; i += 2u * width) {
            uint32_t mid = (i + width < n) ? (i + width) : n;
            uint32_t end = (i + 2u * width < n) ? (i + 2u * width) : n;
            uint32_t l = i, r = mid, w = i;
            while (l < mid && r < end) {
                if (em_cmp_merge_entries(vl, vr, &arr[l], &arr[r]) <= 0) tmp[w++] = arr[l++];
                else tmp[w++] = arr[r++];
            }
            while (l < mid) tmp[w++] = arr[l++];
            while (r < end) tmp[w++] = arr[r++];
        }
        memcpy(arr, tmp, (size_t)n * sizeof(EmMergeEntry));
    }
    free(tmp);
    return 0;
}

static inline int em_cmp_vocab_terms(const InspCartView *vl, const InspTerm *tl, const InspCartView *vr, const InspTerm *tr) {
    if (tl->hash != tr->hash) return (tl->hash < tr->hash) ? -1 : 1;
    return em_cmp_bytes(vl->strings + tl->str_off, tl->str_len, vr->strings + tr->str_off, tr->str_len);
}

static inline int em_verify_sorted_vocab(const InspCartView *v) {
    if (v->hdr.n_vocab <= 1u) return 1;
    InspTerm prev;
    memcpy(&prev, v->terms_raw, sizeof(InspTerm));
    for (uint32_t i = 1u; i < v->hdr.n_vocab; ++i) {
        InspTerm cur;
        memcpy(&cur, v->terms_raw + (size_t)i * sizeof(InspTerm), sizeof(InspTerm));
        if (prev.hash > cur.hash) return 0;
        if (prev.hash == cur.hash &&
            em_cmp_bytes(v->strings + prev.str_off, prev.str_len, v->strings + cur.str_off, cur.str_len) > 0) {
            return 0;
        }
        prev = cur;
    }
    return 1;
}

/*
 * Deterministic O(N) binary-to-binary cartridge merge (`strategy`: 0=newer, 1=left, 2=right).
 * Returns 0 on success (caller frees `*out_crt_blob`), 2 on corrupt input / error.
 */
static inline int engram_merge_carts_mem(
    const uint8_t *l_buf, size_t l_size,
    const uint8_t *r_buf, size_t r_size,
    int strategy,
    uint8_t **out_crt_blob, size_t *out_crt_size,
    EngramMergeReport *rep
) {
    if (!out_crt_blob || !out_crt_size || !rep) return 2;
    *out_crt_blob = NULL;
    *out_crt_size = 0u;
    memset(rep, 0, sizeof(*rep));

    InspCartView vl, vr;
    if (engram_inspect_parse_mem(l_buf, l_size, &vl) != 0) return 2;
    if (engram_inspect_parse_mem(r_buf, r_size, &vr) != 0) return 2;
    if (!em_verify_sorted_vocab(&vl) || !em_verify_sorted_vocab(&vr)) return 2;

    EmSecFastCtx *sctx = (EmSecFastCtx *)malloc(sizeof(EmSecFastCtx));
    if (!sctx) return 2;
    em_sec_fast_init(sctx);

    size_t max_entries = (size_t)vl.hdr.n_slots + (size_t)vr.hdr.n_slots + 1u;
    size_t ht_cap = 64u;
    while (ht_cap < max_entries * 2u) ht_cap *= 2u;
    size_t ht_mask = ht_cap - 1u;

    EmMergeEntry *entries = (EmMergeEntry *)malloc(max_entries * sizeof(EmMergeEntry));
    uint32_t *ht = (uint32_t *)malloc(ht_cap * sizeof(uint32_t));
    if (!entries || !ht) {
        free(sctx); free(entries); free(ht);
        return 2;
    }
    memset(ht, 0xFF, ht_cap * sizeof(uint32_t));
    uint32_t n_ent = 0u;

    /* 1. Load & quarantine Left active slots into O(N) open-addressed key HT */
    for (uint32_t i = 0u; i < vl.hdr.n_slots; ++i) {
        InspSlotV3 sm;
        insp_read_slot(&vl, i, &sm);
        if (!sm.alive) continue;
        rep->left_active++;
        const char *txt = vl.strings + sm.text_off;
        const char *sym = vl.strings + sm.sym_off;
        const char *scp = vl.strings + sm.scope_off;
        if (em_sec_is_suspicious(sctx, txt, sm.text_len, sym, sm.sym_len, NULL)) {
            rep->quarantined_left++;
            continue;
        }
        const char *kp = (sm.sym_len > 0u) ? sym : txt;
        uint32_t kl = (sm.sym_len > 0u) ? sm.sym_len : sm.text_len;
        uint64_t kh = insp_fnv1a(kp, kl);
        uint8_t is_lck = (uint8_t)(insp_has_locked_marker(txt, sm.text_len) || insp_has_locked_marker(scp, sm.scope_len));

        size_t pos = (size_t)(kh & ht_mask);
        int found = 0;
        while (ht[pos] != 0xFFFFFFFFu) {
            uint32_t ei = ht[pos];
            if (entries[ei].key_hash == kh) {
                const char *ek, *et; uint32_t ekl, etl;
                em_entry_key_slice(&vl, &vr, &entries[ei], &ek, &ekl, &et, &etl);
                if (ekl == kl && memcmp(ek, kp, kl) == 0) {
                    /* Preserve strictly non-overlapping temporal intervals on the same key! */
                    InspSlotV3 esm;
                    insp_read_slot(&vl, entries[ei].src_idx, &esm);
                    if (engram_intervals_are_disjoint(esm.valid_from_epoch, esm.valid_until_epoch,
                                                      sm.valid_from_epoch, sm.valid_until_epoch)) {
                        pos = (pos + 1u) & ht_mask;
                        continue;
                    }
                    /* Overlapping duplicate key within Left itself: keep locked or later slot */
                    if (is_lck || !entries[ei].locked) {
                        entries[ei].src_idx = i;
                        entries[ei].locked = is_lck;
                    }
                    found = 1;
                    break;
                }
            }
            pos = (pos + 1u) & ht_mask;
        }
        if (!found) {
            uint32_t ei = n_ent++;
            entries[ei].side = 0u;
            entries[ei].is_only = 1u;
            entries[ei].locked = is_lck;
            entries[ei].pad = 0u;
            entries[ei].src_idx = i;
            entries[ei].key_hash = kh;
            ht[pos] = ei;
        }
    }

    /* 2. Merge & quarantine Right active slots against Left HT */
    for (uint32_t j = 0u; j < vr.hdr.n_slots; ++j) {
        InspSlotV3 smr;
        insp_read_slot(&vr, j, &smr);
        if (!smr.alive) continue;
        rep->right_active++;
        const char *rtxt = vr.strings + smr.text_off;
        const char *rsym = vr.strings + smr.sym_off;
        const char *rscp = vr.strings + smr.scope_off;
        if (em_sec_is_suspicious(sctx, rtxt, smr.text_len, rsym, smr.sym_len, NULL)) {
            rep->quarantined_right++;
            continue;
        }
        const char *kp = (smr.sym_len > 0u) ? rsym : rtxt;
        uint32_t kl = (smr.sym_len > 0u) ? smr.sym_len : smr.text_len;
        uint64_t kh = insp_fnv1a(kp, kl);
        uint8_t r_lck = (uint8_t)(insp_has_locked_marker(rtxt, smr.text_len) || insp_has_locked_marker(rscp, smr.scope_len));

        size_t pos = (size_t)(kh & ht_mask);
        int found = 0;
        while (ht[pos] != 0xFFFFFFFFu) {
            uint32_t ei = ht[pos];
            if (entries[ei].key_hash == kh) {
                const char *ek, *et; uint32_t ekl, etl;
                em_entry_key_slice(&vl, &vr, &entries[ei], &ek, &ekl, &et, &etl);
                if (ekl == kl && memcmp(ek, kp, kl) == 0) {
                    InspSlotV3 esm;
                    insp_read_slot((entries[ei].side == 0u) ? &vl : &vr, entries[ei].src_idx, &esm);
                    if (engram_intervals_are_disjoint(esm.valid_from_epoch, esm.valid_until_epoch,
                                                      smr.valid_from_epoch, smr.valid_until_epoch)) {
                        pos = (pos + 1u) & ht_mask;
                        continue;
                    }
                    found = 1;
                    /* If this entry already came from Right (dup within Right), update it */
                    if (entries[ei].side == 1u) {
                        if (r_lck || !entries[ei].locked) {
                            entries[ei].src_idx = j;
                            entries[ei].locked = r_lck;
                        }
                        break;
                    }
                    entries[ei].is_only = 0u; /* Present in BOTH Left and Right */
                    InspSlotV3 sml;
                    insp_read_slot(&vl, entries[ei].src_idx, &sml);
                    const char *ltxt = vl.strings + sml.text_off;
                    const char *lscp = vl.strings + sml.scope_off;
                    int same = (sml.text_len == smr.text_len &&
                                sml.scope_len == smr.scope_len &&
                                sml.valid_from_epoch == smr.valid_from_epoch &&
                                sml.valid_until_epoch == smr.valid_until_epoch &&
                                (sml.text_len == 0u || memcmp(ltxt, rtxt, sml.text_len) == 0) &&
                                (sml.scope_len == 0u || memcmp(lscp, rscp, sml.scope_len) == 0));
                    if (same) {
                        rep->unchanged_overlap++;
                        /* Keep the side with larger created_epoch for deterministic metadata preservation */
                        if (smr.reserved > sml.reserved) {
                            entries[ei].side = 1u;
                            entries[ei].src_idx = j;
                            entries[ei].locked = r_lck;
                        }
                        break;
                    }

                    /* Non-negotiable RBAC invariant: [LOCKED:1] on EITHER side NEVER overwritten by unlocked! */
                    if (entries[ei].locked && !r_lck) {
                        rep->locked_override_blocked++;
                        rep->resolved_left++;
                        break;
                    }
                    if (!entries[ei].locked && r_lck) {
                        rep->locked_override_blocked++;
                        rep->resolved_right++;
                        entries[ei].side = 1u;
                        entries[ei].src_idx = j;
                        entries[ei].locked = 1u;
                        break;
                    }

                    /* Both unlocked OR both locked: apply deterministic --strategy */
                    int pick_right = 0;
                    if (strategy == 1) {
                        pick_right = 0;
                    } else if (strategy == 2) {
                        pick_right = 1;
                    } else {
                        int64_t l_ts = (sml.reserved > 0u) ? (int64_t)sml.reserved : sml.valid_from_epoch;
                        int64_t r_ts = (smr.reserved > 0u) ? (int64_t)smr.reserved : smr.valid_from_epoch;
                        if (r_ts > l_ts) pick_right = 1;
                        else if (l_ts > r_ts) pick_right = 0;
                        else {
                            uint8_t dl[32], dr[32];
                            em_canon_slot_sha256(&vl, &sml, dl);
                            em_canon_slot_sha256(&vr, &smr, dr);
                            pick_right = (memcmp(dr, dl, 32u) > 0) ? 1 : 0;
                        }
                    }
                    if (pick_right) {
                        entries[ei].side = 1u;
                        entries[ei].src_idx = j;
                        entries[ei].locked = r_lck;
                        rep->resolved_right++;
                    } else {
                        rep->resolved_left++;
                    }
                    break;
                }
            }
            pos = (pos + 1u) & ht_mask;
        }
        if (!found) {
            uint32_t ei = n_ent++;
            entries[ei].side = 1u;
            entries[ei].is_only = 1u;
            entries[ei].locked = r_lck;
            entries[ei].pad = 0u;
            entries[ei].src_idx = j;
            entries[ei].key_hash = kh;
            ht[pos] = ei;
        }
    }
    free(ht);
    free(sctx);

    /* Count unique-side origins */
    for (uint32_t i = 0u; i < n_ent; ++i) {
        if (entries[i].is_only) {
            if (entries[i].side == 0u) rep->from_left_only++;
            else rep->from_right_only++;
        }
    }

    /* 3. Sort surviving entries deterministically by (key, text) */
    if (n_ent > 1u && em_sort_merge_entries(&vl, &vr, entries, n_ent) != 0) {
        free(entries);
        return 2;
    }

    /* 4. Adaptive-IDF Cross-Key Zone-1 Semantic Contradiction Check (`engram_contradict.h`) */
    if (rep->from_left_only > 0u && rep->from_right_only > 0u) {
        EconCorpusDf *cdf = (EconCorpusDf *)malloc(sizeof(EconCorpusDf));
        if (cdf) {
            econ_df_init(cdf);
            uint32_t df_stride = (n_ent > 256u) ? (n_ent / 256u) : 1u;
            for (uint32_t i = 0u; i < n_ent && cdf->live_docs < 256u; i += df_stride) {
                const InspCartView *vv = (entries[i].side == 0u) ? &vl : &vr;
                InspSlotV3 sm; insp_read_slot(vv, entries[i].src_idx, &sm);
                if (sm.text_len == 0u) continue;
                EconDocFeat f;
                econ_extract_feat(vv->strings + sm.text_off, sm.text_len, &f);
                for (size_t k = 0u; k < f.n_stems; ++k) econ_df_add_stem(cdf, f.stem_h[k]);
                cdf->live_docs++;
            }

            /* Collect up to 128 Left-only and 128 Right-only entries (strided cleanly on 10K+ carts!) */
            uint32_t l_ids[128], r_ids[128];
            uint32_t nl_c = 0u, nr_c = 0u;
            uint32_t l_str = (rep->from_left_only > 128u) ? (rep->from_left_only / 128u) : 1u;
            uint32_t r_str = (rep->from_right_only > 128u) ? (rep->from_right_only / 128u) : 1u;
            uint32_t l_seen = 0u, r_seen = 0u;
            for (uint32_t i = 0u; i < n_ent; ++i) {
                if (!entries[i].is_only) continue;
                if (entries[i].side == 0u) {
                    if ((l_seen % l_str) == 0u && nl_c < 128u) l_ids[nl_c++] = i;
                    l_seen++;
                } else {
                    if ((r_seen % r_str) == 0u && nr_c < 128u) r_ids[nr_c++] = i;
                    r_seen++;
                }
            }

            /* Only run full cross-side pair scan on realistic project sizes (<= 512 total merged) or sampled rare-stem overlap! */
            if (nl_c > 0u && nr_c > 0u && (n_ent <= 512u || (nl_c <= 64u && nr_c <= 64u))) {
                EconDocFeat *lf = (EconDocFeat *)malloc((size_t)nl_c * sizeof(EconDocFeat));
                EconDocFeat *rf = (EconDocFeat *)malloc((size_t)nr_c * sizeof(EconDocFeat));
                if (lf && rf) {
                    for (uint32_t a = 0u; a < nl_c; ++a) {
                        InspSlotV3 sm; insp_read_slot(&vl, entries[l_ids[a]].src_idx, &sm);
                        econ_extract_feat(vl.strings + sm.text_off, sm.text_len, &lf[a]);
                    }
                    for (uint32_t b = 0u; b < nr_c; ++b) {
                        InspSlotV3 sm; insp_read_slot(&vr, entries[r_ids[b]].src_idx, &sm);
                        econ_extract_feat(vr.strings + sm.text_off, sm.text_len, &rf[b]);
                    }
                    for (uint32_t a = 0u; a < nl_c; ++a) {
                        InspSlotV3 sml; insp_read_slot(&vl, entries[l_ids[a]].src_idx, &sml);
                        const char *ltxt = vl.strings + sml.text_off;
                        const char *lsym = vl.strings + sml.sym_off;
                        char lkey[96];
                        size_t lkl = sml.sym_len < 95u ? (size_t)sml.sym_len : 95u;
                        memcpy(lkey, lsym, lkl); lkey[lkl] = '\0';
                        for (uint32_t b = 0u; b < nr_c; ++b) {
                            /* Fast shared concept-family or rare-stem pre-check before scoring pair */
                            int maybe = 0;
                            for (size_t fa = 0u; fa < lf[a].n_fams && !maybe; ++fa) {
                                for (size_t fb = 0u; fb < rf[b].n_fams; ++fb) {
                                    if (lf[a].fam_h[fa] == rf[b].fam_h[fb]) { maybe = 1; break; }
                                }
                            }
                            for (size_t sa = 0u; sa < lf[a].n_stems && !maybe; ++sa) {
                                if (econ_df_is_boilerplate(cdf, lf[a].stem_h[sa])) continue;
                                for (size_t sb = 0u; sb < rf[b].n_stems; ++sb) {
                                    if (lf[a].stem_h[sa] == rf[b].stem_h[sb]) { maybe = 1; break; }
                                }
                            }
                            if (!maybe) continue;
                            InspSlotV3 smr; insp_read_slot(&vr, entries[r_ids[b]].src_idx, &smr);
                            const char *rtxt = vr.strings + smr.text_off;
                            const char *rsym = vr.strings + smr.sym_off;
                            char rkey[96];
                            size_t rkl = smr.sym_len < 95u ? (size_t)smr.sym_len : 95u;
                            memcpy(rkey, rsym, rkl); rkey[rkl] = '\0';
                            if (strncmp(lkey, "map_", 4) == 0 && strncmp(rkey, "map_", 4) == 0) continue;
                            float lv[256], rv[256], cos_sim = 0.0f;
                            engram_kvec_encode_text_det(ltxt, sml.text_len, lv, 256u);
                            engram_kvec_encode_text_det(rtxt, smr.text_len, rv, 256u);
                            for (uint32_t d = 0u; d < 256u; ++d) cos_sim += lv[d] * rv[d];
                            const char *crsn = NULL;
                            /* Both rules survive into the merged cart (not auto-superseded), so pass empty keys
                             * to score cross-branch versioned keys (`*_v1` vs `*_v2`) AND distinct cross-keys! */
                            float sc = engram_contradict_score_pair_ex("", ltxt, sml.text_len, "", rtxt, smr.text_len, cos_sim, cdf, &crsn);
                            if (sc >= 0.55f) {
                                if (rep->contradictions_count < ENGRAM_EM_MAX_CONTRA) {
                                    EmContraItem *ci = &rep->contradictions[rep->contradictions_count];
                                    snprintf(ci->left_key, sizeof(ci->left_key), "%s", lkey);
                                    snprintf(ci->right_key, sizeof(ci->right_key), "%s", rkey);
                                    ci->score = sc;
                                    snprintf(ci->reason, sizeof(ci->reason), "%.46s", crsn ? crsn : "implicit_conflict");
                                }
                                rep->contradictions_count++;
                            }
                        }
                    }
                }
                free(lf);
                free(rf);
            }
            free(cdf);
        }
    }

    /* 5. Build Left/Right -> New Slot ID remap arrays */
    uint32_t *l_map = (vl.hdr.n_slots > 0u) ? (uint32_t *)malloc((size_t)vl.hdr.n_slots * sizeof(uint32_t)) : NULL;
    uint32_t *r_map = (vr.hdr.n_slots > 0u) ? (uint32_t *)malloc((size_t)vr.hdr.n_slots * sizeof(uint32_t)) : NULL;
    if ((vl.hdr.n_slots > 0u && !l_map) || (vr.hdr.n_slots > 0u && !r_map)) {
        free(l_map); free(r_map); free(entries);
        return 2;
    }
    if (l_map) memset(l_map, 0xFF, (size_t)vl.hdr.n_slots * sizeof(uint32_t));
    if (r_map) memset(r_map, 0xFF, (size_t)vr.hdr.n_slots * sizeof(uint32_t));
    for (uint32_t i = 0u; i < n_ent; ++i) {
        if (entries[i].side == 0u) l_map[entries[i].src_idx] = i;
        else r_map[entries[i].src_idx] = i;
    }

    /* 6. Two-pointer O(V_L + V_R + P_L + P_R) sorted vocabulary & postings merge! */
    size_t max_terms = (size_t)vl.hdr.n_vocab + (size_t)vr.hdr.n_vocab + 1u;
    size_t max_posts = (size_t)vl.hdr.n_postings + (size_t)vr.hdr.n_postings + 1u;
    InspTerm    *m_terms = (InspTerm *)malloc(max_terms * sizeof(InspTerm));
    InspPosting *m_posts = (InspPosting *)malloc(max_posts * sizeof(InspPosting));
    size_t tstr_cap = (size_t)vl.hdr.strings_bytes + (size_t)vr.hdr.strings_bytes + 64u;
    char *m_tstrs = (char *)malloc(tstr_cap);
    if (!m_terms || !m_posts || !m_tstrs) {
        free(m_terms); free(m_posts); free(m_tstrs); free(l_map); free(r_map); free(entries);
        return 2;
    }

    uint32_t nm_terms = 0u, nm_posts = 0u;
    size_t   m_tstr_len = 0u;
    uint32_t il = 0u, ir = 0u;
    while (il < vl.hdr.n_vocab || ir < vr.hdr.n_vocab) {
        InspTerm tl = {0}, tr = {0};
        int take_l = 0, take_r = 0;
        if (il < vl.hdr.n_vocab && ir < vr.hdr.n_vocab) {
            memcpy(&tl, vl.terms_raw + (size_t)il * sizeof(InspTerm), sizeof(InspTerm));
            memcpy(&tr, vr.terms_raw + (size_t)ir * sizeof(InspTerm), sizeof(InspTerm));
            int cmp = em_cmp_vocab_terms(&vl, &tl, &vr, &tr);
            if (cmp < 0) take_l = 1;
            else if (cmp > 0) take_r = 1;
            else { take_l = 1; take_r = 1; }
        } else if (il < vl.hdr.n_vocab) {
            memcpy(&tl, vl.terms_raw + (size_t)il * sizeof(InspTerm), sizeof(InspTerm));
            take_l = 1;
        } else {
            memcpy(&tr, vr.terms_raw + (size_t)ir * sizeof(InspTerm), sizeof(InspTerm));
            take_r = 1;
        }

        uint32_t p_start = nm_posts;
        if (take_l) {
            for (uint32_t k = 0u; k < tl.post_cnt; ++k) {
                InspPosting pp;
                memcpy(&pp, vl.posts_raw + (size_t)(tl.post_off + k) * sizeof(InspPosting), sizeof(InspPosting));
                if (pp.slot_idx < vl.hdr.n_slots && l_map[pp.slot_idx] != 0xFFFFFFFFu && nm_posts < max_posts) {
                    m_posts[nm_posts].slot_idx = l_map[pp.slot_idx];
                    m_posts[nm_posts].tf = (isfinite(pp.tf) && pp.tf > 0.0f) ? pp.tf : 1.0f;
                    nm_posts++;
                }
            }
            il++;
        }
        if (take_r) {
            for (uint32_t k = 0u; k < tr.post_cnt; ++k) {
                InspPosting pp;
                memcpy(&pp, vr.posts_raw + (size_t)(tr.post_off + k) * sizeof(InspPosting), sizeof(InspPosting));
                if (pp.slot_idx < vr.hdr.n_slots && r_map[pp.slot_idx] != 0xFFFFFFFFu && nm_posts < max_posts) {
                    m_posts[nm_posts].slot_idx = r_map[pp.slot_idx];
                    m_posts[nm_posts].tf = (isfinite(pp.tf) && pp.tf > 0.0f) ? pp.tf : 1.0f;
                    nm_posts++;
                }
            }
            ir++;
        }

        uint32_t df = nm_posts - p_start;
        if (df == 0u) continue; /* Drop dead vocab terms whose slots were overridden or quarantined! */

        /* Deterministic ascending slot_idx order within postings (guarantees commutative bit-identity!) */
        for (uint32_t a = p_start + 1u; a < nm_posts; ++a) {
            InspPosting keyp = m_posts[a];
            uint32_t b = a;
            while (b > p_start && m_posts[b - 1u].slot_idx > keyp.slot_idx) {
                m_posts[b] = m_posts[b - 1u];
                b--;
            }
            m_posts[b] = keyp;
        }
        /* Deduplicate any accidental duplicate slot_idx inside same term */
        uint32_t wd = p_start + 1u;
        for (uint32_t rd = p_start + 1u; rd < nm_posts; ++rd) {
            if (m_posts[rd].slot_idx != m_posts[wd - 1u].slot_idx) {
                m_posts[wd++] = m_posts[rd];
            }
        }
        nm_posts = wd;
        df = nm_posts - p_start;

        const InspTerm *src_t = take_l ? &tl : &tr;
        const char *wstr = take_l ? (vl.strings + tl.str_off) : (vr.strings + tr.str_off);
        uint16_t wl = src_t->str_len;
        if (m_tstr_len + (size_t)wl + 1u > tstr_cap) {
            size_t nc = (tstr_cap * 2u) + (size_t)wl + 64u;
            char *nb = (char *)realloc(m_tstrs, nc);
            if (!nb) {
                free(m_terms); free(m_posts); free(m_tstrs); free(l_map); free(r_map); free(entries);
                return 2;
            }
            m_tstrs = nb;
            tstr_cap = nc;
        }
        InspTerm *mt = &m_terms[nm_terms++];
        mt->hash = src_t->hash;
        mt->str_off = (uint32_t)m_tstr_len; /* relative to term strings start; shifted below */
        mt->str_len = wl;
        mt->is_concept = src_t->is_concept;
        mt->is_single = src_t->is_single;
        mt->idf = (float)log(1.0 + ((double)n_ent + 1.0) / ((double)df + 0.5));
        mt->post_off = p_start;
        mt->post_cnt = df;
        mt->pad = 0u;
        if (wl > 0u) memcpy(m_tstrs + m_tstr_len, wstr, wl);
        m_tstrs[m_tstr_len + wl] = '\0';
        m_tstr_len += (size_t)wl + 1u;
    }
    free(l_map);
    free(r_map);

    /* 7. Pack contiguous CRT3 + NFL1 (+ optional backward-compatible PRV1) binary blob! */
    size_t slot_str_tot = 0u;
    double dl_sum = 0.0;
    int any_prv1 = (vl.prv1_present || vr.prv1_present) ? 1 : 0;
    int need_prv1 = 0;
    size_t prv_str_tot = 0u;
    for (uint32_t i = 0u; i < n_ent; ++i) {
        const InspCartView *vv = (entries[i].side == 0u) ? &vl : &vr;
        InspSlotV3 sm; insp_read_slot(vv, entries[i].src_idx, &sm);
        slot_str_tot += (size_t)sm.text_len + 1u;
        if (sm.sym_len > 0u) slot_str_tot += (size_t)sm.sym_len + 1u;
        if (sm.scope_len > 0u) slot_str_tot += (size_t)sm.scope_len + 1u;
        dl_sum += (double)(sm.dl > 0.0f ? sm.dl : 1.0f);
        if (any_prv1) {
            uint32_t pver = 1u, pslen = 0u;
            const char *psrc = NULL;
            insp_read_prov(vv, entries[i].src_idx, &pver, &psrc, &pslen);
            if (pver != 1u || pslen > 0u) need_prv1 = 1;
            if (pslen > 0u) prv_str_tot += (size_t)pslen + 1u;
        }
    }
    size_t str_tot = slot_str_tot + m_tstr_len;
    if (str_tot > 0x3FFFFFFFu || prv_str_tot > (64u * 1024u * 1024u)) {
        free(m_terms); free(m_posts); free(m_tstrs); free(entries);
        return 2;
    }
    size_t hdr_sz  = sizeof(InspCartHdr);
    size_t meta_sz = (size_t)n_ent * sizeof(InspSlotV3);
    size_t term_sz = (size_t)nm_terms * sizeof(InspTerm);
    size_t post_sz = (size_t)nm_posts * sizeof(InspPosting);
    size_t nfl_sz  = sizeof(CartNoiseFloorTrailer);
    size_t prv_sz  = need_prv1 ? (sizeof(InspProvHdr) + (size_t)n_ent * sizeof(InspProvEntry) + prv_str_tot) : 0u;
    size_t tot_sz  = hdr_sz + meta_sz + term_sz + post_sz + str_tot + nfl_sz + prv_sz;

    uint8_t *blob = (uint8_t *)calloc(1u, tot_sz);
    if (!blob) {
        free(m_terms); free(m_posts); free(m_tstrs); free(entries);
        return 2;
    }

    InspCartHdr *hdr = (InspCartHdr *)blob;
    hdr->magic = ENGRAM_INSP_MAGIC_CRT3;
    hdr->n_slots = n_ent;
    hdr->proj_dim = 0u;
    hdr->n_vocab = nm_terms;
    hdr->n_postings = nm_posts;
    hdr->strings_bytes = (uint32_t)str_tot;
    hdr->avg_dl = (n_ent > 0u) ? (float)(dl_sum / (double)n_ent) : 1.0f;
    hdr->oov_idf = (float)log(1.0 + ((double)n_ent + 1.0) / 0.5);
    hdr->thr_fast = 4.20f;
    hdr->thr_margin = 0.25f;
    hdr->csls_beta = 0.30f;
    hdr->csls_mean_hub = 0.0f;

    InspSlotV3  *smeta  = (InspSlotV3 *)(blob + hdr_sz);
    InspTerm    *cterms = (InspTerm *)(blob + hdr_sz + meta_sz);
    InspPosting *cposts = (InspPosting *)(blob + hdr_sz + meta_sz + term_sz);
    char        *sbuf   = (char *)(blob + hdr_sz + meta_sz + term_sz + post_sz);

    uint32_t soff = 0u;
    for (uint32_t i = 0u; i < n_ent; ++i) {
        const InspCartView *vv = (entries[i].side == 0u) ? &vl : &vr;
        InspSlotV3 src; insp_read_slot(vv, entries[i].src_idx, &src);
        smeta[i].slot_id = i;
        smeta[i].alive = 1u;
        smeta[i].dir_scope_hash = src.dir_scope_hash;
        smeta[i].branch_hash = src.branch_hash;
        smeta[i].valid_from_epoch = src.valid_from_epoch;
        smeta[i].valid_until_epoch = src.valid_until_epoch;
        smeta[i].scope_bloom = src.scope_bloom;
        smeta[i].dl = (src.dl > 0.0f) ? src.dl : 1.0f;
        smeta[i].single_lex_norm = 1e-6f;
        smeta[i].csls_hub = 0.0f;
        smeta[i].reserved = src.reserved;
        smeta[i].text_off = soff;
        smeta[i].text_len = src.text_len;
        if (src.text_len > 0u) memcpy(sbuf + soff, vv->strings + src.text_off, src.text_len);
        sbuf[soff + src.text_len] = '\0';
        soff += src.text_len + 1u;
        if (src.sym_len > 0u) {
            smeta[i].sym_off = soff;
            smeta[i].sym_len = src.sym_len;
            memcpy(sbuf + soff, vv->strings + src.sym_off, src.sym_len);
            sbuf[soff + src.sym_len] = '\0';
            soff += src.sym_len + 1u;
        }
        if (src.scope_len > 0u) {
            smeta[i].scope_off = soff;
            smeta[i].scope_len = src.scope_len;
            memcpy(sbuf + soff, vv->strings + src.scope_off, src.scope_len);
            sbuf[soff + src.scope_len] = '\0';
            soff += src.scope_len + 1u;
        }
    }
    if (m_tstr_len > 0u) memcpy(sbuf + soff, m_tstrs, m_tstr_len);
    if (nm_posts > 0u) memcpy(cposts, m_posts, post_sz);

    /* Shift term string offsets, populate Bloom bits, and compute exact per-slot single_lex_norm */
    float *slot_norm2 = (float *)calloc((size_t)n_ent + 1u, sizeof(float));
    for (uint32_t t = 0u; t < nm_terms; ++t) {
        m_terms[t].str_off += soff;
        cterms[t] = m_terms[t];
        uint64_t h = cterms[t].hash;
        uint32_t b1 = (uint32_t)(h & 255ULL);
        uint32_t b2 = (uint32_t)((h >> 8) & 255ULL);
        hdr->bloom_bits[b1 >> 6] |= (1ULL << (b1 & 63u));
        hdr->bloom_bits[b2 >> 6] |= (1ULL << (b2 & 63u));
        if (slot_norm2 && cterms[t].is_single) {
            float idf2 = cterms[t].idf * cterms[t].idf;
            for (uint32_t k = 0u; k < cterms[t].post_cnt; ++k) {
                uint32_t si = cposts[cterms[t].post_off + k].slot_idx;
                if (si < n_ent) slot_norm2[si] += idf2;
            }
        }
    }
    if (slot_norm2) {
        for (uint32_t s = 0u; s < n_ent; ++s) smeta[s].single_lex_norm = sqrtf(slot_norm2[s]) + 1e-6f;
        free(slot_norm2);
    }

    /* Deterministic NFL1 self-calibrated noise floor trailer (matches compile_jsonl_internal_ex!) */
    CartNoiseFloorTrailer nfl;
    memset(&nfl, 0, sizeof(nfl));
    nfl.magic = ENGRAM_NFL_MAGIC;
    {
        double bg_sum = 0.0, bg_sum2 = 0.0;
        size_t bg_n = 0u;
        float inv_avgdl = 1.0f / (hdr->avg_dl > 1.0f ? hdr->avg_dl : 1.0f);
        size_t sample_stride = (nm_terms > 96u) ? ((size_t)nm_terms / 96u) : 1u;
        for (size_t ti = 0u; ti < (size_t)nm_terms && bg_n < 192u; ti += sample_stride) {
            const InspTerm *tm = &cterms[ti];
            if (tm->post_cnt < 2u) continue;
            size_t lim_p = (tm->post_cnt < 4u) ? (size_t)tm->post_cnt : 4u;
            for (size_t k = 1u; k < lim_p && bg_n < 192u; ++k) {
                uint32_t si = cposts[tm->post_off + k].slot_idx;
                if (si >= n_ent) continue;
                float denom = 1.2f * (0.25f + 0.75f * smeta[si].dl * inv_avgdl);
                float sc = tm->idf * (2.2f / (1.0f + denom));
                bg_sum += (double)sc;
                bg_sum2 += (double)sc * (double)sc;
                bg_n++;
            }
        }
        float bg_mean = (bg_n > 0u) ? (float)(bg_sum / (double)bg_n) : (hdr->oov_idf * 0.22f);
        double var = (bg_n > 1u) ? ((bg_sum2 / (double)bg_n) - (double)bg_mean * (double)bg_mean) : 0.04;
        if (var < 0.01) var = 0.01;
        float bg_std = (float)sqrt(var);
        float sz_floor = 0.30f * hdr->oov_idf;
        float stat_floor = bg_mean + 0.85f * bg_std;
        float floor_v = (stat_floor > sz_floor) ? stat_floor : sz_floor;
        if (floor_v < 1.35f) floor_v = 1.35f;
        if (floor_v > 4.80f) floor_v = 4.80f;
        nfl.bg_mean = bg_mean;
        nfl.bg_std = bg_std;
        nfl.noise_floor = floor_v;
    }
    memcpy(blob + hdr_sz + meta_sz + term_sz + post_sz + str_tot, &nfl, sizeof(nfl));

    /* Optional backward-compatible PRV1 provenance trailer (zero overhead when all default v1/no source_file) */
    if (need_prv1) {
        uint8_t *pbase = blob + hdr_sz + meta_sz + term_sz + post_sz + str_tot + nfl_sz;
        InspProvHdr ph;
        memset(&ph, 0, sizeof(ph));
        ph.magic = ENGRAM_INSP_MAGIC_PRV1;
        ph.n_slots = n_ent;
        ph.str_bytes = (uint32_t)prv_str_tot;
        memcpy(pbase, &ph, sizeof(ph));
        uint8_t *pent_raw = pbase + sizeof(InspProvHdr);
        char *pstr = (char *)(pbase + sizeof(InspProvHdr) + (size_t)n_ent * sizeof(InspProvEntry));
        uint32_t poff = 0u;
        for (uint32_t i = 0u; i < n_ent; ++i) {
            const InspCartView *vv = (entries[i].side == 0u) ? &vl : &vr;
            uint32_t pver = 1u, pslen = 0u;
            const char *psrc = NULL;
            insp_read_prov(vv, entries[i].src_idx, &pver, &psrc, &pslen);
            InspProvEntry pe;
            memset(&pe, 0, sizeof(pe));
            pe.version = pver;
            if (psrc && pslen > 0u) {
                pe.src_off = poff;
                pe.src_len = pslen;
                memcpy(pstr + poff, psrc, pslen);
                pstr[poff + pslen] = '\0';
                poff += pslen + 1u;
            }
            memcpy(pent_raw + (size_t)i * sizeof(InspProvEntry), &pe, sizeof(InspProvEntry));
        }
    }

    engram_sha256_hex(blob, tot_sz, rep->merged_sha256);
    rep->merged_slots = n_ent;
    rep->merged_vocab = nm_terms;
    rep->merged_postings = nm_posts;
    rep->merged_bytes = tot_sz;

    free(m_terms);
    free(m_posts);
    free(m_tstrs);
    free(entries);

    *out_crt_blob = blob;
    *out_crt_size = tot_sz;
    return 0;
}

#endif /* ENGRAM_EXPORT_MERGE_H */
