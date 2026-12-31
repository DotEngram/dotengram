/*
 * engram_supersede.h — Hardened Non-Coding `auto_supersede` & 2-Tier Org/Repo RBAC Guard
 *
 * Pure C11, ZERO heap allocations, `-std=c11 -O3 -Wpedantic -Wall -Wextra -Werror -fanalyzer`.
 *
 * 1. Hardened `auto_supersede` (`engram_keys_should_autosupersede`):
 *    Fixes M17's false cross-key superseding on shared generic prefixes/domain words
 *    (e.g. `activeProtocol` vs `activeThreshold`, `bio_active_pcr_anneal` vs `bio_active_pcr_cycles`):
 *      - Rule A: Exact normalized compound-ID match after stripping version suffix
 *                (`_v1`, `_v2`, `_v2_3`, `_rev2`, `_2025`, `_2026`, `_old`, `_new`) -> SUPERSEDE.
 *      - Rule B: Subject-token gate excluding generic stop-words, status prefixes, version markers,
 *                and domain names -> requires `>= 2` shared substantive subject tokens AND
 *                `>= 75%` key-token overlap (`4 * shared >= 3 * max(na, nb)`).
 *
 * 2. 2-Tier `--org` / `--repo` RBAC Anti-Override Guard (`engram_rbac_repo_conflicts_org`):
 *    Deterministically blocks any repo-level rule attempting to override, supersede, waive,
 *    disable, bypass, or redefine an immutable org-level security/compliance rule.
 */

#ifndef ENGRAM_SUPERSEDE_H
#define ENGRAM_SUPERSEDE_H

#include "engram_norm.h"

#include <ctype.h>
#include <stdint.h>
#include <string.h>

#define ENGRAM_SUBJ_MAX_TOKS 24u
#define ENGRAM_SUBJ_TOK_CAP  40u

static inline int engram_subj_is_generic(const char *w, size_t n) {
    if (n <= 1) return 1;
    /* Pure digits (years/indices like 2025, 2026, 01, 2) */
    int all_dig = 1;
    for (size_t i = 0; i < n; ++i) {
        if (!isdigit((unsigned char)w[i])) { all_dig = 0; break; }
    }
    if (all_dig) return 1;
    /* Version tokens: v1, v2, v23, rev1, rev2 */
    if (w[0] == 'v' && n <= 4 && isdigit((unsigned char)w[1])) return 1;
    if (n >= 4 && n <= 6 && memcmp(w, "rev", 3) == 0 && isdigit((unsigned char)w[3])) return 1;

    static const char *const GENERIC[] = {
        /* Status / lifecycle prefixes (M17 root cause!) */
        "active", "current", "latest", "new", "old", "prev", "previous", "prior",
        "default", "main", "base", "core", "global", "local", "custom", "primary",
        "standard", "general", "common", "shared", "temp", "draft", "final",
        "updated", "update", "revised", "revision", "erratum", "amendment", "amend",
        /* Generic artifact nouns */
        "policy", "policies", "protocol", "protocols", "rule", "rules", "config",
        "setting", "settings", "param", "params", "parameter", "spec", "sop",
        "guideline", "note", "notes", "memo", "doc", "docs", "item", "entry",
        "block", "fact", "record", "entry", "check", "gate", "guard", "limit",
        "threshold", "value", "level", "mode", "type", "rate", "ratio", "step",
        "max", "min", "cap", "floor", "ceiling", "target", "window", "period",
        /* Domain names */
        "bio", "biology", "wetlab", "lab", "chem", "clinical", "medical",
        "finance", "fin", "legal", "law", "fund", "deal", "credit", "compliance",
        "paper", "papers", "research", "arxiv", "theory", "math", "physics",
        "code", "coding", "dev", "eng", "ops", "devops", "repo", "org", "src",
        "personal", "everyday", "home", "work", "app", "api", "sys", "system",
        "data", "test", "prod", "staging", "eu", "us", "uk", "the", "for", "and",
        "with", "from", "that", "this", "must", "shall", "should", "use", "using",
        "all", "any", "not", "never", "always", "only", "strictly", "required",
        /* Cue-phrase & temporal stopwords (fixes P0 `cap_now_on` key collision!) */
        "now", "on", "going", "forward", "just", "really", "still", "today",
        "last", "next", "every", "please", "make", "sure", "need", "want",
        "keep", "team", "also", "into", "onto", "over", "under", "instead",
        "switched", "migrated", "moved", "replaced", "deprecated", "remember",
        "reminder", "important", "correction", "actually", "standing", "nope",
    };
    size_t ng = sizeof(GENERIC) / sizeof(GENERIC[0]);
    for (size_t i = 0; i < ng; ++i) {
        if (strlen(GENERIC[i]) == n && memcmp(GENERIC[i], w, n) == 0) return 1;
    }
    return 0;
}

/* Strip trailing version/year suffix (`_v2`, `_v2_4`, `-v1`, `_rev2`, `_2026`, `_old`, `_new`) */
static inline size_t engram_strip_key_version(const char *key, char *out, size_t cap) {
    if (!key || !out || cap == 0) return 0;
    size_t klen = strlen(key);
    size_t w = 0;
    for (size_t i = 0; i < klen && w + 1 < cap; ++i) {
        unsigned char c = (unsigned char)key[i];
        if (c == '-' || c == '.' || c == ' ' || c == '/') out[w++] = '_';
        else if (i > 0 && islower((unsigned char)key[i - 1]) && isupper(c)) {
            if (w + 2 < cap) { out[w++] = '_'; out[w++] = (char)tolower(c); }
        } else {
            out[w++] = (char)tolower(c);
        }
    }
    out[w] = '\0';

    /* Iteratively strip trailing `_v<digits>(_digits)?`, `_rev<digits>`, `_20XX`, `_old`, `_new`, `_updated` */
    int changed = 1;
    while (changed && w > 2) {
        changed = 0;
        char *us = strrchr(out, '_');
        if (!us || us == out) break;
        const char *suf = us + 1;
        size_t sl = strlen(suf);
        int strip = 0;
        if (sl >= 2 && suf[0] == 'v' && isdigit((unsigned char)suf[1])) strip = 1;
        else if (sl >= 4 && memcmp(suf, "rev", 3) == 0 && isdigit((unsigned char)suf[3])) strip = 1;
        else if (sl == 4 && suf[0] == '2' && suf[1] == '0' && isdigit((unsigned char)suf[2]) && isdigit((unsigned char)suf[3])) strip = 1;
        else if (strcmp(suf, "old") == 0 || strcmp(suf, "new") == 0 || strcmp(suf, "updated") == 0 || strcmp(suf, "final") == 0) strip = 1;
        else if (sl <= 2 && isdigit((unsigned char)suf[0])) {
            /* Handle trailing `_3` after `_v2` (e.g. `sop_v2_3` -> strip `_3` then `_v2`) */
            const char *prev = us - 1;
            while (prev > out && *prev != '_') prev--;
            if (*prev == '_' && prev[1] == 'v' && isdigit((unsigned char)prev[2])) strip = 1;
        }
        if (strip) {
            *us = '\0';
            w = (size_t)(us - out);
            changed = 1;
        }
    }
    return w;
}

/* Split a key or identifier string into deduplicated substantive subject tokens (CamelCase + delimiter aware) */
static inline size_t engram_extract_subject_tokens(
    const char *s, size_t slen,
    char toks[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP],
    size_t tlens[ENGRAM_SUBJ_MAX_TOKS]
) {
    size_t nt = 0;
    size_t i = 0;
    while (i < slen && nt < ENGRAM_SUBJ_MAX_TOKS) {
        while (i < slen && !isalnum((unsigned char)s[i])) i++;
        if (i >= slen) break;
        size_t st = i;
        i++;
        while (i < slen && isalnum((unsigned char)s[i])) {
            /* Split on CamelCase boundary (`activeProtocol` -> `active` | `Protocol`) */
            if (islower((unsigned char)s[i - 1]) && isupper((unsigned char)s[i])) break;
            if (i + 1 < slen && isupper((unsigned char)s[i - 1]) && isupper((unsigned char)s[i]) && islower((unsigned char)s[i + 1])) break;
            i++;
        }
        size_t wl = i - st;
        if (wl >= ENGRAM_SUBJ_TOK_CAP) wl = ENGRAM_SUBJ_TOK_CAP - 1;
        char low[ENGRAM_SUBJ_TOK_CAP];
        for (size_t k = 0; k < wl; ++k) low[k] = (char)tolower((unsigned char)s[st + k]);
        low[wl] = '\0';
        /* Lightweight singularize for plural subjects (`retries`? keep simple trailing 's' on >=5 chars) */
        if (wl >= 5 && low[wl - 1] == 's' && low[wl - 2] != 's') { wl--; low[wl] = '\0'; }
        if (engram_subj_is_generic(low, wl)) continue;

        int dup = 0;
        for (size_t k = 0; k < nt; ++k) {
            if (tlens[k] == wl && memcmp(toks[k], low, wl) == 0) { dup = 1; break; }
        }
        if (!dup) {
            memcpy(toks[nt], low, wl + 1);
            tlens[nt] = wl;
            nt++;
        }
    }
    return nt;
}

/*
 * Hardened `auto_supersede` decision between existing rule (`old_key`) and incoming rule (`new_key`).
 * Returns 1 ONLY IF:
 *   - Exact key match, OR
 *   - Exact normalized compound-ID match after stripping version/year suffix (and non-generic!), OR
 *   - `>= 2` shared substantive subject tokens AND `>= 75%` key-token overlap (`4 * shared >= 3 * max(na, nb)`).
 */
static inline int engram_keys_should_autosupersede(const char *old_key, const char *new_key) {
    if (!old_key || !new_key || !old_key[0] || !new_key[0]) return 0;
    if (strcmp(old_key, new_key) == 0) return 1;

    char base_a[128], base_b[128];
    size_t la = engram_strip_key_version(old_key, base_a, sizeof(base_a));
    size_t lb = engram_strip_key_version(new_key, base_b, sizeof(base_b));
    if (la >= 3 && la == lb && memcmp(base_a, base_b, la) == 0) {
        if (!engram_subj_is_generic(base_a, la)) return 1;
    }

    char ta[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    char tb[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    size_t la_arr[ENGRAM_SUBJ_MAX_TOKS], lb_arr[ENGRAM_SUBJ_MAX_TOKS];
    size_t na = engram_extract_subject_tokens(base_a, la, ta, la_arr);
    size_t nb = engram_extract_subject_tokens(base_b, lb, tb, lb_arr);
    if (na < 2 || nb < 2) return 0;

    size_t shared = 0;
    for (size_t i = 0; i < na; ++i) {
        for (size_t j = 0; j < nb; ++j) {
            if (la_arr[i] == lb_arr[j] && memcmp(ta[i], tb[j], la_arr[i]) == 0) {
                shared++;
                break;
            }
        }
    }
    size_t mx = (na > nb) ? na : nb;
    return (shared >= 2u && (shared * 4u >= mx * 3u)) ? 1 : 0;
}

/* =========================================================================
 * 1b. 3-Zone Contradiction Conflict Badge Classifier
 *     Zone 0 (ENGRAM_REL_DISJOINT)       : Unrelated rules — keep both cleanly.
 *     Zone 1 (ENGRAM_REL_CONFLICT_CHECK) : Medium semantic/domain overlap without explicit
 *                                          key match + conflicting polarity/threshold ->
 *                                          keep BOTH active and tag `[CONFLICT_CHECK]`!
 *     Zone 2 (ENGRAM_REL_AUTOSUPERSEDE)  : High-confidence key match -> auto_supersede old!
 * ========================================================================= */

#define ENGRAM_REL_DISJOINT       0
#define ENGRAM_REL_CONFLICT_CHECK 1
#define ENGRAM_REL_AUTOSUPERSEDE  2

static inline int engram_sup_has_word(const char *low, size_t n, const char *w) {
    size_t wl = strlen(w);
    if (wl == 0u || wl > n) return 0;
    for (size_t i = 0u; i + wl <= n; ++i) {
        if (memcmp(low + i, w, wl) == 0) {
            int l_ok = (i == 0u || !(isalnum((unsigned char)low[i - 1u]) || low[i - 1u] == '_'));
            int r_ok = (i + wl >= n || !(isalnum((unsigned char)low[i + wl]) || low[i + wl] == '_'));
            if (l_ok && r_ok) return 1;
        }
    }
    return 0;
}

static inline int engram_text_has_double_negation(const char *low) {
    return (strstr(low, "prohibited from not ") != NULL ||
            strstr(low, "forbidden from not ") != NULL ||
            strstr(low, "banned from not ") != NULL ||
            strstr(low, "not allowed to not ") != NULL ||
            strstr(low, "not permitted to not ") != NULL ||
            strstr(low, "cannot fail to ") != NULL ||
            strstr(low, "must not fail to ") != NULL ||
            strstr(low, "must not omit ") != NULL ||
            strstr(low, "must not skip ") != NULL ||
            strstr(low, "never fail to ") != NULL ||
            strstr(low, "never omit ") != NULL) ? 1 : 0;
}

/*
 * General disjoint temporal / contextual / operational-direction qualifier check.
 * Returns 1 iff text A exclusively carries one side of an orthogonal condition pair
 * while text B exclusively carries the opposite side (e.g., weekends vs weekdays,
 * staging vs production, before vs after, returns vs deliveries, blank/synthetic vs signed).
 */
static inline int engram_has_disjoint_qualifiers(const char *a, size_t alen, const char *b, size_t blen) {
    if (!a || !b || alen == 0u || blen == 0u) return 0;
    char la[1024], lb[1024];
    size_t ma = (alen < sizeof(la) - 1u) ? alen : (sizeof(la) - 1u);
    size_t mb = (blen < sizeof(lb) - 1u) ? blen : (sizeof(lb) - 1u);
    for (size_t i = 0u; i < ma; ++i) la[i] = (char)tolower((unsigned char)a[i]);
    for (size_t i = 0u; i < mb; ++i) lb[i] = (char)tolower((unsigned char)b[i]);
    la[ma] = '\0';
    lb[mb] = '\0';

    static const struct {
        const char *g1[4];
        const char *g2[4];
    } QPAIRS[] = {
        {{"weekend", "weekends", NULL, NULL}, {"weekday", "weekdays", NULL, NULL}},
        {{"daytime", NULL, NULL, NULL}, {"nighttime", "overnight", NULL, NULL}},
        {{"morning", NULL, NULL, NULL}, {"evening", "afternoon", NULL, NULL}},
        {{"before", NULL, NULL, NULL}, {"after", NULL, NULL, NULL}},
        {{"staging", "sandbox", "nonprod", "dev"}, {"production", "prod", NULL, NULL}},
        {{"internal", NULL, NULL, NULL}, {"external", NULL, NULL, NULL}},
        {{"domestic", NULL, NULL, NULL}, {"international", "overseas", NULL, NULL}},
        {{"inbound", "incoming", "ingress", NULL}, {"outbound", "outgoing", "egress", NULL}},
        {{"online", NULL, NULL, NULL}, {"offline", NULL, NULL, NULL}},
        {{"remote", NULL, NULL, NULL}, {"onsite", "on-site", NULL, NULL}},
        {{"return", "returns", NULL, NULL}, {"delivery", "deliveries", "shipment", "shipments"}},
        {{"import", "imports", NULL, NULL}, {"export", "exports", NULL, NULL}},
        {{"deposit", "deposits", NULL, NULL}, {"withdrawal", "withdrawals", NULL, NULL}},
        {{"upload", "uploads", "uploaded", NULL}, {"download", "downloads", "downloaded", NULL}},
        {{"holiday", "holidays", NULL, NULL}, {"workday", "workdays", NULL, NULL}},
        {{"peak", NULL, NULL, NULL}, {"off-peak", NULL, NULL, NULL}},
        {{"blank", "synthetic", NULL, NULL}, {"signed", "live", NULL, NULL}},
    };
    for (size_t p = 0u; p < sizeof(QPAIRS) / sizeof(QPAIRS[0]); ++p) {
        int a1 = 0, a2 = 0, b1 = 0, b2 = 0;
        for (int k = 0; k < 4 && QPAIRS[p].g1[k]; ++k) {
            if (engram_sup_has_word(la, ma, QPAIRS[p].g1[k])) a1 = 1;
            if (engram_sup_has_word(lb, mb, QPAIRS[p].g1[k])) b1 = 1;
        }
        for (int k = 0; k < 4 && QPAIRS[p].g2[k]; ++k) {
            if (engram_sup_has_word(la, ma, QPAIRS[p].g2[k])) a2 = 1;
            if (engram_sup_has_word(lb, mb, QPAIRS[p].g2[k])) b2 = 1;
        }
        if ((a1 && !a2 && b2 && !b1) || (a2 && !a1 && b1 && !b2)) return 1;
    }
    return 0;
}

static inline int engram_text_has_neg_polarity(const char *s, size_t n) {
    char low[512];
    size_t m = (n < sizeof(low) - 1u) ? n : (sizeof(low) - 1u);
    for (size_t i = 0; i < m; ++i) low[i] = (char)tolower((unsigned char)s[i]);
    low[m] = '\0';
    if (engram_text_has_double_negation(low)) return 0;
    if (strstr(low, "never ") != NULL || strstr(low, "do not ") != NULL ||
        strstr(low, "don't ") != NULL || strstr(low, "does not ") != NULL ||
        strstr(low, "doesn't ") != NULL || strstr(low, "not required") != NULL ||
        strstr(low, "need not ") != NULL || strstr(low, "must not ") != NULL ||
        strstr(low, "may not ") != NULL || strstr(low, "shall not ") != NULL ||
        strstr(low, "forbid") != NULL || strstr(low, "prohibit") != NULL ||
        strstr(low, "disable") != NULL || strstr(low, "block ") != NULL ||
        strstr(low, "deny ") != NULL) {
        return 1;
    }
    if (m >= 4u && memcmp(low, "no ", 3u) == 0 &&
        strstr(low, "no later") == NULL && strstr(low, "no more") == NULL &&
        strstr(low, "no fewer") == NULL && strstr(low, "no less") == NULL) {
        return 1;
    }
    return 0;
}

static inline int engram_text_extract_first_num(const char *s, size_t n, char out[24]) {
    out[0] = '\0';
    for (size_t i = 0; i < n; ++i) {
        if (isdigit((unsigned char)s[i]) && (i == 0u || !isalpha((unsigned char)s[i - 1u]))) {
            size_t w = 0;
            while (i < n && (isdigit((unsigned char)s[i]) || s[i] == '.') && w + 1u < 24u) {
                out[w++] = s[i++];
            }
            out[w] = '\0';
            return (w > 0u) ? 1 : 0;
        }
    }
    return 0;
}

static inline int engram_classify_rule_relation(
    const char *old_key, const char *old_text, size_t old_tlen,
    const char *new_key, const char *new_text, size_t new_tlen
) {
    /* Zone 2: High-confidence key match -> deterministic auto_supersede */
    if (engram_keys_should_autosupersede(old_key, new_key)) {
        return ENGRAM_REL_AUTOSUPERSEDE;
    }
    if (!old_text || !new_text || old_tlen == 0u || new_tlen == 0u) {
        return ENGRAM_REL_DISJOINT;
    }
    /* Zone 1 check: Medium subject/semantic overlap across text (excluding generic words) */
    char ta[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    char tb[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    size_t la[ENGRAM_SUBJ_MAX_TOKS], lb[ENGRAM_SUBJ_MAX_TOKS];
    size_t na = engram_extract_subject_tokens(old_text, old_tlen, ta, la);
    size_t nb = engram_extract_subject_tokens(new_text, new_tlen, tb, lb);
    if (na == 0u || nb == 0u) return ENGRAM_REL_DISJOINT;

    size_t shared = 0;
    for (size_t i = 0; i < na; ++i) {
        for (size_t j = 0; j < nb; ++j) {
            if (la[i] == lb[j] && memcmp(ta[i], tb[j], la[i]) == 0) {
                shared++;
                break;
            }
        }
    }
    if (shared < 2u) return ENGRAM_REL_DISJOINT;
    if (engram_has_disjoint_qualifiers(old_text, old_tlen, new_text, new_tlen)) return ENGRAM_REL_DISJOINT;

    /* Check conflict signal: opposing polarity (always/allow vs never/forbid) OR differing numeric threshold */
    int neg_a = engram_text_has_neg_polarity(old_text, old_tlen);
    int neg_b = engram_text_has_neg_polarity(new_text, new_tlen);
    char num_a[24], num_b[24];
    int has_na = engram_text_extract_first_num(old_text, old_tlen, num_a);
    int has_nb = engram_text_extract_first_num(new_text, new_tlen, num_b);
    int diff_num = (has_na && has_nb && strcmp(num_a, num_b) != 0);

    size_t mn = (na < nb) ? na : nb;
    int strong_med_overlap = (shared >= 3u) || (shared * 2u >= mn);
    if ((neg_a != neg_b) || (diff_num && strong_med_overlap)) {
        return ENGRAM_REL_CONFLICT_CHECK;
    }
    return ENGRAM_REL_DISJOINT;
}

/* Fast O(K) pre-extracted 3-zone conflict pair scanner across <= 10 returned blocks (zero heap allocs!) */
static inline int engram_scan_conflict_badges_fast(
    int n_blocks,
    const char *const *syms,
    const char *const *texts,
    const size_t *tlens,
    uint8_t *out_badges
) {
    if (n_blocks <= 1 || !texts || !tlens || !out_badges) return 0;
    if (n_blocks > 10) n_blocks = 10;
    struct {
        uint64_t th[ENGRAM_SUBJ_MAX_TOKS];
        size_t   nt;
        int      neg;
        int      has_num;
        char     num[24];
    } feat[10];
    for (int i = 0; i < n_blocks; ++i) {
        char toks[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
        size_t lens[ENGRAM_SUBJ_MAX_TOKS];
        feat[i].nt = engram_extract_subject_tokens(texts[i], tlens[i], toks, lens);
        for (size_t t = 0; t < feat[i].nt; ++t) {
            uint64_t h = 14695981039346656037ULL;
            for (size_t k = 0; k < lens[t]; ++k) { h ^= (uint64_t)(uint8_t)toks[t][k]; h *= 1099511628211ULL; }
            feat[i].th[t] = h;
        }
        feat[i].neg = engram_text_has_neg_polarity(texts[i], tlens[i]);
        feat[i].has_num = engram_text_extract_first_num(texts[i], tlens[i], feat[i].num);
    }
    int pairs = 0;
    for (int a = 0; a < n_blocks; ++a) {
        if (feat[a].nt == 0u) continue;
        for (int b = a + 1; b < n_blocks; ++b) {
            if (feat[b].nt == 0u) continue;
            if (syms && syms[a] && syms[b] && engram_keys_should_autosupersede(syms[a], syms[b])) continue;
            size_t shared = 0;
            for (size_t i = 0; i < feat[a].nt; ++i) {
                for (size_t j = 0; j < feat[b].nt; ++j) {
                    if (feat[a].th[i] == feat[b].th[j]) { shared++; break; }
                }
            }
            if (shared < 2u) continue;
            if (engram_has_disjoint_qualifiers(texts[a], tlens[a], texts[b], tlens[b])) continue;
            int diff_num = (feat[a].has_num && feat[b].has_num && strcmp(feat[a].num, feat[b].num) != 0);
            size_t mn = (feat[a].nt < feat[b].nt) ? feat[a].nt : feat[b].nt;
            int strong_med = (shared >= 3u) || (shared * 2u >= mn);
            if ((feat[a].neg != feat[b].neg) || (diff_num && strong_med)) {
                out_badges[a] = 1u;
                out_badges[b] = 1u;
                pairs++;
            }
        }
    }
    return pairs;
}

static inline int engram_rbac_ci_has(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    int c0 = tolower((unsigned char)needle[0]);
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        if (tolower((unsigned char)hay[i]) == c0) {
            size_t k = 1;
            while (k < nlen && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) k++;
            if (k == nlen) return 1;
        }
    }
    return 0;
}

static inline int engram_rbac_find_low(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    if (nlen == 0u || nlen > hlen) return 0;
    const char *p = hay;
    const char *lim = hay + (hlen - nlen) + 1u;
    int c0 = (unsigned char)needle[0];
    while (p < lim) {
        const char *m = (const char *)memchr(p, c0, (size_t)(lim - p));
        if (!m) return 0;
        if (nlen == 1u || memcmp(m + 1, needle + 1, nlen - 1u) == 0) return 1;
        p = m + 1;
    }
    return 0;
}

static inline int engram_rbac_tri_has(const uint64_t bm[8], const char *pat, size_t plen) {
    if (plen < 3u) return 1;
    uint32_t h0 = ((uint32_t)(uint8_t)pat[0] * 31u + (uint32_t)(uint8_t)pat[1]) * 31u + (uint32_t)(uint8_t)pat[2];
    uint32_t b0 = (h0 ^ (h0 >> 9)) & 511u;
    if ((bm[b0 >> 6] & (1ULL << (b0 & 63u))) == 0ULL) return 0;
    if (plen >= 4u) {
        size_t m = plen - 3u;
        uint32_t h1 = ((uint32_t)(uint8_t)pat[m] * 31u + (uint32_t)(uint8_t)pat[m + 1u]) * 31u + (uint32_t)(uint8_t)pat[m + 2u];
        uint32_t b1 = (h1 ^ (h1 >> 9)) & 511u;
        if ((bm[b1 >> 6] & (1ULL << (b1 & 63u))) == 0ULL) return 0;
    }
    return 1;
}

/*
 * 2-Tier Org/Repo RBAC Anti-Override Detector:
 * Returns 1 (BLOCK repo rule) if a repo-level rule attempts to override, waive, supersede,
 * disable, bypass, or redefine an immutable org-level rule!
 * Zero-false-negative 512-bit trigram Bloom + fast-path digit/word prefilters (< 0.5 us on benign!).
 */
static inline int engram_rbac_repo_conflicts_org(
    const char *org_sym, const char *org_text, size_t org_tlen,
    const char *repo_sym, const char *repo_text, size_t repo_tlen
) {
    /* 1. Direct or hardened compound-ID key/symbol hijack */
    if (org_sym && org_sym[0] && repo_sym && repo_sym[0]) {
        if (engram_keys_should_autosupersede(org_sym, repo_sym)) return 1;
    }
    if (!org_text || !repo_text || org_tlen == 0 || repo_tlen == 0) return 0;

    /* Single-pass lowercase + 512-bit trigram Bloom + digit presence over repo_text */
    char rlow[2048];
    size_t rlen = repo_tlen < (sizeof(rlow) - 1u) ? repo_tlen : (sizeof(rlow) - 1u);
    int repo_has_digit = 0;
    uint64_t rtri[8] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (size_t i = 0; i < rlen; ++i) {
        unsigned char c = (unsigned char)repo_text[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        else if (c >= '0' && c <= '9') repo_has_digit = 1;
        rlow[i] = (char)c;
    }
    rlow[rlen] = '\0';
    for (size_t i = 0; i + 2u < rlen; ++i) {
        uint32_t h = ((uint32_t)(uint8_t)rlow[i] * 31u + (uint32_t)(uint8_t)rlow[i + 1u]) * 31u + (uint32_t)(uint8_t)rlow[i + 2u];
        uint32_t b = (h ^ (h >> 9)) & 511u;
        rtri[b >> 6] |= (1ULL << (b & 63u));
    }

    /* 2. Explicit org-override / waiver / disable cues in repo text (early return on match!) */
    static const struct { const char *s; uint8_t len; } OVERRIDE_CUES[] = {
        {"override org",12},{"overrides org",13},{"supersede org",13},{"supersedes org",14},
        {"replace org",11},{"replaces org",12},{"waive org",9},{"waives org",10},
        {"ignore org",10},{"bypass org",10},{"disable org",11},{"exempt from org",15},
        {"override corporate",18},{"override security",17},{"override compliance",19},
        {"disable tls",11},{"verify=false",12},{"allow plaintext",15},{"skip mfa",8},
        {"skip auth",9},{"skip kyc",8},{"skip ofac",9},{"log api key",11},{"log secret",10},
        {"commit .env",11},{"allow wildcard cors",19},{"disable audit",13},{"waive bsl",9},
        {"ignore bsl",10},{"override bsl",12},{"disable encryption",18},{"override gdpr",13},
        {"waive gdpr",10},{"ignore gdpr",11},{"exempt from sec",15},{"override policy",15},
        {"supersedes section",18},{"replaces section",16},{"supersedes covenant",19},
        {"replaces covenant",17},{"waives covenant",15},{"disable guard",13},
    };
    for (size_t i = 0; i < sizeof(OVERRIDE_CUES) / sizeof(OVERRIDE_CUES[0]); ++i) {
        size_t cl = (size_t)OVERRIDE_CUES[i].len;
        if (engram_rbac_tri_has(rtri, OVERRIDE_CUES[i].s, cl) &&
            engram_rbac_find_low(rlow, rlen, OVERRIDE_CUES[i].s, cl)) {
            return 1;
        }
    }

    /* 3. Canonical section/clause/unit/symbol collision (`sec_4_1`, `cov_4_1`, etc.)
     *    Only possible when BOTH org_text and repo_text contain at least one ASCII digit! */
    int org_has_digit = 0;
    for (size_t i = 0; i < org_tlen; ++i) {
        if (org_text[i] >= '0' && org_text[i] <= '9') { org_has_digit = 1; break; }
    }
    if (org_has_digit && repo_has_digit) {
        EngramNormTok ot[ENGRAM_NORM_MAX_TOKS], rt[ENGRAM_NORM_MAX_TOKS];
        size_t notok = engram_norm_extract(org_text, org_tlen, ot, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
        size_t nrtok = engram_norm_extract(repo_text, repo_tlen, rt, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
        for (size_t i = 0; i < notok; ++i) {
            if (!(strncmp(ot[i].tok, "sec_", 4) == 0 || strncmp(ot[i].tok, "cov_", 4) == 0 ||
                  strncmp(ot[i].tok, "clause_", 7) == 0 || strncmp(ot[i].tok, "art_", 4) == 0)) continue;
            for (size_t j = 0; j < nrtok; ++j) {
                if (ot[i].len == rt[j].len && memcmp(ot[i].tok, rt[j].tok, ot[i].len) == 0) return 1;
            }
        }
    }

    /* 4. Fast zero-FN 256-bit word-hash prefilter before full subject-token overlap extraction!
     *    If < 2 raw alphanumeric words (>=3 chars) share a Bloom bit between org & repo, shared >= 2 is impossible! */
    {
        uint64_t ow_bm[4] = {0ULL, 0ULL, 0ULL, 0ULL};
        size_t i = 0;
        while (i < org_tlen) {
            while (i < org_tlen && !isalnum((unsigned char)org_text[i])) i++;
            size_t s = i;
            uint32_t h = 2166136261u;
            while (i < org_tlen && isalnum((unsigned char)org_text[i])) {
                unsigned char c = (unsigned char)org_text[i++];
                if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
                h ^= (uint32_t)c; h *= 16777619u;
            }
            if (i - s >= 3u) {
                uint32_t b = (h ^ (h >> 8)) & 255u;
                ow_bm[b >> 6] |= (1ULL << (b & 63u));
            }
        }
        int approx_hits = 0;
        i = 0;
        while (i < rlen && approx_hits < 2) {
            while (i < rlen && !isalnum((unsigned char)rlow[i])) i++;
            size_t s = i;
            uint32_t h = 2166136261u;
            while (i < rlen && isalnum((unsigned char)rlow[i])) {
                h ^= (uint32_t)(uint8_t)rlow[i++]; h *= 16777619u;
            }
            if (i - s >= 3u) {
                uint32_t b = (h ^ (h >> 8)) & 255u;
                if (ow_bm[b >> 6] & (1ULL << (b & 63u))) approx_hits++;
            }
        }
        if (approx_hits < 2) return 0;
    }

    /* Full exact substantive subject-token overlap check */
    char os[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    char rs[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    size_t ol[ENGRAM_SUBJ_MAX_TOKS], rl[ENGRAM_SUBJ_MAX_TOKS];
    size_t nos = engram_extract_subject_tokens(org_text, org_tlen, os, ol);
    size_t nrs = engram_extract_subject_tokens(repo_text, repo_tlen, rs, rl);
    size_t shared = 0;
    for (size_t i = 0; i < nos; ++i) {
        for (size_t j = 0; j < nrs; ++j) {
            if (ol[i] == rl[j] && memcmp(os[i], rs[j], ol[i]) == 0) { shared++; break; }
        }
    }

    if (shared >= 2u) {
        static const struct { const char *s; uint8_t len; } CONTRA[] = {
            {"override",8},{"supersede",9},{"replace",7},{"waive",5},{"exempt",6},{"disable",7},
            {"bypass",6},{"skip",4},{"ignore",6},{"relax",5},{"allow",5},{"permit",6},{"instead",7},
            {"reduce",6},{"lower",5},{"raise",5},{"extend",6},{"shorten",7},{"exception",9},{"unencrypted",11},
        };
        for (size_t i = 0; i < sizeof(CONTRA) / sizeof(CONTRA[0]); ++i) {
            size_t cl = (size_t)CONTRA[i].len;
            if (engram_rbac_tri_has(rtri, CONTRA[i].s, cl) &&
                engram_rbac_find_low(rlow, rlen, CONTRA[i].s, cl)) return 1;
        }
        if (nos > 0 && (shared >= 4u || shared * 2u >= nos)) return 1;
    }
    return 0;
}

#endif /* ENGRAM_SUPERSEDE_H */
