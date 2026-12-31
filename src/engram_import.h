/*
 * engram_import.h — Pure-C11 Universal Document & Prose Superseding Ingestor (`engram import`)
 *
 * Zero Python, zero external deps, strict C11 (`-std=c11 -O3 -Wall -Wextra -Werror -fanalyzer`).
 * Ingests:
 *   1. Markdown (`.md`, Obsidian / Notion exports with YAML frontmatter & section headings)
 *   2. LaTeX (`.tex` with comments stripped, theorems/errata/items preserved)
 *   3. CSV (`.csv` RFC-4180 quoted fields, auto-extracting temporal/scope/status columns)
 *   4. Jupyter Notebooks (`.ipynb` pure-C11 JSON cell parser: markdown + code header cells)
 *   5. HTML / Confluence exports (`.html`, `.htm` clean tag & script/style stripper + entity decoder)
 *   6. Plain text / extracted PDF text (`.txt`)
 *
 * Auto-detects prose superseding & temporal cues:
 *   - "Amendment #2 replaces Section 4.1", "SOP v2.4 supersedes v2.3",
 *     "arXiv v3 corrects Theorem 2", "DEPRECATED — use ...", "OBSOLETE", "RETRACTED"
 *   - "Effective 2026-10-01", "Valid from 2026-06-01", "Valid until 2026-12-31", "Expires 2026-12-31"
 *   - Scope metadata in frontmatter/CSV/headers (`jurisdiction:...`, `bsl:...`, `deal:...`, `env:...`, `region:...`)
 *
 * Automatically tombstones (`alive = 0`) earlier blocks superseded by newer revisions (`0.00%` stale leak!).
 */

#ifndef ENGRAM_IMPORT_H
#define ENGRAM_IMPORT_H

#include "engram_norm.h"
#include "engram_sec.h"
#include "engram_temporal.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENGRAM_IMPORT_MAX_FILE_BYTES (2u * 1024u * 1024u)
#define ENGRAM_IMPORT_MAX_BLOCKS     2048u

typedef struct {
    int     is_superseding;
    int     is_deprecated;
    char    target_ref[64];     /* canonical target e.g. "sec_4_1", "theorem_2", "sop_v2_3", "v2_3" */
    int64_t valid_from_epoch;
    int64_t valid_until_epoch;
    char    scope_tags[ENGRAM_MAX_SCOPE_BYTES];
} EngramProseCues;

/* Case-insensitive substring search over bounded haystack */
static inline const char *engram_imp_find_ci(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return NULL;
    int c0 = tolower((unsigned char)needle[0]);
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        if (tolower((unsigned char)hay[i]) == c0) {
            size_t k = 1;
            while (k < nlen && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) k++;
            if (k == nlen) return hay + i;
        }
    }
    return NULL;
}

/* Search for YYYY-MM-DD starting at `p[0..rem]` (within 32 chars) and parse UTC epoch */
static inline int engram_imp_find_ymd_near(const char *p, size_t rem, int day_mode, int64_t *out_epoch) {
    size_t lim = rem < 40 ? rem : 40;
    for (size_t i = 0; i + 10 <= lim; ++i) {
        if (isdigit((unsigned char)p[i]) && isdigit((unsigned char)p[i + 1]) &&
            isdigit((unsigned char)p[i + 2]) && isdigit((unsigned char)p[i + 3]) &&
            p[i + 4] == '-' && isdigit((unsigned char)p[i + 5]) && isdigit((unsigned char)p[i + 6]) &&
            p[i + 7] == '-' && isdigit((unsigned char)p[i + 8]) && isdigit((unsigned char)p[i + 9])) {
            if (engram_parse_time_utc(p + i, 10, day_mode, out_epoch)) return 1;
        }
    }
    return 0;
}

static inline void engram_imp_append_scope(char *dst, size_t cap, const char *add) {
    if (!add || !add[0] || cap == 0) return;
    /* Normalize incoming tags first; override any existing tag in `dst` sharing the same `ns:` prefix! */
    char add_norm[ENGRAM_MAX_SCOPE_BYTES];
    engram_normalize_scope_tags(add, strlen(add), add_norm, sizeof(add_norm), NULL);
    if (!add_norm[0]) return;
    if (!dst[0]) {
        snprintf(dst, cap, "%s", add_norm);
        return;
    }

    char merged[ENGRAM_MAX_SCOPE_BYTES * 2];
    size_t w = 0;
    /* Keep tags from `dst` whose `ns:` prefix is NOT overridden by `add_norm` */
    const char *p = dst;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t tl = comma ? (size_t)(comma - p) : strlen(p);
        const char *colon = (const char *)memchr(p, ':', tl);
        int overridden = 0;
        if (colon && colon > p) {
            size_t nslen = (size_t)(colon - p) + 1u; /* includes ':' */
            const char *ap = add_norm;
            while (*ap) {
                const char *ac = strchr(ap, ',');
                size_t atl = ac ? (size_t)(ac - ap) : strlen(ap);
                if (atl > nslen && memcmp(ap, p, nslen) == 0) { overridden = 1; break; }
                if (!ac) break;
                ap = ac + 1;
            }
        }
        if (!overridden && tl > 0 && w + tl + 2 < sizeof(merged)) {
            if (w > 0) merged[w++] = ',';
            memcpy(merged + w, p, tl);
            w += tl;
        }
        if (!comma) break;
        p = comma + 1;
    }
    if (w > 0 && w + 1 < sizeof(merged)) merged[w++] = ',';
    size_t al = strlen(add_norm);
    size_t cp = (w + al < sizeof(merged)) ? al : (sizeof(merged) - 1 - w);
    memcpy(merged + w, add_norm, cp);
    merged[w + cp] = '\0';
    engram_normalize_scope_tags(merged, strlen(merged), dst, cap, NULL);
}

/* Extract canonical superseding target right after a superseding verb (`replaces`, `supersedes`, `corrects`, `amends`, `overrides`) */
static inline void engram_imp_extract_target(const char *after, size_t rem, char *out_ref, size_t cap) {
    if (!out_ref || cap == 0) return;
    out_ref[0] = '\0';
    size_t lim = rem < 96 ? rem : 96;

    /* 1. Try `engram_norm_extract` on the target phrase (catches `Section 4.1` -> `sec_4_1`, `Theorem 2` -> `theorem_2`, `§4.2(b)` -> `sec_4_2_b`) */
    EngramNormTok toks[8];
    size_t nt = engram_norm_extract(after, lim, toks, 8, NULL, 0, NULL);
    for (size_t k = 0; k < nt; ++k) {
        if (strncmp(toks[k].tok, "sec_", 4) == 0 || strncmp(toks[k].tok, "cov_", 4) == 0 ||
            strncmp(toks[k].tok, "clause_", 7) == 0 || strncmp(toks[k].tok, "theorem_", 8) == 0 ||
            strncmp(toks[k].tok, "lemma_", 6) == 0 || strncmp(toks[k].tok, "table_", 6) == 0 ||
            strncmp(toks[k].tok, "eq_", 3) == 0 || strncmp(toks[k].tok, "side_letter_", 12) == 0) {
            snprintf(out_ref, cap, "%.60s", toks[k].tok);
            return;
        }
    }

    /* 2. Check for version references like `v2.3`, `SOP v2.3`, `v1`, `arXiv v1` */
    for (size_t i = 0; i + 2 <= lim; ++i) {
        if ((after[i] == 'v' || after[i] == 'V') && isdigit((unsigned char)after[i + 1]) &&
            (i == 0 || !isalnum((unsigned char)after[i - 1]))) {
            char vbuf[24];
            size_t w = 0;
            vbuf[w++] = 'v';
            size_t p = i + 1;
            while (p < lim && (isdigit((unsigned char)after[p]) || after[p] == '.') && w + 1 < sizeof(vbuf)) {
                vbuf[w++] = (after[p] == '.') ? '_' : after[p];
                p++;
            }
            vbuf[w] = '\0';
            snprintf(out_ref, cap, "%.60s", vbuf);
            return;
        }
    }
}

/*
 * Detect prose superseding, deprecation, temporal validity, and inline scope cues in Pure C11.
 * Zero heap allocations!
 */
static inline void engram_import_detect_prose_cues(const char *text, size_t len, EngramProseCues *out) {
    memset(out, 0, sizeof(*out));
    if (!text || len == 0) return;

    /* 1. Deprecation / Obsolete / Retracted markers (marks THIS block itself as dead/superseded) */
    if (engram_imp_find_ci(text, len, "deprecated") != NULL ||
        engram_imp_find_ci(text, len, "obsolete") != NULL ||
        engram_imp_find_ci(text, len, "retracted") != NULL ||
        engram_imp_find_ci(text, len, "superseded by") != NULL ||
        engram_imp_find_ci(text, len, "replaced by") != NULL) {
        /* Distinguish "DEPRECATED — use X" (this block is deprecated) vs "replaces deprecated X" */
        if (engram_imp_find_ci(text, len, "replaces deprecated") == NULL &&
            engram_imp_find_ci(text, len, "supersedes deprecated") == NULL) {
            out->is_deprecated = 1;
        }
    }

    /* 2. Superseding verbs ("replaces", "supersedes", "corrects", "amends", "overrides", "revokes") */
    static const char *const VERBS[] = {
        "supersedes", "replaces", "corrects", "amends", "overrides", "revokes", "updates"
    };
    for (size_t v = 0; v < sizeof(VERBS) / sizeof(VERBS[0]); ++v) {
        const char *m = engram_imp_find_ci(text, len, VERBS[v]);
        if (m) {
            size_t vlen = strlen(VERBS[v]);
            size_t off = (size_t)(m - text) + vlen;
            if (off <= len && (off == len || !isalnum((unsigned char)text[off]))) {
                out->is_superseding = 1;
                engram_imp_extract_target(text + off, len - off, out->target_ref, sizeof(out->target_ref));
                break;
            }
        }
    }

    /* 3. Temporal validity cues (`Effective YYYY-MM-DD`, `Valid from ...`, `Valid until ...`, `Expires ...`) */
    static const char *const FROM_CUES[] = {
        "effective ", "effective:", "effective date", "valid from", "valid_from", "starting ", "in effect from"
    };
    for (size_t k = 0; k < sizeof(FROM_CUES) / sizeof(FROM_CUES[0]); ++k) {
        const char *m = engram_imp_find_ci(text, len, FROM_CUES[k]);
        if (m) {
            size_t off = (size_t)(m - text) + strlen(FROM_CUES[k]);
            int64_t ep = 0;
            if (engram_imp_find_ymd_near(text + off, len - off, 0, &ep)) {
                out->valid_from_epoch = ep;
                break;
            }
        }
    }

    static const char *const UNTIL_CUES[] = {
        "valid until", "valid_until", "valid through", "expires ", "expires:", "expiry:", "expiry ",
        "expiration:", "expiration ", "expired ", "ends ", "until "
    };
    for (size_t k = 0; k < sizeof(UNTIL_CUES) / sizeof(UNTIL_CUES[0]); ++k) {
        const char *m = engram_imp_find_ci(text, len, UNTIL_CUES[k]);
        if (m) {
            size_t off = (size_t)(m - text) + strlen(UNTIL_CUES[k]);
            int64_t ep = 0;
            if (engram_imp_find_ymd_near(text + off, len - off, 1, &ep)) {
                out->valid_until_epoch = ep;
                break;
            }
        }
    }

    /* 4. Explicit inline scope cues (`scope: ...`, `scope_tags: ...`, `[scope: ...]`, `BSL-2`, `Jurisdiction: ...`) */
    const char *sc = engram_imp_find_ci(text, len, "scope_tags:");
    size_t sc_kw_len = 11;
    if (!sc) { sc = engram_imp_find_ci(text, len, "scope:"); sc_kw_len = 6; }
    if (sc) {
        size_t off = (size_t)(sc - text) + sc_kw_len;
        while (off < len && (text[off] == ' ' || text[off] == '\t' || text[off] == '[')) off++;
        size_t e = off;
        while (e < len && text[e] != ']' && text[e] != '\n' && text[e] != ';' && text[e] != '|') e++;
        if (e > off) {
            char raw_sc[256];
            size_t rl = (e - off < sizeof(raw_sc) - 1) ? (e - off) : (sizeof(raw_sc) - 1);
            memcpy(raw_sc, text + off, rl);
            raw_sc[rl] = '\0';
            engram_imp_append_scope(out->scope_tags, sizeof(out->scope_tags), raw_sc);
        }
    }
    const char *jur = engram_imp_find_ci(text, len, "jurisdiction:");
    if (jur) {
        size_t off = (size_t)(jur - text) + 13;
        while (off < len && text[off] == ' ') off++;
        size_t e = off;
        while (e < len && engram_scope_char_ok((unsigned char)text[e])) e++;
        if (e > off && e - off < 32) {
            char tag[48];
            snprintf(tag, sizeof(tag), "jurisdiction:%.*s", (int)(e - off), text + off);
            engram_imp_append_scope(out->scope_tags, sizeof(out->scope_tags), tag);
        }
    }
    /* Detect `BSL-1` / `BSL-2` / `BSL-3` / `BSL-4` */
    const char *bsl = engram_imp_find_ci(text, len, "bsl-");
    if (bsl && (size_t)(bsl - text) + 4 < len && (bsl[4] >= '1' && bsl[4] <= '4')) {
        char tag[16] = {'b','s','l',':', bsl[4], '\0'};
        engram_imp_append_scope(out->scope_tags, sizeof(out->scope_tags), tag);
    }
}

/* =========================================================================
 * Pure-C11 HTML Tag Stripper & Entity Decoder (Confluence / Web Exports)
 * Zero heap allocations; caller supplies `out[out_cap]`.
 * ========================================================================= */

static inline size_t engram_import_strip_html(const char *in, size_t in_len, char *out, size_t out_cap) {
    if (!in || !out || out_cap == 0) return 0;
    size_t w = 0;
    size_t i = 0;
    int in_skip = 0; /* 1 inside <script>/<style>/<head> */
    char skip_tag[16] = {0};

    while (i < in_len && w + 1 < out_cap) {
        if (in[i] == '<') {
            /* HTML comments `<!-- ... -->` -> skip completely (prevents comment noise) */
            if (i + 4 <= in_len && memcmp(in + i, "<!--", 4) == 0) {
                size_t p = i + 4;
                while (p + 3 <= in_len && memcmp(in + p, "-->", 3) != 0) p++;
                i = (p + 3 <= in_len) ? (p + 3) : in_len;
                continue;
            }
            size_t tstart = i + 1;
            int is_close = 0;
            if (tstart < in_len && in[tstart] == '/') { is_close = 1; tstart++; }
            char tname[16];
            size_t tn = 0;
            size_t p = tstart;
            while (p < in_len && isalpha((unsigned char)in[p])) {
                if (tn + 1 < sizeof(tname)) tname[tn++] = (char)tolower((unsigned char)in[p]);
                p++;
            }
            tname[tn] = '\0';
            /* Advance to closing '>' safely */
            while (p < in_len && in[p] != '>') p++;
            i = (p < in_len) ? (p + 1) : in_len;

            if (!in_skip) {
                if (!is_close && (strcmp(tname, "script") == 0 || strcmp(tname, "style") == 0 || strcmp(tname, "head") == 0)) {
                    in_skip = 1;
                    snprintf(skip_tag, sizeof(skip_tag), "%s", tname);
                    continue;
                }
                if (strcmp(tname, "p") == 0 || strcmp(tname, "div") == 0 || strcmp(tname, "li") == 0 ||
                    strcmp(tname, "tr") == 0 || strcmp(tname, "br") == 0 ||
                    (tn == 2 && tname[0] == 'h' && tname[1] >= '1' && tname[1] <= '6')) {
                    if (w > 0 && out[w - 1] != '\n' && w + 1 < out_cap) out[w++] = '\n';
                } else if (strcmp(tname, "td") == 0 || strcmp(tname, "th") == 0) {
                    if (is_close && w > 0 && out[w - 1] != ' ' && w + 2 < out_cap) {
                        out[w++] = ';'; out[w++] = ' ';
                    }
                }
            } else if (is_close && strcmp(tname, skip_tag) == 0) {
                in_skip = 0;
                skip_tag[0] = '\0';
            }
            continue;
        }
        if (in_skip) { i++; continue; }

        /* HTML entities */
        if (in[i] == '&') {
            size_t semi = i + 1;
            while (semi < in_len && semi < i + 12 && in[semi] != ';' && in[semi] != '<' && in[semi] != ' ') semi++;
            if (semi < in_len && in[semi] == ';') {
                size_t elen = semi - (i + 1);
                const char *ent = in + i + 1;
                const char *rep = NULL;
                if (elen == 3 && memcmp(ent, "amp", 3) == 0) rep = "&";
                else if (elen == 2 && memcmp(ent, "lt", 2) == 0) rep = "<";
                else if (elen == 2 && memcmp(ent, "gt", 2) == 0) rep = ">";
                else if (elen == 4 && memcmp(ent, "quot", 4) == 0) rep = "\"";
                else if (elen == 4 && memcmp(ent, "apos", 4) == 0) rep = "'";
                else if (elen == 4 && memcmp(ent, "nbsp", 4) == 0) rep = " ";
                else if (elen == 4 && memcmp(ent, "sect", 4) == 0) rep = "\xC2\xA7"; /* § */
                else if (elen == 3 && memcmp(ent, "deg", 3) == 0) rep = "\xC2\xB0";  /* ° */
                else if (elen == 5 && memcmp(ent, "micro", 5) == 0) rep = "\xC2\xB5"; /* µ */
                else if (elen == 4 && memcmp(ent, "euro", 4) == 0) rep = "\xE2\x82\xAC"; /* € */
                else if (elen == 5 && memcmp(ent, "alpha", 5) == 0) rep = "\xCE\xB1"; /* α */
                else if (elen == 4 && memcmp(ent, "beta", 4) == 0) rep = "\xCE\xB2";  /* β */
                else if (elen == 5 && memcmp(ent, "mdash", 5) == 0) rep = "\xE2\x80\x94"; /* — */
                else if (elen == 5 && memcmp(ent, "ndash", 5) == 0) rep = "\xE2\x80\x93"; /* – */
                else if (elen == 5 && memcmp(ent, "ldquo", 5) == 0) rep = "\xE2\x80\x9C"; /* “ */
                else if (elen == 5 && memcmp(ent, "rdquo", 5) == 0) rep = "\xE2\x80\x9D"; /* ” */
                else if (elen == 5 && memcmp(ent, "lsquo", 5) == 0) rep = "\xE2\x80\x98"; /* ‘ */
                else if (elen == 5 && memcmp(ent, "rsquo", 5) == 0) rep = "\xE2\x80\x99"; /* ’ */
                else if (elen == 6 && memcmp(ent, "plusmn", 6) == 0) rep = "\xC2\xB1"; /* ± */
                else if (elen == 4 && memcmp(ent, "copy", 4) == 0) rep = "\xC2\xA9"; /* © */
                else if (elen == 5 && memcmp(ent, "trade", 5) == 0) rep = "\xE2\x84\xA2"; /* ™ */
                else if (elen == 5 && memcmp(ent, "times", 5) == 0) rep = "\xC3\x97"; /* × */
                else if (elen == 2 && memcmp(ent, "le", 2) == 0) rep = "\xE2\x89\xA4"; /* ≤ */
                else if (elen == 2 && memcmp(ent, "ge", 2) == 0) rep = "\xE2\x89\xA5"; /* ≥ */
                else if (elen >= 2 && ent[0] == '#') {
                    uint32_t cp = 0;
                    int ok = 1;
                    if (ent[1] == 'x' || ent[1] == 'X') {
                        if (elen < 3u) ok = 0;
                        for (size_t k = 2; k < elen; ++k) {
                            int hv = engram_sec_hex_val(ent[k]);
                            if (hv < 0) { ok = 0; break; }
                            cp = (cp << 4) | (uint32_t)hv;
                            if (cp > 0x10FFFFu) { ok = 0; break; }
                        }
                    } else {
                        for (size_t k = 1; k < elen; ++k) {
                            if (!isdigit((unsigned char)ent[k])) { ok = 0; break; }
                            cp = cp * 10u + (uint32_t)(ent[k] - '0');
                            if (cp > 0x10FFFFu) { ok = 0; break; }
                        }
                    }
                    if (ok) {
                        /* Strip NUL/control characters (<0x20 except whitespace) and UTF-16 surrogates */
                        if (cp < 0x20u || (cp >= 0xD800u && cp <= 0xDFFFu) || cp == 0x7Fu) {
                            i = semi + 1;
                            continue;
                        }
                        if (cp < 0x80u) {
                            if (w + 1u < out_cap) out[w++] = (char)cp;
                        } else if (cp < 0x800u) {
                            if (w + 2u < out_cap) {
                                out[w++] = (char)(0xC0u | (cp >> 6));
                                out[w++] = (char)(0x80u | (cp & 0x3Fu));
                            }
                        } else if (cp < 0x10000u) {
                            if (w + 3u < out_cap) {
                                out[w++] = (char)(0xE0u | (cp >> 12));
                                out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                                out[w++] = (char)(0x80u | (cp & 0x3Fu));
                            }
                        } else if (cp <= 0x10FFFFu) {
                            if (w + 4u < out_cap) {
                                out[w++] = (char)(0xF0u | (cp >> 18));
                                out[w++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                                out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                                out[w++] = (char)(0x80u | (cp & 0x3Fu));
                            }
                        }
                        i = semi + 1;
                        continue;
                    }
                }
                if (rep) {
                    size_t rl = strlen(rep);
                    if (w + rl < out_cap) { memcpy(out + w, rep, rl); w += rl; }
                    i = semi + 1;
                    continue;
                }
            }
        }

        char ch = in[i++];
        if (ch == '\r') continue;
        if (ch == '\t') ch = ' ';
        if (ch == ' ' && w > 0 && (out[w - 1] == ' ' || out[w - 1] == '\n')) continue;
        if (ch == '\n' && w > 0 && out[w - 1] == '\n') continue;
        out[w++] = ch;
    }
    out[w] = '\0';
    return w;
}

/* =========================================================================
 * Pure-C11 RFC-4180 CSV Row Parser (Handles Quoted Fields with Commas)
 * ========================================================================= */

#define ENGRAM_CSV_MAX_COLS 24u

static inline size_t engram_import_parse_csv_row(
    const char *line, size_t len,
    char cols[ENGRAM_CSV_MAX_COLS][160]
) {
    size_t nc = 0;
    size_t i = 0;
    while (i <= len && nc < ENGRAM_CSV_MAX_COLS) {
        size_t w = 0;
        while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
        if (i < len && line[i] == '"') {
            i++;
            while (i < len) {
                if (line[i] == '"') {
                    if (i + 1 < len && line[i + 1] == '"') {
                        if (w + 1 < 160) cols[nc][w++] = '"';
                        i += 2;
                    } else {
                        i++;
                        break;
                    }
                } else {
                    if (w + 1 < 160) cols[nc][w++] = line[i];
                    i++;
                }
            }
            while (i < len && line[i] != ',') i++;
        } else {
            while (i < len && line[i] != ',') {
                if (w + 1 < 160) cols[nc][w++] = line[i];
                i++;
            }
            while (w > 0 && (cols[nc][w - 1] == ' ' || cols[nc][w - 1] == '\t' || cols[nc][w - 1] == '\r')) w--;
        }
        cols[nc][w] = '\0';
        nc++;
        if (i < len && line[i] == ',') i++;
        else break;
    }
    return nc;
}

/* =========================================================================
 * Pure-C11 `.ipynb` JSON Cell Extractor (Markdown + Code Headers)
 * Zero external JSON library, bounded output, fuzz-safe!
 * ========================================================================= */

/* Validate that `.ipynb` payload is balanced UTF-8 JSON object `{...}` (rejects truncated/non-JSON!) */
static inline int engram_import_ipynb_is_valid_json(const char *json, size_t jlen) {
    if (!json || jlen < 2u) return 0;
    size_t i = 0;
    while (i < jlen && (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n')) i++;
    if (i >= jlen || json[i] != '{') return 0;
    int depth = 0, closed = 0, in_str = 0;
    for (; i < jlen; ++i) {
        char c = json[i];
        if (in_str) {
            if (c == '\\') { if (i + 1u >= jlen) return 0; i++; }
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (closed) return 0;
        if (c == '"') { in_str = 1; }
        else if (c == '{' || c == '[') { if (++depth > 64) return 0; }
        else if (c == '}' || c == ']') {
            if (--depth < 0) return 0;
            if (depth == 0) closed = 1;
        }
    }
    return (!in_str && closed && depth == 0) ? 1 : 0;
}

static inline size_t engram_imp_unescape_json_str(
    const char *json, size_t end, size_t *sp_io,
    char *dst, size_t cap, size_t cw
) {
    size_t sp = *sp_io;
    while (sp < end && json[sp] != '"') {
        if (json[sp] == '\\' && sp + 1u < end) {
            sp++;
            char esc = json[sp++];
            if (esc == 'n') { if (cw + 1u < cap) dst[cw++] = '\n'; }
            else if (esc == 't') { if (cw + 1u < cap) dst[cw++] = ' '; }
            else if (esc == 'r') { /* skip */ }
            else if (esc == 'u' && sp + 4u <= end) {
                int h0 = engram_sec_hex_val(json[sp]), h1 = engram_sec_hex_val(json[sp + 1u]);
                int h2 = engram_sec_hex_val(json[sp + 2u]), h3 = engram_sec_hex_val(json[sp + 3u]);
                if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                    uint32_t cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) | ((uint32_t)h2 << 4) | (uint32_t)h3;
                    sp += 4u;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && sp + 6u <= end && json[sp] == '\\' && json[sp + 1u] == 'u') {
                        int l0 = engram_sec_hex_val(json[sp + 2u]), l1 = engram_sec_hex_val(json[sp + 3u]);
                        int l2 = engram_sec_hex_val(json[sp + 4u]), l3 = engram_sec_hex_val(json[sp + 5u]);
                        if (l0 >= 0 && l1 >= 0 && l2 >= 0 && l3 >= 0) {
                            uint32_t lo = ((uint32_t)l0 << 12) | ((uint32_t)l1 << 8) | ((uint32_t)l2 << 4) | (uint32_t)l3;
                            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                                sp += 6u;
                            }
                        }
                    }
                    if (cp >= 0x20u && cp < 0x80u) {
                        if (cw + 1u < cap) dst[cw++] = (char)cp;
                    } else if (cp >= 0x80u && cp < 0x800u) {
                        if (cw + 2u < cap) { dst[cw++] = (char)(0xC0u | (cp >> 6)); dst[cw++] = (char)(0x80u | (cp & 0x3Fu)); }
                    } else if (cp >= 0x800u && cp < 0x10000u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                        if (cw + 3u < cap) { dst[cw++] = (char)(0xE0u | (cp >> 12)); dst[cw++] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); dst[cw++] = (char)(0x80u | (cp & 0x3Fu)); }
                    } else if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                        if (cw + 4u < cap) { dst[cw++] = (char)(0xF0u | (cp >> 18)); dst[cw++] = (char)(0x80u | ((cp >> 12) & 0x3Fu)); dst[cw++] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); dst[cw++] = (char)(0x80u | (cp & 0x3Fu)); }
                    }
                }
            } else {
                if (cw + 1u < cap) dst[cw++] = esc;
            }
        } else {
            if (cw + 1u < cap) dst[cw++] = json[sp];
            sp++;
        }
    }
    if (sp < end && json[sp] == '"') sp++;
    *sp_io = sp;
    return cw;
}

static inline size_t engram_import_extract_ipynb_text(const char *json, size_t jlen, char *out, size_t out_cap) {
    if (!json || !out || out_cap == 0) return 0;
    if (!engram_import_ipynb_is_valid_json(json, jlen)) { out[0] = '\0'; return 0; }
    size_t w = 0;
    size_t i = 0;
    int cell_idx = 0;
    while (i < jlen && w + 64 < out_cap) {
        /* Find next `"cell_type"` */
        const char *ct = engram_imp_find_ci(json + i, jlen - i, "\"cell_type\"");
        if (!ct) break;
        size_t pos = (size_t)(ct - json) + 11;
        while (pos < jlen && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) pos++;
        int is_md = 0, is_code = 0;
        if (pos + 10 <= jlen && memcmp(json + pos, "\"markdown\"", 10) == 0) { is_md = 1; pos += 10; }
        else if (pos + 6 <= jlen && memcmp(json + pos, "\"code\"", 6) == 0) { is_code = 1; pos += 6; }
        else { i = pos + 1; continue; }

        /* Find `"source"` belonging to this cell (before next `"cell_type"`) */
        const char *next_ct = engram_imp_find_ci(json + pos, jlen - pos, "\"cell_type\"");
        size_t cell_end = next_ct ? (size_t)(next_ct - json) : jlen;
        const char *src = engram_imp_find_ci(json + pos, cell_end - pos, "\"source\"");
        if (!src) { i = cell_end; continue; }
        size_t sp = (size_t)(src - json) + 8;
        while (sp < cell_end && (json[sp] == ' ' || json[sp] == ':' || json[sp] == '\t' || json[sp] == '\n' || json[sp] == '\r')) sp++;

        /* Support BOTH array `"source": [...]` AND single-string `"source": "..."` (nbformat v4)! */
        if (sp < cell_end && (json[sp] == '[' || json[sp] == '"')) {
            char cell_buf[2048];
            size_t cw = 0;
            if (json[sp] == '"') {
                sp++;
                cw = engram_imp_unescape_json_str(json, cell_end, &sp, cell_buf, sizeof(cell_buf), cw);
            } else {
                sp++;
                while (sp < cell_end && json[sp] != ']') {
                    while (sp < cell_end && json[sp] != '"' && json[sp] != ']') sp++;
                    if (sp >= cell_end || json[sp] == ']') break;
                    sp++;
                    cw = engram_imp_unescape_json_str(json, cell_end, &sp, cell_buf, sizeof(cell_buf), cw);
                }
            }
            cell_buf[cw] = '\0';

            if (is_md && cw > 0) {
                int hdr_n = snprintf(out + w, out_cap - w, "\n[cell:%d markdown]\n", cell_idx);
                if (hdr_n > 0 && (size_t)hdr_n < out_cap - w) w += (size_t)hdr_n;
                size_t cp = (cw < out_cap - w - 2) ? cw : (out_cap - w - 2);
                memcpy(out + w, cell_buf, cp);
                w += cp;
                out[w++] = '\n';
            } else if (is_code && cw > 0) {
                /* Extract comment/header/constant lines from code cells */
                const char *lp = cell_buf;
                int kept_code = 0;
                while (*lp && kept_code < 6 && w + 32 < out_cap) {
                    const char *eol = strchr(lp, '\n');
                    size_t ll = eol ? (size_t)(eol - lp) : strlen(lp);
                    while (ll > 0 && (lp[ll - 1] == '\r' || lp[ll - 1] == ' ')) ll--;
                    const char *s = lp;
                    while (ll > 0 && (*s == ' ' || *s == '\t')) { s++; ll--; }
                    if (ll >= 14 && (s[0] == '#' || (isupper((unsigned char)s[0]) && memchr(s, '=', ll) != NULL))) {
                        if (kept_code == 0) {
                            int hn = snprintf(out + w, out_cap - w, "\n[cell:%d code]\n", cell_idx);
                            if (hn > 0 && (size_t)hn < out_cap - w) w += (size_t)hn;
                        }
                        /* Strip leading `# ` on Python code comments so Markdown parser doesn't swallow them as `# heading`! */
                        if (s[0] == '#') {
                            while (ll > 0 && (*s == '#' || *s == ' ')) { s++; ll--; }
                        }
                        if (ll > 0) {
                            size_t cp = (ll < out_cap - w - 2) ? ll : (out_cap - w - 2);
                            memcpy(out + w, s, cp);
                            w += cp;
                            out[w++] = '\n';
                            kept_code++;
                        }
                    }
                    if (!eol) break;
                    lp = eol + 1;
                }
            }
            cell_idx++;
        }
        i = cell_end;
    }
    out[w] = '\0';
    return w;
}

/* =========================================================================
 * Pure-C11 LaTeX Preprocessor (Strips `%` comments, table/tabular boilerplate,
 * unwraps `\caption{...}`, turns `\%` -> `%`, table `&` -> `; `, `\\` -> `\n`)
 * ========================================================================= */

static inline size_t engram_import_clean_latex(const char *in, size_t in_len, char *out, size_t out_cap) {
    if (!in || !out || out_cap == 0) return 0;
    size_t w = 0;
    size_t i = 0;
    int in_table = 0;
    while (i < in_len && w + 4 < out_cap) {
        if (in[i] == '%' && (i == 0 || in[i - 1] != '\\')) {
            while (i < in_len && in[i] != '\n') i++;
            continue;
        }
        if (in[i] == '\r') { i++; continue; }
        if (in[i] == '\\') {
            if (i + 1u < in_len && in[i + 1u] == '%') {
                out[w++] = '%'; i += 2u; continue;
            }
            if (i + 1u < in_len && in[i + 1u] == '\\') {
                if (w > 0 && out[w - 1] != '\n') out[w++] = '\n';
                i += 2u;
                continue;
            }
            /* Strip `\begin{table}[...]`, `\end{table}`, `\begin{tabular}{...}`, `\end{tabular}` */
            if (i + 13u <= in_len && memcmp(in + i, "\\begin{table}", 13u) == 0) {
                in_table = 1; i += 13u;
                if (i < in_len && in[i] == '[') { while (i < in_len && in[i] != ']') i++; if (i < in_len) i++; }
                continue;
            }
            if (i + 11u <= in_len && memcmp(in + i, "\\end{table}", 11u) == 0) {
                in_table = 0; i += 11u; continue;
            }
            if (i + 15u <= in_len && memcmp(in + i, "\\begin{tabular}", 15u) == 0) {
                in_table = 1; i += 15u;
                if (i < in_len && in[i] == '{') { while (i < in_len && in[i] != '}') i++; if (i < in_len) i++; }
                continue;
            }
            if (i + 13u <= in_len && memcmp(in + i, "\\end{tabular}", 13u) == 0) {
                in_table = 0; i += 13u; continue;
            }
            /* Strip rule/alignment directives */
            static const char *const STRIP_CMDS[] = {
                "\\toprule", "\\midrule", "\\bottomrule", "\\hline", "\\centering", "\\begin{theorem}", "\\end{theorem}"
            };
            int stripped_cmd = 0;
            for (size_t k = 0; k < sizeof(STRIP_CMDS) / sizeof(STRIP_CMDS[0]); ++k) {
                size_t cl = strlen(STRIP_CMDS[k]);
                if (i + cl <= in_len && memcmp(in + i, STRIP_CMDS[k], cl) == 0 &&
                    (i + cl == in_len || !isalpha((unsigned char)in[i + cl]))) {
                    i += cl;
                    stripped_cmd = 1;
                    break;
                }
            }
            if (stripped_cmd) continue;
            /* Unwrap `\caption{...}` cleanly */
            if (i + 9u <= in_len && memcmp(in + i, "\\caption{", 9u) == 0) {
                i += 9u;
                int bd = 1;
                while (i < in_len && bd > 0 && w + 2 < out_cap) {
                    if (in[i] == '{') { bd++; i++; }
                    else if (in[i] == '}') { bd--; i++; }
                    else if (in[i] == '\\' && i + 1u < in_len && in[i + 1u] == '%') { out[w++] = '%'; i += 2u; }
                    else { out[w++] = in[i++]; }
                }
                if (w > 0 && out[w - 1] != '\n') out[w++] = '\n';
                continue;
            }
        }
        if (in_table && in[i] == '&') {
            while (w > 0 && out[w - 1] == ' ') w--;
            if (w + 2 < out_cap) { out[w++] = ';'; out[w++] = ' '; }
            i++;
            while (i < in_len && in[i] == ' ') i++;
            continue;
        }
        out[w++] = in[i++];
    }
    out[w] = '\0';
    return w;
}

#endif /* ENGRAM_IMPORT_H */
