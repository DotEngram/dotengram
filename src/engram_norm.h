/*
 * engram_norm.h — Universal Bio / Legal / Finance / Math Symbol & Unit Normalizer
 *
 * Pure C11, ZERO external dependencies, ZERO heap allocations (`0` malloc/calloc/realloc),
 * single linear pass (< 5 us typical), `-std=c11 -O3 -Wall -Wextra -Werror -Wpedantic -fanalyzer`.
 *
 * Canonicalizes:
 *   1. Bio / Chem / Lab precision:
 *      - Case-sensitive SI units (`uM`/`µM` vs `mM`, `ug`/`µg` vs `mg`, `nM` vs `pM`, `uL`/`µL` vs `mL`,
 *        `um`/`µm` vs `mm`/`nm`, `mW` vs `MW`, `ug/mL` vs `mg/mL`, `M` molar, `eV`, `ppm`, `rpm`, `kHz`/`MHz`)
 *      - Temperatures (`4°C`/`4C` -> `temp_4c`, `-20°C`/`-20C` -> `temp_neg20c`, `-80°C` -> `temp_neg80c`)
 *      - pH (`pH 7.4`/`pH=7.40` -> `ph_7_4`)
 *      - Compound chemical/gene/cell-line IDs (`CRISPR-Cas12a`, `HEK293T`, `PBS-T`, `DMSO`, `MgCl2`, etc.)
 *   2. Finance / Legal precision:
 *      - Section/clause/covenant refs (`§4.2(b)` / `Section 4.2(b)` / `Sec. 4.2b` -> `sec_4_2_b`)
 *      - Basis points (`50 bps` / `50bps` -> `50bps`), leverage/coverage multiples (`4.25x` -> `mult_4_25x`)
 *      - Side letters & amendments (`Side Letter #3` -> `side_letter_3`, `Amendment No. 2` -> `amendment_2`)
 *      - Currency + magnitude (`$25M` -> `usd_25m`, `€10M` -> `eur_10m`, `$250,000` -> `usd_250000` + `usd_250k`)
 *   3. Research Papers / Math precision:
 *      - LaTeX & Unicode Greek (`\alpha`/`α` -> `alpha`, `\beta`/`β` -> `beta`, ...)
 *      - Norms (`\ell_2`/`L_2`/`ℓ2` -> `l2`, `\ell_1`/`L_1`/`ℓ1` -> `l1`, `\ell_\infty`/`L_inf` -> `linf`)
 *      - Structural refs (`Theorem 3.2` -> `theorem_3_2`, `Table 4` -> `table_4`, `Eq. (7)` -> `eq_7`)
 */

#ifndef ENGRAM_NORM_H
#define ENGRAM_NORM_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ENGRAM_NORM_MAX_TOKS 64u
#define ENGRAM_NORM_TOK_CAP  48u

typedef struct {
    char     tok[ENGRAM_NORM_TOK_CAP];
    uint16_t len;
    float    weight;
    uint8_t  is_single;
} EngramNormTok;

static inline int engram_norm_is_alnum(unsigned char c) {
    return isalnum(c) || c == '_';
}

static inline int engram_norm_bound_before(const char *s, size_t pos) {
    if (pos == 0) return 1;
    unsigned char prev = (unsigned char)s[pos - 1];
    return !engram_norm_is_alnum(prev);
}

static inline int engram_norm_bound_after(const char *s, size_t len, size_t pos) {
    if (pos >= len) return 1;
    unsigned char nxt = (unsigned char)s[pos];
    return !engram_norm_is_alnum(nxt);
}

static inline int engram_norm_ci_prefix(const char *s, size_t rem, const char *lit, size_t lit_len) {
    if (rem < lit_len) return 0;
    for (size_t i = 0; i < lit_len; ++i) {
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i])) return 0;
    }
    return 1;
}

static inline void engram_norm_push(
    EngramNormTok *arr, size_t *cnt, size_t max_toks,
    const char *s, size_t len, float w, uint8_t is_single
) {
    if (!arr || !cnt || len == 0 || len >= ENGRAM_NORM_TOK_CAP) return;
    for (size_t i = 0; i < *cnt; ++i) {
        if ((size_t)arr[i].len == len && memcmp(arr[i].tok, s, len) == 0) {
            if (w > arr[i].weight) arr[i].weight = w;
            return;
        }
    }
    if (*cnt < max_toks) {
        memcpy(arr[*cnt].tok, s, len);
        arr[*cnt].tok[len] = '\0';
        arr[*cnt].len = (uint16_t)len;
        arr[*cnt].weight = w;
        arr[*cnt].is_single = is_single;
        (*cnt)++;
    }
}

/* Format numeric string: strip commas, map '.' -> '_', optionally strip trailing fractional zeros */
static inline size_t engram_norm_fmt_num(
    const char *s, size_t slen, int strip_frac_zeros,
    char *out, size_t cap
) {
    if (cap == 0) return 0;
    size_t w = 0;
    int has_dot = 0;
    for (size_t i = 0; i < slen && w + 1 < cap; ++i) {
        if (s[i] == ',') continue;
        if (s[i] == '.') {
            if (!has_dot) { out[w++] = '_'; has_dot = 1; }
        } else if (isdigit((unsigned char)s[i])) {
            out[w++] = s[i];
        }
    }
    if (strip_frac_zeros && has_dot) {
        while (w > 1 && out[w - 1] == '0') w--;
        if (w > 1 && out[w - 1] == '_') w--;
    }
    out[w] = '\0';
    return w;
}

/* Parse a dotted/parenthesized reference like `4.2(b)` / `4.2b` / `4.2 b` / `(7)` -> `4_2_b` / `7` */
static inline size_t engram_norm_parse_ref(const char *s, size_t len, size_t pos, char *out, size_t cap, size_t *end_out) {
    size_t i = pos;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '~' || s[i] == '#' || s[i] == ':')) i++;
    /* Optional "No." / "No" / "v" prefix before number */
    if (i + 3 <= len && engram_norm_ci_prefix(s + i, len - i, "no.", 3)) {
        i += 3;
        while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    } else if (i + 3 <= len && engram_norm_ci_prefix(s + i, len - i, "no ", 3)) {
        i += 3;
        while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    }
    int open_p = 0;
    if (i < len && s[i] == '(') { open_p = 1; i++; }
    if (i >= len || !isdigit((unsigned char)s[i])) return 0;

    size_t w = 0;
    while (i < len && isdigit((unsigned char)s[i]) && w + 1 < cap) out[w++] = s[i++];
    /* Optional `.digits` segments (e.g. 4.2.1) */
    while (i + 1 < len && s[i] == '.' && isdigit((unsigned char)s[i + 1]) && w + 2 < cap) {
        out[w++] = '_';
        i++;
        while (i < len && isdigit((unsigned char)s[i]) && w + 1 < cap) out[w++] = s[i++];
    }
    /* Optional sub-clause letter: `(b)` or `b` or ` (b)` */
    size_t save = i;
    if (i < len && s[i] == ' ' && i + 2 < len && s[i + 1] == '(' && isalpha((unsigned char)s[i + 2])) i++;
    if (i + 2 < len && s[i] == '(' && isalpha((unsigned char)s[i + 1]) && s[i + 2] == ')') {
        if (w + 2 < cap) {
            out[w++] = '_';
            out[w++] = (char)tolower((unsigned char)s[i + 1]);
        }
        i += 3;
    } else if (i < len && isalpha((unsigned char)s[i]) &&
               (i + 1 == len || !isalpha((unsigned char)s[i + 1]))) {
        /* Single trailing letter like `4.2b` or `Fig. 2a` */
        if (w + 2 < cap) {
            out[w++] = '_';
            out[w++] = (char)tolower((unsigned char)s[i]);
        }
        i++;
    } else {
        i = save;
    }
    if (open_p && i < len && s[i] == ')') i++;
    out[w] = '\0';
    if (end_out) *end_out = i;
    return w;
}

/* Match exact case-sensitive SI unit at s[pos..len]. Returns unit canonical suffix (e.g. "um", "mm", "ug_ml") and consumes length. */
static inline const char *engram_norm_match_si_unit(
    const char *s, size_t len, size_t pos, int has_leading_num, size_t *consumed_out
) {
    if (pos >= len) return NULL;
    size_t rem = len - pos;
    const unsigned char *u = (const unsigned char *)(s + pos);

    /* Detect micro prefix: UTF-8 U+00B5 (C2 B5), U+03BC (CE BC), or ASCII 'u' */
    size_t pfx_len = 0;
    char pfx_kind = 0; /* 'u'=micro, 'm'=milli, 'n'=nano, 'p'=pico, 'f'=femto, 'k'=kilo, 'M'=mega, 'G'=giga */
    if (rem >= 2 && ((u[0] == 0xC2u && u[1] == 0xB5u) || (u[0] == 0xCEu && u[1] == 0xBCu))) {
        pfx_len = 2; pfx_kind = 'u';
    } else if (s[pos] == 'u') { pfx_len = 1; pfx_kind = 'u'; }
    else if (s[pos] == 'm')   { pfx_len = 1; pfx_kind = 'm'; }
    else if (s[pos] == 'n')   { pfx_len = 1; pfx_kind = 'n'; }
    else if (s[pos] == 'p')   { pfx_len = 1; pfx_kind = 'p'; }
    else if (s[pos] == 'f')   { pfx_len = 1; pfx_kind = 'f'; }
    else if (s[pos] == 'k')   { pfx_len = 1; pfx_kind = 'k'; }
    else if (s[pos] == 'M')   { pfx_len = 1; pfx_kind = 'M'; }
    else if (s[pos] == 'G')   { pfx_len = 1; pfx_kind = 'G'; }

    if (pfx_len > 0 && pos + pfx_len < len) {
        const char *b = s + pos + pfx_len;
        size_t brem = len - (pos + pfx_len);

        /* Compound concentration: `<pfx>g/mL` or `<pfx>g/ml` or `<pfx>g/uL` */
        if (brem >= 4 && b[0] == 'g' && b[1] == '/' && b[2] == 'm' && (b[3] == 'L' || b[3] == 'l') &&
            engram_norm_bound_after(s, len, pos + pfx_len + 4)) {
            *consumed_out = pfx_len + 4;
            if (pfx_kind == 'u') return "ug_ml";
            if (pfx_kind == 'm') return "mg_ml";
            if (pfx_kind == 'n') return "ng_ml";
            if (pfx_kind == 'p') return "pg_ml";
        }
        /* `<pfx>mol` */
        if (brem >= 3 && b[0] == 'm' && b[1] == 'o' && b[2] == 'l' &&
            engram_norm_bound_after(s, len, pos + pfx_len + 3)) {
            *consumed_out = pfx_len + 3;
            if (pfx_kind == 'u') return "umol";
            if (pfx_kind == 'm') return "mmol";
            if (pfx_kind == 'n') return "nmol";
            if (pfx_kind == 'p') return "pmol";
        }
        /* `<pfx>Hz` */
        if (brem >= 2 && b[0] == 'H' && b[1] == 'z' &&
            engram_norm_bound_after(s, len, pos + pfx_len + 2)) {
            *consumed_out = pfx_len + 2;
            if (pfx_kind == 'k') return "khz";
            if (pfx_kind == 'M') return "mhz";
            if (pfx_kind == 'G') return "ghz";
        }
        /* `<pfx>Pa` */
        if (brem >= 2 && b[0] == 'P' && b[1] == 'a' &&
            engram_norm_bound_after(s, len, pos + pfx_len + 2)) {
            *consumed_out = pfx_len + 2;
            if (pfx_kind == 'k') return "kpa";
            if (pfx_kind == 'M') return "mpa";
        }
        /* `kDa` */
        if (pfx_kind == 'k' && brem >= 2 && b[0] == 'D' && b[1] == 'a' &&
            engram_norm_bound_after(s, len, pos + pfx_len + 2)) {
            *consumed_out = pfx_len + 2;
            return "kda";
        }
        /* Single-letter base units (exact case!) */
        if (brem >= 1 && engram_norm_bound_after(s, len, pos + pfx_len + 1)) {
            char c = b[0];
            *consumed_out = pfx_len + 1;
            if (pfx_kind == 'u') {
                if (c == 'M') return "um";
                if (c == 'g') return "ug";
                if (c == 'L' || c == 'l') return "ul";
                if (c == 'm') return "umeter";
                if (c == 's' && (has_leading_num || pfx_len == 2)) return "us";
                if (c == 'W') return "uw";
            } else if (pfx_kind == 'm') {
                if (c == 'M') return "mm";
                if (c == 'g') return "mg";
                if (c == 'L' || c == 'l') return "ml";
                if (c == 'm' && has_leading_num) return "mmeter";
                if (c == 's' && has_leading_num) return "ms";
                if (c == 'W') return "mw";
                if (c == 'V') return "mv";
                if (c == 'K') return "mk";
            } else if (pfx_kind == 'n') {
                if (c == 'M') return "nm";
                if (c == 'g') return "ng";
                if (c == 'L' || c == 'l') return "nl";
                if (c == 'm' && has_leading_num) return "nmeter";
                if (c == 's' && has_leading_num) return "ns";
            } else if (pfx_kind == 'p') {
                if (c == 'M') return "pm";
                if (c == 'g') return "pg";
                if (c == 'L' || c == 'l') return "pl";
            } else if (pfx_kind == 'f') {
                if (c == 'M') return "fm";
                if (c == 's' && has_leading_num) return "fs";
            } else if (pfx_kind == 'M') {
                if (c == 'W') return "megaw";
            } else if (pfx_kind == 'k') {
                if (c == 'g' && has_leading_num) return "kg";
            }
        }
    }

    /* Standalone base units (require leading number to avoid false fires in prose/code) */
    if (has_leading_num) {
        if (rem >= 1 && s[pos] == 'M' && engram_norm_bound_after(s, len, pos + 1)) {
            *consumed_out = 1;
            return "molar";
        }
        if (rem >= 2 && s[pos] == 'e' && s[pos + 1] == 'V' && engram_norm_bound_after(s, len, pos + 2)) {
            *consumed_out = 2;
            return "ev";
        }
        if (rem >= 3 && s[pos] == 'p' && s[pos + 1] == 'p' && s[pos + 2] == 'm' && engram_norm_bound_after(s, len, pos + 3)) {
            *consumed_out = 3;
            return "ppm";
        }
        if (rem >= 3 && s[pos] == 'r' && s[pos + 1] == 'p' && s[pos + 2] == 'm' && engram_norm_bound_after(s, len, pos + 3)) {
            *consumed_out = 3;
            return "rpm";
        }
        if (rem >= 2 && s[pos] == 'b' && s[pos + 1] == 'p' && engram_norm_bound_after(s, len, pos + 2)) {
            *consumed_out = 2;
            return "bp";
        }
        if (rem >= 1 && s[pos] == 'K' && engram_norm_bound_after(s, len, pos + 1)) {
            *consumed_out = 1;
            return "kelvin";
        }
    }
    return NULL;
}

static inline const char *engram_norm_greek_utf8(uint32_t cp) {
    switch (cp) {
        case 0x0391u: case 0x03B1u: return "alpha";
        case 0x0392u: case 0x03B2u: return "beta";
        case 0x0393u: case 0x03B3u: return "gamma";
        case 0x0394u: case 0x03B4u: return "delta";
        case 0x0395u: case 0x03B5u: return "epsilon";
        case 0x0396u: case 0x03B6u: return "zeta";
        case 0x0397u: case 0x03B7u: return "eta";
        case 0x0398u: case 0x03B8u: return "theta";
        case 0x039Au: case 0x03BAu: return "kappa";
        case 0x039Bu: case 0x03BBu: return "lambda";
        case 0x039Cu: case 0x03BCu: return "mu";
        case 0x039Du: case 0x03BDu: return "nu";
        case 0x039Eu: case 0x03BEu: return "xi";
        case 0x03A0u: case 0x03C0u: return "pi";
        case 0x03A1u: case 0x03C1u: return "rho";
        case 0x03A3u: case 0x03C3u: case 0x03C2u: return "sigma";
        case 0x03A4u: case 0x03C4u: return "tau";
        case 0x03A6u: case 0x03C6u: case 0x03D5u: return "phi";
        case 0x03A7u: case 0x03C7u: return "chi";
        case 0x03A8u: case 0x03C8u: return "psi";
        case 0x03A9u: case 0x03C9u: return "omega";
        default: return NULL;
    }
}

static inline void engram_norm_emit_currency(
    EngramNormTok *out_toks, size_t *nt, size_t max_toks,
    const char *cur, const char *num_s, size_t num_len, char mag
) {
    char nf[32];
    size_t nfl = engram_norm_fmt_num(num_s, num_len, 1, nf, sizeof(nf));
    if (nfl == 0) return;
    char tok[ENGRAM_NORM_TOK_CAP];
    if (mag) {
        int n = snprintf(tok, sizeof(tok), "%s_%s%c", cur, nf, mag);
        if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, nt, max_toks, tok, (size_t)n, 1.75f, 0);
    } else {
        int n = snprintf(tok, sizeof(tok), "%s_%s", cur, nf);
        if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, nt, max_toks, tok, (size_t)n, 1.65f, 0);
        /* Also normalize exact thousands/millions (e.g. $250,000 -> usd_250k) */
        if (strchr(nf, '_') == NULL && nfl >= 4 && nfl <= 12) {
            if (nfl >= 7 && memcmp(nf + nfl - 6, "000000", 6) == 0) {
                char short_nf[24];
                size_t sl = nfl - 6;
                if (sl < sizeof(short_nf)) {
                    memcpy(short_nf, nf, sl); short_nf[sl] = '\0';
                    int m = snprintf(tok, sizeof(tok), "%s_%sm", cur, short_nf);
                    if (m > 0 && (size_t)m < sizeof(tok)) engram_norm_push(out_toks, nt, max_toks, tok, (size_t)m, 1.75f, 0);
                }
            } else if (memcmp(nf + nfl - 3, "000", 3) == 0) {
                char short_nf[24];
                size_t sl = nfl - 3;
                if (sl < sizeof(short_nf)) {
                    memcpy(short_nf, nf, sl); short_nf[sl] = '\0';
                    int m = snprintf(tok, sizeof(tok), "%s_%sk", cur, short_nf);
                    if (m > 0 && (size_t)m < sizeof(tok)) engram_norm_push(out_toks, nt, max_toks, tok, (size_t)m, 1.75f, 0);
                }
            }
        }
    }
}

/*
 * Main zero-allocation normalizer entry point.
 * Scans `in[0..in_len]` in a single pass (< 5 us), populates `out_toks[0..max_toks]`,
 * and optionally appends canonical tokens into `out_text` if non-NULL.
 */
static inline size_t engram_norm_extract(
    const char *in, size_t in_len,
    EngramNormTok *out_toks, size_t max_toks,
    char *out_text, size_t out_text_cap, size_t *out_text_len
) {
    size_t nt = 0;
    if (out_text && out_text_cap > 0) out_text[0] = '\0';
    if (out_text_len) *out_text_len = 0;
    if (!in || in_len == 0 || !out_toks || max_toks == 0) return 0;

    size_t i = 0;
    while (i < in_len && nt < max_toks) {
        unsigned char c = (unsigned char)in[i];

        /* 1. LaTeX backslash commands (`\alpha`, `\ell_2`, `\eqref{7}`, ...) */
        if (c == '\\' && i + 1 < in_len && isalpha((unsigned char)in[i + 1])) {
            size_t st = i + 1;
            size_t p = st;
            while (p < in_len && isalpha((unsigned char)in[p])) p++;
            size_t clen = p - st;

            /* `\ell_2`, `\ell_{2}`, `\ell2`, `\ell_1`, `\ell_\infty` */
            if (clen == 3 && memcmp(in + st, "ell", 3) == 0) {
                size_t q = p;
                if (q < in_len && in[q] == '_') q++;
                if (q < in_len && in[q] == '{') q++;
                if (q < in_len && (in[q] == '2' || in[q] == '1' || in[q] == 'p')) {
                    char lt[4] = {'l', in[q], '\0', '\0'};
                    engram_norm_push(out_toks, &nt, max_toks, lt, 2, 1.70f, 0);
                    i = q + 1;
                    if (i < in_len && in[i] == '}') i++;
                    continue;
                } else if (q + 6 <= in_len && memcmp(in + q, "\\infty", 6) == 0) {
                    engram_norm_push(out_toks, &nt, max_toks, "linf", 4, 1.70f, 0);
                    i = q + 6;
                    if (i < in_len && in[i] == '}') i++;
                    continue;
                }
            }
            /* `\eqref{7}` */
            if (clen == 5 && memcmp(in + st, "eqref", 5) == 0 && p < in_len && in[p] == '{') {
                size_t q = p + 1;
                size_t d0 = q;
                while (q < in_len && (isdigit((unsigned char)in[q]) || in[q] == '.')) q++;
                if (q > d0 && q < in_len && in[q] == '}') {
                    char nf[24], tok[ENGRAM_NORM_TOK_CAP];
                    engram_norm_fmt_num(in + d0, q - d0, 0, nf, sizeof(nf));
                    int n = snprintf(tok, sizeof(tok), "eq_%s", nf);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.80f, 0);
                    i = q + 1;
                    continue;
                }
            }
            /* Greek LaTeX commands */
            static const struct { const char *cmd; const char *norm; } GREEK_TEX[] = {
                {"alpha", "alpha"}, {"beta", "beta"}, {"gamma", "gamma"}, {"delta", "delta"},
                {"epsilon", "epsilon"}, {"varepsilon", "epsilon"}, {"zeta", "zeta"}, {"eta", "eta"},
                {"theta", "theta"}, {"vartheta", "theta"}, {"kappa", "kappa"}, {"lambda", "lambda"},
                {"mu", "mu"}, {"nu", "nu"}, {"xi", "xi"}, {"pi", "pi"}, {"rho", "rho"},
                {"sigma", "sigma"}, {"tau", "tau"}, {"phi", "phi"}, {"varphi", "phi"},
                {"chi", "chi"}, {"psi", "psi"}, {"omega", "omega"},
            };
            char lowc[16];
            if (clen > 0 && clen < sizeof(lowc)) {
                for (size_t k = 0; k < clen; ++k) lowc[k] = (char)tolower((unsigned char)in[st + k]);
                lowc[clen] = '\0';
                for (size_t g = 0; g < sizeof(GREEK_TEX) / sizeof(GREEK_TEX[0]); ++g) {
                    if (strcmp(lowc, GREEK_TEX[g].cmd) == 0) {
                        engram_norm_push(out_toks, &nt, max_toks, GREEK_TEX[g].norm, strlen(GREEK_TEX[g].norm), 1.45f, 0);
                        break;
                    }
                }
            }
            i = p;
            continue;
        }

        /* 2. UTF-8 Non-ASCII symbols: `§`, `ℓ`, `€`, `£`, Greek letters, standalone `µM`/`µg`/`µL` */
        if (c >= 0x80u) {
            /* `§` (U+00A7 = C2 A7) -> section ref `sec_4_2_b` */
            if (c == 0xC2u && i + 1 < in_len && (unsigned char)in[i + 1] == 0xA7u) {
                char ref[32];
                size_t end_p = i + 2;
                if (engram_norm_parse_ref(in, in_len, i + 2, ref, sizeof(ref), &end_p) > 0) {
                    char tok[ENGRAM_NORM_TOK_CAP];
                    int n = snprintf(tok, sizeof(tok), "sec_%s", ref);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.85f, 0);
                    i = end_p;
                    continue;
                }
                i += 2;
                continue;
            }
            /* `ℓ` (U+2113 = E2 84 93) -> `l2` / `l1` / `linf` */
            if (c == 0xE2u && i + 2 < in_len && (unsigned char)in[i + 1] == 0x84u && (unsigned char)in[i + 2] == 0x93u) {
                size_t q = i + 3;
                if (q < in_len && in[q] == '_') q++;
                if (q < in_len && (in[q] == '2' || in[q] == '1' || in[q] == 'p')) {
                    char lt[3] = {'l', in[q], '\0'};
                    engram_norm_push(out_toks, &nt, max_toks, lt, 2, 1.70f, 0);
                    i = q + 1;
                    continue;
                }
                i += 3;
                continue;
            }
            /* `€` (U+20AC = E2 82 AC) or `£` (U+00A3 = C2 A3) */
            if ((c == 0xE2u && i + 2 < in_len && (unsigned char)in[i + 1] == 0x82u && (unsigned char)in[i + 2] == 0xACu) ||
                (c == 0xC2u && i + 1 < in_len && (unsigned char)in[i + 1] == 0xA3u)) {
                const char *cur = (c == 0xE2u) ? "eur" : "gbp";
                size_t q = i + ((c == 0xE2u) ? 3u : 2u);
                while (q < in_len && in[q] == ' ') q++;
                size_t n0 = q;
                while (q < in_len && (isdigit((unsigned char)in[q]) || in[q] == ',' || in[q] == '.')) q++;
                if (q > n0) {
                    size_t n1 = q;
                    while (q < in_len && in[q] == ' ') q++;
                    char mag = 0;
                    if (q < in_len && (in[q] == 'M' || in[q] == 'm') && (engram_norm_bound_after(in, in_len, q + 1) || engram_norm_ci_prefix(in + q, in_len - q, "million", 7))) {
                        mag = 'm';
                        q += engram_norm_ci_prefix(in + q, in_len - q, "million", 7) ? 7u : 1u;
                    } else if (q < in_len && (in[q] == 'B' || in[q] == 'b') && (engram_norm_bound_after(in, in_len, q + 1) || engram_norm_ci_prefix(in + q, in_len - q, "billion", 7))) {
                        mag = 'b';
                        q += engram_norm_ci_prefix(in + q, in_len - q, "billion", 7) ? 7u : 1u;
                    } else if (q < in_len && (in[q] == 'K' || in[q] == 'k') && engram_norm_bound_after(in, in_len, q + 1)) {
                        mag = 'k';
                        q++;
                    }
                    engram_norm_emit_currency(out_toks, &nt, max_toks, cur, in + n0, n1 - n0, mag);
                    i = q;
                    continue;
                }
                i += (c == 0xE2u) ? 3u : 2u;
                continue;
            }
            /* Standalone micro SI unit (`µM`, `µg`, `µL`, `µm`, `µs`, `µW`) */
            if ((c == 0xC2u && i + 1 < in_len && (unsigned char)in[i + 1] == 0xB5u) ||
                (c == 0xCEu && i + 1 < in_len && (unsigned char)in[i + 1] == 0xBCu)) {
                size_t uc = 0;
                const char *un = engram_norm_match_si_unit(in, in_len, i, 0, &uc);
                if (un) {
                    char tok[ENGRAM_NORM_TOK_CAP];
                    int n = snprintf(tok, sizeof(tok), "unit_%s", un);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.70f, 0);
                    i += uc;
                    continue;
                }
            }
            /* 2-byte UTF-8 Greek letters */
            if ((c & 0xE0u) == 0xC0u && i + 1 < in_len && ((unsigned char)in[i + 1] & 0xC0u) == 0x80u) {
                uint32_t cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)((unsigned char)in[i + 1] & 0x3Fu);
                const char *gr = engram_norm_greek_utf8(cp);
                if (gr) {
                    engram_norm_push(out_toks, &nt, max_toks, gr, strlen(gr), 1.45f, 0);
                }
                i += 2;
                continue;
            }
            i++;
            continue;
        }

        /* 3. ASCII `$` Currency (`$25M`, `$1.5B`, `$250,000`, `$250k`) */
        if (c == '$' && i + 1 < in_len && (isdigit((unsigned char)in[i + 1]) || in[i + 1] == ' ')) {
            size_t q = i + 1;
            while (q < in_len && in[q] == ' ') q++;
            size_t n0 = q;
            while (q < in_len && (isdigit((unsigned char)in[q]) || in[q] == ',' || in[q] == '.')) q++;
            if (q > n0) {
                size_t n1 = q;
                while (q < in_len && in[q] == ' ') q++;
                char mag = 0;
                if (q < in_len && engram_norm_ci_prefix(in + q, in_len - q, "million", 7) && engram_norm_bound_after(in, in_len, q + 7)) {
                    mag = 'm'; q += 7;
                } else if (q < in_len && engram_norm_ci_prefix(in + q, in_len - q, "billion", 7) && engram_norm_bound_after(in, in_len, q + 7)) {
                    mag = 'b'; q += 7;
                } else if (q < in_len && (in[q] == 'M' || in[q] == 'm') && engram_norm_bound_after(in, in_len, q + 1)) {
                    mag = 'm'; q++;
                } else if (q < in_len && (in[q] == 'B' || in[q] == 'b') && engram_norm_bound_after(in, in_len, q + 1)) {
                    mag = 'b'; q++;
                } else if (q < in_len && (in[q] == 'K' || in[q] == 'k') && engram_norm_bound_after(in, in_len, q + 1)) {
                    mag = 'k'; q++;
                }
                engram_norm_emit_currency(out_toks, &nt, max_toks, "usd", in + n0, n1 - n0, mag);
                i = q;
                continue;
            }
        }

        /* 4. Signed / Unsigned Numbers followed by Temperature, SI Units, BPS, Multiples, Currency */
        int is_neg_num = (c == '-' && i + 1 < in_len && isdigit((unsigned char)in[i + 1]) &&
                          (i == 0 || in[i - 1] == ' ' || in[i - 1] == '(' || in[i - 1] == '[' || in[i - 1] == ':' || in[i - 1] == '=' || in[i - 1] == ','));
        int is_pos_num = (isdigit(c) && engram_norm_bound_before(in, i));
        if (is_neg_num || is_pos_num) {
            size_t num_start = is_neg_num ? (i + 1) : i;
            size_t p = num_start;
            int has_dot = 0;
            while (p < in_len) {
                if (isdigit((unsigned char)in[p])) p++;
                else if (in[p] == ',' && p + 3 < in_len && isdigit((unsigned char)in[p + 1]) && isdigit((unsigned char)in[p + 2]) && isdigit((unsigned char)in[p + 3])) p++;
                else if (in[p] == '.' && !has_dot && p + 1 < in_len && isdigit((unsigned char)in[p + 1])) { has_dot = 1; p++; }
                else break;
            }
            size_t num_end = p;
            char nf[32];
            size_t nfl = engram_norm_fmt_num(in + num_start, num_end - num_start, 1, nf, sizeof(nf));

            size_t q = num_end;
            int had_space = 0;
            while (q < in_len && (in[q] == ' ' || in[q] == '\t')) { q++; had_space = 1; }

            /* 4a. Temperature: `°C`, `ºC`, `degC`, `deg C`, `C` (uppercase C, or attached c when negative!) */
            int is_temp_c = 0;
            size_t temp_end = q;
            if (q + 2 < in_len && (unsigned char)in[q] == 0xC2u &&
                ((unsigned char)in[q + 1] == 0xB0u || (unsigned char)in[q + 1] == 0xBAu)) {
                size_t tq = q + 2;
                if (tq < in_len && in[tq] == ' ') tq++;
                if (tq < in_len && (in[tq] == 'C' || in[tq] == 'c') && engram_norm_bound_after(in, in_len, tq + 1)) {
                    is_temp_c = 1; temp_end = tq + 1;
                }
            } else if (engram_norm_ci_prefix(in + q, in_len - q, "degc", 4) && engram_norm_bound_after(in, in_len, q + 4)) {
                is_temp_c = 1; temp_end = q + 4;
            } else if (engram_norm_ci_prefix(in + q, in_len - q, "deg c", 5) && engram_norm_bound_after(in, in_len, q + 5)) {
                is_temp_c = 1; temp_end = q + 5;
            } else if (q < in_len && (in[q] == 'C' || (in[q] == 'c' && !had_space && nfl <= 3 && (is_neg_num || (i > 0 && in[i - 1] == ' ')))) &&
                       engram_norm_bound_after(in, in_len, q + 1) &&
                       (q + 1 >= in_len || (in[q + 1] != '+' && in[q + 1] != '#'))) {
                /* Guard against `4 C` in code vs real temperature: accept `-20C`, `4C`, `37c`, `37 C`, `62 C`, `121 C` */
                if (!had_space || (nfl <= 4)) {
                    is_temp_c = 1; temp_end = q + 1;
                }
            }
            if (is_temp_c && nfl > 0) {
                char tok[ENGRAM_NORM_TOK_CAP];
                int n = snprintf(tok, sizeof(tok), is_neg_num ? "temp_neg%sc" : "temp_%sc", nf);
                if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.85f, 0);
                i = temp_end;
                continue;
            }

            /* 4b. Basis points: `50 bps`, `50bps`, `50 basis points` */
            if (!is_neg_num && nfl > 0) {
                size_t bps_end = 0;
                if (engram_norm_ci_prefix(in + q, in_len - q, "bps", 3) && engram_norm_bound_after(in, in_len, q + 3)) {
                    bps_end = q + 3;
                } else if (engram_norm_ci_prefix(in + q, in_len - q, "basis points", 12) && engram_norm_bound_after(in, in_len, q + 12)) {
                    bps_end = q + 12;
                } else if (engram_norm_ci_prefix(in + q, in_len - q, "basis point", 11) && engram_norm_bound_after(in, in_len, q + 11)) {
                    bps_end = q + 11;
                }
                if (bps_end > 0) {
                    char tok[ENGRAM_NORM_TOK_CAP];
                    int n = snprintf(tok, sizeof(tok), "%sbps", nf);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.85f, 0);
                    engram_norm_push(out_toks, &nt, max_toks, "unit_bps", 8, 1.40f, 0);
                    i = bps_end;
                    continue;
                }
            }

            /* 4c. Leverage / coverage / MOIC multiples (`4.25x`, `4.25×`, `3.75x`) */
            if (!is_neg_num && !had_space && nfl > 0 && q < in_len) {
                size_t xlen = 0;
                if ((in[q] == 'x' || in[q] == 'X') && engram_norm_bound_after(in, in_len, q + 1)) {
                    /* Avoid `0x...` (handled because bound_after fails on hex) and `0x` standalone */
                    if (!(nfl == 1 && nf[0] == '0')) xlen = 1;
                } else if ((unsigned char)in[q] == 0xC3u && q + 1 < in_len && (unsigned char)in[q + 1] == 0x97u &&
                           engram_norm_bound_after(in, in_len, q + 2)) {
                    xlen = 2;
                }
                if (xlen > 0) {
                    char tok[ENGRAM_NORM_TOK_CAP];
                    int n = snprintf(tok, sizeof(tok), "mult_%sx", nf);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.75f, 0);
                    i = q + xlen;
                    continue;
                }
            }

            /* 4d. Case-sensitive SI units (`50 uM`, `50 µM`, `50 mM`, `10 µg`, `10 mg`, `8 ug/mL`, ...) */
            if (!is_neg_num && nfl > 0 && q < in_len) {
                size_t uc = 0;
                const char *un = engram_norm_match_si_unit(in, in_len, q, 1, &uc);
                if (un) {
                    char tok1[ENGRAM_NORM_TOK_CAP], tok2[ENGRAM_NORM_TOK_CAP];
                    int n1 = snprintf(tok1, sizeof(tok1), "unit_%s", un);
                    int n2 = snprintf(tok2, sizeof(tok2), "q_%s_%s", nf, un);
                    if (n1 > 0 && (size_t)n1 < sizeof(tok1)) engram_norm_push(out_toks, &nt, max_toks, tok1, (size_t)n1, 1.65f, 0);
                    if (n2 > 0 && (size_t)n2 < sizeof(tok2)) engram_norm_push(out_toks, &nt, max_toks, tok2, (size_t)n2, 1.90f, 0);
                    i = q + uc;
                    continue;
                }
            }

            /* 4e. Trailing currency (`250000 USD`, `25M USD`, `10M EUR`) */
            if (!is_neg_num && nfl > 0) {
                char mag = 0;
                size_t mq = num_end;
                if (mq < in_len && (in[mq] == 'M' || in[mq] == 'B' || in[mq] == 'K' || in[mq] == 'k') &&
                    mq + 1 < in_len && in[mq + 1] == ' ') {
                    mag = (char)tolower((unsigned char)in[mq]);
                    mq++;
                }
                while (mq < in_len && in[mq] == ' ') mq++;
                const char *cur = NULL;
                if (mq + 3 <= in_len && engram_norm_bound_after(in, in_len, mq + 3)) {
                    if (memcmp(in + mq, "USD", 3) == 0) cur = "usd";
                    else if (memcmp(in + mq, "EUR", 3) == 0) cur = "eur";
                    else if (memcmp(in + mq, "GBP", 3) == 0) cur = "gbp";
                }
                if (cur) {
                    engram_norm_emit_currency(out_toks, &nt, max_toks, cur, in + num_start, num_end - num_start, mag);
                    i = mq + 3;
                    continue;
                }
            }

            i = num_end;
            continue;
        }

        /* 5. Keyword-prefixed Legal / Research / Bio / Math tokens (at word boundary) */
        if (isalpha(c) && engram_norm_bound_before(in, i)) {
            size_t rem = in_len - i;

            /* 5a. Legal/Finance/Math structural references (`Section`, `Sec.`, `Covenant`, `Cov.`, `Clause`, `Article`,
             *     `Side Letter`, `Amendment`, `Theorem`, `Thm.`, `Lemma`, `Proposition`, `Table`, `Figure`, `Fig.`, `Equation`, `Eq.`) */
            static const struct { const char *kw; size_t kwlen; const char *pfx; } REFS[] = {
                {"section", 7, "sec"}, {"sec.", 4, "sec"}, {"sec", 3, "sec"},
                {"covenant", 8, "cov"}, {"cov.", 4, "cov"}, {"cov", 3, "cov"},
                {"clause", 6, "clause"},
                {"article", 7, "art"}, {"art.", 4, "art"},
                {"side letter", 11, "side_letter"},
                {"amendment", 9, "amendment"}, {"amend.", 6, "amendment"},
                {"theorem", 7, "theorem"}, {"thm.", 4, "theorem"}, {"thm", 3, "theorem"},
                {"lemma", 5, "lemma"}, {"lem.", 4, "lemma"},
                {"proposition", 11, "prop"}, {"prop.", 5, "prop"},
                {"table", 5, "table"}, {"tab.", 4, "table"},
                {"figure", 6, "fig"}, {"fig.", 4, "fig"}, {"fig", 3, "fig"},
                {"equation", 8, "eq"}, {"eq.", 3, "eq"}, {"eq", 2, "eq"},
            };
            int matched_ref = 0;
            for (size_t r = 0; r < sizeof(REFS) / sizeof(REFS[0]); ++r) {
                if (engram_norm_ci_prefix(in + i, rem, REFS[r].kw, REFS[r].kwlen)) {
                    size_t after = i + REFS[r].kwlen;
                    /* Require whitespace, '~', '#', or '(' after keyword (unless keyword ends in '.') */
                    if (after < in_len && (in[after] == ' ' || in[after] == '\t' || in[after] == '~' ||
                                           in[after] == '#' || in[after] == '(' || REFS[r].kw[REFS[r].kwlen - 1] == '.')) {
                        /* Handle `Amendment v2` -> `amendment_2` */
                        size_t ref_start = after;
                        while (ref_start < in_len && (in[ref_start] == ' ' || in[ref_start] == '\t')) ref_start++;
                        if (strcmp(REFS[r].pfx, "amendment") == 0 && ref_start + 1 < in_len &&
                            (in[ref_start] == 'v' || in[ref_start] == 'V') && isdigit((unsigned char)in[ref_start + 1])) {
                            ref_start++;
                        }
                        char ref[32];
                        size_t end_p = ref_start;
                        if (engram_norm_parse_ref(in, in_len, ref_start, ref, sizeof(ref), &end_p) > 0) {
                            char tok[ENGRAM_NORM_TOK_CAP];
                            int n = snprintf(tok, sizeof(tok), "%s_%s", REFS[r].pfx, ref);
                            if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.85f, 0);
                            i = end_p;
                            matched_ref = 1;
                            break;
                        }
                    }
                }
            }
            if (matched_ref) continue;

            /* 5b. `pH 7.4` / `pH=7.40` -> `ph_7_4` */
            if (rem >= 3 && (in[i] == 'p' || in[i] == 'P') && (in[i + 1] == 'H' || in[i + 1] == 'h') &&
                (in[i + 2] == ' ' || in[i + 2] == '=' || in[i + 2] == ':')) {
                size_t q = i + 2;
                while (q < in_len && (in[q] == ' ' || in[q] == '=' || in[q] == ':')) q++;
                size_t n0 = q;
                while (q < in_len && (isdigit((unsigned char)in[q]) || in[q] == '.')) q++;
                if (q > n0) {
                    char nf[24], tok[ENGRAM_NORM_TOK_CAP];
                    engram_norm_fmt_num(in + n0, q - n0, 1, nf, sizeof(nf));
                    int n = snprintf(tok, sizeof(tok), "ph_%s", nf);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.85f, 0);
                    i = q;
                    continue;
                }
            }

            /* 5c. `L_2` / `L_{2}` / `L2` / `L_1` / `L1` / `L_inf` norms (exact uppercase L) */
            if (in[i] == 'L') {
                size_t q = i + 1;
                if (q < in_len && in[q] == '_') q++;
                if (q < in_len && in[q] == '{') q++;
                if (q < in_len && (in[q] == '2' || in[q] == '1') && engram_norm_bound_after(in, in_len, q + 1)) {
                    char lt[3] = {'l', in[q], '\0'};
                    engram_norm_push(out_toks, &nt, max_toks, lt, 2, 1.70f, 0);
                    i = q + 1;
                    if (i < in_len && in[i] == '}') i++;
                    continue;
                }
                if (q + 3 <= in_len && engram_norm_ci_prefix(in + q, in_len - q, "inf", 3) && engram_norm_bound_after(in, in_len, q + 3)) {
                    engram_norm_push(out_toks, &nt, max_toks, "linf", 4, 1.70f, 0);
                    i = q + 3;
                    if (i < in_len && in[i] == '}') i++;
                    continue;
                }
            }

            /* 5d. Prefix Currency (`USD 25M`, `EUR 10M`, `GBP 5M`) */
            if (rem >= 5 && (memcmp(in + i, "USD ", 4) == 0 || memcmp(in + i, "EUR ", 4) == 0 || memcmp(in + i, "GBP ", 4) == 0)) {
                const char *cur = (in[i] == 'U') ? "usd" : ((in[i] == 'E') ? "eur" : "gbp");
                size_t q = i + 4;
                while (q < in_len && in[q] == ' ') q++;
                size_t n0 = q;
                while (q < in_len && (isdigit((unsigned char)in[q]) || in[q] == ',' || in[q] == '.')) q++;
                if (q > n0) {
                    size_t n1 = q;
                    while (q < in_len && in[q] == ' ') q++;
                    char mag = 0;
                    if (q < in_len && (in[q] == 'M' || in[q] == 'm') && engram_norm_bound_after(in, in_len, q + 1)) { mag = 'm'; q++; }
                    else if (q < in_len && (in[q] == 'B' || in[q] == 'b') && engram_norm_bound_after(in, in_len, q + 1)) { mag = 'b'; q++; }
                    else if (q < in_len && (in[q] == 'K' || in[q] == 'k') && engram_norm_bound_after(in, in_len, q + 1)) { mag = 'k'; q++; }
                    engram_norm_emit_currency(out_toks, &nt, max_toks, cur, in + n0, n1 - n0, mag);
                    i = q;
                    continue;
                }
            }

            /* 5e. Bio/Chem compound IDs (`CRISPR-Cas12a`, `HEK-293T`/`HEK 293T`/`HEK293T`, `PBS-T`/`PBST`, `Tris-HCl`, `Trypsin-EDTA`) */
            if (engram_norm_ci_prefix(in + i, rem, "crispr", 6) && i + 6 < in_len &&
                (in[i + 6] == '-' || in[i + 6] == '/' || in[i + 6] == ' ') &&
                engram_norm_ci_prefix(in + i + 7, in_len - (i + 7), "cas", 3)) {
                size_t p = i + 10;
                while (p < in_len && isalnum((unsigned char)in[p])) p++;
                char cas_id[24], full_id[36];
                size_t cl = p - (i + 7);
                if (cl < sizeof(cas_id)) {
                    for (size_t k = 0; k < cl; ++k) cas_id[k] = (char)tolower((unsigned char)in[i + 7 + k]);
                    cas_id[cl] = '\0';
                    int n = snprintf(full_id, sizeof(full_id), "crispr_%s", cas_id);
                    if (n > 0 && (size_t)n < sizeof(full_id)) engram_norm_push(out_toks, &nt, max_toks, full_id, (size_t)n, 1.85f, 0);
                    engram_norm_push(out_toks, &nt, max_toks, cas_id, cl, 1.55f, 0);
                }
                i = p;
                continue;
            }
            if (engram_norm_ci_prefix(in + i, rem, "hek", 3)) {
                size_t q = i + 3;
                if (q < in_len && (in[q] == '-' || in[q] == ' ')) q++;
                if (q + 3 <= in_len && memcmp(in + q, "293", 3) == 0) {
                    q += 3;
                    if (q < in_len && (in[q] == 'T' || in[q] == 't') && engram_norm_bound_after(in, in_len, q + 1)) {
                        engram_norm_push(out_toks, &nt, max_toks, "hek293t", 7, 1.75f, 0);
                        i = q + 1;
                        continue;
                    } else if (engram_norm_bound_after(in, in_len, q)) {
                        engram_norm_push(out_toks, &nt, max_toks, "hek293", 6, 1.70f, 0);
                        i = q;
                        continue;
                    }
                }
            }
            if ((engram_norm_ci_prefix(in + i, rem, "pbs-t", 5) && engram_norm_bound_after(in, in_len, i + 5)) ||
                (engram_norm_ci_prefix(in + i, rem, "pbst", 4) && engram_norm_bound_after(in, in_len, i + 4))) {
                engram_norm_push(out_toks, &nt, max_toks, "pbs_t", 5, 1.75f, 0);
                i += engram_norm_ci_prefix(in + i, rem, "pbs-t", 5) ? 5u : 4u;
                continue;
            }
            if (engram_norm_ci_prefix(in + i, rem, "tris-hcl", 8) && engram_norm_bound_after(in, in_len, i + 8)) {
                engram_norm_push(out_toks, &nt, max_toks, "tris_hcl", 8, 1.70f, 0);
                i += 8;
                continue;
            }
            if (engram_norm_ci_prefix(in + i, rem, "trypsin-edta", 12) && engram_norm_bound_after(in, in_len, i + 12)) {
                engram_norm_push(out_toks, &nt, max_toks, "trypsin_edta", 12, 1.70f, 0);
                i += 12;
                continue;
            }

            /* 5f. Standalone case-sensitive SI unit token (`uM`, `mM`, `nM`, `pM`, `ug`, `mg`, `uL`, `mL`, `mW`, `MW`, `ug/mL`, ...) */
            {
                size_t uc = 0;
                const char *un = engram_norm_match_si_unit(in, in_len, i, 0, &uc);
                if (un) {
                    char tok[ENGRAM_NORM_TOK_CAP];
                    int n = snprintf(tok, sizeof(tok), "unit_%s", un);
                    if (n > 0 && (size_t)n < sizeof(tok)) engram_norm_push(out_toks, &nt, max_toks, tok, (size_t)n, 1.65f, 0);
                    i += uc;
                    continue;
                }
            }

            /* 5g. Chemical formulas with uppercase+digit (e.g. `MgCl2`, `CaCl2`, `H2SO4`, `NaOCl`, `Na2HPO4`, `CO2`, `H2O`, `DMSO`) */
            {
                size_t p = i;
                int has_upper = 0, has_digit = 0, has_lower = 0;
                while (p < in_len && isalnum((unsigned char)in[p])) {
                    if (isupper((unsigned char)in[p])) has_upper++;
                    else if (isdigit((unsigned char)in[p])) has_digit++;
                    else if (islower((unsigned char)in[p])) has_lower++;
                    p++;
                }
                size_t wlen = p - i;
                if (wlen >= 3 && wlen <= 12 && isupper((unsigned char)in[i]) &&
                    ((has_digit > 0 && has_upper >= 1 && (has_upper + has_lower) >= 2 && (in[i] != 'V' && in[i] != 'P')) ||
                     (wlen == 4 && memcmp(in + i, "DMSO", 4) == 0))) {
                    char chem[16];
                    for (size_t k = 0; k < wlen; ++k) chem[k] = (char)tolower((unsigned char)in[i + k]);
                    chem[wlen] = '\0';
                    /* Avoid matching generic identifiers like `UTF8` or `SHA256` or `HTTP2` or `L1`/`V2` */
                    if (strcmp(chem, "utf8") != 0 && strcmp(chem, "sha256") != 0 &&
                        strcmp(chem, "http2") != 0 && strcmp(chem, "http1") != 0 &&
                        strcmp(chem, "json2") != 0 && strcmp(chem, "base64") != 0 &&
                        strcmp(chem, "avx2") != 0 && strcmp(chem, "int4") != 0 && strcmp(chem, "int8") != 0 &&
                        strcmp(chem, "fp16") != 0 && strcmp(chem, "bf16") != 0 && strcmp(chem, "fp32") != 0 &&
                        strcmp(chem, "c11") != 0 && strcmp(chem, "rs256") != 0) {
                        engram_norm_push(out_toks, &nt, max_toks, chem, wlen, 1.55f, 0);
                    }
                }
                i = p;
                continue;
            }
        }

        i++;
    }

    /* Optional normalized text output (space-joined canonical tokens) */
    if (out_text && out_text_cap > 0) {
        size_t w = 0;
        for (size_t k = 0; k < nt && w + 1 < out_text_cap; ++k) {
            if (k > 0 && w + 1 < out_text_cap) out_text[w++] = ' ';
            size_t cp = (w + out_toks[k].len < out_text_cap) ? out_toks[k].len : (out_text_cap - 1 - w);
            if (cp > 0) { memcpy(out_text + w, out_toks[k].tok, cp); w += cp; }
        }
        out_text[w] = '\0';
        if (out_text_len) *out_text_len = w;
    }

    return nt;
}

/* =========================================================================
 * Unicode Fullwidth ASCII, NFD Combining-Mark, Latin Diacritic & Punctuation
 * Canonical Folder (Zero Heap Allocations, Single Linear Pass, Pure ISO C11)
 * ========================================================================= */

static inline size_t engram_norm_utf8_decode(const uint8_t *s, size_t len, size_t i, uint32_t *cp_out) {
    uint8_t b0 = s[i];
    if (b0 < 0x80u) { *cp_out = b0; return 1u; }
    if ((b0 & 0xE0u) == 0xC0u && i + 1u < len && (s[i + 1u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(s[i + 1u] & 0x3Fu);
        return 2u;
    }
    if ((b0 & 0xF0u) == 0xE0u && i + 2u < len &&
        (s[i + 1u] & 0xC0u) == 0x80u && (s[i + 2u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(s[i + 1u] & 0x3Fu) << 6) |
                  (uint32_t)(s[i + 2u] & 0x3Fu);
        return 3u;
    }
    if ((b0 & 0xF8u) == 0xF0u && i + 3u < len &&
        (s[i + 1u] & 0xC0u) == 0x80u && (s[i + 2u] & 0xC0u) == 0x80u &&
        (s[i + 3u] & 0xC0u) == 0x80u) {
        *cp_out = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(s[i + 1u] & 0x3Fu) << 12) |
                  ((uint32_t)(s[i + 2u] & 0x3Fu) << 6) | (uint32_t)(s[i + 3u] & 0x3Fu);
        return 4u;
    }
    *cp_out = 0xFFFDu;
    return 1u;
}

/*
 * Fold UTF-8 text into canonical ASCII-compatible form while preserving ASCII case
 * and passing through non-Latin scripts (CJK/Indic/Arabic/Cyrillic) & SI symbols (`µ`, `°`, `§`, `€`, `£`) intact:
 *   - Fullwidth ASCII U+FF01..U+FF5E -> ASCII 0x21..0x7E
 *   - Ideographic space U+3000 & NBSP U+00A0 -> ' '
 *   - Combining diacritical marks U+0300..U+036F -> stripped (NFD == NFC!)
 *   - Curly quotes/apostrophes & Unicode dashes -> ASCII '\'' / '"' / '-'
 *   - Common Latin-1 & Latin Extended-A/B precomposed diacritics -> base ASCII letter (ß -> ss)
 */
static inline size_t engram_norm_utf8_fold(const char *in, size_t in_len, char *out, size_t out_cap) {
    if (!out || out_cap == 0u) return 0u;
    out[0] = '\0';
    if (!in || in_len == 0u) return 0u;

    const uint8_t *s = (const uint8_t *)in;
    size_t i = 0u, w = 0u;
    while (i < in_len && w + 1u < out_cap) {
        if (s[i] < 0x80u) {
            out[w++] = (char)s[i++];
            continue;
        }
        uint32_t cp = 0u;
        size_t step = engram_norm_utf8_decode(s, in_len, i, &cp);
        /* Fullwidth ASCII U+FF01..U+FF5E */
        if (cp >= 0xFF01u && cp <= 0xFF5Eu) {
            out[w++] = (char)(cp - 0xFEE0u);
            i += step;
            continue;
        }
        /* Ideographic space / NBSP */
        if (cp == 0x3000u || cp == 0x00A0u) {
            out[w++] = ' ';
            i += step;
            continue;
        }
        /* Combining Diacritical Marks (NFD accents U+0300..U+036F) */
        if (cp >= 0x0300u && cp <= 0x036Fu) {
            i += step;
            continue;
        }
        /* Curly quotes / apostrophes / Unicode dashes */
        if (cp >= 0x2018u && cp <= 0x201Bu) { out[w++] = '\''; i += step; continue; }
        if (cp >= 0x201Cu && cp <= 0x201Fu) { out[w++] = '"';  i += step; continue; }
        if ((cp >= 0x2010u && cp <= 0x2015u) || cp == 0x2212u) { out[w++] = '-'; i += step; continue; }
        /* German sharp s (ß -> ss) */
        if (cp == 0x00DFu) {
            if (w + 2u < out_cap) { out[w++] = 's'; out[w++] = 's'; }
            i += step;
            continue;
        }
        /* Precomposed Latin-1 & Latin Extended-A/B diacritics (case-preserving!) */
        char mapped = 0;
        if ((cp >= 0x00C0u && cp <= 0x00C5u) || cp == 0x0102u || cp == 0x0104u || cp == 0x0100u) mapped = 'A';
        else if ((cp >= 0x00E0u && cp <= 0x00E5u) || cp == 0x0103u || cp == 0x0105u || cp == 0x0101u) mapped = 'a';
        else if (cp == 0x00C7u || cp == 0x0106u || cp == 0x010Cu) mapped = 'C';
        else if (cp == 0x00E7u || cp == 0x0107u || cp == 0x010Du) mapped = 'c';
        else if (cp == 0x010Eu || cp == 0x0110u) mapped = 'D';
        else if (cp == 0x010Fu || cp == 0x0111u) mapped = 'd';
        else if ((cp >= 0x00C8u && cp <= 0x00CBu) || cp == 0x0112u || cp == 0x0118u || cp == 0x011Au) mapped = 'E';
        else if ((cp >= 0x00E8u && cp <= 0x00EBu) || cp == 0x0113u || cp == 0x0119u || cp == 0x011Bu) mapped = 'e';
        else if ((cp >= 0x00CCu && cp <= 0x00CFu) || cp == 0x012Au || cp == 0x0130u) mapped = 'I';
        else if ((cp >= 0x00ECu && cp <= 0x00EFu) || cp == 0x012Bu || cp == 0x0131u) mapped = 'i';
        else if (cp == 0x0141u) mapped = 'L';
        else if (cp == 0x0142u) mapped = 'l';
        else if (cp == 0x00D1u || cp == 0x0143u || cp == 0x0147u) mapped = 'N';
        else if (cp == 0x00F1u || cp == 0x0144u || cp == 0x0148u) mapped = 'n';
        else if ((cp >= 0x00D2u && cp <= 0x00D6u) || cp == 0x00D8u || cp == 0x014Cu || cp == 0x0150u) mapped = 'O';
        else if ((cp >= 0x00F2u && cp <= 0x00F6u) || cp == 0x00F8u || cp == 0x014Du || cp == 0x0151u) mapped = 'o';
        else if (cp == 0x0158u) mapped = 'R';
        else if (cp == 0x0159u) mapped = 'r';
        else if (cp == 0x015Au || cp == 0x015Eu || cp == 0x0160u || cp == 0x0218u) mapped = 'S';
        else if (cp == 0x015Bu || cp == 0x015Fu || cp == 0x0161u || cp == 0x0219u) mapped = 's';
        else if (cp == 0x0162u || cp == 0x0164u || cp == 0x021Au) mapped = 'T';
        else if (cp == 0x0163u || cp == 0x0165u || cp == 0x021Bu) mapped = 't';
        else if ((cp >= 0x00D9u && cp <= 0x00DCu) || cp == 0x016Au || cp == 0x016Eu || cp == 0x0170u) mapped = 'U';
        else if ((cp >= 0x00F9u && cp <= 0x00FCu) || cp == 0x016Bu || cp == 0x016Fu || cp == 0x0171u) mapped = 'u';
        else if (cp == 0x00DDu || cp == 0x0178u) mapped = 'Y';
        else if (cp == 0x00FDu || cp == 0x00FFu) mapped = 'y';
        else if (cp == 0x0179u || cp == 0x017Bu || cp == 0x017Du) mapped = 'Z';
        else if (cp == 0x017Au || cp == 0x017Cu || cp == 0x017Eu) mapped = 'z';

        if (mapped) {
            out[w++] = mapped;
            i += step;
            continue;
        }
        /* Pass through all other UTF-8 sequences untouched (CJK, Indic, Arabic, SI symbols, etc.) */
        if (w + step < out_cap) {
            memcpy(out + w, in + i, step);
            w += step;
        } else {
            break;
        }
        i += step;
    }
    out[w] = '\0';
    return w;
}

/* =========================================================================
 * General Explicit Structured-Identifier Extractor & Verifier
 * Matches general code/ID patterns (`LETTERS-DIGITS` / `word_digits` with >= 2 digits,
 * e.g., `ABC-1234`, `SKU-9999`, `ERR-502`, `ORD_8821`, `node_00042`) so queries
 * referencing an absent code NEVER hallucinate sibling codes (`ABC-7409`).
 * ========================================================================= */

#define ENGRAM_MAX_EXPLICIT_IDS 8u

typedef struct {
    char     prefix[24];
    uint16_t prefix_len;
    char     digits[24];
    uint16_t digits_len;
    char     joined[48]; /* lowercase underscore canonical form `prefix_digits` */
    uint16_t joined_len;
} EngramExplicitId;

static inline int engram_eid_is_generic_std_prefix(const char *p, size_t n) {
    /* Exclude universal tech/encoding/payment-term prefixes that appear across paraphrased queries */
    static const char *const SKIP[] = {
        "utf", "sha", "crc", "rfc", "iso", "net", "http", "tls", "ssl", "aes",
        "rsa", "fips", "nist", "ieee", "ansi", "posix", "iec", "x86", "arm",
        "utf8", "base", "ipv", "tcp", "udp", "port", "top", "max", "min", "bsl"
    };
    for (size_t i = 0; i < sizeof(SKIP) / sizeof(SKIP[0]); ++i) {
        if (strlen(SKIP[i]) == n && memcmp(SKIP[i], p, n) == 0) return 1;
    }
    return 0;
}

static inline size_t engram_extract_explicit_ids(
    const char *raw_q, size_t raw_len,
    EngramExplicitId *out, size_t max_out
) {
    if (!raw_q || raw_len == 0u || !out || max_out == 0u) return 0u;
    char folded[2048];
    size_t flen = engram_norm_utf8_fold(raw_q, raw_len < 2047u ? raw_len : 2047u, folded, sizeof(folded));
    size_t cnt = 0u;
    size_t i = 0u;
    while (i < flen && cnt < max_out) {
        while (i < flen && !isalnum((unsigned char)folded[i])) i++;
        if (i >= flen) break;
        size_t s = i;
        while (i < flen && (isalnum((unsigned char)folded[i]) || folded[i] == '-' || folded[i] == '_')) i++;
        size_t e = i;
        while (s < e && (folded[s] == '-' || folded[s] == '_')) s++;
        while (e > s && (folded[e - 1u] == '-' || folded[e - 1u] == '_')) e--;
        size_t tl = e - s;
        if (tl < 5u || tl >= 46u) continue;

        /* Find last `-` or `_` separator separating a letter prefix from a >= 2-digit suffix */
        size_t sep = e;
        for (size_t p = e; p > s; --p) {
            if (folded[p - 1u] == '-' || folded[p - 1u] == '_') { sep = p - 1u; break; }
        }
        if (sep == e || sep <= s || sep + 2u >= e) continue;

        /* Prefix [s..sep) must contain >= 2 letters and start with a letter */
        size_t pl = sep - s;
        if (pl < 2u || pl >= 23u || !isalpha((unsigned char)folded[s])) continue;
        int p_letters = 0;
        for (size_t k = s; k < sep; ++k) {
            if (isalpha((unsigned char)folded[k])) p_letters++;
        }
        if (p_letters < 2) continue;

        /* Suffix (sep..e) must start with >= 2 consecutive ASCII digits */
        size_t ds = sep + 1u;
        size_t dl = e - ds;
        if (dl < 2u || dl >= 23u) continue;
        size_t lead_dig = 0u;
        while (ds + lead_dig < e && isdigit((unsigned char)folded[ds + lead_dig])) lead_dig++;
        if (lead_dig < 2u) continue;
        /* Skip ISO-like 4-digit calendar year suffixes alone (`foo_2026`, `policy-2025`) */
        if (dl == 4u && lead_dig == 4u &&
            ((folded[ds] == '1' && folded[ds + 1u] == '9') || (folded[ds] == '2' && folded[ds + 1u] == '0'))) {
            continue;
        }

        char pbuf[24], dbuf[24];
        for (size_t k = 0u; k < pl; ++k) {
            char ch = (char)tolower((unsigned char)folded[s + k]);
            pbuf[k] = (ch == '-') ? '_' : ch;
        }
        pbuf[pl] = '\0';
        if (engram_eid_is_generic_std_prefix(pbuf, pl)) continue;
        for (size_t k = 0u; k < dl; ++k) dbuf[k] = (char)tolower((unsigned char)folded[ds + k]);
        dbuf[dl] = '\0';

        char jbuf[48];
        if (pl + 1u + dl >= sizeof(jbuf)) continue;
        memcpy(jbuf, pbuf, pl);
        jbuf[pl] = '_';
        memcpy(jbuf + pl + 1u, dbuf, dl + 1u);
        size_t jl = pl + 1u + dl;

        int dup = 0;
        for (size_t u = 0u; u < cnt; ++u) {
            if ((size_t)out[u].joined_len == jl && memcmp(out[u].joined, jbuf, jl) == 0) { dup = 1; break; }
        }
        if (dup) continue;

        memcpy(out[cnt].prefix, pbuf, pl + 1u);
        out[cnt].prefix_len = (uint16_t)pl;
        memcpy(out[cnt].digits, dbuf, dl + 1u);
        out[cnt].digits_len = (uint16_t)dl;
        memcpy(out[cnt].joined, jbuf, jl + 1u);
        out[cnt].joined_len = (uint16_t)jl;
        cnt++;
    }
    return cnt;
}

/* Case-insensitive boundary-aware match of `eid` (`prefix[-_ ]?digits`) inside a text or key string */
static inline int engram_text_matches_explicit_id(
    const char *txt, size_t tlen,
    const EngramExplicitId *eid
) {
    if (!txt || tlen == 0u || !eid || eid->prefix_len == 0u || eid->digits_len == 0u) return 0;
    size_t pl = (size_t)eid->prefix_len;
    size_t dl = (size_t)eid->digits_len;
    if (tlen < pl + dl) return 0;
    for (size_t i = 0u; i + pl + dl <= tlen; ++i) {
        if (i > 0u && isalnum((unsigned char)txt[i - 1u])) continue;
        int ok = 1;
        for (size_t k = 0u; k < pl; ++k) {
            unsigned char tc = (unsigned char)txt[i + k];
            char lc = (char)tolower(tc);
            if (lc == '-') lc = '_';
            if (lc != eid->prefix[k]) { ok = 0; break; }
        }
        if (!ok) continue;
        size_t pos = i + pl;
        if (pos < tlen && (txt[pos] == '-' || txt[pos] == '_' || txt[pos] == ' ')) pos++;
        if (pos + dl > tlen) continue;
        for (size_t k = 0u; k < dl; ++k) {
            if ((char)tolower((unsigned char)txt[pos + k]) != eid->digits[k]) { ok = 0; break; }
        }
        if (!ok) continue;
        size_t end_p = pos + dl;
        if (end_p < tlen && isalnum((unsigned char)txt[end_p])) continue;
        return 1;
    }
    return 0;
}

#endif /* ENGRAM_NORM_H */
