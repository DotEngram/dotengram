/*
 * engram_temporal.h — Pure-C11 Zero-Heap-Allocation Temporal & Conditional Scope Validity
 *
 * Implements deterministic < 1 us filtering for:
 *   - UTC epoch / ISO-8601 date parsing (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, integer Unix epoch)
 *     using Howard Hinnant's civil-to-days algorithm (locale/TZ-independent across Linux/macOS/Windows)
 *   - Compact normalized `scope_tags` (e.g. `jurisdiction:eu-gdpr,bsl:2,deal:apollo,env:prod,region:us`)
 *   - 64-bit Bloom fast-reject + exact tag subset verification (`0.00%` expired or wrong-scope leakage)
 *
 * Strict C11: `-std=c11 -O3 -Wall -Wextra -Werror -Wpedantic -fanalyzer`, ZERO heap allocations.
 */

#ifndef ENGRAM_TEMPORAL_H
#define ENGRAM_TEMPORAL_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define ENGRAM_MAX_SCOPE_TAGS  16u
#define ENGRAM_MAX_SCOPE_BYTES 256u
#define ENGRAM_MAX_TAG_LEN     48u

typedef struct {
    int64_t  as_of_epoch;  /* UTC Unix epoch seconds (valid even at 0 = 1970-01-01T00:00:00Z when has_as_of=1) */
    int      has_as_of;    /* 1 = temporal filter active; 0 = disabled */
    uint64_t scope_bloom;  /* 64-bit bloom of query scope tags; 0 = scope filter disabled */
    uint32_t n_tags;
    char     tags[ENGRAM_MAX_SCOPE_TAGS][ENGRAM_MAX_TAG_LEN];
    uint16_t tag_lens[ENGRAM_MAX_SCOPE_TAGS];
} EngramQueryFilter;

static inline uint64_t engram_temp_fnv1a(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint64_t engram_scope_tag_bit(const char *tag, size_t len) {
    uint64_t h = engram_temp_fnv1a(tag, len);
    uint64_t b1 = 1ULL << (h & 63u);
    uint64_t b2 = 1ULL << ((h >> 17) & 63u);
    return b1 | b2;
}

static inline int engram_is_leap_year(int64_t y) {
    return (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
}

static inline int engram_days_in_month(int64_t y, int m) {
    static const int DIM[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12) return 0;
    if (m == 2 && engram_is_leap_year(y)) return 29;
    return DIM[m - 1];
}

/* Howard Hinnant's exact days-from-civil (1970-01-01 -> 0). Zero TZ/locale dependence. */
static inline int64_t engram_days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2u) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (m + (m > 2u ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/*
 * Parse ISO-8601 date/datetime or integer Unix epoch into UTC epoch seconds.
 * `day_mode`:
 *   0 = start of day (00:00:00 UTC) for `valid_from`
 *   1 = end of day   (23:59:59 UTC) for `valid_until` (inclusive calendar day)
 *   2 = midday       (12:00:00 UTC) for `--as-of YYYY-MM-DD`
 * Returns 1 on success (including "0"/"-"/"all"/"" -> *out_epoch = 0), 0 on invalid syntax.
 */
static inline int engram_intervals_are_disjoint(
    int64_t a_from, int64_t a_until,
    int64_t b_from, int64_t b_until
) {
    /* 0 means unbounded (-infinity for valid_from, +infinity for valid_until). */
    if (a_until != 0 && b_from != 0 && a_until < b_from) return 1;
    if (b_until != 0 && a_from != 0 && b_until < a_from) return 1;
    return 0;
}

static inline int engram_parse_time_utc(const char *s, size_t len, int day_mode, int64_t *out_epoch) {
    if (!out_epoch) return 0;
    *out_epoch = 0;
    if (!s) return 1;
    /* Reject extreme-length inputs (> 64 B) immediately in O(1) before scanning! */
    if (len > 64u) return 0;
    while (len > 0 && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) { s++; len--; }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) { len--; }
    if (len == 0) return 1;
    if ((len == 1 && (s[0] == '-' || s[0] == '0')) ||
        (len == 3 && tolower((unsigned char)s[0]) == 'a' && tolower((unsigned char)s[1]) == 'l' && tolower((unsigned char)s[2]) == 'l') ||
        (len == 4 && tolower((unsigned char)s[0]) == 'n' && tolower((unsigned char)s[1]) == 'o' && tolower((unsigned char)s[2]) == 'n' && tolower((unsigned char)s[3]) == 'e')) {
        *out_epoch = 0;
        return 1;
    }

    /* Check ISO-8601 YYYY-MM-DD[T| HH:MM:SS[.frac][Z|±HH:MM|±HHMM]] */
    if (len >= 10 &&
        isdigit((unsigned char)s[0]) && isdigit((unsigned char)s[1]) &&
        isdigit((unsigned char)s[2]) && isdigit((unsigned char)s[3]) &&
        s[4] == '-' &&
        isdigit((unsigned char)s[5]) && isdigit((unsigned char)s[6]) &&
        s[7] == '-' &&
        isdigit((unsigned char)s[8]) && isdigit((unsigned char)s[9])) {
        int64_t year = (int64_t)(s[0] - '0') * 1000 + (int64_t)(s[1] - '0') * 100 +
                       (int64_t)(s[2] - '0') * 10 + (int64_t)(s[3] - '0');
        int mon = (s[5] - '0') * 10 + (s[6] - '0');
        int day = (s[8] - '0') * 10 + (s[9] - '0');
        if (year < 1969 || year > 9999 || mon < 1 || mon > 12) return 0;
        int dim = engram_days_in_month(year, mon);
        if (day < 1 || day > dim) return 0;

        int hh = 0, mm = 0, ss = 0;
        int64_t tz_offset_sec = 0;
        if (len == 10) {
            if (day_mode == 1) { hh = 23; mm = 59; ss = 59; }
            else if (day_mode == 2) { hh = 12; mm = 0; ss = 0; }
        } else if (len >= 19 && (s[10] == 'T' || s[10] == 't' || s[10] == ' ') &&
                   isdigit((unsigned char)s[11]) && isdigit((unsigned char)s[12]) && s[13] == ':' &&
                   isdigit((unsigned char)s[14]) && isdigit((unsigned char)s[15]) && s[16] == ':' &&
                   isdigit((unsigned char)s[17]) && isdigit((unsigned char)s[18])) {
            hh = (s[11] - '0') * 10 + (s[12] - '0');
            mm = (s[14] - '0') * 10 + (s[15] - '0');
            ss = (s[17] - '0') * 10 + (s[18] - '0');
            if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59) return 0;

            size_t p = 19u;
            /* Optional fractional seconds `.123...` */
            if (p < len && s[p] == '.') {
                p++;
                size_t frac_d = 0;
                while (p < len && isdigit((unsigned char)s[p])) { p++; frac_d++; }
                if (frac_d == 0u || frac_d > 9u) return 0;
            }
            /* Optional UTC `Z`/`z` or ISO-8601 offset `±HH:MM` / `±HHMM` */
            if (p < len) {
                if (s[p] == 'Z' || s[p] == 'z') {
                    p++;
                } else if (s[p] == '+' || s[p] == '-') {
                    int sign = (s[p] == '+') ? 1 : -1;
                    p++;
                    int tzh = 0, tzm = 0;
                    if (p + 5u == len && isdigit((unsigned char)s[p]) && isdigit((unsigned char)s[p + 1u]) &&
                        s[p + 2u] == ':' && isdigit((unsigned char)s[p + 3u]) && isdigit((unsigned char)s[p + 4u])) {
                        tzh = (s[p] - '0') * 10 + (s[p + 1u] - '0');
                        tzm = (s[p + 3u] - '0') * 10 + (s[p + 4u] - '0');
                        p += 5u;
                    } else if (p + 4u == len && isdigit((unsigned char)s[p]) && isdigit((unsigned char)s[p + 1u]) &&
                               isdigit((unsigned char)s[p + 2u]) && isdigit((unsigned char)s[p + 3u])) {
                        tzh = (s[p] - '0') * 10 + (s[p + 1u] - '0');
                        tzm = (s[p + 2u] - '0') * 10 + (s[p + 3u] - '0');
                        p += 4u;
                    } else {
                        return 0;
                    }
                    if (tzm < 0 || tzm > 59) return 0;
                    int total_min = sign * (tzh * 60 + tzm);
                    /* Valid IANA / ISO-8601 UTC offsets: [-12:00, +14:00] */
                    if (total_min < -12 * 60 || total_min > 14 * 60) return 0;
                    tz_offset_sec = (int64_t)total_min * 60;
                } else {
                    return 0;
                }
            }
            if (p != len) return 0; /* reject trailing garbage */
        } else {
            return 0;
        }
        int64_t days = engram_days_from_civil(year, (unsigned)mon, (unsigned)day);
        *out_epoch = days * 86400 + (int64_t)hh * 3600 + (int64_t)mm * 60 + (int64_t)ss - tz_offset_sec;
        return 1;
    }

    /* Check raw 64-bit integer Unix epoch (safe overflow-checked parse: 1969..9999) */
    size_t i = 0;
    int neg = 0;
    if (s[i] == '-') { neg = 1; i++; }
    else if (s[i] == '+') { i++; }
    if (i >= len || len - i > 15) return 0;
    uint64_t acc = 0;
    for (; i < len; ++i) {
        if (!isdigit((unsigned char)s[i])) return 0;
        acc = acc * 10u + (uint64_t)(s[i] - '0');
        if (acc > 253402300799ULL) return 0; /* beyond 9999-12-31T23:59:59Z */
    }
    if (neg && acc > 31536000ULL) return 0; /* before 1969-01-01T00:00:00Z */
    *out_epoch = neg ? -(int64_t)acc : (int64_t)acc;
    return 1;
}

static inline int engram_parse_time_utc_cstr(const char *s, int day_mode, int64_t *out_epoch) {
    if (!s) { if (out_epoch) *out_epoch = 0; return 1; }
    return engram_parse_time_utc(s, strlen(s), day_mode, out_epoch);
}

/* Format UTC epoch seconds back to ISO-8601 YYYY-MM-DD (stack buffer >= 16 bytes) */
static inline void engram_format_epoch_ymd(int64_t epoch, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (epoch == 0) { out[0] = '\0'; return; }
    int64_t qd = (epoch >= 0) ? (epoch / 86400) : ((epoch - 86399) / 86400);
    int64_t z = qd + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    unsigned m = mp + (mp < 10u ? 3u : (unsigned)-9);
    y += (m <= 2u) ? 1 : 0;
    snprintf(out, cap, "%04lld-%02u-%02u", (long long)y, m, d);
}

static inline int engram_scope_char_ok(unsigned char c) {
    return (isalnum(c) || c == ':' || c == '-' || c == '_' || c == '.' || c == '/');
}

/*
 * Normalize comma/semicolon/pipe-separated scope tags into compact lowercase deduplicated CSV
 * (e.g. `" Jurisdiction:EU-GDPR , BSL:2 "` -> `"bsl:2,jurisdiction:eu-gdpr"`),
 * and compute its 64-bit Bloom signature. Zero heap allocations.
 */
static inline size_t engram_normalize_scope_tags(
    const char *raw, size_t raw_len,
    char *out_csv, size_t out_cap,
    uint64_t *out_bloom
) {
    if (out_bloom) *out_bloom = 0ULL;
    if (out_csv && out_cap > 0) out_csv[0] = '\0';
    if (!raw || raw_len == 0) return 0;

    char tags[ENGRAM_MAX_SCOPE_TAGS][ENGRAM_MAX_TAG_LEN];
    size_t tlens[ENGRAM_MAX_SCOPE_TAGS];
    size_t nt = 0;

    size_t i = 0;
    while (i < raw_len && nt < ENGRAM_MAX_SCOPE_TAGS) {
        while (i < raw_len && (raw[i] == ',' || raw[i] == ';' || raw[i] == ' ' || raw[i] == '\t' ||
                               raw[i] == '[' || raw[i] == ']' || raw[i] == '"' || raw[i] == '\'')) {
            i++;
        }
        if (i >= raw_len) break;
        char tbuf[ENGRAM_MAX_TAG_LEN];
        size_t tl = 0;
        while (i < raw_len && raw[i] != ',' && raw[i] != ';' && raw[i] != ']' && raw[i] != '"' && raw[i] != '\'') {
            unsigned char c = (unsigned char)raw[i++];
            if (engram_scope_char_ok(c)) {
                if (tl + 1 < ENGRAM_MAX_TAG_LEN) tbuf[tl++] = (char)tolower(c);
            }
        }
        /* Trim trailing separators */
        while (tl > 0 && (tbuf[tl - 1] == ':' || tbuf[tl - 1] == '-')) tl--;
        if (tl == 0 || (tl == 1 && tbuf[0] == '-')) continue;
        tbuf[tl] = '\0';

        /* Deduplicate */
        int dup = 0;
        for (size_t k = 0; k < nt; ++k) {
            if (tlens[k] == tl && memcmp(tags[k], tbuf, tl) == 0) { dup = 1; break; }
        }
        if (!dup) {
            memcpy(tags[nt], tbuf, tl + 1);
            tlens[nt] = tl;
            nt++;
        }
    }

    /* Simple insertion sort for deterministic canonical order */
    for (size_t a = 1; a < nt; ++a) {
        char tmp[ENGRAM_MAX_TAG_LEN];
        size_t tmp_l = tlens[a];
        memcpy(tmp, tags[a], tmp_l + 1);
        size_t b = a;
        while (b > 0 && strcmp(tags[b - 1], tmp) > 0) {
            memcpy(tags[b], tags[b - 1], tlens[b - 1] + 1);
            tlens[b] = tlens[b - 1];
            b--;
        }
        memcpy(tags[b], tmp, tmp_l + 1);
        tlens[b] = tmp_l;
    }

    uint64_t bloom = 0ULL;
    size_t w = 0;
    for (size_t k = 0; k < nt; ++k) {
        bloom |= engram_scope_tag_bit(tags[k], tlens[k]);
        if (out_csv && out_cap > 0) {
            if (k > 0 && w + 1 < out_cap) out_csv[w++] = ',';
            size_t cp = (w + tlens[k] < out_cap) ? tlens[k] : (out_cap - 1 - w);
            if (cp > 0) { memcpy(out_csv + w, tags[k], cp); w += cp; }
        }
    }
    if (out_csv && out_cap > 0) out_csv[w] = '\0';
    if (out_bloom) *out_bloom = bloom;
    return nt;
}

/* Initialize a query filter from CLI `--as-of` and `--scope` arguments. Zero heap allocs. */
static inline int engram_query_filter_init(
    EngramQueryFilter *qf,
    const char *as_of_str,
    const char *scope_str,
    int default_now_if_empty
) {
    memset(qf, 0, sizeof(*qf));
    if (as_of_str && as_of_str[0] != '\0') {
        if (!engram_parse_time_utc_cstr(as_of_str, 2, &qf->as_of_epoch)) return 0;
        /* Distinguish explicit 1970-01-01T00:00:00Z (epoch=0, active!) from disabled "-", "0", "all", "none" */
        const char *ts = as_of_str;
        while (*ts == ' ' || *ts == '\t') ts++;
        int is_disabled = (ts[0] == '\0' || strcmp(ts, "-") == 0 || strcmp(ts, "0") == 0 ||
                           strcmp(ts, "all") == 0 || strcmp(ts, "ALL") == 0 ||
                           strcmp(ts, "none") == 0 || strcmp(ts, "NONE") == 0);
        qf->has_as_of = is_disabled ? 0 : 1;
    } else if (default_now_if_empty) {
        qf->as_of_epoch = (int64_t)time(NULL);
        qf->has_as_of = 1;
    }

    if (scope_str && scope_str[0] != '\0' && strcmp(scope_str, "-") != 0) {
        char norm_csv[ENGRAM_MAX_SCOPE_BYTES];
        uint64_t bloom = 0ULL;
        engram_normalize_scope_tags(scope_str, strlen(scope_str), norm_csv, sizeof(norm_csv), &bloom);
        qf->scope_bloom = bloom;
        const char *p = norm_csv;
        while (*p && qf->n_tags < ENGRAM_MAX_SCOPE_TAGS) {
            const char *c = strchr(p, ',');
            size_t tl = c ? (size_t)(c - p) : strlen(p);
            if (tl > 0 && tl < ENGRAM_MAX_TAG_LEN) {
                memcpy(qf->tags[qf->n_tags], p, tl);
                qf->tags[qf->n_tags][tl] = '\0';
                qf->tag_lens[qf->n_tags] = (uint16_t)tl;
                qf->n_tags++;
            }
            if (!c) break;
            p = c + 1;
        }
    }
    return 1;
}

/*
 * Ultra-fast (< 50 ns) deterministic temporal + scope check for a single cartridge slot.
 * Rules:
 *   1. Temporal: if qf->as_of_epoch != 0:
 *        - valid_from_epoch != 0 && as_of < valid_from -> EXCLUDE (not yet effective)
 *        - valid_until_epoch != 0 && as_of > valid_until -> EXCLUDE (expired!)
 *   2. Scope: if qf->n_tags > 0 AND slot has scope_tags (slot_scope_len > 0):
 *        - Fast 1-cycle Bloom pre-reject: (slot_scope_bloom & ~qf->scope_bloom) != 0 -> EXCLUDE!
 *        - Exact verification: EVERY tag required by the slot MUST exist in qf->tags[].
 *        - Global/unscoped slots (slot_scope_len == 0) always pass.
 */
static inline int engram_slot_matches_filter(
    const EngramQueryFilter *qf,
    int64_t valid_from_epoch,
    int64_t valid_until_epoch,
    uint64_t slot_scope_bloom,
    const char *slot_scope_csv,
    uint32_t slot_scope_len
) {
    if (!qf) return 1;
    if (qf->has_as_of || qf->as_of_epoch != 0) {
        if (valid_from_epoch != 0 && qf->as_of_epoch < valid_from_epoch) return 0;
        if (valid_until_epoch != 0 && qf->as_of_epoch > valid_until_epoch) return 0;
    }
    if (qf->n_tags > 0 && slot_scope_len > 0 && slot_scope_csv) {
        if (slot_scope_bloom != 0ULL && (slot_scope_bloom & ~qf->scope_bloom) != 0ULL) return 0;
        size_t pos = 0;
        while (pos < (size_t)slot_scope_len) {
            size_t st = pos;
            while (pos < (size_t)slot_scope_len && slot_scope_csv[pos] != ',') pos++;
            size_t tl = pos - st;
            if (pos < (size_t)slot_scope_len && slot_scope_csv[pos] == ',') pos++;
            if (tl == 0) continue;
            int found = 0;
            for (uint32_t k = 0; k < qf->n_tags; ++k) {
                if ((size_t)qf->tag_lens[k] == tl && memcmp(qf->tags[k], slot_scope_csv + st, tl) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) return 0;
        }
    }
    return 1;
}

#endif /* ENGRAM_TEMPORAL_H */
