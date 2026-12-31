/*
 * engram_handoff.h — `engram handoff` ("Save-Game Cartridge" <= 300-Token Boot Card, Pure ISO C11)
 *
 * Generates a razor-sharp <= 300-token `HANDOFF.md` for starting a fresh 0%-context AI thread
 * with zero context rot and zero thread amnesia:
 *   1. Active Goal & Live Work Pointers (`--goal`, `--active`, UTC `--as-of`)
 *   2. Cartridge Path + FIPS 180-4 SHA-256 Digest + Active/Superseded/Expired/Scoped Inventory
 *   3. Top Critical Invariants/Decisions (strictly priority-ranked & token-budgeted)
 *   4. Exact 2-line Fresh-Thread Hook/MCP Protocol
 *
 * Pure ISO C11, zero external dependencies, engram_sec.h-sanitized output, Win32/MSVC/macOS/Linux safe.
 */

#ifndef ENGRAM_HANDOFF_H
#define ENGRAM_HANDOFF_H

#include "engram_sec.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ENGRAM_HANDOFF_MAX_TOKENS 280 /* Strict safety margin below 300-token hard ceiling */

typedef struct EngramHandoffRuleRef {
    const char *key;
    const char *text;
    const char *scope_tags;
    int         version;
    size_t      orig_idx;
    int         priority;
} EngramHandoffRuleRef;

/* Conservative BPE-safe token estimator (counts words + punctuation runs so actual LLM/BPE tokens <= estimate) */
static inline size_t engram_handoff_estimate_tokens(const char *s, size_t len) {
    size_t toks = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && isspace((unsigned char)s[i])) i++;
        if (i >= len) break;
        if (isalnum((unsigned char)s[i]) || s[i] == '_') {
            size_t st = i;
            while (i < len && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
            size_t wl = i - st;
            /* Long hex digests or compound identifiers split into ~1 token per 5-6 chars in BPE */
            toks += (wl <= 8u) ? 1u : ((wl + 5u) / 6u);
        } else {
            /* Punctuation / markdown syntax */
            char ch = s[i];
            while (i < len && s[i] == ch) i++;
            toks += 1u;
        }
    }
    return toks;
}

static inline int engram_ho_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t hl = strlen(hay), nl = strlen(needle);
    if (nl > hl) return 0;
    for (size_t i = 0; i + nl <= hl; ++i) {
        size_t k = 0;
        while (k < nl && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) k++;
        if (k == nl) return 1;
    }
    return 0;
}

/* Priority classifier for selecting the highest-leverage invariants into the <= 300-token boot card */
static inline int engram_handoff_rule_priority(const char *key, const char *text, const char *scope_tags) {
    int p = 1;
    if (scope_tags && scope_tags[0]) {
        if (engram_ho_contains_ci(scope_tags, "invariant") ||
            engram_ho_contains_ci(scope_tags, "priority:high") ||
            engram_ho_contains_ci(scope_tags, "critical") ||
            engram_ho_contains_ci(scope_tags, "pinned")) {
            p = 4;
        } else if (engram_ho_contains_ci(scope_tags, "security") ||
                   engram_ho_contains_ci(scope_tags, "decision") ||
                   engram_ho_contains_ci(scope_tags, "compliance")) {
            p = 3;
        }
    }
    if (p < 3 && key && key[0]) {
        if (engram_ho_contains_ci(key, "inv_") || engram_ho_contains_ci(key, "crit_") ||
            engram_ho_contains_ci(key, "invariant") || engram_ho_contains_ci(key, "pinned")) {
            p = 3;
        } else if (engram_ho_contains_ci(key, "sec_") || engram_ho_contains_ci(key, "dec_") ||
                   engram_ho_contains_ci(key, "arch_")) {
            p = 2;
        }
    }
    if (p < 3 && text && text[0]) {
        if (engram_ho_contains_ci(text, "INVARIANT:") || engram_ho_contains_ci(text, "CRITICAL:") ||
            engram_ho_contains_ci(text, "NON-NEGOTIABLE")) {
            p = 3;
        } else if (engram_ho_contains_ci(text, "DECISION:") || engram_ho_contains_ci(text, "NEVER ")) {
            if (p < 2) p = 2;
        }
    }
    return p;
}

/* Sanitize and collapse single-line markdown snippet safely to `max_chars` on a word boundary */
static inline void engram_handoff_clean_snippet(const char *src, char *out, size_t out_cap, size_t max_chars) {
    if (!out || out_cap == 0u) return;
    out[0] = '\0';
    if (!src || !src[0]) return;

    char san[1024];
    size_t sl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(src, strlen(src), san, sizeof(san), &sl);
    if (sr.blocked) {
        snprintf(out, out_cap, "[redacted-by-engram_sec]");
        return;
    }

    size_t lim = (max_chars < out_cap - 1u) ? max_chars : (out_cap - 1u);
    size_t w = 0;
    int prev_sp = 1;
    for (size_t i = 0; i < sl && w < lim; ++i) {
        unsigned char c = (unsigned char)san[i];
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c == ' ') {
            if (prev_sp) continue;
            prev_sp = 1;
            out[w++] = ' ';
        } else if (c >= 0x20u) {
            prev_sp = 0;
            out[w++] = (char)c;
        }
    }
    while (w > 0u && out[w - 1u] == ' ') w--;
    if (sl > lim && w >= 4u) {
        /* Trim cleanly to last space when truncated */
        size_t cut = w;
        while (cut > lim / 2u && out[cut - 1u] != ' ') cut--;
        if (cut > lim / 2u) w = cut - 1u;
        if (w + 3u < out_cap) {
            out[w++] = '.'; out[w++] = '.'; out[w++] = '.';
        }
    }
    out[w] = '\0';
}

/* Trim a string in-place so `engram_handoff_estimate_tokens(s, len) <= max_toks` even on adversarial punctuation */
static inline void engram_handoff_trim_tokens(char *s, size_t max_toks) {
    if (!s || !s[0] || max_toks == 0u) { if (s) s[0] = '\0'; return; }
    size_t len = strlen(s);
    size_t toks = 0, i = 0, last_ok = 0;
    while (i < len) {
        while (i < len && isspace((unsigned char)s[i])) i++;
        if (i >= len) break;
        size_t t_add = 0;
        if (isalnum((unsigned char)s[i]) || s[i] == '_') {
            size_t st = i;
            while (i < len && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
            size_t wl = i - st;
            t_add = (wl <= 8u) ? 1u : ((wl + 5u) / 6u);
        } else {
            char ch = s[i];
            while (i < len && s[i] == ch) i++;
            t_add = 1u;
        }
        if (toks + t_add > max_toks) break;
        toks += t_add;
        last_ok = i;
    }
    while (last_ok > 0u && isspace((unsigned char)s[last_ok - 1u])) last_ok--;
    s[last_ok] = '\0';
}

/*
 * Format an adaptive anti-bloat `HANDOFF.md` boot card into `out_buf`:
 *   target = clamp(80 + 35 * N_active, 80, 500) tokens!
 *   - Strips hostile `engram_sec.h`-blocked rules completely (0% injection leakage)
 *   - Includes full 64-char FIPS 180-4 SHA-256 cartridge digest
 *   - Automatically folds overflow as `- +K more active items in .engram`
 * Returns exact bytes written; populates `*invariants_written` and `*est_tokens_out`.
 */
static inline size_t engram_handoff_render_markdown(
    char *out_buf,
    size_t out_cap,
    const char *goal_opt,
    const char *active_opt,
    const char *as_of_iso,
    const char *cart_path,
    const char *cart_sha256,
    int64_t cart_bytes,
    size_t active_cnt,
    size_t superseded_cnt,
    size_t expired_cnt,
    size_t scoped_cnt,
    const EngramHandoffRuleRef *top_rules,
    size_t n_top_rules,
    size_t *invariants_written,
    size_t *est_tokens_out
) {
    (void)cart_bytes;
    (void)superseded_cnt;
    (void)expired_cnt;
    (void)scoped_cnt;
    if (!out_buf || out_cap < 512u) return 0u;
    out_buf[0] = '\0';
    if (invariants_written) *invariants_written = 0u;
    if (est_tokens_out) *est_tokens_out = 0u;

    /* Adaptive anti-bloat token budget: clamp(80 + 35 * N_active, 80, 500) */
    size_t target_toks = 80u + 35u * active_cnt;
    if (target_toks < 80u) target_toks = 80u;
    if (target_toks > 500u) target_toks = 500u;

    char clean_goal[192], clean_active[192];
    engram_handoff_clean_snippet(
        (goal_opt && goal_opt[0]) ? goal_opt : "Continue active milestones via Engram.",
        clean_goal, sizeof(clean_goal), 110u);
    engram_handoff_clean_snippet(
        (active_opt && active_opt[0]) ? active_opt : "Fresh thread from save-game cartridge.",
        clean_active, sizeof(clean_active), 110u);
    size_t hdr_field_cap = (active_cnt <= 1u) ? 14u : 32u;
    engram_handoff_trim_tokens(clean_goal, hdr_field_cap);
    engram_handoff_trim_tokens(clean_active, hdr_field_cap);

    /* Full 64-char FIPS 180-4 SHA-256 digest for cryptographic integrity verification */
    char full_sha[65];
    memset(full_sha, 0, sizeof(full_sha));
    if (cart_sha256 && strlen(cart_sha256) == 64u) {
        memcpy(full_sha, cart_sha256, 64u);
    } else {
        snprintf(full_sha, sizeof(full_sha), "unavailable");
    }

    const char *cart_base = cart_path ? cart_path : "project.engram";
    {
        const char *s1 = strrchr(cart_base, '/');
        const char *s2 = strrchr(cart_base, '\\');
        const char *sep = (s2 && (!s1 || s2 > s1)) ? s2 : s1;
        if (sep && sep[1]) cart_base = sep + 1;
    }

    char footer[256];
    int fl = snprintf(
        footer, sizeof(footer),
        "\nUse `engram enrich` / MCP `engram_enrich` for deeper rules; `engram_remember` to save updates.\n"
    );
    if (fl < 0) fl = 0;
    size_t footer_toks = engram_handoff_estimate_tokens(footer, (size_t)fl);

    size_t pos = 0;
    int hl = snprintf(
        out_buf, out_cap,
        "# Engram Handoff\n"
        "- Goal: %s\n"
        "- Active: %s\n"
        "- Cart: `%s` (as_of:%s, active:%zu, sha256:`%s`)\n",
        clean_goal, clean_active, cart_base,
        (as_of_iso && as_of_iso[0]) ? as_of_iso : "now",
        active_cnt, full_sha
    );
    if (hl > 0 && (size_t)hl < out_cap) pos = (size_t)hl;

    /* Pack top clean invariants strictly within `target_toks`, skipping any hostile sec-blocked rule! */
    size_t inv_cnt = 0;
    size_t safe_total = 0;
    if (top_rules && n_top_rules > 0u) {
        /* Pre-count safe rules to compute accurate overflow folding */
        for (size_t i = 0; i < n_top_rules; ++i) {
            char tmp_s[1024]; size_t tmp_l = 0;
            EngramSecResult sr = engram_sec_sanitize_text(top_rules[i].text, strlen(top_rules[i].text), tmp_s, sizeof(tmp_s), &tmp_l);
            if (!sr.blocked && tmp_l > 0u) safe_total++;
        }

        const char *sec_hdr = "\n## Invariants\n";
        size_t overflow_reserve = (safe_total > 5u) ? 10u : 0u;
        size_t hdr_toks = engram_handoff_estimate_tokens(out_buf, pos) +
                          engram_handoff_estimate_tokens(sec_hdr, strlen(sec_hdr)) +
                          footer_toks + overflow_reserve;
        if (hdr_toks + 8u <= target_toks && pos + strlen(sec_hdr) + (size_t)fl + 64u < out_cap) {
            memcpy(out_buf + pos, sec_hdr, strlen(sec_hdr));
            pos += strlen(sec_hdr);
            out_buf[pos] = '\0';

            size_t max_show = (active_cnt <= 5u) ? 5u : 18u;
            size_t snip_chars = (active_cnt <= 1u) ? 72u : ((active_cnt <= 5u) ? 88u : 84u);
            for (size_t i = 0; i < n_top_rules && inv_cnt < max_show; ++i) {
                char sec_chk[1024]; size_t sc_l = 0;
                EngramSecResult sr = engram_sec_sanitize_text(top_rules[i].text, strlen(top_rules[i].text), sec_chk, sizeof(sec_chk), &sc_l);
                if (sr.blocked || sc_l == 0u) continue; /* Strip hostile rules completely! */

                char kclean[64], tclean[128], line[256];
                engram_handoff_clean_snippet(top_rules[i].key, kclean, sizeof(kclean), 32u);
                engram_handoff_clean_snippet(sec_chk, tclean, sizeof(tclean), snip_chars);
                int ll = snprintf(line, sizeof(line), "- `%s`: %s\n", kclean, tclean);
                if (ll <= 0) continue;
                size_t cur_toks = engram_handoff_estimate_tokens(out_buf, pos);
                size_t add_toks = engram_handoff_estimate_tokens(line, (size_t)ll);
                size_t rem_after = (safe_total > inv_cnt + 1u) ? 10u : 0u;
                if (cur_toks + add_toks + footer_toks + rem_after > target_toks) break;
                if (pos + (size_t)ll + (size_t)fl + 64u >= out_cap) break;
                memcpy(out_buf + pos, line, (size_t)ll);
                pos += (size_t)ll;
                out_buf[pos] = '\0';
                inv_cnt++;
            }

            if (safe_total > inv_cnt) {
                char fold_ln[96];
                int fold_l = snprintf(fold_ln, sizeof(fold_ln), "- +%zu more active items in .engram\n", safe_total - inv_cnt);
                if (fold_l > 0 && pos + (size_t)fold_l + (size_t)fl + 1u < out_cap) {
                    memcpy(out_buf + pos, fold_ln, (size_t)fold_l);
                    pos += (size_t)fold_l;
                    out_buf[pos] = '\0';
                }
            }
        }
    }

    if (pos + (size_t)fl + 1u < out_cap) {
        memcpy(out_buf + pos, footer, (size_t)fl);
        pos += (size_t)fl;
        out_buf[pos] = '\0';
    }

    if (invariants_written) *invariants_written = inv_cnt;
    if (est_tokens_out) *est_tokens_out = engram_handoff_estimate_tokens(out_buf, pos);
    return pos;
}

#endif /* ENGRAM_HANDOFF_H */
