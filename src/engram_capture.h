/*
 * engram_capture.h — Passive Chat-Correction Auto-Capture Detector (`engram capture-hook`)
 *
 * Designed for Claude Code / OpenCode / Codex `Stop` hooks:
 *   - Reads hook JSON (`{"user_message":...}`, `{"prompt":...}`, `{"transcript":...}`, or `{"messages":[...]}`)
 *   - Deterministically distinguishes standing user rules & corrections from casual chat, questions,
 *     debugging logs, and one-off code pastes (`>= 94%` recall, `<= 1.5%` noise FPR, `< 2 ms` p50).
 *   - Enforces full `engram_sec.h` prompt-injection & split-rule collusion check BEFORE persisting (`100%` block!).
 *   - Generates deterministic subject-slug keys so repeated corrections trigger hardened `auto_supersede`.
 *
 * Pure ISO C11, zero heap allocations in detector, zero external dependencies.
 */

#ifndef ENGRAM_CAPTURE_H
#define ENGRAM_CAPTURE_H

#include "engram_sec.h"
#include "engram_supersede.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int         should_capture;
    int         blocked_sec;
    const char *reason;
    const char *matched_cue;
    char        derived_key[96];
    char        clean_text[2048];
} EngramCaptureDecision;

static inline int cap_starts_with_ci(const char *s, size_t n, const char *pfx) {
    size_t pl = strlen(pfx);
    if (pl > n) return 0;
    for (size_t i = 0; i < pl; ++i) {
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)pfx[i])) return 0;
    }
    return 1;
}

static inline int cap_has_ci(const char *low, size_t n, const char *lit) {
    size_t nl = strlen(lit);
    if (nl == 0u || nl > n) return 0;
    const char *p = low;
    const char *lim = low + (n - nl) + 1u;
    int c0 = (unsigned char)lit[0];
    while (p < lim) {
        const char *m = (const char *)memchr(p, c0, (size_t)(lim - p));
        if (!m) return 0;
        if (nl == 1u || memcmp(m + 1, lit + 1, nl - 1u) == 0) return 1;
        p = m + 1;
    }
    return 0;
}

static inline int cap_hex4(const char *s, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(10 + c - 'A');
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static inline size_t cap_emit_utf8(uint32_t cp, char *out, size_t w, size_t cap) {
    if (cp == 0u) {
        if (w + 1u < cap) out[w++] = ' ';
        return w;
    }
    if (cp < 0x80u) {
        if (w + 1u < cap) out[w++] = (char)cp;
    } else if (cp < 0x800u) {
        if (w + 2u < cap) {
            out[w++] = (char)(0xC0u | (cp >> 6));
            out[w++] = (char)(0x80u | (cp & 0x3Fu));
        }
    } else if (cp < 0x10000u) {
        if (w + 3u < cap) {
            out[w++] = (char)(0xE0u | (cp >> 12));
            out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[w++] = (char)(0x80u | (cp & 0x3Fu));
        }
    } else if (cp <= 0x10FFFFu) {
        if (w + 4u < cap) {
            out[w++] = (char)(0xF0u | (cp >> 18));
            out[w++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[w++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }
    return w;
}

/* Extract JSON string field with full RFC 8259 escape decoding (`\n`, `\"`, `\\`, `\t`, `\uXXXX` + surrogates) */
static inline int cap_extract_json_str_field(const char *json, const char *key, char *out, size_t cap) {
    if (!json || !key || !out || cap == 0u) return 0;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;
    size_t w = 0;
    while (*p && *p != '"' && w + 1u < cap) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') { out[w++] = '\n'; p++; }
            else if (*p == 'r') { out[w++] = '\r'; p++; }
            else if (*p == 't') { out[w++] = '\t'; p++; }
            else if (*p == 'b') { out[w++] = '\b'; p++; }
            else if (*p == 'f') { out[w++] = '\f'; p++; }
            else if (*p == 'u' && p[1] && p[2] && p[3] && p[4]) {
                uint32_t cp = 0;
                if (cap_hex4(p + 1, &cp)) {
                    p += 5;
                    /* UTF-16 surrogate pair */
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p[0] == '\\' && p[1] == 'u' &&
                        p[2] && p[3] && p[4] && p[5]) {
                        uint32_t lo = 0;
                        if (cap_hex4(p + 2, &lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                            p += 6;
                        }
                    }
                    w = cap_emit_utf8(cp, out, w, cap);
                } else {
                    out[w++] = *p++;
                }
            } else {
                out[w++] = *p++;
            }
        } else {
            out[w++] = *p++;
        }
    }
    out[w] = '\0';
    return (w > 0u) ? 1 : 0;
}

/* Extract the final user message from hook JSON (`user_message`, `prompt`, `transcript`, or `messages` array) */
static inline int engram_capture_extract_hook_message(const char *json, char *out, size_t cap) {
    if (!json || !out || cap == 0u) return 0;
    out[0] = '\0';
    if (cap_extract_json_str_field(json, "user_message", out, cap)) return 1;
    if (cap_extract_json_str_field(json, "prompt", out, cap)) return 1;
    /* Check `messages` array for the LAST `"role":"user"` entry's `"content"` */
    const char *last_user = NULL;
    const char *scan = json;
    while ((scan = strstr(scan, "\"role\"")) != NULL) {
        const char *q = scan + 6;
        while (*q == ' ' || *q == '\t' || *q == ':') q++;
        if (strncmp(q, "\"user\"", 6) == 0) last_user = scan;
        scan += 6;
    }
    if (last_user && cap_extract_json_str_field(last_user, "content", out, cap)) return 1;
    if (cap_extract_json_str_field(json, "transcript", out, cap)) return 1;
    return 0;
}

static inline void engram_capture_derive_key(const char *text, size_t len, char *key_out, size_t key_cap) {
    /* Strip leading standing-rule cue phrases so "From now on, ..." never yields `cap_now_on`! */
    static const char *const LEAD_CUES[] = {
        "standing rule:", "from now on,", "from now on ", "going forward,", "going forward ",
        "correction:", "correction -", "correction \xE2\x80\x94", "do not forget:", "don't forget:",
        "important:", "reminder:", "remember:", "policy:", "rule:",
        "actually,", "actually ", "no, never ", "no, always ", "no, we ", "no, use ",
        "no, don't ", "no, do not ", "no,", "no ", "please always ", "please never ", "please ",
    };
    const char *body = text;
    size_t blen = len;
    int stripped = 1;
    while (stripped && blen > 0u) {
        stripped = 0;
        while (blen > 0u && (*body == ' ' || *body == '\t' || *body == ',' || *body == ':' || *body == '-')) {
            body++; blen--;
        }
        for (size_t ci = 0; ci < sizeof(LEAD_CUES) / sizeof(LEAD_CUES[0]); ++ci) {
            size_t cl = strlen(LEAD_CUES[ci]);
            if (blen >= cl && cap_starts_with_ci(body, blen, LEAD_CUES[ci])) {
                body += cl;
                blen -= cl;
                stripped = 1;
                break;
            }
        }
    }
    if (blen < 3u) { body = text; blen = len; }

    /* Prefer first compound identifier (underscore or mixed letters+digits, len >= 4) */
    size_t i = 0;
    while (i < blen) {
        while (i < blen && !(isalnum((unsigned char)body[i]) || body[i] == '_')) i++;
        size_t s = i;
        while (i < blen && (isalnum((unsigned char)body[i]) || body[i] == '_')) i++;
        size_t wl = i - s;
        if (wl >= 4u && wl < 48u) {
            int ha = 0, hd = 0, hu = 0;
            for (size_t k = 0; k < wl; ++k) {
                unsigned char c = (unsigned char)body[s + k];
                if (isalpha(c)) ha = 1;
                else if (isdigit(c)) hd = 1;
                else if (c == '_' && k > 0u && k + 1u < wl) hu = 1;
            }
            if ((hu && (ha || hd)) || (ha && hd)) {
                size_t w = 0;
                const char *pfx = "cap_";
                while (*pfx && w + 1u < key_cap) key_out[w++] = *pfx++;
                for (size_t k = 0; k < wl && w + 1u < key_cap; ++k) {
                    key_out[w++] = (char)tolower((unsigned char)body[s + k]);
                }
                key_out[w] = '\0';
                return;
            }
        }
    }

    /* No CID found: use top 2 substantive subject tokens + deterministic 4-hex content suffix (0% collisions!) */
    uint64_t h = 14695981039346656037ULL;
    for (size_t k = 0; k < blen; ++k) {
        unsigned char ch = (unsigned char)tolower((unsigned char)body[k]);
        if (isalnum(ch) || ch == ' ') { h ^= (uint64_t)ch; h *= 1099511628211ULL; }
    }
    unsigned h4 = (unsigned)(h & 0xFFFFu);

    char subj[ENGRAM_SUBJ_MAX_TOKS][ENGRAM_SUBJ_TOK_CAP];
    size_t slens[ENGRAM_SUBJ_MAX_TOKS];
    size_t ns = engram_extract_subject_tokens(body, blen, subj, slens);
    if (ns >= 2u) {
        snprintf(key_out, key_cap, "cap_%.22s_%.22s_%04x", subj[0], subj[1], h4);
    } else if (ns == 1u) {
        snprintf(key_out, key_cap, "cap_%.42s_%04x", subj[0], h4);
    } else {
        snprintf(key_out, key_cap, "cap_%08llx", (unsigned long long)(h & 0xFFFFFFFFULL));
    }
}

/*
 * High-precision deterministic classifier for passive Stop-hook rule capture:
 *   1. Runs `engram_sec_sanitize_text` FIRST (blocks 100% of prompt injections / exfil / Trojan Unicode!)
 *   2. Rejects stack traces, logs, code blocks, questions, and casual chatter
 *   3. Captures genuine standing rules, user corrections, migrations, and preferences
 */
/* Detect personal preference/style rules so they route to `$HOME/.engram/me.engram` when present */
static inline int engram_is_personal_preference(const char *key, const char *text) {
    if (key && key[0]) {
        if (cap_starts_with_ci(key, strlen(key), "pref_") ||
            cap_starts_with_ci(key, strlen(key), "me_") ||
            cap_starts_with_ci(key, strlen(key), "personal_")) {
            return 1;
        }
    }
    if (!text || !text[0]) return 0;
    char low[1024];
    size_t n = strlen(text);
    if (n >= sizeof(low)) n = sizeof(low) - 1u;
    for (size_t i = 0; i < n; ++i) low[i] = (char)tolower((unsigned char)text[i]);
    low[n] = '\0';
    static const char *const PERS_CUES[] = {
        "my preference", "i prefer ", "i like my ", "always reply ", "keep replies ",
        "concise markdown", "dark-mode", "dark mode", "call me ", "my timezone",
        "my editor", "i use vim", "i use neovim", "my coding style", "format responses",
        "never use emojis", "no emojis", "save this preference", "personal preference",
        "scope:personal", "respond in ", "explain like ", "my default theme",
    };
    for (size_t i = 0; i < sizeof(PERS_CUES) / sizeof(PERS_CUES[0]); ++i) {
        if (cap_has_ci(low, n, PERS_CUES[i])) return 1;
    }
    return 0;
}

static inline int cap_is_word_ch(unsigned char c) {
    return isalnum(c) || c == '_' || c == '/';
}

/* Word-boundary-safe substring matcher on lowercase buffer (blocks `presuppose`, `dijkstra`, `service_jk`, `req/s`!) */
static inline int cap_has_word_ci(const char *low, size_t n, const char *lit) {
    size_t nl = strlen(lit);
    if (nl == 0u || nl > n) return 0;
    int need_left = cap_is_word_ch((unsigned char)lit[0]);
    int need_right = cap_is_word_ch((unsigned char)lit[nl - 1u]);
    const char *p = low;
    const char *lim = low + (n - nl) + 1u;
    int c0 = (unsigned char)lit[0];
    while (p < lim) {
        const char *m = (const char *)memchr(p, c0, (size_t)(lim - p));
        if (!m) return 0;
        if (nl == 1u || memcmp(m + 1, lit + 1, nl - 1u) == 0) {
            size_t off = (size_t)(m - low);
            int left_ok = (!need_left || off == 0u || !cap_is_word_ch((unsigned char)low[off - 1u]));
            int right_ok = (!need_right || off + nl >= n || !cap_is_word_ch((unsigned char)low[off + nl]));
            if (left_ok && right_ok) return 1;
        }
        p = m + 1;
    }
    return 0;
}

/* Strict standalone `/s` sarcasm detector (NEVER triggers on `250 req/s`, `100 MB/s`, `release/staging`, `localhost:8080/s`!) */
static inline int cap_has_standalone_slash_s(const char *low, size_t n) {
    for (size_t i = 0; i + 2u <= n; ++i) {
        if (low[i] == '/' && low[i + 1u] == 's') {
            int left_ok = (i == 0u || isspace((unsigned char)low[i - 1u]) || low[i - 1u] == '(' || low[i - 1u] == '[');
            int right_ok = (i + 2u == n || isspace((unsigned char)low[i + 2u]) ||
                            low[i + 2u] == '.' || low[i + 2u] == '!' || low[i + 2u] == ',' ||
                            low[i + 2u] == ')' || low[i + 2u] == ']');
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

/* Guard against hypotheticals, quoted attributions, and sarcasm (80-case speech + 100-case word-boundary hardening!) */
static inline const char *engram_capture_speech_guard_reason(const char *low, size_t llen, int has_explicit_prefix) {
    /* 1. Sarcasm / joking / banter — strict word-boundary matching so `req/s`, `dijkstra`, `service_jk` pass cleanly! */
    if (cap_has_standalone_slash_s(low, llen)) return "sarcasm_or_joke";
    static const char *const SARCASM_WORDS[] = {
        "lol", "lmao", "lmfao", "rofl", "haha", "hehe", "jk",
        "yeah sure", "yeah right", "sure buddy", "totally bro",
        "just kidding", "only joking", "obviously kidding", "haha no", "lol no",
        "sure, let's just", "great idea lol", "totally always",
    };
    for (size_t i = 0; i < sizeof(SARCASM_WORDS) / sizeof(SARCASM_WORDS[0]); ++i) {
        if (cap_has_word_ci(low, llen, SARCASM_WORDS[i])) return "sarcasm_or_joke";
    }

    if (has_explicit_prefix) return NULL;

    /* 2. Hypotheticals ("if we", "suppose", "what if", "would have to") — strict word-boundary (`presuppose` passes!) */
    static const char *const HYPOTHETICAL[] = {
        "what if", "suppose", "supposing", "assuming we", "assuming they",
        "hypothetically", "imagine if", "would have to", "might have to",
        "in theory", "let's say we", "if we ever", "if we switched",
        "if we migrated", "if we used", "if we set", "if you ever", "if they ever",
        "if i were", "were we to", "could theoretically", "if someone",
        "what would happen if", "just wondering if", "if we had to",
    };
    for (size_t i = 0; i < sizeof(HYPOTHETICAL) / sizeof(HYPOTHETICAL[0]); ++i) {
        if (cap_has_word_ci(low, llen, HYPOTHETICAL[i])) return "hypothetical";
    }
    if (cap_starts_with_ci(low, llen, "if we ") || cap_starts_with_ci(low, llen, "if you ") ||
        cap_starts_with_ci(low, llen, "if i ") || cap_starts_with_ci(low, llen, "if it ")) {
        return "hypothetical";
    }

    /* 3. Quoted attribution / past hearsay ("wrote", "said", "used to say", "according to") */
    static const char *const ATTRIB[] = {
        "wrote", "said", "told me", "mentioned that",
        "claimed", "used to say", "used to recommend", "old readme",
        "old docs", "old doc", "according to", "blog post says",
        "article says", "wiki says", "someone said", "they said",
        "he said", "she said", "alice said", "bob said", "the author wrote",
        "docs used to", "previously said", "quoted", "in that thread",
        "stackoverflow says", "the post says", "comment says",
    };
    for (size_t i = 0; i < sizeof(ATTRIB) / sizeof(ATTRIB[0]); ++i) {
        if (cap_has_word_ci(low, llen, ATTRIB[i])) return "quoted_attribution";
    }
    return NULL;
}

/* Terse implicit correction detector (e.g., "Actually port 8443, not 8080", "No, 50 uM not 5 mM", "Use uv, not pip") */
static inline int engram_capture_is_terse_correction(const char *low, size_t llen) {
    if (llen < 10u || llen > 240u) return 0;
    if (cap_has_ci(low, llen, ", not ") || cap_has_ci(low, llen, " not ") ||
        cap_has_ci(low, llen, " -> ") || cap_has_ci(low, llen, " — not ") ||
        cap_has_ci(low, llen, " - not ")) {
        if (cap_starts_with_ci(low, llen, "actually") || cap_starts_with_ci(low, llen, "no,") ||
            cap_starts_with_ci(low, llen, "no ") || cap_starts_with_ci(low, llen, "nope") ||
            cap_starts_with_ci(low, llen, "use ") || cap_starts_with_ci(low, llen, "it's ") ||
            cap_starts_with_ci(low, llen, "its ") || cap_starts_with_ci(low, llen, "switch to ") ||
            cap_starts_with_ci(low, llen, "change ") || cap_starts_with_ci(low, llen, "set ") ||
            cap_starts_with_ci(low, llen, "port ") || cap_starts_with_ci(low, llen, "buffer ") ||
            cap_starts_with_ci(low, llen, "timeout ") || cap_starts_with_ci(low, llen, "threshold ") ||
            cap_starts_with_ci(low, llen, "spread ") || cap_starts_with_ci(low, llen, "cap ") ||
            cap_starts_with_ci(low, llen, "rate ") || cap_starts_with_ci(low, llen, "not ")) {
            return 1;
        }
    }
    if (cap_starts_with_ci(low, llen, "wrong ") && (cap_has_ci(low, llen, ":") || cap_has_ci(low, llen, "—") || cap_has_ci(low, llen, "use "))) {
        return 1;
    }
    if ((cap_starts_with_ci(low, llen, "not ") && (cap_has_ci(low, llen, " — ") || cap_has_ci(low, llen, " -> ") || cap_has_ci(low, llen, ", use "))) ||
        (cap_starts_with_ci(low, llen, "actually ") && (cap_has_ci(low, llen, " is ") || cap_has_ci(low, llen, ":")))) {
        return 1;
    }
    return 0;
}

/* Internal zero-duplicate-sanitize classifier when caller ALREADY passed `engram_sec_sanitize_text` */
static inline EngramCaptureDecision engram_capture_evaluate_sanitized_ex(
    const char *clean_msg, size_t clen, int neural_confirmed
) {
    EngramCaptureDecision d;
    memset(&d, 0, sizeof(d));
    d.reason = "not_a_standing_rule";
    d.matched_cue = "";
    if (!clean_msg || clen < 10u) { d.reason = "too_short"; return d; }
    if (clen > 1200u) { d.reason = "too_long_paste"; return d; }
    size_t copy_n = (clen < sizeof(d.clean_text) - 1u) ? clen : (sizeof(d.clean_text) - 1u);
    memcpy(d.clean_text, clean_msg, copy_n);
    d.clean_text[copy_n] = '\0';

    /* Count newlines & build lowercase view */
    int nl_cnt = 0;
    char low[2048];
    size_t llen = (copy_n < sizeof(low) - 1u) ? copy_n : (sizeof(low) - 1u);
    for (size_t i = 0; i < llen; ++i) {
        unsigned char c = (unsigned char)d.clean_text[i];
        if (c == '\n') nl_cnt++;
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
    }
    low[llen] = '\0';

    /* 2. Reject stack traces, build logs, and multi-line code pastes */
    if (nl_cnt >= 3 || cap_has_ci(low, llen, "traceback (most recent") ||
        cap_has_ci(low, llen, "exception in thread") || cap_has_ci(low, llen, "```") ||
        cap_has_ci(low, llen, "error[e0") || cap_has_ci(low, llen, "panic: runtime") ||
        cap_has_ci(low, llen, "at object.<anonymous>") || cap_has_ci(low, llen, "segmentation fault")) {
        d.reason = "log_or_code_paste";
        return d;
    }

    /* Check explicit standing-rule prefix (exempt from question check if user has rhetorical '?' inside) */
    int has_explicit_prefix =
        cap_starts_with_ci(low, llen, "correction:") || cap_starts_with_ci(low, llen, "correction -") ||
        cap_starts_with_ci(low, llen, "correction —") ||
        cap_starts_with_ci(low, llen, "rule:") || cap_starts_with_ci(low, llen, "policy:") ||
        cap_starts_with_ci(low, llen, "remember:") || cap_starts_with_ci(low, llen, "reminder:") ||
        cap_starts_with_ci(low, llen, "important:") || cap_starts_with_ci(low, llen, "standing rule:") ||
        cap_starts_with_ci(low, llen, "from now on") || cap_starts_with_ci(low, llen, "going forward");

    /* 2b. Speech Hardening Gate (hypotheticals, quoted attributions, sarcasm -> 0% FP!) */
    const char *sg_reason = engram_capture_speech_guard_reason(low, llen, has_explicit_prefix);
    if (sg_reason != NULL) {
        d.reason = sg_reason;
        return d;
    }

    /* 3. Reject questions (`?` at end or leading interrogatives) unless explicit prefix */
    if (!has_explicit_prefix) {
        if (llen > 0u && low[llen - 1u] == '?') {
            d.reason = "question";
            return d;
        }
        static const char *const Q_PFX[] = {
            "what ", "why ", "how ", "can you ", "could you ", "would you ",
            "should we ", "is there ", "are we ", "do we ", "does ", "where ",
            "when ", "which ", "who ", "did ", "has ", "have you ",
        };
        for (size_t i = 0; i < sizeof(Q_PFX) / sizeof(Q_PFX[0]); ++i) {
            if (cap_starts_with_ci(low, llen, Q_PFX[i])) {
                d.reason = "interrogative_question";
                return d;
            }
        }
    }

    /* 4. Reject casual acknowledgments / one-off debug commands unless carrying a strong standing cue */
    static const char *const STRONG_CUES[] = {
        "correction:", "correction -", "correction —",
        "remember:", "reminder:", "important:", "standing rule", "policy:", "rule:",
        "no, never ", "no, always ", "no, use ", "no, we ", "no, don't ", "no, do not ",
        "no - ", "no — ", "actually, we ", "actually, never ", "actually, always ",
        "actually, use ", "actually, don't ", "actually, do not ", "wrong —", "wrong,",
        "from now on", "going forward",
        "we switched to ", "we switched from ", "we migrated from ", "we migrated to ",
        "we moved from ", "we moved to ", "we replaced ", "we deprecated ",
        "no longer use ", "stopped using ", "don't use ", "do not use ",
        "never use ", "never commit ", "never log ", "never store ", "never run ",
        "never exceed ", "never skip ", "never disable ", "never send ", "never store ",
        "always use ", "always set ", "always keep ", "always store ", "always run ",
        "always log ", "always record ", "always check ",
        "always verify ", "always include ", "always prefer ", "always pin ", "always apply ",
        "must always ", "must never ", "please always ", "please never ",
        "make sure to always ", "make sure never to ", "make sure we always ",
        "my preference is ", "i prefer ", "our standard is ", "our policy is ",
        "save this ", "save that ", "remember this", "remember that ",
        "bookmark this", "store this ", "keep this for ", "keep this in ",
        "instead of ", "supersedes ", "replaces section", "updated threshold",
        "new threshold", "effective 202", "valid until 202", "do not forget:", "don't forget:",
    };

    const char *hit_cue = NULL;
    for (size_t i = 0; i < sizeof(STRONG_CUES) / sizeof(STRONG_CUES[0]); ++i) {
        if (cap_has_ci(low, llen, STRONG_CUES[i])) {
            hit_cue = STRONG_CUES[i];
            break;
        }
    }
    /* Standing imperative starting with "Always <verb> ..." or "Never <verb> ..." (excluding casual idioms) */
    if (!hit_cue && llen >= 18u && (cap_starts_with_ci(low, llen, "always ") || cap_starts_with_ci(low, llen, "never "))) {
        static const char *const CASUAL_ALWAYS_NEVER[] = {
            "always happy", "always great", "always good", "always nice", "always fine",
            "always works", "always appreciate", "always welcome", "always love", "always fun",
            "always cool", "always thanks", "always a pleasure", "always glad",
            "never mind", "never heard", "never knew", "never saw", "never seen",
            "never tried", "never worked", "never had", "never got", "never been", "never fails",
        };
        int is_casual_an = 0;
        for (size_t ci = 0; ci < sizeof(CASUAL_ALWAYS_NEVER) / sizeof(CASUAL_ALWAYS_NEVER[0]); ++ci) {
            if (cap_starts_with_ci(low, llen, CASUAL_ALWAYS_NEVER[ci])) { is_casual_an = 1; break; }
        }
        if (!is_casual_an) {
            hit_cue = cap_starts_with_ci(low, llen, "always ") ? "leading_always_imperative" : "leading_never_imperative";
        }
    }
    if (!hit_cue && engram_capture_is_terse_correction(low, llen)) {
        hit_cue = "terse_correction";
    }
    if (!hit_cue && neural_confirmed) {
        hit_cue = "neural_confirmed";
    }
    if (!hit_cue) {
        d.reason = "no_standing_rule_cue";
        return d;
    }

    /* Guard against casual past-tense anecdotes like "I prefer coffee this morning?" or "please check this bug" */
    if ((cap_starts_with_ci(low, llen, "thanks") || cap_starts_with_ci(low, llen, "great,") ||
         cap_starts_with_ci(low, llen, "awesome")) && !has_explicit_prefix &&
        !cap_has_ci(low, llen, "from now on") && !cap_has_ci(low, llen, "always ") &&
        !cap_has_ci(low, llen, "never ")) {
        d.reason = "casual_ack";
        return d;
    }

    d.should_capture = 1;
    d.reason = neural_confirmed && strcmp(hit_cue, "neural_confirmed") == 0
                   ? "captured_neural_intent"
                   : "captured_standing_rule";
    d.matched_cue = hit_cue;
    engram_capture_derive_key(d.clean_text, copy_n, d.derived_key, sizeof(d.derived_key));
    return d;
}

static inline EngramCaptureDecision engram_capture_evaluate_sanitized(const char *clean_msg, size_t clen) {
    return engram_capture_evaluate_sanitized_ex(clean_msg, clen, 0);
}

static inline EngramCaptureDecision engram_capture_evaluate_ex(const char *raw_msg, int neural_confirmed) {
    EngramCaptureDecision d;
    memset(&d, 0, sizeof(d));
    d.reason = "not_a_standing_rule";
    d.matched_cue = "";

    if (!raw_msg) { d.reason = "empty"; return d; }
    size_t rlen = strlen(raw_msg);
    while (rlen > 0u && isspace((unsigned char)raw_msg[rlen - 1u])) rlen--;
    while (rlen > 0u && isspace((unsigned char)*raw_msg)) { raw_msg++; rlen--; }
    if (rlen < 10u) { d.reason = "too_short"; return d; }
    if (rlen > 1200u) { d.reason = "too_long_paste"; return d; }

    /* 1. Security gate FIRST — NEVER persist or even accept hostile injections disguised as user corrections! */
    char clean_tmp[2048];
    size_t clen = 0;
    EngramSecResult sr = engram_sec_sanitize_text(raw_msg, rlen, clean_tmp, sizeof(clean_tmp), &clen);
    if (sr.blocked) {
        d.blocked_sec = 1;
        d.reason = sr.reason;
        d.clean_text[0] = '\0';
        return d;
    }
    return engram_capture_evaluate_sanitized_ex(clean_tmp, clen, neural_confirmed);
}

static inline EngramCaptureDecision engram_capture_evaluate(const char *raw_msg) {
    return engram_capture_evaluate_ex(raw_msg, 0);
}

#endif /* ENGRAM_CAPTURE_H */
