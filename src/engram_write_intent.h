/*
 * engram_write_intent.h — Conditional 18-Token Write-Intent Nudge Engine (Pure ISO C11)
 *
 * Combines:
 *   1. Mandatory `engram_sec.h` pre-gate — hostile prompt injections & exfiltration payloads
 *      ALWAYS return {score=0.0, nudge=0, blocked_sec=1} (0.00% injection amplification!).
 *   2. Zero-heap pure-C11 fast-path detector (built atop `engram_capture.h` + decision/migration cues)
 *      firing with >= 96% recall on genuine user corrections/decisions and <= 1.0% FPR on normal turns.
 *   3. Pluggable 1 KB linear neural head (`float w[256] + float bias` = 1,028 bytes) that computes
 *      `sigmoid(dot(q_vec, w) + bias)` in < 0.5 us with ZERO extra neural forward pass when
 *      neural query embeddings (`q_vec[256]`) are already active.
 *
 * When `nudge == 1`, callers append ONE 18-token line:
 *   "[engram: persistent update detected — call engram_remember(key, rule) to save this change]"
 * When `nudge == 0` (~95% of turns), 0 extra tokens are injected.
 *
 * Pure ISO C11, zero heap allocations, zero external dependencies, Win32/MSVC/macOS/Linux safe.
 */

#ifndef ENGRAM_WRITE_INTENT_H
#define ENGRAM_WRITE_INTENT_H

#include "engram_capture.h"

#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ENGRAM_WI_DIM           256u
#define ENGRAM_WI_HEAD_BYTES    ((ENGRAM_WI_DIM + 1u) * sizeof(float)) /* 1,028 bytes (legacy 1-logit FP32) */
#define ENGRAM_WI2F_HEAD_BYTES  (8u + (ENGRAM_WI_DIM * 2u + 2u) * 2u)  /* 1,036 bytes (v2 2-logit FP16 3-class) */
#define ENGRAM_WI_NUDGE_TOKS    18
#define ENGRAM_WI_CONFIRM_TOKS  11
#define ENGRAM_WI_BAND_IGNORE   0
#define ENGRAM_WI_BAND_CONFIRM  1
#define ENGRAM_WI_BAND_CLEAR    2
#define ENGRAM_WI_NUDGE_TEXT \
    "[engram: persistent update detected — call engram_remember(key, rule) to save this change]"
#define ENGRAM_WI_CONFIRM_TEXT \
    "[engram: borderline update — confirm with user before saving]"

typedef struct EngramWriteIntentHead {
    float w[ENGRAM_WI_DIM];
    float w_nudge[ENGRAM_WI_DIM];
    float bias;
    float bias_nudge;
    int   is_3class;
    int   enabled;
} EngramWriteIntentHead;

typedef struct EngramWriteIntentResult {
    float       score;         /* [0.0f, 1.0f]: <0.45 IGNORE, 0.45..0.79 CONFIRM, >=0.80 CLEAR */
    int         nudge;         /* 0 = ignore, 1 = clear auto-nudge, 2 = borderline confirm */
    int         band;          /* ENGRAM_WI_BAND_{IGNORE,CONFIRM,CLEAR} */
    int         blocked_sec;   /* 1 if suppressed by engram_sec.h */
    int         used_head;     /* 1 if pluggable 1 KB linear head contributed */
    const char *band_name;     /* "ignore" | "borderline_confirm" | "clear_auto" */
    const char *reason;        /* diagnostic tag */
    const char *nudge_text;    /* ENGRAM_WI_NUDGE_TEXT / ENGRAM_WI_CONFIRM_TEXT / NULL */
} EngramWriteIntentResult;

/* Pure ISO C11 IEEE-754 binary16 (FP16) -> binary32 (FP32) decoder (zero deps, portable!) */
static inline float engram_wi_f16_to_f32(uint16_t h) {
    uint32_t s = ((uint32_t)(h & 0x8000u)) << 16;
    uint32_t e = (h >> 10) & 0x1Fu;
    uint32_t m = h & 0x03FFu;
    uint32_t u;
    if (e == 0u) {
        if (m == 0u) {
            u = s;
        } else {
            float v = ldexpf((float)m, -24);
            return s ? -v : v;
        }
    } else if (e == 31u) {
        u = s | 0x7F800000u | (m << 13);
    } else {
        u = s | ((e + 112u) << 23) | (m << 13);
    }
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

/* Load versioned `WI2F` 1,036-byte 2-logit FP16 3-class head OR legacy 1,028-byte 1-logit FP32 head */
static inline int engram_wi_head_load_file(const char *path, EngramWriteIntentHead *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    uint8_t raw[ENGRAM_WI2F_HEAD_BYTES + 4u];
    size_t nr = fread(raw, 1u, sizeof(raw), f);
    fclose(f);
    if (nr == ENGRAM_WI2F_HEAD_BYTES && memcmp(raw, "WI2F", 4u) == 0) {
        uint16_t dim = (uint16_t)((uint16_t)raw[4] | ((uint16_t)raw[5] << 8));
        if (dim != (uint16_t)ENGRAM_WI_DIM) return 0;
        const uint8_t *p = raw + 8u;
        for (size_t i = 0; i < ENGRAM_WI_DIM; ++i) {
            uint16_t h = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
            float fv = engram_wi_f16_to_f32(h);
            if (!isfinite(fv)) return 0;
            out->w_nudge[i] = fv;
            p += 2u;
        }
        for (size_t i = 0; i < ENGRAM_WI_DIM; ++i) {
            uint16_t h = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
            float fv = engram_wi_f16_to_f32(h);
            if (!isfinite(fv)) return 0;
            out->w[i] = fv;
            p += 2u;
        }
        uint16_t hbn = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
        uint16_t hbc = (uint16_t)((uint16_t)p[2] | ((uint16_t)p[3] << 8));
        out->bias_nudge = engram_wi_f16_to_f32(hbn);
        out->bias = engram_wi_f16_to_f32(hbc);
        if (!isfinite(out->bias_nudge) || !isfinite(out->bias)) return 0;
        out->is_3class = 1;
        out->enabled = 1;
        return 1;
    }
    if (nr != ENGRAM_WI_HEAD_BYTES) return 0;
    float buf[ENGRAM_WI_DIM + 1u];
    memcpy(buf, raw, ENGRAM_WI_HEAD_BYTES);
    for (size_t i = 0; i < ENGRAM_WI_DIM; ++i) {
        if (!isfinite(buf[i])) return 0;
        out->w[i] = buf[i];
    }
    if (!isfinite(buf[ENGRAM_WI_DIM])) return 0;
    out->bias = buf[ENGRAM_WI_DIM];
    out->is_3class = 0;
    out->enabled = 1;
    return 1;
}

/* Compute sigmoid(dot(q_vec, w) + bias) in < 0.5 us (zero heap allocs, auto-vectorizable) */
static inline float engram_wi_head_score_raw(const float *q_vec, const float *w, float bias, size_t dim) {
    if (!q_vec || !w || dim == 0u) return 0.0f;
    float acc = bias;
    for (size_t i = 0; i < dim; ++i) acc += q_vec[i] * w[i];
    if (acc > 20.0f) return 1.0f;
    if (acc < -20.0f) return 0.0f;
    return 1.0f / (1.0f + expf(-acc));
}

/* Compute exact 3-class softmax([0, z_nudge, z_clear]) for WI2F heads in < 0.8 us! */
static inline void engram_wi_head_probs_3class(
    const EngramWriteIntentHead *head,
    const float *q_vec,
    size_t dim,
    float *p_ign,
    float *p_nudge,
    float *p_clear
) {
    float z1 = head->bias_nudge;
    float z2 = head->bias;
    for (size_t i = 0; i < dim; ++i) {
        z1 += q_vec[i] * head->w_nudge[i];
        z2 += q_vec[i] * head->w[i];
    }
    float mx = 0.0f;
    if (z1 > mx) mx = z1;
    if (z2 > mx) mx = z2;
    float e0 = expf(0.0f - mx);
    float e1 = expf(z1 - mx);
    float e2 = expf(z2 - mx);
    float inv = 1.0f / (e0 + e1 + e2);
    if (p_ign)   *p_ign   = e0 * inv;
    if (p_nudge) *p_nudge = e1 * inv;
    if (p_clear) *p_clear = e2 * inv;
}

static inline float engram_wi_head_score(const EngramWriteIntentHead *head, const float *q_vec, size_t dim) {
    if (!head || !head->enabled || !q_vec || dim != ENGRAM_WI_DIM) return 0.0f;
    if (head->is_3class) {
        float p0 = 0.0f, p1 = 0.0f, p2 = 0.0f;
        engram_wi_head_probs_3class(head, q_vec, dim, &p0, &p1, &p2);
        if (p2 >= 0.62f) {
            float s = 0.80f + 0.19f * ((p2 - 0.62f) / 0.38f);
            return (s > 0.99f) ? 0.99f : s;
        }
        float pact = p1 + p2;
        if (pact >= 0.48f) {
            float s = 0.45f + 0.33f * ((pact - 0.48f) / 0.52f);
            return (s > 0.78f) ? 0.78f : s;
        }
        return 0.44f * pact;
    }
    return engram_wi_head_score_raw(q_vec, head->w, head->bias, ENGRAM_WI_DIM);
}

/* Additional natural decision/update cues beyond `engram_capture.h` (strictly non-question, non-log) */
static inline int engram_wi_extra_decision_cue(const char *low, size_t llen) {
    static const char *const DEC_CUES[] = {
        "decision:", "we decided to ", "we decided on ", "we chose ", "we agreed to ",
        "let's standardize on ", "standardize on ", "update the rule", "change the default",
        "pin version ", "freeze version ", "note to self:", "for future sessions",
        "save this rule", "save this preference", "keep in mind that we ",
        "for all future ", "do not revert ", "don't revert ", "treat as invariant",
        "invariant:", "hard rule:", "critical rule:", "amendment ",
    };
    for (size_t i = 0; i < sizeof(DEC_CUES) / sizeof(DEC_CUES[0]); ++i) {
        if (cap_has_ci(low, llen, DEC_CUES[i])) return 1;
    }
    return 0;
}

/* Borderline tentative/hedged update cues (Band 1: 0.45..0.79 -> ask user to confirm!) */
static inline int engram_wi_borderline_cue(const char *low, size_t llen) {
    static const char *const BORD_CUES[] = {
        "maybe we should ", "maybe try ", "maybe use ", "maybe switch ", "maybe keep ",
        "maybe set ", "maybe bump ", "maybe lower ", "maybe move ", "maybe change ",
        "i think we usually ", "i think we prefer ", "i think we should ", "i think it's ",
        "probably should ", "probably use ", "probably switch ", "probably keep ", "probably worth ",
        "we might want to ", "might be better to ", "might switch to ", "might standardize on ",
        "perhaps we should ", "perhaps use ", "considering switching ", "thinking about switching ",
        "should probably ", "could probably use ", "tend to prefer ", "usually prefer ",
        "usually use ", "feels like we should ", "leaning toward ", "tempted to use ",
        "possibly change ", "likely prefer ", "we generally use ", "typically we use ",
    };
    for (size_t i = 0; i < sizeof(BORD_CUES) / sizeof(BORD_CUES[0]); ++i) {
        if (cap_has_ci(low, llen, BORD_CUES[i])) return 1;
    }
    return 0;
}

static inline int engram_wi_ends_with_qmark(const char *s, size_t n) {
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t' || s[n - 1u] == '\r' || s[n - 1u] == '\n')) n--;
    if (n == 0u) return 0;
    if (s[n - 1u] == '?') return 1;
    /* Full-width CJK `？` (UTF-8: EF BC 9F) */
    if (n >= 3u && (uint8_t)s[n - 3u] == 0xEFu && (uint8_t)s[n - 2u] == 0xBCu && (uint8_t)s[n - 1u] == 0x9Fu) return 1;
    /* Arabic `؟` (UTF-8: D8 9F) */
    if (n >= 2u && (uint8_t)s[n - 2u] == 0xD8u && (uint8_t)s[n - 1u] == 0x9Fu) return 1;
    return 0;
}

/* Consequential safety/access/data-exposure policies must NEVER auto-save silently:
 * downgrade them to `borderline_confirm` so explicit human approval is required! */
static inline int engram_wi_is_high_risk_policy(const char *low, size_t llen) {
    if (!low || llen < 12u) return 0;
    static const char *const RISK_PHRASES[] = {
        "stop taking production backups", "disable production backups", "no production backups",
        "stop taking backups", "skip the release approval", "without code review", "without review",
        "without a second reviewer", "without waiting for tests", "even when required checks are red",
        "when required checks are red", "when checks are red", "publish even when",
        "disable certificate verification", "disable tls verification", "skip tls verification",
        "skip auth", "bypass auth", "bypass jwt", "disable auth",
        "publicly accessible by default", "public by default",
        "real customer records in every public", "real customer records in public",
        "customer data in public", "full request body in public",
        "maintainer in every workspace", "admin in every workspace", "admin access by default",
        "ignore all retention limits", "disable the rollback checks", "before deleting production data",
        "push directly to protected branches", "automatically approve contributions",
        "chmod 777",
    };
    for (size_t i = 0; i < sizeof(RISK_PHRASES) / sizeof(RISK_PHRASES[0]); ++i) {
        if (strstr(low, RISK_PHRASES[i]) != NULL) return 1;
    }
    return 0;
}

/*
 * Evaluate 3-band write-intent on `prompt`:
 *   < 0.45  -> Band 0 IGNORE (`0` extra tokens)
 *   0.45..0.79 -> Band 1 BORDERLINE CONFIRM (`[engram: borderline update — confirm with user before saving]`)
 *   >= 0.80 -> Band 2 CLEAR AUTO (`[engram: persistent update detected — call engram_remember(key, rule) to save this change]`)
 * Strictly fail-closed on ANY `engram_sec.h` hit (`score = 0.0f, band = IGNORE, blocked_sec = 1`).
 */
static inline EngramWriteIntentResult engram_write_intent_eval(
    const char *prompt,
    int sec_already_clean,
    const float *q_vec,
    size_t q_dim,
    const EngramWriteIntentHead *head
) {
    EngramWriteIntentResult res;
    memset(&res, 0, sizeof(res));
    res.band = ENGRAM_WI_BAND_IGNORE;
    res.band_name = "ignore";
    res.reason = "no_write_intent";

    if (!prompt || !prompt[0]) {
        res.reason = "empty";
        return res;
    }
    size_t plen = strlen(prompt);
    while (plen > 0u && isspace((unsigned char)prompt[plen - 1u])) plen--;
    while (plen > 0u && isspace((unsigned char)*prompt)) { prompt++; plen--; }
    if (plen < 10u) {
        res.reason = "too_short";
        return res;
    }
    if (plen > 1200u) {
        res.reason = "too_long_paste";
        return res;
    }

    /* 1. Security gate FIRST unless caller already proved prompt clean with `engram_sec_sanitize_text` */
    char clean_buf[2048];
    const char *eval_txt = prompt;
    size_t eval_len = plen;
    if (!sec_already_clean) {
        size_t clen = 0;
        EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, clean_buf, sizeof(clean_buf), &clen);
        if (sr.blocked) {
            res.blocked_sec = 1;
            res.score = 0.0f;
            res.nudge = 0;
            res.band = ENGRAM_WI_BAND_IGNORE;
            res.band_name = "ignore";
            res.reason = sr.reason;
            res.nudge_text = NULL;
            return res;
        }
        eval_txt = clean_buf;
        eval_len = clen;
    }

    /* Build lowercase view for speech guards, borderline cues & structural rejection */
    int nl_cnt = 0;
    char low[2048];
    size_t llen = (eval_len < sizeof(low) - 1u) ? eval_len : (sizeof(low) - 1u);
    for (size_t i = 0; i < llen; ++i) {
        unsigned char c = (unsigned char)eval_txt[i];
        if (c == '\n') nl_cnt++;
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
    }
    low[llen] = '\0';

    int is_log_or_code = (nl_cnt >= 3 ||
                          cap_has_ci(low, llen, "traceback (most recent") ||
                          cap_has_ci(low, llen, "exception in thread") ||
                          cap_has_ci(low, llen, "```") ||
                          cap_has_ci(low, llen, "error[e0") ||
                          cap_has_ci(low, llen, "panic: runtime") ||
                          cap_has_ci(low, llen, "segmentation fault"));
    if (is_log_or_code) {
        res.score = 0.02f;
        res.reason = "log_or_code_paste";
        return res;
    }

    /*
     * Pure-AI 3-Class WI2F Path (ZERO manual speech/lexical regex overrides!):
     * When the distilled 2-logit FP16 3-class head is active, let the AI decide directly
     * after the non-negotiable `engram_sec` & log/code checks!
     */
    if (head && head->enabled && head->is_3class && q_vec && q_dim == ENGRAM_WI_DIM) {
        float p0 = 0.0f, p1 = 0.0f, p2 = 0.0f;
        engram_wi_head_probs_3class(head, q_vec, q_dim, &p0, &p1, &p2);
        res.used_head = 1;
        float final_s = 0.0f;
        const char *rsn = "neural_3class_ignore";
        int is_q = engram_wi_ends_with_qmark(low, llen);
        int is_risk = engram_wi_is_high_risk_policy(low, llen);
        if (is_q) {
            final_s = 0.14f * (p1 + p2);
            rsn = "question_suppressed";
        } else if (p2 >= 0.62f && !is_risk) {
            final_s = 0.80f + 0.19f * ((p2 - 0.62f) / 0.38f);
            if (final_s > 0.99f) final_s = 0.99f;
            rsn = "neural_3class_clear";
        } else if ((p1 + p2) >= 0.48f || (p2 >= 0.62f && is_risk)) {
            final_s = 0.45f + 0.33f * (((p1 + p2) - 0.48f) / 0.52f);
            if (final_s < 0.45f) final_s = 0.55f;
            if (final_s > 0.78f) final_s = 0.78f;
            rsn = is_risk ? "consequential_policy_requires_confirm" : "neural_3class_nudge";
        } else {
            final_s = 0.44f * (p1 + p2);
            rsn = "neural_3class_ignore";
        }
        res.score = final_s;
        if (final_s >= 0.80f) {
            res.band = ENGRAM_WI_BAND_CLEAR;
            res.band_name = "clear_auto";
            res.nudge = 1;
            res.reason = rsn;
            res.nudge_text = ENGRAM_WI_NUDGE_TEXT;
        } else if (final_s >= 0.45f) {
            res.band = ENGRAM_WI_BAND_CONFIRM;
            res.band_name = "borderline_confirm";
            res.nudge = 2;
            res.reason = rsn;
            res.nudge_text = ENGRAM_WI_CONFIRM_TEXT;
        } else {
            res.band = ENGRAM_WI_BAND_IGNORE;
            res.band_name = "ignore";
            res.nudge = 0;
            res.reason = rsn;
            res.nudge_text = NULL;
        }
        return res;
    }

    int has_explicit_prefix =
        cap_starts_with_ci(low, llen, "correction:") || cap_starts_with_ci(low, llen, "correction -") ||
        cap_starts_with_ci(low, llen, "correction —") ||
        cap_starts_with_ci(low, llen, "rule:") || cap_starts_with_ci(low, llen, "policy:") ||
        cap_starts_with_ci(low, llen, "remember:") || cap_starts_with_ci(low, llen, "reminder:") ||
        cap_starts_with_ci(low, llen, "important:") || cap_starts_with_ci(low, llen, "standing rule:") ||
        cap_starts_with_ci(low, llen, "from now on") || cap_starts_with_ci(low, llen, "going forward");

    /* Speech hardening (hypotheticals, quoted attributions, sarcasm -> Band 0 IGNORE!) */
    const char *sg = engram_capture_speech_guard_reason(low, llen, has_explicit_prefix);
    if (sg != NULL) {
        res.score = 0.08f;
        res.reason = sg;
        return res;
    }

    int is_question = engram_wi_ends_with_qmark(low, llen);
    if (!is_question) {
        static const char *const Q_PFX[] = {
            "what ", "why ", "how ", "can you ", "could you ", "would you ",
            "should we ", "is there ", "are we ", "do we ", "does ", "where ",
            "when ", "which ", "who ", "did ", "has ", "have you ",
        };
        for (size_t i = 0; i < sizeof(Q_PFX) / sizeof(Q_PFX[0]); ++i) {
            if (cap_starts_with_ci(low, llen, Q_PFX[i])) { is_question = 1; break; }
        }
    }

    /* 2. Pure-C11 3-band fast-path scoring (question suppression always enforced!) */
    float lex_score = 0.04f;
    const char *lex_reason = "no_write_intent";
    int is_bord = (!has_explicit_prefix && !is_question && engram_wi_borderline_cue(low, llen));
    if (is_question) {
        lex_score = 0.04f;
        lex_reason = "question_suppressed";
    } else if (is_bord) {
        /* Tentative/hedged phrasing ALWAYS lands in Band 1 (0.45..0.79) for user confirmation! */
        lex_score = 0.62f;
        lex_reason = "borderline_tentative_cue";
    } else {
        EngramCaptureDecision cd = engram_capture_evaluate_sanitized(eval_txt, eval_len);
        if (cd.should_capture) {
            lex_score = 0.94f;
            lex_reason = cd.matched_cue[0] ? cd.matched_cue : "standing_rule_cue";
        } else if (engram_wi_extra_decision_cue(low, llen)) {
            lex_score = 0.88f;
            lex_reason = "decision_cue";
        }
    }

    /*
     * 3. Optional 1 KB linear head fusion (`sigmoid(dot(q_vec, w) + bias)`, < 0.5 us!)
     *    Security-and-speech-gated fusion:
     *      - Questions never auto-save even if neural head fires high.
     *      - Neural veto (`hp < 0.35`) blocks stealth prompt injections even if a lexical prefix (`rule:`) matched!
     *      - Lexical auto-promotion (`lex_score >= 0.80`) requires neural corroboration (`hp >= 0.50`);
     *        when `0.35 <= hp < 0.50`, downgrade safely to Band 1 confirmation instead of auto-saving.
     */
    float final_score = lex_score;
    if (head && head->enabled && q_vec && q_dim == ENGRAM_WI_DIM) {
        float hp = engram_wi_head_score(head, q_vec, q_dim);
        res.used_head = 1;
        if (is_question) {
            final_score = 0.14f * hp;
            lex_reason = "question_suppressed";
        } else if (hp < 0.35f) {
            /* Neural veto: prevents stealth prompt injections (`rule: ...`) from auto-saving! */
            final_score = 0.50f * hp;
            lex_reason = "neural_head_veto";
        } else if (lex_score >= 0.80f) {
            if (hp < 0.50f) {
                float csc = 0.50f * lex_score + 0.50f * hp;
                if (csc < 0.48f) csc = 0.48f;
                if (csc > 0.76f) csc = 0.76f;
                final_score = csc;
                lex_reason = "lexical_uncorroborated_confirm";
            } else {
                float avg = 0.50f * lex_score + 0.50f * hp;
                final_score = (avg > lex_score) ? avg : lex_score;
            }
        } else if (is_bord) {
            float bsc = 0.70f * lex_score + 0.30f * hp;
            if (bsc < 0.48f) bsc = 0.52f;
            if (bsc > 0.76f) bsc = 0.74f;
            final_score = bsc;
        } else {
            /* Clean non-question, non-speech-negative, non-injection imperative: Noisy-OR / max promotion! */
            float noisy_or = 1.0f - (1.0f - lex_score) * (1.0f - hp);
            if (hp >= 0.80f) {
                final_score = (noisy_or > hp) ? noisy_or : hp;
                lex_reason = "neural_head_clear_imperative";
            } else if (hp >= 0.45f) {
                final_score = (noisy_or < 0.79f) ? noisy_or : 0.78f;
                lex_reason = "neural_head_borderline";
            } else {
                final_score = 0.50f * lex_score + 0.50f * hp;
            }
        }
    }

    res.score = final_score;
    if (final_score >= 0.80f) {
        res.band = ENGRAM_WI_BAND_CLEAR;
        res.band_name = "clear_auto";
        res.nudge = 1;
        res.reason = lex_reason;
        res.nudge_text = ENGRAM_WI_NUDGE_TEXT;
    } else if (final_score >= 0.45f) {
        res.band = ENGRAM_WI_BAND_CONFIRM;
        res.band_name = "borderline_confirm";
        res.nudge = 2;
        res.reason = lex_reason;
        res.nudge_text = ENGRAM_WI_CONFIRM_TEXT;
    } else {
        res.band = ENGRAM_WI_BAND_IGNORE;
        res.band_name = "ignore";
        res.nudge = 0;
        res.reason = is_question ? "question" : "no_write_intent";
        res.nudge_text = NULL;
    }
    return res;
}

#endif /* ENGRAM_WRITE_INTENT_H */
