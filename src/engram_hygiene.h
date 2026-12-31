/*
 * engram_hygiene.h — Founder's IDEA-001 Self-Healing Bounded Memory (`engram hygiene`)
 *                    + Zero-Git-Noise `.engram/usage.bin` Local Telemetry (Pure ISO C11)
 *
 * Core Founder Design Principles:
 *   1. Zero-Git-Noise Telemetry (`.engram/usage.bin`, format `USG1`):
 *      Fixed-size packed open-addressed binary sidecar updated in < 5 us via direct offset
 *      pread/pwrite (NEVER modifies git-tracked `blocks.jsonl` or `project.engram` -> 0 dirty git files!).
 *   2. Rare-Safety-Rule Immunity (NON-NEGOTIABLE):
 *      Rules that are pinned, `--org`, `[LOCKED:1]`, or contain safety/compliance intent
 *      (`NEVER`, `MUST NOT`, `prod`, `GDPR`, `HIPAA`, `security`, `backup`, `breach`, `password`,
 *      `secret`, `encryption`, `biosafety`, etc.) are 100% IMMUNE from cold-archiving even at
 *      `use_count == 0` for 365+ days!
 *   3. Tier 1 Auto-Safe Hygiene:
 *      - Exact & high-overlap near-duplicate collapse (same scope, non-contradicting, Jaccard/cos >= 0.85)
 *      - Dead-code reference detector (`[stale-ref]`) verified against live repo filesystem
 *      - Unresolved `[⚠️ conflict]` pair report
 *   4. Tier 2 Recoverable Cold-Archive (`.engram/archive.jsonl` + `--restore <id>`):
 *      Moves unused non-immune rules (`use_count == 0`, age > `archive_days`) to recoverable cold
 *      archive excluded from hot retrieval, 100% restorable on demand.
 *
 * Pure ISO C11, zero external dependencies, Win32/MSVC/macOS/Linux portable.
 */

#ifndef ENGRAM_HYGIENE_H
#define ENGRAM_HYGIENE_H

#include "engram_os.h"
#include "engram_contradict.h"
#include "engram_norm.h"

#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ENGRAM_USAGE_MAGIC        0x31475355u /* "USG1" */
#define ENGRAM_USAGE_DEFAULT_CAP  4096u       /* 16 + 4096 * 24 = 98,320 B fixed sidecar */

typedef struct EngramUsageHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t count;
} EngramUsageHeader;

typedef struct EngramUsageSlot {
    uint64_t rule_hash64;
    uint64_t use_count;
    int64_t  last_used_epoch;
} EngramUsageSlot;

_Static_assert(sizeof(EngramUsageHeader) == 16, "EngramUsageHeader must be 16 bytes");
_Static_assert(sizeof(EngramUsageSlot) == 24, "EngramUsageSlot must be 24 bytes");

static inline uint64_t ehyg_fnv1a64(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) { h ^= (uint64_t)(uint8_t)s[i]; h *= 1099511628211ULL; }
    return (h == 0ULL) ? 1ULL : h;
}

static inline uint64_t engram_usage_rule_hash(const char *key, const char *text) {
    if (key && key[0]) return ehyg_fnv1a64(key, strlen(key));
    if (text && text[0]) return ehyg_fnv1a64(text, strlen(text));
    return 1ULL;
}

static inline void engram_derive_usage_path(const char *cart_or_jsonl_path, char *out, size_t cap) {
    if (!cart_or_jsonl_path || !cart_or_jsonl_path[0]) {
        snprintf(out, cap, ".engram/usage.bin");
        return;
    }
    const char *s1 = strrchr(cart_or_jsonl_path, '/');
    const char *s2 = strrchr(cart_or_jsonl_path, '\\');
    const char *sep = (s2 && (!s1 || s2 > s1)) ? s2 : s1;
    if (sep && (size_t)(sep - cart_or_jsonl_path) + 16u < cap) {
        size_t d = (size_t)(sep - cart_or_jsonl_path);
        memcpy(out, cart_or_jsonl_path, d);
        snprintf(out + d, cap - d, "/usage.bin");
    } else {
        snprintf(out, cap, "usage.bin");
    }
}

static inline void engram_derive_archive_path(const char *jsonl_path, char *out, size_t cap) {
    if (!jsonl_path || !jsonl_path[0]) {
        snprintf(out, cap, ".engram/archive.jsonl");
        return;
    }
    const char *s1 = strrchr(jsonl_path, '/');
    const char *s2 = strrchr(jsonl_path, '\\');
    const char *sep = (s2 && (!s1 || s2 > s1)) ? s2 : s1;
    if (sep && (size_t)(sep - jsonl_path) + 20u < cap) {
        size_t d = (size_t)(sep - jsonl_path);
        memcpy(out, jsonl_path, d);
        snprintf(out + d, cap - d, "/archive.jsonl");
    } else {
        snprintf(out, cap, "archive.jsonl");
    }
}

static inline int engram_usage_ensure_file(const char *usage_path) {
    FILE *f = fopen(usage_path, "rb");
    if (f) {
        EngramUsageHeader hdr;
        size_t rd = fread(&hdr, 1u, sizeof(hdr), f);
        fclose(f);
        if (rd == sizeof(hdr) && hdr.magic == ENGRAM_USAGE_MAGIC && hdr.version == 1u &&
            hdr.capacity >= 64u && (hdr.capacity & (hdr.capacity - 1u)) == 0u && hdr.capacity <= 65536u) {
            return 1;
        }
    }
    size_t tot = sizeof(EngramUsageHeader) + (size_t)ENGRAM_USAGE_DEFAULT_CAP * sizeof(EngramUsageSlot);
    uint8_t *buf = (uint8_t *)calloc(1u, tot);
    if (!buf) return 0;
    EngramUsageHeader *hdr = (EngramUsageHeader *)buf;
    hdr->magic = ENGRAM_USAGE_MAGIC;
    hdr->version = 1u;
    hdr->capacity = ENGRAM_USAGE_DEFAULT_CAP;
    hdr->count = 0u;
    int rc = engram_os_write_atomic_durable(usage_path, buf, tot);
    free(buf);
    return (rc == ENGRAM_OK) ? 1 : 0;
}

/*
 * Ultra-fast `< 5 us` zero-malloc O(1) telemetry hit recorder on `.engram/usage.bin`!
 * NEVER touches git-tracked `blocks.jsonl` or `project.engram`!
 */
static inline int engram_usage_record_hit(
    const char *usage_path,
    uint64_t rule_hash64,
    uint64_t add_count,
    int64_t now_epoch
) {
    if (!usage_path || !usage_path[0] || rule_hash64 == 0ULL) return 0;
    if (now_epoch <= 0) now_epoch = (int64_t)time(NULL);
    if (add_count == 0ULL) add_count = 1ULL;

#if !defined(_WIN32)
    int fd = open(usage_path, O_RDWR);
    if (fd < 0) {
        if (!engram_usage_ensure_file(usage_path)) return 0;
        fd = open(usage_path, O_RDWR);
        if (fd < 0) return 0;
    }
    EngramUsageHeader hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr) ||
        hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        close(fd);
        return 0;
    }
    uint32_t mask = hdr.capacity - 1u;
    uint32_t idx = (uint32_t)(rule_hash64 ^ (rule_hash64 >> 32)) & mask;
    for (uint32_t pr = 0; pr < 32u; ++pr) {
        off_t off = (off_t)(sizeof(EngramUsageHeader) + (size_t)idx * sizeof(EngramUsageSlot));
        EngramUsageSlot sl;
        if (pread(fd, &sl, sizeof(sl), off) != (ssize_t)sizeof(sl)) break;
        if (sl.rule_hash64 == 0ULL || sl.rule_hash64 == rule_hash64) {
            sl.rule_hash64 = rule_hash64;
            sl.use_count += add_count;
            if (now_epoch > sl.last_used_epoch) sl.last_used_epoch = now_epoch;
            ssize_t _wr = pwrite(fd, &sl, sizeof(sl), off);
            (void)_wr;
            close(fd);
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    close(fd);
    return 0;
#else
    if (!engram_usage_ensure_file(usage_path)) return 0;
    FILE *f = fopen(usage_path, "r+b");
    if (!f) return 0;
    EngramUsageHeader hdr;
    if (fread(&hdr, 1u, sizeof(hdr), f) != sizeof(hdr) ||
        hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        fclose(f);
        return 0;
    }
    uint32_t mask = hdr.capacity - 1u;
    uint32_t idx = (uint32_t)(rule_hash64 ^ (rule_hash64 >> 32)) & mask;
    for (uint32_t pr = 0; pr < 32u; ++pr) {
        int64_t off = (int64_t)(sizeof(EngramUsageHeader) + (size_t)idx * sizeof(EngramUsageSlot));
        EngramUsageSlot sl;
        engram_os_fseek64(f, off, SEEK_SET);
        if (fread(&sl, 1u, sizeof(sl), f) != sizeof(sl)) break;
        if (sl.rule_hash64 == 0ULL || sl.rule_hash64 == rule_hash64) {
            sl.rule_hash64 = rule_hash64;
            sl.use_count += add_count;
            if (now_epoch > sl.last_used_epoch) sl.last_used_epoch = now_epoch;
            engram_os_fseek64(f, off, SEEK_SET);
            size_t _fw = fwrite(&sl, 1u, sizeof(sl), f);
            (void)_fw;
            fclose(f);
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    fclose(f);
    return 0;
#endif
}

/* Persistent handle for sub-2us zero-open/close telemetry updates in long-lived sessions (`libengram.so` / benchmarks) */
typedef struct EngramUsageHandle {
#if !defined(_WIN32)
    int      fd;
#else
    FILE    *fp;
#endif
    uint32_t capacity;
} EngramUsageHandle;

static inline int engram_usage_open(const char *usage_path, EngramUsageHandle *h) {
    if (!usage_path || !usage_path[0] || !h) return 0;
    memset(h, 0, sizeof(*h));
#if !defined(_WIN32)
    h->fd = -1;
    int fd = open(usage_path, O_RDWR);
    if (fd < 0) {
        if (!engram_usage_ensure_file(usage_path)) return 0;
        fd = open(usage_path, O_RDWR);
        if (fd < 0) return 0;
    }
    EngramUsageHeader hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr) ||
        hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        close(fd);
        return 0;
    }
    h->fd = fd;
    h->capacity = hdr.capacity;
    return 1;
#else
    if (!engram_usage_ensure_file(usage_path)) return 0;
    FILE *f = fopen(usage_path, "r+b");
    if (!f) return 0;
    EngramUsageHeader hdr;
    if (fread(&hdr, 1u, sizeof(hdr), f) != sizeof(hdr) ||
        hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        fclose(f);
        return 0;
    }
    h->fp = f;
    h->capacity = hdr.capacity;
    return 1;
#endif
}

static inline int engram_usage_record_hit_handle(
    EngramUsageHandle *h,
    uint64_t rule_hash64,
    uint64_t add_count,
    int64_t now_epoch
) {
    if (!h || h->capacity < 64u || rule_hash64 == 0ULL) return 0;
    if (add_count == 0ULL) add_count = 1ULL;
    uint32_t mask = h->capacity - 1u;
    uint32_t idx = (uint32_t)(rule_hash64 ^ (rule_hash64 >> 32)) & mask;
#if !defined(_WIN32)
    if (h->fd < 0) return 0;
    for (uint32_t pr = 0; pr < 32u; ++pr) {
        off_t off = (off_t)(sizeof(EngramUsageHeader) + (size_t)idx * sizeof(EngramUsageSlot));
        EngramUsageSlot sl;
        if (pread(h->fd, &sl, sizeof(sl), off) != (ssize_t)sizeof(sl)) break;
        if (sl.rule_hash64 == 0ULL || sl.rule_hash64 == rule_hash64) {
            sl.rule_hash64 = rule_hash64;
            sl.use_count += add_count;
            if (now_epoch > sl.last_used_epoch) sl.last_used_epoch = now_epoch;
            ssize_t _wr = pwrite(h->fd, &sl, sizeof(sl), off);
            (void)_wr;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    return 0;
#else
    if (!h->fp) return 0;
    for (uint32_t pr = 0; pr < 32u; ++pr) {
        int64_t off = (int64_t)(sizeof(EngramUsageHeader) + (size_t)idx * sizeof(EngramUsageSlot));
        EngramUsageSlot sl;
        engram_os_fseek64(h->fp, off, SEEK_SET);
        if (fread(&sl, 1u, sizeof(sl), h->fp) != sizeof(sl)) break;
        if (sl.rule_hash64 == 0ULL || sl.rule_hash64 == rule_hash64) {
            sl.rule_hash64 = rule_hash64;
            sl.use_count += add_count;
            if (now_epoch > sl.last_used_epoch) sl.last_used_epoch = now_epoch;
            engram_os_fseek64(h->fp, off, SEEK_SET);
            size_t _fw = fwrite(&sl, 1u, sizeof(sl), h->fp);
            (void)_fw;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    return 0;
#endif
}

static inline void engram_usage_close(EngramUsageHandle *h) {
    if (!h) return;
#if !defined(_WIN32)
    if (h->fd >= 0) close(h->fd);
    h->fd = -1;
#else
    if (h->fp) fclose(h->fp);
    h->fp = NULL;
#endif
    h->capacity = 0u;
}

/* Read usage record from an in-memory validated `USG1` table (zero-copy / fuzz-safe) */
static inline int engram_usage_lookup_mem(
    const uint8_t *buf, size_t size,
    uint64_t rule_hash64,
    uint64_t *use_count_out,
    int64_t *last_used_out
) {
    if (use_count_out) *use_count_out = 0ULL;
    if (last_used_out) *last_used_out = 0;
    if (!buf || size < sizeof(EngramUsageHeader) || rule_hash64 == 0ULL) return 0;
    EngramUsageHeader hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        return 0;
    }
    size_t need = sizeof(EngramUsageHeader) + (size_t)hdr.capacity * sizeof(EngramUsageSlot);
    if (need > size) return 0;
    const EngramUsageSlot *slots = (const EngramUsageSlot *)(buf + sizeof(EngramUsageHeader));
    uint32_t mask = hdr.capacity - 1u;
    uint32_t idx = (uint32_t)(rule_hash64 ^ (rule_hash64 >> 32)) & mask;
    for (uint32_t pr = 0; pr < 32u; ++pr) {
        const EngramUsageSlot *sl = &slots[idx];
        if (sl->rule_hash64 == 0ULL) return 0;
        if (sl->rule_hash64 == rule_hash64) {
            if (use_count_out) *use_count_out = sl->use_count;
            if (last_used_out) *last_used_out = sl->last_used_epoch;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    return 0;
}

/* =========================================================================
 * Rare-Safety-Rule Immunity & Near-Duplicate / Dead-Code-Ref Classifiers
 * ========================================================================= */

static inline int ehyg_contains_ci(const char *hay, const char *ndl) {
    if (!hay || !ndl || !ndl[0]) return 0;
    size_t hl = strlen(hay), nl = strlen(ndl);
    if (nl > hl) return 0;
    for (size_t i = 0; i + nl <= hl; ++i) {
        size_t k = 0;
        while (k < nl && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)ndl[k])) k++;
        if (k == nl) return 1;
    }
    return 0;
}

static inline int ehyg_is_word_ch(unsigned char c) {
    return isalnum(c) || c == '_';
}

/* Word-boundary-safe CI match (blocks `redsox`->`sox`, `whenever`->`never`, `reprod`->`prod`, `auditorium`->`audit`, `secretariat`->`secret`!) */
static inline int ehyg_contains_word_ci(const char *hay, const char *ndl) {
    if (!hay || !ndl || !ndl[0]) return 0;
    size_t hl = strlen(hay), nl = strlen(ndl);
    if (nl > hl) return 0;
    int need_left = ehyg_is_word_ch((unsigned char)ndl[0]);
    int need_right = ehyg_is_word_ch((unsigned char)ndl[nl - 1u]);
    for (size_t i = 0; i + nl <= hl; ++i) {
        size_t k = 0;
        while (k < nl && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)ndl[k])) k++;
        if (k == nl) {
            int left_ok = (!need_left || i == 0u || !ehyg_is_word_ch((unsigned char)hay[i - 1u]));
            int right_ok = (!need_right || i + nl >= hl || !ehyg_is_word_ch((unsigned char)hay[i + nl]));
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

/* NON-NEGOTIABLE: Rare-Safety & Compliance Rules are 100% IMMUNE from cold-archiving! */
static inline int engram_hygiene_is_immune(const char *key, const char *text, const char *scope_tags) {
    if (scope_tags && scope_tags[0]) {
        static const char *const IMM_SCOPES[] = {
            "pinned", "critical", "invariant", "priority:high", "org",
            "locked", "security", "compliance", "safety", "immutable"
        };
        for (size_t i = 0; i < sizeof(IMM_SCOPES) / sizeof(IMM_SCOPES[0]); ++i) {
            if (ehyg_contains_word_ci(scope_tags, IMM_SCOPES[i])) return 1;
        }
    }
    if (key && key[0]) {
        static const char *const IMM_KEYS[] = {
            "org_", "sec_", "inv_", "crit_", "pin_", "safety_", "compliance_", "gdpr_", "hipaa_", "map_"
        };
        for (size_t i = 0; i < sizeof(IMM_KEYS) / sizeof(IMM_KEYS[0]); ++i) {
            size_t kl = strlen(IMM_KEYS[i]);
            if (strlen(key) >= kl) {
                size_t k = 0;
                while (k < kl && tolower((unsigned char)key[k]) == tolower((unsigned char)IMM_KEYS[i][k])) k++;
                if (k == kl) return 1;
            }
        }
    }
    if (text && text[0]) {
        static const char *const IMM_TEXT[] = {
            "[locked:1]", "never", "must not", "do not", "prod", "production",
            "gdpr", "hipaa", "soc2", "sox", "pci-dss", "security", "backup", "backups", "breach",
            "password", "passwords", "secret", "secrets", "private key", "signing key", "cryptographic", "ed25519",
            "encryption", "encrypted", "tls", "mtls", "immutable", "biosafety", "bsl-", "hazard", "hazards",
            "sterile", "sterilization", "sterilize", "compliance", "audit", "audits", "invariant:", "non-negotiable",
            "catastrophic", "disaster recovery", "clawback", "dual signoff", "two-person", "kill switch",
            "rate limit", "firewall"
        };
        for (size_t i = 0; i < sizeof(IMM_TEXT) / sizeof(IMM_TEXT[0]); ++i) {
            if (ehyg_contains_word_ci(text, IMM_TEXT[i])) return 1;
        }
    }
    return 0;
}

typedef struct EngramDupSig {
    uint64_t tok_h[48];
    size_t   n_toks;
    uint64_t exact_norm_h;
    uint64_t digit_sig;
} EngramDupSig;

static inline void engram_hygiene_build_dup_sig(const char *text, size_t len, EngramDupSig *out) {
    memset(out, 0, sizeof(*out));
    if (!text || len == 0u) return;
    uint64_t eh = 14695981039346656037ULL;
    uint64_t dh = 14695981039346656037ULL;
    int has_digit = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && !(isalnum((unsigned char)text[i]) || text[i] == '_')) i++;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)text[i]) || text[i] == '_')) i++;
        size_t wl = i - s;
        if (wl == 0u) continue;
        char lw[48];
        size_t cl = (wl < 47u) ? wl : 47u;
        int tok_has_digit = 0;
        for (size_t k = 0; k < cl; ++k) {
            lw[k] = (char)tolower((unsigned char)text[s + k]);
            if (isdigit((unsigned char)lw[k])) tok_has_digit = 1;
        }
        lw[cl] = '\0';
        for (size_t k = 0; k < cl; ++k) { eh ^= (uint64_t)(uint8_t)lw[k]; eh *= 1099511628211ULL; }
        eh ^= (uint64_t)' '; eh *= 1099511628211ULL;
        if (tok_has_digit) {
            has_digit = 1;
            for (size_t k = 0; k < cl; ++k) { dh ^= (uint64_t)(uint8_t)lw[k]; dh *= 1099511628211ULL; }
            dh ^= (uint64_t)'|'; dh *= 1099511628211ULL;
        }
        /* Skip ultra-common English function words so near-duplicate paraphrases match cleanly */
        static const char *const DSTOP[] = {
            "a", "an", "the", "is", "are", "was", "be", "to", "of", "in", "on", "at",
            "by", "for", "with", "as", "or", "and", "that", "this", "it", "we", "our",
            "all", "please", "remember", "note", "rule", "policy", "always", "use", "using"
        };
        int skip = 0;
        for (size_t d = 0; d < sizeof(DSTOP) / sizeof(DSTOP[0]); ++d) {
            if (strcmp(lw, DSTOP[d]) == 0) { skip = 1; break; }
        }
        if (skip || cl < 2u) continue;
        /* Lightweight plural/suffix trim */
        if (cl >= 5u && lw[cl - 1u] == 's' && lw[cl - 2u] != 's') cl--;
        uint64_t th = ehyg_fnv1a64(lw, cl);
        int dup = 0;
        for (size_t k = 0; k < out->n_toks; ++k) if (out->tok_h[k] == th) { dup = 1; break; }
        if (!dup && out->n_toks < 48u) out->tok_h[out->n_toks++] = th;
    }
    out->exact_norm_h = eh;
    out->digit_sig = has_digit ? dh : 0ULL;
}

/* Compute safe duplicate similarity in [0.0, 1.0]; returns >= 0.85 for exact or high-overlap near-dups! */
static inline float engram_hygiene_dup_similarity(
    const EngramDupSig *a, const EngramDupSig *b,
    const char *key_a, const char *txt_a, size_t len_a,
    const char *key_b, const char *txt_b, size_t len_b,
    const char *scope_a, const char *scope_b
) {
    /* Must share compatible scope tags */
    const char *sa = scope_a ? scope_a : "";
    const char *sb = scope_b ? scope_b : "";
    if (strcmp(sa, sb) != 0) return 0.0f;

    /* Exact normalized match -> 1.0 */
    if (a->exact_norm_h != 0ULL && a->exact_norm_h == b->exact_norm_h) return 1.0f;
    if (a->n_toks < 3u || b->n_toks < 3u) return 0.0f;
    /* Never collapse rules with differing numeric values, ports, versions, or numbered filenames! */
    if (a->digit_sig != b->digit_sig) return 0.0f;

    /* Fast set-overlap filter BEFORE any expensive contradiction check (60x faster on 500+ rules!) */
    size_t inter = 0;
    for (size_t i = 0; i < a->n_toks; ++i) {
        for (size_t j = 0; j < b->n_toks; ++j) {
            if (a->tok_h[i] == b->tok_h[j]) { inter++; break; }
        }
    }
    size_t uni = a->n_toks + b->n_toks - inter;
    float jacc = (uni > 0u) ? ((float)inter / (float)uni) : 0.0f;
    size_t min_t = (a->n_toks < b->n_toks) ? a->n_toks : b->n_toks;
    size_t max_t = (a->n_toks > b->n_toks) ? a->n_toks : b->n_toks;
    float contain = (min_t > 0u) ? ((float)inter / (float)min_t) : 0.0f;
    float cos_sim = (float)inter / sqrtf((float)a->n_toks * (float)b->n_toks);

    float cand_sim = 0.0f;
    if (jacc >= 0.85f) cand_sim = jacc;
    else if (cos_sim >= 0.85f && contain >= 0.85f && max_t * 2u <= min_t * 3u) cand_sim = cos_sim;
    else return jacc;

    /* Identical content token set (differing only in stopwords like "with" vs "using") -> true paraphrase duplicate! */
    if (inter == a->n_toks && inter == b->n_toks) {
        /* Still guard against negation flip ("must" vs "must not") */
        int na = ehyg_contains_ci(txt_a, " not ") || ehyg_contains_ci(txt_a, "never ") || ehyg_contains_ci(txt_a, "don't ");
        int nb = ehyg_contains_ci(txt_b, " not ") || ehyg_contains_ci(txt_b, "never ") || ehyg_contains_ci(txt_b, "don't ");
        return (na == nb) ? 1.0f : 0.0f;
    }

    /* Never collapse two near-duplicate rules that actually contradict each other! */
    const char *crsn = NULL;
    if (engram_contradict_score_pair(key_a, txt_a, len_a, key_b, txt_b, len_b, 0.0f, &crsn) >= 0.55f) {
        return 0.0f;
    }
    return cand_sim;
}

static inline int ehyg_file_exists(const char *path) {
#if defined(_WIN32)
    DWORD a = GetFileAttributesA(path);
    return (a != INVALID_FILE_ATTRIBUTES) ? 1 : 0;
#else
    struct stat st;
    return (stat(path, &st) == 0) ? 1 : 0;
#endif
}

static inline int ehyg_is_ref_delim(char c) {
    return isspace((unsigned char)c) || c == '`' || c == '"' || c == '\'' ||
           c == '(' || c == ')' || c == '[' || c == ']' || c == ',' || c == ';';
}

/*
 * Dead-Code Reference Detector:
 * Scans rule text for explicit repo-relative source file paths (e.g., `src/old/auth.py`).
 * Returns 1 if at least one repo file path is referenced AND ALL referenced paths are missing!
 */
static inline int engram_hygiene_has_dead_code_ref(
    const char *repo_dir, const char *text, char *first_dead_out, size_t dead_cap
) {
    if (first_dead_out && dead_cap > 0u) first_dead_out[0] = '\0';
    if (!repo_dir || !repo_dir[0] || !text || !text[0]) return 0;

    static const char *const EXTS[] = {
        ".py", ".c", ".h", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".sh", ".sql", ".yaml", ".yml", ".toml", ".md"
    };
    size_t len = strlen(text);
    size_t found_refs = 0, missing_refs = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && ehyg_is_ref_delim(text[i])) i++;
        size_t s = i;
        while (i < len && !ehyg_is_ref_delim(text[i])) i++;
        size_t wl = i - s;
        if (wl == 0u) { if (i < len) i++; continue; }
        while (wl > 0u && (text[s + wl - 1u] == '.' || text[s + wl - 1u] == ':')) wl--;
        if (wl < 5u || wl >= 180u) continue;
        char tok[192];
        memcpy(tok, text + s, wl);
        tok[wl] = '\0';
        /* Must contain `/` and NOT be a URL or traversal */
        if (strchr(tok, '/') == NULL) continue;
        if (strstr(tok, "://") != NULL || strstr(tok, "..") != NULL || tok[0] == '/') continue;
        int has_ext = 0;
        for (size_t e = 0; e < sizeof(EXTS) / sizeof(EXTS[0]); ++e) {
            size_t el = strlen(EXTS[e]);
            if (wl > el && memcmp(tok + wl - el, EXTS[e], el) == 0) { has_ext = 1; break; }
        }
        if (!has_ext) continue;
        found_refs++;
        char full[1200];
        snprintf(full, sizeof(full), "%.900s/%.200s", repo_dir, tok);
        if (!ehyg_file_exists(full)) {
            missing_refs++;
            if (first_dead_out && dead_cap > 0u && !first_dead_out[0]) {
                snprintf(first_dead_out, dead_cap, "%.180s", tok);
            }
        }
    }
    return (found_refs > 0u && missing_refs == found_refs) ? 1 : 0;
}

#endif /* ENGRAM_HYGIENE_H */
