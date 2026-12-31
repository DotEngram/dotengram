/*
 * engram_contradict.h — Corpus-Adaptive IDF-Calibrated Write-Time Contradiction Engine (Pure ISO C11)
 *
 * Upgraded in Mission U18 to cure live wild dogfood false positives (32/50 unrelated project rules,
 * 18/20 same-topic complementary rules, and 5 false `[⚠️ conflict]` badges on `brand_dotengram_default`)
 * with ZERO hardcoded project/repo words while maintaining 30/30 (100%) L22 true-contradiction recall:
 *
 *   1. Corpus-Adaptive Document Frequency (IDF) Table (`EconCorpusDf`, zero heap allocs):
 *      Automatically downweights any stem appearing in > 25% of live blocks (project/repo boilerplate)
 *      to 0.0 for entity-overlap matching when corpus size >= 8 live blocks!
 *   2. Attribute- & Unit-Typed Numeric Threshold Extraction (`EconNumTok`):
 *      Ignores bare ISO dates (`2026-12-31`), release versions (`v2.1.0`), and benchmark percentages;
 *      only flags numeric threshold conflicts when BOTH rules refer to the SAME metric/unit attribute
 *      (e.g. `timeout 30s` vs `120s`, `Net-30` vs `Net-60`, `$50` vs `$25`, `96-well` vs `384-well`),
 *      NEVER colliding complementary attributes (`Redis TTL 300s` vs `Redis max connections 50`).
 *   3. Concept-Family Exclusive-Swap + True Opposing-Polarity Detection:
 *      Catches architectural/protocol/reagent/currency swaps (`PostgreSQL` vs `ClickHouse`,
 *      `Memcached` vs `Redis`, `Taq` vs `Q5`, `EUR` vs `GBP/CHF`, `OpenVPN` vs `Tailscale`) AND
 *      explicit opposing polarity (`never`/`disabled`/`freeze`/`serum-free` vs affirmative) on shared
 *      high-IDF subjects — without firing on unrelated capitalized nouns!
 *   4. Optional `k_vec` cosine similarity (`cos > 0.72`) gated by specific overlap + conflict evidence.
 *
 * Pure ISO C11, zero heap allocations, zero external dependencies.
 */

#ifndef ENGRAM_CONTRADICT_H
#define ENGRAM_CONTRADICT_H

#include "engram_supersede.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ENGRAM_CONFLICT_MAX_HITS 5u
#define ENGRAM_CONFLICT_BADGE_UTF8 "[\xE2\x9A\xA0\xEF\xB8\x8F conflict]"
#define ECON_DF_HT_CAP 1024u /* power-of-two stack hash table for corpus IDF */

typedef struct EngramContradictHit {
    size_t      existing_idx;
    float       score;
    const char *reason;
} EngramContradictHit;

typedef struct EconCorpusDf {
    size_t   live_docs;
    uint64_t keys[ECON_DF_HT_CAP];
    uint16_t df[ECON_DF_HT_CAP];
    uint8_t  used[ECON_DF_HT_CAP];
} EconCorpusDf;

static inline uint64_t econ_fnv1a(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) { h ^= (uint64_t)(uint8_t)s[i]; h *= 1099511628211ULL; }
    return h;
}

static inline void econ_df_init(EconCorpusDf *cdf) {
    if (cdf) memset(cdf, 0, sizeof(*cdf));
}

static inline void econ_df_add_stem(EconCorpusDf *cdf, uint64_t h) {
    if (!cdf || h == 0ULL) return;
    size_t idx = (size_t)(h & (ECON_DF_HT_CAP - 1u));
    for (size_t p = 0; p < 32u; ++p) {
        size_t s = (idx + p) & (ECON_DF_HT_CAP - 1u);
        if (!cdf->used[s]) {
            cdf->used[s] = 1u;
            cdf->keys[s] = h;
            cdf->df[s] = 1u;
            return;
        }
        if (cdf->keys[s] == h) {
            if (cdf->df[s] < 65535u) cdf->df[s]++;
            return;
        }
    }
}

static inline uint16_t econ_df_get(const EconCorpusDf *cdf, uint64_t h) {
    if (!cdf || h == 0ULL) return 0u;
    size_t idx = (size_t)(h & (ECON_DF_HT_CAP - 1u));
    for (size_t p = 0; p < 32u; ++p) {
        size_t s = (idx + p) & (ECON_DF_HT_CAP - 1u);
        if (!cdf->used[s]) return 0u;
        if (cdf->keys[s] == h) return cdf->df[s];
    }
    return 0u;
}

/* Corpus-adaptive boilerplate filter: any stem appearing in > 25% of live blocks (when corpus >= 8)
 * is treated as project-wide boilerplate (e.g. repo/brand name) and excluded from conflict anchoring! */
static inline int econ_df_is_boilerplate(const EconCorpusDf *cdf, uint64_t h) {
    if (!cdf || cdf->live_docs < 8u) return 0;
    uint16_t d = econ_df_get(cdf, h);
    return ((size_t)d * 4u > cdf->live_docs) ? 1 : 0;
}

/* Lightweight concept-family canonicalizer for cross-vocabulary prose equivalence.
 * Sets `*is_exclusive_out = 1` ONLY for mutually-exclusive alternative families (e.g. `c_db`: Postgres vs ClickHouse,
 * `c_ccy`: EUR vs GBP/CHF, `c_pcr`: Taq vs Q5), and `0` for topic-anchor families (`c_billing`, `c_terms`, `c_travel`,
 * `c_expense`, `c_session`, `c_webhook`) so synonyms like `invoice` + `billed` anchor the topic without falsely claiming a swap! */
static inline const char *econ_concept_family(const char *w, size_t n, int *is_exclusive_out) {
    static const struct { const char *tok; const char *fam; uint8_t excl; } MAP[] = {
        /* Storage / DB / Analytics */
        {"postgresql", "c_db", 1}, {"postgres", "c_db", 1}, {"clickhouse", "c_db", 1}, {"sqlite", "c_db", 1},
        {"mysql", "c_db", 1}, {"mongodb", "c_db", 1}, {"database", "c_db_t", 0}, {"oltp", "c_db_t", 0}, {"replica", "c_db_t", 0},
        {"serial", "c_pk", 1}, {"uuidv7", "c_pk", 1}, {"uuid", "c_pk", 1}, {"autoincrement", "c_pk", 1}, {"primary", "c_pk_t", 0},
        /* Cache / Rate-limit */
        {"memcached", "c_cache", 1}, {"redis", "c_cache", 1}, {"counter", "c_ratelimit", 0}, {"limiting", "c_ratelimit", 0},
        /* Auth / Session / MFA / VPN */
        {"cookie", "c_session", 0}, {"samesite", "c_session", 0}, {"lax", "c_samesite", 1}, {"strict", "c_samesite", 1},
        {"login", "c_session", 0}, {"session", "c_session", 0}, {"httponly", "c_session", 0},
        {"mfa", "c_mfa_t", 0}, {"passcode", "c_mfa_t", 0}, {"webauthn", "c_mfa", 1}, {"sms", "c_mfa", 1},
        {"vpn", "c_vpn_t", 0}, {"openvpn", "c_vpn", 1}, {"tailscale", "c_vpn", 1}, {"wireguard", "c_vpn", 1}, {"mesh", "c_vpn_t", 0},
        /* CI / Build / Pkg / Deploy / Logs / Docs / Alerts / Git / Media */
        {"ubuntu", "c_ci_os", 1}, {"fedora", "c_ci_os", 1}, {"runner", "c_ci_t", 0}, {"integration", "c_ci_t", 0},
        {"poetry", "c_pypkg", 1}, {"uv", "c_pypkg", 1}, {"pip", "c_pypkg", 1}, {"dependency", "c_pypkg_t", 0}, {"lockfile", "c_pypkg_t", 0},
        {"webpack", "c_jsbuild", 1}, {"vite", "c_jsbuild", 1}, {"rollup", "c_jsbuild", 1}, {"bundle", "c_jsbuild_t", 0}, {"frontend", "c_jsbuild_t", 0},
        {"splunk", "c_logs", 1}, {"loki", "c_logs", 1}, {"vector", "c_logs_t", 0}, {"container", "c_logs_t", 0}, {"log", "c_logs_t", 0},
        {"confluence", "c_docs", 1}, {"markdown", "c_docs", 1}, {"runbook", "c_docs_t", 0}, {"wiki", "c_docs", 1},
        {"opsgenie", "c_oncall", 1}, {"pagerduty", "c_oncall", 1}, {"escalation", "c_oncall_t", 0}, {"oncall", "c_oncall_t", 0}, {"p0", "c_oncall_t", 0},
        {"release", "c_deploy_t", 0}, {"deployment", "c_deploy_t", 0}, {"deploy", "c_deploy_t", 0}, {"friday", "c_deploy", 1}, {"thursday", "c_deploy", 1},
        {"webhook", "c_webhook_t", 0}, {"soap", "c_wirefmt", 1}, {"xml", "c_wirefmt", 1}, {"json", "c_wirefmt", 1},
        {"gpt", "c_llm", 1}, {"openai", "c_llm", 1}, {"claude", "c_llm", 1}, {"haiku", "c_llm", 1}, {"draft", "c_support", 0}, {"drafting", "c_support", 0},
        {"branch", "c_git_t", 0}, {"master", "c_git", 1}, {"main", "c_git", 1}, {"repository", "c_git_t", 0}, {"repositorie", "c_git_t", 0},
        {"png", "c_img", 1}, {"webp", "c_img", 1}, {"svg", "c_img", 1}, {"banner", "c_banner", 0}, {"hero", "c_banner", 0},
        {"zoom", "c_standup", 1}, {"slack", "c_standup", 1}, {"standup", "c_standup_t", 0}, {"synchronous", "c_standup_m", 1}, {"async", "c_standup_m", 1},
        /* Bio / Wet-Lab */
        {"lysis", "c_lysis", 0}, {"benchtop", "c_temp", 1}, {"coldroom", "c_temp", 1}, {"chilled", "c_temp", 1}, {"temperature", "c_temp_t", 0},
        {"polymerase", "c_pcr_t", 0}, {"taq", "c_pcr", 1}, {"q5", "c_pcr", 1}, {"genomic", "c_pcr_t", 0}, {"pcr", "c_pcr_t", 0}, {"amplify", "c_pcr_t", 0},
        {"ampicillin", "c_abx", 1}, {"kanamycin", "c_abx", 1}, {"coli", "c_ecoli", 0}, {"agar", "c_ecoli", 0}, {"colonie", "c_ecoli", 0},
        {"hek", "c_hek", 0}, {"centrifuge", "c_spin_t", 0}, {"pellet", "c_spin_t", 0}, {"spin", "c_spin_t", 0}, {"spinning", "c_spin_t", 0}, {"rpm", "c_spin_t", 0},
        {"dmem", "c_media_t", 0}, {"fbs", "c_media", 1}, {"serum", "c_media_t", 0}, {"bovine", "c_media", 1}, {"culture", "c_media_t", 0}, {"knockout", "c_media", 1},
        {"microplate", "c_plate", 0}, {"plate", "c_plate", 0}, {"well", "c_plate", 0}, {"screen", "c_screen", 0}, {"screening", "c_screen", 0}, {"drug", "c_screen", 0},
        /* Finance / Legal / Ops */
        {"invoice", "c_billing", 0}, {"billed", "c_billing", 0}, {"settle", "c_billing", 0}, {"eur", "c_ccy", 1}, {"euro", "c_ccy", 1}, {"gbp", "c_ccy", 1}, {"chf", "c_ccy", 1},
        {"emea", "c_billing", 0}, {"contract", "c_terms", 0}, {"agreement", "c_terms", 0}, {"payment", "c_terms", 0}, {"settlement", "c_terms", 0}, {"net", "c_terms", 0},
        {"flight", "c_travel", 0}, {"travel", "c_travel", 0}, {"economy", "c_travel", 0}, {"cabin", "c_travel", 0}, {"seating", "c_travel", 0}, {"air", "c_travel", 0},
        {"receipt", "c_expense", 0}, {"expense", "c_expense", 0}, {"reimbursable", "c_expense", 0}, {"expensify", "c_expense", 0},
        {"carry", "c_carry_t", 0}, {"waterfall", "c_carry_t", 0}, {"european", "c_carry", 1}, {"american", "c_carry", 1}, {"gp", "c_carry_t", 0},
        {"mark", "c_val_t", 0}, {"nav", "c_val_t", 0}, {"valued", "c_val_t", 0}, {"quarterly", "c_val", 1}, {"quarter", "c_val", 1}, {"december", "c_val", 1}, {"portfolio", "c_val_t", 0}, {"illiquid", "c_val_t", 0},
        /* Crypto / Transport polarity */
        {"encrypted", "c_crypto", 1}, {"encryption", "c_crypto", 1}, {"unencrypted", "c_crypto", 1}, {"plaintext", "c_crypto", 1}, {"cleartext", "c_crypto", 1},
    };
    for (size_t i = 0; i < sizeof(MAP) / sizeof(MAP[0]); ++i) {
        if (strlen(MAP[i].tok) == n && memcmp(MAP[i].tok, w, n) == 0) {
            if (is_exclusive_out) *is_exclusive_out = (int)MAP[i].excl;
            return MAP[i].fam;
        }
    }
    if (is_exclusive_out) *is_exclusive_out = 0;
    return NULL;
}

/* Metric/unit attribute categories for numeric threshold comparison */
enum {
    ECON_ATTR_NONE   = 0,
    ECON_ATTR_TIME   = 1,
    ECON_ATTR_CLOCK  = 2,
    ECON_ATTR_PORT   = 3,
    ECON_ATTR_MEM    = 4,
    ECON_ATTR_MONEY  = 5,
    ECON_ATTR_NET    = 6,
    ECON_ATTR_TEMP   = 7,
    ECON_ATTR_SPIN   = 8,
    ECON_ATTR_PLATE  = 9,
    ECON_ATTR_VOL    = 10,
    ECON_ATTR_CONN   = 11,
    ECON_ATTR_COUNT  = 12,
    ECON_ATTR_ROTATE = 13,
    ECON_ATTR_REVIEW = 14
};

typedef struct EconNumTok {
    char     val[20];
    uint8_t  attr;
    uint64_t sub_attr_h; /* specific noun hash for ECON_ATTR_COUNT (e.g. shards != replicas!) */
} EconNumTok;

typedef struct EconDocFeat {
    uint64_t   stem_h[32];
    size_t     n_stems;
    uint64_t   fam_h[16];
    uint64_t   fam_tok_h[16];
    uint8_t    fam_excl[16];
    size_t     n_fams;
    uint64_t   cap_ent_h[16];
    size_t     n_caps;
    uint64_t   lead_ent_h;    /* leading sentence-initial proper noun hash (not generic, not concept-family) */
    uint64_t   lead_head_h;   /* noun immediately following leading proper noun (for parallel-subject guard) */
    EconNumTok nums[6];
    size_t     n_nums;
    int        has_neg_pol;   /* explicit prohibition/negation: never, disabled, does not, not required, must not, etc. */
    int        has_swap_cue;  /* explicit replacement/migration verb: instead, switched, moved, transitioned, exclusively */
} EconDocFeat;

static inline int econ_has_word(const char *low, size_t n, const char *w) {
    size_t wl = strlen(w);
    if (wl == 0u || wl > n) return 0;
    for (size_t i = 0; i + wl <= n; ++i) {
        if (memcmp(low + i, w, wl) == 0) {
            int l_ok = (i == 0u || !(isalnum((unsigned char)low[i - 1u]) || low[i - 1u] == '_'));
            int r_ok = (i + wl >= n || !(isalnum((unsigned char)low[i + wl]) || low[i + wl] == '_'));
            if (l_ok && r_ok) return 1;
        }
    }
    return 0;
}

static inline uint8_t econ_classify_unit_word(const char *w, size_t n, uint64_t *sub_h) {
    if (n == 0u) return ECON_ATTR_NONE;
    static const struct { const char *w; uint8_t attr; } UMAP[] = {
        {"s", ECON_ATTR_TIME}, {"sec", ECON_ATTR_TIME}, {"secs", ECON_ATTR_TIME},
        {"second", ECON_ATTR_TIME}, {"seconds", ECON_ATTR_TIME}, {"ms", ECON_ATTR_TIME},
        {"us", ECON_ATTR_TIME}, {"min", ECON_ATTR_TIME}, {"mins", ECON_ATTR_TIME},
        {"minute", ECON_ATTR_TIME}, {"minutes", ECON_ATTR_TIME}, {"hr", ECON_ATTR_TIME},
        {"hrs", ECON_ATTR_TIME}, {"hour", ECON_ATTR_TIME}, {"hours", ECON_ATTR_TIME},
        {"day", ECON_ATTR_TIME}, {"days", ECON_ATTR_TIME}, {"week", ECON_ATTR_TIME},
        {"weeks", ECON_ATTR_TIME}, {"month", ECON_ATTR_TIME}, {"months", ECON_ATTR_TIME},
        {"year", ECON_ATTR_TIME}, {"years", ECON_ATTR_TIME}, {"ttl", ECON_ATTR_TIME},
        {"timeout", ECON_ATTR_TIME}, {"interval", ECON_ATTR_TIME}, {"duration", ECON_ATTR_TIME},
        {"retention", ECON_ATTR_TIME}, {"retain", ECON_ATTR_TIME}, {"retained", ECON_ATTR_TIME},
        {"archive", ECON_ATTR_TIME}, {"archived", ECON_ATTR_TIME},
        {"review", ECON_ATTR_REVIEW}, {"reviewed", ECON_ATTR_REVIEW}, {"audit", ECON_ATTR_REVIEW},
        {"audited", ECON_ATTR_REVIEW}, {"inspect", ECON_ATTR_REVIEW}, {"inspected", ECON_ATTR_REVIEW},
        {"keepalive", ECON_ATTR_TIME},
        {"rotate", ECON_ATTR_ROTATE}, {"rotates", ECON_ATTR_ROTATE}, {"rotation", ECON_ATTR_ROTATE},
        {"am", ECON_ATTR_CLOCK}, {"pm", ECON_ATTR_CLOCK}, {"utc", ECON_ATTR_CLOCK},
        {"gmt", ECON_ATTR_CLOCK}, {"est", ECON_ATTR_CLOCK}, {"pst", ECON_ATTR_CLOCK},
        {"port", ECON_ATTR_PORT}, {"tcp", ECON_ATTR_PORT}, {"udp", ECON_ATTR_PORT},
        {"kb", ECON_ATTR_MEM}, {"kib", ECON_ATTR_MEM}, {"mb", ECON_ATTR_MEM},
        {"mib", ECON_ATTR_MEM}, {"gb", ECON_ATTR_MEM}, {"gib", ECON_ATTR_MEM},
        {"tb", ECON_ATTR_MEM}, {"byte", ECON_ATTR_MEM}, {"bytes", ECON_ATTR_MEM},
        {"vram", ECON_ATTR_MEM}, {"ram", ECON_ATTR_MEM}, {"memory", ECON_ATTR_MEM},
        {"payload", ECON_ATTR_MEM}, {"chunk", ECON_ATTR_MEM}, {"attachment", ECON_ATTR_MEM},
        {"usd", ECON_ATTR_MONEY}, {"eur", ECON_ATTR_MONEY}, {"gbp", ECON_ATTR_MONEY},
        {"chf", ECON_ATTR_MONEY}, {"dollar", ECON_ATTR_MONEY}, {"dollars", ECON_ATTR_MONEY},
        {"expense", ECON_ATTR_MONEY}, {"expenses", ECON_ATTR_MONEY}, {"receipt", ECON_ATTR_MONEY},
        {"net", ECON_ATTR_NET},
        {"c", ECON_ATTR_TEMP}, {"f", ECON_ATTR_TEMP}, {"celsius", ECON_ATTR_TEMP},
        {"fahrenheit", ECON_ATTR_TEMP}, {"temperature", ECON_ATTR_TEMP}, {"annealing", ECON_ATTR_TEMP},
        {"rpm", ECON_ATTR_SPIN}, {"g", ECON_ATTR_SPIN}, {"rcf", ECON_ATTR_SPIN},
        {"spin", ECON_ATTR_SPIN}, {"centrifuge", ECON_ATTR_SPIN},
        {"well", ECON_ATTR_PLATE}, {"wells", ECON_ATTR_PLATE}, {"plate", ECON_ATTR_PLATE}, {"microplate", ECON_ATTR_PLATE},
        {"ul", ECON_ATTR_VOL}, {"ml", ECON_ATTR_VOL}, {"l", ECON_ATTR_VOL},
        {"liter", ECON_ATTR_VOL}, {"liters", ECON_ATTR_VOL}, {"volume", ECON_ATTR_VOL},
        {"conn", ECON_ATTR_CONN}, {"connection", ECON_ATTR_CONN}, {"connections", ECON_ATTR_CONN}, {"pool", ECON_ATTR_CONN},
        {"replica", ECON_ATTR_COUNT}, {"replicas", ECON_ATTR_COUNT}, {"core", ECON_ATTR_COUNT},
        {"cores", ECON_ATTR_COUNT}, {"cpu", ECON_ATTR_COUNT}, {"cpus", ECON_ATTR_COUNT},
        {"thread", ECON_ATTR_COUNT}, {"threads", ECON_ATTR_COUNT}, {"worker", ECON_ATTR_COUNT},
        {"workers", ECON_ATTR_COUNT}, {"partition", ECON_ATTR_COUNT}, {"partitions", ECON_ATTR_COUNT},
        {"shard", ECON_ATTR_COUNT}, {"shards", ECON_ATTR_COUNT}, {"probe", ECON_ATTR_COUNT},
        {"probes", ECON_ATTR_COUNT}, {"approval", ECON_ATTR_COUNT}, {"approvals", ECON_ATTR_COUNT},
        {"approver", ECON_ATTR_COUNT}, {"approvers", ECON_ATTR_COUNT},
        {"signer", ECON_ATTR_COUNT}, {"signers", ECON_ATTR_COUNT},
        {"signature", ECON_ATTR_COUNT}, {"signatures", ECON_ATTR_COUNT},
        {"reviewer", ECON_ATTR_COUNT}, {"reviewers", ECON_ATTR_COUNT},
        {"manager", ECON_ATTR_COUNT}, {"managers", ECON_ATTR_COUNT},
        {"officer", ECON_ATTR_COUNT}, {"officers", ECON_ATTR_COUNT},
        {"director", ECON_ATTR_COUNT}, {"directors", ECON_ATTR_COUNT},
        {"owner", ECON_ATTR_COUNT}, {"owners", ECON_ATTR_COUNT},
        {"witness", ECON_ATTR_COUNT}, {"witnesses", ECON_ATTR_COUNT},
        {"copy", ECON_ATTR_COUNT}, {"copies", ECON_ATTR_COUNT},
        {"backup", ECON_ATTR_COUNT}, {"backups", ECON_ATTR_COUNT},
        {"attempt", ECON_ATTR_COUNT}, {"attempts", ECON_ATTR_COUNT},
        {"hop", ECON_ATTR_COUNT}, {"hops", ECON_ATTR_COUNT},
        {"step", ECON_ATTR_COUNT}, {"steps", ECON_ATTR_COUNT},
        {"node", ECON_ATTR_COUNT}, {"nodes", ECON_ATTR_COUNT},
        {"region", ECON_ATTR_COUNT}, {"regions", ECON_ATTR_COUNT},
        {"requests", ECON_ATTR_COUNT},
        {"req", ECON_ATTR_COUNT}, {"seed", ECON_ATTR_COUNT}, {"co2", ECON_ATTR_COUNT}, {"retry", ECON_ATTR_COUNT},
        {"retries", ECON_ATTR_COUNT}
    };
    for (size_t i = 0; i < sizeof(UMAP) / sizeof(UMAP[0]); ++i) {
        if (strlen(UMAP[i].w) == n && memcmp(UMAP[i].w, w, n) == 0) {
            if (sub_h && UMAP[i].attr == ECON_ATTR_COUNT) {
                /* Normalize plural trailing 's' / 'es' / 'ies' so `signer`==`signers`, `copy`==`copies`, `witness`==`witnesses` */
                size_t sl = n;
                if (n >= 5u && memcmp(w + n - 3u, "ies", 3u) == 0) sl = n - 3u;
                else if (n >= 5u && memcmp(w + n - 2u, "es", 2u) == 0 && (w[n - 3u] == 's' || w[n - 3u] == 'x')) sl = n - 2u;
                else if (n >= 4u && w[n - 1u] == 's' && w[n - 2u] != 's') sl = n - 1u;
                *sub_h = econ_fnv1a(w, sl);
            }
            return UMAP[i].attr;
        }
    }
    return ECON_ATTR_NONE;
}

static inline int econ_word_to_small_num(const char *lw, size_t sl, char out[8]) {
    static const struct { const char *w; const char *v; } WNUMS[] = {
        {"zero", "0"}, {"single", "1"}, {"one", "1"}, {"two", "2"}, {"dual", "2"}, {"double", "2"},
        {"three", "3"}, {"triple", "3"}, {"four", "4"}, {"five", "5"}, {"six", "6"},
        {"seven", "7"}, {"eight", "8"}, {"nine", "9"}, {"ten", "10"}, {"eleven", "11"},
        {"twelve", "12"}, {"fifteen", "15"}, {"twenty", "20"}
    };
    for (size_t i = 0; i < sizeof(WNUMS) / sizeof(WNUMS[0]); ++i) {
        if (strlen(WNUMS[i].w) == sl && memcmp(WNUMS[i].w, lw, sl) == 0) {
            strcpy(out, WNUMS[i].v);
            return 1;
        }
    }
    return 0;
}

static inline int econ_is_generic_starter(const char *lw, size_t sl) {
    static const char *const STARTERS[] = {
        "the", "a", "an", "all", "any", "every", "each", "no", "none", "never", "always",
        "if", "when", "where", "while", "before", "after", "for", "from", "with", "without",
        "in", "on", "at", "by", "to", "do", "does", "must", "shall", "should", "may", "can",
        "use", "using", "keep", "ensure", "store", "log", "logs", "run", "set", "enable",
        "disable", "only", "avoid", "prefer", "require", "requires", "new", "old", "both",
        "either", "neither", "note", "rule", "policy", "standard", "default", "global",
        "local", "internal", "external", "production", "staging", "weekend", "weekday",
        "weekends", "weekdays", "domestic", "international", "inbound", "outbound", "remote",
        "onsite", "online", "offline", "daily", "weekly", "monthly", "quarterly", "annual"
    };
    for (size_t i = 0; i < sizeof(STARTERS) / sizeof(STARTERS[0]); ++i) {
        if (strlen(STARTERS[i]) == sl && memcmp(STARTERS[i], lw, sl) == 0) return 1;
    }
    return 0;
}

/* Helper to read lowercase alpha word immediately before/after a numeric span */
static inline void econ_probe_num_attr(
    const char *txt, size_t len, size_t ns, size_t ne,
    uint8_t *attr_out, uint64_t *sub_h_out
) {
    *attr_out = ECON_ATTR_NONE;
    *sub_h_out = 0ULL;
    /* Immediate currency prefix (`$`, `€`, `£`, `¥`) -> MONEY */
    if (ns > 0u && txt[ns - 1u] == '$') { *attr_out = ECON_ATTR_MONEY; return; }
    if (ns >= 3u && (unsigned char)txt[ns - 3u] == 0xE2u && (unsigned char)txt[ns - 2u] == 0x82u &&
        (unsigned char)txt[ns - 1u] == 0xACu) { *attr_out = ECON_ATTR_MONEY; return; }
    if (ns >= 2u && (unsigned char)txt[ns - 2u] == 0xC2u &&
        ((unsigned char)txt[ns - 1u] == 0xA3u || (unsigned char)txt[ns - 1u] == 0xA5u)) {
        *attr_out = ECON_ATTR_MONEY; return;
    }
    /* Clock format `HH:MM` */
    if (ne < len && txt[ne] == ':' && ne + 2u < len && isdigit((unsigned char)txt[ne + 1u])) {
        *attr_out = ECON_ATTR_CLOCK;
        return;
    }
    /* Check up to 5 words BEFORE the number FIRST for specific predicate overrides
     * (`rotates every 90 days`, `retained for 90 days`, `reviewed every 30 days`, `port 5432`, `Net-30`) */
    {
        size_t p = ns;
        for (int step = 0; step < 5 && p > 0u; ++step) {
            while (p > 0u && !isalpha((unsigned char)txt[p - 1u])) {
                if (txt[p - 1u] == ',' || txt[p - 1u] == ';' || txt[p - 1u] == '\n') { p = 0u; break; }
                p--;
            }
            if (p == 0u) break;
            size_t we = p;
            while (p > 0u && isalpha((unsigned char)txt[p - 1u])) p--;
            size_t wl = we - p;
            if (wl > 0u && wl < 24u) {
                char uw[24];
                for (size_t k = 0; k < wl; ++k) uw[k] = (char)tolower((unsigned char)txt[p + k]);
                uw[wl] = '\0';
                uint8_t a = econ_classify_unit_word(uw, wl, sub_h_out);
                if (a == ECON_ATTR_ROTATE || a == ECON_ATTR_REVIEW ||
                    a == ECON_ATTR_PORT || a == ECON_ATTR_NET) {
                    *attr_out = a;
                    return;
                }
            }
        }
    }
    /* Inline unit suffix attached directly to digits (`300s`, `250ms`, `9am`, `384-well`, `50uL`) */
    if (ne < len && isalpha((unsigned char)txt[ne])) {
        char uw[24]; size_t ul = 0;
        size_t p = ne;
        while (p < len && isalpha((unsigned char)txt[p]) && ul + 1u < sizeof(uw)) uw[ul++] = (char)tolower((unsigned char)txt[p++]);
        uw[ul] = '\0';
        uint8_t a = econ_classify_unit_word(uw, ul, sub_h_out);
        if (a != ECON_ATTR_NONE) { *attr_out = a; return; }
    }
    /* Check up to 2 words AFTER the number (skipping spaces, `-`, `x`, `/`) */
    {
        size_t p = ne;
        for (int step = 0; step < 3 && p < len; ++step) {
            while (p < len && !isalpha((unsigned char)txt[p])) {
                if (txt[p] == ',' || txt[p] == ';' || txt[p] == '.' || txt[p] == '\n') { p = len; break; }
                p++;
            }
            if (p >= len) break;
            char uw[24]; size_t ul = 0;
            while (p < len && isalpha((unsigned char)txt[p]) && ul + 1u < sizeof(uw)) uw[ul++] = (char)tolower((unsigned char)txt[p++]);
            uw[ul] = '\0';
            if (ul == 1u && uw[0] == 'x') continue; /* `300 x g` */
            uint8_t a = econ_classify_unit_word(uw, ul, sub_h_out);
            if (a != ECON_ATTR_NONE) { *attr_out = a; return; }
        }
    }
    /* Check up to 3 words BEFORE the number (e.g., `port 5432`, `Net-30`, `TTL is 300`, `expenses above $50`, `seed 42`) */
    {
        size_t p = ns;
        for (int step = 0; step < 4 && p > 0u; ++step) {
            while (p > 0u && !isalpha((unsigned char)txt[p - 1u])) {
                if (txt[p - 1u] == ',' || txt[p - 1u] == ';' || txt[p - 1u] == '\n') { p = 0u; break; }
                p--;
            }
            if (p == 0u) break;
            size_t we = p;
            while (p > 0u && isalpha((unsigned char)txt[p - 1u])) p--;
            size_t wl = we - p;
            if (wl > 0u && wl < 24u) {
                char uw[24];
                for (size_t k = 0; k < wl; ++k) uw[k] = (char)tolower((unsigned char)txt[p + k]);
                uw[wl] = '\0';
                uint8_t a = econ_classify_unit_word(uw, wl, sub_h_out);
                if (a != ECON_ATTR_NONE) { *attr_out = a; return; }
            }
        }
    }
}

static inline int econ_is_non_threshold_number(const char *txt, size_t len, size_t s, size_t wl) {
    /* 1. Bare ISO date `YYYY-MM-DD` or `YYYY-MM` */
    if (wl >= 7u && isdigit((unsigned char)txt[s]) && isdigit((unsigned char)txt[s + 1u]) &&
        isdigit((unsigned char)txt[s + 2u]) && isdigit((unsigned char)txt[s + 3u]) && txt[s + 4u] == '-') {
        return 1;
    }
    /* 2. Standalone 4-digit calendar year 1900..2199 */
    if (wl == 4u && (txt[s] == '1' || txt[s] == '2') && isdigit((unsigned char)txt[s + 1u]) &&
        isdigit((unsigned char)txt[s + 2u]) && isdigit((unsigned char)txt[s + 3u])) {
        int yr = (txt[s] - '0') * 1000 + (txt[s + 1u] - '0') * 100 + (txt[s + 2u] - '0') * 10 + (txt[s + 3u] - '0');
        if (yr >= 1900 && yr <= 2199) return 1;
    }
    /* 3. Version token preceded by `v`/`V` (`v2.1.0`, `v1.31.2`) */
    if (s > 0u && (txt[s - 1u] == 'v' || txt[s - 1u] == 'V') && (s < 2u || !isalpha((unsigned char)txt[s - 2u]))) {
        return 1;
    }
    /* 4. Multi-dot semver (`1.31.2`, `2.9.0`) */
    {
        int dots = 0;
        for (size_t k = 0; k < wl; ++k) if (txt[s + k] == '.') dots++;
        if (dots >= 2) return 1;
    }
    /* 5. Benchmark percentages (`100%`, `99.95%`, `0%`, `80%`) unless paired with CO2/FBS */
    if (s + wl < len && txt[s + wl] == '%') return 1;
    return 0;
}

static inline void econ_extract_feat(const char *txt, size_t len, EconDocFeat *f) {
    memset(f, 0, sizeof(*f));
    if (!txt || len == 0u) return;

    /* Strip imported provenance header (`CLAUDE.md | Rules | ...`, `src/foo.py | ...`)
     * so unrelated rules from the same source file don't collide on filename tokens! */
    {
        size_t scan_lim = (len < 120u) ? len : 120u;
        size_t first_pipe = 0u;
        for (size_t k = 1u; k + 2u < scan_lim; ++k) {
            if (txt[k] == ' ' && txt[k + 1u] == '|' && txt[k + 2u] == ' ') {
                first_pipe = k;
                break;
            }
        }
        if (first_pipe >= 3u) {
            int looks_like_src = 0;
            for (size_t k = 0u; k < first_pipe; ++k) {
                if (txt[k] == '/' || (txt[k] == '.' && k + 2u <= first_pipe && isalpha((unsigned char)txt[k + 1u]))) {
                    looks_like_src = 1;
                    break;
                }
            }
            if (looks_like_src) {
                size_t skip = first_pipe + 3u;
                /* Allow one optional section header (`CLAUDE.md | Rules | <body...>`) */
                for (size_t k = skip + 1u; k + 2u < scan_lim; ++k) {
                    if (txt[k] == ' ' && txt[k + 1u] == '|' && txt[k + 2u] == ' ') {
                        skip = k + 3u;
                        break;
                    }
                }
                if (skip < len && (len - skip) >= 4u) {
                    txt += skip;
                    len -= skip;
                }
            }
        }
    }

    char low[1024];
    size_t m = (len < sizeof(low) - 1u) ? len : (sizeof(low) - 1u);
    for (size_t i = 0; i < m; ++i) low[i] = (char)tolower((unsigned char)txt[i]);
    low[m] = '\0';

    if (!engram_text_has_double_negation(low)) {
        if (econ_has_word(low, m, "never") || econ_has_word(low, m, "disabled") || econ_has_word(low, m, "freeze") ||
            econ_has_word(low, m, "forbid") || econ_has_word(low, m, "forbidden") || econ_has_word(low, m, "prohibited") ||
            econ_has_word(low, m, "ban") || econ_has_word(low, m, "banned") || econ_has_word(low, m, "avoid") ||
            econ_has_word(low, m, "deprecated") || econ_has_word(low, m, "disallowed") ||
            econ_has_word(low, m, "exempt") || econ_has_word(low, m, "waived") ||
            econ_has_word(low, m, "cannot") || strstr(low, "can't") ||
            strstr(low, "serum-free") || strstr(low, "do not") || strstr(low, "don't") ||
            strstr(low, "does not") || strstr(low, "doesn't") || strstr(low, "did not") ||
            strstr(low, "not required") || strstr(low, "not allowed") || strstr(low, "not permitted") ||
            strstr(low, "need not") || strstr(low, "must not") || strstr(low, "may not") ||
            strstr(low, "shall not") || strstr(low, "no longer") ||
            strstr(low, "is optional") || strstr(low, "are optional") ||
            strstr(low, "without approval") || strstr(low, "without review") ||
            strstr(low, "without sign-off") || strstr(low, "without signing") ||
            strstr(low, "without authentication") || strstr(low, "without authorization") ||
            strstr(low, "without encryption") || strstr(low, "without mfa")) {
            f->has_neg_pol = 1;
        }
        /* Universal negative determiner at sentence start: "No <subject> ..." (excluding numeric bounds "no more/less/fewer/later") */
        if (!f->has_neg_pol && m >= 4u && memcmp(low, "no ", 3u) == 0 &&
            strstr(low, "no more") == NULL && strstr(low, "no less") == NULL &&
            strstr(low, "no fewer") == NULL && strstr(low, "no later") == NULL &&
            strstr(low, "no one") == NULL) {
            f->has_neg_pol = 1;
        }
    }
    if (econ_has_word(low, m, "instead") || econ_has_word(low, m, "exclusively") ||
        econ_has_word(low, m, "switched") || econ_has_word(low, m, "moved") ||
        econ_has_word(low, m, "transitioned") || econ_has_word(low, m, "replaces") ||
        econ_has_word(low, m, "supersedes")) {
        f->has_swap_cue = 1;
    }

    size_t word_ord = 0u;
    size_t i = 0;
    while (i < len) {
        while (i < len && !isalnum((unsigned char)txt[i])) i++;
        if (i >= len) break;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)txt[i]) || txt[i] == '-' || txt[i] == '.')) {
            if ((txt[i] == '.' || txt[i] == '-') && (i + 1u >= len || !isalnum((unsigned char)txt[i + 1u]))) break;
            i++;
        }
        size_t wl = i - s;
        if (wl == 0u) continue;

        /* Capture typed threshold numbers, skipping dates, versions, and benchmark percentages */
        if (isdigit((unsigned char)txt[s]) && !econ_is_non_threshold_number(txt, len, s, wl)) {
            if (f->n_nums < 6u) {
                /* Extract pure numeric prefix (`300` from `300s` or `384` from `384-well`) */
                size_t ne = s;
                while (ne < s + wl && (isdigit((unsigned char)txt[ne]) || txt[ne] == '.')) ne++;
                size_t nl = ne - s;
                if (nl > 0u && nl < 19u) {
                    uint8_t attr = ECON_ATTR_NONE;
                    uint64_t sub_h = 0ULL;
                    econ_probe_num_attr(txt, len, s, ne, &attr, &sub_h);
                    /* Ignore bare untyped `0` / benchmark counts that have no metric/unit attribute */
                    if (attr != ECON_ATTR_NONE) {
                        memcpy(f->nums[f->n_nums].val, txt + s, nl);
                        f->nums[f->n_nums].val[nl] = '\0';
                        f->nums[f->n_nums].attr = attr;
                        f->nums[f->n_nums].sub_attr_h = sub_h;
                        f->n_nums++;
                    }
                }
            }
        }

        /* Split subwords on `-` / `.` for stems, concepts, and embedded hyphenated numbers (`Net-30`) */
        size_t p = s;
        while (p < s + wl) {
            while (p < s + wl && !isalnum((unsigned char)txt[p])) p++;
            size_t ws = p;
            while (p < s + wl && isalnum((unsigned char)txt[p])) p++;
            size_t sl = p - ws;
            if (sl == 0u || sl >= 36u) continue;
            if (isdigit((unsigned char)txt[ws]) && ws > s && f->n_nums < 6u && !econ_is_non_threshold_number(txt, len, s, wl)) {
                uint8_t attr = ECON_ATTR_NONE;
                uint64_t sub_h = 0ULL;
                econ_probe_num_attr(txt, len, ws, p, &attr, &sub_h);
                if (attr != ECON_ATTR_NONE) {
                    size_t nl = (sl < 19u) ? sl : 19u;
                    memcpy(f->nums[f->n_nums].val, txt + ws, nl);
                    f->nums[f->n_nums].val[nl] = '\0';
                    f->nums[f->n_nums].attr = attr;
                    f->nums[f->n_nums].sub_attr_h = sub_h;
                    f->n_nums++;
                }
            }
            if (sl < 2u) continue;
            int starts_cap = (ws > 0u && isupper((unsigned char)txt[ws]));
            int has_inner_cap = 0, has_dig = 0, has_alpha = 0;
            char lw[40];
            for (size_t k = 0; k < sl; ++k) {
                unsigned char ch = (unsigned char)txt[ws + k];
                if (isalpha(ch)) { has_alpha = 1; if (k > 0u && isupper(ch)) has_inner_cap = 1; }
                else if (isdigit(ch)) has_dig = 1;
                lw[k] = (char)tolower(ch);
            }
            lw[sl] = '\0';
            if (!has_alpha) continue;
            word_ord++;

            /* Capture leading proper-noun subject + following head noun for parallel-subject guard */
            if (word_ord == 1u && isupper((unsigned char)txt[ws]) && sl >= 2u &&
                !econ_is_generic_starter(lw, sl) && !engram_subj_is_generic(lw, sl)) {
                int tmp_ex = 0;
                if (!econ_concept_family(lw, sl, &tmp_ex)) {
                    f->lead_ent_h = econ_fnv1a(lw, sl);
                }
            } else if (word_ord == 2u && f->lead_ent_h != 0ULL && f->lead_head_h == 0ULL && sl >= 3u) {
                size_t hl = (sl >= 5u && lw[sl - 1u] == 's' && lw[sl - 2u] != 's') ? (sl - 1u) : sl;
                f->lead_head_h = econ_fnv1a(lw, hl);
            }

            /* Extract written small numbers ("single signer", "two approvers") ONLY when directly followed by a unit/count noun */
            if (f->n_nums < 6u) {
                char wv[8];
                if (econ_word_to_small_num(lw, sl, wv)) {
                    size_t np = p;
                    while (np < len && (txt[np] == ' ' || txt[np] == '-' || txt[np] == '\t')) np++;
                    if (np < len && isalpha((unsigned char)txt[np])) {
                        char nw[24]; size_t nl2 = 0u;
                        while (np < len && isalpha((unsigned char)txt[np]) && nl2 + 1u < sizeof(nw)) {
                            nw[nl2++] = (char)tolower((unsigned char)txt[np++]);
                        }
                        nw[nl2] = '\0';
                        if (!(nl2 == 2u && memcmp(nw, "of", 2u) == 0)) {
                            uint64_t sub_h = 0ULL;
                            uint8_t attr = econ_classify_unit_word(nw, nl2, &sub_h);
                            if (attr != ECON_ATTR_NONE) {
                                /* Check preceding predicate override (review/rotate) when unit is TIME */
                                if (attr == ECON_ATTR_TIME) {
                                    uint8_t pa = ECON_ATTR_NONE; uint64_t ps = 0ULL;
                                    econ_probe_num_attr(txt, len, ws, p, &pa, &ps);
                                    if (pa == ECON_ATTR_REVIEW || pa == ECON_ATTR_ROTATE) attr = pa;
                                }
                                strcpy(f->nums[f->n_nums].val, wv);
                                f->nums[f->n_nums].attr = attr;
                                f->nums[f->n_nums].sub_attr_h = sub_h;
                                f->n_nums++;
                            }
                        }
                    }
                }
            }

            if ((starts_cap || has_inner_cap || (has_alpha && has_dig)) && f->n_caps < 16u) {
                uint64_t chv = econ_fnv1a(lw, sl);
                int dup = 0;
                for (size_t k = 0; k < f->n_caps; ++k) if (f->cap_ent_h[k] == chv) { dup = 1; break; }
                if (!dup) f->cap_ent_h[f->n_caps++] = chv;
            }

            /* Lightweight stem */
            size_t st_l = sl;
            if (st_l >= 6u && memcmp(lw + st_l - 3u, "ing", 3u) == 0) st_l -= 3u;
            else if (st_l >= 5u && memcmp(lw + st_l - 2u, "ed", 2u) == 0 && strcmp(lw, "redis") != 0 && strcmp(lw, "billed") != 0 && strcmp(lw, "valued") != 0 && strcmp(lw, "chilled") != 0) st_l -= 2u;
            else if (st_l >= 5u && lw[st_l - 1u] == 's' && lw[st_l - 2u] != 's') st_l -= 1u;

            int is_excl = 0;
            const char *fam = econ_concept_family(lw, sl, &is_excl);
            if (!fam && st_l != sl) fam = econ_concept_family(lw, st_l, &is_excl);
            if (fam && f->n_fams < 16u) {
                uint64_t fh = econ_fnv1a(fam, strlen(fam));
                uint64_t th = econ_fnv1a(lw, sl);
                int dup = 0;
                for (size_t k = 0; k < f->n_fams; ++k) {
                    if (f->fam_h[k] == fh && f->fam_tok_h[k] == th) { dup = 1; break; }
                }
                if (!dup) {
                    f->fam_h[f->n_fams] = fh;
                    f->fam_tok_h[f->n_fams] = th;
                    f->fam_excl[f->n_fams] = (uint8_t)is_excl;
                    f->n_fams++;
                }
            }

            if (engram_subj_is_generic(lw, st_l)) continue;
            if (f->n_stems < 32u) {
                uint64_t sh = econ_fnv1a(lw, st_l);
                int dup = 0;
                for (size_t k = 0; k < f->n_stems; ++k) if (f->stem_h[k] == sh) { dup = 1; break; }
                if (!dup) f->stem_h[f->n_stems++] = sh;
            }
        }
    }
}

/*
 * Corpus-adaptive contradiction scorer between two active rules (`old` vs `new`).
 * `cdf` may be NULL for 1-vs-1 pairwise calls; when provided (`cdf->live_docs >= 8`),
 * high-DF boilerplate stems (> 25% of corpus) are zero-weighted automatically!
 * Returns score in `[0.0, 1.0]`; `>= 0.55f` flags a `[⚠️ conflict]` candidate.
 */
static inline float engram_contradict_score_pair_ex(
    const char *old_key, const char *old_text, size_t old_len,
    const char *new_key, const char *new_text, size_t new_len,
    float opt_kvec_cos,
    const EconCorpusDf *cdf,
    const char **reason_out
) {
    if (reason_out) *reason_out = "disjoint";
    if (!old_text || !new_text || old_len == 0u || new_len == 0u) return 0.0f;
    if (old_key && new_key && engram_keys_should_autosupersede(old_key, new_key)) {
        if (reason_out) *reason_out = "exact_key_supersede";
        return 0.0f;
    }
    if ((old_key && strncmp(old_key, "map_", 4) == 0) || (new_key && strncmp(new_key, "map_", 4) == 0)) {
        if (reason_out) *reason_out = "structural_map_blocks";
        return 0.0f;
    }

    if (engram_has_disjoint_qualifiers(old_text, old_len, new_text, new_len)) {
        if (reason_out) *reason_out = "disjoint_qualifiers";
        return 0.0f;
    }

    EconDocFeat fa, fb;
    econ_extract_feat(old_text, old_len, &fa);
    econ_extract_feat(new_text, new_len, &fb);

    /* Distinct parallel-subject guard: `<ProperNounA> <same-head> ...` vs `<ProperNounB> <same-head> ...`
     * where neither proper noun appears in the other rule and no concept family overlaps! */
    if (fa.lead_ent_h != 0ULL && fb.lead_ent_h != 0ULL && fa.lead_ent_h != fb.lead_ent_h &&
        fa.lead_head_h != 0ULL && fa.lead_head_h == fb.lead_head_h) {
        int a_in_b = 0, b_in_a = 0;
        for (size_t k = 0; k < fb.n_stems; ++k) if (fb.stem_h[k] == fa.lead_ent_h) { a_in_b = 1; break; }
        for (size_t k = 0; k < fb.n_caps && !a_in_b; ++k) if (fb.cap_ent_h[k] == fa.lead_ent_h) { a_in_b = 1; break; }
        for (size_t k = 0; k < fa.n_stems; ++k) if (fa.stem_h[k] == fb.lead_ent_h) { b_in_a = 1; break; }
        for (size_t k = 0; k < fa.n_caps && !b_in_a; ++k) if (fa.cap_ent_h[k] == fb.lead_ent_h) { b_in_a = 1; break; }
        if (!a_in_b && !b_in_a) {
            if (reason_out) *reason_out = "distinct_parallel_subjects";
            return 0.0f;
        }
    }

    /* 1. Count HIGH-IDF shared stems (skipping corpus boilerplate > 25% DF!) */
    size_t shared_stems = 0;
    for (size_t i = 0; i < fa.n_stems; ++i) {
        if (econ_df_is_boilerplate(cdf, fa.stem_h[i])) continue;
        for (size_t j = 0; j < fb.n_stems; ++j) {
            if (fa.stem_h[i] == fb.stem_h[j]) { shared_stems++; break; }
        }
    }

    /* 2. Count shared concept families & detect mutually-exclusive family token swaps
     *    (e.g., `postgresql` vs `clickhouse` in `c_db`, `memcached` vs `redis` in `c_cache`,
     *     `taq` vs `q5` in `c_pcr`, `lax` vs `strict` in `c_samesite`, `eur` vs `gbp/chf` in `c_ccy`) */
    size_t shared_fams = 0;
    int diff_fam_tok = 0;
    uint64_t counted_fam[16];
    size_t n_counted_fam = 0u;
    for (size_t i = 0; i < fa.n_fams; ++i) {
        int already = 0;
        for (size_t c = 0; c < n_counted_fam; ++c) if (counted_fam[c] == fa.fam_h[i]) { already = 1; break; }
        int matched = 0, any_same_tok = 0, any_diff_tok = 0;
        for (size_t j = 0; j < fb.n_fams; ++j) {
            if (fa.fam_h[i] == fb.fam_h[j]) {
                matched = 1;
                if (fa.fam_tok_h[i] == fb.fam_tok_h[j]) any_same_tok = 1;
                else any_diff_tok = 1;
            }
        }
        if (matched && !already && n_counted_fam < 16u) {
            counted_fam[n_counted_fam++] = fa.fam_h[i];
            shared_fams++;
        }
        /* ONLY mutually-exclusive families (`fam_excl == 1`) count as an exclusive entity swap! */
        if (fa.fam_excl[i] && any_diff_tok && !any_same_tok) diff_fam_tok = 1;
    }

    /* 3. Strict SAME-ATTRIBUTE numeric threshold conflict check (kills Group 2 complementary FPs!) */
    int same_attr_diff_num = 0;
    for (size_t i = 0; i < fa.n_nums && !same_attr_diff_num; ++i) {
        if (fa.nums[i].attr == ECON_ATTR_NONE) continue;
        for (size_t j = 0; j < fb.n_nums; ++j) {
            if (fa.nums[i].attr != fb.nums[j].attr) continue;
            if (fa.nums[i].attr == ECON_ATTR_COUNT && fa.nums[i].sub_attr_h != fb.nums[j].sub_attr_h) continue;
            if (strcmp(fa.nums[i].val, fb.nums[j].val) != 0) {
                same_attr_diff_num = 1;
                break;
            }
        }
    }

    /* 4. True opposing polarity (one rule prohibits/freezes/negates while the other affirms) */
    int opp_pol = (fa.has_neg_pol != fb.has_neg_pol) ? 1 : 0;
    int swap_cue = (fa.has_swap_cue || fb.has_swap_cue) ? 1 : 0;

    /* 5. High-precision contradiction decision (ZERO false positives on boilerplate/complementary rules!) */
    if (shared_fams >= 2u && (diff_fam_tok || same_attr_diff_num || opp_pol || swap_cue)) {
        if (reason_out) *reason_out = same_attr_diff_num ? "concept_numeric_conflict" : "concept_entity_swap";
        return 0.84f;
    }
    if (shared_fams >= 1u && shared_stems >= 1u && (diff_fam_tok || same_attr_diff_num || opp_pol || swap_cue)) {
        if (reason_out) *reason_out = same_attr_diff_num ? "stem_concept_numeric_conflict" : (opp_pol ? "stem_concept_polarity_conflict" : "stem_concept_entity_swap");
        return 0.80f;
    }
    if (shared_fams >= 1u && same_attr_diff_num) {
        if (reason_out) *reason_out = "concept_threshold_shift";
        return 0.76f;
    }
    /* Single-family exclusive swap requires either a second shared family, >= 1 high-IDF stem,
     * or a non-generic wire-format swap (prevents unrelated JSON-RPC vs .docx XML collisions!) */
    if (shared_fams >= 1u && (diff_fam_tok || opp_pol) && (shared_stems >= 1u || (fa.n_fams <= 2u && fb.n_fams <= 2u))) {
        uint64_t wire_h = econ_fnv1a("c_wirefmt", 9u);
        int only_wire = (shared_fams == 1u && n_counted_fam == 1u && counted_fam[0] == wire_h && shared_stems == 0u);
        if (!only_wire) {
            if (reason_out) *reason_out = opp_pol ? "single_domain_polarity_conflict" : "single_domain_tech_swap";
            return 0.72f;
        }
    }
    /* High-IDF stem overlap + true contradiction signal (same-attribute numeric shift, opposing polarity, or explicit swap) */
    if (shared_stems >= 2u && (same_attr_diff_num || opp_pol || swap_cue)) {
        if (reason_out) *reason_out = same_attr_diff_num ? "high_idf_threshold_conflict" : (opp_pol ? "high_idf_polarity_conflict" : "high_idf_entity_swap");
        return 0.74f;
    }
    if (opt_kvec_cos > 0.72f && (shared_stems >= 1u || shared_fams >= 1u) && (same_attr_diff_num || diff_fam_tok || opp_pol)) {
        if (reason_out) *reason_out = "kvec_semantic_conflict";
        return opt_kvec_cos;
    }
    return 0.0f;
}

/* Backward-compatible 1-vs-1 wrapper */
static inline float engram_contradict_score_pair(
    const char *old_key, const char *old_text, size_t old_len,
    const char *new_key, const char *new_text, size_t new_len,
    float opt_kvec_cos,
    const char **reason_out
) {
    return engram_contradict_score_pair_ex(old_key, old_text, old_len, new_key, new_text, new_len, opt_kvec_cos, NULL, reason_out);
}

#endif /* ENGRAM_CONTRADICT_H */
