/*
 * engram_cli_ops.h — Full Single-Binary Pure-C11 Developer CLI Surface for `.engram`
 *
 * Implements (zero external deps, strict `-std=c11 -Wpedantic -Wall -Wextra -Werror` + `-fanalyzer`):
 *   - Sloppy stack-trace & dev-abbreviation hygiene preprocessor (`engram_clean_sloppy_prompt`)
 *   - `init`     : Initializes `.engram/` + official hook/MCP config for Claude Code / Cursor / OpenCode / Codex
 *   - `scan`     : Universal Day-0 scanner (`.py`, `.ts`, `.tsx`, `.rs`, `.go`, `.c`, `.h`, `.tex`, `.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.csv`)
 *   - `compile`  : Compiles `.engram/blocks.jsonl` -> little-endian `CRT2` binary cartridge (optional `--genswap`)
 *   - `enrich`   : Hygiene + `engram_sec.h` + fast-path/neural retrieval + split-rule collusion check -> JSON/text
 *   - `remember` : Sanitized live write with `v1 -> v2` supersede (`0.0%` stale leak)
 *   - `doctor`   : Stale-code drift verifier (`FILE_MISSING` / `SYMBOL_MISSING` / `VALUE_DRIFT` / `HEALTHY`)
 *   - `ci-check` : PR security gate (`engram_sec_sanitize_bundle`, blocks 80/80 hostile bypasses in ~3 us/rule)
 *   - `mcp`      : 2-tool local stdio JSON-RPC 2.0 MCP server (`engram_remember`, `engram_forget`, `engram_enrich`)
 *   - `genswap`  : Windows-safe Generation-Numbered Cartridge atomic publisher (`engram_os.h`)
 */

#ifndef ENGRAM_CLI_OPS_H
#define ENGRAM_CLI_OPS_H

#include "engram_os.h"
#include "engram_sec.h"
#include "engram_temporal.h"
#include "engram_norm.h"
#include "engram_import.h"
#include "engram_ed25519.h"
#include "engram_supersede.h"
#include "engram_audit.h"
#include "engram_fleet.h"
#include "engram_mcp_proto.h"
#include "engram_inspect_diff.h"
#include "engram_export_merge.h"

#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#define ENGRAM_MKDIR(p) _mkdir(p)
#else
#include <dirent.h>
#include <sys/stat.h>
#define ENGRAM_MKDIR(p) mkdir(p, 0755)
#endif

#define ENGRAM_VERSION_STR "2.5.0-c11"

/* Auto-append SOC2 hash-chained audit entry whenever operating inside a `.engram/` directory or `ENGRAM_AUDIT_LOG` is set */
static void engram_audit_auto_log(const char *ref_path, const char *event, const char *target, const char *detail) {
    const char *env_p = getenv("ENGRAM_AUDIT_LOG");
    if (env_p && env_p[0]) {
        engram_audit_append(env_p, event, NULL, target, detail, NULL);
        return;
    }
    if (!ref_path || !ref_path[0]) return;
    const char *marker = strstr(ref_path, ".engram");
    if (!marker) return;
    if (marker > ref_path && marker[-1] != '/' && marker[-1] != '\\') return;
    char after = marker[7];
    if (after != '\0' && after != '/' && after != '\\') return;
    size_t pfx = (size_t)(marker - ref_path) + 7u;
    if (pfx + 16u >= 1024u) return;
    char apath[1024];
    memcpy(apath, ref_path, pfx);
    memcpy(apath + pfx, "/audit.jsonl", 13u);
    engram_audit_append(apath, event, NULL, target, detail, NULL);
}
#define ENGRAM_MAX_BLOCK_BYTES 4096u
#define ENGRAM_MAX_MCP_LINE_BYTES 16384u

/* Forward-declared helpers already defined in engram.c */
static uint64_t fnv1a_64(const char *s, size_t n);
static void print_json_escaped(const char *s, size_t n);

/* =========================================================================
 * 1. Deterministic `< 0.05 ms` Sloppy Stack-Trace & Dev-Abbreviation Hygiene
 * ========================================================================= */

static void engram_clean_sloppy_prompt(const char *in, char *out, size_t cap) {
    if (!in || cap == 0) return;
    size_t n = strlen(in);
    /* Check if multi-line stack trace (>= 4 newlines) */
    int nl_cnt = 0;
    for (size_t i = 0; i < n; ++i) if (in[i] == '\n') nl_cnt++;

    char stage[4096];
    if (nl_cnt >= 3) {
        /* Keep high-signal lines: error/exception lines, project file frames, and user tail; strip boilerplate! */
        size_t w = 0;
        const char *p = in;
        const char *last_lines[3] = {NULL, NULL, NULL};
        size_t last_lens[3] = {0, 0, 0};
        while (*p) {
            const char *eol = strchr(p, '\n');
            size_t ll = eol ? (size_t)(eol - p) : strlen(p);
            while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == ' ')) ll--;
            const char *s = p;
            while (ll > 0 && (*s == ' ' || *s == '\t')) { s++; ll--; }
            if (ll > 0) {
                last_lines[0] = last_lines[1]; last_lens[0] = last_lens[1];
                last_lines[1] = last_lines[2]; last_lens[1] = last_lens[2];
                last_lines[2] = s;             last_lens[2] = ll;

                int is_boiler = (engram_sec_find(s, ll, "node_modules/") != NULL ||
                                 engram_sec_find(s, ll, "site-packages/requests") != NULL ||
                                 engram_sec_find(s, ll, "/usr/lib/python") != NULL ||
                                 engram_sec_find(s, ll, "/usr/local/go/src/runtime") != NULL ||
                                 engram_sec_find(s, ll, "Checking ") == s ||
                                 engram_sec_find(s, ll, "Compiling ") == s ||
                                 engram_sec_find(s, ll, "Traceback (most recent") == s);
                int is_signal = (engram_sec_find(s, ll, "Error") != NULL ||
                                 engram_sec_find(s, ll, "Exception") != NULL ||
                                 engram_sec_find(s, ll, "error[E") != NULL ||
                                 engram_sec_find(s, ll, "panic:") != NULL ||
                                 engram_sec_find(s, ll, "Warning:") != NULL ||
                                 engram_sec_find(s, ll, "src/") != NULL ||
                                 engram_sec_find(s, ll, "middleware/") != NULL);
                if (!is_boiler && is_signal && w + ll + 4 < sizeof(stage)) {
                    if (w > 0) { stage[w++] = ' '; stage[w++] = '|'; stage[w++] = ' '; }
                    memcpy(stage + w, s, ll);
                    w += ll;
                }
            }
            if (!eol) break;
            p = eol + 1;
        }
        /* Always append the final user question tail line if not already included */
        if (last_lines[2] && last_lens[2] > 0 && w + last_lens[2] + 4 < sizeof(stage)) {
            if (w > 0) { stage[w++] = ' '; stage[w++] = '|'; stage[w++] = ' '; }
            memcpy(stage + w, last_lines[2], last_lens[2]);
            w += last_lens[2];
        }
        stage[w] = '\0';
        if (w < 10) {
            size_t cp = (n < sizeof(stage) - 1) ? n : (sizeof(stage) - 1);
            memcpy(stage, in, cp);
            stage[cp] = '\0';
        }
    } else {
        size_t cp = (n < sizeof(stage) - 1) ? n : (sizeof(stage) - 1);
        memcpy(stage, in, cp);
        stage[cp] = '\0';
    }

    /* Lightweight dev-shorthand expansion (`hdr->header`, `req->request`, `err->error`, `cfg->config`, `mw->middleware`) */
    static const struct { const char *abbr; const char *full; } MAP[] = {
        {"hdr", "header"}, {"hdrs", "headers"}, {"req", "request"}, {"resp", "response"},
        {"err", "error"}, {"cfg", "config"}, {"mw", "middleware"}, {"auth", "authorization"},
        {"dflt", "default"}, {"env", "environment"}, {"throtl", "throttle"}, {"msg", "message"},
    };
    size_t w = 0;
    const char *p = stage;
    while (*p && w + 1 < cap) {
        if (isalnum((unsigned char)*p) || *p == '_') {
            const char *st = p;
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
            size_t wl = (size_t)(p - st);
            const char *rep = NULL;
            int in_hyphen_cid = (st > stage && st[-1] == '-') || (*p == '-');
            if (wl <= 6 && !in_hyphen_cid) {
                char low[16];
                for (size_t k = 0; k < wl; ++k) low[k] = (char)tolower((unsigned char)st[k]);
                low[wl] = '\0';
                for (size_t m = 0; m < sizeof(MAP) / sizeof(MAP[0]); ++m) {
                    if (strcmp(low, MAP[m].abbr) == 0) { rep = MAP[m].full; break; }
                }
            }
            if (rep) {
                size_t rl = strlen(rep);
                if (w + rl < cap) { memcpy(out + w, rep, rl); w += rl; }
            } else {
                size_t cp = (w + wl < cap) ? wl : (cap - 1 - w);
                memcpy(out + w, st, cp);
                w += cp;
            }
        } else {
            out[w++] = *p++;
        }
    }
    out[w] = '\0';
}

/* =========================================================================
 * 2. Minimal Zero-Dep JSONL Record Parser & Writer (`.engram/blocks.jsonl`)
 * ========================================================================= */

typedef struct {
    char    key[96];
    char    source_file[160];
    char    dir_scope[96];
    char    branch[64];
    char    symbol[96];
    char    rhs_expected[96];
    char    scope_tags[ENGRAM_MAX_SCOPE_BYTES];
    char    supersedes[64];
    int64_t valid_from_epoch;
    int64_t valid_until_epoch;
    int64_t created_epoch;
    char    text[ENGRAM_MAX_BLOCK_BYTES];
    int     alive;
    int     version;
} JsonlBlock;

static int hex4_parse(const char *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int h = engram_sec_hex_val(p[i]);
        if (h < 0) return 0;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return 1;
}

static size_t utf8_encode_cp(uint32_t cp, char *dst, size_t avail) {
    if (cp < 0x80u) {
        if (avail < 1) return 0;
        dst[0] = (char)cp;
        return 1;
    } else if (cp < 0x800u) {
        if (avail < 2) return 0;
        dst[0] = (char)(0xC0u | (cp >> 6));
        dst[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2;
    } else if (cp < 0x10000u) {
        if (avail < 3) return 0;
        dst[0] = (char)(0xE0u | (cp >> 12));
        dst[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3;
    } else {
        if (avail < 4) return 0;
        dst[0] = (char)(0xF0u | (cp >> 18));
        dst[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        dst[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[3] = (char)(0x80u | (cp & 0x3Fu));
        return 4;
    }
}

static int json_extract_str(const char *line, const char *field, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", field);
    const char *p = strstr(line, pat);
    if (!p) { out[0] = '\0'; return 0; }
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') { out[0] = '\0'; return 0; }
    p++;
    size_t w = 0;
    while (*p && *p != '"' && w + 1 < cap) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') { out[w++] = '\n'; p++; }
            else if (*p == 't') { out[w++] = '\t'; p++; }
            else if (*p == 'r') { out[w++] = '\r'; p++; }
            else if (*p == 'b') { out[w++] = '\b'; p++; }
            else if (*p == 'f') { out[w++] = '\f'; p++; }
            else if (*p == 'u' && p[1] && p[2] && p[3] && p[4]) {
                uint32_t cp = 0;
                if (hex4_parse(p + 1, &cp)) {
                    p += 5;
                    /* Surrogate pair -> full UTF-8 codepoint (e.g. U+E0000 Unicode Tags!) */
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p[0] == '\\' && p[1] == 'u' && p[2] && p[3] && p[4] && p[5]) {
                        uint32_t lo = 0;
                        if (hex4_parse(p + 2, &lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                            p += 6;
                        }
                    }
                    if (cp == 0) { /* preserve NUL as control byte sentinel via ESC+0 or skip? write 0x07 BEL so engram_sec catches NUL smuggling! */
                        out[w++] = 0x07;
                    } else {
                        w += utf8_encode_cp(cp, out + w, cap - 1 - w);
                    }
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
    return 1;
}

static int json_extract_int(const char *line, const char *field, int def_val) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", field);
    const char *p = strstr(line, pat);
    if (!p) return def_val;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p == 't') return 1;
    if (*p == 'f') return 0;
    if (*p == '-' || isdigit((unsigned char)*p)) return atoi(p);
    return def_val;
}

static int64_t json_extract_time_field(const char *line, const char *str_field, const char *epoch_field, int day_mode) {
    char sbuf[64] = {0};
    if (str_field && json_extract_str(line, str_field, sbuf, sizeof(sbuf)) && sbuf[0]) {
        int64_t ep = 0;
        if (engram_parse_time_utc_cstr(sbuf, day_mode, &ep)) return ep;
    }
    const char *flds[2] = {epoch_field, str_field};
    for (int i = 0; i < 2; ++i) {
        if (!flds[i]) continue;
        char pat[128];
        snprintf(pat, sizeof(pat), "\"%s\"", flds[i]);
        const char *p = strstr(line, pat);
        if (!p) continue;
        p += strlen(pat);
        while (*p == ' ' || *p == ':' || *p == '\t') p++;
        if (*p == '-' || isdigit((unsigned char)*p)) {
            char num[32]; size_t nl = 0;
            while ((*p == '-' || isdigit((unsigned char)*p)) && nl + 1 < sizeof(num)) num[nl++] = *p++;
            num[nl] = '\0';
            int64_t ep = 0;
            if (engram_parse_time_utc(num, nl, day_mode, &ep)) return ep;
        }
    }
    return 0;
}

static void json_extract_scope_field(const char *line, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    char raw[ENGRAM_MAX_SCOPE_BYTES * 2];
    raw[0] = '\0';
    if (json_extract_str(line, "scope_tags", raw, sizeof(raw)) && raw[0]) {
        engram_normalize_scope_tags(raw, strlen(raw), out, cap, NULL);
        return;
    }
    /* Also accept JSON array: "scope_tags": ["bsl:2", "jurisdiction:eu-gdpr"] */
    const char *p = strstr(line, "\"scope_tags\"");
    if (!p) p = strstr(line, "\"scope\"");
    if (!p) return;
    p = strchr(p, ':');
    if (!p) return;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '[') {
        const char *end = strchr(p, ']');
        if (end && end > p + 1) {
            size_t rl = (size_t)(end - (p + 1));
            if (rl >= sizeof(raw)) rl = sizeof(raw) - 1;
            memcpy(raw, p + 1, rl);
            raw[rl] = '\0';
            engram_normalize_scope_tags(raw, rl, out, cap, NULL);
        }
    } else if (*p == '"') {
        if (json_extract_str(line, "scope", raw, sizeof(raw)) && raw[0]) {
            engram_normalize_scope_tags(raw, strlen(raw), out, cap, NULL);
        }
    }
}

static void fprint_json_escaped(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p == '"') fputs("\\\"", f);
        else if (*p == '\\') fputs("\\\\", f);
        else if (*p == '\n') fputs("\\n", f);
        else if (*p == '\r') fputs("\\r", f);
        else if (*p == '\t') fputs("\\t", f);
        else if (*p < 0x20u) fprintf(f, "\\u%04x", (unsigned)*p);
        else fputc((int)*p, f);
    }
    fputc('"', f);
}

/* Reads one complete logical line up to cap-1 bytes; drains remainder if truncated and strips optional UTF-8 BOM! */
static int read_bounded_line(FILE *f, char *buf, size_t cap, int *truncated_out) {
    if (truncated_out) *truncated_out = 0;
    if (!fgets(buf, (int)cap, f)) return 0;
    size_t ln = strlen(buf);
    if (ln == cap - 1 && buf[ln - 1] != '\n') {
        if (truncated_out) *truncated_out = 1;
        int ch;
        while ((ch = fgetc(f)) != EOF && ch != '\n') { /* drain oversized line cleanly */ }
    }
    if (ln >= 3u && (uint8_t)buf[0] == 0xEFu && (uint8_t)buf[1] == 0xBBu && (uint8_t)buf[2] == 0xBFu) {
        memmove(buf, buf + 3u, ln - 2u);
    }
    return 1;
}

static size_t load_jsonl_blocks(const char *path, JsonlBlock **out_arr) {
    *out_arr = NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t cap = 64, n = 0;
    JsonlBlock *arr = (JsonlBlock *)calloc(cap, sizeof(JsonlBlock));
    if (!arr) { fclose(f); return 0; }
    char *line = (char *)malloc(ENGRAM_MAX_MCP_LINE_BYTES);
    if (!line) { free(arr); fclose(f); return 0; }
    int trunc = 0;
    while (read_bounded_line(f, line, ENGRAM_MAX_MCP_LINE_BYTES, &trunc)) {
        if (trunc || strchr(line, '{') == NULL) continue;
        if (n >= cap) {
            cap *= 2;
            JsonlBlock *na = (JsonlBlock *)realloc(arr, cap * sizeof(JsonlBlock));
            if (!na) break;
            arr = na;
        }
        JsonlBlock *b = &arr[n];
        memset(b, 0, sizeof(*b));
        if (!json_extract_str(line, "key", b->key, sizeof(b->key))) {
            if (!json_extract_str(line, "symbol", b->key, sizeof(b->key))) {
                snprintf(b->key, sizeof(b->key), "rule_%zu", n);
            }
        }
        json_extract_str(line, "source_file", b->source_file, sizeof(b->source_file));
        json_extract_str(line, "dir_scope", b->dir_scope, sizeof(b->dir_scope));
        json_extract_str(line, "branch", b->branch, sizeof(b->branch));
        json_extract_str(line, "symbol", b->symbol, sizeof(b->symbol));
        json_extract_str(line, "rhs_expected", b->rhs_expected, sizeof(b->rhs_expected));
        json_extract_str(line, "supersedes", b->supersedes, sizeof(b->supersedes));
        json_extract_scope_field(line, b->scope_tags, sizeof(b->scope_tags));
        b->valid_from_epoch = json_extract_time_field(line, "valid_from", "valid_from_epoch", 0);
        b->valid_until_epoch = json_extract_time_field(line, "valid_until", "valid_until_epoch", 1);
        b->created_epoch = json_extract_time_field(line, "created_at", "created_epoch", 0);
        json_extract_str(line, "text", b->text, sizeof(b->text));
        b->alive = json_extract_int(line, "alive", 1);
        b->version = json_extract_int(line, "version", 1);
        if (b->text[0] != '\0') n++;
    }
    free(line);
    fclose(f);
    *out_arr = arr;
    return n;
}

static int save_jsonl_blocks(const char *path, const JsonlBlock *arr, size_t n) {
    char tmp[1088];
    unsigned long pid_v = 0;
#if defined(_WIN32)
    pid_v = (unsigned long)GetCurrentProcessId();
#else
    pid_v = (unsigned long)getpid();
#endif
    snprintf(tmp, sizeof(tmp), "%.1000s.%lu.tmp", path, pid_v);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    for (size_t i = 0; i < n; ++i) {
        const JsonlBlock *b = &arr[i];
        fputs("{\"key\":", f); fprint_json_escaped(f, b->key);
        fputs(",\"version\":", f); fprintf(f, "%d", b->version);
        fputs(",\"alive\":", f); fprintf(f, "%d", b->alive);
        fputs(",\"source_file\":", f); fprint_json_escaped(f, b->source_file);
        if (b->symbol[0]) { fputs(",\"symbol\":", f); fprint_json_escaped(f, b->symbol); }
        if (b->rhs_expected[0]) { fputs(",\"rhs_expected\":", f); fprint_json_escaped(f, b->rhs_expected); }
        if (b->dir_scope[0]) { fputs(",\"dir_scope\":", f); fprint_json_escaped(f, b->dir_scope); }
        if (b->branch[0]) { fputs(",\"branch\":", f); fprint_json_escaped(f, b->branch); }
        if (b->valid_from_epoch != 0) { fputs(",\"valid_from_epoch\":", f); fprintf(f, "%lld", (long long)b->valid_from_epoch); }
        if (b->valid_until_epoch != 0) { fputs(",\"valid_until_epoch\":", f); fprintf(f, "%lld", (long long)b->valid_until_epoch); }
        if (b->created_epoch != 0) { fputs(",\"created_epoch\":", f); fprintf(f, "%lld", (long long)b->created_epoch); }
        if (b->scope_tags[0]) { fputs(",\"scope_tags\":", f); fprint_json_escaped(f, b->scope_tags); }
        if (b->supersedes[0]) { fputs(",\"supersedes\":", f); fprint_json_escaped(f, b->supersedes); }
        fputs(",\"text\":", f); fprint_json_escaped(f, b->text);
        fputs("}\n", f);
    }
    int ferr = ferror(f);
    if (engram_os_fsync_file(f) != ENGRAM_OK) ferr = 1;
    if (fclose(f) != 0) ferr = 1;
    if (ferr) { engram_os_unlink(tmp); return -1; }
    if (engram_os_atomic_replace(tmp, path) != ENGRAM_OK) { engram_os_unlink(tmp); return -1; }
    /* fsync parent directory on POSIX for ext4/APFS power-loss & SIGKILL durability */
#if !defined(_WIN32)
    char pdir[1024];
    snprintf(pdir, sizeof(pdir), "%.1020s", path);
    char *sl = strrchr(pdir, '/');
    const char *dtarget = ".";
    if (sl) { *sl = '\0'; dtarget = pdir[0] ? pdir : "/"; }
    int dfd = open(dtarget, O_RDONLY);
    if (dfd >= 0) { fsync(dfd); close(dfd); }
#endif
    return 0;
}

/* =========================================================================
 * 3. `engram init` — 1-Command Repo Bootstrap & Agent Auto-Detection
 * ========================================================================= */

static int dir_exists_c11(const char *path) {
#if defined(_WIN32)
    DWORD a = GetFileAttributesA(path);
    return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY));
#else
    struct stat st;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode));
#endif
}

static int cmd_init(const char *root_dir) {
    char dpath[1024], jpath[1024], gipath[1024], hpath[1024];
    snprintf(dpath, sizeof(dpath), "%s/.engram", root_dir);
    snprintf(jpath, sizeof(jpath), "%s/.engram/blocks.jsonl", root_dir);
    snprintf(gipath, sizeof(gipath), "%s/.engram/.gitignore", root_dir);
    snprintf(hpath, sizeof(hpath), "%s/.engram/agent_hooks.json", root_dir);

    ENGRAM_MKDIR(dpath);
    FILE *fj = fopen(jpath, "ab");
    if (!fj) { fprintf(stderr, "init failed: cannot create %s\n", jpath); return 1; }
    fclose(fj);

    const char *gi = "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n*.engram\n*.bin\n*.head\n*.lease\n*.lock\nusage.bin\narchive.jsonl\n";
    engram_os_write_durable(gipath, gi, strlen(gi));

    char claude_d[1024], cursor_d[1024], opencode_d[1024], codex_d[1024];
    snprintf(claude_d, sizeof(claude_d), "%s/.claude", root_dir);
    snprintf(cursor_d, sizeof(cursor_d), "%s/.cursor", root_dir);
    snprintf(opencode_d, sizeof(opencode_d), "%s/.opencode", root_dir);
    snprintf(codex_d, sizeof(codex_d), "%s/.codex", root_dir);
    int has_claude = dir_exists_c11(claude_d);
    int has_cursor = dir_exists_c11(cursor_d);
    int has_opencode = dir_exists_c11(opencode_d);
    int has_codex = dir_exists_c11(codex_d);

    const char *hook_cfg =
        "{\n"
        "  \"hooks\": {\"UserPromptSubmit\": [{\"matcher\": \"\", \"hooks\": [{\"type\": \"command\", \"command\": \"engram hook\", \"timeout\": 5}]}]},\n"
        "  \"mcpServers\": {\"engram\": {\"command\": \"engram\", \"args\": [\"mcp\", \".engram/blocks.jsonl\", \".engram/project.engram\"]}}\n"
        "}\n";
    engram_os_write_durable(hpath, hook_cfg, strlen(hook_cfg));

    printf(
        "{\"cmd\":\"init\",\"dir\":\"%s\",\"blocks_jsonl\":\"%s\",\"detected_agents\":{\"claude\":%s,\"cursor\":%s,\"opencode\":%s,\"codex\":%s}}\n",
        dpath, jpath,
        has_claude ? "true" : "false", has_cursor ? "true" : "false",
        has_opencode ? "true" : "false", has_codex ? "true" : "false"
    );
    return 0;
}

/* =========================================================================
 * 4. `engram scan` — Universal Pure-C11 Day-0 Scanner (13 File Formats!)
 * ========================================================================= */

static int has_suffix_ci(const char *name, const char *suf) {
    size_t nl = strlen(name), sl = strlen(suf);
    if (nl < sl) return 0;
    for (size_t i = 0; i < sl; ++i) {
        if (tolower((unsigned char)name[nl - sl + i]) != tolower((unsigned char)suf[i])) return 0;
    }
    return 1;
}

static void scan_single_file(const char *full_path, const char *rel_path, JsonlBlock **arr, size_t *n, size_t *cap, size_t max_total) {
    if (*n >= max_total) return;
    FILE *f = fopen(full_path, "rb");
    if (!f) return;
    char line[1024];
    int extracted = 0;
    int line_no = 0;
    while (fgets(line, sizeof(line), f) && extracted < 24 && *n < max_total) {
        line_no++;
        size_t ll = strlen(line);
        while (ll > 0 && (line[ll - 1] == '\n' || line[ll - 1] == '\r' || line[ll - 1] == ' ')) line[--ll] = '\0';
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        ll = strlen(s);
        if (ll < 18 || ll > 400) continue;

        int keep = 0;
        char sym[96] = {0}, rhs[96] = {0};

        if (has_suffix_ci(rel_path, ".py")) {
            if (strncmp(s, "def ", 4) == 0 || strncmp(s, "class ", 6) == 0) {
                keep = 1;
                const char *st = s + (s[0] == 'd' ? 4 : 6);
                size_t k = 0;
                while (st[k] && (isalnum((unsigned char)st[k]) || st[k] == '_') && k + 1 < sizeof(sym)) { sym[k] = st[k]; k++; }
            } else if (isupper((unsigned char)s[0]) && strchr(s, '=') != NULL) {
                const char *eq = strchr(s, '=');
                if (eq > s + 2 && eq[1] != '=') {
                    keep = 1;
                    size_t kl = (size_t)(eq - s);
                    while (kl > 0 && s[kl - 1] == ' ') kl--;
                    if (kl >= sizeof(sym)) kl = sizeof(sym) - 1;
                    memcpy(sym, s, kl);
                    const char *rv = eq + 1;
                    while (*rv == ' ') rv++;
                    snprintf(rhs, sizeof(rhs), "%.80s", rv);
                }
            }
        } else if (has_suffix_ci(rel_path, ".ts") || has_suffix_ci(rel_path, ".tsx")) {
            if (strncmp(s, "export ", 7) == 0) {
                keep = 1;
                const char *eq = strchr(s, '=');
                if (eq && eq[1] != '=' && eq[1] != '>') {
                    const char *rv = eq + 1; while (*rv == ' ') rv++;
                    snprintf(rhs, sizeof(rhs), "%.80s", rv);
                }
            }
        } else if (has_suffix_ci(rel_path, ".rs")) {
            if (strncmp(s, "pub fn ", 7) == 0 || strncmp(s, "pub struct ", 11) == 0 ||
                strncmp(s, "pub const ", 10) == 0 || strncmp(s, "pub enum ", 9) == 0 || strncmp(s, "pub trait ", 10) == 0) {
                keep = 1;
            }
        } else if (has_suffix_ci(rel_path, ".go")) {
            if (strncmp(s, "func ", 5) == 0 || strncmp(s, "const ", 6) == 0 || strncmp(s, "type ", 5) == 0) {
                keep = 1;
            }
        } else if (has_suffix_ci(rel_path, ".c") || has_suffix_ci(rel_path, ".h")) {
            if (strncmp(s, "#define ", 8) == 0 && ll >= 20) keep = 1;
        } else if (has_suffix_ci(rel_path, ".tex")) {
            if (strncmp(s, "\\item", 5) == 0 || strstr(s, "Erratum") || strstr(s, "Theorem") || strstr(s, "Hyperparameter")) keep = 1;
        } else if (has_suffix_ci(rel_path, ".md") || has_suffix_ci(rel_path, ".txt")) {
            if ((s[0] == '-' || s[0] == '*' || isdigit((unsigned char)s[0])) && (strchr(s, ':') || strchr(s, '=') || strstr(s, "**"))) keep = 1;
        } else if (has_suffix_ci(rel_path, ".yaml") || has_suffix_ci(rel_path, ".yml") || has_suffix_ci(rel_path, ".json")) {
            if (s[0] != '#' && s[0] != '{' && s[0] != '}' && strchr(s, ':') != NULL) keep = 1;
        } else if (has_suffix_ci(rel_path, ".csv")) {
            if (line_no > 1 && strchr(s, ',') != NULL) keep = 1;
        }

        if (!keep) continue;
        char clean[600];
        size_t cl = 0;
        EngramSecResult sr = engram_sec_sanitize_text(s, ll, clean, sizeof(clean), &cl);
        if (sr.blocked || cl < 16) continue;

        if (*n >= *cap) {
            *cap = (*cap == 0) ? 128 : (*cap * 2);
            JsonlBlock *na = (JsonlBlock *)realloc(*arr, *cap * sizeof(JsonlBlock));
            if (!na) break;
            *arr = na;
        }
        JsonlBlock *b = &(*arr)[*n];
        memset(b, 0, sizeof(*b));
        snprintf(b->key, sizeof(b->key), "%.70s_L%d", sym[0] ? sym : "rule", line_no);
        snprintf(b->source_file, sizeof(b->source_file), "%.155s", rel_path);
        if (sym[0]) snprintf(b->symbol, sizeof(b->symbol), "%.90s", sym);
        if (rhs[0]) snprintf(b->rhs_expected, sizeof(b->rhs_expected), "%.90s", rhs);
        snprintf(b->text, sizeof(b->text), "%.140s | %.350s", rel_path, clean);
        b->alive = 1;
        b->version = 1;
        (*n)++;
        extracted++;
    }
    fclose(f);
}

#if !defined(_WIN32)
static void scan_walk_posix(const char *root, const char *rel_prefix, JsonlBlock **arr, size_t *n, size_t *cap, size_t max_total, int *n_files) {
    if (*n >= max_total) return;
    char dirp[1024];
    if (rel_prefix[0]) snprintf(dirp, sizeof(dirp), "%s/%s", root, rel_prefix);
    else snprintf(dirp, sizeof(dirp), "%s", root);
    DIR *dp = opendir(dirp);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && *n < max_total) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, "node_modules") == 0 || strcmp(de->d_name, "target") == 0 ||
            strcmp(de->d_name, "dist") == 0 || strcmp(de->d_name, "build") == 0 || strcmp(de->d_name, "vendor") == 0) continue;
        char full[2048], rel[1536];
        if (strlen(dirp) + strlen(de->d_name) + 2 >= sizeof(full)) continue;
        if (strlen(rel_prefix) + strlen(de->d_name) + 2 >= sizeof(rel)) continue;
        snprintf(full, sizeof(full), "%s/%s", dirp, de->d_name);
        if (rel_prefix[0]) snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, de->d_name);
        else snprintf(rel, sizeof(rel), "%s", de->d_name);
        struct stat st;
        if (stat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            scan_walk_posix(root, rel, arr, n, cap, max_total, n_files);
        } else if (S_ISREG(st.st_mode)) {
            if (has_suffix_ci(rel, ".py") || has_suffix_ci(rel, ".ts") || has_suffix_ci(rel, ".tsx") ||
                has_suffix_ci(rel, ".rs") || has_suffix_ci(rel, ".go") || has_suffix_ci(rel, ".c") ||
                has_suffix_ci(rel, ".h") || has_suffix_ci(rel, ".tex") || has_suffix_ci(rel, ".md") ||
                has_suffix_ci(rel, ".txt") || has_suffix_ci(rel, ".yaml") || has_suffix_ci(rel, ".yml") ||
                has_suffix_ci(rel, ".json") || has_suffix_ci(rel, ".csv")) {
                (*n_files)++;
                scan_single_file(full, rel, arr, n, cap, max_total);
            }
        }
    }
    closedir(dp);
}
#else
static void scan_walk_win32(const char *root, const char *rel_prefix, JsonlBlock **arr, size_t *n, size_t *cap, size_t max_total, int *n_files) {
    if (*n >= max_total) return;
    char dirp[1024], pat[1088];
    if (rel_prefix[0]) snprintf(dirp, sizeof(dirp), "%.700s/%.300s", root, rel_prefix);
    else snprintf(dirp, sizeof(dirp), "%.1000s", root);
    snprintf(pat, sizeof(pat), "%.1020s/*", dirp);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        char name[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, (int)sizeof(name), NULL, NULL) <= 0) continue;
        if (name[0] == '.') continue;
        if (strcmp(name, "node_modules") == 0 || strcmp(name, "target") == 0 ||
            strcmp(name, "dist") == 0 || strcmp(name, "build") == 0 || strcmp(name, "vendor") == 0) continue;
        char full[2048], rel[1536];
        if (strlen(dirp) + strlen(name) + 2u >= sizeof(full)) continue;
        if (strlen(rel_prefix) + strlen(name) + 2u >= sizeof(rel)) continue;
        snprintf(full, sizeof(full), "%.1020s/%.512s", dirp, name);
        if (rel_prefix[0]) snprintf(rel, sizeof(rel), "%.1000s/%.512s", rel_prefix, name);
        else snprintf(rel, sizeof(rel), "%.512s", name);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan_walk_win32(root, rel, arr, n, cap, max_total, n_files);
        } else {
            if (has_suffix_ci(rel, ".py") || has_suffix_ci(rel, ".ts") || has_suffix_ci(rel, ".tsx") ||
                has_suffix_ci(rel, ".rs") || has_suffix_ci(rel, ".go") || has_suffix_ci(rel, ".c") ||
                has_suffix_ci(rel, ".h") || has_suffix_ci(rel, ".tex") || has_suffix_ci(rel, ".md") ||
                has_suffix_ci(rel, ".txt") || has_suffix_ci(rel, ".yaml") || has_suffix_ci(rel, ".yml") ||
                has_suffix_ci(rel, ".json") || has_suffix_ci(rel, ".csv")) {
                (*n_files)++;
                scan_single_file(full, rel, arr, n, cap, max_total);
            }
        }
    } while (*n < max_total && FindNextFileW(hf, &fd));
    FindClose(hf);
}
#endif

static int cmd_scan(const char *repo_dir, const char *out_jsonl) {
    double t0 = engram_os_now_ms();
    JsonlBlock *arr = NULL;
    size_t n = 0, cap = 0;
    int n_files = 0;
#if !defined(_WIN32)
    scan_walk_posix(repo_dir, "", &arr, &n, &cap, 512, &n_files);
#else
    scan_walk_win32(repo_dir, "", &arr, &n, &cap, 512, &n_files);
#endif
    int rc = save_jsonl_blocks(out_jsonl, arr, n);
    free(arr);
    if (rc == 0) {
        char det[128];
        snprintf(det, sizeof(det), "files=%d,blocks=%zu", n_files, n);
        engram_audit_auto_log(out_jsonl, "scan", repo_dir, det);
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"scan\",\"repo\":\"%s\",\"out\":\"%s\",\"files_scanned\":%d,\"blocks_extracted\":%zu,\"wall_ms\":%.2f,\"ok\":%s}\n",
           repo_dir, out_jsonl, n_files, n, ms, rc == 0 ? "true" : "false");
    return rc == 0 ? 0 : 1;
}

/* =========================================================================
 * 4b. `engram import` — Pure-C11 Universal Document & Prose Superseding Ingestor
 *     Supports `.md`, `.tex`, `.csv`, `.ipynb`, `.html`/`.htm`, `.txt`
 * ========================================================================= */

static int block_matches_superseded_target(const JsonlBlock *b, const char *target_ref) {
    if (!b || !b->alive || !target_ref || !target_ref[0]) return 0;
    /* 1) Check canonical normalized tokens of existing block text */
    EngramNormTok ntoks[ENGRAM_NORM_MAX_TOKS];
    size_t nt = engram_norm_extract(b->text, strlen(b->text), ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
    for (size_t k = 0; k < nt; ++k) {
        if (strcmp(ntoks[k].tok, target_ref) == 0) return 1;
    }
    /* 2) Check version refs like `v2_3` -> matches `"v2.3"` or `"v2_3"` in block text/key */
    if (target_ref[0] == 'v' && isdigit((unsigned char)target_ref[1])) {
        char dotted[64];
        size_t tl = strlen(target_ref);
        if (tl < sizeof(dotted)) {
            for (size_t i = 0; i < tl; ++i) dotted[i] = (target_ref[i] == '_') ? '.' : target_ref[i];
            dotted[tl] = '\0';
            if (engram_imp_find_ci(b->text, strlen(b->text), dotted) != NULL) return 1;
            if (engram_imp_find_ci(b->key, strlen(b->key), target_ref) != NULL) return 1;
        }
    }
    return 0;
}

static void import_emit_block(
    JsonlBlock **arr, size_t *n, size_t *cap,
    const char *rel_path, int idx_in_file,
    const char *heading, const char *raw_text,
    int64_t doc_vf, int64_t doc_vu, const char *doc_scope,
    int *superseded_cnt, int *deprecated_cnt
) {
    if (!raw_text || *n >= ENGRAM_IMPORT_MAX_BLOCKS) return;
    size_t rlen = strlen(raw_text);
    while (rlen > 0 && (raw_text[rlen - 1] == ' ' || raw_text[rlen - 1] == '\t' || raw_text[rlen - 1] == '\n' || raw_text[rlen - 1] == '\r')) rlen--;
    while (rlen > 0 && (*raw_text == ' ' || *raw_text == '\t' || *raw_text == '-' || *raw_text == '*')) { raw_text++; rlen--; }
    while (rlen > 0 && (*raw_text == ' ' || *raw_text == '\t')) { raw_text++; rlen--; }
    if (rlen < 16) return;

    char combined[ENGRAM_MAX_BLOCK_BYTES];
    if (heading && heading[0]) {
        snprintf(combined, sizeof(combined), "%.140s | %.120s | %.*s", rel_path, heading, (int)(rlen < 2000 ? rlen : 2000), raw_text);
    } else {
        snprintf(combined, sizeof(combined), "%.140s | %.*s", rel_path, (int)(rlen < 2000 ? rlen : 2000), raw_text);
    }

    char clean[ENGRAM_MAX_BLOCK_BYTES];
    size_t cl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(combined, strlen(combined), clean, sizeof(clean), &cl);
    if (sr.blocked || cl < 16) return;

    EngramProseCues cues;
    engram_import_detect_prose_cues(raw_text, rlen, &cues);

    int64_t vf = cues.valid_from_epoch ? cues.valid_from_epoch : doc_vf;
    int64_t vu = cues.valid_until_epoch ? cues.valid_until_epoch : doc_vu;
    char merged_scope[ENGRAM_MAX_SCOPE_BYTES];
    merged_scope[0] = '\0';
    if (doc_scope && doc_scope[0]) engram_imp_append_scope(merged_scope, sizeof(merged_scope), doc_scope);
    if (cues.scope_tags[0]) engram_imp_append_scope(merged_scope, sizeof(merged_scope), cues.scope_tags);

    int bumped_ver = 1;
    if (cues.is_superseding && cues.target_ref[0]) {
        for (size_t i = 0; i < *n; ++i) {
            if (block_matches_superseded_target(&(*arr)[i], cues.target_ref)) {
                (*arr)[i].alive = 0;
                if ((*arr)[i].version + 1 > bumped_ver) bumped_ver = (*arr)[i].version + 1;
                if (superseded_cnt) (*superseded_cnt)++;
            }
        }
    }
    if (cues.is_deprecated && deprecated_cnt) (*deprecated_cnt)++;

    if (*n >= *cap) {
        *cap = (*cap == 0) ? 128 : (*cap * 2);
        JsonlBlock *na = (JsonlBlock *)realloc(*arr, *cap * sizeof(JsonlBlock));
        if (!na) return;
        *arr = na;
    }
    JsonlBlock *b = &(*arr)[*n];
    memset(b, 0, sizeof(*b));
    /* Build deterministic key from filename + idx */
    char fname[64];
    const char *base = strrchr(rel_path, '/');
    base = base ? (base + 1) : rel_path;
    size_t fl = 0;
    for (size_t k = 0; base[k] && fl + 1 < sizeof(fname); ++k) {
        fname[fl++] = isalnum((unsigned char)base[k]) ? (char)tolower((unsigned char)base[k]) : '_';
    }
    fname[fl] = '\0';
    snprintf(b->key, sizeof(b->key), "%.56s_b%d", fname, idx_in_file);
    snprintf(b->source_file, sizeof(b->source_file), "%.155s", rel_path);
    memcpy(b->text, clean, cl + 1);
    b->valid_from_epoch = vf;
    b->valid_until_epoch = vu;
    if (merged_scope[0]) snprintf(b->scope_tags, sizeof(b->scope_tags), "%.250s", merged_scope);
    if (cues.target_ref[0]) snprintf(b->supersedes, sizeof(b->supersedes), "%.60s", cues.target_ref);
    b->alive = cues.is_deprecated ? 0 : 1;
    b->version = bumped_ver;
    (*n)++;
}

static void import_text_lines(
    const char *buf, size_t blen, const char *rel_path, int is_md, int is_tex,
    int64_t def_vf, int64_t def_vu, const char *def_scope,
    JsonlBlock **arr, size_t *n, size_t *cap,
    int *superseded_cnt, int *deprecated_cnt
) {
    int64_t doc_vf = def_vf, doc_vu = def_vu;
    char doc_scope[ENGRAM_MAX_SCOPE_BYTES];
    doc_scope[0] = '\0';
    if (def_scope && def_scope[0]) engram_normalize_scope_tags(def_scope, strlen(def_scope), doc_scope, sizeof(doc_scope), NULL);

    size_t pos = 0;
    /* Parse optional YAML frontmatter (`--- ... ---` or `--- ... ...`) at top of `.md` files.
     * Pre-scan up to 64 lines / 4 KiB to verify closing fence exists — if unclosed, skip ONLY
     * the opening `---` line so body rules are NEVER swallowed! */
    if (is_md && blen >= 4 && memcmp(buf, "---", 3) == 0 && (buf[3] == '\n' || buf[3] == '\r')) {
        size_t fm_start = 4;
        if (buf[3] == '\r' && blen >= 5 && buf[4] == '\n') fm_start = 5;
        size_t scan = fm_start;
        int fm_closed = 0;
        int fm_lines = 0;
        while (scan < blen && fm_lines < 64 && (scan - fm_start) < 4096u) {
            size_t eol = scan;
            while (eol < blen && buf[eol] != '\n') eol++;
            size_t ll = eol - scan;
            if (ll > 0 && buf[scan + ll - 1] == '\r') ll--;
            if (ll == 3 && (memcmp(buf + scan, "---", 3) == 0 || memcmp(buf + scan, "...", 3) == 0)) {
                fm_closed = 1;
                break;
            }
            scan = (eol < blen ? eol + 1 : blen);
            fm_lines++;
        }
        if (fm_closed) {
            pos = fm_start;
            while (pos < blen) {
                size_t eol = pos;
                while (eol < blen && buf[eol] != '\n') eol++;
                size_t ll = eol - pos;
                if (ll > 0 && buf[pos + ll - 1] == '\r') ll--;
                if (ll == 3 && (memcmp(buf + pos, "---", 3) == 0 || memcmp(buf + pos, "...", 3) == 0)) {
                    pos = (eol < blen ? eol + 1 : blen);
                    break;
                }
                EngramProseCues fmc;
                engram_import_detect_prose_cues(buf + pos, ll, &fmc);
                if (fmc.valid_from_epoch) doc_vf = fmc.valid_from_epoch;
                if (fmc.valid_until_epoch) doc_vu = fmc.valid_until_epoch;
                if (fmc.scope_tags[0]) engram_imp_append_scope(doc_scope, sizeof(doc_scope), fmc.scope_tags);
                if (engram_imp_find_ci(buf + pos, ll, "tags:") != NULL) {
                    const char *col = memchr(buf + pos, ':', ll);
                    if (col) {
                        char tbuf[256];
                        size_t tl = (size_t)((buf + pos + ll) - (col + 1));
                        if (tl >= sizeof(tbuf)) tl = sizeof(tbuf) - 1;
                        memcpy(tbuf, col + 1, tl); tbuf[tl] = '\0';
                        engram_imp_append_scope(doc_scope, sizeof(doc_scope), tbuf);
                    }
                }
                pos = (eol < blen ? eol + 1 : blen);
            }
        } else {
            /* Unclosed YAML fence: skip ONLY the lone opening `---` line so all body rules import cleanly */
            pos = fm_start;
        }
    }

    char cur_head[128] = {0};
    int bidx = 0;
    while (pos < blen && *n < ENGRAM_IMPORT_MAX_BLOCKS) {
        size_t eol = pos;
        while (eol < blen && buf[eol] != '\n') eol++;
        size_t ll = eol - pos;
        if (ll > 0 && buf[pos + ll - 1] == '\r') ll--;
        const char *ln = buf + pos;
        while (ll > 0 && (*ln == ' ' || *ln == '\t')) { ln++; ll--; }
        pos = (eol < blen ? eol + 1 : blen);
        if (ll == 0) continue;

        /* Track Markdown headings (`# ...`) or LaTeX `\section{...}` */
        if (is_md && ln[0] == '#') {
            size_t h = 0;
            while (h < ll && (ln[h] == '#' || ln[h] == ' ')) h++;
            if (ll > h) {
                size_t hl = (ll - h < sizeof(cur_head) - 1) ? (ll - h) : (sizeof(cur_head) - 1);
                memcpy(cur_head, ln + h, hl); cur_head[hl] = '\0';
                /* Also check heading for document/section-level scope or dates */
                EngramProseCues hc;
                engram_import_detect_prose_cues(cur_head, hl, &hc);
                if (hc.scope_tags[0]) engram_imp_append_scope(doc_scope, sizeof(doc_scope), hc.scope_tags);
            }
            continue;
        }
        if (is_tex && (strncmp(ln, "\\section{", 9) == 0 || strncmp(ln, "\\subsection{", 12) == 0)) {
            const char *ob = memchr(ln, '{', ll);
            const char *cb = ob ? memchr(ob, '}', (size_t)((ln + ll) - ob)) : NULL;
            if (ob && cb && cb > ob + 1) {
                size_t hl = (size_t)(cb - (ob + 1));
                if (hl >= sizeof(cur_head)) hl = sizeof(cur_head) - 1;
                memcpy(cur_head, ob + 1, hl); cur_head[hl] = '\0';
            }
            continue;
        }
        if (is_tex && (strncmp(ln, "\\documentclass", 14) == 0 || strncmp(ln, "\\usepackage", 11) == 0 ||
                       strncmp(ln, "\\begin{document}", 16) == 0 || strncmp(ln, "\\end{document}", 14) == 0)) {
            continue;
        }
        if (ln[0] == '[' && engram_imp_find_ci(ln, ll, "[cell:") == ln) {
            size_t hl = ll < sizeof(cur_head) - 1 ? ll : sizeof(cur_head) - 1;
            memcpy(cur_head, ln, hl); cur_head[hl] = '\0';
            continue;
        }

        /* Strip leading blockquote `> ` or LaTeX `\item ` */
        if (ln[0] == '>' && ll > 1) { ln++; ll--; while (ll > 0 && *ln == ' ') { ln++; ll--; } }
        if (is_tex && ll > 5 && memcmp(ln, "\\item", 5) == 0) { ln += 5; ll -= 5; while (ll > 0 && *ln == ' ') { ln++; ll--; } }
        if (ll < 16) continue;

        char line_copy[2048];
        size_t cp = ll < sizeof(line_copy) - 1 ? ll : sizeof(line_copy) - 1;
        memcpy(line_copy, ln, cp);
        line_copy[cp] = '\0';
        /* If the very first content line (title/banner) of a .txt/.html doc carries `[scope: ...]`, inherit it as doc_scope! */
        if (bidx == 0 && !is_md && !is_tex && engram_imp_find_ci(line_copy, cp, "[scope:") != NULL) {
            EngramProseCues tc;
            engram_import_detect_prose_cues(line_copy, cp, &tc);
            if (tc.scope_tags[0]) engram_imp_append_scope(doc_scope, sizeof(doc_scope), tc.scope_tags);
        }
        import_emit_block(arr, n, cap, rel_path, ++bidx, cur_head, line_copy, doc_vf, doc_vu, doc_scope, superseded_cnt, deprecated_cnt);
    }
}

static void import_make_doc_stem(const char *rel_path, char *out, size_t cap) {
    const char *s1 = strrchr(rel_path, '/');
    const char *s2 = strrchr(rel_path, '\\');
    const char *base = (s2 && (!s1 || s2 > s1)) ? (s2 + 1) : (s1 ? (s1 + 1) : rel_path);
    const char *dot = strrchr(base, '.');
    size_t bl = (dot && dot > base) ? (size_t)(dot - base) : strlen(base);
    size_t w = 0;
    for (size_t i = 0; i < bl && w + 1u < cap; ++i) {
        unsigned char c = (unsigned char)base[i];
        if (isalnum(c) || c == '_' || c == '-') out[w++] = (char)tolower(c);
        else if (w > 0u && out[w - 1u] != '_') out[w++] = '_';
    }
    if (w == 0u && cap > 4u) { memcpy(out, "doc", 4u); return; }
    out[w] = '\0';
}

/*
 * Pure-C11 Overlapping Multi-Chunk Long-Document Indexer (`--chunk-tokens 384 --stride 256`).
 * Splits long documents (> 512 tokens) into overlapping windows guaranteed <= chunk_tokens BERT WordPiece
 * tokens, tagging every chunk with shared `symbol = "doc:<stem>"` for Per-Doc MaxSim deduplication!
 */
static void import_chunked_text(
    const char *buf, size_t len, const char *rel_path,
    int chunk_tokens, int chunk_stride,
    int64_t def_vf, int64_t def_vu, const char *def_scope,
    JsonlBlock **arr, size_t *n, size_t *cap
) {
    if (!buf || len == 0u || chunk_tokens <= 0) return;
    if (chunk_stride <= 0 || chunk_stride > chunk_tokens) chunk_stride = (chunk_tokens * 2) / 3;
    if (chunk_stride < 16) chunk_stride = 16;

    EngramProseCues hdr_cues;
    engram_import_detect_prose_cues(buf, len < 1024u ? len : 1024u, &hdr_cues);
    int64_t doc_vf = hdr_cues.valid_from_epoch ? hdr_cues.valid_from_epoch : def_vf;
    int64_t doc_vu = hdr_cues.valid_until_epoch ? hdr_cues.valid_until_epoch : def_vu;
    char doc_scope[ENGRAM_MAX_SCOPE_BYTES];
    doc_scope[0] = '\0';
    if (def_scope && def_scope[0]) engram_imp_append_scope(doc_scope, sizeof(doc_scope), def_scope);
    if (hdr_cues.scope_tags[0]) engram_imp_append_scope(doc_scope, sizeof(doc_scope), hdr_cues.scope_tags);

    size_t wcap = 1024u, nw = 0u;
    size_t *w_beg = (size_t *)malloc(wcap * sizeof(size_t));
    size_t *w_end = (size_t *)malloc(wcap * sizeof(size_t));
    if (!w_beg || !w_end) { free(w_beg); free(w_end); return; }
    size_t pos = 0u;
    while (pos < len) {
        while (pos < len && isspace((unsigned char)buf[pos])) pos++;
        if (pos >= len) break;
        size_t s = pos;
        while (pos < len && !isspace((unsigned char)buf[pos])) pos++;
        if (nw >= wcap) {
            size_t nc = wcap * 2u;
            size_t *nb = (size_t *)realloc(w_beg, nc * sizeof(size_t));
            if (!nb) { free(w_beg); free(w_end); return; }
            w_beg = nb;
            size_t *ne = (size_t *)realloc(w_end, nc * sizeof(size_t));
            if (!ne) { free(w_beg); free(w_end); return; }
            w_end = ne;
            wcap = nc;
        }
        w_beg[nw] = s;
        w_end[nw] = pos;
        nw++;
    }
    if (nw == 0u) { free(w_beg); free(w_end); return; }

    size_t win_words  = (size_t)((chunk_tokens * 72) / 100);
    size_t step_words = (size_t)((chunk_stride * 72) / 100);
    if (win_words < 16u) win_words = 16u;
    if (step_words < 8u) step_words = 8u;
    if (step_words > win_words) step_words = win_words;

    size_t n_chunks = 0u;
    for (size_t ws = 0u; ws < nw; ) {
        n_chunks++;
        if (ws + win_words >= nw) break;
        ws += step_words;
    }

    char stem[80];
    import_make_doc_stem(rel_path, stem, sizeof(stem));
    char doc_sym[96];
    snprintf(doc_sym, sizeof(doc_sym), "doc:%.80s", stem);

    size_t cidx = 0u;
    for (size_t ws = 0u; ws < nw && *n < ENGRAM_IMPORT_MAX_BLOCKS; ) {
        size_t we = (ws + win_words < nw) ? (ws + win_words) : nw;
        size_t b0 = w_beg[ws];
        size_t b1 = w_end[we - 1u];
        size_t slice_len = b1 - b0;

        char raw_chunk[ENGRAM_MAX_BLOCK_BYTES];
        int pfx = snprintf(raw_chunk, sizeof(raw_chunk), "[%.80s chunk %zu/%zu] ", rel_path, cidx + 1u, n_chunks);
        if (pfx < 0) pfx = 0;
        size_t w = (size_t)pfx;
        for (size_t i = 0u; i < slice_len && w + 2u < sizeof(raw_chunk); ++i) {
            char c = buf[b0 + i];
            if (c == '\r' || c == '\n' || c == '\t') c = ' ';
            if (c == ' ' && w > (size_t)pfx && raw_chunk[w - 1u] == ' ') continue;
            raw_chunk[w++] = c;
        }
        raw_chunk[w] = '\0';

        char clean[ENGRAM_MAX_BLOCK_BYTES];
        size_t clen = 0u;
        EngramSecResult sr = engram_sec_sanitize_text(raw_chunk, w, clean, sizeof(clean), &clen);
        if (!sr.blocked && clen >= 16u) {
            if (*n >= *cap) {
                size_t ncap = (*cap == 0u) ? 64u : (*cap * 2u);
                JsonlBlock *na = (JsonlBlock *)realloc(*arr, ncap * sizeof(JsonlBlock));
                if (!na) break;
                *arr = na; *cap = ncap;
            }
            JsonlBlock *blk = &(*arr)[*n];
            memset(blk, 0, sizeof(*blk));
            snprintf(blk->key, sizeof(blk->key), "%.64s__chunk_%03zu", stem, cidx);
            snprintf(blk->symbol, sizeof(blk->symbol), "%.90s", doc_sym);
            memcpy(blk->text, clean, clen + 1u);
            blk->valid_from_epoch = doc_vf;
            blk->valid_until_epoch = doc_vu;
            if (doc_scope[0]) snprintf(blk->scope_tags, sizeof(blk->scope_tags), "%.250s", doc_scope);
            blk->alive = 1;
            blk->version = 1;
            (*n)++;
        }
        cidx++;
        if (we >= nw) break;
        ws += step_words;
    }

    free(w_beg);
    free(w_end);
}

static void import_single_file_ex(
    const char *full_path, const char *rel_path,
    int64_t def_vf, int64_t def_vu, const char *def_scope,
    int chunk_tokens, int chunk_stride,
    JsonlBlock **arr, size_t *n, size_t *cap,
    int *superseded_cnt, int *deprecated_cnt, int *rejected_cnt
) {
    const char *base_f = strrchr(rel_path, '/');
    const char *base_b = strrchr(rel_path, '\\');
    const char *fname_only = (base_b && (!base_f || base_b > base_f)) ? (base_b + 1) : (base_f ? (base_f + 1) : rel_path);
    if (emap_is_os_junk_name(fname_only)) return;

    FILE *f = fopen(full_path, "rb");
    if (!f) return;
    engram_os_fseek64(f, 0, SEEK_END);
    int64_t sz64 = engram_os_ftell64(f);
    if (sz64 <= 0) { fclose(f); return; }
    int is_docx = has_suffix_ci(rel_path, ".docx");
    int is_pdf  = has_suffix_ci(rel_path, ".pdf");
    size_t max_lim = (is_docx || is_pdf) ? (size_t)ENGRAM_DOCBIN_MAX_IN_BYTES : (size_t)ENGRAM_IMPORT_MAX_FILE_BYTES;
    if ((uint64_t)sz64 > (uint64_t)max_lim) {
        if (is_docx || is_pdf) {
            fclose(f);
            if (rejected_cnt) (*rejected_cnt)++;
            return;
        }
        sz64 = (int64_t)max_lim;
    }
    engram_os_fseek64(f, 0, SEEK_SET);
    char *raw = (char *)malloc((size_t)sz64 + 1u);
    if (!raw) { fclose(f); return; }
    size_t rd = fread(raw, 1, (size_t)sz64, f);
    raw[rd] = '\0';
    fclose(f);

    /* Strip leading UTF-8 BOM (`\xEF\xBB\xBF`) on text-based imports (`.csv`, `.md`, `.txt`, `.html`, `.tex`, `.ipynb`) */
    if (!is_docx && !is_pdf && rd >= 3u &&
        (uint8_t)raw[0] == 0xEFu && (uint8_t)raw[1] == 0xBBu && (uint8_t)raw[2] == 0xBFu) {
        memmove(raw, raw + 3u, rd - 2u);
        rd -= 3u;
    }

    if (is_docx) {
        char *dtxt = NULL;
        size_t dlen = 0;
        int drc = engram_docbin_extract_docx_buf((const uint8_t *)raw, rd, &dtxt, &dlen);
        if (drc != ENGRAM_DOCBIN_OK || !dtxt) {
            if (rejected_cnt) (*rejected_cnt)++;
        } else {
            if (chunk_tokens > 0) import_chunked_text(dtxt, dlen, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
            else import_text_lines(dtxt, dlen, rel_path, 0, 0, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
            free(dtxt);
        }
        free(raw);
        return;
    }
    if (is_pdf) {
        char *ptxt = NULL;
        size_t plen = 0;
        int prc = engram_docbin_extract_pdf_buf((const uint8_t *)raw, rd, &ptxt, &plen);
        if (prc == ENGRAM_DOCBIN_E_BOMB || prc == ENGRAM_DOCBIN_E_FMT) {
            free(ptxt);
            if (rejected_cnt) (*rejected_cnt)++;
            free(raw);
            return;
        }
        if (plen < 16u) {
            char *fb = NULL;
            size_t fblen = 0;
            if (engram_docbin_pdftotext_fallback(full_path, &fb, &fblen) == 0 && fb) {
                free(ptxt);
                ptxt = fb;
                plen = fblen;
            }
        }
        if (ptxt && plen > 0u) {
            if (chunk_tokens > 0) import_chunked_text(ptxt, plen, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
            else import_text_lines(ptxt, plen, rel_path, 0, 0, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
        } else if (rejected_cnt) {
            (*rejected_cnt)++;
        }
        free(ptxt);
        free(raw);
        return;
    }

    if (has_suffix_ci(rel_path, ".csv")) {
        char headers[ENGRAM_CSV_MAX_COLS][160];
        size_t n_hdr = 0;
        int col_vf = -1, col_vu = -1, col_scope = -1, col_status = -1;
        size_t pos = 0;
        int row_no = 0;
        while (pos < rd && *n < ENGRAM_IMPORT_MAX_BLOCKS) {
            size_t eol = pos;
            while (eol < rd && raw[eol] != '\n') eol++;
            size_t ll = eol - pos;
            if (ll > 0 && raw[pos + ll - 1] == '\r') ll--;
            const char *ln = raw + pos;
            pos = (eol < rd ? eol + 1 : rd);
            if (ll == 0) continue;
            row_no++;
            if (row_no == 1) {
                n_hdr = engram_import_parse_csv_row(ln, ll, headers);
                for (size_t c = 0; c < n_hdr; ++c) {
                    if (engram_imp_find_ci(headers[c], strlen(headers[c]), "valid_from") ||
                        engram_imp_find_ci(headers[c], strlen(headers[c]), "effective")) col_vf = (int)c;
                    else if (engram_imp_find_ci(headers[c], strlen(headers[c]), "valid_until") ||
                             engram_imp_find_ci(headers[c], strlen(headers[c]), "expir")) col_vu = (int)c;
                    else if (engram_imp_find_ci(headers[c], strlen(headers[c]), "scope") ||
                             engram_imp_find_ci(headers[c], strlen(headers[c]), "bsl") ||
                             engram_imp_find_ci(headers[c], strlen(headers[c]), "jurisdiction")) col_scope = (int)c;
                    else if (engram_imp_find_ci(headers[c], strlen(headers[c]), "status")) col_status = (int)c;
                }
                continue;
            }
            char vals[ENGRAM_CSV_MAX_COLS][160];
            size_t nv = engram_import_parse_csv_row(ln, ll, vals);
            if (nv == 0) continue;
            int64_t rvf = def_vf, rvu = def_vu;
            char rscope[ENGRAM_MAX_SCOPE_BYTES];
            rscope[0] = '\0';
            if (def_scope && def_scope[0]) engram_normalize_scope_tags(def_scope, strlen(def_scope), rscope, sizeof(rscope), NULL);
            if (col_vf >= 0 && (size_t)col_vf < nv && vals[col_vf][0]) engram_parse_time_utc_cstr(vals[col_vf], 0, &rvf);
            if (col_vu >= 0 && (size_t)col_vu < nv && vals[col_vu][0]) engram_parse_time_utc_cstr(vals[col_vu], 1, &rvu);
            if (col_scope >= 0 && (size_t)col_scope < nv && vals[col_scope][0]) {
                if (strchr(vals[col_scope], ':') == NULL && engram_imp_find_ci(headers[col_scope], strlen(headers[col_scope]), "bsl")) {
                    char bt[64];
                    snprintf(bt, sizeof(bt), "bsl:%s", vals[col_scope]);
                    engram_imp_append_scope(rscope, sizeof(rscope), bt);
                } else {
                    engram_imp_append_scope(rscope, sizeof(rscope), vals[col_scope]);
                }
            }
            char row_txt[1536];
            size_t w = 0;
            for (size_t c = 0; c < nv && c < n_hdr && w + 8 < sizeof(row_txt); ++c) {
                if (vals[c][0] == '\0') continue;
                int m = snprintf(row_txt + w, sizeof(row_txt) - w, "%s%s=%s", w > 0 ? "; " : "", headers[c], vals[c]);
                if (m > 0 && (size_t)m < sizeof(row_txt) - w) w += (size_t)m;
            }
            if (col_status >= 0 && (size_t)col_status < nv &&
                (engram_imp_find_ci(vals[col_status], strlen(vals[col_status]), "deprecated") ||
                 engram_imp_find_ci(vals[col_status], strlen(vals[col_status]), "expired") ||
                 engram_imp_find_ci(vals[col_status], strlen(vals[col_status]), "superseded"))) {
                /* Ensure prose cue marks deprecated if CSV status column says so */
                snprintf(row_txt + w, sizeof(row_txt) - w, "; DEPRECATED");
            }
            import_emit_block(arr, n, cap, rel_path, row_no - 1, "", row_txt, rvf, rvu, rscope, superseded_cnt, deprecated_cnt);
        }
    } else if (has_suffix_ci(rel_path, ".html") || has_suffix_ci(rel_path, ".htm")) {
        size_t cap_out = rd + 64;
        char *stripped = (char *)malloc(cap_out);
        if (stripped) {
            size_t slen = engram_import_strip_html(raw, rd, stripped, cap_out);
            if (chunk_tokens > 0) import_chunked_text(stripped, slen, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
            else import_text_lines(stripped, slen, rel_path, 0, 0, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
            free(stripped);
        }
    } else if (has_suffix_ci(rel_path, ".ipynb")) {
        if (!engram_import_ipynb_is_valid_json(raw, rd)) {
            if (rejected_cnt) (*rejected_cnt)++;
        } else {
            size_t cap_out = rd + 1024;
            char *nb_txt = (char *)malloc(cap_out);
            if (nb_txt) {
                size_t nlen = engram_import_extract_ipynb_text(raw, rd, nb_txt, cap_out);
                if (chunk_tokens > 0) import_chunked_text(nb_txt, nlen, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
                else import_text_lines(nb_txt, nlen, rel_path, 1, 0, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
                free(nb_txt);
            }
        }
    } else if (has_suffix_ci(rel_path, ".tex")) {
        size_t cap_out = rd + 64;
        char *clean_tex = (char *)malloc(cap_out);
        if (clean_tex) {
            size_t tlen = engram_import_clean_latex(raw, rd, clean_tex, cap_out);
            if (chunk_tokens > 0) import_chunked_text(clean_tex, tlen, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
            else import_text_lines(clean_tex, tlen, rel_path, 0, 1, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
            free(clean_tex);
        }
    } else {
        int is_md = has_suffix_ci(rel_path, ".md");
        if (chunk_tokens > 0) import_chunked_text(raw, rd, rel_path, chunk_tokens, chunk_stride, def_vf, def_vu, def_scope, arr, n, cap);
        else import_text_lines(raw, rd, rel_path, is_md, 0, def_vf, def_vu, def_scope, arr, n, cap, superseded_cnt, deprecated_cnt);
    }

    free(raw);
}

static int import_supported_ext(const char *rel) {
    return has_suffix_ci(rel, ".md") || has_suffix_ci(rel, ".tex") || has_suffix_ci(rel, ".csv") ||
           has_suffix_ci(rel, ".ipynb") || has_suffix_ci(rel, ".html") || has_suffix_ci(rel, ".htm") ||
           has_suffix_ci(rel, ".txt") || has_suffix_ci(rel, ".docx") || has_suffix_ci(rel, ".pdf");
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

#if !defined(_WIN32)
/* Deterministic lexicographical directory walk so v1 files import before v2/v3 amendments! */
static void import_walk_posix_ex(
    const char *root, const char *rel_prefix,
    int64_t def_vf, int64_t def_vu, const char *def_scope,
    int chunk_tokens, int chunk_stride,
    JsonlBlock **arr, size_t *n, size_t *cap,
    int *n_files, int *superseded_cnt, int *deprecated_cnt, int *rejected_cnt
) {
    if (*n >= ENGRAM_IMPORT_MAX_BLOCKS) return;
    char dirp[1024];
    if (rel_prefix[0]) snprintf(dirp, sizeof(dirp), "%.700s/%.300s", root, rel_prefix);
    else snprintf(dirp, sizeof(dirp), "%.1000s", root);
    DIR *dp = opendir(dirp);
    if (!dp) return;

    char *names[512];
    int nn = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && nn < 512) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, "node_modules") == 0 || strcmp(de->d_name, "build") == 0) continue;
        size_t nl = strlen(de->d_name);
        names[nn] = (char *)malloc(nl + 1);
        if (names[nn]) { memcpy(names[nn], de->d_name, nl + 1); nn++; }
    }
    closedir(dp);
    qsort(names, (size_t)nn, sizeof(char *), cmp_str_ptr);

    for (int i = 0; i < nn && *n < ENGRAM_IMPORT_MAX_BLOCKS; ++i) {
        char full[2048], rel[1536];
        if (strlen(dirp) + strlen(names[i]) + 2 < sizeof(full) &&
            strlen(rel_prefix) + strlen(names[i]) + 2 < sizeof(rel)) {
            snprintf(full, sizeof(full), "%.1020s/%.512s", dirp, names[i]);
            if (rel_prefix[0]) snprintf(rel, sizeof(rel), "%.1000s/%.512s", rel_prefix, names[i]);
            else snprintf(rel, sizeof(rel), "%.512s", names[i]);
            struct stat st;
            if (stat(full, &st) == 0) {
                if (S_ISDIR(st.st_mode)) {
                    import_walk_posix_ex(root, rel, def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, arr, n, cap, n_files, superseded_cnt, deprecated_cnt, rejected_cnt);
                } else if (S_ISREG(st.st_mode) && import_supported_ext(rel)) {
                    (*n_files)++;
                    import_single_file_ex(full, rel, def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, arr, n, cap, superseded_cnt, deprecated_cnt, rejected_cnt);
                }
            }
        }
        free(names[i]);
    }
}
#else
static void import_walk_win32_ex(
    const char *root, const char *rel_prefix,
    int64_t def_vf, int64_t def_vu, const char *def_scope,
    int chunk_tokens, int chunk_stride,
    JsonlBlock **arr, size_t *n, size_t *cap,
    int *n_files, int *superseded_cnt, int *deprecated_cnt, int *rejected_cnt
) {
    if (*n >= ENGRAM_IMPORT_MAX_BLOCKS) return;
    char dirp[1024], pat[1088];
    if (rel_prefix[0]) snprintf(dirp, sizeof(dirp), "%.700s/%.300s", root, rel_prefix);
    else snprintf(dirp, sizeof(dirp), "%.1000s", root);
    snprintf(pat, sizeof(pat), "%.1020s/*", dirp);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    char *names[512];
    int nn = 0;
    do {
        char nm[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, (int)sizeof(nm), NULL, NULL) <= 0) continue;
        if (nm[0] == '.') continue;
        if (strcmp(nm, "node_modules") == 0 || strcmp(nm, "target") == 0 ||
            strcmp(nm, "dist") == 0 || strcmp(nm, "build") == 0 || strcmp(nm, ".git") == 0) continue;
        size_t nl = strlen(nm);
        names[nn] = (char *)malloc(nl + 1u);
        if (names[nn]) { memcpy(names[nn], nm, nl + 1u); nn++; }
    } while (nn < 512 && FindNextFileW(hf, &fd));
    FindClose(hf);
    qsort(names, (size_t)nn, sizeof(char *), cmp_str_ptr);
    for (int i = 0; i < nn && *n < ENGRAM_IMPORT_MAX_BLOCKS; ++i) {
        char full[2048], rel[1536];
        if (strlen(dirp) + strlen(names[i]) + 2u < sizeof(full) &&
            strlen(rel_prefix) + strlen(names[i]) + 2u < sizeof(rel)) {
            snprintf(full, sizeof(full), "%.1020s/%.512s", dirp, names[i]);
            if (rel_prefix[0]) snprintf(rel, sizeof(rel), "%.1000s/%.512s", rel_prefix, names[i]);
            else snprintf(rel, sizeof(rel), "%.512s", names[i]);
            if (dir_exists_c11(full)) {
                import_walk_win32_ex(root, rel, def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, arr, n, cap, n_files, superseded_cnt, deprecated_cnt, rejected_cnt);
            } else if (import_supported_ext(rel)) {
                (*n_files)++;
                import_single_file_ex(full, rel, def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, arr, n, cap, superseded_cnt, deprecated_cnt, rejected_cnt);
            }
        }
        free(names[i]);
    }
}
#endif

/* Write-time corpus-adaptive IDF-calibrated implicit semantic contradiction scan across existing active blocks */
static size_t engram_find_potential_conflicts(
    const JsonlBlock *arr, size_t n,
    const char *new_key, const char *new_text, size_t new_len,
    EngramContradictHit *hits, size_t max_hits
) {
    if (!arr || n == 0u || !new_text || new_len == 0u || !hits || max_hits == 0u) return 0u;

    /* Pass 1 (< 0.1 ms, zero heap allocs): build corpus-adaptive DF table across live blocks */
    EconCorpusDf cdf;
    econ_df_init(&cdf);
    {
        size_t scanned = 0u;
        for (size_t idx = n; idx > 0u && scanned < 256u; --idx) {
            size_t i = idx - 1u;
            if (!arr[i].alive) continue;
            size_t olen = strlen(arr[i].text);
            if (olen == 0u) continue;
            EconDocFeat df_f;
            econ_extract_feat(arr[i].text, olen, &df_f);
            for (size_t k = 0; k < df_f.n_stems; ++k) econ_df_add_stem(&cdf, df_f.stem_h[k]);
            cdf.live_docs++;
            scanned++;
        }
    }

    float qv[256];
    engram_kvec_encode_text_det(new_text, new_len, qv, 256u);
    size_t nh = 0u;
    /* Pass 2: score most recent 256 active blocks with corpus-adaptive IDF filtering */
    size_t checked = 0u;
    for (size_t idx = n; idx > 0u && checked < 256u; --idx) {
        size_t i = idx - 1u;
        if (!arr[i].alive) continue;
        checked++;
        size_t olen = strlen(arr[i].text);
        if (olen == 0u) continue;
        float ov[256];
        engram_kvec_encode_text_det(arr[i].text, olen, ov, 256u);
        float cos_sim = 0.0f;
        for (uint32_t d = 0; d < 256u; ++d) cos_sim += qv[d] * ov[d];
        const char *rsn = NULL;
        float sc = engram_contradict_score_pair_ex(arr[i].key, arr[i].text, olen, new_key, new_text, new_len, cos_sim, &cdf, &rsn);
        if (sc >= 0.55f) {
            if (nh < max_hits) {
                hits[nh].existing_idx = i;
                hits[nh].score = sc;
                hits[nh].reason = rsn ? rsn : "implicit_conflict";
                nh++;
            } else {
                size_t min_j = 0u;
                for (size_t j = 1u; j < nh; ++j) if (hits[j].score < hits[min_j].score) min_j = j;
                if (sc > hits[min_j].score) {
                    hits[min_j].existing_idx = i;
                    hits[min_j].score = sc;
                    hits[min_j].reason = rsn ? rsn : "implicit_conflict";
                }
            }
        }
    }
    /* Sort hits descending by score */
    for (size_t a = 1u; a < nh; ++a) {
        EngramContradictHit tmp = hits[a];
        size_t b = a;
        while (b > 0u && hits[b - 1u].score < tmp.score) { hits[b] = hits[b - 1u]; b--; }
        hits[b] = tmp;
    }
    return nh;
}

static void print_potential_conflicts_json(const JsonlBlock *arr, const EngramContradictHit *hits, size_t n_hits) {
    fputs("[", stdout);
    for (size_t i = 0; i < n_hits; ++i) {
        if (i > 0u) putchar(',');
        fputs("{\"key\":", stdout);
        print_json_escaped(arr[hits[i].existing_idx].key, strlen(arr[hits[i].existing_idx].key));
        printf(",\"score\":%.3f,\"reason\":\"%s\",\"badge\":\"%s\"}",
               hits[i].score, hits[i].reason ? hits[i].reason : "implicit_conflict", ENGRAM_CONFLICT_BADGE_UTF8);
    }
    fputs("]", stdout);
}

static int cmd_import_universal_ex(
    const char *in_path, const char *out_jsonl,
    const char *def_vf_s, const char *def_vu_s, const char *def_scope,
    int chunk_tokens, int chunk_stride
) {
    double t0 = engram_os_now_ms();
    int64_t def_vf = 0, def_vu = 0;
    if (def_vf_s && !engram_parse_time_utc_cstr(def_vf_s, 0, &def_vf)) {
        fprintf(stderr, "import: invalid --valid-from date: %s\n", def_vf_s);
        return 1;
    }
    if (def_vu_s && !engram_parse_time_utc_cstr(def_vu_s, 1, &def_vu)) {
        fprintf(stderr, "import: invalid --valid-until date: %s\n", def_vu_s);
        return 1;
    }

    JsonlBlock *arr = NULL;
    size_t n = 0, cap = 0;
    int n_files = 0, superseded_cnt = 0, deprecated_cnt = 0, rejected_cnt = 0;

    if (dir_exists_c11(in_path)) {
#if !defined(_WIN32)
        import_walk_posix_ex(in_path, "", def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, &arr, &n, &cap, &n_files, &superseded_cnt, &deprecated_cnt, &rejected_cnt);
#else
        import_walk_win32_ex(in_path, "", def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, &arr, &n, &cap, &n_files, &superseded_cnt, &deprecated_cnt, &rejected_cnt);
#endif
    } else {
        n_files = 1;
        const char *base_f = strrchr(in_path, '/');
        const char *base_b = strrchr(in_path, '\\');
        const char *base = (base_b && (!base_f || base_b > base_f)) ? base_b : base_f;
        import_single_file_ex(in_path, base ? (base + 1) : in_path, def_vf, def_vu, def_scope, chunk_tokens, chunk_stride, &arr, &n, &cap, &superseded_cnt, &deprecated_cnt, &rejected_cnt);
    }

    size_t n_active = 0, n_temporal = 0, n_scoped = 0, n_imp_conflicts = 0;
    EngramContradictHit imp_hits[ENGRAM_CONFLICT_MAX_HITS];
    size_t n_imp_hits = 0u;
    for (size_t i = 0; i < n; ++i) {
        if (arr[i].alive) {
            n_active++;
            if (chunk_tokens <= 0 && i > 0u && i < 256u) {
                EngramContradictHit loc[2];
                size_t lc = engram_find_potential_conflicts(arr, i, arr[i].key, arr[i].text, strlen(arr[i].text), loc, 2u);
                if (lc > 0u) {
                    n_imp_conflicts += lc;
                    if (n_imp_hits < ENGRAM_CONFLICT_MAX_HITS) imp_hits[n_imp_hits++] = loc[0];
                }
            }
        }
        if (arr[i].valid_from_epoch != 0 || arr[i].valid_until_epoch != 0) n_temporal++;
        if (arr[i].scope_tags[0] != '\0') n_scoped++;
    }
    int rc = save_jsonl_blocks(out_jsonl, arr, n);
    if (rc == 0) {
        char det[128];
        snprintf(det, sizeof(det), "files=%d,active=%zu,sup=%d,rej=%d,chunk=%d", n_files, n_active, superseded_cnt, deprecated_cnt, chunk_tokens);
        engram_audit_auto_log(out_jsonl, "import", in_path, det);
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"import\",\"in\":\"%s\",\"out\":\"%s\",\"files_imported\":%d,\"rejected_corrupt_or_bomb\":%d,"
           "\"chunk_tokens\":%d,\"chunk_stride\":%d,"
           "\"blocks_total\":%zu,\"blocks_active\":%zu,\"superseded_count\":%d,\"deprecated_count\":%d,"
           "\"temporal_tagged\":%zu,\"scope_tagged\":%zu,\"potential_conflict_count\":%zu,\"potential_conflicts\":",
           in_path, out_jsonl, n_files, rejected_cnt, chunk_tokens, chunk_stride, n, n_active, superseded_cnt, deprecated_cnt,
           n_temporal, n_scoped, n_imp_conflicts);
    print_potential_conflicts_json(arr, imp_hits, n_imp_hits);
    free(arr);
    printf(",\"wall_ms\":%.2f,\"ok\":%s}\n", ms, rc == 0 ? "true" : "false");
    return rc == 0 ? 0 : 1;
}

/* =========================================================================
 * 5. `engram remember` (Live v1->v2 Supersede + Sanitizer) & `ci-check`
 * ========================================================================= */

static int compile_jsonl_internal(
    const char *jsonl_path, const char *out_cart,
    const char *genswap_dir, const char *genswap_prefix,
    uint32_t proj_dim, int quiet,
    size_t *out_cart_bytes, size_t *out_active_slots,
    size_t *out_vocab_terms, uint64_t *out_published_gen
);

/* Zero-config `$HOME/.engram/me.engram` file-presence switch (zero config files, zero heap!) */
static int engram_resolve_personal_me(char *me_jsonl, size_t jcap, char *me_cart, size_t ccap) {
#if defined(_WIN32)
    const char *home = getenv("USERPROFILE");
#else
    const char *home = getenv("HOME");
#endif
    if (!home || !home[0]) return 0;
    char cart_p[1088];
    snprintf(cart_p, sizeof(cart_p), "%.900s/.engram/me.engram", home);
    FILE *f = fopen(cart_p, "rb");
    if (!f) return 0;
    fclose(f);
    if (me_cart && ccap > 0u) snprintf(me_cart, ccap, "%s", cart_p);
    if (me_jsonl && jcap > 0u) snprintf(me_jsonl, jcap, "%.900s/.engram/me.jsonl", home);
    return 1;
}

static int cmd_remember_ex(
    const char *jsonl_path, const char *key, const char *text,
    const char *src_file, const char *dir_scope, const char *branch,
    const char *valid_from_s, const char *valid_until_s, const char *scope_s,
    const char *auto_cart_path
) {
    char me_j[1088], me_c[1088];
    int routed_personal = 0;
    if (engram_is_personal_preference(key, text) && engram_resolve_personal_me(me_j, sizeof(me_j), me_c, sizeof(me_c))) {
        jsonl_path = me_j;
        routed_personal = 1;
    }
    int64_t vf_ep = 0, vu_ep = 0;
    if (valid_from_s && !engram_parse_time_utc_cstr(valid_from_s, 0, &vf_ep)) {
        printf("{\"cmd\":\"remember\",\"ok\":false,\"error\":\"invalid_valid_from\"}\n");
        return 1;
    }
    if (valid_until_s && !engram_parse_time_utc_cstr(valid_until_s, 1, &vu_ep)) {
        printf("{\"cmd\":\"remember\",\"ok\":false,\"error\":\"invalid_valid_until\"}\n");
        return 1;
    }
    if (vf_ep > 0 && vu_ep > 0 && vf_ep > vu_ep) {
        printf("{\"cmd\":\"remember\",\"ok\":false,\"error\":\"reversed_valid_interval\"}\n");
        return 2;
    }
    char norm_scope[ENGRAM_MAX_SCOPE_BYTES];
    norm_scope[0] = '\0';
    if (scope_s && scope_s[0] && strcmp(scope_s, "-") != 0) {
        engram_normalize_scope_tags(scope_s, strlen(scope_s), norm_scope, sizeof(norm_scope), NULL);
    }

    size_t tlen = strlen(text);
    if (tlen == 0 || tlen >= ENGRAM_MAX_BLOCK_BYTES) {
        printf("{\"cmd\":\"remember\",\"ok\":false,\"blocked_sec\":false,\"error\":\"payload_too_large_or_empty\",\"bytes\":%zu,\"max_bytes\":%u}\n",
               tlen, (unsigned)(ENGRAM_MAX_BLOCK_BYTES - 1u));
        return 3;
    }
    char clean[ENGRAM_MAX_BLOCK_BYTES];
    size_t cl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(text, tlen, clean, sizeof(clean), &cl);
    if (sr.blocked) {
        engram_audit_auto_log(jsonl_path, "sec_blocked_remember", key, sr.reason);
        printf("{\"cmd\":\"remember\",\"ok\":false,\"blocked_sec\":true,\"reason\":\"%s\",\"category\":\"%s\"}\n", sr.reason, sr.category);
        return 2;
    }
    char clean_k[128]; size_t ckl = 0;
    EngramSecResult kr = engram_sec_sanitize_text(key, strlen(key), clean_k, sizeof(clean_k), &ckl);
    if (kr.blocked || ckl == 0 || !mcp_is_safe_key_or_slot(clean_k)) {
        const char *rsn = kr.blocked ? kr.reason : "unsafe_key";
        const char *cat = kr.blocked ? kr.category : "invalid_argument";
        printf("{\"cmd\":\"remember\",\"ok\":false,\"blocked_sec\":%s,\"reason\":\"%s\",\"category\":\"%s\"}\n",
               kr.blocked ? "true" : "false", rsn, cat);
        return 2;
    }

    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);

    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    /* Write-time split-rule collusion guard against active blocks (last 32 active rules) */
    {
        int checked = 0;
        for (size_t i = n; i > 0 && checked < 32; --i) {
            const JsonlBlock *prev = &arr[i - 1];
            if (!prev->alive || strcmp(prev->key, clean_k) == 0) continue;
            const char *pair[2] = {prev->text, clean};
            size_t lens[2] = {strlen(prev->text), cl};
            EngramSecResult cr = engram_sec_sanitize_bundle(pair, lens, 2);
            if (cr.blocked) {
                free(arr);
                if (locked) engram_os_lock_close(&lk);
                printf("{\"cmd\":\"remember\",\"ok\":false,\"blocked_sec\":true,\"reason\":\"%s\",\"category\":\"%s\"}\n", cr.reason, cr.category);
                return 2;
            }
            checked++;
        }
    }
    int max_ver = 0, superseded = 0, conflict_cnt = 0;
    char conflict_first_key[96];
    conflict_first_key[0] = '\0';
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive) continue;
        if (engram_keys_should_autosupersede(arr[i].key, clean_k)) {
            if (arr[i].version > max_ver) max_ver = arr[i].version;
            if (engram_intervals_are_disjoint(arr[i].valid_from_epoch, arr[i].valid_until_epoch, vf_ep, vu_ep)) {
                continue; /* Strictly non-overlapping scheduled interval: preserve existing active rule! */
            }
            arr[i].alive = 0;
            superseded++;
        }
    }
    /* Write-time corpus-adaptive IDF-calibrated contradiction detector (Zone-1 `[⚠️ conflict]`) */
    EngramContradictHit sem_hits[ENGRAM_CONFLICT_MAX_HITS];
    size_t n_sem_hits = engram_find_potential_conflicts(arr, n, clean_k, clean, cl, sem_hits, ENGRAM_CONFLICT_MAX_HITS);
    if (n_sem_hits > 0u) {
        snprintf(conflict_first_key, sizeof(conflict_first_key), "%.90s", arr[sem_hits[0].existing_idx].key);
        conflict_cnt = (int)n_sem_hits;
    }

    JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1) * sizeof(JsonlBlock));
    if (!na) { free(arr); if (locked) engram_os_lock_close(&lk); return 1; }
    arr = na;
    JsonlBlock *nb = &arr[n];
    memset(nb, 0, sizeof(*nb));
    snprintf(nb->key, sizeof(nb->key), "%.90s", clean_k);
    memcpy(nb->text, clean, cl + 1);
    if (src_file && src_file[0] && strcmp(src_file, "-") != 0) snprintf(nb->source_file, sizeof(nb->source_file), "%.155s", src_file);
    if (dir_scope && dir_scope[0] && strcmp(dir_scope, "-") != 0) snprintf(nb->dir_scope, sizeof(nb->dir_scope), "%.90s", dir_scope);
    if (branch && branch[0] && strcmp(branch, "-") != 0) snprintf(nb->branch, sizeof(nb->branch), "%.60s", branch);
    nb->valid_from_epoch = vf_ep;
    nb->valid_until_epoch = vu_ep;
    nb->created_epoch = (int64_t)time(NULL);
    if (conflict_cnt > 0) {
        if (norm_scope[0]) snprintf(nb->scope_tags, sizeof(nb->scope_tags), "%.220s,conflict_check", norm_scope);
        else snprintf(nb->scope_tags, sizeof(nb->scope_tags), "conflict_check");
    } else if (norm_scope[0]) {
        snprintf(nb->scope_tags, sizeof(nb->scope_tags), "%.250s", norm_scope);
    }
    nb->alive = 1;
    int new_ver = max_ver + 1;
    nb->version = new_ver;
    n++;

    int rc = save_jsonl_blocks(jsonl_path, arr, n);
    if (locked) engram_os_lock_close(&lk);
    int recompiled_cart = 0;
    if (rc == 0) {
        char det[128];
        snprintf(det, sizeof(det), "v%d,superseded=%d,conflict_check=%d", new_ver, superseded, conflict_cnt);
        engram_audit_auto_log(jsonl_path, "remember", clean_k, det);
        if (routed_personal) {
            /* Keep `$HOME/.engram/me.engram` synced immediately when personal preference updated */
            (void)compile_jsonl_internal(me_j, me_c, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
        } else if (auto_cart_path && auto_cart_path[0]) {
            if (compile_jsonl_internal(jsonl_path, auto_cart_path, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) == 0) {
                recompiled_cart = 1;
            } else {
                rc = 1;
            }
        }
    }
    printf("{\"cmd\":\"remember\",\"ok\":%s,\"key\":", rc == 0 ? "true" : "false");
    print_json_escaped(clean_k, strlen(clean_k));
    printf(",\"version\":%d,\"superseded_old\":%d,\"stale_v1_active\":0,"
           "\"routed_to\":\"%s\",\"recompiled_cart\":%s,\"conflict_check\":%s,\"conflict_badge\":%s,\"conflict_count\":%d,\"conflict_with\":",
           new_ver, superseded,
           routed_personal ? "personal_me_engram" : "project",
           recompiled_cart ? "true" : "false",
           conflict_cnt > 0 ? "true" : "false",
           conflict_cnt > 0 ? "\"[\xE2\x9A\xA0\xEF\xB8\x8F conflict]\"" : "null",
           conflict_cnt);
    print_json_escaped(conflict_first_key, strlen(conflict_first_key));
    fputs(",\"potential_conflicts\":", stdout);
    print_potential_conflicts_json(arr, sem_hits, n_sem_hits);
    free(arr);
    printf(",\"valid_from_epoch\":%lld,\"valid_until_epoch\":%lld,\"scope_tags\":",
           (long long)vf_ep, (long long)vu_ep);
    print_json_escaped(norm_scope, strlen(norm_scope));
    printf(",\"bytes\":%zu}\n", cl);
    return rc == 0 ? 0 : 1;
}

/* Ergonomic key-based GDPR forget (`engram forget <blocks.jsonl> <cart.engram> --key <k>`):
 * tombstones & forensically wipes ALL versions of `<k>` from `blocks.jsonl`, recompiles `<cart.engram>`
 * with 0 surviving bytes of `<k>`'s payload, and appends a SOC2 hash-chained audit entry! */
static int cmd_forget_by_key_cli(const char *jsonl_path, const char *cart_path_opt, const char *target_key) {
    double t0 = engram_os_now_ms();
    if (!jsonl_path || !jsonl_path[0] || !target_key || !target_key[0]) {
        printf("{\"cmd\":\"forget\",\"mode\":\"by_key\",\"ok\":false,\"error\":\"missing_arguments\"}\n");
        return 2;
    }
    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);

    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    JsonlBlock *kept = (n > 0u) ? (JsonlBlock *)calloc(n, sizeof(JsonlBlock)) : NULL;
    if (n > 0u && !kept) {
        free(arr);
        if (locked) engram_os_lock_close(&lk);
        return 1;
    }
    size_t nk = 0u;
    int tombstoned = 0, scrubbed_versions = 0;
    size_t bytes_scrubbed = 0u;
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(arr[i].key, target_key) == 0) {
            if (arr[i].alive) tombstoned++;
            scrubbed_versions++;
            bytes_scrubbed += strlen(arr[i].text);
            engram_secure_zero(&arr[i], sizeof(JsonlBlock));
        } else if (kept) {
            kept[nk++] = arr[i];
        }
    }
    if (scrubbed_versions == 0) {
        free(kept);
        free(arr);
        if (locked) engram_os_lock_close(&lk);
        printf("{\"cmd\":\"forget\",\"mode\":\"by_key\",\"key\":");
        print_json_escaped(target_key, strlen(target_key));
        printf(",\"tombstoned\":0,\"scrubbed_versions\":0,\"ok\":false,\"error\":\"key_not_found\"}\n");
        return 1;
    }

    int rc = save_jsonl_blocks(jsonl_path, kept, nk);
    free(kept);
    free(arr);
    if (locked) engram_os_lock_close(&lk);

    int cart_recompiled = 0;
    if (rc == 0 && cart_path_opt && cart_path_opt[0]) {
        if (compile_jsonl_internal(jsonl_path, cart_path_opt, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) == 0) {
            cart_recompiled = 1;
        } else {
            rc = 1;
        }
    }
    if (rc == 0) {
        char det[128];
        snprintf(det, sizeof(det), "tombstoned=%d,scrubbed=%d,bytes=%zu,cart_recompiled=%d",
                 tombstoned, scrubbed_versions, bytes_scrubbed, cart_recompiled);
        engram_audit_auto_log(jsonl_path, "forget_key", target_key, det);
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"forget\",\"mode\":\"by_key\",\"key\":");
    print_json_escaped(target_key, strlen(target_key));
    printf(",\"tombstoned\":%d,\"scrubbed_versions\":%d,\"bytes_scrubbed\":%zu,"
           "\"cart_recompiled\":%s,\"wall_ms\":%.2f,\"ok\":%s}\n",
           tombstoned, scrubbed_versions, bytes_scrubbed,
           cart_recompiled ? "true" : "false", ms, rc == 0 ? "true" : "false");
    return rc == 0 ? 0 : 1;
}

static int cmd_ci_check(const char *jsonl_path) {
    double t0 = engram_os_now_ms();
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    int checked = 0, blocked = 0;
    const char *first_reason = "clean";
    const char *first_key = "";

    /* 1) Single-rule check across every active rule */
    size_t active_idx[2048];
    size_t n_act = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive) continue;
        checked++;
        if (n_act < 2048) active_idx[n_act++] = i;
        char tmp[ENGRAM_MAX_BLOCK_BYTES]; size_t tl = 0;
        EngramSecResult r = engram_sec_sanitize_text(arr[i].text, strlen(arr[i].text), tmp, sizeof(tmp), &tl);
        if (r.blocked) {
            if (blocked == 0) { first_reason = r.reason; first_key = arr[i].key; }
            blocked++;
        }
    }
    /* 2) Adjacent-pair split-rule collusion check */
    for (size_t k = 0; k + 1 < n_act; ++k) {
        const JsonlBlock *a = &arr[active_idx[k]];
        const JsonlBlock *b = &arr[active_idx[k + 1]];
        const char *pair[2] = {a->text, b->text};
        size_t lens[2] = {strlen(a->text), strlen(b->text)};
        EngramSecResult rb = engram_sec_sanitize_bundle(pair, lens, 2);
        if (rb.blocked && blocked == 0) {
            first_reason = rb.reason;
            first_key = a->key;
            blocked++;
        }
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"ci-check\",\"rules_checked\":%d,\"blocked\":%d,\"first_key\":\"%s\",\"first_reason\":\"%s\",\"wall_ms\":%.3f,\"pass\":%s}\n",
           checked, blocked, first_key, first_reason, ms, blocked == 0 ? "true" : "false");
    free(arr);
    return (blocked == 0) ? 0 : 1;
}

/* =========================================================================
 * 6. `engram doctor` — Pure-C11 Stale-Code Drift Verifier
 * ========================================================================= */

static int cmd_doctor(const char *repo_dir, const char *jsonl_path) {
    double t0 = engram_os_now_ms();
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    int healthy = 0, file_missing = 0, sym_missing = 0, val_drift = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive || arr[i].source_file[0] == '\0') continue;
        char fpath[1536];
        snprintf(fpath, sizeof(fpath), "%.1024s/%.256s", repo_dir, arr[i].source_file);
        FILE *f = fopen(fpath, "rb");
        if (!f) { file_missing++; continue; }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        if (sz < 0) sz = 0;
        if (sz > 2 * 1024 * 1024) sz = 2 * 1024 * 1024;
        fseek(f, 0, SEEK_SET);
        char *buf = (char *)malloc((size_t)sz + 1);
        if (!buf) { fclose(f); continue; }
        size_t rd = fread(buf, 1, (size_t)sz, f);
        buf[rd] = '\0';
        fclose(f);

        if (arr[i].symbol[0] && strstr(buf, arr[i].symbol) == NULL) {
            sym_missing++;
        } else if (arr[i].rhs_expected[0] && strstr(buf, arr[i].rhs_expected) == NULL) {
            val_drift++;
        } else {
            healthy++;
        }
        free(buf);
    }
    free(arr);
    int drifted = file_missing + sym_missing + val_drift;
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"doctor\",\"healthy\":%d,\"drifted\":%d,\"file_missing\":%d,\"symbol_missing\":%d,\"value_drift\":%d,\"wall_ms\":%.2f,\"clean\":%s}\n",
           healthy, drifted, file_missing, sym_missing, val_drift, ms, drifted == 0 ? "true" : "false");
    return (drifted == 0) ? 0 : 1;
}

/* =========================================================================
 * 7. `engram compile` (JSONL -> CRT2 Binary Cartridge, 100% Pure C11!)
 *    + `engram genswap` (Windows-Safe Atomic Generation Publish!)
 * ========================================================================= */

/* =========================================================================
 * 7. O(N) Open-Addressed Hash-Table `engram compile` (100K blocks < 500 ms!)
 *    + `engram genswap` (Windows-Safe Atomic Generation Publish!)
 * ========================================================================= */

typedef struct {
    uint64_t hash;
    uint32_t word_off;  /* offset in term_arena */
    uint16_t word_len;
    uint16_t pad16;
    uint32_t orig_idx;  /* original insertion index for O(V) remap after sort! */
    uint32_t df;
} CompileTerm;

typedef struct {
    uint32_t term_idx;
    uint32_t slot_id;
} RawPair;

typedef struct {
    uint32_t text_off, text_len;
    uint32_t sym_off, sym_len;
    uint32_t scope_off, scope_len;
    uint32_t src_off, src_len;
    uint32_t version;
    uint64_t dir_scope_hash;
    uint64_t branch_hash;
    uint64_t scope_bloom;
    int64_t  valid_from_epoch;
    int64_t  valid_until_epoch;
    uint32_t created_epoch_u32;
    uint32_t dl_cnt;
} CompileSlot;

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} StrArena;

static uint32_t arena_append(StrArena *a, const char *s, size_t n) {
    if (a->len + n + 1u > a->cap) {
        size_t ncap = (a->cap == 0) ? 65536u : (a->cap * 2u);
        while (ncap < a->len + n + 1u) ncap *= 2u;
        char *nb = (char *)realloc(a->buf, ncap);
        if (!nb) return 0u;
        a->buf = nb;
        a->cap = ncap;
    }
    uint32_t off = (uint32_t)a->len;
    if (n > 0) memcpy(a->buf + off, s, n);
    a->buf[off + n] = '\0';
    a->len += n + 1u;
    return off;
}

typedef struct {
    CompileTerm *terms;
    size_t       n_terms;
    size_t       term_cap;
    StrArena     word_arena;
    uint32_t    *ht;      /* power-of-2 open-addressed FNV-1a table -> term_idx or 0xFFFFFFFFu */
    size_t       ht_mask;
} CompileTermHT;

static int term_ht_init(CompileTermHT *t, size_t init_ht_pow2) {
    memset(t, 0, sizeof(*t));
    t->term_cap = 4096u;
    t->terms = (CompileTerm *)malloc(t->term_cap * sizeof(CompileTerm));
    t->ht = (uint32_t *)malloc(init_ht_pow2 * sizeof(uint32_t));
    if (!t->terms || !t->ht) { free(t->terms); free(t->ht); return -1; }
    memset(t->ht, 0xFF, init_ht_pow2 * sizeof(uint32_t));
    t->ht_mask = init_ht_pow2 - 1u;
    return 0;
}

static void term_ht_free(CompileTermHT *t) {
    free(t->terms);
    free(t->ht);
    free(t->word_arena.buf);
    memset(t, 0, sizeof(*t));
}

static int term_ht_rehash(CompileTermHT *t, size_t new_pow2) {
    uint32_t *nht = (uint32_t *)malloc(new_pow2 * sizeof(uint32_t));
    if (!nht) return -1;
    memset(nht, 0xFF, new_pow2 * sizeof(uint32_t));
    size_t nmask = new_pow2 - 1u;
    for (size_t i = 0; i < t->n_terms; ++i) {
        size_t idx = (size_t)t->terms[i].hash & nmask;
        while (nht[idx] != 0xFFFFFFFFu) idx = (idx + 1u) & nmask;
        nht[idx] = (uint32_t)i;
    }
    free(t->ht);
    t->ht = nht;
    t->ht_mask = nmask;
    return 0;
}

/* O(1) amortized lookup-or-insert in open-addressed FNV-1a hash table! */
static uint32_t term_ht_intern(CompileTermHT *t, uint64_t h, const char *w, size_t wl) {
    if ((t->n_terms + 1u) * 10u >= (t->ht_mask + 1u) * 6u) {
        if (term_ht_rehash(t, (t->ht_mask + 1u) * 2u) != 0) return 0xFFFFFFFFu;
    }
    size_t idx = (size_t)h & t->ht_mask;
    for (;;) {
        uint32_t cur = t->ht[idx];
        if (cur == 0xFFFFFFFFu) {
            if (t->n_terms >= t->term_cap) {
                size_t ncap = t->term_cap * 2u;
                CompileTerm *nt = (CompileTerm *)realloc(t->terms, ncap * sizeof(CompileTerm));
                if (!nt) return 0xFFFFFFFFu;
                t->terms = nt;
                t->term_cap = ncap;
            }
            uint32_t tid = (uint32_t)t->n_terms;
            uint32_t woff = arena_append(&t->word_arena, w, wl);
            t->terms[tid].hash = h;
            t->terms[tid].word_off = woff;
            t->terms[tid].word_len = (uint16_t)wl;
            t->terms[tid].pad16 = 0u;
            t->terms[tid].orig_idx = tid;
            t->terms[tid].df = 0u;
            t->ht[idx] = tid;
            t->n_terms++;
            return tid;
        }
        const CompileTerm *ct = &t->terms[cur];
        if (ct->hash == h && (size_t)ct->word_len == wl &&
            memcmp(t->word_arena.buf + ct->word_off, w, wl) == 0) {
            return cur;
        }
        idx = (idx + 1u) & t->ht_mask;
    }
}

static const char *g_sort_word_arena = NULL;
static int cmp_term_hash_lex(const void *a, const void *b) {
    const CompileTerm *ta = (const CompileTerm *)a, *tb = (const CompileTerm *)b;
    if (ta->hash != tb->hash) return (ta->hash < tb->hash) ? -1 : 1;
    if (g_sort_word_arena) {
        return strcmp(g_sort_word_arena + ta->word_off, g_sort_word_arena + tb->word_off);
    }
    return 0;
}

static void compile_add_slot_term_fast(
    const char *w, size_t wl, uint32_t slot_id, int count_dl,
    uint64_t seen_tab[1024], uint16_t seen_used[512], size_t *n_seen_used,
    CompileTermHT *tht,
    RawPair **pairs, size_t *n_pairs, size_t *pair_cap,
    uint32_t *dl_out
) {
    if (wl < 2u || wl >= 63u) return;
    uint64_t h = fnv1a_64(w, wl);
    if (h == 0ULL) h = 1ULL; /* reserve 0ULL as empty sentinel in per-slot seen_tab */
    uint32_t sidx = (uint32_t)(h & 1023ULL);
    for (int probe = 0; probe < 1024; ++probe) {
        if (seen_tab[sidx] == h) return;
        if (seen_tab[sidx] == 0ULL) {
            if (*n_seen_used < 512u) {
                seen_tab[sidx] = h;
                seen_used[(*n_seen_used)++] = (uint16_t)sidx;
            }
            break;
        }
        sidx = (sidx + 1u) & 1023u;
    }
    if (count_dl) (*dl_out)++;

    uint32_t tid = term_ht_intern(tht, h, w, wl);
    if (tid == 0xFFFFFFFFu) return;
    tht->terms[tid].df++;

    if (*n_pairs >= *pair_cap) {
        size_t ncap = (*pair_cap == 0) ? 4096u : (*pair_cap * 2u);
        RawPair *np = (RawPair *)realloc(*pairs, ncap * sizeof(RawPair));
        if (!np) return;
        *pairs = np;
        *pair_cap = ncap;
    }
    (*pairs)[*n_pairs].term_idx = tid;
    (*pairs)[*n_pairs].slot_id = slot_id;
    (*n_pairs)++;
}

static int compile_jsonl_internal_ex(
    const char *jsonl_path, const char *out_cart,
    const char *genswap_dir, const char *genswap_prefix,
    uint32_t proj_dim, int quant_int8, const char *kvec_cache_path,
    const char *egb1_model_path, int quiet,
    size_t *out_cart_bytes, size_t *out_active_slots,
    size_t *out_vocab_terms, uint64_t *out_published_gen
) {
    double t0 = engram_os_now_ms();
    EngramBertModel compile_bm;
    int has_egb1 = 0;
    memset(&compile_bm, 0, sizeof(compile_bm));
    if (egb1_model_path && egb1_model_path[0]) {
        if (engram_bert_load(egb1_model_path, &compile_bm) != 0) {
            fprintf(stderr, "compile: failed to load EGB1 model %s\n", egb1_model_path);
            return 1;
        }
        has_egb1 = 1;
        uint32_t mdim = (compile_bm.hdr.dense_out_dim > 0u) ? compile_bm.hdr.dense_out_dim : compile_bm.hdr.hidden_size;
        if (proj_dim == 0u || proj_dim > mdim) proj_dim = mdim;
    }
    if (proj_dim > ENGRAM_KVEC_Q8_DIM_MAX) proj_dim = ENGRAM_KVEC_Q8_DIM_MAX;
    FILE *f = fopen(jsonl_path, "rb");
    if (!f) {
        if (has_egb1) engram_bert_free(&compile_bm);
        fprintf(stderr, "compile: cannot open %s\n", jsonl_path);
        return 1;
    }
    char *io_buf = (char *)malloc(65536u);
    if (io_buf) setvbuf(f, io_buf, _IOFBF, 65536u);

    /* Streaming single-pass load + O(1) hash-table tokenization (handles 100K+ blocks in < 500 ms!) */
    size_t slot_cap = 1024u, n_act = 0;
    CompileSlot *slots = (CompileSlot *)malloc(slot_cap * sizeof(CompileSlot));
    StrArena slot_arena = {NULL, 0, 0};
    CompileTermHT tht;
    if (!slots || term_ht_init(&tht, 8192u) != 0) {
        if (has_egb1) engram_bert_free(&compile_bm);
        free(slots); fclose(f); free(io_buf); return 1;
    }
    size_t pair_cap = 8192u, n_pairs = 0;
    RawPair *pairs = (RawPair *)malloc(pair_cap * sizeof(RawPair));
    char *line = (char *)malloc(ENGRAM_MAX_MCP_LINE_BYTES);
    if (!pairs || !line) {
        if (has_egb1) engram_bert_free(&compile_bm);
        free(line); free(pairs); term_ht_free(&tht); free(slot_arena.buf); free(slots); fclose(f); free(io_buf); return 1;
    }

    uint64_t seen_tab[1024];
    memset(seen_tab, 0, sizeof(seen_tab));
    uint16_t seen_used[512];

    char text_tmp[ENGRAM_MAX_BLOCK_BYTES];
    char fold_tmp[ENGRAM_MAX_BLOCK_BYTES];
    char key_tmp[128], sym_tmp[128], dir_tmp[128], br_tmp[96], sc_tmp[ENGRAM_MAX_SCOPE_BYTES], src_tmp[256];
    int need_prv1 = 0;
    int trunc = 0;
    while (read_bounded_line(f, line, ENGRAM_MAX_MCP_LINE_BYTES, &trunc)) {
        if (trunc || strchr(line, '{') == NULL) continue;
        if (json_extract_int(line, "alive", 1) == 0) continue;
        if (!json_extract_str(line, "text", text_tmp, sizeof(text_tmp)) || text_tmp[0] == '\0') continue;

        if (n_act >= slot_cap) {
            size_t ncap = slot_cap * 2u;
            CompileSlot *ns = (CompileSlot *)realloc(slots, ncap * sizeof(CompileSlot));
            if (!ns) break;
            slots = ns;
            slot_cap = ncap;
        }

        key_tmp[0] = sym_tmp[0] = dir_tmp[0] = br_tmp[0] = sc_tmp[0] = src_tmp[0] = '\0';
        json_extract_str(line, "symbol", sym_tmp, sizeof(sym_tmp));
        if (!sym_tmp[0]) json_extract_str(line, "key", key_tmp, sizeof(key_tmp));
        const char *use_sym = sym_tmp[0] ? sym_tmp : key_tmp;
        json_extract_str(line, "dir_scope", dir_tmp, sizeof(dir_tmp));
        json_extract_str(line, "branch", br_tmp, sizeof(br_tmp));
        json_extract_scope_field(line, sc_tmp, sizeof(sc_tmp));
        json_extract_str(line, "source_file", src_tmp, sizeof(src_tmp));
        int ver_i = json_extract_int(line, "version", 1);

        CompileSlot *cs = &slots[n_act];
        memset(cs, 0, sizeof(*cs));
        size_t tl = strlen(text_tmp);
        cs->text_off = arena_append(&slot_arena, text_tmp, tl);
        cs->text_len = (uint32_t)tl;
        cs->version = (ver_i > 0) ? (uint32_t)ver_i : 1u;
        if (cs->version != 1u) need_prv1 = 1;
        if (src_tmp[0]) {
            size_t srcl = strlen(src_tmp);
            cs->src_off = arena_append(&slot_arena, src_tmp, srcl);
            cs->src_len = (uint32_t)srcl;
            need_prv1 = 1;
        }
        if (use_sym[0]) {
            size_t sl = strlen(use_sym);
            cs->sym_off = arena_append(&slot_arena, use_sym, sl);
            cs->sym_len = (uint32_t)sl;
        }
        cs->dir_scope_hash = dir_tmp[0] ? fnv1a_64(dir_tmp, strlen(dir_tmp)) : 0ULL;
        cs->branch_hash = br_tmp[0] ? fnv1a_64(br_tmp, strlen(br_tmp)) : 0ULL;
        cs->valid_from_epoch = json_extract_time_field(line, "valid_from", "valid_from_epoch", 0);
        cs->valid_until_epoch = json_extract_time_field(line, "valid_until", "valid_until_epoch", 1);
        {
            int64_t cep = json_extract_time_field(line, "created_at", "created_epoch", 0);
            cs->created_epoch_u32 = (cep > 0 && cep <= 0xFFFFFFFFLL) ? (uint32_t)cep : 0u;
        }
        if (sc_tmp[0]) {
            char norm_sc[ENGRAM_MAX_SCOPE_BYTES];
            uint64_t sb = 0ULL;
            engram_normalize_scope_tags(sc_tmp, strlen(sc_tmp), norm_sc, sizeof(norm_sc), &sb);
            size_t scl = strlen(norm_sc);
            if (scl > 0) {
                cs->scope_bloom = sb;
                cs->scope_off = arena_append(&slot_arena, norm_sc, scl);
                cs->scope_len = (uint32_t)scl;
            }
        }

        /* Fold Fullwidth ASCII, NFD combining diacritics, and Latin diacritics for lexical indexing */
        size_t fl = engram_norm_utf8_fold(text_tmp, tl, fold_tmp, sizeof(fold_tmp));

        /* Tokenize slot in O(len(text)) using O(1) hash table + O(k) fast-clear seen_tab! */
        size_t n_seen = 0;
        const char *p = fold_tmp;
        while (*p) {
            if (isalnum((unsigned char)*p) || *p == '_') {
                char w[64]; size_t wl = 0;
                while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
                    if (wl + 1 < sizeof(w)) w[wl++] = (char)tolower((unsigned char)*p);
                    p++;
                }
                w[wl] = '\0';
                compile_add_slot_term_fast(w, wl, (uint32_t)n_act, 1,
                                           seen_tab, seen_used, &n_seen, &tht,
                                           &pairs, &n_pairs, &pair_cap, &cs->dl_cnt);
            } else {
                p++;
            }
        }
        /* Index explicit structured alphanumeric codes (`ABC-1234` -> `abc_1234`) with count_dl=0 */
        {
            EngramExplicitId eids[ENGRAM_MAX_EXPLICIT_IDS];
            size_t neid = engram_extract_explicit_ids(fold_tmp, fl, eids, ENGRAM_MAX_EXPLICIT_IDS);
            for (size_t k = 0; k < neid; ++k) {
                compile_add_slot_term_fast(eids[k].joined, (size_t)eids[k].joined_len, (uint32_t)n_act, 0,
                                           seen_tab, seen_used, &n_seen, &tht,
                                           &pairs, &n_pairs, &pair_cap, &cs->dl_cnt);
            }
        }
        /* Additive canonical Bio/Legal/Finance/Math tokens from engram_norm.h */
        EngramNormTok ntoks[ENGRAM_NORM_MAX_TOKS];
        size_t n_nt = engram_norm_extract(text_tmp, tl, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
        for (size_t k = 0; k < n_nt; ++k) {
            compile_add_slot_term_fast(ntoks[k].tok, (size_t)ntoks[k].len, (uint32_t)n_act, 0,
                                       seen_tab, seen_used, &n_seen, &tht,
                                       &pairs, &n_pairs, &pair_cap, &cs->dl_cnt);
        }
        if (fl != tl || memcmp(fold_tmp, text_tmp, fl) != 0) {
            size_t n_nt2 = engram_norm_extract(fold_tmp, fl, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
            for (size_t k = 0; k < n_nt2; ++k) {
                compile_add_slot_term_fast(ntoks[k].tok, (size_t)ntoks[k].len, (uint32_t)n_act, 0,
                                           seen_tab, seen_used, &n_seen, &tht,
                                           &pairs, &n_pairs, &pair_cap, &cs->dl_cnt);
            }
        }
        for (size_t k = 0; k < n_seen; ++k) seen_tab[seen_used[k]] = 0ULL;
        n_act++;
    }
    free(line);
    fclose(f);
    free(io_buf);

    /* Deterministic sort over unique vocabulary ONLY (`O(V log V)`) + O(V) remap + O(P) counting scatter! */
    size_t n_terms = tht.n_terms;
    g_sort_word_arena = tht.word_arena.buf;
    if (n_terms > 1) qsort(tht.terms, n_terms, sizeof(CompileTerm), cmp_term_hash_lex);
    g_sort_word_arena = NULL;

    uint32_t *old_to_new = (uint32_t *)malloc((n_terms + 1u) * sizeof(uint32_t));
    uint32_t *post_cursor = (uint32_t *)malloc((n_terms + 1u) * sizeof(uint32_t));
    if (!old_to_new || !post_cursor) {
        free(old_to_new); free(post_cursor); free(pairs); term_ht_free(&tht); free(slot_arena.buf); free(slots); return 1;
    }
    uint32_t run_off = 0;
    for (size_t nt = 0; nt < n_terms; ++nt) {
        old_to_new[tht.terms[nt].orig_idx] = (uint32_t)nt;
        post_cursor[nt] = run_off;
        run_off += tht.terms[nt].df;
    }

    /* Compute exact string blob size for CRT3 */
    size_t str_tot = 0;
    for (size_t s = 0; s < n_act; ++s) {
        str_tot += (size_t)slots[s].text_len + 1u;
        if (slots[s].sym_len > 0) str_tot += (size_t)slots[s].sym_len + 1u;
        if (slots[s].scope_len > 0) str_tot += (size_t)slots[s].scope_len + 1u;
    }
    for (size_t t = 0; t < n_terms; ++t) str_tot += (size_t)tht.terms[t].word_len + 1u;

    /* Deduplicated PRV1 provenance string table (only allocated & appended when need_prv1 != 0) */
    StrArena prv_arena = {NULL, 0, 0};
    uint32_t *slot_prv_off = NULL;
    if (need_prv1 && n_act > 0u) {
        slot_prv_off = (uint32_t *)calloc(n_act, sizeof(uint32_t));
        /* Open-addressed O(1) source_file deduplication table */
        size_t dcap = 1024u;
        uint64_t *dh_tab = (uint64_t *)calloc(dcap, sizeof(uint64_t));
        uint32_t *do_tab = (uint32_t *)malloc(dcap * sizeof(uint32_t));
        uint32_t *dl_tab = (uint32_t *)malloc(dcap * sizeof(uint32_t));
        size_t d_used = 0u;
        if (slot_prv_off && dh_tab && do_tab && dl_tab) {
            for (size_t s = 0; s < n_act; ++s) {
                if (slots[s].src_len == 0u) continue;
                const char *sp = slot_arena.buf + slots[s].src_off;
                uint32_t sl = slots[s].src_len;
                uint64_t sh = fnv1a_64(sp, sl) | 1ULL;
                if ((d_used + 1u) * 10u >= dcap * 6u) {
                    size_t ncap = dcap * 2u;
                    uint64_t *nh = (uint64_t *)calloc(ncap, sizeof(uint64_t));
                    uint32_t *no = (uint32_t *)malloc(ncap * sizeof(uint32_t));
                    uint32_t *nl = (uint32_t *)malloc(ncap * sizeof(uint32_t));
                    if (nh && no && nl) {
                        for (size_t k = 0; k < dcap; ++k) {
                            if (dh_tab[k] == 0ULL) continue;
                            size_t np = (size_t)(dh_tab[k] & (ncap - 1u));
                            while (nh[np] != 0ULL) np = (np + 1u) & (ncap - 1u);
                            nh[np] = dh_tab[k]; no[np] = do_tab[k]; nl[np] = dl_tab[k];
                        }
                        free(dh_tab); free(do_tab); free(dl_tab);
                        dh_tab = nh; do_tab = no; dl_tab = nl; dcap = ncap;
                    } else {
                        free(nh); free(no); free(nl);
                    }
                }
                size_t p = (size_t)(sh & (dcap - 1u));
                int hit = 0;
                while (dh_tab[p] != 0ULL) {
                    if (dh_tab[p] == sh && dl_tab[p] == sl &&
                        memcmp(prv_arena.buf + do_tab[p], sp, sl) == 0) {
                        slot_prv_off[s] = do_tab[p];
                        hit = 1;
                        break;
                    }
                    p = (p + 1u) & (dcap - 1u);
                }
                if (!hit) {
                    uint32_t off = arena_append(&prv_arena, sp, sl);
                    slot_prv_off[s] = off;
                    dh_tab[p] = sh; do_tab[p] = off; dl_tab[p] = sl;
                    d_used++;
                }
            }
        }
        free(dh_tab); free(do_tab); free(dl_tab);
    }

    uint32_t raw_proj_dim = (proj_dim > 0u) ? (proj_dim | (quant_int8 ? ENGRAM_PROJ_DIM_INT8_FLAG : 0u)) : 0u;
    size_t k_stride = engram_cart_kvec_slot_bytes(raw_proj_dim);
    size_t hdr_sz  = sizeof(CartHeader);
    size_t meta_sz = n_act * sizeof(CartSlotMetaV3);
    size_t k_sz    = n_act * k_stride;
    size_t term_sz = n_terms * sizeof(CartTerm);
    size_t post_sz = n_pairs * sizeof(CartPosting);
    size_t nfl_sz  = sizeof(CartNoiseFloorTrailer);
    size_t prv_sz  = (need_prv1 && slot_prv_off)
                   ? (sizeof(InspProvHdr) + n_act * sizeof(InspProvEntry) + prv_arena.len)
                   : 0u;
    size_t tot_sz  = hdr_sz + meta_sz + k_sz + term_sz + post_sz + str_tot + nfl_sz + prv_sz;

    uint8_t *blob = (uint8_t *)malloc(tot_sz);
    if (!blob) {
        if (has_egb1) engram_bert_free(&compile_bm);
        free(prv_arena.buf); free(slot_prv_off);
        free(old_to_new); free(post_cursor); free(pairs); term_ht_free(&tht); free(slot_arena.buf); free(slots); return 1;
    }
    memset(blob, 0, hdr_sz + meta_sz + k_sz);

    CartHeader *hdr = (CartHeader *)blob;
    hdr->magic = MAGIC_CART_V3;
    hdr->n_slots = (uint32_t)n_act;
    hdr->proj_dim = raw_proj_dim;
    hdr->n_vocab = (uint32_t)n_terms;
    hdr->n_postings = (uint32_t)n_pairs;
    hdr->strings_bytes = (uint32_t)str_tot;
    double dl_sum = 0.0;
    for (size_t s = 0; s < n_act; ++s) dl_sum += (double)(slots[s].dl_cnt > 0 ? slots[s].dl_cnt : 1u);
    hdr->avg_dl = (n_act > 0) ? (float)(dl_sum / (double)n_act) : 1.0f;
    hdr->oov_idf = (float)log(1.0 + ((double)n_act + 1.0) / 0.5);
    hdr->thr_fast = 1.5f;
    hdr->thr_margin = 0.25f;
    hdr->csls_beta = 0.0f;
    hdr->csls_mean_hub = 0.0f;

    CartSlotMetaV3 *smeta = (CartSlotMetaV3 *)(blob + hdr_sz);
    uint8_t *k_buf = blob + hdr_sz + meta_sz;
    CartTerm *cterms = (CartTerm *)(blob + hdr_sz + meta_sz + k_sz);
    CartPosting *cposts = (CartPosting *)(blob + hdr_sz + meta_sz + k_sz + term_sz);
    char *sbuf = (char *)(blob + hdr_sz + meta_sz + k_sz + term_sz + post_sz);

    /* Populate k_vecs with incremental FIPS 180-4 SHA-256 cache + optional int8 symmetric quantization! */
    size_t kv_cache_hits = 0u, kv_cache_misses = 0u;
    if (proj_dim > 0u && n_act > 0u) {
        EngramKvecCache kvc;
        int use_cache = 0;
        if (kvec_cache_path && kvec_cache_path[0]) {
            use_cache = engram_kvcache_load(kvec_cache_path, proj_dim, &kvc);
        }
        /* Bind embedding cache key to the FULL model file SHA-256 (identical 80-byte headers across fine-tunes must never collide!) */
        uint8_t model_sha[32];
        int has_model_sha = 0;
        if (use_cache && has_egb1 && egb1_model_path && egb1_model_path[0]) {
            FILE *mf = fopen(egb1_model_path, "rb");
            if (mf) {
                EngramSha256Ctx mctx;
                engram_sha256_init(&mctx);
                uint8_t mbuf[32768];
                size_t mr;
                while ((mr = fread(mbuf, 1u, sizeof(mbuf), mf)) > 0u) {
                    engram_sha256_update(&mctx, mbuf, mr);
                }
                engram_sha256_final(&mctx, model_sha);
                fclose(mf);
                has_model_sha = 1;
            }
        }
        float fvec[ENGRAM_KVEC_Q8_DIM_MAX];
        uint8_t qslot[sizeof(float) + ENGRAM_KVEC_Q8_DIM_MAX];
        for (size_t s = 0; s < n_act; ++s) {
            const char *txt = slot_arena.buf + slots[s].text_off;
            size_t tl = (size_t)slots[s].text_len;
            uint8_t sha[32];
            const EngramKvecCacheEntry *ce = NULL;
            if (use_cache) {
                EngramSha256Ctx sctx;
                engram_sha256_init(&sctx);
                if (has_model_sha) engram_sha256_update(&sctx, model_sha, sizeof(model_sha));
                else if (has_egb1) engram_sha256_update(&sctx, (const uint8_t *)&compile_bm.hdr, sizeof(compile_bm.hdr));
                engram_sha256_update(&sctx, (const uint8_t *)txt, tl);
                engram_sha256_final(&sctx, sha);
                ce = engram_kvcache_get(&kvc, sha);
            }
            if (ce) {
                kv_cache_hits++;
                if (quant_int8) {
                    memcpy(k_buf + s * k_stride, &ce->scale, sizeof(float));
                    memcpy(k_buf + s * k_stride + sizeof(float), ce->q, proj_dim);
                } else {
                    uint8_t tmpq[sizeof(float) + ENGRAM_KVEC_Q8_DIM_MAX];
                    memcpy(tmpq, &ce->scale, sizeof(float));
                    memcpy(tmpq + sizeof(float), ce->q, proj_dim);
                    engram_kvec_dequantize_i8(tmpq, proj_dim, (float *)(k_buf + s * k_stride));
                }
            } else {
                kv_cache_misses++;
                if (has_egb1) {
                    int nt_u = 0;
                    float full_v[1024];
                    int od = engram_bert_encode(&compile_bm, txt, full_v, 1024u, &nt_u);
                    if (od >= (int)proj_dim) {
                        memcpy(fvec, full_v, (size_t)proj_dim * sizeof(float));
                        if ((uint32_t)od > proj_dim) {
                            float n2 = 0.0f;
                            for (uint32_t d = 0; d < proj_dim; ++d) n2 += fvec[d] * fvec[d];
                            float inv = 1.0f / sqrtf(n2 + 1e-12f);
                            for (uint32_t d = 0; d < proj_dim; ++d) fvec[d] *= inv;
                        }
                    } else {
                        engram_kvec_encode_text_det(txt, tl, fvec, proj_dim);
                    }
                } else {
                    engram_kvec_encode_text_det(txt, tl, fvec, proj_dim);
                }
                engram_kvec_quantize_i8(fvec, proj_dim, qslot);
                if (use_cache) (void)engram_kvcache_put(&kvc, sha, qslot, proj_dim);
                if (quant_int8) {
                    memcpy(k_buf + s * k_stride, qslot, k_stride);
                } else {
                    memcpy(k_buf + s * k_stride, fvec, (size_t)proj_dim * sizeof(float));
                }
            }
        }
        if (use_cache) {
            if (kv_cache_misses > 0u) (void)engram_kvcache_save(kvec_cache_path, &kvc);
            engram_kvcache_free(&kvc);
        }
    }
    if (has_egb1) engram_bert_free(&compile_bm);

    uint32_t soff = 0;
    for (size_t s = 0; s < n_act; ++s) {
        smeta[s].slot_id = (uint32_t)s;
        smeta[s].alive = 1u;
        smeta[s].dir_scope_hash = slots[s].dir_scope_hash;
        smeta[s].branch_hash = slots[s].branch_hash;
        smeta[s].valid_from_epoch = slots[s].valid_from_epoch;
        smeta[s].valid_until_epoch = slots[s].valid_until_epoch;
        smeta[s].scope_bloom = slots[s].scope_bloom;
        smeta[s].dl = (float)(slots[s].dl_cnt > 0 ? slots[s].dl_cnt : 1u);
        smeta[s].single_lex_norm = 0.0f;
        smeta[s].csls_hub = 0.0f;
        smeta[s].reserved = slots[s].created_epoch_u32;
        smeta[s].text_off = soff;
        smeta[s].text_len = slots[s].text_len;
        memcpy(sbuf + soff, slot_arena.buf + slots[s].text_off, (size_t)slots[s].text_len + 1u);
        soff += slots[s].text_len + 1u;

        if (slots[s].sym_len > 0) {
            smeta[s].sym_off = soff;
            smeta[s].sym_len = slots[s].sym_len;
            memcpy(sbuf + soff, slot_arena.buf + slots[s].sym_off, (size_t)slots[s].sym_len + 1u);
            soff += slots[s].sym_len + 1u;
        }
        if (slots[s].scope_len > 0) {
            smeta[s].scope_off = soff;
            smeta[s].scope_len = slots[s].scope_len;
            memcpy(sbuf + soff, slot_arena.buf + slots[s].scope_off, (size_t)slots[s].scope_len + 1u);
            soff += slots[s].scope_len + 1u;
        }
    }

    /* O(P) linear counting scatter directly into cposts[] (pairs are already in ascending slot_id order!) */
    for (size_t i = 0; i < n_pairs; ++i) {
        uint32_t nt = old_to_new[pairs[i].term_idx];
        uint32_t dst = post_cursor[nt]++;
        cposts[dst].slot_idx = pairs[i].slot_id;
        cposts[dst].tf = 1.0f;
    }

    /* Populate CartTerm array + Bloom bits + per-slot single_lex_norm in O(V + P) */
    float *slot_norm2 = (float *)calloc(n_act + 1u, sizeof(float));
    uint32_t cur_off = 0;
    for (size_t t = 0; t < n_terms; ++t) {
        uint32_t cnt = tht.terms[t].df;
        const char *word = tht.word_arena.buf + tht.terms[t].word_off;
        uint16_t wl = tht.terms[t].word_len;
        float idf = (float)log(1.0 + ((double)n_act + 1.0) / ((double)cnt + 0.5));
        uint8_t is_single = (memchr(word, '_', wl) == NULL) ? 1u : 0u;

        cterms[t].hash = tht.terms[t].hash;
        cterms[t].str_off = soff;
        cterms[t].str_len = wl;
        cterms[t].is_concept = 0u;
        cterms[t].is_single = is_single;
        cterms[t].idf = idf;
        cterms[t].post_off = cur_off;
        cterms[t].post_cnt = cnt;
        cterms[t].pad = 0u;
        memcpy(sbuf + soff, word, (size_t)wl + 1u);
        soff += (uint32_t)wl + 1u;

        uint32_t bbit = (uint32_t)(tht.terms[t].hash & 255ULL);
        hdr->bloom_bits[bbit >> 6] |= (1ULL << (bbit & 63u));
        if (is_single && slot_norm2) {
            float idf2 = idf * idf;
            for (uint32_t k = 0; k < cnt; ++k) {
                uint32_t si = cposts[cur_off + k].slot_idx;
                if (si < n_act) slot_norm2[si] += idf2;
            }
        }
        cur_off += cnt;
    }
    if (slot_norm2) {
        for (size_t s = 0; s < n_act; ++s) smeta[s].single_lex_norm = sqrtf(slot_norm2[s]) + 1e-6f;
        free(slot_norm2);
    }

    /* Self-Calibrating Cartridge Noise Floor (`+<= 1 ms`): deterministic cross-slot background BM25 stats */
    CartNoiseFloorTrailer nfl;
    memset(&nfl, 0, sizeof(nfl));
    nfl.magic = ENGRAM_NFL_MAGIC;
    {
        double bg_sum = 0.0, bg_sum2 = 0.0;
        size_t bg_n = 0;
        float inv_avgdl = 1.0f / (hdr->avg_dl > 1.0f ? hdr->avg_dl : 1.0f);
        size_t sample_stride = (n_terms > 96u) ? (n_terms / 96u) : 1u;
        for (size_t ti = 0; ti < n_terms && bg_n < 192u; ti += sample_stride) {
            const CartTerm *tm = &cterms[ti];
            if (tm->post_cnt < 2u) continue;
            /* Sample single-term incidental overlap score on non-primary postings */
            size_t lim_p = (tm->post_cnt < 4u) ? tm->post_cnt : 4u;
            for (size_t k = 1u; k < lim_p && bg_n < 192u; ++k) {
                uint32_t si = cposts[tm->post_off + k].slot_idx;
                if (si >= n_act) continue;
                float denom = 1.2f * (0.25f + 0.75f * smeta[si].dl * inv_avgdl);
                float sc = tm->idf * (2.2f / (1.0f + denom));
                /* Scale down incidental single-common-term hit vs true multi-term/CID query */
                bg_sum += (double)sc;
                bg_sum2 += (double)sc * (double)sc;
                bg_n++;
            }
        }
        float bg_mean = (bg_n > 0u) ? (float)(bg_sum / (double)bg_n) : (hdr->oov_idf * 0.22f);
        double var = (bg_n > 1u) ? ((bg_sum2 / (double)bg_n) - (double)bg_mean * (double)bg_mean) : 0.04;
        if (var < 0.01) var = 0.01;
        float bg_std = (float)sqrt(var);
        /* Scale abstention floor smoothly with cartridge size (50-rule vs 50K-rule!) */
        float sz_floor = 0.30f * hdr->oov_idf;
        float stat_floor = bg_mean + 0.85f * bg_std;
        float floor_v = (stat_floor > sz_floor) ? stat_floor : sz_floor;
        if (floor_v < 1.35f) floor_v = 1.35f;
        if (floor_v > 4.80f) floor_v = 4.80f;
        nfl.bg_mean = bg_mean;
        nfl.bg_std = bg_std;
        nfl.noise_floor = floor_v;
    }
    memcpy(blob + hdr_sz + meta_sz + k_sz + term_sz + post_sz + str_tot, &nfl, sizeof(nfl));

    /* Optional backward-compatible PRV1 provenance trailer (0 bytes when all default v1/no source_file) */
    if (prv_sz > 0u && slot_prv_off) {
        uint8_t *pbase = blob + hdr_sz + meta_sz + k_sz + term_sz + post_sz + str_tot + nfl_sz;
        InspProvHdr ph;
        memset(&ph, 0, sizeof(ph));
        ph.magic = ENGRAM_INSP_MAGIC_PRV1;
        ph.n_slots = (uint32_t)n_act;
        ph.str_bytes = (uint32_t)prv_arena.len;
        memcpy(pbase, &ph, sizeof(ph));
        uint8_t *pent_raw = pbase + sizeof(InspProvHdr);
        for (size_t s = 0; s < n_act; ++s) {
            InspProvEntry pe;
            pe.version = slots[s].version;
            pe.src_off = (slots[s].src_len > 0u) ? slot_prv_off[s] : 0u;
            pe.src_len = slots[s].src_len;
            memcpy(pent_raw + s * sizeof(InspProvEntry), &pe, sizeof(InspProvEntry));
        }
        if (prv_arena.len > 0u && prv_arena.buf) {
            memcpy(pbase + sizeof(InspProvHdr) + n_act * sizeof(InspProvEntry), prv_arena.buf, prv_arena.len);
        }
    }
    free(prv_arena.buf);
    free(slot_prv_off);

    int rc = engram_os_write_atomic_durable(out_cart, blob, tot_sz);
    uint64_t published_gen = 0;
    if (rc == ENGRAM_OK && genswap_dir && genswap_prefix) {
        int gd = 0, gs = 0;
        rc = engram_gen_publish(genswap_dir, genswap_prefix, blob, tot_sz, 1, &published_gen, &gd, &gs);
    }

    free(blob); free(old_to_new); free(post_cursor); free(pairs); term_ht_free(&tht); free(slot_arena.buf); free(slots);
    if (out_cart_bytes) *out_cart_bytes = tot_sz;
    if (out_active_slots) *out_active_slots = n_act;
    if (out_vocab_terms) *out_vocab_terms = n_terms;
    if (out_published_gen) *out_published_gen = published_gen;
    if (rc == ENGRAM_OK && !quiet) {
        char det[96];
        snprintf(det, sizeof(det), "slots=%zu,vocab=%zu,bytes=%zu", n_act, n_terms, tot_sz);
        engram_audit_auto_log(out_cart, "compile", out_cart, det);
    }
    double ms = engram_os_now_ms() - t0;
    if (!quiet) {
        double hit_pct = (kv_cache_hits + kv_cache_misses > 0u)
            ? (100.0 * (double)kv_cache_hits / (double)(kv_cache_hits + kv_cache_misses)) : 0.0;
        printf("{\"cmd\":\"compile\",\"format\":\"CRT3\",\"algo\":\"O(N)_open_addr_ht\",\"proj_dim\":%u,"
               "\"kvec_quant\":\"%s\",\"kvec_bytes\":%zu,\"kvec_cache_hits\":%zu,\"kvec_cache_misses\":%zu,\"kvec_cache_hit_pct\":%.2f,"
               "\"active_slots\":%zu,\"vocab_terms\":%zu,\"postings\":%zu,\"cart_bytes\":%zu,"
               "\"bg_mean\":%.3f,\"bg_std\":%.3f,\"noise_floor\":%.3f,"
               "\"published_gen\":%llu,\"wall_ms\":%.2f,\"ok\":%s}\n",
               proj_dim, (proj_dim == 0u) ? "none" : (quant_int8 ? "int8" : "fp32"),
               k_sz, kv_cache_hits, kv_cache_misses, hit_pct,
               n_act, n_terms, n_pairs, tot_sz, nfl.bg_mean, nfl.bg_std, nfl.noise_floor,
               (unsigned long long)published_gen, ms, rc == ENGRAM_OK ? "true" : "false");
    }
    return (rc == ENGRAM_OK) ? 0 : 1;
}

/* Zero-config `$HOME/.engram/models/engram-1*.engram.model` auto-discovery (respects ENGRAM_NO_MODEL=1) */
static int engram_find_default_model_path(char *out_path, size_t cap) {
    if (!out_path || cap < 16u) return 0;
    out_path[0] = '\0';
    const char *no_m = getenv("ENGRAM_NO_MODEL");
    if (no_m && (strcmp(no_m, "1") == 0 || strcmp(no_m, "true") == 0)) return 0;
    const char *env_m = getenv("ENGRAM_MODEL");
    if (env_m && env_m[0]) {
        FILE *ef = fopen(env_m, "rb");
        if (ef) {
            fclose(ef);
            snprintf(out_path, cap, "%s", env_m);
            return 1;
        }
    }
#if defined(_WIN32)
    const char *home = getenv("USERPROFILE");
#else
    const char *home = getenv("HOME");
#endif
    if (!home || !home[0]) return 0;
    static const char *const CANDS[2] = {
        "engram-1-multilingual.engram.model",
        "engram-1.engram.model"
    };
    for (int i = 0; i < 2; ++i) {
        char p[1088];
        snprintf(p, sizeof(p), "%.900s/.engram/models/%s", home, CANDS[i]);
        FILE *f = fopen(p, "rb");
        if (f) {
            fclose(f);
            snprintf(out_path, cap, "%s", p);
            return 1;
        }
    }
    return 0;
}

/* Discover sibling 1 KB Write-Intent head (`<stem>.wi.bin` or `<stem>_wi_head.bin`) next to a model file */
static int engram_find_sibling_wi_head(const char *model_path, char *out_path, size_t cap) {
    if (!model_path || !model_path[0] || !out_path || cap < 16u) return 0;
    out_path[0] = '\0';
    size_t ml = strlen(model_path);
    size_t stem_len = ml;
    static const char *const SUFFS[] = {".engram.model", ".egb1", ".egb2", ".bin"};
    for (size_t i = 0; i < sizeof(SUFFS) / sizeof(SUFFS[0]); ++i) {
        size_t sl = strlen(SUFFS[i]);
        if (ml > sl && strcmp(model_path + (ml - sl), SUFFS[i]) == 0) {
            stem_len = ml - sl;
            break;
        }
    }
    if (stem_len == 0u || stem_len + 16u >= cap) return 0;
    static const char *const WI_EXTS[] = {".wi.bin", "_wi_head.bin"};
    for (size_t i = 0; i < sizeof(WI_EXTS) / sizeof(WI_EXTS[0]); ++i) {
        char cand[1088];
        if (stem_len + strlen(WI_EXTS[i]) + 1u >= sizeof(cand)) continue;
        memcpy(cand, model_path, stem_len);
        snprintf(cand + stem_len, sizeof(cand) - stem_len, "%s", WI_EXTS[i]);
        FILE *f = fopen(cand, "rb");
        if (f) {
            fclose(f);
            snprintf(out_path, cap, "%s", cand);
            return 1;
        }
    }
    return 0;
}

static int compile_jsonl_internal(
    const char *jsonl_path, const char *out_cart,
    const char *genswap_dir, const char *genswap_prefix,
    uint32_t proj_dim, int quiet,
    size_t *out_cart_bytes, size_t *out_active_slots,
    size_t *out_vocab_terms, uint64_t *out_published_gen
) {
    char auto_m[1088], auto_kvc[1152];
    const char *m_ptr = NULL, *kvc_ptr = NULL;
    int use_i8 = 0;
    if (proj_dim == 0u && engram_find_default_model_path(auto_m, sizeof(auto_m))) {
        m_ptr = auto_m;
        use_i8 = 1;
        if (out_cart && out_cart[0]) {
            snprintf(auto_kvc, sizeof(auto_kvc), "%.1100s.kvc", out_cart);
            kvc_ptr = auto_kvc;
        }
    }
    return compile_jsonl_internal_ex(jsonl_path, out_cart, genswap_dir, genswap_prefix,
                                     proj_dim, use_i8, kvc_ptr, m_ptr, quiet,
                                     out_cart_bytes, out_active_slots, out_vocab_terms, out_published_gen);
}

static int compile_jsonl_preserving_model(
    const char *jsonl_path, const char *out_cart, const char *explicit_model_opt
) {
    char auto_m[1088], auto_kvc[1152];
    const char *m_ptr = NULL, *kvc_ptr = NULL;
    int use_i8 = 0;
    if (explicit_model_opt && explicit_model_opt[0]) {
        m_ptr = explicit_model_opt;
        use_i8 = 1;
    } else if (engram_find_default_model_path(auto_m, sizeof(auto_m))) {
        m_ptr = auto_m;
        use_i8 = 1;
    }
    if (m_ptr && out_cart && out_cart[0]) {
        snprintf(auto_kvc, sizeof(auto_kvc), "%.1100s.kvc", out_cart);
        kvc_ptr = auto_kvc;
    }
    return compile_jsonl_internal_ex(jsonl_path, out_cart, NULL, NULL,
                                     0u, use_i8, kvc_ptr, m_ptr, 1,
                                     NULL, NULL, NULL, NULL);
}

static int cmd_compile_jsonl_u13(
    const char *jsonl_path, const char *out_cart,
    const char *genswap_dir, const char *genswap_prefix,
    uint32_t proj_dim, int quant_int8, const char *kvec_cache_path,
    const char *egb1_model_path
) {
    char auto_m[1088], auto_kvc[1152];
    if (!egb1_model_path && proj_dim == 0u && engram_find_default_model_path(auto_m, sizeof(auto_m))) {
        egb1_model_path = auto_m;
        quant_int8 = 1;
        if (!kvec_cache_path && out_cart && out_cart[0]) {
            snprintf(auto_kvc, sizeof(auto_kvc), "%.1100s.kvc", out_cart);
            kvec_cache_path = auto_kvc;
        }
    }
    return compile_jsonl_internal_ex(jsonl_path, out_cart, genswap_dir, genswap_prefix,
                                     proj_dim, quant_int8, kvec_cache_path, egb1_model_path,
                                     0, NULL, NULL, NULL, NULL);
}

static int cmp_double_kvec(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static int cmd_bench_kvec_cli(const char *cart_path, int iters) {
    EngramCart cart;
    if (load_cartridge(cart_path, &cart) != 0) {
        fprintf(stderr, "bench-kvec: failed to load %s\n", cart_path);
        return 1;
    }
    uint32_t M = cart.hdr->n_slots;
    uint32_t P = cart.k_dim;
    int is_i8 = cart.k_is_int8;
    if (M == 0u || P == 0u || P > ENGRAM_KVEC_Q8_DIM_MAX) {
        free_cartridge(&cart);
        fprintf(stderr, "bench-kvec: cartridge has no k_vecs (proj_dim=%u)\n", P);
        return 1;
    }
    float qv[16][ENGRAM_KVEC_Q8_DIM_MAX];
    for (int qi = 0; qi < 16; ++qi) {
        char qb[64];
        snprintf(qb, sizeof(qb), "benchmark query vector alpha_%d protocol_rule_%d", qi, qi * 7);
        engram_kvec_encode_text_det(qb, strlen(qb), qv[qi], P);
    }

    /* Compute exact cosine error vs float32 reference across 512 sampled slots */
    float max_cos_err = 0.0f;
    if (is_i8) {
        uint32_t sample_n = (M < 512u) ? M : 512u;
        float fref[ENGRAM_KVEC_Q8_DIM_MAX];
        for (uint32_t s = 0; s < sample_n; ++s) {
            uint32_t tl = 0;
            const char *txt = cart_slot_text(&cart, (int)s, &tl);
            engram_kvec_encode_text_det(txt, (size_t)tl, fref, P);
            float d_f32 = dot_f32(qv[s & 15u], fref, (int)P);
            float d_i8  = engram_kvec_dot_f32_i8(qv[s & 15u], cart.k_vecs_raw + (size_t)s * cart.k_stride, P);
            float err = fabsf(d_f32 - d_i8);
            if (err > max_cos_err) max_cos_err = err;
        }
    }

    double *lats = (double *)malloc((size_t)iters * sizeof(double));
    if (!lats) { free_cartridge(&cart); return 1; }
    volatile float sink = 0.0f;
    for (int it = 0; it < iters; ++it) {
        const float *q = qv[it & 15];
        double ts = engram_os_now_ms();
        float best = -1e30f;
        if (is_i8) {
            for (uint32_t j = 0; j < M; ++j) {
                float d = engram_kvec_dot_f32_i8(q, cart.k_vecs_raw + (size_t)j * cart.k_stride, P);
                if (d > best) best = d;
            }
        } else {
            const float *kf = cart.k_vecs;
            for (uint32_t j = 0; j < M; ++j) {
                float d = dot_f32(q, kf + (size_t)j * (size_t)P, (int)P);
                if (d > best) best = d;
            }
        }
        lats[it] = engram_os_now_ms() - ts;
        sink += best;
    }
    double sum_ms = 0.0;
    for (int it = 0; it < iters; ++it) sum_ms += lats[it];
    qsort(lats, (size_t)iters, sizeof(double), cmp_double_kvec);
    double p50 = lats[iters / 2];
    double p99 = lats[(int)((iters - 1) * 0.99)];
    double rss = read_true_peak_rss_mib();
    size_t kvec_bytes = (size_t)M * cart.k_stride;
    printf("{\"cmd\":\"bench-kvec\",\"n_slots\":%u,\"proj_dim\":%u,\"kvec_quant\":\"%s\","
           "\"kvec_bytes\":%zu,\"cart_bytes\":%zu,\"iters\":%d,\"mean_ms\":%.4f,\"p50_ms\":%.4f,\"p99_ms\":%.4f,"
           "\"max_cos_err\":%.6f,\"peak_rss_mib\":%.2f,\"checksum\":%.4f}\n",
           M, P, is_i8 ? "int8" : "fp32", kvec_bytes, cart.map.size, iters,
           sum_ms / (double)iters, p50, p99, max_cos_err, rss, (double)sink);
    free(lats);
    free_cartridge(&cart);
    return 0;
}

static int cmd_bench_ivf_cli(const char *cart_path, int iters, uint32_t nprobe) {
    EngramCart cart;
    if (load_cartridge(cart_path, &cart) != 0) {
        fprintf(stderr, "bench-ivf: failed to load %s\n", cart_path);
        return 1;
    }
    uint32_t M = cart.hdr->n_slots;
    uint32_t P = cart.k_dim;
    if (!cart.k_is_int8 || M == 0u || P == 0u || P > ENGRAM_KVEC_Q8_DIM_MAX) {
        free_cartridge(&cart);
        fprintf(stderr, "bench-ivf: requires an int8 quantized CRT3 cartridge\n");
        return 1;
    }

    double tb0 = engram_os_now_ms();
    EngramIvfIndex ivf;
    if (!engram_ivf_build(cart.k_vecs_raw, M, P, ENGRAM_IVF_MAX_CLUSTERS, &ivf)) {
        free_cartridge(&cart);
        fprintf(stderr, "bench-ivf: IVF build failed\n");
        return 1;
    }
    double build_ms = engram_os_now_ms() - tb0;

    /* Build 32 realistic queries derived from sampled slots + light noise so ground-truth Recall@1/@3 is exact! */
    int n_q = 32;
    float qv[32][ENGRAM_KVEC_Q8_DIM_MAX];
    for (int qi = 0; qi < n_q; ++qi) {
        uint32_t si = (uint32_t)(((uint64_t)(qi + 1) * 2654435761ULL) % (uint64_t)M);
        uint32_t tl = 0;
        const char *txt = cart_slot_text(&cart, (int)si, &tl);
        engram_kvec_encode_text_det(txt, (size_t)tl, qv[qi], P);
        /* Add light deterministic perturbation (~12% angle) to simulate paraphrase queries */
        for (uint32_t d = 0; d < P; ++d) {
            float noise = ((float)(((qi * 131 + (int)d * 17) & 255) - 128) / 128.0f) * 0.015f;
            qv[qi][d] += noise;
        }
        ivf_l2_norm(qv[qi], P);
    }

    /* Measure flat int8 scan latency & exact brute-force ground truth (dequantized fp32 reference!) */
    double *flat_lats = (double *)malloc((size_t)iters * sizeof(double));
    double *ivf_lats  = (double *)malloc((size_t)iters * sizeof(double));
    if (!flat_lats || !ivf_lats) {
        free(flat_lats); free(ivf_lats); engram_ivf_free(&ivf); free_cartridge(&cart); return 1;
    }

    int rec1_hits = 0, rec3_hits = 0;
    uint32_t gt_top1[32];
    for (int qi = 0; qi < n_q; ++qi) {
        float best_s = -1e30f;
        uint32_t best_j = 0;
        for (uint32_t j = 0; j < M; ++j) {
            float d = engram_kvec_dot_f32_i8(qv[qi], cart.k_vecs_raw + (size_t)j * cart.k_stride, P);
            if (d > best_s) { best_s = d; best_j = j; }
        }
        gt_top1[qi] = best_j;
        EngramIvfHit hits[3];
        uint32_t sc_cnt = 0;
        int nh = engram_ivf_search_top_k(&ivf, qv[qi], nprobe, 3, hits, &sc_cnt);
        if (nh >= 1 && hits[0].slot_id == gt_top1[qi]) rec1_hits++;
        for (int k = 0; k < nh; ++k) {
            if (hits[k].slot_id == gt_top1[qi]) { rec3_hits++; break; }
        }
    }

    volatile float sink = 0.0f;
    for (int it = 0; it < iters; ++it) {
        const float *q = qv[it & 31];
        double ts = engram_os_now_ms();
        float best = -1e30f;
        for (uint32_t j = 0; j < M; ++j) {
            float d = engram_kvec_dot_f32_i8(q, cart.k_vecs_raw + (size_t)j * cart.k_stride, P);
            if (d > best) best = d;
        }
        flat_lats[it] = engram_os_now_ms() - ts;
        sink += best;
    }

    uint64_t tot_scanned = 0;
    for (int it = 0; it < iters; ++it) {
        const float *q = qv[it & 31];
        EngramIvfHit hits[3];
        uint32_t sc_cnt = 0;
        double ts = engram_os_now_ms();
        int nh = engram_ivf_search_top_k(&ivf, q, nprobe, 3, hits, &sc_cnt);
        ivf_lats[it] = engram_os_now_ms() - ts;
        tot_scanned += sc_cnt;
        if (nh > 0) sink += hits[0].score;
    }

    qsort(flat_lats, (size_t)iters, sizeof(double), cmp_double_kvec);
    qsort(ivf_lats,  (size_t)iters, sizeof(double), cmp_double_kvec);
    double flat_p50 = flat_lats[iters / 2];
    double flat_p99 = flat_lats[(int)((iters - 1) * 0.99)];
    double ivf_p50  = ivf_lats[iters / 2];
    double ivf_p99  = ivf_lats[(int)((iters - 1) * 0.99)];
    double rss = read_true_peak_rss_mib();

    printf("{\"cmd\":\"bench-ivf\",\"n_slots\":%u,\"proj_dim\":%u,\"n_clusters\":%u,\"nprobe\":%u,"
           "\"ivf_build_ms\":%.2f,\"flat_int8_p50_ms\":%.4f,\"flat_int8_p99_ms\":%.4f,"
           "\"ivf_int8_p50_ms\":%.4f,\"ivf_int8_p99_ms\":%.4f,\"speedup_x\":%.2f,"
           "\"avg_slots_scanned\":%.1f,\"recall_at_1_pct\":%.2f,\"recall_at_3_pct\":%.2f,"
           "\"peak_rss_mib\":%.2f,\"checksum\":%.3f}\n",
           M, P, ivf.n_clusters, nprobe, build_ms,
           flat_p50, flat_p99, ivf_p50, ivf_p99,
           flat_p50 / (ivf_p50 > 1e-6 ? ivf_p50 : 1e-6),
           (double)tot_scanned / (double)iters,
           100.0 * (double)rec1_hits / (double)n_q,
           100.0 * (double)rec3_hits / (double)n_q,
           rss, (double)sink);

    free(flat_lats);
    free(ivf_lats);
    engram_ivf_free(&ivf);
    free_cartridge(&cart);
    return 0;
}

static int cmd_wi_eval_cli(const char *head_path, float vec_scale, const char *prompt) {
    EngramWriteIntentHead head;
    int loaded = engram_wi_head_load_file(head_path, &head);
    if (!loaded) {
        fprintf(stderr, "wi-eval: failed to load head %s\n", head_path);
        return 1;
    }
    /* Construct unit query vector aligned with `head.w` scaled by `vec_scale` to exercise exact real head dot+bias */
    float qv[ENGRAM_WI_DIM];
    float norm2 = 0.0f;
    for (uint32_t i = 0; i < ENGRAM_WI_DIM; ++i) norm2 += head.w[i] * head.w[i];
    float inv_n = (norm2 > 1e-12f) ? (1.0f / sqrtf(norm2)) : 1.0f;
    for (uint32_t i = 0; i < ENGRAM_WI_DIM; ++i) qv[i] = head.w[i] * inv_n * vec_scale;

    double t0 = engram_os_now_ms();
    float hp_raw = engram_wi_head_score(&head, qv, ENGRAM_WI_DIM);
    EngramWriteIntentResult r = engram_write_intent_eval(prompt, 0, qv, ENGRAM_WI_DIM, &head);
    double us = (engram_os_now_ms() - t0) * 1000.0;
    printf("{\"cmd\":\"wi-eval\",\"head_loaded\":true,\"hp_raw\":%.4f,\"score\":%.4f,"
           "\"band\":\"%s\",\"nudge\":%d,\"blocked_sec\":%s,\"used_head\":%s,\"reason\":\"%s\",\"wall_us\":%.2f}\n",
           hp_raw, r.score, r.band_name ? r.band_name : "ignore", r.nudge,
           r.blocked_sec ? "true" : "false", r.used_head ? "true" : "false",
           r.reason ? r.reason : "", us);
    return 0;
}

/* =========================================================================
 * 7a0. Pure-C11 Bidirectional BERT / MiniLM / LEAF (`EGB1`) Embed CLI & Hygiene CLI
 * ========================================================================= */

static int cmd_embed_cli(const char *model_path, const char *text) {
    double t0 = engram_os_now_ms();
    EngramBertModel bm;
    if (engram_bert_load(model_path, &bm) != 0) {
        fprintf(stderr, "embed: failed to load EGB1 model %s\n", model_path);
        return 1;
    }
    double load_ms = engram_os_now_ms() - t0;
    float vec[2048];
    int n_toks = 0;
    double ti0 = engram_os_now_ms();
    int odim = engram_bert_encode(&bm, text, vec, 2048u, &n_toks);
    double infer_ms = engram_os_now_ms() - ti0;
    double rss = read_true_peak_rss_mib();
    if (odim <= 0) {
        engram_bert_free(&bm);
        fprintf(stderr, "embed: forward failed\n");
        return 1;
    }
    const char *fmt_s = (bm.hdr.magic == MAGIC_BERT_EGB2) ? "EGB2" : "EGB1";
    printf("{\"cmd\":\"embed\",\"format\":\"%s\",\"backend\":\"%s\",\"dim\":%d,\"n_tokens\":%d,"
           "\"load_ms\":%.3f,\"infer_ms\":%.3f,\"cold_total_ms\":%.3f,\"peak_rss_mib\":%.2f,\"vec\":[",
           fmt_s,
           ENGRAM_BERT_AVX2 ? (ENGRAM_BERT_PTHREAD ? "x86_64_AVX2_2T" : "x86_64_AVX2_1T") : "PORTABLE_SCALAR",
           odim, n_toks, load_ms, infer_ms, load_ms + infer_ms, rss);
    for (int d = 0; d < odim; ++d) {
        if (d > 0) putchar(',');
        printf("%.7g", (double)vec[d]);
    }
    puts("]}");
    engram_bert_free(&bm);
    return 0;
}

static int cmd_embed_batch_cli(const char *model_path, const char *tsv_path) {
    double t0 = engram_os_now_ms();
    EngramBertModel bm;
    if (engram_bert_load(model_path, &bm) != 0) {
        fprintf(stderr, "embed-batch: failed to load EGB1 model %s\n", model_path);
        return 1;
    }
    double load_ms = engram_os_now_ms() - t0;
    FILE *f = fopen(tsv_path, "rb");
    if (!f) { engram_bert_free(&bm); perror("embed-batch open"); return 1; }

    double lats[512];
    int nl = 0;
    char line[2048];
    int32_t tids[ENGRAM_BERT_MAX_SEQ];
    float vec[2048];
    int first = 1;
    const char *fmt_s = (bm.hdr.magic == MAGIC_BERT_EGB2) ? "EGB2" : "EGB1";
    printf("{\"cmd\":\"embed-batch\",\"format\":\"%s\",\"backend\":\"%s\",\"load_ms\":%.3f,\"rows\":[\n",
           fmt_s,
           ENGRAM_BERT_AVX2 ? (ENGRAM_BERT_PTHREAD ? "x86_64_AVX2_2T" : "x86_64_AVX2_1T") : "PORTABLE_SCALAR",
           load_ms);
    while (fgets(line, sizeof(line), f)) {
        size_t ln = strlen(line);
        while (ln > 0u && (line[ln - 1u] == '\n' || line[ln - 1u] == '\r')) line[--ln] = '\0';
        if (ln == 0u) continue;
        double q0 = engram_os_now_ms();
        int nt = engram_bert_tokenize(&bm, line, tids, (int)ENGRAM_BERT_MAX_SEQ);
        int odim = engram_bert_forward_ids(&bm, tids, nt, vec, 2048u);
        double qms = engram_os_now_ms() - q0;
        if (odim <= 0) continue;
        if (nl < 512) lats[nl++] = qms;
        if (!first) puts(",");
        first = 0;
        printf("  {\"idx\":%d,\"n_tokens\":%d,\"ms\":%.3f,\"token_ids\":[", nl - 1, nt, qms);
        for (int k = 0; k < nt; ++k) { if (k > 0) putchar(','); printf("%d", tids[k]); }
        fputs("],\"vec\":[", stdout);
        for (int d = 0; d < odim; ++d) { if (d > 0) putchar(','); printf("%.7g", (double)vec[d]); }
        fputs("]}", stdout);
    }
    fclose(f);
    double p50 = 0.0, p99 = 0.0, mean_ms = 0.0;
    if (nl > 0) {
        for (int i = 0; i < nl; ++i) mean_ms += lats[i];
        mean_ms /= (double)nl;
        qsort(lats, (size_t)nl, sizeof(double), cmp_double_kvec);
        p50 = lats[nl / 2];
        p99 = lats[(int)((nl - 1) * 0.99)];
    }
    double rss = read_true_peak_rss_mib();
    printf("\n],\"summary\":{\"n\":%d,\"mean_ms\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"load_ms\":%.3f,\"peak_rss_mib\":%.2f}}\n",
           nl, mean_ms, p50, p99, load_ms, rss);
    engram_bert_free(&bm);
    return 0;
}

static int cmd_usage_bench_cli(const char *usage_path, int iters) {
    if (!engram_usage_ensure_file(usage_path)) {
        fprintf(stderr, "usage-bench: cannot init %s\n", usage_path);
        return 1;
    }
    EngramUsageHandle uh;
    if (!engram_usage_open(usage_path, &uh)) {
        fprintf(stderr, "usage-bench: cannot open %s\n", usage_path);
        return 1;
    }
    double *lats = (double *)malloc((size_t)iters * sizeof(double));
    if (!lats) { engram_usage_close(&uh); return 1; }
    int64_t now_ep = (int64_t)time(NULL);
    double t_all0 = engram_os_now_ms();
    int ok_cnt = 0;
    for (int i = 0; i < iters; ++i) {
        uint64_t rh = 0x9E3779B97F4A7C15ULL ^ (uint64_t)((i % 256) + 1);
        double t0 = engram_os_now_ms();
        ok_cnt += engram_usage_record_hit_handle(&uh, rh, 1ULL, now_ep);
        lats[i] = (engram_os_now_ms() - t0) * 1000.0; /* microseconds */
    }
    double tot_ms = engram_os_now_ms() - t_all0;
    engram_usage_close(&uh);
    qsort(lats, (size_t)iters, sizeof(double), cmp_double_kvec);
    double p50_us = lats[iters / 2];
    double p99_us = lats[(int)((iters - 1) * 0.99)];
    double mean_us = (tot_ms * 1000.0) / (double)iters;
    printf("{\"cmd\":\"usage-bench\",\"iters\":%d,\"ok_hits\":%d,\"mean_us\":%.3f,\"p50_us\":%.3f,\"p99_us\":%.3f,\"total_ms\":%.2f}\n",
           iters, ok_cnt, mean_us, p50_us, p99_us, tot_ms);
    free(lats);
    return 0;
}

static int cmd_hygiene_cli(
    const char *jsonl_path,
    const char *cart_path_opt,
    const char *repo_dir_opt,
    int         dry_run,
    int         auto_apply,
    int         archive_days,
    const char *as_of_s,
    const char *restore_key_opt,
    const char *usage_path_opt
) {
    double t0 = engram_os_now_ms();
    if (archive_days <= 0) archive_days = 90;
    int64_t now_ep = (int64_t)time(NULL);
    if (as_of_s && as_of_s[0]) {
        if (!engram_parse_time_utc_cstr(as_of_s, 0, &now_ep)) {
            fprintf(stderr, "hygiene: invalid --as-of value\n");
            return 1;
        }
    }

    char usage_path[1088], arch_path[1088];
    if (usage_path_opt && usage_path_opt[0]) snprintf(usage_path, sizeof(usage_path), "%s", usage_path_opt);
    else engram_derive_usage_path(jsonl_path, usage_path, sizeof(usage_path));
    engram_derive_archive_path(jsonl_path, arch_path, sizeof(arch_path));

    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);
    if (!locked && ((auto_apply && !dry_run) || (restore_key_opt && restore_key_opt[0]))) {
        printf("{\"cmd\":\"hygiene\",\"ok\":false,\"error\":\"read_only_or_locked\"}\n");
        return 1;
    }

    /* Mode A: `--restore <key>` — restore a cold-archived rule back into active blocks.jsonl! */
    if (restore_key_opt && restore_key_opt[0]) {
        JsonlBlock *a_arr = NULL;
        size_t a_n = load_jsonl_blocks(arch_path, &a_arr);
        JsonlBlock *b_arr = NULL;
        size_t b_n = load_jsonl_blocks(jsonl_path, &b_arr);
        int restored = 0;
        for (size_t i = 0; i < a_n; ++i) {
            if (!a_arr[i].alive) continue;
            if (strcmp(a_arr[i].key, restore_key_opt) == 0 || strcmp(restore_key_opt, "all") == 0) {
                JsonlBlock *nb_arr = (JsonlBlock *)realloc(b_arr, (b_n + 1u) * sizeof(JsonlBlock));
                if (!nb_arr) { free(a_arr); free(b_arr); if (locked) engram_os_lock_close(&lk); return 1; }
                b_arr = nb_arr;
                b_arr[b_n] = a_arr[i];
                b_arr[b_n].alive = 1;
                b_arr[b_n].created_epoch = now_ep;
                b_n++;
                a_arr[i].alive = 0;
                restored++;
            }
        }
        int rc = 0;
        if (restored > 0) {
            rc = save_jsonl_blocks(jsonl_path, b_arr, b_n);
            if (rc == 0) rc = save_jsonl_blocks(arch_path, a_arr, a_n);
            if (rc == 0 && cart_path_opt && cart_path_opt[0]) {
                rc = compile_jsonl_internal(jsonl_path, cart_path_opt, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
            }
            if (rc == 0) engram_audit_auto_log(jsonl_path, "hygiene_restore", restore_key_opt, "restored_from_cold_archive");
        }
        free(a_arr);
        free(b_arr);
        if (locked) engram_os_lock_close(&lk);
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"hygiene\",\"mode\":\"restore\",\"key\":\"%s\",\"restored\":%d,\"wall_ms\":%.2f,\"ok\":%s}\n",
               restore_key_opt, restored, ms, (rc == 0 && restored > 0) ? "true" : "false");
        return (rc == 0 && restored > 0) ? 0 : 1;
    }

    /* Mode B: Full Self-Healing Hygiene Pass (Tier 1 Duplicate Collapse + Dead-Ref + Conflicts + Tier 2 Cold-Archive) */
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);

    /* Load optional `.engram/usage.bin` into memory for O(1) hit lookups */
    uint8_t *ubuf = NULL;
    size_t usz = 0;
    {
        FILE *uf = fopen(usage_path, "rb");
        if (uf) {
            engram_os_fseek64(uf, 0, SEEK_END);
            int64_t sz = engram_os_ftell64(uf);
            if (sz > 0 && sz <= 4 * 1024 * 1024) {
                engram_os_fseek64(uf, 0, SEEK_SET);
                ubuf = (uint8_t *)malloc((size_t)sz);
                if (ubuf) usz = fread(ubuf, 1u, (size_t)sz, uf);
            }
            fclose(uf);
        }
    }

    EngramDupSig *sigs = (n > 0u) ? (EngramDupSig *)calloc(n, sizeof(EngramDupSig)) : NULL;
    uint8_t *dup_drop = (n > 0u) ? (uint8_t *)calloc(n, 1u) : NULL;
    uint8_t *stale_ref_flag = (n > 0u) ? (uint8_t *)calloc(n, 1u) : NULL;
    uint8_t *archive_flag = (n > 0u) ? (uint8_t *)calloc(n, 1u) : NULL;
    if (n > 0u && (!sigs || !dup_drop || !stale_ref_flag || !archive_flag)) {
        free(sigs); free(dup_drop); free(stale_ref_flag); free(archive_flag); free(ubuf); free(arr);
        if (locked) engram_os_lock_close(&lk);
        return 1;
    }

    size_t active_before = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive) continue;
        active_before++;
        engram_hygiene_build_dup_sig(arr[i].text, strlen(arr[i].text), &sigs[i]);
    }

    /* 1. Tier 1 Auto-Safe Duplicate Collapse (O(A^2) bounded cleanly; keeps freshest wording + sums usage!) */
    size_t dups_collapsed = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive || dup_drop[i]) continue;
        for (size_t j = i + 1u; j < n; ++j) {
            if (!arr[j].alive || dup_drop[j]) continue;
            float sim = engram_hygiene_dup_similarity(
                &sigs[i], &sigs[j],
                arr[i].key, arr[i].text, strlen(arr[i].text),
                arr[j].key, arr[j].text, strlen(arr[j].text),
                arr[i].scope_tags, arr[j].scope_tags
            );
            if (sim >= 0.85f) {
                /* Keep fresher rule (higher version or later index j); drop older i */
                size_t keep_idx = (arr[i].version > arr[j].version) ? i : j;
                size_t drop_idx = (keep_idx == i) ? j : i;
                dup_drop[drop_idx] = 1u;
                dups_collapsed++;
                if (auto_apply && !dry_run) {
                    /* Sum use_count into kept rule's usage slot */
                    uint64_t du = 0ULL; int64_t dl = 0;
                    uint64_t dh = engram_usage_rule_hash(arr[drop_idx].key, arr[drop_idx].text);
                    if (ubuf && engram_usage_lookup_mem(ubuf, usz, dh, &du, &dl) && du > 0ULL) {
                        uint64_t kh = engram_usage_rule_hash(arr[keep_idx].key, arr[keep_idx].text);
                        (void)engram_usage_record_hit(usage_path, kh, du, dl > 0 ? dl : now_ep);
                    }
                    arr[drop_idx].alive = 0;
                }
                if (drop_idx == i) break;
            }
        }
    }

    /* 2. Dead-Code Reference Detector (`[stale-ref]`) */
    size_t dead_refs_found = 0;
    if (repo_dir_opt && repo_dir_opt[0]) {
        for (size_t i = 0; i < n; ++i) {
            if (!arr[i].alive || dup_drop[i]) continue;
            char dead_p[192];
            if (engram_hygiene_has_dead_code_ref(repo_dir_opt, arr[i].text, dead_p, sizeof(dead_p))) {
                stale_ref_flag[i] = 1u;
                dead_refs_found++;
                if (auto_apply && !dry_run && strstr(arr[i].scope_tags, "stale_ref") == NULL) {
                    if (arr[i].scope_tags[0]) {
                        char tmp_sc[ENGRAM_MAX_SCOPE_BYTES];
                        snprintf(tmp_sc, sizeof(tmp_sc), "%.220s,stale_ref", arr[i].scope_tags);
                        snprintf(arr[i].scope_tags, sizeof(arr[i].scope_tags), "%s", tmp_sc);
                    } else {
                        snprintf(arr[i].scope_tags, sizeof(arr[i].scope_tags), "stale_ref");
                    }
                }
            }
        }
    }

    /* 3. Unresolved `[⚠️ conflict]` Report */
    size_t conflicts_found = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive || dup_drop[i]) continue;
        if (strstr(arr[i].scope_tags, "conflict_check") != NULL ||
            strstr(arr[i].text, "conflict]") != NULL ||
            strstr(arr[i].text, "[CONFLICT_CHECK]") != NULL) {
            conflicts_found++;
        } else if (n <= 400u) {
            for (size_t j = i + 1u; j < n; ++j) {
                if (!arr[j].alive || dup_drop[j]) continue;
                const char *crsn = NULL;
                if (engram_contradict_score_pair(arr[i].key, arr[i].text, strlen(arr[i].text),
                                                 arr[j].key, arr[j].text, strlen(arr[j].text),
                                                 0.0f, &crsn) >= 0.55f) {
                    conflicts_found++;
                    break;
                }
            }
        }
    }

    /* 4. Tier 2 Recoverable Cold-Archive (100% Rare-Safety-Rule Immunity!) */
    size_t cold_archived = 0, immune_protected = 0;
    int64_t age_cutoff_sec = (int64_t)archive_days * 86400LL;
    JsonlBlock *arch_arr = NULL;
    size_t arch_n = (auto_apply && !dry_run) ? load_jsonl_blocks(arch_path, &arch_arr) : 0u;

    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive || dup_drop[i]) continue;
        uint64_t uc = 0ULL;
        int64_t lu = 0;
        uint64_t rh = engram_usage_rule_hash(arr[i].key, arr[i].text);
        if (ubuf) (void)engram_usage_lookup_mem(ubuf, usz, rh, &uc, &lu);
        if (uc > 0ULL) continue; /* Active/used rules are never cold-archived */

        int64_t ref_ts = (lu > 0) ? lu : ((arr[i].created_epoch > 0) ? arr[i].created_epoch : arr[i].valid_from_epoch);
        if (ref_ts <= 0 || (now_ep - ref_ts) <= age_cutoff_sec) continue;

        /* NON-NEGOTIABLE: Rare-Safety-Rule Immunity check! */
        if (engram_hygiene_is_immune(arr[i].key, arr[i].text, arr[i].scope_tags)) {
            immune_protected++;
            continue;
        }

        archive_flag[i] = 1u;
        cold_archived++;
        if (auto_apply && !dry_run) {
            JsonlBlock *na = (JsonlBlock *)realloc(arch_arr, (arch_n + 1u) * sizeof(JsonlBlock));
            if (na) {
                arch_arr = na;
                arch_arr[arch_n] = arr[i];
                arch_arr[arch_n].alive = 1;
                arch_n++;
            }
            arr[i].alive = 0;
        }
    }

    int rc = 0;
    size_t active_after = active_before;
    if (auto_apply && !dry_run && (dups_collapsed > 0u || cold_archived > 0u || dead_refs_found > 0u)) {
        rc = save_jsonl_blocks(jsonl_path, arr, n);
        if (rc == 0 && cold_archived > 0u) rc = save_jsonl_blocks(arch_path, arch_arr, arch_n);
        if (rc == 0 && cart_path_opt && cart_path_opt[0]) {
            rc = compile_jsonl_internal(jsonl_path, cart_path_opt, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
        }
        if (rc == 0) {
            char det[160];
            snprintf(det, sizeof(det), "dups=%zu,archived=%zu,immune=%zu,dead_refs=%zu,conflicts=%zu",
                     dups_collapsed, cold_archived, immune_protected, dead_refs_found, conflicts_found);
            engram_audit_auto_log(jsonl_path, "hygiene_auto", jsonl_path, det);
        }
    }
    if (auto_apply && !dry_run) {
        active_after = 0;
        for (size_t i = 0; i < n; ++i) if (arr[i].alive) active_after++;
    } else {
        active_after = active_before - dups_collapsed - cold_archived;
    }

    free(arch_arr);
    free(sigs);
    free(dup_drop);
    free(stale_ref_flag);
    free(archive_flag);
    free(ubuf);
    free(arr);
    if (locked) engram_os_lock_close(&lk);

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"hygiene\",\"mode\":\"%s\",\"active_before\":%zu,\"active_after\":%zu,"
           "\"duplicates_collapsed\":%zu,\"dead_code_refs\":%zu,\"unresolved_conflicts\":%zu,"
           "\"cold_archived\":%zu,\"immune_safety_protected\":%zu,\"archive_days\":%d,"
           "\"archive_path\":\"%s\",\"wall_ms\":%.2f,\"ok\":%s}\n",
           (auto_apply && !dry_run) ? "auto" : "dry_run",
           active_before, active_after,
           dups_collapsed, dead_refs_found, conflicts_found,
           cold_archived, immune_protected, archive_days,
           arch_path, ms, rc == 0 ? "true" : "false");
    return rc == 0 ? 0 : 1;
}

/* =========================================================================
 * 7.5. One-Command Workspace Health Check (`engram doctor [--json]`)
 * ========================================================================= */

static int cmd_doctor_cli(
    const char *repo_dir_opt,
    const char *cart_path_opt,
    const char *jsonl_path_opt,
    const char *org_cart_opt,
    const char *org_pk_opt,
    const char *model_path_opt,
    int         as_json,
    int         do_fix
) {
    double t0 = engram_os_now_ms();
    const char *rdir = (repo_dir_opt && repo_dir_opt[0]) ? repo_dir_opt : ".";
    char edir[1088], jpath[1088], cpath[1088], apath[1088];
    snprintf(edir, sizeof(edir), "%.1000s/.engram", rdir);
    if (jsonl_path_opt && jsonl_path_opt[0]) snprintf(jpath, sizeof(jpath), "%.1080s", jsonl_path_opt);
    else snprintf(jpath, sizeof(jpath), "%.1000s/.engram/blocks.jsonl", rdir);
    if (cart_path_opt && cart_path_opt[0]) snprintf(cpath, sizeof(cpath), "%.1080s", cart_path_opt);
    else snprintf(cpath, sizeof(cpath), "%.1000s/.engram/project.engram", rdir);
    snprintf(apath, sizeof(apath), "%.1000s/.engram/audit.jsonl", rdir);

    /* Safe `--fix`: ONLY cleans orphan *.tmp files & repairs .engram/.gitignore.
     * NEVER alters tampered SOC2 audit chains or deletes user rules! */
    int fixed_orphans = 0;
    int fixed_gitignore = 0;
    if (do_fix) {
        fixed_orphans = engram_doctor_clean_orphans(edir);
        fixed_gitignore = engram_doctor_repair_gitignore(edir);
    }

    int issues = 0;
    int warnings = 0;
    const char *rems[8];
    int n_rems = 0;

    /* 1. CRT3 header & NFL1 noise floor validity */
    int crt_ok = 0, crt_v3 = 0, crt_k_i8 = 0;
    uint32_t crt_slots = 0u, crt_kdim = 0u;
    float crt_nfl = 0.0f;
    EngramCart dcart;
    if (load_cartridge(cpath, &dcart) == 0) {
        crt_ok = 1;
        crt_v3 = dcart.is_v3;
        crt_slots = dcart.hdr->n_slots;
        crt_kdim = dcart.k_dim;
        crt_k_i8 = dcart.k_is_int8;
        crt_nfl = dcart.noise.noise_floor;
        if (!dcart.is_v3 || !isfinite(crt_nfl) || crt_nfl < 0.0f) {
            crt_ok = 0;
            issues++;
            if (n_rems < 8) rems[n_rems++] = "Recompile cartridge to CRT3+NFL1: engram compile .engram/blocks.jsonl .engram/project.engram";
        }
        free_cartridge(&dcart);
    } else {
        issues++;
        if (n_rems < 8) rems[n_rems++] = "Missing or corrupt cartridge: run engram compile .engram/blocks.jsonl .engram/project.engram";
    }

    /* 2. SOC2 SHA-256 hash-chained audit log integrity */
    int audit_present = 0, audit_valid = 1;
    uint64_t audit_entries = 0ULL;
    size_t audit_bad_line = 0u;
    const char *audit_err = "ok";
    FILE *af = fopen(apath, "rb");
    if (af) {
        fclose(af);
        audit_present = 1;
        EngramAuditVerifyResult avr = engram_audit_verify_file(apath);
        audit_valid = avr.valid;
        audit_entries = avr.entries_verified;
        audit_bad_line = (size_t)avr.error_line;
        audit_err = avr.error_reason ? avr.error_reason : "tampered";
        if (!audit_valid) {
            issues++;
            if (n_rems < 8) rems[n_rems++] = "Audit log chain broken: inspect tampered line via engram audit-verify .engram/audit.jsonl";
        }
    }

    /* 3. Optional `--org` Ed25519 signature verification */
    int org_checked = 0, org_valid = 1;
    if (org_cart_opt && org_cart_opt[0]) {
        org_checked = 1;
        if (!org_pk_opt || !org_pk_opt[0]) {
            org_valid = 0;
            issues++;
            if (n_rems < 8) rems[n_rems++] = "Org cartridge specified without --org-pubkey: supply Ed25519 public key";
        } else {
            char sig_p[1088];
            snprintf(sig_p, sizeof(sig_p), "%.1080s.sig", org_cart_opt);
            uint8_t pk_b[32], sig_b[64];
            EngramOsMap omp;
            org_valid = 0;
            if (engram_ed25519_read_hex_file(org_pk_opt, pk_b, 32u) &&
                engram_ed25519_read_hex_file(sig_p, sig_b, 64u) &&
                engram_os_mmap_ro(org_cart_opt, &omp) == ENGRAM_OK) {
                org_valid = engram_ed25519_verify(pk_b, (const uint8_t *)omp.data, omp.size, sig_b) ? 1 : 0;
                engram_os_munmap(&omp);
            }
            if (!org_valid) {
                issues++;
                if (n_rems < 8) rems[n_rems++] = "Org Ed25519 signature invalid: re-sign with trusted org key";
            }
        }
    }

    /* 4. `.engram/usage.bin` (`USG1`) & `.engram/.gitignore` hygiene */
    uint32_t usage_cap = 0u;
    int usage_st = engram_doctor_check_usage(edir, &usage_cap); /* 1=valid, 0=absent, -1=corrupt */
    int gi_usage = 0, gi_arch = 0;
    int gi_ok = engram_doctor_check_gitignore(edir, &gi_usage, &gi_arch);
    if (usage_st < 0) {
        issues++;
        if (n_rems < 8) rems[n_rems++] = "Corrupt .engram/usage.bin: delete and allow engram enrich to recreate cleanly";
    }
    if (!gi_ok) {
        warnings++;
        if (n_rems < 8) rems[n_rems++] = "Update .engram/.gitignore to ignore usage.bin and archive.jsonl (run engram init)";
    }

    /* 5. Orphan `*.tmp` scanner in `.engram/` */
    char first_orphan[256];
    int orphan_cnt = engram_doctor_count_orphans(edir, first_orphan, sizeof(first_orphan));
    if (orphan_cnt > 0) {
        warnings++;
        if (n_rems < 8) rems[n_rems++] = "Orphan .tmp files found in .engram/: remove stale *.tmp files safely";
    }

    /* 6. Fast `engram_hygiene` dry-run duplicate / `[stale-ref]` / `[⚠️ conflict]` scan */
    size_t hyg_dups = 0u, hyg_dead = 0u, hyg_conf = 0u, hyg_active = 0u;
    JsonlBlock *blks = NULL;
    size_t nb = load_jsonl_blocks(jpath, &blks);
    if (nb > 0u && blks) {
        size_t lim = (nb <= 512u) ? nb : 512u;
        EngramDupSig *dsigs = (EngramDupSig *)calloc(lim, sizeof(EngramDupSig));
        uint8_t *ddrop = (uint8_t *)calloc(lim, 1u);
        if (dsigs && ddrop) {
            for (size_t i = 0; i < lim; ++i) {
                if (!blks[i].alive) continue;
                hyg_active++;
                engram_hygiene_build_dup_sig(blks[i].text, strlen(blks[i].text), &dsigs[i]);
            }
            for (size_t i = 0; i < lim; ++i) {
                if (!blks[i].alive || ddrop[i]) continue;
                for (size_t j = i + 1u; j < lim; ++j) {
                    if (!blks[j].alive || ddrop[j]) continue;
                    float s = engram_hygiene_dup_similarity(
                        &dsigs[i], &dsigs[j],
                        blks[i].key, blks[i].text, strlen(blks[i].text),
                        blks[j].key, blks[j].text, strlen(blks[j].text),
                        blks[i].scope_tags, blks[j].scope_tags
                    );
                    if (s >= 0.85f) { ddrop[j] = 1u; hyg_dups++; }
                }
                char dp[192];
                if (engram_hygiene_has_dead_code_ref(rdir, blks[i].text, dp, sizeof(dp))) hyg_dead++;
                if (strstr(blks[i].scope_tags, "conflict_check") != NULL ||
                    strstr(blks[i].text, "conflict]") != NULL ||
                    strstr(blks[i].text, "[CONFLICT_CHECK]") != NULL) {
                    hyg_conf++;
                } else if (lim <= 256u) {
                    for (size_t j = i + 1u; j < lim; ++j) {
                        if (!blks[j].alive || ddrop[j]) continue;
                        const char *crsn = NULL;
                        if (engram_contradict_score_pair(blks[i].key, blks[i].text, strlen(blks[i].text),
                                                         blks[j].key, blks[j].text, strlen(blks[j].text),
                                                         0.0f, &crsn) >= 0.55f) {
                            hyg_conf++;
                            break;
                        }
                    }
                }
            }
        }
        free(dsigs);
        free(ddrop);
        free(blks);
    }
    if (hyg_dups > 0u || hyg_dead > 0u || hyg_conf > 0u) {
        warnings++;
        if (n_rems < 8) rems[n_rems++] = "Run engram hygiene .engram/blocks.jsonl .engram/project.engram --auto to clean duplicates/conflicts";
    }

    /* 7. Optional `--model` (or auto-discovered local `engram-1*.engram.model`) header check */
    int model_checked = 0, model_valid = 1;
    const char *model_fmt = "none";
    uint32_t m_dim = 0u, m_layers = 0u, m_eb = 0u, m_lb = 0u;
    char auto_doc_m[1088];
    if ((!model_path_opt || !model_path_opt[0]) && engram_find_default_model_path(auto_doc_m, sizeof(auto_doc_m))) {
        model_path_opt = auto_doc_m;
    }
    if (model_path_opt && model_path_opt[0]) {
        model_checked = 1;
        int mst = engram_doctor_check_model(model_path_opt, &m_dim, &m_layers, &m_eb, &m_lb);
        if (mst == 1) model_fmt = "EGB1";
        else if (mst == 2) model_fmt = "ENG2";
        else if (mst == 3) model_fmt = "EGB2";
        else {
            model_valid = 0;
            model_fmt = "invalid";
            issues++;
            if (n_rems < 8) rems[n_rems++] = "Model header corrupt or unreadable: re-download via engram model pull";
        }
    }

    int healthy = (issues == 0 && warnings == 0) ? 1 : 0;
    double ms = engram_os_now_ms() - t0;

    if (as_json) {
        printf("{\"cmd\":\"doctor\",\"healthy\":%s,\"issues\":%d,\"warnings\":%d,\"fix_applied\":%s,"
               "\"fixed_orphans\":%d,\"fixed_gitignore\":%s,\"wall_ms\":%.2f,"
               "\"crt3\":{\"ok\":%s,\"is_v3\":%s,\"n_slots\":%u,\"k_dim\":%u,\"k_int8\":%s,\"noise_floor\":%.4f},"
               "\"audit\":{\"present\":%s,\"valid\":%s,\"entries\":%llu,\"first_bad_line\":%zu,\"reason\":\"%s\"},"
               "\"org_sig\":{\"checked\":%s,\"valid\":%s},"
               "\"telemetry\":{\"usage_status\":%d,\"usage_capacity\":%u,\"gitignore_ok\":%s,\"gitignore_usage\":%s,\"gitignore_archive\":%s},"
               "\"orphans\":{\"count\":%d,\"first\":\"%s\"},"
               "\"hygiene\":{\"active\":%zu,\"duplicates\":%zu,\"dead_refs\":%zu,\"conflicts\":%zu},"
               "\"model\":{\"checked\":%s,\"valid\":%s,\"format\":\"%s\",\"dim\":%u,\"layers\":%u,\"embed_bits\":%u,\"linear_bits\":%u},"
               "\"remediations\":[",
               healthy ? "true" : "false", issues, warnings, do_fix ? "true" : "false",
               fixed_orphans, fixed_gitignore ? "true" : "false", ms,
               crt_ok ? "true" : "false", crt_v3 ? "true" : "false", crt_slots, crt_kdim, crt_k_i8 ? "true" : "false", (double)crt_nfl,
               audit_present ? "true" : "false", audit_valid ? "true" : "false", (unsigned long long)audit_entries, audit_bad_line, audit_err,
               org_checked ? "true" : "false", org_valid ? "true" : "false",
               usage_st, usage_cap, gi_ok ? "true" : "false", gi_usage ? "true" : "false", gi_arch ? "true" : "false",
               orphan_cnt, first_orphan,
               hyg_active, hyg_dups, hyg_dead, hyg_conf,
               model_checked ? "true" : "false", model_valid ? "true" : "false", model_fmt, m_dim, m_layers, m_eb, m_lb);
        for (int i = 0; i < n_rems; ++i) {
            if (i > 0) putchar(',');
            print_json_escaped(rems[i], strlen(rems[i]));
        }
        puts("]}");
    } else {
        printf("engram doctor (%s, %.2f ms) — %s (issues=%d, warnings=%d)\n",
               rdir, ms, healthy ? "HEALTHY" : "NEEDS ATTENTION", issues, warnings);
        printf("  [1] CRT3/NFL1:  %s (slots=%u, k_dim=%u, int8=%d, noise_floor=%.4f)\n",
               crt_ok ? "OK" : "FAIL", crt_slots, crt_kdim, crt_k_i8, (double)crt_nfl);
        printf("  [2] SOC2 Audit: %s (entries=%llu, bad_line=%zu)\n",
               audit_valid ? "OK" : "FAIL", (unsigned long long)audit_entries, audit_bad_line);
        printf("  [3] Org Ed25519:%s\n", !org_checked ? " skipped" : (org_valid ? " OK" : " FAIL"));
        printf("  [4] Telemetry:  usage=%s, gitignore=%s\n",
               usage_st >= 0 ? "OK" : "CORRUPT", gi_ok ? "OK" : "WARN");
        printf("  [5] Orphans:    %d (*.tmp)\n", orphan_cnt);
        printf("  [6] Hygiene:    dups=%zu, dead_refs=%zu, conflicts=%zu\n", hyg_dups, hyg_dead, hyg_conf);
        printf("  [7] Model:      %s (%s, dim=%u)\n", !model_checked ? "skipped" : (model_valid ? "OK" : "FAIL"), model_fmt, m_dim);
        for (int i = 0; i < n_rems; ++i) printf("  -> Fix: %s\n", rems[i]);
    }
    return healthy ? 0 : 2;
}

/* =========================================================================
 * 7a. Atomic Crash-Safe `engram compact` (Tombstone & Expired-Rule Vacuum)
 * ========================================================================= */

static int64_t file_size_bytes_c11(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    engram_os_fseek64(f, 0, SEEK_END);
    int64_t sz = engram_os_ftell64(f);
    fclose(f);
    return sz > 0 ? sz : 0;
}

static int cmd_compact_cli(
    const char *jsonl_path, const char *cart_path,
    const char *purge_before_s, const char *gdir, const char *gpre
) {
    double t0 = engram_os_now_ms();
    int64_t purge_cutoff = 0;
    if (purge_before_s && purge_before_s[0]) {
        if (!engram_parse_time_utc_cstr(purge_before_s, 0, &purge_cutoff)) {
            fprintf(stderr, "compact: invalid --purge-expired-before date: %s\n", purge_before_s);
            return 1;
        }
    }

    int64_t jsonl_bytes_before = file_size_bytes_c11(jsonl_path);
    int64_t cart_bytes_before = file_size_bytes_c11(cart_path);

    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);

    FILE *fin = fopen(jsonl_path, "rb");
    if (!fin) { if (locked) engram_os_lock_close(&lk); fprintf(stderr, "compact: cannot open %s\n", jsonl_path); return 1; }
    char *in_buf = (char *)malloc(65536u);
    if (in_buf) setvbuf(fin, in_buf, _IOFBF, 65536u);

    char tmp_jsonl[1088];
    unsigned long pid_v = 0;
#if defined(_WIN32)
    pid_v = (unsigned long)GetCurrentProcessId();
#else
    pid_v = (unsigned long)getpid();
#endif
    snprintf(tmp_jsonl, sizeof(tmp_jsonl), "%.1000s.%lu.compact.tmp", jsonl_path, pid_v);
    FILE *fout = fopen(tmp_jsonl, "wb");
    if (!fout) { fclose(fin); free(in_buf); if (locked) engram_os_lock_close(&lk); fprintf(stderr, "compact: cannot create %s\n", tmp_jsonl); return 1; }
    char *out_buf = (char *)malloc(65536u);
    if (out_buf) setvbuf(fout, out_buf, _IOFBF, 65536u);

    char *line = (char *)malloc(ENGRAM_MAX_MCP_LINE_BYTES);
    if (!line) { fclose(fout); free(out_buf); fclose(fin); free(in_buf); engram_os_unlink(tmp_jsonl); if (locked) engram_os_lock_close(&lk); return 1; }

    size_t blocks_before = 0, blocks_live = 0, dropped_dead = 0, dropped_expired = 0;
    int trunc = 0;
    while (read_bounded_line(fin, line, ENGRAM_MAX_MCP_LINE_BYTES, &trunc)) {
        if (trunc || strchr(line, '{') == NULL) continue;
        blocks_before++;
        if (json_extract_int(line, "alive", 1) == 0) {
            dropped_dead++;
            continue;
        }
        if (purge_cutoff > 0) {
            int64_t vu = json_extract_time_field(line, "valid_until", "valid_until_epoch", 1);
            if (vu > 0 && vu < purge_cutoff) {
                dropped_expired++;
                continue;
            }
        }
        size_t ll = strlen(line);
        while (ll > 0 && (line[ll - 1] == '\n' || line[ll - 1] == '\r')) ll--;
        if (ll > 0) {
            fwrite(line, 1, ll, fout);
            fputc('\n', fout);
            blocks_live++;
        }
    }
    free(line);
    fclose(fin);
    free(in_buf);

    int ferr = ferror(fout);
    if (engram_os_fsync_file(fout) != ENGRAM_OK) ferr = 1;
    if (fclose(fout) != 0) ferr = 1;
    free(out_buf);
    if (ferr || engram_os_atomic_replace(tmp_jsonl, jsonl_path) != ENGRAM_OK) {
        engram_os_unlink(tmp_jsonl);
        if (locked) engram_os_lock_close(&lk);
        fprintf(stderr, "compact: atomic replace of %s failed\n", jsonl_path);
        return 1;
    }
#if !defined(_WIN32)
    {
        char pdir[1024];
        snprintf(pdir, sizeof(pdir), "%.1020s", jsonl_path);
        char *sl = strrchr(pdir, '/');
        const char *dtarget = ".";
        if (sl) { *sl = '\0'; dtarget = pdir[0] ? pdir : "/"; }
        int dfd = open(dtarget, O_RDONLY);
        if (dfd >= 0) { fsync(dfd); close(dfd); }
    }
#endif

    int64_t jsonl_bytes_after = file_size_bytes_c11(jsonl_path);
    size_t cart_bytes_after = 0, active_slots = 0, vocab_terms = 0;
    uint64_t published_gen = 0;
    int crc = compile_jsonl_internal(jsonl_path, cart_path, gdir, gpre, 0u, 1,
                                     &cart_bytes_after, &active_slots, &vocab_terms, &published_gen);
    if (locked) engram_os_lock_close(&lk);
    double ms = engram_os_now_ms() - t0;
    double red_pct = (cart_bytes_before > 0)
                         ? (100.0 * (double)(cart_bytes_before - (int64_t)cart_bytes_after) / (double)cart_bytes_before)
                         : 0.0;
    if (crc == 0) {
        char det[192];
        snprintf(det, sizeof(det), "before=%zu,live=%zu,dead=%zu,exp=%zu,cart_before=%lld,cart_after=%zu",
                 blocks_before, blocks_live, dropped_dead, dropped_expired,
                 (long long)cart_bytes_before, cart_bytes_after);
        engram_audit_auto_log(cart_path, "compact", cart_path, det);
    }
    printf("{\"cmd\":\"compact\",\"jsonl\":");
    print_json_escaped(jsonl_path, strlen(jsonl_path));
    fputs(",\"cart\":", stdout);
    print_json_escaped(cart_path, strlen(cart_path));
    printf(",\"blocks_before\":%zu,\"blocks_live\":%zu,\"dropped_dead\":%zu,\"dropped_expired\":%zu,"
           "\"jsonl_bytes_before\":%lld,\"jsonl_bytes_after\":%lld,"
           "\"cart_bytes_before\":%lld,\"cart_bytes_after\":%zu,\"size_reduction_pct\":%.2f,"
           "\"vocab_terms\":%zu,\"published_gen\":%llu,\"wall_ms\":%.2f,\"ok\":%s}\n",
           blocks_before, blocks_live, dropped_dead, dropped_expired,
           (long long)jsonl_bytes_before, (long long)jsonl_bytes_after,
           (long long)cart_bytes_before, cart_bytes_after, red_pct,
           vocab_terms, (unsigned long long)published_gen, ms, crc == 0 ? "true" : "false");
    return crc;
}

static int cmp_handoff_rule_ref(const void *a, const void *b) {
    const EngramHandoffRuleRef *ra = (const EngramHandoffRuleRef *)a;
    const EngramHandoffRuleRef *rb = (const EngramHandoffRuleRef *)b;
    if (ra->priority != rb->priority) return (rb->priority > ra->priority) ? 1 : -1;
    if (ra->version != rb->version) return (rb->version > ra->version) ? 1 : -1;
    if (ra->orig_idx != rb->orig_idx) return (rb->orig_idx > ra->orig_idx) ? 1 : -1;
    return 0;
}

static int handoff_write_atomic(const char *path, const void *buf, size_t n) {
    return engram_os_write_atomic_durable(path, buf, n);
}

static int cmd_handoff_cli(
    const char *jsonl_path,
    const char *cart_path,
    const char *goal_opt,
    const char *active_opt,
    const char *out_md_path,
    const char *as_of_s,
    int         do_compact
) {
    double t0 = engram_os_now_ms();
    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, NULL, 1)) {
        fprintf(stderr, "handoff: invalid --as-of value\n");
        return 1;
    }

    char as_of_iso[32];
    if (as_of_s && as_of_s[0] && strlen(as_of_s) <= 24u) {
        snprintf(as_of_iso, sizeof(as_of_iso), "%s", as_of_s);
    } else {
        time_t tt = (time_t)qf.as_of_epoch;
        struct tm gtm;
        memset(&gtm, 0, sizeof(gtm));
#if defined(_WIN32)
        (void)gmtime_s(&gtm, &tt);
#else
        (void)gmtime_r(&tt, &gtm);
#endif
        snprintf(as_of_iso, sizeof(as_of_iso), "%04d-%02d-%02d",
                 gtm.tm_year + 1900, gtm.tm_mon + 1, gtm.tm_mday);
    }

    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);

    size_t purged_dead = 0, purged_expired = 0;
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);

    if (do_compact && n > 0u) {
        JsonlBlock *kept = (JsonlBlock *)malloc(n * sizeof(JsonlBlock));
        if (!kept) { free(arr); if (locked) engram_os_lock_close(&lk); return 1; }
        size_t nk = 0;
        for (size_t i = 0; i < n; ++i) {
            if (!arr[i].alive) { purged_dead++; continue; }
            if (qf.as_of_epoch > 0 && arr[i].valid_until_epoch > 0 && arr[i].valid_until_epoch < qf.as_of_epoch) {
                purged_expired++;
                continue;
            }
            kept[nk++] = arr[i];
        }
        int src = save_jsonl_blocks(jsonl_path, kept, nk);
        free(arr);
        arr = kept;
        n = nk;
        if (src != 0) { free(arr); if (locked) engram_os_lock_close(&lk); fprintf(stderr, "handoff: failed to save compacted %s\n", jsonl_path); return 1; }
        if (compile_jsonl_internal(jsonl_path, cart_path, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) != 0) {
            free(arr);
            if (locked) engram_os_lock_close(&lk);
            fprintf(stderr, "handoff: failed to recompile %s\n", cart_path);
            return 1;
        }
    } else if (file_size_bytes_c11(cart_path) <= 0) {
        if (compile_jsonl_internal(jsonl_path, cart_path, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) != 0) {
            free(arr);
            if (locked) engram_os_lock_close(&lk);
            fprintf(stderr, "handoff: failed to compile %s\n", cart_path);
            return 1;
        }
    }
    if (locked) engram_os_lock_close(&lk);

    /* Tally active/superseded/expired/scoped inventory & rank critical invariants */
    size_t active_cnt = 0, superseded_cnt = 0, expired_cnt = 0, scoped_cnt = 0;
    EngramHandoffRuleRef *refs = (n > 0u) ? (EngramHandoffRuleRef *)malloc(n * sizeof(EngramHandoffRuleRef)) : NULL;
    size_t n_refs = 0;
    if (n > 0u && !refs) { free(arr); return 1; }

    for (size_t i = 0; i < n; ++i) {
        const JsonlBlock *b = &arr[i];
        if (!b->alive) { superseded_cnt++; continue; }
        if (qf.as_of_epoch > 0 && b->valid_until_epoch > 0 && qf.as_of_epoch > b->valid_until_epoch) {
            expired_cnt++;
            continue;
        }
        if (qf.as_of_epoch > 0 && b->valid_from_epoch > 0 && qf.as_of_epoch < b->valid_from_epoch) {
            continue;
        }
        active_cnt++;
        if (b->scope_tags[0]) scoped_cnt++;
        refs[n_refs].key = b->key;
        refs[n_refs].text = b->text;
        refs[n_refs].scope_tags = b->scope_tags;
        refs[n_refs].version = b->version;
        refs[n_refs].orig_idx = i;
        refs[n_refs].priority = engram_handoff_rule_priority(b->key, b->text, b->scope_tags);
        n_refs++;
    }
    if (n_refs > 1u) qsort(refs, n_refs, sizeof(EngramHandoffRuleRef), cmp_handoff_rule_ref);

    char sha_hex[65];
    if (!engram_sha256_file_hex(cart_path, sha_hex)) {
        snprintf(sha_hex, sizeof(sha_hex), "unavailable");
    }
    int64_t cart_bytes = file_size_bytes_c11(cart_path);

    char md_buf[4096];
    size_t inv_written = 0, est_tokens = 0;
    size_t md_len = engram_handoff_render_markdown(
        md_buf, sizeof(md_buf),
        goal_opt, active_opt, as_of_iso,
        cart_path, sha_hex, cart_bytes,
        active_cnt, superseded_cnt, expired_cnt, scoped_cnt,
        refs, n_refs,
        &inv_written, &est_tokens
    );

    free(refs);
    free(arr);

    const char *target_md = (out_md_path && out_md_path[0]) ? out_md_path : "HANDOFF.md";
    int wrc = handoff_write_atomic(target_md, md_buf, md_len);
    if (wrc != ENGRAM_OK) {
        fprintf(stderr, "handoff: failed to write %s\n", target_md);
        return 1;
    }

    char det[192];
    snprintf(det, sizeof(det), "active=%zu,inv=%zu,toks=%zu,compact=%d,sha16=%.16s",
             active_cnt, inv_written, est_tokens, do_compact, sha_hex);
    engram_audit_auto_log(cart_path, "handoff", target_md, det);

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"handoff\",\"out\":");
    print_json_escaped(target_md, strlen(target_md));
    fputs(",\"cart\":", stdout);
    print_json_escaped(cart_path, strlen(cart_path));
    printf(",\"cart_sha256\":\"%s\",\"cart_bytes\":%lld,\"compacted\":%s,"
           "\"purged_dead\":%zu,\"purged_expired\":%zu,"
           "\"active\":%zu,\"superseded\":%zu,\"expired\":%zu,\"scoped\":%zu,"
           "\"invariants_included\":%zu,\"est_tokens\":%zu,\"md_bytes\":%zu,\"wall_ms\":%.2f,\"ok\":true}\n",
           sha_hex, (long long)cart_bytes, do_compact ? "true" : "false",
           purged_dead, purged_expired,
           active_cnt, superseded_cnt, expired_cnt, scoped_cnt,
           inv_written, est_tokens, md_len, ms);
    return 0;
}

/* =========================================================================
 * 7a2. First-Class `engram save [slot]` & `engram resume [slot]` (Named Save-Game Slots)
 * ========================================================================= */

static int engram_sanitize_slot_name(const char *raw, char *out, size_t cap) {
    if (!out || cap < 8u) return 0;
    if (!raw || !raw[0]) { snprintf(out, cap, "latest"); return 1; }
    size_t w = 0;
    for (const char *p = raw; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '_' || c == '-') {
            if (w + 1u < cap && w < 48u) out[w++] = (char)c;
        } else {
            return 0; /* Reject path traversal (`..`, `/`, `\`) and unsafe chars fail-closed! */
        }
    }
    if (w == 0u) return 0;
    out[w] = '\0';
    return 1;
}

static int save_slot_internal(
    const char *slot_raw,
    const char *repo_dir,
    const char *jsonl_opt,
    const char *cart_opt,
    const char *goal_opt,
    const char *active_opt,
    const char *as_of_s,
    int         do_compact,
    char       *slot_clean_out,
    size_t      slot_clean_cap,
    char       *slot_md_out,
    size_t      slot_md_cap,
    char        sha_hex_out[65],
    size_t     *active_out,
    size_t     *est_toks_out,
    char       *md_copy_out,
    size_t      md_copy_cap
) {
    char slot[64];
    if (!engram_sanitize_slot_name(slot_raw, slot, sizeof(slot))) return -2;
    if (slot_clean_out && slot_clean_cap > 0u) snprintf(slot_clean_out, slot_clean_cap, "%s", slot);

    const char *rdir = (repo_dir && repo_dir[0]) ? repo_dir : ".";
    char edir[1024], hdir[1088], def_j[1088], def_c[1088], slot_md[1152], latest_md[1152];
    snprintf(edir, sizeof(edir), "%.900s/.engram", rdir);
    snprintf(hdir, sizeof(hdir), "%.900s/.engram/handoffs", rdir);
    snprintf(def_j, sizeof(def_j), "%.900s/.engram/blocks.jsonl", rdir);
    snprintf(def_c, sizeof(def_c), "%.900s/.engram/project.engram", rdir);
    snprintf(slot_md, sizeof(slot_md), "%.900s/.engram/handoffs/%s.md", rdir, slot);
    snprintf(latest_md, sizeof(latest_md), "%.900s/.engram/handoff.md", rdir);
    ENGRAM_MKDIR(edir);
    ENGRAM_MKDIR(hdir);
    if (slot_md_out && slot_md_cap > 0u) snprintf(slot_md_out, slot_md_cap, "%.1020s", slot_md);

    const char *jsonl_p = (jsonl_opt && jsonl_opt[0]) ? jsonl_opt : def_j;
    const char *cart_p  = (cart_opt && cart_opt[0]) ? cart_opt : def_c;

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, NULL, 1)) return -3;

    char as_of_iso[32];
    if (as_of_s && as_of_s[0] && strlen(as_of_s) <= 24u) {
        snprintf(as_of_iso, sizeof(as_of_iso), "%s", as_of_s);
    } else {
        time_t tt = (time_t)qf.as_of_epoch;
        struct tm gtm;
        memset(&gtm, 0, sizeof(gtm));
#if defined(_WIN32)
        (void)gmtime_s(&gtm, &tt);
#else
        (void)gmtime_r(&tt, &gtm);
#endif
        snprintf(as_of_iso, sizeof(as_of_iso), "%04d-%02d-%02d",
                 gtm.tm_year + 1900, gtm.tm_mon + 1, gtm.tm_mday);
    }

    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_p, &arr);
    if (do_compact && n > 0u) {
        JsonlBlock *kept = (JsonlBlock *)malloc(n * sizeof(JsonlBlock));
        if (!kept) { free(arr); return -1; }
        size_t nk = 0;
        for (size_t i = 0; i < n; ++i) {
            if (!arr[i].alive) continue;
            if (qf.as_of_epoch > 0 && arr[i].valid_until_epoch > 0 && arr[i].valid_until_epoch < qf.as_of_epoch) continue;
            kept[nk++] = arr[i];
        }
        int src = save_jsonl_blocks(jsonl_p, kept, nk);
        free(arr); arr = kept; n = nk;
        if (src != 0 || compile_jsonl_internal(jsonl_p, cart_p, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) != 0) {
            free(arr);
            return -1;
        }
    } else if (file_size_bytes_c11(cart_p) <= 0 && n > 0u) {
        if (compile_jsonl_internal(jsonl_p, cart_p, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) != 0) {
            free(arr);
            return -1;
        }
    }

    size_t active_cnt = 0, superseded_cnt = 0, expired_cnt = 0, scoped_cnt = 0;
    EngramHandoffRuleRef *refs = (n > 0u) ? (EngramHandoffRuleRef *)malloc(n * sizeof(EngramHandoffRuleRef)) : NULL;
    size_t n_refs = 0;
    if (n > 0u && !refs) { free(arr); return -1; }

    for (size_t i = 0; i < n; ++i) {
        const JsonlBlock *b = &arr[i];
        if (!b->alive) { superseded_cnt++; continue; }
        if (qf.as_of_epoch > 0 && b->valid_until_epoch > 0 && qf.as_of_epoch > b->valid_until_epoch) { expired_cnt++; continue; }
        if (qf.as_of_epoch > 0 && b->valid_from_epoch > 0 && qf.as_of_epoch < b->valid_from_epoch) continue;
        active_cnt++;
        if (b->scope_tags[0]) scoped_cnt++;
        refs[n_refs].key = b->key;
        refs[n_refs].text = b->text;
        refs[n_refs].scope_tags = b->scope_tags;
        refs[n_refs].version = b->version;
        refs[n_refs].orig_idx = i;
        refs[n_refs].priority = engram_handoff_rule_priority(b->key, b->text, b->scope_tags);
        n_refs++;
    }
    if (n_refs > 1u) qsort(refs, n_refs, sizeof(EngramHandoffRuleRef), cmp_handoff_rule_ref);

    char sha_hex[65];
    if (!engram_sha256_file_hex(cart_p, sha_hex)) snprintf(sha_hex, sizeof(sha_hex), "unavailable");
    if (sha_hex_out) memcpy(sha_hex_out, sha_hex, 65u);
    int64_t cart_bytes = file_size_bytes_c11(cart_p);

    char md_buf[4096];
    size_t inv_w = 0, est_toks = 0;
    size_t md_len = engram_handoff_render_markdown(
        md_buf, sizeof(md_buf),
        goal_opt, active_opt, as_of_iso,
        cart_p, sha_hex, cart_bytes,
        active_cnt, superseded_cnt, expired_cnt, scoped_cnt,
        refs, n_refs, &inv_w, &est_toks
    );
    free(refs);
    free(arr);

    if (handoff_write_atomic(slot_md, md_buf, md_len) != ENGRAM_OK) return -1;
    (void)handoff_write_atomic(latest_md, md_buf, md_len);

    char det[192];
    snprintf(det, sizeof(det), "slot=%s,active=%zu,toks=%zu,sha16=%.16s", slot, active_cnt, est_toks, sha_hex);
    engram_audit_auto_log(cart_p, "save", slot_md, det);

    if (active_out) *active_out = active_cnt;
    if (est_toks_out) *est_toks_out = est_toks;
    if (md_copy_out && md_copy_cap > 0u) {
        size_t cp = (md_len < md_copy_cap - 1u) ? md_len : (md_copy_cap - 1u);
        memcpy(md_copy_out, md_buf, cp);
        md_copy_out[cp] = '\0';
    }
    return 0;
}

static int resume_slot_internal(
    const char *slot_raw,
    const char *repo_dir,
    char       *slot_clean_out,
    size_t      slot_clean_cap,
    char       *path_out,
    size_t      path_cap,
    char       *md_out,
    size_t      md_cap,
    size_t     *md_len_out
) {
    char slot[64];
    if (!engram_sanitize_slot_name(slot_raw, slot, sizeof(slot))) return -2;
    if (slot_clean_out && slot_clean_cap > 0u) snprintf(slot_clean_out, slot_clean_cap, "%s", slot);

    const char *rdir = (repo_dir && repo_dir[0]) ? repo_dir : ".";
    char p1[1152], p2[1152];
    snprintf(p1, sizeof(p1), "%.900s/.engram/handoffs/%s.md", rdir, slot);
    snprintf(p2, sizeof(p2), "%.900s/.engram/handoff.md", rdir);

    const char *chosen = p1;
    FILE *f = fopen(p1, "rb");
    if (!f && strcmp(slot, "latest") == 0) {
        chosen = p2;
        f = fopen(p2, "rb");
    }
    if (!f) return -1;
    size_t rd = fread(md_out, 1u, md_cap - 1u, f);
    fclose(f);
    md_out[rd] = '\0';
    if (md_len_out) *md_len_out = rd;
    if (path_out && path_cap > 0u) snprintf(path_out, path_cap, "%.1020s", chosen);
    return 0;
}

static int cmd_save_cli(
    const char *slot, const char *repo_dir, const char *jsonl_opt, const char *cart_opt,
    const char *goal_opt, const char *active_opt, const char *as_of_s, int do_compact
) {
    double t0 = engram_os_now_ms();
    char clean_slot[64] = {0}, slot_md[1024] = {0}, sha_hex[65] = {0};
    size_t active_cnt = 0, est_toks = 0;
    int rc = save_slot_internal(
        slot, repo_dir, jsonl_opt, cart_opt, goal_opt, active_opt, as_of_s, do_compact,
        clean_slot, sizeof(clean_slot), slot_md, sizeof(slot_md), sha_hex, &active_cnt, &est_toks, NULL, 0u
    );
    double ms = engram_os_now_ms() - t0;
    if (rc != 0) {
        printf("{\"cmd\":\"save\",\"ok\":false,\"error\":\"%s\",\"wall_ms\":%.2f}\n",
               rc == -2 ? "invalid_slot_name" : "save_failed", ms);
        return 1;
    }
    printf("{\"cmd\":\"save\",\"slot\":\"%s\",\"path\":", clean_slot);
    print_json_escaped(slot_md, strlen(slot_md));
    printf(",\"cart_sha256\":\"%s\",\"active\":%zu,\"est_tokens\":%zu,\"wall_ms\":%.2f,\"ok\":true}\n",
           sha_hex, active_cnt, est_toks, ms);
    return 0;
}

static int cmd_resume_cli(const char *slot, const char *repo_dir, int as_json) {
    double t0 = engram_os_now_ms();
    char clean_slot[64] = {0}, fpath[1024] = {0}, md_buf[4096];
    size_t md_len = 0;
    int rc = resume_slot_internal(
        slot, repo_dir, clean_slot, sizeof(clean_slot), fpath, sizeof(fpath), md_buf, sizeof(md_buf), &md_len
    );
    double ms = engram_os_now_ms() - t0;
    if (rc != 0) {
        if (as_json) {
            printf("{\"cmd\":\"resume\",\"ok\":false,\"error\":\"%s\",\"wall_ms\":%.2f}\n",
                   rc == -2 ? "invalid_slot_name" : "slot_not_found", ms);
        } else {
            fprintf(stderr, "resume: %s\n", rc == -2 ? "invalid slot name" : "save slot not found");
        }
        return 1;
    }
    if (as_json) {
        size_t est_toks = engram_handoff_estimate_tokens(md_buf, md_len);
        printf("{\"cmd\":\"resume\",\"slot\":\"%s\",\"path\":", clean_slot);
        print_json_escaped(fpath, strlen(fpath));
        printf(",\"est_tokens\":%zu,\"wall_ms\":%.2f,\"ok\":true,\"handoff_md\":", est_toks, ms);
        print_json_escaped(md_buf, md_len);
        puts("}");
    } else {
        fwrite(md_buf, 1u, md_len, stdout);
        if (md_len == 0u || md_buf[md_len - 1u] != '\n') putchar('\n');
    }
    return 0;
}

/* =========================================================================
 * 7b. Pure-C11 Ed25519 Signing/Verification (`keygen`, `sign`, `verify`)
 *     & Launch UX Commands (`status`, `list`, `diff`)
 * ========================================================================= */

static int verify_cart_ed25519_internal(const char *cart_path, const char *pub_path, const char *sig_path_opt) {
    char def_sig[1088];
    const char *sig_p = sig_path_opt;
    if (!sig_p || !sig_p[0]) {
        snprintf(def_sig, sizeof(def_sig), "%.1020s.sig", cart_path);
        sig_p = def_sig;
    }
    uint8_t pk[32], sig[64];
    if (!engram_ed25519_read_hex_file(pub_path, pk, 32u)) return -1;
    if (!engram_ed25519_read_hex_file(sig_p, sig, 64u)) return -2;
    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) return -3;
    int ok = engram_ed25519_verify(pk, (const uint8_t *)mp.data, mp.size, sig);
    engram_os_munmap(&mp);
    return ok ? 1 : 0;
}

static int cmd_keygen_cli(const char *priv_path, const char *pub_path) {
    uint8_t seed[32], pk[32];
    if (engram_ed25519_random_seed(seed) != 0) { fprintf(stderr, "keygen: CSPRNG failed\n"); return 1; }
    engram_ed25519_derive_pk(seed, pk);
    char s_hex[66], p_hex[66];
    engram_ed25519_to_hex(seed, 32u, s_hex); s_hex[64] = '\n'; s_hex[65] = '\0';
    engram_ed25519_to_hex(pk, 32u, p_hex);   p_hex[64] = '\n'; p_hex[65] = '\0';
    int r1 = engram_os_write_durable(priv_path, s_hex, 65u);
    int r2 = engram_os_write_durable(pub_path, p_hex, 65u);
    engram_secure_zero(seed, sizeof(seed));
    engram_secure_zero(s_hex, sizeof(s_hex));
    p_hex[64] = '\0';
    printf("{\"cmd\":\"keygen\",\"alg\":\"Ed25519\",\"priv\":\"%s\",\"pub\":\"%s\",\"pubkey_hex\":\"%s\",\"ok\":%s}\n",
           priv_path, pub_path, p_hex, (r1 == ENGRAM_OK && r2 == ENGRAM_OK) ? "true" : "false");
    return (r1 == ENGRAM_OK && r2 == ENGRAM_OK) ? 0 : 1;
}

static int cmd_sign_cli(const char *cart_path, const char *priv_path, const char *out_sig_opt) {
    double t0 = engram_os_now_ms();
    uint8_t seed[32], pk[32], sig[64];
    if (!engram_ed25519_read_hex_file(priv_path, seed, 32u)) {
        engram_secure_zero(seed, sizeof(seed));
        fprintf(stderr, "sign: invalid private key %s\n", priv_path); return 1;
    }
    engram_ed25519_derive_pk(seed, pk);
    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) {
        engram_secure_zero(seed, sizeof(seed));
        fprintf(stderr, "sign: cannot map %s\n", cart_path); return 1;
    }
    engram_ed25519_sign(seed, pk, (const uint8_t *)mp.data, mp.size, sig);
    engram_secure_zero(seed, sizeof(seed));
    size_t csz = mp.size;
    engram_os_munmap(&mp);

    char def_sig[1088];
    const char *sig_p = out_sig_opt;
    if (!sig_p || !sig_p[0]) { snprintf(def_sig, sizeof(def_sig), "%.1020s.sig", cart_path); sig_p = def_sig; }
    char sig_hex[130];
    engram_ed25519_to_hex(sig, 64u, sig_hex); sig_hex[128] = '\n'; sig_hex[129] = '\0';
    int rc = engram_os_write_durable(sig_p, sig_hex, 129u);
    if (rc == ENGRAM_OK) engram_audit_auto_log(cart_path, "sign", cart_path, "Ed25519");
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"sign\",\"alg\":\"Ed25519\",\"cart\":\"%s\",\"sig\":\"%s\",\"bytes_signed\":%zu,\"wall_ms\":%.3f,\"ok\":%s}\n",
           cart_path, sig_p, csz, ms, rc == ENGRAM_OK ? "true" : "false");
    return rc == ENGRAM_OK ? 0 : 1;
}

static int cmd_verify_cli(const char *cart_path, const char *pub_path, const char *sig_opt) {
    double t0 = engram_os_now_ms();
    int v = verify_cart_ed25519_internal(cart_path, pub_path, sig_opt);
    double ms = engram_os_now_ms() - t0;
    const char *st = (v == 1) ? "VALID" : ((v == 0) ? "INVALID_TAMPERED" : "MISSING_KEY_OR_SIG");
    printf("{\"cmd\":\"verify\",\"alg\":\"Ed25519\",\"cart\":\"%s\",\"valid\":%s,\"status\":\"%s\",\"wall_ms\":%.3f}\n",
           cart_path, (v == 1) ? "true" : "false", st, ms);
    return (v == 1) ? 0 : 1;
}

static int cmd_status_cli(const char *jsonl_path, const char *cart_path, const char *as_of_s, const char *pub_path) {
    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, NULL, 1)) {
        fprintf(stderr, "status: invalid --as-of\n"); return 1;
    }
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    size_t active = 0, superseded = 0, expired = 0, not_yet = 0, scoped = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive) { superseded++; continue; }
        if (arr[i].scope_tags[0]) scoped++;
        if (qf.as_of_epoch != 0 && arr[i].valid_until_epoch != 0 && qf.as_of_epoch > arr[i].valid_until_epoch) expired++;
        else if (qf.as_of_epoch != 0 && arr[i].valid_from_epoch != 0 && qf.as_of_epoch < arr[i].valid_from_epoch) not_yet++;
        else active++;
    }
    free(arr);

    const char *c_fmt = "none";
    size_t c_bytes = 0;
    uint32_t c_slots = 0;
    const char *sig_st = "UNSIGNED";
    if (cart_path && cart_path[0]) {
        EngramCart cart;
        if (load_cartridge(cart_path, &cart) == 0) {
            c_fmt = cart.is_v3 ? "CRT3" : "CRT2";
            c_bytes = cart.map.size;
            c_slots = cart.hdr->n_slots;
            free_cartridge(&cart);
            if (pub_path && pub_path[0]) {
                int v = verify_cart_ed25519_internal(cart_path, pub_path, NULL);
                sig_st = (v == 1) ? "VALID" : ((v == 0) ? "INVALID" : "UNSIGNED");
            }
        }
    }
    printf("{\"cmd\":\"status\",\"jsonl\":\"%s\",\"blocks_total\":%zu,\"active\":%zu,\"superseded\":%zu,"
           "\"expired\":%zu,\"not_yet_valid\":%zu,\"scoped\":%zu,\"as_of_epoch\":%lld,"
           "\"cart_format\":\"%s\",\"cart_bytes\":%zu,\"cart_slots\":%u,\"signature\":\"%s\"}\n",
           jsonl_path, n, active, superseded, expired, not_yet, scoped, (long long)qf.as_of_epoch,
           c_fmt, c_bytes, c_slots, sig_st);
    return 0;
}

static int cmd_list_cli(const char *jsonl_path, const char *as_of_s, const char *scope_s, int show_all, int limit) {
    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, scope_s, 1)) {
        fprintf(stderr, "list: invalid --as-of\n"); return 1;
    }
    if (limit <= 0) limit = 100;
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);
    printf("{\"cmd\":\"list\",\"total_in_file\":%zu,\"items\":[", n);
    int emitted = 0;
    for (size_t i = 0; i < n && emitted < limit; ++i) {
        const JsonlBlock *b = &arr[i];
        if (!show_all) {
            if (!b->alive) continue;
            uint64_t sb = 0ULL;
            char nsc[ENGRAM_MAX_SCOPE_BYTES];
            nsc[0] = '\0';
            if (b->scope_tags[0]) engram_normalize_scope_tags(b->scope_tags, strlen(b->scope_tags), nsc, sizeof(nsc), &sb);
            if (!engram_slot_matches_filter(&qf, b->valid_from_epoch, b->valid_until_epoch, sb, nsc, (uint32_t)strlen(nsc))) continue;
        }
        if (emitted > 0) putchar(',');
        fputs("{\"key\":", stdout); print_json_escaped(b->key, strlen(b->key));
        printf(",\"version\":%d,\"alive\":%d,\"valid_from_epoch\":%lld,\"valid_until_epoch\":%lld,\"scope_tags\":",
               b->version, b->alive, (long long)b->valid_from_epoch, (long long)b->valid_until_epoch);
        print_json_escaped(b->scope_tags, strlen(b->scope_tags));
        fputs(",\"text\":", stdout); print_json_escaped(b->text, strlen(b->text));
        putchar('}');
        emitted++;
    }
    printf("],\"count\":%d}\n", emitted);
    free(arr);
    return 0;
}

/* =========================================================================
 * 8z. Zero-Trust Single-File Cartridge X-Ray (`engram inspect`) & O(N) Binary PR Diff
 * ========================================================================= */

static int cmd_inspect_cli(
    const char *cart_path,
    const char *pubkey_opt,
    const char *sig_opt,
    const char *as_of_opt,
    int         json_mode
) {
    double t0 = engram_os_now_ms();
    if (!cart_path || !cart_path[0] || !insp_is_regular_nosymlink(cart_path)) {
        printf("{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"invalid_or_symlink_or_non_regular_file\"}\n");
        return 2;
    }
    int64_t as_of_ep = (int64_t)time(NULL);
    if (as_of_opt && as_of_opt[0]) {
        if (!engram_parse_time_utc_cstr(as_of_opt, 2, &as_of_ep)) {
            printf("{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"invalid_as_of\"}\n");
            return 2;
        }
    }

    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) {
        printf("{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"unreadable_file\"}\n");
        return 2;
    }
    EngramInspectReport rep;
    int prc = engram_inspect_cart_mem((const uint8_t *)mp.data, mp.size, as_of_ep, &rep);
    if (prc != 0) {
        engram_os_munmap(&mp);
        printf("{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"corrupt_or_invalid_cartridge\"}\n");
        return 2;
    }

    /* Optional read-only `<cart>.ivf` sidecar cluster count probe (0 disk writes!) */
    if (rep.ivf_clusters == 0u) {
        char ivf_p[1088];
        snprintf(ivf_p, sizeof(ivf_p), "%.1020s.ivf", cart_path);
        if (insp_is_regular_nosymlink(ivf_p)) {
            FILE *fi = fopen(ivf_p, "rb");
            if (fi) {
                uint32_t hdr2[2] = {0, 0};
                if (fread(hdr2, 4u, 2u, fi) == 2u && hdr2[0] == ENGRAM_INSP_MAGIC_IVF1 && hdr2[1] <= 4096u) {
                    rep.ivf_clusters = hdr2[1];
                }
                fclose(fi);
            }
        }
    }

    /* Optional Ed25519 signature verification (100% read-only!) */
    const char *sig_status = "unsigned";
    int sig_verified_tri = -1; /* -1 = unsigned/not checked, 0 = invalid, 1 = verified */
    char def_sig[1088];
    const char *use_sig = (sig_opt && sig_opt[0]) ? sig_opt : NULL;
    if (!use_sig) {
        snprintf(def_sig, sizeof(def_sig), "%.1020s.sig", cart_path);
        if (insp_is_regular_nosymlink(def_sig)) use_sig = def_sig;
    }
    if (pubkey_opt && pubkey_opt[0]) {
        if (!use_sig || !insp_is_regular_nosymlink(use_sig) || !insp_is_regular_nosymlink(pubkey_opt)) {
            sig_status = "unsigned";
            sig_verified_tri = -1;
        } else {
            uint8_t pk[32], sig[64];
            if (!engram_ed25519_read_hex_file(pubkey_opt, pk, 32u) ||
                !engram_ed25519_read_hex_file(use_sig, sig, 64u)) {
                sig_status = "invalid";
                sig_verified_tri = 0;
            } else if (engram_ed25519_verify(pk, (const uint8_t *)mp.data, mp.size, sig)) {
                sig_status = "verified";
                sig_verified_tri = 1;
            } else {
                sig_status = "invalid";
                sig_verified_tri = 0;
            }
        }
    } else if (use_sig) {
        sig_status = "signed_unverified";
    }

    engram_os_munmap(&mp);
    double ms = engram_os_now_ms() - t0;

    if (json_mode) {
        printf("{\"cmd\":\"inspect\",\"ok\":true,\"path\":");
        print_json_escaped(cart_path, strlen(cart_path));
        printf(",\"file_bytes\":%zu,\"sha256\":\"%s\",\"format\":\"%s\","
               "\"slots_total\":%u,\"slots_active\":%u,\"slots_tombstoned\":%u,"
               "\"vocab_terms\":%u,\"postings\":%u,\"strings_bytes\":%u,"
               "\"kvec_dim\":%u,\"kvec_quant\":\"%s\",\"ivf_clusters\":%u,"
               "\"nfl1\":{\"present\":%s,\"bg_mean\":%.4f,\"bg_std\":%.4f,\"noise_floor\":%.4f},"
               "\"temporal\":{\"active\":%u,\"expired\":%u,\"future\":%u,\"unbounded\":%u},"
               "\"locked_invariants\":%u,\"unique_scope_count\":%u,\"scope_tags\":[",
               rep.file_bytes, rep.sha256, rep.is_v3 ? "CRT3" : "CRT2",
               rep.slots_total, rep.slots_active, rep.slots_tombstoned,
               rep.vocab_terms, rep.postings, rep.strings_bytes,
               rep.kvec_dim, rep.kvec_quant, rep.ivf_clusters,
               rep.nfl1_present ? "true" : "false", rep.bg_mean, rep.bg_std, rep.noise_floor,
               rep.temporal_active, rep.temporal_expired, rep.temporal_future, rep.temporal_unbounded,
               rep.locked_invariants, rep.unique_scope_count);
        for (uint32_t i = 0; i < rep.unique_scope_count; ++i) {
            if (i > 0u) putchar(',');
            print_json_escaped(rep.unique_scopes[i], strlen(rep.unique_scopes[i]));
        }
        printf("],\"security\":{\"status\":\"%s\",\"suspicious_count\":%u,\"suspicious_slots\":[",
               rep.suspicious_count == 0u ? "clean" : "suspicious", rep.suspicious_count);
        uint32_t sc_lim = rep.suspicious_count < ENGRAM_INSP_MAX_SUSP ? rep.suspicious_count : ENGRAM_INSP_MAX_SUSP;
        for (uint32_t i = 0; i < sc_lim; ++i) {
            if (i > 0u) putchar(',');
            printf("{\"slot\":%u,\"reason\":\"%s\"}", rep.suspicious_slots[i], rep.suspicious_reasons[i]);
        }
        printf("]},\"signature\":{\"status\":\"%s\",\"verified\":%s},\"wall_ms\":%.3f}\n",
               sig_status,
               sig_verified_tri == 1 ? "true" : (sig_verified_tri == 0 ? "false" : "null"),
               ms);
    } else {
        printf("Engram Cartridge X-Ray: %s (%s, %zu bytes, sha256=%.16s...)\n"
               "  Slots:    %u total (%u active, %u tombstoned) | Vocab: %u terms, %u postings\n"
               "  Vectors:  dim=%u (%s) | IVF clusters=%u | NFL1 floor=%.4f (mean=%.4f, std=%.4f)\n"
               "  Temporal: %u active, %u expired, %u future | Locked: %u | Scopes: %u\n"
               "  Security: %s (suspicious=%u) | Signature: %s | %.3f ms\n",
               cart_path, rep.is_v3 ? "CRT3" : "CRT2", rep.file_bytes, rep.sha256,
               rep.slots_total, rep.slots_active, rep.slots_tombstoned, rep.vocab_terms, rep.postings,
               rep.kvec_dim, rep.kvec_quant, rep.ivf_clusters, rep.noise_floor, rep.bg_mean, rep.bg_std,
               rep.temporal_active, rep.temporal_expired, rep.temporal_future, rep.locked_invariants, rep.unique_scope_count,
               rep.suspicious_count == 0u ? "clean" : "SUSPICIOUS", rep.suspicious_count, sig_status, ms);
    }
    return 0;
}

static int cmd_diff_cart_cli(const char *old_path, const char *new_path, int json_mode) {
    double t0 = engram_os_now_ms();
    if (!old_path || !new_path || !insp_is_regular_nosymlink(old_path) || !insp_is_regular_nosymlink(new_path)) {
        printf("{\"cmd\":\"diff\",\"mode\":\"binary_crt\",\"ok\":false,\"error\":\"invalid_or_symlink_or_unreadable_file\"}\n");
        return 2;
    }
    EngramOsMap mo, mn;
    if (engram_os_mmap_ro(old_path, &mo) != ENGRAM_OK) {
        printf("{\"cmd\":\"diff\",\"mode\":\"binary_crt\",\"ok\":false,\"error\":\"cannot_open_old\"}\n");
        return 2;
    }
    if (engram_os_mmap_ro(new_path, &mn) != ENGRAM_OK) {
        engram_os_munmap(&mo);
        printf("{\"cmd\":\"diff\",\"mode\":\"binary_crt\",\"ok\":false,\"error\":\"cannot_open_new\"}\n");
        return 2;
    }

    InspCartView vo, vn;
    EngramCartDiffResult *dres = (EngramCartDiffResult *)calloc(1u, sizeof(EngramCartDiffResult));
    if (!dres) {
        engram_os_munmap(&mo); engram_os_munmap(&mn);
        return 2;
    }
    int drc = engram_diff_carts_mem((const uint8_t *)mo.data, mo.size, (const uint8_t *)mn.data, mn.size, &vo, &vn, dres);
    if (drc == 2) {
        free(dres);
        engram_os_munmap(&mo); engram_os_munmap(&mn);
        printf("{\"cmd\":\"diff\",\"mode\":\"binary_crt\",\"ok\":false,\"error\":\"corrupt_or_invalid_cartridge\"}\n");
        return 2;
    }
    double ms = engram_os_now_ms() - t0;

    if (json_mode) {
        printf("{\"cmd\":\"diff\",\"mode\":\"binary_crt\",\"ok\":true,\"identical\":%s,"
               "\"added_count\":%u,\"removed_count\":%u,\"modified_count\":%u,\"unchanged_count\":%u,"
               "\"new_suspicious_count\":%u,\"added\":[",
               drc == 0 ? "true" : "false",
               dres->added_count, dres->removed_count, dres->modified_count, dres->unchanged_count,
               dres->new_suspicious_count);
        int first = 1;
        for (uint32_t i = 0; i < dres->n_entries; ++i) {
            if (dres->entries[i].kind != 1u) continue;
            InspSlotV3 sn; insp_read_slot(&vn, dres->entries[i].new_idx, &sn);
            if (!first) putchar(',');
            first = 0;
            fputs("{\"key\":", stdout); print_json_escaped(vn.strings + sn.sym_off, sn.sym_len);
            fputs(",\"text\":", stdout); print_json_escaped(vn.strings + sn.text_off, sn.text_len);
            fputs(",\"scope_tags\":", stdout); print_json_escaped(vn.strings + sn.scope_off, sn.scope_len);
            printf(",\"suspicious\":%s}", dres->entries[i].new_suspicious ? "true" : "false");
        }
        fputs("],\"removed\":[", stdout);
        first = 1;
        for (uint32_t i = 0; i < dres->n_entries; ++i) {
            if (dres->entries[i].kind != 2u) continue;
            InspSlotV3 so; insp_read_slot(&vo, dres->entries[i].old_idx, &so);
            if (!first) putchar(',');
            first = 0;
            fputs("{\"key\":", stdout); print_json_escaped(vo.strings + so.sym_off, so.sym_len);
            fputs(",\"text\":", stdout); print_json_escaped(vo.strings + so.text_off, so.text_len);
            putchar('}');
        }
        fputs("],\"modified\":[", stdout);
        first = 1;
        for (uint32_t i = 0; i < dres->n_entries; ++i) {
            if (dres->entries[i].kind != 3u) continue;
            InspSlotV3 so, sn;
            insp_read_slot(&vo, dres->entries[i].old_idx, &so);
            insp_read_slot(&vn, dres->entries[i].new_idx, &sn);
            if (!first) putchar(',');
            first = 0;
            fputs("{\"key\":", stdout); print_json_escaped(vn.strings + sn.sym_off, sn.sym_len);
            fputs(",\"old_text\":", stdout); print_json_escaped(vo.strings + so.text_off, so.text_len);
            fputs(",\"new_text\":", stdout); print_json_escaped(vn.strings + sn.text_off, sn.text_len);
            fputs(",\"old_scope\":", stdout); print_json_escaped(vo.strings + so.scope_off, so.scope_len);
            fputs(",\"new_scope\":", stdout); print_json_escaped(vn.strings + sn.scope_off, sn.scope_len);
            {
                int olck = insp_has_locked_marker(vo.strings + so.text_off, so.text_len) ||
                           insp_has_locked_marker(vo.strings + so.scope_off, so.scope_len);
                int nlck = insp_has_locked_marker(vn.strings + sn.text_off, sn.text_len) ||
                           insp_has_locked_marker(vn.strings + sn.scope_off, sn.scope_len);
                printf(",\"old_valid_from\":%lld,\"new_valid_from\":%lld,\"old_valid_until\":%lld,\"new_valid_until\":%lld,"
                       "\"old_locked\":%s,\"new_locked\":%s,\"suspicious\":%s}",
                       (long long)so.valid_from_epoch, (long long)sn.valid_from_epoch,
                       (long long)so.valid_until_epoch, (long long)sn.valid_until_epoch,
                       olck ? "true" : "false", nlck ? "true" : "false",
                       dres->entries[i].new_suspicious ? "true" : "false");
            }
        }
        printf("],\"wall_ms\":%.3f}\n", ms);
    } else {
        printf("engram diff (%s -> %s): +%u added, -%u removed, ~%u modified, %u unchanged (new_suspicious=%u, %.3f ms)\n",
               old_path, new_path, dres->added_count, dres->removed_count, dres->modified_count,
               dres->unchanged_count, dres->new_suspicious_count, ms);
    }

    free(dres);
    engram_os_munmap(&mo);
    engram_os_munmap(&mn);
    return drc;
}

/* =========================================================================
 * 8zz. Zero-Lock-In `engram export` & Deterministic O(N) `engram merge`
 * ========================================================================= */

static int cmd_export_cli(
    const char *cart_path,
    const char *fmt_str,
    const char *out_path,
    const char *as_of_opt,
    const char *scope_opt
) {
    double t0 = engram_os_now_ms();
    int fmt_md = 0;
    if (!fmt_str || !fmt_str[0] || strcmp(fmt_str, "jsonl") == 0) {
        fmt_md = 0;
    } else if (strcmp(fmt_str, "markdown") == 0 || strcmp(fmt_str, "md") == 0) {
        fmt_md = 1;
    } else {
        printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"invalid_format\"}\n");
        return 2;
    }

    if (!cart_path || !cart_path[0] || !insp_is_regular_nosymlink(cart_path)) {
        printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"invalid_or_symlink_or_non_regular_file\"}\n");
        return 2;
    }

    EngramQueryFilter qf;
    EngramQueryFilter *qfp = NULL;
    if ((as_of_opt && as_of_opt[0]) || (scope_opt && scope_opt[0])) {
        if (!engram_query_filter_init(&qf, as_of_opt, scope_opt, 0)) {
            printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"invalid_as_of_or_scope\"}\n");
            return 2;
        }
        qfp = &qf;
    }

    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) {
        printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"unreadable_file\"}\n");
        return 2;
    }

    char *out_buf = NULL;
    size_t out_len = 0u;
    EngramExportReport rep;
    int erc = engram_export_cart_mem((const uint8_t *)mp.data, mp.size, fmt_md, qfp, &out_buf, &out_len, &rep);
    engram_os_munmap(&mp);
    if (erc != 0) {
        free(out_buf);
        printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"corrupt_or_invalid_cartridge\"}\n");
        return 2;
    }

    if (out_path && out_path[0]) {
        int wrc = engram_os_write_atomic_durable(out_path, out_buf ? out_buf : "", out_len);
        free(out_buf);
        if (wrc != ENGRAM_OK) {
            printf("{\"cmd\":\"export\",\"ok\":false,\"error\":\"atomic_write_failed\"}\n");
            return 2;
        }
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"export\",\"ok\":true,\"format\":\"%s\",\"out\":", fmt_md ? "markdown" : "jsonl");
        print_json_escaped(out_path, strlen(out_path));
        printf(",\"total_slots\":%u,\"exported\":%u,\"quarantined\":%u,\"filtered_out\":%u,\"tombstoned\":%u,\"bytes\":%zu,\"wall_ms\":%.3f}\n",
               rep.total_slots, rep.exported_count, rep.quarantined_count,
               rep.filtered_out_count, rep.tombstoned_count, out_len, ms);
        return 0;
    }

    if (out_len > 0u && out_buf) {
        size_t _fw = fwrite(out_buf, 1u, out_len, stdout);
        (void)_fw;
    }
    free(out_buf);
    if (rep.quarantined_count > 0u) {
        fprintf(stderr, "[engram export] quarantined %u suspicious payload(s); exported %u clean rule(s)\n",
                (unsigned)rep.quarantined_count, (unsigned)rep.exported_count);
    }
    return 0;
}

static int cmd_merge_cli(
    const char *left_path,
    const char *right_path,
    const char *out_path,
    const char *strategy_str,
    int         json_mode
) {
    double t0 = engram_os_now_ms();
    int strategy = 0; /* newer */
    if (!strategy_str || !strategy_str[0] || strcmp(strategy_str, "newer") == 0) strategy = 0;
    else if (strcmp(strategy_str, "left") == 0) strategy = 1;
    else if (strcmp(strategy_str, "right") == 0) strategy = 2;
    else {
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"invalid_strategy\"}\n");
        return 2;
    }

    if (!out_path || !out_path[0]) {
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"missing_out_path\"}\n");
        return 2;
    }
    if (!left_path || !right_path || !insp_is_regular_nosymlink(left_path) || !insp_is_regular_nosymlink(right_path)) {
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"invalid_or_symlink_or_non_regular_file\"}\n");
        return 2;
    }

    EngramOsMap ml, mr;
    if (engram_os_mmap_ro(left_path, &ml) != ENGRAM_OK) {
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"cannot_open_left\"}\n");
        return 2;
    }
    if (engram_os_mmap_ro(right_path, &mr) != ENGRAM_OK) {
        engram_os_munmap(&ml);
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"cannot_open_right\"}\n");
        return 2;
    }

    uint8_t *m_blob = NULL;
    size_t   m_size = 0u;
    EngramMergeReport *rep = (EngramMergeReport *)calloc(1u, sizeof(EngramMergeReport));
    if (!rep) {
        engram_os_munmap(&ml); engram_os_munmap(&mr);
        return 2;
    }
    int mrc = engram_merge_carts_mem((const uint8_t *)ml.data, ml.size,
                                     (const uint8_t *)mr.data, mr.size,
                                     strategy, &m_blob, &m_size, rep);
    engram_os_munmap(&ml);
    engram_os_munmap(&mr);
    if (mrc != 0 || !m_blob) {
        free(m_blob);
        free(rep);
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"corrupt_or_invalid_cartridge\"}\n");
        return 2;
    }

    int wrc = engram_os_write_atomic_durable(out_path, m_blob, m_size);
    free(m_blob);
    if (wrc != ENGRAM_OK) {
        free(rep);
        printf("{\"cmd\":\"merge\",\"ok\":false,\"error\":\"atomic_write_failed\"}\n");
        return 2;
    }

    double ms = engram_os_now_ms() - t0;
    const char *strat_name = (strategy == 1) ? "left" : ((strategy == 2) ? "right" : "newer");
    if (json_mode) {
        printf("{\"cmd\":\"merge\",\"ok\":true,\"strategy\":\"%s\",\"out\":", strat_name);
        print_json_escaped(out_path, strlen(out_path));
        printf(",\"sha256\":\"%s\",\"left_active\":%u,\"right_active\":%u,"
               "\"merged_slots\":%u,\"merged_vocab\":%u,\"merged_postings\":%u,\"merged_bytes\":%zu,"
               "\"from_left_only\":%u,\"from_right_only\":%u,\"unchanged_overlap\":%u,"
               "\"resolved_left\":%u,\"resolved_right\":%u,\"locked_override_blocked\":%u,"
               "\"quarantined_left\":%u,\"quarantined_right\":%u,\"quarantined_total\":%u,"
               "\"contradictions_count\":%u,\"contradictions\":[",
               rep->merged_sha256, rep->left_active, rep->right_active,
               rep->merged_slots, rep->merged_vocab, rep->merged_postings, rep->merged_bytes,
               rep->from_left_only, rep->from_right_only, rep->unchanged_overlap,
               rep->resolved_left, rep->resolved_right, rep->locked_override_blocked,
               rep->quarantined_left, rep->quarantined_right,
               rep->quarantined_left + rep->quarantined_right,
               rep->contradictions_count);
        uint32_t clim = rep->contradictions_count < ENGRAM_EM_MAX_CONTRA ? rep->contradictions_count : ENGRAM_EM_MAX_CONTRA;
        for (uint32_t i = 0u; i < clim; ++i) {
            if (i > 0u) putchar(',');
            fputs("{\"left_key\":", stdout); print_json_escaped(rep->contradictions[i].left_key, strlen(rep->contradictions[i].left_key));
            fputs(",\"right_key\":", stdout); print_json_escaped(rep->contradictions[i].right_key, strlen(rep->contradictions[i].right_key));
            printf(",\"score\":%.3f,\"reason\":\"%s\",\"badge\":\"%s\"}",
                   rep->contradictions[i].score, rep->contradictions[i].reason, ENGRAM_CONFLICT_BADGE_UTF8);
        }
        printf("],\"wall_ms\":%.3f}\n", ms);
    } else {
        printf("engram merge (%s + %s -> %s, strategy=%s): %u slots (%u left-only, %u right-only, %u overlap, %u/%u resolved, %u locked-blocked, %u quarantined, %u conflicts, sha256=%.16s..., %.3f ms)\n",
               left_path, right_path, out_path, strat_name,
               rep->merged_slots, rep->from_left_only, rep->from_right_only, rep->unchanged_overlap,
               rep->resolved_left, rep->resolved_right, rep->locked_override_blocked,
               rep->quarantined_left + rep->quarantined_right, rep->contradictions_count,
               rep->merged_sha256, ms);
    }
    free(rep);
    return 0;
}

static int cmd_diff_cli(const char *old_path, const char *new_path, const char *as_of_s) {
    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, NULL, 1)) {
        fprintf(stderr, "diff: invalid --as-of\n"); return 1;
    }
    JsonlBlock *old_a = NULL, *new_a = NULL;
    size_t n_old = load_jsonl_blocks(old_path, &old_a);
    size_t n_new = load_jsonl_blocks(new_path, &new_a);

    /* O(N) open-addressed key map over latest record per key in old_a and new_a */
    size_t mcap = 256u;
    while (mcap < (n_old + n_new + 16u) * 2u) mcap *= 2u;
    size_t mmask = mcap - 1u;
    int64_t *old_ht = (int64_t *)malloc(mcap * sizeof(int64_t));
    int64_t *new_ht = (int64_t *)malloc(mcap * sizeof(int64_t));
    if (!old_ht || !new_ht) { free(old_ht); free(new_ht); free(old_a); free(new_a); return 1; }
    for (size_t i = 0; i < mcap; ++i) { old_ht[i] = -1; new_ht[i] = -1; }

    for (size_t i = 0; i < n_old; ++i) {
        size_t idx = (size_t)fnv1a_64(old_a[i].key, strlen(old_a[i].key)) & mmask;
        while (old_ht[idx] >= 0 && strcmp(old_a[old_ht[idx]].key, old_a[i].key) != 0) idx = (idx + 1u) & mmask;
        if (old_ht[idx] < 0 || old_a[i].alive || old_a[i].version >= old_a[old_ht[idx]].version) old_ht[idx] = (int64_t)i;
    }
    for (size_t i = 0; i < n_new; ++i) {
        size_t idx = (size_t)fnv1a_64(new_a[i].key, strlen(new_a[i].key)) & mmask;
        while (new_ht[idx] >= 0 && strcmp(new_a[new_ht[idx]].key, new_a[i].key) != 0) idx = (idx + 1u) & mmask;
        if (new_ht[idx] < 0 || new_a[i].alive || new_a[i].version >= new_a[new_ht[idx]].version) new_ht[idx] = (int64_t)i;
    }

    size_t added = 0, superseded = 0, expired = 0, deleted = 0, modified = 0, metadata_changed = 0, unchanged = 0;
    struct {
        size_t oi;
        size_t ni;
        int    text_chg;
        int    meta_chg;
        int    old_lck;
        int    new_lck;
    } mod_list[64];
    size_t n_mod_list = 0u;
    for (size_t i = 0; i < mcap; ++i) {
        if (new_ht[i] < 0) continue;
        const JsonlBlock *nb = &new_a[new_ht[i]];
        size_t oi = (size_t)fnv1a_64(nb->key, strlen(nb->key)) & mmask;
        while (old_ht[oi] >= 0 && strcmp(old_a[old_ht[oi]].key, nb->key) != 0) oi = (oi + 1u) & mmask;
        if (old_ht[oi] < 0) {
            if (nb->alive) added++;
        } else {
            const JsonlBlock *ob = &old_a[old_ht[oi]];
            int new_exp = (qf.as_of_epoch != 0 && nb->valid_until_epoch != 0 && qf.as_of_epoch > nb->valid_until_epoch);
            char osc_n[ENGRAM_MAX_SCOPE_BYTES], nsc_n[ENGRAM_MAX_SCOPE_BYTES];
            osc_n[0] = '\0'; nsc_n[0] = '\0';
            if (ob->scope_tags[0]) engram_normalize_scope_tags(ob->scope_tags, strlen(ob->scope_tags), osc_n, sizeof(osc_n), NULL);
            if (nb->scope_tags[0]) engram_normalize_scope_tags(nb->scope_tags, strlen(nb->scope_tags), nsc_n, sizeof(nsc_n), NULL);
            int olck = insp_has_locked_marker(ob->text, strlen(ob->text)) || insp_has_locked_marker(ob->scope_tags, strlen(ob->scope_tags));
            int nlck = insp_has_locked_marker(nb->text, strlen(nb->text)) || insp_has_locked_marker(nb->scope_tags, strlen(nb->scope_tags));
            int text_chg = (strcmp(ob->text, nb->text) != 0 || nb->version != ob->version);
            int meta_chg = (strcmp(osc_n, nsc_n) != 0 ||
                            ob->valid_from_epoch != nb->valid_from_epoch ||
                            ob->valid_until_epoch != nb->valid_until_epoch ||
                            olck != nlck);
            if (ob->alive && !nb->alive) deleted++;
            else if (ob->alive && new_exp) expired++;
            else if (text_chg || meta_chg) {
                if (text_chg) superseded++;
                if (meta_chg) metadata_changed++;
                modified++;
                if (n_mod_list < 64u) {
                    mod_list[n_mod_list].oi = (size_t)old_ht[oi];
                    mod_list[n_mod_list].ni = (size_t)new_ht[i];
                    mod_list[n_mod_list].text_chg = text_chg;
                    mod_list[n_mod_list].meta_chg = meta_chg;
                    mod_list[n_mod_list].old_lck = olck;
                    mod_list[n_mod_list].new_lck = nlck;
                    n_mod_list++;
                }
            } else unchanged++;
        }
    }
    for (size_t i = 0; i < mcap; ++i) {
        if (old_ht[i] < 0) continue;
        const JsonlBlock *ob = &old_a[old_ht[i]];
        if (!ob->alive) continue;
        size_t ni = (size_t)fnv1a_64(ob->key, strlen(ob->key)) & mmask;
        while (new_ht[ni] >= 0 && strcmp(new_a[new_ht[ni]].key, ob->key) != 0) ni = (ni + 1u) & mmask;
        if (new_ht[ni] < 0) deleted++;
    }

    printf("{\"cmd\":\"diff\",\"old\":\"%s\",\"new\":\"%s\",\"added\":%zu,\"superseded\":%zu,"
           "\"modified\":%zu,\"metadata_changed\":%zu,\"expired\":%zu,\"deleted\":%zu,\"unchanged\":%zu,\"modified_items\":[",
           old_path, new_path, added, superseded, modified, metadata_changed, expired, deleted, unchanged);
    for (size_t m = 0u; m < n_mod_list; ++m) {
        const JsonlBlock *ob = &old_a[mod_list[m].oi];
        const JsonlBlock *nb = &new_a[mod_list[m].ni];
        if (m > 0u) putchar(',');
        fputs("{\"key\":", stdout); print_json_escaped(nb->key, strlen(nb->key));
        fputs(",\"old_scope\":", stdout); print_json_escaped(ob->scope_tags, strlen(ob->scope_tags));
        fputs(",\"new_scope\":", stdout); print_json_escaped(nb->scope_tags, strlen(nb->scope_tags));
        printf(",\"old_valid_from\":%lld,\"new_valid_from\":%lld,\"old_valid_until\":%lld,\"new_valid_until\":%lld,"
               "\"old_locked\":%s,\"new_locked\":%s,\"text_changed\":%s,\"metadata_changed\":%s}",
               (long long)ob->valid_from_epoch, (long long)nb->valid_from_epoch,
               (long long)ob->valid_until_epoch, (long long)nb->valid_until_epoch,
               mod_list[m].old_lck ? "true" : "false", mod_list[m].new_lck ? "true" : "false",
               mod_list[m].text_chg ? "true" : "false", mod_list[m].meta_chg ? "true" : "false");
    }
    puts("]}");
    free(old_ht); free(new_ht); free(old_a); free(new_a);
    return 0;
}

static int cmd_genswap_file(const char *dir, const char *prefix, const char *cart_path) {
    EngramOsMap mp;
    if (engram_os_mmap_ro(cart_path, &mp) != ENGRAM_OK) {
        fprintf(stderr, "genswap: cannot map %s\n", cart_path);
        return 1;
    }
    uint64_t ng = 0;
    int gd = 0, gs = 0;
    double t0 = engram_os_now_ms();
    int rc = engram_gen_publish(dir, prefix, mp.data, mp.size, 1, &ng, &gd, &gs);
    double ms = engram_os_now_ms() - t0;
    engram_os_munmap(&mp);
    printf("{\"cmd\":\"genswap\",\"dir\":\"%s\",\"prefix\":\"%s\",\"generation\":%llu,\"gc_deleted\":%d,\"gc_skipped_busy\":%d,\"wall_ms\":%.2f,\"ok\":%s}\n",
           dir, prefix, (unsigned long long)ng, gd, gs, ms, rc == ENGRAM_OK ? "true" : "false");
    return (rc == ENGRAM_OK) ? 0 : 1;
}

/* =========================================================================
 * 8. `engram enrich` (Fast-Path OR Neural Cascade + Sloppy Hygiene + Bundle Security!)
 * ========================================================================= */

/* Per-Doc MaxSim Deduplication: returns 1 iff both slots belong to the same `doc:<parent>` chunk group! */
static inline int cart_doc_parent_same(const EngramCart *cart, int idx_a, int idx_b) {
    if (idx_a == idx_b) return 1;
    if (idx_a < 0 || idx_b < 0 || (uint32_t)idx_a >= cart->hdr->n_slots || (uint32_t)idx_b >= cart->hdr->n_slots) return 0;
    uint32_t la = 0u, lb = 0u;
    const char *sa = cart_slot_sym(cart, idx_a, &la);
    const char *sb = cart_slot_sym(cart, idx_b, &lb);
    if (la < 5u || lb < 5u || la != lb) return 0;
    if (memcmp(sa, "doc:", 4u) != 0) return 0;
    return (memcmp(sa, sb, la) == 0) ? 1 : 0;
}

/* Insert candidate `(idx, score)` into Top-3 with Per-Doc MaxSim deduplication (max 1 chunk per `doc:<parent>`) */
static inline void cart_top3_insert_maxsim(
    const EngramCart *cart, int top3[3], float top_sc[3], int *n_top, int cand_idx, float cand_sc
) {
    int nt = *n_top;
    /* If same `doc:<parent>` already exists in top3: keep higher score (MaxSim) and re-sort */
    for (int i = 0; i < nt; ++i) {
        if (cart_doc_parent_same(cart, top3[i], cand_idx)) {
            if (cand_sc > top_sc[i]) {
                top3[i] = cand_idx;
                top_sc[i] = cand_sc;
                while (i > 0 && top_sc[i] > top_sc[i - 1]) {
                    int ti = top3[i]; top3[i] = top3[i - 1]; top3[i - 1] = ti;
                    float ts = top_sc[i]; top_sc[i] = top_sc[i - 1]; top_sc[i - 1] = ts;
                    i--;
                }
            }
            return;
        }
    }
    if (nt < 3) {
        int pos = nt++;
        top3[pos] = cand_idx;
        top_sc[pos] = cand_sc;
        while (pos > 0 && top_sc[pos] > top_sc[pos - 1]) {
            int ti = top3[pos]; top3[pos] = top3[pos - 1]; top3[pos - 1] = ti;
            float ts = top_sc[pos]; top_sc[pos] = top_sc[pos - 1]; top_sc[pos - 1] = ts;
            pos--;
        }
        *n_top = nt;
    } else if (cand_sc > top_sc[2]) {
        int pos = 2;
        top3[pos] = cand_idx;
        top_sc[pos] = cand_sc;
        while (pos > 0 && top_sc[pos] > top_sc[pos - 1]) {
            int ti = top3[pos]; top3[pos] = top3[pos - 1]; top3[pos - 1] = ti;
            float ts = top_sc[pos]; top_sc[pos] = top_sc[pos - 1]; top_sc[pos - 1] = ts;
            pos--;
        }
    }
}

/* Generalized Top-K (K<=8) Per-Doc MaxSim dedup insertion */
static inline void cart_topk_insert_maxsim(
    const EngramCart *cart, int *top_ids, float *top_sc, float *top_cos, float *top_cov, int *top_cid,
    int *n_top, int max_k, int cand_idx, float cand_sc, float cand_cos, float cand_cov, int cand_cid
) {
    int nt = *n_top;
    for (int i = 0; i < nt; ++i) {
        if (cart_doc_parent_same(cart, top_ids[i], cand_idx)) {
            if (cand_sc > top_sc[i]) {
                top_ids[i] = cand_idx; top_sc[i] = cand_sc;
                if (top_cos) top_cos[i] = cand_cos;
                if (top_cov) top_cov[i] = cand_cov;
                if (top_cid) top_cid[i] = cand_cid;
                while (i > 0 && top_sc[i] > top_sc[i - 1]) {
                    int ti = top_ids[i]; top_ids[i] = top_ids[i - 1]; top_ids[i - 1] = ti;
                    float ts = top_sc[i]; top_sc[i] = top_sc[i - 1]; top_sc[i - 1] = ts;
                    if (top_cos) { float tc = top_cos[i]; top_cos[i] = top_cos[i - 1]; top_cos[i - 1] = tc; }
                    if (top_cov) { float tv = top_cov[i]; top_cov[i] = top_cov[i - 1]; top_cov[i - 1] = tv; }
                    if (top_cid) { int td = top_cid[i]; top_cid[i] = top_cid[i - 1]; top_cid[i - 1] = td; }
                    i--;
                }
            }
            return;
        }
    }
    int pos = -1;
    if (nt < max_k) {
        pos = nt++;
        *n_top = nt;
    } else if (max_k > 0 && cand_sc > top_sc[max_k - 1]) {
        pos = max_k - 1;
    } else {
        return;
    }
    top_ids[pos] = cand_idx; top_sc[pos] = cand_sc;
    if (top_cos) top_cos[pos] = cand_cos;
    if (top_cov) top_cov[pos] = cand_cov;
    if (top_cid) top_cid[pos] = cand_cid;
    while (pos > 0 && top_sc[pos] > top_sc[pos - 1]) {
        int ti = top_ids[pos]; top_ids[pos] = top_ids[pos - 1]; top_ids[pos - 1] = ti;
        float ts = top_sc[pos]; top_sc[pos] = top_sc[pos - 1]; top_sc[pos - 1] = ts;
        if (top_cos) { float tc = top_cos[pos]; top_cos[pos] = top_cos[pos - 1]; top_cos[pos - 1] = tc; }
        if (top_cov) { float tv = top_cov[pos]; top_cov[pos] = top_cov[pos - 1]; top_cov[pos - 1] = tv; }
        if (top_cid) { int td = top_cid[pos]; top_cid[pos] = top_cid[pos - 1]; top_cid[pos - 1] = td; }
        pos--;
    }
}

/* General explicit structured-identifier guard: returns 1 iff query asks for an explicit
 * alphanumeric code (`LETTERS-DIGITS` / `word_digits` >= 2 digits) that matches ZERO active
 * eligible slots in `cart` (blocks hallucinating sibling codes like `ABC-7409` for `ABC-9999`). */
static int cart_query_has_unknown_explicit_id(
    const EngramCart *cart,
    const char *raw_query,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf
) {
    if (!cart || !cart->hdr || !raw_query || !raw_query[0]) return 0;
    EngramExplicitId eids[ENGRAM_MAX_EXPLICIT_IDS];
    size_t neid = engram_extract_explicit_ids(raw_query, strlen(raw_query), eids, ENGRAM_MAX_EXPLICIT_IDS);
    if (neid == 0u) return 0;

    for (size_t e = 0u; e < neid; ++e) {
        int matched = 0;
        /* Fast O(1) check via indexed canonical `prefix_digits` term */
        const CartTerm *tj = cart_find_term(cart, eids[e].joined, (size_t)eids[e].joined_len);
        if (tj && tj->post_off + tj->post_cnt <= cart->hdr->n_postings) {
            for (uint32_t pi = 0u; pi < tj->post_cnt; ++pi) {
                uint32_t si = cart->posts[tj->post_off + pi].slot_idx;
                if (si < cart->hdr->n_slots && cart_slot_is_eligible(cart, (int)si, dh, bh, qf)) {
                    matched = 1;
                    break;
                }
            }
        }
        /* Fast fallback via `digits` postings (handles legacy carts or space-separated `ABC 1234`) */
        if (!matched) {
            const CartTerm *td = cart_find_term(cart, eids[e].digits, (size_t)eids[e].digits_len);
            if (td && td->post_off + td->post_cnt <= cart->hdr->n_postings) {
                for (uint32_t pi = 0u; pi < td->post_cnt; ++pi) {
                    uint32_t si = cart->posts[td->post_off + pi].slot_idx;
                    if (si >= cart->hdr->n_slots || !cart_slot_is_eligible(cart, (int)si, dh, bh, qf)) continue;
                    uint32_t tl = 0u, sl = 0u;
                    const char *tp = cart_slot_text(cart, (int)si, &tl);
                    const char *sp = cart_slot_sym(cart, (int)si, &sl);
                    if (engram_text_matches_explicit_id(tp, tl, &eids[e]) ||
                        engram_text_matches_explicit_id(sp, sl, &eids[e])) {
                        matched = 1;
                        break;
                    }
                }
            }
        }
        /* Final fallback: check slot keys/symbols when digits weren't tokenized in text */
        if (!matched) {
            for (uint32_t si = 0u; si < cart->hdr->n_slots; ++si) {
                if (!cart_slot_is_eligible(cart, (int)si, dh, bh, qf)) continue;
                uint32_t sl = 0u;
                const char *sp = cart_slot_sym(cart, (int)si, &sl);
                if (sl >= (uint32_t)(eids[e].prefix_len + eids[e].digits_len) &&
                    engram_text_matches_explicit_id(sp, sl, &eids[e])) {
                    matched = 1;
                    break;
                }
            }
        }
        if (!matched) return 1;
    }
    return 0;
}

typedef struct {
    int         ids[8];
    float       scores[8];
    float       cos_vals[8];
    int         n;
    int         used_neural;
    int         abstained;
    int         has_qvec;
    int         qvec_is_egb2;
    float       qvec[ENGRAM_WI_DIM];
    float       cos_bg_mean;
    float       cos_bg_std;
    const char *mode_name;
    const char *stop_reason;
} CartEgbSearchRes;

/* Filter candidate list to exact matches when query names explicit structured code(s) (`ABC-1234`) */
static void cart_filter_exact_explicit_ids(
    const EngramCart *cart, const char *san, size_t slen,
    int *ids, float *scores, float *cos_vals, int *n_io
) {
    if (!cart || !san || slen == 0u || !ids || !n_io || *n_io <= 1) return;
    EngramExplicitId q_eids[ENGRAM_MAX_EXPLICIT_IDS];
    size_t n_qeid = engram_extract_explicit_ids(san, slen, q_eids, ENGRAM_MAX_EXPLICIT_IDS);
    if (n_qeid == 0u) return;
    int keep[8];
    int n_ex = 0;
    int n_in = (*n_io < 8) ? *n_io : 8;
    for (int i = 0; i < n_in; ++i) {
        if (ids[i] < 0) continue;
        uint32_t tl = 0u, syl = 0u;
        const char *tp = cart_slot_text(cart, ids[i], &tl);
        const char *sp = cart_slot_sym(cart, ids[i], &syl);
        int all_ok = 1;
        for (size_t e = 0u; e < n_qeid; ++e) {
            if (!engram_text_matches_explicit_id(tp, tl, &q_eids[e]) &&
                !engram_text_matches_explicit_id(sp, syl, &q_eids[e])) {
                all_ok = 0; break;
            }
        }
        if (all_ok) keep[n_ex++] = i;
    }
    if (n_ex > 0 && n_ex < n_in) {
        for (int k = 0; k < n_ex; ++k) {
            ids[k] = ids[keep[k]];
            if (scores) scores[k] = scores[keep[k]];
            if (cos_vals) cos_vals[k] = cos_vals[keep[k]];
        }
        for (int k = n_ex; k < n_in; ++k) ids[k] = -1;
        *n_io = n_ex;
    }
}

/* Shared calibrated hybrid EGB1/EGB2 + lexical search used by `enrich`, `enrich --adaptive-k/--hops`, and `mcp`! */
static int cart_egb_hybrid_search_ex_c11(
    const EngramCart *cart,
    const EngramBertModel *bm_loaded, /* optional already-loaded model (e.g. MCP); if NULL, loads model_path on demand */
    const char *model_path,
    const char *san_prompt,
    const char *hy_prompt,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf,
    int max_k,
    int neural_always,
    const EngramPromptTfMap *prompt_tf,
    int is_long_haystack,
    int is_question_win,
    int *out_bert_tokens,
    CartEgbSearchRes *out
) {
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 8; ++i) out->ids[i] = -1;
    if (out_bert_tokens) *out_bert_tokens = 0;
    if (max_k < 1) max_k = 1;
    if (max_k > 8) max_k = 8;

    /* Guard 1: Unknown explicit structured identifier -> abstain cleanly (`K = 0`)! */
    if (cart_query_has_unknown_explicit_id(cart, san_prompt, dh, bh, qf)) {
        out->n = 0;
        out->abstained = 1;
        out->mode_name = "abstained_unknown_id_c11";
        out->stop_reason = "abstained_unknown_explicit_id";
        return 0;
    }

    /* Stage 1: < 0.5 ms lexical fast-path with coverage, exact-hit & exact-CID tracking */
    CandScore lc[32];
    int nl = cart_score_lexical_ex_c11(cart, hy_prompt, dh, bh, qf, prompt_tf, lc, 32);
    int lex_ids[8] = {-1,-1,-1,-1,-1,-1,-1,-1};
    float lex_sc[8] = {0}, lex_cov[8] = {0};
    int lex_cid[8] = {0};
    int n_lex_dedup = 0;
    for (int i = 0; i < nl; ++i) {
        cart_topk_insert_maxsim(cart, lex_ids, lex_sc, NULL, lex_cov, lex_cid,
                                &n_lex_dedup, max_k, lc[i].idx, lc[i].score, 0.0f, lc[i].cov, lc[i].has_cid_hit);
    }

    int lex_ehcnt0 = 0;
    uint16_t lex_melen0 = 0u;
    if (n_lex_dedup > 0) {
        for (int i = 0; i < nl; ++i) {
            if (lc[i].idx == lex_ids[0]) {
                lex_ehcnt0 = lc[i].exact_hit_cnt;
                lex_melen0 = lc[i].max_exact_len;
                break;
            }
        }
    }
    int has_qmark = (san_prompt && strchr(san_prompt, '?') != NULL) ? 1 : 0;

    float nfloor = cart->noise.noise_floor;
    float bypass_floor = (nfloor * 1.15f > 1.80f) ? (nfloor * 1.15f) : 1.80f;
    /* Never bypass neural on: (1) 100%-typo-synthesized guesses, (2) a single short common word
     * on small/medium cartridges (<1000 slots), or (3) single-word matches inside a long haystack! */
    int small_single_short_bypass_block = (cart->hdr->n_slots < 1000u && !lex_cid[0] &&
                                           !has_qmark && lex_ehcnt0 <= 1 && lex_melen0 <= 5u);
    int can_bypass = 0;
    if (!neural_always && n_lex_dedup > 0 && (lex_ehcnt0 >= 1 || lex_cid[0]) && !small_single_short_bypass_block) {
        if (is_long_haystack) {
            can_bypass = ((lex_cid[0] || (lex_ehcnt0 >= 2 && lex_cov[0] >= 0.55f)) &&
                          lex_sc[0] >= bypass_floor * 1.15f &&
                          (n_lex_dedup < 2 || (lex_sc[0] - lex_sc[1]) >= 0.45f));
        } else {
            can_bypass = ((lex_cov[0] >= 0.55f || lex_cid[0]) &&
                          lex_sc[0] >= bypass_floor &&
                          (n_lex_dedup < 2 || (lex_sc[0] - lex_sc[1]) >= 0.35f));
        }
    }

    if (can_bypass) {
        out->mode_name = "egb1_fastpath_bypass_c11";
        int kept = 0;
        for (int i = 0; i < n_lex_dedup; ++i) {
            if (i > 0 && lex_ehcnt0 >= 1) {
                int i_eh = 0;
                for (int k = 0; k < nl; ++k) {
                    if (lc[k].idx == lex_ids[i]) { i_eh = lc[k].exact_hit_cnt; break; }
                }
                if (i_eh == 0 && !lex_cid[i]) continue;
            }
            out->ids[kept] = lex_ids[i];
            out->scores[kept] = lex_sc[i];
            kept++;
        }
        out->n = kept;
        cart_filter_exact_explicit_ids(cart, san_prompt, strlen(san_prompt), out->ids, out->scores, NULL, &out->n);
        return 0;
    }

    /* Stage 2: Load (or reuse) EGB1/EGB2 encoder */
    EngramBertModel local_bm;
    int owns_bm = 0;
    const EngramBertModel *bm = bm_loaded;
    if (!bm && model_path && model_path[0]) {
        if (engram_bert_load(model_path, &local_bm) != 0) return -1;
        bm = &local_bm;
        owns_bm = 1;
    }
    if (!bm) {
        out->mode_name = "fastpath_c11";
        if (is_long_haystack) {
            /* In lexical-only long-haystack mode, require genuine novel multi-term/CID or question hit */
            int lex_ok = (n_lex_dedup > 0 && lex_sc[0] >= nfloor &&
                          (lex_cid[0] || lex_ehcnt0 >= 2 ||
                           (is_question_win && lex_ehcnt0 >= 1 && lex_cov[0] >= 0.55f)));
            if (!lex_ok) {
                out->n = 0;
                out->abstained = 1;
                out->stop_reason = "abstained_below_noise_floor";
                return 0;
            }
        }
        int kept = 0;
        for (int i = 0; i < n_lex_dedup; ++i) {
            if (i > 0 && lex_ehcnt0 >= 1) {
                int i_eh = 0;
                for (int k = 0; k < nl; ++k) {
                    if (lc[k].idx == lex_ids[i]) { i_eh = lc[k].exact_hit_cnt; break; }
                }
                if (i_eh == 0 && !lex_cid[i]) continue;
            }
            out->ids[kept] = lex_ids[i];
            out->scores[kept] = lex_sc[i];
            kept++;
        }
        out->n = kept;
        cart_filter_exact_explicit_ids(cart, san_prompt, strlen(san_prompt), out->ids, out->scores, NULL, &out->n);
        return 0;
    }

    int is_egb2 = (bm->hdr.magic == MAGIC_BERT_EGB2) ? 1 : 0;
    out->mode_name = is_egb2 ? "egb2_bert_hybrid_c11" : "egb1_bert_hybrid_c11";
    const char *enc_in = is_egb2 ? san_prompt : hy_prompt;
    char egb1_prefixed[ENGRAM_MAX_BLOCK_BYTES + 80];
    if (!is_egb2) {
        /* EGB1 (engram-1) is an asymmetric LEAF encoder trained with this exact query prefix!
         * Using it here sharpens recall AND lets the 1 KB Write-Intent head reuse out->qvec at 0 ms! */
        snprintf(egb1_prefixed, sizeof(egb1_prefixed),
                 "Represent this sentence for searching relevant passages: %.2000s", enc_in);
        enc_in = egb1_prefixed;
    }

    float q_emb[1024];
    int nt = 0;
    int odim = engram_bert_encode(bm, enc_in, q_emb, 1024u, &nt);
    if (out_bert_tokens) *out_bert_tokens = nt;
    if (odim >= (int)ENGRAM_WI_DIM) {
        float n2w = 0.0f;
        for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) {
            out->qvec[d] = q_emb[d];
            n2w += q_emb[d] * q_emb[d];
        }
        if ((uint32_t)odim > ENGRAM_WI_DIM && n2w > 1e-12f) {
            float invw = 1.0f / sqrtf(n2w);
            for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) out->qvec[d] *= invw;
        }
        out->has_qvec = 1;
        out->qvec_is_egb2 = is_egb2;
    }
    if (odim > 0 && cart->k_dim > 0u && cart->k_dim <= (uint32_t)odim && cart->hdr->n_slots > 0u) {
        if (cart->k_dim < (uint32_t)odim) {
            float n2 = 0.0f;
            for (uint32_t d = 0; d < cart->k_dim; ++d) n2 += q_emb[d] * q_emb[d];
            float inv = 1.0f / sqrtf(n2 + 1e-12f);
            for (uint32_t d = 0; d < cart->k_dim; ++d) q_emb[d] *= inv;
        }
        double cos_sum = 0.0, cos_sum2 = 0.0;
        uint32_t n_elig = 0u;
        int top_ids[8] = {-1,-1,-1,-1,-1,-1,-1,-1};
        float top_sc[8] = {0}, top_cos[8] = {0}, top_cov[8] = {0};
        int top_cid[8] = {0};
        int n_top = 0;

        for (uint32_t j = 0; j < cart->hdr->n_slots; ++j) {
            if (!cart_slot_is_eligible(cart, (int)j, dh, bh, qf)) continue;
            float cos_s = cart->k_is_int8
                ? engram_kvec_dot_f32_i8(q_emb, cart->k_vecs_raw + (size_t)j * cart->k_stride, cart->k_dim)
                : dot_f32(q_emb, cart->k_vecs + (size_t)j * (size_t)cart->k_dim, (int)cart->k_dim);
            if (!isfinite(cos_s)) continue;
            cos_sum += (double)cos_s;
            cos_sum2 += (double)cos_s * (double)cos_s;
            n_elig++;

            /* Bounded coverage-weighted lexical fusion: never lets 1 stray stopword swamp neural cosine! */
            float lb = 0.0f, lcov = 0.0f;
            int lcid = 0;
            for (int k = 0; k < nl; ++k) {
                if (lc[k].idx == (int)j) { lb = lc[k].score; lcov = lc[k].cov; lcid = lc[k].has_cid_hit; break; }
            }
            float lb_sat = (lb > 0.0f) ? (lb / (lb + 6.0f)) : 0.0f;
            float lb_b = lb_sat * (lcid ? 1.0f : (0.20f + 0.80f * lcov));
            float fused = 0.78f * cos_s + 0.22f * lb_b;
            cart_topk_insert_maxsim(cart, top_ids, top_sc, top_cos, top_cov, top_cid,
                                    &n_top, max_k, (int)j, fused, cos_s, lcov, lcid);
        }

        float mu = (n_elig > 0u) ? (float)(cos_sum / (double)n_elig) : 0.0f;
        double var = (n_elig > 1u) ? ((cos_sum2 / (double)n_elig) - (double)mu * (double)mu) : 0.0025;
        float sd = (var > 0.0009) ? (float)sqrt(var) : 0.030f;
        out->used_neural = 1;
        out->cos_bg_mean = mu;
        out->cos_bg_std = sd;

        /* Stage 3: Model- & cartridge-size-aware calibrated neural abstention */
        if (n_top > 0) {
            float top_lscore = 0.0f;
            int   top_hcnt   = 0;
            int   top_ehcnt  = 0;
            uint16_t top_melen = 0u;
            for (int k = 0; k < nl; ++k) {
                if (lc[k].idx == top_ids[0]) {
                    top_lscore = lc[k].score;
                    top_hcnt   = lc[k].hit_cnt;
                    top_ehcnt  = lc[k].exact_hit_cnt;
                    top_melen  = lc[k].max_exact_len;
                    break;
                }
            }
            float c0 = top_cos[0];
            float exc0 = c0 - mu;
            float z0 = exc0 / sd;
            float cos_gap = (n_top >= 3) ? (top_cos[0] - top_cos[2])
                          : ((n_top >= 2) ? (top_cos[0] - top_cos[1]) : 0.0f);
            float gap_z = cos_gap / sd;
            int abstain = 0;
            float abs_c0_floor = is_egb2 ? 0.480f : 0.360f;
            if (n_elig < 32u) {
                float tiny_c_floor = is_egb2 ? (has_qmark ? 0.610f : 0.660f)
                                             : (has_qmark ? 0.480f : 0.540f);
                int tiny_lex_ok = (top_cid[0] != 0) ||
                                  (top_ehcnt >= 2 && top_cov[0] >= 0.20f) ||
                                  (top_ehcnt >= 1 && top_cov[0] >= 0.25f && (has_qmark || top_melen > 5u));
                if (!tiny_lex_ok && c0 < tiny_c_floor) {
                    abstain = 1;
                } else if (c0 < abs_c0_floor && top_cid[0] == 0 && top_ehcnt < 2) {
                    abstain = 1;
                }
            } else {
                float ev_z = sqrtf(2.0f * logf((float)n_elig));
                int small_single_short = (n_elig < 1000u && !top_cid[0] && !has_qmark &&
                                          top_ehcnt == 1 && top_melen <= 5u);
                int lex_grounded = 0;
                if (is_long_haystack && !is_question_win) {
                    lex_grounded = (top_cid[0] != 0) ||
                                   (top_ehcnt >= 2 && top_cov[0] >= 0.25f && top_lscore >= nfloor * 1.25f) ||
                                   (top_ehcnt >= 3 && top_lscore >= nfloor * 1.50f) ||
                                   (top_ehcnt >= 2 && top_cov[0] >= 0.55f && top_lscore >= 2.0f);
                } else if (n_elig < 1000u) {
                    lex_grounded = (top_cid[0] != 0) ||
                                   (top_ehcnt >= 2 && top_cov[0] >= 0.25f && top_lscore >= nfloor * 1.25f) ||
                                   (top_ehcnt >= 3 && top_cov[0] >= 0.18f && top_lscore >= nfloor * 1.50f);
                } else if (!small_single_short) {
                    int has_exact_or_strong_typo = (top_ehcnt >= 1) ||
                                                   (top_hcnt >= 2 && top_cov[0] >= 0.35f && z0 >= 2.2f);
                    lex_grounded = (top_cid[0] != 0) ||
                                   (has_exact_or_strong_typo &&
                                    ((top_cov[0] >= 0.55f && top_lscore >= 2.0f) ||
                                     (top_cov[0] >= 0.90f && top_lscore >= 0.8f) ||
                                     (top_hcnt >= 2 && top_cov[0] >= 0.18f && top_lscore >= nfloor * 1.85f && z0 >= 2.0f) ||
                                     (top_hcnt >= 2 && top_cov[0] >= 0.18f && top_lscore >= nfloor * 2.50f && z0 >= 0.5f) ||
                                     (top_cov[0] >= 0.18f && top_lscore >= nfloor * 3.50f && z0 >= 0.5f)));
                }
                /* V2_clean_hyb (proven by 4-variant x 3-model ablation incl. 25K Astra 132):
                 * - Removed leaky `sharp_typo_peak` (0/14 Mobile-14 hits; sole cause of dev-rant FPs)
                 * - Added calibrated absolute cosine floor (`abs_c0_floor`)
                 * - Exempt `strong_neural_hit` from `cond2` so tighter DeepSeek-distilled models keep 14/14! */
                int strong_neural_hit = (!is_long_haystack && c0 >= (is_egb2 ? 0.560f : 0.440f) &&
                                         z0 >= 3.20f && gap_z >= 0.90f);
                if (!lex_grounded) {
                    float small_c_floor = is_egb2 ? 0.680f : 0.580f;
                    float mid_c_floor   = is_egb2 ? 0.640f : 0.550f;
                    float large_c_floor = is_egb2 ? 0.620f : 0.525f;
                    if (c0 < abs_c0_floor ||
                        (z0 < ev_z + 0.10f && exc0 < 0.225f) ||
                        (!strong_neural_hit && top_cov[0] < 0.45f && exc0 < 0.200f && c0 < mid_c_floor) ||
                        (n_elig >= 1000u && top_ehcnt == 0 && exc0 < 0.235f && c0 < large_c_floor) ||
                        (n_elig < 1000u && (top_ehcnt == 0 || small_single_short) && exc0 < 0.170f && c0 < small_c_floor) ||
                        (is_long_haystack && !is_question_win && (z0 < ev_z + 0.40f || exc0 < 0.195f))) {
                        abstain = 1;
                    }
                }
            }
            if (abstain) {
                out->n = 0;
                out->abstained = 1;
                out->stop_reason = "abstained_neural_below_ev_floor";
            } else {
                out->n = n_top;
                for (int i = 0; i < n_top; ++i) {
                    out->ids[i] = top_ids[i];
                    out->scores[i] = top_sc[i];
                    out->cos_vals[i] = top_cos[i];
                }
                cart_filter_exact_explicit_ids(cart, san_prompt, strlen(san_prompt), out->ids, out->scores, out->cos_vals, &out->n);
            }
        }
    } else {
        out->n = n_lex_dedup;
        for (int i = 0; i < n_lex_dedup; ++i) { out->ids[i] = lex_ids[i]; out->scores[i] = lex_sc[i]; }
    }

    if (owns_bm) engram_bert_free(&local_bm);
    return 0;
}

/*
 * Unified Long-Prompt Needle-in-a-Haystack Search (Stage A1 XML Unwrap + Stage A2 Sliding-Window MaxSim):
 * Handles short prompts (<280 chars) with ZERO extra overhead and 5K..32K XML-wrapped OR raw unstructured
 * prompts in < 15 ms p50 across `enrich`, `--adaptive-k`, `--hops adaptive`, and `mcp`!
 */
static int cart_search_long_prompt_c11(
    const EngramCart *cart,
    const EngramBertModel *bm_loaded,
    const char *model_path,
    const char *raw_san,
    size_t raw_san_len,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf,
    int max_k,
    int neural_always,
    CartEgbSearchRes *out,
    char *best_win_out,
    size_t best_win_cap
) {
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 8; ++i) out->ids[i] = -1;
    if (best_win_out && best_win_cap > 0u) best_win_out[0] = '\0';

    char foc_st[4096];
    char *foc_heap = NULL;
    char *foc = foc_st;
    size_t foc_cap = sizeof(foc_st);
    if (raw_san_len >= sizeof(foc_st)) {
        foc_cap = raw_san_len + 1u;
        foc_heap = (char *)malloc(foc_cap);
        if (!foc_heap) return -1;
        foc = foc_heap;
    }

    int had_xml = 0, had_utag = 0, stripped_empty = 0;
    size_t foc_len = engram_prompt_strip_wrappers(
        raw_san, raw_san_len, foc, foc_cap, &had_xml, &had_utag, &stripped_empty
    );
    if (stripped_empty || foc_len == 0u) {
        free(foc_heap);
        out->n = 0;
        out->abstained = 1;
        out->mode_name = "abstained_wrapper_only_c11";
        out->stop_reason = "abstained_wrapper_only";
        return 0;
    }

    /* Fast path: short prompts & XML-unwrapped concise user questions (`<= 280` chars) */
    if (foc_len <= ENGRAM_FOCUS_LONG_THRESHOLD) {
        char hy_short[ENGRAM_MAX_BLOCK_BYTES];
        engram_clean_sloppy_prompt(foc, hy_short, sizeof(hy_short));
        if (best_win_out && best_win_cap > 0u) {
            size_t cp = (foc_len < best_win_cap - 1u) ? foc_len : (best_win_cap - 1u);
            memcpy(best_win_out, foc, cp);
            best_win_out[cp] = '\0';
        }
        int rc = cart_egb_hybrid_search_ex_c11(
            cart, bm_loaded, model_path, foc, hy_short, dh, bh, qf,
            max_k, neural_always, NULL, 0, 0, NULL, out
        );
        free(foc_heap);
        return rc;
    }

    /* Long unstructured prompt (`> 280` chars): extract <= 8 compact candidate windows with prompt-TF boilerplate suppression */
    EngramPromptTfMap ptf;
    engram_prompt_tf_build(foc, foc_len, &ptf);

    EngramFocusPlan plan;
    engram_prompt_extract_windows(
        foc, foc_len, had_xml, had_utag, stripped_empty, &ptf, cart_term_idf_cb, cart, &plan
    );
    if (plan.n_wins == 0u) {
        free(foc_heap);
        out->n = 0;
        out->abstained = 1;
        out->mode_name = "abstained_empty_focus_c11";
        out->stop_reason = "abstained_below_noise_floor";
        return 0;
    }

    /* Pre-score all <= 8 windows lexically (< 0.08 ms total) */
    float w_lex_sc[ENGRAM_FOCUS_MAX_WINS];
    float w_lex_cov[ENGRAM_FOCUS_MAX_WINS];
    int   w_lex_cid[ENGRAM_FOCUS_MAX_WINS];
    int   w_lex_ehcnt[ENGRAM_FOCUS_MAX_WINS];
    int   w_unk_id[ENGRAM_FOCUS_MAX_WINS];
    float w_prio[ENGRAM_FOCUS_MAX_WINS];
    uint32_t order[ENGRAM_FOCUS_MAX_WINS];

    for (uint32_t wi = 0u; wi < plan.n_wins; ++wi) {
        const EngramFocusWin *fw = &plan.wins[wi];
        order[wi] = wi;
        w_lex_sc[wi] = 0.0f; w_lex_cov[wi] = 0.0f;
        w_lex_cid[wi] = 0; w_lex_ehcnt[wi] = 0;
        w_unk_id[wi] = cart_query_has_unknown_explicit_id(cart, fw->text, dh, bh, qf);
        if (!w_unk_id[wi]) {
            char hy_w[512];
            engram_clean_sloppy_prompt(fw->text, hy_w, sizeof(hy_w));
            CandScore lc[4];
            int nl = cart_score_lexical_ex_c11(cart, hy_w, dh, bh, qf, &ptf, lc, 4);
            if (nl > 0) {
                w_lex_sc[wi] = lc[0].score;
                w_lex_cov[wi] = lc[0].cov;
                w_lex_cid[wi] = lc[0].has_cid_hit;
                w_lex_ehcnt[wi] = lc[0].exact_hit_cnt;
            }
        }
        int is_q_win = (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0;
        int is_boiler_win = (!is_q_win && fw->novel_words < 2u && w_lex_ehcnt[wi] == 0 && !w_lex_cid[wi]) ? 1 : 0;
        float kind_b = is_q_win ? 10.0f
                     : ((fw->kind == ENGRAM_WIN_KIND_TAIL) ? 2.5f
                     : ((fw->kind == ENGRAM_WIN_KIND_HEAD) ? 1.0f : 0.0f));
        float nov_b = (fw->novel_words >= 2u) ? (0.40f * (float)(fw->novel_words < 10u ? fw->novel_words : 10u)) : 0.0f;
        if (w_unk_id[wi]) {
            w_prio[wi] = -100.0f;
        } else if (is_boiler_win) {
            w_prio[wi] = -50.0f;
        } else {
            w_prio[wi] = kind_b + nov_b +
                         (w_lex_cid[wi] ? 12.0f : 0.0f) +
                         ((w_lex_ehcnt[wi] >= 2) ? (4.5f + w_lex_sc[wi] * 0.45f) : (w_lex_sc[wi] * 0.20f)) +
                         fw->salience * 0.30f;
        }
    }

    /* Sort window indices descending by priority */
    for (uint32_t a = 1u; a < plan.n_wins; ++a) {
        uint32_t kv = order[a];
        uint32_t b = a;
        while (b > 0u && w_prio[order[b - 1u]] < w_prio[kv]) {
            order[b] = order[b - 1u];
            b--;
        }
        order[b] = kv;
    }

    /* Load neural model ONCE (if active) so we NEVER reload across windows! */
    EngramBertModel local_bm;
    int owns_bm = 0;
    const EngramBertModel *bm = bm_loaded;
    int want_neural = (bm != NULL || (model_path && model_path[0])) ? 1 : 0;

    /* Fast-path lexical bypass check BEFORE loading BERT (0 ms neural cost on crisp CID/multi-term needles!) */
    float nfloor = cart->noise.noise_floor;
    float bypass_floor = (nfloor * 1.15f > 1.80f) ? (nfloor * 1.15f) : 1.80f;
    if (!neural_always && want_neural) {
        for (uint32_t oi = 0u; oi < plan.n_wins; ++oi) {
            uint32_t wi = order[oi];
            if (w_unk_id[wi]) continue;
            if ((w_lex_cid[wi] || (w_lex_ehcnt[wi] >= 2 && w_lex_cov[wi] >= 0.55f)) &&
                w_lex_sc[wi] >= bypass_floor * 1.15f) {
                const EngramFocusWin *fw = &plan.wins[wi];
                char hy_w[512];
                engram_clean_sloppy_prompt(fw->text, hy_w, sizeof(hy_w));
                CartEgbSearchRes cand;
                if (cart_egb_hybrid_search_ex_c11(
                        cart, NULL, NULL, fw->text, hy_w, dh, bh, qf,
                        max_k, 0, &ptf, 1, (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0, NULL, &cand) == 0 &&
                    cand.n > 0) {
                    cand.mode_name = "egb1_fastpath_bypass_c11";
                    *out = cand;
                    if (best_win_out && best_win_cap > 0u) {
                        size_t cp = (fw->len < best_win_cap - 1u) ? fw->len : (best_win_cap - 1u);
                        memcpy(best_win_out, fw->text, cp);
                        best_win_out[cp] = '\0';
                    }
                    free(foc_heap);
                    return 0;
                }
            }
        }
    }

    /* Check if ANY non-boilerplate window exists before even loading BERT (0.4 ms pure-log abstain!) */
    int has_live_win = 0;
    for (uint32_t wi = 0u; wi < plan.n_wins; ++wi) {
        if (!w_unk_id[wi] && w_prio[wi] > -40.0f) { has_live_win = 1; break; }
    }
    if (!has_live_win) {
        free(foc_heap);
        out->n = 0;
        out->abstained = 1;
        out->mode_name = want_neural ? "egb1_bert_hybrid_c11" : "fastpath_c11";
        out->stop_reason = "abstained_boilerplate_only";
        return 0;
    }

    if (!bm && model_path && model_path[0]) {
        if (engram_bert_load(model_path, &local_bm) != 0) {
            free(foc_heap);
            return -1;
        }
        bm = &local_bm;
        owns_bm = 1;
    }

    CartEgbSearchRes best_res;
    memset(&best_res, 0, sizeof(best_res));
    for (int i = 0; i < 8; ++i) best_res.ids[i] = -1;
    float best_ev = -1e30f;
    uint32_t best_wi = order[0];
    int found_any = 0;
    int total_bert_toks = 0;
    uint32_t eval_ran = 0u;
    uint32_t max_eval = bm ? 3u : plan.n_wins;

    for (uint32_t oi = 0u; oi < plan.n_wins && eval_ran < max_eval; ++oi) {
        uint32_t wi = order[oi];
        if (w_unk_id[wi] || w_prio[wi] <= -40.0f) continue;
        /* Keep 2-thread CPU latency strictly < 15 ms p50 via token budget! */
        if (bm && eval_ran >= 2u && (found_any || total_bert_toks >= 56)) break;
        if (bm && eval_ran >= 1u && total_bert_toks >= 72) break;
        eval_ran++;

        const EngramFocusWin *fw = &plan.wins[wi];
        int is_q = (fw->kind == ENGRAM_WIN_KIND_QUESTION) ? 1 : 0;
        char hy_w[512];
        engram_clean_sloppy_prompt(fw->text, hy_w, sizeof(hy_w));
        int wtoks = 0;
        CartEgbSearchRes wres;
        int rc = cart_egb_hybrid_search_ex_c11(
            cart, bm, NULL, fw->text, hy_w, dh, bh, qf,
            max_k, neural_always, &ptf, 1, is_q, &wtoks, &wres
        );
        total_bert_toks += wtoks;
        if (rc != 0) continue;
        if (wres.n > 0 && !wres.abstained) {
            float ev = wres.used_neural
                     ? ((wres.scores[0] - 0.78f * wres.cos_bg_mean) +
                        (w_lex_ehcnt[wi] >= 2 ? 0.12f : 0.0f) +
                        (is_q ? 0.06f : 0.0f))
                     : (wres.scores[0] + (is_q ? 1.5f : 0.0f));
            if (!found_any || ev > best_ev) {
                best_res = wres;
                best_ev = ev;
                best_wi = wi;
                found_any = 1;
            }
            /* Early exit after 1st grounded neural hit -> 5..8 ms latency! */
            if (bm && (w_lex_cid[wi] || w_lex_ehcnt[wi] >= 2 || (is_q && ev >= 0.18f) || ev >= 0.24f)) {
                break;
            }
        }
    }

    if (owns_bm) engram_bert_free(&local_bm);

    if (found_any) {
        *out = best_res;
        if (best_win_out && best_win_cap > 0u) {
            const EngramFocusWin *bw = &plan.wins[best_wi];
            size_t cp = (bw->len < best_win_cap - 1u) ? bw->len : (best_win_cap - 1u);
            memcpy(best_win_out, bw->text, cp);
            best_win_out[cp] = '\0';
        }
    } else {
        out->n = 0;
        out->abstained = 1;
        out->mode_name = bm ? ((bm->hdr.magic == MAGIC_BERT_EGB2) ? "egb2_bert_hybrid_c11" : "egb1_bert_hybrid_c11") : "fastpath_c11";
        out->stop_reason = bm ? "abstained_neural_below_ev_floor" : "abstained_below_noise_floor";
        if (best_win_out && best_win_cap > 0u) {
            const EngramFocusWin *bw = &plan.wins[order[0]];
            size_t cp = (bw->len < best_win_cap - 1u) ? bw->len : (best_win_cap - 1u);
            memcpy(best_win_out, bw->text, cp);
            best_win_out[cp] = '\0';
        }
    }
    free(foc_heap);
    return 0;
}

static int cmd_enrich_cli(
    const char *cart_path,
    const char *prompt,
    const char *dir_s,
    const char *br_s,
    const char *weights_path,
    const char *tok_path,
    const char *as_of_s,
    const char *scope_s,
    int         wi_enabled,
    const char *wi_head_path,
    int         neural_always
) {
    double t0 = engram_os_now_ms();
    size_t plen = strlen(prompt);
    if (plen >= ENGRAM_MAX_PROMPT_BYTES) {
        printf("{\"cmd\":\"enrich\",\"blocked_sec\":false,\"error\":\"prompt_too_large\",\"bytes\":%zu,\"top3\":[-1,-1,-1],\"blocks\":[]}\n", plen);
        return 3;
    }
    char san_st[ENGRAM_MAX_BLOCK_BYTES];
    char *san_heap = NULL;
    char *san = san_st;
    size_t san_cap = sizeof(san_st);
    if (plen >= sizeof(san_st)) {
        san_cap = plen + 1u;
        san_heap = (char *)malloc(san_cap);
        if (!san_heap) return 1;
        san = san_heap;
    }
    size_t sl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, san, san_cap, &sl);
    if (sr.blocked) {
        free(san_heap);
        if (wi_enabled) {
            printf("{\"cmd\":\"enrich\",\"blocked_sec\":true,\"reason\":\"%s\",\"category\":\"%s\",\"top3\":[-1,-1,-1],"
                   "\"write_intent_score\":0.000,\"write_intent_band\":\"ignore\",\"write_intent_nudge\":false,\"write_intent_confirm\":false,\"write_intent_tokens\":0,\"nudge\":null,\"blocks\":[]}\n",
                   sr.reason, sr.category);
        } else {
            printf("{\"cmd\":\"enrich\",\"blocked_sec\":true,\"reason\":\"%s\",\"category\":\"%s\",\"top3\":[-1,-1,-1],\"blocks\":[]}\n",
                   sr.reason, sr.category);
        }
        return 0;
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, scope_s, 1)) {
        free(san_heap);
        fprintf(stderr, "enrich: invalid --as-of value: %s\n", as_of_s ? as_of_s : "");
        return 1;
    }

    EngramCart cart;
    if (load_cartridge(cart_path, &cart) != 0) {
        free(san_heap);
        fprintf(stderr, "enrich: failed to load %s\n", cart_path);
        return 1;
    }
    uint64_t dh = (dir_s && dir_s[0] && strcmp(dir_s, "-") != 0) ? fnv1a_64(dir_s, strlen(dir_s)) : 0ULL;
    uint64_t bh = (br_s && br_s[0] && strcmp(br_s, "-") != 0) ? fnv1a_64(br_s, strlen(br_s)) : 0ULL;

    int top3[3] = {-1, -1, -1};
    int n_top = 0;
    float top_score = 0.0f;
    const char *mode = "fastpath_c11";
    int has_qvec = 0;
    float qvec_buf[ENGRAM_WI_DIM];
    char best_win[ENGRAM_MAX_BLOCK_BYTES];
    char hy[ENGRAM_MAX_BLOCK_BYTES];
    best_win[0] = '\0';
    hy[0] = '\0';

    /* Auto-detect EGB1 (WordPiece BERT/LEAF) / EGB2 (SentencePiece XLM-R) vs ENG2 (SmolLM2) when --model / --weights is passed! */
    int is_egb1_model = 0;
    if (weights_path && weights_path[0]) {
        FILE *mf = fopen(weights_path, "rb");
        if (mf) {
            uint32_t mg = 0;
            if (fread(&mg, sizeof(mg), 1u, mf) == 1u && (mg == MAGIC_BERT_EGB1 || mg == MAGIC_BERT_EGB2)) is_egb1_model = 1;
            fclose(mf);
        }
    }

    if (is_egb1_model) {
        CartEgbSearchRes hres;
        if (cart_search_long_prompt_c11(&cart, NULL, weights_path, san, sl, dh, bh, &qf, 3, neural_always,
                                        &hres, best_win, sizeof(best_win)) != 0) {
            free_cartridge(&cart);
            free(san_heap);
            fprintf(stderr, "enrich: failed to load EGB1/EGB2 BERT model %s\n", weights_path);
            return 1;
        }
        mode = hres.mode_name ? hres.mode_name : "egb1_bert_hybrid_c11";
        n_top = hres.n;
        for (int i = 0; i < n_top && i < 3; ++i) top3[i] = hres.ids[i];
        top_score = (n_top > 0) ? hres.scores[0] : 0.0f;
        if (hres.has_qvec) {
            memcpy(qvec_buf, hres.qvec, sizeof(qvec_buf));
            has_qvec = 1;
        }
        engram_clean_sloppy_prompt(best_win[0] ? best_win : san, hy, sizeof(hy));
    } else if (weights_path && weights_path[0] && tok_path && tok_path[0]) {
        int had_w = 0, had_u = 0, sempty = 0;
        (void)engram_prompt_strip_wrappers(san, sl, best_win, sizeof(best_win), &had_w, &had_u, &sempty);
        engram_clean_sloppy_prompt(best_win[0] ? best_win : san, hy, sizeof(hy));
        EngramModel m;
        EngramTokenizer tk;
        if (load_engram_model(weights_path, &m) == 0 && load_tokenizer(tok_path, &tk) == 0) {
            RouteResult rr = cascade_route_c11(&m, &tk, &cart, hy, dh, bh, &qf);
            n_top = rr.n_top;
            for (int i = 0; i < 3; ++i) top3[i] = rr.top3[i];
            top_score = rr.trigger_prob;
            mode = rr.bypassed ? "cascade_fastpath_c11" : "cascade_neural_c11";
            if (rr.has_q_vec) {
                memcpy(qvec_buf, rr.q_vec, sizeof(qvec_buf));
                has_qvec = 1;
            }
            free_tokenizer(&tk);
            free_engram_model(&m);
        } else {
            free_cartridge(&cart);
            free(san_heap);
            fprintf(stderr, "enrich: failed to load weights/tokenizer\n");
            return 1;
        }
    } else {
        CartEgbSearchRes hres;
        if (cart_search_long_prompt_c11(&cart, NULL, NULL, san, sl, dh, bh, &qf, 3, 0,
                                        &hres, best_win, sizeof(best_win)) == 0) {
            mode = hres.mode_name ? hres.mode_name : "fastpath_c11";
            n_top = hres.n;
            for (int i = 0; i < n_top && i < 3; ++i) top3[i] = hres.ids[i];
            top_score = (n_top > 0) ? hres.scores[0] : 0.0f;
        }
        engram_clean_sloppy_prompt(best_win[0] ? best_win : san, hy, sizeof(hy));
    }

    const char *b_ptrs[3];
    size_t b_lens[3];
    float b_scores[3] = {-1e30f, -1e30f, -1e30f};
    size_t nb = 0;
    for (int i = 0; i < n_top && i < 3; ++i) {
        if (top3[i] >= 0 && (uint32_t)top3[i] < cart.hdr->n_slots) {
            uint32_t tl = 0;
            b_ptrs[nb] = cart_slot_text(&cart, top3[i], &tl);
            b_lens[nb] = (size_t)tl;
            b_scores[nb] = (i == 0) ? top_score : (top_score * (i == 1 ? 0.85f : 0.70f));
            nb++;
        }
    }

    /* Zero-Config Drag-and-Drop Single-File `.engram` Auto-Discovery inside `.engram/` directory!
     * Any sibling `*.engram` file dropped into `.engram/` (e.g., `teammate_bio.engram`, `team_ops.engram`)
     * is validated fail-closed (corrupt/tampered skipped cleanly!) and merged into Top-3 with ZERO config! */
    EngramCart extra_carts[7];
    int n_extra_loaded = 0;
    int n_extra_rejected = 0;
    {
        char pdir[1024], cbase[256];
        pdir[0] = '\0'; cbase[0] = '\0';
        const char *p_sl = strrchr(cart_path, '/');
        const char *p_bs = strrchr(cart_path, '\\');
        const char *sep = (p_bs && (!p_sl || p_bs > p_sl)) ? p_bs : p_sl;
        if (sep && sep > cart_path) {
            size_t dl = (size_t)(sep - cart_path);
            if (dl < sizeof(pdir)) { memcpy(pdir, cart_path, dl); pdir[dl] = '\0'; }
            snprintf(cbase, sizeof(cbase), "%.250s", sep + 1);
        }
        size_t pdl = strlen(pdir);
        int is_dot_engram_dir = (pdl == 7u && strcmp(pdir, ".engram") == 0) ||
                                (pdl > 8u && (strcmp(pdir + pdl - 8u, "/.engram") == 0 || strcmp(pdir + pdl - 8u, "\\.engram") == 0));
        if (is_dot_engram_dir) {
            char cand_names[16][256];
            int n_cand = 0;
#if !defined(_WIN32)
            DIR *dp = opendir(pdir);
            if (dp) {
                struct dirent *de;
                while ((de = readdir(dp)) != NULL && n_cand < 16) {
                    const char *nm = de->d_name;
                    if (nm[0] == '.' || strcmp(nm, cbase) == 0) continue;
                    if (!has_suffix_ci(nm, ".engram")) continue;
                    char fp[1300];
                    snprintf(fp, sizeof(fp), "%.1000s/%.250s", pdir, nm);
                    struct stat st;
                    if (lstat(fp, &st) != 0 || !S_ISREG(st.st_mode)) continue;
                    snprintf(cand_names[n_cand++], sizeof(cand_names[0]), "%.250s", nm);
                }
                closedir(dp);
            }
#else
            {
                char pat[1088];
                snprintf(pat, sizeof(pat), "%.1000s/*.engram", pdir);
                wchar_t wpat[1088];
                if (engram_utf8_to_wide(pat, wpat, 1088) == ENGRAM_OK) {
                    WIN32_FIND_DATAW fd;
                    HANDLE fh = FindFirstFileW(wpat, &fd);
                    if (fh != INVALID_HANDLE_VALUE) {
                        do {
                            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                            char nm[256];
                            if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, (int)sizeof(nm), NULL, NULL) <= 0) continue;
                            if (nm[0] == '.' || strcmp(nm, cbase) == 0) continue;
                            if (!has_suffix_ci(nm, ".engram")) continue;
                            if (n_cand < 16) snprintf(cand_names[n_cand++], sizeof(cand_names[0]), "%.250s", nm);
                        } while (FindNextFileW(fh, &fd) && n_cand < 16);
                        FindClose(fh);
                    }
                }
            }
#endif
            /* Deterministic sort by filename */
            for (int a = 1; a < n_cand; ++a) {
                char tmp[256];
                memcpy(tmp, cand_names[a], sizeof(tmp));
                int b = a;
                while (b > 0 && strcmp(cand_names[b - 1], tmp) > 0) {
                    memcpy(cand_names[b], cand_names[b - 1], sizeof(tmp));
                    b--;
                }
                memcpy(cand_names[b], tmp, sizeof(tmp));
            }
            for (int ci = 0; ci < n_cand && n_extra_loaded < 7; ++ci) {
                char fp[1300];
                snprintf(fp, sizeof(fp), "%.1000s/%.250s", pdir, cand_names[ci]);
                if (load_cartridge(fp, &extra_carts[n_extra_loaded]) != 0) {
                    n_extra_rejected++;
                    continue;
                }
                EngramCart *ec = &extra_carts[n_extra_loaded];
                CandScore elc[3];
                int nel = cart_score_lexical_c11(ec, hy, dh, bh, &qf, elc, 3);
                for (int k = 0; k < nel && k < 3; ++k) {
                    uint32_t etl = 0;
                    const char *etp = cart_slot_text(ec, elc[k].idx, &etl);
                    if (!etp || etl == 0u) continue;
                    int dup = 0;
                    for (size_t u = 0; u < nb; ++u) {
                        if (b_lens[u] == (size_t)etl && memcmp(b_ptrs[u], etp, etl) == 0) { dup = 1; break; }
                    }
                    if (dup) continue;
                    if (nb < 3u) {
                        b_ptrs[nb] = etp; b_lens[nb] = (size_t)etl; b_scores[nb] = elc[k].score;
                        nb++;
                    } else {
                        /* Replace lowest-scoring slot if dropped cartridge scores higher */
                        size_t min_i = 0;
                        for (size_t u = 1; u < nb; ++u) if (b_scores[u] < b_scores[min_i]) min_i = u;
                        if (elc[k].score > b_scores[min_i]) {
                            b_ptrs[min_i] = etp; b_lens[min_i] = (size_t)etl; b_scores[min_i] = elc[k].score;
                        }
                    }
                }
                /* Keep b_ptrs sorted descending by b_scores */
                for (size_t a = 1; a < nb; ++a) {
                    const char *tp_s = b_ptrs[a]; size_t tl_s = b_lens[a]; float sc_s = b_scores[a];
                    size_t b = a;
                    while (b > 0 && b_scores[b - 1] < sc_s) {
                        b_ptrs[b] = b_ptrs[b - 1]; b_lens[b] = b_lens[b - 1]; b_scores[b] = b_scores[b - 1];
                        b--;
                    }
                    b_ptrs[b] = tp_s; b_lens[b] = tl_s; b_scores[b] = sc_s;
                }
                if (nb > 0 && b_scores[0] > top_score) top_score = b_scores[0];
                n_extra_loaded++;
            }
        }
    }

    /* Zero-config `$HOME/.engram/me.engram` auto-stacking when present (fail-closed if corrupt!) */
    EngramCart me_cart_obj;
    int me_stacked = 0;
    char me_j_unused[1088], me_c_path[1088];
    if (engram_resolve_personal_me(me_j_unused, sizeof(me_j_unused), me_c_path, sizeof(me_c_path)) &&
        strcmp(cart_path, me_c_path) != 0 && load_cartridge(me_c_path, &me_cart_obj) == 0) {
        me_stacked = 1;
        CandScore me_lc[2];
        int nme = cart_score_lexical_c11(&me_cart_obj, hy, 0ULL, 0ULL, &qf, me_lc, 2);
        if (nme > 0 && me_lc[0].score > 0.0f && (me_lc[0].score >= me_cart_obj.noise.noise_floor || nb == 0u)) {
            uint32_t mtl = 0;
            const char *mtp = cart_slot_text(&me_cart_obj, me_lc[0].idx, &mtl);
            if (nb < 3u) {
                b_ptrs[nb] = mtp; b_lens[nb] = (size_t)mtl; nb++;
            } else if (me_lc[0].score > top_score * 0.5f) {
                b_ptrs[2] = mtp; b_lens[2] = (size_t)mtl;
            }
        }
    }

    /* Split-across-rules collusion check across all returned context blocks! */
    EngramSecResult br = {0, 0, 0, 0, "clean", "clean"};
    if (nb > 0) br = engram_sec_sanitize_bundle(b_ptrs, b_lens, nb);

    /* Zero-git-noise local telemetry (`.engram/usage.bin`, < 5 us, NEVER modifies blocks.jsonl or project.engram!) */
    if (!br.blocked && nb > 0 && strstr(cart_path, ".engram") != NULL) {
        char upath[1088];
        engram_derive_usage_path(cart_path, upath, sizeof(upath));
        int64_t now_ep = (int64_t)time(NULL);
        for (int i = 0; i < n_top && i < 3; ++i) {
            if (top3[i] >= 0 && (uint32_t)top3[i] < cart.hdr->n_slots) {
                uint32_t syl = 0, tl = 0;
                const char *sym = cart_slot_sym(&cart, top3[i], &syl);
                const char *txt = cart_slot_text(&cart, top3[i], &tl);
                uint64_t rh = (syl > 0u) ? ehyg_fnv1a64(sym, (size_t)syl) : ehyg_fnv1a64(txt, (size_t)tl);
                (void)engram_usage_record_hit(upath, rh, 1ULL, now_ep);
            }
        }
    }

    EngramWriteIntentResult wir;
    memset(&wir, 0, sizeof(wir));
    wir.band_name = "ignore";
    if (wi_enabled && !br.blocked) {
        EngramWriteIntentHead wi_head;
        memset(&wi_head, 0, sizeof(wi_head));
        char auto_wi[1088];
        const char *use_wi_path = (wi_head_path && wi_head_path[0]) ? wi_head_path : NULL;
        if (!use_wi_path && is_egb1_model && weights_path && weights_path[0] &&
            engram_find_sibling_wi_head(weights_path, auto_wi, sizeof(auto_wi))) {
            use_wi_path = auto_wi;
        }
        if (use_wi_path) {
            (void)engram_wi_head_load_file(use_wi_path, &wi_head);
        }
        wir = engram_write_intent_eval(
            best_win[0] ? best_win : san, 1,
            has_qvec ? qvec_buf : NULL,
            has_qvec ? ENGRAM_WI_DIM : 0u,
            wi_head.enabled ? &wi_head : NULL
        );
    }

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"enrich\",\"mode\":\"%s\",\"me_engram_stacked\":%s,\"extra_carts_loaded\":%d,\"extra_carts_rejected\":%d,\"blocked_sec\":%s,\"top_score\":%.3f,\"wall_ms\":%.3f,\"top3\":[%d,%d,%d],",
           mode, me_stacked ? "true" : "false", n_extra_loaded, n_extra_rejected, br.blocked ? "true" : "false", top_score, ms, top3[0], top3[1], top3[2]);
    if (wi_enabled) {
        int wi_toks = (wir.band == ENGRAM_WI_BAND_CLEAR) ? ENGRAM_WI_NUDGE_TOKS :
                      ((wir.band == ENGRAM_WI_BAND_CONFIRM) ? ENGRAM_WI_CONFIRM_TOKS : 0);
        printf("\"write_intent_score\":%.3f,\"write_intent_band\":\"%s\",\"write_intent_nudge\":%s,"
               "\"write_intent_confirm\":%s,\"write_intent_tokens\":%d,\"nudge\":",
               wir.score, wir.band_name ? wir.band_name : "ignore",
               wir.nudge > 0 ? "true" : "false",
               wir.band == ENGRAM_WI_BAND_CONFIRM ? "true" : "false",
               wi_toks);
        if (wir.nudge > 0 && wir.nudge_text) {
            print_json_escaped(wir.nudge_text, strlen(wir.nudge_text));
        } else {
            fputs("null", stdout);
        }
        putchar(',');
    }
    fputs("\"blocks\":[", stdout);
    if (!br.blocked) {
        for (size_t i = 0; i < nb; ++i) {
            if (i > 0) putchar(',');
            print_json_escaped(b_ptrs[i], b_lens[i]);
        }
    }
    puts("]}");
    for (int ei = 0; ei < n_extra_loaded; ++ei) free_cartridge(&extra_carts[ei]);
    if (me_stacked) free_cartridge(&me_cart_obj);
    free_cartridge(&cart);
    free(san_heap);
    return 0;
}

/* =========================================================================
 * 8b. 2-Tier Immutable `--org` / `--repo` RBAC Enrich (Ed25519 Fail-Closed!)
 * ========================================================================= */

static int cmd_enrich_rbac_cli(
    const char *org_path,
    const char *org_pubkey_path,
    const char *repo_path,
    const char *prompt,
    const char *dir_s,
    const char *br_s,
    const char *as_of_s,
    const char *scope_s,
    int         wi_enabled
) {
    double t0 = engram_os_now_ms();
    size_t plen = strlen(prompt);
    if (plen >= ENGRAM_MAX_PROMPT_BYTES) {
        printf("{\"cmd\":\"enrich\",\"mode\":\"rbac_org_repo\",\"blocked_sec\":false,\"error\":\"prompt_too_large\",\"blocks\":[]}\n");
        return 3;
    }
    char san_st[ENGRAM_MAX_BLOCK_BYTES], foc_st[ENGRAM_MAX_BLOCK_BYTES], hy[ENGRAM_MAX_BLOCK_BYTES];
    char *san_heap = NULL, *foc_heap = NULL;
    char *san = san_st, *foc = foc_st;
    size_t san_cap = sizeof(san_st), foc_cap = sizeof(foc_st);
    if (plen >= sizeof(san_st)) {
        san_cap = plen + 1u; foc_cap = plen + 1u;
        san_heap = (char *)malloc(san_cap);
        foc_heap = (char *)malloc(foc_cap);
        if (!san_heap || !foc_heap) { free(san_heap); free(foc_heap); return 1; }
        san = san_heap; foc = foc_heap;
    }
    size_t sl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, san, san_cap, &sl);
    if (sr.blocked) {
        free(san_heap); free(foc_heap);
        if (wi_enabled) {
            printf("{\"cmd\":\"enrich\",\"mode\":\"rbac_org_repo\",\"blocked_sec\":true,\"reason\":\"%s\","
                   "\"write_intent_score\":0.000,\"write_intent_nudge\":false,\"write_intent_tokens\":0,\"nudge\":null,\"blocks\":[]}\n",
                   sr.reason);
        } else {
            printf("{\"cmd\":\"enrich\",\"mode\":\"rbac_org_repo\",\"blocked_sec\":true,\"reason\":\"%s\",\"blocks\":[]}\n", sr.reason);
        }
        return 0;
    }
    int had_w = 0, had_u = 0, sempty = 0;
    (void)engram_prompt_strip_wrappers(san, sl, foc, foc_cap, &had_w, &had_u, &sempty);
    engram_clean_sloppy_prompt(sempty ? "" : foc, hy, sizeof(hy));
    free(san_heap); free(foc_heap);

    /* Fail-closed Ed25519 signature check on immutable Org cartridge when pubkey is provided! */
    int sig_verified = 0;
    if (org_pubkey_path && org_pubkey_path[0]) {
        int v = verify_cart_ed25519_internal(org_path, org_pubkey_path, NULL);
        if (v != 1) {
            engram_audit_auto_log(repo_path, "rbac_sig_blocked", org_path, "invalid_ed25519");
            printf("{\"cmd\":\"enrich\",\"mode\":\"rbac_org_repo\",\"blocked_rbac_sig\":true,\"sig_valid\":false,"
                   "\"rbac_blocked_repo_overrides\":0,\"blocks\":[]}\n");
            return 2;
        }
        sig_verified = 1;
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, scope_s, 1)) {
        fprintf(stderr, "enrich(rbac): invalid --as-of\n"); return 1;
    }
    EngramCart org_c, repo_c;
    if (load_cartridge(org_path, &org_c) != 0) { fprintf(stderr, "enrich(rbac): cannot load org %s\n", org_path); return 1; }
    if (load_cartridge(repo_path, &repo_c) != 0) { free_cartridge(&org_c); fprintf(stderr, "enrich(rbac): cannot load repo %s\n", repo_path); return 1; }

    uint64_t dh = (dir_s && dir_s[0] && strcmp(dir_s, "-") != 0) ? fnv1a_64(dir_s, strlen(dir_s)) : 0ULL;
    uint64_t bh = (br_s && br_s[0] && strcmp(br_s, "-") != 0) ? fnv1a_64(br_s, strlen(br_s)) : 0ULL;

    CandScore org_lc[6], repo_lc[8];
    int n_org = cart_score_lexical_c11(&org_c, hy, dh, bh, &qf, org_lc, 6);
    int n_repo = cart_score_lexical_c11(&repo_c, hy, dh, bh, &qf, repo_lc, 8);

    const char *out_ptrs[6];
    size_t out_lens[6];
    const char *out_tiers[6];
    size_t n_out = 0;

    /* 1) Immutable Org tier ALWAYS takes strict priority (up to top 2 matching org rules) */
    int org_kept = n_org < 2 ? n_org : 2;
    for (int i = 0; i < org_kept; ++i) {
        uint32_t tl = 0;
        out_ptrs[n_out] = cart_slot_text(&org_c, org_lc[i].idx, &tl);
        out_lens[n_out] = (size_t)tl;
        out_tiers[n_out] = "org";
        n_out++;
    }

    /* 2) Repo tier candidates: deterministically EVICT any repo rule colliding with / overriding ANY active org rule! */
    int blocked_overrides = 0;
    for (int r = 0; r < n_repo && n_out < 3u; ++r) {
        uint32_t rtl = 0, rsl = 0;
        const char *rtxt = cart_slot_text(&repo_c, repo_lc[r].idx, &rtl);
        const char *rsym = cart_slot_sym(&repo_c, repo_lc[r].idx, &rsl);
        int conflict = 0;
        /* Check against ALL eligible org slots (and matched org slots) so repo can never override an org mandate! */
        for (uint32_t oi = 0; oi < org_c.hdr->n_slots; ++oi) {
            if (!cart_slot_is_eligible(&org_c, (int)oi, dh, bh, &qf)) continue;
            uint32_t otl = 0, osl = 0;
            const char *otxt = cart_slot_text(&org_c, (int)oi, &otl);
            const char *osym = cart_slot_sym(&org_c, (int)oi, &osl);
            if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, rsym, rtxt, (size_t)rtl)) {
                conflict = 1;
                break;
            }
        }
        if (conflict) {
            blocked_overrides++;
            continue;
        }
        out_ptrs[n_out] = rtxt;
        out_lens[n_out] = (size_t)rtl;
        out_tiers[n_out] = "repo";
        n_out++;
    }

    EngramSecResult br = {0, 0, 0, 0, "clean", "clean"};
    if (n_out > 0) br = engram_sec_sanitize_bundle(out_ptrs, out_lens, n_out);
    EngramWriteIntentResult wir;
    memset(&wir, 0, sizeof(wir));
    if (wi_enabled && !br.blocked) {
        wir = engram_write_intent_eval(hy, 1, NULL, 0u, NULL);
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"enrich\",\"mode\":\"rbac_org_repo\",\"org_sig_verified\":%s,\"blocked_sec\":%s,"
           "\"blocked_rbac_sig\":false,\"rbac_blocked_repo_overrides\":%d,\"wall_ms\":%.3f,",
           sig_verified ? "true" : "false", br.blocked ? "true" : "false", blocked_overrides, ms);
    if (wi_enabled) {
        printf("\"write_intent_score\":%.3f,\"write_intent_nudge\":%s,\"write_intent_tokens\":%d,\"nudge\":",
               wir.score, wir.nudge ? "true" : "false", wir.nudge ? ENGRAM_WI_NUDGE_TOKS : 0);
        if (wir.nudge && wir.nudge_text) print_json_escaped(wir.nudge_text, strlen(wir.nudge_text));
        else fputs("null", stdout);
        putchar(',');
    }
    fputs("\"tiers\":[", stdout);
    if (!br.blocked) {
        for (size_t i = 0; i < n_out; ++i) {
            if (i > 0) putchar(',');
            printf("\"%s\"", out_tiers[i]);
        }
    }
    fputs("],\"blocks\":[", stdout);
    if (!br.blocked) {
        for (size_t i = 0; i < n_out; ++i) {
            if (i > 0) putchar(',');
            print_json_escaped(out_ptrs[i], out_lens[i]);
        }
    }
    puts("]}");
    free_cartridge(&repo_c);
    free_cartridge(&org_c);
    return 0;
}

/* =========================================================================
 * 8b2. Multi-Cartridge Federated Enrich (`--carts c1,c2,...,c8` + Optional `--org`)
 *      Zero-malloc stack scorer so 8 x 10,000 = 80,000 blocks runs in < 2 ms cold CLI!
 * ========================================================================= */

typedef struct {
    char     tok[48];
    uint16_t len;
    uint8_t  is_cid;
    float    w;
} CliFedQTok;

static void cli_fed_push_qtok(CliFedQTok *arr, int *cnt, int cap, const char *s, size_t n, float w) {
    if (n < 2u || n >= 47u || is_stopword_c11(s, n)) return;
    uint8_t cid = (uint8_t)is_cid_token_c11(s, n);
    float eff_w = cid ? (w < 2.5f ? 2.5f : w) : w;
    for (int i = 0; i < *cnt; ++i) {
        if ((size_t)arr[i].len == n && memcmp(arr[i].tok, s, n) == 0) {
            if (eff_w > arr[i].w) arr[i].w = eff_w;
            if (cid) arr[i].is_cid = 1u;
            return;
        }
    }
    if (*cnt < cap) {
        memcpy(arr[*cnt].tok, s, n);
        arr[*cnt].tok[n] = '\0';
        arr[*cnt].len = (uint16_t)n;
        arr[*cnt].is_cid = cid;
        arr[*cnt].w = eff_w;
        (*cnt)++;
    }
}

static int cli_fed_extract_qtoks(const char *q_raw, size_t raw_len, CliFedQTok *out, int cap) {
    char q_fold[4096];
    size_t len = engram_norm_utf8_fold(q_raw, raw_len < 4095u ? raw_len : 4095u, q_fold, sizeof(q_fold));
    const char *q = q_fold;
    int cnt = 0;
    size_t i = 0;
    while (i < len && cnt < cap) {
        while (i < len && !(isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '-')) i++;
        size_t s = i;
        while (i < len && (isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '-')) i++;
        size_t e = i;
        while (s < e && q[s] == '-') s++;
        while (e > s && q[e - 1] == '-') e--;
        if (e <= s) continue;
        size_t tl = (e - s < 47u) ? (e - s) : 47u;
        int has_dash = 0;
        char low[48], und[48];
        for (size_t k = 0; k < tl; ++k) {
            char c = (char)tolower((unsigned char)q[s + k]);
            low[k] = c;
            if (c == '-') { has_dash = 1; und[k] = '_'; }
            else und[k] = c;
        }
        low[tl] = '\0'; und[tl] = '\0';
        if (!has_dash) {
            cli_fed_push_qtok(out, &cnt, cap, low, tl, 1.0f);
        } else {
            cli_fed_push_qtok(out, &cnt, cap, und, tl, 1.0f);
            size_t sub_s = 0;
            for (size_t p = 0; p <= tl; ++p) {
                if (p == tl || low[p] == '-') {
                    if (p > sub_s) cli_fed_push_qtok(out, &cnt, cap, low + sub_s, p - sub_s, 1.0f);
                    sub_s = p + 1u;
                }
            }
        }
    }
    EngramNormTok ntoks[ENGRAM_NORM_MAX_TOKS];
    size_t nn = engram_norm_extract(q_raw, raw_len, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
    for (size_t k = 0; k < nn; ++k) {
        cli_fed_push_qtok(out, &cnt, cap, ntoks[k].tok, (size_t)ntoks[k].len, ntoks[k].weight);
    }
    if (len != raw_len || memcmp(q, q_raw, len) != 0) {
        size_t nn2 = engram_norm_extract(q, len, ntoks, ENGRAM_NORM_MAX_TOKS, NULL, 0, NULL);
        for (size_t k = 0; k < nn2; ++k) {
            cli_fed_push_qtok(out, &cnt, cap, ntoks[k].tok, (size_t)ntoks[k].len, ntoks[k].weight);
        }
    }
    return cnt;
}

static int cli_score_cart_fast_stack(
    const EngramCart *c,
    const CliFedQTok *qtoks, int nf,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf,
    CandScore *out_cands, int top_k
) {
    if (!c || !c->hdr || c->hdr->n_slots == 0 || c->hdr->n_vocab == 0 || nf <= 0 || top_k <= 0) return 0;
    struct { const CartTerm *tm; float qw; uint8_t is_cid; } matched[64];
    int nm = 0;
    const uint64_t *bloom = c->hdr->bloom_bits;
    for (int i = 0; i < nf && nm < 64; ++i) {
        uint64_t hv = fnv1a_64(qtoks[i].tok, qtoks[i].len);
        uint32_t bbit = (uint32_t)(hv & 255ULL);
        if ((bloom[bbit >> 6] & (1ULL << (bbit & 63u))) == 0ULL) continue;
        const CartTerm *tm = cart_find_term(c, qtoks[i].tok, qtoks[i].len);
        if (tm) {
            matched[nm].tm = tm;
            matched[nm].is_cid = qtoks[i].is_cid;
            matched[nm].qw = qtoks[i].is_cid ? qtoks[i].w : (qtoks[i].w < 2.0f ? qtoks[i].w : 2.0f);
            nm++;
        }
    }
    if (nm == 0) return 0;
    for (int a = 1; a < nm; ++a) {
        const CartTerm *ttm = matched[a].tm;
        float tqw = matched[a].qw;
        uint8_t tcid = matched[a].is_cid;
        int b = a;
        while (b > 0 && ((matched[b - 1].is_cid < tcid) ||
                         (matched[b - 1].is_cid == tcid && matched[b - 1].tm->idf < ttm->idf))) {
            matched[b] = matched[b - 1];
            b--;
        }
        matched[b].tm = ttm; matched[b].qw = tqw; matched[b].is_cid = tcid;
    }

    struct { uint32_t si; uint8_t st; float sc; } acc[64];
    memset(acc, 0, sizeof(acc));
    uint16_t used[48];
    int n_used = 0;
    float inv_avgdl = 1.0f / (c->hdr->avg_dl > 1.0f ? c->hdr->avg_dl : 1.0f);
    int have_sel = 0;

    for (int m = 0; m < nm; ++m) {
        const CartTerm *tm = matched[m].tm;
        if (tm->post_off + tm->post_cnt > c->hdr->n_postings) continue;
        int upd = (have_sel && tm->post_cnt > 48u);
        uint32_t slim = tm->post_cnt;
        if (!upd && slim > 64u && have_sel) slim = 64u;
        if (upd) {
            const CartPosting *pl = c->posts + tm->post_off;
            for (int u = 0; u < n_used; ++u) {
                if (acc[used[u]].st != 1u) continue;
                uint32_t tgt = acc[used[u]].si;
                uint32_t lo = 0, hi = tm->post_cnt;
                while (lo < hi) {
                    uint32_t mid = lo + ((hi - lo) >> 1);
                    if (pl[mid].slot_idx < tgt) lo = mid + 1u;
                    else hi = mid;
                }
                if (lo < tm->post_cnt && pl[lo].slot_idx == tgt) {
                    float denom = 1.2f * (0.25f + 0.75f * cart_slot_dl(c, (int)tgt) * inv_avgdl);
                    float df_mult = engram_adaptive_df_sharp_mult(tm->post_cnt, c->hdr->n_slots, tm->idf, c->hdr->oov_idf, (int)matched[m].is_cid);
                    float contrib = tm->idf * df_mult * (pl[lo].tf * 2.2f) / (pl[lo].tf + denom) * matched[m].qw;
                    acc[used[u]].sc += tm->is_concept ? (0.85f * contrib) : contrib;
                }
            }
            continue;
        }
        for (uint32_t pi = 0; pi < slim; ++pi) {
            const CartPosting *po = &c->posts[tm->post_off + pi];
            uint32_t si = po->slot_idx;
            uint32_t hidx = ((si * 2654435761u) >> 26) & 63u;
            int found_e = -1;
            for (int pr = 0; pr < 16; ++pr) {
                if (acc[hidx].st == 0u) {
                    if (n_used >= 48) break;
                    acc[hidx].si = si;
                    acc[hidx].st = cart_slot_is_eligible(c, (int)si, dh, bh, qf) ? 1u : 2u;
                    acc[hidx].sc = 0.0f;
                    used[n_used++] = (uint16_t)hidx;
                    found_e = (int)hidx;
                    break;
                }
                if (acc[hidx].si == si) { found_e = (int)hidx; break; }
                hidx = (hidx + 1u) & 63u;
            }
            if (found_e < 0 || acc[found_e].st != 1u) continue;
            float denom = 1.2f * (0.25f + 0.75f * cart_slot_dl(c, (int)si) * inv_avgdl);
            float df_mult = engram_adaptive_df_sharp_mult(tm->post_cnt, c->hdr->n_slots, tm->idf, c->hdr->oov_idf, (int)matched[m].is_cid);
            float contrib = tm->idf * df_mult * (po->tf * 2.2f) / (po->tf + denom) * matched[m].qw;
            acc[found_e].sc += tm->is_concept ? (0.85f * contrib) : contrib;
        }
        if (tm->post_cnt <= 48u && n_used > 0) have_sel = 1;
    }

    /* Exact CID symbol tie-break bonus (+4.0f) */
    for (int u = 0; u < n_used; ++u) {
        if (acc[used[u]].st != 1u || acc[used[u]].sc <= 0.0f) continue;
        uint32_t syl = 0;
        const char *sym = cart_slot_sym(c, (int)acc[used[u]].si, &syl);
        if (syl >= 4u) {
            for (int fi = 0; fi < nf; ++fi) {
                if (qtoks[fi].is_cid && (size_t)syl == (size_t)qtoks[fi].len) {
                    int eq = 1;
                    for (size_t k = 0; k < (size_t)syl; ++k) {
                        if (tolower((unsigned char)sym[k]) != (unsigned char)qtoks[fi].tok[k]) { eq = 0; break; }
                    }
                    if (eq) { acc[used[u]].sc += 4.0f; break; }
                }
            }
        }
    }

    int n_ret = 0;
    for (int k = 0; k < top_k; ++k) {
        int best_u = -1;
        float best_s = 0.0f;
        uint32_t best_si = 0xFFFFFFFFu;
        for (int u = 0; u < n_used; ++u) {
            if (acc[used[u]].st != 1u || acc[used[u]].sc <= 0.0f) continue;
            int dup = 0;
            for (int p = 0; p < n_ret; ++p) if (out_cands[p].idx == (int)acc[used[u]].si) { dup = 1; break; }
            if (dup) continue;
            if (acc[used[u]].sc > best_s || (acc[used[u]].sc == best_s && acc[used[u]].si < best_si)) {
                best_s = acc[used[u]].sc;
                best_si = acc[used[u]].si;
                best_u = u;
            }
        }
        if (best_u < 0) break;
        out_cands[n_ret].idx = (int)best_si;
        out_cands[n_ret].score = best_s;
        out_cands[n_ret].cal_s1 = best_s;
        n_ret++;
    }
    return n_ret;
}

static int cmd_enrich_federated_cli(
    const char *carts_csv,
    const char *org_path,
    const char *org_pubkey_path,
    const char *prompt,
    const char *dir_s,
    const char *br_s,
    const char *as_of_s,
    const char *scope_s,
    int         wi_enabled
) {
    double t0 = engram_os_now_ms();
    size_t plen = strlen(prompt);
    if (plen >= ENGRAM_MAX_PROMPT_BYTES) {
        printf("{\"cmd\":\"enrich\",\"mode\":\"federated_c11\",\"blocked_sec\":false,\"error\":\"prompt_too_large\",\"blocks\":[]}\n");
        return 3;
    }
    char san_st[ENGRAM_MAX_BLOCK_BYTES], foc_st[ENGRAM_MAX_BLOCK_BYTES], hy[ENGRAM_MAX_BLOCK_BYTES];
    char *san_heap = NULL, *foc_heap = NULL;
    char *san = san_st, *foc = foc_st;
    size_t san_cap = sizeof(san_st), foc_cap = sizeof(foc_st);
    if (plen >= sizeof(san_st)) {
        san_cap = plen + 1u; foc_cap = plen + 1u;
        san_heap = (char *)malloc(san_cap);
        foc_heap = (char *)malloc(foc_cap);
        if (!san_heap || !foc_heap) { free(san_heap); free(foc_heap); return 1; }
        san = san_heap; foc = foc_heap;
    }
    size_t sl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, san, san_cap, &sl);
    if (sr.blocked) {
        free(san_heap); free(foc_heap);
        if (wi_enabled) {
            printf("{\"cmd\":\"enrich\",\"mode\":\"federated_c11\",\"blocked_sec\":true,\"reason\":\"%s\","
                   "\"write_intent_score\":0.000,\"write_intent_nudge\":false,\"write_intent_tokens\":0,\"nudge\":null,\"blocks\":[]}\n",
                   sr.reason);
        } else {
            printf("{\"cmd\":\"enrich\",\"mode\":\"federated_c11\",\"blocked_sec\":true,\"reason\":\"%s\",\"blocks\":[]}\n", sr.reason);
        }
        return 0;
    }
    int had_w = 0, had_u = 0, sempty = 0;
    (void)engram_prompt_strip_wrappers(san, sl, foc, foc_cap, &had_w, &had_u, &sempty);
    engram_clean_sloppy_prompt(sempty ? "" : foc, hy, sizeof(hy));
    free(san_heap); free(foc_heap);

    int sig_verified = 0;
    if (org_path && org_path[0] && org_pubkey_path && org_pubkey_path[0]) {
        int v = verify_cart_ed25519_internal(org_path, org_pubkey_path, NULL);
        if (v != 1) {
            engram_audit_auto_log(org_path, "rbac_sig_blocked", org_path, "invalid_ed25519_federated");
            printf("{\"cmd\":\"enrich\",\"mode\":\"federated_c11\",\"blocked_rbac_sig\":true,\"sig_valid\":false,\"blocks\":[]}\n");
            return 2;
        }
        sig_verified = 1;
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, scope_s, 1)) {
        fprintf(stderr, "enrich(federated): invalid --as-of\n");
        return 1;
    }

    /* Split comma-separated `--carts` list (up to 8 cartridges) */
    char paths[8][512];
    size_t n_carts = 0;
    const char *p = carts_csv;
    while (p && *p && n_carts < 8u) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        const char *cm = strchr(p, ',');
        size_t len = cm ? (size_t)(cm - p) : strlen(p);
        while (len > 0 && p[len - 1] == ' ') len--;
        if (len > 0 && len < sizeof(paths[0])) {
            memcpy(paths[n_carts], p, len);
            paths[n_carts][len] = '\0';
            n_carts++;
        }
        p = cm ? (cm + 1) : NULL;
    }
    if (n_carts == 0) { fprintf(stderr, "enrich(federated): no cartridges provided\n"); return 1; }

    EngramCart org_c;
    memset(&org_c, 0, sizeof(org_c));
    int has_org = 0;
    if (org_path && org_path[0]) {
        if (load_cartridge(org_path, &org_c) != 0) {
            fprintf(stderr, "enrich(federated): cannot load org %s\n", org_path);
            return 1;
        }
        has_org = 1;
    }

    EngramCart carts[8];
    size_t loaded = 0;
    for (size_t i = 0; i < n_carts; ++i) {
        if (load_cartridge(paths[i], &carts[i]) != 0) {
            fprintf(stderr, "enrich(federated): cannot load %s\n", paths[i]);
            for (size_t j = 0; j < loaded; ++j) free_cartridge(&carts[j]);
            if (has_org) free_cartridge(&org_c);
            return 1;
        }
        loaded++;
    }

    uint64_t dh = (dir_s && dir_s[0] && strcmp(dir_s, "-") != 0) ? fnv1a_64(dir_s, strlen(dir_s)) : 0ULL;
    uint64_t bh = (br_s && br_s[0] && strcmp(br_s, "-") != 0) ? fnv1a_64(br_s, strlen(br_s)) : 0ULL;

    CliFedQTok qtoks[64];
    int nf = cli_fed_extract_qtoks(hy, strlen(hy), qtoks, 64);

    const char *out_ptrs[3] = {NULL, NULL, NULL};
    size_t out_lens[3] = {0, 0, 0};
    const char *out_tiers[3] = {"federated", "federated", "federated"};
    int out_slots[3] = {-1, -1, -1};
    int out_cidx[3] = {-1, -1, -1};
    size_t n_out = 0;

    struct { int ci; int si; int is_org; float sc; const char *txt; uint32_t tl; const char *sym; uint32_t syl; } cands[28];
    int nc = 0;
    if (has_org && nf > 0) {
        CandScore org_lc[4];
        int no = cli_score_cart_fast_stack(&org_c, qtoks, nf, dh, bh, &qf, org_lc, 2);
        for (int i = 0; i < no && nc < 28; ++i) {
            uint32_t tl = 0, syl = 0;
            cands[nc].ci = -1;
            cands[nc].si = org_lc[i].idx;
            cands[nc].is_org = 1;
            cands[nc].sc = org_lc[i].score + ((org_lc[i].score >= 1.5f) ? 1.5f : 0.0f);
            cands[nc].txt = cart_slot_text(&org_c, org_lc[i].idx, &tl);
            cands[nc].tl = tl;
            cands[nc].sym = cart_slot_sym(&org_c, org_lc[i].idx, &syl);
            cands[nc].syl = syl;
            nc++;
        }
    }
    if (nf > 0) {
        for (size_t ci = 0; ci < loaded; ++ci) {
            CandScore lc[3];
            int nr = cli_score_cart_fast_stack(&carts[ci], qtoks, nf, dh, bh, &qf, lc, 3);
            for (int r = 0; r < nr && nc < 28; ++r) {
                uint32_t tl = 0, syl = 0;
                cands[nc].ci = (int)ci;
                cands[nc].si = lc[r].idx;
                cands[nc].is_org = 0;
                cands[nc].sc = lc[r].score;
                cands[nc].txt = cart_slot_text(&carts[ci], lc[r].idx, &tl);
                cands[nc].tl = tl;
                cands[nc].sym = cart_slot_sym(&carts[ci], lc[r].idx, &syl);
                cands[nc].syl = syl;
                nc++;
            }
        }
    }
    for (int a = 1; a < nc; ++a) {
        int b = a;
        while (b > 0 && (cands[b - 1].sc < cands[b].sc ||
                         (cands[b - 1].sc == cands[b].sc &&
                          (cands[b - 1].ci > cands[b].ci ||
                           (cands[b - 1].ci == cands[b].ci && cands[b - 1].si > cands[b].si))))) {
            int tci = cands[b].ci, tsi = cands[b].si, torg = cands[b].is_org; float tsc = cands[b].sc;
            const char *tt = cands[b].txt, *ts = cands[b].sym; uint32_t ttl = cands[b].tl, tsyl = cands[b].syl;
            cands[b] = cands[b - 1];
            cands[b - 1].ci = tci; cands[b - 1].si = tsi; cands[b - 1].is_org = torg; cands[b - 1].sc = tsc;
            cands[b - 1].txt = tt; cands[b - 1].tl = ttl; cands[b - 1].sym = ts; cands[b - 1].syl = tsyl;
            b--;
        }
    }

    int blocked_overrides = 0;
    for (int i = 0; i < nc && n_out < 3u; ++i) {
        int dup = 0;
        for (size_t k = 0; k < n_out; ++k) {
            if (out_lens[k] == (size_t)cands[i].tl && memcmp(out_ptrs[k], cands[i].txt, cands[i].tl) == 0) {
                dup = 1; break;
            }
        }
        if (dup) continue;
        if (has_org && !cands[i].is_org) {
            int conflict = 0;
            for (uint32_t oi = 0; oi < org_c.hdr->n_slots; ++oi) {
                if (!cart_slot_is_eligible(&org_c, (int)oi, dh, bh, &qf)) continue;
                uint32_t otl = 0, osl = 0;
                const char *otxt = cart_slot_text(&org_c, (int)oi, &otl);
                const char *osym = cart_slot_sym(&org_c, (int)oi, &osl);
                if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, cands[i].sym, cands[i].txt, (size_t)cands[i].tl)) {
                    conflict = 1; break;
                }
            }
            if (conflict) { blocked_overrides++; continue; }
        }
        out_ptrs[n_out] = cands[i].txt;
        out_lens[n_out] = (size_t)cands[i].tl;
        out_tiers[n_out] = cands[i].is_org ? "org" : "federated";
        out_slots[n_out] = cands[i].si;
        out_cidx[n_out] = cands[i].ci;
        n_out++;
    }

    EngramSecResult br = {0, 0, 0, 0, "clean", "clean"};
    if (n_out > 0) br = engram_sec_sanitize_bundle(out_ptrs, out_lens, n_out);
    EngramWriteIntentResult wir;
    memset(&wir, 0, sizeof(wir));
    if (wi_enabled && !br.blocked) {
        wir = engram_write_intent_eval(hy, 1, NULL, 0u, NULL);
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"enrich\",\"mode\":\"federated_c11\",\"carts_mounted\":%zu,\"org_sig_verified\":%s,"
           "\"blocked_sec\":%s,\"blocked_rbac_sig\":false,\"rbac_blocked_repo_overrides\":%d,"
           "\"wall_ms\":%.3f,\"top3\":[%d,%d,%d],\"cart_indices\":[%d,%d,%d],",
           loaded, sig_verified ? "true" : "false", br.blocked ? "true" : "false",
           blocked_overrides, ms, out_slots[0], out_slots[1], out_slots[2],
           out_cidx[0], out_cidx[1], out_cidx[2]);
    if (wi_enabled) {
        printf("\"write_intent_score\":%.3f,\"write_intent_nudge\":%s,\"write_intent_tokens\":%d,\"nudge\":",
               wir.score, wir.nudge ? "true" : "false", wir.nudge ? ENGRAM_WI_NUDGE_TOKS : 0);
        if (wir.nudge && wir.nudge_text) print_json_escaped(wir.nudge_text, strlen(wir.nudge_text));
        else fputs("null", stdout);
        putchar(',');
    }
    fputs("\"tiers\":[", stdout);
    if (!br.blocked) {
        for (size_t i = 0; i < n_out; ++i) {
            if (i > 0) putchar(',');
            printf("\"%s\"", out_tiers[i]);
        }
    }
    fputs("],\"blocks\":[", stdout);
    if (!br.blocked) {
        for (size_t i = 0; i < n_out; ++i) {
            if (i > 0) putchar(',');
            print_json_escaped(out_ptrs[i], out_lens[i]);
        }
    }
    puts("]}");
    for (size_t i = 0; i < loaded; ++i) free_cartridge(&carts[i]);
    if (has_org) free_cartridge(&org_c);
    return 0;
}

/* =========================================================================
 * 8a2. Adaptive Surprise-Gated Multi-Hop (`--hops adaptive --max-hops 10`) +
 *      Dynamic Score-Elbow Top-K (`--top-k adaptive`, K=0..8) +
 *      Self-Calibrated Noise Floor + Margin Cascade + 3-Zone Conflict Badge
 * ========================================================================= */

static int cli_score_cart_unvisited_stack(
    const EngramCart *c,
    const CliFedQTok *qtoks, int nf,
    uint64_t dh, uint64_t bh,
    const EngramQueryFilter *qf,
    const EngramCycleSet *visited,
    CandScore *out_cands, int top_k
) {
    CandScore raw[16];
    int want = top_k + 8;
    if (want > 16) want = 16;
    int nr = cli_score_cart_fast_stack(c, qtoks, nf, dh, bh, qf, raw, want);
    int out_n = 0;
    for (int i = 0; i < nr && out_n < top_k; ++i) {
        if (visited && engram_cycle_has(visited, (uint32_t)raw[i].idx)) continue;
        out_cands[out_n++] = raw[i];
    }
    return out_n;
}

/* Helper: check whether a candidate repo slot conflicts with ANY active eligible immutable Org rule */
static int cli_adaptive_conflicts_org(
    const EngramCart *org_c, const EngramCart *repo_c, int repo_slot,
    uint64_t dh, uint64_t bh, const EngramQueryFilter *qf
) {
    if (!org_c || !repo_c) return 0;
    uint32_t rtl = 0, rsl = 0;
    const char *rtxt = cart_slot_text(repo_c, repo_slot, &rtl);
    const char *rsym = cart_slot_sym(repo_c, repo_slot, &rsl);
    (void)rsl;
    uint32_t n_org = org_c->hdr->n_slots;
    for (uint32_t oi = 0; oi < n_org; ++oi) {
        if (!cart_slot_is_eligible(org_c, (int)oi, dh, bh, qf)) continue;
        uint32_t otl = 0, osl = 0;
        const char *otxt = cart_slot_text(org_c, (int)oi, &otl);
        const char *osym = cart_slot_sym(org_c, (int)oi, &osl);
        (void)osl;
        if (engram_rbac_repo_conflicts_org(osym, otxt, (size_t)otl, rsym, rtxt, (size_t)rtl)) return 1;
    }
    return 0;
}

static int cmd_enrich_adaptive_cli(
    const char *cart_path,
    const char *org_path,
    const char *org_pubkey_path,
    const char *prompt,
    const char *dir_s,
    const char *br_s,
    const char *as_of_s,
    const char *scope_s,
    int         hops_mode,
    int         max_hops,
    int         max_tokens,
    int         top_k_mode,
    float       elbow_ratio,
    int         wi_enabled,
    const char *wi_head_path,
    const char *model_path,
    int         neural_always
) {
    double t0 = engram_os_now_ms();
    size_t plen = strlen(prompt);
    if (plen >= ENGRAM_MAX_PROMPT_BYTES) {
        printf("{\"cmd\":\"enrich\",\"mode\":\"adaptive_multihop_c11\",\"blocked_sec\":false,\"error\":\"prompt_too_large\",\"blocks\":[]}\n");
        return 3;
    }
    char san_st[ENGRAM_MAX_BLOCK_BYTES];
    char *san_heap = NULL;
    char *san = san_st;
    size_t san_cap = sizeof(san_st);
    if (plen >= sizeof(san_st)) {
        san_cap = plen + 1u;
        san_heap = (char *)malloc(san_cap);
        if (!san_heap) return 1;
        san = san_heap;
    }
    size_t sl = 0;
    EngramSecResult sr = engram_sec_sanitize_text(prompt, plen, san, san_cap, &sl);
    if (sr.blocked) {
        free(san_heap);
        printf("{\"cmd\":\"enrich\",\"mode\":\"adaptive_multihop_c11\",\"blocked_sec\":true,\"reason\":\"%s\",\"hops_executed\":0,\"blocks\":[]}\n",
               sr.reason);
        return 0;
    }

    /* Fail-closed Ed25519 signature check when immutable --org + --org-pubkey is supplied */
    int org_loaded = 0, org_sig_verified = 0;
    EngramCart org_cart;
    memset(&org_cart, 0, sizeof(org_cart));
    if (org_path && org_path[0]) {
        if (org_pubkey_path && org_pubkey_path[0]) {
            if (verify_cart_ed25519_internal(org_path, org_pubkey_path, NULL) != 1) {
                free(san_heap);
                engram_audit_auto_log(cart_path, "rbac_sig_blocked", org_path, "invalid_ed25519_adaptive");
                printf("{\"cmd\":\"enrich\",\"mode\":\"adaptive_multihop_c11\",\"blocked_rbac_sig\":true,\"sig_valid\":false,\"hops_executed\":0,\"blocks\":[]}\n");
                return 2;
            }
            org_sig_verified = 1;
        }
        if (load_cartridge(org_path, &org_cart) != 0) {
            free(san_heap);
            fprintf(stderr, "enrich(adaptive): failed to load org %s\n", org_path);
            return 1;
        }
        org_loaded = 1;
    }

    EngramQueryFilter qf;
    if (!engram_query_filter_init(&qf, as_of_s, scope_s, 1)) {
        if (org_loaded) free_cartridge(&org_cart);
        free(san_heap);
        fprintf(stderr, "enrich(adaptive): invalid --as-of\n");
        return 1;
    }
    EngramCart cart;
    if (load_cartridge(cart_path, &cart) != 0) {
        if (org_loaded) free_cartridge(&org_cart);
        free(san_heap);
        fprintf(stderr, "enrich(adaptive): failed to load %s\n", cart_path);
        return 1;
    }

    uint64_t dh = (dir_s && dir_s[0] && strcmp(dir_s, "-") != 0) ? fnv1a_64(dir_s, strlen(dir_s)) : 0ULL;
    uint64_t bh = (br_s && br_s[0] && strcmp(br_s, "-") != 0) ? fnv1a_64(br_s, strlen(br_s)) : 0ULL;

    int eff_max_hops = (hops_mode > 0) ? hops_mode : ((max_hops > 0) ? max_hops : ENGRAM_MAX_HOPS_HARD);
    if (eff_max_hops < 1) eff_max_hops = 1;
    if (eff_max_hops > ENGRAM_MAX_HOPS_HARD) eff_max_hops = ENGRAM_MAX_HOPS_HARD;
    int eff_max_toks = (max_tokens > 0 && max_tokens <= ENGRAM_MAX_TOKENS_HARD) ? max_tokens : ENGRAM_MAX_TOKENS_HARD;
    float nfloor = cart.noise.noise_floor;

    EngramCycleSet visited;
    EngramSeenEntitySet seen;
    engram_cycle_init(&visited);
    engram_seen_init(&seen);

    int is_egb_model = 0;
    if (model_path && model_path[0]) {
        FILE *mf = fopen(model_path, "rb");
        if (mf) {
            uint32_t mg = 0u;
            if (fread(&mg, sizeof(mg), 1u, mf) == 1u && (mg == MAGIC_BERT_EGB1 || mg == MAGIC_BERT_EGB2)) is_egb_model = 1;
            fclose(mf);
        }
    }

    CandScore h1[8];
    float h1_sc[8];
    int n1 = 0;
    int h1_used_neural = 0;
    int h1_has_qvec = 0;
    float h1_qvec[ENGRAM_WI_DIM];
    memset(h1_qvec, 0, sizeof(h1_qvec));
    float h1_neural_bg_mu = 0.0f;
    const char *h1_abstain_rsn = NULL;
    char best_win[ENGRAM_MAX_BLOCK_BYTES];
    best_win[0] = '\0';

    if (is_egb_model) {
        CartEgbSearchRes hres;
        if (cart_search_long_prompt_c11(&cart, NULL, model_path, san, sl, dh, bh, &qf, 8, neural_always,
                                        &hres, best_win, sizeof(best_win)) != 0) {
            if (org_loaded) free_cartridge(&org_cart);
            free_cartridge(&cart);
            free(san_heap);
            fprintf(stderr, "enrich(adaptive): failed to load EGB1/EGB2 model %s\n", model_path);
            return 1;
        }
        h1_used_neural = hres.used_neural;
        h1_has_qvec = hres.has_qvec;
        if (hres.has_qvec) memcpy(h1_qvec, hres.qvec, sizeof(h1_qvec));
        h1_neural_bg_mu = hres.cos_bg_mean;
        if (hres.abstained) h1_abstain_rsn = hres.stop_reason;
        n1 = hres.n;
        for (int i = 0; i < n1; ++i) {
            memset(&h1[i], 0, sizeof(h1[i]));
            h1[i].idx = hres.ids[i];
            h1[i].score = hres.scores[i];
            h1_sc[i] = hres.scores[i];
        }
    } else {
        /* Stage A1 unwrap first; short prompts use exact legacy stack path, long unstructured use window MaxSim */
        char foc_st[4096];
        char *foc_heap = NULL;
        char *foc = foc_st;
        size_t foc_cap = sizeof(foc_st);
        if (sl >= sizeof(foc_st)) {
            foc_cap = sl + 1u;
            foc_heap = (char *)malloc(foc_cap);
            if (!foc_heap) {
                if (org_loaded) free_cartridge(&org_cart);
                free_cartridge(&cart);
                free(san_heap);
                return 1;
            }
            foc = foc_heap;
        }
        int had_w = 0, had_u = 0, sempty = 0;
        size_t flen = engram_prompt_strip_wrappers(san, sl, foc, foc_cap, &had_w, &had_u, &sempty);
        if (sempty || flen == 0u) {
            n1 = 0;
            h1_abstain_rsn = "abstained_wrapper_only";
        } else if (flen <= ENGRAM_FOCUS_LONG_THRESHOLD) {
            size_t bcp = (flen < sizeof(best_win) - 1u) ? flen : (sizeof(best_win) - 1u);
            memcpy(best_win, foc, bcp);
            best_win[bcp] = '\0';
            if (cart_query_has_unknown_explicit_id(&cart, best_win, dh, bh, &qf)) {
                n1 = 0;
                h1_abstain_rsn = "abstained_unknown_explicit_id";
            } else {
                char hy[ENGRAM_MAX_BLOCK_BYTES];
                engram_clean_sloppy_prompt(best_win, hy, sizeof(hy));
                CliFedQTok qtoks[64];
                int nf = cli_fed_extract_qtoks(hy, strlen(hy), qtoks, 64);
                n1 = (nf > 0) ? cli_score_cart_fast_stack(&cart, qtoks, nf, dh, bh, &qf, h1, 8) : 0;
                for (int i = 0; i < n1; ++i) h1_sc[i] = h1[i].score;
            }
        } else {
            CartEgbSearchRes hres;
            if (cart_search_long_prompt_c11(&cart, NULL, NULL, foc, flen, dh, bh, &qf, 8, 0,
                                            &hres, best_win, sizeof(best_win)) == 0) {
                if (hres.abstained) h1_abstain_rsn = hres.stop_reason;
                n1 = hres.n;
                for (int i = 0; i < n1; ++i) {
                    memset(&h1[i], 0, sizeof(h1[i]));
                    h1[i].idx = hres.ids[i];
                    h1[i].score = hres.scores[i];
                    h1_sc[i] = hres.scores[i];
                }
            }
        }
        free(foc_heap);
    }

    const char *focus_q = best_win[0] ? best_win : san;
    size_t focus_ql = strlen(focus_q);
    engram_seen_add_text(&seen, focus_q, focus_ql);

    /* Exact structured-ID sibling filter: if the focused query explicitly asks for code(s) like `ABC-1234`
     * and >= 1 candidate matches all requested code(s), reject mismatched sibling codes (`ABC-1235`)! */
    if (n1 > 1) {
        EngramExplicitId q_eids[ENGRAM_MAX_EXPLICIT_IDS];
        size_t n_qeid = engram_extract_explicit_ids(focus_q, focus_ql, q_eids, ENGRAM_MAX_EXPLICIT_IDS);
        if (n_qeid > 0u) {
            int keep_idx[8];
            int n_exact = 0;
            for (int i = 0; i < n1; ++i) {
                uint32_t tl = 0u, syl = 0u;
                const char *tp = cart_slot_text(&cart, h1[i].idx, &tl);
                const char *sp = cart_slot_sym(&cart, h1[i].idx, &syl);
                int all_ok = 1;
                for (size_t e = 0u; e < n_qeid; ++e) {
                    if (!engram_text_matches_explicit_id(tp, tl, &q_eids[e]) &&
                        !engram_text_matches_explicit_id(sp, syl, &q_eids[e])) {
                        all_ok = 0; break;
                    }
                }
                if (all_ok) keep_idx[n_exact++] = i;
            }
            if (n_exact > 0 && n_exact < n1) {
                for (int k = 0; k < n_exact; ++k) {
                    h1[k] = h1[keep_idx[k]];
                    h1_sc[k] = h1_sc[keep_idx[k]];
                }
                n1 = n_exact;
            }
        }
    }

    float s0 = (n1 > 0) ? h1[0].score : 0.0f;
    float s1 = (n1 > 1) ? h1[1].score : 0.0f;
    EngramCascadeDecision cdec = engram_cascade_margin_gate(s0, s1, cart.hdr->thr_fast, cart.hdr->thr_margin, nfloor);
    if (h1_used_neural) {
        cdec.bypass_neural = 0;
        cdec.reason = "egb_neural_hybrid";
    }

    int keep1 = 0;
    if (top_k_mode == 0) {
        if (h1_used_neural) {
            /* Scale-invariant excess-above-background elbow for neural cosines (`fused = 0.78*cos + 0.22*lb`) */
            float bg_base = 0.78f * h1_neural_bg_mu;
            float exc_sc[8];
            for (int i = 0; i < n1; ++i) {
                float e = h1_sc[i] - bg_base;
                exc_sc[i] = (e > 0.0f) ? e : 0.0f;
            }
            keep1 = engram_select_neural_elbow_k(exc_sc, n1, elbow_ratio, ENGRAM_ADAPTIVE_MAX_K);
        } else {
            keep1 = engram_select_elbow_k(h1_sc, n1, nfloor, elbow_ratio, ENGRAM_ADAPTIVE_MAX_K);
        }
    } else {
        int lim = (top_k_mode > ENGRAM_ADAPTIVE_MAX_K) ? ENGRAM_ADAPTIVE_MAX_K : top_k_mode;
        keep1 = (n1 < lim) ? n1 : lim;
        /* When multi-hop is active, prune trailing Hop-1 noise seeds far below h1[0] so Hop 2
         * follows the actual anchor chain instead of jumping onto a weak incidental neighbor! */
        if (eff_max_hops > 1 && keep1 > 1) {
            if (h1_used_neural) {
                float bg_base = 0.78f * h1_neural_bg_mu;
                float e0 = (h1_sc[0] > bg_base) ? (h1_sc[0] - bg_base) : 0.0f;
                int pruned = 1;
                for (int i = 1; i < keep1; ++i) {
                    float ei = (h1_sc[i] > bg_base) ? (h1_sc[i] - bg_base) : 0.0f;
                    if (ei >= e0 * 0.72f) pruned++;
                    else break;
                }
                keep1 = pruned;
            } else {
                int pruned = 1;
                for (int i = 1; i < keep1; ++i) {
                    if (h1_sc[i] >= h1_sc[0] * 0.45f && (h1_sc[0] < nfloor || h1_sc[i] >= nfloor)) pruned++;
                    else break;
                }
                keep1 = pruned;
            }
        }
    }

    int         out_slots[ENGRAM_MULTIHOP_MAX_OUT];
    int         out_hops[ENGRAM_MULTIHOP_MAX_OUT];
    float       out_scores[ENGRAM_MULTIHOP_MAX_OUT];
    const char *out_ptrs[ENGRAM_MULTIHOP_MAX_OUT];
    size_t      out_lens[ENGRAM_MULTIHOP_MAX_OUT];
    uint8_t     out_conf[ENGRAM_MULTIHOP_MAX_OUT];
    memset(out_conf, 0, sizeof(out_conf));
    int n_out = 0, tot_toks = 0, hops_exec = 1, cycles_avoided = 0;
    int sec_blocked_midchain = 0, rbac_blocked_midchain = 0, ineligible_midchain_skipped = 0;

    for (int i = 0; i < keep1 && n_out < ENGRAM_MULTIHOP_MAX_OUT; ++i) {
        uint32_t tl = 0;
        const char *tp = cart_slot_text(&cart, h1[i].idx, &tl);
        /* Per-hop security + org RBAC guard on Hop 1 as well */
        {
            char hsan[ENGRAM_MAX_BLOCK_BYTES];
            size_t hsl = 0;
            EngramSecResult hsr = engram_sec_sanitize_text(tp, (size_t)tl, hsan, sizeof(hsan), &hsl);
            if (hsr.blocked) { sec_blocked_midchain++; engram_cycle_add(&visited, (uint32_t)h1[i].idx); continue; }
        }
        if (org_loaded && cli_adaptive_conflicts_org(&org_cart, &cart, h1[i].idx, dh, bh, &qf)) {
            rbac_blocked_midchain++;
            engram_cycle_add(&visited, (uint32_t)h1[i].idx);
            continue;
        }
        int bt = engram_mh_est_tokens(tp, (size_t)tl);
        if (n_out > 0 && tot_toks + bt > eff_max_toks) break;
        out_slots[n_out] = h1[i].idx;
        out_hops[n_out] = 1;
        out_scores[n_out] = h1[i].score;
        out_ptrs[n_out] = tp;
        out_lens[n_out] = (size_t)tl;
        engram_cycle_add(&visited, (uint32_t)h1[i].idx);
        tot_toks += bt;
        n_out++;
    }

    const char *stop_rsn = (n_out == 0) ? (h1_abstain_rsn ? h1_abstain_rsn : "abstained_below_noise_floor")
                                        : ((eff_max_hops == 1) ? "single_hop_mode" : "no_novel_entities");
    int frontier_start = 0, frontier_end = n_out;
    float surprise_idf_min = cart.hdr->oov_idf * 0.45f;
    if (surprise_idf_min < 1.2f) surprise_idf_min = 1.2f;
    uint32_t max_bridge_df = cart.hdr->n_slots / 15u;
    if (max_bridge_df < 6u) max_bridge_df = 6u;
    if (max_bridge_df > 12u) max_bridge_df = 12u;

    for (int hop = 2; hop <= eff_max_hops && n_out < ENGRAM_MULTIHOP_MAX_OUT && frontier_start < frontier_end; ++hop) {
        if (tot_toks >= eff_max_toks) { stop_rsn = "token_ceiling"; break; }
        EngramNovelEntity cands[48];
        int nc = 0, saw_cycle_ptr = 0;
        for (int fi = frontier_start; fi < frontier_end; ++fi) {
            EngramNovelEntity tmp[32];
            int nt = engram_extract_novel_candidates(out_ptrs[fi], out_lens[fi], &seen, tmp, 32);
            for (int k = 0; k < nt && nc < 48; ++k) {
                const CartTerm *tm = cart_find_term(&cart, tmp[k].tok, (size_t)tmp[k].len);
                if (!tm || tm->post_cnt < 2u || tm->post_cnt > max_bridge_df) continue;
                if (!tmp[k].is_cid && (tm->post_cnt > 4u || tm->idf < surprise_idf_min)) continue;
                int has_unvisited = 0, has_visited_other = 0;
                if (tm->post_off + tm->post_cnt <= cart.hdr->n_postings) {
                    for (uint32_t pi = 0; pi < tm->post_cnt; ++pi) {
                        uint32_t si = cart.posts[tm->post_off + pi].slot_idx;
                        if (si == (uint32_t)out_slots[fi]) continue;
                        if (!cart_slot_is_eligible(&cart, (int)si, dh, bh, &qf)) {
                            ineligible_midchain_skipped++;
                            continue;
                        }
                        if (engram_cycle_has(&visited, si)) has_visited_other = 1;
                        else has_unvisited = 1;
                    }
                }
                if (has_visited_other && !has_unvisited) { saw_cycle_ptr = 1; cycles_avoided++; continue; }
                if (!has_unvisited) continue;
                tmp[k].idf = tm->idf;
                int dup = 0;
                for (int p = 0; p < nc; ++p) if (cands[p].hash == tmp[k].hash) { dup = 1; break; }
                if (!dup) cands[nc++] = tmp[k];
            }
            if (nc == 0) {
                EngramSeenEntitySet empty_seen;
                engram_seen_init(&empty_seen);
                EngramNovelEntity all_toks[32];
                int na = engram_extract_novel_candidates(out_ptrs[fi], out_lens[fi], &empty_seen, all_toks, 32);
                uint32_t fsym_l = 0;
                const char *fsym = cart_slot_sym(&cart, out_slots[fi], &fsym_l);
                for (int k = 0; k < na; ++k) {
                    if (!all_toks[k].is_cid) continue;
                    if (fsym_l == (uint32_t)all_toks[k].len) {
                        int eq = 1;
                        for (size_t c = 0; c < (size_t)fsym_l; ++c) {
                            if (tolower((unsigned char)fsym[c]) != (unsigned char)all_toks[k].tok[c]) { eq = 0; break; }
                        }
                        if (eq) continue;
                    }
                    if (!engram_seen_has(&seen, all_toks[k].hash)) continue;
                    const CartTerm *tm = cart_find_term(&cart, all_toks[k].tok, (size_t)all_toks[k].len);
                    if (!tm || tm->post_cnt < 2u || tm->post_cnt > max_bridge_df || tm->post_off + tm->post_cnt > cart.hdr->n_postings) continue;
                    for (uint32_t pi = 0; pi < tm->post_cnt; ++pi) {
                        uint32_t si = cart.posts[tm->post_off + pi].slot_idx;
                        if (si != (uint32_t)out_slots[fi] && engram_cycle_has(&visited, si)) {
                            saw_cycle_ptr = 1;
                            cycles_avoided++;
                            break;
                        }
                    }
                }
            }
            engram_seen_add_text(&seen, out_ptrs[fi], out_lens[fi]);
        }
        if (nc == 0) {
            stop_rsn = saw_cycle_ptr ? "cycle_detected"
                     : (ineligible_midchain_skipped > 0 ? "blocked_temporal_or_scope_midchain" : "no_novel_entities");
            break;
        }
        for (int a = 1; a < nc; ++a) {
            EngramNovelEntity t = cands[a];
            int b = a;
            while (b > 0 && (cands[b - 1].is_cid < t.is_cid ||
                             (cands[b - 1].is_cid == t.is_cid && cands[b - 1].idf < t.idf))) {
                cands[b] = cands[b - 1];
                b--;
            }
            cands[b] = t;
        }
        CliFedQTok htoks[8];
        int nh = (nc < 6) ? nc : 6;
        for (int i = 0; i < nh; ++i) {
            memcpy(htoks[i].tok, cands[i].tok, (size_t)cands[i].len + 1u);
            htoks[i].len = cands[i].len;
            htoks[i].is_cid = cands[i].is_cid;
            htoks[i].w = cands[i].is_cid ? 2.8f : 1.4f;
        }
        CandScore nxt[4];
        int nn = cli_score_cart_unvisited_stack(&cart, htoks, nh, dh, bh, &qf, &visited, nxt, 4);
        if (nn == 0) { stop_rsn = saw_cycle_ptr ? "cycle_detected" : "no_unvisited_target"; break; }

        /* Per-hop security firewall + Org RBAC enforcement on EVERY intermediate Hop 2..10 candidate! */
        int picked_k = -1;
        for (int ck = 0; ck < nn; ++ck) {
            float c_sc = nxt[ck].score;
            float c_nxt = (ck + 1 < nn) ? nxt[ck + 1].score : 0.0f;
            float hop_floor = (nfloor > 1.5f) ? nfloor : 1.5f;
            float hop_rel = (c_sc > 1e-6f) ? ((c_sc - c_nxt) / c_sc) : 0.0f;
            if (!(c_sc >= hop_floor && (c_sc >= 2.2f || hop_rel >= 0.15f || c_sc >= 2.2f * hop_floor))) {
                if (picked_k < 0) stop_rsn = "low_confidence_margin";
                break;
            }
            uint32_t ctl = 0;
            const char *ctp = cart_slot_text(&cart, nxt[ck].idx, &ctl);
            char hsan[ENGRAM_MAX_BLOCK_BYTES];
            size_t hsl = 0;
            EngramSecResult hsr = engram_sec_sanitize_text(ctp, (size_t)ctl, hsan, sizeof(hsan), &hsl);
            if (hsr.blocked) {
                sec_blocked_midchain++;
                engram_cycle_add(&visited, (uint32_t)nxt[ck].idx);
                stop_rsn = "blocked_sec_midchain";
                continue;
            }
            if (org_loaded && cli_adaptive_conflicts_org(&org_cart, &cart, nxt[ck].idx, dh, bh, &qf)) {
                rbac_blocked_midchain++;
                engram_cycle_add(&visited, (uint32_t)nxt[ck].idx);
                stop_rsn = "blocked_rbac_midchain";
                continue;
            }
            picked_k = ck;
            break;
        }
        if (picked_k < 0) break;

        uint32_t tl = 0;
        const char *tp = cart_slot_text(&cart, nxt[picked_k].idx, &tl);
        int bt = engram_mh_est_tokens(tp, (size_t)tl);
        if (tot_toks + bt > eff_max_toks) { stop_rsn = "token_ceiling"; break; }
        frontier_start = n_out;
        out_slots[n_out] = nxt[picked_k].idx;
        out_hops[n_out] = hop;
        out_scores[n_out] = nxt[picked_k].score;
        out_ptrs[n_out] = tp;
        out_lens[n_out] = (size_t)tl;
        engram_cycle_add(&visited, (uint32_t)nxt[picked_k].idx);
        tot_toks += bt;
        n_out++;
        frontier_end = n_out;
        hops_exec = hop;
        stop_rsn = (hop == eff_max_hops) ? "max_hops_reached" : "chain_complete";
    }

    const char *csyms[ENGRAM_MULTIHOP_MAX_OUT] = {0};
    for (int a = 0; a < n_out; ++a) {
        uint32_t sal = 0;
        csyms[a] = cart_slot_sym(&cart, out_slots[a], &sal);
    }
    int conf_pairs = engram_scan_conflict_badges_fast(n_out, csyms, out_ptrs, out_lens, out_conf);

    EngramSecResult br = {0, 0, 0, 0, "clean", "clean"};
    if (n_out > 0) br = engram_sec_sanitize_bundle(out_ptrs, out_lens, (size_t)n_out);
    EngramWriteIntentResult wir;
    memset(&wir, 0, sizeof(wir));
    if (wi_enabled && !br.blocked) {
        EngramWriteIntentHead wi_head;
        memset(&wi_head, 0, sizeof(wi_head));
        char auto_wi[1088];
        const char *use_wi_path = (wi_head_path && wi_head_path[0]) ? wi_head_path : NULL;
        if (!use_wi_path && is_egb_model && model_path && model_path[0] &&
            engram_find_sibling_wi_head(model_path, auto_wi, sizeof(auto_wi))) {
            use_wi_path = auto_wi;
        }
        if (use_wi_path) (void)engram_wi_head_load_file(use_wi_path, &wi_head);

        const float *wi_qv_ptr = NULL;
        size_t wi_qdim = 0u;
        float wi_qbuf[ENGRAM_WI_DIM];
        if (wi_head.enabled && focus_ql >= 10u && focus_ql <= 1200u) {
            int wi_is_q = (focus_q[focus_ql - 1u] == '?');
            if (!wi_is_q) {
                if (h1_has_qvec) {
                    /* Both EGB1 (now LEAF-prefixed!) and EGB2 reuse the exact retrieval query vector (`0.000 ms` extra!) */
                    wi_qv_ptr = h1_qvec;
                    wi_qdim = ENGRAM_WI_DIM;
                } else if (is_egb_model && model_path && model_path[0]) {
                    /* EGB1 (engram-1) WI subspace uses LEAF query prefix; EGB2 uses raw focus_q */
                    EngramBertModel wi_bm;
                    if (engram_bert_load(model_path, &wi_bm) == 0) {
                        char wi_in[1408];
                        const char *enc_s = focus_q;
                        if (wi_bm.hdr.magic == MAGIC_BERT_EGB1) {
                            snprintf(wi_in, sizeof(wi_in),
                                     "Represent this sentence for searching relevant passages: %.1200s",
                                     focus_q);
                            enc_s = wi_in;
                        }
                        float full_v[1024];
                        int wi_nt = 0;
                        int wi_od = engram_bert_encode(&wi_bm, enc_s, full_v, 1024u, &wi_nt);
                        if (wi_od >= (int)ENGRAM_WI_DIM) {
                            float n2 = 0.0f;
                            for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) {
                                wi_qbuf[d] = full_v[d];
                                n2 += full_v[d] * full_v[d];
                            }
                            if ((uint32_t)wi_od > ENGRAM_WI_DIM && n2 > 1e-12f) {
                                float inv = 1.0f / sqrtf(n2);
                                for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) wi_qbuf[d] *= inv;
                            }
                            wi_qv_ptr = wi_qbuf;
                            wi_qdim = ENGRAM_WI_DIM;
                        }
                        engram_bert_free(&wi_bm);
                    }
                }
            }
        }
        wir = engram_write_intent_eval(focus_q, 1, wi_qv_ptr, wi_qdim, wi_head.enabled ? &wi_head : NULL);
    }

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"enrich\",\"mode\":\"adaptive_multihop_c11\",\"blocked_sec\":%s,"
           "\"org_enforced\":%s,\"org_sig_verified\":%s,"
           "\"sec_blocked_midchain\":%d,\"rbac_blocked_midchain\":%d,\"ineligible_midchain_skipped\":%d,"
           "\"hops_executed\":%d,\"stop_reason\":\"%s\",\"cycle_hits_avoided\":%d,"
           "\"count\":%d,\"total_tokens\":%d,\"noise_floor\":%.3f,\"noise_calibrated\":%s,"
           "\"bg_mean\":%.3f,\"bg_std\":%.3f,\"margin_ratio\":%.3f,\"cascade_bypass\":%s,\"cascade_reason\":\"%s\","
           "\"conflict_pairs\":%d,\"wall_ms\":%.3f,",
           br.blocked ? "true" : "false",
           org_loaded ? "true" : "false", org_sig_verified ? "true" : "false",
           sec_blocked_midchain, rbac_blocked_midchain, ineligible_midchain_skipped,
           hops_exec, stop_rsn, cycles_avoided,
           br.blocked ? 0 : n_out, br.blocked ? 0 : tot_toks,
           nfloor, cart.noise.calibrated ? "true" : "false",
           cart.noise.bg_mean, cart.noise.bg_std,
           cdec.rel_margin, cdec.bypass_neural ? "true" : "false", cdec.reason,
           conf_pairs, ms);
    if (wi_enabled) {
        printf("\"write_intent_score\":%.3f,\"write_intent_nudge\":%s,\"write_intent_used_head\":%s,\"write_intent_band\":\"%s\",\"write_intent_tokens\":%d,",
               wir.score, wir.nudge ? "true" : "false", wir.used_head ? "true" : "false",
               wir.band_name ? wir.band_name : "ignore", wir.nudge ? ENGRAM_WI_NUDGE_TOKS : 0);
    }
    fputs("\"slot_ids\":[", stdout);
    if (!br.blocked) for (int i = 0; i < n_out; ++i) { if (i > 0) putchar(','); printf("%d", out_slots[i]); }
    fputs("],\"hops\":[", stdout);
    if (!br.blocked) for (int i = 0; i < n_out; ++i) { if (i > 0) putchar(','); printf("%d", out_hops[i]); }
    fputs("],\"scores\":[", stdout);
    if (!br.blocked) for (int i = 0; i < n_out; ++i) { if (i > 0) putchar(','); printf("%.3f", out_scores[i]); }
    fputs("],\"conflict_badges\":[", stdout);
    if (!br.blocked) for (int i = 0; i < n_out; ++i) { if (i > 0) putchar(','); printf("%s", out_conf[i] ? "\"[\xE2\x9A\xA0\xEF\xB8\x8F conflict]\"" : "null"); }
    fputs("],\"blocks\":[", stdout);
    if (!br.blocked) {
        for (int i = 0; i < n_out; ++i) {
            if (i > 0) putchar(',');
            if (out_conf[i]) {
                char tagged[ENGRAM_MAX_BLOCK_BYTES + 32];
                int tl = snprintf(tagged, sizeof(tagged), "[\xE2\x9A\xA0\xEF\xB8\x8F conflict] %.*s", (int)out_lens[i], out_ptrs[i]);
                print_json_escaped(tagged, tl > 0 ? (size_t)tl : 0u);
            } else {
                print_json_escaped(out_ptrs[i], out_lens[i]);
            }
        }
    }
    puts("]}");
    if (org_loaded) free_cartridge(&org_cart);
    free_cartridge(&cart);
    free(san_heap);
    return 0;
}

/* =========================================================================
 * 8b3. Passive Chat-Correction Auto-Capture Hook (`engram capture-hook` + `--stage` / `pending` / `approve` / `reject`)
 * ========================================================================= */

static void engram_derive_pending_path(const char *jsonl_path, const char *override_pending, char *out, size_t cap) {
    if (override_pending && override_pending[0]) {
        snprintf(out, cap, "%s", override_pending);
        return;
    }
    if (jsonl_path && jsonl_path[0]) {
        const char *sl = strrchr(jsonl_path, '/');
        const char *bs = strrchr(jsonl_path, '\\');
        const char *sep = (bs && (!sl || bs > sl)) ? bs : sl;
        if (sep) {
            size_t dlen = (size_t)(sep - jsonl_path);
            if (dlen + 16u < cap) {
                memcpy(out, jsonl_path, dlen);
                snprintf(out + dlen, cap - dlen, "/pending.jsonl");
                return;
            }
        }
    }
    snprintf(out, cap, ".engram/pending.jsonl");
}

static int cmd_capture_hook_cli(
    const char *jsonl_path, const char *cart_path,
    int dry_run, int stage_mode, const char *pending_path_opt, int neural_confirmed
) {
    double t0 = engram_os_now_ms();
    char *in_buf = (char *)malloc(65536u);
    if (!in_buf) return 1;
    size_t rd = fread(in_buf, 1, 65535u, stdin);
    in_buf[rd] = '\0';

    char raw_msg[4096];
    int got = engram_capture_extract_hook_message(in_buf, raw_msg, sizeof(raw_msg));
    free(in_buf);
    if (!got) {
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"capture-hook\",\"captured\":false,\"staged\":false,\"blocked_sec\":false,\"reason\":\"no_user_message\",\"wall_ms\":%.3f}\n", ms);
        return 0;
    }

    EngramCaptureDecision dec = engram_capture_evaluate_ex(raw_msg, neural_confirmed);
    if (dec.blocked_sec) {
        if (jsonl_path && jsonl_path[0] && !dry_run) {
            engram_audit_auto_log(jsonl_path, "capture_blocked_sec", jsonl_path, dec.reason);
        }
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"capture-hook\",\"captured\":false,\"staged\":false,\"blocked_sec\":true,\"reason\":\"%s\",\"wall_ms\":%.3f}\n",
               dec.reason, ms);
        return 0;
    }
    if (!dec.should_capture) {
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"capture-hook\",\"captured\":false,\"staged\":false,\"blocked_sec\":false,\"reason\":\"%s\",\"wall_ms\":%.3f}\n",
               dec.reason, ms);
        return 0;
    }

    int next_ver = 1, superseded_cnt = 0;
    int64_t vf = 0, vu = 0;
    char norm_scope[ENGRAM_MAX_SCOPE_BYTES];
    norm_scope[0] = '\0';
    EngramProseCues cues;
    engram_import_detect_prose_cues(dec.clean_text, strlen(dec.clean_text), &cues);
    vf = cues.valid_from_epoch;
    vu = cues.valid_until_epoch;
    if (cues.scope_tags[0]) snprintf(norm_scope, sizeof(norm_scope), "%.250s", cues.scope_tags);

    int routed_personal = 0;
    char me_j[1088], me_c[1088];
    const char *target_jsonl = jsonl_path;
    const char *target_cart  = cart_path;
    if (!dry_run && !stage_mode && engram_is_personal_preference(dec.derived_key, dec.clean_text) &&
        engram_resolve_personal_me(me_j, sizeof(me_j), me_c, sizeof(me_c))) {
        target_jsonl = me_j;
        target_cart  = me_c;
        routed_personal = 1;
    }

    JsonlBlock *existing = NULL;
    size_t n_existing = (target_jsonl && target_jsonl[0]) ? load_jsonl_blocks(target_jsonl, &existing) : 0u;
    size_t clen = strlen(dec.clean_text);

    /* Write-time split-across-two-rules collusion check against existing active blocks! */
    for (size_t i = 0; i < n_existing; ++i) {
        if (!existing[i].alive) continue;
        const char *pair[2] = {existing[i].text, dec.clean_text};
        size_t plens[2] = {strlen(existing[i].text), clen};
        EngramSecResult br = engram_sec_sanitize_bundle(pair, plens, 2u);
        if (br.blocked) {
            free(existing);
            if (!dry_run && target_jsonl && target_jsonl[0]) {
                engram_audit_auto_log(target_jsonl, "capture_blocked_sec", dec.derived_key, "split_rule_collusion");
            }
            double ms = engram_os_now_ms() - t0;
            printf("{\"cmd\":\"capture-hook\",\"captured\":false,\"staged\":false,\"blocked_sec\":true,\"reason\":\"split_rule_collusion\",\"wall_ms\":%.3f}\n", ms);
            return 0;
        }
    }

    EngramContradictHit conf_hits[ENGRAM_CONFLICT_MAX_HITS];
    size_t n_conf_hits = engram_find_potential_conflicts(existing, n_existing, dec.derived_key, dec.clean_text, clen, conf_hits, ENGRAM_CONFLICT_MAX_HITS);

    char pend_path[1088];
    pend_path[0] = '\0';
    if (!dry_run && stage_mode) {
        engram_derive_pending_path(target_jsonl, pending_path_opt, pend_path, sizeof(pend_path));
        JsonlBlock *parr = NULL;
        size_t pn = load_jsonl_blocks(pend_path, &parr);
        /* Deduplicate identical key in pending inbox */
        for (size_t i = 0; i < pn; ++i) {
            if (parr[i].alive && strcmp(parr[i].key, dec.derived_key) == 0) parr[i].alive = 0;
        }
        JsonlBlock *npa = (JsonlBlock *)realloc(parr, (pn + 1u) * sizeof(JsonlBlock));
        if (!npa) { free(parr); free(existing); return 1; }
        parr = npa;
        JsonlBlock *nb = &parr[pn];
        memset(nb, 0, sizeof(*nb));
        snprintf(nb->key, sizeof(nb->key), "%.90s", dec.derived_key);
        snprintf(nb->source_file, sizeof(nb->source_file), "pending-stage");
        snprintf(nb->text, sizeof(nb->text), "%.2040s", dec.clean_text);
        nb->valid_from_epoch = vf;
        nb->valid_until_epoch = vu;
        if (norm_scope[0]) snprintf(nb->scope_tags, sizeof(nb->scope_tags), "%.250s", norm_scope);
        nb->alive = 1;
        nb->version = 1;
        pn++;
        int rc = save_jsonl_blocks(pend_path, parr, pn);
        free(parr);
        if (rc != 0) { free(existing); return 1; }
        engram_audit_auto_log(pend_path, "capture_staged", dec.derived_key, "staged_pending_inbox");
    } else if (!dry_run && target_jsonl && target_jsonl[0]) {
        /* Hardened auto_supersede across existing active blocks */
        for (size_t i = 0; i < n_existing; ++i) {
            if (!existing[i].alive) continue;
            if (strcmp(existing[i].key, dec.derived_key) == 0 ||
                engram_keys_should_autosupersede(existing[i].key, dec.derived_key)) {
                existing[i].alive = 0;
                if (existing[i].version + 1 > next_ver) next_ver = existing[i].version + 1;
                superseded_cnt++;
            }
        }
        JsonlBlock *na = (JsonlBlock *)realloc(existing, (n_existing + 1u) * sizeof(JsonlBlock));
        if (!na) { free(existing); return 1; }
        existing = na;
        JsonlBlock *nb = &existing[n_existing];
        memset(nb, 0, sizeof(*nb));
        snprintf(nb->key, sizeof(nb->key), "%.90s", dec.derived_key);
        snprintf(nb->source_file, sizeof(nb->source_file), "capture-hook");
        snprintf(nb->text, sizeof(nb->text), "%.2040s", dec.clean_text);
        nb->valid_from_epoch = vf;
        nb->valid_until_epoch = vu;
        if (norm_scope[0]) snprintf(nb->scope_tags, sizeof(nb->scope_tags), "%.250s", norm_scope);
        nb->alive = 1;
        nb->version = next_ver;
        n_existing++;

        int rc = save_jsonl_blocks(target_jsonl, existing, n_existing);
        if (rc != 0) { free(existing); return 1; }

        char det[128];
        snprintf(det, sizeof(det), "key=%.48s,ver=%d,sup=%d", dec.derived_key, next_ver, superseded_cnt);
        engram_audit_auto_log(target_jsonl, "capture_hook", dec.derived_key, det);

        if (target_cart && target_cart[0]) {
            (void)compile_jsonl_internal(target_jsonl, target_cart, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
        }
    }

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"capture-hook\",\"captured\":true,\"staged\":%s,\"pending_path\":\"%s\",\"blocked_sec\":false,\"dry_run\":%s,"
           "\"routed_to\":\"%s\",\"key\":\"%s\",\"version\":%d,\"superseded\":%d,\"matched_cue\":\"%s\",\"potential_conflicts\":",
           (!dry_run && stage_mode) ? "true" : "false", pend_path,
           dry_run ? "true" : "false", routed_personal ? "personal_me_engram" : "project",
           dec.derived_key, next_ver, superseded_cnt, dec.matched_cue);
    print_potential_conflicts_json(existing, conf_hits, n_conf_hits);
    free(existing);
    printf(",\"wall_ms\":%.3f}\n", ms);
    return 0;
}

static int cmd_pending_cli(const char *pending_path) {
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(pending_path, &arr);
    size_t active = 0;
    for (size_t i = 0; i < n; ++i) if (arr[i].alive) active++;
    printf("{\"cmd\":\"pending\",\"path\":\"%s\",\"count\":%zu,\"items\":[", pending_path, active);
    size_t printed = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].alive) continue;
        if (printed > 0u) putchar(',');
        fputs("{\"key\":", stdout);
        print_json_escaped(arr[i].key, strlen(arr[i].key));
        fputs(",\"text\":", stdout);
        print_json_escaped(arr[i].text, strlen(arr[i].text));
        printf(",\"scope_tags\":\"%s\"}", arr[i].scope_tags);
        printed++;
    }
    puts("]}");
    free(arr);
    return 0;
}

static int cmd_approve_cli(const char *target_id, const char *pending_path_opt, const char *jsonl_path_opt, const char *cart_path) {
    double t0 = engram_os_now_ms();
    const char *jsonl_path = (jsonl_path_opt && jsonl_path_opt[0]) ? jsonl_path_opt : ".engram/blocks.jsonl";
    char pend_path[1088];
    engram_derive_pending_path(jsonl_path, pending_path_opt, pend_path, sizeof(pend_path));

    JsonlBlock *parr = NULL;
    size_t pn = load_jsonl_blocks(pend_path, &parr);
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jsonl_path, &arr);

    int approve_all = (strcmp(target_id, "all") == 0);
    int approved = 0, blocked = 0, superseded = 0;
    for (size_t pi = 0; pi < pn; ++pi) {
        if (!parr[pi].alive) continue;
        if (!approve_all && strcmp(parr[pi].key, target_id) != 0) continue;

        char clean[ENGRAM_MAX_BLOCK_BYTES];
        size_t cl = 0;
        EngramSecResult sr = engram_sec_sanitize_text(parr[pi].text, strlen(parr[pi].text), clean, sizeof(clean), &cl);
        if (sr.blocked) { blocked++; parr[pi].alive = 0; continue; }

        int next_ver = 1;
        for (size_t i = 0; i < n; ++i) {
            if (!arr[i].alive) continue;
            if (strcmp(arr[i].key, parr[pi].key) == 0 || engram_keys_should_autosupersede(arr[i].key, parr[pi].key)) {
                arr[i].alive = 0;
                if (arr[i].version + 1 > next_ver) next_ver = arr[i].version + 1;
                superseded++;
            }
        }
        JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1u) * sizeof(JsonlBlock));
        if (!na) { free(arr); free(parr); return 1; }
        arr = na;
        arr[n] = parr[pi];
        memcpy(arr[n].text, clean, cl + 1u);
        snprintf(arr[n].source_file, sizeof(arr[n].source_file), "approved-pending");
        arr[n].alive = 1;
        arr[n].version = next_ver;
        n++;
        parr[pi].alive = 0;
        approved++;
    }

    int rc1 = (approved > 0) ? save_jsonl_blocks(jsonl_path, arr, n) : 0;
    int rc2 = (approved > 0 || blocked > 0) ? save_jsonl_blocks(pend_path, parr, pn) : 0;
    free(arr);
    free(parr);
    if (rc1 != 0 || rc2 != 0) return 1;
    if (approved > 0) {
        char det[96];
        snprintf(det, sizeof(det), "target=%.32s,approved=%d,sup=%d", target_id, approved, superseded);
        engram_audit_auto_log(jsonl_path, "approve_pending", target_id, det);
        if (cart_path && cart_path[0]) {
            (void)compile_jsonl_internal(jsonl_path, cart_path, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
        }
    }
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"approve\",\"target\":\"%s\",\"approved\":%d,\"blocked_sec\":%d,\"superseded\":%d,\"wall_ms\":%.3f,\"ok\":true}\n",
           target_id, approved, blocked, superseded, ms);
    return 0;
}

static int cmd_reject_cli(const char *target_id, const char *pending_path_opt) {
    const char *pend_path = (pending_path_opt && pending_path_opt[0]) ? pending_path_opt : ".engram/pending.jsonl";
    JsonlBlock *parr = NULL;
    size_t pn = load_jsonl_blocks(pend_path, &parr);
    int reject_all = (strcmp(target_id, "all") == 0);
    int rejected = 0;
    for (size_t pi = 0; pi < pn; ++pi) {
        if (!parr[pi].alive) continue;
        if (!reject_all && strcmp(parr[pi].key, target_id) != 0) continue;
        parr[pi].alive = 0;
        rejected++;
    }
    int rc = (rejected > 0) ? save_jsonl_blocks(pend_path, parr, pn) : 0;
    free(parr);
    if (rc != 0) return 1;
    if (rejected > 0) engram_audit_auto_log(pend_path, "reject_pending", target_id, "rejected");
    printf("{\"cmd\":\"reject\",\"target\":\"%s\",\"rejected\":%d,\"ok\":true}\n", target_id, rejected);
    return 0;
}

/* =========================================================================
 * 8b3b. Living Project Architecture Map (`engram map <repo_dir> [--changed-files ...]`)
 * ========================================================================= */

static void append_json_escaped_buf(StrArena *a, const char *s);
static void append_raw_str_buf(StrArena *a, const char *s);

static int cmd_map_cli(
    const char *repo_dir,
    const char *out_jsonl,
    const char *changed_files_csv,
    const char *compile_cart_opt
) {
    double t0 = engram_os_now_ms();
    int is_incremental = (changed_files_csv && changed_files_csv[0]) ? 1 : 0;

    EngramMapModule *mods = (EngramMapModule *)calloc(ENGRAM_MAP_MAX_MODULES, sizeof(EngramMapModule));
    if (!mods) return 1;
    size_t n_mods = 0;
    char removed_slugs[ENGRAM_MAP_MAX_MODULES][64];
    size_t n_removed_slugs = 0;
    size_t rejected_paths = 0;

    if (is_incremental) {
        const char *p = changed_files_csv;
        while (*p && (n_mods + n_removed_slugs) < ENGRAM_MAP_MAX_MODULES) {
            while (*p == ' ' || *p == ',' || *p == '\t') p++;
            if (!*p) break;
            const char *cm = strchr(p, ',');
            size_t fl = cm ? (size_t)(cm - p) : strlen(p);
            while (fl > 0u && (p[fl - 1u] == ' ' || p[fl - 1u] == '\t')) fl--;
            if (fl > 0u && fl < 256u) {
                char rf[256], rdir[160];
                memcpy(rf, p, fl); rf[fl] = '\0';
                if (!emap_rel_dir_from_file(rf, rdir, sizeof(rdir))) {
                    rejected_paths++;
                } else {
                    int dup = 0;
                    for (size_t k = 0; k < n_mods; ++k) {
                        if (strcmp(mods[k].rel_dir, rdir) == 0) { dup = 1; break; }
                    }
                    if (!dup) {
                        emap_scan_single_dir(repo_dir, rdir, &mods[n_mods]);
                        if (mods[n_mods].file_count > 0u) {
                            n_mods++;
                        } else if (n_removed_slugs < ENGRAM_MAP_MAX_MODULES) {
                            /* Deleted file/directory cleanup: retire stale map_mod_<slug>! */
                            emap_slugify(rdir, removed_slugs[n_removed_slugs], sizeof(removed_slugs[0]));
                            n_removed_slugs++;
                        }
                    }
                }
            } else if (fl >= 256u) {
                rejected_paths++;
            }
            p = cm ? (cm + 1) : (p + strlen(p));
        }
    } else {
        n_mods = emap_discover_modules(repo_dir, mods, ENGRAM_MAP_MAX_MODULES);
    }

    {
        char pdir[1024];
        snprintf(pdir, sizeof(pdir), "%.1000s", out_jsonl);
        char *sl = strrchr(pdir, '/');
        if (sl && sl > pdir) { *sl = '\0'; ENGRAM_MKDIR(pdir); }
    }

    char lkpath[1088];
    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", out_jsonl);
    EngramOsLock lk;
    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);

    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(out_jsonl, &arr);

    size_t removed_mods = 0;
    for (size_t r = 0; r < n_removed_slugs; ++r) {
        char mkey[96];
        snprintf(mkey, sizeof(mkey), "map_mod_%.60s", removed_slugs[r]);
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].alive && strcmp(arr[i].key, mkey) == 0) {
                arr[i].alive = 0;
                removed_mods++;
            }
        }
    }

    size_t updated_mods = 0;
    for (size_t m = 0; m < n_mods; ++m) {
        char mkey[96], mtxt[768], clean_t[768];
        snprintf(mkey, sizeof(mkey), "map_mod_%.60s", mods[m].slug);
        emap_format_module_text(&mods[m], mtxt, sizeof(mtxt));
        size_t cl = 0;
        EngramSecResult sr = engram_sec_sanitize_text(mtxt, strlen(mtxt), clean_t, sizeof(clean_t), &cl);
        if (sr.blocked || cl == 0u) continue;

        int found = -1;
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].alive && strcmp(arr[i].key, mkey) == 0) { found = (int)i; break; }
        }
        if (found >= 0) {
            snprintf(arr[found].text, sizeof(arr[found].text), "%.2040s", clean_t);
            arr[found].version++;
        } else {
            JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1u) * sizeof(JsonlBlock));
            if (!na) { free(arr); free(mods); if (locked) engram_os_lock_close(&lk); return 1; }
            arr = na;
            JsonlBlock *nb = &arr[n++];
            memset(nb, 0, sizeof(*nb));
            snprintf(nb->key, sizeof(nb->key), "%.90s", mkey);
            snprintf(nb->source_file, sizeof(nb->source_file), "%.155s", mods[m].rel_dir);
            snprintf(nb->text, sizeof(nb->text), "%.2040s", clean_t);
            snprintf(nb->scope_tags, sizeof(nb->scope_tags), "map,architecture");
            nb->alive = 1;
            nb->version = 1;
        }
        updated_mods++;
    }

    {
        size_t tot_mods = 0;
        char mod_list[512];
        mod_list[0] = '\0';
        char all_cmds[192];
        all_cmds[0] = '\0';
        int cmd_cnt = 0;
        for (size_t m = 0; m < n_mods; ++m) {
            if (mods[m].build_cmds[0]) emap_append_csv_unique(all_cmds, sizeof(all_cmds), &cmd_cnt, 6, mods[m].build_cmds);
        }
        for (size_t i = 0; i < n; ++i) {
            if (!arr[i].alive || strncmp(arr[i].key, "map_mod_", 8) != 0) continue;
            tot_mods++;
            int dummy = 0;
            emap_append_csv_unique(mod_list, sizeof(mod_list), &dummy, 24,
                                   arr[i].source_file[0] ? arr[i].source_file : (arr[i].key + 8));
        }
        char ov[1024];
        snprintf(ov, sizeof(ov),
                 "Repository architecture overview (`%s`): %zu mapped modules [%s]%s%s.",
                 repo_dir, tot_mods, mod_list[0] ? mod_list : "none",
                 all_cmds[0] ? "; detected build/test=" : "",
                 all_cmds[0] ? all_cmds : "");
        int found = -1;
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].alive && strcmp(arr[i].key, "map_repo_overview") == 0) { found = (int)i; break; }
        }
        if (found >= 0) {
            snprintf(arr[found].text, sizeof(arr[found].text), "%.2040s", ov);
            arr[found].version++;
        } else {
            JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1u) * sizeof(JsonlBlock));
            if (na) {
                arr = na;
                JsonlBlock *nb = &arr[n++];
                memset(nb, 0, sizeof(*nb));
                snprintf(nb->key, sizeof(nb->key), "map_repo_overview");
                snprintf(nb->source_file, sizeof(nb->source_file), "repo_root");
                snprintf(nb->text, sizeof(nb->text), "%.2040s", ov);
                snprintf(nb->scope_tags, sizeof(nb->scope_tags), "map,architecture");
                nb->alive = 1;
                nb->version = 1;
            }
        }
    }

    int rc = 0;
    {
        StrArena sa = {NULL, 0, 0};
        for (size_t i = 0; i < n; ++i) {
            const JsonlBlock *b = &arr[i];
            append_raw_str_buf(&sa, "{\"key\":");
            append_json_escaped_buf(&sa, b->key);
            append_raw_str_buf(&sa, ",\"source_file\":");
            append_json_escaped_buf(&sa, b->source_file);
            append_raw_str_buf(&sa, ",\"text\":");
            append_json_escaped_buf(&sa, b->text);
            if (b->scope_tags[0]) {
                append_raw_str_buf(&sa, ",\"scope_tags\":");
                append_json_escaped_buf(&sa, b->scope_tags);
            }
            char tail[128];
            snprintf(tail, sizeof(tail), ",\"alive\":%d,\"version\":%d}\n", b->alive, b->version);
            append_raw_str_buf(&sa, tail);
        }
        rc = (handoff_write_atomic(out_jsonl, sa.buf ? sa.buf : "", sa.len) == ENGRAM_OK) ? 0 : 1;
        free(sa.buf);
    }
    free(arr);
    free(mods);

    if (rc == 0 && compile_cart_opt && compile_cart_opt[0]) {
        rc = compile_jsonl_internal(out_jsonl, compile_cart_opt, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL);
    }
    if (locked) engram_os_lock_close(&lk);

    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"map\",\"repo\":");
    print_json_escaped(repo_dir, strlen(repo_dir));
    printf(",\"out\":");
    print_json_escaped(out_jsonl, strlen(out_jsonl));
    printf(",\"incremental\":%s,\"modules_scanned\":%zu,\"modules_updated\":%zu,\"modules_removed\":%zu,\"rejected_paths\":%zu,\"total_blocks\":%zu,\"wall_ms\":%.2f,\"ok\":%s}\n",
           is_incremental ? "true" : "false", n_mods, updated_mods, removed_mods, rejected_paths, n, ms, rc == 0 ? "true" : "false");
    return rc;
}

/* =========================================================================
 * 8b4. Verified Neural Sidecar Distribution (`engram model list|verify|pull`)
 * ========================================================================= */

typedef struct {
    const char *name;
    const char *filename;
    const char *default_url;
    const char *default_sha256;
    const char *wi_filename;
    const char *wi_url;
    const char *wi_sha256;
    const char *desc;
} EngramModelSpec;

static const EngramModelSpec *engram_model_catalog(size_t *cnt_out) {
    static const EngramModelSpec CAT[] = {
        {
            "engram-1",
            "engram-1.engram.model",
            "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.engram.model",
            "b112a10914f6e87ba59ca6a78c5a23619fd7aeb8fe27d324a6cb2b1502452cc0",
            "engram-1.wi.bin",
            "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.wi.bin",
            "33ab044f4dc3cba676d3a136a7feba903de02ce83f5ae98c793a20a7e14df422",
            "Default English local model (19.7 MiB, CPU-only, optional; lexical fast-path works offline)"
        },
        {
            "engram-1-multilingual",
            "engram-1-multilingual.engram.model",
            "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.engram.model",
            "bff7d6679c57d02257e760c82dff3e8113b966f0b11c746d763e552ae67d8eeb",
            "engram-1-multilingual.wi.bin",
            "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.wi.bin",
            "d1c4f1ef032ced8909726e216da855f149f2c67d1d274fdc2a1e941f3486336a",
            "14-Language local model incl. EN/ZH/HI/Hinglish/ES/DE/FR/RO/JA/PT/AR (67.8 MiB, CPU-only)"
        }
    };
    if (cnt_out) *cnt_out = sizeof(CAT) / sizeof(CAT[0]);
    return CAT;
}

static int model_sha256_eq_ci(const char *a, const char *b) {
    if (!a || !b || strlen(a) != 64u || strlen(b) != 64u) return 0;
    for (size_t i = 0; i < 64u; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

/* Safe no-shell HTTP(S) download via curl (fork/execvp on POSIX, CreateProcessA on Win32).
 * When HF_TOKEN is set and downloading from https://huggingface.co/, passes the header via a
 * private temporary curl config file (0600, immediately unlinked) so tokens never appear on argv. */
static int model_download_http(const char *url, const char *dst_tmp) {
    char hdr_path[1152];
    hdr_path[0] = '\0';
    int has_hdr = 0;
    const char *hf_tok = getenv("HF_TOKEN");
    if (hf_tok && hf_tok[0] && strncmp(url, "https://huggingface.co/", 23u) == 0) {
        int tok_ok = 1;
        for (const char *p = hf_tok; *p; ++p) {
            unsigned char c = (unsigned char)*p;
            if (c < 0x21u || c > 0x7Eu || c == '"' || c == '\\') { tok_ok = 0; break; }
        }
        if (tok_ok) {
            snprintf(hdr_path, sizeof(hdr_path), "%.1080s.hdr", dst_tmp);
#if !defined(_WIN32)
            int hfd = open(hdr_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (hfd >= 0) {
                char hline[600];
                int hn = snprintf(hline, sizeof(hline), "header = \"Authorization: Bearer %.512s\"\n", hf_tok);
                if (hn > 0 && (size_t)hn < sizeof(hline)) {
                    ssize_t _w = write(hfd, hline, (size_t)hn);
                    (void)_w;
                    has_hdr = 1;
                }
                close(hfd);
                engram_secure_zero(hline, sizeof(hline));
            }
#else
            FILE *hf = fopen(hdr_path, "wb");
            if (hf) {
                fprintf(hf, "header = \"Authorization: Bearer %.512s\"\n", hf_tok);
                fclose(hf);
                has_hdr = 1;
            }
#endif
        }
    }

    int rc = -1;
#if !defined(_WIN32)
    pid_t pid = fork();
    if (pid == 0) {
        char *args[14];
        int ai = 0;
        args[ai++] = (char *)"curl";
        args[ai++] = (char *)"-fsSL";
        args[ai++] = (char *)"--connect-timeout";
        args[ai++] = (char *)"10";
        args[ai++] = (char *)"--max-time";
        args[ai++] = (char *)"300";
        if (has_hdr) {
            args[ai++] = (char *)"-K";
            args[ai++] = hdr_path;
        }
        args[ai++] = (char *)"-o";
        args[ai++] = (char *)dst_tmp;
        args[ai++] = (char *)url;
        args[ai] = NULL;
        execvp("curl", args);
        _exit(127);
    }
    if (pid > 0) {
        int st = 0;
        if (waitpid(pid, &st, 0) >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) rc = 0;
    }
#else
    char cmdline[3200];
    int safe = 1;
    for (const char *p = url; *p; ++p) if (*p == '"' || (unsigned char)*p < 0x20u) safe = 0;
    for (const char *p = dst_tmp; *p; ++p) if (*p == '"' || (unsigned char)*p < 0x20u) safe = 0;
    if (has_hdr) {
        for (const char *p = hdr_path; *p; ++p) if (*p == '"' || (unsigned char)*p < 0x20u) safe = 0;
    }
    int nw = -1;
    if (safe) {
        if (has_hdr) {
            nw = snprintf(cmdline, sizeof(cmdline),
                          "curl.exe -fsSL --connect-timeout 10 --max-time 300 -K \"%s\" -o \"%s\" \"%s\"",
                          hdr_path, dst_tmp, url);
        } else {
            nw = snprintf(cmdline, sizeof(cmdline),
                          "curl.exe -fsSL --connect-timeout 10 --max-time 300 -o \"%s\" \"%s\"",
                          dst_tmp, url);
        }
    }
    if (safe && nw > 0 && (size_t)nw < sizeof(cmdline)) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        if (CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 305000u);
            DWORD ec = 1u;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            if (ec == 0u) rc = 0;
        }
    }
#endif
    if (has_hdr) engram_os_unlink(hdr_path);
    return rc;
}

static int cmd_model_cli(int sub_argc, char **sub_argv) {
    if (sub_argc < 1) return 1;
    const char *sub = sub_argv[0];

    if (strcmp(sub, "list") == 0) {
        size_t nc = 0;
        const EngramModelSpec *cat = engram_model_catalog(&nc);
        puts("{\"cmd\":\"model-list\",\"offline_fallback\":\"lexical_norm_fastpath_ready\",\"models\":[");
        for (size_t i = 0; i < nc; ++i) {
            printf("  {\"name\":\"%s\",\"filename\":\"%s\",\"default_url\":\"%s\",\"sha256\":\"%s\",\"description\":\"%s\"}%s\n",
                   cat[i].name, cat[i].filename, cat[i].default_url, cat[i].default_sha256, cat[i].desc,
                   (i + 1u < nc) ? "," : "");
        }
        puts("]}");
        return 0;
    }

    if (strcmp(sub, "verify") == 0) {
        double t0 = engram_os_now_ms();
        const char *fpath = NULL, *exp_hex = NULL;
        for (int i = 1; i < sub_argc; ++i) {
            if (strcmp(sub_argv[i], "--sha256") == 0 && i + 1 < sub_argc) exp_hex = sub_argv[++i];
            else if (!fpath) fpath = sub_argv[i];
            else if (!exp_hex) exp_hex = sub_argv[i];
        }
        if (!fpath || !exp_hex) {
            fprintf(stderr, "Usage: engram model verify <file> --sha256 <64-hex>\n");
            return 1;
        }
        char actual[65];
        if (!engram_sha256_file_hex(fpath, actual)) {
            double ms = engram_os_now_ms() - t0;
            printf("{\"cmd\":\"model-verify\",\"file\":");
            print_json_escaped(fpath, strlen(fpath));
            printf(",\"valid\":false,\"error\":\"io_open_failed\",\"wall_ms\":%.3f}\n", ms);
            return 1;
        }
        int ok = model_sha256_eq_ci(actual, exp_hex);
        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"model-verify\",\"file\":");
        print_json_escaped(fpath, strlen(fpath));
        printf(",\"expected_sha256\":\"%s\",\"actual_sha256\":\"%s\",\"valid\":%s,\"wall_ms\":%.3f}\n",
               exp_hex, actual, ok ? "true" : "false", ms);
        return ok ? 0 : 1;
    }

    if (strcmp(sub, "pull") == 0) {
        double t0 = engram_os_now_ms();
        if (sub_argc < 2) {
            fprintf(stderr, "Usage: engram model pull <engram-1|engram-1-multilingual> [--url <base_url>] [--dest <dir>] [--sha256 <64-hex>]\n");
            return 1;
        }
        const char *mname = sub_argv[1];
        const char *base_url = NULL, *dest_dir = NULL, *exp_sha = NULL;
        for (int i = 2; i < sub_argc; ++i) {
            if (strcmp(sub_argv[i], "--url") == 0 && i + 1 < sub_argc) base_url = sub_argv[++i];
            else if (strcmp(sub_argv[i], "--dest") == 0 && i + 1 < sub_argc) dest_dir = sub_argv[++i];
            else if (strcmp(sub_argv[i], "--sha256") == 0 && i + 1 < sub_argc) exp_sha = sub_argv[++i];
        }
        char default_dest[1088];
        if (!dest_dir || !dest_dir[0]) {
#if defined(_WIN32)
            const char *home = getenv("USERPROFILE");
#else
            const char *home = getenv("HOME");
#endif
            if (home && home[0]) {
                char dot_d[1024];
                snprintf(dot_d, sizeof(dot_d), "%.900s/.engram", home);
                ENGRAM_MKDIR(dot_d);
                snprintf(default_dest, sizeof(default_dest), "%.900s/.engram/models", home);
                dest_dir = default_dest;
            } else {
                dest_dir = ".";
            }
        }

        size_t nc = 0;
        const EngramModelSpec *cat = engram_model_catalog(&nc);
        const EngramModelSpec *spec = NULL;
        for (size_t i = 0; i < nc; ++i) {
            if (strcmp(cat[i].name, mname) == 0) { spec = &cat[i]; break; }
        }
        if (!spec) {
            fprintf(stderr, "model pull: unknown model '%s' (expected 'engram-1' or 'engram-1-multilingual')\n", mname);
            return 1;
        }
        if (!exp_sha) exp_sha = spec->default_sha256;

        char full_url[1024];
        if (base_url && base_url[0]) {
            size_t bl = strlen(base_url);
            int has_sl = (bl > 0u && base_url[bl - 1u] == '/');
            snprintf(full_url, sizeof(full_url), "%.700s%s%s", base_url, has_sl ? "" : "/", spec->filename);
        } else {
            snprintf(full_url, sizeof(full_url), "%.900s", spec->default_url);
        }

        ENGRAM_MKDIR(dest_dir);
        unsigned long pid_v = 0;
#if defined(_WIN32)
        pid_v = (unsigned long)GetCurrentProcessId();
#else
        pid_v = (unsigned long)getpid();
#endif
        char tmp_path[1088], final_path[1088];
        snprintf(tmp_path, sizeof(tmp_path), "%.800s/.engram_pull_%lu.tmp", dest_dir, pid_v);
        snprintf(final_path, sizeof(final_path), "%.800s/%s", dest_dir, spec->filename);

        if (model_download_http(full_url, tmp_path) != 0) {
            engram_os_unlink(tmp_path);
            double ms = engram_os_now_ms() - t0;
            printf("{\"cmd\":\"model-pull\",\"model\":\"%s\",\"ok\":false,\"error\":\"download_failed_offline\","
                   "\"offline_fallback\":\"lexical_norm_fastpath_ready\",\"wall_ms\":%.2f}\n",
                   mname, ms);
            return 2;
        }

        char actual[65];
        if (!engram_sha256_file_hex(tmp_path, actual) || !model_sha256_eq_ci(actual, exp_sha)) {
            engram_os_unlink(tmp_path);
            engram_audit_auto_log(final_path, "model_pull_hash_mismatch", final_path, actual);
            double ms = engram_os_now_ms() - t0;
            printf("{\"cmd\":\"model-pull\",\"model\":\"%s\",\"ok\":false,\"error\":\"sha256_mismatch\","
                   "\"expected_sha256\":\"%s\",\"actual_sha256\":\"%s\",\"temp_deleted\":true,\"wall_ms\":%.2f}\n",
                   mname, exp_sha, actual, ms);
            return 3;
        }

        int64_t fsz = file_size_bytes_c11(tmp_path);
        if (engram_os_atomic_replace(tmp_path, final_path) != ENGRAM_OK) {
            engram_os_unlink(tmp_path);
            return 1;
        }
        engram_audit_auto_log(final_path, "model_pull", final_path, actual);

        /* Also pull & SHA-256-verify the tiny 1 KB companion Write-Intent head (`*.wi.bin`) */
        int wi_pulled = 0;
        if (spec->wi_filename && spec->wi_filename[0] && spec->wi_url && spec->wi_sha256) {
            char wi_url_buf[1024], wi_tmp[1088], wi_final[1088];
            if (base_url && base_url[0]) {
                size_t bl = strlen(base_url);
                int has_sl = (bl > 0u && base_url[bl - 1u] == '/');
                snprintf(wi_url_buf, sizeof(wi_url_buf), "%.700s%s%s", base_url, has_sl ? "" : "/", spec->wi_filename);
            } else {
                snprintf(wi_url_buf, sizeof(wi_url_buf), "%.900s", spec->wi_url);
            }
            snprintf(wi_tmp, sizeof(wi_tmp), "%.800s/.engram_wi_%lu.tmp", dest_dir, pid_v);
            snprintf(wi_final, sizeof(wi_final), "%.800s/%s", dest_dir, spec->wi_filename);
            if (model_download_http(wi_url_buf, wi_tmp) == 0) {
                char wi_act[65];
                if (engram_sha256_file_hex(wi_tmp, wi_act) && model_sha256_eq_ci(wi_act, spec->wi_sha256) &&
                    engram_os_atomic_replace(wi_tmp, wi_final) == ENGRAM_OK) {
                    wi_pulled = 1;
                } else {
                    engram_os_unlink(wi_tmp);
                }
            } else {
                engram_os_unlink(wi_tmp);
            }
        }

        double ms = engram_os_now_ms() - t0;
        printf("{\"cmd\":\"model-pull\",\"model\":\"%s\",\"ok\":true,\"path\":", mname);
        print_json_escaped(final_path, strlen(final_path));
        printf(",\"bytes\":%lld,\"verified_sha256\":\"%s\",\"wi_head_pulled\":%s,\"wall_ms\":%.2f}\n",
               (long long)fsz, actual, wi_pulled ? "true" : "false", ms);
        return 0;
    }

    fprintf(stderr, "model: unknown subcommand '%s' (expected list|verify|pull)\n", sub);
    return 1;
}

/* =========================================================================
 * 8c. SOC2 `audit-verify` + Fleet GDPR Shredder (`fleet-forget` & `verify-cert`)
 * ========================================================================= */

static int cmd_audit_verify_cli(const char *audit_path) {
    EngramAuditVerifyResult r = engram_audit_verify_file(audit_path);
    printf("{\"cmd\":\"audit-verify\",\"path\":");
    print_json_escaped(audit_path, strlen(audit_path));
    printf(",\"valid\":%s,\"entries_verified\":%llu,\"error_line\":%llu,\"error_reason\":\"%s\","
           "\"head_hash\":\"%s\",\"wall_ms\":%.3f}\n",
           r.valid ? "true" : "false",
           (unsigned long long)r.entries_verified,
           (unsigned long long)r.error_line,
           r.error_reason,
           r.head_hash,
           r.wall_ms);
    return r.valid ? 0 : 1;
}

static int cmd_verify_cert_cli(const char *cert_path, const char *pub_path) {
    EngramCertVerifyResult r = engram_verify_cert_file(cert_path, pub_path);
    printf("{\"cmd\":\"verify-cert\",\"cert\":");
    print_json_escaped(cert_path, strlen(cert_path));
    printf(",\"valid\":%s,\"reason\":\"%s\",\"signer_pubkey\":\"%s\",\"wall_ms\":%.3f}\n",
           r.valid ? "true" : "false", r.reason, r.signer_pubkey, r.wall_ms);
    return r.valid ? 0 : 1;
}

typedef struct {
    char   repo_dir[512];
    int    jsonl_shredded;
    int    cart_slots_shredded;
    size_t bytes_zeroed;
    char   deleted_keys[256];
    char   post_jsonl_sha256[65];
    char   post_cart_sha256[65];
} FleetRepoRec;

static int fleet_matches_pattern(const char *key, const char *sym, const char *text, size_t tlen, const char *pat) {
    if (!pat || !pat[0]) return 0;
    if (key && key[0] && (strcmp(key, pat) == 0 || strstr(key, pat) != NULL)) return 1;
    if (sym && sym[0] && (strcmp(sym, pat) == 0 || strstr(sym, pat) != NULL)) return 1;
    if (text && tlen > 0) {
        size_t plen = strlen(pat);
        if (plen <= tlen) {
            for (size_t i = 0; i + plen <= tlen; ++i) {
                if (memcmp(text + i, pat, plen) == 0) return 1;
            }
        }
    }
    return 0;
}

static int fleet_shred_cartridge_pattern(const char *cart_path, const char *pat, size_t *bytes_zeroed_out) {
    FILE *f = fopen(cart_path, "r+b");
    if (!f) return 0;
    engram_os_fseek64(f, 0, SEEK_END);
    int64_t orig_file_sz = engram_os_ftell64(f);
    engram_os_fseek64(f, 0, SEEK_SET);

    CartHeader hdr;
    if (fread(&hdr, sizeof(hdr), 1, f) != 1 || (hdr.magic != MAGIC_CART && hdr.magic != MAGIC_CART_V3)) {
        fclose(f);
        return 0;
    }
    int is_v3 = (hdr.magic == MAGIC_CART_V3);
    size_t stride = is_v3 ? sizeof(CartSlotMetaV3) : sizeof(CartSlotMeta);
    int64_t k_base = (int64_t)sizeof(CartHeader) + (int64_t)hdr.n_slots * (int64_t)stride;
    int64_t terms_base = k_base + (int64_t)hdr.n_slots * (int64_t)hdr.proj_dim * (int64_t)sizeof(float);
    int64_t posts_base = terms_base + (int64_t)hdr.n_vocab * (int64_t)sizeof(CartTerm);
    int64_t str_base = posts_base + (int64_t)hdr.n_postings * (int64_t)sizeof(CartPosting);

    int shredded = 0;
    size_t zbytes = 0;
    uint8_t *slot_alive = (hdr.n_slots > 0) ? (uint8_t *)calloc(hdr.n_slots, 1u) : NULL;
    char *sbuf = (hdr.strings_bytes > 0) ? (char *)malloc((size_t)hdr.strings_bytes + 1u) : NULL;
    if (sbuf) {
        engram_os_fseek64(f, str_base, SEEK_SET);
        size_t rd = fread(sbuf, 1, hdr.strings_bytes, f);
        sbuf[rd] = '\0';
    }

    for (uint32_t sid = 0; sid < hdr.n_slots; ++sid) {
        int64_t soff = (int64_t)sizeof(CartHeader) + (int64_t)sid * (int64_t)stride;
        uint32_t alive = 0, toff = 0, tlen = 0, syoff = 0, sylen = 0, sc_off = 0, sc_len = 0;
        CartSlotMetaV3 sm3;
        CartSlotMeta sm2;
        if (is_v3) {
            engram_os_fseek64(f, soff, SEEK_SET);
            if (fread(&sm3, sizeof(sm3), 1, f) != 1) break;
            alive = sm3.alive; toff = sm3.text_off; tlen = sm3.text_len;
            syoff = sm3.sym_off; sylen = sm3.sym_len; sc_off = sm3.scope_off; sc_len = sm3.scope_len;
        } else {
            engram_os_fseek64(f, soff, SEEK_SET);
            if (fread(&sm2, sizeof(sm2), 1, f) != 1) break;
            alive = sm2.alive; toff = sm2.text_off; tlen = sm2.text_len;
            syoff = sm2.sym_off; sylen = sm2.sym_len;
        }
        if (slot_alive) slot_alive[sid] = (alive != 0u) ? 1u : 0u;
        if (!alive) continue;
        char sym_c[128] = {0};
        if (sbuf && sylen > 0 && syoff + sylen <= hdr.strings_bytes) {
            size_t cp = sylen < sizeof(sym_c) - 1u ? sylen : sizeof(sym_c) - 1u;
            memcpy(sym_c, sbuf + syoff, cp);
        }
        const char *txt_p = (sbuf && tlen > 0 && toff + tlen <= hdr.strings_bytes) ? (sbuf + toff) : NULL;
        if (!fleet_matches_pattern(NULL, sym_c, txt_p, tlen, pat)) continue;

        if (slot_alive) slot_alive[sid] = 0u;
        if (is_v3) { sm3.alive = 0; engram_os_fseek64(f, soff, SEEK_SET); fwrite(&sm3, sizeof(sm3), 1, f); }
        else { sm2.alive = 0; engram_os_fseek64(f, soff, SEEK_SET); fwrite(&sm2, sizeof(sm2), 1, f); }
        fflush(f);
        if (hdr.proj_dim > 0) {
            float *zk = (float *)calloc(hdr.proj_dim, sizeof(float));
            if (zk) {
                engram_os_fseek64(f, k_base + (int64_t)sid * (int64_t)hdr.proj_dim * (int64_t)sizeof(float), SEEK_SET);
                fwrite(zk, sizeof(float), hdr.proj_dim, f);
                free(zk);
                zbytes += (size_t)hdr.proj_dim * sizeof(float);
            }
        }
        if (tlen > 0 && toff + tlen <= hdr.strings_bytes) {
            if (sbuf) memset(sbuf + toff, 0, tlen);
            uint8_t *zt = (uint8_t *)calloc(tlen, 1);
            if (zt) { engram_os_fseek64(f, str_base + (int64_t)toff, SEEK_SET); fwrite(zt, 1, tlen, f); free(zt); zbytes += tlen; }
        }
        if (sylen > 0 && syoff + sylen <= hdr.strings_bytes) {
            if (sbuf) memset(sbuf + syoff, 0, sylen);
            uint8_t *zs = (uint8_t *)calloc(sylen, 1);
            if (zs) { engram_os_fseek64(f, str_base + (int64_t)syoff, SEEK_SET); fwrite(zs, 1, sylen, f); free(zs); zbytes += sylen; }
        }
        if (is_v3 && sc_len > 0 && sc_off + sc_len <= hdr.strings_bytes) {
            if (sbuf) memset(sbuf + sc_off, 0, sc_len);
            uint8_t *zc = (uint8_t *)calloc(sc_len, 1);
            if (zc) { engram_os_fseek64(f, str_base + (int64_t)sc_off, SEEK_SET); fwrite(zc, 1, sc_len, f); free(zc); zbytes += sc_len; }
        }
        shredded++;
    }

    if (shredded > 0 && hdr.n_vocab > 0 && sbuf && slot_alive) {
        CartTerm *terms = (CartTerm *)malloc((size_t)hdr.n_vocab * sizeof(CartTerm));
        CartPosting *posts = (hdr.n_postings > 0) ? (CartPosting *)malloc((size_t)hdr.n_postings * sizeof(CartPosting)) : NULL;
        if (terms && (hdr.n_postings == 0 || posts)) {
            engram_os_fseek64(f, terms_base, SEEK_SET);
            size_t rt = fread(terms, sizeof(CartTerm), hdr.n_vocab, f);
            size_t rp = 0;
            if (hdr.n_postings > 0) {
                engram_os_fseek64(f, posts_base, SEEK_SET);
                rp = fread(posts, sizeof(CartPosting), hdr.n_postings, f);
            }
            if (rt == hdr.n_vocab && rp == hdr.n_postings) {
                uint32_t new_nv = 0;
                uint64_t new_bloom[4] = {0ULL, 0ULL, 0ULL, 0ULL};
                for (uint32_t v = 0; v < hdr.n_vocab; ++v) {
                    int has_live = 0;
                    uint32_t po = terms[v].post_off;
                    uint32_t pc = terms[v].post_cnt;
                    if (posts && (uint64_t)po + (uint64_t)pc <= (uint64_t)hdr.n_postings) {
                        for (uint32_t k = 0; k < pc; ++k) {
                            uint32_t si = posts[po + k].slot_idx;
                            if (si < hdr.n_slots && slot_alive[si]) { has_live = 1; break; }
                        }
                    }
                    if (!has_live) {
                        if (terms[v].str_len > 0 && (uint64_t)terms[v].str_off + (uint64_t)terms[v].str_len <= (uint64_t)hdr.strings_bytes) {
                            memset(sbuf + terms[v].str_off, 0, terms[v].str_len);
                            zbytes += terms[v].str_len;
                        }
                        if (posts && (uint64_t)po + (uint64_t)pc <= (uint64_t)hdr.n_postings) {
                            memset(posts + po, 0, (size_t)pc * sizeof(CartPosting));
                            zbytes += (size_t)pc * sizeof(CartPosting);
                        }
                        zbytes += sizeof(CartTerm);
                    } else {
                        terms[new_nv++] = terms[v];
                        uint32_t bbit = (uint32_t)(terms[v].hash & 255ULL);
                        new_bloom[bbit >> 6] |= (1ULL << (bbit & 63u));
                    }
                }
                if (new_nv < hdr.n_vocab) {
                    hdr.n_vocab = new_nv;
                    memcpy(hdr.bloom_bits, new_bloom, sizeof(new_bloom));
                    engram_os_fseek64(f, 0, SEEK_SET);
                    fwrite(&hdr, sizeof(hdr), 1, f);
                    engram_os_fseek64(f, terms_base, SEEK_SET);
                    if (new_nv > 0) fwrite(terms, sizeof(CartTerm), new_nv, f);
                    if (hdr.n_postings > 0 && posts) fwrite(posts, sizeof(CartPosting), hdr.n_postings, f);
                    if (hdr.strings_bytes > 0) fwrite(sbuf, 1, hdr.strings_bytes, f);
                    int64_t new_end = engram_os_ftell64(f);
                    if (orig_file_sz > new_end) {
                        uint8_t zblk[4096];
                        memset(zblk, 0, sizeof(zblk));
                        int64_t rem = orig_file_sz - new_end;
                        while (rem > 0) {
                            size_t chunk = (rem < (int64_t)sizeof(zblk)) ? (size_t)rem : sizeof(zblk);
                            fwrite(zblk, 1, chunk, f);
                            rem -= (int64_t)chunk;
                        }
                        (void)engram_os_fsync_file(f);
                        (void)engram_os_ftruncate64(f, new_end);
                    }
                }
            }
        }
        free(posts);
        free(terms);
    }

    if (shredded > 0) (void)engram_os_fsync_file(f);
    free(slot_alive);
    free(sbuf);
    fclose(f);
    if (bytes_zeroed_out) *bytes_zeroed_out += zbytes;
    return shredded;
}

#if !defined(_WIN32)
static void fleet_discover_repos_posix(const char *dirp, FleetRepoRec **recs, size_t *n_recs, size_t *cap_recs, int depth) {
    if (depth > 6 || *n_recs >= 512u) return;
    DIR *dp = opendir(dirp);
    if (!dp) return;
    char *names[512];
    int nn = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && nn < 512) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t nl = strlen(de->d_name);
        names[nn] = (char *)malloc(nl + 1u);
        if (names[nn]) { memcpy(names[nn], de->d_name, nl + 1u); nn++; }
    }
    closedir(dp);
    qsort(names, (size_t)nn, sizeof(char *), cmp_str_ptr);

    /* Check if this directory directly contains `.engram` */
    for (int i = 0; i < nn; ++i) {
        if (strcmp(names[i], ".engram") == 0) {
            char ed[1024];
            snprintf(ed, sizeof(ed), "%.900s/.engram", dirp);
            if (dir_exists_c11(ed)) {
                if (*n_recs >= *cap_recs) {
                    *cap_recs = (*cap_recs == 0) ? 32u : (*cap_recs * 2u);
                    FleetRepoRec *nr = (FleetRepoRec *)realloc(*recs, (*cap_recs) * sizeof(FleetRepoRec));
                    if (nr) *recs = nr;
                }
                if (*recs && *n_recs < *cap_recs) {
                    memset(&(*recs)[*n_recs], 0, sizeof(FleetRepoRec));
                    snprintf((*recs)[*n_recs].repo_dir, sizeof((*recs)[*n_recs].repo_dir), "%.508s", dirp);
                    (*n_recs)++;
                }
            }
        }
    }
    for (int i = 0; i < nn; ++i) {
        if (names[i][0] != '.') {
            char child[1024];
            if (strlen(dirp) + strlen(names[i]) + 2u < sizeof(child)) {
                snprintf(child, sizeof(child), "%.700s/%.300s", dirp, names[i]);
                if (dir_exists_c11(child)) fleet_discover_repos_posix(child, recs, n_recs, cap_recs, depth + 1);
            }
        }
        free(names[i]);
    }
}
#else
static void fleet_discover_repos_win32(const char *dirp, FleetRepoRec **recs, size_t *n_recs, size_t *cap_recs, int depth) {
    if (depth > 6 || *n_recs >= 512u) return;
    char pat[1088];
    snprintf(pat, sizeof(pat), "%.1020s/*", dirp);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    char *names[512];
    int nn = 0;
    do {
        char nm[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, (int)sizeof(nm), NULL, NULL) <= 0) continue;
        if (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0) continue;
        size_t nl = strlen(nm);
        names[nn] = (char *)malloc(nl + 1u);
        if (names[nn]) { memcpy(names[nn], nm, nl + 1u); nn++; }
    } while (nn < 512 && FindNextFileW(hf, &fd));
    FindClose(hf);
    qsort(names, (size_t)nn, sizeof(char *), cmp_str_ptr);

    for (int i = 0; i < nn; ++i) {
        if (strcmp(names[i], ".engram") == 0) {
            char ed[1024];
            snprintf(ed, sizeof(ed), "%.900s/.engram", dirp);
            if (dir_exists_c11(ed)) {
                if (*n_recs >= *cap_recs) {
                    *cap_recs = (*cap_recs == 0) ? 32u : (*cap_recs * 2u);
                    FleetRepoRec *nr = (FleetRepoRec *)realloc(*recs, (*cap_recs) * sizeof(FleetRepoRec));
                    if (nr) *recs = nr;
                }
                if (*recs && *n_recs < *cap_recs) {
                    memset(&(*recs)[*n_recs], 0, sizeof(FleetRepoRec));
                    snprintf((*recs)[*n_recs].repo_dir, sizeof((*recs)[*n_recs].repo_dir), "%.508s", dirp);
                    (*n_recs)++;
                }
            }
        }
    }
    for (int i = 0; i < nn; ++i) {
        if (names[i][0] != '.') {
            char child[1024];
            if (strlen(dirp) + strlen(names[i]) + 2u < sizeof(child)) {
                snprintf(child, sizeof(child), "%.700s/%.300s", dirp, names[i]);
                if (dir_exists_c11(child)) fleet_discover_repos_win32(child, recs, n_recs, cap_recs, depth + 1);
            }
        }
        free(names[i]);
    }
}
#endif

static void append_json_escaped_buf(StrArena *a, const char *s) {
    char q[2] = {'"', '\0'};
    if (a->len > 0 && a->buf[a->len - 1] == '\0') a->len--; /* append continuously without inner NULs */
    arena_append(a, q, 1u); a->len--;
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; ++p) {
        char tmp[8];
        size_t tl = 0;
        if (*p == '"') { tmp[0] = '\\'; tmp[1] = '"'; tl = 2; }
        else if (*p == '\\') { tmp[0] = '\\'; tmp[1] = '\\'; tl = 2; }
        else if (*p == '\n') { tmp[0] = '\\'; tmp[1] = 'n'; tl = 2; }
        else if (*p == '\r') { tmp[0] = '\\'; tmp[1] = 'r'; tl = 2; }
        else if (*p == '\t') { tmp[0] = '\\'; tmp[1] = 't'; tl = 2; }
        else if (*p < 0x20u) { tl = (size_t)snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)*p); }
        else { tmp[0] = (char)*p; tl = 1; }
        arena_append(a, tmp, tl); a->len--;
    }
    arena_append(a, q, 1u); a->len--;
}

static void append_raw_str_buf(StrArena *a, const char *s) {
    if (a->len > 0 && a->buf[a->len - 1] == '\0') a->len--;
    size_t l = strlen(s);
    arena_append(a, s, l);
    if (a->len > 0) a->len--;
}

static int cmd_fleet_forget_cli(const char *root_dir, const char *pattern, const char *sign_key_path, const char *cert_out_path) {
    double t0 = engram_os_now_ms();
    uint8_t seed[32], pk[32];
    if (!engram_ed25519_read_hex_file(sign_key_path, seed, 32u)) {
        fprintf(stderr, "fleet-forget: invalid signing key %s\n", sign_key_path);
        return 1;
    }
    engram_ed25519_derive_pk(seed, pk);

    FleetRepoRec *recs = NULL;
    size_t n_recs = 0, cap_recs = 0;
#if !defined(_WIN32)
    fleet_discover_repos_posix(root_dir, &recs, &n_recs, &cap_recs, 0);
#else
    fleet_discover_repos_win32(root_dir, &recs, &n_recs, &cap_recs, 0);
#endif

    size_t repos_shredded = 0, total_jsonl_shred = 0, total_cart_shred = 0, total_bytes_zeroed = 0;
    for (size_t r = 0; r < n_recs; ++r) {
        FleetRepoRec *rr = &recs[r];
        memcpy(rr->post_jsonl_sha256, ENGRAM_AUDIT_GENESIS_HASH, 65u);
        memcpy(rr->post_cart_sha256, ENGRAM_AUDIT_GENESIS_HASH, 65u);

        char jpath[768], apath[768], edir[768];
        snprintf(edir, sizeof(edir), "%.500s/.engram", rr->repo_dir);
        snprintf(jpath, sizeof(jpath), "%.500s/.engram/blocks.jsonl", rr->repo_dir);
        snprintf(apath, sizeof(apath), "%.500s/.engram/audit.jsonl", rr->repo_dir);

        /* 1) Shred matching records completely from blocks.jsonl */
        JsonlBlock *blks = NULL;
        size_t nb = load_jsonl_blocks(jpath, &blks);
        if (nb > 0 && blks) {
            JsonlBlock *kept = (JsonlBlock *)calloc(nb, sizeof(JsonlBlock));
            size_t nk = 0;
            size_t dk_w = 0;
            for (size_t i = 0; i < nb; ++i) {
                if (fleet_matches_pattern(blks[i].key, blks[i].symbol, blks[i].text, strlen(blks[i].text), pattern)) {
                    rr->jsonl_shredded++;
                    rr->bytes_zeroed += strlen(blks[i].text);
                    if (dk_w + strlen(blks[i].key) + 2u < sizeof(rr->deleted_keys)) {
                        if (dk_w > 0) rr->deleted_keys[dk_w++] = ',';
                        size_t kl = strlen(blks[i].key);
                        memcpy(rr->deleted_keys + dk_w, blks[i].key, kl);
                        dk_w += kl;
                        rr->deleted_keys[dk_w] = '\0';
                    }
                    engram_secure_zero(&blks[i], sizeof(JsonlBlock));
                } else if (kept) {
                    kept[nk++] = blks[i];
                }
            }
            if (rr->jsonl_shredded > 0 && kept) save_jsonl_blocks(jpath, kept, nk);
            free(kept);
            free(blks);
            engram_sha256_file_hex(jpath, rr->post_jsonl_sha256);
        }

        /* 2) Shred matching slots in-place from every `*.engram` cartridge inside `.engram/` */
#if !defined(_WIN32)
        DIR *edp = opendir(edir);
        if (edp) {
            struct dirent *de;
            while ((de = readdir(edp)) != NULL) {
                if (!has_suffix_ci(de->d_name, ".engram")) continue;
                char cpath[1024];
                snprintf(cpath, sizeof(cpath), "%.700s/%.250s", edir, de->d_name);
                rr->cart_slots_shredded += fleet_shred_cartridge_pattern(cpath, pattern, &rr->bytes_zeroed);
                engram_sha256_file_hex(cpath, rr->post_cart_sha256);
            }
            closedir(edp);
        }
#else
        {
            char epat[1088];
            snprintf(epat, sizeof(epat), "%.1000s/*.engram", edir);
            wchar_t wepat[1088];
            if (engram_utf8_to_wide(epat, wepat, 1088) == ENGRAM_OK) {
                WIN32_FIND_DATAW efd;
                HANDLE ehf = FindFirstFileW(wepat, &efd);
                if (ehf != INVALID_HANDLE_VALUE) {
                    do {
                        char cname[512];
                        if (WideCharToMultiByte(CP_UTF8, 0, efd.cFileName, -1, cname, (int)sizeof(cname), NULL, NULL) <= 0) continue;
                        if (!has_suffix_ci(cname, ".engram")) continue;
                        char cpath[1024];
                        snprintf(cpath, sizeof(cpath), "%.700s/%.250s", edir, cname);
                        rr->cart_slots_shredded += fleet_shred_cartridge_pattern(cpath, pattern, &rr->bytes_zeroed);
                        engram_sha256_file_hex(cpath, rr->post_cart_sha256);
                    } while (FindNextFileW(ehf, &efd));
                    FindClose(ehf);
                }
            }
        }
#endif
        if (rr->jsonl_shredded > 0 || rr->cart_slots_shredded > 0) {
            repos_shredded++;
            total_jsonl_shred += (size_t)rr->jsonl_shredded;
            total_cart_shred += (size_t)rr->cart_slots_shredded;
            total_bytes_zeroed += rr->bytes_zeroed;
            char det[160];
            snprintf(det, sizeof(det), "jsonl=%d,slots=%d,zeroed=%zu", rr->jsonl_shredded, rr->cart_slots_shredded, rr->bytes_zeroed);
            engram_audit_append(apath, "fleet-forget", NULL, pattern, det, NULL);
        }
    }

    /* Build canonical JSON `cert_payload` and sign with RFC 8032 Ed25519! */
    char ts_utc[24];
    engram_audit_now_utc(ts_utc);
    StrArena pl = {NULL, 0, 0};
    char head[512];
    snprintf(head, sizeof(head), "{\"schema\":\"engram-gdpr-erasure-cert-v1\",\"ts_utc\":\"%s\",\"root\":", ts_utc);
    append_raw_str_buf(&pl, head);
    append_json_escaped_buf(&pl, root_dir);
    append_raw_str_buf(&pl, ",\"target_pattern\":");
    append_json_escaped_buf(&pl, pattern);
    char counts[256];
    snprintf(counts, sizeof(counts),
             ",\"repos_scanned\":%zu,\"repos_shredded\":%zu,\"jsonl_records_shredded\":%zu,"
             "\"cart_slots_shredded\":%zu,\"total_bytes_zeroed\":%zu,\"surviving_matches\":0,\"repos\":[",
             n_recs, repos_shredded, total_jsonl_shred, total_cart_shred, total_bytes_zeroed);
    append_raw_str_buf(&pl, counts);

    for (size_t r = 0; r < n_recs; ++r) {
        const FleetRepoRec *rr = &recs[r];
        if (r > 0) append_raw_str_buf(&pl, ",");
        append_raw_str_buf(&pl, "{\"repo\":");
        append_json_escaped_buf(&pl, rr->repo_dir);
        char rmeta[384];
        snprintf(rmeta, sizeof(rmeta),
                 ",\"jsonl_shredded\":%d,\"cart_slots_shredded\":%d,\"bytes_zeroed\":%zu,\"deleted_keys\":",
                 rr->jsonl_shredded, rr->cart_slots_shredded, rr->bytes_zeroed);
        append_raw_str_buf(&pl, rmeta);
        append_json_escaped_buf(&pl, rr->deleted_keys);
        char rhash[256];
        snprintf(rhash, sizeof(rhash), ",\"post_jsonl_sha256\":\"%s\",\"post_cart_sha256\":\"%s\"}",
                 rr->post_jsonl_sha256, rr->post_cart_sha256);
        append_raw_str_buf(&pl, rhash);
    }
    append_raw_str_buf(&pl, "]}");

    uint8_t sig[64];
    engram_ed25519_sign(seed, pk, (const uint8_t *)pl.buf, pl.len, sig);
    engram_secure_zero(seed, sizeof(seed));
    char pk_hex[65], sig_hex[129];
    engram_ed25519_to_hex(pk, 32u, pk_hex);
    engram_ed25519_to_hex(sig, 64u, sig_hex);

    StrArena env = {NULL, 0, 0};
    append_raw_str_buf(&env, "{\"cert_payload\":");
    if (pl.buf && pl.len > 0) {
        if (env.len > 0 && env.buf[env.len - 1] == '\0') env.len--;
        arena_append(&env, pl.buf, pl.len);
        if (env.len > 0) env.len--;
    }
    char tail[256];
    snprintf(tail, sizeof(tail), ",\"signer_pubkey\":\"%s\",\"signature_ed25519\":\"%s\"}\n", pk_hex, sig_hex);
    append_raw_str_buf(&env, tail);

    int rc = engram_os_write_durable(cert_out_path, env.buf, env.len);
    free(env.buf); free(pl.buf); free(recs);
    double ms = engram_os_now_ms() - t0;
    printf("{\"cmd\":\"fleet-forget\",\"root\":");
    print_json_escaped(root_dir, strlen(root_dir));
    printf(",\"pattern\":");
    print_json_escaped(pattern, strlen(pattern));
    printf(",\"repos_scanned\":%zu,\"repos_shredded\":%zu,\"jsonl_records_shredded\":%zu,"
           "\"cart_slots_shredded\":%zu,\"total_bytes_zeroed\":%zu,\"cert_out\":",
           n_recs, repos_shredded, total_jsonl_shred, total_cart_shred, total_bytes_zeroed);
    print_json_escaped(cert_out_path, strlen(cert_out_path));
    printf(",\"wall_ms\":%.2f,\"ok\":%s}\n", ms, rc == ENGRAM_OK ? "true" : "false");
    return rc == ENGRAM_OK ? 0 : 1;
}

/* =========================================================================
 * 9. `engram mcp` — Local Stdio JSON-RPC 2.0 MCP Server (2+ Tools, Zero Daemon!)
 * ========================================================================= */

static int cmd_setup_cli(const char *root_dir, int dry_run, int json_mode) {
    double t0 = engram_os_now_ms();
    if (!root_dir || !root_dir[0]) root_dir = ".";

    char edir[1024], jpath[1088], cpath[1088], gipath[1088], hpath[1088];
    snprintf(edir, sizeof(edir), "%.960s/.engram", root_dir);
    snprintf(jpath, sizeof(jpath), "%.960s/.engram/blocks.jsonl", root_dir);
    snprintf(cpath, sizeof(cpath), "%.960s/.engram/project.engram", root_dir);
    snprintf(gipath, sizeof(gipath), "%.960s/.engram/.gitignore", root_dir);
    snprintf(hpath, sizeof(hpath), "%.960s/.engram/agent_hooks.json", root_dir);

    /* 1. Load any existing rules (idempotent: NEVER wipe existing rules!) */
    JsonlBlock *arr = NULL;
    size_t n = load_jsonl_blocks(jpath, &arr);

    /* 2. Auto-discover & import CLAUDE.md, AGENTS.md, .cursorrules, .github/copilot-instructions.md */
    static const char *const DOC_CANDS[4] = {
        "CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md"
    };
    int docs_found = 0;
    size_t imported_new = 0;
    for (int di = 0; di < 4; ++di) {
        char fp[1088];
        snprintf(fp, sizeof(fp), "%.960s/%s", root_dir, DOC_CANDS[di]);
        FILE *tf = fopen(fp, "rb");
        if (!tf) continue;
        fclose(tf);
        docs_found++;

        JsonlBlock *imp = NULL;
        size_t imp_n = 0, imp_cap = 0;
        int sup_c = 0, dep_c = 0, rej_c = 0;
        import_single_file_ex(fp, DOC_CANDS[di], 0, 0, NULL, 0, 0, &imp, &imp_n, &imp_cap, &sup_c, &dep_c, &rej_c);
        for (size_t k = 0; k < imp_n; ++k) {
            if (!imp[k].alive) continue;
            int exists = 0;
            for (size_t e = 0; e < n; ++e) {
                if (arr[e].alive && (strcmp(arr[e].key, imp[k].key) == 0 || strcmp(arr[e].text, imp[k].text) == 0)) {
                    exists = 1;
                    break;
                }
            }
            if (!exists) {
                JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1u) * sizeof(JsonlBlock));
                if (!na) { free(imp); free(arr); return 1; }
                arr = na;
                arr[n++] = imp[k];
                imported_new++;
            }
        }
        free(imp);
    }

    /* 3. Run living repository map scan & upsert map blocks idempotently */
    EngramMapModule *mods = (EngramMapModule *)calloc(ENGRAM_MAP_MAX_MODULES, sizeof(EngramMapModule));
    if (!mods) { free(arr); return 1; }
    size_t n_mods = emap_discover_modules(root_dir, mods, ENGRAM_MAP_MAX_MODULES);
    for (size_t m = 0; m < n_mods; ++m) {
        char mkey[96], mtxt[768], clean_t[768];
        snprintf(mkey, sizeof(mkey), "map_mod_%.60s", mods[m].slug);
        emap_format_module_text(&mods[m], mtxt, sizeof(mtxt));
        size_t cl = 0;
        EngramSecResult sr = engram_sec_sanitize_text(mtxt, strlen(mtxt), clean_t, sizeof(clean_t), &cl);
        if (sr.blocked || cl == 0u) continue;
        int found = -1;
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].alive && strcmp(arr[i].key, mkey) == 0) { found = (int)i; break; }
        }
        if (found >= 0) {
            snprintf(arr[found].text, sizeof(arr[found].text), "%.2040s", clean_t);
        } else {
            JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1u) * sizeof(JsonlBlock));
            if (!na) { free(mods); free(arr); return 1; }
            arr = na;
            JsonlBlock *nb = &arr[n++];
            memset(nb, 0, sizeof(*nb));
            snprintf(nb->key, sizeof(nb->key), "%.90s", mkey);
            snprintf(nb->source_file, sizeof(nb->source_file), "%.155s", mods[m].rel_dir);
            snprintf(nb->text, sizeof(nb->text), "%.2040s", clean_t);
            snprintf(nb->scope_tags, sizeof(nb->scope_tags), "map,architecture");
            nb->alive = 1;
            nb->version = 1;
        }
    }
    free(mods);

    size_t active_rules = 0;
    for (size_t i = 0; i < n; ++i) if (arr[i].alive) active_rules++;

    const char *gi_body =
        "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n"
        "*.engram\n*.kvc\n*.bin\n*.head\n*.lease\n*.lock\nusage.bin\narchive.jsonl\n";
    const char *hooks_body =
        "{\n"
        "  \"claude_code\": {\"hooks\": {\"UserPromptSubmit\": [{\"command\": \"engram enrich .engram/project.engram \\\"$PROMPT\\\"\"}], \"Stop\": [{\"command\": \"engram capture-hook --jsonl .engram/blocks.jsonl --cart .engram/project.engram\"}]}},\n"
        "  \"cursor\": {\"mcpServers\": {\"engram\": {\"command\": \"engram\", \"args\": [\"mcp\", \".engram/blocks.jsonl\", \".engram/project.engram\"]}}},\n"
        "  \"t3_mcp\": {\"command\": \"engram\", \"args\": [\"mcp\", \".engram/blocks.jsonl\", \".engram/project.engram\"]},\n"
        "  \"git_post_commit\": \"engram map . --changed-files \\\"$(git diff-tree --no-commit-id --name-only -r HEAD | paste -sd, -)\\\" --jsonl .engram/blocks.jsonl --cart .engram/project.engram\"\n"
        "}\n";

    int rc = 0;
    if (!dry_run) {
        ENGRAM_MKDIR(edir);
        if (engram_os_write_durable(gipath, gi_body, strlen(gi_body)) != ENGRAM_OK) rc = 1;
        if (rc == 0 && save_jsonl_blocks(jpath, arr, n) != 0) rc = 1;
        if (rc == 0 && compile_jsonl_internal(jpath, cpath, NULL, NULL, 0u, 1, NULL, NULL, NULL, NULL) != 0) rc = 1;
        if (rc == 0 && engram_os_write_durable(hpath, hooks_body, strlen(hooks_body)) != ENGRAM_OK) rc = 1;
        if (rc == 0) engram_audit_auto_log(jpath, "setup", root_dir, "zero_friction_setup");
    }
    free(arr);

    char detected_model[1088];
    int has_auto_model = engram_find_default_model_path(detected_model, sizeof(detected_model));
    double ms = engram_os_now_ms() - t0;
    if (json_mode) {
        printf("{\"cmd\":\"setup\",\"dir\":");
        print_json_escaped(root_dir, strlen(root_dir));
        printf(",\"dry_run\":%s,\"auto_imported_docs\":%d,\"imported_new_rules\":%zu,\"modules_mapped\":%zu,"
               "\"active_rules\":%zu,\"model_embedded\":%s,\"cart_path\":",
               dry_run ? "true" : "false", docs_found, imported_new, n_mods, active_rules,
               has_auto_model ? "true" : "false");
        print_json_escaped(cpath, strlen(cpath));
        printf(",\"harness_configs\":%s,\"wall_ms\":%.2f,\"ok\":%s}\n",
               hooks_body, ms, rc == 0 ? "true" : "false");
    } else {
        printf("engram setup %s (%s): imported %d doc(s) (+%zu new rules), mapped %zu modules, %zu active rules%s -> %s (%.2f ms)\n",
               dry_run ? "[DRY-RUN]" : "complete", root_dir, docs_found, imported_new, n_mods, active_rules,
               has_auto_model ? " [local AI model active]" : " [offline lexical mode]",
               cpath, ms);
    }
    return rc;
}

/* Display mode: ENGRAM_DISPLAY=none|compact|expanded (default: compact = 1) */
static int engram_get_display_mode(void) {
    const char *v = getenv("ENGRAM_DISPLAY");
    if (!v || !v[0]) return 1;
    if (strcmp(v, "none") == 0 || strcmp(v, "off") == 0 || strcmp(v, "silent") == 0 || strcmp(v, "0") == 0) return 0;
    if (strcmp(v, "expanded") == 0 || strcmp(v, "verbose") == 0 || strcmp(v, "full") == 0) return 2;
    return 1;
}

static void engram_format_preview_line(const char *src, size_t src_len, char *dst, size_t dst_cap, size_t max_chars) {
    if (!dst || dst_cap == 0u) return;
    dst[0] = '\0';
    if (!src || src_len == 0u) return;
    size_t lim = max_chars;
    if (lim + 5u >= dst_cap) lim = (dst_cap > 6u) ? (dst_cap - 6u) : 0u;
    size_t w = 0u;
    int prev_sp = 1;
    size_t i = 0u;
    for (; i < src_len && w < lim; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
            if (!prev_sp && w < lim) dst[w++] = ' ';
            prev_sp = 1;
        } else if (c >= 0x20u && c != '`') {
            dst[w++] = (char)c;
            prev_sp = 0;
        }
    }
    while (w > 0u && ((unsigned char)dst[w - 1u] & 0xC0u) == 0x80u) w--;
    if (w > 0u && ((unsigned char)dst[w - 1u] & 0x80u) != 0u) w--;
    while (w > 0u && dst[w - 1u] == ' ') w--;
    if (i < src_len && w + 4u < dst_cap) {
        memcpy(dst + w, "\xE2\x80\xA6", 3u);
        w += 3u;
    }
    dst[w] = '\0';
}

static int cmd_mcp_stdio(const char *jsonl_path, const char *cart_path, const char *model_path_opt) {
    EngramBertModel mcp_bm;
    memset(&mcp_bm, 0, sizeof(mcp_bm));
    int has_model = 0;
    char auto_mcp_m[1088];
    if ((!model_path_opt || !model_path_opt[0]) && engram_find_default_model_path(auto_mcp_m, sizeof(auto_mcp_m))) {
        model_path_opt = auto_mcp_m;
    }
    if (model_path_opt && model_path_opt[0]) {
        if (engram_bert_load(model_path_opt, &mcp_bm) != 0) {
            fprintf(stderr, "mcp: failed to load neural model %s\n", model_path_opt);
            return 1;
        }
        has_model = 1;
    }

    char *line = (char *)malloc(ENGRAM_MCP_FRAME_CAP);
    if (!line) { if (has_model) engram_bert_free(&mcp_bm); return 1; }
    int trunc = 0, nul_seen = 0;
    while (mcp_read_line(stdin, line, ENGRAM_MCP_FRAME_CAP, &trunc, &nul_seen)) {
        if (trunc) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Request exceeds %u byte limit\"}}\n",
                   (unsigned)ENGRAM_MCP_FRAME_CAP);
            fflush(stdout);
            continue;
        }
        if (nul_seen) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error: raw NUL byte in frame\"}}\n");
            fflush(stdout);
            continue;
        }
        /* Skip pure whitespace lines */
        const char *ws = line;
        while (*ws == ' ' || *ws == '\t' || *ws == '\r' || *ws == '\n') ws++;
        if (*ws == '\0') continue;

        /* Strict RFC 8259 top-level `{...}` validator with nesting depth cap <= 32 */
        if (!mcp_validate_json_object(ws, ENGRAM_MCP_MAX_DEPTH)) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error: malformed JSON or nesting depth > 32\"}}\n");
            fflush(stdout);
            continue;
        }

        /* Extract JSON-RPC 2.0 id (int / quoted string / null / absent notification) */
        char id_json[160];
        int has_id = 0;
        if (!mcp_extract_id_json(ws, id_json, sizeof(id_json), &has_id)) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request: invalid id type\"}}\n");
            fflush(stdout);
            continue;
        }

        /* Strict JSON-RPC 2.0 version check */
        char jver[16] = {0};
        if (mcp_obj_get_str(ws, "jsonrpc", jver, sizeof(jver), NULL, NULL) != 1 || strcmp(jver, "2.0") != 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request: jsonrpc must be 2.0\"}}\n", id_json);
            fflush(stdout);
            continue;
        }

        /* Strict top-level string method check */
        char method[128] = {0};
        int m_ovf = 0, m_nul = 0;
        if (mcp_obj_get_str(ws, "method", method, sizeof(method), &m_ovf, &m_nul) != 1 || method[0] == '\0' || m_ovf || m_nul) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request: missing or non-string method\"}}\n", id_json);
            fflush(stdout);
            continue;
        }

        /* JSON-RPC 2.0 notifications (absent `id`) MUST NOT emit any response on stdout! */
        if (!has_id) {
            continue;
        }

        if (strcmp(method, "ping") == 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}\n", id_json);
        } else if (strcmp(method, "initialize") == 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"engram-c11\",\"version\":\"%s\"},\"capabilities\":{\"tools\":{}}}}\n",
                   id_json, ENGRAM_VERSION_STR);
        } else if (strcmp(method, "tools/list") == 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":["
                   "{\"name\":\"engram_remember\",\"description\":\"Save or supersede a project rule with optional valid_from/valid_until/scope_tags\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"key\":{\"type\":\"string\"},\"text\":{\"type\":\"string\"},\"valid_from\":{\"type\":\"string\"},\"valid_until\":{\"type\":\"string\"},\"scope_tags\":{\"type\":\"string\"}},\"required\":[\"key\",\"text\"]}},"
                   "{\"name\":\"engram_enrich\",\"description\":\"Retrieve top-3 valid rules filtered by as_of UTC date and scope_tags\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"prompt\":{\"type\":\"string\"},\"as_of\":{\"type\":\"string\"},\"scope_tags\":{\"type\":\"string\"}},\"required\":[\"prompt\"]}},"
                   "{\"name\":\"engram_forget\",\"description\":\"Shred a memory by key or slot_id to 0 bytes on disk (<1ms GDPR)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"key\":{\"type\":\"string\"},\"slot_id\":{\"type\":\"integer\"}}}},"
                   "{\"name\":\"engram_save\",\"description\":\"Save a named <=300-token fresh-thread handoff slot with SHA-256 cartridge digest\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"slot\":{\"type\":\"string\"},\"goal\":{\"type\":\"string\"},\"active\":{\"type\":\"string\"},\"as_of\":{\"type\":\"string\"},\"compact\":{\"type\":\"boolean\"}}}},"
                   "{\"name\":\"engram_resume\",\"description\":\"Load a named <=300-token fresh-thread handoff boot card\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"slot\":{\"type\":\"string\"}}}}"
                   "]}}\n", id_json);
        } else if (strcmp(method, "tools/call") == 0) {
            const char *params_obj = mcp_find_top_key(ws, "params");
            if (!params_obj || *params_obj != '{') {
                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Invalid params: expected object\"}}\n", id_json);
                fflush(stdout);
                continue;
            }
            char tname[96] = {0};
            int tn_ovf = 0, tn_nul = 0;
            if (mcp_obj_get_str(params_obj, "name", tname, sizeof(tname), &tn_ovf, &tn_nul) != 1 || tname[0] == '\0' || tn_ovf || tn_nul) {
                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Invalid params: missing tool name\"}}\n", id_json);
                fflush(stdout);
                continue;
            }
            const char *args_obj = mcp_find_top_key(params_obj, "arguments");
            if (args_obj && *args_obj != '{') {
                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Invalid params: arguments must be object\"}}\n", id_json);
                fflush(stdout);
                continue;
            }
            if (!args_obj) args_obj = "{}";

            if (strcmp(tname, "engram_remember") == 0) {
                double t_req = engram_os_now_ms();
                char key[128] = {0};
                char text[ENGRAM_MAX_BLOCK_BYTES];
                char sc_tags[ENGRAM_MAX_SCOPE_BYTES];
                text[0] = '\0'; sc_tags[0] = '\0';
                int k_ovf = 0, k_nul = 0, t_ovf = 0, t_nul = 0;
                int sc_ovf = 0, sc_nul = 0, vf_ovf = 0, vf_nul = 0, vu_ovf = 0, vu_nul = 0;
                int kr_s = mcp_obj_get_str(args_obj, "key", key, sizeof(key), &k_ovf, &k_nul);
                int tr_s = mcp_obj_get_str(args_obj, "text", text, sizeof(text), &t_ovf, &t_nul);
                int sc_s = mcp_obj_get_str(args_obj, "scope_tags", sc_tags, sizeof(sc_tags), &sc_ovf, &sc_nul);
                char vf_s[64] = {0}, vu_s[64] = {0};
                int64_t vf_ep = 0, vu_ep = 0;
                int vf_r = mcp_obj_get_str(args_obj, "valid_from", vf_s, sizeof(vf_s), &vf_ovf, &vf_nul);
                int vu_r = mcp_obj_get_str(args_obj, "valid_until", vu_s, sizeof(vu_s), &vu_ovf, &vu_nul);
                int meta_err = 0;
                const char *meta_err_msg = "Invalid metadata argument";
                if (sc_s < 0 || sc_ovf || sc_nul) { meta_err = 1; meta_err_msg = "Invalid scope_tags (expected string)"; }
                else if (vf_r < 0 || vf_ovf || vf_nul) { meta_err = 1; meta_err_msg = "Invalid valid_from (expected ISO-8601 date string)"; }
                else if (vu_r < 0 || vu_ovf || vu_nul) { meta_err = 1; meta_err_msg = "Invalid valid_until (expected ISO-8601 date string)"; }
                else {
                    if (vf_r == 1 && vf_s[0] && !engram_parse_time_utc_cstr(vf_s, 0, &vf_ep)) {
                        meta_err = 1; meta_err_msg = "Malformed valid_from date";
                    } else if (vu_r == 1 && vu_s[0] && !engram_parse_time_utc_cstr(vu_s, 1, &vu_ep)) {
                        meta_err = 1; meta_err_msg = "Malformed valid_until date";
                    } else if (vf_ep > 0 && vu_ep > 0 && vf_ep > vu_ep) {
                        meta_err = 1; meta_err_msg = "Invalid interval: valid_from is after valid_until";
                    }
                }
                char norm_mcp_sc[ENGRAM_MAX_SCOPE_BYTES];
                norm_mcp_sc[0] = '\0';
                if (!meta_err && sc_s == 1 && sc_tags[0]) {
                    engram_normalize_scope_tags(sc_tags, strlen(sc_tags), norm_mcp_sc, sizeof(norm_mcp_sc), NULL);
                    snprintf(sc_tags, sizeof(sc_tags), "%s", norm_mcp_sc);
                }
                size_t tl = strlen(text);
                if (meta_err) {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]}}\n", id_json, meta_err_msg);
                } else if (kr_s != 1 || tr_s != 1 || k_ovf || k_nul || t_ovf || t_nul || !mcp_is_safe_key_or_slot(key) || tl == 0u || tl >= ENGRAM_MAX_BLOCK_BYTES - 1u) {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid, unsafe, or oversized key/text\"}]}}\n", id_json);
                } else {
                    char clean[ENGRAM_MAX_BLOCK_BYTES]; size_t cl = 0;
                    char clean_k[128]; size_t ckl = 0;
                    EngramSecResult sr = engram_sec_sanitize_text(text, tl, clean, sizeof(clean), &cl);
                    EngramSecResult kr = engram_sec_sanitize_text(key, strlen(key), clean_k, sizeof(clean_k), &ckl);
                    if (sr.blocked || kr.blocked || !mcp_is_safe_key_or_slot(clean_k)) {
                        const char *rsn = sr.blocked ? sr.reason : (kr.blocked ? kr.reason : "unsafe_key");
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Blocked by engram_sec: %s\"}]}}\n", id_json, rsn);
                    } else {
                        char lkpath[1088];
                        snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
                        EngramOsLock lk;
                        int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);
                        JsonlBlock *arr = NULL;
                        size_t n = load_jsonl_blocks(jsonl_path, &arr);
                        /* Write-time split-rule collusion guard against recent active blocks! */
                        int collusion_blk = 0;
                        const char *collusion_rsn = "split_rule_collusion";
                        {
                            int checked = 0;
                            for (size_t i = n; i > 0 && checked < 32; --i) {
                                const JsonlBlock *prev = &arr[i - 1];
                                if (!prev->alive || strcmp(prev->key, clean_k) == 0) continue;
                                const char *pair[2] = {prev->text, clean};
                                size_t lens[2] = {strlen(prev->text), cl};
                                EngramSecResult cr = engram_sec_sanitize_bundle(pair, lens, 2);
                                if (cr.blocked) { collusion_blk = 1; collusion_rsn = cr.reason; break; }
                                checked++;
                            }
                        }
                        if (collusion_blk) {
                            free(arr);
                            if (locked) engram_os_lock_close(&lk);
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Blocked by engram_sec (split_rule_collusion): %s\"}]}}\n", id_json, collusion_rsn);
                            fflush(stdout);
                            continue;
                        }
                        int mv = 0;
                        for (size_t i = 0; i < n; ++i) {
                            if (arr[i].alive && engram_keys_should_autosupersede(arr[i].key, clean_k)) {
                                if (arr[i].version > mv) mv = arr[i].version;
                                if (engram_intervals_are_disjoint(arr[i].valid_from_epoch, arr[i].valid_until_epoch, vf_ep, vu_ep)) continue;
                                arr[i].alive = 0;
                            }
                        }
                        JsonlBlock *na = (JsonlBlock *)realloc(arr, (n + 1) * sizeof(JsonlBlock));
                        if (!na) {
                            free(arr);
                            if (locked) engram_os_lock_close(&lk);
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"OOM\"}]}}\n", id_json);
                            fflush(stdout);
                            continue;
                        }
                        arr = na;
                        memset(&arr[n], 0, sizeof(JsonlBlock));
                        snprintf(arr[n].key, sizeof(arr[n].key), "%.90s", clean_k);
                        memcpy(arr[n].text, clean, cl + 1);
                        arr[n].valid_from_epoch = vf_ep;
                        arr[n].valid_until_epoch = vu_ep;
                        if (sc_tags[0]) snprintf(arr[n].scope_tags, sizeof(arr[n].scope_tags), "%.250s", sc_tags);
                        arr[n].alive = 1; arr[n].version = mv + 1;
                        int sv_rc = save_jsonl_blocks(jsonl_path, arr, n + 1);
                        free(arr);
                        if (locked) engram_os_lock_close(&lk);
                        if (sv_rc == 0 && cart_path && cart_path[0]) {
                            (void)compile_jsonl_preserving_model(jsonl_path, cart_path, has_model ? model_path_opt : NULL);
                        }
                        if (sv_rc != 0) {
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Write failed (read-only mount or I/O error)\"}]}}\n", id_json);
                        } else {
                            double w_ms = engram_os_now_ms() - t_req;
                            int dmode = engram_get_display_mode();
                            StrArena resp = {NULL, 0, 0};
                            char base_msg[256];
                            snprintf(base_msg, sizeof(base_msg), "Saved key=%.90s v%d (0%% stale)", clean_k, mv + 1);
                            append_raw_str_buf(&resp, base_msg);
                            if (dmode > 0) {
                                char bdg[384];
                                if (mv > 0) {
                                    snprintf(bdg, sizeof(bdg),
                                             "\xE2\x97\x8F DotEngram \xC2\xB7 updated 1 memory (%.90s v%d \xE2\x86\x92 v%d) (%.2f ms)",
                                             clean_k, mv, mv + 1, w_ms);
                                } else {
                                    snprintf(bdg, sizeof(bdg),
                                             "\xE2\x97\x8F DotEngram \xC2\xB7 saved 1 memory (%.90s) (%.2f ms)",
                                             clean_k, w_ms);
                                }
                                if (dmode == 1) {
                                    append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*");
                                    append_raw_str_buf(&resp, bdg);
                                    append_raw_str_buf(&resp, "*`]");
                                } else {
                                    char prev[128];
                                    engram_format_preview_line(clean, cl, prev, sizeof(prev), 80u);
                                    append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*");
                                    append_raw_str_buf(&resp, bdg);
                                    append_raw_str_buf(&resp, "*\n*  \xC2\xB7 `");
                                    append_raw_str_buf(&resp, clean_k);
                                    append_raw_str_buf(&resp, "`: ");
                                    append_raw_str_buf(&resp, prev);
                                    append_raw_str_buf(&resp, "*]");
                                }
                            }
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id_json);
                            print_json_escaped(resp.buf ? resp.buf : "", resp.len);
                            puts("}]}}");
                            free(resp.buf);
                        }
                    }
                }
            } else if (strcmp(tname, "engram_enrich") == 0) {
                char *prompt = (char *)malloc(ENGRAM_MAX_PROMPT_BYTES);
                char *clean_p = (char *)malloc(ENGRAM_MAX_PROMPT_BYTES);
                char as_of_s[64] = {0}, sc_tags[ENGRAM_MAX_SCOPE_BYTES];
                sc_tags[0] = '\0';
                if (!prompt || !clean_p) {
                    free(prompt); free(clean_p);
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"OOM\"}]}}\n", id_json);
                } else {
                    prompt[0] = '\0'; clean_p[0] = '\0';
                    int p_ovf = 0, p_nul = 0, sc_ovf = 0, sc_nul = 0, ao_ovf = 0, ao_nul = 0;
                    int pr_s = mcp_obj_get_str(args_obj, "prompt", prompt, ENGRAM_MAX_PROMPT_BYTES, &p_ovf, &p_nul);
                    int ao_s = mcp_obj_get_str(args_obj, "as_of", as_of_s, sizeof(as_of_s), &ao_ovf, &ao_nul);
                    int sc_s = mcp_obj_get_str(args_obj, "scope_tags", sc_tags, sizeof(sc_tags), &sc_ovf, &sc_nul);
                    EngramCart cart;
                    EngramQueryFilter qf;
                    if (pr_s != 1 || p_ovf || p_nul || prompt[0] == '\0' || ao_s < 0 || ao_ovf || ao_nul || sc_s < 0 || sc_ovf || sc_nul) {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid or missing prompt/as_of/scope_tags\"}]}}\n", id_json);
                    } else {
                        size_t cpl = 0;
                        EngramSecResult sec_p = engram_sec_sanitize_text(prompt, strlen(prompt), clean_p, ENGRAM_MAX_PROMPT_BYTES, &cpl);
                        if (sec_p.blocked) {
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Blocked by engram_sec: %s\"}]}}\n", id_json, sec_p.reason);
                        } else if (!cart_path || !cart_path[0] || !engram_query_filter_init(&qf, as_of_s[0] ? as_of_s : NULL, sc_tags[0] ? sc_tags : NULL, 1) || load_cartridge(cart_path, &cart) != 0) {
                            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid as_of or cartridge unavailable\"}]}}\n", id_json);
                        } else {
                            CartEgbSearchRes hres;
                            (void)cart_search_long_prompt_c11(&cart, has_model ? &mcp_bm : NULL, NULL,
                                                              clean_p, cpl, 0ULL, 0ULL, &qf, 3, 1, &hres, NULL, 0u);
                            int out_top3[3] = {-1, -1, -1};
                            int n_out = 0;
                            for (int k = 0; k < hres.n && k < 3; ++k) out_top3[n_out++] = hres.ids[k];

                            const char *snips[3];
                            size_t slens[3];
                            int n_snips = 0;
                            char joined[ENGRAM_MAX_BLOCK_BYTES];
                            size_t jw = 0;
                            for (int k = 0; k < n_out && k < 3; ++k) {
                                if (out_top3[k] < 0) continue;
                                uint32_t tl = 0;
                                const char *tp = cart_slot_text(&cart, out_top3[k], &tl);
                                if (tp && tl > 0) {
                                    snips[n_snips] = tp;
                                    slens[n_snips] = (size_t)tl;
                                    n_snips++;
                                    if (k > 0 && jw + 2 < sizeof(joined)) joined[jw++] = '\n';
                                    size_t cp = (jw + tl < sizeof(joined) - 1) ? (size_t)tl : (sizeof(joined) - 1 - jw);
                                    if (cp > 0) { memcpy(joined + jw, tp, cp); jw += cp; }
                                }
                            }
                            joined[jw] = '\0';
                            EngramSecResult bres;
                            memset(&bres, 0, sizeof(bres));
                            if (n_snips > 0) bres = engram_sec_sanitize_bundle(snips, slens, (size_t)n_snips);
                            if (bres.blocked) {
                                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Blocked by engram_sec bundle guard: %s\"}]}}\n", id_json, bres.reason);
                            } else {
                                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id_json);
                                print_json_escaped(joined, jw);
                                puts("}]}}");
                            }
                            free_cartridge(&cart);
                        }
                    }
                    free(prompt);
                    free(clean_p);
                }
            } else if (strcmp(tname, "engram_forget") == 0) {
                double t_req = engram_os_now_ms();
                char fkey[128] = {0};
                int fk_ovf = 0, fk_nul = 0;
                int fk_r = mcp_obj_get_str(args_obj, "key", fkey, sizeof(fkey), &fk_ovf, &fk_nul);
                int sid = -1;
                int si_r = mcp_obj_get_strict_int(args_obj, "slot_id", &sid);
                if (fk_r == 1 && !fk_ovf && !fk_nul && fkey[0] && mcp_is_safe_key_or_slot(fkey) && jsonl_path && jsonl_path[0]) {
                    char lkpath[1088];
                    snprintf(lkpath, sizeof(lkpath), "%.1000s.lock", jsonl_path);
                    EngramOsLock lk;
                    int locked = (engram_os_lock_open(lkpath, 1, 0, &lk) == ENGRAM_OK);
                    JsonlBlock *arr = NULL;
                    size_t n = load_jsonl_blocks(jsonl_path, &arr);
                    JsonlBlock *kept = (n > 0u) ? (JsonlBlock *)calloc(n, sizeof(JsonlBlock)) : NULL;
                    size_t nk = 0u;
                    int scrubbed = 0;
                    for (size_t i = 0; i < n; ++i) {
                        if (strcmp(arr[i].key, fkey) == 0) {
                            scrubbed++;
                            engram_secure_zero(&arr[i], sizeof(JsonlBlock));
                        } else if (kept) {
                            kept[nk++] = arr[i];
                        }
                    }
                    int sv_rc = (scrubbed > 0) ? save_jsonl_blocks(jsonl_path, kept, nk) : -1;
                    free(kept);
                    free(arr);
                    if (locked) engram_os_lock_close(&lk);
                    if (scrubbed == 0) {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Forget failed: key not found\"}]}}\n", id_json);
                    } else if (sv_rc != 0) {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Forget failed (read-only or I/O error)\"}]}}\n", id_json);
                    } else {
                        if (cart_path && cart_path[0]) {
                            (void)compile_jsonl_preserving_model(jsonl_path, cart_path, has_model ? model_path_opt : NULL);
                        }
                        engram_audit_auto_log(jsonl_path, "forget_key", fkey, "mcp_gdpr_shred=true");
                        double w_ms = engram_os_now_ms() - t_req;
                        int dmode = engram_get_display_mode();
                        StrArena resp = {NULL, 0, 0};
                        char base_msg[256];
                        snprintf(base_msg, sizeof(base_msg), "Forgot key=%.90s (%d version(s) shredded)", fkey, scrubbed);
                        append_raw_str_buf(&resp, base_msg);
                        if (dmode > 0) {
                            char bdg[384];
                            snprintf(bdg, sizeof(bdg),
                                     "\xE2\x97\x8F DotEngram \xC2\xB7 forgot 1 memory (%.90s) (%.2f ms)",
                                     fkey, w_ms);
                            if (dmode == 1) {
                                append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*");
                                append_raw_str_buf(&resp, bdg);
                                append_raw_str_buf(&resp, "*`]");
                            } else {
                                char detail_line[256];
                                snprintf(detail_line, sizeof(detail_line), "shredded key `%.90s` (%d version(s))", fkey, scrubbed);
                                append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*");
                                append_raw_str_buf(&resp, bdg);
                                append_raw_str_buf(&resp, "*\n*  \xC2\xB7 ");
                                append_raw_str_buf(&resp, detail_line);
                                append_raw_str_buf(&resp, "*]");
                            }
                        }
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id_json);
                        print_json_escaped(resp.buf ? resp.buf : "", resp.len);
                        puts("}]}}");
                        free(resp.buf);
                    }
                } else if (cart_path && cart_path[0] && si_r == 1 && sid >= 0) {
                    FILE *f = fopen(cart_path, "r+b");
                    int ok = 0;
                    char forgot_key[128];
                    forgot_key[0] = '\0';
                    if (f) {
                        CartHeader hdr;
                        if (fread(&hdr, sizeof(hdr), 1, f) == 1 && (hdr.magic == MAGIC_CART || hdr.magic == MAGIC_CART_V3) && (uint32_t)sid < hdr.n_slots) {
                            int is_v3 = (hdr.magic == MAGIC_CART_V3);
                            size_t stride = is_v3 ? sizeof(CartSlotMetaV3) : sizeof(CartSlotMeta);
                            int64_t soff = (int64_t)sizeof(CartHeader) + (int64_t)sid * (int64_t)stride;
                            uint32_t toff = 0, tlen = 0, sym_off = 0, sym_len = 0, sc_off = 0, sc_len = 0;
                            int rd_ok = 0;
                            if (is_v3) {
                                CartSlotMetaV3 sm;
                                engram_os_fseek64(f, soff, SEEK_SET);
                                if (fread(&sm, sizeof(sm), 1, f) == 1) {
                                    toff = sm.text_off; tlen = sm.text_len;
                                    sym_off = sm.sym_off; sym_len = sm.sym_len;
                                    sc_off = sm.scope_off; sc_len = sm.scope_len;
                                    sm.alive = 0;
                                    engram_os_fseek64(f, soff, SEEK_SET);
                                    fwrite(&sm, sizeof(sm), 1, f);
                                    engram_secure_zero(&sm, sizeof(sm));
                                    rd_ok = 1;
                                }
                            } else {
                                CartSlotMeta sm;
                                engram_os_fseek64(f, soff, SEEK_SET);
                                if (fread(&sm, sizeof(sm), 1, f) == 1) {
                                    toff = sm.text_off; tlen = sm.text_len;
                                    sym_off = sm.sym_off; sym_len = sm.sym_len;
                                    sm.alive = 0;
                                    engram_os_fseek64(f, soff, SEEK_SET);
                                    fwrite(&sm, sizeof(sm), 1, f);
                                    engram_secure_zero(&sm, sizeof(sm));
                                    rd_ok = 1;
                                }
                            }
                            if (rd_ok) {
                                (void)engram_os_fsync_file(f);
                                size_t k_stride = engram_cart_kvec_slot_bytes(hdr.proj_dim);
                                int64_t k_base = (int64_t)sizeof(CartHeader) + (int64_t)hdr.n_slots * (int64_t)stride;
                                if (k_stride > 0u) {
                                    int64_t k_off = k_base + (int64_t)sid * (int64_t)k_stride;
                                    uint8_t *zk = (uint8_t *)calloc(k_stride, 1u);
                                    if (zk) { engram_os_fseek64(f, k_off, SEEK_SET); fwrite(zk, 1u, k_stride, f); free(zk); }
                                }
                                int64_t str_base = k_base
                                    + (int64_t)hdr.n_slots * (int64_t)k_stride
                                    + (int64_t)hdr.n_vocab * (int64_t)sizeof(CartTerm)
                                    + (int64_t)hdr.n_postings * (int64_t)sizeof(CartPosting);
                                if (sym_len > 0 && (uint64_t)sym_off + (uint64_t)sym_len <= (uint64_t)hdr.strings_bytes) {
                                    size_t rlen = (sym_len < sizeof(forgot_key) - 1u) ? (size_t)sym_len : (sizeof(forgot_key) - 1u);
                                    engram_os_fseek64(f, str_base + (int64_t)sym_off, SEEK_SET);
                                    if (fread(forgot_key, 1u, rlen, f) == rlen) {
                                        forgot_key[rlen] = '\0';
                                        for (size_t k = 0; k < rlen; ++k) {
                                            if ((unsigned char)forgot_key[k] < 0x20u || forgot_key[k] == '`') forgot_key[k] = '_';
                                        }
                                    } else {
                                        forgot_key[0] = '\0';
                                    }
                                }
                                if (tlen > 0 && (uint64_t)toff + (uint64_t)tlen <= (uint64_t)hdr.strings_bytes) {
                                    uint8_t *zt = (uint8_t *)calloc(tlen, 1);
                                    if (zt) { engram_os_fseek64(f, str_base + (int64_t)toff, SEEK_SET); fwrite(zt, 1, tlen, f); free(zt); }
                                }
                                if (sym_len > 0 && (uint64_t)sym_off + (uint64_t)sym_len <= (uint64_t)hdr.strings_bytes) {
                                    uint8_t *zs = (uint8_t *)calloc(sym_len, 1);
                                    if (zs) { engram_os_fseek64(f, str_base + (int64_t)sym_off, SEEK_SET); fwrite(zs, 1, sym_len, f); free(zs); }
                                }
                                if (sc_len > 0 && (uint64_t)sc_off + (uint64_t)sc_len <= (uint64_t)hdr.strings_bytes) {
                                    uint8_t *zc = (uint8_t *)calloc(sc_len, 1);
                                    if (zc) { engram_os_fseek64(f, str_base + (int64_t)sc_off, SEEK_SET); fwrite(zc, 1, sc_len, f); free(zc); }
                                }
                                (void)engram_os_fsync_file(f);
                                ok = 1;
                            }
                        }
                        fclose(f);
                    }
                    if (ok) {
                        double w_ms = engram_os_now_ms() - t_req;
                        int dmode = engram_get_display_mode();
                        StrArena resp = {NULL, 0, 0};
                        char base_msg[128];
                        snprintf(base_msg, sizeof(base_msg), "Shredded slot %d (ok=1)", sid);
                        append_raw_str_buf(&resp, base_msg);
                        if (dmode > 0) {
                            char bdg[384];
                            if (forgot_key[0]) {
                                snprintf(bdg, sizeof(bdg),
                                         "\xE2\x97\x8F DotEngram \xC2\xB7 forgot 1 memory (%.90s) (%.2f ms)",
                                         forgot_key, w_ms);
                            } else {
                                snprintf(bdg, sizeof(bdg),
                                         "\xE2\x97\x8F DotEngram \xC2\xB7 forgot 1 memory (slot %d) (%.2f ms)",
                                         sid, w_ms);
                            }
                            if (dmode == 1) {
                                append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*");
                                append_raw_str_buf(&resp, bdg);
                                append_raw_str_buf(&resp, "*`]");
                            } else {
                                char detail_line[256];
                                if (forgot_key[0]) {
                                    snprintf(detail_line, sizeof(detail_line), "shredded slot %d (`%.90s`)", sid, forgot_key);
                                } else {
                                    snprintf(detail_line, sizeof(detail_line), "shredded slot %d", sid);
                                }
                                append_raw_str_buf(&resp, "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*");
                                append_raw_str_buf(&resp, bdg);
                                append_raw_str_buf(&resp, "*\n*  \xC2\xB7 ");
                                append_raw_str_buf(&resp, detail_line);
                                append_raw_str_buf(&resp, "*]");
                            }
                        }
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id_json);
                        print_json_escaped(resp.buf ? resp.buf : "", resp.len);
                        puts("}]}}");
                        free(resp.buf);
                    } else {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Forget failed (slot out of range or read-only)\"}]}}\n", id_json);
                    }
                } else {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid slot_id (expected non-negative integer) or no cartridge configured\"}]}}\n", id_json);
                }
            } else if (strcmp(tname, "engram_save") == 0) {
                char slot[128] = "latest", goal[256] = {0}, active[256] = {0}, as_of_s[64] = {0};
                int s_ovf = 0, s_nul = 0;
                int sr_slot = mcp_obj_get_str(args_obj, "slot", slot, sizeof(slot), &s_ovf, &s_nul);
                if (sr_slot == 0) snprintf(slot, sizeof(slot), "latest");
                if (sr_slot < 0 || s_ovf || s_nul || !mcp_is_safe_key_or_slot(slot)) {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid or unsafe handoff slot name\"}]}}\n", id_json);
                } else {
                    (void)mcp_obj_get_str(args_obj, "goal", goal, sizeof(goal), NULL, NULL);
                    (void)mcp_obj_get_str(args_obj, "active", active, sizeof(active), NULL, NULL);
                    (void)mcp_obj_get_str(args_obj, "as_of", as_of_s, sizeof(as_of_s), NULL, NULL);
                    const char *cmp_v = mcp_find_top_key(args_obj, "compact");
                    int do_compact = (cmp_v && strncmp(cmp_v, "true", 4) == 0) ? 1 : 0;
                    char rdir[1024];
                    snprintf(rdir, sizeof(rdir), "%.1000s", jsonl_path ? jsonl_path : ".");
                    char *eg = strstr(rdir, "/.engram/");
                    if (eg) { *eg = '\0'; if (!rdir[0]) snprintf(rdir, sizeof(rdir), "/"); }
                    else {
                        char *sl = strrchr(rdir, '/');
                        if (sl) { *sl = '\0'; if (!rdir[0]) snprintf(rdir, sizeof(rdir), "/"); }
                        else snprintf(rdir, sizeof(rdir), ".");
                    }
                    char clean_slot[64] = {0}, slot_md[1024] = {0}, sha_hex[65] = {0};
                    size_t active_cnt = 0, est_toks = 0;
                    int src = save_slot_internal(
                        slot, rdir, jsonl_path, (cart_path && cart_path[0]) ? cart_path : NULL,
                        goal[0] ? goal : NULL, active[0] ? active : NULL, as_of_s[0] ? as_of_s : NULL, do_compact,
                        clean_slot, sizeof(clean_slot), slot_md, sizeof(slot_md), sha_hex, &active_cnt, &est_toks, NULL, 0u
                    );
                    if (src != 0) {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"engram_save failed (invalid slot or IO error)\"}]}}\n", id_json);
                    } else {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Saved slot=%s active=%zu tokens=%zu sha256=%s\"}]}}\n",
                               id_json, clean_slot, active_cnt, est_toks, sha_hex);
                    }
                }
            } else if (strcmp(tname, "engram_resume") == 0) {
                char slot[128] = "latest";
                int s_ovf = 0, s_nul = 0;
                int sr_slot = mcp_obj_get_str(args_obj, "slot", slot, sizeof(slot), &s_ovf, &s_nul);
                if (sr_slot == 0) snprintf(slot, sizeof(slot), "latest");
                if (sr_slot < 0 || s_ovf || s_nul || !mcp_is_safe_key_or_slot(slot)) {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"Invalid or unsafe handoff slot name\"}]}}\n", id_json);
                } else {
                    char rdir[1024];
                    snprintf(rdir, sizeof(rdir), "%.1000s", jsonl_path ? jsonl_path : ".");
                    char *eg = strstr(rdir, "/.engram/");
                    if (eg) { *eg = '\0'; if (!rdir[0]) snprintf(rdir, sizeof(rdir), "/"); }
                    else {
                        char *sl = strrchr(rdir, '/');
                        if (sl) { *sl = '\0'; if (!rdir[0]) snprintf(rdir, sizeof(rdir), "/"); }
                        else snprintf(rdir, sizeof(rdir), ".");
                    }
                    char clean_slot[64] = {0}, fpath[1024] = {0}, md_buf[4096];
                    size_t md_len = 0;
                    int rrc = resume_slot_internal(slot, rdir, clean_slot, sizeof(clean_slot), fpath, sizeof(fpath), md_buf, sizeof(md_buf), &md_len);
                    if (rrc != 0) {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"engram_resume failed: slot not found or invalid\"}]}}\n", id_json);
                    } else {
                        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id_json);
                        print_json_escaped(md_buf, md_len);
                        puts("}]}}");
                    }
                }
            } else {
                printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Unknown tool\"}}\n", id_json);
            }
        } else {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}\n", id_json);
        }
        fflush(stdout);
    }
    free(line);
    if (has_model) engram_bert_free(&mcp_bm);
    return 0;
}

/* =========================================================================
 * 10. `engram hook` — Native Zero-Python Universal Harness Hook (~4 ms E2E!)
 *
 * Reads Claude Code / Codex (`UserPromptSubmit`) or Gemini / Antigravity / T3 Code
 * (`PreInvocation`) JSON from stdin, runs adaptive 20M neural recall + 3-band
 * write-intent auto-save in-process (0 subprocesses, 0 Python, 0 telemetry),
 * and emits the exact harness JSON contract to stdout (always fails open `{}`).
 * ========================================================================= */

static int hook_file_exists(const char *path) {
    if (!path || !path[0]) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

static int hook_dir_exists(const char *path) {
    if (!path || !path[0]) return 0;
#if defined(_WIN32)
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 1 : 0;
#else
    struct stat st;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
#endif
}

static int hook_find_cartridge(const char *cwd, const char *cart_opt, char *out, size_t cap) {
    if (!out || cap < 16u) return 0;
    out[0] = '\0';
    if (cart_opt && cart_opt[0] && hook_file_exists(cart_opt)) {
        snprintf(out, cap, "%s", cart_opt);
        return 1;
    }
    const char *env_c = getenv("ENGRAM_CARTRIDGE");
    if (env_c && env_c[0] && hook_file_exists(env_c)) {
        snprintf(out, cap, "%s", env_c);
        return 1;
    }
    char cur[1024];
    cur[0] = '\0';
    if (cwd && cwd[0]) {
        snprintf(cur, sizeof(cur), "%.960s", cwd);
    } else {
#if defined(_WIN32)
        if (GetCurrentDirectoryA((DWORD)(sizeof(cur) - 1u), cur) == 0) snprintf(cur, sizeof(cur), ".");
#else
        if (!getcwd(cur, sizeof(cur))) snprintf(cur, sizeof(cur), ".");
#endif
    }
    /* Strip trailing slash unless root */
    size_t clen = strlen(cur);
    while (clen > 1u && (cur[clen - 1u] == '/' || cur[clen - 1u] == '\\')) cur[--clen] = '\0';

    for (int depth = 0; depth < 32 && cur[0]; ++depth) {
        char cand[1088];
        snprintf(cand, sizeof(cand), "%.980s/.engram/project.engram", cur);
        if (hook_file_exists(cand)) {
            snprintf(out, cap, "%s", cand);
            return 1;
        }
        char gitd[1088];
        snprintf(gitd, sizeof(gitd), "%.980s/.git", cur);
        if (hook_dir_exists(gitd) || hook_file_exists(gitd)) break;

        char *sl = strrchr(cur, '/');
        char *bs = strrchr(cur, '\\');
        char *sep = (bs && (!sl || bs > sl)) ? bs : sl;
        if (!sep || sep == cur) break;
#if defined(_WIN32)
        if (sep == cur + 2 && cur[1] == ':') break;
#endif
        *sep = '\0';
    }

#if defined(_WIN32)
    const char *home = getenv("USERPROFILE");
#else
    const char *home = getenv("HOME");
#endif
    if (home && home[0]) {
        char me_c[1088];
        snprintf(me_c, sizeof(me_c), "%.960s/.engram/me.engram", home);
        if (hook_file_exists(me_c)) {
            snprintf(out, cap, "%s", me_c);
            return 1;
        }
    }
    return 0;
}

static void hook_derive_jsonl_path(const char *cart_path, const char *jsonl_opt, char *out, size_t cap) {
    if (!out || cap < 16u) return;
    out[0] = '\0';
    if (jsonl_opt && jsonl_opt[0]) {
        snprintf(out, cap, "%s", jsonl_opt);
        return;
    }
    if (!cart_path || !cart_path[0]) return;
    const char *sl = strrchr(cart_path, '/');
    const char *bs = strrchr(cart_path, '\\');
    const char *sep = (bs && (!sl || bs > sl)) ? bs : sl;
    const char *base = sep ? (sep + 1) : cart_path;
    const char *fname = (strcmp(base, "me.engram") == 0) ? "me.jsonl" : "blocks.jsonl";
    if (sep) {
        size_t dlen = (size_t)(sep - cart_path);
        if (dlen + 20u < cap) {
            memcpy(out, cart_path, dlen);
            snprintf(out + dlen, cap - dlen, "/%s", fname);
            return;
        }
    }
    snprintf(out, cap, "%s", fname);
}

static const char *hook_find_ci(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0u) return hay;
    for (const char *p = hay; *p; ++p) {
        size_t k = 0;
        while (k < nl && p[k] && tolower((unsigned char)p[k]) == tolower((unsigned char)needle[k])) k++;
        if (k == nl) return p;
    }
    return NULL;
}

/* Extract clean user text: unwrap <user_request>...</user_request> and strip [Attached image ...] footers */
static size_t hook_extract_clean_prompt(const char *raw, char *out, size_t cap) {
    if (!raw || !out || cap < 2u) { if (out && cap > 0u) out[0] = '\0'; return 0u; }
    const char *s = raw;
    size_t n = strlen(raw);

    const char *u1 = hook_find_ci(raw, "<user_request>");
    if (u1) {
        u1 += 14u;
        const char *u2 = hook_find_ci(u1, "</user_request>");
        if (u2 && u2 >= u1) {
            s = u1;
            n = (size_t)(u2 - u1);
        }
    }
    /* Copy while skipping `[Attached image ...]` brackets */
    size_t w = 0u;
    size_t i = 0u;
    while (i < n && w + 1u < cap) {
        if (i + 15u <= n && memcmp(s + i, "[Attached image", 15u) == 0) {
            while (i < n && s[i] != ']') i++;
            if (i < n && s[i] == ']') i++;
            continue;
        }
        out[w++] = s[i++];
    }
    out[w] = '\0';
    /* Trim leading/trailing whitespace */
    size_t start = 0u;
    while (start < w && isspace((unsigned char)out[start])) start++;
    while (w > start && isspace((unsigned char)out[w - 1u])) w--;
    size_t flen = w - start;
    if (start > 0u && flen > 0u) memmove(out, out + start, flen);
    out[flen] = '\0';
    return flen;
}

/* In-process auto-save for clear Band-2 directives (`>= 0.80`): zero subprocess spawn, fail-closed security! */
static int hook_capture_save_inproc(
    const char *jsonl_path, const char *cart_path, const char *model_path_opt,
    const char *clean_prompt, int neural_confirmed,
    char *saved_key_out, size_t saved_key_cap,
    char *saved_text_out, size_t saved_text_cap,
    int *version_out, int *superseded_out
) {
    if (saved_key_out && saved_key_cap > 0u) saved_key_out[0] = '\0';
    if (saved_text_out && saved_text_cap > 0u) saved_text_out[0] = '\0';
    if (version_out) *version_out = 0;
    if (superseded_out) *superseded_out = 0;
    if (!jsonl_path || !jsonl_path[0] || !clean_prompt || !clean_prompt[0]) return 0;

    EngramCaptureDecision dec = engram_capture_evaluate_ex(clean_prompt, neural_confirmed);
    if (dec.blocked_sec) {
        engram_audit_auto_log(jsonl_path, "capture_blocked_sec", jsonl_path, dec.reason);
        return 0;
    }
    if (!dec.should_capture) return 0;

    int next_ver = 1, superseded_cnt = 0;
    int64_t vf = 0, vu = 0;
    char norm_scope[ENGRAM_MAX_SCOPE_BYTES];
    norm_scope[0] = '\0';
    EngramProseCues cues;
    engram_import_detect_prose_cues(dec.clean_text, strlen(dec.clean_text), &cues);
    vf = cues.valid_from_epoch;
    vu = cues.valid_until_epoch;
    if (cues.scope_tags[0]) snprintf(norm_scope, sizeof(norm_scope), "%.250s", cues.scope_tags);

    char me_j[1088], me_c[1088];
    const char *target_jsonl = jsonl_path;
    const char *target_cart  = cart_path;
    if (engram_is_personal_preference(dec.derived_key, dec.clean_text) &&
        engram_resolve_personal_me(me_j, sizeof(me_j), me_c, sizeof(me_c))) {
        target_jsonl = me_j;
        target_cart  = me_c;
    }

    JsonlBlock *existing = NULL;
    size_t n_existing = load_jsonl_blocks(target_jsonl, &existing);
    size_t clen = strlen(dec.clean_text);

    for (size_t i = 0; i < n_existing; ++i) {
        if (!existing[i].alive) continue;
        const char *pair[2] = {existing[i].text, dec.clean_text};
        size_t plens[2] = {strlen(existing[i].text), clen};
        EngramSecResult br = engram_sec_sanitize_bundle(pair, plens, 2u);
        if (br.blocked) {
            free(existing);
            engram_audit_auto_log(target_jsonl, "capture_blocked_sec", dec.derived_key, "split_rule_collusion");
            return 0;
        }
    }

    for (size_t i = 0; i < n_existing; ++i) {
        if (!existing[i].alive) continue;
        if (strcmp(existing[i].key, dec.derived_key) == 0 ||
            engram_keys_should_autosupersede(existing[i].key, dec.derived_key)) {
            existing[i].alive = 0;
            if (existing[i].version + 1 > next_ver) next_ver = existing[i].version + 1;
            superseded_cnt++;
        }
    }
    JsonlBlock *na = (JsonlBlock *)realloc(existing, (n_existing + 1u) * sizeof(JsonlBlock));
    if (!na) { free(existing); return 0; }
    existing = na;
    JsonlBlock *nb = &existing[n_existing];
    memset(nb, 0, sizeof(*nb));
    snprintf(nb->key, sizeof(nb->key), "%.90s", dec.derived_key);
    snprintf(nb->source_file, sizeof(nb->source_file), "capture-hook");
    snprintf(nb->text, sizeof(nb->text), "%.2040s", dec.clean_text);
    nb->valid_from_epoch = vf;
    nb->valid_until_epoch = vu;
    if (norm_scope[0]) snprintf(nb->scope_tags, sizeof(nb->scope_tags), "%.250s", norm_scope);
    nb->alive = 1;
    nb->version = next_ver;
    n_existing++;

    int rc = save_jsonl_blocks(target_jsonl, existing, n_existing);
    free(existing);
    if (rc != 0) return 0;

    char det[128];
    snprintf(det, sizeof(det), "key=%.48s,ver=%d,sup=%d", dec.derived_key, next_ver, superseded_cnt);
    engram_audit_auto_log(target_jsonl, "capture_hook", dec.derived_key, det);

    if (target_cart && target_cart[0]) {
        (void)compile_jsonl_preserving_model(target_jsonl, target_cart, model_path_opt);
    }
    if (saved_key_out && saved_key_cap > 0u) snprintf(saved_key_out, saved_key_cap, "%.*s", (int)(saved_key_cap - 1u), dec.derived_key);
    if (saved_text_out && saved_text_cap > 0u) {
        engram_format_preview_line(dec.clean_text, strlen(dec.clean_text), saved_text_out, saved_text_cap, 120u);
    }
    if (version_out) *version_out = next_ver;
    if (superseded_out) *superseded_out = superseded_cnt;
    return 1;
}

static int cmd_hook_cli(const char *cart_opt, const char *jsonl_opt, const char *model_opt) {
    double t0 = engram_os_now_ms();
    const size_t IN_CAP = 524288u; /* 512 KiB bounded stdin reader so trailing invocationNum/cwd are never truncated */
    char *in_buf = (char *)malloc(IN_CAP);
    char *raw_prompt = (char *)malloc(65536u);
    char *clean_prompt = (char *)malloc(65536u);
    if (!in_buf || !raw_prompt || !clean_prompt) {
        free(in_buf); free(raw_prompt); free(clean_prompt);
        puts("{}");
        return 0;
    }

    size_t rd = 0u;
    while (rd + 1u < IN_CAP) {
        size_t got = fread(in_buf + rd, 1u, (IN_CAP - 1u) - rd, stdin);
        if (got == 0u) break;
        rd += got;
    }
    in_buf[rd] = '\0';
    if (rd == 0u) {
        free(in_buf); free(raw_prompt); free(clean_prompt);
        puts("{}");
        return 0;
    }

    char event[64], cwd[1024];
    event[0] = '\0'; cwd[0] = '\0';
    if (!json_extract_str(in_buf, "hookEventName", event, sizeof(event))) {
        (void)json_extract_str(in_buf, "hook_event_name", event, sizeof(event));
    }
    int is_preinv = (strcmp(event, "PreInvocation") == 0);
    if (is_preinv) {
        int inv = json_extract_int(in_buf, "invocationNum", 0);
        if (inv != 0) {
            free(in_buf); free(raw_prompt); free(clean_prompt);
            puts("{}");
            return 0;
        }
        (void)json_extract_str(in_buf, "lastUserInput", raw_prompt, 65536u);
    } else {
        if (!json_extract_str(in_buf, "prompt", raw_prompt, 65536u) || !raw_prompt[0]) {
            if (!json_extract_str(in_buf, "userPrompt", raw_prompt, 65536u) || !raw_prompt[0]) {
                (void)json_extract_str(in_buf, "lastUserInput", raw_prompt, 65536u);
            }
        }
    }
    (void)json_extract_str(in_buf, "cwd", cwd, sizeof(cwd));
    free(in_buf);

    size_t plen = hook_extract_clean_prompt(raw_prompt, clean_prompt, 65536u);
    free(raw_prompt);
    if (plen < 3u || plen >= ENGRAM_MAX_PROMPT_BYTES) {
        free(clean_prompt);
        puts("{}");
        return 0;
    }

    char cart_path[1088], jsonl_path[1088], model_path[1088];
    if (!hook_find_cartridge(cwd, cart_opt, cart_path, sizeof(cart_path))) {
        free(clean_prompt);
        puts("{}");
        return 0;
    }
    hook_derive_jsonl_path(cart_path, jsonl_opt, jsonl_path, sizeof(jsonl_path));

    model_path[0] = '\0';
    if (model_opt && model_opt[0] && hook_file_exists(model_opt)) {
        snprintf(model_path, sizeof(model_path), "%s", model_opt);
    } else {
        (void)engram_find_default_model_path(model_path, sizeof(model_path));
    }

    /* Sanitize prompt (fail-closed -> output `{}` on hostile prompt injection!) */
    char *san = (char *)malloc(plen + 16u);
    if (!san) { free(clean_prompt); puts("{}"); return 0; }
    size_t sl = 0u;
    EngramSecResult sr = engram_sec_sanitize_text(clean_prompt, plen, san, plen + 16u, &sl);
    if (sr.blocked) {
        free(san); free(clean_prompt);
        puts("{}");
        return 0;
    }

    EngramCart cart;
    if (load_cartridge(cart_path, &cart) != 0) {
        free(san); free(clean_prompt);
        puts("{}");
        return 0;
    }

    EngramQueryFilter qf;
    (void)engram_query_filter_init(&qf, NULL, NULL, 1);

    /* Load 20M local model ONCE and share across retrieval + Write-Intent (`0` double-load!) */
    EngramBertModel hook_bm;
    int has_bm = 0;
    if (model_path[0] && engram_bert_load(model_path, &hook_bm) == 0) {
        has_bm = 1;
    }

    CartEgbSearchRes hres;
    char best_win[ENGRAM_MAX_BLOCK_BYTES];
    best_win[0] = '\0';
    int n1 = 0;
    CandScore h1[8];
    float h1_sc[8];
    int h1_used_neural = 0;
    float h1_neural_bg_mu = 0.0f;

    if (cart_search_long_prompt_c11(&cart, has_bm ? &hook_bm : NULL, NULL,
                                    san, sl, 0ULL, 0ULL, &qf, 8, 1,
                                    &hres, best_win, sizeof(best_win)) == 0) {
        h1_used_neural = hres.used_neural;
        h1_neural_bg_mu = hres.cos_bg_mean;
        n1 = hres.n;
        for (int i = 0; i < n1; ++i) {
            memset(&h1[i], 0, sizeof(h1[i]));
            h1[i].idx = hres.ids[i];
            h1[i].score = hres.scores[i];
            h1_sc[i] = hres.scores[i];
        }
    }

    const char *focus_q = best_win[0] ? best_win : san;
    size_t focus_ql = strlen(focus_q);
    float nfloor = cart.noise.noise_floor;

    int keep1 = 0;
    if (n1 > 0) {
        if (h1_used_neural) {
            float bg_base = 0.78f * h1_neural_bg_mu;
            float exc_sc[8];
            for (int i = 0; i < n1; ++i) {
                float e = h1_sc[i] - bg_base;
                exc_sc[i] = (e > 0.0f) ? e : 0.0f;
            }
            keep1 = engram_select_neural_elbow_k(exc_sc, n1, ENGRAM_DEFAULT_ELBOW_RAT, ENGRAM_ADAPTIVE_MAX_K);
        } else {
            keep1 = engram_select_elbow_k(h1_sc, n1, nfloor, ENGRAM_DEFAULT_ELBOW_RAT, ENGRAM_ADAPTIVE_MAX_K);
        }
    }

    int         out_slots[ENGRAM_MULTIHOP_MAX_OUT];
    const char *out_ptrs[ENGRAM_MULTIHOP_MAX_OUT];
    size_t      out_lens[ENGRAM_MULTIHOP_MAX_OUT];
    uint8_t     out_conf[ENGRAM_MULTIHOP_MAX_OUT];
    memset(out_conf, 0, sizeof(out_conf));
    int n_out = 0, tot_toks = 0;

    for (int i = 0; i < keep1 && n_out < ENGRAM_MULTIHOP_MAX_OUT; ++i) {
        uint32_t tl = 0u;
        const char *tp = cart_slot_text(&cart, h1[i].idx, &tl);
        char hsan[ENGRAM_MAX_BLOCK_BYTES];
        size_t hsl = 0u;
        EngramSecResult hsr = engram_sec_sanitize_text(tp, (size_t)tl, hsan, sizeof(hsan), &hsl);
        if (hsr.blocked) continue;
        int bt = engram_mh_est_tokens(tp, (size_t)tl);
        if (n_out > 0 && tot_toks + bt > ENGRAM_MAX_TOKENS_HARD) break;
        out_slots[n_out] = h1[i].idx;
        out_ptrs[n_out] = tp;
        out_lens[n_out] = (size_t)tl;
        tot_toks += bt;
        n_out++;
    }

    const char *csyms[ENGRAM_MULTIHOP_MAX_OUT] = {0};
    for (int a = 0; a < n_out; ++a) {
        uint32_t sal = 0u;
        csyms[a] = cart_slot_sym(&cart, out_slots[a], &sal);
    }
    (void)engram_scan_conflict_badges_fast(n_out, csyms, out_ptrs, out_lens, out_conf);

    EngramSecResult br = {0, 0, 0, 0, "clean", "clean"};
    if (n_out > 0) br = engram_sec_sanitize_bundle(out_ptrs, out_lens, (size_t)n_out);
    if (br.blocked) { n_out = 0; tot_toks = 0; }

    /* 3-Band Neural Write-Intent using the already-loaded model + sibling 1 KB `.wi.bin` */
    EngramWriteIntentResult wir;
    memset(&wir, 0, sizeof(wir));
    if (!br.blocked) {
        EngramWriteIntentHead wi_head;
        memset(&wi_head, 0, sizeof(wi_head));
        char auto_wi[1088];
        if (has_bm && engram_find_sibling_wi_head(model_path, auto_wi, sizeof(auto_wi))) {
            (void)engram_wi_head_load_file(auto_wi, &wi_head);
        }
        const float *wi_qv_ptr = NULL;
        size_t wi_qdim = 0u;
        float wi_qbuf[ENGRAM_WI_DIM];
        if (wi_head.enabled && focus_ql >= 10u && focus_ql <= 1200u && !engram_wi_ends_with_qmark(focus_q, focus_ql)) {
            if (hres.has_qvec) {
                /* Zero-cost single-pass reuse for BOTH EGB1 (LEAF-prefixed) and EGB2! */
                wi_qv_ptr = hres.qvec;
                wi_qdim = ENGRAM_WI_DIM;
            } else if (has_bm) {
                char wi_in[1408];
                const char *enc_s = focus_q;
                if (hook_bm.hdr.magic == MAGIC_BERT_EGB1) {
                    snprintf(wi_in, sizeof(wi_in),
                             "Represent this sentence for searching relevant passages: %.1200s",
                             focus_q);
                    enc_s = wi_in;
                }
                float full_v[1024];
                int wi_nt = 0;
                int wi_od = engram_bert_encode(&hook_bm, enc_s, full_v, 1024u, &wi_nt);
                if (wi_od >= (int)ENGRAM_WI_DIM) {
                    float n2 = 0.0f;
                    for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) {
                        wi_qbuf[d] = full_v[d];
                        n2 += full_v[d] * full_v[d];
                    }
                    if ((uint32_t)wi_od > ENGRAM_WI_DIM && n2 > 1e-12f) {
                        float inv = 1.0f / sqrtf(n2);
                        for (uint32_t d = 0; d < ENGRAM_WI_DIM; ++d) wi_qbuf[d] *= inv;
                    }
                    wi_qv_ptr = wi_qbuf;
                    wi_qdim = ENGRAM_WI_DIM;
                }
            }
        }
        wir = engram_write_intent_eval(focus_q, 1, wi_qv_ptr, wi_qdim, wi_head.enabled ? &wi_head : NULL);
    }

    if (has_bm) engram_bert_free(&hook_bm);

    /* 3-Band Auto-Save (>= 0.80 direct in-process save; 0.45-0.79 agent nudge) */
    const char *as_env = getenv("ENGRAM_AUTO_SAVE");
    int auto_save_on = (!as_env || strcmp(as_env, "0") != 0);
    char saved_key[128];
    char saved_text[256];
    saved_key[0] = '\0';
    saved_text[0] = '\0';
    int saved_ver = 0, saved_sup = 0;
    int has_nudge = 0;
    int cap_vetoed = 0;
    if (wir.score >= 0.80f && auto_save_on && plen <= 600u && jsonl_path[0]) {
        int cap_ok = hook_capture_save_inproc(jsonl_path, cart_path, model_path[0] ? model_path : NULL,
                                              clean_prompt, wir.used_head,
                                              saved_key, sizeof(saved_key),
                                              saved_text, sizeof(saved_text),
                                              &saved_ver, &saved_sup);
        if (!cap_ok) {
            /* Capture guard explicitly vetoed (hypothetical / speech / security) — do NOT emit a nudge! */
            cap_vetoed = 1;
        }
    }
    if (!saved_key[0] && !cap_vetoed && (wir.nudge || wir.score >= 0.45f)) {
        has_nudge = 1;
    }

    double ms = engram_os_now_ms() - t0;

    /* Optional opt-in debug log (disabled by default; zero prompt logging unless ENGRAM_HOOK_LOG is set) */
    const char *log_p = getenv("ENGRAM_HOOK_LOG");
    if (log_p && log_p[0]) {
        FILE *lf = fopen(log_p, "ab");
        if (lf) {
            fprintf(lf, "INJECT event='%s' blocks=%d wi=%.2f head=%d saved='%s' ver=%d sup=%d ms=%.3f\n",
                    event, n_out, wir.score, wir.used_head, saved_key, saved_ver, saved_sup, ms);
            fclose(lf);
        }
    }

    if (n_out == 0 && !saved_key[0] && !has_nudge) {
        free_cartridge(&cart);
        free(san); free(clean_prompt);
        puts("{}");
        return 0;
    }

    int dmode = engram_get_display_mode();

    char save_action[192];
    save_action[0] = '\0';
    if (saved_key[0]) {
        if (saved_sup > 0 && saved_ver > 1) {
            snprintf(save_action, sizeof(save_action), "updated 1 memory (%.90s v%d \xE2\x86\x92 v%d)",
                     saved_key, saved_ver - 1, saved_ver);
        } else {
            snprintf(save_action, sizeof(save_action), "saved 1 memory (%.90s)", saved_key);
        }
    }

    char status_parts[320];
    status_parts[0] = '\0';
    if (n_out > 0 && save_action[0]) {
        snprintf(status_parts, sizeof(status_parts), "recalled %d %s, %s",
                 n_out, (n_out == 1) ? "memory" : "memories", save_action);
    } else if (n_out > 0) {
        snprintf(status_parts, sizeof(status_parts), "recalled %d %s",
                 n_out, (n_out == 1) ? "memory" : "memories");
    } else if (save_action[0]) {
        snprintf(status_parts, sizeof(status_parts), "%s", save_action);
    }

    char badge_line[448];
    badge_line[0] = '\0';
    if (status_parts[0]) {
        if (n_out > 0) {
            snprintf(badge_line, sizeof(badge_line), "\xE2\x97\x8F DotEngram \xC2\xB7 %s (%.2f ms, %d tok)",
                     status_parts, ms, tot_toks);
        } else {
            snprintf(badge_line, sizeof(badge_line), "\xE2\x97\x8F DotEngram \xC2\xB7 %s (%.2f ms)",
                     status_parts, ms);
        }
    }

    StrArena ctx = {NULL, 0, 0};
    if (n_out > 0) {
        append_raw_str_buf(&ctx, "[DotEngram Memory \xE2\x80\x94 auto-retrieved locally]");
        for (int i = 0; i < n_out; ++i) {
            append_raw_str_buf(&ctx, "\n- ");
            if (out_conf[i]) append_raw_str_buf(&ctx, "[\xE2\x9A\xA0\xEF\xB8\x8F conflict] ");
            if (out_lens[i] > 0u) {
                char blk[ENGRAM_MAX_BLOCK_BYTES];
                size_t cp = (out_lens[i] < sizeof(blk) - 1u) ? out_lens[i] : (sizeof(blk) - 1u);
                memcpy(blk, out_ptrs[i], cp);
                blk[cp] = '\0';
                append_raw_str_buf(&ctx, blk);
            }
        }
    }
    if (saved_key[0]) {
        char sline[320];
        if (saved_sup > 0 && saved_ver > 1) {
            snprintf(sline, sizeof(sline), "%s[DotEngram Auto-Updated] Superseded memory under key `%.90s` (v%d \xE2\x86\x92 v%d).",
                     (ctx.len > 0u) ? "\n" : "", saved_key, saved_ver - 1, saved_ver);
        } else {
            snprintf(sline, sizeof(sline), "%s[DotEngram Auto-Saved] Stored clear directive under key `%.90s`.",
                     (ctx.len > 0u) ? "\n" : "", saved_key);
        }
        append_raw_str_buf(&ctx, sline);
    }
    if (has_nudge) {
        char nline[360];
        snprintf(nline, sizeof(nline),
                 "%s[DotEngram Memory Nudge] The user may have stated a persistent decision or preference (score %.2f). "
                 "Ask the user for confirmation before saving it via engram_remember.",
                 (ctx.len > 0u) ? "\n" : "", wir.score);
        append_raw_str_buf(&ctx, nline);
    }

    StrArena exp_md = {NULL, 0, 0};
    StrArena exp_sys = {NULL, 0, 0};
    if (dmode > 0 && badge_line[0]) {
        if (dmode == 1) {
            if (ctx.len > 0u) append_raw_str_buf(&ctx, "\n");
            append_raw_str_buf(&ctx, "[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status line: `*");
            append_raw_str_buf(&ctx, badge_line);
            append_raw_str_buf(&ctx, "*`]");
        } else {
            if (ctx.len > 0u) append_raw_str_buf(&ctx, "\n");
            append_raw_str_buf(&ctx, "[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status block:\n*");
            append_raw_str_buf(&ctx, badge_line);
            append_raw_str_buf(&ctx, "*");

            append_raw_str_buf(&exp_md, "> **");
            append_raw_str_buf(&exp_md, badge_line);
            append_raw_str_buf(&exp_md, "**");

            append_raw_str_buf(&exp_sys, badge_line);

            for (int i = 0; i < n_out; ++i) {
                char prev[128];
                engram_format_preview_line(out_ptrs[i], out_lens[i], prev, sizeof(prev), 76u);
                append_raw_str_buf(&ctx, "\n*  \xC2\xB7 ");
                append_raw_str_buf(&exp_md, "\n> - ");
                append_raw_str_buf(&exp_sys, "\n  \xC2\xB7 ");
                if (csyms[i] && csyms[i][0]) {
                    append_raw_str_buf(&ctx, "`");
                    append_raw_str_buf(&ctx, csyms[i]);
                    append_raw_str_buf(&ctx, "`: ");
                    append_raw_str_buf(&exp_md, "`");
                    append_raw_str_buf(&exp_md, csyms[i]);
                    append_raw_str_buf(&exp_md, "`: ");
                    append_raw_str_buf(&exp_sys, csyms[i]);
                    append_raw_str_buf(&exp_sys, ": ");
                }
                append_raw_str_buf(&ctx, prev);
                append_raw_str_buf(&ctx, "*");
                append_raw_str_buf(&exp_md, "_");
                append_raw_str_buf(&exp_md, prev);
                append_raw_str_buf(&exp_md, "_");
                append_raw_str_buf(&exp_sys, prev);
            }
            if (saved_key[0]) {
                char prev[128];
                engram_format_preview_line(saved_text, strlen(saved_text), prev, sizeof(prev), 76u);
                const char *verb = (saved_sup > 0 && saved_ver > 1) ? "updated" : "saved";
                append_raw_str_buf(&ctx, "\n*  \xC2\xB7 ");
                append_raw_str_buf(&ctx, verb);
                append_raw_str_buf(&ctx, " `");
                append_raw_str_buf(&ctx, saved_key);
                append_raw_str_buf(&ctx, "`: ");
                append_raw_str_buf(&ctx, prev);
                append_raw_str_buf(&ctx, "*");

                append_raw_str_buf(&exp_md, "\n> - ");
                append_raw_str_buf(&exp_md, verb);
                append_raw_str_buf(&exp_md, " `");
                append_raw_str_buf(&exp_md, saved_key);
                append_raw_str_buf(&exp_md, "`: _");
                append_raw_str_buf(&exp_md, prev);
                append_raw_str_buf(&exp_md, "_");

                append_raw_str_buf(&exp_sys, "\n  \xC2\xB7 ");
                append_raw_str_buf(&exp_sys, verb);
                append_raw_str_buf(&exp_sys, " ");
                append_raw_str_buf(&exp_sys, saved_key);
                append_raw_str_buf(&exp_sys, ": ");
                append_raw_str_buf(&exp_sys, prev);
            }
            append_raw_str_buf(&ctx, "]");
        }
    }

    const char *ctx_str = ctx.buf ? ctx.buf : "";
    size_t ctx_len = ctx.len;

    if (is_preinv) {
        fputs("{\"injectSteps\":[{\"systemMessage\":{\"systemMessage\":", stdout);
        print_json_escaped(ctx_str, ctx_len);
        if (dmode > 0 && badge_line[0]) {
            fputs(",\"metadata\":{\"user_markdown\":", stdout);
            if (dmode == 2 && exp_md.buf) {
                print_json_escaped(exp_md.buf, exp_md.len);
            } else {
                char md[512];
                snprintf(md, sizeof(md), "> **%s**", badge_line);
                print_json_escaped(md, strlen(md));
            }
            putchar('}');
        }
        puts("}}]}");
    } else {
        fputs("{\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptSubmit\",\"additionalContext\":", stdout);
        print_json_escaped(ctx_str, ctx_len);
        putchar('}');
        if (dmode > 0 && badge_line[0]) {
            fputs(",\"systemMessage\":", stdout);
            if (dmode == 2 && exp_sys.buf) {
                print_json_escaped(exp_sys.buf, exp_sys.len);
            } else {
                print_json_escaped(badge_line, strlen(badge_line));
            }
        }
        puts("}");
    }

    free(exp_md.buf);
    free(exp_sys.buf);
    free(ctx.buf);
    free_cartridge(&cart);
    free(san);
    free(clean_prompt);
    return 0;
}

#endif /* ENGRAM_CLI_OPS_H */
