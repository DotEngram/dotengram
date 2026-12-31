/*
 * engram_doctor.h — One-Command Pure-C11 Workspace Health Check (`engram doctor [--json]`)
 *
 * Performs 7 deterministic production health checks in < 20 ms:
 *   1. CRT3 cartridge header + NFL1 self-calibrating noise floor validity
 *   2. SOC2 SHA-256 hash-chained `.engram/audit.jsonl` integrity
 *   3. Optional `--org` Ed25519 signature verification
 *   4. `.engram/usage.bin` (`USG1`) telemetry + `.engram/.gitignore` hygiene
 *   5. Orphan `*.tmp` / `*.kvc.tmp` / stale `.lock` scanner in `.engram/`
 *   6. `engram_hygiene` dry-run duplicate / `[stale-ref]` / `[⚠️ conflict]` counts
 *   7. Optional `--model` `EGB1` (BERT/LEAF) or `ENG2` (SmolLM2) binary header check
 *
 * Pure ISO C11, zero external dependencies, zero VLAs, Win32/MSVC/macOS/Linux portable.
 */

#ifndef ENGRAM_DOCTOR_H
#define ENGRAM_DOCTOR_H

#include "engram_os.h"
#include "engram_hygiene.h"
#include "engram_bert_q4.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#endif

static inline int edoc_ends_with(const char *s, const char *suf) {
    size_t sl = strlen(s), fl = strlen(suf);
    return (sl >= fl && strcmp(s + sl - fl, suf) == 0) ? 1 : 0;
}

/* Scan `.engram/` directory for orphan temporary files (`*.tmp`, `*.kvc.tmp`) */
static inline int engram_doctor_count_orphans(const char *engram_dir, char *first_orphan, size_t first_cap) {
    if (first_orphan && first_cap > 0u) first_orphan[0] = '\0';
    if (!engram_dir || !engram_dir[0]) return 0;
    int cnt = 0;
#if !defined(_WIN32)
    DIR *dp = opendir(engram_dir);
    if (!dp) return 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (edoc_ends_with(de->d_name, ".tmp") || strstr(de->d_name, ".tmp.") != NULL) {
            if (cnt == 0 && first_orphan && first_cap > 0u) {
                size_t cl = strlen(de->d_name);
                if (cl >= first_cap) cl = first_cap - 1u;
                memcpy(first_orphan, de->d_name, cl);
                first_orphan[cl] = '\0';
            }
            cnt++;
        }
    }
    closedir(dp);
#else
    char pat[1088];
    snprintf(pat, sizeof(pat), "%.1020s/*", engram_dir);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    do {
        char nm[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, (int)sizeof(nm), NULL, NULL) <= 0) continue;
        if (nm[0] == '.') continue;
        if (edoc_ends_with(nm, ".tmp") || strstr(nm, ".tmp.") != NULL) {
            if (cnt == 0 && first_orphan && first_cap > 0u) {
                size_t cl = strlen(nm);
                if (cl >= first_cap) cl = first_cap - 1u;
                memcpy(first_orphan, nm, cl);
                first_orphan[cl] = '\0';
            }
            cnt++;
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
#endif
    return cnt;
}

/* Check `.engram/.gitignore` ignores `usage.bin` and `archive.jsonl` */
static inline int engram_doctor_check_gitignore(const char *engram_dir, int *has_usage_out, int *has_archive_out) {
    if (has_usage_out) *has_usage_out = 0;
    if (has_archive_out) *has_archive_out = 0;
    if (!engram_dir || !engram_dir[0]) return 0;
    char gi_path[1088];
    snprintf(gi_path, sizeof(gi_path), "%.1020s/.gitignore", engram_dir);
    FILE *f = fopen(gi_path, "rb");
    if (!f) return 0;
    char buf[4096];
    size_t rd = fread(buf, 1u, sizeof(buf) - 1u, f);
    fclose(f);
    buf[rd] = '\0';
    int hu = (strstr(buf, "usage.bin") != NULL || strstr(buf, "*.bin") != NULL) ? 1 : 0;
    int ha = (strstr(buf, "archive.jsonl") != NULL) ? 1 : 0;
    if (has_usage_out) *has_usage_out = hu;
    if (has_archive_out) *has_archive_out = ha;
    return (hu && ha) ? 1 : 0;
}

/* Check `.engram/usage.bin` (`USG1`) validity: returns 1 = valid, 0 = absent (acceptable before first query), -1 = corrupt */
static inline int engram_doctor_check_usage(const char *engram_dir, uint32_t *cap_out) {
    if (cap_out) *cap_out = 0u;
    if (!engram_dir || !engram_dir[0]) return 0;
    char up[1088];
    snprintf(up, sizeof(up), "%.1020s/usage.bin", engram_dir);
    FILE *f = fopen(up, "rb");
    if (!f) return 0;
    engram_os_fseek64(f, 0, SEEK_END);
    int64_t fsz = engram_os_ftell64(f);
    engram_os_fseek64(f, 0, SEEK_SET);
    EngramUsageHeader hdr;
    size_t rd = fread(&hdr, 1u, sizeof(hdr), f);
    fclose(f);
    if (rd != sizeof(hdr) || hdr.magic != ENGRAM_USAGE_MAGIC || hdr.version != 1u ||
        hdr.capacity < 64u || hdr.capacity > 65536u || (hdr.capacity & (hdr.capacity - 1u)) != 0u) {
        return -1;
    }
    uint64_t need = (uint64_t)sizeof(EngramUsageHeader) + (uint64_t)hdr.capacity * (uint64_t)sizeof(EngramUsageSlot);
    if (fsz < 0 || (uint64_t)fsz < need) return -1;
    if (cap_out) *cap_out = hdr.capacity;
    return 1;
}

/* Safely clean orphan `*.tmp` / `*.tmp.*` regular files inside `.engram/` (never symlinks, never parent dirs!) */
static inline int engram_doctor_clean_orphans(const char *engram_dir) {
    if (!engram_dir || !engram_dir[0]) return 0;
    int removed = 0;
#if !defined(_WIN32)
    DIR *dp = opendir(engram_dir);
    if (!dp) return 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strchr(de->d_name, '/') != NULL || strstr(de->d_name, "..") != NULL) continue;
        if (edoc_ends_with(de->d_name, ".tmp") || strstr(de->d_name, ".tmp.") != NULL) {
            char full[1400];
            snprintf(full, sizeof(full), "%.1020s/%.255s", engram_dir, de->d_name);
            struct stat st;
            if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
                if (engram_os_unlink(full) == ENGRAM_OK) removed++;
            }
        }
    }
    closedir(dp);
#else
    char pat[1088];
    snprintf(pat, sizeof(pat), "%.1020s/*", engram_dir);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    do {
        char nm[512];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, (int)sizeof(nm), NULL, NULL) <= 0) continue;
        if (nm[0] == '.' || strstr(nm, "..") != NULL) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) continue;
        if (edoc_ends_with(nm, ".tmp") || strstr(nm, ".tmp.") != NULL) {
            char full[1400];
            snprintf(full, sizeof(full), "%.1020s/%.255s", engram_dir, nm);
            if (engram_os_unlink(full) == ENGRAM_OK) removed++;
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
#endif
    return removed;
}

/* Safely repair `.engram/.gitignore` so `usage.bin` and `archive.jsonl` are ignored without overwriting custom rules */
static inline int engram_doctor_repair_gitignore(const char *engram_dir) {
    if (!engram_dir || !engram_dir[0]) return 0;
    char gi_path[1088];
    snprintf(gi_path, sizeof(gi_path), "%.1020s/.gitignore", engram_dir);
    char cur[4096];
    size_t clen = 0u;
    FILE *f = fopen(gi_path, "rb");
    if (f) {
        clen = fread(cur, 1u, sizeof(cur) - 256u, f);
        fclose(f);
    }
    cur[clen] = '\0';
    int has_u = (strstr(cur, "usage.bin") != NULL || strstr(cur, "*.bin") != NULL);
    int has_a = (strstr(cur, "archive.jsonl") != NULL);
    if (has_u && has_a) return 0;

    char out[4608];
    size_t w = 0u;
    if (clen == 0u) {
        const char *def_gi = "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n*.engram\n*.bin\n*.head\n*.lease\n*.lock\nusage.bin\narchive.jsonl\n";
        w = strlen(def_gi);
        memcpy(out, def_gi, w + 1u);
    } else {
        memcpy(out, cur, clen);
        w = clen;
        if (w > 0u && out[w - 1u] != '\n') out[w++] = '\n';
        if (!has_u) { memcpy(out + w, "usage.bin\n", 10u); w += 10u; }
        if (!has_a) { memcpy(out + w, "archive.jsonl\n", 14u); w += 14u; }
        out[w] = '\0';
    }
    return (engram_os_write_atomic_durable(gi_path, out, w) == ENGRAM_OK) ? 1 : 0;
}

/* Verify an optional model file (`EGB1` WordPiece BERT/LEAF, `EGB2` SentencePiece XLM-R, or `ENG2` SmolLM2).
 * Returns: 1 = valid EGB1, 2 = valid ENG2, 3 = valid EGB2, 0 = invalid/corrupt, -1 = cannot open. */
static inline int engram_doctor_check_model(
    const char *model_path,
    uint32_t *dim_out,
    uint32_t *layers_out,
    uint32_t *ebits_out,
    uint32_t *lbits_out
) {
    if (dim_out) *dim_out = 0u;
    if (layers_out) *layers_out = 0u;
    if (ebits_out) *ebits_out = 0u;
    if (lbits_out) *lbits_out = 0u;
    if (!model_path || !model_path[0]) return -1;
    FILE *f = fopen(model_path, "rb");
    if (!f) return -1;
    uint32_t mg = 0u;
    size_t rd = fread(&mg, sizeof(mg), 1u, f);
    fclose(f);
    if (rd != 1u) return 0;
    if (mg == MAGIC_BERT_EGB1 || mg == MAGIC_BERT_EGB2) {
        EngramBertModel bm;
        if (engram_bert_load(model_path, &bm) != 0) return 0;
        if (dim_out) *dim_out = (bm.hdr.dense_out_dim > 0u) ? bm.hdr.dense_out_dim : bm.hdr.hidden_size;
        if (layers_out) *layers_out = bm.hdr.n_layers;
        if (ebits_out) *ebits_out = bm.hdr.embed_bits;
        if (lbits_out) *lbits_out = bm.hdr.linear_bits;
        engram_bert_free(&bm);
        return (mg == MAGIC_BERT_EGB2) ? 3 : 1;
    }
    if (mg == 0x454E4732u) { /* "ENG2" SmolLM2 */
        if (dim_out) *dim_out = 256u;
        return 2;
    }
    return 0;
}

#endif /* ENGRAM_DOCTOR_H */
