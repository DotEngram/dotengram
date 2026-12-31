/*
 * engram_map.h — Hardened Living Project Architecture Map (`engram map <repo_dir>`, Pure ISO C11)
 *
 * Scans a repository safely across hostile filesystems (16-level deep monorepos, circular
 * directory symlinks via `(st_dev, st_ino)` visited set + `lstat`/Win32 reparse checks,
 * 500-file junk dirs, shell-metacharacter/Unicode filenames, binary files renamed `.py`,
 * `5 MiB` single-line minified `.js`, deleted-file/dir cleanup, and path-traversal rejection)
 * and generates:
 *   - 1 `map_repo_overview` block (module list, total files, detected build/test commands)
 *   - 1 compact `map_mod_<slug>` block per module directory (purpose, key files,
 *     exported symbols/entrypoints, detected build/test commands)
 *
 * Pure ISO C11, zero external dependencies, zero VLAs, Win32/MSVC/macOS/Linux portable.
 */

#ifndef ENGRAM_MAP_H
#define ENGRAM_MAP_H

#include "engram_os.h"
#include "engram_sec.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#else
#ifndef FILE_ATTRIBUTE_REPARSE_POINT
#define FILE_ATTRIBUTE_REPARSE_POINT 0x00000400u
#endif
#endif

#define ENGRAM_MAP_MAX_MODULES        64u
#define ENGRAM_MAP_MAX_FILES_PER_MOD  12u
#define ENGRAM_MAP_MAX_DIR_ENTRIES    256u
#define ENGRAM_MAP_MAX_DEPTH          16u
#define ENGRAM_MAP_MAX_VISITED_DIRS   256u

typedef struct EngramMapModule {
    char   rel_dir[160];      /* e.g., "root", "src/distilling", "billing" */
    char   slug[64];          /* normalized key slug e.g., "src_distilling" */
    size_t file_count;
    char   key_files[220];    /* comma-separated up to 5 key filenames */
    int    n_key_files;
    char   symbols[240];      /* comma-separated up to 6 exported symbols/entrypoints */
    int    n_symbols;
    char   langs[96];         /* detected language tags */
    char   build_cmds[128];   /* detected build/test commands */
    char   purpose[140];      /* heading from README or inferred purpose */
} EngramMapModule;

#if !defined(_WIN32)
typedef struct EngramInodeSet {
    uint64_t dev[ENGRAM_MAP_MAX_VISITED_DIRS];
    uint64_t ino[ENGRAM_MAP_MAX_VISITED_DIRS];
    size_t   count;
} EngramInodeSet;

static inline int emap_inode_add(EngramInodeSet *s, uint64_t d, uint64_t i) {
    for (size_t k = 0; k < s->count; ++k) {
        if (s->dev[k] == d && s->ino[k] == i) return 0; /* cycle or already visited */
    }
    if (s->count >= ENGRAM_MAP_MAX_VISITED_DIRS) return 0;
    s->dev[s->count] = d;
    s->ino[s->count] = i;
    s->count++;
    return 1;
}
#endif

static inline int emap_is_skip_dir(const char *name) {
    if (!name || !name[0] || name[0] == '.') return 1;
    static const char *const SKIP[] = {
        "node_modules", "__pycache__", "artifacts", "runs", "target", "dist",
        "build", "venv", "env", "site-packages", "vendor", "third_party",
        "out", "bin", "obj", "coverage", "htmlcov", "tmp", "temp",
        "bower_components", "Pods", "zig-cache", "cmake-build-debug",
        "cmake-build-release", "bazel-out", "bazel-bin", "DerivedData",
    };
    for (size_t i = 0; i < sizeof(SKIP) / sizeof(SKIP[0]); ++i) {
        if (strcmp(name, SKIP[i]) == 0) return 1;
    }
    return 0;
}

static inline int emap_str_contains_ci(const char *hay, const char *ndl) {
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

/* Strip shell metacharacters, control chars, backticks, quotes, and `$()` from filenames/paths */
static inline void emap_sanitize_display_name(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) return;
    dst[0] = '\0';
    if (!src) return;
    size_t w = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && w + 1u < cap; ++p) {
        unsigned char c = *p;
        if (c < 0x20u || c == 0x7Fu) {
            if (w > 0u && dst[w - 1u] != '_') dst[w++] = '_';
            continue;
        }
        if (c == '`' || c == '$' || c == ';' || c == '|' || c == '&' ||
            c == '<' || c == '>' || c == '"' || c == '\'' || c == '(' || c == ')' || c == '\\') {
            if (w > 0u && dst[w - 1u] != '_') dst[w++] = '_';
            continue;
        }
        if (c >= 0x80u) {
            /* Keep valid UTF-8 printable bytes cleanly without breaking multibyte safety */
            dst[w++] = (char)c;
        } else {
            dst[w++] = (char)c;
        }
    }
    while (w > 0u && (dst[w - 1u] == ' ' || dst[w - 1u] == '_')) w--;
    dst[w] = '\0';
    if (w == 0u) snprintf(dst, cap, "sanitized_entry");
}

/* Validate relative path from `--changed-files` (blocks `..` traversal, absolute paths, drive letters, controls) */
static inline int emap_is_safe_rel_path(const char *p) {
    if (!p || !p[0]) return 0;
    size_t n = strlen(p);
    if (n >= 220u) return 0;
    if (p[0] == '/' || p[0] == '\\') return 0;
    if (n >= 2u && isalpha((unsigned char)p[0]) && p[1] == ':') return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x20u || c == 0x7Fu) return 0;
        if (c == '.' && i + 1u < n && p[i + 1u] == '.') {
            int left_ok = (i == 0u || p[i - 1u] == '/' || p[i - 1u] == '\\');
            int right_ok = (i + 2u == n || p[i + 2u] == '/' || p[i + 2u] == '\\');
            if (left_ok && right_ok) return 0;
        }
    }
    return 1;
}

static inline void emap_append_csv_unique(char *dst, size_t cap, int *cnt, int max_items, const char *item) {
    if (!dst || !item || !item[0] || (cnt && *cnt >= max_items)) return;
    if (strstr(dst, item) != NULL) return;
    size_t cur = strlen(dst);
    size_t il = strlen(item);
    size_t sep = (cur > 0u) ? 2u : 0u;
    if (cur + sep + il + 1u >= cap) return;
    if (sep) { dst[cur++] = ','; dst[cur++] = ' '; }
    memcpy(dst + cur, item, il);
    dst[cur + il] = '\0';
    if (cnt) (*cnt)++;
}

static inline void emap_slugify(const char *rel_dir, char *slug, size_t cap) {
    if (!rel_dir || !rel_dir[0] || strcmp(rel_dir, ".") == 0) {
        snprintf(slug, cap, "root");
        return;
    }
    size_t w = 0;
    for (const char *p = rel_dir; *p && w + 1u < cap; ++p) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) slug[w++] = (char)tolower(c);
        else if (w > 0u && slug[w - 1u] != '_') slug[w++] = '_';
    }
    while (w > 0u && slug[w - 1u] == '_') w--;
    slug[w] = '\0';
    if (w == 0u) snprintf(slug, cap, "root");
}

static inline const char *emap_detect_lang(const char *fname) {
    const char *dot = strrchr(fname, '.');
    if (!dot) return NULL;
    if (strcmp(dot, ".c") == 0 || strcmp(dot, ".h") == 0) return "C11";
    if (strcmp(dot, ".py") == 0) return "Python";
    if (strcmp(dot, ".ts") == 0 || strcmp(dot, ".tsx") == 0) return "TypeScript";
    if (strcmp(dot, ".js") == 0 || strcmp(dot, ".jsx") == 0) return "JS";
    if (strcmp(dot, ".rs") == 0) return "Rust";
    if (strcmp(dot, ".go") == 0) return "Go";
    if (strcmp(dot, ".sh") == 0) return "Shell";
    if (strcmp(dot, ".md") == 0) return "Docs";
    if (strcmp(dot, ".yaml") == 0 || strcmp(dot, ".yml") == 0 || strcmp(dot, ".toml") == 0) return "Config";
    return NULL;
}

static inline int emap_streq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static inline int emap_is_os_junk_name(const char *fname) {
    if (!fname || !fname[0]) return 1;
    if (fname[0] == '.' && fname[1] == '_') return 1; /* macOS AppleDouble `._*` */
    if (emap_streq_ci(fname, ".ds_store") || emap_streq_ci(fname, "thumbs.db") ||
        emap_streq_ci(fname, "desktop.ini") || emap_streq_ci(fname, "icon\r")) {
        return 1;
    }
    return 0;
}

static inline int emap_is_source_file(const char *fname) {
    if (emap_is_os_junk_name(fname)) return 0;
    const char *dot = strrchr(fname, '.');
    if (!dot) return (strcmp(fname, "Makefile") == 0 || strcmp(fname, "Dockerfile") == 0);
    return (strcmp(dot, ".c") == 0 || strcmp(dot, ".h") == 0 || strcmp(dot, ".py") == 0 ||
            strcmp(dot, ".ts") == 0 || strcmp(dot, ".tsx") == 0 || strcmp(dot, ".js") == 0 ||
            strcmp(dot, ".rs") == 0 || strcmp(dot, ".go") == 0 || strcmp(dot, ".sh") == 0 ||
            strcmp(dot, ".md") == 0 || strcmp(dot, ".toml") == 0 || strcmp(dot, ".json") == 0 ||
            strcmp(dot, ".yaml") == 0 || strcmp(dot, ".yml") == 0);
}

static inline void emap_detect_build_cmd(const char *fname, char *cmds, size_t cap) {
    int dummy = 0;
    if (strcmp(fname, "Makefile") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "make");
    else if (strcmp(fname, "pyproject.toml") == 0 || strcmp(fname, "pytest.ini") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "pytest");
    else if (strcmp(fname, "package.json") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "npm test");
    else if (strcmp(fname, "Cargo.toml") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "cargo test");
    else if (strcmp(fname, "go.mod") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "go test ./...");
    else if (strcmp(fname, "CMakeLists.txt") == 0) emap_append_csv_unique(cmds, cap, &dummy, 6, "cmake --build");
    else if (strncmp(fname, "test_", 5) == 0 && strstr(fname, ".py")) emap_append_csv_unique(cmds, cap, &dummy, 6, "pytest");
}

static inline int emap_is_valid_ident_start(unsigned char c) {
    return isalpha(c) || c == '_';
}

/* Fast 256-byte binary sniffer (blocks `.png`/ELF/ZIP/PDF/NUL-byte files disguised as `.py`/`.c`!) */
static inline int emap_file_is_binary(const char *full_path) {
    FILE *f = fopen(full_path, "rb");
    if (!f) return 1;
    uint8_t probe[256];
    size_t rd = fread(probe, 1u, sizeof(probe), f);
    fclose(f);
    if (rd == 0u) return 0;
    /* Known binary magic prefixes: PNG, ELF, ZIP/DOCX, PDF, GZIP, Mach-O */
    if (rd >= 4u) {
        if ((probe[0] == 0x89u && probe[1] == 'P' && probe[2] == 'N' && probe[3] == 'G') ||
            (probe[0] == 0x7Fu && probe[1] == 'E' && probe[2] == 'L' && probe[3] == 'F') ||
            (probe[0] == 'P' && probe[1] == 'K' && probe[2] == 0x03u && probe[3] == 0x04u) ||
            (probe[0] == '%' && probe[1] == 'P' && probe[2] == 'D' && probe[3] == 'F') ||
            (probe[0] == 0x1Fu && probe[1] == 0x8Bu)) {
            return 1;
        }
    }
    size_t bad = 0;
    for (size_t i = 0; i < rd; ++i) {
        uint8_t b = probe[i];
        if (b == 0x00u) return 1;
        if (b < 0x09u || (b > 0x0Du && b < 0x20u)) bad++;
    }
    return (bad * 10u >= rd * 3u) ? 1 : 0;
}

/* Scan first 4 KiB of a source file for exported symbols/entrypoints or README heading */
static inline void emap_extract_file_hints(const char *full_path, const char *fname, EngramMapModule *mod) {
    FILE *f = fopen(full_path, "rb");
    if (!f) return;
    char buf[4097];
    size_t rd = fread(buf, 1u, 4096u, f);
    fclose(f);
    if (rd == 0u) return;
    if (memchr(buf, '\0', rd) != NULL) return;
    buf[rd] = '\0';

    int is_readme = emap_str_contains_ci(fname, "readme");
    const char *p = buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        while (ll > 0u && (p[ll - 1u] == '\r' || p[ll - 1u] == ' ')) ll--;

        /* Guard against 5 MiB single-line minified JS bundles: skip ultra-long lines immediately */
        if (ll > 512u) {
            if (!eol) break;
            p = eol + 1;
            continue;
        }

        if (is_readme && !mod->purpose[0] && ll >= 3u && p[0] == '#') {
            const char *h = p;
            while (*h == '#' || *h == ' ') h++;
            size_t hl = (size_t)((p + ll) - h);
            if (hl > 110u) hl = 110u;
            if (hl >= 3u) {
                char tmp[128];
                memcpy(tmp, h, hl); tmp[hl] = '\0';
                char clean[128]; size_t cl = 0;
                EngramSecResult sr = engram_sec_sanitize_text(tmp, hl, clean, sizeof(clean), &cl);
                if (!sr.blocked && cl > 0u) snprintf(mod->purpose, sizeof(mod->purpose), "%.110s", clean);
            }
        }

        if (mod->n_symbols < 6 && ll >= 6u) {
            const char *sym_p = NULL;
            if (strncmp(p, "def ", 4) == 0) sym_p = p + 4;
            else if (strncmp(p, "class ", 6) == 0) sym_p = p + 6;
            else if (strncmp(p, "export function ", 16) == 0) sym_p = p + 16;
            else if (strncmp(p, "export class ", 13) == 0) sym_p = p + 13;
            else if (strncmp(p, "export const ", 13) == 0) sym_p = p + 13;
            else if (strncmp(p, "function ", 9) == 0) sym_p = p + 9;
            else if (strncmp(p, "pub fn ", 7) == 0) sym_p = p + 7;
            else if (strncmp(p, "func ", 5) == 0) sym_p = p + 5;
            else if (strncmp(p, "ENGRAM_API ", 11) == 0) {
                const char *lp = (const char *)memchr(p + 11, '(', ll - 11u);
                if (lp && lp > p + 12) {
                    const char *e = lp;
                    while (e > p + 11 && (isalnum((unsigned char)e[-1]) || e[-1] == '_')) e--;
                    if (e < lp) sym_p = e;
                }
            } else if (strstr(p, "int main(") && (const char *)strstr(p, "int main(") < p + ll) {
                emap_append_csv_unique(mod->symbols, sizeof(mod->symbols), &mod->n_symbols, 6, "main");
            }

            if (sym_p && sym_p < p + ll && emap_is_valid_ident_start((unsigned char)*sym_p)) {
                size_t sl = 0;
                while (sym_p + sl < p + ll && (isalnum((unsigned char)sym_p[sl]) || sym_p[sl] == '_') && sl < 40u) sl++;
                if (sl >= 3u && !(sym_p[0] == '_' && sym_p[1] == '_')) {
                    char id[48];
                    memcpy(id, sym_p, sl); id[sl] = '\0';
                    emap_append_csv_unique(mod->symbols, sizeof(mod->symbols), &mod->n_symbols, 6, id);
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

/* Scan a single module directory safely (skips symlinks, binary fakes, junk dirs, and caps entries) */
static inline void emap_scan_single_dir(const char *repo_root, const char *rel_dir, EngramMapModule *mod) {
    memset(mod, 0, sizeof(*mod));
    char safe_rel[160];
    emap_sanitize_display_name((rel_dir && rel_dir[0]) ? rel_dir : "root", safe_rel, sizeof(safe_rel));
    snprintf(mod->rel_dir, sizeof(mod->rel_dir), "%.155s", safe_rel);
    emap_slugify(mod->rel_dir, mod->slug, sizeof(mod->slug));

    char full_dir[1024];
    if (!rel_dir || !rel_dir[0] || strcmp(rel_dir, "root") == 0 || strcmp(rel_dir, ".") == 0) {
        snprintf(full_dir, sizeof(full_dir), "%.900s", repo_root);
    } else {
        if (!emap_is_safe_rel_path(rel_dir)) return;
        snprintf(full_dir, sizeof(full_dir), "%.750s/%.200s", repo_root, rel_dir);
    }

    int lang_cnt = 0;
    size_t inspected = 0;
    size_t seen_entries = 0;

#if defined(_WIN32)
    char pat[1088];
    snprintf(pat, sizeof(pat), "%.1000s\\*", full_dir);
    wchar_t wpat[1088];
    if (engram_utf8_to_wide(pat, wpat, 1088) != ENGRAM_OK) return;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        if (++seen_entries > ENGRAM_MAP_MAX_DIR_ENTRIES) break;
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        char name[300];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, (int)sizeof(name), NULL, NULL) <= 0) continue;
        if (name[0] == '.') continue;
        if (!emap_is_source_file(name)) continue;
        char fpath[1400];
        snprintf(fpath, sizeof(fpath), "%.950s\\%.300s", full_dir, name);
        if (emap_file_is_binary(fpath)) continue;
        char safe_name[128];
        emap_sanitize_display_name(name, safe_name, sizeof(safe_name));
        mod->file_count++;
        emap_detect_build_cmd(name, mod->build_cmds, sizeof(mod->build_cmds));
        const char *lg = emap_detect_lang(name);
        if (lg) emap_append_csv_unique(mod->langs, sizeof(mod->langs), &lang_cnt, 4, lg);
        emap_append_csv_unique(mod->key_files, sizeof(mod->key_files), &mod->n_key_files, 5, safe_name);
        if (inspected < ENGRAM_MAP_MAX_FILES_PER_MOD) {
            emap_extract_file_hints(fpath, name, mod);
            inspected++;
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
#else
    DIR *dp = opendir(full_dir);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (++seen_entries > ENGRAM_MAP_MAX_DIR_ENTRIES) break;
        const char *name = de->d_name;
        if (name[0] == '.') continue;
        char fpath[1400];
        snprintf(fpath, sizeof(fpath), "%.950s/%.300s", full_dir, name);
        struct stat st;
        if (lstat(fpath, &st) != 0) continue;
        if (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode) || !S_ISREG(st.st_mode)) continue;
        if (!emap_is_source_file(name)) continue;
        if (emap_file_is_binary(fpath)) continue;
        char safe_name[128];
        emap_sanitize_display_name(name, safe_name, sizeof(safe_name));
        mod->file_count++;
        emap_detect_build_cmd(name, mod->build_cmds, sizeof(mod->build_cmds));
        const char *lg = emap_detect_lang(name);
        if (lg) emap_append_csv_unique(mod->langs, sizeof(mod->langs), &lang_cnt, 4, lg);
        emap_append_csv_unique(mod->key_files, sizeof(mod->key_files), &mod->n_key_files, 5, safe_name);
        if (inspected < ENGRAM_MAP_MAX_FILES_PER_MOD) {
            emap_extract_file_hints(fpath, name, mod);
            inspected++;
        }
    }
    closedir(dp);
#endif
}

#if !defined(_WIN32)
static inline void emap_walk_posix_dfs(
    const char *repo_root,
    const char *rel_dir,
    unsigned int depth,
    EngramInodeSet *visited,
    EngramMapModule *mods,
    size_t *cnt,
    size_t max_mods
) {
    if (depth > ENGRAM_MAP_MAX_DEPTH || *cnt >= max_mods) return;
    char full_dir[1400];
    if (!rel_dir || !rel_dir[0]) snprintf(full_dir, sizeof(full_dir), "%.900s", repo_root);
    else snprintf(full_dir, sizeof(full_dir), "%.900s/%.450s", repo_root, rel_dir);

    struct stat dst;
    if (lstat(full_dir, &dst) != 0 || S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode)) return;
    if (!emap_inode_add(visited, (uint64_t)dst.st_dev, (uint64_t)dst.st_ino)) return;

    const char *scan_rel = (rel_dir && rel_dir[0]) ? rel_dir : "root";
    emap_scan_single_dir(repo_root, scan_rel, &mods[*cnt]);
    if (mods[*cnt].file_count > 0u) (*cnt)++;
    if (depth >= ENGRAM_MAP_MAX_DEPTH || *cnt >= max_mods) return;

    DIR *dp = opendir(full_dir);
    if (!dp) return;
    struct dirent *de;
    size_t seen = 0;
    while ((de = readdir(dp)) != NULL && *cnt < max_mods) {
        if (++seen > ENGRAM_MAP_MAX_DIR_ENTRIES) break;
        if (emap_is_skip_dir(de->d_name)) continue;
        char child_full[1600];
        snprintf(child_full, sizeof(child_full), "%.1100s/%.250s", full_dir, de->d_name);
        struct stat cst;
        if (lstat(child_full, &cst) != 0 || S_ISLNK(cst.st_mode) || !S_ISDIR(cst.st_mode)) continue;
        char child_rel[460];
        if (!rel_dir || !rel_dir[0]) snprintf(child_rel, sizeof(child_rel), "%.250s", de->d_name);
        else snprintf(child_rel, sizeof(child_rel), "%.220s/%.220s", rel_dir, de->d_name);
        emap_walk_posix_dfs(repo_root, child_rel, depth + 1u, visited, mods, cnt, max_mods);
    }
    closedir(dp);
}
#else
static inline void emap_walk_win32_dfs(
    const char *repo_root,
    const char *rel_dir,
    unsigned int depth,
    size_t *visited_dirs,
    EngramMapModule *mods,
    size_t *cnt,
    size_t max_mods
) {
    if (depth > ENGRAM_MAP_MAX_DEPTH || *cnt >= max_mods || *visited_dirs >= ENGRAM_MAP_MAX_VISITED_DIRS) return;
    (*visited_dirs)++;
    const char *scan_rel = (rel_dir && rel_dir[0]) ? rel_dir : "root";
    emap_scan_single_dir(repo_root, scan_rel, &mods[*cnt]);
    if (mods[*cnt].file_count > 0u) (*cnt)++;
    if (depth >= ENGRAM_MAP_MAX_DEPTH || *cnt >= max_mods) return;

    char pat[1400];
    if (!rel_dir || !rel_dir[0]) snprintf(pat, sizeof(pat), "%.900s\\*", repo_root);
    else snprintf(pat, sizeof(pat), "%.900s\\%.450s\\*", repo_root, rel_dir);
    wchar_t wpat[1400];
    if (engram_utf8_to_wide(pat, wpat, 1400) != ENGRAM_OK) return;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    size_t seen = 0;
    do {
        if (++seen > ENGRAM_MAP_MAX_DIR_ENTRIES) break;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        char name[300];
        if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, (int)sizeof(name), NULL, NULL) <= 0) continue;
        if (emap_is_skip_dir(name)) continue;
        char child_rel[460];
        if (!rel_dir || !rel_dir[0]) snprintf(child_rel, sizeof(child_rel), "%.250s", name);
        else snprintf(child_rel, sizeof(child_rel), "%.220s/%.220s", rel_dir, name);
        emap_walk_win32_dfs(repo_root, child_rel, depth + 1u, visited_dirs, mods, cnt, max_mods);
    } while (FindNextFileW(hf, &fd) && *cnt < max_mods);
    FindClose(hf);
}
#endif

/* Bounded deep module discovery (up to 16 levels deep, immune to symlink cycles & junk dirs!) */
static inline size_t emap_discover_modules(
    const char *repo_root,
    EngramMapModule *mods,
    size_t max_mods
) {
    size_t cnt = 0;
    if (!repo_root || !repo_root[0] || !mods || max_mods == 0u) return 0u;
#if !defined(_WIN32)
    EngramInodeSet visited;
    memset(&visited, 0, sizeof(visited));
    emap_walk_posix_dfs(repo_root, "", 0u, &visited, mods, &cnt, max_mods);
#else
    size_t visited_dirs = 0;
    emap_walk_win32_dfs(repo_root, "", 0u, &visited_dirs, mods, &cnt, max_mods);
#endif
    return cnt;
}

/* Format a single compact module map line (always <= 512 bytes, sanitized!) */
static inline void emap_format_module_text(const EngramMapModule *m, char *out, size_t cap) {
    char clean_purp[128];
    snprintf(clean_purp, sizeof(clean_purp), "%.120s", m->purpose[0] ? m->purpose : m->rel_dir);
    snprintf(
        out, cap,
        "Architecture map module `%s` (%zu files%s%s): purpose=%s; key_files=[%s]%s%s%s%s%s.",
        m->rel_dir,
        m->file_count,
        m->langs[0] ? ", " : "",
        m->langs[0] ? m->langs : "",
        clean_purp,
        m->key_files[0] ? m->key_files : "none",
        m->symbols[0] ? "; entrypoints=[" : "",
        m->symbols[0] ? m->symbols : "",
        m->symbols[0] ? "]" : "",
        m->build_cmds[0] ? "; build_test=" : "",
        m->build_cmds[0] ? m->build_cmds : ""
    );
}

/* Extract the parent module rel_dir from a validated relative changed-file path (arbitrary depth up to 16!) */
static inline int emap_rel_dir_from_file(const char *rel_file, char *dir_out, size_t cap) {
    if (!rel_file || !dir_out || cap == 0u) return 0;
    while (rel_file[0] == '.' && (rel_file[1] == '/' || rel_file[1] == '\\')) rel_file += 2;
    if (!emap_is_safe_rel_path(rel_file)) return 0;
    const char *last_s = strrchr(rel_file, '/');
    const char *last_b = strrchr(rel_file, '\\');
    const char *sep = (last_b && (!last_s || last_b > last_s)) ? last_b : last_s;
    if (!sep) {
        snprintf(dir_out, cap, "root");
        return 1;
    }
    size_t dlen = (size_t)(sep - rel_file);
    if (dlen >= cap) dlen = cap - 1u;
    for (size_t i = 0; i < dlen; ++i) dir_out[i] = (rel_file[i] == '\\') ? '/' : rel_file[i];
    dir_out[dlen] = '\0';
    return 1;
}

#endif /* ENGRAM_MAP_H */
