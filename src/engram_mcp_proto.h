/*
 * engram_mcp_proto.h — Strict RFC 8259 / JSON-RPC 2.0 Framing & Validation for `engram mcp` (Pure C11)
 *
 * Security guarantees (U16):
 *   - 256 KiB hard line frame ceiling (`ENGRAM_MCP_FRAME_CAP`), draining oversized lines cleanly
 *   - Raw NUL byte detection during stdin read (zero silent C-string truncation)
 *   - Optional UTF-8 BOM stripping at frame start
 *   - Single-pass RFC 8259 top-level `{...}` syntax validator with max nesting depth `<= 32`
 *   - Depth-1 object key lookup (`mcp_find_top_key`) preventing nested field smuggling
 *   - Strict JSON-RPC 2.0 `id` extractor (int / JSON-string / null / absent notification)
 *   - Strict key & handoff slot sanitizer rejecting CRLF, NUL/control bytes, `..`, `/`, `\`, `|`
 */
#ifndef ENGRAM_MCP_PROTO_H
#define ENGRAM_MCP_PROTO_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENGRAM_MCP_FRAME_CAP 262144u
#define ENGRAM_MCP_MAX_DEPTH 32

static inline int mcp_hex4_val(const char *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        char c = p[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static inline size_t mcp_utf8_encode(uint32_t cp, char *dst, size_t rem) {
    if (cp < 0x80u) {
        if (rem < 1u) return 0;
        dst[0] = (char)cp;
        return 1u;
    } else if (cp < 0x800u) {
        if (rem < 2u) return 0;
        dst[0] = (char)(0xC0u | (cp >> 6));
        dst[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2u;
    } else if (cp < 0x10000u) {
        if (rem < 3u) return 0;
        dst[0] = (char)(0xE0u | (cp >> 12));
        dst[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3u;
    } else if (cp <= 0x10FFFFu) {
        if (rem < 4u) return 0;
        dst[0] = (char)(0xF0u | (cp >> 18));
        dst[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        dst[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[3] = (char)(0x80u | (cp & 0x3Fu));
        return 4u;
    }
    return 0;
}

/* Byte-exact bounded line reader detecting raw NUL bytes and oversized frames (`> cap - 1`). */
static inline int mcp_read_line(FILE *f, char *buf, size_t cap, int *trunc_out, int *nul_out) {
    if (trunc_out) *trunc_out = 0;
    if (nul_out) *nul_out = 0;
    if (!f || !buf || cap < 4u) return 0;
    size_t len = 0;
    int ch = 0;
    int got_any = 0;
    while ((ch = fgetc(f)) != EOF) {
        got_any = 1;
        if (ch == '\n') break;
        if (ch == 0) {
            if (nul_out) *nul_out = 1;
            if (len + 1u < cap) buf[len++] = ' ';
            continue;
        }
        if (len + 1u < cap) {
            buf[len++] = (char)ch;
        } else {
            if (trunc_out) *trunc_out = 1;
            /* Drain remainder of oversized line cleanly so next frame stays aligned */
            while ((ch = fgetc(f)) != EOF && ch != '\n') {
                if (ch == 0 && nul_out) *nul_out = 1;
            }
            break;
        }
    }
    if (!got_any) return 0;
    if (len > 0 && buf[len - 1] == '\r') len--;
    buf[len] = '\0';
    /* Strip leading UTF-8 BOM if present */
    if (len >= 3u && (unsigned char)buf[0] == 0xEFu && (unsigned char)buf[1] == 0xBBu && (unsigned char)buf[2] == 0xBFu) {
        memmove(buf, buf + 3u, len - 2u);
    }
    return 1;
}

/* Advance past a JSON string literal starting at *pp == '"'. Returns 1 if valid, 0 if malformed. */
static inline int mcp_skip_json_string(const char **pp) {
    const char *p = *pp;
    if (*p != '"') return 0;
    p++;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u) return 0; /* unescaped control char illegal in RFC 8259 */
        if (c == '\\') {
            p++;
            char e = *p;
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                p++;
            } else if (e == 'u') {
                uint32_t dummy = 0;
                if (!p[1] || !p[2] || !p[3] || !p[4] || !mcp_hex4_val(p + 1, &dummy)) return 0;
                p += 5;
            } else {
                return 0;
            }
        } else {
            p++;
        }
    }
    if (*p != '"') return 0;
    *pp = p + 1;
    return 1;
}

/* Single-pass RFC 8259 validator for a single top-level JSON object `{...}` with max nesting depth `max_depth`. */
static inline int mcp_validate_json_object(const char *s, int max_depth) {
    if (!s || max_depth < 1 || max_depth > 64) return 0;
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '{') return 0;

    char stack[68];
    int depth = 0;
    int closed_root = 0;

    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        if (closed_root) return 0; /* trailing garbage after root '}' */

        char c = *p;
        if (c == '{' || c == '[') {
            if (depth >= max_depth) return 0;
            stack[depth++] = c;
            p++;
        } else if (c == '}' || c == ']') {
            if (depth <= 0) return 0;
            char open = stack[depth - 1];
            if ((c == '}' && open != '{') || (c == ']' && open != '[')) return 0;
            depth--;
            p++;
            if (depth == 0) closed_root = 1;
        } else if (c == '"') {
            if (!mcp_skip_json_string(&p)) return 0;
        } else if (c == ':' || c == ',') {
            if (depth <= 0) return 0;
            p++;
        } else if (c == 't' && strncmp(p, "true", 4) == 0) {
            p += 4;
        } else if (c == 'f' && strncmp(p, "false", 5) == 0) {
            p += 5;
        } else if (c == 'n' && strncmp(p, "null", 4) == 0) {
            p += 4;
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            if (*p == '-') p++;
            if (!(*p >= '0' && *p <= '9')) return 0;
            while (*p >= '0' && *p <= '9') p++;
            if (*p == '.') {
                p++;
                if (!(*p >= '0' && *p <= '9')) return 0;
                while (*p >= '0' && *p <= '9') p++;
            }
            if (*p == 'e' || *p == 'E') {
                p++;
                if (*p == '+' || *p == '-') p++;
                if (!(*p >= '0' && *p <= '9')) return 0;
                while (*p >= '0' && *p <= '9') p++;
            }
        } else {
            return 0;
        }
    }
    return (closed_root && depth == 0) ? 1 : 0;
}

/* Skip any single JSON value starting at *pp (assumes already validated via mcp_validate_json_object). */
static inline const char *mcp_skip_json_value(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '"') {
        if (!mcp_skip_json_string(&p)) return NULL;
        return p;
    }
    if (*p == '{' || *p == '[') {
        int d = 0;
        while (*p) {
            if (*p == '"') {
                if (!mcp_skip_json_string(&p)) return NULL;
                continue;
            }
            if (*p == '{' || *p == '[') d++;
            else if (*p == '}' || *p == ']') {
                d--;
                if (d == 0) return p + 1;
            }
            p++;
        }
        return NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return p;
}

/* Find a direct child key inside a JSON object (`obj` points at '{'). Returns pointer to value or NULL. */
static inline const char *mcp_find_top_key(const char *obj, const char *key) {
    if (!obj || !key) return NULL;
    const char *p = obj;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '{') return NULL;
    p++;
    size_t klen = strlen(key);
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') p++;
        if (*p == '}' || *p == '\0') return NULL;
        if (*p != '"') return NULL;
        const char *ks = p + 1;
        if (!mcp_skip_json_string(&p)) return NULL;
        size_t slen = (size_t)((p - 1) - ks);
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') return NULL;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (slen == klen && memcmp(ks, key, klen) == 0) {
            return p;
        }
        p = mcp_skip_json_value(p);
        if (!p) return NULL;
    }
    return NULL;
}

/* Extract a JSON string from `val_ptr` (must start with '"'). Sets *overflow_out=1 if truncated, *nul_esc_out=1 if \u0000 seen. */
static inline int mcp_parse_json_str_val(const char *val_ptr, char *out, size_t cap, int *overflow_out, int *nul_esc_out) {
    if (overflow_out) *overflow_out = 0;
    if (nul_esc_out) *nul_esc_out = 0;
    if (!val_ptr || *val_ptr != '"' || !out || cap == 0) return 0;
    const char *p = val_ptr + 1;
    size_t w = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            char c = *p;
            if (c == 'n' || c == 't' || c == 'r' || c == 'b' || c == 'f') {
                char mapped = (c == 'n') ? '\n' : (c == 't') ? '\t' : (c == 'r') ? '\r' : (c == 'b') ? '\b' : '\f';
                p++;
                if (w + 1u < cap) out[w++] = mapped;
                else if (overflow_out) *overflow_out = 1;
            } else if (c == 'u' && p[1] && p[2] && p[3] && p[4]) {
                uint32_t cp = 0;
                if (mcp_hex4_val(p + 1, &cp)) {
                    p += 5;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p[0] == '\\' && p[1] == 'u' && p[2] && p[3] && p[4] && p[5]) {
                        uint32_t lo = 0;
                        if (mcp_hex4_val(p + 2, &lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                            p += 6;
                        }
                    }
                    if (cp == 0u) {
                        if (nul_esc_out) *nul_esc_out = 1;
                        if (w + 1u < cap) out[w++] = 0x07;
                    } else {
                        char u8[4];
                        size_t ul = mcp_utf8_encode(cp, u8, sizeof(u8));
                        if (w + ul < cap) {
                            memcpy(out + w, u8, ul);
                            w += ul;
                        } else if (overflow_out) {
                            *overflow_out = 1;
                        }
                    }
                } else {
                    if (w + 1u < cap) out[w++] = *p++;
                    else { p++; if (overflow_out) *overflow_out = 1; }
                }
            } else {
                if (w + 1u < cap) out[w++] = *p++;
                else { p++; if (overflow_out) *overflow_out = 1; }
            }
        } else {
            if (w + 1u < cap) out[w++] = *p++;
            else { p++; if (overflow_out) *overflow_out = 1; }
        }
    }
    if (*p != '"') return 0;
    out[w] = '\0';
    return 1;
}

/* Extract direct child string key from a JSON object (`obj` starts at '{'). Returns 1 if present & valid string, 0 if absent, -1 if wrong type. */
static inline int mcp_obj_get_str(const char *obj, const char *key, char *out, size_t cap, int *overflow_out, int *nul_esc_out) {
    if (out && cap > 0) out[0] = '\0';
    if (overflow_out) *overflow_out = 0;
    if (nul_esc_out) *nul_esc_out = 0;
    const char *v = mcp_find_top_key(obj, key);
    if (!v) return 0;
    if (*v != '"') return -1;
    return mcp_parse_json_str_val(v, out, cap, overflow_out, nul_esc_out) ? 1 : -1;
}

/* Strict integer extractor from `obj` (rejects booleans, strings, floats!). Returns 1 if valid int, 0 if absent, -1 if invalid type. */
static inline int mcp_obj_get_strict_int(const char *obj, const char *key, int *val_out) {
    const char *v = mcp_find_top_key(obj, key);
    if (!v) return 0;
    const char *p = v;
    if (*p == '-') p++;
    if (!(*p >= '0' && *p <= '9')) return -1;
    while (*p >= '0' && *p <= '9') p++;
    if (*p != '\0' && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        return -1; /* float or trailing garbage */
    }
    long long lv = strtoll(v, NULL, 10);
    if (lv < -2147483647LL || lv > 2147483647LL) return -1;
    if (val_out) *val_out = (int)lv;
    return 1;
}

/* Extract JSON-RPC 2.0 `id` as raw JSON token (int, quoted string, or `null`). Sets *has_id_out=0 for notifications. */
static inline int mcp_extract_id_json(const char *obj, char *id_json_out, size_t cap, int *has_id_out) {
    if (has_id_out) *has_id_out = 0;
    if (!id_json_out || cap < 8u) return 0;
    snprintf(id_json_out, cap, "null");
    const char *v = mcp_find_top_key(obj, "id");
    if (!v) return 1; /* valid notification (no id) */
    if (has_id_out) *has_id_out = 1;
    if (strncmp(v, "null", 4) == 0 && (v[4] == ',' || v[4] == '}' || v[4] == ' ' || v[4] == '\t' || v[4] == '\r' || v[4] == '\n')) {
        snprintf(id_json_out, cap, "null");
        return 1;
    }
    if (*v == '"') {
        const char *end = v;
        if (!mcp_skip_json_string(&end)) return 0;
        size_t len = (size_t)(end - v);
        if (len == 0u || len >= cap) return 0;
        memcpy(id_json_out, v, len);
        id_json_out[len] = '\0';
        return 1;
    }
    if (*v == '-' || (*v >= '0' && *v <= '9')) {
        const char *p = v;
        if (*p == '-') p++;
        if (!(*p >= '0' && *p <= '9')) return 0;
        while (*p >= '0' && *p <= '9') p++;
        if (*p != ',' && *p != '}' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') return 0;
        size_t len = (size_t)(p - v);
        if (len == 0u || len >= cap) return 0;
        memcpy(id_json_out, v, len);
        id_json_out[len] = '\0';
        return 1;
    }
    return 0; /* invalid id type (bool/array/object) */
}

/* Strict key & handoff slot validator: blocks CRLF, control bytes (<0x20, 0x7F), `..`, `/`, `\`, `|`, >90 B. */
static inline int mcp_is_safe_key_or_slot(const char *s) {
    if (!s || !s[0]) return 0;
    size_t len = strlen(s);
    if (len == 0u || len > 90u) return 0;
    if (strstr(s, "..") != NULL) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) return 0;
        if (c == '/' || c == '\\' || c == '|') return 0;
    }
    return 1;
}

#endif /* ENGRAM_MCP_PROTO_H */
