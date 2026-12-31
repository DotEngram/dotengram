/*
 * engram_docbin.h — Zero-Dependency Pure-C11 Native `.docx` & `.pdf` Text Extractor
 *
 * Includes:
 *   1. Self-contained RFC 1951 DEFLATE inflater (`BTYPE=00` stored, `BTYPE=01` fixed Huffman,
 *      `BTYPE=10` dynamic Huffman) + RFC 1950 zlib stream decoder.
 *   2. Strict anti-ZIP-bomb & anti-OOM guards (`<= 16 MiB` uncompressed output, `<= 128:1` ratio cap).
 *   3. Native `.docx` ZIP Central-Directory/Local-Header reader -> `word/document.xml` `<w:t>` paragraph
 *      extractor with XML entity decoding (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&#...;`, `&#x...;`).
 *   4. Native `.pdf` text-stream extractor (`BT ... ET`, `Tj`, `TJ`, `'`, `"`, literal & hex/UTF-16BE strings,
 *      uncompressed & `/FlateDecode` streams) + safe optional `pdftotext` fallback on POSIX.
 *
 * Strict ISO C11, zero external libraries, zero VLAs, Win32/MSVC/macOS/Linux portable.
 */

#ifndef ENGRAM_DOCBIN_H
#define ENGRAM_DOCBIN_H

#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/wait.h>
#include <unistd.h>
#endif

#define ENGRAM_DOCBIN_OK        0
#define ENGRAM_DOCBIN_E_IO     -1
#define ENGRAM_DOCBIN_E_FMT    -2
#define ENGRAM_DOCBIN_E_BOMB   -3
#define ENGRAM_DOCBIN_E_MEM    -4

#define ENGRAM_DOCBIN_MAX_IN_BYTES    (16u * 1024u * 1024u)
#define ENGRAM_DOCBIN_MAX_OUT_BYTES   (16u * 1024u * 1024u)
#define ENGRAM_DOCBIN_MAX_PDF_STREAMS 256u

/* =========================================================================
 * 1. Minimal Self-Contained RFC 1951 DEFLATE & RFC 1950 Zlib Inflater
 * ========================================================================= */

typedef struct {
    const uint8_t *src;
    size_t         src_len;
    size_t         byte_pos;
    uint32_t       bit_buf;
    int            bit_cnt;
} EngramBitReader;

static inline int engram_br_bits(EngramBitReader *br, int n, uint32_t *out) {
    while (br->bit_cnt < n) {
        if (br->byte_pos >= br->src_len) return -1;
        br->bit_buf |= ((uint32_t)br->src[br->byte_pos++]) << (unsigned)br->bit_cnt;
        br->bit_cnt += 8;
    }
    *out = br->bit_buf & ((1u << (unsigned)n) - 1u);
    br->bit_buf >>= (unsigned)n;
    br->bit_cnt -= n;
    return 0;
}

typedef struct {
    uint16_t count[16];  /* number of symbols of each bit length 1..15 */
    uint16_t symbol[288];
    int      max_bits;
} EngramHuff;

static inline int engram_huff_build(EngramHuff *h, const uint8_t *lens, int num_syms) {
    memset(h->count, 0, sizeof(h->count));
    h->max_bits = 0;
    for (int i = 0; i < num_syms; ++i) {
        if (lens[i] > 15u) return -1;
        if (lens[i] > 0u) {
            h->count[lens[i]]++;
            if ((int)lens[i] > h->max_bits) h->max_bits = (int)lens[i];
        }
    }
    if (h->max_bits == 0) return 0; /* empty distance tree allowed in RFC 1951 */

    int left = 1;
    for (int len = 1; len <= 15; ++len) {
        left <<= 1;
        left -= (int)h->count[len];
        if (left < 0) return -1; /* oversubscribed code */
    }

    uint16_t offs[16];
    offs[1] = 0;
    for (int len = 1; len < 15; ++len) {
        offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    }
    for (int sym = 0; sym < num_syms; ++sym) {
        if (lens[sym] != 0u) {
            uint16_t pos = offs[lens[sym]]++;
            if (pos >= 288u) return -1;
            h->symbol[pos] = (uint16_t)sym;
        }
    }
    return 0;
}

static inline int engram_huff_decode(EngramBitReader *br, const EngramHuff *h, int *sym_out) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= h->max_bits; ++len) {
        uint32_t bit = 0;
        if (engram_br_bits(br, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int cnt = (int)h->count[len];
        if (code - cnt < first) {
            int pos = index + (code - first);
            if (pos < 0 || pos >= 288) return -1;
            *sym_out = (int)h->symbol[pos];
            return 0;
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    return -1;
}

static inline int engram_inflate_raw(
    const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap, size_t *out_len
) {
    static const uint16_t LEN_BASE[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t LEN_EXTRA[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t DIST_BASE[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t DIST_EXTRA[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    static const uint8_t CL_ORDER[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };

    if (!src || !dst || !out_len) return ENGRAM_DOCBIN_E_FMT;
    if (dst_cap > ENGRAM_DOCBIN_MAX_OUT_BYTES) dst_cap = ENGRAM_DOCBIN_MAX_OUT_BYTES;

    EngramBitReader br;
    br.src = src; br.src_len = src_len; br.byte_pos = 0; br.bit_buf = 0; br.bit_cnt = 0;
    size_t out_pos = 0;
    uint32_t bfinal = 0;

    do {
        uint32_t btype = 0;
        if (engram_br_bits(&br, 1, &bfinal) != 0) return ENGRAM_DOCBIN_E_FMT;
        if (engram_br_bits(&br, 2, &btype) != 0) return ENGRAM_DOCBIN_E_FMT;

        if (btype == 0u) {
            /* Stored uncompressed block */
            br.bit_buf = 0;
            br.bit_cnt = 0;
            if (br.byte_pos + 4u > br.src_len) return ENGRAM_DOCBIN_E_FMT;
            uint16_t len = (uint16_t)((uint16_t)br.src[br.byte_pos] | ((uint16_t)br.src[br.byte_pos + 1u] << 8));
            uint16_t nlen = (uint16_t)((uint16_t)br.src[br.byte_pos + 2u] | ((uint16_t)br.src[br.byte_pos + 3u] << 8));
            br.byte_pos += 4u;
            if ((uint16_t)(len ^ 0xFFFFu) != nlen) return ENGRAM_DOCBIN_E_FMT;
            if (br.byte_pos + (size_t)len > br.src_len) return ENGRAM_DOCBIN_E_FMT;
            if (out_pos + (size_t)len > dst_cap) return ENGRAM_DOCBIN_E_BOMB;
            if (len > 0u) {
                memcpy(dst + out_pos, br.src + br.byte_pos, (size_t)len);
                br.byte_pos += (size_t)len;
                out_pos += (size_t)len;
            }
        } else if (btype == 1u || btype == 2u) {
            EngramHuff lit_h, dist_h;
            uint8_t lengths[288 + 32];
            int nlit = 288, ndist = 32;

            if (btype == 1u) {
                for (int i = 0; i <= 143; ++i) lengths[i] = 8u;
                for (int i = 144; i <= 255; ++i) lengths[i] = 9u;
                for (int i = 256; i <= 279; ++i) lengths[i] = 7u;
                for (int i = 280; i <= 287; ++i) lengths[i] = 8u;
                for (int i = 0; i < 32; ++i) lengths[288 + i] = 5u;
            } else {
                uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (engram_br_bits(&br, 5, &hlit) != 0 ||
                    engram_br_bits(&br, 5, &hdist) != 0 ||
                    engram_br_bits(&br, 4, &hclen) != 0) return ENGRAM_DOCBIN_E_FMT;
                nlit = (int)hlit + 257;
                ndist = (int)hdist + 1;
                int nclen = (int)hclen + 4;
                if (nlit > 286 || ndist > 30) return ENGRAM_DOCBIN_E_FMT;

                uint8_t cl_lens[19];
                memset(cl_lens, 0, sizeof(cl_lens));
                for (int i = 0; i < nclen; ++i) {
                    uint32_t v = 0;
                    if (engram_br_bits(&br, 3, &v) != 0) return ENGRAM_DOCBIN_E_FMT;
                    cl_lens[CL_ORDER[i]] = (uint8_t)v;
                }
                EngramHuff cl_h;
                if (engram_huff_build(&cl_h, cl_lens, 19) != 0) return ENGRAM_DOCBIN_E_FMT;

                int total = nlit + ndist;
                int idx = 0;
                while (idx < total) {
                    int sym = 0;
                    if (engram_huff_decode(&br, &cl_h, &sym) != 0) return ENGRAM_DOCBIN_E_FMT;
                    if (sym < 16) {
                        lengths[idx++] = (uint8_t)sym;
                    } else if (sym == 16) {
                        uint32_t rep = 0;
                        if (idx == 0 || engram_br_bits(&br, 2, &rep) != 0) return ENGRAM_DOCBIN_E_FMT;
                        uint8_t prev = lengths[idx - 1];
                        int cnt = (int)rep + 3;
                        if (idx + cnt > total) return ENGRAM_DOCBIN_E_FMT;
                        for (int k = 0; k < cnt; ++k) lengths[idx++] = prev;
                    } else if (sym == 17) {
                        uint32_t rep = 0;
                        if (engram_br_bits(&br, 3, &rep) != 0) return ENGRAM_DOCBIN_E_FMT;
                        int cnt = (int)rep + 3;
                        if (idx + cnt > total) return ENGRAM_DOCBIN_E_FMT;
                        for (int k = 0; k < cnt; ++k) lengths[idx++] = 0u;
                    } else if (sym == 18) {
                        uint32_t rep = 0;
                        if (engram_br_bits(&br, 7, &rep) != 0) return ENGRAM_DOCBIN_E_FMT;
                        int cnt = (int)rep + 11;
                        if (idx + cnt > total) return ENGRAM_DOCBIN_E_FMT;
                        for (int k = 0; k < cnt; ++k) lengths[idx++] = 0u;
                    } else {
                        return ENGRAM_DOCBIN_E_FMT;
                    }
                }
                if (lengths[256] == 0u) return ENGRAM_DOCBIN_E_FMT; /* EOB must have non-zero code */
            }

            if (engram_huff_build(&lit_h, lengths, nlit) != 0) return ENGRAM_DOCBIN_E_FMT;
            if (engram_huff_build(&dist_h, lengths + nlit, ndist) != 0) return ENGRAM_DOCBIN_E_FMT;

            for (;;) {
                int sym = 0;
                if (engram_huff_decode(&br, &lit_h, &sym) != 0) return ENGRAM_DOCBIN_E_FMT;
                if (sym < 256) {
                    if (out_pos >= dst_cap) return ENGRAM_DOCBIN_E_BOMB;
                    dst[out_pos++] = (uint8_t)sym;
                } else if (sym == 256) {
                    break; /* end of block */
                } else {
                    int li = sym - 257;
                    if (li < 0 || li >= 29) return ENGRAM_DOCBIN_E_FMT;
                    uint32_t lex = 0;
                    if (LEN_EXTRA[li] > 0u && engram_br_bits(&br, (int)LEN_EXTRA[li], &lex) != 0) return ENGRAM_DOCBIN_E_FMT;
                    size_t match_len = (size_t)LEN_BASE[li] + (size_t)lex;

                    int dsym = 0;
                    if (dist_h.max_bits == 0 || engram_huff_decode(&br, &dist_h, &dsym) != 0) return ENGRAM_DOCBIN_E_FMT;
                    if (dsym < 0 || dsym >= 30) return ENGRAM_DOCBIN_E_FMT;
                    uint32_t dex = 0;
                    if (DIST_EXTRA[dsym] > 0u && engram_br_bits(&br, (int)DIST_EXTRA[dsym], &dex) != 0) return ENGRAM_DOCBIN_E_FMT;
                    size_t dist = (size_t)DIST_BASE[dsym] + (size_t)dex;

                    if (dist == 0u || dist > out_pos) return ENGRAM_DOCBIN_E_FMT;
                    if (out_pos + match_len > dst_cap) return ENGRAM_DOCBIN_E_BOMB;
                    /* Anti-ZIP-bomb ratio check for large expansions */
                    if (out_pos > 262144u && src_len > 0u && (out_pos / src_len) > 128u) return ENGRAM_DOCBIN_E_BOMB;
                    for (size_t k = 0; k < match_len; ++k) {
                        dst[out_pos] = dst[out_pos - dist];
                        out_pos++;
                    }
                }
            }
        } else {
            return ENGRAM_DOCBIN_E_FMT; /* reserved BTYPE=11 */
        }
    } while (!bfinal);

    *out_len = out_pos;
    return ENGRAM_DOCBIN_OK;
}

static inline int engram_inflate_zlib(
    const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap, size_t *out_len
) {
    if (!src || src_len < 2u) return ENGRAM_DOCBIN_E_FMT;
    uint8_t cmf = src[0], flg = src[1];
    if ((cmf & 0x0Fu) != 8u || (cmf >> 4) > 7u) return ENGRAM_DOCBIN_E_FMT;
    if ((((uint32_t)cmf * 256u) + (uint32_t)flg) % 31u != 0u) return ENGRAM_DOCBIN_E_FMT;
    size_t hdr = 2u;
    if (flg & 0x20u) hdr += 4u; /* FDICT */
    if (hdr >= src_len) return ENGRAM_DOCBIN_E_FMT;
    return engram_inflate_raw(src + hdr, src_len - hdr, dst, dst_cap, out_len);
}

/* =========================================================================
 * 2. Native Pure-C11 `.docx` Extractor (ZIP + `word/document.xml` -> UTF-8 Text)
 * ========================================================================= */

static inline uint16_t docbin_rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t docbin_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void docbin_emit_utf8_cp(uint32_t cp, char *out, size_t cap, size_t *w) {
    if (cp == 0u || cp > 0x10FFFFu) return;
    if (cp < 0x80u) {
        if (*w + 1u < cap) out[(*w)++] = (char)cp;
    } else if (cp < 0x800u) {
        if (*w + 2u < cap) {
            out[(*w)++] = (char)(0xC0u | (cp >> 6));
            out[(*w)++] = (char)(0x80u | (cp & 0x3Fu));
        }
    } else if (cp < 0x10000u) {
        if (*w + 3u < cap) {
            out[(*w)++] = (char)(0xE0u | (cp >> 12));
            out[(*w)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[(*w)++] = (char)(0x80u | (cp & 0x3Fu));
        }
    } else {
        if (*w + 4u < cap) {
            out[(*w)++] = (char)(0xF0u | (cp >> 18));
            out[(*w)++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            out[(*w)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[(*w)++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }
}

static inline int docbin_str_eq_ci(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static inline size_t docbin_extract_docx_xml_text(const char *xml, size_t xlen, char *out, size_t out_cap) {
    size_t w = 0;
    int in_wt = 0;
    for (size_t i = 0; i < xlen && w + 8u < out_cap; ) {
        if (xml[i] == '<') {
            size_t j = i + 1u;
            while (j < xlen && xml[j] != '>') j++;
            if (j >= xlen) break;
            size_t tlen = j - (i + 1u);
            const char *tag = xml + i + 1u;
            if ((tlen == 3u && memcmp(tag, "w:t", 3u) == 0) ||
                (tlen > 3u && memcmp(tag, "w:t ", 4u) == 0)) {
                in_wt = 1;
            } else if (tlen >= 4u && memcmp(tag, "/w:t", 4u) == 0 && (tlen == 4u || tag[4] == ' ')) {
                in_wt = 0;
            } else if (tlen >= 4u && (memcmp(tag, "/w:p", 4u) == 0 || memcmp(tag, "w:br", 4u) == 0 || memcmp(tag, "w:cr", 4u) == 0)) {
                if (w > 0u && out[w - 1u] != '\n') out[w++] = '\n';
            } else if (tlen >= 5u && memcmp(tag, "w:tab", 5u) == 0) {
                if (w > 0u && out[w - 1u] != ' ' && out[w - 1u] != '\n') out[w++] = ' ';
            }
            i = j + 1u;
            continue;
        }
        if (!in_wt) { i++; continue; }
        if (xml[i] == '&') {
            size_t semi = i + 1u;
            while (semi < xlen && semi < i + 12u && xml[semi] != ';') semi++;
            if (semi < xlen && xml[semi] == ';') {
                size_t elen = semi - (i + 1u);
                const char *ent = xml + i + 1u;
                if (elen == 3u && memcmp(ent, "amp", 3u) == 0) out[w++] = '&';
                else if (elen == 2u && memcmp(ent, "lt", 2u) == 0) out[w++] = '<';
                else if (elen == 2u && memcmp(ent, "gt", 2u) == 0) out[w++] = '>';
                else if (elen == 4u && memcmp(ent, "quot", 4u) == 0) out[w++] = '"';
                else if (elen == 4u && memcmp(ent, "apos", 4u) == 0) out[w++] = '\'';
                else if (elen >= 2u && ent[0] == '#') {
                    uint32_t cp = 0u;
                    if (ent[1] == 'x' || ent[1] == 'X') {
                        for (size_t k = 2u; k < elen; ++k) {
                            char c = ent[k];
                            cp <<= 4;
                            if (c >= '0' && c <= '9') cp |= (uint32_t)(c - '0');
                            else if (c >= 'a' && c <= 'f') cp |= (uint32_t)(10 + c - 'a');
                            else if (c >= 'A' && c <= 'F') cp |= (uint32_t)(10 + c - 'A');
                        }
                    } else {
                        for (size_t k = 1u; k < elen; ++k) {
                            if (ent[k] >= '0' && ent[k] <= '9') cp = cp * 10u + (uint32_t)(ent[k] - '0');
                        }
                    }
                    docbin_emit_utf8_cp(cp, out, out_cap, &w);
                }
                i = semi + 1u;
                continue;
            }
        }
        out[w++] = xml[i++];
    }
    out[w] = '\0';
    return w;
}

/* Zero-trust ZIP entry path validator: blocks ZIP-slip (`..`, leading `/`/`\`, Windows drive letters, NUL) */
static inline int docbin_zip_entry_is_safe(const uint8_t *name, size_t nlen) {
    if (!name || nlen == 0u || nlen > 512u) return 0;
    if (name[0] == '/' || name[0] == '\\') return 0;
    if (nlen >= 2u && isalpha(name[0]) && name[1] == ':') return 0;
    for (size_t i = 0; i < nlen; ++i) {
        if (name[i] == 0u || name[i] == '\\') return 0;
        if (name[i] == '.' && i + 1u < nlen && name[i + 1u] == '.') {
            int l_ok = (i == 0u || name[i - 1u] == '/');
            int r_ok = (i + 2u == nlen || name[i + 2u] == '/');
            if (l_ok && r_ok) return 0;
        }
    }
    return 1;
}

/* Extract plain UTF-8 paragraphs from a binary `.docx` buffer:
 * extracts `word/document.xml` plus optional `word/comments.xml`, `word/footnotes.xml`, `word/endnotes.xml`!
 * (caller frees *out_text) */
static inline int engram_docbin_extract_docx_buf(
    const uint8_t *buf, size_t len,
    char **out_text, size_t *out_len
) {
    *out_text = NULL;
    *out_len = 0;
    if (!buf || len < 30u || len > ENGRAM_DOCBIN_MAX_IN_BYTES) return ENGRAM_DOCBIN_E_FMT;
    if (docbin_rd32(buf) != 0x04034B50u) return ENGRAM_DOCBIN_E_FMT; /* not a ZIP */

    /* Locate EOCD and reject duplicate EOCD polyglots (`eocd_cnt != 1`)! */
    static const char *const TARGETS[4] = {
        "word/document.xml", "word/comments.xml", "word/footnotes.xml", "word/endnotes.xml"
    };
    struct {
        int      found;
        uint16_t method;
        uint32_t comp_sz;
        uint32_t uncomp_sz;
        uint32_t lfh_off;
    } parts[4];
    memset(parts, 0, sizeof(parts));

    size_t eocd_pos = 0;
    int eocd_cnt = 0;

    size_t eocd_min = (len > 65557u) ? (len - 65557u) : 0u;
    for (size_t pos = len - 22u; ; --pos) {
        if (docbin_rd32(buf + pos) == 0x06054B50u) {
            uint32_t cd_sz = docbin_rd32(buf + pos + 12u);
            uint32_t cd_off = docbin_rd32(buf + pos + 16u);
            if ((uint64_t)cd_off + (uint64_t)cd_sz <= (uint64_t)pos) {
                eocd_cnt++;
                if (eocd_cnt == 1) eocd_pos = pos;
                if (eocd_cnt > 1) return ENGRAM_DOCBIN_E_FMT; /* duplicate EOCD smuggling */
            }
        }
        if (pos == eocd_min) break;
    }
    if (eocd_cnt != 1) return ENGRAM_DOCBIN_E_FMT;

    {
        uint16_t n_ent = docbin_rd16(buf + eocd_pos + 10u);
        uint32_t cd_sz = docbin_rd32(buf + eocd_pos + 12u);
        uint32_t cd_off = docbin_rd32(buf + eocd_pos + 16u);
        if ((uint64_t)cd_off + (uint64_t)cd_sz > (uint64_t)len) return ENGRAM_DOCBIN_E_FMT;
        size_t p = (size_t)cd_off;
        size_t cd_end = (size_t)cd_off + (size_t)cd_sz;
        for (uint16_t e = 0; e < n_ent; ++e) {
            if (p + 46u > cd_end || docbin_rd32(buf + p) != 0x02014B50u) return ENGRAM_DOCBIN_E_FMT;
            uint16_t mth = docbin_rd16(buf + p + 10u);
            uint32_t csz = docbin_rd32(buf + p + 20u);
            uint32_t usz = docbin_rd32(buf + p + 24u);
            uint16_t fnl = docbin_rd16(buf + p + 28u);
            uint16_t exl = docbin_rd16(buf + p + 30u);
            uint16_t cml = docbin_rd16(buf + p + 32u);
            uint32_t loff = docbin_rd32(buf + p + 42u);
            if (p + 46u + (size_t)fnl + (size_t)exl + (size_t)cml > cd_end) return ENGRAM_DOCBIN_E_FMT;
            /* Audit EVERY archive entry for ZIP-slip traversal (fail-closed!) */
            if (!docbin_zip_entry_is_safe(buf + p + 46u, (size_t)fnl)) return ENGRAM_DOCBIN_E_FMT;
            for (int t = 0; t < 4; ++t) {
                if (!parts[t].found && docbin_str_eq_ci((const char *)(buf + p + 46u), (size_t)fnl, TARGETS[t])) {
                    parts[t].found = 1;
                    parts[t].method = mth;
                    parts[t].comp_sz = csz;
                    parts[t].uncomp_sz = usz;
                    parts[t].lfh_off = loff;
                    break;
                }
            }
            p += 46u + (size_t)fnl + (size_t)exl + (size_t)cml;
        }
    }

    if (!parts[0].found) return ENGRAM_DOCBIN_E_FMT;

    size_t out_cap = 4096u;
    char *txt = (char *)malloc(out_cap);
    if (!txt) return ENGRAM_DOCBIN_E_MEM;
    size_t tot_w = 0u;
    size_t tot_uncomp = 0u;
    txt[0] = '\0';

    for (int t = 0; t < 4; ++t) {
        if (!parts[t].found) continue;
        uint16_t method = parts[t].method;
        uint32_t comp_sz = parts[t].comp_sz;
        uint32_t uncomp_sz = parts[t].uncomp_sz;
        uint32_t lfh_off = parts[t].lfh_off;

        if (uncomp_sz > ENGRAM_DOCBIN_MAX_OUT_BYTES || tot_uncomp + (size_t)uncomp_sz > ENGRAM_DOCBIN_MAX_OUT_BYTES) {
            free(txt); return ENGRAM_DOCBIN_E_BOMB;
        }
        if (uncomp_sz > 262144u && comp_sz > 0u && (uncomp_sz / comp_sz) > 128u) {
            free(txt); return ENGRAM_DOCBIN_E_BOMB;
        }
        if ((uint64_t)lfh_off + 30u > (uint64_t)len || docbin_rd32(buf + lfh_off) != 0x04034B50u) {
            free(txt); return ENGRAM_DOCBIN_E_FMT;
        }
        uint16_t l_fnl = docbin_rd16(buf + lfh_off + 26u);
        uint16_t l_exl = docbin_rd16(buf + lfh_off + 28u);
        if ((uint64_t)lfh_off + 30u + (uint64_t)l_fnl > (uint64_t)len) { free(txt); return ENGRAM_DOCBIN_E_FMT; }
        /* Verify LFH filename matches Central Directory — blocks LFH/CD smuggling! */
        if (!docbin_str_eq_ci((const char *)(buf + lfh_off + 30u), (size_t)l_fnl, TARGETS[t])) {
            free(txt); return ENGRAM_DOCBIN_E_FMT;
        }
        uint64_t data_off = (uint64_t)lfh_off + 30u + (uint64_t)l_fnl + (uint64_t)l_exl;
        if (data_off + (uint64_t)comp_sz > (uint64_t)len) { free(txt); return ENGRAM_DOCBIN_E_FMT; }

        size_t xml_cap = (uncomp_sz > 0u) ? ((size_t)uncomp_sz + 16u) : (256u * 1024u);
        if (xml_cap > ENGRAM_DOCBIN_MAX_OUT_BYTES) xml_cap = ENGRAM_DOCBIN_MAX_OUT_BYTES;
        uint8_t *xml_buf = (uint8_t *)malloc(xml_cap);
        if (!xml_buf) { free(txt); return ENGRAM_DOCBIN_E_MEM; }

        size_t xml_len = 0;
        if (method == 0u) {
            if (comp_sz > xml_cap) { free(xml_buf); free(txt); return ENGRAM_DOCBIN_E_BOMB; }
            memcpy(xml_buf, buf + data_off, (size_t)comp_sz);
            xml_len = (size_t)comp_sz;
        } else if (method == 8u) {
            int irc = engram_inflate_raw(buf + data_off, (size_t)comp_sz, xml_buf, xml_cap, &xml_len);
            if (irc != ENGRAM_DOCBIN_OK) { free(xml_buf); free(txt); return irc; }
        } else {
            free(xml_buf); free(txt); return ENGRAM_DOCBIN_E_FMT;
        }
        tot_uncomp += xml_len;
        if (tot_uncomp > ENGRAM_DOCBIN_MAX_OUT_BYTES) { free(xml_buf); free(txt); return ENGRAM_DOCBIN_E_BOMB; }

        size_t need = tot_w + xml_len + 64u;
        if (need > out_cap) {
            size_t nc = out_cap * 2u;
            if (nc < need) nc = need;
            if (nc > ENGRAM_DOCBIN_MAX_OUT_BYTES) nc = ENGRAM_DOCBIN_MAX_OUT_BYTES;
            char *nt = (char *)realloc(txt, nc);
            if (!nt) { free(xml_buf); free(txt); return ENGRAM_DOCBIN_E_MEM; }
            txt = nt;
            out_cap = nc;
        }
        if (tot_w > 0u && txt[tot_w - 1u] != '\n' && tot_w + 1u < out_cap) txt[tot_w++] = '\n';
        size_t part_l = docbin_extract_docx_xml_text((const char *)xml_buf, xml_len, txt + tot_w, out_cap - tot_w);
        tot_w += part_l;
        free(xml_buf);
    }

    txt[tot_w] = '\0';
    *out_text = txt;
    *out_len = tot_w;
    return ENGRAM_DOCBIN_OK;
}

/* =========================================================================
 * 3. Native Pure-C11 `.pdf` Text Extractor (`BT..ET`, `Tj`/`TJ`, `/FlateDecode`)
 * ========================================================================= */

static inline int docbin_hex_nib(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return 10 + (int)(c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (int)(c - 'A');
    return -1;
}

static inline void docbin_emit_pdf_byte(uint8_t b, char *out, size_t cap, size_t *w) {
    if (b == '\r' || b == '\n' || b == '\t' || (b >= 0x20u && b <= 0x7Eu)) {
        if (*w + 1u < cap) out[(*w)++] = (char)b;
    } else if (b >= 0xA0u) {
        /* WinAnsi/Latin-1 high bytes (e.g., 0xB5 = µ, 0xB0 = °, 0xA7 = §) -> proper UTF-8! */
        docbin_emit_utf8_cp((uint32_t)b, out, cap, w);
    }
}

static inline int docbin_parse_pdf_literal(
    const uint8_t *s, size_t len, size_t *pos_io,
    char *out, size_t cap, size_t *w
) {
    size_t i = *pos_io;
    if (i >= len || s[i] != '(') return ENGRAM_DOCBIN_OK;
    i++;
    int depth = 1;
    while (i < len && depth > 0 && *w + 8u < cap) {
        uint8_t c = s[i++];
        if (c == '\\' && i < len) {
            uint8_t e = s[i++];
            if (e == 'n') { if (*w + 1u < cap) out[(*w)++] = '\n'; }
            else if (e == 'r') { if (*w + 1u < cap) out[(*w)++] = '\n'; }
            else if (e == 't') { if (*w + 1u < cap) out[(*w)++] = ' '; }
            else if (e == '(' || e == ')' || e == '\\') { if (*w + 1u < cap) out[(*w)++] = (char)e; }
            else if (e >= '0' && e <= '7') {
                uint32_t oct = (uint32_t)(e - '0');
                for (int k = 0; k < 2 && i < len && s[i] >= '0' && s[i] <= '7'; ++k) {
                    oct = (oct << 3) | (uint32_t)(s[i++] - '0');
                }
                docbin_emit_pdf_byte((uint8_t)(oct & 0xFFu), out, cap, w);
            } else if (e == '\r' || e == '\n') {
                if (e == '\r' && i < len && s[i] == '\n') i++;
            } else {
                docbin_emit_pdf_byte(e, out, cap, w);
            }
        } else if (c == '(') {
            depth++;
            if (depth > 32) { *pos_io = i; return ENGRAM_DOCBIN_E_BOMB; }
            if (*w + 1u < cap) out[(*w)++] = '(';
        } else if (c == ')') {
            depth--;
            if (depth > 0 && *w + 1u < cap) out[(*w)++] = ')';
        } else {
            /* Preserve valid UTF-8 multi-byte sequences directly if already UTF-8, else WinAnsi -> UTF-8 */
            if (c >= 0xC2u && c <= 0xDFu && i < len && (s[i] & 0xC0u) == 0x80u) {
                if (*w + 2u < cap) { out[(*w)++] = (char)c; out[(*w)++] = (char)s[i++]; }
            } else if (c >= 0xE0u && c <= 0xEFu && i + 1u < len && (s[i] & 0xC0u) == 0x80u && (s[i + 1u] & 0xC0u) == 0x80u) {
                if (*w + 3u < cap) { out[(*w)++] = (char)c; out[(*w)++] = (char)s[i++]; out[(*w)++] = (char)s[i++]; }
            } else {
                docbin_emit_pdf_byte(c, out, cap, w);
            }
        }
    }
    *pos_io = i;
    return ENGRAM_DOCBIN_OK;
}

static inline void docbin_parse_pdf_hex(
    const uint8_t *s, size_t len, size_t *pos_io,
    char *out, size_t cap, size_t *w
) {
    size_t i = *pos_io;
    if (i >= len || s[i] != '<') return;
    i++;
    uint8_t raw[1024];
    size_t nr = 0;
    int hi = -1;
    while (i < len && s[i] != '>') {
        int v = docbin_hex_nib(s[i++]);
        if (v < 0) continue;
        if (hi < 0) hi = v;
        else {
            if (nr < sizeof(raw)) raw[nr++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (i < len && s[i] == '>') i++;
    if (hi >= 0 && nr < sizeof(raw)) raw[nr++] = (uint8_t)(hi << 4);
    *pos_io = i;

    if (nr >= 2u && raw[0] == 0xFEu && raw[1] == 0xFFu) {
        for (size_t k = 2u; k + 1u < nr && *w + 8u < cap; k += 2u) {
            uint32_t cp = ((uint32_t)raw[k] << 8) | (uint32_t)raw[k + 1u];
            docbin_emit_utf8_cp(cp, out, cap, w);
        }
    } else {
        for (size_t k = 0; k < nr && *w + 8u < cap; ++k) {
            docbin_emit_pdf_byte(raw[k], out, cap, w);
        }
    }
}

static inline int docbin_parse_pdf_content(
    const uint8_t *s, size_t len,
    char *out, size_t cap, size_t *w
) {
    int in_bt = 0;
    size_t i = 0, ops = 0;
    while (i < len && *w + 16u < cap) {
        if (++ops > 500000u) return ENGRAM_DOCBIN_E_BOMB;
        /* Skip whitespace & PDF comments */
        if (isspace(s[i])) { i++; continue; }
        if (s[i] == '%') { while (i < len && s[i] != '\n' && s[i] != '\r') i++; continue; }

        /* BT / ET markers */
        if (i + 2u <= len && s[i] == 'B' && s[i + 1u] == 'T' &&
            (i == 0u || isspace(s[i - 1u])) && (i + 2u == len || isspace(s[i + 2u]) || s[i + 2u] == '/')) {
            in_bt = 1;
            i += 2u;
            continue;
        }
        if (i + 2u <= len && s[i] == 'E' && s[i + 1u] == 'T' &&
            (i == 0u || isspace(s[i - 1u])) && (i + 2u == len || isspace(s[i + 2u]))) {
            in_bt = 0;
            if (*w > 0u && out[*w - 1u] != '\n') out[(*w)++] = '\n';
            i += 2u;
            continue;
        }
        if (!in_bt) {
            if (s[i] == '(') {
                char dummy[4]; size_t dw = 0;
                if (docbin_parse_pdf_literal(s, len, &i, dummy, sizeof(dummy), &dw) != ENGRAM_DOCBIN_OK) return ENGRAM_DOCBIN_E_BOMB;
            } else {
                i++;
            }
            continue;
        }

        /* Inside BT..ET: literal string `(...)` followed by Tj / ' / " */
        if (s[i] == '(') {
            if (docbin_parse_pdf_literal(s, len, &i, out, cap, w) != ENGRAM_DOCBIN_OK) return ENGRAM_DOCBIN_E_BOMB;
            continue;
        }
        /* Hex string `<...>` (not dict `<<`) */
        if (s[i] == '<' && (i + 1u >= len || s[i + 1u] != '<')) {
            docbin_parse_pdf_hex(s, len, &i, out, cap, w);
            continue;
        }
        /* TJ array `[ (foo) -180 (bar) ]` */
        if (s[i] == '[') {
            i++;
            while (i < len && s[i] != ']' && *w + 16u < cap) {
                if (isspace(s[i])) { i++; continue; }
                if (s[i] == '(') {
                    if (docbin_parse_pdf_literal(s, len, &i, out, cap, w) != ENGRAM_DOCBIN_OK) return ENGRAM_DOCBIN_E_BOMB;
                } else if (s[i] == '<' && (i + 1u >= len || s[i + 1u] != '<')) {
                    docbin_parse_pdf_hex(s, len, &i, out, cap, w);
                } else if (s[i] == '-' || isdigit(s[i])) {
                    long kern = strtol((const char *)(s + i), NULL, 10);
                    if (kern < -120 && *w > 0u && out[*w - 1u] != ' ' && out[*w - 1u] != '\n') out[(*w)++] = ' ';
                    if (s[i] == '-') i++;
                    while (i < len && (isdigit(s[i]) || s[i] == '.')) i++;
                } else {
                    i++;
                }
            }
            if (i < len && s[i] == ']') i++;
            continue;
        }
        /* Line-moving operators Td / TD / T* / ' / " */
        if (i + 2u <= len && s[i] == 'T' && (s[i + 1u] == 'd' || s[i + 1u] == 'D' || s[i + 1u] == '*')) {
            if (*w > 0u && out[*w - 1u] != '\n') out[(*w)++] = '\n';
            i += 2u;
            continue;
        }
        i++;
    }
    out[*w] = '\0';
    return ENGRAM_DOCBIN_OK;
}

static inline size_t docbin_mem_count(const uint8_t *buf, size_t len, const char *lit) {
    size_t nl = strlen(lit), cnt = 0;
    if (nl == 0u || nl > len) return 0u;
    for (size_t i = 0; i + nl <= len; ++i) {
        if (memcmp(buf + i, lit, nl) == 0) { cnt++; i += nl - 1u; }
    }
    return cnt;
}

static inline int docbin_mem_has(const uint8_t *buf, size_t len, const char *lit) {
    size_t nl = strlen(lit);
    if (nl == 0u || nl > len) return 0;
    for (size_t i = 0; i + nl <= len; ++i) {
        if (memcmp(buf + i, lit, nl) == 0) return 1;
    }
    return 0;
}

/* Extract plain UTF-8 text from a binary `.pdf` buffer (caller frees *out_text) */
static inline int engram_docbin_extract_pdf_buf(
    const uint8_t *buf, size_t len,
    char **out_text, size_t *out_len
) {
    *out_text = NULL;
    *out_len = 0;
    if (!buf || len < 16u || len > ENGRAM_DOCBIN_MAX_IN_BYTES) return ENGRAM_DOCBIN_E_FMT;
    size_t hdr_lim = len < 1024u ? len : 1024u;
    if (!docbin_mem_has(buf, hdr_lim, "%PDF-")) return ENGRAM_DOCBIN_E_FMT;

    /* Fail-closed on encrypted PDFs (`/Encrypt` dictionary entry) so ciphertext NEVER leaks as rules! */
    for (size_t i = 0; i + 8u <= len; ++i) {
        if (buf[i] == '/' && memcmp(buf + i, "/Encrypt", 8u) == 0) {
            uint8_t nxt = (i + 8u < len) ? buf[i + 8u] : ' ';
            if (isspace(nxt) || nxt == '<' || nxt == '[' || nxt == '/') {
                return ENGRAM_DOCBIN_E_FMT;
            }
        }
    }

    size_t out_cap = 2u * 1024u * 1024u;
    if (len * 4u > out_cap) out_cap = (len * 4u < ENGRAM_DOCBIN_MAX_OUT_BYTES) ? (len * 4u) : ENGRAM_DOCBIN_MAX_OUT_BYTES;
    char *out = (char *)malloc(out_cap);
    if (!out) return ENGRAM_DOCBIN_E_MEM;
    size_t w = 0;
    out[0] = '\0';

    /* Reusable 2 MiB inflate scratch buffer (strictly bounded against PDF FlateDecode bombs!) */
    size_t inf_cap = 2u * 1024u * 1024u;
    uint8_t *inf_buf = (uint8_t *)malloc(inf_cap);
    if (!inf_buf) { free(out); return ENGRAM_DOCBIN_E_MEM; }

    size_t pos = 0;
    size_t total_inflated = 0;
    uint32_t streams_seen = 0;
    while (pos + 16u < len && streams_seen < ENGRAM_DOCBIN_MAX_PDF_STREAMS) {
        /* Find `stream` keyword */
        const uint8_t *st = NULL;
        for (size_t i = pos; i + 6u <= len; ++i) {
            if (buf[i] == 's' && memcmp(buf + i, "stream", 6u) == 0) {
                if (i + 6u < len && (buf[i + 6u] == '\n' || buf[i + 6u] == '\r')) {
                    if (i == 0u || isspace(buf[i - 1u]) || buf[i - 1u] == '>') {
                        st = buf + i;
                        break;
                    }
                }
            }
        }
        if (!st) break;
        streams_seen++;

        size_t st_off = (size_t)(st - buf);
        size_t data_s = st_off + 6u;
        if (data_s < len && buf[data_s] == '\r') data_s++;
        if (data_s < len && buf[data_s] == '\n') data_s++;

        /* Find matching `endstream` */
        size_t data_e = data_s;
        int found_end = 0;
        for (size_t i = data_s; i + 9u <= len; ++i) {
            if (buf[i] == 'e' && memcmp(buf + i, "endstream", 9u) == 0) {
                data_e = i;
                found_end = 1;
                break;
            }
        }
        if (!found_end) {
            free(inf_buf); free(out);
            return ENGRAM_DOCBIN_E_FMT;
        }
        while (data_e > data_s && (buf[data_e - 1u] == '\n' || buf[data_e - 1u] == '\r')) data_e--;

        /* Check preceding object dict (up to 512 bytes before `stream`) for nested `/FlateDecode` bombs! */
        size_t dict_s = (st_off > 512u) ? (st_off - 512u) : 0u;
        size_t flate_cnt = docbin_mem_count(buf + dict_s, st_off - dict_s, "/FlateDecode");
        if (flate_cnt >= 2u) {
            free(inf_buf); free(out);
            return ENGRAM_DOCBIN_E_BOMB;
        }
        int is_flate = (flate_cnt == 1u) || docbin_mem_has(buf + dict_s, st_off - dict_s, "/Fl ");

        size_t slen = data_e - data_s;
        if (is_flate && slen >= 2u) {
            size_t ilen = 0;
            int irc = engram_inflate_zlib(buf + data_s, slen, inf_buf, inf_cap, &ilen);
            if (irc == ENGRAM_DOCBIN_E_BOMB) {
                free(inf_buf); free(out);
                return ENGRAM_DOCBIN_E_BOMB;
            }
            if (irc != ENGRAM_DOCBIN_OK) {
                irc = engram_inflate_raw(buf + data_s, slen, inf_buf, inf_cap, &ilen);
                if (irc == ENGRAM_DOCBIN_E_BOMB) {
                    free(inf_buf); free(out);
                    return ENGRAM_DOCBIN_E_BOMB;
                }
            }
            if (irc != ENGRAM_DOCBIN_OK) {
                free(inf_buf); free(out);
                return ENGRAM_DOCBIN_E_FMT;
            }
            total_inflated += ilen;
            if (total_inflated > 4u * 1024u * 1024u) {
                free(inf_buf); free(out);
                return ENGRAM_DOCBIN_E_BOMB;
            }
            if (ilen > 0u) {
                if (docbin_parse_pdf_content(inf_buf, ilen, out, out_cap, &w) != ENGRAM_DOCBIN_OK) {
                    free(inf_buf); free(out);
                    return ENGRAM_DOCBIN_E_BOMB;
                }
            }
        } else if (slen > 0u && !docbin_mem_has(buf + dict_s, st_off - dict_s, "/DCTDecode")) {
            if (docbin_parse_pdf_content(buf + data_s, slen, out, out_cap, &w) != ENGRAM_DOCBIN_OK) {
                free(inf_buf); free(out);
                return ENGRAM_DOCBIN_E_BOMB;
            }
        }
        pos = data_e + 9u;
    }

    /* Fallback for minimal uncompressed PDFs with inline BT..ET outside streams */
    if (w == 0u && docbin_mem_has(buf, len, "BT")) {
        if (docbin_parse_pdf_content(buf, len, out, out_cap, &w) != ENGRAM_DOCBIN_OK) {
            free(inf_buf); free(out);
            return ENGRAM_DOCBIN_E_BOMB;
        }
    }

    free(inf_buf);
    *out_text = out;
    *out_len = w;
    return ENGRAM_DOCBIN_OK;
}

/* Optional safe POSIX `pdftotext` fallback (NO shell — fork/execvp only!) if exotic PDF font encoding yielded <16 bytes */
static inline int engram_docbin_pdftotext_fallback(const char *pdf_path, char **out_text, size_t *out_len) {
#if !defined(_WIN32)
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pipefd[0]); close(pipefd[1]); return -1; }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        char *const args[5] = {(char *)"pdftotext", (char *)"-layout", (char *)pdf_path, (char *)"-", NULL};
        execvp("pdftotext", args);
        _exit(127);
    }
    close(pipefd[1]);
    size_t cap = 65536u, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(pipefd[0]); waitpid(pid, NULL, 0); return -1; }
    for (;;) {
        if (len + 4096u >= cap) {
            if (cap >= 4u * 1024u * 1024u) break;
            cap *= 2u;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
        ssize_t r = read(pipefd[0], buf + len, cap - len - 1u);
        if (r <= 0) break;
        len += (size_t)r;
    }
    close(pipefd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || len == 0u) { free(buf); return -1; }
    buf[len] = '\0';
    *out_text = buf;
    *out_len = len;
    return 0;
#else
    (void)pdf_path; (void)out_text; (void)out_len;
    return -1;
#endif
}

#endif /* ENGRAM_DOCBIN_H */
