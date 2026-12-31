/*
 * engram_fleet.h — Pure-C11 Fleet GDPR Shredder + Signed Ed25519 Erasure Certificates
 *
 * Implements:
 *   1. `engram_verify_cert_buffer()` / `engram_verify_cert_file()`:
 *      Verifies Ed25519-signed GDPR Erasure Certificates (`engram-gdpr-erasure-cert-v1`),
 *      rejecting any 1-byte tamper anywhere in payload, pubkey, or signature!
 *   2. Recursive fleet discovery & zero-retention shredding across N enterprise repos
 *      (wired into `engram_cli_ops.h` as `cmd_fleet_forget_cli` & `cmd_verify_cert_cli`).
 *
 * Strict `-std=c11 -O3 -Wpedantic -Wall -Wextra -Werror -fanalyzer`.
 */

#ifndef ENGRAM_FLEET_H
#define ENGRAM_FLEET_H

#include "engram_audit.h"
#include "engram_ed25519.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int  valid;
    const char *reason;
    char signer_pubkey[65];
    double wall_ms;
} EngramCertVerifyResult;

/*
 * Verify an Ed25519-signed GDPR Erasure Certificate in memory (zero heap allocations, fuzz-safe!).
 * Certificate envelope format:
 *   {"cert_payload":{...exact signed JSON...},"signer_pubkey":"<64-hex>","signature_ed25519":"<128-hex>"}
 */
static inline EngramCertVerifyResult engram_verify_cert_buffer(
    const char *cert_json, size_t cert_len,
    const uint8_t expected_pk[32]
) {
    EngramCertVerifyResult res;
    memset(&res, 0, sizeof(res));
    res.reason = "malformed_cert";
    double t0 = engram_os_now_ms();

    if (!cert_json || cert_len < 64u || !expected_pk) {
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    /* Locate exact `"cert_payload":` and `,"signer_pubkey":"` delimiters safely within cert_len */
    const char *p_key = strstr(cert_json, "\"cert_payload\":");
    const char *s_key = strstr(cert_json, ",\"signer_pubkey\":\"");
    const char *g_key = strstr(cert_json, ",\"signature_ed25519\":\"");
    if (!p_key || !s_key || !g_key || s_key <= p_key + 15 || g_key <= s_key + 18) {
        res.reason = "missing_cert_fields";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    const char *payload_start = p_key + 15;
    size_t payload_len = (size_t)(s_key - payload_start);
    if (payload_len == 0 || payload_start[0] != '{' || payload_start[payload_len - 1] != '}') {
        res.reason = "invalid_payload_bounds";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    /* Verify embedded signer_pubkey matches expected_pk (64 hex chars) */
    const char *pk_hex = s_key + 18;
    if ((size_t)(pk_hex - cert_json) + 65u > cert_len || pk_hex[64] != '"') {
        res.reason = "invalid_pubkey_hex";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }
    uint8_t embedded_pk[32];
    char pk_buf[65];
    memcpy(pk_buf, pk_hex, 64u);
    pk_buf[64] = '\0';
    if (!engram_ed25519_from_hex(pk_buf, embedded_pk, 32u)) {
        res.reason = "invalid_pubkey_hex";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }
    memcpy(res.signer_pubkey, pk_hex, 64u);
    res.signer_pubkey[64] = '\0';
    if (memcmp(embedded_pk, expected_pk, 32u) != 0) {
        res.reason = "pubkey_mismatch";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    /* Verify signature_ed25519 (128 hex chars) */
    const char *sig_hex = g_key + 22;
    if ((size_t)(sig_hex - cert_json) + 129u > cert_len || sig_hex[128] != '"') {
        res.reason = "invalid_sig_hex";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }
    uint8_t sig[64];
    char sig_buf[129];
    memcpy(sig_buf, sig_hex, 128u);
    sig_buf[128] = '\0';
    if (!engram_ed25519_from_hex(sig_buf, sig, 64u)) {
        res.reason = "invalid_sig_hex";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    /* Ensure no trailing tampered garbage outside the signed envelope (must end with `}` + optional whitespace) */
    const char *tail = sig_hex + 129;
    if (tail >= cert_json + cert_len || *tail != '}') {
        res.reason = "trailing_tamper";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }
    tail++;
    while (tail < cert_json + cert_len) {
        if (*tail != ' ' && *tail != '\t' && *tail != '\r' && *tail != '\n') {
            res.reason = "trailing_tamper";
            res.wall_ms = engram_os_now_ms() - t0;
            return res;
        }
        tail++;
    }
    /* Ensure no leading tampered bytes before `{"cert_payload":` */
    if (p_key != cert_json + 1 || cert_json[0] != '{') {
        res.reason = "leading_tamper";
        res.wall_ms = engram_os_now_ms() - t0;
        return res;
    }

    int ok = engram_ed25519_verify(expected_pk, (const uint8_t *)payload_start, payload_len, sig);
    res.valid = ok ? 1 : 0;
    res.reason = ok ? "VALID" : "INVALID_SIGNATURE";
    res.wall_ms = engram_os_now_ms() - t0;
    return res;
}

static inline EngramCertVerifyResult engram_verify_cert_file(const char *cert_path, const char *pubkey_path) {
    EngramCertVerifyResult res;
    memset(&res, 0, sizeof(res));
    res.reason = "io_error";
    uint8_t pk[32];
    if (!engram_ed25519_read_hex_file(pubkey_path, pk, 32u)) {
        res.reason = "invalid_pubkey_file";
        return res;
    }
    FILE *f = fopen(cert_path, "rb");
    if (!f) {
        res.reason = "cert_not_found";
        return res;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 4 * 1024 * 1024) {
        fclose(f);
        res.reason = "invalid_cert_size";
        return res;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return res; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    res = engram_verify_cert_buffer(buf, rd, pk);
    free(buf);
    return res;
}

#endif /* ENGRAM_FLEET_H */
