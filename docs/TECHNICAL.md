# DotEngram — Technical Reference & Architecture

This document covers the underlying systems engineering, binary formats, security model, and benchmark methodology for engineers who want to inspect every detail under the hood.

## 1. Core Engine Architecture

- **Language & Dependencies:** Pure ISO C11 (`-std=c11 -Wall -Wextra -Werror -pedantic-errors`), zero runtime dependencies beyond standard OS libraries (`libc`, `libm`, `pthread` / Win32). macOS ARM64 binaries link solely against `/usr/lib/libSystem.B.dylib`.
- **Hardware Acceleration:** Hand-written x86_64 AVX2 + FMA (`2` threads), Apple Silicon ARM64 NEON (`vdotq_s32`), portable scalar fallback (`-DNO_AVX2`), and native Windows MSVC (`cl.exe`).
- **Embeddable C ABI (`include/engram.h`):** Shared library (`libengram.so` / `libengram.dylib` / `engram.dll`, `ABI v8`) with zero-leak multi-thread safety (`0 KiB` RSS delta across 10,000+ concurrent queries).

## 2. Single-File Storage & Model Formats

- **`.engram` Cartridges (`CRT3`):** Memory-mapped binary cartridge combining an open-addressed inverted index, exact compound-identifier tie-breaking, self-calibrating `NFL1` noise floor, optional `260 B/slot` `int8` quantized vectors (`IVF-256` ANN), temporal validity intervals, scope tags, and backward-compatible `PRV1` provenance metadata (`version` + `source_file`) for lossless `engram export`.
- **`.engram.model` Weights (`EGB1` / `EGB2`):** Single `mmap`-able file bundling 4-bit group-32 quantized weights + embedded tokenizer (`30,522`-token WordPiece for `engram-1`; `250,002`-piece SentencePiece Unigram Viterbi for `engram-1-multilingual`). Auto-detected from magic bytes; zero external `tokenizer.json` or Python/PyTorch/ONNX runtime required.

## 3. Retrieval & Memory Lifecycle

- **2-Tier Hybrid Cascade:** Ultra-fast lexical path (`0.1–0.4 ms`), escalating via a margin-aware gate to neural `EGB1`/`EGB2` (`2.4–7.1 ms`) only when needed, with calibrated abstention + unknown structured-ID guards.
- **Adaptive Multi-Hop (`--hops adaptive --max-hops 10`):** Surprise-gated traversal with visited-slot cycle bitset (`0` hangs on cyclic graphs) and mid-chain temporal/scope/RBAC/injection filtering.
- **Adaptive Dynamic Top-K (`--adaptive-k`):** Score-elbow selection (`K = 0..8`) across both lexical and neural modes.
- **Scheduled Transitions & Contradictions:** Disjoint future effective dates preserve today's active rule until cutover; corpus-adaptive IDF contradiction detection catches opposing duties while ignoring project boilerplate and disjoint time/environment qualifiers.
- **Native Document Importer:** Pure C11 parsing for `.pdf` (`/FlateDecode`, fails closed on `/Encrypt`), `.docx` (ZIP+DEFLATE incl. comments/footnotes, blocks ZIP-slip/XXE), `.ipynb`, `.csv`, `.md`, `.tex`, and `.html`.

## 4. Enterprise Security & Compliance

- **Cryptographic Authority:** RFC 8032 Ed25519 signing (`engram keygen` / `sign` / `verify`) with `[LOCKED:1]` immutable organization policies and strict small-subgroup / malleability rejection.
- **Tamper-Evident SOC2 Audit Log:** FIPS 180-4 SHA-256 hash-chained append log (`engram audit-verify`, `50,000` links verified in `126 ms`, `100%` line-exact tamper detection).
- **GDPR Forensic Shredding:** `engram forget --key` & `engram fleet-forget` scrub orphaned vocabulary tokens, rebuild Bloom filters, zero slack space, `fsync`/`ftruncate`, and wipe sensitive RAM buffers via `-O3`-immune `engram_secure_zero()`.
- **Hardening Verification:** `13.5M+` Apple Silicon `clang -fsanitize=address,undefined` fuzz cases clean (`0` crashes, `0` leaks, `0` OOB/UB), `73/73` `engram_memtrack` zero-leak paths, and `6/6` byte-for-byte reproducible SHA-256 builds.

## 5. Building From Source

```bash
make          # builds ./engram and shared library
make test     # runs C11 selftests & unit suite
make clean
```

## 6. CLI Quick Reference

```bash
engram --help
```
Key subcommands: `setup`, `remember`, `forget`, `compile`, `enrich`, `inspect`, `diff`, `export`, `merge`, `save`, `resume`, `map`, `hygiene`, `doctor`, `import`, `mcp`, `model`, `keygen`, `sign`, `verify`, `audit-verify`, `fleet-forget`.
