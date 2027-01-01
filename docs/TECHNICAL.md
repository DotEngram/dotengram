# DotEngram — Technical Reference & Architecture

This document covers the underlying systems engineering, binary formats, security model, and benchmark methodology for engineers who want to inspect every detail under the hood.

## 1. Core Engine Architecture

- **Language & Dependencies:** Pure Rust (`edition = "2021"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`), compiling to a single ~1.6 MiB self-contained binary with zero runtime dependencies (no Python, no Node, no ONNX/PyTorch runtime, no background daemon).
- **Hardware Acceleration:** Runtime-dispatched x86_64 AVX2 + FMA + F16C Q4/Q8 kernels (scoped 2-thread execution, vectorized exact-`erf` GELU, AVX2 LayerNorm) with a full portable scalar fallback across Apple Silicon ARM64, older x86_64 CPUs, and Windows.
- **Memory & UTF-8 Safety:** Strict `serde_json` framing for hooks and MCP, bounds-checked cartridge `mmap` parsing (`memmap2`), and explicit `-O3`-immune zeroization of cryptographic & GDPR-shredded buffers.

## 2. Single-File Storage & Model Formats

- **`.engram` Cartridges (`CRT3`):** Memory-mapped binary cartridge combining an open-addressed inverted index, exact compound-identifier tie-breaking, self-calibrating `NFL1` noise floor, optional `260 B/slot` `int8` quantized vectors (`IVF-256` ANN), temporal validity intervals, scope tags, and backward-compatible `PRV1` provenance metadata (`version` + `source_file`) for lossless `engram export`.
- **`.engram.model` Weights (`EGB1` / `EGB2`) & `.wi.bin` (`WI2F`):** Single `mmap`-able file bundling 4-bit group-32 quantized weights + embedded tokenizer (`30,522`-token WordPiece for `engram-1`; `250,002`-piece SentencePiece Unigram Viterbi for `engram-1-multilingual`), paired with a `1,036 B` 2-logit FP16 write-intent head (`WI2F`). Auto-detected from magic bytes; zero external `tokenizer.json` or ML runtime required.

## 3. Retrieval & Memory Lifecycle

- **2-Tier Hybrid Cascade (`V2_clean_hyb`):** Ultra-fast lexical fast-path (`0.1–0.4 ms`), escalating via a calibrated margin-aware gate to neural `EGB1`/`EGB2` (`~4.1 ms` median on CPU), with calibrated abstention + unknown structured-ID guards.
- **Adaptive Multi-Hop (`--hops adaptive --max-hops 10`):** Surprise-gated traversal with visited-slot cycle bitset (`0` hangs on cyclic graphs) and mid-chain temporal/scope/RBAC/injection filtering.
- **Adaptive Dynamic Top-K (`--adaptive-k`):** Score-elbow selection (`K = 0..8`) across both lexical and neural modes.
- **Scheduled Transitions & Contradictions:** Disjoint future effective dates preserve today's active rule until cutover; corpus-adaptive IDF contradiction detection catches opposing duties while ignoring project boilerplate and disjoint time/environment qualifiers.
- **Native Document Importer:** Pure-Rust parsing for `.pdf` (`/FlateDecode`, fails closed on `/Encrypt`), `.docx` (ZIP+DEFLATE incl. comments/footnotes, blocks ZIP-slip/XXE), `.ipynb`, `.csv`, `.md`, `.tex`, and `.html`.

## 4. Enterprise Security & Compliance

- **Cryptographic Authority:** RFC 8032 Ed25519 signing (`engram keygen` / `sign` / `verify`) with `[LOCKED:1]` immutable organization policies and strict small-subgroup / malleability rejection.
- **Tamper-Evident SOC2 Audit Log:** FIPS 180-4 SHA-256 hash-chained append log (`engram audit-verify`, `100%` line-exact tamper detection).
- **GDPR Forensic Shredding:** `engram forget --key` & `engram fleet-forget` scrub orphaned vocabulary tokens, rebuild Bloom filters, zero slack space, `fsync`/`ftruncate`, and wipe sensitive RAM buffers.
- **Hardening Verification:** All 7 P0/P1 red-team hardenings built in (fail-closed MCP metadata validation, multilingual prompt-injection defense across HI/JA/AR/ZH-TW/Hinglish/DE, risky-policy auto-save blocking, unbounded hook stdin >64 KiB, path-traversal key rejection, full-width `？`/`؟` question suppression).

## 5. Building From Source

```bash
make          # cargo build --release -> ./engram
make test     # cargo test --release + selftests + 60s demo
make clippy   # cargo clippy --all-targets -- -D warnings
make clean
```

## 6. CLI Quick Reference

```bash
engram --help
```
Key subcommands: `setup`, `remember`, `forget`, `compile`, `enrich`, `hook`, `inspect`, `diff`, `export`, `merge`, `save`, `resume`, `map`, `hygiene`, `doctor`, `import`, `mcp`, `model`, `keygen`, `sign`, `verify`, `audit-verify`, `fleet-forget`.
