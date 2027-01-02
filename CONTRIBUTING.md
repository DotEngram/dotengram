# Contributing to DotEngram (`dotengram`)

Thank you for helping keep **`.dotengram`** fast, portable, and rock-solid!

- **Website:** [https://dotengram.com](https://dotengram.com)
- **Repository:** [https://github.com/DotEngram/dotengram](https://github.com/DotEngram/dotengram)
- **Models:** [`DotEngram/dotengram-1`](https://huggingface.co/DotEngram/dotengram-1) (`EGB1`) · [`DotEngram/dotengram-1-multilingual`](https://huggingface.co/DotEngram/dotengram-1-multilingual) (`EGB2`)
- **Contact / Security:** `dev@dotengram.com` (see [SECURITY.md](SECURITY.md) for private vulnerability disclosure)

---

## Core Engineering Principles

1. **Single Self-Contained Rust Binary:** `dotengram` compiles via `cargo build --release` (fat LTO, stripped) to a single portable native binary with zero external runtime dependencies — no Python, no daemon, no OpenSSL, no external ML runtime.
2. **Strict Portability & Safety Across Linux, macOS (Apple Silicon), and Windows:** Runtime CPU feature dispatch (`AVX2`/`FMA`/`F16C` on x86_64 with full scalar fallback), memory-safe Rust core, zero clippy warnings (`cargo clippy --all-targets -- -D warnings`).
3. **Fail-Closed & Zero Leaks:** Every parser (cartridges, `.docx`/`.pdf`/`.ipynb`, MCP JSON-RPC, CLI flags, Ed25519 keys, SOC2 audit logs) must reject malformed or ambiguous inputs cleanly with `0` leaked bytes and `0` corrupt writes.
4. **Apache-2.0 Open Core Forever:** Everything in this repository stays Apache-2.0-licensed (with an explicit patent grant and trademark protection) with no telemetry, paywalls, or usage caps (see [OPEN_CORE.md](OPEN_CORE.md)).

---

## Local Build & Verification Gate (Before Opening a PR)

```sh
# 1. Lint with zero warnings
cargo clippy --all-targets -- -D warnings

# 2. Release build + Rust unit/integration tests + built-in self-tests + 60s demo
make all && make test

# 3. 15-second zero-Python public verification scorecard
sh benchmarks/reproduce.sh

# 4. Clean working tree before committing (never commit compiled binaries or .engram.model weights)
make clean
```

### Pull Request Checklist

- [ ] All 3 OS workflows in `.github/workflows/ci.yml` pass (`ubuntu-latest`, `macos-latest`, `windows-latest`).
- [ ] `cargo clippy --all-targets -- -D warnings` and `cargo test --release` pass cleanly.
- [ ] Every bug fix includes a minimal regression test in `tests/integration_suite.rs` or CI.
- [ ] No compiled binaries, `target/` artifacts, large weight files, or secrets in git diff.
