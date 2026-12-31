# Contributing to DotEngram (`engram`)

Thank you for helping keep **`.engram`** fast, portable, and rock-solid!

- **Website:** [https://dotengram.com](https://dotengram.com)
- **Repository:** [https://github.com/DotEngram/engram](https://github.com/DotEngram/engram)
- **Models:** [`DotEngram/engram-1`](https://huggingface.co/DotEngram/engram-1) (`EGB1`) · [`DotEngram/engram-1-multilingual`](https://huggingface.co/DotEngram/engram-1-multilingual) (`EGB2`)
- **Contact / Security:** `dev@dotengram.com` (see [SECURITY.md](SECURITY.md) for private vulnerability disclosure)

---

## Core Engineering Principles

1. **Zero Runtime Dependencies in Core C11:** `src/engram.c` and `src/engram_lib.c` must compile with standard C11 + OS primitives only (`-lm -pthread` on POSIX, `psapi.lib` + `advapi32.lib` on Windows) — no Python, no OpenSSL, no external JSON/ZIP/regex libraries.
2. **Strict Portability Across Linux, macOS (Apple Silicon), and Windows (MSVC):** No VLAs (`-Wvla`), no GNU-only extensions in portable builds (`-Wpedantic -pedantic-errors`), clean `-Wshadow -Wundef`, and zero warnings under GCC `-fanalyzer`, Clang `ASan+UBSan`, and MSVC `cl /std:c11 /W4 /WX`.
3. **Fail-Closed & Zero Leaks:** Every parser (cartridges, `.docx`/`.pdf`/`.ipynb`, MCP JSON-RPC, CLI flags, Ed25519 keys, SOC2 audit logs) must reject malformed or ambiguous inputs cleanly with `0` leaked bytes and `0` corrupt writes.
4. **MIT Open Core Forever:** Everything in this repository stays MIT-licensed with no telemetry, paywalls, or usage caps (see [OPEN_CORE.md](OPEN_CORE.md)).

---

## Local Build & Verification Gate (Before Opening a PR)

```sh
# 1. Native build + built-in security/Ed25519/SHA-256 self-tests + 60s demo
make all && make test

# 2. Ultra-strict portable ISO C11 check (0 warnings, 0 VLAs)
cc -std=c11 -O3 -DNO_AVX2 -Wpedantic -pedantic-errors -Wall -Wextra -Werror \
   -Wvla -Wstrict-prototypes -Wold-style-definition -Wundef -Wshadow \
   src/engram.c -lm -pthread -o engram_portable && rm -f engram_portable

# 3. ASan + UBSan memory safety check
make asan

# 4. 15-second zero-Python public verification scorecard
sh benchmarks/reproduce.sh

# 5. Clean working tree before committing (never commit compiled binaries or .egb1/.egb2 weights)
make clean
```

### Pull Request Checklist

- [ ] All 3 OS workflows in `.github/workflows/ci.yml` pass (`ubuntu-latest`, `macos-latest`, `windows-latest` MSVC `/W4 /WX`).
- [ ] Every bug fix includes a minimal regression test in `tests/test_engram.c` or CI.
- [ ] No compiled binaries, `.so`/`.dylib`/`.dll` artifacts, large weight files, or secrets in git diff.
- [ ] Changes to `include/engram.h` preserve `ABI v8` backward compatibility.
