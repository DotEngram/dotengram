# Open-Core License Boundary & Commercial Policy

`.engram` follows the **SQLite / DuckDB / Tailscale** trust model: the entire local cartridge engine, binary format, cryptographic primitives, security firewall, and developer tooling are **Apache-2.0-licensed open source forever** (with an explicit patent grant, trademark protection, and zero lock-in) — with zero telemetry, zero phone-home, zero artificial row limits, and zero crippleware.

---

## 1. Free & Apache-2.0-Licensed Forever (100% Open Core)

Everything inside this repository is Apache-2.0-licensed — providing an explicit patent grant, trademark protection, and unrestricted personal, academic, and commercial production use:

- **Core Rust Engine & Binary Cartridge Format (`CRT2` / `CRT3`):** Single self-contained Rust `dotengram` binary (`src/`).
- **All Local Retrieval, Ingestion, Multi-Hop & Thread-Handoff Features:** `init`, `init-personal`, `mount`, `save`/`resume` (adaptive `80..500`-tok `HANDOFF.md` boot cards with hostile-rule stripping), `map` (40/40 hostile-hardened full + incremental repo symbol map), `scan`, `import` (native pure-Rust `.docx` ZIP+DEFLATE & `.pdf` `/FlateDecode` with anti-ZIP-bomb caps, plus `.md`, `.tex`, `.csv`, `.ipynb`, `.html`, `.txt`), `capture-hook` (`50 µs` speech-hardened passive `Stop` hook + `--stage`/`pending`/`approve`/`reject` review inbox + zero-config `$HOME/.dotengram/me.engram` personal preference routing), `model list/info/verify/pull/use` (FIPS 180-4 SHA-256 verified atomic install & safe model switching), `compile` (`CRT3` + 16-byte `NFL1` trailer + `MDL1` model-fingerprint trailer + 8-byte aligned `--quant-kvec int8` `3.88×` embedding compression + SHA-256 `--kvec-cache`), `bench-kvec`, `bench-ivf` (`100K`-slot 2-stage `int8` SIMD IVF in `0.29 ms`, `100%` R@1/R@3), `compact`, `gc` (dead-PID orphan `.tmp` zero-overwrite cleanup), `enrich` (adaptive boilerplate-flood suppression `40/40`, adaptive surprise-gated `--hops adaptive --max-hops 10` with mid-chain temporal/scope/RBAC/security enforcement, `--top-k adaptive`, `--write-intent`, implicit semantic `[⚠️ conflict]` detection), `remember`, `forget` (`0`-byte crash-safe `.wlock` + live-inode + synchronous JSONL GDPR disk shred), `status`, `list`, `diff`, `doctor`, `ci-check`, `genswap`, `merge` / `merge-jsonl` (zero-conflict Git merge driver), and `mcp` (5-tool stdio JSON-RPC 2.0 server).
- **Full Security, Cryptography & Compliance Primitives:**
  - `src/security.rs` `2048`-bit trigram Bloom prompt-injection & exfiltration firewall (`80/80` evasion suite).
  - Pure-Rust RFC 8032 Ed25519 signing (`keygen`, `sign`, `verify`, `ed25519-selftest`) and immutable `--org`/`--repo` RBAC + up to 8-cartridge federation (`--carts`).
  - FIPS 180-4 SHA-256 hash-chained SOC2 `.dotengram/audit.jsonl` + `audit-verify` + single-host `fleet-forget` & signed GDPR Erasure Certificates (`verify-cert`).
- **Domain Normalizer (`src/norm.rs`) & Multi-Agent Harnesses:** Case-sensitive SI units, signed temperatures, legal/finance clauses, LaTeX math, zero-dependency Python SDK (`integrations/python/engram_sdk.py` / `sdk/python/engram.py`, PyPI: `dotengram`), zero-dependency Node.js SDK (`integrations/node/engram.mjs`, npm: `dotengram`), and drop-in templates for Claude Code, OpenCode, Codex CLI, Gemini, Cursor, Windsurf, and generic MCP clients.
- **No Artificial Ceilings:** Unlimited blocks (`250,000+` verified), unlimited repositories, unlimited queries, zero tracking, zero account required.

---

## 2. Commercial Enterprise Offerings (Built On Top Of Open Core)

Organizations running `.engram` across hundreds of repositories, regulated divisions, or air-gapped environments can purchase commercial support and fleet infrastructure without ever locking their data into a proprietary format:

1. **Enterprise Fleet Control Plane (Self-Hosted / Air-Gapped / VPC):**
   - Organization-wide cartridge distribution, automated key rotation & HSM/KMS-backed Ed25519 org signing, multi-region fleet GDPR orchestration, and SIEM / Datadog / Splunk log streaming for `.dotengram/audit.jsonl`.
   - SSO / SAML / OIDC RBAC policy management mapping directory groups to signed `--org` and `--scope` cartridges.
2. **Forward-Deployed Domain Specialist Engineering (FDE):**
   - Rapid 1-GPU custom domain semantic router adaptation for high-stakes verticals (Private Capital / Legal, Wet-Lab Biology / Pharma, Defense / Semiconductor IP) trained strictly inside customer VPC or on-prem hardware.
   - Custom enterprise document-pipeline connectors (Confluence, SharePoint, Notion Enterprise, Electronic Lab Notebooks, Virtual Data Rooms) compiling directly into standard open `CRT3` cartridges.
3. **Enterprise Support, Compliance & SLA:**
   - Dedicated engineering SLA, long-term security backports, FIPS-validated crypto build integration, and custom compliance audit packages (SOC2 Type II, ISO 27001, HIPAA/21 CFR Part 11).

---

## 3. Our Zero Lock-In Guarantee

Because `CRT3` and `.dotengram/blocks.jsonl` are open, documented, Git-friendly formats and the entire `dotengram` engine is Apache-2.0-licensed (with explicit patent grant and trademark protection):

- **You always own your memory:** Any cartridge built with commercial tooling remains 100% readable, verifiable, compactable, and queryable by the Apache-2.0 open-source binary forever.
- **Zero cloud dependency:** Your rules never leave your machine unless you explicitly choose to sync them.
