# DotEngram — Technical Reference & Architecture

This document covers the underlying systems engineering, binary formats, cross-agent continuity pipeline, security model, and benchmark methodology for engineers who want to inspect every detail under the hood.

## 1. Core Engine Architecture

- **Language & Dependencies:** Pure Rust (`edition = "2021"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`), compiling to a single `~2.1 MiB` self-contained binary with zero runtime dependencies (no Python, no Node, no ONNX/PyTorch runtime, no background daemon).
- **Hardware Acceleration:** Runtime-dispatched x86_64 AVX2 + FMA + F16C Q4/Q8 kernels (scoped 2-thread execution, vectorized exact-`erf` GELU, AVX2 LayerNorm) with a full portable scalar fallback across Apple Silicon ARM64, older x86_64 CPUs, and Windows.
- **Memory & UTF-8 Safety:** Strict `serde_json` framing for hooks and MCP, bounds-checked cartridge `mmap` parsing (`memmap2`), and explicit `-O3`-immune zeroization of cryptographic & GDPR-shredded buffers.

## 2. Single-File Storage, Discovery & Model Formats

- **`.dotengram` Cartridges (`CRT3`):** Memory-mapped binary cartridge combining an open-addressed inverted index, exact compound-identifier tie-breaking, self-calibrating `NFL1` noise floor, optional `260 B/slot` `int8` quantized vectors (`IVF-256` ANN), temporal validity intervals, scope tags, `MDL1` model-fingerprint trailer (records which neural model produced the stored vectors so switching models never silently mixes incompatible embedding spaces), and backward-compatible `PRV1` provenance metadata (`version` + `source_file`) for lossless `dotengram export`.
- **`.engram.model` Weights (`EGB1` / `EGB2`) & `.wi.bin` (`WI2F`):** Single `mmap`-able file bundling 4-bit group-32 quantized weights + embedded tokenizer (`30,522`-token WordPiece for `engram-1`; `250,002`-piece SentencePiece Unigram Viterbi for `engram-1-multilingual` covering 14 languages / 15 locales: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR), paired with a `1,036 B` 2-logit FP16 write-intent head (`WI2F`). Auto-detected from magic bytes; zero external `tokenizer.json` or ML runtime required. Use `dotengram model use engram-1` or `dotengram model use engram-1-multilingual` to switch active models safely alongside the `CRT3` `MDL1` fingerprint check.
- **Dual-Layer Storage & Automatic Git Worktree Resolution (`src/discovery.rs`):**
  - Personal preferences live in `~/.dotengram/me.dotengram` (backed by `~/.dotengram/me.jsonl`, initialized by `dotengram init-personal`).
  - Private project memory lives in `~/.dotengram/projects/<repo_sha256>/project.dotengram`, where `<repo_sha256>` is the SHA-256 digest of the resolved common repository root (`common_repo_root()`).
  - **Linked git worktrees:** When a checkout contains a `.git` gitfile (`gitdir: ...`), `resolve_git_common_root()` follows `commondir` inside `<main>/.git/worktrees/<name>/` (with fallback to `.../.git/worktrees/<name>` parent resolution) so linked worktrees share the same project memory ID, inherited common-root mounts in `~/.dotengram/registry.json`, and rolling handoffs — while preserving the active worktree label and keeping regular nested repositories (`.git` directories) and git submodules isolated.

## 3. Retrieval, Dual-Layer Stacking & Memory Lifecycle

- **2-Tier Hybrid Cascade (`V2_clean_hyb`):** Ultra-fast lexical fast-path (`0.1–0.4 ms`), escalating via a calibrated margin-aware gate to neural `EGB1`/`EGB2` (`~3.6–3.8 ms` embed / `~4.7–5.5 ms` enrich on `x86_64 AVX2` CPU), with calibrated abstention + unknown structured-ID guards.
- **Dual-Layer Personal + Project Stacking (`search_personal_layer()` + `merge_dual_hits()`):** `dotengram hook`, `dotengram enrich`, `dotengram enrich --adaptive-k`, and MCP `dotengram_enrich` always query BOTH the active project/mounted cartridge and `~/.dotengram/me.dotengram` (when present and distinct). Results are merged and deduplicated under the shared token budget (`MAX_TOKENS_HARD`), evaluated together for cross-layer contradictions (`[⚠️ conflict]`), and passed through bundle-level `sanitize_bundle()` fail-closed. Writable `me.dotengram` cartridges automatically reconcile `MDL1` model-fingerprint mismatches when switching models.
- **Adaptive Multi-Hop (`--hops adaptive --max-hops 10`):** Surprise-gated traversal with visited-slot cycle bitset (`0` hangs on cyclic graphs) and mid-chain temporal/scope/RBAC/injection filtering.
- **Adaptive Dynamic Top-K (`--adaptive-k`):** Score-elbow selection (`K = 0..8`) across both lexical and neural modes.
- **Scheduled Transitions & Contradictions:** Disjoint future effective dates preserve today's active rule until cutover; corpus-adaptive IDF contradiction detection catches opposing duties while ignoring project boilerplate and disjoint time/environment qualifiers.
- **Native Document Importer:** Pure-Rust parsing for `.pdf` (`/FlateDecode`, fails closed on `/Encrypt`), `.docx` (ZIP+DEFLATE incl. comments/footnotes, blocks ZIP-slip/XXE), `.ipynb`, `.csv`, `.md`, `.tex`, and `.html`.

- **Guarded Compound-Prompt Write-Intent Span Extraction (`src/wi.rs`, `src/hook.rs`):** On multi-sentence/multi-clause prompts where a one-off task prefix dilutes a clear standing rule (or would pollute saved memory), `evaluate_compound_wi()` isolates only the clean standing-rule span (`<= 4` extra encodes max, `0` extra encodes on normal single-sentence or ignore turns) while enforcing whole-prompt + span security sanitization, bundle collusion checks, high-risk policy checks, and speech-act/attribution framing guards.

## 4. Opt-In Cross-Agent Rolling Handoff Architecture (`src/handoff.rs`)

- **Strictly Opt-In by Default:** Automatic rolling handoff defaults to **OFF** (`handoff_enabled() == false`). Fresh threads stay untouched and local external transcripts are never scanned unless explicitly enabled via `dotengram handoff enable` (`~/.dotengram/handoff_enabled`), `install.sh --with-handoff`, or `DOTENGRAM_HANDOFF=1` (`DOTENGRAM_HANDOFF=0` always disables). Manual `dotengram save` / `dotengram resume` (CLI and MCP) works on demand at all times.
- **Strict Ephemeral Isolation:** When opted in, rolling handoffs are stored per-repository at `~/.dotengram/projects/<repo_sha256>/handoff.json` (mode `0600` on Unix, atomic durable writes guarded by `handoff.lock`) with a human-readable Markdown mirror at `slots/latest.md`. Handoff state never writes to `blocks.jsonl`, `.dotengram` cartridges, or the repository working tree. Default TTL is `86400` seconds (24 hours; configurable via `DOTENGRAM_HANDOFF_TTL`, clamped `1..604800`s).
- **Three Capture Triggers (Active Only When Opted In):**
  1. **`Stop` Hook (`dotengram hook --agent <name>`):** Extracts the active goal, last 2–3 decisions/findings, and open next steps from `last_assistant_message` and/or `transcript_path`, combined with live `git rev-parse --abbrev-ref HEAD`, `git status --porcelain`, and `git diff --shortstat`.
  2. **Local Quota-Crash Fallback (`discover_newer_local_transcript()`):** Only when opted in and an agent dies mid-turn before `Stop` fires, inspects bounded head (`8 KiB`) and tail (`256 KiB`) windows of up to `10` recent JSONL transcripts under `~/.codex/sessions/` (`$CODEX_HOME/sessions`) and `~/.claude/projects/` (`$CLAUDE_CONFIG_DIR/projects`) matching `common_repo_root()` within TTL, merged with live git status/diff.
  3. **Manual Save Mirror (`dotengram save`):** Mirrors the `"latest"` slot into `handoff.json` when automatic handoff is opted in.
- **One-Shot Budgeted Injection:** Consumed once per `(agent, session_id)` on `SessionStart` (or first `UserPromptSubmit` / `BeforeAgent` / `PreInvocation` after an agent switch or new session within TTL), with a lock-free fast-path skip once consumed. Rendered boot cards are capped at `250` estimated tokens (`HANDOFF_MAX_TOKENS`), surface `● DotEngram · handed off from <Agent> (<age> · <N> tok)` in host UI notices, and emit `handoff.captured` / `handoff.resumed` records to `DOTENGRAM_ACTIVITY_LOG` when enabled.
- **Fail-Closed Security Pipeline:** Every field passes `redact_secrets()` (dropping PEM private keys and redacting API keys, tokens, `Bearer` headers, and secret/password key-value pairs) and `sanitize_text()` before saving and again before rendering; the complete assembled card passes `sanitize_bundle()` fail-closed.

## 5. Out-of-the-Box Tool Wiring (`install.sh` + `dotengram connect` / `dotengram disconnect`)

`install.sh` is a compact, auditable POSIX shell script (`~208` lines, wrapped in `main "$@"`, zero inline Python or JavaScript) that verifies release binaries by SHA-256, rejects `--from-source` when piped, never reads `$PWD` files on piped installs, and treats EOF / Ctrl-D on the consent prompt as an immediate cancel (`0` files written). Once the verified binary is installed, interactive setup, model pull, personal memory init, and AI tool config wiring are handled in compiled Pure Rust by **`dotengram connect`** (and cleanly reversed by **`dotengram disconnect`**):
- In interactive terminals, both `install.sh` and `dotengram connect` preview what will change (`[Enter] install  [c] customize  [q] quit`) before touching any file, and cancel with `0` files written on `q`, `n`, or EOF / Ctrl-D.
- In non-interactive/CI shells without `--yes` or `--connect`, AI tool config edits are skipped automatically.
- Every modified JSON, TOML, or OpenCode plugin file is backed up once to `*.dotengram.bak` before editing. By default when approved, `dotengram connect` wires **shared memory only** (no `Stop`/`SessionStart` hooks and no automatic handoff unless opted in):
  - **Claude Code:** `~/.claude/settings.json` (`UserPromptSubmit` → `dotengram hook --agent claude-code`; adds `SessionStart`, `Stop` only with `--with-handoff`) + `~/.claude.json` (`mcpServers.dotengram` → `dotengram mcp`).
  - **Codex CLI:** `~/.codex/hooks.json` (`UserPromptSubmit` → `dotengram hook --agent codex`; adds `SessionStart`, `Stop` only with `--with-handoff`) + `~/.codex/config.toml` (`[mcp_servers.dotengram]` → `dotengram mcp`).
  - **Cursor:** `~/.cursor/mcp.json` (`mcpServers.dotengram` → `dotengram mcp`).
  - **Gemini CLI:** `~/.gemini/settings.json` (`BeforeAgent` → `dotengram hook --agent gemini`).
  - **Gemini / T3 Code:** `~/.gemini/config/hooks.json` (`PreInvocation` → `dotengram hook`).
  - **OpenCode v2:** `~/.config/opencode/plugins/dotengram/` (`dotengram.js` + `package.json`, embedded at compile time in `src/connect.rs` — routes strictly through `dotengram hook --agent opencode`, never loads unapproved repo cartridges or models).

Flags: `--custom` (interactive model/tool/auto-save/handoff picker), `-y`/`--yes` (non-interactive accept), `--connect` (consent to tool wiring), `--connect-only` (wire tools without re-downloading binary/model), `--no-auto-save` (persists `~/.dotengram/auto_save = 0`), `--with-handoff` (opt in to automatic rolling handoff + `Stop`/`SessionStart` hooks), `--no-hooks` (skip wiring), `--uninstall-hooks` / `dotengram disconnect` (cleanly remove all DotEngram hooks, MCP entries, plugins, and `~/.dotengram/handoff_enabled` while preserving user settings). Release binaries are published with SHA-256 checksums, ad-hoc macOS code signing (`codesign --force --sign -`), and Sigstore build provenance attestations (`actions/attest-build-provenance`).

## 6. Enterprise Security, Compliance & Reproducible Benchmarks

- **Cryptographic Authority:** RFC 8032 Ed25519 signing (`dotengram keygen` / `sign` / `verify`) with `[LOCKED:1]` immutable organization policies and strict small-subgroup / malleability rejection.
- **Tamper-Evident SOC2 Audit Log:** FIPS 180-4 SHA-256 hash-chained append log (`dotengram audit-verify`, `100%` line-exact tamper detection).
- **GDPR Forensic Shredding (`.dotengram` + `.jsonl` + undo journal):** Both slot-based `dotengram forget <cart> <slot_id>` and key-based `dotengram forget <jsonl> [cart] --key <k>` (plus `dotengram fleet-forget`) zero slot payloads, vectors, and orphaned vocabulary tokens in `.dotengram`, scrub matching records from sibling `.jsonl` files, purge & zero any matching entries from `~/.dotengram/undo.json`, rebuild Bloom filters, `fsync`/`ftruncate`, and wipe sensitive RAM buffers via volatile `secure_zero` (`0` secret bytes left on disk, verified by `benchmarks/reproduce.sh` and integration tests; `dotengram forget` is never undoable).
- **Hardening Verification:** All 7 P0/P1 red-team hardenings built in (fail-closed MCP metadata validation, multilingual prompt-injection defense across all 14 languages / 15 locales including HI/Hinglish/TA/BN/TE/PT/JA/AR/ZH-TW/DE, risky-policy auto-save blocking, unbounded hook stdin >64 KiB, path-traversal key rejection, full-width `？`/`؟` question suppression). See [SECURITY.md](../SECURITY.md) for the full threat model.
- **One-Command Benchmark Reproduction:** Run `sh benchmarks/reproduce.sh` (core engine, security & GDPR check) and `python3 benchmarks/meridian_132/run.py` (full 25,279-rule Meridian 132 retrieval, abstention, expired-leakage, and token-cost benchmark; dataset bundled in [`benchmarks/meridian_132/`](../benchmarks/meridian_132/)).

## 7. Building From Source

```bash
make          # cargo build --release -> ./dotengram
make test     # cargo test --release + selftests + 60s demo
make clippy   # cargo clippy --all-targets -- -D warnings
make clean
```

## 8. CLI & Environment Reference

```bash
dotengram --help
```
Key subcommands:
- **Setup, Discovery & Models:** `connect`, `disconnect`, `setup`, `init-personal`, `mount`, `doctor`, `model list|info|verify|pull|use`
- **Memory Read/Write & Lifecycle:** `remember`, `undo`, `polish --prompt|--apply <patch.json>`, `forget`, `compile`, `enrich`, `hook [--agent <name>]`, `capture-hook`, `pending`, `approve`, `reject`, `compact`, `gc`, `hygiene`, `status`, `list`
- **Cartridge Inspection, Sync & Handoff:** `inspect`, `diff`, `export`, `merge`, `auto-save enable|disable|status`, `handoff enable|disable|status`, `handoff <blocks> <cart>`, `save`, `resume`, `map`, `scan`, `import`, `ci-check`, `genswap`, `mcp` (exposes `dotengram_remember`, `dotengram_enrich`, `dotengram_forget`, `dotengram_save`, `dotengram_resume`, and read-only `dotengram_polish_plan`)
- **Cryptography, Audit & Compliance:** `keygen`, `sign`, `verify`, `audit-verify`, `fleet-forget`, `verify-cert`

Key environment variables:
- `DOTENGRAM_HANDOFF` — set `1` to opt in to automatic cross-agent rolling handoffs, or `0` to force off (default: off / opt-in via `dotengram handoff enable` or `install.sh --with-handoff`).
- `DOTENGRAM_HANDOFF_TTL` — rolling handoff expiry in seconds (default: `86400`, clamped `1..604800`).
- `DOTENGRAM_DISPLAY` / `DOTENGRAM_VISIBILITY` — `compact` (default), `expanded`, or `none` (host status notices only; never alters injected context).
- `DOTENGRAM_AUTO_SAVE` — set `0` to override automatic high-confidence directive saves off, or `1` to force on (persisted default controlled via `dotengram auto-save enable|disable|status` at `~/.dotengram/auto_save`).
- `DOTENGRAM_CARTRIDGE` — explicit cartridge path override.
- `DOTENGRAM_ACTIVITY_LOG` — optional local JSONL activity log path (`memory.*` and `handoff.*` events; off by default).
