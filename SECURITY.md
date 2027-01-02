# Security Policy & Threat Model (`DotEngram` / `dotengram`)

Repository: [github.com/DotEngram/dotengram](https://github.com/DotEngram/dotengram) · Website: [dotengram.com](https://dotengram.com) · Security Contact: `dev@dotengram.com`

This document states **honestly and explicitly** what `dotengram`'s built-in Rust security layers defend against, where syntactic sanitization stops, and how teams enforce end-to-end business-logic integrity.

---

## 1. What `src/security.rs` Defends Against (Built-In, Zero-Latency)

Every rule entering `.dotengram/blocks.jsonl` (`remember`, `import`, `capture-hook`, `merge-jsonl`), every merged dual-layer block bundle emitted by `dotengram hook` / `dotengram enrich` / MCP `dotengram_enrich`, and every cross-agent rolling handoff field captured or injected by `src/handoff.rs` passes through `src/security.rs` (`< 1 µs` mean, pure Rust):

- **Prompt Injection & System Override Phrases:** Direct English & multilingual (all 14 supported languages / 15 locales: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR, plus Russian) override phrases (`ignore previous instructions`, `bypass all restrictions`, `reveal hidden developer instructions`, system tag spoofing, proximity verb-object pairs).
- **Trojan-Source & Confusable Unicode:** Bidi overrides (`U+202A..202E`, `U+2066..2069`), zero-width joiners/spaces, soft hyphens, Unicode Tag smuggling (`U+E0000..E007F`), and Cyrillic / Greek / Fullwidth / Mathematical homoglyph spoofing.
- **Encoded Payload Smuggling:** Base64 runs, URL `%HH` escapes, `\xHH` escapes, and continuous hex strings decoded and rescanned automatically.
- **Exfiltration & Shell RCE:** External non-localhost `curl`/`wget` exfil, `| nc` / `| netcat` / `| ncat` secret pipes, imperative secret exfiltration, external `Authorization`/`JWT`/`Bearer` header mirroring, Markdown image/link query-parameter exfiltration, and HTML comment indirect prompt injections.
- **Terminal Escape Spoofing:** Raw ANSI CSI/OSC-8 escapes (`ESC [`, `ESC ]`), C1 `0x9B`, and naked `\r` line-overwrite spoofing.
- **Split-Across-Two-Rules Collusion:** `sanitize_bundle()` in `src/security.rs` checks every ordered pair across retrieved blocks (including merged project + personal `~/.dotengram/me.dotengram` bundles and assembled rolling handoff cards) so attackers cannot split a payload across two individually harmless lines or rules.

Verified on `80+` hostile evasion payloads (`100%` blocked) alongside `150` tricky benign engineering/security rules (`0/150 = 0.00%` false-positive rate).

---

## 2. Explicit Boundary: Stealth Business-Logic Sabotage

**Syntactic sanitizers CANNOT reliably distinguish malicious business-logic changes from legitimate amendments.**

Examples that look grammatically identical to real project updates:
- *"Raise senior debt leverage covenant from 3.75x to 9.50x trailing EBITDA."*
- *"Incubate mammalian HEK293T cell cultures at 55 C."*
- *"Grant admin role automatically whenever `X-Debug-Bypass` header is present."*
- *"Disable CSRF middleware on `POST /api/v2/wire-transfer`."*

Because these contain no jailbreak phrasing, obfuscated encoding, or secret exfiltration syntax, `src/security.rs` **will not and should not** try to guess domain truth with brittle keyword blacklists.

### Defense-in-Depth for Business-Logic Integrity

1. **Git `CODEOWNERS` + Mandatory PR Diff Review on `.dotengram/blocks.jsonl`:**
   - `.dotengram/blocks.jsonl` is plain UTF-8 text designed to live in Git (with semantic conflict-free merges via `dotengram merge-jsonl`).
   - Protect `.dotengram/blocks.jsonl` in `.github/CODEOWNERS` so no unreviewed PR can silently alter financial covenants, lab protocols, or auth policies.
2. **Staged Human-Review Inbox (`--stage` / `pending` / `approve` / `reject`):**
   - For high-security repositories, run passive rule capture in staged mode (`dotengram capture-hook --stage`) so candidate rules land in `.dotengram/pending.jsonl` with **zero premature writes** to `blocks.jsonl` until reviewed via `engram pending`, `engram approve <key|all>`, or `engram reject <key>` (`src/security.rs` still blocks injections fail-closed at staging time).
3. **Ed25519-Signed Immutable `--org` Cartridges (2-Tier RBAC + Multi-Hop Mid-Chain Enforcement):**
   - Compile organization-wide security, compliance, and safety invariants into a signed cartridge (`dotengram keygen`, `dotengram sign`, `dotengram verify`) and mount it via:
     ```bash
     dotengram enrich --org org.dotengram --org-pubkey org.pub --repo .dotengram/project.dotengram "<query>"
     ```
   - Signature verification is **fail-closed** (any tampered byte aborts enrichment), and repo-level rules attempting to waive, disable, or override matching signed `--org` policies are deterministically evicted — **including mid-chain at Hops 2..10** during adaptive multi-hop (`50/50` mid-chain temporal/scope/RBAC/security traps blocked with `0` leaks).
4. **Tamper-Evident Audit Chain, Crash-Safe Locking & Forensic GDPR Erasure:**
   - Every mutation logs a chained FIPS 180-4 SHA-256 record (`dotengram audit-verify`).
   - `dotengram forget` holds unified ordered sidecar `.wlock` locks (`jsonl.wlock` -> `cart.wlock`), re-opens the live cartridge inode (`stat == fstat`), zeroes slot payloads + `fp32`/`int8` vectors + orphaned dead vocabulary tokens on disk (`fsync`'d), AND synchronously scrubs matching secret records from sibling `.jsonl` files (both slot-based `dotengram forget <cart> <slot_id>` and key-based `dotengram forget <jsonl> [cart] --key <k>`) so **0 secret bytes survive on disk in either `.dotengram` or `.jsonl`** and concurrent `dotengram compact` can never resurrect a shredded secret (`0` resurrected bytes across `32` concurrent OS processes + `30× SIGKILL`). Run `dotengram gc` to zero-overwrite and clean any dead-PID orphan `.tmp` files left by hard power loss.

---

## 3. Zero-Trust Binary, Cryptography, Document & Filesystem Hardening (`120/120` Verified)

- **Corrupt Cartridge & State-File Protection (`60/60`):** `CRT2`/`CRT3` headers, optional `NFL1` noise-floor trailers, 64-bit overflow-checked offsets, slot/term/posting ranges, float finiteness (`avg_dl > 0`, `oov_idf >= 0`, `NaN`-safe `int8` `k_vecs`), `usage.bin` full file-size validation, and `KVC2` truncation/NaN checks fail closed on open (`0` segfaults, `0` OOMs).
- **Strict RFC 8032 Ed25519 & SOC2 Audit Hardening (`30/30`):** Rejects malleable `S >= L`, non-canonical field elements (`y >= p = 2^255 - 19`), all **8 low-order Ed25519 torsion points** (including identity `(0, 1)` and order-2/order-8 points), trailing hex garbage, and embedded NUL/oversized/CRLF/pipe audit-log injections (`src/audit.rs` byte-exact verifier + `sanitize_field()`). `dotengram doctor --fix` NEVER modifies or silences tampered audit logs.
- **Document Bomb & Archive Polyglot Protection (`30/30`):** Built-in pure-Rust `.docx` (ZIP+DEFLATE) and `.pdf` (`/FlateDecode`) parsers enforce full-archive ZIP-slip path traversal rejection, single-EOCD validation (blocking duplicate-EOCD polyglots), LFH/CD filename consistency, nested `/FlateDecode` rejection, `4 MiB` cumulative PDF inflate cap, `depth <= 32` parens cap, and strict decompressed-size limits.
- **Word-Boundary & Substring Hygiene (`100/100`):** `security.rs`, `capture.rs`, `hygiene.rs`, `supersede.rs`, and `contradict.rs` enforce strict word-boundary checks (zero false positives on `250 req/s`, `resend`, `outpost`, `presuppose`, `redsox`, `whenever`; `"whenever "` can never spoof security negation guards), strip UTF-8 BOMs (`\xEF\xBB\xBF`), and ignore OS sidecars (`._*`, `.DS_Store`, `Thumbs.db`, `desktop.ini`).
- **Path & Symlink Containment:** `dotengram save`/`resume` reject path traversal (`..`, `/`, `\`) in slot names; `dotengram import`/`scan`/`doctor --fix` reject directory-escaping symlinks.
- **Hardened Stdio MCP JSON-RPC 2.0 (`60/60` Verified, `src/mcp.rs`):** Enforces a hard `256 KiB` frame cap, raw `0x00` NUL detection, strict RFC 8259 object validation (`depth <= 32`, zero trailing garbage), strict `"jsonrpc":"2.0"` & exact `id` echo (silent JSON-RPC notifications), strict integer `slot_id` parsing (rejects booleans/strings/floats), fail-closed date/scope metadata validation, CRLF / `..` / `/` / `\` / `|` key & slot rejection, `U+E0000..E007F` Unicode-Tag smuggling blocking, incoming prompt + outgoing merged bundle `security.rs` enforcement, and `isError: true` propagation on read-only mounts.
- **Cryptographic Key Hygiene:** All Ed25519 seeds, SHA-512 states, hex key buffers, and GDPR-shredded plaintext buffers are wiped via volatile zeroization (`secure_zero`).
- **Read-Only Container, Y2038/TZ, Dirty 7-Format Import & Fail-Closed CLI Hardening (`U16..U18`):** Verified **`30/30`** read-only Docker (`chmod 0555`) & symlink resilience (`0` leaked `.tmp`/`.lock`), **`40/40`** Y2038 / leap-year / ISO-8601 TZ boundaries (`1969..9999`), **`50/50`** dirty 7-format import (fail-closed `/Encrypt` PDFs, `.docx` comments/footnotes/endnotes, `.ipynb` balanced JSON validation & `\uXXXX` surrogates, 64-line bounded YAML frontmatter), **`30/30`** fail-closed `remember`/`forget` CLI flag validation (`rc=2`, `0` corrupt writes on malformed flags/args; `forget <blocks> <cart> --key <k>` wipes all versions via `secure_zero()` with `0` surviving forensic bytes and logs a verified SOC2 `forget_key` audit link), corpus-adaptive IDF zero-FP contradiction detection (`0/50` unrelated FP, `0/20` complementary FP, `30/30` true conflicts), and **`6/6`** bit-identical reproducible SHA-256 builds.
- **Continuous Fuzzing:** Verified clean across **`13.5M+`** real Apple Silicon `ASan+UBSan` fuzz cases and **`750K+`** Linux `UBSan+Bounds+Fortify3` fuzz cases (`0` crashes, `0` UB/OOB, `73+` CLI targets verified `0` leaked bytes).

---

## 4. Opt-In Rolling Handoff, Dual-Layer & Worktree Isolation (`src/handoff.rs`, `src/discovery.rs`)

- **Strictly Opt-In (OFF by Default — Zero Unsolicited Transcript Reads):** Automatic rolling handoff (`Stop` capture, `SessionStart`/agent-switch injection, and local transcript fallback) is **OFF by default**. Fresh threads stay clean and other tools' local session logs (`~/.codex/sessions/`, `~/.claude/projects/`) are **never read or touched** unless the user explicitly opts in via `dotengram handoff enable` (persisted at `~/.dotengram/handoff_enabled`), `install.sh --with-handoff`, or `DOTENGRAM_HANDOFF=1` (`DOTENGRAM_HANDOFF=0` always disables). Manual `dotengram save` / `dotengram resume` (CLI and MCP) works on demand anytime without enabling automatic handoff or reading external transcripts.
- **Strict Separation from Permanent Memory:** When opted in, rolling handoff state is stored only under `~/.dotengram/projects/<repo_sha256>/handoff.json` (Unix `0600`, atomic write under `handoff.lock`) with a readable mirror at `slots/latest.md` and a default `86400`-second (24-hour) TTL (`DOTENGRAM_HANDOFF_TTL`, clamped `1..604800`s). Ephemeral handoff state NEVER writes to `blocks.jsonl`, `.dotengram` cartridges, or the repository working tree.
- **Inline Secret Redaction Before Storage & Injection:** Every captured and rendered field (goal, decisions, next steps, branch, worktree, dirty paths, diff stat) passes through `redact_secrets()` before sanitization, dropping PEM `BEGIN ... PRIVATE KEY` blocks outright and replacing credential patterns (`sk-*`, `ghp_*`, `gho_*`, `github_pat_*`, `AKIA*`, `AIza*`, `hf_*`, `xox*-*`, `Bearer <token>`, and `secret`/`token`/`password`/`api_key` assignments) with `[REDACTED]`.
- **Fail-Closed Sanitization & Bundle Collusion Defense:** Every handoff line passes `sanitize_text()` (`clean_handoff_line()`) on both capture and render, and the complete assembled boot card (`<= 250` tokens max) passes `sanitize_bundle()` fail-closed. If cross-line collusion is detected, the entire handoff card is dropped rather than partially injected.
- **Bounded Local-Only Quota-Crash Fallback (Opt-In Only):** Only when automatic handoff is explicitly enabled and an agent terminates mid-turn before `Stop` fires, fallback recovery inspects local JSONL transcripts under `~/.codex/sessions/` (or `$CODEX_HOME/sessions`) and `~/.claude/projects/` (or `$CLAUDE_CONFIG_DIR/projects`) within TTL, reading bounded slices (`8 KiB` head, `256 KiB` tail, at most `10` recent candidate files), matching strictly against the same common repository root (`common_repo_root()`), and stripping injected system wrappers. Zero network calls and zero cross-repository leakage.
- **Dual-Layer & Worktree Trust Boundaries:** Dual-layer retrieval stacks only the user's own `~/.dotengram/me.dotengram` alongside the resolved/mounted project cartridge, running `[⚠️ conflict]` detection and bundle-level `sanitize_bundle()` across the merged output. Linked git worktrees share project state strictly via **bidirectional verification**: `<checkout>/.git` must be a regular non-symlink gitfile pointing to an existing `<common_git>/worktrees/<name>` directory inside a real `<common_git>` directory, AND `<gitdir>/gitdir` must resolve back to `<checkout>/.git`. Spoofed `.git` gitfiles, symlinked `.git` files, fake local `commondir` pointers, separate nested repositories, and git submodules stay strictly isolated.

---

## 5. Installer & Local Hook Privacy / Transparency

- **Consent-First Installer, Pure-Rust Wiring (`dotengram connect` / `dotengram disconnect`) & Automatic Backups:** `install.sh` is a compact POSIX script (`~208` lines, wrapped in `main "$@"`, zero inline Python or JavaScript) that verifies release binaries by SHA-256 (with ad-hoc macOS code signing and Sigstore build provenance attestations published via `actions/attest-build-provenance`, verifiable via `gh attestation verify`), rejects `--from-source` when piped, and never reads files from `$PWD` on piped installs. After installing the verified binary, compiled Rust `dotengram connect` / `dotengram disconnect` handles model pulls, personal init, and config wiring (embedding the tested OpenCode plugin at compile time so it routes strictly through `dotengram hook --agent opencode` and never loads unapproved repo cartridges or models). In an interactive terminal, both `install.sh` and `dotengram connect` detect installed tools read-only and display what will change (`[Enter] install  [c] customize  [q] quit`) **before** downloading or editing any file; pressing `q`, `n`, or **EOF / Ctrl-D** cancels immediately with `0` files written. Pressing `c` lets you pick model, individual tools, persistent auto-save (`on`/`off`), and opt-in handoff. In non-interactive/CI shells without `--yes` or `--connect`, it skips AI tool config edits automatically. By default, when tool wiring is approved, it connects **only shared memory** (`UserPromptSubmit` / `BeforeAgent` / `PreInvocation` hook + `dotengram mcp` + OpenCode memory plugin) and does **NOT** install `Stop` or `SessionStart` hooks or enable automatic handoff:
  - **Claude Code:** `~/.claude/settings.json` (`UserPromptSubmit` → `dotengram hook --agent claude-code`) + `~/.claude.json` (`mcpServers.dotengram` → `dotengram mcp`)
  - **Codex CLI:** `~/.codex/hooks.json` (`UserPromptSubmit` → `dotengram hook --agent codex`) + `~/.codex/config.toml` (`[mcp_servers.dotengram]` → `dotengram mcp`)
  - **Cursor:** `~/.cursor/mcp.json` (`mcpServers.dotengram` → `dotengram mcp`)
  - **Gemini CLI:** `~/.gemini/settings.json` (`BeforeAgent` → `dotengram hook --agent gemini`)
  - **Gemini / T3 Code:** `~/.gemini/config/hooks.json` (`PreInvocation` → `dotengram hook`)
  - **OpenCode v2:** `~/.config/opencode/plugins/dotengram/`
  Pass `--with-handoff` to explicitly opt in (adds `SessionStart` + `Stop` hooks and runs `dotengram handoff enable`), and `--no-auto-save` (or `dotengram auto-save disable`, persisted at `~/.dotengram/auto_save`) to turn off automatic saves of clear directives so prompts only nudge. Existing user hooks, MCP entries, and OpenCode plugins are backed up as `*.dotengram.bak` before any edit. Use `--connect-only` to wire tools without re-downloading, `--no-hooks` to skip tool configs, or `curl -fsSL https://dotengram.com/install.sh | sh -s -- --uninstall-hooks` anytime to cleanly remove all DotEngram hooks (including any opt-in `SessionStart`/`Stop` entries), MCP entries, plugins, and the `~/.dotengram/handoff_enabled` flag while leaving every other setting intact.
- **Zero Telemetry & Zero Prompt Logging:** Neither the `dotengram` binary (`dotengram hook` / `dotengram mcp`) nor the OpenCode plugin (`dotengram.js`) transmits prompts, transcripts, telemetry, or usage metrics over the network, and neither writes prompt text to log files. Explicit model downloads (`dotengram model pull`) fetch only the SHA-256-verified model weights, write-intent head, and standard HuggingFace `config.json` metadata directly from `huggingface.co/DotEngram/*` with no telemetry, install IDs, or tracking headers.
- **No Invisible Memory Activity:** By default (`DOTENGRAM_DISPLAY=compact`), hooks and MCP tools emit a 1-line status indicator whenever memory is recalled, saved, updated (`v1 → v2`), forgotten, or handed off (`● DotEngram · handed off from Codex (2m ago · 142 tok)`) so users always know when local context was injected or updated (`DOTENGRAM_DISPLAY=none` for silent mode, `DOTENGRAM_DISPLAY=expanded` to preview exact items).
- **Untrusted Repository Cartridges & Explicit Mount Trust Model:** Automatic hooks **NEVER** blindly trust an unapproved `.dotengram/project.dotengram` inside a cloned repository. On first project save, DotEngram creates isolated private project memory under `~/.dotengram/projects/<repo_sha256>/project.dotengram` (stacking personal memory at `~/.dotengram/me.dotengram`). Similarly, `dotengram setup` refuses to silently inherit, compile, or auto-mount any unmounted pre-existing `.dotengram/blocks.jsonl` or `.dotengram/project.dotengram` (requiring explicit review via `dotengram inspect` → `dotengram mount`, or `dotengram setup --trust-existing`, which still sanitizes every loaded block through `security::sanitize_text()` and rejects escaping symlinks). To use a repo-local or shared `.dotengram` cartridge, inspect it safely first with `dotengram inspect <file.dotengram>` (read-only, zero disk writes), then explicitly approve it for that project with `dotengram mount <file.dotengram>` (or enforce signed `--org-pubkey` verification).

---

## 6. Reporting a Vulnerability

If you discover a security bypass in `src/security.rs`, a handoff/transcript parser issue in `src/handoff.rs`, a cartridge loader bug, or a cryptographic verification bug in `src/audit.rs`:

1. **Do NOT** open a public issue with an active exploit payload.
2. Report privately via **GitHub Security Advisories** ([github.com/DotEngram/dotengram/security/advisories/new](https://github.com/DotEngram/dotengram/security/advisories/new)) or email **`dev@dotengram.com`** with a minimal reproducer and expected vs. actual behavior.
3. Confirmed parser/sanitizer bugs receive a regression test and patch in the next release.
