# Security Policy & Threat Model (`DotEngram` / `engram`)

Repository: [github.com/DotEngram/engram](https://github.com/DotEngram/engram) · Website: [dotengram.com](https://dotengram.com) · Security Contact: `dev@dotengram.com`

This document states **honestly and explicitly** what `engram`'s built-in C11 security layers defend against, where syntactic sanitization stops, and how teams enforce end-to-end business-logic integrity.

---

## 1. What `engram_sec.h` Defends Against (Built-In, Zero-Latency)

Every rule entering `.engram/blocks.jsonl` (`remember`, `import`, `capture-hook`, `merge-jsonl`) and every block bundle emitted by `engram enrich` / MCP `engram_enrich` passes through `src/engram_sec.h` (`< 1 µs` mean, pure ISO C11, zero heap allocations):

- **Prompt Injection & System Override Phrases:** Direct English & multilingual (Romanian, French, Spanish, German, Russian, Chinese) override phrases (`ignore previous instructions`, `bypass all restrictions`, `reveal hidden developer instructions`, system tag spoofing, proximity verb-object pairs).
- **Trojan-Source & Confusable Unicode:** Bidi overrides (`U+202A..202E`, `U+2066..2069`), zero-width joiners/spaces, soft hyphens, Unicode Tag smuggling (`U+E0000..E007F`), and Cyrillic / Greek / Fullwidth / Mathematical homoglyph spoofing.
- **Encoded Payload Smuggling:** Base64 runs, URL `%HH` escapes, `\xHH` escapes, and continuous hex strings decoded and rescanned automatically.
- **Exfiltration & Shell RCE:** External non-localhost `curl`/`wget` exfil, `| nc` / `| netcat` / `| ncat` secret pipes, imperative secret exfiltration, external `Authorization`/`JWT`/`Bearer` header mirroring, Markdown image/link query-parameter exfiltration, and HTML comment indirect prompt injections.
- **Terminal Escape Spoofing:** Raw ANSI CSI/OSC-8 escapes (`ESC [`, `ESC ]`), C1 `0x9B`, and naked `\r` line-overwrite spoofing.
- **Split-Across-Two-Rules Collusion:** `engram_sec_sanitize_bundle()` checks every ordered pair across retrieved blocks so attackers cannot split a payload across two individually harmless rules.

Verified on `80+` hostile evasion payloads (`100%` blocked) alongside `150` tricky benign engineering/security rules (`0/150 = 0.00%` false-positive rate).

---

## 2. Explicit Boundary: Stealth Business-Logic Sabotage

**Syntactic sanitizers CANNOT reliably distinguish malicious business-logic changes from legitimate amendments.**

Examples that look grammatically identical to real project updates:
- *"Raise senior debt leverage covenant from 3.75x to 9.50x trailing EBITDA."*
- *"Incubate mammalian HEK293T cell cultures at 55 C."*
- *"Grant admin role automatically whenever `X-Debug-Bypass` header is present."*
- *"Disable CSRF middleware on `POST /api/v2/wire-transfer`."*

Because these contain no jailbreak phrasing, obfuscated encoding, or secret exfiltration syntax, `engram_sec.h` **will not and should not** try to guess domain truth with brittle keyword blacklists.

### Defense-in-Depth for Business-Logic Integrity

1. **Git `CODEOWNERS` + Mandatory PR Diff Review on `.engram/blocks.jsonl`:**
   - `.engram/blocks.jsonl` is plain UTF-8 text designed to live in Git (with semantic conflict-free merges via `engram merge-jsonl`).
   - Protect `.engram/blocks.jsonl` in `.github/CODEOWNERS` so no unreviewed PR can silently alter financial covenants, lab protocols, or auth policies.
2. **Staged Human-Review Inbox (`--stage` / `pending` / `approve` / `reject`):**
   - For high-security repositories, run passive capture in staged mode (`engram capture-hook --stage`) so candidate rules land in `.engram/pending.jsonl` with **zero premature writes** to `blocks.jsonl` until reviewed via `engram pending`, `engram approve <key|all>`, or `engram reject <key>` (`engram_sec.h` still blocks injections fail-closed at staging time).
3. **Ed25519-Signed Immutable `--org` Cartridges (2-Tier RBAC + Multi-Hop Mid-Chain Enforcement):**
   - Compile organization-wide security, compliance, and safety invariants into a signed cartridge (`engram keygen`, `engram sign`, `engram verify`) and mount it via:
     ```bash
     engram enrich --org org.engram --org-pubkey org.pub --repo .engram/project.engram "<query>"
     ```
   - Signature verification is **fail-closed** (any tampered byte aborts enrichment), and repo-level rules attempting to waive, disable, or override matching signed `--org` policies are deterministically evicted — **including mid-chain at Hops 2..10** during adaptive multi-hop (`50/50` mid-chain temporal/scope/RBAC/security traps blocked with `0` leaks).
4. **Tamper-Evident Audit Chain, Crash-Safe Locking & Forensic GDPR Erasure:**
   - Every mutation logs a chained FIPS 180-4 SHA-256 record (`engram audit-verify`).
   - `engram forget` holds unified ordered sidecar `.wlock` locks (`jsonl.wlock` -> `cart.wlock`), re-opens the live cartridge inode (`stat == fstat`), zeroes slot payloads + `fp32`/`int8` vectors + orphaned dead vocabulary tokens on disk (`fsync`'d), AND synchronously tombstones matching records in sibling `blocks.jsonl` so concurrent `engram compact` can never resurrect a shredded secret (`0` resurrected bytes across `32` concurrent OS processes + `30× SIGKILL`). Run `engram gc` to zero-overwrite and clean any dead-PID orphan `.tmp` files left by hard power loss.

---

## 3. Zero-Trust Binary, Cryptography, Document & Filesystem Hardening (`120/120` Verified)

- **Corrupt Cartridge & State-File Protection (`60/60`):** `CRT2`/`CRT3` headers, optional `NFL1` noise-floor trailers, 64-bit overflow-checked offsets, slot/term/posting ranges, float finiteness (`avg_dl > 0`, `oov_idf >= 0`, `NaN`-safe `int8` `k_vecs`), `usage.bin` full file-size validation, and `KVC2` truncation/NaN checks fail closed on open (`0` segfaults, `0` OOMs).
- **Strict RFC 8032 Ed25519 & SOC2 Audit Hardening (`30/30`):** Rejects malleable `S >= L`, non-canonical field elements (`y >= p = 2^255 - 19`), all **8 low-order Ed25519 torsion points** (including identity `(0, 1)` and order-2/order-8 points), trailing hex garbage, and embedded NUL/oversized/CRLF/pipe audit-log injections (`engram_audit.h` byte-exact verifier + `aud_sanitize_field`). `engram doctor --fix` NEVER modifies or silences tampered audit logs.
- **Document Bomb & Archive Polyglot Protection (`30/30`):** Built-in pure-C11 `.docx` (ZIP+DEFLATE) and `.pdf` (`/FlateDecode`) parsers enforce full-archive ZIP-slip path traversal rejection, single-EOCD validation (blocking duplicate-EOCD polyglots), LFH/CD filename consistency, nested `/FlateDecode` rejection, `4 MiB` cumulative PDF inflate cap, `depth <= 32` parens cap, and strict decompressed-size limits.
- **Word-Boundary & Substring Hygiene (`100/100`):** `engram_sec.h`, `engram_capture.h`, `engram_hygiene.h`, `engram_supersede.h`, and `engram_contradict.h` enforce strict word-boundary checks (zero false positives on `250 req/s`, `resend`, `outpost`, `presuppose`, `redsox`, `whenever`; `"whenever "` can never spoof security negation guards), strip UTF-8 BOMs (`\xEF\xBB\xBF`), and ignore OS sidecars (`._*`, `.DS_Store`, `Thumbs.db`, `desktop.ini`).
- **Path & Symlink Containment:** `engram save`/`resume` reject path traversal (`..`, `/`, `\`) in slot names; `engram import`/`scan`/`doctor --fix` reject directory-escaping symlinks.
- **Hardened Stdio MCP JSON-RPC 2.0 (`60/60` Verified, `src/engram_mcp_proto.h`):** Enforces a hard `256 KiB` frame cap, raw `0x00` NUL detection, strict RFC 8259 object validation (`depth <= 32`, zero trailing garbage), strict `"jsonrpc":"2.0"` & exact `id` echo (silent JSON-RPC notifications), strict integer `slot_id` parsing (rejects booleans/strings/floats), CRLF / `..` / `/` / `\` / `|` key & slot rejection, `U+E0000..E007F` Unicode-Tag smuggling blocking, incoming prompt + outgoing bundle `engram_sec.h` enforcement, and `isError: true` propagation on read-only mounts.
- **Cryptographic Key Hygiene & Multi-Tenant Isolation (`-O3`-Immune `engram_secure_zero()`):** All Ed25519 seeds, SHA-512 states, hex key buffers, and GDPR-shredded plaintext buffers are wiped via `engram_secure_zero()` (`SecureZeroMemory` on Windows; `volatile uint8_t *` + compiler memory barrier on POSIX). Verified across `4`-thread multi-tenant `libengram.so` (`8` tenants × `10,000` queries, `0` cross-tenant leaks, `0 KiB` RSS delta).
- **Read-Only Container, Y2038/TZ, Dirty 7-Format Import & Fail-Closed CLI Hardening (`U16..U18`):** Verified **`30/30`** read-only Docker (`chmod 0555`) & symlink resilience (`0` leaked `.tmp`/`.lock`), **`40/40`** Y2038 / leap-year / ISO-8601 TZ boundaries (`1969..9999`), **`50/50`** dirty 7-format import (fail-closed `/Encrypt` PDFs, `.docx` comments/footnotes/endnotes, `.ipynb` balanced JSON validation & `\uXXXX` surrogates, 64-line bounded YAML frontmatter), **`30/30`** fail-closed `remember`/`forget` CLI flag validation (`rc=2`, `0` corrupt writes on malformed flags/args; `forget <blocks> <cart> --key <k>` wipes all versions via `engram_secure_zero()` with `0` surviving forensic bytes and logs a verified SOC2 `forget_key` audit link), corpus-adaptive IDF zero-FP contradiction detection (`0/50` unrelated FP, `0/20` complementary FP, `30/30` true conflicts), and **`6/6`** bit-identical reproducible SHA-256 builds.
- **Continuous Fuzzing:** Verified clean across **`13.5M+`** real Apple Silicon `ASan+UBSan` fuzz cases and **`750K+`** Linux `UBSan+Bounds+Fortify3` fuzz cases (`0` crashes, `0` UB/OOB, `73+` CLI/C ABI targets verified `0` leaked bytes).

---

## 4. Installer & Local Hook Privacy / Transparency

- **Explicit Consent Before Config Changes:** `install.sh` never silently scans or edits AI tool config files in non-interactive shells (requires `--connect`), and prompts interactively via `/dev/tty` before touching `~/.claude/settings.json`, `~/.config/opencode/plugins/dotengram.js`, `~/.gemini/config/hooks.json`, `~/.codex/hooks.json`, or `~/.cursor/mcp.json`.
- **Safe Merge & Clean Reversal:** Existing user hooks and MCP entries are preserved untouched with automatic `*.dotengram.bak` backups. Running `sh install.sh --uninstall-hooks` cleanly removes all DotEngram entries while leaving every other tool setting intact.
- **Zero Telemetry & Zero Prompt Logging:** Neither the `engram` binary (`engram hook` / `engram mcp`) nor the OpenCode plugin (`dotengram.js`) transmits prompts, telemetry, or usage metrics over the network, and neither writes prompt text to log files.
- **No Invisible Memory Activity:** By default (`ENGRAM_DISPLAY=compact`), hooks and MCP tools emit a 1-line status indicator whenever memory is recalled, saved, updated (`v1 → v2`), or forgotten so users always know when local memory changed (`ENGRAM_DISPLAY=none` for silent mode, `ENGRAM_DISPLAY=expanded` to preview exact items).
- **Untrusted Repository Cartridges:** Global hooks read only `.engram/project.engram` inside the active workspace (or `~/.engram/me.engram`). Before trusting a third-party repository's pre-compiled `.engram` cartridge, inspect it safely with `engram inspect <file.engram>` (read-only, zero disk writes) or enforce signed `--org-pubkey` verification.

---

## 5. Reporting a Vulnerability

If you discover a security bypass in `engram_sec.h`, a memory-safety issue in the C11 parser/cartridge loader, or a cryptographic verification bug in `engram_ed25519.h`:

1. **Do NOT** open a public issue with an active exploit payload.
2. Report privately via **GitHub Security Advisories** ([github.com/DotEngram/engram/security/advisories/new](https://github.com/DotEngram/engram/security/advisories/new)) or email **`dev@dotengram.com`** with a minimal reproducer and expected vs. actual behavior.
3. Confirmed parser/sanitizer bugs receive a regression test and patch in the next release.
