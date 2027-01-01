# DotEngram

**One `.engram` file gives Claude, ChatGPT, Gemini, and Cursor a single shared memory — automatically, on every prompt, with no bloated `CLAUDE.md`.**

Stop copy-pasting project rules between AI tools like a human API. Drop one portable `.engram` memory cartridge into your repo and every agent stays in sync locally, in under a millisecond, with **zero cloud lock-in**.

---

## Install & Run (30 seconds)

```bash
curl -fsSL https://dotengram.com/install.sh | sh
engram setup
```

1. `install.sh` downloads the SHA-256-verified binary + the `19.7 MB` local `engram-1` recall model (Apache-2.0, CPU-only; skip with `--no-model` or pick 14 languages with `--multilingual`), and **asks your permission** before scanning for installed AI tools (**Claude Code**, **OpenCode**, **Codex**, **Gemini / T3 Code**, **Cursor**) to connect automatic local memory hooks. Existing configs are backed up (`*.dotengram.bak`) and safely merged, and everything is reversible via `sh install.sh --uninstall-hooks` (or skip wiring with `--no-hooks`).
2. `engram setup` imports your existing `CLAUDE.md` / `AGENTS.md` / `.cursorrules` / `README.md` into `.engram/project.engram` and automatically embeds them with your local model.

*(Using Codex? Run `/hooks` once inside `codex` to approve DotEngram safely. Prefer Homebrew? `brew install DotEngram/tap/engram` · Build from source: `git clone https://github.com/DotEngram/engram && cd engram && sh install.sh --from-source`)*

---

## Privacy & Transparency (No Black Boxes)

- **100% local, zero telemetry:** No cloud account, no analytics, no background daemon, no prompt logging, and zero network calls during recall.
- **Always visible by default:** Whenever DotEngram recalls, saves, updates, or forgets a memory, it displays a subtle 1-line status footer (`● DotEngram · recalled 1 memory (4.1 ms, 24 tok)` / `updated 1 memory (key v1 → v2)` / `forgot 1 memory (key)`). Control verbosity anytime with `ENGRAM_DISPLAY=none|compact|expanded` (default: `compact`), and switch to nudge-only mode (no automatic writes) anytime with `ENGRAM_AUTO_SAVE=0`.
- **Safe on untrusted files:** Every recalled block passes local prompt-injection filtering, risky policies never auto-save (`0/15` on adversarial red-team), you can X-ray any teammate's `.engram` file with `engram inspect team.engram` (zero disk writes), and `--scope env:prod` gives deterministic `0.0%` cross-environment isolation.

---

## How It Works (Effortless by Default)

1. **Fires automatically on every prompt** — No commands to remember. When your prompt needs a project rule, legal policy, or past decision, DotEngram injects *only* the exact relevant memories (`~24` tokens instead of dumping a massive `CLAUDE.md`). When your prompt is off-topic, it injects **0 tokens**.
2. **Drag-and-drop memory cartridges** — Drop any `.engram` file (a teammate's onboarding pack, a compliance policy, or your personal `~/.engram/me.engram` preferences) into `.engram/` and your AI immediately knows it. Delete the file and it immediately forgets.
3. **Shared across every AI you use** — Claude, ChatGPT/Codex, OpenCode, Gemini, Cursor, and T3 Code all read and write the exact same local `.engram` file.
4. **Never goes stale, never locks you in** — Rules automatically supersede old versions, expire on schedule, flag contradictions with `[⚠️ conflict]`, and export back to plain Markdown or JSONL anytime (`engram export`).

---

## Local AI Models (Included by Default)

`install.sh` automatically pulls **`engram-1`** (`19.7 MB`, CPU-only, Apache-2.0) into `~/.engram/models/` so slang, typos, and messy human prompts recall accurately on your very first turn (`--no-model` skips it for pure offline lexical mode). Switch to 14 languages anytime:

```bash
# Default English (19.7 MB — downloaded automatically by install.sh)
engram model pull engram-1

# 14 Languages: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR (67.8 MB)
engram model pull engram-1-multilingual
```

---

## Why Cartridges Beat `CLAUDE.md`

Tested on a real-world **25,279-rule** multinational monorepo (`132` unseen queries across 10+ languages, vague intern typos, legal date cliffs, and unanswerable traps):

| Approach | Answerable Recall | Must-Abstain (Silence) | Stale / Wrong-Scope Leaks | Tokens Sent Per Turn |
| :--- | :---: | :---: | :---: | ---: |
| **Raw `CLAUDE.md` (Full)** | Overflows `1M` context | `0 / 19` | All expired rules exposed | `1,227,092` |
| **Raw `CLAUDE.md` (Top 500 lines)** | `1.8%` (`2 / 113`) | `0 / 19` | `72` invalid rows in top 500 | `22,967` |
| **Keyword `grep` on `CLAUDE.md`** | `53.1%` (`60 / 113`) | `3 / 19` | `36` leaked responses | `82` *(up to `192K` uncut)* |
| **DotEngram + `engram-1`** | **`81.4%` (`92 / 113`)** | **`13 / 19`** | **`0`** | **`24` (`51,500×` smaller)** |

---

## Everyday Commands

```bash
engram setup                              # One-time automatic setup for your repo
engram remember --key auth --text "..."   # Save a rule (updates & checks conflicts)
engram forget --key auth                  # Permanently remove a rule
engram save                               # Compact current session context for a fresh chat
engram inspect team.engram                # Check any cartridge safely before trusting it
engram diff old.engram new.engram         # See exact rule & metadata changes in a PR
engram export project.engram --format md  # Export back to plain Markdown anytime
```

---

## Deep Dive

- [Architecture, Security, CLI Reference & Full Benchmarks](docs/TECHNICAL.md)
- [Integrations (Claude Code, OpenCode, Codex, Gemini, Cursor, T3 Code, Python, Node)](integrations/README.md)
- [Security Policy](SECURITY.md) · [License (MIT)](LICENSE)
- Website: [dotengram.com](https://dotengram.com) · Models: [huggingface.co/DotEngram](https://huggingface.co/DotEngram)
