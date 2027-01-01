# DotEngram

**One `.engram` file gives Claude, ChatGPT, Gemini, and Cursor a single shared memory — automatically, on every prompt, with no bloated `CLAUDE.md`.**

## Install

```bash
curl -fsSL https://dotengram.com/install.sh | sh
```

The installer downloads the verified engine and English model, initializes personal memory and connects detected tools. Use `--no-hooks` to skip wiring or `--no-model` for lexical search. Disconnect with `curl -fsSL https://dotengram.com/install.sh | sh -s -- --uninstall-hooks`.

Run `engram doctor` in a project to see the selected cartridge, a retrieval check and detected tool configurations. Each host controls its own permissions.

The first project save creates private memory under `~/.engram/projects/`. Selection follows explicit paths or `ENGRAM_CARTRIDGE`, then a project mount, then private project memory, then `~/.engram/me.engram`. A nested Git checkout has its own memory.

- To use an existing file, inspect it with `engram inspect ./team.engram`, then approve it with `engram mount ./team.engram` from the project. Mounts are read-only unless you provide the matching source with `--jsonl ./blocks.jsonl`. A writable mount recompiles the cartridge from that source.
- Optionally run `engram setup` to import local instruction files and mount the generated project cartridge.

*(Using Codex? Run `/hooks` once inside `codex` to approve DotEngram safely. Prefer Homebrew? `brew install DotEngram/tap/engram` · Build from source: `git clone https://github.com/DotEngram/engram && cd engram && sh install.sh --from-source`)*

---

## Privacy & Transparency (No Black Boxes)

- **100% local, zero telemetry:** No cloud account, no analytics, no background daemon, no prompt logging, and zero network calls during recall.
- **Memory activity:** DotEngram reports actions to the host without asking the model to write a footer. Set `ENGRAM_DISPLAY=compact` (default), `expanded` to show recalled/saved memory text, or `none` for silence. Set `ENGRAM_AUTO_SAVE=0` to disable automatic writes. [Host support and local activity log](integrations/README.md#memory-activity).
- **Safe on untrusted files:** Every recalled block passes local prompt-injection filtering, risky policies never auto-save (`0/15` on adversarial red-team), you can X-ray any teammate's `.engram` file with `engram inspect team.engram` (zero disk writes), and `--scope env:prod` gives deterministic `0.0%` cross-environment isolation.

---

## How It Works (Effortless by Default)

1. **Fires automatically on every prompt** — No commands to remember. When your prompt needs a project rule, legal policy, or past decision, DotEngram injects *only* the exact relevant memories (`~24` tokens instead of dumping a massive `CLAUDE.md`). When your prompt is off-topic, it injects **0 tokens**.
2. **Portable cartridges** — Approve a file once per project with `engram mount`.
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
engram setup                              # Optional import of project instructions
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
